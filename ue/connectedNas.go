package ue

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
)

// MOBILITY_REGISTRATION_UPDATE_TIMEOUT is how long the UE waits for the AMF to answer its mobility registration update.
const MOBILITY_REGISTRATION_UPDATE_TIMEOUT = 10 * time.Second

// connectedNas is the NAS state of a registered UE: what the AMF assigned in the registration, and the procedure that
// waits for a NAS message from the AMF.
//
// After the registration, the NAS messages from the AMF arrive in waitForRanMessage, mixed with the RAN messages of
// the gNB. A NAS message is given to the waiting procedure, if any, else it is handled as unsolicited.
type connectedNas struct {
	mtx sync.Mutex

	// 5G-GUTI and registration area (TAI list) from the registration accept or configuration update command
	guti    *ie.MobileId5GS
	taiList []ie.TrackingAreaId5GS
	// ngKSI of the security context, from the authentication request
	ngKsi ie.NASKeySetId

	waiter chan message.Message
	// serializes the NAS messages sent after the registration, which count up the uplink NAS COUNT
	sendMtx sync.Mutex
}

func (u *Ue) setNgKsi(ngKsi *ie.NASKeySetId) {
	if ngKsi == nil {
		return
	}
	u.connectedNas.mtx.Lock()
	defer u.connectedNas.mtx.Unlock()
	u.connectedNas.ngKsi = *ngKsi
}

// updateRegistration keeps the 5G-GUTI and the registration area assigned by the AMF. A nil value keeps the current one.
func (u *Ue) updateRegistration(guti *ie.MobileId5GS, taiList *ie.TrackingAreaIdList5GS) {
	u.connectedNas.mtx.Lock()
	defer u.connectedNas.mtx.Unlock()
	if guti != nil && guti.TypeOfId == ie.IdType_5GS_GUTI {
		u.connectedNas.guti = guti
		u.NasLog.Debugf("5G-GUTI: %s", guti.GUTIStr())
	}
	if taiList != nil {
		u.connectedNas.taiList = append([]ie.TrackingAreaId5GS(nil), taiList.TAI...)
		u.NasLog.Debugf("Registration area: %s", formatTaiList(u.connectedNas.taiList))
	}
}

func formatTaiList(taiList []ie.TrackingAreaId5GS) string {
	tais := make([]string, 0, len(taiList))
	for _, tai := range taiList {
		tais = append(tais, fmt.Sprintf("%s%s-%s", tai.MCC, tai.MNC, tai.TAC))
	}
	return "[" + strings.Join(tais, " ") + "]"
}

// inRegistrationArea reports whether tai is in the registration area of the UE.
func (u *Ue) inRegistrationArea(tai model.HandoverTai) bool {
	u.connectedNas.mtx.Lock()
	defer u.connectedNas.mtx.Unlock()
	for _, area := range u.connectedNas.taiList {
		if strings.EqualFold(area.MCC, tai.Mcc) && strings.EqualFold(area.MNC, tai.Mnc) && strings.EqualFold(area.TAC, tai.Tac) {
			return true
		}
	}
	return false
}

// isNasMessage reports whether a message on the RAN control plane is a NAS message (5GMM), not a RAN message.
func isNasMessage(payload []byte) bool {
	return len(payload) > 0 && message.Epd(payload[0]) == message.Epd5GSMobilityMgmtMsg
}

// handleDownlinkNas handles a NAS message from the AMF received after the registration.
func (u *Ue) handleDownlinkNas(payload []byte) {
	nasPdu, err := nasDecode(u, payload)
	if err != nil {
		u.NasLog.Warnf("Error decode downlink NAS: %+v", err)
		return
	}
	u.NasLog.Tracef("Downlink NAS: %+v", nasPdu)

	u.connectedNas.mtx.Lock()
	waiter := u.connectedNas.waiter
	u.connectedNas.mtx.Unlock()
	if waiter != nil {
		select {
		case waiter <- nasPdu:
			return
		default:
		}
	}
	u.handleUnsolicitedNas(nasPdu)
}

func (u *Ue) handleUnsolicitedNas(nasPdu message.Message) {
	switch msg := nasPdu.(type) {
	case *message.CfgUpdateCmd:
		u.NasLog.Infoln("Received configuration update command")
		u.updateRegistration(msg.GUTI5G, msg.TAIList)
		if msg.CfgUpdateInd != nil && msg.CfgUpdateInd.ACK {
			if err := u.sendNas(&message.CfgUpdateComplete{}, "configuration update complete"); err != nil {
				u.NasLog.Errorf("Error send configuration update complete: %+v", err)
			}
		}
	default:
		u.NasLog.Warnf("Received unexpected NAS message: %T", nasPdu)
	}
}

// sendNas sends a security protected NAS message to the AMF through the current RAN control plane.
func (u *Ue) sendNas(nasMessage message.Message, label string) error {
	u.connectedNas.sendMtx.Lock()
	defer u.connectedNas.sendMtx.Unlock()

	encoded, err := nasEncode(nasMessage, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCiphered)
	if err != nil {
		return fmt.Errorf("error encode %s: %+v", label, err)
	}
	if _, err := u.getRanControlPlaneConn().Write(encoded); err != nil {
		return fmt.Errorf("error send %s: %+v", label, err)
	}
	u.NasLog.Debugf("Sent %s to RAN", label)
	return nil
}

// startNasProcedure makes the NAS messages from the AMF go to the returned channel, until the returned function is called.
func (u *Ue) startNasProcedure() (chan message.Message, func(), error) {
	u.connectedNas.mtx.Lock()
	defer u.connectedNas.mtx.Unlock()
	if u.connectedNas.waiter != nil {
		return nil, nil, fmt.Errorf("another NAS procedure is ongoing")
	}
	waiter := make(chan message.Message, 4)
	u.connectedNas.waiter = waiter
	return waiter, func() {
		u.connectedNas.mtx.Lock()
		u.connectedNas.waiter = nil
		u.connectedNas.mtx.Unlock()
	}, nil
}

func (u *Ue) buildMobilityRegistrationUpdateRequest() (*message.RegReq, error) {
	u.connectedNas.mtx.Lock()
	guti, ngKsi := u.connectedNas.guti, u.connectedNas.ngKsi
	u.connectedNas.mtx.Unlock()

	mobileIdentity := guti
	if mobileIdentity == nil {
		// the AMF did not assign a 5G-GUTI, fall back to the SUCI
		suci, err := buildUeMobileIdentity5GS(len(u.mcc), len(u.mnc), u.supi)
		if err != nil {
			return nil, fmt.Errorf("error build mobile identity 5gs: %+v", err)
		}
		mobileIdentity = suci
	}

	return &message.RegReq{
		RegType5GS: &ie.RegType5GS{
			FOR_Pending: true,
			Value:       ie.RegType_MobilityRegUpdating,
		},
		Ngksi:           &ngKsi,
		MobileId5GS:     mobileIdentity,
		UESecCapability: buildUeSecurityCapability(u.secCtx.CipheringAlg, u.secCtx.IntegrityAlg),
		Capability5GMM:  u.get5GmmCapability(),
	}, nil
}

// processMobilityRegistrationUpdate does a mobility registration update (TS 24.501 5.5.1.3) in connected mode, after
// the UE moved to a TAI out of its registration area by handover.
func (u *Ue) processMobilityRegistrationUpdate() error {
	u.NasLog.Infoln("Processing mobility registration update")

	waiter, stop, err := u.startNasProcedure()
	if err != nil {
		return err
	}
	defer stop()

	registrationRequest, err := u.buildMobilityRegistrationUpdateRequest()
	if err != nil {
		return err
	}
	if err := u.sendNas(registrationRequest, "mobility registration update request"); err != nil {
		return err
	}

	timeout := time.NewTimer(MOBILITY_REGISTRATION_UPDATE_TIMEOUT)
	defer timeout.Stop()
	for {
		select {
		case nasPdu := <-waiter:
			switch msg := nasPdu.(type) {
			case *message.RegAccept:
				u.NasLog.Debugln("Received registration accept")
				u.updateRegistration(msg.GUTI5G, msg.TAIList)
				// TS 24.501 5.5.1.3.4: the UE acknowledges a new 5G-GUTI with registration complete
				if msg.GUTI5G != nil {
					if err := u.sendNas(getNasRegistrationCompleteMessage(), "registration complete"); err != nil {
						return err
					}
				}
				u.NasLog.Infoln("Mobility registration update finished")
				return nil
			case *message.RegRej:
				cause := uint8(0)
				if msg.Cause5GMM != nil {
					cause = msg.Cause5GMM.Value
				}
				return fmt.Errorf("mobility registration update rejected, 5GMM cause %d", cause)
			default:
				u.handleUnsolicitedNas(nasPdu)
			}
		case <-timeout.C:
			return fmt.Errorf("timed out waiting for registration accept")
		}
	}
}
