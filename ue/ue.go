package ue

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free-ran-ue/util"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
	"github.com/free5gc/openapi/models"
	"github.com/songgao/water"
)

type authentication struct {
	supi string

	kAmf []uint8

	secCtx *message.SecCtx
}

type authenticationSubscription struct {
	authenticationMethod          models.Udr_DR_AuthMethod
	encPermanentKey               string
	encOpcKey                     string
	authenticationManagementField string
	sequenceNumber                string
}

type pduSession struct {
	dnn    string
	sNssai *models.Snssai
}

type pduSessionEstablishmentAccept struct {
	ueIp    string
	pcscfIp string
	qosRule []uint8
	dnn     string
	sst     uint8
	sd      [3]uint8
}

type dcRanDataPlane struct {
	ip   string
	port int
}

// nrdc is the NR-DC state of the UE. It is driven by the master gNB: the tunnel update message turns it on with the
// secondary gNB's RAN data plane address, and turns it off without one.
type nrdc struct {
	enable bool
	dcRanDataPlane
	dcLocalDataPlaneIp string
	specifiedFlow      []string
	rwLock             sync.RWMutex
}

type Ue struct {
	ranControlPlaneIp string
	ranDataPlaneIp    string
	localDataPlaneIp  string

	ranControlPlanePort int
	ranDataPlanePort    int

	ranControlPlaneConn net.Conn
	ranDataPlaneConn    net.Conn
	dcRanDataPlaneConn  net.Conn
	ranConnMtx          sync.RWMutex

	mcc  string
	mnc  string
	msin string

	authentication

	accessType models.AccessType
	authenticationSubscription

	pduSession

	nrdc

	connectedNas

	ueTunnelDeviceName string
	ignoreSetupTunnel  bool
	ueTunnelDevice     *water.Interface

	readFromTun chan []byte
	readFromRan chan []byte

	pduSessionEstablishmentAccept

	ptiGenerator *util.IdGenerator[uint8]

	*logger.UeLogger
}

func NewUe(config *model.UeConfig, logger *logger.UeLogger) *Ue {
	supi := config.Ue.PlmnId.Mcc + config.Ue.PlmnId.Mnc + config.Ue.Msin

	var integrityAlgorithm ie.AlgIntegrity
	if config.Ue.IntegrityAlgorithm.Nia0 {
		integrityAlgorithm = message.AlgIntegrity128NIA0
	} else if config.Ue.IntegrityAlgorithm.Nia1 {
		integrityAlgorithm = message.AlgIntegrity128NIA1
	} else if config.Ue.IntegrityAlgorithm.Nia2 {
		integrityAlgorithm = message.AlgIntegrity128NIA2
	} else if config.Ue.IntegrityAlgorithm.Nia3 {
		integrityAlgorithm = message.AlgIntegrity128NIA3
	}

	var cipheringAlgorithm ie.AlgCiphering
	if config.Ue.CipheringAlgorithm.Nea0 {
		cipheringAlgorithm = message.AlgCiphering128NEA0
	} else if config.Ue.CipheringAlgorithm.Nea1 {
		cipheringAlgorithm = message.AlgCiphering128NEA1
	} else if config.Ue.CipheringAlgorithm.Nea2 {
		cipheringAlgorithm = message.AlgCiphering128NEA2
	} else if config.Ue.CipheringAlgorithm.Nea3 {
		cipheringAlgorithm = message.AlgCiphering128NEA3
	}

	bearer := message.OnlyOneBearer
	switch models.AccessType(config.Ue.AccessType) {
	case models.AccessType_3_GPP_ACCESS:
		bearer = message.Bearer3GPP
	case models.AccessType_NON_3_GPP_ACCESS:
		bearer = message.BearerNon3GPP
	}

	sstInt, err := strconv.Atoi(config.Ue.PduSession.Snssai.Sst)
	if err != nil {
		logger.CfgLog.Errorf("Error converting sst to int: %v", err)
	}

	return &Ue{
		ranControlPlaneIp: config.Ue.RanControlPlaneIp,
		ranDataPlaneIp:    config.Ue.RanDataPlaneIp,
		localDataPlaneIp:  config.Ue.LocalDataPlaneIp,

		ranControlPlanePort: config.Ue.RanControlPlanePort,
		ranDataPlanePort:    config.Ue.RanDataPlanePort,

		mcc:  config.Ue.PlmnId.Mcc,
		mnc:  config.Ue.PlmnId.Mnc,
		msin: config.Ue.Msin,

		authentication: authentication{
			supi: supi,

			secCtx: &message.SecCtx{
				Side:          message.UESide,
				Bearer:        bearer,
				UplinkCount:   &message.Count{},
				DownlinkCount: &message.Count{},
				CipheringAlg:  cipheringAlgorithm,
				IntegrityAlg:  integrityAlgorithm,
			},
		},

		accessType: models.AccessType(config.Ue.AccessType),
		authenticationSubscription: authenticationSubscription{
			authenticationMethod:          models.Udr_DR_AuthMethod_5_G_AKA,
			encPermanentKey:               config.Ue.AuthenticationSubscription.EncPermanentKey,
			encOpcKey:                     config.Ue.AuthenticationSubscription.EncOpcKey,
			authenticationManagementField: config.Ue.AuthenticationSubscription.AuthenticationManagementField,
			sequenceNumber:                config.Ue.AuthenticationSubscription.SequenceNumber,
		},

		pduSession: pduSession{
			dnn: config.Ue.PduSession.Dnn,
			sNssai: &models.Snssai{
				Sst: int32(sstInt),
				Sd:  config.Ue.PduSession.Snssai.Sd,
			},
		},

		nrdc: nrdc{
			dcLocalDataPlaneIp: config.Ue.Nrdc.DcLocalDataPlaneIp,
			specifiedFlow:      make([]string, 0),
			rwLock:             sync.RWMutex{},
		},

		ueTunnelDeviceName: config.Ue.UeTunnelDevice,
		ignoreSetupTunnel:  config.Ue.IgnoreSetupTunnel,

		ptiGenerator: util.NewIdGenerator(constant.PTI_UE_MIN, constant.PTI_UE_MAX),

		UeLogger: logger,
	}
}

func (u *Ue) Start(ctx context.Context, wg *sync.WaitGroup) error {
	u.UeLog.Infof("Starting UE: imsi-%s", u.supi)

	if err := u.connectToRanControlPlane(); err != nil {
		u.UeLog.Errorf("Error connecting to RAN: %v", err)
		return err
	}

	if err := u.processUeRegistration(); err != nil {
		u.UeLog.Errorf("Error processing UE registration: %v", err)
		if err := u.ranControlPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing RAN connection: %v", err)
		}
		return err
	}

	if err := u.processPduSessionEstablishment(); err != nil {
		u.UeLog.Errorf("Error processing PDU session establishment: %v", err)
		if err := u.ranControlPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing RAN connection: %v", err)
		}
		return err
	}

	if err := u.connectToRanDataPlane(); err != nil {
		u.UeLog.Errorf("Error connecting to RAN data plane: %v", err)
		if err := u.ranControlPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing RAN connection: %v", err)
		}
		return err
	}

	if err := u.setupTunnelDevice(); err != nil {
		u.UeLog.Errorf("Error setting up tunnel device: %v", err)
		if err := u.ranDataPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing RAN connection: %v", err)
		}
		if err := u.ranControlPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing RAN connection: %v", err)
		}
		return err
	}

	// wait for RAN message
	go u.waitForRanMessage(ctx, wg)

	// handle data plane
	go u.handleDataPlane(ctx, wg)

	u.UeLog.Infoln("UE started")
	return nil
}

func (u *Ue) Stop() {
	u.UeLog.Infof("Stopping UE: imsi-%s", u.supi)

	if err := u.processUeDeregistration(); err != nil {
		u.UeLog.Errorf("Error processing UE deregistration: %v", err)
	}

	if err := u.cleanUpTunnelDevice(); err != nil {
		u.UeLog.Errorf("Error cleaning up tunnel device: %v", err)
	}

	if err := u.getRanDataPlaneConn().Close(); err != nil {
		u.UeLog.Errorf("Error closing RAN connection: %v", err)
	}

	if u.isNrdcEnabled() {
		if err := u.dcRanDataPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing DC RAN connection: %v", err)
		}
	}

	if err := u.getRanControlPlaneConn().Close(); err != nil {
		u.UeLog.Errorf("Error closing RAN connection: %v", err)
	}

	u.UeLog.Infoln("UE stopped")
}

func (u *Ue) connectToRanControlPlane() error {
	u.RanLog.Infoln("Connecting to RAN control plane")

	u.RanLog.Tracef("RAN control plane address: %s:%d", u.ranControlPlaneIp, u.ranControlPlanePort)

	conn, err := util.TcpDialWithOptionalLocalAddress(u.ranControlPlaneIp, u.ranControlPlanePort, "")
	if err != nil {
		return err
	}

	u.RanLog.Debugln("Dial TCP to RAN control plane success")

	u.ranControlPlaneConn = conn

	u.RanLog.Infof("Connected to RAN control plane: %s:%d", u.ranControlPlaneIp, u.ranControlPlanePort)
	return nil
}

func (u *Ue) connectToRanDataPlane() error {
	u.RanLog.Infoln("Connecting to RAN data plane")

	u.RanLog.Tracef("RAN data plane address: %s:%d", u.ranDataPlaneIp, u.ranDataPlanePort)

	conn, err := util.UdpDialWithOptionalLocalAddress(u.ranDataPlaneIp, u.ranDataPlanePort, u.localDataPlaneIp)
	if err != nil {
		return err
	}
	u.ranDataPlaneConn = conn
	u.RanLog.Debugln("Dial UDP to RAN data plane success")

	_, err = u.ranDataPlaneConn.Write([]byte(constant.UE_DATA_PLANE_INITIAL_PACKET + " " + constant.UE_IMSI_PREFIX + u.supi))
	if err != nil {
		return fmt.Errorf("error send initial packet: %+v", err)
	}
	u.RanLog.Debugln("Sent initial packet to RAN data plane UDP server")

	u.RanLog.Infof("Connected to RAN data plane: %s:%d", u.ranDataPlaneIp, u.ranDataPlanePort)
	return nil
}

func (u *Ue) processUeRegistration() error {
	u.RanLog.Infoln("Processing UE Registration")

	mobileIdentity5GS, err := buildUeMobileIdentity5GS(len(u.mcc), len(u.mnc), u.supi)
	if err != nil {
		return fmt.Errorf("error build mobile identity 5gs: %+v", err)
	}
	u.NasLog.Tracef("Mobile identity 5GS: %+v", mobileIdentity5GS)

	ueSecurityCapability := buildUeSecurityCapability(u.secCtx.CipheringAlg, u.secCtx.IntegrityAlg)
	u.NasLog.Tracef("UE security capability: %+v", ueSecurityCapability)

	// send ue registration request
	registrationRequest, err := getUeRegistrationRequest(ie.RegType_InitialReg, mobileIdentity5GS, nil, ueSecurityCapability, nil, nil, nil)
	if err != nil {
		return fmt.Errorf("error get ue registration request: %+v", err)
	}
	u.NasLog.Tracef("Get UE %s registration request: %+v", u.supi, registrationRequest)

	n, err := u.ranControlPlaneConn.Write(registrationRequest)
	if err != nil {
		return fmt.Errorf("error send ue registration request: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of UE %s registration request", n, u.supi)
	u.NasLog.Debugln("Send UE registration request")

	// receive nas authentication request
	authenticationRequest, err := readAndDecodeNas[*message.AuthReq](u, "NAS Authentication Request")
	if err != nil {
		return err
	}

	u.setNgKsi(authenticationRequest.Ngksi)

	// calculate for RES* and send nas authentication response
	rand, autn := authenticationRequest.AuthParamRAND5GAuthChlg.Rand, authenticationRequest.AuthParamAUTN5GAuthChlg.Autn

	mcc := u.mcc
	if len(mcc) == 2 {
		mcc = "0" + mcc
	}
	mnc := u.mnc
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}
	snName := fmt.Sprintf("5G:mnc%s.mcc%s.3gppnetwork.org", mnc, mcc)

	kAmf, kenc, kint, resStar, newSqn, err := deriveResStarAndSetKey(fmt.Sprintf("supi-%s", u.supi), u.secCtx.CipheringAlg, u.secCtx.IntegrityAlg, u.authenticationSubscription.sequenceNumber, u.authenticationSubscription.authenticationManagementField, u.authenticationSubscription.encPermanentKey, u.authenticationSubscription.encOpcKey, rand, autn, snName)
	if err != nil {
		return fmt.Errorf("error derive res star and set key: %+v", err)
	} else {
		u.kAmf = kAmf
		copy(u.secCtx.KnasEnc[:], kenc[16:32])
		copy(u.secCtx.KnasInt[:], kint[16:32])
		u.authenticationSubscription.sequenceNumber = newSqn

		u.NasLog.Tracef("RES*: %+v", resStar)
		u.NasLog.Tracef("kAMF: %+v", kAmf)
		u.NasLog.Tracef("kNAS_ENC: %+v", kenc)
		u.NasLog.Tracef("kNAS_INT: %+v", kint)
		u.NasLog.Tracef("New SQN: %s", newSqn)
	}

	authenticationResponse, err := getAuthenticationResponse(resStar)
	if err != nil {
		return fmt.Errorf("error get authentication response: %+v", err)
	}
	u.NasLog.Tracef("Authentication response: %+v", authenticationResponse)

	n, err = u.ranControlPlaneConn.Write(authenticationResponse)
	if err != nil {
		return fmt.Errorf("error send authentication response: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of Authentication Response to RAN", n)
	u.NasLog.Debugln("Send Authentication Response to RAN")

	// receive nas security mode command message
	securityModeCommand, err := readAndDecodeNas[*message.SecModeCmd](u, "NAS Security Mode Command")
	if err != nil {
		return err
	}

	u.secCtx.CipheringAlg = securityModeCommand.SelectedNASSecAlgos.CipheringAlgo
	u.secCtx.IntegrityAlg = securityModeCommand.SelectedNASSecAlgos.MsgIntAlgo

	kenc, kint, errAlg := deriveAlgorithmKey(u.kAmf, u.secCtx.CipheringAlg, u.secCtx.IntegrityAlg)
	if errAlg != nil {
		return fmt.Errorf("error deriving algorithm key: %v", errAlg)
	}
	copy(u.secCtx.KnasEnc[:], kenc[16:32])
	copy(u.secCtx.KnasInt[:], kint[16:32])

	// send nas security mode complete message
	registrationRequestWith5Gmm, err := getUeRegistrationRequest(ie.RegType_InitialReg, mobileIdentity5GS, nil, ueSecurityCapability, u.get5GmmCapability(), nil, nil)
	if err != nil {
		return fmt.Errorf("error get ue registration request with 5GMM: %+v", err)
	}
	u.NasLog.Tracef("Registration request with 5GMM: %+v", registrationRequestWith5Gmm)

	nasSecurityModeCompleteMessage := getNasSecurityModeCompleteMessage(registrationRequestWith5Gmm)
	u.NasLog.Tracef("NAS security mode complete message: %+v", nasSecurityModeCompleteMessage)

	encodedNasSecurityModeCompleteMessage, err := nasEncode(nasSecurityModeCompleteMessage, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCipheredWithNew5gNasSecCtx)
	if err != nil {
		return fmt.Errorf("error encode nas security mode complete message: %+v", err)
	}
	u.NasLog.Tracef("Encoded NAS security mode complete message: %+v", encodedNasSecurityModeCompleteMessage)

	n, err = u.ranControlPlaneConn.Write(encodedNasSecurityModeCompleteMessage)
	if err != nil {
		return fmt.Errorf("error send nas security mode complete message: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of NAS Security Mode Complete Message to RAN", n)
	u.NasLog.Debugln("Send NAS Security Mode Complete Message to RAN")

	// receive nas registration accept
	registrationAccept, err := readAndDecodeNas[*message.RegAccept](u, "NAS Registration Accept")
	if err != nil {
		return err
	}
	u.updateRegistration(registrationAccept.GUTI5G, registrationAccept.TAIList)

	// send nas registration complete message to RAN
	nasRegistrationCompleteMessage := getNasRegistrationCompleteMessage()
	u.NasLog.Tracef("NAS registration complete message: %+v", nasRegistrationCompleteMessage)

	encodedNasRegistrationCompleteMessage, err := nasEncode(nasRegistrationCompleteMessage, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCiphered)
	if err != nil {
		return fmt.Errorf("error encode nas registration complete message: %+v", err)
	}
	u.NasLog.Tracef("Encoded NAS registration complete message: %+v", encodedNasRegistrationCompleteMessage)

	n, err = u.ranControlPlaneConn.Write(encodedNasRegistrationCompleteMessage)
	if err != nil {
		return fmt.Errorf("error send nas registration complete message: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of NAS Registration Complete Message to RAN", n)
	u.NasLog.Debugln("Send NAS Registration Complete Message to RAN")

	// receive nas configuration update command
	configurationUpdateCommand, err := readAndDecodeNas[*message.CfgUpdateCmd](u, "NAS Configuration Update Command")
	if err != nil {
		return err
	}
	u.updateRegistration(configurationUpdateCommand.GUTI5G, configurationUpdateCommand.TAIList)

	u.RanLog.Infoln("UE Registration finished")
	return nil
}

func (u *Ue) processPduSessionEstablishment() error {
	u.PduLog.Infoln("Processing PDU session establishment")

	pti, err := u.ptiGenerator.Allocate()
	if err != nil {
		return fmt.Errorf("error allocate pti: %+v", err)
	}
	defer func() {
		if err := u.ptiGenerator.Release(pti); err != nil {
			u.PduLog.Warnf("Error release pti: %v", err)
		}
	}()
	u.PduLog.Debugf("Allocated PTI %d for PDU session establishment", pti)

	// send pdu session establishment request
	pduSessionEstablishmentRequest, err := getPduSessionEstablishmentRequest(constant.PDU_SESSION_ID, pti)
	if err != nil {
		return fmt.Errorf("error get pdu session establishment request: %+v", err)
	}
	u.NasLog.Tracef("PDU session establishment request: %+v", pduSessionEstablishmentRequest)

	ulNasTransportPduSessionEstablishmentRequest := getUlNasTransportMessage(pduSessionEstablishmentRequest, constant.PDU_SESSION_ID, ie.ReqType_InitialReq, u.pduSession.dnn, u.pduSession.sNssai)
	u.NasLog.Tracef("UL NAS transport pdu session establishment request: %+v", ulNasTransportPduSessionEstablishmentRequest)

	encodedUlNasTransportPduSessionEstablishmentRequest, err := nasEncode(ulNasTransportPduSessionEstablishmentRequest, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCiphered)
	if err != nil {
		return fmt.Errorf("error encode ul nas transport pdu session establishment request: %+v", err)
	}
	u.NasLog.Tracef("Encoded UL NAS transport pdu session establishment request: %+v", encodedUlNasTransportPduSessionEstablishmentRequest)

	n, err := u.ranControlPlaneConn.Write(encodedUlNasTransportPduSessionEstablishmentRequest)
	if err != nil {
		return fmt.Errorf("error send ul nas transport pdu session establishment request: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of UL NAS transport pdu session establishment request to RAN", n)
	u.NasLog.Debugln("Send UL NAS transport pdu session establishment request to RAN")

	// receive pdu session establishment accept
	dlNasTransport, err := readAndDecodeNas[*message.DLNASTransport](u, "NAS PDU Session Establishment Accept")
	if err != nil {
		return err
	}

	// store ue information
	if err := u.extractUeInformationFromNasPduSessionEstablishmentAccept(dlNasTransport, pti); err != nil {
		return fmt.Errorf("error extract ue information from nas pdu session establishment accept: %+v", err)
	}

	u.PduLog.Infof("UE %s PDU session establishment complete", u.supi)
	return nil
}

func (u *Ue) processUeDeregistration() error {
	u.RanLog.Infoln("Processing UE deregistration")

	mobileIdentity5GS, err := buildUeMobileIdentity5GS(len(u.mcc), len(u.mnc), u.supi)
	if err != nil {
		return fmt.Errorf("error build mobile identity 5gs: %+v", err)
	}
	u.NasLog.Tracef("Mobile identity 5GS: %+v", mobileIdentity5GS)

	// send ue deregistration request
	deregistrationRequest := getUeDeRegistrationRequest(ie.AccessType_3gpp, 0x00, ie.NASKeyNA, mobileIdentity5GS)
	u.NasLog.Tracef("Get UE deregistration request: %+v", deregistrationRequest)

	encodedDeregistrationRequest, err := nasEncode(deregistrationRequest, u.secCtx, message.SecHdrTypeIntegrityProtectedAndCiphered)
	if err != nil {
		return fmt.Errorf("error encode ue deregistration request: %+v", err)
	}
	u.NasLog.Tracef("Encoded UE deregistration request: %+v", encodedDeregistrationRequest)

	n, err := u.getRanControlPlaneConn().Write(encodedDeregistrationRequest)
	if err != nil {
		return fmt.Errorf("error send ue deregistration request: %+v", err)
	}
	u.NasLog.Tracef("Sent %d bytes of UE deregistration request to RAN", n)
	u.NasLog.Debugln("Send UE deregistration request to RAN")

	// receive ue deregistration accept
	if _, err := readAndDecodeNas[*message.DeregAcceptUEOrig](u, "NAS UE Deregistration Accept"); err != nil {
		return err
	}

	u.RanLog.Infoln("UE deregistration complete")
	return nil
}

func (u *Ue) extractUeInformationFromNasPduSessionEstablishmentAccept(dlNasTransport *message.DLNASTransport, pti uint8) error {
	gsmMessage, err := getNasPduFromNasPduSessionEstablishmentAccept(dlNasTransport)
	if err != nil {
		return fmt.Errorf("error get nas pdu from nas pdu session establishment accept: %+v", err)
	}
	u.NasLog.Tracef("NAS message: %+v", gsmMessage)

	switch pduSessionEstablishmentAccept := gsmMessage.(type) {
	case *message.PDUSessEstAccept:
		if err := checkGsmPti(pduSessionEstablishmentAccept, pti); err != nil {
			return fmt.Errorf("error check pdu session establishment accept: %+v", err)
		}

		if pduSessionEstablishmentAccept.PDUAddr != nil {
			pduAddress := pduSessionEstablishmentAccept.PDUAddr.IPv4
			u.pduSessionEstablishmentAccept.ueIp = fmt.Sprintf("%d.%d.%d.%d", pduAddress[0], pduAddress[1], pduAddress[2], pduAddress[3])
		}
		u.PduLog.Infof("PDU session UE IP: %s", u.pduSessionEstablishmentAccept.ueIp)

		if pcscfIp := getPcscfIp(pduSessionEstablishmentAccept.ExtendedProtCfgOpts); pcscfIp != "" {
			u.pduSessionEstablishmentAccept.pcscfIp = pcscfIp
			u.PduLog.Infof("PDU session P-CSCF IP: %s", pcscfIp)
		}

		if pduSessionEstablishmentAccept.AuthoQosRules != nil {
			qosRuleBytes, err := pduSessionEstablishmentAccept.AuthoQosRules.MarshalBinary()
			if err != nil {
				return fmt.Errorf("error marshal authorized qos rules: %+v", err)
			}
			u.pduSessionEstablishmentAccept.qosRule = qosRuleBytes
		}
		u.nrdc.specifiedFlow = append(u.nrdc.specifiedFlow, util.GetQosRule(u.pduSessionEstablishmentAccept.qosRule, u.UeLogger)...)
		u.PduLog.Infof("PDU session QoS rule: %+v", u.nrdc.specifiedFlow)

		if pduSessionEstablishmentAccept.DNN != nil {
			u.pduSessionEstablishmentAccept.dnn = pduSessionEstablishmentAccept.DNN.Value
		}
		u.PduLog.Infof("PDU session DNN: %s", u.pduSessionEstablishmentAccept.dnn)

		if pduSessionEstablishmentAccept.SNSSAI != nil {
			u.pduSessionEstablishmentAccept.sst = pduSessionEstablishmentAccept.SNSSAI.SST
			if sd, err := hex.DecodeString(pduSessionEstablishmentAccept.SNSSAI.SD); err == nil {
				copy(u.pduSessionEstablishmentAccept.sd[:], sd)
			}
		}
		u.PduLog.Infof("PDU session SNSSAI, sst: %d, sd: %s", u.pduSessionEstablishmentAccept.sst, fmt.Sprintf("%x%x%x", u.pduSessionEstablishmentAccept.sd[0], u.pduSessionEstablishmentAccept.sd[1], u.pduSessionEstablishmentAccept.sd[2]))
	case *message.PDUSessRelCmd:
		return fmt.Errorf("not implemented: PDUSessionReleaseCommand")
	case *message.PDUSessEstRej:
		if err := checkGsmPti(pduSessionEstablishmentAccept, pti); err != nil {
			return fmt.Errorf("error check pdu session establishment reject: %+v", err)
		}
		return fmt.Errorf("not implemented: PDUSessionEstablishmentReject")
	default:
		return fmt.Errorf("not implemented: %T", gsmMessage)
	}

	return nil
}

func (u *Ue) waitForRanMessage(ctx context.Context, wg *sync.WaitGroup) {
	u.RanLog.Infoln("Waiting for RAN message")
	wg.Add(1)
	defer wg.Done()

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			if err := u.getRanControlPlaneConn().SetReadDeadline(time.Now()); err != nil {
				u.RanLog.Errorf("Error set read deadline: %+v", err)
			}
		case <-stopWatch:
		}
	}()

	buffer := make([]byte, 1024)
	for {
		conn := u.getRanControlPlaneConn()
		n, err := conn.Read(buffer)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			if conn != u.getRanControlPlaneConn() {
				continue
			}
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
				break
			}
			u.RanLog.Warnf("Error read from ran control plane: %+v", err)
			continue
		}

		ranMessage := string(buffer[:n])
		switch {
		case strings.HasPrefix(ranMessage, constant.UE_TUNNEL_UPDATE):
			go u.updateDataPlane(strings.TrimSpace(strings.TrimPrefix(ranMessage, constant.UE_TUNNEL_UPDATE)))
		case strings.HasPrefix(ranMessage, constant.UE_HANDOVER_COMMAND):
			if err := u.handleHandoverCommand(strings.TrimSpace(strings.TrimPrefix(ranMessage, constant.UE_HANDOVER_COMMAND))); err != nil {
				u.RanLog.Errorf("Error handle handover command: %+v", err)
			}
		case isNasMessage(buffer[:n]):
			u.handleDownlinkNas(append([]byte(nil), buffer[:n]...))
		default:
			u.RanLog.Warnf("Received unknown message from RAN: %+v", buffer[:n])
		}
	}

	if err := u.getRanControlPlaneConn().SetReadDeadline(time.Time{}); err != nil {
		u.RanLog.Errorf("Error set read deadline: %+v", err)
	}
	u.RanLog.Infoln("Stop waiting for RAN message")
}

func (u *Ue) setupTunnelDevice() error {
	u.TunLog.Infoln("Setting up UE tunnel device")

	if u.ignoreSetupTunnel {
		u.TunLog.Warnln("Ignore tunnel device, skip setup")
		return nil
	}

	waterInterface, err := bringUpUeTunnelDevice(u.ueTunnelDeviceName, u.ueIp)
	if err != nil {
		return fmt.Errorf("error bring up ue tunnel device: %+v", err)
	}
	u.TunLog.Debugln("Bring up ue tunnel device success")

	u.ueTunnelDevice = waterInterface

	// go routine for read data from TUN
	u.readFromTun = make(chan []byte)
	go func() {
		buffer := make([]byte, 4096)
		for {
			n, err := u.ueTunnelDevice.Read(buffer)
			if err != nil {
				u.TunLog.Errorf("Error read from ue tunnel device: %+v", err)
				return
			}
			version := buffer[0] >> 4
			if version == 6 {
				continue
			}

			tmp := make([]byte, n)
			copy(tmp, buffer[:n])
			u.readFromTun <- tmp
		}
	}()
	u.TunLog.Debugln("Read from TUN started")

	// go routing for read data from RAN
	u.readFromRan = make(chan []byte, 2)
	go u.readFromRanDataPlane(u.getRanDataPlaneConn())
	u.TunLog.Debugln("Read from RAN started")

	u.TunLog.Infof("UE tunnel device setup as %s", u.ueTunnelDeviceName)
	return nil
}

func (u *Ue) readFromRanDataPlane(conn net.Conn) {
	buffer := make([]byte, 4096)
	for {
		n, err := conn.Read(buffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
				u.TunLog.Debugln("RAN data plane connection closed")
				return
			}
			u.RanLog.Errorf("Error read from ran data plane: %+v", err)
			return
		}

		tmp := make([]byte, n)
		copy(tmp, buffer[:n])
		u.readFromRan <- tmp
	}
}

func (u *Ue) cleanUpTunnelDevice() error {
	u.TunLog.Infoln("Cleaning up UE tunnel device")

	if u.ignoreSetupTunnel {
		u.TunLog.Warnln("Ignore tunnel device, skip cleanup")
		return nil
	}

	close(u.readFromTun)
	close(u.readFromRan)

	if err := bringDownUeTunnelDevice(u.ueTunnelDeviceName); err != nil {
		return fmt.Errorf("error bring down ue tunnel device: %+v", err)
	}
	u.TunLog.Debugln("Bring down ue tunnel device success")

	u.TunLog.Infoln("UE tunnel device cleaned up")
	return nil
}

func (u *Ue) handleDataPlane(ctx context.Context, wg *sync.WaitGroup) {
	wg.Add(1)

	// forward data from TUN to RAN and RAN to TUN
	for {
		select {
		case <-ctx.Done():
			goto HANDLE_DATA_PLANE_FINISH
		case buffer := <-u.readFromTun:
			if !u.isNrdcEnabled() {
				conn := u.getRanDataPlaneConn()
				n, err := conn.Write(buffer)
				if err != nil {
					if errors.Is(err, net.ErrClosed) && conn == u.getRanDataPlaneConn() {
						goto HANDLE_DATA_PLANE_FINISH
					}
					u.RanLog.Warnf("Error sent to ran data plane: %+v", err)
				}
				u.RanLog.Tracef("Sent %d bytes of data to RAN: %+v", n, buffer[:n])
			} else {
				if util.IsIpInSpecifiedFlow(buffer, u.nrdc.specifiedFlow) {
					n, err := u.dcRanDataPlaneConn.Write(buffer)
					if err != nil {
						if errors.Is(err, net.ErrClosed) {
							goto HANDLE_DATA_PLANE_FINISH
						}
						u.RanLog.Warnf("Error sent to dc ran data plane: %+v", err)
					}
					u.RanLog.Tracef("Sent %d bytes of data to DC RAN: %+v", n, buffer[:n])
				} else {
					n, err := u.getRanDataPlaneConn().Write(buffer)
					if err != nil {
						if errors.Is(err, net.ErrClosed) {
							goto HANDLE_DATA_PLANE_FINISH
						}
						u.RanLog.Warnf("Error sent to ran data plane: %+v", err)
					}
					u.RanLog.Tracef("Sent %d bytes of data to RAN: %+v", n, buffer[:n])
				}
			}
		case buffer := <-u.readFromRan:
			n, err := u.ueTunnelDevice.Write(buffer)
			if err != nil {
				u.TunLog.Warnf("Error write to ue tunnel device: %+v", err)
			}
			u.TunLog.Tracef("Wrote %d bytes of data to TUN: %+v", n, buffer[:n])
		}
	}

HANDLE_DATA_PLANE_FINISH:
	wg.Done()
}

// updateDataPlane handles the tunnel update message from the master gNB. A payload with the secondary gNB's RAN data
// plane address turns NR-DC on, an empty payload turns it off.
func (u *Ue) updateDataPlane(payload string) {
	u.TunLog.Infoln("Updating data plane")

	u.rwLock.Lock()
	defer u.rwLock.Unlock()

	if payload == "" {
		if !u.nrdc.enable {
			u.TunLog.Warnln("NRDC is already off, ignore tunnel update")
			return
		}
		if err := u.dcRanDataPlaneConn.Close(); err != nil {
			u.UeLog.Errorf("Error closing DC RAN connection: %v", err)
		}

		u.nrdc.enable = false
		u.TunLog.Infoln("Data plane is updated to non-NRDC mode")
		return
	}

	if u.nrdc.enable {
		u.TunLog.Warnln("NRDC is already on, ignore tunnel update")
		return
	}

	var tunnelUpdate model.TunnelUpdate
	if err := json.Unmarshal([]byte(payload), &tunnelUpdate); err != nil {
		u.TunLog.Errorf("Error unmarshal tunnel update: %+v", err)
		return
	}
	if tunnelUpdate.DcRanDataPlaneIp == "" || tunnelUpdate.DcRanDataPlanePort == 0 {
		u.TunLog.Errorf("Incomplete tunnel update: %+v", tunnelUpdate)
		return
	}
	u.nrdc.dcRanDataPlane = dcRanDataPlane{ip: tunnelUpdate.DcRanDataPlaneIp, port: tunnelUpdate.DcRanDataPlanePort}
	u.TunLog.Debugf("DC RAN data plane: %s:%d", u.nrdc.dcRanDataPlane.ip, u.nrdc.dcRanDataPlane.port)

	conn, err := util.UdpDialWithOptionalLocalAddress(u.nrdc.dcRanDataPlane.ip, u.nrdc.dcRanDataPlane.port, u.nrdc.dcLocalDataPlaneIp)
	if err != nil {
		u.TunLog.Errorf("Error connect to dc ran data plane: %+v", err)
		return
	}
	u.dcRanDataPlaneConn = conn

	_, err = u.dcRanDataPlaneConn.Write([]byte(constant.UE_DATA_PLANE_INITIAL_PACKET + " " + constant.UE_IMSI_PREFIX + u.supi))
	if err != nil {
		u.TunLog.Errorf("Error send initial packet: %+v", err)
		return
	}
	u.RanLog.Debugln("Sent initial packet to DC RAN data plane UDP server")

	if !u.ignoreSetupTunnel {
		go u.readFromRanDataPlane(conn)
		u.TunLog.Debugln("Read from DC RAN data plane started")
	}

	u.nrdc.enable = true
	u.TunLog.Infof("Data plane is updated to NRDC mode with DC RAN data plane %s:%d", u.nrdc.dcRanDataPlane.ip, u.nrdc.dcRanDataPlane.port)
}

func (u *Ue) GetRanDataPlaneConn() net.Conn {
	return u.getRanDataPlaneConn()
}

func (u *Ue) getRanControlPlaneConn() net.Conn {
	u.ranConnMtx.RLock()
	defer u.ranConnMtx.RUnlock()
	return u.ranControlPlaneConn
}

func (u *Ue) getRanDataPlaneConn() net.Conn {
	u.ranConnMtx.RLock()
	defer u.ranConnMtx.RUnlock()
	return u.ranDataPlaneConn
}

func (u *Ue) GetUeIp() string {
	return u.pduSessionEstablishmentAccept.ueIp
}

func (u *Ue) get5GmmCapability() *ie.Capability5GMM {
	return &ie.Capability5GMM{
		Length:   1,
		S1Mode:   true,
		HOAttach: true,
		LPP:      true,
	}
}

func (u *Ue) isNrdcEnabled() bool {
	u.rwLock.RLock()
	defer u.rwLock.RUnlock()

	return u.nrdc.enable
}

func (u *Ue) handleHandoverCommand(payload string) error {
	u.RanLog.Infoln("Received handover command")

	if u.isNrdcEnabled() {
		return fmt.Errorf("handover is only supported for single connection, ignore handover command while NRDC is enabled")
	}

	var command model.HandoverCommand
	if err := json.Unmarshal([]byte(payload), &command); err != nil {
		return fmt.Errorf("error unmarshal handover command: %+v", err)
	}
	if command.RanControlPlaneIp == "" || command.RanDataPlaneIp == "" || command.RanControlPlanePort == 0 || command.RanDataPlanePort == 0 {
		return fmt.Errorf("incomplete handover command: %+v", command)
	}
	u.RanLog.Debugf("Handover target control plane %s:%d, data plane %s:%d",
		command.RanControlPlaneIp, command.RanControlPlanePort, command.RanDataPlaneIp, command.RanDataPlanePort)

	controlPlaneConn, err := util.TcpDialWithOptionalLocalAddress(command.RanControlPlaneIp, command.RanControlPlanePort, "")
	if err != nil {
		return fmt.Errorf("error connect to target ran control plane: %+v", err)
	}
	if _, err := controlPlaneConn.Write([]byte(constant.UE_HANDOVER_COMPLETE + " " + constant.UE_IMSI_PREFIX + u.supi)); err != nil {
		_ = controlPlaneConn.Close()
		return fmt.Errorf("error send handover complete: %+v", err)
	}
	u.RanLog.Debugln("Sent handover complete to target RAN control plane")

	dataPlaneConn, err := util.UdpDialWithOptionalLocalAddress(command.RanDataPlaneIp, command.RanDataPlanePort, "")
	if err != nil {
		_ = controlPlaneConn.Close()
		return fmt.Errorf("error connect to target ran data plane: %+v", err)
	}
	if _, err := dataPlaneConn.Write([]byte(constant.UE_DATA_PLANE_INITIAL_PACKET + " " + constant.UE_IMSI_PREFIX + u.supi)); err != nil {
		_ = dataPlaneConn.Close()
		_ = controlPlaneConn.Close()
		return fmt.Errorf("error send initial packet to target ran data plane: %+v", err)
	}
	u.RanLog.Debugln("Sent initial packet to target RAN data plane")

	u.ranConnMtx.Lock()
	oldControlPlaneConn, oldDataPlaneConn := u.ranControlPlaneConn, u.ranDataPlaneConn
	u.ranControlPlaneConn, u.ranDataPlaneConn = controlPlaneConn, dataPlaneConn
	u.ranControlPlaneIp, u.ranControlPlanePort = command.RanControlPlaneIp, command.RanControlPlanePort
	u.ranDataPlaneIp, u.ranDataPlanePort = command.RanDataPlaneIp, command.RanDataPlanePort
	u.ranConnMtx.Unlock()

	if !u.ignoreSetupTunnel {
		go u.readFromRanDataPlane(dataPlaneConn)
	}

	if err := oldDataPlaneConn.Close(); err != nil {
		u.RanLog.Warnf("Error closing source RAN data plane connection: %+v", err)
	}
	if err := oldControlPlaneConn.Close(); err != nil {
		u.RanLog.Warnf("Error closing source RAN control plane connection: %+v", err)
	}

	u.RanLog.Infof("Handover to RAN %s:%d completed", command.RanControlPlaneIp, command.RanControlPlanePort)

	// TS 23.502 4.9.1.3.3: the UE does a mobility registration update when the target TAI is not in its registration area
	if command.Tai != nil && !u.inRegistrationArea(*command.Tai) {
		u.NasLog.Infof("TAI %s%s-%s is not in the registration area", command.Tai.Mcc, command.Tai.Mnc, command.Tai.Tac)
		go func() {
			if err := u.processMobilityRegistrationUpdate(); err != nil {
				u.NasLog.Errorf("Error mobility registration update: %+v", err)
			}
		}()
	}
	return nil
}
