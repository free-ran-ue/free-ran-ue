package gnb

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	consoleModel "github.com/free-ran-ue/free-ran-ue/v2/console/model"
	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
	"github.com/gin-gonic/gin"
)

var errInvalidN2HandoverTarget = errors.New("invalid N2 handover target")

// parseN2HandoverTarget decodes the target gNB ID and TAC of an N2 handover request.
// The gNB ID is 22 to 32 bits long, written as 3 or 4 bytes of hex like the gnbId of the gNB config; the TAC is 3 bytes of hex.
func parseN2HandoverTarget(targetGnbId, targetTac string) ([]byte, []byte, error) {
	gnbId, err := hex.DecodeString(targetGnbId)
	if err != nil || (len(gnbId) != 3 && len(gnbId) != 4) {
		return nil, nil, fmt.Errorf("%w: targetGnbId %q must be 3 or 4 bytes of hex", errInvalidN2HandoverTarget, targetGnbId)
	}
	tac, err := hex.DecodeString(targetTac)
	if err != nil || len(tac) != 3 {
		return nil, nil, fmt.Errorf("%w: targetTac %q must be 3 bytes of hex", errInvalidN2HandoverTarget, targetTac)
	}
	return gnbId, tac, nil
}

// handleConsoleGnbUeN2Handover hands a UE over to the target gNB (gNB ID + TAC) in the request over N2.
// Whether the target gNB is served by this gNB's AMF or another AMF is decided by the core network.
func (g *Gnb) handleConsoleGnbUeN2Handover(c *gin.Context) {
	var request consoleModel.GnbUeN2HandoverRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		g.ApiLog.Warnf("Error bind gnb ue n2 handover request: %v", err)
		c.JSON(http.StatusBadRequest, consoleModel.ConsoleGnbUeHandoverResponse{
			Message: fmt.Sprintf("Error bind gnb ue n2 handover request: %v", err),
		})
		return
	}

	targetGnbId, targetTac, err := parseN2HandoverTarget(request.TargetGnbId, request.TargetTac)
	if err != nil {
		c.JSON(http.StatusBadRequest, consoleModel.ConsoleGnbUeHandoverResponse{
			Message: err.Error(),
		})
		return
	}
	if hex.EncodeToString(targetGnbId) == hex.EncodeToString(g.gnbId) {
		c.JSON(http.StatusBadRequest, consoleModel.ConsoleGnbUeHandoverResponse{
			Message: fmt.Sprintf("%v: target gNB %s is this gNB", errInvalidN2HandoverTarget, request.TargetGnbId),
		})
		return
	}

	ranUe := g.findRanUeByImsi(request.Imsi)
	if ranUe == nil {
		g.ApiLog.Warnf("UE %s not found", request.Imsi)
		c.JSON(http.StatusNotFound, consoleModel.ConsoleGnbUeHandoverResponse{
			Message: fmt.Sprintf("UE %s not found", request.Imsi),
		})
		return
	}

	if g.staticNrdc || ranUe.IsNrdcActivated() {
		c.JSON(http.StatusBadRequest, consoleModel.ConsoleGnbUeHandoverResponse{
			Message: fmt.Sprintf("UE %s is in NRDC, only single connection UE can be handed over", request.Imsi),
		})
		return
	}

	targetTai := ie.TAI{
		PLMNIdentity: g.tai.PLMNIdentity,
		TAC:          &ie.TAC{Value: aper.OctetString(targetTac)},
	}
	if err := g.processUeN2HandoverOut(ranUe, targetGnbId, targetTai); err != nil {
		g.ApiLog.Errorf("Error process ue %s n2 handover: %v", request.Imsi, err)
		status := http.StatusInternalServerError
		if errors.Is(err, errHandoverConflict) {
			status = http.StatusConflict
		}
		c.JSON(status, consoleModel.ConsoleGnbUeHandoverResponse{
			Message: fmt.Sprintf("UE %s n2 handover failed: %v", request.Imsi, err),
		})
		return
	}

	c.JSON(http.StatusOK, consoleModel.ConsoleGnbUeHandoverResponse{
		Message: fmt.Sprintf("UE %s n2 handover success", request.Imsi),
	})
}

// processUeN2HandoverOut hands ranUe over to the target gNB over N2 (TS 38.413 8.4.1 / 23.502 4.9.1.3).
func (g *Gnb) processUeN2HandoverOut(ranUe *RanUe, targetGnbId []byte, targetTai ie.TAI) error {
	imsi := ranUe.GetMobileIdentityIMSI()
	g.NgapLog.Infof("Processing UE %s N2 handover (source) to gNB %s", imsi, hex.EncodeToString(targetGnbId))

	if !ranUe.CompareAndSetHandoverState(HandoverStateNone, HandoverStatePreparing) {
		return fmt.Errorf("%w: UE %s is in handover state %s", errHandoverConflict, imsi, ranUe.GetHandoverState())
	}

	command, err := g.prepareN2Handover(ranUe, targetGnbId, targetTai)
	if err != nil {
		ranUe.SetHandoverState(HandoverStateNone)
		return fmt.Errorf("handover preparation failed: %v", err)
	}
	g.NgapLog.Infof("AMF accepted N2 handover of UE %s, target control plane %s:%d, data plane %s:%d",
		imsi, command.RanControlPlaneIp, command.RanControlPlanePort, command.RanDataPlaneIp, command.RanDataPlanePort)

	if err := g.handOverUe(ranUe, command); err != nil {
		return err
	}

	g.NgapLog.Infof("UE %s handed over to target gNB over N2, local context released", imsi)
	return nil
}

// prepareN2Handover sends HANDOVER REQUIRED and waits for the HANDOVER COMMAND (or the preparation failure) from the AMF.
// On timeout the preparation is cancelled with HANDOVER CANCEL.
func (g *Gnb) prepareN2Handover(ranUe *RanUe, targetGnbId []byte, targetTai ie.TAI) (model.HandoverCommand, error) {
	mobileIdentity5GS, err := ranUe.GetMobileIdentity5GS().MarshalBinary()
	if err != nil {
		return model.HandoverCommand{}, fmt.Errorf("error marshal mobile identity 5gs: %v", err)
	}
	container, err := json.Marshal(handoverContainer{
		MobileIdentity5GS: hex.EncodeToString(mobileIdentity5GS),
	})
	if err != nil {
		return model.HandoverCommand{}, fmt.Errorf("error marshal handover container: %v", err)
	}

	handoverRequired, err := getHandoverRequired(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), constant.PDU_SESSION_ID, g.plmnId, targetGnbId, targetTai, container)
	if err != nil {
		return model.HandoverCommand{}, fmt.Errorf("error get handover required: %v", err)
	}
	g.NgapLog.Tracef("Get handover required: %+v", handoverRequired)

	// drop a result left by an earlier preparation that timed out
	select {
	case <-ranUe.getHandoverCommandChan():
	default:
	}

	if _, err := g.n2Conn.Write(handoverRequired); err != nil {
		return model.HandoverCommand{}, fmt.Errorf("error send handover required to AMF: %v", err)
	}
	g.NgapLog.Infof("Sent handover required of UE %s to AMF", ranUe.GetMobileIdentityIMSI())

	select {
	case result := <-ranUe.getHandoverCommandChan():
		return result.command, result.err
	case <-time.After(constant.HANDOVER_TIMEOUT):
		g.cancelN2Handover(ranUe)
		return model.HandoverCommand{}, fmt.Errorf("timed out waiting for handover command from AMF")
	}
}

func (g *Gnb) cancelN2Handover(ranUe *RanUe) {
	handoverCancel, err := getHandoverCancel(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), ie.CauseRadioNetworkPresentTngrelocprepExpiry)
	if err != nil {
		g.NgapLog.Warnf("Error get handover cancel: %v", err)
		return
	}
	if _, err := g.n2Conn.Write(handoverCancel); err != nil {
		g.NgapLog.Warnf("Error send handover cancel to AMF: %v", err)
		return
	}
	g.NgapLog.Infof("Sent handover cancel of UE %s to AMF", ranUe.GetMobileIdentityIMSI())
}

func signalHandoverCommandResult(ranUe *RanUe, result handoverCommandResult) {
	select {
	case ranUe.getHandoverCommandChan() <- result:
	default:
	}
}

// findPreparingRanUe returns the RAN UE of an N2 handover preparation answered by the AMF.
func (g *Gnb) findPreparingRanUe(amfUeNgapId, ranUeNgapId int64) (*RanUe, error) {
	ueValue, exist := g.ranUeConns.Load(ranUeNgapId)
	if !exist {
		return nil, fmt.Errorf("ran UE with ranUeNgapId %d not found", ranUeNgapId)
	}
	ranUe := ueValue.(*RanUe)
	if ranUe.GetAmfUeId() != amfUeNgapId {
		return nil, fmt.Errorf("ran UE with ranUeNgapId %d has amfUeNgapId %d, expected %d", ranUeNgapId, ranUe.GetAmfUeId(), amfUeNgapId)
	}
	if state := ranUe.GetHandoverState(); state != HandoverStatePreparing {
		return nil, fmt.Errorf("UE %s is in handover state %s, not preparing", ranUe.GetMobileIdentityIMSI(), state)
	}
	return ranUe, nil
}

func (d *ngapDispatcher) handoverCommandProcessor(g *Gnb, msg *message.HandoverCommand) {
	if msg.AMFUENGAPID == nil || msg.RANUENGAPID == nil || msg.TargetToSourceTransparentContainer == nil {
		g.NgapLog.Errorf("Error handover command: missing mandatory IE")
		return
	}

	ranUe, err := g.findPreparingRanUe(msg.AMFUENGAPID.Value, msg.RANUENGAPID.Value)
	if err != nil {
		g.NgapLog.Errorf("Error handover command: %v", err)
		return
	}

	command, err := parseTargetToSourceContainer(msg.TargetToSourceTransparentContainer.Value)
	if err != nil {
		g.NgapLog.Errorf("Error handover command: %v", err)
		g.cancelN2Handover(ranUe)
	}
	g.NgapLog.Infof("Received handover command of UE %s from AMF", ranUe.GetMobileIdentityIMSI())
	signalHandoverCommandResult(ranUe, handoverCommandResult{command: command, err: err})
}

func (d *ngapDispatcher) handoverPreparationFailureProcessor(g *Gnb, msg *message.HandoverPreparationFailure) {
	if msg.AMFUENGAPID == nil || msg.RANUENGAPID == nil {
		g.NgapLog.Errorf("Error handover preparation failure: missing mandatory IE")
		return
	}

	ranUe, err := g.findPreparingRanUe(msg.AMFUENGAPID.Value, msg.RANUENGAPID.Value)
	if err != nil {
		g.NgapLog.Errorf("Error handover preparation failure: %v", err)
		return
	}

	var cause any
	if msg.Cause != nil {
		cause = msg.Cause.Choice
	}
	g.NgapLog.Errorf("UE %s handover preparation rejected by AMF, cause: %+v", ranUe.GetMobileIdentityIMSI(), cause)
	signalHandoverCommandResult(ranUe, handoverCommandResult{err: fmt.Errorf("handover preparation failure from AMF, cause: %+v", cause)})
}

// handoverRequestProcessor admits an incoming N2 handover at this (target) gNB, answering the AMF with
// HANDOVER REQUEST ACKNOWLEDGE, or HANDOVER FAILURE if the UE cannot be admitted.
func (d *ngapDispatcher) handoverRequestProcessor(g *Gnb, msg *message.HandoverRequest) {
	ranUe, err := g.admitIncomingN2Handover(msg)
	if err == nil {
		var container, ack []byte
		container, err = json.Marshal(model.HandoverCommand{
			RanControlPlaneIp:   g.ranControlPlaneIp,
			RanControlPlanePort: g.ranControlPlanePort,
			RanDataPlaneIp:      g.ranDataPlaneIp,
			RanDataPlanePort:    g.ranDataPlanePort,
		})
		if err == nil {
			ack, err = getHandoverRequestAcknowledge(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), constant.PDU_SESSION_ID, ranUe.GetDlTeid(), g.ranN3Ip, 1, container)
		}
		if err == nil {
			err = g.addPendingHandover(ranUe)
		}
		if err == nil {
			if _, err = g.n2Conn.Write(ack); err == nil {
				g.NgapLog.Infof("Accepted N2 handover request of UE %s, RAN UE NGAP ID %d, DL TEID %s",
					ranUe.GetMobileIdentityIMSI(), ranUe.GetRanUeId(), hex.EncodeToString(ranUe.GetDlTeid()))
				return
			}
			g.pendingHandoverUes.CompareAndDelete(ranUe.GetMobileIdentityIMSI(), ranUe)
		}
		g.releaseUeLocally(ranUe)
	}

	g.NgapLog.Warnf("Reject N2 handover request: %v", err)
	if msg.AMFUENGAPID == nil {
		return
	}
	failure, err := getHandoverFailure(msg.AMFUENGAPID.Value, ie.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem)
	if err != nil {
		g.NgapLog.Warnf("Error get handover failure: %v", err)
		return
	}
	if _, err := g.n2Conn.Write(failure); err != nil {
		g.NgapLog.Warnf("Error send handover failure to AMF: %v", err)
	}
}

func (g *Gnb) admitIncomingN2Handover(msg *message.HandoverRequest) (*RanUe, error) {
	ctx, err := parseHandoverRequest(msg)
	if err != nil {
		return nil, err
	}
	ranUe, err := g.newIncomingHandoverUe(ctx, "")
	if err != nil {
		return nil, err
	}
	ranUe.SetN2Handover(true)
	return ranUe, nil
}

// processN2HandoverNotify ends an incoming N2 handover after the UE arrived: the AMF switches the user plane
// to this gNB and releases the UE at the source gNB.
func (g *Gnb) processN2HandoverNotify(ranUe *RanUe) error {
	handoverNotify, err := getHandoverNotify(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), g.plmnId, g.tai, g.gnbId)
	if err != nil {
		return fmt.Errorf("error get handover notify: %v", err)
	}
	if _, err := g.n2Conn.Write(handoverNotify); err != nil {
		return fmt.Errorf("error send handover notify to AMF: %v", err)
	}

	ranUe.SetHandoverState(HandoverStateNone)
	g.NgapLog.Infof("Sent handover notify of UE %s to AMF, handover finished", ranUe.GetMobileIdentityIMSI())
	return nil
}
