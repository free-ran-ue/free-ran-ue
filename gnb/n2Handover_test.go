package gnb

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestN2Gnb(t *testing.T) *Gnb {
	t.Helper()
	gnbLogger := logger.NewGnbLogger("error", filepath.Join(t.TempDir(), "gnb.log"), false)
	return &Gnb{
		ranUeNgapIdGenerator: NewRanUeNgapIdGenerator(),
		teidGenerator:        NewTeidGenerator(),
		GnbLogger:            &gnbLogger,
	}
}

func TestParseN2HandoverTarget(t *testing.T) {
	testCases := []struct {
		name        string
		targetGnbId string
		targetTac   string
		expectErr   bool
	}{
		{name: "3-byte gnb id", targetGnbId: "314314", targetTac: "000001"},
		{name: "4-byte gnb id", targetGnbId: "00314314", targetTac: "000001"},
		{name: "gnb id not hex", targetGnbId: "31431x", targetTac: "000001", expectErr: true},
		{name: "gnb id too short", targetGnbId: "3143", targetTac: "000001", expectErr: true},
		{name: "empty gnb id", targetGnbId: "", targetTac: "000001", expectErr: true},
		{name: "tac too long", targetGnbId: "314314", targetTac: "00000001", expectErr: true},
		{name: "empty tac", targetGnbId: "314314", targetTac: "", expectErr: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			gnbId, tac, err := parseN2HandoverTarget(tc.targetGnbId, tc.targetTac)
			if tc.expectErr {
				assert.True(t, errors.Is(err, errInvalidN2HandoverTarget))
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.targetGnbId, hex.EncodeToString(gnbId))
			assert.Equal(t, tc.targetTac, hex.EncodeToString(tac))
		})
	}
}

func TestHandoverRequiredRoundTrip(t *testing.T) {
	targetGnbId := []byte{0x31, 0x43, 0x14}
	targetTai := ie.TAI{
		PLMNIdentity: &testHandoverPlmnId,
		TAC:          &ie.TAC{Value: aper.OctetString("\x00\x00\x02")},
	}
	container, err := json.Marshal(handoverContainer{MobileIdentity5GS: "0102f839"})
	require.NoError(t, err)

	encoded, err := getHandoverRequired(5, 2, 4, testHandoverPlmnId, targetGnbId, targetTai, container)
	require.NoError(t, err)

	decoded, err := message.Parse(encoded)
	require.NoError(t, err)
	handoverRequired, ok := decoded.(*message.HandoverRequired)
	require.True(t, ok)

	assert.Equal(t, int64(5), handoverRequired.AMFUENGAPID.Value)
	assert.Equal(t, int64(2), handoverRequired.RANUENGAPID.Value)
	assert.Equal(t, ie.HandoverTypePresentIntra5gs, handoverRequired.HandoverType.Value)

	targetRanNodeId, ok := handoverRequired.TargetID.Choice.(*ie.TargetRANNodeID)
	require.True(t, ok)
	globalGnbId, ok := targetRanNodeId.GlobalRANNodeID.Choice.(*ie.GlobalGNBID)
	require.True(t, ok)
	assert.Equal(t, testHandoverPlmnId.Value, globalGnbId.PLMNIdentity.Value)
	gnbId, ok := globalGnbId.GNBID.Choice.(*ie.GNBIDForGNBID)
	require.True(t, ok)
	assert.Equal(t, targetGnbId, gnbId.Value.Bytes)
	assert.Equal(t, uint64(24), gnbId.Value.BitLength)
	assert.Equal(t, aper.OctetString("\x00\x00\x02"), targetRanNodeId.SelectedTAI.TAC.Value)

	require.Len(t, handoverRequired.PDUSessionResourceListHORqd.List, 1)
	item := handoverRequired.PDUSessionResourceListHORqd.List[0]
	assert.Equal(t, int64(4), item.PDUSessionID.Value)
	var transfer ie.HandoverRequiredTransfer
	require.NoError(t, ie.UnmarshalBinary(*item.HandoverRequiredTransfer, &transfer))
	assert.Nil(t, transfer.DirectForwardingPathAvailability)

	var gotContainer handoverContainer
	require.NoError(t, json.Unmarshal(handoverRequired.SourceToTargetTransparentContainer.Value, &gotContainer))
	assert.Equal(t, "0102f839", gotContainer.MobileIdentity5GS)
}

func TestHandoverNotifyRoundTrip(t *testing.T) {
	encoded, err := getHandoverNotify(5, 2, testHandoverPlmnId, testHandoverTai, []byte{0x31, 0x43, 0x14})
	require.NoError(t, err)

	decoded, err := message.Parse(encoded)
	require.NoError(t, err)
	handoverNotify, ok := decoded.(*message.HandoverNotify)
	require.True(t, ok)

	assert.Equal(t, int64(5), handoverNotify.AMFUENGAPID.Value)
	assert.Equal(t, int64(2), handoverNotify.RANUENGAPID.Value)
	userLocation, ok := handoverNotify.UserLocationInformation.Choice.(*ie.UserLocationInformationNR)
	require.True(t, ok)
	assert.Equal(t, testHandoverTai.TAC.Value, userLocation.TAI.TAC.Value)
}

func TestHandoverFailureAndCancelRoundTrip(t *testing.T) {
	encoded, err := getHandoverFailure(5, ie.CauseRadioNetworkPresentHoFailureInTarget5GCNgranNodeOrTargetSystem)
	require.NoError(t, err)
	decoded, err := message.Parse(encoded)
	require.NoError(t, err)
	failure, ok := decoded.(*message.HandoverFailure)
	require.True(t, ok)
	assert.Equal(t, int64(5), failure.AMFUENGAPID.Value)

	encoded, err = getHandoverCancel(5, 2, ie.CauseRadioNetworkPresentTngrelocprepExpiry)
	require.NoError(t, err)
	decoded, err = message.Parse(encoded)
	require.NoError(t, err)
	cancel, ok := decoded.(*message.HandoverCancel)
	require.True(t, ok)
	assert.Equal(t, int64(2), cancel.RANUENGAPID.Value)
	cause, ok := cancel.Cause.Choice.(*ie.CauseRadioNetwork)
	require.True(t, ok)
	assert.Equal(t, ie.CauseRadioNetworkPresentTngrelocprepExpiry, cause.Value)
}

// buildTestN2HandoverRequest builds the HANDOVER REQUEST an AMF sends to the target gNB, carrying the
// source gNB's container with the UE's mobile identity and no Xn address.
func buildTestN2HandoverRequest(t *testing.T, amfUeNgapId int64, ulTeid []byte) *message.HandoverRequest {
	t.Helper()
	container, err := json.Marshal(handoverContainer{MobileIdentity5GS: hex.EncodeToString(testGetMobileIdentityIMSICases[0].buffer)})
	require.NoError(t, err)
	encoded, err := getXnHandoverRequest(amfUeNgapId, 4, testHandoverPlmnId, testHandoverSnssai, buildUeSecurityCapabilities(nil), ulTeid, "10.0.1.1", container)
	require.NoError(t, err)
	decoded, err := message.Parse(encoded)
	require.NoError(t, err)
	return decoded.(*message.HandoverRequest)
}

func TestAdmitIncomingN2Handover(t *testing.T) {
	g := newTestN2Gnb(t)
	ulTeid := []byte{0x00, 0x00, 0x00, 0x07}

	ranUe, err := g.admitIncomingN2Handover(buildTestN2HandoverRequest(t, 9, ulTeid))
	require.NoError(t, err)

	assert.True(t, ranUe.IsN2Handover())
	assert.Nil(t, ranUe.GetXnPeer())
	assert.Equal(t, HandoverStateIncoming, ranUe.GetHandoverState())
	assert.Equal(t, testGetMobileIdentityIMSICases[0].expected, ranUe.GetMobileIdentityIMSI())
	assert.Equal(t, int64(9), ranUe.GetAmfUeId())
	assert.Equal(t, ulTeid, ranUe.GetUlTeid())
	assert.Len(t, ranUe.GetDlTeid(), 4)

	// a second handover of the same UE is rejected while the first one is pending
	require.NoError(t, g.addPendingHandover(ranUe))
	_, err = g.admitIncomingN2Handover(buildTestN2HandoverRequest(t, 10, ulTeid))
	assert.Error(t, err)
}

func TestHandoverCommandSignalsPreparingUe(t *testing.T) {
	g := newTestN2Gnb(t)
	d := &ngapDispatcher{}

	ranUe, err := NewRanUe(nil, g.ranUeNgapIdGenerator)
	require.NoError(t, err)
	ranUe.SetAmfUeId(5)
	g.ranUeConns.Store(ranUe.GetRanUeId(), ranUe)

	command := model.HandoverCommand{
		RanControlPlaneIp:   "10.0.3.1",
		RanControlPlanePort: 31413,
		RanDataPlaneIp:      "10.0.3.1",
		RanDataPlanePort:    31414,
	}
	container, err := json.Marshal(command)
	require.NoError(t, err)
	handoverCommand := &message.HandoverCommand{
		AMFUENGAPID:                        &ie.AMFUENGAPID{Value: 5},
		RANUENGAPID:                        &ie.RANUENGAPID{Value: ranUe.GetRanUeId()},
		HandoverType:                       &ie.HandoverType{Value: ie.HandoverTypePresentIntra5gs},
		TargetToSourceTransparentContainer: &ie.TargetToSourceTransparentContainer{Value: aper.OctetString(container)},
	}

	// not preparing: the command is ignored
	d.handoverCommandProcessor(g, handoverCommand)
	select {
	case <-ranUe.GetHandoverCommandChan():
		t.Fatal("handover command delivered to a UE that is not preparing")
	default:
	}

	require.True(t, ranUe.CompareAndSetHandoverState(HandoverStateNone, HandoverStatePreparing))
	d.handoverCommandProcessor(g, handoverCommand)
	select {
	case result := <-ranUe.GetHandoverCommandChan():
		require.NoError(t, result.err)
		assert.Equal(t, command, result.command)
	default:
		t.Fatal("handover command not delivered")
	}

	d.handoverPreparationFailureProcessor(g, &message.HandoverPreparationFailure{
		AMFUENGAPID: &ie.AMFUENGAPID{Value: 5},
		RANUENGAPID: &ie.RANUENGAPID{Value: ranUe.GetRanUeId()},
		Cause:       &ie.Cause{Choice: &ie.CauseRadioNetwork{Value: ie.CauseRadioNetworkPresentHoTargetNotAllowed}},
	})
	select {
	case result := <-ranUe.GetHandoverCommandChan():
		assert.Error(t, result.err)
	default:
		t.Fatal("handover preparation failure not delivered")
	}
}
