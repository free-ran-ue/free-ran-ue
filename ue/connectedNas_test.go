package ue

import (
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
)

var (
	testKnasEnc = []byte("0123456789abcdef")
	testKnasInt = []byte("fedcba9876543210")
)

// newConnectedTestUe returns a registered UE whose RAN control plane is one end of a pipe, and the AMF side
// security context and the other end of the pipe.
func newConnectedTestUe(t *testing.T) (*Ue, *message.SecCtx, net.Conn) {
	t.Helper()
	ueLogger := logger.NewUeLogger("error", filepath.Join(t.TempDir(), "ue.log"), false)
	ueConn, ranConn := net.Pipe()
	t.Cleanup(func() {
		_ = ueConn.Close()
		_ = ranConn.Close()
	})

	u := &Ue{
		mcc: "208", mnc: "93",
		authentication: authentication{
			supi:   "208930000000001",
			secCtx: message.NewSecCtx(message.UESide, message.Bearer3GPP, message.AlgCiphering128NEA2, message.AlgIntegrity128NIA2, testKnasEnc, testKnasInt),
		},
		ranControlPlaneConn: ueConn,
		UeLogger:            &ueLogger,
	}
	amfSecCtx := message.NewSecCtx(message.CoreNetworkSide, message.Bearer3GPP, message.AlgCiphering128NEA2, message.AlgIntegrity128NIA2, testKnasEnc, testKnasInt)
	return u, amfSecCtx, ranConn
}

func testGuti() *ie.MobileId5GS {
	return &ie.MobileId5GS{
		TypeOfId:    ie.IdType_5GS_GUTI,
		PlmnId:      ie.PlmnId{MCC: "208", MNC: "93"},
		AMFRegionID: 0xca,
		AMFSetID:    0x3f8,
		TMSI5G:      [4]uint8{0, 0, 0, 1},
	}
}

func TestInRegistrationArea(t *testing.T) {
	u, _, _ := newConnectedTestUe(t)

	tai := model.HandoverTai{Mcc: "208", Mnc: "93", Tac: "000002"}
	if u.inRegistrationArea(tai) {
		t.Fatalf("empty registration area contains %+v", tai)
	}

	u.updateRegistration(nil, &ie.TrackingAreaIdList5GS{TAI: []ie.TrackingAreaId5GS{
		{PlmnId: ie.PlmnId{MCC: "208", MNC: "93"}, TAC: "000001"},
	}})
	if u.inRegistrationArea(tai) {
		t.Fatalf("registration area of TAC 000001 contains %+v", tai)
	}
	if !u.inRegistrationArea(model.HandoverTai{Mcc: "208", Mnc: "93", Tac: "000001"}) {
		t.Fatalf("registration area of TAC 000001 does not contain TAC 000001")
	}
	if u.inRegistrationArea(model.HandoverTai{Mcc: "208", Mnc: "95", Tac: "000001"}) {
		t.Fatalf("registration area of PLMN 20893 contains PLMN 20895")
	}

	// a configuration update command without a TAI list keeps the registration area
	u.updateRegistration(testGuti(), nil)
	if !u.inRegistrationArea(model.HandoverTai{Mcc: "208", Mnc: "93", Tac: "000001"}) {
		t.Fatalf("registration area is lost by an update without TAI list")
	}
}

func TestIsNasMessage(t *testing.T) {
	testCases := map[string]struct {
		payload []byte
		want    bool
	}{
		"5GMM":            {payload: []byte{0x7e, 0x02, 0x00}, want: true},
		"handover":        {payload: []byte("handover command {}"), want: false},
		"tunnel update":   {payload: []byte("tunnel update {}"), want: false},
		"empty":           {payload: nil, want: false},
		"5GSM standalone": {payload: []byte{0x2e, 0x01}, want: false},
	}
	for name, testCase := range testCases {
		t.Run(name, func(t *testing.T) {
			if got := isNasMessage(testCase.payload); got != testCase.want {
				t.Fatalf("isNasMessage(%v) = %v, want %v", testCase.payload, got, testCase.want)
			}
		})
	}
}

// readRegistrationRequest reads the registration request the UE sent, as the AMF.
func readUplinkNas(t *testing.T, conn net.Conn, amfSecCtx *message.SecCtx) message.Message {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read uplink NAS: %v", err)
	}
	nasPdu, err := message.Parse(buf[:n], amfSecCtx)
	if err != nil {
		t.Fatalf("parse uplink NAS: %v", err)
	}
	return nasPdu
}

func sendDownlinkNas(t *testing.T, u *Ue, amfSecCtx *message.SecCtx, nasPdu message.Message) {
	t.Helper()
	encoded, err := message.Marshal(nasPdu, amfSecCtx, message.SecHdrTypeIntegrityProtectedAndCiphered)
	if err != nil {
		t.Fatalf("marshal downlink NAS: %v", err)
	}
	u.handleDownlinkNas(encoded)
}

func TestMobilityRegistrationUpdate(t *testing.T) {
	u, amfSecCtx, ranConn := newConnectedTestUe(t)
	u.setNgKsi(&ie.NASKeySetId{Tsc: ie.SecCtxTypeNative, Ksi: 1})
	u.updateRegistration(testGuti(), &ie.TrackingAreaIdList5GS{TAI: []ie.TrackingAreaId5GS{
		{PlmnId: ie.PlmnId{MCC: "208", MNC: "93"}, TAC: "000001"},
	}})

	result := make(chan error, 1)
	go func() { result <- u.processMobilityRegistrationUpdate() }()

	registrationRequest, ok := readUplinkNas(t, ranConn, amfSecCtx).(*message.RegReq)
	if !ok {
		t.Fatalf("UE did not send a registration request")
	}
	if registrationRequest.RegType5GS.Value != ie.RegType_MobilityRegUpdating {
		t.Fatalf("registration type %d, want mobility registration updating", registrationRequest.RegType5GS.Value)
	}
	if registrationRequest.MobileId5GS.TypeOfId != ie.IdType_5GS_GUTI || registrationRequest.MobileId5GS.TMSI5G != testGuti().TMSI5G ||
		registrationRequest.MobileId5GS.AMFRegionID != 0xca || registrationRequest.MobileId5GS.AMFSetID != 0x3f8 {
		t.Fatalf("mobile identity %+v, want the 5G-GUTI", registrationRequest.MobileId5GS)
	}
	if registrationRequest.Ngksi.Ksi != 1 {
		t.Fatalf("ngKSI %d, want 1", registrationRequest.Ngksi.Ksi)
	}
	if registrationRequest.UESecCapability == nil || registrationRequest.Capability5GMM == nil {
		t.Fatalf("registration request without UE security capability or 5GMM capability")
	}

	// an unsolicited message during the procedure is handled, and does not end it
	sendDownlinkNas(t, u, amfSecCtx, &message.CfgUpdateCmd{})

	newGuti := testGuti()
	newGuti.TMSI5G = [4]uint8{0, 0, 0, 2}
	sendDownlinkNas(t, u, amfSecCtx, &message.RegAccept{
		RegResult5GS: &ie.RegResult5GS{Value: ie.RegResult_3gpp},
		GUTI5G:       newGuti,
		TAIList: &ie.TrackingAreaIdList5GS{TAI: []ie.TrackingAreaId5GS{
			{PlmnId: ie.PlmnId{MCC: "208", MNC: "93"}, TAC: "000002"},
		}},
	})

	if _, ok := readUplinkNas(t, ranConn, amfSecCtx).(*message.RegComplete); !ok {
		t.Fatalf("UE did not acknowledge the new 5G-GUTI with registration complete")
	}
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("mobility registration update: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("mobility registration update did not finish")
	}

	if !u.inRegistrationArea(model.HandoverTai{Mcc: "208", Mnc: "93", Tac: "000002"}) {
		t.Fatalf("registration area is not updated by the registration accept")
	}
	if u.connectedNas.guti.TMSI5G != newGuti.TMSI5G {
		t.Fatalf("5G-TMSI %v, want %v", u.connectedNas.guti.TMSI5G, newGuti.TMSI5G)
	}
	if u.connectedNas.waiter != nil {
		t.Fatalf("NAS procedure is not stopped")
	}
}

func TestMobilityRegistrationUpdateRejected(t *testing.T) {
	u, amfSecCtx, ranConn := newConnectedTestUe(t)
	u.updateRegistration(testGuti(), nil)

	result := make(chan error, 1)
	go func() { result <- u.processMobilityRegistrationUpdate() }()

	if _, ok := readUplinkNas(t, ranConn, amfSecCtx).(*message.RegReq); !ok {
		t.Fatalf("UE did not send a registration request")
	}
	sendDownlinkNas(t, u, amfSecCtx, &message.RegRej{Cause5GMM: &ie.Cause5GMM{Value: ie.Cause5GMM_TrackingAreaNotAllowed}})

	select {
	case err := <-result:
		if err == nil {
			t.Fatalf("rejected mobility registration update succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("mobility registration update did not finish")
	}
}

func TestOnlyOneNasProcedure(t *testing.T) {
	u, _, _ := newConnectedTestUe(t)
	_, stop, err := u.startNasProcedure()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := u.startNasProcedure(); err == nil {
		t.Fatalf("second NAS procedure started while one is ongoing")
	}
	stop()
	if _, stop, err := u.startNasProcedure(); err != nil {
		t.Fatalf("NAS procedure cannot start after the previous one stopped: %v", err)
	} else {
		stop()
	}
}
