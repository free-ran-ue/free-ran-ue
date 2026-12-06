package gnb

import (
	"net"
	"testing"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/stretchr/testify/require"
)

func TestN3TunnelToModifyMatchesDownlinkBearer(t *testing.T) {
	const ranIP = "127.0.0.10"
	const newUPF = "127.0.0.12"
	dlTEID := []byte{0, 0, 0, 1}
	newULTEID := []byte{0, 0, 0, 3}

	ue := &RanUe{}
	ue.SetDlTeid(dlTEID)
	ue.SetUlTunnel([]byte{0, 0, 0, 2}, net.ParseIP("127.0.0.11"))

	for _, tc := range []struct {
		name      string
		sessionID int64
		dlIP      string
		dlTEID    []byte
		upfIP     string
		failure   any
	}{
		{"match", constant.PDU_SESSION_ID, ranIP, dlTEID, newUPF, nil},
		{"wrong DL IP", constant.PDU_SESSION_ID, "127.0.0.20", dlTEID, newUPF,
			&ie.CauseTransport{Value: ie.CauseTransportPresentTransportResourceUnavailable}},
		{"wrong DL TEID", constant.PDU_SESSION_ID, ranIP, []byte{0, 0, 0, 4}, newUPF,
			&ie.CauseTransport{Value: ie.CauseTransportPresentTransportResourceUnavailable}},
		{"unusable UL IP", constant.PDU_SESSION_ID, ranIP, dlTEID, "0.0.0.0",
			&ie.CauseTransport{Value: ie.CauseTransportPresentTransportResourceUnavailable}},
		{"unknown session", constant.PDU_SESSION_ID + 1, ranIP, dlTEID, newUPF,
			&ie.CauseRadioNetwork{Value: ie.CauseRadioNetworkPresentUnknownPDUSessionID}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := ie.MarshalBinary(&ie.PDUSessionResourceModifyRequestTransfer{
				ProtocolIEs: &ie.ProtocolIEContainerPDUSessionResourceModifyRequestTransferIEs{
					List: []ie.PDUSessionResourceModifyRequestTransferIEs{{
						ULNGUUPTNLModifyList: &ie.ULNGUUPTNLModifyList{
							List: []ie.ULNGUUPTNLModifyItem{{
								ULNGUUPTNLInformation: buildGtpTunnel(newULTEID, tc.upfIP),
								DLNGUUPTNLInformation: buildGtpTunnel(tc.dlTEID, tc.dlIP),
							}},
						},
					}},
				},
			})
			require.NoError(t, err)
			transfer := aper.OctetString(raw)
			tunnel, cause := n3TunnelToModify(ie.PDUSessionResourceModifyItemModReq{
				PDUSessionID:                            &ie.PDUSessionID{Value: tc.sessionID},
				PDUSessionResourceModifyRequestTransfer: &transfer,
			}, ue, ranIP)
			if tc.failure != nil {
				require.Nil(t, tunnel)
				require.NotNil(t, cause)
				require.Equal(t, tc.failure, cause.Choice)
				return
			}
			require.Nil(t, cause)
			require.NotNil(t, tunnel)
			require.Equal(t, newULTEID, []byte(tunnel.GTPTEID.Value))
			require.Equal(t, newUPF, ulIPFromTransportLayerAddress(tunnel.TransportLayerAddress, true).String())
		})
	}
}
