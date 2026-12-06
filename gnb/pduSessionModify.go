package gnb

import (
	"bytes"
	"fmt"
	"net"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
)

func (d *ngapDispatcher) pduSessionResourceModifyRequestProcessor(g *Gnb, msg *message.PDUSessionResourceModifyRequest) {
	if msg.AMFUENGAPID == nil || msg.RANUENGAPID == nil || msg.PDUSessionResourceModifyListModReq == nil {
		g.NgapLog.Warnln("PDU session resource modify request is missing a mandatory IE")
		return
	}
	value, ok := g.ranUeConns.Load(msg.RANUENGAPID.Value)
	if !ok || value.(*RanUe).GetAmfUeId() != msg.AMFUENGAPID.Value {
		g.NgapLog.Warnf("UE context not found for PDU session resource modify request (RAN UE ID %d)", msg.RANUENGAPID.Value)
		return
	}
	ue := value.(*RanUe)

	response, updated, err := buildModifyResponse(msg, ue, g.ranN3Ip)
	if err != nil {
		g.NgapLog.Errorf("Error preparing PDU session resource modify response: %v", err)
		return
	}
	raw, err := response.MarshalBinary()
	if err != nil {
		g.NgapLog.Errorf("Error encoding PDU session resource modify response: %v", err)
		return
	}

	if updated != nil {
		//<TS 38.413 V17.14.0>**§8.2.3.2: Update the uplink endpoint for the bearer identified by the DL NG-U UP TNL Information.**
		g.recordUlEndpoint(&ue.ulEndpoint, updated.GTPTEID.Value, updated.TransportLayerAddress)
	}
	if _, err := g.n2Conn.Write(raw); err != nil {
		g.NgapLog.Errorf("Error sending PDU session resource modify response: %v", err)
	}
}

func buildModifyResponse(msg *message.PDUSessionResourceModifyRequest, ue *RanUe, ranN3IP string) (*message.PDUSessionResourceModifyResponse, *ie.GTPTunnel, error) {
	items := msg.PDUSessionResourceModifyListModReq.List
	counts := countModifySessionIDs(items)
	modified := &ie.PDUSessionResourceModifyListModRes{}
	failed := &ie.PDUSessionResourceFailedToModifyListModRes{}
	var updated *ie.GTPTunnel

	for _, item := range items {
		if item.PDUSessionID == nil {
			continue
		}
		id := item.PDUSessionID.Value
		count := counts[id]
		if count == 0 {
			continue
		}
		delete(counts, id)

		tunnel, cause := prepareModifySession(item, count, ue, ranN3IP)
		if cause != nil {
			raw, err := ie.MarshalBinary(&ie.PDUSessionResourceModifyUnsuccessfulTransfer{Cause: cause})
			if err != nil {
				return nil, nil, fmt.Errorf("encode failure transfer for PDU session %d: %w", id, err)
			}
			transfer := aper.OctetString(raw)
			failed.List = append(failed.List, ie.PDUSessionResourceFailedToModifyItemModRes{
				PDUSessionID: item.PDUSessionID, PDUSessionResourceModifyUnsuccessfulTransfer: &transfer,
			})
			continue
		}

		// The DL endpoint stays in use, so no DL endpoint information is needed in the response.
		raw, err := ie.MarshalBinary(&ie.PDUSessionResourceModifyResponseTransfer{})
		if err != nil {
			return nil, nil, fmt.Errorf("encode response transfer for PDU session %d: %w", id, err)
		}
		transfer := aper.OctetString(raw)
		modified.List = append(modified.List, ie.PDUSessionResourceModifyItemModRes{
			PDUSessionID: item.PDUSessionID, PDUSessionResourceModifyResponseTransfer: &transfer,
		})
		updated = tunnel
	}

	response := &message.PDUSessionResourceModifyResponse{AMFUENGAPID: msg.AMFUENGAPID, RANUENGAPID: msg.RANUENGAPID}
	if len(modified.List) > 0 {
		response.PDUSessionResourceModifyListModRes = modified
	}
	if len(failed.List) > 0 {
		response.PDUSessionResourceFailedToModifyListModRes = failed
	}
	return response, updated, nil
}

func countModifySessionIDs(items []ie.PDUSessionResourceModifyItemModReq) map[int64]int {
	counts := make(map[int64]int, len(items))
	for _, item := range items {
		if item.PDUSessionID != nil {
			counts[item.PDUSessionID.Value]++
		}
	}
	return counts
}

func prepareModifySession(item ie.PDUSessionResourceModifyItemModReq, count int, ue *RanUe, ranN3IP string) (*ie.GTPTunnel, *ie.Cause) {
	if count > 1 {
		return nil, &ie.Cause{Choice: &ie.CauseRadioNetwork{Value: ie.CauseRadioNetworkPresentMultiplePDUSessionIDInstances}}
	}
	tunnel, cause := n3TunnelToModify(item, ue, ranN3IP)
	if cause != nil {
		return nil, cause
	}
	if item.NASPDU != nil && !forwardModifyNAS(ue, item.NASPDU.Value) {
		return nil, &ie.Cause{Choice: &ie.CauseRadioNetwork{Value: ie.CauseRadioNetworkPresentFailureInRadioInterfaceProcedure}}
	}
	return tunnel, nil
}

func forwardModifyNAS(ue *RanUe, nasPDU []byte) bool {
	conn := ue.GetN1Conn()
	if conn == nil {
		return false
	}
	n, err := conn.Write(nasPDU)
	return err == nil && n == len(nasPDU)
}

func n3TunnelToModify(item ie.PDUSessionResourceModifyItemModReq, ue *RanUe, ranN3IP string) (*ie.GTPTunnel, *ie.Cause) {
	if item.PDUSessionID.Value != constant.PDU_SESSION_ID || len(ue.GetUlTeid()) != 4 {
		return nil, &ie.Cause{Choice: &ie.CauseRadioNetwork{Value: ie.CauseRadioNetworkPresentUnknownPDUSessionID}}
	}
	var transfer ie.PDUSessionResourceModifyRequestTransfer
	if item.PDUSessionResourceModifyRequestTransfer == nil ||
		ie.UnmarshalBinary(*item.PDUSessionResourceModifyRequestTransfer, &transfer) != nil || transfer.ProtocolIEs == nil {
		return nil, &ie.Cause{Choice: &ie.CauseProtocol{Value: ie.CauseProtocolPresentTransferSyntaxError}}
	}

	// This simulator models one bearer and supports relocating its uplink endpoint.
	// Requests for other resource changes cannot be acknowledged as successful.
	unsupported := &ie.Cause{Choice: &ie.CauseRadioNetwork{Value: ie.CauseRadioNetworkPresentUnspecified}}
	var pair *ie.ULNGUUPTNLModifyItem
	for _, field := range transfer.ProtocolIEs.List {
		if field.ULNGUUPTNLModifyList == nil || len(field.ULNGUUPTNLModifyList.List) != 1 || pair != nil {
			return nil, unsupported
		}
		pair = &field.ULNGUUPTNLModifyList.List[0]
	}
	if pair == nil {
		return nil, unsupported
	}

	ranIP := net.ParseIP(ranN3IP)
	preferIPv4 := ranIP.To4() != nil
	unavailable := &ie.Cause{Choice: &ie.CauseTransport{Value: ie.CauseTransportPresentTransportResourceUnavailable}}
	dl := gtpTunnelFromModifyInfo(pair.DLNGUUPTNLInformation)
	if ranIP == nil || dl == nil || !bytes.Equal(dl.GTPTEID.Value, ue.GetDlTeid()) ||
		!ranIP.Equal(ulIPFromTransportLayerAddress(dl.TransportLayerAddress, preferIPv4)) {
		return nil, unavailable
	}
	ul := gtpTunnelFromModifyInfo(pair.ULNGUUPTNLInformation)
	if ul == nil {
		return nil, unavailable
	}
	upfIP := ulIPFromTransportLayerAddress(ul.TransportLayerAddress, preferIPv4)
	if upfIP == nil || upfIP.IsUnspecified() || upfIP.IsMulticast() || upfIP.Equal(net.IPv4bcast) ||
		(upfIP.To4() != nil) != preferIPv4 {
		return nil, unavailable
	}
	return ul, nil
}

func gtpTunnelFromModifyInfo(info *ie.UPTransportLayerInformation) *ie.GTPTunnel {
	if info == nil {
		return nil
	}
	tunnel, ok := info.Choice.(*ie.GTPTunnel)
	if !ok || tunnel == nil || tunnel.GTPTEID == nil || len(tunnel.GTPTEID.Value) != 4 {
		return nil
	}
	return tunnel
}
