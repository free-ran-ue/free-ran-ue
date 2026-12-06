package gnb

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free-ran-ue/util"
	"github.com/free5gc/ngap/aper"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
)

type XnPdu struct {
	ImsiLength uint16
	Imsi       string
	Data       []byte
}

func NewXnPdu(imsi string, data []byte) *XnPdu {
	return &XnPdu{
		ImsiLength: 0,
		Imsi:       imsi,
		Data:       data,
	}
}

func (x *XnPdu) Marshal() ([]byte, error) {
	imsiBytes := []byte(x.Imsi)

	buffer := make([]byte, 2)
	binary.BigEndian.PutUint16(buffer, uint16(len(imsiBytes)))

	buffer = append(buffer, imsiBytes...)
	buffer = append(buffer, x.Data...)

	return buffer, nil
}

func (x *XnPdu) Unmarshal(data []byte) error {
	if len(data) < 2 {
		return fmt.Errorf("data too short")
	}

	x.ImsiLength = binary.BigEndian.Uint16(data[:2])
	data = data[2:]

	if len(data) < int(x.ImsiLength) {
		return fmt.Errorf("data too short")
	}

	x.Imsi = string(data[:x.ImsiLength])
	data = data[x.ImsiLength:]

	x.Data = data

	return nil
}

// xnPeer is the Xn address of a peer gNB this gNB dials.
type xnPeer struct {
	ip   string
	port int
}

func (p xnPeer) String() string {
	return net.JoinHostPort(p.ip, strconv.Itoa(p.port))
}

// newXnPeer validates an Xn dial target carried by an API trigger.
func newXnPeer(ip string, port int) (*xnPeer, error) {
	if net.ParseIP(ip) == nil {
		return nil, fmt.Errorf("invalid xn dial ip %q", ip)
	}
	if port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid xn dial port %d", port)
	}
	return &xnPeer{ip: ip, port: port}, nil
}

// configXnPeer is the Xn peer from the config (xnInterface.xnDialIp/xnDialPort), used by static NRDC only.
func (g *Gnb) configXnPeer() xnPeer {
	return xnPeer{ip: g.xnInterface.xnDialIp, port: g.xnInterface.xnDialPort}
}

// resolveXnPeer returns peer when set, otherwise the config Xn peer (static NRDC).
func (g *Gnb) resolveXnPeer(peer *xnPeer) xnPeer {
	if peer != nil {
		return *peer
	}
	return g.configXnPeer()
}

// xnRoundTrip dials the XN peer, sends payload wrapped in an XnPdu tagged with imsi, waits up to 5s for a reply, and returns the reply's raw data.
// It is the shared dial-write-wait-read-close cycle behind every Xn RPC.
func (g *Gnb) xnRoundTrip(peer xnPeer, imsi string, payload []byte) (respData []byte, err error) {
	if peer.ip == "" || peer.port == 0 {
		return nil, errNoXnPeer
	}
	xnConn, err := util.TcpDialWithOptionalLocalAddress(peer.ip, peer.port, "")
	if err != nil {
		return nil, fmt.Errorf("error dial xn %s: %v", peer, err)
	}
	g.XnLog.Debugf("Dial XN at %s", peer)
	defer func() {
		if closeErr := xnConn.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("error close xn connection: %v", closeErr)
		}
	}()

	xnPduBytes, err := NewXnPdu(imsi, payload).Marshal()
	if err != nil {
		return nil, fmt.Errorf("error marshal xn pdu: %v", err)
	}

	n, err := xnConn.Write(xnPduBytes)
	if err != nil {
		return nil, fmt.Errorf("error send xn pdu: %v", err)
	}
	g.XnLog.Tracef("Sent %d bytes of XN PDU", n)
	g.XnLog.Debugln("Send XN PDU")

	if err = xnConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, fmt.Errorf("error set read deadline: %v", err)
	}
	buffer := make([]byte, 4096)
	n, err = xnConn.Read(buffer)
	if err != nil {
		return nil, fmt.Errorf("error read xn pdu response: %v", err)
	}
	g.XnLog.Tracef("Received %d bytes of XN PDU response", n)
	g.XnLog.Debugln("Receive XN PDU response")

	respPdu := &XnPdu{}
	if err = respPdu.Unmarshal(buffer[:n]); err != nil {
		return nil, fmt.Errorf("error unmarshal xn pdu: %v", err)
	}
	g.XnLog.Tracef("Received XN PDU: %+v", respPdu)

	return respPdu.Data, nil
}

// xnDcResponse is the secondary gNB's Xn reply to an NR-DC setup request (static PDUSessionResourceSetupRequest or
// dynamic PDUSessionResourceModifyIndication). Data is the procedure payload. When the secondary gNB accepts the UE,
// it also gives its RAN data plane address, which the master gNB passes to the UE in the tunnel update message.
type xnDcResponse struct {
	Data             []byte `json:"data"`
	RanDataPlaneIp   string `json:"ranDataPlaneIp,omitempty"`
	RanDataPlanePort int    `json:"ranDataPlanePort,omitempty"`
}

// tunnelUpdate returns the secondary gNB's RAN data plane address for the UE, or nil if the reply has none.
func (r xnDcResponse) tunnelUpdate() *model.TunnelUpdate {
	if r.RanDataPlaneIp == "" || r.RanDataPlanePort == 0 {
		return nil
	}
	return &model.TunnelUpdate{DcRanDataPlaneIp: r.RanDataPlaneIp, DcRanDataPlanePort: r.RanDataPlanePort}
}

// writeXnDcResponse replies an xnDcResponse to the master gNB, with this gNB's RAN data plane address if withDataPlane.
func (g *Gnb) writeXnDcResponse(conn net.Conn, imsi string, data []byte, withDataPlane bool) error {
	response := xnDcResponse{Data: data}
	if withDataPlane {
		response.RanDataPlaneIp, response.RanDataPlanePort = g.ranDataPlaneIp, g.ranDataPlanePort
	}
	responseJson, err := json.Marshal(response)
	if err != nil {
		return fmt.Errorf("error marshal xn dc response: %v", err)
	}
	xnPduBytes, err := NewXnPdu(imsi, responseJson).Marshal()
	if err != nil {
		return fmt.Errorf("error marshal xn pdu: %v", err)
	}
	n, err := conn.Write(xnPduBytes)
	if err != nil {
		return fmt.Errorf("error write xn dc response: %v", err)
	}
	g.XnLog.Tracef("Sent %d bytes of XN DC response", n)
	return nil
}

// parseXnDcResponse decodes the secondary gNB's reply to an NR-DC setup request.
func parseXnDcResponse(data []byte) (xnDcResponse, error) {
	var response xnDcResponse
	if err := json.Unmarshal(data, &response); err != nil {
		return response, fmt.Errorf("error unmarshal xn dc response: %v", err)
	}
	return response, nil
}

func xnInterfaceProcessor(conn net.Conn, g *Gnb) {
	buffer := make([]byte, 4096)
	n, err := conn.Read(buffer)
	if err != nil {
		g.XnLog.Warnf("Error reading XN packet: %v", err)
		return
	}
	g.XnLog.Tracef("Received %d bytes of XN packet: %+v", n, buffer[:n])
	g.XnLog.Debugln("Receive XN packet")

	xnPdu := XnPdu{}
	if err := xnPdu.Unmarshal(buffer[:n]); err != nil {
		g.XnLog.Errorf("Error unmarshal xn pdu: %v", err)
		return
	}
	g.XnLog.Tracef("Received XN PDU: %+v", xnPdu)
	g.XnLog.Debugln("Receive XN PDU")

	ngapMsg, err := message.Parse(xnPdu.Data)
	if err != nil {
		g.XnLog.Warnf("Error decoding NGAP PDU: %v", err)
		return
	}

	switch msg := ngapMsg.(type) {
	case *message.PDUSessionResourceSetupRequest:
		g.XnLog.Infoln("Processing NGAP PDU Session Resource Setup Request")
		xnPduSessionResourceSetupProcessor(g, conn, xnPdu.Imsi, msg)
	case *message.PDUSessionResourceModifyIndication:
		g.XnLog.Infoln("Processing NGAP PDU Session Resource Modify Indication")
		xnPduSessionResourceModifyIndicationProcessor(g, conn, xnPdu.Imsi, msg, xnPdu.Data)
	case *message.PDUSessionResourceModifyConfirm:
		g.XnLog.Infoln("Processing NGAP PDU Session Resource Modify Confirm")
		xnPduSessionResourceModifyConfirmProcessor(g, conn, xnPdu.Imsi, msg)
	case *message.HandoverRequest:
		g.XnLog.Infoln("Processing Xn Handover Request")
		xnHandoverRequestProcessor(g, conn, xnPdu.Imsi, msg)
	case *message.UEContextReleaseCommand:
		g.XnLog.Infoln("Processing Xn UE Context Release")
		xnUeContextReleaseProcessor(g, conn, xnPdu.Imsi, msg)
	default:
		g.XnLog.Warnf("Unknown NGAP PDU message: %T", ngapMsg)
	}
}

func buildDCQosFlowPerTNLInformationItem(dlTeid []byte, ranN3Ip string) ie.QosFlowPerTNLInformationItem {
	return ie.QosFlowPerTNLInformationItem{
		QosFlowPerTNLInformation: &ie.QosFlowPerTNLInformation{
			UPTransportLayerInformation: &ie.UPTransportLayerInformation{
				Choice: &ie.GTPTunnel{
					GTPTEID: &ie.GTPTEID{
						Value: dlTeid,
					},
					TransportLayerAddress: &ie.TransportLayerAddress{
						Value: ngapConvertIPAddressToNgap(ranN3Ip),
					},
				},
			},
			AssociatedQosFlowList: &ie.AssociatedQosFlowList{
				List: []ie.AssociatedQosFlowItem{
					{
						QosFlowIdentifier: &ie.QosFlowIdentifier{
							Value: 1,
						},
					},
				},
			},
		},
	}
}

func xnPduSessionResourceSetupProcessor(g *Gnb, conn net.Conn, imsi string, msg *message.PDUSessionResourceSetupRequest) {
	var pduSessionResourceSetupRequestTransfer ie.PDUSessionResourceSetupRequestTransfer

	if msg.PDUSessionResourceSetupListSUReq != nil {
		for _, pduSessionResourceSetupItem := range msg.PDUSessionResourceSetupListSUReq.List {
			if pduSessionResourceSetupItem.PDUSessionResourceSetupRequestTransfer == nil {
				continue
			}
			if err := ie.UnmarshalBinary(*pduSessionResourceSetupItem.PDUSessionResourceSetupRequestTransfer, &pduSessionResourceSetupRequestTransfer); err != nil {
				g.XnLog.Warnf("Error unmarshal pdu session resource setup request transfer: %v", err)
				return
			}
			g.XnLog.Tracef("Get PDUSessionResourceSetupRequestTransfer: %+v", pduSessionResourceSetupRequestTransfer)
		}
	}

	dlTeid, err := g.teidGenerator.AllocateTeid()
	if err != nil {
		g.XnLog.Warnf("Error allocate dl teid: %v", err)
		return
	}
	xnUe := NewXnUe(imsi, dlTeid, nil)
	g.xnUeConns.Store(xnUe, struct{}{})
	g.XnLog.Debugf("Allocated DLTEID for XnUe: %s", hex.EncodeToString(xnUe.GetDlTeid()))

	if pduSessionResourceSetupRequestTransfer.ProtocolIEs != nil {
		for _, item := range pduSessionResourceSetupRequestTransfer.ProtocolIEs.List {
			if item.AdditionalULNGUUPTNLInformation == nil || len(item.AdditionalULNGUUPTNLInformation.List) == 0 {
				continue
			}
			nguUpTnlInformation := item.AdditionalULNGUUPTNLInformation.List[0].NGUUPTNLInformation
			if nguUpTnlInformation == nil {
				continue
			}
			if gtpTunnel, ok := nguUpTnlInformation.Choice.(*ie.GTPTunnel); ok && gtpTunnel.GTPTEID != nil {
				g.recordUlEndpoint(&xnUe.ulEndpoint, gtpTunnel.GTPTEID.Value, gtpTunnel.TransportLayerAddress)
			}
		}
	}

	// DC QoS Flow per TNL Information
	dcQosFlowPerTNLInformationItem := buildDCQosFlowPerTNLInformationItem(xnUe.GetDlTeid(), g.ranN3Ip)

	dcQosFlowPerTNLInformationMarshal, err := ie.MarshalBinary(&dcQosFlowPerTNLInformationItem)
	if err != nil {
		g.XnLog.Warnf("Error marshal dc qos flow per tnl information: %v", err)
		return
	}

	if err := g.writeXnDcResponse(conn, imsi, dcQosFlowPerTNLInformationMarshal, true); err != nil {
		g.XnLog.Warnf("Error write dc qos flow per tnl information: %v", err)
		return
	}
	g.XnLog.Debugln("Send DC QoS Flow per TNL Information to XN")

	g.dlTeidToUe.Store(hex.EncodeToString(xnUe.GetDlTeid()), xnUe)
	g.XnLog.Debugf("Stored XN UE %s with DL TEID %s to dlTeidToUe", xnUe.GetIMSI(), hex.EncodeToString(xnUe.GetDlTeid()))

	g.imsiTodlTeidAndUeType.Store(imsi, dlTeidAndUeType{
		dlTeid: xnUe.GetDlTeid(),
		ueType: constant.UE_TYPE_XN,
	})

	g.markImsiReady(imsi)
	g.XnLog.Debugf("Sent DL TEID %s to imsiTodlTeidAndUeType", hex.EncodeToString(xnUe.GetDlTeid()))
}

func xnPduSessionResourceModifyIndicationProcessor(g *Gnb, conn net.Conn, imsi string, msg *message.PDUSessionResourceModifyIndication, ngapRaw []byte) {
	if xnReleaseUeProcessor(g, conn, imsi) {
		g.XnLog.Infof("XnUe released for imsi: %s", imsi)

		if err := g.writeXnDcResponse(conn, imsi, ngapRaw, false); err != nil {
			g.XnLog.Warnf("Error write ngap pdu: %v", err)
			return
		}
		g.XnLog.Debugln("Send NGAP PDU Session Resource Modify Indication to XN")

		return
	}

	if msg.PDUSessionResourceModifyListModInd == nil {
		g.XnLog.Warnf("Error pdu session resource modify indication: missing mandatory IE")
		return
	}

	itemIndex := -1
	for i, item := range msg.PDUSessionResourceModifyListModInd.List {
		if item.PDUSessionID != nil && item.PDUSessionID.Value == constant.PDU_SESSION_ID {
			itemIndex = i
			break
		}
	}
	if itemIndex == -1 || msg.PDUSessionResourceModifyListModInd.List[itemIndex].PDUSessionResourceModifyIndicationTransfer == nil {
		g.XnLog.Warnf("Error pdu session resource modify indication: pdu session %d not found", constant.PDU_SESSION_ID)
		return
	}

	var pduSessionResourceModifyIndicationTransfer ie.PDUSessionResourceModifyIndicationTransfer
	if err := ie.UnmarshalBinary(*msg.PDUSessionResourceModifyListModInd.List[itemIndex].PDUSessionResourceModifyIndicationTransfer, &pduSessionResourceModifyIndicationTransfer); err != nil {
		g.XnLog.Warnf("Error unmarshal pdu session resource modify indication transfer: %v", err)
		return
	}
	g.XnLog.Tracef("Get PDUSessionResourceModifyIndicationTransfer: %+v", pduSessionResourceModifyIndicationTransfer)

	dlTeid, err := g.teidGenerator.AllocateTeid()
	if err != nil {
		g.XnLog.Warnf("Error allocate dl teid: %v", err)
		return
	}
	xnUe := NewXnUe(imsi, dlTeid, nil)
	g.xnUeConns.Store(xnUe, struct{}{})
	g.XnLog.Debugf("Allocated DLTEID for XnUe: %s", hex.EncodeToString(xnUe.GetDlTeid()))

	// DC QoS Flow per TNL Information
	dcQosFlowPerTNLInformationItem := buildDCQosFlowPerTNLInformationItem(xnUe.GetDlTeid(), g.ranN3Ip)

	// Additional DL QoS Flow per TNL Information
	pduSessionResourceModifyIndicationTransfer.AdditionalDLQosFlowPerTNLInformation = &ie.QosFlowPerTNLInformationList{
		List: []ie.QosFlowPerTNLInformationItem{dcQosFlowPerTNLInformationItem},
	}

	pduSessionResourceModifyIndicationTransferMarshal, err := ie.MarshalBinary(&pduSessionResourceModifyIndicationTransfer)
	if err != nil {
		g.XnLog.Warnf("Error marshal pdu session resource modify indication transfer: %v", err)
		return
	}

	transfer := aper.OctetString(pduSessionResourceModifyIndicationTransferMarshal)
	msg.PDUSessionResourceModifyListModInd.List[itemIndex].PDUSessionResourceModifyIndicationTransfer = &transfer
	g.XnLog.Tracef("Get PDUSessionResourceModifyIndicationTransfer: %+v", pduSessionResourceModifyIndicationTransfer)

	ngapPdu, err := msg.MarshalBinary()
	if err != nil {
		g.XnLog.Warnf("Error encode ngap pdu: %v", err)
		return
	}

	if err := g.writeXnDcResponse(conn, imsi, ngapPdu, true); err != nil {
		g.XnLog.Warnf("Error write ngap pdu: %v", err)
		return
	}
	g.XnLog.Debugln("Send NGAP PDU Session Resource Modify Indication to XN")
}

func xnPduSessionResourceModifyConfirmProcessor(g *Gnb, conn net.Conn, imsi string, msg *message.PDUSessionResourceModifyConfirm) {
	if msg.PDUSessionResourceModifyListModCfm == nil {
		g.XnLog.Warnf("Error pdu session resource modify confirm: missing mandatory IE")
		return
	}

	var pduSessionResourceModifyConfirmTransferRaw *aper.OctetString
	for _, pduSessionResourceModifyItem := range msg.PDUSessionResourceModifyListModCfm.List {
		if pduSessionResourceModifyItem.PDUSessionID != nil && pduSessionResourceModifyItem.PDUSessionID.Value == constant.PDU_SESSION_ID {
			pduSessionResourceModifyConfirmTransferRaw = pduSessionResourceModifyItem.PDUSessionResourceModifyConfirmTransfer
		}
	}
	if pduSessionResourceModifyConfirmTransferRaw == nil {
		g.XnLog.Warnf("Error pdu session resource modify confirm: pdu session %d not found", constant.PDU_SESSION_ID)
		return
	}

	pduSessionResourceModifyConfirmTransfer := ie.PDUSessionResourceModifyConfirmTransfer{}
	if err := ie.UnmarshalBinary(*pduSessionResourceModifyConfirmTransferRaw, &pduSessionResourceModifyConfirmTransfer); err != nil {
		g.XnLog.Warnf("Error unmarshal pdu session resource modify confirm transfer: %v", err)
		return
	}
	g.XnLog.Tracef("Get PDUSessionResourceModifyConfirmTransfer: %+v", pduSessionResourceModifyConfirmTransfer)

	var xnUe *XnUe

	g.xnUeConns.Range(func(key, value interface{}) bool {
		if key.(*XnUe).GetIMSI() == imsi {
			xnUe = key.(*XnUe)
			return false
		}
		return true
	})

	if xnUe == nil {
		g.XnLog.Warnf("XnUe not found for imsi: %s", imsi)
		return
	}

	if pduSessionResourceModifyConfirmTransfer.ULNGUUPTNLInformation != nil {
		if gtpTunnel, ok := pduSessionResourceModifyConfirmTransfer.ULNGUUPTNLInformation.Choice.(*ie.GTPTunnel); ok && gtpTunnel.GTPTEID != nil {
			g.recordUlEndpoint(&xnUe.ulEndpoint, gtpTunnel.GTPTEID.Value, gtpTunnel.TransportLayerAddress)
		}
	}

	xnPdu := NewXnPdu(imsi, []byte{})
	xnPduBytes, err := xnPdu.Marshal()
	if err != nil {
		g.XnLog.Warnf("Error marshal xn pdu: %v", err)
		return
	}

	n, err := conn.Write(xnPduBytes)
	if err != nil {
		g.XnLog.Warnf("Error write ngap pdu: %v", err)
		return
	}
	g.XnLog.Tracef("Sent %d bytes of NGAP PDU Session Resource Modify Confirm to XN", n)
	g.XnLog.Debugln("Send NGAP PDU Session Resource Modify Confirm to XN")

	g.dlTeidToUe.Store(hex.EncodeToString(xnUe.GetDlTeid()), xnUe)
	g.XnLog.Debugf("Stored XN UE %s with DL TEID %s to dlTeidToUe", xnUe.GetIMSI(), hex.EncodeToString(xnUe.GetDlTeid()))

	g.imsiTodlTeidAndUeType.Store(imsi, dlTeidAndUeType{
		dlTeid: xnUe.GetDlTeid(),
		ueType: constant.UE_TYPE_XN,
	})
	g.markImsiReady(imsi)
	g.XnLog.Debugf("Sent DL TEID %s to imsiTodlTeidAndUeType", hex.EncodeToString(xnUe.GetDlTeid()))
}

func xnReleaseUeProcessor(g *Gnb, conn net.Conn, imsi string) bool {
	var xnUe *XnUe

	g.xnUeConns.Range(func(key, value interface{}) bool {
		if key.(*XnUe).GetIMSI() == imsi {
			xnUe = key.(*XnUe)
			return false
		}
		return true
	})

	if xnUe == nil {
		return false
	}

	g.dlTeidToUe.Delete(hex.EncodeToString(xnUe.GetDlTeid()))
	g.XnLog.Debugf("Deleted XN UE %s with DL TEID %s from dlTeidToUe", xnUe.GetIMSI(), hex.EncodeToString(xnUe.GetDlTeid()))

	g.addressToUe.Delete(xnUe.GetDataPlaneAddress().String())
	g.XnLog.Debugf("Deleted XN UE %s with data plane address %s from addressToUe", xnUe.GetIMSI(), xnUe.GetDataPlaneAddress().String())

	if err := xnUe.Release(g.teidGenerator); err != nil {
		g.XnLog.Warnf("Error releasing XN UE: %v", err)
	}
	g.XnLog.Debugf("Released XN UE %s with DL TEID %s", xnUe.GetIMSI(), hex.EncodeToString(xnUe.GetDlTeid()))

	g.xnUeConns.Delete(xnUe)
	g.XnLog.Debugf("Deleted XN UE %s from xnUeConns", xnUe.GetIMSI())

	return true
}
