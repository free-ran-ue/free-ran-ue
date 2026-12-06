package gnb

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	loggergo "github.com/Alonza0314/logger-go/v2"
	loggergoModel "github.com/Alonza0314/logger-go/v2/model"
	consoleModel "github.com/free-ran-ue/free-ran-ue/v2/console/model"
	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free-ran-ue/util"
	nasMessage "github.com/free5gc/nas/message"
	"github.com/free5gc/ngap/ie"
	"github.com/free5gc/ngap/message"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/sctp"
	"github.com/gin-gonic/gin"
)

type dlTeidAndUeType struct {
	dlTeid []byte
	ueType constant.UeType
}

type xnInterface struct {
	enable       bool
	xnListenIp   string
	xnListenPort int
	xnDialIp     string
	xnDialPort   int
}

type api struct {
	ip   string
	port int

	router *gin.Engine
	server *http.Server
}

type Gnb struct {
	amfN2Ip string
	ranN2Ip string
	upfN3Ip string
	ranN3Ip string

	ranControlPlaneIp string
	ranDataPlaneIp    string

	amfN2Port int
	ranN2Port int
	upfN3Port int
	ranN3Port int

	ranControlPlanePort int
	ranDataPlanePort    int

	n2Conn *sctp.SCTPConn
	n3Conn *net.UDPConn
	// upfFallbackAddr is the configured upfN3Ip:upfN3Port used by a UE that
	// has no UL NG-U UP TNL address.
	upfFallbackAddr *net.UDPAddr
	// n3Sources are the UPF addresses downlink GTP-U is accepted from.
	n3Sources n3SourceFilter

	gnbId   []byte
	gnbName string

	plmnId ie.PLMNIdentity
	tai    ie.TAI
	snssai ie.SNSSAI

	staticNrdc bool

	xnInterface

	ranControlPlaneListener *net.Listener
	ranDataPlaneServer      *net.UDPConn
	xnListener              *net.Listener

	ranUeConns            sync.Map // ranUeId -> *RanUe
	xnUeConns             sync.Map // *XnUe -> struct{}
	dlTeidToUe            sync.Map // dlTeid -> *(Ran/Xn)Ue
	addressToUe           sync.Map // UDP address -> *(Ran/Xn)Ue
	imsiTodlTeidAndUeType sync.Map // imsi -> dlTeidAndUeType
	imsiReadyChans        sync.Map // imsi -> chan struct{}
	pendingHandoverUes    sync.Map // imsi -> *RanUe
	handoverOutUes        sync.Map // imsi -> *RanUe

	gtpChannel chan gtpUplinkPacket

	ranUeNgapIdGenerator *RanUeNgapIdGenerator
	teidGenerator        *TeidGenerator

	*ngapDispatcher

	api

	*logger.GnbLogger
}

func NewGnb(config *model.GnbConfig, gnbLogger *logger.GnbLogger) *Gnb {
	gnbId, err := hex.DecodeString(config.Gnb.GnbId)
	if err != nil {
		gnbLogger.CfgLog.Errorf("Error decoding gnbId to bytes: %v", err)
		return nil
	}

	plmnId, err := util.PlmnIdToNgap(models.PlmnId{
		Mcc: config.Gnb.PlmnId.Mcc,
		Mnc: config.Gnb.PlmnId.Mnc,
	})
	if err != nil {
		gnbLogger.CfgLog.Errorf("Error converting plmnId to ngap: %v", err)
		return nil
	}

	tai, err := util.TaiToNgap(models.Tai{
		Tac: config.Gnb.Tai.Tac,
		PlmnId: &models.PlmnId{
			Mcc: config.Gnb.Tai.BroadcastPlmnId.Mcc,
			Mnc: config.Gnb.Tai.BroadcastPlmnId.Mnc,
		},
	})
	if err != nil {
		gnbLogger.CfgLog.Errorf("Error converting tai to ngap: %v", err)
		return nil
	}

	sstInt, err := strconv.Atoi(config.Gnb.Snssai.Sst)
	if err != nil {
		gnbLogger.CfgLog.Errorf("Error converting sst to int: %v", err)
		return nil
	}
	snssai, err := util.SNssaiToNgap(models.Snssai{
		Sst: int32(sstInt),
		Sd:  config.Gnb.Snssai.Sd,
	})
	if err != nil {
		gnbLogger.CfgLog.Errorf("Error converting snssai to ngap: %v", err)
		return nil
	}

	return &Gnb{
		amfN2Ip:           config.Gnb.AmfN2Ip,
		ranN2Ip:           config.Gnb.RanN2Ip,
		upfN3Ip:           config.Gnb.UpfN3Ip,
		ranN3Ip:           config.Gnb.RanN3Ip,
		ranControlPlaneIp: config.Gnb.RanControlPlaneIp,
		ranDataPlaneIp:    config.Gnb.RanDataPlaneIp,

		amfN2Port:           config.Gnb.AmfN2Port,
		ranN2Port:           config.Gnb.RanN2Port,
		upfN3Port:           config.Gnb.UpfN3Port,
		ranN3Port:           config.Gnb.RanN3Port,
		ranControlPlanePort: config.Gnb.RanControlPlanePort,
		ranDataPlanePort:    config.Gnb.RanDataPlanePort,

		gnbId:   gnbId,
		gnbName: config.Gnb.GnbName,

		plmnId: plmnId,
		tai:    tai,
		snssai: snssai,

		staticNrdc: config.Gnb.StaticNrdc,
		xnInterface: xnInterface{
			enable:       config.Gnb.XnInterface.Enable,
			xnListenIp:   config.Gnb.XnInterface.XnListenIp,
			xnListenPort: config.Gnb.XnInterface.XnListenPort,
			xnDialIp:     config.Gnb.XnInterface.XnDialIp,
			xnDialPort:   config.Gnb.XnInterface.XnDialPort,
		},

		ranUeConns:            sync.Map{},
		xnUeConns:             sync.Map{},
		dlTeidToUe:            sync.Map{},
		addressToUe:           sync.Map{},
		imsiTodlTeidAndUeType: sync.Map{},
		imsiReadyChans:        sync.Map{},
		pendingHandoverUes:    sync.Map{},
		handoverOutUes:        sync.Map{},

		ranUeNgapIdGenerator: NewRanUeNgapIdGenerator(),
		teidGenerator:        NewTeidGenerator(),

		ngapDispatcher: &ngapDispatcher{},

		api: api{
			ip:   config.Gnb.Api.Ip,
			port: config.Gnb.Api.Port,

			router: nil,
			server: nil,
		},

		GnbLogger: gnbLogger,
	}
}

func (g *Gnb) Start(ctx context.Context) error {
	g.RanLog.Infoln("Starting GNB")

	if err := g.connectToAmf(); err != nil {
		g.SctpLog.Errorf("Error connecting to AMF: %v", err)
		return err
	}

	if err := g.setupN2(); err != nil {
		g.NgapLog.Errorf("Error setting up N2: %v", err)
		if err := g.n2Conn.Close(); err != nil {
			g.SctpLog.Errorf("Error closing N2 connection: %v", err)
		}
		return err
	}

	if err := g.connectToUpf(); err != nil {
		g.GtpLog.Errorf("Error connecting to UPF: %v", err)
		if err := g.n2Conn.Close(); err != nil {
			g.SctpLog.Errorf("Error closing N2 connection: %v", err)
		}
		return err
	}

	if g.xnInterface.enable {
		if err := g.startXnListener(); err != nil {
			g.XnLog.Errorf("Error starting XN listener: %v", err)
			close(g.gtpChannel)
			if err := g.n3Conn.Close(); err != nil {
				g.GtpLog.Errorf("Error closing N3 connection: %v", err)
			}
			if err := g.n2Conn.Close(); err != nil {
				g.SctpLog.Errorf("Error closing N2 connection: %v", err)
			}
			return err
		}
	}

	go g.ngapDispatcher.start(g)

	if err := g.startRanControlPlaneListener(); err != nil {
		g.RanLog.Errorf("Error starting ran control plane listener: %v", err)

		if err := (*g.xnListener).Close(); err != nil {
			g.XnLog.Errorf("Error closing XN listener: %v", err)
		}

		close(g.gtpChannel)
		if err := g.n3Conn.Close(); err != nil {
			g.GtpLog.Errorf("Error closing N3 connection: %v", err)
		}
		if err := g.n2Conn.Close(); err != nil {
			g.SctpLog.Errorf("Error closing N2 connection: %v", err)
		}
		return err
	}

	if err := g.startRanDataPlaneServer(); err != nil {
		g.RanLog.Errorf("Error starting ran data plane listener: %v", err)
		if err := (*g.ranControlPlaneListener).Close(); err != nil {
			g.RanLog.Errorf("Error closing ran control plane listener: %v", err)
		}
		if err := (*g.xnListener).Close(); err != nil {
			g.XnLog.Errorf("Error closing XN listener: %v", err)
		}
		close(g.gtpChannel)
		if err := g.n3Conn.Close(); err != nil {
			g.GtpLog.Errorf("Error closing N3 connection: %v", err)
		}
		if err := g.n2Conn.Close(); err != nil {
			g.SctpLog.Errorf("Error closing N2 connection: %v", err)
		}
		return err
	}

	g.startGtpProcessor(ctx)

	go g.startDataPlaneProcessor()

	go func() {
		if !g.xnInterface.enable {
			return
		}

		for {
			conn, err := (*g.xnListener).Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				g.XnLog.Errorf("Error accepting XN connection: %v", err)
				continue
			}
			g.XnLog.Infof("New XN connection accepted from: %v", conn.RemoteAddr())
			go xnInterfaceProcessor(conn, g)
		}
	}()

	go func() {
		for {
			conn, err := (*g.ranControlPlaneListener).Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				g.RanLog.Errorf("Error accepting UE connection: %v", err)
				continue
			}
			g.RanLog.Infof("New UE connection accepted from: %v", conn.RemoteAddr())
			go g.handleNewRanConnection(ctx, conn)
		}
	}()

	g.startApiServer()

	g.RanLog.Infoln("GNB started")
	return nil
}

func (g *Gnb) Stop() {
	g.RanLog.Infoln("Stopping GNB")

	g.stopApiServer()

	if err := g.ranDataPlaneServer.Close(); err != nil {
		g.RanLog.Errorf("Error stopping ran data plane listener: %v", err)
		return
	}
	g.RanLog.Debugln("ran data plane listener stopped")
	g.RanLog.Tracef("ran data plane listener stopped at %s:%d", g.ranDataPlaneIp, g.ranDataPlanePort)

	if err := (*g.ranControlPlaneListener).Close(); err != nil {
		g.RanLog.Errorf("Error stopping gNB: %v", err)
		return
	}
	g.RanLog.Debugln("gNB listener stopped")
	g.RanLog.Tracef("gNB listener stopped at %s:%d", g.ranControlPlaneIp, g.ranControlPlanePort)

	if g.xnInterface.enable {
		if err := (*g.xnListener).Close(); err != nil {
			g.XnLog.Errorf("Error closing XN listener: %v", err)
		}
		g.XnLog.Debugln("XN listener stopped")
		g.XnLog.Tracef("XN listener stopped at %s:%d", g.xnInterface.xnListenIp, g.xnInterface.xnListenPort)
	}

	var wg sync.WaitGroup
	g.ranUeConns.Range(func(key, value interface{}) bool {
		wg.Add(1)
		go func(ranUe *RanUe) {
			defer wg.Done()
			if ranUe, ok := key.(*RanUe); ok {
				g.RanLog.Tracef("UE %v still in connection", ranUe.GetN1Conn().RemoteAddr())
				if err := ranUe.GetN1Conn().Close(); err != nil {
					g.RanLog.Errorf("Error closing UE connection: %v", err)
				}
			}
			g.RanLog.Debugf("Closed UE connection from: %v", ranUe.GetN1Conn().RemoteAddr())
		}(value.(*RanUe))
		return true
	})
	wg.Wait()

	close(g.gtpChannel)
	g.GtpLog.Debugln("GTP channel closed")

	if err := g.n3Conn.Close(); err != nil {
		g.RanLog.Errorf("Error stopping N3 connection: %v", err)
		return
	}
	g.GtpLog.Tracef("N3 connection closed at %s:%d", g.ranN3Ip, g.ranN3Port)
	g.GtpLog.Debugln("N3 connection closed")

	if err := g.n2Conn.Close(); err != nil {
		g.SctpLog.Errorf("Error stopping N2 connection: %v", err)
		return
	}
	g.SctpLog.Tracef("N2 connection closed at %s:%d", g.ranN2Ip, g.ranN2Port)
	g.SctpLog.Debugln("N2 connection closed")

	g.RanLog.Infoln("GNB stopped")
}

func (g *Gnb) connectToAmf() error {
	g.RanLog.Infoln("Connecting to AMF")

	amfAddr, gnbAddr, err := getAmfAndGnbSctpN2Addr(g.amfN2Ip, g.ranN2Ip, g.amfN2Port, g.ranN2Port)
	if err != nil {
		return err
	}
	g.SctpLog.Tracef("AMF N2 address: %v", amfAddr.String())
	g.SctpLog.Tracef("GNB N2 address: %v", gnbAddr.String())

	conn, err := sctp.DialSCTP("sctp", gnbAddr, amfAddr)
	if err != nil {
		return fmt.Errorf("error connecting to AMF: %v", err)
	}
	g.SctpLog.Debugln("Dial SCTP to AMF success")

	info, err := conn.GetDefaultSentParam()
	if err != nil {
		return err
	}
	g.SctpLog.Tracef("N2 connection default sent param: %+v", info)

	info.PPID = constant.NGAP_PPID
	if err := conn.SetDefaultSentParam(info); err != nil {
		return fmt.Errorf("error setting default sent param: %v", err)
	}

	g.n2Conn = conn

	g.RanLog.Infof("Connected to AMF: %v", amfAddr.String())
	return nil
}

func (g *Gnb) connectToUpf() error {
	g.RanLog.Infoln("Connecting to UPF")
	upfAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(g.upfN3Ip, strconv.Itoa(g.upfN3Port)))
	if err != nil {
		return fmt.Errorf("error resolving UPF N3 IP address: %v", err)
	}

	ranAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(g.ranN3Ip, strconv.Itoa(g.ranN3Port)))
	if err != nil {
		return fmt.Errorf("error resolving RAN N3 IP address: %v", err)
	}

	// The N3 socket is not bound to a peer: each PDU session sends uplink to
	// the UPF endpoint of its own UL NG-U UP TNL Information (TS 38.413
	// 8.2.1.2), while downlink may arrive from multiple UPFs.
	conn, err := net.ListenUDP("udp", ranAddr)
	if err != nil {
		return fmt.Errorf("error listening on N3: %v", err)
	}
	g.GtpLog.Debugln("Listen UDP for N3 success")

	g.n3Conn = conn
	g.upfFallbackAddr = upfAddr
	g.n3Sources.Add(upfAddr.IP)
	g.RanLog.Infof("N3 listening on %v, fallback UPF: %v", conn.LocalAddr().String(), upfAddr.String())
	return nil
}

func (g *Gnb) setupN2() error {
	g.RanLog.Infoln("Setting up N2")

	request, err := getNgapSetupRequest(g.gnbId, g.gnbName, g.plmnId, g.tai, g.snssai)
	if err != nil {
		return fmt.Errorf("error getting NGAP setup request: %v", err)
	}
	g.NgapLog.Tracef("NGAP setup request: %+v", request)

	n, err := g.n2Conn.Write(request)
	if err != nil {
		return fmt.Errorf("error sending NGAP setup request: %v", err)
	}
	g.NgapLog.Tracef("Sent %d bytes of NGAP setup request", n)
	g.NgapLog.Debugln("Sent NGAP setup request to AMF")

	responseRaw := make([]byte, 2048)
	n, err = g.n2Conn.Read(responseRaw)
	if err != nil {
		return fmt.Errorf("error reading NGAP setup response: %v", err)
	}
	g.NgapLog.Tracef("NGAP setup responseRaw: %+v", responseRaw[:n])

	response, err := message.Parse(responseRaw[:n])
	if err != nil {
		return fmt.Errorf("error decoding NGAP setup response: %v", err)
	}
	g.NgapLog.Tracef("NGAP setup response: %+v", response)
	g.NgapLog.Debugln("Received NGAP setup response from AMF")

	if _, ok := response.(*message.NGSetupResponse); !ok {
		return fmt.Errorf("error NGAP setup response: %+v", response)
	}

	g.NgapLog.Infoln("============= gNB Info =============")

	g.NgapLog.Infof("gNB ID: %s, name: %s", hex.EncodeToString(g.gnbId), g.gnbName)

	plmnId := util.PlmnIdToModels(g.plmnId)
	g.NgapLog.Infof("PLMN ID: %v", plmnId)

	tai := util.TaiToModels(g.tai)
	g.NgapLog.Infof("TAC: %v, broadcast PLMN ID: %v", tai.Tac, tai.PlmnId)

	snssai := util.SNssaiToModels(g.snssai)
	g.NgapLog.Infof("SST: %v, SD: %v", snssai.Sst, snssai.Sd)

	g.NgapLog.Infoln("====================================")

	g.RanLog.Infoln("N2 setup complete")
	return nil
}

func (g *Gnb) setupN1(ranUe *RanUe, ueRegistrationRequest []byte) error {
	g.RanLog.Infoln("Setting up N1")

	// ue initialization
	if err := g.processUeInitialization(ranUe, ueRegistrationRequest); err != nil {
		return fmt.Errorf("error process ue initialization: %v", err)
	}

	// pdu session establishment
	dlTeid, err := g.teidGenerator.AllocateTeid()
	if err != nil {
		return fmt.Errorf("error allocate dl teid: %v", err)
	}
	ranUe.SetDlTeid(dlTeid)
	if err := g.processUePduSessionEstablishment(ranUe); err != nil {
		return err
	}

	g.dlTeidToUe.Store(hex.EncodeToString(ranUe.GetDlTeid()), ranUe)
	g.GtpLog.Debugf("Stored RAN UE %s with DL TEID %s to dlTeidToUe", ranUe.GetMobileIdentityIMSI(), hex.EncodeToString(ranUe.GetDlTeid()))

	g.imsiTodlTeidAndUeType.Store(ranUe.GetMobileIdentityIMSI(), dlTeidAndUeType{
		dlTeid: ranUe.GetDlTeid(),
		ueType: constant.UE_TYPE_RAN,
	})

	g.markImsiReady(ranUe.GetMobileIdentityIMSI())
	g.GtpLog.Debugf("Sent DL TEID %s to imsiTodlTeidAndUeType", hex.EncodeToString(ranUe.GetDlTeid()))

	g.RanLog.Infof("UE %s N1 setup complete", ranUe.GetMobileIdentityIMSI())
	return nil
}

func (g *Gnb) startGtpProcessor(ctx context.Context) {
	g.GtpLog.Infoln("Starting GTP processor")

	g.gtpChannel = make(chan gtpUplinkPacket)

	go forwardGtpPacketToN3Conn(ctx, g.n3Conn, g.gtpChannel, g.GnbLogger)
	g.GtpLog.Debugln("Forward GTP packet to N3 connection started")

	go receiveGtpPacketFromN3Conn(ctx, g.n3Conn, g.ranDataPlaneServer, g.GnbLogger, &g.dlTeidToUe, &g.n3Sources)
	g.GtpLog.Debugln("Receive GTP packet from N3 connection started")

	g.GtpLog.Infoln("GTP processor started")
}

func (g *Gnb) startXnListener() error {
	g.XnLog.Infoln("Starting XN listener")

	listener, err := net.Listen("tcp", fmt.Sprintf("%s:%d", g.xnInterface.xnListenIp, g.xnInterface.xnListenPort))
	if err != nil {
		return err
	}
	g.xnListener = &listener

	g.XnLog.Infoln("============= XN Info ==============")
	g.XnLog.Infof("XN access address: %s:%d", g.xnInterface.xnListenIp, g.xnInterface.xnListenPort)
	g.XnLog.Infoln("====================================")

	g.XnLog.Infoln("XN listener started")
	return nil
}

func (g *Gnb) startRanControlPlaneListener() error {
	g.RanLog.Infoln("Starting RAN control plane listener")

	listener, err := net.Listen("tcp", fmt.Sprintf("%s:%d", g.ranControlPlaneIp, g.ranControlPlanePort))
	if err != nil {
		return err
	}
	g.ranControlPlaneListener = &listener

	g.RanLog.Infoln("====== RAN Control Plane Info ======")
	g.RanLog.Infof("RAN Control Plane access address: %s:%d", g.ranControlPlaneIp, g.ranControlPlanePort)
	g.RanLog.Infoln("====================================")

	g.RanLog.Infoln("RAN control plane listener started")
	return nil
}

func (g *Gnb) startRanDataPlaneServer() error {
	g.RanLog.Infoln("Starting RAN data plane server")

	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(g.ranDataPlaneIp), Port: g.ranDataPlanePort})
	if err != nil {
		return err
	}
	g.ranDataPlaneServer = conn

	g.RanLog.Infoln("======= RAN Data Plane Info ========")
	g.RanLog.Infof("RAN Data Plane access address: %s:%d", g.ranDataPlaneIp, g.ranDataPlanePort)
	g.RanLog.Infoln("====================================")

	g.RanLog.Infoln("RAN data plane server started")
	return nil
}

func (g *Gnb) handleNewRanConnection(ctx context.Context, conn net.Conn) {
	buffer := make([]byte, 1024)
	n, err := conn.Read(buffer)
	if err != nil {
		g.RanLog.Errorf("Error reading first message from UE %v: %v", conn.RemoteAddr(), err)
		if closeErr := conn.Close(); closeErr != nil {
			g.RanLog.Errorf("Error closing UE connection: %v", closeErr)
		}
		return
	}
	firstMessage := make([]byte, n)
	copy(firstMessage, buffer[:n])

	if strings.HasPrefix(string(firstMessage), constant.UE_HANDOVER_COMPLETE) {
		imsi, uplinkNas := parseHandoverComplete(firstMessage)
		g.handleHandoverInConnection(ctx, conn, imsi, uplinkNas)
		return
	}

	ranUe, err := NewRanUe(conn, g.ranUeNgapIdGenerator)
	if err != nil {
		g.RanLog.Errorf("Error creating RAN UE: %v", err)
		if closeErr := conn.Close(); closeErr != nil {
			g.RanLog.Errorf("Error closing UE connection: %v", closeErr)
		}
		return
	}
	if g.staticNrdc {
		ranUe.ActivateNrdc()
	}

	g.ranUeConns.Store(ranUe.GetRanUeId(), ranUe)
	g.handleRanConnection(ctx, ranUe, firstMessage)
}

func (g *Gnb) handleRanConnection(ctx context.Context, ranUe *RanUe, registrationRequest []byte) {
	defer g.closeRanConnection(ranUe)

	if err := g.setupN1(ranUe, registrationRequest); err != nil {
		g.RanLog.Errorf("Error setting up N1: %v", err)
		return
	}
	g.GtpLog.Debugf("DL TEID: %s, UL TEID: %s", hex.EncodeToString(ranUe.GetDlTeid()), hex.EncodeToString(ranUe.GetUlTeid()))

	g.waitUeRelease(ctx, ranUe)
}

// waitUeRelease serves a connected UE until it leaves this gNB. Every NAS message from the UE is relayed to the AMF
// (e.g. deregistration request, mobility registration update), and the NAS messages from the AMF are relayed to the
// UE by the NGAP dispatcher. The UE leaves when the AMF releases its UE context, or when it closes its connection:
// after a handover, or after its deregistration, which the AMF follows with the UE context release.
func (g *Gnb) waitUeRelease(ctx context.Context, ranUe *RanUe) {
	imsi := ranUe.GetMobileIdentityIMSI()
	g.RanLog.Infof("UE %s connected, relaying its NAS messages", imsi)

	relayDone := make(chan error, 1)
	go func() { relayDone <- g.relayConnectedUplinkNas(ranUe) }()

	select {
	case <-ranUe.GetUeContextReleaseCompleteChan():
		g.RanLog.Infof("UE %s context released by AMF", imsi)
	case err := <-relayDone:
		if ranUe.GetHandoverState() == HandoverStateHandedOut {
			g.RanLog.Infof("UE %s left by handover", imsi)
			return
		}
		g.RanLog.Debugf("UE %s connection closed: %v", imsi, err)
		if err := util.WaitComplete(ranUe.GetUeContextReleaseCompleteChan(), 10*time.Second); err != nil {
			g.RanLog.Errorf("UE %s closed its connection without UE context release: %v", imsi, err)
			return
		}
		g.RanLog.Infof("UE %s N1 released", imsi)
	case <-ctx.Done():
	}
}

func (g *Gnb) closeRanConnection(ranUe *RanUe) {
	if err := ranUe.GetN1Conn().Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		g.RanLog.Errorf("Error closing UE connection: %v", err)
	}
	g.RanLog.Infof("Closed UE connection from: %v", ranUe.GetN1Conn().RemoteAddr())
	// a handed out UE is released by its handover procedure, after the release of the UE at this gNB (Xn UE context
	// release or UE context release command), which still has to find the UE
	if ranUe.GetHandoverState() == HandoverStateHandedOut {
		return
	}
	g.releaseUeLocally(ranUe)
}

func (g *Gnb) startDataPlaneProcessor() {
	buffer := make([]byte, 4096)
	for {
		n, ueAddress, err := g.ranDataPlaneServer.ReadFromUDP(buffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				g.RanLog.Infoln("RAN data plane server closed")
				return
			}
			g.RanLog.Warnf("Error reading from RAN data plane server: %v", err)
			continue
		}
		g.RanLog.Tracef("Received %d bytes of data from UE: %+v", n, buffer[:n])
		g.RanLog.Tracef("Received %d bytes of data from UE", n)

		tmp := make([]byte, n)
		copy(tmp, buffer[:n])
		if n > len(constant.UE_DATA_PLANE_INITIAL_PACKET) && string(tmp[:len(constant.UE_DATA_PLANE_INITIAL_PACKET)]) == constant.UE_DATA_PLANE_INITIAL_PACKET {
			go g.handleUeDataPlaneInitialPacket(ueAddress, string(tmp[len(constant.UE_DATA_PLANE_INITIAL_PACKET)+1:n]))
		} else {
			go g.handleUeDataPlanePacket(ueAddress, tmp)
		}
	}
}

func (g *Gnb) markImsiReady(imsi string) {
	chVal, _ := g.imsiReadyChans.LoadOrStore(imsi, make(chan struct{}, 1))
	select {
	case chVal.(chan struct{}) <- struct{}{}:
	default:
	}
}

func (g *Gnb) waitImsiReady(imsi string, timeout time.Duration) error {
	chVal, _ := g.imsiReadyChans.LoadOrStore(imsi, make(chan struct{}, 1))
	defer g.imsiReadyChans.Delete(imsi)

	select {
	case <-chVal.(chan struct{}):
		return nil
	case <-time.After(timeout):
		return fmt.Errorf("timed out waiting for dl teid and ue type of imsi: %s", imsi)
	}
}

func (g *Gnb) handleUeDataPlaneInitialPacket(ueAddress *net.UDPAddr, imsi string) {
	if err := g.waitImsiReady(imsi, 10*time.Second); err != nil {
		g.RanLog.Errorf("No DL TEID and UE type found for IMSI: %s: %v", imsi, err)
		return
	}

	dlTeidAndUeTypeValue, exists := g.imsiTodlTeidAndUeType.Load(imsi)
	if !exists {
		g.RanLog.Errorf("No DL TEID and UE type found for IMSI: %s", imsi)
		return
	}
	dlTeidAndUeTypeInstance := dlTeidAndUeTypeValue.(dlTeidAndUeType)

	g.imsiTodlTeidAndUeType.Delete(imsi)

	ue, exists := g.dlTeidToUe.Load(hex.EncodeToString(dlTeidAndUeTypeInstance.dlTeid))
	if !exists {
		g.RanLog.Warnf("No UE found for DL TEID: %s", hex.EncodeToString(dlTeidAndUeTypeInstance.dlTeid))
		return
	}

	dataPlaneUe, ok := ue.(Ue)
	if !ok {
		g.RanLog.Errorf("Unexpected UE type for DL TEID: %s", hex.EncodeToString(dlTeidAndUeTypeInstance.dlTeid))
		return
	}

	dataPlaneUe.SetDataPlaneAddress(ueAddress)
	g.addressToUe.Store(ueAddress.String(), ue)

	switch dlTeidAndUeTypeInstance.ueType {
	case constant.UE_TYPE_RAN:
		g.RanLog.Infof("Set data plane address %s for UE: %s", ueAddress.String(), dataPlaneUe.GetIMSI())
		// static NR-DC: the secondary tunnel is set up with the PDU session, tell the UE where the secondary gNB data plane is
		if ranUe, ok := ue.(*RanUe); ok && g.staticNrdc && ranUe.IsNrdcActivated() {
			if err := g.sendTunnelUpdate(ranUe, true); err != nil {
				g.RanLog.Warnf("Error turn on static NRDC at UE %s: %v", dataPlaneUe.GetIMSI(), err)
			}
		}
	case constant.UE_TYPE_XN:
		g.XnLog.Infof("Set data plane address %s for UE: %s", ueAddress.String(), dataPlaneUe.GetIMSI())
	}
}

// sendTunnelUpdate tells the UE to turn NR-DC on (with the secondary gNB's RAN data plane address) or off.
func (g *Gnb) sendTunnelUpdate(ranUe *RanUe, on bool) error {
	message := constant.UE_TUNNEL_UPDATE
	if on {
		dcRanDataPlane := ranUe.GetDcRanDataPlane()
		if dcRanDataPlane == nil {
			return fmt.Errorf("no RAN data plane address of the secondary gNB for UE %s", ranUe.GetMobileIdentityIMSI())
		}
		payload, err := json.Marshal(dcRanDataPlane)
		if err != nil {
			return fmt.Errorf("error marshal tunnel update: %v", err)
		}
		message += " " + string(payload)
	}

	n, err := ranUe.GetN1Conn().Write([]byte(message))
	if err != nil {
		return fmt.Errorf("error send tunnel update to UE: %v", err)
	}
	g.RanLog.Tracef("Sent %d bytes of tunnel update to UE", n)
	g.RanLog.Debugf("Send tunnel update (NRDC %v) to UE %s", on, ranUe.GetMobileIdentityIMSI())
	return nil
}

func (g *Gnb) handleUeDataPlanePacket(ueAddress *net.UDPAddr, buffer []byte) {
	ue, exists := g.addressToUe.Load(ueAddress.String())
	if !exists {
		g.RanLog.Warnf("No UE found for data plane address: %s", ueAddress.String())
		return
	}

	dataPlaneUe, ok := ue.(Ue)
	if !ok {
		g.RanLog.Errorf("Unexpected UE type for data plane address: %s", ueAddress.String())
		return
	}

	teid, ip := dataPlaneUe.GetUlTunnel()
	go formatGtpPacketAndWriteToGtpChannel(teid, g.ulDestination(ip), buffer, g.gtpChannel, g.GnbLogger)
}

func (g *Gnb) relayUplinkNas(ranUe *RanUe, label string) error {
	buf := make([]byte, 1024)
	n, err := ranUe.GetN1Conn().Read(buf)
	if err != nil {
		return fmt.Errorf("error receive %s from UE: %v", label, err)
	}
	g.NasLog.Tracef("Received %d bytes of %s from UE", n, label)
	g.NasLog.Debugf("Receive %s from UE", label)

	return g.sendUplinkNas(ranUe, buf[:n], label)
}

// relayConnectedUplinkNas relays every NAS message from a connected UE to the AMF, until the UE connection is closed.
// The messages are security protected, so they are not decoded here.
func (g *Gnb) relayConnectedUplinkNas(ranUe *RanUe) error {
	buf := make([]byte, 1024)
	for {
		n, err := ranUe.GetN1Conn().Read(buf)
		if err != nil {
			return err
		}
		g.NasLog.Tracef("Received %d bytes of uplink NAS from UE %s", n, ranUe.GetMobileIdentityIMSI())
		if err := g.sendUplinkNas(ranUe, buf[:n], "uplink NAS"); err != nil {
			g.NgapLog.Errorf("Error relay uplink NAS of UE %s: %v", ranUe.GetMobileIdentityIMSI(), err)
			continue
		}
		g.NasLog.Infof("Relayed uplink NAS of UE %s to AMF", ranUe.GetMobileIdentityIMSI())
	}
}

func (g *Gnb) sendUplinkNas(ranUe *RanUe, nasPdu []byte, label string) error {
	uplinkNasTransport, err := getUplinkNasTransport(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), g.plmnId, g.tai, nasPdu, g.gnbId)
	if err != nil {
		return fmt.Errorf("error get uplink nas transport: %v", err)
	}
	g.NgapLog.Tracef("Get uplink NAS transport: %+v", uplinkNasTransport)

	if _, err := g.n2Conn.Write(uplinkNasTransport); err != nil {
		return fmt.Errorf("error send uplink nas transport to AMF: %v", err)
	}
	g.NgapLog.Debugf("Sent %s to AMF as uplink NAS transport", label)
	return nil
}

func (g *Gnb) processUeInitialization(ranUe *RanUe, ueRegistrationRequest []byte) error {
	g.RanLog.Infoln("Processing UE initialization")

	// send ue registration request to AMF
	g.NasLog.Tracef("Received %d bytes of UE registration request from UE", len(ueRegistrationRequest))

	gmmMessage, err := nasMessage.ParseGMM(ueRegistrationRequest)
	if err != nil {
		return fmt.Errorf("error decode ue registration request from UE: %v", err)
	}
	registrationRequest, ok := gmmMessage.(*nasMessage.RegReq)
	if !ok {
		return fmt.Errorf("error decode ue registration request from UE: unexpected message type %T", gmmMessage)
	}
	ranUe.SetMobileIdentity5GS(registrationRequest.MobileId5GS)
	ranUe.SetUeSecurityCapabilities(buildUeSecurityCapabilities(registrationRequest.UESecCapability))
	g.NasLog.Debugf("Receive UE %s registration request from UE", ranUe.GetMobileIdentityIMSI())

	ueInitialMessage, err := getInitialUeMessage(ranUe.GetRanUeId(), ueRegistrationRequest, g.plmnId, g.tai, g.gnbId)
	if err != nil {
		return fmt.Errorf("error get initial ue message: %v", err)
	}
	g.NgapLog.Tracef("Get initial UE message: %+v", ueInitialMessage)

	n, err := g.n2Conn.Write(ueInitialMessage)
	if err != nil {
		return fmt.Errorf("error send initial ue message to AMF: %v", err)
	}
	g.NgapLog.Tracef("Sent %d bytes of initial UE message to AMF", n)
	g.NgapLog.Debugln("Sent initial UE message to AMF")

	// wait dispatcher to receive nas authentication request from AMF and send to UE

	if err := g.relayUplinkNas(ranUe, "NAS Authentication Response"); err != nil {
		return err
	}

	// wait dispatcher to receive nas security mode command message from AMF and send to UE

	if err := g.relayUplinkNas(ranUe, "NAS Security Mode Complete"); err != nil {
		return err
	}

	// wait dispatcher to receive ngap initial context setup request from AMF

	if err := g.relayUplinkNas(ranUe, "NAS Registration Complete"); err != nil {
		return err
	}

	// wait dispatcher to receive ue configuration update command message from AMF

	g.RanLog.Infof("UE %s initialized", ranUe.GetMobileIdentityIMSI())
	return nil
}

func (g *Gnb) processUePduSessionEstablishment(ranUe *RanUe) error {
	g.NgapLog.Infof("Processing UE %s PDU session establishment", ranUe.GetMobileIdentityIMSI())

	// receive pdu session establishment request from UE and send to AMF
	if err := g.relayUplinkNas(ranUe, "PDU Session Establishment Request"); err != nil {
		return err
	}

	// wait dispatcher to receive ngap pdu session resource setup request from AMF

	if err := util.WaitComplete(ranUe.GetPduSessionEstablishmentCompleteChan(), 10*time.Second); err != nil {
		return fmt.Errorf("error waiting for pdu session establishment to complete: %v", err)
	}
	g.NgapLog.Infof("UE %s PDU session establishment completed", ranUe.GetMobileIdentityIMSI())
	return nil
}

// bindNrdcXnPeer decides the Xn peer of an NRDC modify of ranUe.
// peer is the Xn dial target carried by the trigger. Activation needs it, except on a static NRDC gNB which uses its config Xn peer.
// On activation the peer is bound to the UE so the following modify confirm and the later deactivation reach the same secondary gNB,
// and the returned rollback restores the previous binding. On deactivation the bound peer is used, and a non-nil peer must match it.
func (g *Gnb) bindNrdcXnPeer(ranUe *RanUe, peer *xnPeer) (xnPeer, func(), error) {
	rollback := func() {}

	if ranUe.IsNrdcActivated() {
		if bound := g.resolveXnPeer(ranUe.GetXnPeer()); peer != nil && *peer != bound {
			return xnPeer{}, rollback, fmt.Errorf("%w: UE %s NRDC secondary gNB is at Xn %s, not %s", errXnPeerMismatch, ranUe.GetMobileIdentityIMSI(), bound, *peer)
		}
	} else {
		if peer == nil && !g.staticNrdc {
			return xnPeer{}, rollback, fmt.Errorf("%w, use %s", errNoXnPeer, constant.API_GNB_UE_NRDC_TARGET)
		}
		previous := ranUe.GetXnPeer()
		ranUe.SetXnPeer(peer)
		rollback = func() { ranUe.SetXnPeer(previous) }
	}

	resolved := g.resolveXnPeer(ranUe.GetXnPeer())
	if resolved.ip == "" || resolved.port == 0 {
		rollback()
		return xnPeer{}, func() {}, fmt.Errorf("%w, use %s", errNoXnPeer, constant.API_GNB_UE_NRDC_TARGET)
	}
	return resolved, rollback, nil
}

// forwardModifyIndicationToSecondary sends the modify indication to the secondary gNB at peer, and returns the indication to send to the AMF.
// accepted reports whether the secondary gNB has processed the indication, after which it holds (or has released) an XnUe for the UE.
// On activation it keeps the secondary gNB's RAN data plane address in ranUe for the tunnel update message.
func (g *Gnb) forwardModifyIndicationToSecondary(ranUe *RanUe, peer xnPeer, indication []byte) (forwarded []byte, accepted bool, err error) {
	activating := !ranUe.IsNrdcActivated()

	forwarded, dcRanDataPlane, err := g.xnPduSessionResourceModifyIndication(peer, ranUe.GetMobileIdentityIMSI(), indication)
	if err != nil {
		g.XnLog.Errorf("Error xn pdu session resource modify indication: %v", err)
		return nil, false, fmt.Errorf("error xn pdu session resource modify indication: %v", err)
	}
	g.XnLog.Tracef("Get pdu session modify indication: %+v", forwarded)

	if activating {
		if dcRanDataPlane == nil {
			return nil, true, fmt.Errorf("secondary gNB did not give its RAN data plane address, it may still hold UE %s from an earlier activation", ranUe.GetMobileIdentityIMSI())
		}
		ranUe.SetDcRanDataPlane(dcRanDataPlane)
	}
	return forwarded, true, nil
}

// processUePduSessionModifyIndication toggles the NRDC state of ranUe, with the Xn peer decided by bindNrdcXnPeer.
func (g *Gnb) processUePduSessionModifyIndication(ranUe *RanUe, peer *xnPeer) (err error) {
	g.NgapLog.Infoln("Processing UE PDU Session Modify Indication")

	secondary, rollback, err := g.bindNrdcXnPeer(ranUe, peer)
	if err != nil {
		return err
	}
	secondaryAccepted := false
	defer func() {
		// once the secondary gNB has accepted the indication it holds an XnUe for the UE, so keep the binding:
		// a late modify confirm from the AMF and the later deactivation must still reach it
		if err != nil && !secondaryAccepted {
			rollback()
		}
	}()
	g.XnLog.Debugf("UE %s NRDC modify uses Xn peer %s", ranUe.GetMobileIdentityIMSI(), secondary)

	pduSessionModifyIndicationTransfer, err := getPDUSessionResourceModifyIndicationTransfer(ranUe.GetDlTeid(), g.ranN3Ip, 1)
	if err != nil {
		return fmt.Errorf("error get pdu session modify indication transfer: %v", err)
	}
	g.NgapLog.Tracef("Get pdu session modify indication transfer: %+v", pduSessionModifyIndicationTransfer)

	// send ngap pdu session resource modify indication to AMF
	pduSessionModifyIndication, err := getPDUSessionResourceModifyIndication(ranUe.GetAmfUeId(), ranUe.GetRanUeId(), constant.PDU_SESSION_ID, pduSessionModifyIndicationTransfer)
	if err != nil {
		return fmt.Errorf("error get pdu session modify indication: %v", err)
	}
	g.NgapLog.Tracef("Get pdu session modify indication: %+v", pduSessionModifyIndication)

	if pduSessionModifyIndication, secondaryAccepted, err = g.forwardModifyIndicationToSecondary(ranUe, secondary, pduSessionModifyIndication); err != nil {
		return err
	}

	n, err := g.n2Conn.Write(pduSessionModifyIndication)
	if err != nil {
		return fmt.Errorf("error send pdu session modify indication to AMF: %v", err)
	}
	g.NgapLog.Tracef("Sent %d bytes of pdu session modify indication to AMF", n)
	g.NgapLog.Debugln("Send PDU Session Modify Indication to AMF")

	// wait dispatcher to receive ngap pdu session resource setup request from AMF
	if err := util.WaitComplete(ranUe.GetPduSessionModifyIndicationCompleteChan(), 10*time.Second); err != nil {
		return fmt.Errorf("error waiting for pdu session modify indication to complete: %v", err)
	}
	g.NgapLog.Infof("UE %s PDU session modify indication completed", ranUe.GetMobileIdentityIMSI())
	return nil
}

// xnPduSessionResourceSetupRequestTransfer sets up static NR-DC at the secondary gNB. It returns the secondary tunnel,
// and the secondary gNB's RAN data plane address for the UE.
func (g *Gnb) xnPduSessionResourceSetupRequestTransfer(peer xnPeer, imsi string, ngapPduSessionResourceSetupRequestRaw []byte) (ie.QosFlowPerTNLInformationItem, *model.TunnelUpdate, error) {
	g.XnLog.Infoln("Processing XN PDU Session Resource Setup Request Transfer")

	var qosFlowPerTNLInformationItem ie.QosFlowPerTNLInformationItem

	respData, err := g.xnRoundTrip(peer, imsi, ngapPduSessionResourceSetupRequestRaw)
	if err != nil {
		return qosFlowPerTNLInformationItem, nil, err
	}

	response, err := parseXnDcResponse(respData)
	if err != nil {
		return qosFlowPerTNLInformationItem, nil, err
	}
	if err := ie.UnmarshalBinary(response.Data, &qosFlowPerTNLInformationItem); err != nil {
		return qosFlowPerTNLInformationItem, nil, fmt.Errorf("error unmarshal qos flow per tnl information item: %v", err)
	}
	g.XnLog.Tracef("Get QoS Flow per TNL Information Item: %+v", qosFlowPerTNLInformationItem)

	dcRanDataPlane := response.tunnelUpdate()
	if dcRanDataPlane == nil {
		return qosFlowPerTNLInformationItem, nil, fmt.Errorf("secondary gNB did not give its RAN data plane address")
	}

	g.XnLog.Infoln("XN PDU Session Resource Setup Request Transfer completed")
	return qosFlowPerTNLInformationItem, dcRanDataPlane, nil
}

// xnPduSessionResourceModifyIndication sends the modify indication to the secondary gNB, and returns the indication to send to the AMF:
// on deactivation (2 -> 1) the same indication as the request, on activation (1 -> 2) the indication with the secondary tunnel.
// On activation it also returns the secondary gNB's RAN data plane address for the UE.
func (g *Gnb) xnPduSessionResourceModifyIndication(peer xnPeer, imsi string, ngapPduSessionResourceModifyIndicationRaw []byte) ([]byte, *model.TunnelUpdate, error) {
	g.XnLog.Infoln("Processing XN PDU Session Resource Modify Indication Transfer")

	respData, err := g.xnRoundTrip(peer, imsi, ngapPduSessionResourceModifyIndicationRaw)
	if err != nil {
		return nil, nil, err
	}

	response, err := parseXnDcResponse(respData)
	if err != nil {
		return nil, nil, err
	}

	g.XnLog.Infoln("XN PDU Session Resource Modify Indication Transfer completed")
	return response.Data, response.tunnelUpdate(), nil
}

func (g *Gnb) xnPduSessionResourceModifyConfirm(peer xnPeer, imsi string, ngapPduSessionResourceModifyConfirmRaw []byte) ([]byte, error) {
	g.XnLog.Infoln("Processing XN PDU Session Resource Modify Confirm")

	if _, err := g.xnRoundTrip(peer, imsi, ngapPduSessionResourceModifyConfirmRaw); err != nil {
		return nil, err
	}

	g.XnLog.Infoln("XN PDU Session Resource Modify Confirm completed")
	return nil, nil
}

func (g *Gnb) startApiServer() {
	g.ApiLog.Infoln("Starting API server")

	gin.DefaultWriter, gin.DefaultErrorWriter = loggergo.NewGinWriter(g.ApiLog), loggergo.NewGinWriter(g.ApiLog)

	g.api.router = util.NewGinRouter(constant.API_PREFIX_GNB, g.initApiRoutes())

	g.api.server = &http.Server{
		Addr:    fmt.Sprintf("%s:%d", g.api.ip, g.api.port),
		Handler: g.api.router,
	}

	go func() {
		if err := g.api.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			g.ApiLog.Errorf("Failed to start API server: %v", err)
		}
	}()

	time.Sleep(500 * time.Millisecond)

	g.ApiLog.Infoln("============= API Info =============")
	g.ApiLog.Infof("API access address: %s:%d", g.api.ip, g.api.port)
	g.ApiLog.Infoln("====================================")

	g.ApiLog.Infoln("API server started")
}

func (g *Gnb) stopApiServer() {
	g.ApiLog.Infoln("Stopping API server")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()

	if err := g.api.server.Shutdown(shutdownCtx); err != nil {
		g.ApiLog.Errorf("Failed to stop API server: %v", err)
	} else {
		g.ApiLog.Infoln("API server stopped successfully")
	}
}

func (g *Gnb) initApiRoutes() util.Routes {
	return util.Routes{
		{
			Name:        "Console GNB Info",
			Method:      constant.API_GNB_INFO_METHOD,
			Pattern:     constant.API_GNB_INFO,
			HandlerFunc: withLogging("Console GNB Info", g.ApiLog, g.handleConsoleGnbInfo),
		},
		{
			Name:        "Console GNB Xn",
			Method:      constant.API_GNB_XN_METHOD,
			Pattern:     constant.API_GNB_XN,
			HandlerFunc: withLogging("Console GNB Xn", g.ApiLog, g.handleConsoleGnbXn),
		},
		{
			Name:        "Console GNB UE NRDC Modify",
			Method:      constant.API_GNB_UE_NRDC_METHOD,
			Pattern:     constant.API_GNB_UE_NRDC,
			HandlerFunc: withLogging("Console GNB UE NRDC Modify", g.ApiLog, g.handleConsoleGnbUeNrdcModify),
		},
		{
			Name:        "Console GNB UE NRDC Modify Target",
			Method:      constant.API_GNB_UE_NRDC_TARGET_METHOD,
			Pattern:     constant.API_GNB_UE_NRDC_TARGET,
			HandlerFunc: withLogging("Console GNB UE NRDC Modify Target", g.ApiLog, g.handleConsoleGnbUeNrdcModifyTarget),
		},
		{
			Name:        "Console GNB UE Handover Target",
			Method:      constant.API_GNB_UE_HANDOVER_TARGET_METHOD,
			Pattern:     constant.API_GNB_UE_HANDOVER_TARGET,
			HandlerFunc: withLogging("Console GNB UE Handover Target", g.ApiLog, g.handleConsoleGnbUeHandoverTarget),
		},
		{
			Name:        "Console GNB UE N2 Handover",
			Method:      constant.API_GNB_UE_N2_HANDOVER_METHOD,
			Pattern:     constant.API_GNB_UE_N2_HANDOVER,
			HandlerFunc: withLogging("Console GNB UE N2 Handover", g.ApiLog, g.handleConsoleGnbUeN2Handover),
		},
	}
}

// withLogging wraps a route's handler so the request is logged exactly once,
// after it completes, with the level derived from the response status code
// the handler wrote (via c.JSON/c.Status).
func withLogging(name string, lg loggergoModel.LoggerInterface, handler gin.HandlerFunc) gin.HandlerFunc {
	return func(c *gin.Context) {
		handler(c)

		status := c.Writer.Status()
		switch {
		case status >= http.StatusInternalServerError:
			lg.Errorf("%s failed (status %d) for %s", name, status, c.ClientIP())
		case status >= http.StatusBadRequest:
			lg.Warnf("%s failed (status %d) for %s", name, status, c.ClientIP())
		default:
			lg.Infof("%s succeeded (status %d) for %s", name, status, c.ClientIP())
		}
	}
}

func (g *Gnb) handleConsoleGnbInfo(c *gin.Context) {
	plmnId := util.PlmnIdToModels(g.plmnId)
	tai := util.TaiToModels(g.tai)
	snssai := util.SNssaiToModels(g.snssai)

	ranUeList := []consoleModel.RanUeInfo{}
	g.ranUeConns.Range(func(key, value any) bool {
		ranUe := value.(*RanUe)
		ranUeList = append(ranUeList, consoleModel.RanUeInfo{
			Imsi:          ranUe.GetMobileIdentityIMSI(),
			NrdcIndicator: ranUe.IsNrdcActivated(),
		})
		return true
	})

	xnUeList := []consoleModel.XnUeInfo{}
	g.xnUeConns.Range(func(key, value any) bool {
		xnUe := key.(*XnUe)
		xnUeList = append(xnUeList, consoleModel.XnUeInfo{
			Imsi: xnUe.GetIMSI(),
		})
		return true
	})

	c.JSON(http.StatusOK, consoleModel.ConsoleGnbInfoResponse{
		Message: "Get gNB info successful",
		GnbInfo: consoleModel.GnbInfo{
			GnbId:   hex.EncodeToString(g.gnbId),
			GnbName: g.gnbName,

			PlmnId: plmnId.Mcc + plmnId.Mnc,
			Tac:    tai.Tac,

			Snssai: consoleModel.SnssaiIE{
				Sst: strconv.Itoa(int(snssai.Sst)),
				Sd:  snssai.Sd,
			},

			RanUeList: ranUeList,
			XnUeList:  xnUeList,

			XnInterface: consoleModel.XnInterfaceInfo{
				Enable:     g.xnInterface.enable,
				ListenIp:   g.xnInterface.xnListenIp,
				ListenPort: g.xnInterface.xnListenPort,
				DialIp:     g.xnInterface.xnDialIp,
				DialPort:   g.xnInterface.xnDialPort,
			},
		},
	})
}

// handleConsoleGnbXn returns this gNB's Xn listen address, the dial target other gNBs use to reach it.
func (g *Gnb) handleConsoleGnbXn(c *gin.Context) {
	c.JSON(http.StatusOK, consoleModel.ConsoleGnbXnResponse{
		Message: "Get gNB Xn interface successful",
		XnInterface: consoleModel.GnbXnListenInfo{
			Enable:     g.xnInterface.enable,
			ListenIp:   g.xnInterface.xnListenIp,
			ListenPort: g.xnInterface.xnListenPort,
		},
	})
}

// handleConsoleGnbUeNrdcModify toggles NRDC of a UE with the config Xn peer as the secondary gNB.
func (g *Gnb) handleConsoleGnbUeNrdcModify(c *gin.Context) {
	var request consoleModel.ConsoleGnbUeNrdcModifyRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		g.ApiLog.Warnf("Error bind console gnb ue nrdc modify request: %v", err)
		c.JSON(http.StatusBadRequest, consoleModel.ConsoleGnbUeNrdcModifyResponse{
			Message: fmt.Sprintf("Error bind console gnb ue nrdc modify request: %v", err),
		})
		return
	}

	g.ueNrdcModify(c, request.Imsi, nil)
}

// handleConsoleGnbUeNrdcModifyTarget toggles NRDC of a UE with the Xn dial target carried by the request as the secondary gNB.
func (g *Gnb) handleConsoleGnbUeNrdcModifyTarget(c *gin.Context) {
	var request consoleModel.GnbUeXnTargetRequest
	if err := c.ShouldBindJSON(&request); err != nil {
		g.ApiLog.Warnf("Error bind gnb ue nrdc modify target request: %v", err)
		c.JSON(http.StatusBadRequest, consoleModel.ConsoleGnbUeNrdcModifyResponse{
			Message: fmt.Sprintf("Error bind gnb ue nrdc modify target request: %v", err),
		})
		return
	}

	peer, err := newXnPeer(request.XnDialIp, request.XnDialPort)
	if err != nil {
		c.JSON(http.StatusBadRequest, consoleModel.ConsoleGnbUeNrdcModifyResponse{
			Message: err.Error(),
		})
		return
	}

	g.ueNrdcModify(c, request.Imsi, peer)
}

func (g *Gnb) ueNrdcModify(c *gin.Context, imsi string, peer *xnPeer) {
	ranUe := g.findRanUeByImsi(imsi)
	if ranUe == nil {
		g.ApiLog.Warnf("UE %s not found", imsi)
		c.JSON(http.StatusNotFound, consoleModel.ConsoleGnbUeNrdcModifyResponse{
			Message: fmt.Sprintf("UE %s not found", imsi),
		})
		return
	}
	if state := ranUe.GetHandoverState(); state != HandoverStateNone {
		g.ApiLog.Warnf("UE %s is in handover state %s", imsi, state)
		c.JSON(http.StatusConflict, consoleModel.ConsoleGnbUeNrdcModifyResponse{
			Message: fmt.Sprintf("UE %s is in handover, NRDC modify is not allowed", imsi),
		})
		return
	}
	if !ranUe.TryLockNrdcModify() {
		g.ApiLog.Warnf("UE %s NRDC modify is already in progress", imsi)
		c.JSON(http.StatusConflict, consoleModel.ConsoleGnbUeNrdcModifyResponse{
			Message: fmt.Sprintf("UE %s NRDC modify is already in progress", imsi),
		})
		return
	}
	defer ranUe.UnlockNrdcModify()
	if err := g.processUePduSessionModifyIndication(ranUe, peer); err != nil {
		g.ApiLog.Errorf("Error process ue pdu session modify indication: %v", err)
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, errXnPeerMismatch):
			status = http.StatusConflict
		case errors.Is(err, errNoXnPeer):
			status = http.StatusBadRequest
		}
		c.JSON(status, consoleModel.ConsoleGnbUeNrdcModifyResponse{
			Message: fmt.Sprintf("Error process ue pdu session modify indication: %v", err),
		})
		return
	}

	c.JSON(http.StatusOK, consoleModel.ConsoleGnbUeNrdcModifyResponse{
		Message: fmt.Sprintf("UE %s NRDC modify success", imsi),
	})
}
