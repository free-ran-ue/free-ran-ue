package gnb

import (
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/free5gc/nas/ie"
	ngapIe "github.com/free5gc/ngap/ie"
)

type RanUeNgapIdGenerator struct {
	usedRanUeIds sync.Map
	mtx          sync.Mutex
}

func NewRanUeNgapIdGenerator() *RanUeNgapIdGenerator {
	return &RanUeNgapIdGenerator{
		usedRanUeIds: sync.Map{},
		mtx:          sync.Mutex{},
	}
}

func (g *RanUeNgapIdGenerator) AllocateRanUeId() (int64, error) {
	g.mtx.Lock()
	defer g.mtx.Unlock()

	for i := 1; i <= 65535; i++ {
		if _, exists := g.usedRanUeIds.Load(int64(i)); !exists {
			g.usedRanUeIds.Store(int64(i), true)
			return int64(i), nil
		}
	}

	return 0, fmt.Errorf("ranUeId pool exhausted")
}

func (g *RanUeNgapIdGenerator) ReleaseRanUeId(ranUeId int64) {
	g.mtx.Lock()
	defer g.mtx.Unlock()

	g.usedRanUeIds.Delete(ranUeId)
}

type HandoverState int

const (
	HandoverStateNone HandoverState = iota
	HandoverStatePreparing
	HandoverStateHandedOut
	HandoverStateIncoming
)

func (s HandoverState) String() string {
	switch s {
	case HandoverStateNone:
		return "none"
	case HandoverStatePreparing:
		return "preparing"
	case HandoverStateHandedOut:
		return "handed out"
	case HandoverStateIncoming:
		return "incoming"
	default:
		return "unknown"
	}
}

type RanUe struct {
	amfUeNgapId int64
	ranUeNgapId int64

	mobileIdentity5GS *ie.MobileId5GS

	ulTeid []byte
	dlTeid []byte

	n1Conn           net.Conn
	dataPlaneAddress *net.UDPAddr

	pduSessionEstablishmentCompleteChan    chan struct{}
	ueContextReleaseCompleteChan           chan struct{}
	pduSessionModifyIndicationCompleteChan chan struct{}

	nrdcIndicator    bool
	nrdcIndicatorMtx sync.Mutex

	// nrdcModifyMtx serializes NRDC modify procedures of the UE, so two toggles cannot bind different secondary gNBs
	nrdcModifyMtx sync.Mutex

	ueSecurityCapabilities *ngapIe.UESecurityCapabilities

	handoverState    HandoverState
	handoverStateMtx sync.Mutex

	// xnPeer is the Xn peer bound to this UE by an API trigger: the NRDC secondary gNB while NRDC is active,
	// or the source gNB while an incoming handover completes. nil means the config Xn peer (static NRDC only).
	xnPeer    *xnPeer
	xnPeerMtx sync.Mutex

	// dcRanDataPlane is the RAN data plane address of the NRDC secondary gNB, sent to the UE in the tunnel update message
	dcRanDataPlane    *model.TunnelUpdate
	dcRanDataPlaneMtx sync.Mutex

	pathSwitchResultChan chan error
	handoverReleaseChan  chan error

	// handoverCommandChan carries the result of an N2 handover preparation: the HANDOVER COMMAND, or the failure
	handoverCommandChan chan handoverCommandResult

	// n2Handover marks an incoming handover prepared over N2 (HANDOVER REQUEST from the AMF) instead of Xn,
	// so the target gNB ends it with a HANDOVER NOTIFY rather than a path switch
	n2Handover bool

	releaseOnce sync.Once
}

// handoverCommandResult is the outcome of an N2 handover preparation of a UE on the source gNB.
type handoverCommandResult struct {
	command model.HandoverCommand
	err     error
}

func NewRanUe(n1Conn net.Conn, ranUeNgapIdGenerator *RanUeNgapIdGenerator) (*RanUe, error) {
	ranUeId, err := ranUeNgapIdGenerator.AllocateRanUeId()
	if err != nil {
		return nil, err
	}

	return &RanUe{
		amfUeNgapId: -1,
		ranUeNgapId: ranUeId,

		mobileIdentity5GS: &ie.MobileId5GS{},

		n1Conn: n1Conn,

		pduSessionEstablishmentCompleteChan:    make(chan struct{}, 1),
		ueContextReleaseCompleteChan:           make(chan struct{}, 1),
		pduSessionModifyIndicationCompleteChan: make(chan struct{}, 1),

		nrdcIndicator:    false,
		nrdcIndicatorMtx: sync.Mutex{},

		handoverState: HandoverStateNone,

		pathSwitchResultChan: make(chan error, 1),
		handoverReleaseChan:  make(chan error, 1),
		handoverCommandChan:  make(chan handoverCommandResult, 1),
	}, nil
}

func (r *RanUe) Release(ranUeNgapIdGenerator *RanUeNgapIdGenerator, teidGenerator *TeidGenerator) error {
	var err error
	r.releaseOnce.Do(func() {
		ranUeNgapIdGenerator.ReleaseRanUeId(r.ranUeNgapId)
		if r.dlTeid != nil {
			err = teidGenerator.ReleaseTeid(r.dlTeid)
		}
	})
	return err
}

func (r *RanUe) GetAmfUeId() int64 {
	return r.amfUeNgapId
}

func (r *RanUe) GetRanUeId() int64 {
	return r.ranUeNgapId
}

func (r *RanUe) GetMobileIdentityIMSI() string {
	suci := r.mobileIdentity5GS.IdStr()
	parts := strings.Split(suci, "-")
	if len(parts) < 8 {
		return constant.UE_IMSI_PREFIX
	}

	// suci-0-mcc-mnc-routingInd-protectionScheme-homeNetworkPKI-schemeOutput
	return fmt.Sprintf("%s%s%s%s", constant.UE_IMSI_PREFIX, parts[2], parts[3], parts[7])
}

func (r *RanUe) GetIMSI() string {
	return r.GetMobileIdentityIMSI()
}

func (r *RanUe) GetUlTeid() []byte {
	return r.ulTeid
}

func (r *RanUe) GetDlTeid() []byte {
	return r.dlTeid
}

func (r *RanUe) GetN1Conn() net.Conn {
	return r.n1Conn
}

func (r *RanUe) GetDataPlaneAddress() *net.UDPAddr {
	return r.dataPlaneAddress
}

func (r *RanUe) SetAmfUeId(amfUeId int64) {
	r.amfUeNgapId = amfUeId
}

func (r *RanUe) SetRanUeId(ranUeId int64) {
	r.ranUeNgapId = ranUeId
}

func (r *RanUe) SetMobileIdentity5GS(mobileIdentity5GS *ie.MobileId5GS) {
	r.mobileIdentity5GS = mobileIdentity5GS
}

func (r *RanUe) SetUlTeid(ulTeid []byte) {
	r.ulTeid = ulTeid
}

func (r *RanUe) SetDlTeid(dlTeid []byte) {
	r.dlTeid = dlTeid
}

func (r *RanUe) SetDataPlaneAddress(dataPlaneAddress *net.UDPAddr) {
	r.dataPlaneAddress = dataPlaneAddress
}

func (r *RanUe) GetPduSessionEstablishmentCompleteChan() chan struct{} {
	return r.pduSessionEstablishmentCompleteChan
}

func (r *RanUe) GetUeContextReleaseCompleteChan() chan struct{} {
	return r.ueContextReleaseCompleteChan
}

func (r *RanUe) GetPduSessionModifyIndicationCompleteChan() chan struct{} {
	return r.pduSessionModifyIndicationCompleteChan
}

func (r *RanUe) SetN1Conn(n1Conn net.Conn) {
	r.n1Conn = n1Conn
}

func (r *RanUe) GetMobileIdentity5GS() *ie.MobileId5GS {
	return r.mobileIdentity5GS
}

func (r *RanUe) GetUeSecurityCapabilities() *ngapIe.UESecurityCapabilities {
	return r.ueSecurityCapabilities
}

func (r *RanUe) SetUeSecurityCapabilities(ueSecurityCapabilities *ngapIe.UESecurityCapabilities) {
	r.ueSecurityCapabilities = ueSecurityCapabilities
}

func (r *RanUe) GetPathSwitchResultChan() chan error {
	return r.pathSwitchResultChan
}

func (r *RanUe) GetHandoverReleaseChan() chan error {
	return r.handoverReleaseChan
}

func (r *RanUe) getHandoverCommandChan() chan handoverCommandResult {
	return r.handoverCommandChan
}

// IsN2Handover reports whether the incoming handover of the UE was prepared over N2. It is set before the UE is published.
func (r *RanUe) IsN2Handover() bool {
	return r.n2Handover
}

func (r *RanUe) SetN2Handover(n2Handover bool) {
	r.n2Handover = n2Handover
}

func (r *RanUe) GetHandoverState() HandoverState {
	r.handoverStateMtx.Lock()
	defer r.handoverStateMtx.Unlock()
	return r.handoverState
}

func (r *RanUe) SetHandoverState(state HandoverState) {
	r.handoverStateMtx.Lock()
	defer r.handoverStateMtx.Unlock()
	r.handoverState = state
}

func (r *RanUe) CompareAndSetHandoverState(from, to HandoverState) bool {
	r.handoverStateMtx.Lock()
	defer r.handoverStateMtx.Unlock()
	if r.handoverState != from {
		return false
	}
	r.handoverState = to
	return true
}

func (r *RanUe) GetXnPeer() *xnPeer {
	r.xnPeerMtx.Lock()
	defer r.xnPeerMtx.Unlock()
	return r.xnPeer
}

func (r *RanUe) SetXnPeer(peer *xnPeer) {
	r.xnPeerMtx.Lock()
	defer r.xnPeerMtx.Unlock()
	r.xnPeer = peer
}

// TryLockNrdcModify reserves the UE for one NRDC modify procedure, it returns false if another one is in progress.
func (r *RanUe) TryLockNrdcModify() bool {
	return r.nrdcModifyMtx.TryLock()
}

func (r *RanUe) UnlockNrdcModify() {
	r.nrdcModifyMtx.Unlock()
}

func (r *RanUe) GetDcRanDataPlane() *model.TunnelUpdate {
	r.dcRanDataPlaneMtx.Lock()
	defer r.dcRanDataPlaneMtx.Unlock()
	return r.dcRanDataPlane
}

func (r *RanUe) SetDcRanDataPlane(dcRanDataPlane *model.TunnelUpdate) {
	r.dcRanDataPlaneMtx.Lock()
	defer r.dcRanDataPlaneMtx.Unlock()
	r.dcRanDataPlane = dcRanDataPlane
}

func (r *RanUe) IsNrdcActivated() bool {
	r.nrdcIndicatorMtx.Lock()
	defer r.nrdcIndicatorMtx.Unlock()
	return r.nrdcIndicator
}

func (r *RanUe) ActivateNrdc() {
	r.nrdcIndicatorMtx.Lock()
	defer r.nrdcIndicatorMtx.Unlock()
	r.nrdcIndicator = true
}

func (r *RanUe) DeactivateNrdc() {
	r.nrdcIndicatorMtx.Lock()
	defer r.nrdcIndicatorMtx.Unlock()
	r.nrdcIndicator = false
}
