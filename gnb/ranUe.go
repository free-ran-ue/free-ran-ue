package gnb

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/free-ran-ue/free-ran-ue/v2/constant"
	"github.com/free-ran-ue/util"
	"github.com/free5gc/nas/ie"
)

func NewRanUeNgapIdGenerator() *util.IdGenerator[int64] {
	return util.NewIdGenerator(constant.RAN_UE_NGAP_ID_MIN, constant.RAN_UE_NGAP_ID_MAX)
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
}

func NewRanUe(n1Conn net.Conn, ranUeNgapIdGenerator *util.IdGenerator[int64]) (*RanUe, error) {
	ranUeId, err := ranUeNgapIdGenerator.Allocate()
	if err != nil {
		return nil, fmt.Errorf("error allocate ran ue ngap id: %v", err)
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
	}, nil
}

func (r *RanUe) Release(ranUeNgapIdGenerator *util.IdGenerator[int64], teidGenerator *TeidGenerator) error {
	var errs []error
	if err := ranUeNgapIdGenerator.Release(r.ranUeNgapId); err != nil {
		errs = append(errs, fmt.Errorf("error release ran ue ngap id: %v", err))
	}
	if err := teidGenerator.ReleaseTeid(r.dlTeid); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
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
