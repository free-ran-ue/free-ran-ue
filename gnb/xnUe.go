package gnb

import (
	"net"
)

type XnUe struct {
	ulEndpoint
	imsi string

	dlTeid []byte

	dataPlaneAddress *net.UDPAddr
}

func NewXnUe(imsi string, dlTeid []byte, dataPlaneAddress *net.UDPAddr) *XnUe {
	return &XnUe{
		imsi: imsi,

		dlTeid: dlTeid,

		dataPlaneAddress: dataPlaneAddress,
	}
}

func (x *XnUe) Release(teidGenerator *TeidGenerator) error {
	return teidGenerator.ReleaseTeid(x.dlTeid)
}

func (x *XnUe) GetIMSI() string {
	return x.imsi
}

func (x *XnUe) GetDlTeid() []byte {
	return x.dlTeid
}

func (x *XnUe) GetDataPlaneAddress() *net.UDPAddr {
	return x.dataPlaneAddress
}

func (x *XnUe) SetDataPlaneAddress(dataPlaneAddress *net.UDPAddr) {
	x.dataPlaneAddress = dataPlaneAddress
}
