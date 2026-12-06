package gnb

import "net"

// Ue interface is implemented by RanUe and XnUe
type Ue interface {
	GetIMSI() string
	GetUlTunnel() ([]byte, net.IP)
	GetDlTeid() []byte
	GetDataPlaneAddress() *net.UDPAddr
	SetDataPlaneAddress(*net.UDPAddr)
}
