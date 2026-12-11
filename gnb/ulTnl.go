package gnb

import (
	"encoding/hex"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free5gc/ngap/ie"
)

type ulTunnel struct {
	teid []byte
	ip   net.IP
}

// 3GPP TS 38.413 §8.2.1.2.
type ulEndpoint struct {
	tunnel atomic.Pointer[ulTunnel]
}

func (e *ulEndpoint) SetUlTunnel(teid []byte, ip net.IP) {
	e.tunnel.Store(&ulTunnel{teid: append([]byte(nil), teid...), ip: append(net.IP(nil), ip...)})
}

func (e *ulEndpoint) GetUlTunnel() ([]byte, net.IP) {
	if t := e.tunnel.Load(); t != nil {
		return t.teid, t.ip
	}
	return nil, nil
}

func (e *ulEndpoint) GetUlTeid() []byte {
	teid, _ := e.GetUlTunnel()
	return teid
}

type n3SourceFilter struct {
	allowed sync.Map
	mtx     sync.Mutex
	last    time.Time
	dropped int
}

func n3SourceKey(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

func (f *n3SourceFilter) Add(ip net.IP) {
	if ip != nil {
		f.allowed.Store(n3SourceKey(ip), struct{}{})
	}
}

func (f *n3SourceFilter) Allow(ip net.IP) bool {
	_, ok := f.allowed.Load(n3SourceKey(ip))
	return ok
}

func (f *n3SourceFilter) reportDrop(ip net.IP, gnbLogger *logger.GnbLogger) {
	f.mtx.Lock()
	f.dropped++
	if time.Since(f.last) < 10*time.Second {
		f.mtx.Unlock()
		return
	}
	count := f.dropped
	f.dropped, f.last = 0, time.Now()
	f.mtx.Unlock()
	gnbLogger.GtpLog.Warnf("Dropped %d downlink GTP packets from non-UPF source (latest %s)", count, ip)
}

type gtpUplinkPacket struct {
	dest *net.UDPAddr
	data []byte
}

// 3GPP TS 38.414 §5.3.
func ulIPFromTransportLayerAddress(addr *ie.TransportLayerAddress, preferIPv4 bool) net.IP {
	if addr == nil {
		return nil
	}
	bits := addr.Value
	switch {
	case bits.BitLength == 32 && len(bits.Bytes) == 4:
		return net.IP(bits.Bytes)
	case bits.BitLength == 128 && len(bits.Bytes) == 16:
		return net.IP(bits.Bytes)
	case bits.BitLength == 160 && len(bits.Bytes) == 20:
		if preferIPv4 {
			return net.IP(bits.Bytes[:4])
		}
		return net.IP(bits.Bytes[4:])
	default:
		return nil
	}
}

func (g *Gnb) ulDestination(ip net.IP) *net.UDPAddr {
	if ip == nil {
		return g.upfFallbackAddr
	}
	return &net.UDPAddr{IP: ip, Port: g.upfN3Port}
}

func (g *Gnb) recordUlEndpoint(e *ulEndpoint, teid []byte, addr *ie.TransportLayerAddress) {
	ip := ulIPFromTransportLayerAddress(addr, net.ParseIP(g.ranN3Ip).To4() != nil)
	g.n3Sources.Add(ip)
	e.SetUlTunnel(teid, ip)
	dest := g.ulDestination(ip)
	source := "SMF UL NG-U UP TNL"
	if ip == nil {
		source = "fallback upfN3Ip"
	}
	g.GtpLog.Infof("UL endpoint %s TEID %s (%s)", dest, hex.EncodeToString(teid), source)
}
