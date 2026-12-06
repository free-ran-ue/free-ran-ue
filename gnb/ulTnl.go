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

// ulTunnel is the UL NG-U UP TNL Information of one PDU session: the GTP-TEID
// and the UPF IP address (nil: use the configured upfN3Ip). It is immutable
// once published, so a reader never sees the TEID of one tunnel with the
// address of another.
type ulTunnel struct {
	teid []byte
	ip   net.IP
}

// ulEndpoint holds the current ulTunnel of a UE; TS 38.413 section 8.2.1.2.
type ulEndpoint struct {
	tunnel atomic.Pointer[ulTunnel]
}

func (e *ulEndpoint) SetUlTunnel(teid []byte, ip net.IP) {
	e.tunnel.Store(&ulTunnel{teid: append([]byte(nil), teid...), ip: append(net.IP(nil), ip...)})
}

// GetUlTunnel returns the TEID and address of one consistent snapshot.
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

// n3SourceFilter is the set of UPF addresses downlink GTP-U is accepted from.
// The N3 socket has no peer, so without it any host that can reach ranN3Ip and
// guess a TEID could inject downlink. It holds the configured upfN3Ip and every
// UL TNL address the SMF gave. Addresses are never removed: the set is bounded
// by the UPF addresses of the city and a released session just stops matching a
// TEID, so reference counting would add state without adding safety.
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

// reportDrop counts a dropped packet and logs a warning at most every 10 s.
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

// gtpUplinkPacket is one element of the GTP channel: the GTP-U packet and the
// UPF endpoint it must be sent to.
type gtpUplinkPacket struct {
	dest *net.UDPAddr
	data []byte
}

// ulIPFromTransportLayerAddress decodes the N3 endpoint signalled by NGAP.
// TS 38.414 encodes IPv4, IPv6 or both, with IPv4 first in a dual address.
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

// ulDestination returns where uplink GTP-U of a UE goes: the UE UL address on
// the UPF N3 port, or the configured upfN3Ip when the UE has none.
func (g *Gnb) ulDestination(ip net.IP) *net.UDPAddr {
	if ip == nil {
		return g.upfFallbackAddr
	}
	return &net.UDPAddr{IP: ip, Port: g.upfN3Port}
}

// recordUlEndpoint stores the UL TNL address of a tunnel in the UE and logs it.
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
