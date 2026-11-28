package gnb

import (
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"testing"

	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/free-ran-ue/free-ran-ue/v2/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestXnGnb(t *testing.T, dialIp string, dialPort int) *Gnb {
	t.Helper()
	gnbLogger := logger.NewGnbLogger("error", filepath.Join(t.TempDir(), "gnb.log"), false)
	return &Gnb{
		xnInterface: xnInterface{
			enable:     true,
			xnDialIp:   dialIp,
			xnDialPort: dialPort,
		},
		GnbLogger: &gnbLogger,
	}
}

func TestNewXnPeer(t *testing.T) {
	peer, err := newXnPeer("10.0.1.4", 31415)
	require.NoError(t, err)
	assert.Equal(t, xnPeer{ip: "10.0.1.4", port: 31415}, *peer)
	assert.Equal(t, "10.0.1.4:31415", peer.String())

	_, err = newXnPeer("", 31415)
	assert.Error(t, err)
	_, err = newXnPeer("not-an-ip", 31415)
	assert.Error(t, err)
	_, err = newXnPeer("10.0.1.4", 0)
	assert.Error(t, err)
	_, err = newXnPeer("10.0.1.4", 65536)
	assert.Error(t, err)
}

func TestResolveXnPeer(t *testing.T) {
	g := newTestXnGnb(t, "10.0.1.3", 31415)

	assert.Equal(t, xnPeer{ip: "10.0.1.3", port: 31415}, g.resolveXnPeer(nil))
	assert.Equal(t, xnPeer{ip: "10.0.1.4", port: 31416}, g.resolveXnPeer(&xnPeer{ip: "10.0.1.4", port: 31416}))
}

func TestXnHandoverContextSourceXnPeer(t *testing.T) {
	remote := &net.TCPAddr{IP: net.ParseIP("10.0.1.9"), Port: 50000}

	// the source gNB must advertise its Xn address, the target gNB has no config Xn peer to fall back to
	missing := xnHandoverContext{MobileIdentity5GS: "01"}
	_, err := missing.sourceXnPeer(remote)
	assert.Error(t, err)

	explicit := xnHandoverContext{MobileIdentity5GS: "01", SourceXnIp: "10.0.1.2", SourceXnPort: 31415}
	raw, err := json.Marshal(explicit)
	require.NoError(t, err)
	assert.JSONEq(t, `{"mobileIdentity5GS":"01","sourceXnIp":"10.0.1.2","sourceXnPort":31415}`, string(raw))
	peer, err := explicit.sourceXnPeer(remote)
	require.NoError(t, err)
	assert.Equal(t, xnPeer{ip: "10.0.1.2", port: 31415}, *peer)

	unspecified := xnHandoverContext{MobileIdentity5GS: "01", SourceXnIp: "0.0.0.0", SourceXnPort: 31415}
	peer, err = unspecified.sourceXnPeer(remote)
	require.NoError(t, err)
	assert.Equal(t, xnPeer{ip: "10.0.1.9", port: 31415}, *peer)
}

func TestXnRoundTripDialsGivenPeer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		buffer := make([]byte, 4096)
		n, err := conn.Read(buffer)
		if err != nil {
			return
		}
		request := XnPdu{}
		if err := request.Unmarshal(buffer[:n]); err != nil {
			return
		}
		reply, _ := NewXnPdu(request.Imsi, append([]byte("ack:"), request.Data...)).Marshal()
		_, _ = conn.Write(reply)
	}()

	// the config Xn peer is unreachable, so success proves the given peer was dialed
	g := newTestXnGnb(t, "127.0.0.1", 1)
	addr := listener.Addr().(*net.TCPAddr)

	respData, err := g.xnRoundTrip(xnPeer{ip: "127.0.0.1", port: addr.Port}, "imsi-208930000000001", []byte("ping"))
	require.NoError(t, err)
	assert.Equal(t, []byte("ack:ping"), respData)
}

func TestNrdcDeactivationRejectsOtherXnPeer(t *testing.T) {
	g := newTestXnGnb(t, "10.0.1.3", 31415)

	ranUe, err := NewRanUe(nil, NewRanUeNgapIdGenerator())
	require.NoError(t, err)
	ranUe.ActivateNrdc()
	ranUe.SetXnPeer(&xnPeer{ip: "10.0.1.4", port: 31415})

	err = g.processUePduSessionModifyIndication(ranUe, &xnPeer{ip: "10.0.1.5", port: 31415})
	assert.True(t, errors.Is(err, errXnPeerMismatch))
	assert.True(t, ranUe.IsNrdcActivated())
	assert.Equal(t, xnPeer{ip: "10.0.1.4", port: 31415}, *ranUe.GetXnPeer())
}

func TestNrdcActivationNeedsXnTarget(t *testing.T) {
	// a dynamic NRDC gNB ignores any config Xn peer: activation needs the target from the trigger
	g := newTestXnGnb(t, "10.0.1.3", 31415)

	ranUe, err := NewRanUe(nil, NewRanUeNgapIdGenerator())
	require.NoError(t, err)
	err = g.processUePduSessionModifyIndication(ranUe, nil)
	assert.True(t, errors.Is(err, errNoXnPeer))
	assert.False(t, ranUe.IsNrdcActivated())
	assert.Nil(t, ranUe.GetXnPeer())

	_, err = g.xnRoundTrip(xnPeer{}, "imsi-208930000000001", []byte("ping"))
	assert.True(t, errors.Is(err, errNoXnPeer))
}

func TestXnDcResponseCarriesSecondaryDataPlane(t *testing.T) {
	secondary := newTestXnGnb(t, "", 0)
	secondary.ranDataPlaneIp, secondary.ranDataPlanePort = "10.0.3.1", 31414

	for _, withDataPlane := range []bool{true, false} {
		client, server := net.Pipe()
		go func() {
			assert.NoError(t, secondary.writeXnDcResponse(server, "imsi-208930000000001", []byte("ngap"), withDataPlane))
			_ = server.Close()
		}()

		buffer := make([]byte, 4096)
		n, err := client.Read(buffer)
		require.NoError(t, err)
		_ = client.Close()

		pdu := XnPdu{}
		require.NoError(t, pdu.Unmarshal(buffer[:n]))
		response, err := parseXnDcResponse(pdu.Data)
		require.NoError(t, err)
		assert.Equal(t, []byte("ngap"), response.Data)

		if withDataPlane {
			assert.Equal(t, &model.TunnelUpdate{DcRanDataPlaneIp: "10.0.3.1", DcRanDataPlanePort: 31414}, response.tunnelUpdate())
		} else {
			assert.Nil(t, response.tunnelUpdate())
		}
	}
}

func TestSendTunnelUpdate(t *testing.T) {
	g := newTestXnGnb(t, "", 0)

	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	ranUe, err := NewRanUe(server, NewRanUeNgapIdGenerator())
	require.NoError(t, err)

	read := func() string {
		buffer := make([]byte, 1024)
		n, err := client.Read(buffer)
		require.NoError(t, err)
		return string(buffer[:n])
	}

	// turning on needs the secondary gNB's data plane address
	assert.Error(t, g.sendTunnelUpdate(ranUe, true))

	ranUe.SetDcRanDataPlane(&model.TunnelUpdate{DcRanDataPlaneIp: "10.0.3.1", DcRanDataPlanePort: 31414})
	go func() { assert.NoError(t, g.sendTunnelUpdate(ranUe, true)) }()
	assert.Equal(t, `tunnel update {"dcRanDataPlaneIp":"10.0.3.1","dcRanDataPlanePort":31414}`, read())

	go func() { assert.NoError(t, g.sendTunnelUpdate(ranUe, false)) }()
	assert.Equal(t, "tunnel update", read())
}
