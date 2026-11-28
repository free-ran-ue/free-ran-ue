package ue

import (
	"net"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/free-ran-ue/free-ran-ue/v2/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpdateDataPlaneFollowsTunnelUpdate(t *testing.T) {
	// the secondary gNB data plane, the UE learns its address only from the tunnel update payload
	secondary, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	require.NoError(t, err)
	defer func() { _ = secondary.Close() }()
	port := secondary.LocalAddr().(*net.UDPAddr).Port

	ueLogger := logger.NewUeLogger("error", filepath.Join(t.TempDir(), "ue.log"), false)
	u := &Ue{authentication: authentication{supi: "208930000000001"}, ignoreSetupTunnel: true, UeLogger: &ueLogger}

	// turning off while off is ignored
	u.updateDataPlane("")
	assert.False(t, u.isNrdcEnabled())

	// an incomplete address is rejected
	u.updateDataPlane(`{"dcRanDataPlaneIp":"127.0.0.1"}`)
	assert.False(t, u.isNrdcEnabled())

	u.updateDataPlane(`{"dcRanDataPlaneIp":"127.0.0.1","dcRanDataPlanePort":` + strconv.Itoa(port) + `}`)
	assert.True(t, u.isNrdcEnabled())

	require.NoError(t, secondary.SetReadDeadline(time.Now().Add(2*time.Second)))
	buffer := make([]byte, 1024)
	n, _, err := secondary.ReadFromUDP(buffer)
	require.NoError(t, err)
	assert.Equal(t, "initial packet imsi-208930000000001", string(buffer[:n]))

	u.updateDataPlane("")
	assert.False(t, u.isNrdcEnabled())
}
