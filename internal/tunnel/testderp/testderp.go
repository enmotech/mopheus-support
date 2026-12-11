// Package testderp provides a hermetic localhost DERP+STUN relay for tests.
// It must only be imported by *_test.go files so production binaries do not
// link test relay dependencies.
package testderp

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/enmotech/mopheus-support/internal/tunnel"
	"tailscale.com/derp/derpserver"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/nettype"
)

var initOnce sync.Once

// InitTestEnv configures Tailscale netcheck/magicsock hooks so loopback DERP
// tests run hermetically without probing external networks or gateways.
func InitTestEnv() {
	initOnce.Do(func() {
		envknob.Setenv("IN_TS_TEST", "true")
		netcheck.HookStartCaptivePortalDetection.SetForTest(
			func(ctx context.Context, c *netcheck.Client, dm *tailcfg.DERPMap, preferredDERP tailcfg.DERPRegionID, setCaptivePortal func(bool)) (done <-chan struct{}, stop func()) {
				return syncs.ClosedChan(), func() {}
			},
		)
	})
}

// Start launches an in-process localhost DERP+STUN relay tied to t.Cleanup and
// returns the corresponding tunnel.DERPConfig.
func Start(t testing.TB) tunnel.DERPConfig {
	t.Helper()
	InitTestEnv()

	d := derpserver.New(key.NewNode(), logger.Discard)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("testderp listen: %v", err)
	}

	handler := derpserver.Handler(d)
	httpsrv := httptest.NewUnstartedServer(handler)
	_ = httpsrv.Listener.Close()
	httpsrv.Listener = ln
	httpsrv.Config.ErrorLog = logger.StdLogger(logger.Discard)
	httpsrv.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	httpsrv.StartTLS()

	stunAddr, stunCleanup := stuntest.ServeWithPacketListener(t, nettype.Std{})

	t.Cleanup(func() {
		httpsrv.CloseClientConnections()
		httpsrv.Close()
		_ = d.Close()
		stunCleanup()
		_ = ln.Close()
	})

	return tunnel.DERPConfig{
		HostName:         "127.0.0.1",
		IPv4:             "127.0.0.1",
		IPv6:             "none",
		DERPPort:         httpsrv.Listener.Addr().(*net.TCPAddr).Port,
		STUNPort:         stunAddr.Port,
		RegionID:         1,
		RegionCode:       "test",
		RegionName:       "loopback-test",
		InsecureForTests: true,
	}
}
