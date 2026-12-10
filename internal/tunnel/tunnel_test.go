package tunnel_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/enmotech/mopheus-support/internal/tunnel"
	"github.com/enmotech/mopheus-support/internal/tunnel/testderp"
)

func TestMain(m *testing.M) {
	testderp.InitTestEnv()
	os.Exit(m.Run())
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestGenerateAndLoadKeyFile(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "keys", "dev-client.key")

	pub, fp, err := tunnel.GenerateKeyFile(keyPath)
	if err != nil {
		t.Fatalf("GenerateKeyFile: %v", err)
	}
	if !strings.HasPrefix(pub, "nodekey:") {
		t.Fatalf("expected nodekey: prefix, got %q", pub)
	}
	if !strings.HasPrefix(fp, "sha256:") {
		t.Fatalf("expected sha256: fingerprint prefix, got %q", fp)
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(keyPath)
		if err != nil {
			t.Fatalf("stat key file: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("key file perm = %o; want 0600", perm)
		}
	}

	// Must refuse to overwrite existing key file.
	if _, _, err := tunnel.GenerateKeyFile(keyPath); err == nil {
		t.Fatal("expected GenerateKeyFile to fail when target already exists")
	}

	priv, loadedPub, err := tunnel.LoadKeyFile(keyPath)
	if err != nil {
		t.Fatalf("LoadKeyFile: %v", err)
	}
	if !strings.HasPrefix(priv, "privkey:") {
		t.Fatalf("expected privkey: prefix, got %q", priv)
	}
	if loadedPub != pub {
		t.Fatalf("loaded pub = %q; want %q", loadedPub, pub)
	}

	validated, err := tunnel.ValidatePublicKey("  " + pub + "\n")
	if err != nil {
		t.Fatalf("ValidatePublicKey: %v", err)
	}
	if validated != pub {
		t.Fatalf("validated = %q; want %q", validated, pub)
	}
}

func TestParseDERPHost(t *testing.T) {
	cfg, err := tunnel.ParseDERPHost("")
	if err != nil {
		t.Fatalf("ParseDERPHost empty: %v", err)
	}
	if cfg.HostName != tunnel.DefaultDERPHost || cfg.DERPPort != 443 || cfg.STUNPort != 3478 {
		t.Fatalf("unexpected default DERP config: %+v", cfg)
	}

	cfg, err = tunnel.ParseDERPHost("derp.example.com:8443")
	if err != nil {
		t.Fatalf("ParseDERPHost host:port: %v", err)
	}
	if cfg.HostName != "derp.example.com" || cfg.DERPPort != 8443 {
		t.Fatalf("unexpected custom DERP config: %+v", cfg)
	}

	for _, bad := range []string{"https://derp.mopheus.ai", "derp.mopheus.ai/path", "derp.mopheus.ai:99999", ":443"} {
		if _, err := tunnel.ParseDERPHost(bad); err == nil {
			t.Errorf("expected error for invalid --derp-host %q", bad)
		}
	}
}

func TestNewServerValidation(t *testing.T) {
	derpCfg, err := tunnel.ParseDERPHost("")
	if err != nil {
		t.Fatal(err)
	}
	noopTCP := func(port uint16) func(tunnel.Conn) { return nil }

	// Fail-closed: empty AllowKeys must fail.
	if _, err := tunnel.NewServer(tunnel.ServerConfig{
		DERP:  derpCfg,
		OnTCP: noopTCP,
	}); err == nil {
		t.Fatal("expected error when AllowKeys is empty")
	}

	keyPath := filepath.Join(t.TempDir(), "k.key")
	pub, _, err := tunnel.GenerateKeyFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	// TTL > MaxTTL must fail.
	if _, err := tunnel.NewServer(tunnel.ServerConfig{
		DERP:      derpCfg,
		AllowKeys: []string{pub},
		TTL:       tunnel.MaxTTL + time.Minute,
		OnTCP:     noopTCP,
	}); err == nil {
		t.Fatal("expected error when TTL exceeds MaxTTL")
	}

	// Negative TTL must fail.
	if _, err := tunnel.NewServer(tunnel.ServerConfig{
		DERP:      derpCfg,
		AllowKeys: []string{pub},
		TTL:       -time.Second,
		OnTCP:     noopTCP,
	}); err == nil {
		t.Fatal("expected error when TTL is negative")
	}

	// Invalid key must fail.
	if _, err := tunnel.NewServer(tunnel.ServerConfig{
		DERP:      derpCfg,
		AllowKeys: []string{"not-a-nodekey"},
		OnTCP:     noopTCP,
	}); err == nil {
		t.Fatal("expected error for malformed nodekey")
	}
}

func TestLoopbackTunnelAllowlistAndTeardown(t *testing.T) {
	derpCfg := testderp.Start(t)

	dir := t.TempDir()
	allowedKeyPath := filepath.Join(dir, "allowed.key")
	allowedPub, allowedFP, err := tunnel.GenerateKeyFile(allowedKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	allowedPriv, _, err := tunnel.LoadKeyFile(allowedKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	deniedKeyPath := filepath.Join(dir, "denied.key")
	_, deniedFP, err := tunnel.GenerateKeyFile(deniedKeyPath)
	if err != nil {
		t.Fatal(err)
	}
	deniedPriv, _, err := tunnel.LoadKeyFile(deniedKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	var auditBuf syncBuffer
	srv, err := tunnel.NewServer(tunnel.ServerConfig{
		DERP:        derpCfg,
		AllowKeys:   []string{allowedPub},
		TTL:         5 * time.Minute,
		AuditWriter: &auditBuf,
		OnTCP: func(port uint16) func(tunnel.Conn) {
			if port != 8080 {
				return nil
			}
			return func(c tunnel.Conn) {
				defer c.Close()
				_, _ = io.WriteString(c, "peer="+c.PeerFingerprint)
			}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	startCtx, cancelStart := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelStart()
	if err := srv.Start(startCtx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}

	addr := srv.Addr()
	if !strings.HasPrefix(addr, "tc") {
		t.Fatalf("expected tc-prefixed address, got %q", addr)
	}

	hosts, err := tunnel.ParseAddrDERPHosts(addr)
	if err != nil {
		t.Fatalf("ParseAddrDERPHosts: %v", err)
	}
	if len(hosts) == 0 || hosts[0] != "127.0.0.1" {
		t.Fatalf("expected embedded loopback DERP host 127.0.0.1, got %v", hosts)
	}

	// 1. Allowed client connects to port 8080 and gets authenticated response.
	allowedClient, err := tunnel.NewClient(tunnel.ClientConfig{
		ServerAddr: addr,
		PrivateKey: allowedPriv,
	})
	if err != nil {
		t.Fatalf("NewClient(allowed): %v", err)
	}
	t.Cleanup(func() { _ = allowedClient.Close() })

	dialCtx, cancelDial := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelDial()
	conn, err := allowedClient.DialTCPPort(dialCtx, 8080)
	if err != nil {
		t.Fatalf("allowed DialTCPPort(8080): %v", err)
	}
	body, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if got, want := string(body), "peer="+allowedFP; got != want {
		t.Fatalf("response = %q; want %q", got, want)
	}

	// 2. Disallowed port (22) fails immediately with RST.
	port22Ctx, cancelPort22 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelPort22()
	if c22, err := allowedClient.DialTCPPort(port22Ctx, 22); err == nil {
		_ = c22.Close()
		t.Fatal("expected DialTCPPort(22) to be refused when handler is nil")
	}

	// 3. Non-allowlisted client is rejected by AllowClient.
	deniedClient, err := tunnel.NewClient(tunnel.ClientConfig{
		ServerAddr: addr,
		PrivateKey: deniedPriv,
	})
	if err != nil {
		t.Fatalf("NewClient(denied): %v", err)
	}
	t.Cleanup(func() { _ = deniedClient.Close() })

	denyCtx, cancelDeny := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelDeny()
	if c, err := deniedClient.DialTCPPort(denyCtx, 8080); err == nil {
		_ = c.Close()
		t.Fatal("expected non-allowlisted client to be rejected")
	}

	// Audit writer must record both admitted and rejected peers.
	auditText := auditBuf.String()
	if !strings.Contains(auditText, "event=peer_admitted peer="+allowedFP) {
		t.Errorf("audit log missing peer_admitted for %s:\n%s", allowedFP, auditText)
	}
	if !strings.Contains(auditText, "event=peer_rejected peer="+deniedFP) {
		t.Errorf("audit log missing peer_rejected for %s:\n%s", deniedFP, auditText)
	}

	// 4. Closing server immediately invalidates the old address.
	if err := srv.Close(); err != nil {
		t.Fatalf("srv.Close: %v", err)
	}
	select {
	case <-srv.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("srv.Done() not closed after Close()")
	}

	afterCloseClient, err := tunnel.NewClient(tunnel.ClientConfig{
		ServerAddr: addr,
		PrivateKey: allowedPriv,
	})
	if err != nil {
		t.Fatalf("NewClient(afterClose): %v", err)
	}
	defer afterCloseClient.Close()

	afterCtx, cancelAfter := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelAfter()
	if c, err := afterCloseClient.DialTCPPort(afterCtx, 8080); err == nil {
		_ = c.Close()
		t.Fatal("expected connection after server Close to fail")
	}
}

func TestLoopbackTunnelTTLExpiration(t *testing.T) {
	derpCfg := testderp.Start(t)

	keyPath := filepath.Join(t.TempDir(), "client.key")
	pub, _, err := tunnel.GenerateKeyFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	priv, _, err := tunnel.LoadKeyFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	var auditBuf syncBuffer
	srv, err := tunnel.NewServer(tunnel.ServerConfig{
		DERP:        derpCfg,
		AllowKeys:   []string{pub},
		TTL:         800 * time.Millisecond,
		AuditWriter: &auditBuf,
		OnTCP: func(port uint16) func(tunnel.Conn) {
			if port == 8080 {
				return func(c tunnel.Conn) { _ = c.Close() }
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	startCtx, cancelStart := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelStart()
	if err := srv.Start(startCtx); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	addr := srv.Addr()

	select {
	case <-srv.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("expected server to expire after TTL")
	}
	if !srv.Expired() {
		t.Fatal("expected srv.Expired() == true")
	}
	if !strings.Contains(auditBuf.String(), "event=tunnel_expired") {
		t.Errorf("expected tunnel_expired in audit log, got:\n%s", auditBuf.String())
	}

	c, err := tunnel.NewClient(tunnel.ClientConfig{
		ServerAddr: addr,
		PrivateKey: priv,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	dialCtx, cancelDial := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelDial()
	if conn, err := c.DialTCPPort(dialCtx, 8080); err == nil {
		_ = conn.Close()
		t.Fatal("expected connection after TTL expiry to fail")
	}
}
