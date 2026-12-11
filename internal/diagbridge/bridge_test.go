package diagbridge_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/enmotech/mopheus-support/internal/diagbridge"
	"github.com/enmotech/mopheus-support/internal/tunnel"
)

// TestMain supports re-executing the test binary as a cross-platform fake
// "mopheus" CLI when FAKE_MOPHEUS_DIAG=1 is set in the environment.
func TestMain(m *testing.M) {
	if os.Getenv("FAKE_MOPHEUS_DIAG") == "1" {
		runFakeMopheus(os.Args[1:])
		return
	}
	os.Exit(m.Run())
}

func runFakeMopheus(args []string) {
	profile := "default"
	i := 0
	if len(args) >= 2 && args[0] == "--profile" {
		profile = args[1]
		i = 2
	}
	if i >= len(args) || args[i] != "diag" {
		fmt.Fprintf(os.Stderr, "unexpected command args: %v\n", args)
		os.Exit(2)
	}
	sub := args[i+1:]
	if len(sub) == 0 {
		fmt.Fprintln(os.Stderr, "missing diag subcommand")
		os.Exit(2)
	}
	switch sub[0] {
	case "snapshot":
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"schemaVersion": "v1",
			"mode":          "host",
			"profile":       profile,
			"args":          sub,
		})
	case "logs":
		if os.Getenv("FAKE_MOPHEUS_FORBIDDEN_IN_TASK") == "1" {
			for idx := 0; idx < len(sub)-1; idx++ {
				if sub[idx] == "--source" && sub[idx+1] == "systemd" {
					fmt.Fprintln(os.Stderr, "DIAG_SYSTEMD_FORBIDDEN_IN_TASK: forbidden inside agent task sandbox; stop retrying")
					os.Exit(1)
				}
			}
		}
		if os.Getenv("FAKE_MOPHEUS_FAIL_SYSTEMD") == "1" {
			for idx := 0; idx < len(sub)-1; idx++ {
				if sub[idx] == "--source" && sub[idx+1] == "systemd" {
					fmt.Fprintln(os.Stderr, "DIAG_SYSTEMD_UNAVAILABLE: host is not systemd-managed")
					os.Exit(1)
				}
			}
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"schemaVersion": "v1",
			"mode":          "host",
			"profile":       profile,
			"args":          sub,
			"entries":       []map[string]any{{"level": "error", "msg": "sample"}},
		})
	case "bundle":
		if os.Getenv("FAKE_MOPHEUS_FORBIDDEN_IN_TASK") == "1" {
			fmt.Fprintln(os.Stderr, "DIAG_BUNDLE_FORBIDDEN_IN_TASK: forbidden inside agent task sandbox; stop retrying")
			os.Exit(1)
		}
		gw := gzip.NewWriter(os.Stdout)
		_, _ = io.WriteString(gw, "fake-sanitized-tar-content:"+profile)
		_ = gw.Close()
	default:
		fmt.Fprintf(os.Stderr, "unknown diag subcommand: %s\n", sub[0])
		os.Exit(2)
	}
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

func newPipeDialer(srv *diagbridge.Server, peerFP string) diagbridge.DialFunc {
	return func(ctx context.Context, port uint16) (net.Conn, error) {
		if port != diagbridge.Port {
			return nil, fmt.Errorf("unexpected port %d", port)
		}
		c1, c2 := net.Pipe()
		srv.HandleConn(tunnel.Conn{
			Conn:            c2,
			PeerKey:         "nodekey:test",
			PeerFingerprint: peerFP,
		})
		return c1, nil
	}
}

func TestDiagBridgeEndpointsAndAudit(t *testing.T) {
	t.Setenv("FAKE_MOPHEUS_DIAG", "1")
	selfBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	var auditBuf syncBuffer
	srv := diagbridge.NewServer(diagbridge.Config{
		Binary:      selfBin,
		Profile:     "prod-host",
		AuditWriter: &auditBuf,
	})
	t.Cleanup(func() { _ = srv.Close() })

	const peerFP = "sha256:aabbccddeeff"
	client := diagbridge.NewClient(newPipeDialer(srv, peerFP))
	ctx := context.Background()

	// 1. Snapshot
	snapRaw, err := client.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	var snap map[string]any
	if err := json.Unmarshal(snapRaw, &snap); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if snap["schemaVersion"] != "v1" || snap["profile"] != "prod-host" {
		t.Fatalf("unexpected snapshot payload: %+v", snap)
	}

	// 2. Logs with allowlisted systemd + filters
	logsRaw, err := client.Logs(ctx, diagbridge.LogsQuery{
		Source: "systemd",
		Lines:  50,
		Since:  "15m",
		Level:  "warn",
	})
	if err != nil {
		t.Fatalf("Logs: %v", err)
	}
	if !strings.Contains(string(logsRaw), `"--source","systemd"`) || !strings.Contains(string(logsRaw), `"--lines","50"`) || !strings.Contains(string(logsRaw), `"--since","15m"`) || !strings.Contains(string(logsRaw), `"--level","warn"`) {
		t.Fatalf("unexpected logs payload: %s", string(logsRaw))
	}

	// 3. Bundle streams valid gzip bytes
	var bundleBuf bytes.Buffer
	if err := client.Bundle(ctx, &bundleBuf); err != nil {
		t.Fatalf("Bundle: %v", err)
	}
	gr, err := gzip.NewReader(&bundleBuf)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	plain, err := io.ReadAll(gr)
	_ = gr.Close()
	if err != nil {
		t.Fatalf("read gzip: %v", err)
	}
	if got, want := string(plain), "fake-sanitized-tar-content:prod-host"; got != want {
		t.Fatalf("bundle content = %q; want %q", got, want)
	}

	// Verify live audit logs include peer fingerprint and targets.
	audit := auditBuf.String()
	for _, want := range []string{
		"peer=" + peerFP,
		`target="/v1/snapshot"`,
		`target="/v1/logs?level=warn&lines=50&since=15m&source=systemd"`,
		`target="/v1/bundle"`,
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit log missing %q:\n%s", want, audit)
		}
	}
}

func TestDiagBridgeStrictAllowlistRejection(t *testing.T) {
	t.Setenv("FAKE_MOPHEUS_DIAG", "1")
	selfBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	srv := diagbridge.NewServer(diagbridge.Config{Binary: selfBin})
	t.Cleanup(func() { _ = srv.Close() })

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return newPipeDialer(srv, "sha256:112233445566")(ctx, diagbridge.Port)
			},
			DisableKeepAlives: true,
		},
	}

	badRequests := []struct {
		name       string
		method     string
		path       string
		wantStatus int
	}{
		{name: "invalid source", method: http.MethodGet, path: "/v1/logs?source=shell", wantStatus: http.StatusBadRequest},
		{name: "unknown query param", method: http.MethodGet, path: "/v1/logs?cmd=whoami", wantStatus: http.StatusBadRequest},
		{name: "lines out of range", method: http.MethodGet, path: "/v1/logs?lines=2001", wantStatus: http.StatusBadRequest},
		{name: "lines zero", method: http.MethodGet, path: "/v1/logs?lines=0", wantStatus: http.StatusBadRequest},
		{name: "invalid level", method: http.MethodGet, path: "/v1/logs?level=trace", wantStatus: http.StatusBadRequest},
		{name: "invalid since", method: http.MethodGet, path: "/v1/logs?since=1day", wantStatus: http.StatusBadRequest},
		{name: "negative since", method: http.MethodGet, path: "/v1/logs?since=-5m", wantStatus: http.StatusBadRequest},
		{name: "snapshot extra param", method: http.MethodGet, path: "/v1/snapshot?foo=bar", wantStatus: http.StatusBadRequest},
		{name: "bundle extra param", method: http.MethodGet, path: "/v1/bundle?out=/etc/passwd", wantStatus: http.StatusBadRequest},
		{name: "POST rejected", method: http.MethodPost, path: "/v1/snapshot", wantStatus: http.StatusMethodNotAllowed},
		{name: "unknown path", method: http.MethodGet, path: "/v1/exec", wantStatus: http.StatusNotFound},
	}

	for _, tc := range badRequests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, "http://mopheus-support.tunnel"+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := httpClient.Do(req)
			if err != nil {
				t.Fatalf("http Do: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d; want %d", resp.StatusCode, tc.wantStatus)
			}
		})
	}
}

func TestDiagBridgePropagatesSystemdUnavailable(t *testing.T) {
	t.Setenv("FAKE_MOPHEUS_DIAG", "1")
	t.Setenv("FAKE_MOPHEUS_FAIL_SYSTEMD", "1")
	selfBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	srv := diagbridge.NewServer(diagbridge.Config{Binary: selfBin})
	t.Cleanup(func() { _ = srv.Close() })

	client := diagbridge.NewClient(newPipeDialer(srv, "sha256:998877665544"))
	_, err = client.Logs(context.Background(), diagbridge.LogsQuery{Source: "systemd"})
	if err == nil || !strings.Contains(err.Error(), "DIAG_SYSTEMD_UNAVAILABLE") {
		t.Fatalf("expected DIAG_SYSTEMD_UNAVAILABLE error, got %v", err)
	}
}

func TestDiagBridgePropagatesTaskSandboxForbidden(t *testing.T) {
	t.Setenv("FAKE_MOPHEUS_DIAG", "1")
	t.Setenv("FAKE_MOPHEUS_FORBIDDEN_IN_TASK", "1")
	selfBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	srv := diagbridge.NewServer(diagbridge.Config{Binary: selfBin})
	t.Cleanup(func() { _ = srv.Close() })

	client := diagbridge.NewClient(newPipeDialer(srv, "sha256:998877665544"))

	if _, err := client.Logs(context.Background(), diagbridge.LogsQuery{Source: "systemd"}); err == nil || !strings.Contains(err.Error(), "403 DIAG_SYSTEMD_FORBIDDEN_IN_TASK") {
		t.Fatalf("expected 403 DIAG_SYSTEMD_FORBIDDEN_IN_TASK, got %v", err)
	}
	var buf bytes.Buffer
	if err := client.Bundle(context.Background(), &buf); err == nil || !strings.Contains(err.Error(), "403 DIAG_BUNDLE_FORBIDDEN_IN_TASK") {
		t.Fatalf("expected 403 DIAG_BUNDLE_FORBIDDEN_IN_TASK, got %v", err)
	}
}
