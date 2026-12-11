package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/enmotech/mopheus-support/internal/tunnel/testderp"
)

func TestMain(m *testing.M) {
	if os.Getenv("FAKE_MOPHEUS_CLI_E2E") == "1" {
		runFakeDiagBinary(os.Args[1:])
		return
	}
	testderp.InitTestEnv()
	os.Exit(m.Run())
}

func runFakeDiagBinary(args []string) {
	profile := "default"
	i := 0
	if len(args) >= 2 && args[0] == "--profile" {
		profile = args[1]
		i = 2
	}
	if i >= len(args) || args[i] != "diag" || i+1 >= len(args) {
		fmt.Fprintf(os.Stderr, "invalid fake diag args: %v\n", args)
		os.Exit(2)
	}
	sub := args[i+1:]
	switch sub[0] {
	case "snapshot":
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"schemaVersion": "v1",
			"mode":          "host",
			"collectedAt":   "2026-12-11T00:00:00Z",
			"cliVersion":    "v2.2.20",
			"os":            "linux",
			"arch":          "amd64",
			"profile":       profile,
			"daemonHealth":  map[string]any{"status": "healthy"},
			"systemd":       map[string]any{"managed": true, "status": "active", "journalStatus": "ok"},
		})
	case "logs":
		source := "daemon"
		for idx := 0; idx < len(sub)-1; idx++ {
			if sub[idx] == "--source" {
				source = sub[idx+1]
			}
		}
		_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
			"schemaVersion": "v1",
			"mode":          "host",
			"source":        source,
			"logFile":       "/var/log/mopheus/daemon.log",
			"totalLines":    1,
			"truncated":     false,
			"args":          sub,
			"entries": []map[string]any{
				{"time": "2026-12-11T00:00:00Z", "level": "warn", "msg": "sanitized-log-line"},
			},
		})
	case "bundle":
		gw := gzip.NewWriter(os.Stdout)
		_, _ = io.WriteString(gw, "sanitized-bundle-profile="+profile)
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

func extractField(output, prefix string) string {
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix))
		}
	}
	return ""
}

func TestCLIValidationAndHelp(t *testing.T) {
	run := func(args ...string) (int, string, string) {
		var outBuf, errBuf bytes.Buffer
		app := &App{Stdout: &outBuf, Stderr: &errBuf}
		code := app.Run(context.Background(), args)
		return code, outBuf.String(), errBuf.String()
	}

	if code, out, _ := run("--help"); code != 0 || !strings.Contains(out, "mopheus-support <command>") {
		t.Fatalf("--help code=%d out=%q", code, out)
	}
	if code, out, _ := run("version"); code != 0 || !strings.Contains(out, "mopheus-support") {
		t.Fatalf("version code=%d out=%q", code, out)
	}
	if code, _, errStr := run("bogus"); code != 2 || !strings.Contains(errStr, "unknown command") {
		t.Fatalf("bogus code=%d err=%q", code, errStr)
	}
	if code, _, errStr := run("open"); code != 2 || !strings.Contains(errStr, "fail-closed") {
		t.Fatalf("open without allow-key code=%d err=%q", code, errStr)
	}
	if code, _, errStr := run("open", "--mode", "root", "--allow-key", "nodekey:abc"); code != 2 || !strings.Contains(errStr, "invalid --mode") {
		t.Fatalf("open invalid mode code=%d err=%q", code, errStr)
	}
	if code, _, errStr := run("open", "--ttl", "3h", "--allow-key", "nodekey:abc"); code != 2 || !strings.Contains(errStr, "exceeds maximum") {
		t.Fatalf("open ttl over max code=%d err=%q", code, errStr)
	}
	if code, _, errStr := run("logs", "tc123", "--source", "bad"); code != 2 || !strings.Contains(errStr, "invalid --source") {
		t.Fatalf("logs invalid source code=%d err=%q", code, errStr)
	}
	if code, _, errStr := run("exec", "tc123"); code != 2 || !strings.Contains(errStr, "required") {
		t.Fatalf("exec missing command code=%d err=%q", code, errStr)
	}
	if code, _, errStr := run("keygen"); code != 2 || !strings.Contains(errStr, "--out is required") {
		t.Fatalf("keygen missing --out code=%d err=%q", code, errStr)
	}
}

func TestE2ELoopbackReadonlyWorkflowAndTeardown(t *testing.T) {
	t.Setenv("FAKE_MOPHEUS_CLI_E2E", "1")
	selfBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	derpCfg := testderp.Start(t)
	tmpDir := t.TempDir()

	// 1. Generate allowed and denied client keys via CLI keygen.
	allowedKeyFile := filepath.Join(tmpDir, "allowed.key")
	var kgOut, kgErr bytes.Buffer
	if code := (&App{Stdout: &kgOut, Stderr: &kgErr}).Run(context.Background(), []string{"keygen", "--out", allowedKeyFile}); code != 0 {
		t.Fatalf("keygen allowed failed (%d): %s", code, kgErr.String())
	}
	allowedPub := extractField(kgOut.String(), "Public key:")
	allowedFP := extractField(kgOut.String(), "Fingerprint:")
	if !strings.HasPrefix(allowedPub, "nodekey:") || !strings.HasPrefix(allowedFP, "sha256:") {
		t.Fatalf("unexpected keygen output:\n%s", kgOut.String())
	}

	deniedKeyFile := filepath.Join(tmpDir, "denied.key")
	kgOut.Reset()
	kgErr.Reset()
	if code := (&App{Stdout: &kgOut, Stderr: &kgErr}).Run(context.Background(), []string{"keygen", "--out", deniedKeyFile}); code != 0 {
		t.Fatalf("keygen denied failed (%d): %s", code, kgErr.String())
	}
	deniedFP := extractField(kgOut.String(), "Fingerprint:")

	// 2. Start host tunnel in default readonly mode.
	var hostOut, hostErr syncBuffer
	addrCh := make(chan string, 1)
	openCtx, cancelOpen := context.WithCancel(context.Background())
	defer cancelOpen()

	hostApp := &App{
		Stdout:          &hostOut,
		Stderr:          &hostErr,
		DiagBinary:      selfBin,
		DERPOverride:    &derpCfg,
		OnTunnelStarted: func(addr string) { addrCh <- addr },
	}
	openDone := make(chan int, 1)
	go func() {
		openDone <- hostApp.Run(openCtx, []string{"open", "--profile", "staging", "--allow-key", allowedPub})
	}()

	var tcAddr string
	select {
	case tcAddr = <-addrCh:
	case code := <-openDone:
		t.Fatalf("open exited prematurely (%d): stdout=%s stderr=%s", code, hostOut.String(), hostErr.String())
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for open to publish tc address")
	}
	if !strings.HasPrefix(tcAddr, "tc") {
		t.Fatalf("expected tc address, got %q", tcAddr)
	}

	// 3. inspect --output json & --output table
	var cliOut, cliErr bytes.Buffer
	clientApp := &App{Stdout: &cliOut, Stderr: &cliErr, DialTimeout: 15 * time.Second}
	if code := clientApp.Run(context.Background(), []string{"inspect", tcAddr, "--key-file", allowedKeyFile, "--output", "json"}); code != 0 {
		t.Fatalf("inspect json failed (%d): %s", code, cliErr.String())
	}
	if !strings.Contains(cliOut.String(), `"schemaVersion":"v1"`) || !strings.Contains(cliOut.String(), `"profile":"staging"`) {
		t.Fatalf("unexpected inspect json output: %s", cliOut.String())
	}

	cliOut.Reset()
	cliErr.Reset()
	if code := clientApp.Run(context.Background(), []string{"inspect", tcAddr, "--key-file", allowedKeyFile, "--output", "table"}); code != 0 {
		t.Fatalf("inspect table failed (%d): %s", code, cliErr.String())
	}
	if !strings.Contains(cliOut.String(), "daemonHealth") || !strings.Contains(cliOut.String(), "staging") {
		t.Fatalf("unexpected inspect table output:\n%s", cliOut.String())
	}

	// 4. logs --source systemd with all allowlisted flags + table mode
	cliOut.Reset()
	cliErr.Reset()
	if code := clientApp.Run(context.Background(), []string{
		"logs", tcAddr, "--key-file", allowedKeyFile,
		"--source", "systemd", "--lines", "50", "--since", "15m", "--level", "warn", "--output", "json",
	}); code != 0 {
		t.Fatalf("logs systemd json failed (%d): %s", code, cliErr.String())
	}
	if !strings.Contains(cliOut.String(), `"source":"systemd"`) || !strings.Contains(cliOut.String(), `"sanitized-log-line"`) {
		t.Fatalf("unexpected logs json output: %s", cliOut.String())
	}

	cliOut.Reset()
	cliErr.Reset()
	if code := clientApp.Run(context.Background(), []string{"logs", tcAddr, "--key-file", allowedKeyFile, "--output", "table"}); code != 0 {
		t.Fatalf("logs table failed (%d): %s", code, cliErr.String())
	}
	if !strings.Contains(cliOut.String(), "sanitized-log-line") {
		t.Fatalf("unexpected logs table output:\n%s", cliOut.String())
	}

	// 5. bundle downloads valid gzip archive
	bundlePath := filepath.Join(tmpDir, "out", "diag.tar.gz")
	cliOut.Reset()
	cliErr.Reset()
	if code := clientApp.Run(context.Background(), []string{"bundle", tcAddr, "--key-file", allowedKeyFile, "--out", bundlePath}); code != 0 {
		t.Fatalf("bundle failed (%d): %s", code, cliErr.String())
	}
	f, err := os.Open(bundlePath)
	if err != nil {
		t.Fatalf("open bundle: %v", err)
	}
	gr, err := gzip.NewReader(f)
	if err != nil {
		_ = f.Close()
		t.Fatalf("gzip reader: %v", err)
	}
	bundlePlain, err := io.ReadAll(gr)
	_ = gr.Close()
	_ = f.Close()
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	if string(bundlePlain) != "sanitized-bundle-profile=staging" {
		t.Fatalf("bundle content = %q", string(bundlePlain))
	}

	// 6. exec under default readonly mode must be rejected cleanly.
	cliOut.Reset()
	cliErr.Reset()
	if code := clientApp.Run(context.Background(), []string{"exec", tcAddr, "--key-file", allowedKeyFile, "--", "echo", "nope"}); code == 0 {
		t.Fatalf("expected exec under readonly mode to fail, stdout=%s", cliOut.String())
	}
	if !strings.Contains(cliErr.String(), "--mode readonly") {
		t.Errorf("expected readonly explanation in exec error, got: %s", cliErr.String())
	}

	// 7. Non-allowlisted client is rejected.
	cliOut.Reset()
	cliErr.Reset()
	deniedApp := &App{Stdout: &cliOut, Stderr: &cliErr, DialTimeout: 2 * time.Second}
	if code := deniedApp.Run(context.Background(), []string{"inspect", tcAddr, "--key-file", deniedKeyFile}); code == 0 {
		t.Fatalf("expected non-allowlisted client to be rejected, stdout=%s", cliOut.String())
	}

	// 8. Simulate Ctrl-C shutdown and verify old address is immediately invalidated.
	cancelOpen()
	select {
	case code := <-openDone:
		if code != 0 {
			t.Fatalf("open exit code after cancel = %d; want 0 (stderr=%s)", code, hostErr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("open did not exit promptly after Ctrl-C cancel")
	}

	audit := hostErr.String()
	for _, want := range []string{
		"event=peer_admitted peer=" + allowedFP,
		"event=peer_rejected peer=" + deniedFP,
		"event=diag_http peer=" + allowedFP + ` method=GET target="/v1/snapshot"`,
		"event=diag_http peer=" + allowedFP + ` method=GET target="/v1/logs?level=warn&lines=50&since=15m&source=systemd"`,
		"event=diag_http peer=" + allowedFP + ` method=GET target="/v1/bundle"`,
		"event=tunnel_closed reason=signal",
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("host audit log missing %q:\n%s", want, audit)
		}
	}

	cliOut.Reset()
	cliErr.Reset()
	afterCloseApp := &App{Stdout: &cliOut, Stderr: &cliErr, DialTimeout: 2 * time.Second}
	if code := afterCloseApp.Run(context.Background(), []string{"inspect", tcAddr, "--key-file", allowedKeyFile}); code == 0 {
		t.Fatal("expected inspect to fail after host tunnel closed")
	}
}

func TestE2ELoopbackShellModeAndAudit(t *testing.T) {
	derpCfg := testderp.Start(t)
	tmpDir := t.TempDir()
	cfgRoot := filepath.Join(tmpDir, "config-home")
	t.Setenv("XDG_CONFIG_HOME", cfgRoot)
	t.Setenv("HOME", cfgRoot)

	allowedKeyFile := filepath.Join(tmpDir, "dev.key")
	var kgOut, kgErr bytes.Buffer
	if code := (&App{Stdout: &kgOut, Stderr: &kgErr}).Run(context.Background(), []string{"keygen", "--out", allowedKeyFile}); code != 0 {
		t.Fatalf("keygen failed (%d): %s", code, kgErr.String())
	}
	allowedPub := extractField(kgOut.String(), "Public key:")
	allowedFP := extractField(kgOut.String(), "Fingerprint:")

	// Start host in explicit --mode shell using DefaultAllowKey (simulating -ldflags injection).
	var hostOut, hostErr syncBuffer
	addrCh := make(chan string, 1)
	openCtx, cancelOpen := context.WithCancel(context.Background())
	defer cancelOpen()

	hostApp := &App{
		Stdout:          &hostOut,
		Stderr:          &hostErr,
		DefaultAllowKey: allowedPub,
		DERPOverride:    &derpCfg,
		OnTunnelStarted: func(addr string) { addrCh <- addr },
	}
	openDone := make(chan int, 1)
	go func() {
		openDone <- hostApp.Run(openCtx, []string{"open", "--mode", "shell", "--ttl", "5m"})
	}()

	var tcAddr string
	select {
	case tcAddr = <-addrCh:
	case code := <-openDone:
		t.Fatalf("open --mode shell exited prematurely (%d): %s", code, hostErr.String())
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for shell tunnel")
	}

	// 1. Successful exec
	var cliOut, cliErr bytes.Buffer
	clientApp := &App{Stdout: &cliOut, Stderr: &cliErr, DialTimeout: 15 * time.Second}
	if code := clientApp.Run(context.Background(), []string{"exec", tcAddr, "--key-file", allowedKeyFile, "--", "echo", "shell-works"}); code != 0 {
		t.Fatalf("exec echo failed (%d): stderr=%s", code, cliErr.String())
	}
	if strings.TrimSpace(cliOut.String()) != "shell-works" {
		t.Fatalf("exec stdout = %q; want shell-works", cliOut.String())
	}

	// 2. Non-zero exit code + stderr propagation
	cliOut.Reset()
	cliErr.Reset()
	code := clientApp.Run(context.Background(), []string{"exec", tcAddr, "--key-file", allowedKeyFile, "--", "echo boom >&2; exit 7"})
	if code != 7 {
		t.Fatalf("exec exit code = %d; want 7 (stderr=%s)", code, cliErr.String())
	}
	if strings.TrimSpace(cliErr.String()) != "boom" {
		t.Fatalf("exec stderr = %q; want boom", cliErr.String())
	}

	cancelOpen()
	<-openDone

	audit := hostErr.String()
	for _, want := range []string{
		"event=shell_session_open peer=" + allowedFP,
		`event=shell_exec_start peer=` + allowedFP + ` command="echo shell-works"`,
		`event=shell_exec_done peer=` + allowedFP + ` command="echo shell-works" exit_code=0`,
		`event=shell_exec_done peer=` + allowedFP + ` command="echo boom >&2; exit 7" exit_code=7`,
		"event=shell_session_close peer=" + allowedFP,
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("host audit log missing %q:\n%s", want, audit)
		}
	}

	// Zero SSH host key persistence on host.
	if _, err := os.Stat(filepath.Join(cfgRoot, "tailcat")); !os.IsNotExist(err) {
		t.Fatalf("unexpected persisted tailcat config directory under %s", cfgRoot)
	}
}

func TestE2ELoopbackTTLExpiration(t *testing.T) {
	derpCfg := testderp.Start(t)
	tmpDir := t.TempDir()

	keyFile := filepath.Join(tmpDir, "client.key")
	var kgOut, kgErr bytes.Buffer
	if code := (&App{Stdout: &kgOut, Stderr: &kgErr}).Run(context.Background(), []string{"keygen", "--out", keyFile}); code != 0 {
		t.Fatalf("keygen failed (%d): %s", code, kgErr.String())
	}
	pub := extractField(kgOut.String(), "Public key:")

	var hostOut, hostErr syncBuffer
	addrCh := make(chan string, 1)
	hostApp := &App{
		Stdout:          &hostOut,
		Stderr:          &hostErr,
		DERPOverride:    &derpCfg,
		OnTunnelStarted: func(addr string) { addrCh <- addr },
	}
	openDone := make(chan int, 1)
	go func() {
		openDone <- hostApp.Run(context.Background(), []string{"open", "--ttl", "1s", "--allow-key", pub})
	}()

	var tcAddr string
	select {
	case tcAddr = <-addrCh:
	case code := <-openDone:
		t.Fatalf("open exited early (%d): %s", code, hostErr.String())
	case <-time.After(15 * time.Second):
		t.Fatal("timed out waiting for tunnel start")
	}

	select {
	case code := <-openDone:
		if code != 0 {
			t.Fatalf("open exit code after TTL = %d; want 0", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("open did not exit after 1s TTL")
	}

	if !strings.Contains(hostErr.String(), "event=tunnel_closed reason=ttl_expired") {
		t.Errorf("expected ttl_expired close audit, got:\n%s", hostErr.String())
	}

	var cliOut, cliErr bytes.Buffer
	afterTTL := &App{Stdout: &cliOut, Stderr: &cliErr, DialTimeout: 2 * time.Second}
	if code := afterTTL.Run(context.Background(), []string{"inspect", tcAddr, "--key-file", keyFile}); code == 0 {
		t.Fatal("expected inspect after TTL expiration to fail")
	}
}
