package shell_test

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/enmotech/mopheus-support/internal/shell"
	"github.com/enmotech/mopheus-support/internal/tunnel"
)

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

func TestFormatCommand(t *testing.T) {
	if got := shell.FormatCommand([]string{"ps aux | grep mopheus"}); got != "ps aux | grep mopheus" {
		t.Fatalf("single arg = %q; want verbatim", got)
	}
	if got := shell.FormatCommand([]string{"uname", "-a"}); got != "uname -a" {
		t.Fatalf("simple multi-arg = %q; want %q", got, "uname -a")
	}
	if got := shell.FormatCommand([]string{"echo", "hello world", "it's"}); got != "echo 'hello world' 'it'\\''s'" {
		t.Fatalf("quoted multi-arg = %q", got)
	}
}

func newLoopbackConnPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback tcp: %v", err)
	}
	defer ln.Close()

	srvCh := make(chan net.Conn, 1)
	errCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		srvCh <- c
	}()

	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial loopback tcp: %v", err)
	}
	select {
	case c2 := <-srvCh:
		return c1, c2
	case err := <-errCh:
		_ = c1.Close()
		t.Fatalf("accept loopback tcp: %v", err)
		return nil, nil
	}
}

func TestShellAuditedExecAndZeroPersistence(t *testing.T) {
	cfgRoot := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgRoot)
	t.Setenv("HOME", cfgRoot)

	var auditBuf syncBuffer
	srv, err := shell.NewServer(shell.Config{AuditWriter: &auditBuf})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	const peerFP = "sha256:deadbeef0011"
	runOne := func(cmd string) (int, string, string, error) {
		c1, c2 := newLoopbackConnPair(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.HandleConn(tunnel.Conn{
				Conn:            c2,
				PeerKey:         "nodekey:testpeer",
				PeerFingerprint: peerFP,
			})
		}()
		var outBuf, errBuf bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		code, err := shell.RunCommand(ctx, c1, cmd, nil, &outBuf, &errBuf)
		_ = c1.Close()
		<-done
		return code, outBuf.String(), errBuf.String(), err
	}

	// 1. Successful command with stdout + stderr
	code, outStr, errStr, err := runOne("echo hello-out && echo hello-err >&2")
	if err != nil {
		t.Fatalf("RunCommand success case: %v", err)
	}
	if code != 0 {
		t.Fatalf("exit code = %d; want 0", code)
	}
	if strings.TrimSpace(outStr) != "hello-out" {
		t.Fatalf("stdout = %q; want hello-out", outStr)
	}
	if strings.TrimSpace(errStr) != "hello-err" {
		t.Fatalf("stderr = %q; want hello-err", errStr)
	}

	// 2. Non-zero exit code propagates accurately
	code, _, _, err = runOne("exit 42")
	if err != nil {
		t.Fatalf("RunCommand non-zero case: %v", err)
	}
	if code != 42 {
		t.Fatalf("exit code = %d; want 42", code)
	}

	// 3. Verify live stderr audit log
	audit := auditBuf.String()
	for _, want := range []string{
		"event=shell_session_open peer=" + peerFP,
		`event=shell_exec_start peer=` + peerFP + ` command="echo hello-out && echo hello-err >&2"`,
		`event=shell_exec_done peer=` + peerFP + ` command="echo hello-out && echo hello-err >&2" exit_code=0`,
		`event=shell_exec_done peer=` + peerFP + ` command="exit 42" exit_code=42`,
		"event=shell_session_close peer=" + peerFP,
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit log missing %q:\n%s", want, audit)
		}
	}

	// 4. Verify ZERO SSH host keys persisted under user config directory.
	if _, err := os.Stat(filepath.Join(cfgRoot, "tailcat")); !os.IsNotExist(err) {
		t.Fatalf("expected no tailcat config dir written under %s, stat err = %v", cfgRoot, err)
	}
}

func TestShellRejectsInteractiveSession(t *testing.T) {
	var auditBuf syncBuffer
	srv, err := shell.NewServer(shell.Config{AuditWriter: &auditBuf})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	c1, c2 := newLoopbackConnPair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleConn(tunnel.Conn{
			Conn:            c2,
			PeerKey:         "nodekey:testpeer",
			PeerFingerprint: "sha256:001122334455",
		})
	}()

	sshConn, chans, reqs, err := gossh.NewClientConn(c1, "mopheus-support.tunnel", &gossh.ClientConfig{
		User:            "mopheus-support",
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClientConn: %v", err)
	}
	client := gossh.NewClient(sshConn, chans, reqs)
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	var errBuf bytes.Buffer
	sess.Stderr = &errBuf
	if err := sess.Shell(); err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if err := sess.Wait(); err == nil {
		t.Fatal("expected interactive shell session to exit non-zero")
	}
	_ = sess.Close()
	_ = client.Close()
	<-done

	if !strings.Contains(errBuf.String(), "interactive shell is disabled") {
		t.Errorf("expected rejection message on stderr, got %q", errBuf.String())
	}
	if !strings.Contains(auditBuf.String(), "event=shell_exec_rejected") {
		t.Errorf("expected shell_exec_rejected in audit log, got:\n%s", auditBuf.String())
	}
}

func TestShellSignalKilledExitCode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX kill -9 signal semantics are Unix-only")
	}

	var auditBuf syncBuffer
	srv, err := shell.NewServer(shell.Config{AuditWriter: &auditBuf})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	c1, c2 := newLoopbackConnPair(t)
	done := make(chan struct{})
	const peerFP = "sha256:sigkill00001"
	go func() {
		defer close(done)
		srv.HandleConn(tunnel.Conn{
			Conn:            c2,
			PeerKey:         "nodekey:testpeer",
			PeerFingerprint: peerFP,
		})
	}()

	var outBuf, errBuf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	code, err := shell.RunCommand(ctx, c1, "kill -9 $$", nil, &outBuf, &errBuf)
	_ = c1.Close()
	<-done

	if err != nil {
		t.Fatalf("RunCommand: %v", err)
	}
	if code != 137 {
		t.Fatalf("exit code = %d; want 137 (128+SIGKILL)", code)
	}
	wantAudit := `event=shell_exec_done peer=` + peerFP + ` command="kill -9 $$" exit_code=137`
	if !strings.Contains(auditBuf.String(), wantAudit) {
		t.Fatalf("audit log missing %q:\n%s", wantAudit, auditBuf.String())
	}
}
