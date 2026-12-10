// Package shell implements the opt-in audited userspace SSH server for
// mopheus-support open --mode shell over tunnel port 22.
//
// It deliberately wraps github.com/tailscale/gliderssh directly instead of
// tailcat.Server.SSHConnHandler so that:
//   - an ephemeral Ed25519 host key is generated strictly in memory (zero disk
//     persistence under os.UserConfigDir()/tailcat/ssh),
//   - port forwarding and SFTP subsystems remain disabled, and
//   - every session open, raw command, exit code, and close is audited live to
//     host stderr with the peer's nodekey fingerprint.
package shell

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ssh "github.com/tailscale/gliderssh"
	gossh "golang.org/x/crypto/ssh"

	"github.com/enmotech/mopheus-support/internal/tunnel"
)

// Port is the fixed tunnel TCP port serving the opt-in audited SSH server.
const Port uint16 = 22

// Config configures the audited userspace SSH server.
type Config struct {
	AuditWriter io.Writer
}

// Server handles incoming tunnel port 22 connections with an in-memory
// ephemeral Ed25519 host key and live command-level stderr auditing.
type Server struct {
	hostKey     gossh.Signer
	auditWriter io.Writer
	auditMu     sync.Mutex

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
}

// NewServer constructs an audited SSH server with a fresh in-memory Ed25519
// host key. No files are read from or written to disk.
func NewServer(cfg Config) (*Server, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral ed25519 host key: %w", err)
	}
	signer, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("create ssh host key signer: %w", err)
	}

	return &Server{
		hostKey:     signer,
		auditWriter: cfg.AuditWriter,
		conns:       make(map[net.Conn]struct{}),
	}, nil
}

// HandleConn serves an accepted tunnel connection as a controlled SSH session.
func (s *Server) HandleConn(c tunnel.Conn) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = c.Close()
		return
	}
	s.conns[c.Conn] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.conns, c.Conn)
		s.mu.Unlock()
		_ = c.Close()
	}()

	srv := &ssh.Server{
		Handler: s.sessionHandler(c.PeerKey, c.PeerFingerprint),
		// Peer authentication is already enforced at the WireGuard tunnel layer
		// via tailcat.Server.AllowClient.
		NoClientAuthHandler: func(ctx ssh.Context) error { return nil },
		ChannelHandlers: map[string]ssh.ChannelHandler{
			"session": ssh.DefaultSessionHandler,
		},
		RequestHandlers:   map[string]ssh.RequestHandler{},
		SubsystemHandlers: map[string]ssh.SubsystemHandler{},
	}
	srv.AddHostKey(s.hostKey)
	srv.HandleConn(c.Conn)
}

// Close closes all active SSH connections handled by this server.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	active := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.conns = make(map[net.Conn]struct{})
	s.mu.Unlock()

	for _, c := range active {
		_ = c.Close()
	}
	return nil
}

func (s *Server) sessionHandler(peerKey, peerFP string) ssh.Handler {
	if peerFP == "" {
		peerFP = "sha256:unknown"
	}
	return func(sess ssh.Session) {
		s.auditf("event=shell_session_open peer=%s", peerFP)
		defer s.auditf("event=shell_session_close peer=%s", peerFP)

		rawCmd := sess.RawCommand()
		if strings.TrimSpace(rawCmd) == "" {
			s.auditf("event=shell_exec_rejected peer=%s reason=%q", peerFP, "interactive shell disabled")
			_, _ = io.WriteString(sess.Stderr(), "interactive shell is disabled; pass a command via mopheus-support exec <tc-addr> --key-file <path> -- <command...>\n")
			_ = sess.Exit(1)
			return
		}

		s.auditf("event=shell_exec_start peer=%s command=%q", peerFP, rawCmd)

		cmd := buildShellCommand(sess.Context(), rawCmd)
		env := os.Environ()
		if peerKey != "" {
			env = append(env, "MOPHEUS_SUPPORT_PEER_KEY="+peerKey)
		}
		cmd.Env = env

		code := runWithPipes(sess, cmd)
		s.auditf("event=shell_exec_done peer=%s command=%q exit_code=%d", peerFP, rawCmd, code)
		_ = sess.Exit(code)
	}
}

func runWithPipes(sess ssh.Session, cmd *exec.Cmd) int {
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		_, _ = fmt.Fprintf(sess.Stderr(), "stdin pipe: %v\n", err)
		return 1
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_, _ = fmt.Fprintf(sess.Stderr(), "stdout pipe: %v\n", err)
		return 1
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		_, _ = fmt.Fprintf(sess.Stderr(), "stderr pipe: %v\n", err)
		return 1
	}

	if err := cmd.Start(); err != nil {
		_, _ = fmt.Fprintf(sess.Stderr(), "start command: %v\n", err)
		return 1
	}

	go func() {
		defer stdinPipe.Close()
		_, _ = io.Copy(stdinPipe, sess)
	}()

	outputDone := make(chan struct{})
	var openStreams atomic.Int32
	openStreams.Store(2)
	doneOne := func() {
		if openStreams.Add(-1) == 0 {
			close(outputDone)
		}
	}

	go func() {
		defer doneOne()
		_, _ = io.Copy(sess, stdoutPipe)
	}()
	go func() {
		defer doneOne()
		_, _ = io.Copy(sess.Stderr(), stderrPipe)
	}()

	<-outputDone
	if err := cmd.Wait(); err != nil {
		return extractExitCode(err)
	}
	return 0
}

func extractExitCode(err error) int {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return 1
}

func (s *Server) auditf(format string, args ...any) {
	if s.auditWriter == nil {
		return
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	ts := time.Now().UTC().Format(time.RFC3339)
	_, _ = fmt.Fprintf(s.auditWriter, "[audit %s] "+format+"\n", append([]any{ts}, args...)...)
}
