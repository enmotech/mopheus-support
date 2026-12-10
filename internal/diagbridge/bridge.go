// Package diagbridge exposes read-only sanitized Mopheus diagnostics over
// tunnel port 8080 by invoking the host mopheus diag CLI with strict argument
// allowlisting and live stderr access auditing.
package diagbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/enmotech/mopheus-support/internal/tunnel"
)

const (
	// Port is the fixed tunnel TCP port serving read-only diagnostic HTTP endpoints.
	Port uint16 = 8080

	// DefaultBinary is the host Mopheus CLI binary invoked for diagnostics.
	DefaultBinary = "mopheus"

	// DefaultCommandTimeout bounds a single host mopheus diag execution.
	DefaultCommandTimeout = 30 * time.Second

	// DefaultLogLines is the default maximum number of log lines returned by /v1/logs.
	DefaultLogLines = 200

	// MaxLogLines is the upper bound for the lines parameter on /v1/logs.
	MaxLogLines = 2000

	maxBundleBytes = 64 << 20 // 64 MiB
)

// Config configures the read-only diagnostic HTTP bridge.
type Config struct {
	Binary         string
	Profile        string
	AuditWriter    io.Writer
	CommandTimeout time.Duration
}

type peerContextKey struct{}

type peerMeta struct {
	Key         string
	Fingerprint string
}

// Server serves GET /v1/snapshot, GET /v1/logs, and GET /v1/bundle over
// incoming tunnel.Conn streams.
type Server struct {
	binary      string
	profile     string
	auditWriter io.Writer
	auditMu     sync.Mutex
	cmdTimeout  time.Duration

	ln      *connListener
	httpSrv *http.Server

	closeOnce sync.Once
}

// NewServer creates and starts a read-only diagnostic bridge HTTP server.
func NewServer(cfg Config) *Server {
	bin := strings.TrimSpace(cfg.Binary)
	if bin == "" {
		bin = DefaultBinary
	}
	timeout := cfg.CommandTimeout
	if timeout <= 0 {
		timeout = DefaultCommandTimeout
	}

	s := &Server{
		binary:      bin,
		profile:     strings.TrimSpace(cfg.Profile),
		auditWriter: cfg.AuditWriter,
		cmdTimeout:  timeout,
		ln:          newConnListener(),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/snapshot", s.handleSnapshot)
	mux.HandleFunc("/v1/logs", s.handleLogs)
	mux.HandleFunc("/v1/bundle", s.handleBundle)
	mux.HandleFunc("/", s.handleNotFound)

	s.httpSrv = &http.Server{
		Handler:           s.withAudit(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if tc, ok := c.(tunnel.Conn); ok {
				return context.WithValue(ctx, peerContextKey{}, peerMeta{
					Key:         tc.PeerKey,
					Fingerprint: tc.PeerFingerprint,
				})
			}
			return ctx
		},
	}

	go func() {
		_ = s.httpSrv.Serve(s.ln)
	}()

	return s
}

// HandleConn hands an accepted tunnel TCP connection to the HTTP server.
func (s *Server) HandleConn(c tunnel.Conn) {
	if !s.ln.Enqueue(c) {
		_ = c.Close()
	}
}

// Close shuts down the HTTP server and closes the internal listener.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = s.httpSrv.Shutdown(ctx)
		_ = s.ln.Close()
	})
	return err
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Server) withAudit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		fp := tunnel.UnknownFingerprint
		if pm, ok := r.Context().Value(peerContextKey{}).(peerMeta); ok && pm.Fingerprint != "" {
			fp = pm.Fingerprint
		}
		summary := r.URL.Path
		if r.URL.RawQuery != "" {
			summary += "?" + r.URL.RawQuery
		}
		s.auditf("event=diag_http peer=%s method=%s target=%q status=%d", fp, r.Method, summary, rec.status)
	})
}

func (s *Server) handleNotFound(w http.ResponseWriter, r *http.Request) {
	writeJSONError(w, http.StatusNotFound, "DIAG_NOT_FOUND", fmt.Sprintf("unknown endpoint %q", r.URL.Path))
}

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "DIAG_METHOD_NOT_ALLOWED", "only GET is allowed")
		return
	}
	if len(r.URL.Query()) > 0 {
		writeJSONError(w, http.StatusBadRequest, "DIAG_INVALID_ARGUMENT", "snapshot accepts no query parameters")
		return
	}

	out, err := s.runDiag(r.Context(), "snapshot", "--output", "json")
	if err != nil {
		s.writeExecError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "DIAG_METHOD_NOT_ALLOWED", "only GET is allowed")
		return
	}

	q := r.URL.Query()
	for k, vals := range q {
		switch k {
		case "source", "lines", "since", "level":
			if len(vals) > 1 {
				writeJSONError(w, http.StatusBadRequest, "DIAG_INVALID_ARGUMENT", fmt.Sprintf("duplicate query parameter %q", k))
				return
			}
		default:
			writeJSONError(w, http.StatusBadRequest, "DIAG_INVALID_ARGUMENT", fmt.Sprintf("unknown query parameter %q; allowed: source, lines, since, level", k))
			return
		}
	}

	source := strings.TrimSpace(q.Get("source"))
	if source == "" {
		source = "daemon"
	}
	if source != "daemon" && source != "systemd" {
		writeJSONError(w, http.StatusBadRequest, "DIAG_INVALID_ARGUMENT", fmt.Sprintf("invalid source %q: allowed values are daemon, systemd", source))
		return
	}

	lines := DefaultLogLines
	if rawLines := strings.TrimSpace(q.Get("lines")); rawLines != "" {
		n, err := strconv.Atoi(rawLines)
		if err != nil || n < 1 || n > MaxLogLines {
			writeJSONError(w, http.StatusBadRequest, "DIAG_INVALID_ARGUMENT", fmt.Sprintf("invalid lines %q: must be an integer between 1 and %d", rawLines, MaxLogLines))
			return
		}
		lines = n
	}

	since := strings.TrimSpace(q.Get("since"))
	if since != "" {
		d, err := time.ParseDuration(since)
		if err != nil || d <= 0 {
			writeJSONError(w, http.StatusBadRequest, "DIAG_INVALID_ARGUMENT", fmt.Sprintf("invalid since %q: expected positive Go duration such as 15m, 1h", since))
			return
		}
	}

	level := strings.TrimSpace(q.Get("level"))
	if level != "" {
		switch level {
		case "debug", "info", "warn", "error":
		default:
			writeJSONError(w, http.StatusBadRequest, "DIAG_INVALID_ARGUMENT", fmt.Sprintf("invalid level %q: allowed values are debug, info, warn, error", level))
			return
		}
	}

	args := []string{"logs", "--output", "json", "--source", source, "--lines", strconv.Itoa(lines)}
	if since != "" {
		args = append(args, "--since", since)
	}
	if level != "" {
		args = append(args, "--level", level)
	}

	out, err := s.runDiag(r.Context(), args...)
	if err != nil {
		s.writeExecError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func (s *Server) handleBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "DIAG_METHOD_NOT_ALLOWED", "only GET is allowed")
		return
	}
	if len(r.URL.Query()) > 0 {
		writeJSONError(w, http.StatusBadRequest, "DIAG_INVALID_ARGUMENT", "bundle accepts no query parameters")
		return
	}

	out, err := s.runDiag(r.Context(), "bundle", "--out", "-")
	if err != nil {
		s.writeExecError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="mopheus-diag.tar.gz"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

type diagExecError struct {
	code    string
	message string
}

func (e *diagExecError) Error() string {
	return e.message
}

func (s *Server) runDiag(ctx context.Context, subArgs ...string) ([]byte, error) {
	runCtx, cancel := context.WithTimeout(ctx, s.cmdTimeout)
	defer cancel()

	args := make([]string, 0, len(subArgs)+3)
	if s.profile != "" {
		args = append(args, "--profile", s.profile)
	}
	args = append(args, "diag")
	args = append(args, subArgs...)

	// Direct exec without shell interpolation.
	cmd := exec.CommandContext(runCtx, s.binary, args...)
	var stdout limitedBuffer
	stdout.limit = maxBundleBytes
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if stdout.exceeded {
			return nil, &diagExecError{
				code:    "DIAG_OUTPUT_TOO_LARGE",
				message: fmt.Sprintf("diagnostic output exceeded %d bytes limit", maxBundleBytes),
			}
		}
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg == "" {
			errMsg = strings.TrimSpace(stdout.buf.String())
		}
		if errMsg == "" {
			errMsg = err.Error()
		}
		if len(errMsg) > 2048 {
			errMsg = errMsg[:2048] + "..."
		}
		code := "DIAG_EXEC_FAILED"
		switch {
		case strings.Contains(errMsg, "DIAG_BUNDLE_FORBIDDEN_IN_TASK"):
			code = "DIAG_BUNDLE_FORBIDDEN_IN_TASK"
		case strings.Contains(errMsg, "DIAG_SYSTEMD_FORBIDDEN_IN_TASK"):
			code = "DIAG_SYSTEMD_FORBIDDEN_IN_TASK"
		case strings.Contains(errMsg, "DIAG_SYSTEMD_UNAVAILABLE"):
			code = "DIAG_SYSTEMD_UNAVAILABLE"
		}
		return nil, &diagExecError{code: code, message: errMsg}
	}

	return stdout.buf.Bytes(), nil
}

func (s *Server) writeExecError(w http.ResponseWriter, err error) {
	var de *diagExecError
	if errors.As(err, &de) {
		status := http.StatusBadGateway
		switch de.code {
		case "DIAG_BUNDLE_FORBIDDEN_IN_TASK", "DIAG_SYSTEMD_FORBIDDEN_IN_TASK":
			status = http.StatusForbidden
		case "DIAG_SYSTEMD_UNAVAILABLE":
			status = http.StatusServiceUnavailable
		}
		writeJSONError(w, status, de.code, de.message)
		return
	}
	writeJSONError(w, http.StatusBadGateway, "DIAG_EXEC_FAILED", err.Error())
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

type errorPayload struct {
	Code  string `json:"code"`
	Error string `json:"error"`
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorPayload{Code: code, Error: msg})
}

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.limit {
		l.exceeded = true
		return 0, errors.New("output exceeds size limit")
	}
	return l.buf.Write(p)
}

// connListener adapts incoming tunnel.Conn values into a net.Listener for http.Server.
type connListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newConnListener() *connListener {
	return &connListener{
		ch:     make(chan net.Conn, 32),
		closed: make(chan struct{}),
	}
}

func (l *connListener) Enqueue(c net.Conn) bool {
	select {
	case <-l.closed:
		return false
	case l.ch <- c:
		return true
	}
}

func (l *connListener) Accept() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	case c := <-l.ch:
		return c, nil
	}
}

func (l *connListener) Close() error {
	l.once.Do(func() {
		close(l.closed)
	})
	return nil
}

func (l *connListener) Addr() net.Addr {
	return listenerAddr("tailcat:8080")
}

type listenerAddr string

func (a listenerAddr) Network() string { return "tcp" }
func (a listenerAddr) String() string  { return string(a) }
