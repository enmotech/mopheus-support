package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

const (
	// DefaultTTL is the default lifetime of a diagnostic tunnel opened on a host.
	DefaultTTL = 30 * time.Minute

	// MaxTTL is the upper bound for --ttl on a diagnostic tunnel.
	MaxTTL = 2 * time.Hour
)

// Conn wraps an accepted tunnel TCP connection with the authenticated peer's
// node public key and fingerprint.
type Conn struct {
	net.Conn
	PeerKey         string
	PeerFingerprint string
}

// Server defines the internal server-side tunnel lifecycle used by the CLI.
type Server interface {
	Start(ctx context.Context) error
	Addr() string
	Done() <-chan struct{}
	Expired() bool
	Close() error
}

// Client defines the internal client-side tunnel operations used by the CLI.
type Client interface {
	Ping(ctx context.Context) error
	DialTCPPort(ctx context.Context, port uint16) (net.Conn, error)
	PublicKey() string
	Close() error
}

// ServerConfig configures an ephemeral Tailcat server.
type ServerConfig struct {
	DERP        DERPConfig
	AllowKeys   []string
	TTL         time.Duration
	OnTCP       func(port uint16) func(Conn)
	AuditWriter io.Writer
	Logf        func(format string, args ...any)
}

// TailcatServer implements Server backed by an ephemeral in-memory tailcat.Server.
type TailcatServer struct {
	srv         *tailcat.Server
	ttl         time.Duration
	auditWriter io.Writer
	auditMu     sync.Mutex

	started atomic.Bool
	expired atomic.Bool

	timerMu sync.Mutex
	timer   *time.Timer

	closeOnce sync.Once
	closeErr  error
	done      chan struct{}
}

// NewServer creates an ephemeral in-memory TailcatServer. It fails closed if
// AllowKeys is empty, if any key is invalid, or if TTL exceeds MaxTTL.
func NewServer(cfg ServerConfig) (*TailcatServer, error) {
	if len(cfg.AllowKeys) == 0 {
		return nil, errors.New("at least one allowed client nodekey is required (configure default build key or pass --allow-key)")
	}
	if cfg.OnTCP == nil {
		return nil, errors.New("OnTCP handler is required")
	}

	ttl := cfg.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl < 0 {
		return nil, fmt.Errorf("invalid --ttl %v: must be positive", ttl)
	}
	if ttl > MaxTTL {
		return nil, fmt.Errorf("invalid --ttl %v: exceeds maximum allowed duration %v", ttl, MaxTTL)
	}

	region, err := cfg.DERP.toDERPRegion()
	if err != nil {
		return nil, err
	}

	var allowSet tailcat.KeySet
	for _, raw := range cfg.AllowKeys {
		canonical, err := ValidatePublicKey(raw)
		if err != nil {
			return nil, err
		}
		var pub key.NodePublic
		if err := pub.UnmarshalText([]byte(canonical)); err != nil {
			return nil, err
		}
		allowSet.Add(pub)
	}

	logf := logger.Discard
	if cfg.Logf != nil {
		logf = cfg.Logf
	}

	ts := &TailcatServer{
		ttl:         ttl,
		auditWriter: cfg.AuditWriter,
		done:        make(chan struct{}),
	}

	var seenMu sync.Mutex
	seenAdmitted := make(map[key.NodePublic]bool)
	seenRejected := make(map[key.NodePublic]bool)

	// Always generate strictly ephemeral in-memory WireGuard identity + PSK.
	srv := &tailcat.Server{
		Key:          key.NewNode(),
		PresharedKey: tailcat.NewPresharedKey(),
		Region:       region,
		Logf:         logf,
		AllowClient: func(k key.NodePublic) bool {
			allowed := allowSet.Contains(k)
			fp := Fingerprint(k.String())
			seenMu.Lock()
			if allowed {
				if !seenAdmitted[k] {
					seenAdmitted[k] = true
					seenMu.Unlock()
					ts.auditf("event=peer_admitted peer=%s", fp)
					return true
				}
			} else {
				if !seenRejected[k] {
					seenRejected[k] = true
					seenMu.Unlock()
					ts.auditf("event=peer_rejected peer=%s", fp)
					return false
				}
			}
			seenMu.Unlock()
			return allowed
		},
	}

	srv.OnTCP = func(port uint16) func(net.Conn) {
		handler := cfg.OnTCP(port)
		if handler == nil {
			return nil
		}
		return func(raw net.Conn) {
			peerKey := ""
			if k, ok := srv.PeerKey(raw.RemoteAddr()); ok {
				peerKey = k.String()
			}
			handler(Conn{
				Conn:            raw,
				PeerKey:         peerKey,
				PeerFingerprint: Fingerprint(peerKey),
			})
		}
	}

	ts.srv = srv
	return ts, nil
}

// Start connects to the pinned DERP relay and arms the TTL auto-shutdown timer.
func (s *TailcatServer) Start(ctx context.Context) error {
	if !s.started.CompareAndSwap(false, true) {
		return errors.New("tunnel server already started")
	}
	if err := s.srv.StartContext(ctx); err != nil {
		s.started.Store(false)
		return fmt.Errorf("start tailcat tunnel: %w", err)
	}

	s.timerMu.Lock()
	select {
	case <-s.done:
		s.timerMu.Unlock()
		return errors.New("tunnel server closed during startup")
	default:
		s.timer = time.AfterFunc(s.ttl, func() {
			s.expired.Store(true)
			s.auditf("event=tunnel_expired ttl=%s", s.ttl)
			_ = s.Close()
		})
	}
	s.timerMu.Unlock()
	return nil
}

// Addr returns the ephemeral "tc..." diagnostic address embedding the pinned DERP region.
func (s *TailcatServer) Addr() string {
	return string(s.srv.TailcatAddr())
}

// Done returns a channel closed when the tunnel server shuts down (via Close or TTL expiry).
func (s *TailcatServer) Done() <-chan struct{} {
	return s.done
}

// Expired reports whether the server was shut down by TTL expiration.
func (s *TailcatServer) Expired() bool {
	return s.expired.Load()
}

// Close shuts down the tunnel, destroys the ephemeral WireGuard engine, and stops the TTL timer.
func (s *TailcatServer) Close() error {
	s.closeOnce.Do(func() {
		s.timerMu.Lock()
		if s.timer != nil {
			s.timer.Stop()
		}
		s.timerMu.Unlock()
		s.closeErr = s.srv.Close()
		close(s.done)
	})
	return s.closeErr
}

func (s *TailcatServer) auditf(format string, args ...any) {
	if s.auditWriter == nil {
		return
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	ts := time.Now().UTC().Format(time.RFC3339)
	_, _ = fmt.Fprintf(s.auditWriter, "[audit %s] "+format+"\n", append([]any{ts}, args...)...)
}

// ClientConfig configures a Tailcat client connecting to a host diagnostic tunnel.
type ClientConfig struct {
	ServerAddr string
	PrivateKey string
	Logf       func(format string, args ...any)
}

// TailcatClient implements Client backed by tailcat.Client.
type TailcatClient struct {
	client *tailcat.Client
	pubKey string
}

// NewClient validates ServerAddr and PrivateKey and constructs a TailcatClient.
func NewClient(cfg ClientConfig) (*TailcatClient, error) {
	addr := strings.TrimSpace(cfg.ServerAddr)
	if addr == "" {
		return nil, errors.New("tailcat address (<tc-addr>) is required")
	}
	if _, err := tailcat.ParseAddr(tailcat.Addr(addr)); err != nil {
		return nil, fmt.Errorf("invalid tailcat address %q: %w", addr, err)
	}

	privText := strings.TrimSpace(cfg.PrivateKey)
	if privText == "" {
		return nil, errors.New("client private key is required (use --key-file)")
	}
	var priv key.NodePrivate
	if err := priv.UnmarshalText([]byte(privText)); err != nil || priv.IsZero() {
		return nil, errors.New("invalid client private key")
	}

	logf := logger.Discard
	if cfg.Logf != nil {
		logf = cfg.Logf
	}

	c := &tailcat.Client{
		Server: tailcat.Addr(addr),
		Key:    priv,
		Logf:   logf,
	}
	return &TailcatClient{
		client: c,
		pubKey: priv.Public().String(),
	}, nil
}

// Ping verifies tunnel admission and reachability via the DERP relay.
func (c *TailcatClient) Ping(ctx context.Context) error {
	_, err := c.client.Ping(ctx)
	return err
}

// DialTCPPort opens a TCP stream to the given port on the remote diagnostic server.
func (c *TailcatClient) DialTCPPort(ctx context.Context, port uint16) (net.Conn, error) {
	return c.client.DialTCPPort(ctx, port)
}

// PublicKey returns the client's node public key ("nodekey:...").
func (c *TailcatClient) PublicKey() string {
	return c.pubKey
}

// Close tears down the client's WireGuard engine and DERP connections.
func (c *TailcatClient) Close() error {
	return c.client.Close()
}

// ParseAddrDERPHosts parses a tailcat address and returns the embedded DERP
// relay hostnames, useful for verifying pinned DERP regions without network calls.
func ParseAddrDERPHosts(addr string) ([]string, error) {
	ci, err := tailcat.ParseAddr(tailcat.Addr(strings.TrimSpace(addr)))
	if err != nil {
		return nil, err
	}
	var hosts []string
	for _, r := range ci.Region {
		for _, n := range r.Nodes {
			if n.HostName != "" {
				hosts = append(hosts, n.HostName)
			}
		}
	}
	return hosts, nil
}
