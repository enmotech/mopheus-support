package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/enmotech/mopheus-support/internal/diagbridge"
	"github.com/enmotech/mopheus-support/internal/shell"
	"github.com/enmotech/mopheus-support/internal/tunnel"
)

func (a *App) runOpen(ctx context.Context, args []string) int {
	fs := pflag.NewFlagSet("open", pflag.ContinueOnError)
	var (
		mode      string
		ttl       time.Duration
		profile   string
		derpHost  string
		allowKeys []string
	)
	fs.StringVar(&mode, "mode", "readonly", "Access mode: readonly|shell")
	fs.DurationVar(&ttl, "ttl", tunnel.DefaultTTL, "Tunnel auto-expiration TTL (max 2h)")
	fs.StringVar(&profile, "profile", "", "Mopheus CLI profile forwarded to mopheus diag")
	fs.StringVar(&derpHost, "derp-host", tunnel.DefaultDERPHost, "Pinned DERP relay host or host:port")
	fs.StringArrayVar(&allowKeys, "allow-key", nil, "Allowed client nodekey (repeatable or comma-separated)")

	usage := func() {
		_, _ = fmt.Fprintf(a.errOut(), `USAGE
  mopheus-support open [flags]

FLAGS
%s
EXAMPLES
  mopheus-support open
  mopheus-support open --mode readonly --ttl 30m --allow-key nodekey:...
  mopheus-support open --mode shell --ttl 15m --allow-key nodekey:...
`, fs.FlagUsages())
	}

	if code, ok := parseFlags(fs, args, a.errOut(), usage); !ok {
		return code
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(a.errOut(), "Error: unexpected positional arguments: %v\n\n", fs.Args())
		usage()
		return 2
	}

	mode = strings.TrimSpace(mode)
	if mode != "readonly" && mode != "shell" {
		_, _ = fmt.Fprintf(a.errOut(), "Error: invalid --mode %q: allowed values are readonly, shell\n", mode)
		return 2
	}

	effectiveKeys := collectAllowKeys(a.DefaultAllowKey, allowKeys)
	if len(effectiveKeys) == 0 {
		_, _ = fmt.Fprintln(a.errOut(), "Error: no allowed client nodekey configured (fail-closed): pass --allow-key <nodekey> or use an official release binary with a built-in dev client key")
		return 2
	}

	var derpCfg tunnel.DERPConfig
	if a.DERPOverride != nil {
		derpCfg = *a.DERPOverride
	} else {
		var err error
		derpCfg, err = tunnel.ParseDERPHost(derpHost)
		if err != nil {
			_, _ = fmt.Fprintf(a.errOut(), "Error: %v\n", err)
			return 2
		}
	}

	diagSrv := diagbridge.NewServer(diagbridge.Config{
		Binary:      a.DiagBinary,
		Profile:     profile,
		AuditWriter: a.errOut(),
	})
	defer diagSrv.Close()

	var shellSrv *shell.Server
	if mode == "shell" {
		var err error
		shellSrv, err = shell.NewServer(shell.Config{
			AuditWriter: a.errOut(),
		})
		if err != nil {
			_, _ = fmt.Fprintf(a.errOut(), "Error: initialize audited shell server: %v\n", err)
			return 1
		}
		defer shellSrv.Close()
	}

	srv, err := tunnel.NewServer(tunnel.ServerConfig{
		DERP:        derpCfg,
		AllowKeys:   effectiveKeys,
		TTL:         ttl,
		AuditWriter: a.errOut(),
		OnTCP: func(port uint16) func(tunnel.Conn) {
			switch port {
			case diagbridge.Port:
				return diagSrv.HandleConn
			case shell.Port:
				if shellSrv != nil {
					return shellSrv.HandleConn
				}
				return nil
			default:
				return nil
			}
		},
	})
	if err != nil {
		_, _ = fmt.Fprintf(a.errOut(), "Error: %v\n", err)
		return 2
	}
	defer srv.Close()

	startCtx, cancelStart := context.WithTimeout(ctx, 30*time.Second)
	defer cancelStart()
	if err := srv.Start(startCtx); err != nil {
		_, _ = fmt.Fprintf(a.errOut(), "Error: %v\n", err)
		return 1
	}

	addr := srv.Addr()
	if a.OnTunnelStarted != nil {
		a.OnTunnelStarted(addr)
	}

	_, _ = fmt.Fprintf(a.out(), "Diagnostic address: %s\n", addr)
	_, _ = fmt.Fprintf(a.out(), "Mode: %s | TTL: %s | DERP: %s:%d | Allowed keys: %d\n",
		mode, ttl, derpCfg.HostName, effectivePort(derpCfg.DERPPort, tunnel.DefaultDERPPort), len(effectiveKeys))
	_, _ = fmt.Fprintln(a.out(), "Live access audit records will stream to stderr. Press Ctrl-C to close immediately.")

	select {
	case <-ctx.Done():
		_ = srv.Close()
		_, _ = fmt.Fprintf(a.errOut(), "[audit %s] event=tunnel_closed reason=signal\n", time.Now().UTC().Format(time.RFC3339))
	case <-srv.Done():
		reason := "closed"
		if srv.Expired() {
			reason = "ttl_expired"
		}
		_, _ = fmt.Fprintf(a.errOut(), "[audit %s] event=tunnel_closed reason=%s\n", time.Now().UTC().Format(time.RFC3339), reason)
	}

	return 0
}

func collectAllowKeys(defaultKey string, rawFlags []string) []string {
	seen := make(map[string]struct{})
	var keys []string
	add := func(raw string) {
		for _, part := range strings.Split(raw, ",") {
			k := strings.TrimSpace(part)
			if k == "" {
				continue
			}
			if _, ok := seen[k]; ok {
				continue
			}
			seen[k] = struct{}{}
			keys = append(keys, k)
		}
	}
	add(defaultKey)
	for _, f := range rawFlags {
		add(f)
	}
	return keys
}

func effectivePort(p, fallback int) int {
	if p > 0 {
		return p
	}
	return fallback
}
