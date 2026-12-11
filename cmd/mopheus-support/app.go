package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/enmotech/mopheus-support/internal/buildinfo"
	"github.com/enmotech/mopheus-support/internal/tunnel"
)

// App encapsulates CLI dependencies so all subcommands can be exercised
// end-to-end in tests without spawning external processes.
type App struct {
	Stdin           io.Reader
	Stdout          io.Writer
	Stderr          io.Writer
	DefaultAllowKey string
	DiagBinary      string
	DERPOverride    *tunnel.DERPConfig
	DialTimeout     time.Duration
	OnTunnelStarted func(addr string)
}

func (a *App) out() io.Writer {
	if a.Stdout != nil {
		return a.Stdout
	}
	return os.Stdout
}

func (a *App) errOut() io.Writer {
	if a.Stderr != nil {
		return a.Stderr
	}
	return os.Stderr
}

func (a *App) in() io.Reader {
	if a.Stdin != nil {
		return a.Stdin
	}
	return os.Stdin
}

func (a *App) dialTimeout() time.Duration {
	if a.DialTimeout > 0 {
		return a.DialTimeout
	}
	return 30 * time.Second
}

// Run parses top-level arguments and dispatches to the requested subcommand,
// returning a process exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	if len(args) == 0 {
		a.printRootUsage(a.out())
		return 0
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-h", "--help", "help":
		a.printRootUsage(a.out())
		return 0
	case "-v", "--version", "version":
		_, _ = fmt.Fprintf(a.out(), "mopheus-support %s (commit: %s)\n", buildinfo.Version, buildinfo.Commit)
		return 0
	case "open":
		return a.runOpen(ctx, rest)
	case "inspect":
		return a.runInspect(ctx, rest)
	case "logs":
		return a.runLogs(ctx, rest)
	case "bundle":
		return a.runBundle(ctx, rest)
	case "exec":
		return a.runExec(ctx, rest)
	case "keygen":
		return a.runKeygen(rest)
	default:
		if strings.HasPrefix(sub, "-") {
			_, _ = fmt.Fprintf(a.errOut(), "Error: unknown flag %q\n\n", sub)
		} else {
			_, _ = fmt.Fprintf(a.errOut(), "Error: unknown command %q\n\n", sub)
		}
		a.printRootUsage(a.errOut())
		return 2
	}
}

func (a *App) printRootUsage(w io.Writer) {
	_, _ = fmt.Fprint(w, `mopheus-support - Ephemeral remote diagnostics CLI for Mopheus

USAGE
  mopheus-support <command> [flags]

HOST COMMANDS (run on failing host)
  open      Open an ephemeral Tailcat diagnostic tunnel (default: read-only)

CLIENT COMMANDS (run from dev.mopheus.ai / troubleshooting agent)
  inspect   Fetch sanitized v1 diagnostic snapshot from a remote host
  logs      Fetch sanitized v1 daemon or systemd logs from a remote host
  bundle    Download a sanitized tar.gz diagnostic bundle from a remote host
  exec      Execute an audited command over SSH (requires host --mode shell)
  keygen    Generate a client nodekey private key file (0600) and print public key

OTHER
  version   Print version and commit metadata
  help      Show this help text

Run "mopheus-support <command> --help" for command-specific flags and examples.
`)
}

func parseFlags(fs *pflag.FlagSet, args []string, errOut io.Writer, usage func()) (int, bool) {
	fs.SetOutput(errOut)
	fs.Usage = usage
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return 0, false
		}
		_, _ = fmt.Fprintf(errOut, "Error: %v\n\n", err)
		usage()
		return 2, false
	}
	return 0, true
}
