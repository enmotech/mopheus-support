package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/enmotech/mopheus-support/internal/diagbridge"
	"github.com/enmotech/mopheus-support/internal/shell"
	"github.com/enmotech/mopheus-support/internal/tunnel"
)

const envKeyFile = "MOPHEUS_SUPPORT_KEY_FILE"

func resolveKeyFile(flagVal string) (string, error) {
	p := strings.TrimSpace(flagVal)
	if p == "" {
		p = strings.TrimSpace(os.Getenv(envKeyFile))
	}
	if p == "" {
		return "", fmt.Errorf("--key-file is required (or set %s)", envKeyFile)
	}
	return p, nil
}

func (a *App) newTunnelClient(tcAddr, keyFile string) (*tunnel.TailcatClient, error) {
	resolvedKeyFile, err := resolveKeyFile(keyFile)
	if err != nil {
		return nil, err
	}
	privKey, _, err := tunnel.LoadKeyFile(resolvedKeyFile)
	if err != nil {
		return nil, err
	}
	return tunnel.NewClient(tunnel.ClientConfig{
		ServerAddr: tcAddr,
		PrivateKey: privKey,
	})
}

func (a *App) runInspect(ctx context.Context, args []string) int {
	fs := pflag.NewFlagSet("inspect", pflag.ContinueOnError)
	var (
		keyFile string
		output  string
	)
	fs.StringVar(&keyFile, "key-file", "", "Path to client private key file (env: MOPHEUS_SUPPORT_KEY_FILE)")
	fs.StringVarP(&output, "output", "o", "table", "Output format: table|json")

	usage := func() {
		_, _ = fmt.Fprintf(a.errOut(), `USAGE
  mopheus-support inspect <tc-addr> --key-file <path> [flags]

FLAGS
%s`, fs.FlagUsages())
	}

	if code, ok := parseFlags(fs, args, a.errOut(), usage); !ok {
		return code
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(a.errOut(), "Error: exactly one <tc-addr> argument is required")
		usage()
		return 2
	}
	if output != "table" && output != "json" {
		_, _ = fmt.Fprintf(a.errOut(), "Error: invalid --output %q: allowed values are table, json\n", output)
		return 2
	}

	client, err := a.newTunnelClient(fs.Arg(0), keyFile)
	if err != nil {
		_, _ = fmt.Fprintf(a.errOut(), "Error: %v\n", err)
		return 2
	}
	defer client.Close()

	reqCtx, cancel := context.WithTimeout(ctx, a.dialTimeout())
	defer cancel()

	diagClient := diagbridge.NewClient(client.DialTCPPort)
	raw, err := diagClient.Snapshot(reqCtx)
	if err != nil {
		_, _ = fmt.Fprintf(a.errOut(), "Error: fetch snapshot: %v\n", err)
		return 1
	}

	if output == "json" {
		writeRawJSON(a.out(), raw)
		return 0
	}
	if err := formatSnapshotTable(a.out(), raw); err != nil {
		_, _ = fmt.Fprintf(a.errOut(), "Error: format snapshot: %v\n", err)
		return 1
	}
	return 0
}

func (a *App) runLogs(ctx context.Context, args []string) int {
	fs := pflag.NewFlagSet("logs", pflag.ContinueOnError)
	var (
		keyFile string
		source  string
		lines   int
		since   string
		level   string
		output  string
	)
	fs.StringVar(&keyFile, "key-file", "", "Path to client private key file (env: MOPHEUS_SUPPORT_KEY_FILE)")
	fs.StringVar(&source, "source", "daemon", "Log source: daemon|systemd")
	fs.IntVar(&lines, "lines", diagbridge.DefaultLogLines, "Maximum log lines to return (1..2000)")
	fs.StringVar(&since, "since", "", "Only include logs newer than a Go duration, e.g. 15m, 1h")
	fs.StringVar(&level, "level", "", "Minimum log level: debug|info|warn|error")
	fs.StringVarP(&output, "output", "o", "table", "Output format: table|json")

	usage := func() {
		_, _ = fmt.Fprintf(a.errOut(), `USAGE
  mopheus-support logs <tc-addr> --key-file <path> [flags]

FLAGS
%s`, fs.FlagUsages())
	}

	if code, ok := parseFlags(fs, args, a.errOut(), usage); !ok {
		return code
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(a.errOut(), "Error: exactly one <tc-addr> argument is required")
		usage()
		return 2
	}
	if source != "daemon" && source != "systemd" {
		_, _ = fmt.Fprintf(a.errOut(), "Error: invalid --source %q: allowed values are daemon, systemd\n", source)
		return 2
	}
	if lines < 1 || lines > diagbridge.MaxLogLines {
		_, _ = fmt.Fprintf(a.errOut(), "Error: invalid --lines %d: must be between 1 and %d\n", lines, diagbridge.MaxLogLines)
		return 2
	}
	if since != "" {
		if d, err := time.ParseDuration(since); err != nil || d <= 0 {
			_, _ = fmt.Fprintf(a.errOut(), "Error: invalid --since %q: expected positive Go duration such as 15m, 1h\n", since)
			return 2
		}
	}
	if level != "" {
		switch level {
		case "debug", "info", "warn", "error":
		default:
			_, _ = fmt.Fprintf(a.errOut(), "Error: invalid --level %q: allowed values are debug, info, warn, error\n", level)
			return 2
		}
	}
	if output != "table" && output != "json" {
		_, _ = fmt.Fprintf(a.errOut(), "Error: invalid --output %q: allowed values are table, json\n", output)
		return 2
	}

	client, err := a.newTunnelClient(fs.Arg(0), keyFile)
	if err != nil {
		_, _ = fmt.Fprintf(a.errOut(), "Error: %v\n", err)
		return 2
	}
	defer client.Close()

	reqCtx, cancel := context.WithTimeout(ctx, a.dialTimeout())
	defer cancel()

	diagClient := diagbridge.NewClient(client.DialTCPPort)
	raw, err := diagClient.Logs(reqCtx, diagbridge.LogsQuery{
		Source: source,
		Lines:  lines,
		Since:  since,
		Level:  level,
	})
	if err != nil {
		_, _ = fmt.Fprintf(a.errOut(), "Error: fetch logs: %v\n", err)
		return 1
	}

	if output == "json" {
		writeRawJSON(a.out(), raw)
		return 0
	}
	if err := formatLogsTable(a.out(), raw); err != nil {
		_, _ = fmt.Fprintf(a.errOut(), "Error: format logs: %v\n", err)
		return 1
	}
	return 0
}

func (a *App) runBundle(ctx context.Context, args []string) int {
	fs := pflag.NewFlagSet("bundle", pflag.ContinueOnError)
	var (
		keyFile string
		outPath string
	)
	fs.StringVar(&keyFile, "key-file", "", "Path to client private key file (env: MOPHEUS_SUPPORT_KEY_FILE)")
	fs.StringVar(&outPath, "out", "", `Output tar.gz path (default "mopheus-diag-<timestamp>.tar.gz"; use "-" for stdout)`)

	usage := func() {
		_, _ = fmt.Fprintf(a.errOut(), `USAGE
  mopheus-support bundle <tc-addr> --key-file <path> [flags]

FLAGS
%s`, fs.FlagUsages())
	}

	if code, ok := parseFlags(fs, args, a.errOut(), usage); !ok {
		return code
	}
	if fs.NArg() != 1 {
		_, _ = fmt.Fprintln(a.errOut(), "Error: exactly one <tc-addr> argument is required")
		usage()
		return 2
	}

	if strings.TrimSpace(outPath) == "" {
		outPath = fmt.Sprintf("mopheus-diag-%s.tar.gz", time.Now().UTC().Format("20060102-150405"))
	}

	client, err := a.newTunnelClient(fs.Arg(0), keyFile)
	if err != nil {
		_, _ = fmt.Fprintf(a.errOut(), "Error: %v\n", err)
		return 2
	}
	defer client.Close()

	reqCtx, cancel := context.WithTimeout(ctx, a.dialTimeout())
	defer cancel()

	diagClient := diagbridge.NewClient(client.DialTCPPort)
	if outPath == "-" {
		if err := diagClient.Bundle(reqCtx, a.out()); err != nil {
			_, _ = fmt.Fprintf(a.errOut(), "Error: download bundle: %v\n", err)
			return 1
		}
		return 0
	}

	n, err := downloadBundleToFile(reqCtx, diagClient, outPath)
	if err != nil {
		_, _ = fmt.Fprintf(a.errOut(), "Error: download bundle: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(a.out(), "Saved diagnostic bundle to %s (%d bytes)\n", outPath, n)
	return 0
}

func downloadBundleToFile(ctx context.Context, diagClient *diagbridge.Client, outPath string) (int64, error) {
	dir := filepath.Dir(outPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return 0, fmt.Errorf("create output directory %q: %w", dir, err)
		}
	}

	tmp, err := os.CreateTemp(dir, ".mopheus-diag-*.tmp")
	if err != nil {
		return 0, fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		return 0, err
	}

	cw := &countingWriter{w: tmp}
	if err := diagClient.Bundle(ctx, cw); err != nil {
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		return 0, fmt.Errorf("write bundle to %q: %w", outPath, err)
	}
	cleanup = false
	return cw.n, nil
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func (a *App) runExec(ctx context.Context, args []string) int {
	fs := pflag.NewFlagSet("exec", pflag.ContinueOnError)
	var keyFile string
	fs.StringVar(&keyFile, "key-file", "", "Path to client private key file (env: MOPHEUS_SUPPORT_KEY_FILE)")

	usage := func() {
		_, _ = fmt.Fprintf(a.errOut(), `USAGE
  mopheus-support exec <tc-addr> --key-file <path> -- <command...>

FLAGS
%s`, fs.FlagUsages())
	}

	if code, ok := parseFlags(fs, args, a.errOut(), usage); !ok {
		return code
	}

	pos := fs.Args()
	if len(pos) < 2 {
		_, _ = fmt.Fprintln(a.errOut(), "Error: both <tc-addr> and <command...> are required (separate command flags with \"--\")")
		usage()
		return 2
	}
	tcAddr := pos[0]
	cmdArgs := pos[1:]
	if dashIdx := fs.ArgsLenAtDash(); dashIdx >= 0 {
		if dashIdx != 1 || len(pos[dashIdx:]) == 0 {
			_, _ = fmt.Fprintln(a.errOut(), "Error: specify exactly one <tc-addr> before \"--\" and the remote command after \"--\"")
			usage()
			return 2
		}
		tcAddr = pos[0]
		cmdArgs = pos[dashIdx:]
	}

	client, err := a.newTunnelClient(tcAddr, keyFile)
	if err != nil {
		_, _ = fmt.Fprintf(a.errOut(), "Error: %v\n", err)
		return 2
	}
	defer client.Close()

	dialCtx, cancelDial := context.WithTimeout(ctx, a.dialTimeout())
	defer cancelDial()

	conn, err := client.DialTCPPort(dialCtx, shell.Port)
	if err != nil {
		if isPortRefused(err) {
			_, _ = fmt.Fprintf(a.errOut(), "Error: remote host refused shell access on tunnel port %d (the host tunnel is likely running in default --mode readonly; ask the host operator to restart with --mode shell if authorized): %v\n", shell.Port, err)
			return 1
		}
		_, _ = fmt.Fprintf(a.errOut(), "Error: dial remote shell: %v\n", err)
		return 1
	}
	defer conn.Close()

	exitCode, err := shell.RunCommand(ctx, conn, shell.FormatCommand(cmdArgs), a.in(), a.out(), a.errOut())
	if err != nil {
		_, _ = fmt.Fprintf(a.errOut(), "Error: %v\n", err)
		return 1
	}
	return exitCode
}

func isPortRefused(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "refused") || strings.Contains(msg, "reset")
}

func writeRawJSON(w io.Writer, raw []byte) {
	_, _ = w.Write(raw)
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		_, _ = io.WriteString(w, "\n")
	}
}
