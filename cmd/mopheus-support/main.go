// Command mopheus-support provides a standalone ephemeral remote diagnostics CLI
// powered by Tailcat WireGuard tunnels with read-only diagnostic bridging and
// opt-in audited shell access.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/enmotech/mopheus-support/internal/buildinfo"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app := &App{
		Stdin:           os.Stdin,
		Stdout:          os.Stdout,
		Stderr:          os.Stderr,
		DefaultAllowKey: buildinfo.DefaultAllowClientKey,
	}
	os.Exit(app.Run(ctx, os.Args[1:]))
}
