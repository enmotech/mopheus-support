//go:build !windows

package shell

import (
	"context"
	"errors"
	"os/exec"
	"syscall"
)

func buildShellCommand(ctx context.Context, rawCmd string) *exec.Cmd {
	return exec.CommandContext(ctx, "/bin/sh", "-c", rawCmd)
}

func extractExitCode(err error) int {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		if code := exitErr.ExitCode(); code >= 0 {
			return code
		}
	}
	return 1
}
