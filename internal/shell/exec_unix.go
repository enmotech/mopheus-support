//go:build !windows

package shell

import (
	"context"
	"os/exec"
)

func buildShellCommand(ctx context.Context, rawCmd string) *exec.Cmd {
	return exec.CommandContext(ctx, "/bin/sh", "-c", rawCmd)
}
