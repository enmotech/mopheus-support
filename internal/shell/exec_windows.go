//go:build windows

package shell

import (
	"context"
	"os/exec"
)

func buildShellCommand(ctx context.Context, rawCmd string) *exec.Cmd {
	if p, err := exec.LookPath("pwsh.exe"); err == nil {
		return exec.CommandContext(ctx, p, "-NoProfile", "-Command", rawCmd)
	}
	if p, err := exec.LookPath("powershell.exe"); err == nil {
		return exec.CommandContext(ctx, p, "-NoProfile", "-Command", rawCmd)
	}
	return exec.CommandContext(ctx, "cmd.exe", "/C", rawCmd)
}
