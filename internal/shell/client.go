package shell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"
)

// FormatCommand converts CLI arguments after "--" into the single command
// string sent over SSH exec. A single argument is passed verbatim (allowing
// shell pipelines); multiple arguments are POSIX-quoted only when needed so
// host audit logs stay readable.
func FormatCommand(args []string) string {
	if len(args) == 0 {
		return ""
	}
	if len(args) == 1 {
		return args[0]
	}
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = posixQuoteIfNeeded(a)
	}
	return strings.Join(quoted, " ")
}

func posixQuoteIfNeeded(s string) string {
	if s == "" {
		return "''"
	}
	needsQuote := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'):
		case strings.ContainsRune("._-/:=@+,", r):
		default:
			needsQuote = true
		}
		if needsQuote {
			break
		}
	}
	if !needsQuote {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// RunCommand executes command over an already-authenticated tunnel net.Conn
// speaking SSH, streaming remote stdout/stderr and returning the remote exit code.
func RunCommand(ctx context.Context, conn net.Conn, command string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	if strings.TrimSpace(command) == "" {
		return 1, errors.New("command cannot be empty")
	}

	stopWatch := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer stopWatch()

	// The WireGuard tunnel already authenticates the server via ServerPublic + PSK,
	// and the SSH host key is ephemeral per session by design.
	cfg := &gossh.ClientConfig{
		User:            "mopheus-support",
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}

	sshConn, chans, reqs, err := gossh.NewClientConn(conn, "mopheus-support.tunnel", cfg)
	if err != nil {
		if ctx.Err() != nil {
			return 1, ctx.Err()
		}
		return 1, fmt.Errorf("ssh handshake failed: %w", err)
	}
	client := gossh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return 1, fmt.Errorf("open ssh session: %w", err)
	}
	defer sess.Close()

	sess.Stdin = stdin
	sess.Stdout = stdout
	sess.Stderr = stderr

	if err := sess.Run(command); err != nil {
		var exitErr *gossh.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitStatus(), nil
		}
		if ctx.Err() != nil {
			return 1, ctx.Err()
		}
		return 1, fmt.Errorf("ssh exec failed: %w", err)
	}
	return 0, nil
}
