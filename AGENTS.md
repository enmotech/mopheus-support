# AGENTS.md

Repository rules and verification contract for `enmotech/mopheus-support` (Go 1.27+ standalone ephemeral remote diagnostics CLI).

## Scope & Surface
- Standalone module `github.com/enmotech/mopheus-support`, strictly decoupled from `enmotech/mopheus`.
- Verification surface is **CLI and Go packages only** (no Web UI/CDP, no PostgreSQL database).
- Repo deliverables include Go packages (`internal/tunnel`, `internal/diagbridge`, `internal/shell`), CLI (`cmd/mopheus-support`), CI/release workflows, and `skills/mopheus-remote-diagnose/SKILL.md`.

## Architecture & Security Guardrails
1. **Tailcat anti-corruption boundary**: Import `github.com/tailscale/tailcat` exclusively inside `internal/tunnel/`. Upper packages depend only on internal interfaces/types.
2. **Zero host persistence**: Generate ephemeral WireGuard `NodePrivate`, `PresharedKey`, and SSH Ed25519 host keys in memory only. Destroy on TTL expiration or `Ctrl-C`. Never call `tailcat.Server.SSHConnHandler` and never write files under `os.UserConfigDir()/tailcat/ssh`.
3. **Fail-closed authorization**: Require an explicit `AllowClient` nodekey allowlist (build-time `-ldflags` default key and/or `--allow-key`); refuse to start `open` when the effective allowlist is empty.
4. **Default read-only isolation**: `--mode readonly` (default) exposes only tunnel port `8080` (`GET /v1/snapshot`, `GET /v1/logs`, `GET /v1/bundle`) and refuses tunnel port `22`. Enable controlled userspace SSH (`github.com/tailscale/gliderssh`) on port `22` only when `--mode shell` is explicitly passed.
5. **Safe diagnostic invocation**: `internal/diagbridge` invokes the host `mopheus` binary directly via `exec.Command` (no shell interpolation) and enforces strict allowlists for `source` (`daemon|systemd`), `lines` (`1..2000`), `since` (valid Go duration), and `level` (`debug|info|warn|error`), rejecting all other values with HTTP `400`.
6. **Pinned DERP relay**: Configure `Server.Region` directly from `--derp-host` (default `derp.mopheus.ai`) so startup never fetches `tailcat.dev/derpmap.json`.
7. **Live host audit trail**: Print timestamped audit records with peer public key fingerprint to host `stderr` for every diagnostic HTTP request and every shell session start, `sess.RawCommand()`, exit code, and disconnect.

## Mandatory Verification Commands
Run all checks from the repository/worktree root before declaring readiness or requesting peer review:

```bash
go vet ./...
go test -race ./...
```

Cross-platform build check (must succeed for all 6 targets):
```bash
for pair in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  GOOS=${pair%/*} GOARCH=${pair#*/} CGO_ENABLED=0 go build -o /dev/null ./cmd/mopheus-support
done
```

CLI surface check:
- Build `./cmd/mopheus-support` and execute `--help`, invalid-flag error checks (non-zero exit), and `keygen` smoke run, confirming real stdout/stderr and exit codes.
- Confirm loopback DERP end-to-end tests execute inside `go test -race ./...` covering: allowlist rejection, `readonly` rejecting `exec`, `shell` command audit with zero persisted HostKey, and `Ctrl-C`/TTL tunnel invalidation.

## Coding & Git Conventions
- Keep all source code, comments, error messages, CLI help/output, logs, tests, and commit messages in English.
- Include concise Go doc comments on exported types and functions; keep implementations minimal and surgical.
- Prefer real loopback and test-binary integration tests over brittle mock-heavy unit tests.
- Commit in atomic Sequence-Verifiable-Units inside `.worktrees/<branch>`. Never push, create PRs, or merge without explicit user instruction.
