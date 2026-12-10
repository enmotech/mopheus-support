# mopheus-support

Standalone ephemeral remote diagnostics CLI for Mopheus, powered by [Tailcat](https://github.com/tailscale/tailcat) WireGuard tunnels with read-only log collection and audited shell access.

## Overview

`mopheus-support` is intentionally decoupled from `enmotech/mopheus` so the core Mopheus CLI and backend remain free of remote-tunnel dependencies.

- **Default read-only diagnostics (`--mode readonly`)**: Exposes sanitized host diagnostics by invoking `mopheus diag` (`snapshot`, `logs`, `bundle`) with strict argument allowlisting.
- **Opt-in audited shell (`--mode shell`)**: Serves a controlled userspace SSH session on tunnel port `22` with an in-memory ephemeral Ed25519 host key, client `nodekey` allowlisting, and real-time command audit output on the host terminal.
- **Ephemeral by default**: Uses in-memory WireGuard keys and pre-shared keys with automatic TTL expiration and instant `Ctrl-C` teardown.

## Tracking

- GitHub Issue: [#1](https://github.com/enmotech/mopheus-support/issues/1)
- Mopheus Dev Ticket: [MOC-1485](https://dev.mopheus.ai/dev-space/tickets/3b96a533-2ace-40e2-891f-7c549f9e1fc5)
