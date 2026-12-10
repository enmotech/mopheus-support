---
name: mopheus-remote-diagnose
description: Diagnose a failing remote Mopheus host over an ephemeral Tailcat tunnel using mopheus-support whenever a ticket or user supplies a tc... diagnostic address or requests remote host triage (snapshot, daemon/systemd logs, diagnostic bundle, or authorized shell exec).
---

# Mopheus Remote Diagnose (`mopheus-support`)

Collect sanitized diagnostics from a NAT-isolated Mopheus host via `mopheus-support` (compatible with Linux `bwrap` agent sandboxes), analyze root cause, and post a structured report back to the ticket.

## Preflight Gate

1. Confirm the `mopheus-support` binary is on `PATH` (`mopheus-support version`) and resolve the client private key path (`--key-file <path>` or `MOPHEUS_SUPPORT_KEY_FILE`). If either is missing, stop and report the missing prerequisite instead of improvising SSH or network probes.
2. Extract the exact `tc...` diagnostic address from the ticket. Treat the `tc...` address as an ephemeral secret: never echo the full address unnecessarily in logs or external posts.

## Step 1: Collect Read-Only Snapshot

Always start with a structured `v1` snapshot before pulling logs:

```bash
mopheus-support inspect "<tc-addr>" --key-file "$KEY_FILE" --output json
```

Record from the snapshot:
- `cliVersion`, `os`/`arch`, `profile`
- `daemonHealth.status` (`healthy` vs `offline`/degraded)
- `systemd.managed`, `systemd.status`, `systemd.journalStatus`
- `sandbox.bwrapAvailable`, `cgroup.version`

Completion check: valid `schemaVersion: "v1"` JSON obtained, or tunnel failure classified (see Error Handling).

## Step 2: Pull Sanitized Logs

1. Pull recent daemon logs first:

```bash
mopheus-support logs "<tc-addr>" --key-file "$KEY_FILE" --source daemon --lines 200 --output json
```

Narrow with `--since <duration>` (e.g., `30m`, `2h`) and `--level warn|error` when the log volume is noisy.

2. Pull systemd journal logs on Linux hosts when `systemd.managed` is `true` OR when `daemonHealth.status` is `offline` (startup crash, panic, OOMKilled):

```bash
mopheus-support logs "<tc-addr>" --key-file "$KEY_FILE" --source systemd --lines 200 --output json
```

If this returns `DIAG_SYSTEMD_UNAVAILABLE`, stop retrying `--source systemd` and note the host reason in the report.

## Step 3: Archive Diagnostic Bundle (When Escalating or Preserving Evidence)

Download a full sanitized archive when the ticket needs an attachable evidence bundle or cross-team escalation:

```bash
mopheus-support bundle "<tc-addr>" --key-file "$KEY_FILE" --out "/tmp/mopheus-diag.tar.gz"
```

## Step 4: Controlled Shell Escalation (Opt-In Only)

Default host tunnels run in `--mode readonly` and reject `exec` on tunnel port `22`. Escalate to `exec` only when read-only `inspect` and `logs` cannot establish root cause:

1. Ask the host operator to restart the tunnel with explicit authorization (`mopheus-support open --mode shell --ttl 15m`) and provide the new `tc...` address.
2. Run minimal, non-destructive commands separated by `--` (every command and exit code is audited live on the host terminal):

```bash
mopheus-support exec "<tc-addr>" --key-file "$KEY_FILE" -- <command...>
```

3. Never attempt interactive shells (disabled by design) and never run mutating commands without explicit user confirmation on the ticket.

## Error Handling (Stop Retrying Rules)

| Symptom | Action |
| --- | --- |
| Connection timeout / tunnel expired | The host tunnel hit its TTL or was closed with `Ctrl-C`; ask the host operator to run `mopheus-support open` again and share a fresh `tc...` address. |
| Rejected by `AllowClient` | Confirm the active client key matches the host allowlist (`mopheus-support open --allow-key <nodekey>`). Stop retrying until keys match. |
| `DIAG_SYSTEMD_UNAVAILABLE` | Host is non-Linux, not systemd-managed, or lacks journal read permission. Fall back to `--source daemon` and report the limitation. |
| `403 DIAG_SYSTEMD_FORBIDDEN_IN_TASK` / `403 DIAG_BUNDLE_FORBIDDEN_IN_TASK` | The remote `mopheus-support open` process was mistakenly started inside a Mopheus task sandbox (`MOPHEUS_DAEMON_TASK_TOKEN` set). Stop retrying `--source systemd` and `bundle`; continue with `inspect` + `logs --source daemon`, or ask the operator to run `mopheus-support open` directly on the host outside the sandbox. |
| Shell refused on port `22` (`--mode readonly`) | Do not retry `exec`; complete triage with read-only commands or request explicit `--mode shell` authorization. |

## Step 5: Root-Cause Report

Post a concise ticket update containing:
1. **Host Summary**: `cliVersion`, `os/arch`, `daemonHealth.status`, `systemd.status`, `sandbox`/`cgroup` state.
2. **Observed Evidence**: exact error signatures, timestamps, and log sources (`daemon` / `systemd` / audited `exec` output).
3. **Root Cause**: single verified explanation grounded in collected evidence (no speculation).
4. **Remediation**: concrete next commands or config fixes for the host operator, plus a reminder to close `mopheus-support open` with `Ctrl-C` once triage finishes.
