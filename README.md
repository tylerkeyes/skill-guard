# skill-guard

`skill-guard` is a macOS-focused Rust workspace with two daemons:

- `skill-guard-daemon`: monitors outbound TCP sockets for selected processes, evaluates each new connection against policy rules, and emits alerts for suspicious activity.
- `skill-guard-file-daemon`: monitors file activity for selected processes, scans newly observed files for risky command patterns, and enforces approve/deny decisions.

## Architecture Overview

The project is a Cargo workspace with five crates:

- `crates/skill-guard-common`: shared logging/runtime utilities.
- `crates/skill-guard-daemon`: network runtime daemon, monitoring, policy evaluation, alerting.
- `crates/skill-guard-file-daemon`: file-monitor daemon, scanner, enforcement workflow.
- `crates/skill-guard-sim`: activity generator process for live daemon validation.
- `crates/skill-guard-types`: shared data types (`NetworkConnection`, `Alert`, `RiskLevel`, etc.).

For detailed crate responsibilities and change guidance, see `docs/crates-overview.md`.

Current monitoring path (Tier 1):

1. Discover watched processes by name and/or executable path.
2. Poll socket state per PID using `libproc`.
3. Diff snapshots to detect new sockets.
4. Evaluate policy (allow/block/CIDR/ports) and risk scoring.
5. Deduplicate alerts by cooldown and dispatch logs + macOS notifications.

Network daemon future path (Tier 2):

- Optional Endpoint Security integration behind feature flag `endpoint-security`.

File daemon current path:

1. Discover watched processes by name and/or executable path.
2. Stream file open events from Endpoint Security via `eslogger` (with configurable `lsof` fallback).
3. Detect newly observed file paths and run bounded content scans.
4. Match configured dangerous patterns.
5. Stop process and require user decision via macOS notification actions (`Approve` / `Deny`), with configurable timeout policy.
6. Record explicit decision audit entries including source (`user`, `timeout`, `notification-error`).

## Build and Test

This workspace targets Rust 2024 edition (`rustc` 1.85+).

```bash
cargo build --release
cargo test
```

## Simulation and Validation

Deterministic replay (no root required):

```bash
cargo run -p skill-guard-daemon -- --simulate ./config/simulation/network-scenario.json
cargo run -p skill-guard-file-daemon -- --simulate ./config/simulation/file-scenario.json
```

Live process simulation (run daemons normally, then generate traffic/files):

```bash
cargo run -p skill-guard-sim -- --profile mixed --repeat 5 --output-dir /tmp/skill-guard-sim
```

For complete workflows (including watch-list setup and sample files), see
`docs/simulation-testing.md`.

## Configuration

Default config files:

- Network daemon: `config/skill-guard.toml`
- File daemon: `config/skill-guard-file-daemon.toml`

Layered loading order:

1. Built-in defaults
2. `/etc/skill-guard/skill-guard.toml` (if present)
3. `~/.config/skill-guard/skill-guard.toml` (if present)
4. `--config <path>` override
5. `--log-level <level>` override

Each file layer is applied as a partial overlay. You can set only the keys you want
to change, and unspecified keys continue using values from lower-precedence layers.

### Config Reference

Network daemon (`config/skill-guard.toml`):

```toml
[daemon]
poll_interval_ms = 500
log_file = "/usr/local/var/log/skill-guard/daemon.log"
log_level = "info"
log_rotation_max_bytes = 10485760
log_rotation_keep_files = 5

[processes]
watch = ["claude", "node", "python3", "curl", "wget"]

[policy]
mode = "default-deny" # or "default-allow"

[policy.allow]
hosts = ["*.anthropic.com", "*.github.com", "127.0.0.1", "::1", "10.0.0.0/8"]
ports = [443, 80]

[policy.block]
hosts = ["*.ngrok.io", "*.serveo.net", "192.168.0.0/16"]
severity = "high" # low|medium|high|critical

[notifications]
enabled = true
min_severity = "medium"
cooldown_seconds = 60
```

File daemon (`config/skill-guard-file-daemon.toml`):

```toml
[daemon]
poll_interval_ms = 1000
log_file = "/usr/local/var/log/skill-guard/file-daemon.log"
log_level = "info"
log_rotation_max_bytes = 10485760
log_rotation_keep_files = 5

[processes]
watch = ["claude-code", "claude"]

[file_monitor]
enabled = true
backend = "endpoint-security" # or "lsof"
allow_lsof_fallback = true
max_scan_bytes = 65536
include_extensions = ["md", "txt", "sh", "bash", "zsh", "json", "yaml", "yml", "toml", "py", "js", "ts"]
exclude_paths = ["/System", "/Library"]
dangerous_patterns = ["curl ", "wget ", "nc ", "bash -c", "sh -c", "rm -rf", "scp ", "ssh ", "http://", "https://"]
deny_action = "kill" # or "keep-stopped"

[notifications]
enabled = true
cooldown_seconds = 30
decision_timeout_seconds = 45
timeout_decision = "deny" # or "approve"
```

## Deployment Guide (launchd)

1. Build binary:

```bash
cargo build --release
```

2. Install binaries/configs/launchd plists:

```bash
sudo ./scripts/install-launchd.sh
```

3. Verify daemon:

```bash
sudo launchctl list | rg skill-guard
```

Logs are written to:

- Daemon JSON log: `/usr/local/var/log/skill-guard/daemon.log`
- File daemon JSON log: `/usr/local/var/log/skill-guard/file-daemon.log`
- launchd stdout: `/usr/local/var/log/skill-guard/stdout.log`
- launchd stderr: `/usr/local/var/log/skill-guard/stderr.log`
- file daemon stdout: `/usr/local/var/log/skill-guard/file-daemon-stdout.log`
- file daemon stderr: `/usr/local/var/log/skill-guard/file-daemon-stderr.log`

## Endpoint Security Notes

The `endpoint-security` feature currently ships as a compile-safe stub module. A full ES client requires:

- a signed binary with `com.apple.developer.endpoint-security.client`,
- root execution,
- macOS approval flows/TCC as required by your environment.

## Performance Validation

Targets:

- CPU: `<1%` average
- RSS: `<20MB`

Validation procedure is documented at `docs/performance-validation.md`.
