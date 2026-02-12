# skill-guard

`skill-guard` is a macOS-focused Rust daemon that monitors outbound TCP sockets for selected processes, evaluates each new connection against policy rules, and emits alerts for suspicious activity.

## Architecture Overview

The project is a Cargo workspace with two crates:

- `crates/skill-guard-daemon`: runtime daemon, monitoring, policy evaluation, alerting, logging.
- `crates/skill-guard-types`: shared data types (`NetworkConnection`, `Alert`, `RiskLevel`, etc.).

Current monitoring path (Tier 1):

1. Discover watched processes by name and/or executable path.
2. Poll socket state per PID using `libproc`.
3. Diff snapshots to detect new sockets.
4. Evaluate policy (allow/block/CIDR/ports) and risk scoring.
5. Deduplicate alerts by cooldown and dispatch logs + macOS notifications.

Future path (Tier 2):

- Optional Endpoint Security integration behind feature flag `endpoint-security`.

## Build and Test

```bash
cargo build --release
cargo test
```

## Configuration

Default config file: `config/skill-guard.toml`

Layered loading order:

1. Built-in defaults
2. `/etc/skill-guard/skill-guard.toml` (if present)
3. `~/.config/skill-guard/skill-guard.toml` (if present)
4. `--config <path>` override
5. `--log-level <level>` override

### Config Reference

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

## Deployment Guide (launchd)

1. Build binary:

```bash
cargo build --release
```

2. Install binary/config/launchd plist:

```bash
sudo ./scripts/install-launchd.sh
```

3. Verify daemon:

```bash
sudo launchctl list | rg skill-guard
```

Logs are written to:

- Daemon JSON log: `/usr/local/var/log/skill-guard/daemon.log`
- launchd stdout: `/usr/local/var/log/skill-guard/stdout.log`
- launchd stderr: `/usr/local/var/log/skill-guard/stderr.log`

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
