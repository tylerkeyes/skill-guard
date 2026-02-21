# Crates Overview

This document maps each workspace crate to its responsibilities, key modules, and common change paths.

## Workspace Crates

### `skill-guard-common`
- Purpose: shared runtime/logging utilities used by daemons.
- Key modules:
  - `src/logging.rs`: JSON `tracing` setup + size-based file rotation.
  - `src/runtime.rs`: root privilege checks and shutdown signal handling.
- Used by:
  - `skill-guard-daemon`
  - `skill-guard-file-daemon`

### `skill-guard-types`
- Purpose: shared domain schema for process, network, policy, and alert types.
- Key modules:
  - `src/connection.rs`: `SocketInfo`, `NetworkConnection`, socket family/state.
  - `src/event.rs`: `Alert`, `NetworkEvent`.
  - `src/policy.rs`: `Verdict`, `RiskLevel`, scoring buckets.
  - `src/process.rs`: `ProcessInfo`.
- Change here first when adding/changing cross-crate payload fields.

### `skill-guard-daemon`
- Purpose: monitor outbound TCP sockets from watched processes and evaluate against policy.
- Key modules:
  - `src/main.rs`: CLI parsing, layered config loading, daemon runtime loop.
  - `src/engine.rs`: `poll_cycle` orchestration.
  - `src/monitor/process_tracker.rs`: watched process discovery.
  - `src/monitor/socket_poller.rs`: per-PID socket polling via `libproc` on macOS.
  - `src/policy/*`: allow/block rule matching, CIDR support, risk scoring.
  - `src/state.rs`: connection snapshots, alert cooldown dedup, high-rate tracking.
  - `src/alert/*`: structured log alerts + optional macOS notifications.
  - `src/simulation.rs`: deterministic replay (`--simulate`).

### `skill-guard-file-daemon`
- Purpose: monitor file-open activity, scan content for dangerous patterns, and enforce approve/deny decisions.
- Key modules:
  - `src/main.rs`: CLI/config/runtime loop.
  - `src/engine.rs`: scan and decision orchestration.
  - `src/monitor/file_poller.rs`: event source backends (`endpoint-security` via `eslogger` or `lsof` fallback).
  - `src/scanner.rs`: bounded content scanning with extension/path filters.
  - `src/control.rs`: process stop/resume/kill signals.
  - `src/state.rs`: cooldown dedup keyed by `(pid, path)`.
  - `src/alert/*`: decision requests + audit logs.
  - `src/simulation.rs`: deterministic file-event replay (`--simulate`).

### `skill-guard-sim`
- Purpose: generate realistic benign/malicious activity for live daemon validation.
- Key module:
  - `src/main.rs`: profile-based network and file activity generation.

## Runtime Flows

### Network Daemon Flow
1. `main.rs` loads config and initializes logging/policy.
2. `ProcessTracker` discovers watched processes.
3. `SocketPoller` collects current socket snapshots per PID.
4. `state.update_sockets` diffs previous snapshot to detect new sockets.
5. `PolicyEngine` evaluates host/port/rate context into `Verdict`.
6. Denied + not-in-cooldown events dispatch through alert log/notification sinks.

### File Daemon Flow
1. `main.rs` loads config, initializes scanner, monitor backend, controller, state.
2. `ProcessTracker` discovers watched processes.
3. `FilePoller` emits newly opened file paths for each PID.
4. `FileScanner` applies extension/path filters and scans bounded content.
5. Suspicious files trigger process `SIGSTOP`.
6. Decision path:
   - user action via notification, or
   - timeout fallback from config.
7. Enforcement applies (`resume`, `kill`, or keep stopped) and writes decision audit logs.

## Selection Guide For Changes

- Policy/risk behavior changed:
  - `skill-guard-daemon/src/policy/*`
  - `skill-guard-types/src/policy.rs` (if schema changes)

- Socket/process monitoring changed:
  - `skill-guard-daemon/src/monitor/*`
  - `skill-guard-daemon/src/state.rs`

- File pattern detection changed:
  - `skill-guard-file-daemon/src/scanner.rs`
  - `skill-guard-file-daemon/src/config.rs`

- File monitoring backend behavior changed:
  - `skill-guard-file-daemon/src/monitor/file_poller.rs`

- Notification/decision UX changed:
  - `skill-guard-daemon/src/alert/*`
  - `skill-guard-file-daemon/src/alert/*`

- Shared logging/runtime behavior changed:
  - `skill-guard-common/src/logging.rs`
  - `skill-guard-common/src/runtime.rs`

- Test/simulation workflow changed:
  - `skill-guard-sim/src/main.rs`
  - `config/simulation/*.json`
  - `docs/simulation-testing.md`

## Validation Commands

- Full workspace:
  - `cargo test`
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets --all-features`

- Targeted crate tests during development:
  - `cargo test -p skill-guard-daemon`
  - `cargo test -p skill-guard-file-daemon`
  - `cargo test -p skill-guard-types`

- Deterministic replay checks:
  - `cargo run -p skill-guard-daemon -- --simulate ./config/simulation/network-scenario.json`
  - `cargo run -p skill-guard-file-daemon -- --simulate ./config/simulation/file-scenario.json`
