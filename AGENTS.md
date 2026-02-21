# Repository Guidelines

## Project Structure & Module Organization
`skill-guard` is a Rust 2024 workspace with five crates:
- `crates/skill-guard-common`: shared runtime helpers (privilege checks, shutdown handling) and structured JSON logging with size-based rotation.
- `crates/skill-guard-daemon`: network daemon (process discovery, socket polling, policy/risk evaluation, alert dispatch).
- `crates/skill-guard-file-daemon`: file daemon (file-open monitoring, content scanning, approve/deny workflow, process control).
- `crates/skill-guard-sim`: simulation utility for generating mixed benign/malicious network + file activity.
- `crates/skill-guard-types`: shared domain types used across daemons and simulation paths.

Crate selection guide:
- Pick `skill-guard-types` first for cross-crate schema changes (alerts, verdicts, process/socket models).
- Pick `skill-guard-common` for logging/runtime behavior shared by both daemons.
- Pick `skill-guard-daemon` for network policy/monitoring behavior.
- Pick `skill-guard-file-daemon` for file monitoring/scanning/enforcement behavior.
- Pick `skill-guard-sim` when improving local/manual validation workflows.

Operational files live outside crates:
- `config/skill-guard.toml`: network daemon default config template.
- `config/skill-guard-file-daemon.toml`: file daemon default config template.
- `config/com.skill-guard.daemon.plist`: network daemon launchd unit.
- `config/com.skill-guard.file-daemon.plist`: file daemon launchd unit.
- `config/simulation/*.json`: deterministic simulation scenarios.
- `scripts/install-launchd.sh`: system install helper.
- `docs/performance-validation.md`: runtime CPU/RSS validation steps.
- `docs/simulation-testing.md`: deterministic replay and live simulation workflows.
- `docs/crates-overview.md`: crate responsibilities and runtime flow documentation.

## Build, Test, and Development Commands
- `cargo build --release`: build optimized binaries.
- `cargo run -p skill-guard-daemon -- --config ./config/skill-guard.toml`: run locally (use `sudo` when inspecting other processes).
- `cargo run -p skill-guard-file-daemon -- --config ./config/skill-guard-file-daemon.toml`: run file daemon locally (typically with `sudo` for process control and ES/lsof visibility).
- `cargo run -p skill-guard-sim -- --profile mixed --repeat 3`: generate simulation activity.
- `cargo run -p skill-guard-daemon -- --simulate ./config/simulation/network-scenario.json`: deterministic network replay.
- `cargo run -p skill-guard-file-daemon -- --simulate ./config/simulation/file-scenario.json`: deterministic file replay.
- `cargo test`: run workspace unit tests.
- `cargo test -p skill-guard-daemon`: focused network-daemon tests.
- `cargo test -p skill-guard-file-daemon`: focused file-daemon tests.
- `cargo test -p skill-guard-types`: focused shared-schema tests.
- `cargo fmt --all -- --check`: verify formatting.
- `cargo clippy --workspace --all-targets --all-features`: static lint checks.
- `sudo ./scripts/install-launchd.sh`: install both daemons, configs, and launchd plists.

## Coding Style & Naming Conventions
Use Rust 2024 idioms and keep code `rustfmt`-clean. Follow standard Rust naming:
- `snake_case` for functions/modules/files.
- `CamelCase` for structs/enums/traits.
- `SCREAMING_SNAKE_CASE` for constants.

Keep modules focused by domain (`monitor`, `policy`, `scanner`, `engine`, `alert`, `state`). Prefer explicit, typed errors (`anyhow::Result`) and structured logs via `tracing`.

## Testing Guidelines
Place unit tests near implementation in `#[cfg(test)] mod tests` blocks. Use descriptive names like `test_<behavior>`.

Before opening a PR, run:
1. `cargo test`
2. `cargo fmt --all -- --check`
3. `cargo clippy --workspace --all-targets --all-features`

No hard coverage threshold is enforced; add tests for policy/risk/config/state/scanner behavior changes.

Recommended command selection for faster iteration:
- If only one crate changed, run that crate's package tests first (`cargo test -p <crate>`), then run full workspace tests before PR.
- Use deterministic simulation (`--simulate`) when changing detection logic to validate behavior without requiring root access.
- For performance-sensitive changes, run the procedure in `docs/performance-validation.md`.

## Commit & Pull Request Guidelines
Recent history mixes short messages and Conventional Commit style (`feat: ...`). Prefer: `<type>: <imperative summary>` (example: `fix: normalize host tokens before CIDR match`).

PRs should include:
- clear problem/solution summary,
- linked issue (if applicable),
- validation steps run (commands + outcomes),
- notes on config, privilege, or launchd changes.

## Documentation Updates
When a change affects behavior, configuration, deployment, or developer workflows, update relevant docs in the same change set (README, config templates, `docs/*`).

## Security & Configuration Notes
Daemons may require root privileges for socket/file inspection and process control. Keep local overrides in:
- `~/.config/skill-guard/skill-guard.toml`
- `~/.config/skill-guard/skill-guard-file-daemon.toml`

Do not commit machine-specific secrets or paths.
