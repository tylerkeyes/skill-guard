# Repository Guidelines

## Project Structure & Module Organization
`skill-guard` is a Rust workspace with two crates:
- `crates/skill-guard-daemon`: runtime daemon (monitoring, policy, alerting, logging, state).
- `crates/skill-guard-types`: shared domain types used by the daemon.

Operational files live outside crates:
- `config/skill-guard.toml`: default config template.
- `config/com.skill-guard.daemon.plist`: launchd unit.
- `scripts/install-launchd.sh`: system install helper.
- `docs/performance-validation.md`: runtime CPU/RSS validation steps.

## Build, Test, and Development Commands
- `cargo build --release`: build optimized binaries.
- `cargo run -p skill-guard-daemon -- --config ./config/skill-guard.toml`: run locally (use `sudo` when inspecting other processes).
- `cargo test`: run workspace unit tests.
- `cargo fmt --all -- --check`: verify formatting.
- `cargo clippy --workspace --all-targets --all-features`: static lint checks.
- `sudo ./scripts/install-launchd.sh`: install binary/config/plist for launchd.

## Coding Style & Naming Conventions
Use Rust 2024 idioms and keep code `rustfmt`-clean. Follow standard Rust naming:
- `snake_case` for functions/modules/files.
- `CamelCase` for structs/enums/traits.
- `SCREAMING_SNAKE_CASE` for constants.

Keep modules focused by domain (`policy`, `monitor`, `alert`, `state`). Prefer explicit, typed errors (`anyhow::Result`) and structured logs via `tracing`.

## Testing Guidelines
Place unit tests near implementation in `#[cfg(test)] mod tests` blocks. Use descriptive names like `test_<behavior>`.

Before opening a PR, run:
1. `cargo test`
2. `cargo fmt --all -- --check`
3. `cargo clippy --workspace --all-targets --all-features`

No hard coverage threshold is enforced; add tests for policy/risk/config/state behavior changes. For performance-sensitive changes, run the procedure in `docs/performance-validation.md`.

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
The daemon may require root privileges for socket inspection. Keep local overrides in `~/.config/skill-guard/skill-guard.toml`; do not commit machine-specific secrets or paths.
