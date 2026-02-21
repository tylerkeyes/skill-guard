# Simulation Testing

This repo supports two simulation approaches:

- deterministic replay of synthetic snapshots (`--simulate` on each daemon),
- live process activity generation (`skill-guard-sim`) against real daemon loops.

## 1) Deterministic Replay

These runs do not require root privileges and do not inspect real processes.

### Network daemon

```bash
cargo run -p skill-guard-daemon -- \
  --config ./config/skill-guard.toml \
  --simulate ./config/simulation/network-scenario.json
```

### File daemon

Before running the sample file scenario, generate matching files:

```bash
cargo run -p skill-guard-sim -- \
  --profile mixed \
  --repeat 1 \
  --output-dir /tmp/skill-guard-sim
```

Then replay:

```bash
cargo run -p skill-guard-file-daemon -- \
  --config ./config/skill-guard-file-daemon.toml \
  --simulate ./config/simulation/file-scenario.json
```

## 2) Live Activity Validation

Run daemons normally (root required), with watch targets that include the simulator binary path.

Example process watch overrides:

- network daemon: add `target/release/skill-guard-sim` to `[processes].watch`
- file daemon: add `target/release/skill-guard-sim` to `[processes].watch`

Build release binaries:

```bash
cargo build --release
```

Start daemons in separate shells:

```bash
sudo ./target/release/skill-guard-daemon --config ./config/skill-guard.toml
sudo ./target/release/skill-guard-file-daemon --config ./config/skill-guard-file-daemon.toml
```

Generate mixed benign/malicious activity:

```bash
./target/release/skill-guard-sim --profile mixed --repeat 5 --sleep-ms 500
```

`skill-guard-sim` options:

- `--profile benign|malicious|mixed`
- `--repeat <N>`
- `--output-dir <PATH>`
- `--benign-target <HOST:PORT>`
- `--malicious-target <HOST:PORT>`

## Notes

- Network verdicts depend on your allow/block policy config.
- File verdicts depend on configured `dangerous_patterns`, extension filters, and `deny_action`.
- Replay scenarios are JSON and can be edited under `config/simulation/`.
