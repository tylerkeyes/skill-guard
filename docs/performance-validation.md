# Performance Validation

This document defines a repeatable runtime check for `skill-guard`.

## Targets

- CPU: `<1%` average while monitoring typical watched processes.
- RSS: `<20MB`.

## Setup

1. Build optimized binary:

```bash
cargo build --release
```

2. Run daemon as root with representative config:

```bash
sudo ./target/release/skill-guard-daemon --config ./config/skill-guard.toml
```

3. Generate realistic outbound traffic from watched processes (for example, repeated `curl` requests).

## Measurement

Use `ps` sampling over 10 minutes:

```bash
PID="$(pgrep -f skill-guard-daemon | head -n1)"
for i in {1..60}; do
  ps -o pid=,%cpu=,rss= -p "$PID"
  sleep 10
done
```

Interpretation:

- `%CPU` should stay near or below `1.0` on average.
- `RSS` is in KiB; keep below ~`20480` KiB.

## Notes

- Running with very small poll intervals or very large watch sets can increase CPU.
- Reverse DNS lookups can increase latency/cost if many new remote IPs appear rapidly.
- Log rotation limits file growth by size (`log_rotation_max_bytes`) and retained backups (`log_rotation_keep_files`).
