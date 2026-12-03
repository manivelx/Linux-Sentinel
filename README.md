<h1 align="center">Linux Sentinel</h1>
<p align="center"><strong>Host signals. Local evidence. Explainable alerts.</strong></p>
<p align="center"><sub>EARLY DEVELOPMENT · AUTHENTICATION MONITORING FOUNDATION</sub></p>

A lightweight, local-first Rust project for Linux host security visibility. Version 1 is scoped to authentication monitoring and explicitly configured file-integrity checks.

## Supported platform target

The first target is Arch Linux and CachyOS on systemd. The core event model and parser are kept distribution-independent; other distributions will be added after their event sources and permission models are tested.

## Current implementation

The `feat/rust-foundation` branch contains:
- Rust CLI and strict, versioned TOML configuration.
- Read-only status and configuration validation commands.
- Typed SSH and sudo authentication event structures.
- Offline parser for selected SSH and sudo messages from `journalctl -o json` exports.
- Bounded fixture replay with JSON Lines event output.
- Deterministic SSH failure-burst detection by source address and event time.
- Read-only live journald follow mode using a fixed `journalctl` invocation, a bounded reader thread/channel, and Ctrl-C shutdown.
- Incremental live SSH failure-burst detection with bounded per-source history and a configurable source-state cap.
- Unit and fixture-to-alert integration tests.

**Important:** live journal access is implemented but has not yet been validated on clean Arch and CachyOS installations. FIM and persistent storage are not implemented. The parser recognises only tested message patterns and is not a complete audit trail.

## Build and run

Requires Rust 1.85 or newer.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
cargo run -- status
cargo run -- config check --path config/example.toml
```

Replay a saved journal export without root privileges or live journal access:

```bash
journalctl -o json --no-pager > journal-export.jsonl
cargo run -- replay-auth --input journal-export.jsonl
cargo run -- detect-auth --input journal-export.jsonl
```

Follow new journal entries live (read-only):

```bash
cargo run -- watch-auth
```

The live watcher starts `journalctl --follow --lines=0 --output=json --no-pager` without a shell, parses recognised SSH/sudo events, and evaluates `LS-AUTH-SSH-001` incrementally. Event JSON and alert JSON are written as JSON Lines to stdout; the `rule_id` field identifies alerts. The watcher uses a bounded queue, retains at most the configured threshold of failures per source, and tracks at most 4,096 sources by default. Events older than the event-time watermark and new sources arriving at capacity are counted and skipped. The final stderr summary reports these counters. The watcher requires permission to read relevant journal entries. Do not add users to privileged groups automatically; verify local policy first.

Configure live detection limits:

```bash
cargo run -- watch-auth --threshold 5 --window-seconds 300 --max-tracked-sources 4096
```

The live detector tolerates out-of-order timestamps within its rolling event-time window. It ignores records older than the watermark rather than emitting historical alerts. Source-state capacity is a safety bound; when full, new source addresses are not tracked until older state expires.

Analyse SSH failure bursts using the default threshold of 5 failures per source in 300 seconds:

```bash
cargo run -- detect-auth --input journal-export.jsonl
cargo run -- detect-auth --input journal-export.jsonl --threshold 8 --window-seconds 600
```

Replay and analysis commands bound each input record, skip malformed/oversized records, and write JSON Lines to stdout. Diagnostics and summary counters go to stderr. The initial rule ID is `LS-AUTH-SSH-001`; it emits a medium-severity alert when one source address crosses the configured failure threshold. This is a heuristic, not proof of malicious activity. Use a controlled lab export; journal records may contain sensitive usernames, addresses, and command context.

## Version 1 scope

### Authentication visibility
Read selected authentication records from the platform's supported event source. Initial targets include SSH authentication and sudo session events. Parsing and rules must be replayable from fixtures without root privileges.

### File integrity monitoring
Monitor only explicitly configured paths. Establish a metadata and cryptographic-hash baseline, detect changes/additions/removals, and require an explicit operator action to create or refresh a baseline.

### Explainable alerts
Rules must be deterministic, versioned, and backed by evidence. Every rule needs positive and benign/negative fixtures. ATT&CK mappings will be included only when verified.

## Safety principles

- Unprivileged operation by default; document each permission required by a collector.
- Collectors are independently configurable and expose health.
- No telemetry upload by default.
- Bounded input sizes, queues, database growth, and retention.
- Restrictive permissions for local evidence.
- No automatic remediation, quarantine, deletion, or service modification.

Project tracking: [Development Plan](docs/development/PLAN.md) · [Checklist](docs/development/CHECKLIST.md) · [Roadmap](ROADMAP.md) · [Architecture](docs/architecture.md).
