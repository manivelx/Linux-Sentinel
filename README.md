<h1 align="center">Linux Sentinel</h1>
<p align="center"><strong>Host signals. Local evidence. Explainable alerts.</strong></p>
<p align="center"><sub>EARLY DEVELOPMENT · OFFLINE AUTH PARSER AVAILABLE</sub></p>

A lightweight, local-first Rust project for Linux host security visibility. Version 1 is scoped to authentication monitoring and explicitly configured file-integrity checks.

## Supported platform target

The first target is Arch Linux and CachyOS on systemd. The core event model and parser are kept distribution-independent; other distributions will be added after their event sources and permission models are tested.

## Current implementation

The `feat/rust-foundation` branch contains:
- Rust CLI and strict, versioned TOML configuration.
- Read-only status and configuration validation commands.
- Typed authentication event structures.
- Offline parser for selected SSH and sudo messages from `journalctl -o json` exports.
- Bounded fixture replay with JSON Lines event output.
- Parser and bounded-reader unit tests.

**Important:** this is not yet a live host monitor. Live journald collection, detection rules, FIM, and persistent storage are not implemented. The parser recognises only the tested message patterns and is not a complete audit trail.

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
```

The replay command bounds each input record, skips malformed/oversized records, and writes recognised events as JSON Lines to stdout. Diagnostics and summary counters go to stderr. Use a controlled lab export; journal records may contain sensitive usernames, addresses, and command context.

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

See [ROADMAP.md](ROADMAP.md) and [docs/architecture.md](docs/architecture.md).
