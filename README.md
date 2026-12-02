<h1 align="center">Linux Sentinel</h1>
<p align="center"><strong>Host signals. Local evidence. Explainable alerts.</strong></p>
<p align="center"><sub>EARLY DEVELOPMENT · COLLECTORS NOT YET IMPLEMENTED</sub></p>

A lightweight, local-first Rust project for Linux host security visibility. Version 1 is scoped to authentication monitoring and explicitly configured file-integrity checks.

## Current implementation

The `feat/rust-foundation` branch contains the initial Rust CLI and configuration foundation:

- Read-only `status` command.
- Strict, versioned TOML configuration parsing.
- Validation for absolute paths and bounded event/queue settings.
- Journald and file-integrity collector settings, disabled by default.
- Initial unit tests and GitHub Actions checks.

**Important:** Linux Sentinel does not collect host events yet. The collector settings are configuration scaffolding, not functioning monitoring features.

## Build and run

Requires Rust 1.85 or newer.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
cargo run -- status
cargo run -- config check --path config/example.toml
```

## Version 1 scope

### Authentication visibility
Read selected authentication records from the chosen platform's supported event source. Initial detection targets include SSH authentication and account/privilege events. Parsing and rules must be replayable from fixtures without root privileges.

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

## Development status

See [ROADMAP.md](ROADMAP.md) for phase gates and [docs/architecture.md](docs/architecture.md) for current architectural invariants. The initial supported distribution and authentication-source matrix are still Phase 0 decisions.
