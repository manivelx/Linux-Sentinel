<p><img src="./logo.svg" width="48" alt="Linux Sentinel symbol" /></p>
<h1>Linux Sentinel</h1>
<p><strong>Host signals. Local evidence. Explainable alerts.</strong></p>
<p>
<img src="https://img.shields.io/badge/Rust-DEA584?style=flat-square&labelColor=171717" alt="Rust" />
<img src="https://img.shields.io/badge/journald-10B981?style=flat-square&labelColor=171717" alt="journald" />
<img src="https://img.shields.io/badge/File_Integrity-38BDF8?style=flat-square&labelColor=171717" alt="File Integrity" />
</p>

A planned, lightweight Rust host monitor for Linux authentication visibility and configured file-integrity checks. The initial design prioritises local evidence, bounded storage and transparent rules.
## First release

### Authentication events

The initial collector is intended to read selected journald/authentication records, identify useful SSH authentication and account/privilege events, and preserve timestamps and source references. Parser and rule tests should be replayable from fixtures without root privileges.

### File integrity

The first file monitor will watch an explicit list of configured paths. A baseline will record file metadata and a bounded cryptographic hash. Changes, additions and removals will be reported; refreshing a baseline must be an explicit operator action.

### Detection output

Rules will be readable and versioned. Each rule should have positive and negative fixtures, a stable ID and evidence that supports the alert. ATT&CK references will be included only where verified.

## Proposed data path

```text
journald / auth records ─┐
                         ├─> typed events ─> normalisation ─> bounded store
configured file paths ──┘                                  └─> rules ─> alerts
```

Collectors should be independently configurable and report their own health. A failed collector must not silently disable another source.

## Technology direction

- Rust for collectors, processing and CLI.
- SQLite for local event and alert storage with retention limits.
- journald/auth logs as initial event sources.
- Filesystem notifications plus periodic verification for integrity checks.
- Cargo tests for unit and integration coverage.

Exact crate choices and supported distribution versions will be verified during implementation.

## Beyond the first release

Process-tree monitoring, persistence inventory, auditd, eBPF, network telemetry, dashboards and automated response are outside the initial release.

## Host safety

Run unprivileged by default and document the exact permissions each collector needs. Do not upload telemetry by default. Bound queues, event sizes, database growth and retention. Store evidence with restrictive permissions. No automatic deletion, quarantine, service disabling or system modification is planned.

See [ROADMAP.md](ROADMAP.md) for implementation gates.