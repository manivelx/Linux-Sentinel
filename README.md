<p align="center">
  <img src="./readme-banner.svg" alt="Linux Sentinel — RUST HOST MONITORING · JOURNALD · FILE INTEGRITY" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust_Core_%C2%B7_Planned-10B981?style=for-the-badge&labelColor=171717" alt="Rust Core · Planned" />
  <img src="https://img.shields.io/badge/journald_Intake_%C2%B7_Planned-38BDF8?style=for-the-badge&labelColor=171717" alt="journald Intake · Planned" />
  <img src="https://img.shields.io/badge/SSH_Auth_Signals_%C2%B7_Planned-FBBF24?style=for-the-badge&labelColor=171717" alt="SSH Auth Signals · Planned" />
  <img src="https://img.shields.io/badge/File_Hash_Baselines_%C2%B7_Planned-A78BFA?style=for-the-badge&labelColor=171717" alt="File Hash Baselines · Planned" />
  <img src="https://img.shields.io/badge/Evidence_Alerts_%C2%B7_Planned-34D399?style=for-the-badge&labelColor=171717" alt="Evidence Alerts · Planned" />
</p>

<p align="center">
  <a href="https://github.com/manivelx">GITHUB</a> · <a href="https://manivelx.github.io">PORTFOLIO</a>
</p>

---

A lightweight Rust-based Linux host monitor focused on authentication visibility, file integrity, transparent detection rules, and evidence-backed investigation.

**Status:** Planned project; implementation has not started.  
**Initial language:** Rust.  
**Initial scope:** Authentication/journald monitoring and configured file-integrity monitoring.

## Purpose

Linux Sentinel aims to help Linux administrators and security practitioners understand selected host-security events. Version 1 prioritises a small, reliable, testable monitor over broad EDR-like coverage.

The first release will collect selected authentication events and monitor explicitly configured sensitive files. It will apply transparent rules and report evidence. It will not use AI or automatically remediate the host.

## Version 1 scope

### Authentication monitoring
- Parse relevant journald/authentication records.
- Identify selected SSH authentication patterns and privilege/account events where the source provides reliable evidence.
- Preserve timestamps, source references, and relevant entities.
- Support replay from fixtures so parser and rule tests do not require root.

### File integrity monitoring
- Monitor a small, explicit list of configured paths.
- Establish a baseline using file metadata and a bounded cryptographic hash.
- Report additions, modifications, removals, and ownership/permission changes where observable.
- Require an explicit baseline refresh; do not silently trust changed files as a new baseline.

### Detection and investigation
- Use readable, versioned rules with stable IDs.
- Include positive and negative fixtures for each rule.
- Produce evidence-backed alerts and a chronological incident/report view.
- Map to MITRE ATT&CK only where the mapping is verified and appropriate.

## Deferred beyond v1

The following are future possibilities, not current commitments:
- Process execution monitoring and process-tree correlation.
- Persistence inventory (systemd, cron, XDG autostart, shell profiles).
- auditd integration.
- eBPF or kernel-level telemetry.
- Network monitoring.
- Dashboard and automated response.

## Proposed architecture

    Authentication/journald collector ----\
                                            -> bounded event channel
    File-integrity collector --------------/    -> typed event schema
                                                 -> normalisation
                                                 -> bounded local storage
                                                 -> rule engine
                                                 -> alert + evidence
                                                 -> CLI / Markdown / JSON report

Collectors should be independently configurable and report their health. A collector failure must not silently disable other sources.

## Technology direction

- **Rust:** core, collectors, event processing, and CLI.
- **SQLite:** local event/alert storage with retention limits.
- **journald/auth logs:** initial event sources.
- **Filesystem notifications and periodic verification:** file-integrity collection, subject to platform testing.
- **Cargo test:** unit and integration tests.
- **Criterion:** optional rule-engine benchmarks once the implementation exists.

Exact crate choices and supported distribution versions will be verified during implementation rather than assumed in advance.

## Security and privacy

- Run unprivileged by default; document the exact permissions required by each collector.
- Do not upload host telemetry by default.
- Treat log lines, paths, and process metadata as untrusted input.
- Bound queues, event sizes, database size, and retention.
- Store evidence with restrictive permissions.
- Do not delete, disable, quarantine, or modify system objects automatically.
- Allow each collector to be disabled independently.

## Current status

No collector, rule engine, database, or CLI is implemented yet. See ROADMAP.md for the staged build plan. A feature is complete only when implementation, tests, documentation, and real validation output exist.
