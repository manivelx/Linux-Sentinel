# Linux Sentinel Development Plan

**Canonical branch:** `feat/rust-foundation`  
**Project status:** Early development; authentication monitoring foundation  
**Plan owner/source of truth:** This repository  
**Last reviewed:** 2026-12-03

## Working rules

- Read this plan and `CHECKLIST.md` before every work session.
- Continue from the first incomplete, unblocked checklist item; do not restart completed work.
- Inspect the active branch, recent commits, working tree, and CI before changing code.
- Update the checklist and relevant documentation whenever work is completed, blocked, deferred, or newly discovered.
- Mark an item complete only when evidence is available. Record the evidence and environment.
- Keep implementation, README, roadmap, architecture notes, and checklist consistent.
- Preserve user data, local stashes, system configuration, and branch boundaries. Never enable services, change SSH/PAM/firewall settings, add users/groups, or alter boot/security policy without explicit approval.
- Do not merge protected branches or open/merge a PR without explicit approval.
- Keep collectors read-only, bounded, independently observable, and non-remediating.

## Product scope and constraints

Linux Sentinel is a local-first Rust Linux host security monitor. Initial supported targets are Arch Linux and CachyOS using systemd/journald. The v1 scope is authentication monitoring and explicitly configured file-integrity monitoring. No telemetry upload or automatic remediation. The initial implementation remains a single Rust package until a workspace split is justified.

## Phase A — Rust foundation and authentication pipeline

**Objective:** provide typed, bounded, testable authentication event ingestion and explainable SSH failure-burst alerts.

- Rust CLI, strict TOML configuration, typed events and alerts.
- Offline journald JSON parsing and fixture replay.
- SSH failure-burst rule with event-time ordering and bounded per-source state.
- Read-only live journald follow using a fixed `journalctl` invocation, bounded reader/channel, JSON Lines output, and Ctrl-C shutdown.
- Unit, CLI, fixture integration, formatting, Clippy, and CI checks.

**Acceptance:** local and CI checks pass; fixture-to-alert behavior is verified; live watcher starts and stops cleanly; controlled live SSH failures are parsed and produce the expected alert; permission and failure behavior are documented.

## Phase B — Live authentication runtime validation

**Current focus.**

1. Finish read-only environment preflight.
2. Validate live watcher startup, steady-state operation, and Ctrl-C shutdown.
3. Validate parser compatibility with actual OpenSSH journal messages.
4. Design and run a temporary loopback-only SSH test server, isolated from the system SSH service.
5. Generate a bounded number of controlled failed-password attempts without changing the existing SSH service, users, PAM, firewall, or global configuration.
6. Confirm journal records, parsed event JSON, alert JSON, threshold behavior, and shutdown summary.
7. Record the exact distro, kernel, OpenSSH/systemd versions, commands, results, and limitations.
8. Repeat on a clean Arch environment before claiming Arch support validation.

**Safety gate:** do not start the system SSH service, bind the test server to a non-loopback address, change global SSH configuration, alter firewall rules, create accounts, or change group membership. If the temporary isolated test cannot be performed safely with the available environment, stop and document the blocker rather than weakening system security.

## Phase C — Collector health and reliability

- Define typed collector health and observable error states.
- Define dropped-event accounting, distinguishing parser/record rejects, late-event drops, source-capacity drops, and queue/backpressure behavior.
- Add tests for child-process failure, journal access denial, interrupted reads, shutdown, and bounded queue behavior.
- Document that a blocking bounded queue applies backpressure rather than silently dropping records.

**Acceptance:** health and loss semantics are explicit, tested, and visible in command output.

## Phase D — File integrity monitoring

- Require an explicit absolute-path allowlist; never recursively monitor broad filesystem locations by default.
- Design metadata and bounded cryptographic-hash baselines.
- Detect create, modify, delete, and relevant metadata changes.
- Combine notifications with periodic verification where appropriate.
- Make baseline creation/refresh explicit and auditable.
- Add positive, benign, inaccessible, missing, and changing-file fixtures.

**Acceptance:** controlled lab changes produce evidence-backed alerts; baseline is never silently refreshed.

## Phase E — Persistence and reporting

- Add SQLite only after storage/retention requirements are documented.
- Include migrations, indexes, database size limits, retention, and restrictive file permissions.
- Correlate events and alerts into an incident timeline.
- Add status, timeline, and report commands.
- Export Markdown and JSON with evidence references.

**Acceptance:** each report item can be traced from raw event to parser, rule, alert, and evidence.

## Phase F — VM validation and benchmarks

- Validate controlled authentication and FIM scenarios in isolated Arch and CachyOS VMs.
- Record benign activity and false-positive observations.
- Measure idle/event-load CPU and RSS, ingestion/rule throughput, and database growth only after those features exist.
- Document hardware, distro/kernel, versions, methodology, scenario counts, and limitations.

**Acceptance:** results are reproducible and do not contain invented performance claims.

## Deferred until v1 is stable

Process-tree correlation, persistence inventory, auditd, eBPF, network telemetry, and an optional dashboard.

## Current continuation point

The Rust foundation and live SSH burst detector are implemented on `feat/rust-foundation`. CI and the user's local format, Clippy, and test checks passed (35 tests total). On the user's CachyOS host, journal access worked, the live watcher started and stopped cleanly, and the default sshd configuration passed `sshd -t`. The system SSH service is inactive/disabled; no SSH listener was present during preflight. Actual live SSH event ingestion and alert emission remain unverified. Continue from Phase B item 3, using the evidence ledger in `CHECKLIST.md`.
