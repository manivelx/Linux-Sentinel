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

**Current focus: CachyOS live end-to-end test passed; clean Arch validation remains.**

1. Finish read-only environment preflight.
2. Validate live watcher startup, steady-state operation, and Ctrl-C shutdown.
3. Validate parser compatibility with actual OpenSSH journal messages.
4. Design and run a temporary loopback-only SSH test server, isolated from the system SSH service.
5. Generate a bounded number of controlled failed-password attempts without changing the existing SSH service, users, PAM, firewall, or global configuration.
6. Confirm journal records, parsed event JSON, alert JSON, threshold behavior, and shutdown summary.
7. Record the exact distro, kernel, OpenSSH/systemd versions, commands, results, and limitations.
8. Repeat on a clean Arch environment before claiming Arch support validation.

**CachyOS live evidence (2026-12-03):** On CachyOS kernel `6.18.66-1-cachyos-lts`, OpenSSH `10.6p2` / OpenSSL `4.1.1`, and systemd `262.2`, a temporary sshd configured with `ListenAddress 127.0.0.1`, port `22222`, and `UsePAM no` was launched in the foreground through `systemd-cat --identifier=sshd` using its absolute executable path. The test account name `ls-sentinel-probe` did not exist. Five loopback SSH attempts produced five `Invalid user` notices and five `Failed password for invalid user` journal records. `watch-auth --threshold 5` emitted ten parsed events and one `LS-AUTH-SSH-001` medium alert for `127.0.0.1`, with `observed_failures=5`, `threshold=5`, and username `ls-sentinel-probe`. Shutdown summary: 10 events, 1 alert, 22 ignored, 0 malformed, 0 late-event drops, 0 source-capacity drops, 1 source tracked. The test listener was confirmed absent after shutdown. The daemon was loopback-only and temporary; system sshd, global SSH configuration, PAM policy, firewall, users, and groups were not changed. The SSH client displayed `Too many authentication failures` disconnects; despite that client-side message, server journal and watcher output confirmed five failed-password events. The test's journal records carried `SYSLOG_IDENTIFIER=sshd` and `_SYSTEMD_UNIT=session-2.scope` due to the `systemd-cat` launch; parser acceptance was via the identifier.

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

The Rust foundation, fixture pipeline, and live SSH burst detector are implemented on `feat/rust-foundation`. CI and user-local format, Clippy, and test checks passed (35 tests total). CachyOS live end-to-end validation is now demonstrated: five loopback failed-password records were parsed, the threshold-five `LS-AUTH-SSH-001` alert was emitted, and the watcher shut down with zero malformed, late, or source-capacity drops. See the evidence ledger in `CHECKLIST.md`. Continue with clean Arch runtime validation before claiming Arch support, then proceed to Phase C collector health and reliability. The generated local `Cargo.lock` remains untracked and requires a deliberate decision; preserve it meanwhile.
