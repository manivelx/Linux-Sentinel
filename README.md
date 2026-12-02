<p align="center">
  <img src="./readme-banner.svg" alt="Linux Sentinel — RUST HOST MONITORING · JOURNALD · FILE INTEGRITY" width="100%" />
</p>

<p align="center"><strong>A lightweight Rust-based Linux host monitor focused on authentication visibility, file integrity, transparent detection rules, and evidence-backed investigation.</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/STAGE-PLANNED-10B981?style=for-the-badge&labelColor=171717" alt="STAGE: PLANNED" />
  <img src="https://img.shields.io/badge/CORE-RUST-38BDF8?style=for-the-badge&labelColor=171717" alt="CORE: RUST" />
  <img src="https://img.shields.io/badge/FOCUS-AUTH___FILE_INTEGRITY-FBBF24?style=for-the-badge&labelColor=171717" alt="FOCUS: AUTH · FILE INTEGRITY" />
</p>

<p align="center">
  <a href="https://github.com/manivelx/Linux-Sentinel"><img src="https://img.shields.io/badge/GITHUB-SOURCE-181717?style=for-the-badge&logo=github&logoColor=white" alt="GitHub repository" /></a> &nbsp; <a href="https://manivelx.github.io"><img src="https://img.shields.io/badge/PORTFOLIO-MANIVELX.GITHUB.IO-EC4899?style=for-the-badge" alt="Portfolio website" /></a> &nbsp; <a href="https://www.linkedin.com/in/mr-manivel-r/"><img src="https://img.shields.io/badge/LINKEDIN-PROFILE-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn profile" /></a>
</p>

---

**Status:** Planned project; implementation has not started.  
**Initial language:** Rust.  
**Initial scope:** Authentication/journald monitoring and configured file-integrity monitoring.

<h2 align="center">• purpose •</h2>
<hr />

Linux Sentinel aims to help Linux administrators and security practitioners understand selected host-security events. Version 1 prioritises a small, reliable, testable monitor over broad EDR-like coverage.

The first release will collect selected authentication events and monitor explicitly configured sensitive files. It will apply transparent rules and report evidence. It will not use AI or automatically remediate the host.

<h2 align="center">• version 1 scope •</h2>
<hr />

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

<h2 align="center">• deferred beyond v1 •</h2>
<hr />

The following are future possibilities, not current commitments:
- Process execution monitoring and process-tree correlation.
- Persistence inventory (systemd, cron, XDG autostart, shell profiles).
- auditd integration.
- eBPF or kernel-level telemetry.
- Network monitoring.
- Dashboard and automated response.

<h2 align="center">• proposed architecture •</h2>
<hr />

    Authentication/journald collector ----\
                                            -> bounded event channel
    File-integrity collector --------------/    -> typed event schema
                                                 -> normalisation
                                                 -> bounded local storage
                                                 -> rule engine
                                                 -> alert + evidence
                                                 -> CLI / Markdown / JSON report

Collectors should be independently configurable and report their health. A collector failure must not silently disable other sources.

<h2 align="center">• technology direction •</h2>
<hr />

- **Rust:** core, collectors, event processing, and CLI.
- **SQLite:** local event/alert storage with retention limits.
- **journald/auth logs:** initial event sources.
- **Filesystem notifications and periodic verification:** file-integrity collection, subject to platform testing.
- **Cargo test:** unit and integration tests.
- **Criterion:** optional rule-engine benchmarks once the implementation exists.

Exact crate choices and supported distribution versions will be verified during implementation rather than assumed in advance.

<h2 align="center">• security and privacy •</h2>
<hr />

- Run unprivileged by default; document the exact permissions required by each collector.
- Do not upload host telemetry by default.
- Treat log lines, paths, and process metadata as untrusted input.
- Bound queues, event sizes, database size, and retention.
- Store evidence with restrictive permissions.
- Do not delete, disable, quarantine, or modify system objects automatically.
- Allow each collector to be disabled independently.

<h2 align="center">• current status •</h2>
<hr />

No collector, rule engine, database, or CLI is implemented yet. See ROADMAP.md for the staged build plan. A feature is complete only when implementation, tests, documentation, and real validation output exist.
