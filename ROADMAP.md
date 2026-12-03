# Linux Sentinel Roadmap

**Current status:** Early development. Arch Linux and CachyOS are the first platform targets. The Rust CLI, validated configuration, typed authentication events, offline journal parser/replay, SSH failure-burst rule, read-only live journald follow mode, and bounded incremental live SSH detection are implemented on `feat/rust-foundation`. Clean-install permission validation and FIM remain pending.

## Phase 0 — Platform and threat-model decisions

- [x] Select first supported distributions: Arch Linux and CachyOS (systemd-based).
- [ ] Define the unprivileged execution model and required group/capabilities.
- [x] Identify the initial authentication source format: journald JSON.
- [ ] Verify live journal access and permission behaviour on clean Arch and CachyOS installs.
- [ ] Define default watched paths and user-configurable paths.
- [ ] Define retention, storage limits, and local data permissions.
- [ ] Document threat model, out-of-scope behaviour, and known telemetry gaps.

**Acceptance gate:** supported platform, event-source matrix, permission model, and threat model are approved.

## Phase 1 — Rust foundation and event model

- [x] Create the initial single-package Rust CLI foundation; split into workspace crates only when justified.
- [x] Add formatting, linting, unit-test, and CI configuration.
- [x] Define typed authentication event structures.
- [x] Add strict, validated TOML configuration.
- [x] Add a read-only status command.
- [x] Define configurable event-size and queue-capacity bounds.
- [x] Add offline journald JSON fixture replay with bounded record reading.
- [x] Define typed alert structures.
- [x] Add bounded channel between live journal reader and parser.
- [ ] Define collector-health structures and persistent dropped-event counters.

**Acceptance gate:** configuration and event schemas validate correctly; replay and live watcher work without root where journal ACLs permit; CI checks pass; event processing enforces configured bounds.

## Phase 2 — Authentication collector and rules

- [x] Implement offline parsing for selected SSH failed/successful login, invalid-user, and sudo session messages.
- [x] Add fixture replay that does not require root.
- [x] Add positive, benign, malformed, and oversized parser tests.
- [x] Implement event-time SSH authentication failure burst detection per source address.
- [x] Add threshold, source-separation, success-exclusion, event-order, and window-expiry tests.
- [x] Add CLI analysis command with configurable threshold and time window.
- [x] Implement read-only live journald follow mode using a fixed journalctl command (no shell).
- [ ] Validate live collector permissions, shutdown, and failure modes on Arch Linux and CachyOS.
- [x] Add live SSH detection output using the shared alert schema and bounded incremental state.
- [ ] Add additional rules with benign/negative fixtures.
- [ ] Track live collector health and dropped-event counters.

**Acceptance gate:** fixture produces expected alert; benign fixture does not; malformed log input does not crash the process; live collector permissions and failure modes are documented and verified.

## Phase 3 — File integrity

- [ ] Define a configured path allowlist; do not recursively watch broad filesystem areas by default.
- [ ] Create a baseline of metadata and bounded file hashes.
- [ ] Detect file creation, modification, deletion, and relevant metadata changes.
- [ ] Combine notifications with periodic verification to reduce missed changes.
- [ ] Make baseline creation and refresh explicit and auditable.
- [ ] Add positive/negative fixtures and tests for inaccessible, missing, and changing files.

**Acceptance gate:** controlled changes to watched lab files generate evidence-backed alerts without silently refreshing the baseline.

## Phase 4 — Storage and reporting

- [ ] Add SQLite storage with migrations, indexes, size cap, and retention.
- [ ] Correlate related alerts/events into a simple incident timeline.
- [ ] Add CLI status, timeline, and report commands.
- [ ] Export Markdown and JSON with evidence references.
- [ ] Protect database/configuration files with restrictive permissions.

**Acceptance gate:** a lab event can be traced from raw event to rule to alert and report.

## Phase 5 — VM validation and benchmarks

- [ ] Run controlled authentication and file-integrity scenarios in isolated Arch and CachyOS VMs.
- [ ] Run a benign activity period and measure false positives.
- [ ] Record exactly which event sources and scenarios were exercised.
- [ ] Measure idle and event-load CPU/RSS.
- [ ] Measure event ingestion and rule throughput.
- [ ] Measure database growth and retention behaviour.
- [ ] Document polling/notification blind spots and permission limitations.

**Acceptance gate:** published results include hardware, distro/kernel, versions, method, scenario counts, and limitations. No performance figures are invented.

## Deferred extensions

Only consider these after v1 is stable:
- Process metadata collection and process-tree correlation.
- Persistence inventory.
- auditd.
- eBPF.
- Network telemetry.
- Optional dashboard.

## Quality rules

- Collectors fail independently and expose health.
- Use bounded channels and storage.
- Use event-time logic in replay tests.
- Never auto-remediate.
- Never claim broad endpoint protection from a small set of rules.
