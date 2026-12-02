# Linux Sentinel Roadmap

**Current status:** Early development. The Rust CLI/configuration foundation is on `feat/rust-foundation`; host collectors are not implemented.

## Phase 0 — Platform and threat-model decisions

- [ ] Select the first supported Linux distribution(s) and versions.
- [ ] Define the unprivileged execution model and required group/capabilities.
- [ ] Identify the available authentication event sources on each supported distribution.
- [ ] Define default watched paths and user-configurable paths.
- [ ] Define retention, storage limits, and local data permissions.
- [ ] Document threat model, out-of-scope behaviour, and known telemetry gaps.

**Acceptance gate:** supported platform, event-source matrix, permission model, and threat model are approved.

## Phase 1 — Rust foundation and event model

- [x] Create the initial single-package Rust CLI foundation; split into workspace crates only when justified.
- [x] Add formatting, linting, unit-test, and CI configuration.
- [ ] Define typed event, entity, evidence, alert, and configuration structures.
- [x] Add strict, validated TOML configuration.
- [x] Add a read-only status command.
- [x] Define configurable event-size and queue-capacity bounds.
- [ ] Enforce bounded queues in the event pipeline.

**Acceptance gate:** configuration and event schemas validate correctly; status works without root; CI checks pass; event processing enforces its configured bounds.

## Phase 2 — Authentication collector and rules

- [ ] Implement journald/authentication log ingestion for the selected platform.
- [ ] Add fixture replay that does not require root.
- [ ] Parse selected SSH failed/successful login and privilege/account events.
- [ ] Implement deterministic match and threshold rules using event time.
- [ ] Add a small initial rule set.
- [ ] Add one positive and one benign/negative fixture per rule.
- [ ] Track collector health and dropped-event counters.

**Acceptance gate:** a fixture produces the expected alert; benign fixture does not; malformed log input does not crash the process.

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

- [ ] Run controlled authentication and file-integrity scenarios in an isolated VM.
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
