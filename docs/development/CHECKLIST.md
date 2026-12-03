# Linux Sentinel Development Checklist

**Canonical branch:** `feat/rust-foundation`  
**Last updated:** 2026-12-03  
**Rule:** checked items require recorded evidence; unchecked items remain open even if implementation appears likely.

## Project governance and continuity

- [x] Establish this development plan and checklist as canonical project tracking documents. Evidence: added under `docs/development/` on `feat/rust-foundation`.
- [x] Review both documents at the start of this work session. Evidence: re-read `PLAN.md` and this checklist on 2026-12-03.
- [ ] Keep this checklist, README, ROADMAP, and architecture documentation synchronized after each meaningful change.
- [ ] Preserve branch restrictions, user stashes, local data, and system configuration.

## Rust foundation and CI

- [x] Rust CLI, validated TOML configuration, typed authentication events, parser, replay, and alert model implemented.
- [x] Bounded event reader and bounded live reader/parser channel implemented.
- [x] Incremental live SSH failure-burst detector implemented with bounded source state.
- [x] Parser/rule/CLI/integration tests cover the implemented foundation.
- [x] GitHub Actions CI passed for commit `0a6ca82d394cfa2dc18a64e8d9fa435b0566cf77`. Evidence: CI run `47105148056`, conclusion `success`.
- [x] GitHub Actions CI passed for commit `60deb694e0896d8096fd1e46551864d2751f2456`. Evidence: CI run `47151916164`, conclusion `success` (verified 2026-12-03).
- [x] User-local `cargo fmt --all -- --check` passed.
- [x] User-local `cargo clippy --all-targets --all-features -- -D warnings` passed.
- [x] User-local `cargo test --all-targets --all-features` passed: 30 library + 4 CLI + 1 integration = 35 passed, 0 failed.
- [ ] Decide and commit the generated, untracked `Cargo.lock`. Evidence so far: `cargo metadata --locked --no-deps --format-version 1` exited 0; local `git status` showed `?? Cargo.lock`; it is not tracked on the branch.

## Live journald / SSH validation — current phase

- [x] Confirm CachyOS and kernel on user's host: CachyOS, `6.18.66-1-cachyos-lts` (2026-12-03 user output).
- [x] Confirm `systemd-journald` active and `journalctl --version` available (systemd 262.2).
- [x] Confirm current user can read journal records with `journalctl -n 3 --output=json --no-pager`.
- [x] Confirm live watcher CLI options and defaults with `cargo run -- watch-auth --help`.
- [x] Confirm watcher starts and remains active; Ctrl-C exits cleanly. Evidence: user ran `cargo run -- watch-auth`; final summary: 0 events, 0 alerts, 0 ignored, 0 malformed, 0 late drops, 0 capacity drops, 0 sources tracked.
- [x] Confirm OpenSSH server binary exists and version is OpenSSH 10.6p2 / OpenSSL 4.1.1.
- [x] Confirm default sshd configuration passes `sshd -t` (exit code 0).
- [x] Confirm system SSH service is inactive/disabled and no SSH listener was present in the preflight snapshot. No service/config changes made.
- [x] Inspect parser patterns: accepts sshd `Failed password for ... from ...`, `Accepted password/publickey/keyboard-interactive`, and `Invalid user ...`; burst detector counts only `SshLoginFailed` events with timestamp and remote address.
- [x] Confirm `cargo metadata --locked --no-deps --format-version 1` exits 0.
- [ ] Verify actual OpenSSH journal message shape from the temporary test server.
- [ ] Verify watcher parses real live SSH failures into event JSON.
- [ ] Verify threshold crossing emits `LS-AUTH-SSH-001` alert JSON from live input.
- [ ] Verify controlled test shutdown and final counters after events.
- [ ] Document CachyOS live end-to-end result and any limitations.
- [ ] Validate on a clean Arch environment before claiming Arch runtime support.

## Remaining product phases

- [ ] Define collector health and dropped-event accounting semantics.
- [ ] Add collector failure/backpressure/shutdown tests.
- [ ] Define explicit FIM path allowlist and baseline format.
- [ ] Implement FIM create/modify/delete detection and verification.
- [ ] Add auditable baseline lifecycle and FIM fixtures.
- [ ] Specify SQLite schema, migrations, retention, and size cap.
- [ ] Implement event/alert persistence and timeline/report exports.
- [ ] Run isolated VM scenarios and record false-positive/benchmark evidence.

## Current blockers and decisions

- Actual SSH live-event validation is pending. Existing system SSH is disabled; the test must remain loopback-only and temporary.
- `Cargo.lock` is generated and valid under Cargo metadata, but is untracked locally and absent from the repository. Do not discard it; review and commit deliberately.
- Two local Git stashes were reported by the user and must remain untouched:
  - `linux-sentinel-before-live-detection-sync`
  - `linux-sentinel-local-format-before-clippy-fix`
- Do not enable system sshd, modify global SSH/PAM/firewall settings, create users, or change privileged group membership without explicit approval.
- No PR or merge has been authorized.
