# Linux Sentinel architecture

## Supported platform policy

The first target is Arch Linux and CachyOS (systemd-based installations). The core
event model and parser remain distribution-independent. Support for other
distributions is deferred until their authentication source and permission models
are tested and documented.

## Current implementation boundary

The repository currently contains:
- A Rust CLI and strict TOML configuration validation.
- Typed authentication event structures.
- An offline parser for newline-delimited `journalctl -o json` records.
- Fixture replay with bounded input records; it does not access the live journal.
- A deterministic SSH failure-burst detection rule using event time.
- A read-only live journal follower that starts a fixed `journalctl` command
  without a shell and parses its JSON output.

Clean-install journal permissions and runtime behaviour still require verification
on Arch Linux and CachyOS. The watcher evaluates the SSH failure-burst rule live;
persistent storage and FIM are not implemented.

## Authentication data paths

Offline replay:

```text
saved journalctl JSON export
        |
 bounded line reader
        |
 JSON record validation
        |
 sshd / sudo message parser
        |
 typed SecurityEvent
        |
 event-time detection rules
        |
 JSON Lines alerts
```

Live follow:

```text
journalctl --follow --lines=0 --output=json --no-pager
        |
 bounded reader thread
        |
 bounded synchronous channel
        |
 JSON record validation and parser
        |
 typed SecurityEvent
        |
        bounded incremental SSH failure-burst detector
        |
        event / alert JSON Lines output
```

The live command uses a fixed executable and fixed arguments; no shell or
user-controlled command string is involved. It is read-only and requires the
current user to have access to the relevant journal entries. Queue capacity,
record size, per-source failure history, and tracked source count are bounded.
The incremental detector tolerates out-of-order timestamps inside a global
event-time watermark; older events and new sources at capacity are counted and
skipped. Ctrl-C triggers child-process shutdown.

The first offline rule, `LS-AUTH-SSH-001`, groups failed SSH password events by
source address. Its default threshold is five failures in a rolling 300-second
window. It emits one medium-severity alert when the source crosses the threshold,
and re-arms after the rolling window falls below the threshold. This is a heuristic
signal; it does not establish attacker intent or guarantee detection of every
authentication attack. Live evaluation uses the same alert schema and threshold/window defaults. The
live implementation keeps at most the threshold's newest failures per source
and enforces a configurable maximum number of tracked source addresses. It
ignores events older than the event-time watermark rather than producing
historical alerts.

## Event model

Each normalised authentication event contains:
- Schema version and typed event kind.
- journald realtime timestamp in microseconds when present.
- Hostname and source unit when present.
- Username and remote address when the parser can extract them.
- Original message as local evidence.

Raw journal records are not copied into a database at this stage. Replay emits
recognised event kinds as JSON Lines. Malformed and oversized records are skipped
with a line-numbered diagnostic in replay mode and included in summary counters.

## Safety invariants

- Live collection is an explicit CLI action; it is not started by default.
- Offline replay does not access the live journal.
- The live watcher invokes a fixed journalctl executable without a shell.
- Input records and the inter-thread queue are bounded.
- No telemetry upload or automatic remediation.
- File-integrity paths must be absolute and explicitly configured.
- Baseline creation and refresh will require an explicit operator action.
- Configuration parsing rejects unknown fields to avoid silently ignored settings.

## Planned data path

```text
journald live source ─┐
                      ├─> bounded typed events ─> normalisation ─> rules
configured file paths ┘                                      └─> evidence-backed alerts
```

Authentication and file-integrity collectors will be independent components.
Collector health and dropped-event counters must be observable.
