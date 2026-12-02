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

It does **not** yet contain a live journald collector, FIM collector, or persistent
event store. The parser is not a complete audit trail and only recognises event
formats covered by its tests.

## Authentication data path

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

The first rule, `LS-AUTH-SSH-001`, groups failed SSH password events by source
address. Its default threshold is five failures in a rolling 300-second window.
It emits one medium-severity alert when the source crosses the threshold, and
re-arms after the rolling window falls below the threshold. This is a heuristic
signal; it does not establish attacker intent or guarantee detection of every
authentication attack.

The next live collector must use a supported journald interface, have a documented
read-permission model, expose collector health, and fail independently. It must not
silently fall back to broad file scraping.

## Event model

Each normalised authentication event contains:
- Schema version and typed event kind.
- journald realtime timestamp in microseconds when present.
- Hostname and source unit when present.
- Username and remote address when the parser can extract them.
- Original message as local evidence.

Raw journal records are not copied into a database at this stage. Replay emits
recognised event kinds as JSON Lines. Malformed and oversized records are skipped
with a line-numbered diagnostic and included in the final counters.

## Safety invariants

- Live collectors are disabled by default.
- Offline replay does not invoke shell commands or read the live journal.
- Input records are bounded before JSON parsing.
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
