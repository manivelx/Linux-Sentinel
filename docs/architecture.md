# Initial architecture

## Scope of this foundation

This commit establishes configuration parsing, validation, a read-only CLI surface,
and CI checks. It does not collect host telemetry and must not be described as an
active security monitor yet.

## Intended data path

```text
journald/auth source ─┐
                      ├─> bounded typed events ─> normalisation ─> rules
configured paths ─────┘                                      └─> evidence-backed alerts
```

Collectors will be independent components. A collector failure must be visible
in health state and must not silently stop another collector.

## Safety invariants

- Collectors are opt-in and disabled by default.
- No automatic remediation or host mutation.
- No network telemetry upload.
- Input size and queue capacity are explicitly bounded.
- File-integrity paths must be absolute and explicitly configured.
- Baseline creation and refresh will require an explicit operator action.
- Configuration parsing rejects unknown fields to avoid silently ignored settings.

## Platform policy

The first supported distribution and authentication source matrix remain a Phase 0
decision. The current code intentionally avoids a systemd-specific runtime dependency
until that decision is recorded.
