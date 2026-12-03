//! Deterministic, event-time authentication detection rules.

use std::collections::{BTreeMap, VecDeque};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::event::{AuthEventKind, SecurityEvent};

pub const SSH_FAILURE_BURST_RULE_ID: &str = "LS-AUTH-SSH-001";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    pub schema_version: u16,
    pub rule_id: String,
    pub rule_version: u16,
    pub severity: Severity,
    pub source_address: String,
    pub observed_failures: usize,
    pub threshold: usize,
    pub window_start_micros: u64,
    pub window_end_micros: u64,
    pub usernames: Vec<String>,
}

/// Detects SSH authentication failure bursts per source address.
///
/// Events are sorted by their journald event timestamp, not input order.
/// Records without a timestamp or source address are intentionally excluded.
/// A source produces one alert when it crosses the threshold; another alert
/// can be emitted only after its rolling window drops below the threshold.
pub fn detect_ssh_failure_bursts(
    events: &[SecurityEvent],
    threshold: usize,
    window_micros: u64,
) -> Result<Vec<Alert>> {
    if threshold < 2 {
        bail!("SSH failure threshold must be at least 2");
    }
    if window_micros == 0 {
        bail!("SSH failure window must be greater than zero");
    }

    let mut ordered: Vec<&SecurityEvent> = events
        .iter()
        .filter(|event| event.kind == AuthEventKind::SshLoginFailed)
        .filter(|event| event.timestamp_micros.is_some())
        .filter(|event| event.remote_address.is_some())
        .collect();
    ordered.sort_by_key(|event| event.timestamp_micros);

    let mut windows: BTreeMap<String, VecDeque<&SecurityEvent>> = BTreeMap::new();
    let mut alerted: BTreeMap<String, bool> = BTreeMap::new();
    let mut alerts = Vec::new();

    for event in ordered {
        let (Some(timestamp), Some(address)) =
            (event.timestamp_micros, event.remote_address.as_ref())
        else {
            continue;
        };
        let address = address.clone();
        let window = windows.entry(address.clone()).or_default();

        while window.front().is_some_and(|oldest| {
            oldest.timestamp_micros.is_some_and(|old_timestamp| {
                timestamp.saturating_sub(old_timestamp) > window_micros
            })
        }) {
            window.pop_front();
        }

        let is_alerted = alerted.entry(address.clone()).or_default();
        if window.len() < threshold {
            *is_alerted = false;
        }

        window.push_back(event);

        if window.len() >= threshold && !*is_alerted {
            let mut usernames: Vec<String> = window
                .iter()
                .filter_map(|item| item.username.clone())
                .collect();
            usernames.sort();
            usernames.dedup();

            alerts.push(Alert {
                schema_version: 1,
                rule_id: SSH_FAILURE_BURST_RULE_ID.to_owned(),
                rule_version: 1,
                severity: Severity::Medium,
                source_address: address,
                observed_failures: window.len(),
                threshold,
                window_start_micros: window
                    .front()
                    .and_then(|item| item.timestamp_micros)
                    .unwrap_or(timestamp),
                window_end_micros: timestamp,
                usernames,
            });
            *is_alerted = true;
        }
    }

    Ok(alerts)
}

/// Bounded incremental SSH failure-burst detector for live event streams.
#[derive(Debug, Clone)]
pub struct SshFailureBurstDetector {
    threshold: usize,
    window_micros: u64,
    max_sources: usize,
    max_seen_timestamp: Option<u64>,
    sources: BTreeMap<String, LiveSourceWindow>,
    late_dropped_events: u64,
    capacity_dropped_events: u64,
}
#[derive(Debug, Clone)]
struct FailureSample {
    timestamp_micros: u64,
    username: Option<String>,
}
#[derive(Debug, Clone, Default)]
struct LiveSourceWindow {
    failures: VecDeque<FailureSample>,
    alerted: bool,
    last_seen_micros: u64,
}
impl SshFailureBurstDetector {
    pub fn new(threshold: usize, window_micros: u64, max_sources: usize) -> Result<Self> {
        if !(2..=1_024).contains(&threshold) {
            bail!("SSH failure threshold must be between 2 and 1024");
        }
        if window_micros == 0 {
            bail!("SSH failure window must be greater than zero");
        }
        if !(1..=4_096).contains(&max_sources) {
            bail!("maximum tracked SSH sources must be between 1 and 4096");
        }
        Ok(Self {
            threshold,
            window_micros,
            max_sources,
            max_seen_timestamp: None,
            sources: BTreeMap::new(),
            late_dropped_events: 0,
            capacity_dropped_events: 0,
        })
    }

    /// Evaluate one event. Bounded out-of-order timestamps are sorted per source.
    /// Events older than the global event-time watermark are counted and ignored.
    pub fn process(&mut self, event: &SecurityEvent) -> Option<Alert> {
        if event.kind != AuthEventKind::SshLoginFailed {
            return None;
        }
        let (Some(timestamp), Some(address)) =
            (event.timestamp_micros, event.remote_address.as_ref())
        else {
            return None;
        };
        let latest = self
            .max_seen_timestamp
            .map_or(timestamp, |seen| seen.max(timestamp));
        let watermark = latest.saturating_sub(self.window_micros);
        self.max_seen_timestamp = Some(latest);

        for state in self.sources.values_mut() {
            while state
                .failures
                .front()
                .is_some_and(|sample| sample.timestamp_micros < watermark)
            {
                state.failures.pop_front();
            }
            if state.failures.len() < self.threshold {
                state.alerted = false;
            }
        }
        self.sources
            .retain(|_, state| state.last_seen_micros >= watermark);

        if timestamp < watermark {
            self.late_dropped_events = self.late_dropped_events.saturating_add(1);
            return None;
        }
        if !self.sources.contains_key(address) && self.sources.len() >= self.max_sources {
            self.capacity_dropped_events = self.capacity_dropped_events.saturating_add(1);
            return None;
        }
        let state = self.sources.entry(address.clone()).or_default();
        state.last_seen_micros = state.last_seen_micros.max(timestamp);
        let sample = FailureSample {
            timestamp_micros: timestamp,
            username: event.username.clone(),
        };
        let insert_at = state
            .failures
            .iter()
            .position(|existing| existing.timestamp_micros > timestamp)
            .unwrap_or(state.failures.len());
        state.failures.insert(insert_at, sample);
        while state.failures.len() > self.threshold {
            state.failures.pop_front();
        }
        if state.failures.len() < self.threshold || state.alerted {
            return None;
        }

        let mut usernames: Vec<String> = state
            .failures
            .iter()
            .filter_map(|sample| sample.username.clone())
            .collect();
        usernames.sort();
        usernames.dedup();
        let alert = Alert {
            schema_version: 1,
            rule_id: SSH_FAILURE_BURST_RULE_ID.to_owned(),
            rule_version: 1,
            severity: Severity::Medium,
            source_address: address.clone(),
            observed_failures: state.failures.len(),
            threshold: self.threshold,
            window_start_micros: state
                .failures
                .front()
                .map_or(timestamp, |s| s.timestamp_micros),
            window_end_micros: state
                .failures
                .back()
                .map_or(timestamp, |s| s.timestamp_micros),
            usernames,
        };
        state.alerted = true;
        Some(alert)
    }
    pub fn late_dropped_events(&self) -> u64 {
        self.late_dropped_events
    }
    pub fn capacity_dropped_events(&self) -> u64 {
        self.capacity_dropped_events
    }
    pub fn tracked_sources(&self) -> usize {
        self.sources.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(at: u64, address: &str, username: &str) -> SecurityEvent {
        SecurityEvent {
            schema_version: 1,
            kind: AuthEventKind::SshLoginFailed,
            timestamp_micros: Some(at),
            hostname: Some("sentinel-test".to_owned()),
            source_unit: Some("sshd.service".to_owned()),
            username: Some(username.to_owned()),
            remote_address: Some(address.to_owned()),
            message: format!("Failed password for {username}"),
        }
    }

    fn success(at: u64, address: &str) -> SecurityEvent {
        SecurityEvent {
            schema_version: 1,
            kind: AuthEventKind::SshLoginSucceeded,
            timestamp_micros: Some(at),
            hostname: None,
            source_unit: Some("sshd.service".to_owned()),
            username: Some("admin".to_owned()),
            remote_address: Some(address.to_owned()),
            message: "Accepted publickey".to_owned(),
        }
    }

    #[test]
    fn alerts_when_source_crosses_failure_threshold() {
        let events = vec![
            failure(1_000_000, "192.0.2.1", "alice"),
            failure(2_000_000, "192.0.2.1", "bob"),
            failure(3_000_000, "192.0.2.1", "alice"),
            failure(4_000_000, "192.0.2.1", "root"),
            failure(5_000_000, "192.0.2.1", "root"),
            failure(6_000_000, "192.0.2.1", "admin"),
        ];

        let alerts = detect_ssh_failure_bursts(&events, 5, 300_000_000).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id, SSH_FAILURE_BURST_RULE_ID);
        assert_eq!(alerts[0].observed_failures, 5);
        assert_eq!(alerts[0].severity, Severity::Medium);
        assert_eq!(
            alerts[0].usernames,
            vec!["alice".to_owned(), "bob".to_owned(), "root".to_owned()]
        );
    }

    #[test]
    fn does_not_alert_below_threshold() {
        let events = vec![
            failure(1, "192.0.2.1", "alice"),
            failure(2, "192.0.2.1", "alice"),
            failure(3, "192.0.2.1", "alice"),
            failure(4, "192.0.2.1", "alice"),
        ];
        assert!(
            detect_ssh_failure_bursts(&events, 5, 300)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn separates_sources() {
        let events = vec![
            failure(1, "192.0.2.1", "alice"),
            failure(2, "192.0.2.2", "alice"),
            failure(3, "192.0.2.1", "alice"),
            failure(4, "192.0.2.2", "alice"),
        ];
        assert!(
            detect_ssh_failure_bursts(&events, 3, 300)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn excludes_successful_logins() {
        let events = vec![
            failure(1, "192.0.2.1", "alice"),
            success(2, "192.0.2.1"),
            failure(3, "192.0.2.1", "alice"),
        ];
        assert!(
            detect_ssh_failure_bursts(&events, 3, 300)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn expires_failures_outside_the_window() {
        let events = vec![
            failure(1, "192.0.2.1", "alice"),
            failure(20, "192.0.2.1", "alice"),
            failure(40, "192.0.2.1", "alice"),
            failure(60, "192.0.2.1", "alice"),
        ];
        assert!(
            detect_ssh_failure_bursts(&events, 3, 10)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn reorders_events_by_event_time() {
        let events = vec![
            failure(3, "192.0.2.1", "alice"),
            failure(1, "192.0.2.1", "alice"),
            failure(2, "192.0.2.1", "alice"),
        ];
        let alerts = detect_ssh_failure_bursts(&events, 3, 10).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].window_start_micros, 1);
        assert_eq!(alerts[0].window_end_micros, 3);
    }

    #[test]
    fn live_detector_rejects_unbounded_configuration() {
        assert!(SshFailureBurstDetector::new(1, 10, 1).is_err());
        assert!(SshFailureBurstDetector::new(1_025, 10, 1).is_err());
        assert!(SshFailureBurstDetector::new(2, 0, 1).is_err());
        assert!(SshFailureBurstDetector::new(2, 10, 0).is_err());
        assert!(SshFailureBurstDetector::new(2, 10, 4_097).is_err());
    }

    #[test]
    fn live_detector_alerts_at_threshold_and_only_once() {
        let mut d = SshFailureBurstDetector::new(3, 10, 8).unwrap();
        assert!(d.process(&failure(1, "192.0.2.1", "alice")).is_none());
        assert!(d.process(&failure(2, "192.0.2.1", "bob")).is_none());
        let alert = d.process(&failure(3, "192.0.2.1", "root")).unwrap();
        assert_eq!(alert.observed_failures, 3);
        assert_eq!((alert.window_start_micros, alert.window_end_micros), (1, 3));
        assert_eq!(alert.usernames, vec!["alice", "bob", "root"]);
        assert!(d.process(&failure(4, "192.0.2.1", "admin")).is_none());
    }
    #[test]
    fn live_detector_rearms_after_window_expires_below_threshold() {
        let mut d = SshFailureBurstDetector::new(2, 10, 8).unwrap();
        assert!(d.process(&failure(1, "192.0.2.1", "a")).is_none());
        assert!(d.process(&failure(2, "192.0.2.1", "a")).is_some());
        assert!(d.process(&failure(20, "192.0.2.1", "a")).is_none());
        assert!(d.process(&failure(21, "192.0.2.1", "a")).is_some());
    }
    #[test]
    fn live_detector_keeps_source_windows_separate() {
        let mut d = SshFailureBurstDetector::new(2, 10, 8).unwrap();
        assert!(d.process(&failure(1, "192.0.2.1", "a")).is_none());
        assert!(d.process(&failure(2, "192.0.2.2", "b")).is_none());
        assert!(d.process(&failure(3, "192.0.2.1", "a")).is_some());
        assert!(d.process(&failure(4, "192.0.2.2", "b")).is_some());
    }

    #[test]
    fn live_detector_ignores_non_failure_events() {
        let mut d = SshFailureBurstDetector::new(2, 10, 8).unwrap();
        assert!(d.process(&success(1, "192.0.2.1")).is_none());
        assert_eq!(d.tracked_sources(), 0);
    }

    #[test]
    fn live_detector_sorts_bounded_out_of_order_events() {
        let mut d = SshFailureBurstDetector::new(3, 10, 8).unwrap();
        assert!(d.process(&failure(3, "192.0.2.1", "c")).is_none());
        assert!(d.process(&failure(1, "192.0.2.1", "a")).is_none());
        let alert = d.process(&failure(2, "192.0.2.1", "b")).unwrap();
        assert_eq!((alert.window_start_micros, alert.window_end_micros), (1, 3));
    }
    #[test]
    fn live_detector_counts_events_older_than_watermark() {
        let mut d = SshFailureBurstDetector::new(2, 10, 8).unwrap();
        assert!(d.process(&failure(100, "192.0.2.1", "a")).is_none());
        assert!(d.process(&failure(111, "192.0.2.2", "b")).is_none());
        assert!(d.process(&failure(100, "192.0.2.1", "late")).is_none());
        assert_eq!(d.late_dropped_events(), 1);
    }
    #[test]
    fn live_detector_bounds_source_count_and_expires_idle_state() {
        let mut d = SshFailureBurstDetector::new(2, 10, 1).unwrap();
        assert!(d.process(&failure(1, "192.0.2.1", "a")).is_none());
        assert!(d.process(&failure(2, "192.0.2.2", "b")).is_none());
        assert_eq!(d.capacity_dropped_events(), 1);
        assert!(d.process(&failure(20, "192.0.2.3", "c")).is_none());
        assert_eq!(d.tracked_sources(), 1);
        assert_eq!(d.capacity_dropped_events(), 1);
    }

    #[test]
    fn validates_rule_parameters() {
        assert!(detect_ssh_failure_bursts(&[], 1, 10).is_err());
        assert!(detect_ssh_failure_bursts(&[], 2, 0).is_err());
    }
}
