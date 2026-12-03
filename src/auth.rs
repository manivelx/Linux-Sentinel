//! Offline parser for newline-delimited `journalctl -o json` records.
//!
//! This module performs no privileged access and does not invoke journalctl.
//! Live collection is a separate, explicitly gated implementation step.

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::event::{AuthEventKind, SecurityEvent};

pub fn parse_journal_record(line: &str, max_bytes: usize) -> Result<Option<SecurityEvent>> {
    if line.len() > max_bytes {
        bail!("journal record exceeds configured limit ({max_bytes} bytes)");
    }

    let record: Value = serde_json::from_str(line).context("invalid journald JSON record")?;
    let message = match record.get("MESSAGE").and_then(Value::as_str) {
        Some(value) if !value.is_empty() => value.to_owned(),
        _ => return Ok(None),
    };

    let identifier = string_field(&record, "SYSLOG_IDENTIFIER");
    let unit = string_field(&record, "_SYSTEMD_UNIT");
    let is_sshd = identifier.as_deref() == Some("sshd")
        || unit
            .as_deref()
            .is_some_and(|value| value.starts_with("sshd"));
    let is_sudo = identifier.as_deref() == Some("sudo")
        || unit
            .as_deref()
            .is_some_and(|value| value.starts_with("sudo"));

    let (kind, username, remote_address) = if is_sshd {
        parse_sshd_message(&message)
    } else if is_sudo {
        parse_sudo_message(&message)
    } else {
        return Ok(None);
    };

    let Some(kind) = kind else {
        return Ok(None);
    };

    let timestamp_micros =
        string_field(&record, "__REALTIME_TIMESTAMP").and_then(|value| value.parse::<u64>().ok());

    Ok(Some(SecurityEvent {
        schema_version: 1,
        kind,
        timestamp_micros,
        hostname: string_field(&record, "_HOSTNAME"),
        source_unit: unit,
        username,
        remote_address,
        message,
    }))
}

fn string_field(record: &Value, key: &str) -> Option<String> {
    record.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn parse_sshd_message(message: &str) -> (Option<AuthEventKind>, Option<String>, Option<String>) {
    if let Some(rest) = message.strip_prefix("Failed password for ") {
        let (identity, remote) = split_remote(rest);
        let username = identity.strip_prefix("invalid user ").unwrap_or(identity);
        return (
            Some(AuthEventKind::SshLoginFailed),
            nonempty(username),
            remote,
        );
    }

    if let Some(rest) = message
        .strip_prefix("Accepted password for ")
        .or_else(|| message.strip_prefix("Accepted publickey for "))
        .or_else(|| message.strip_prefix("Accepted keyboard-interactive/pam for "))
    {
        let (identity, remote) = split_remote(rest);
        return (
            Some(AuthEventKind::SshLoginSucceeded),
            nonempty(identity),
            remote,
        );
    }

    if let Some(rest) = message.strip_prefix("Invalid user ") {
        let (identity, remote) = split_remote(rest);
        return (
            Some(AuthEventKind::SshInvalidUser),
            nonempty(identity),
            remote,
        );
    }

    (None, None, None)
}

fn parse_sudo_message(message: &str) -> (Option<AuthEventKind>, Option<String>, Option<String>) {
    let kind = if message.contains(": session opened for user ") {
        Some(AuthEventKind::SudoSessionOpened)
    } else if message.contains(": session closed for user ") {
        Some(AuthEventKind::SudoSessionClosed)
    } else {
        None
    };

    let username = kind.as_ref().and_then(|_| {
        let marker = "for user ";
        let tail = message.split_once(marker)?.1;
        let value = tail.split([' ', '(']).next()?;
        nonempty(value)
    });

    (kind, username, None)
}

fn split_remote(value: &str) -> (&str, Option<String>) {
    if let Some((identity, tail)) = value.split_once(" from ") {
        let address = tail.split_whitespace().next().map(str::to_owned);
        (identity.trim(), address)
    } else {
        (value.trim(), None)
    }
}

fn nonempty(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(identifier: &str, message: &str) -> String {
        serde_json::json!({
            "MESSAGE": message,
            "SYSLOG_IDENTIFIER": identifier,
            "_SYSTEMD_UNIT": if identifier == "sshd" { "sshd.service" } else { "sudo.service" },
            "_HOSTNAME": "sentinel-lab",
            "__REALTIME_TIMESTAMP": "1796234400123456"
        })
        .to_string()
    }

    #[test]
    fn parses_failed_ssh_login() {
        let event = parse_journal_record(
            &record(
                "sshd",
                "Failed password for alice from 192.0.2.10 port 51234 ssh2",
            ),
            4096,
        )
        .unwrap()
        .unwrap();
        assert_eq!(event.kind, AuthEventKind::SshLoginFailed);
        assert_eq!(event.username.as_deref(), Some("alice"));
        assert_eq!(event.remote_address.as_deref(), Some("192.0.2.10"));
        assert_eq!(event.timestamp_micros, Some(1_796_234_400_123_456));
    }

    #[test]
    fn parses_failed_login_for_invalid_user() {
        let event = parse_journal_record(
            &record(
                "sshd",
                "Failed password for invalid user mallory from 198.51.100.8 port 22 ssh2",
            ),
            4096,
        )
        .unwrap()
        .unwrap();
        assert_eq!(event.kind, AuthEventKind::SshLoginFailed);
        assert_eq!(event.username.as_deref(), Some("mallory"));
    }

    #[test]
    fn parses_accepted_public_key_login() {
        let event = parse_journal_record(
            &record(
                "sshd",
                "Accepted publickey for deploy from 203.0.113.7 port 22 ssh2",
            ),
            4096,
        )
        .unwrap()
        .unwrap();
        assert_eq!(event.kind, AuthEventKind::SshLoginSucceeded);
        assert_eq!(event.username.as_deref(), Some("deploy"));
    }

    #[test]
    fn parses_invalid_user_notice() {
        let event = parse_journal_record(
            &record("sshd", "Invalid user guest from 192.0.2.44 port 22"),
            4096,
        )
        .unwrap()
        .unwrap();
        assert_eq!(event.kind, AuthEventKind::SshInvalidUser);
        assert_eq!(event.remote_address.as_deref(), Some("192.0.2.44"));
    }

    #[test]
    fn parses_sudo_session_open_and_close() {
        let opened = parse_journal_record(
            &record(
                "sudo",
                "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)",
            ),
            4096,
        )
        .unwrap()
        .unwrap();
        assert_eq!(opened.kind, AuthEventKind::SudoSessionOpened);
        assert_eq!(opened.username.as_deref(), Some("root"));

        let closed = parse_journal_record(
            &record(
                "sudo",
                "pam_unix(sudo:session): session closed for user root",
            ),
            4096,
        )
        .unwrap()
        .unwrap();
        assert_eq!(closed.kind, AuthEventKind::SudoSessionClosed);
    }

    #[test]
    fn ignores_unrelated_journal_records() {
        assert!(
            parse_journal_record(&record("kernel", "usb device connected"), 4096,)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn rejects_oversized_records() {
        let line = record("sshd", "Failed password for alice from 192.0.2.1").to_owned();
        assert!(parse_journal_record(&line, 8).is_err());
    }

    #[test]
    fn rejects_malformed_json() {
        assert!(parse_journal_record("{not-json", 4096).is_err());
    }
}
