//! Typed, serialisable security events shared by collectors and detection rules.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthEventKind {
    SshLoginFailed,
    SshLoginSucceeded,
    SshInvalidUser,
    SudoSessionOpened,
    SudoSessionClosed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub schema_version: u16,
    pub kind: AuthEventKind,
    /// journald's __REALTIME_TIMESTAMP, in microseconds since Unix epoch.
    pub timestamp_micros: Option<u64>,
    pub hostname: Option<String>,
    pub source_unit: Option<String>,
    pub username: Option<String>,
    pub remote_address: Option<String>,
    pub message: String,
}
