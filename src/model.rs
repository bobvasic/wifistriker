use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WirelessInterface {
    pub name: String,
    pub phy: String,
    pub mode: String,
    pub channel: Option<u16>,
    pub mac: String,
    pub is_default_route: bool,
    pub is_active_connection: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessPoint {
    pub bssid: String,
    pub channel: u16,
    pub privacy: String,
    pub cipher: String,
    pub authentication: String,
    pub power: i16,
    pub beacons: u64,
    pub essid: String,
}

#[derive(Debug, Default, Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveredSecret(pub String);

#[derive(Debug, Default)]
pub struct AuditResult {
    pub recovered: bool,
    pub secret: Option<RecoveredSecret>,
    pub guesses: Option<u64>,
    pub elapsed_seconds: Option<u64>,
    pub keys_per_second: Option<f64>,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EngagementEvent {
    pub at: DateTime<Utc>,
    pub event: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CaptureValidation {
    pub checked_at: Option<DateTime<Utc>>,
    pub handshake_detected: bool,
    pub message: String,
    pub capture_path: Option<PathBuf>,
    pub capture_bytes: Option<u64>,
    pub capture_sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Engagement {
    pub engagement_id: String,
    pub created_at: DateTime<Utc>,
    pub operator: String,
    #[serde(default)]
    pub operator_contact: String,
    pub authorization_reference: String,
    pub scope_note: String,
    #[serde(default)]
    pub authorized_window: String,
    #[serde(default)]
    pub in_scope_targets: String,
    #[serde(default)]
    pub rules_of_engagement: String,
    pub workspace: PathBuf,
    pub interface: Option<String>,
    pub original_mode: Option<String>,
    pub target_bssid: Option<String>,
    pub target_essid: Option<String>,
    pub target_channel: Option<u16>,
    pub scan_prefix: Option<PathBuf>,
    pub capture_prefix: Option<PathBuf>,
    #[serde(default)]
    pub capture_sha256: Option<String>,
    #[serde(default)]
    pub capture_bytes: Option<u64>,
    #[serde(default)]
    pub capture_handshake_validated: Option<bool>,
    #[serde(default)]
    pub capture_validation_message: Option<String>,
    #[serde(default)]
    pub audit_capture_path: Option<PathBuf>,
    #[serde(default)]
    pub audit_wordlist: Option<String>,
    #[serde(default)]
    pub audit_wordlist_sha256: Option<String>,
    #[serde(default)]
    pub audit_tool_version: Option<String>,
    pub audit_recovered: Option<bool>,
    #[serde(default)]
    pub audit_recovered_secret: Option<String>,
    pub audit_guesses: Option<u64>,
    pub audit_elapsed_seconds: Option<u64>,
    #[serde(default)]
    pub audit_keys_per_second: Option<f64>,
    #[serde(default)]
    pub audit_outcome: Option<String>,
    pub events: Vec<EngagementEvent>,
}

impl Engagement {
    pub fn add_event(&mut self, event: impl Into<String>, detail: impl Into<String>) {
        self.events.push(EngagementEvent {
            at: Utc::now(),
            event: event.into(),
            detail: detail.into(),
        });
    }
}
