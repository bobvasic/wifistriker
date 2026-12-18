use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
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

/// A recovered passphrase. Each copy is wiped when it is dropped and `Debug`
/// never prints the value. The engagement record and the reports keep the
/// passphrase by design, so this limits stray copies; it does not make the
/// value disappear from the machine.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct RecoveredSecret(pub String);

impl fmt::Debug for RecoveredSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveredSecret(<redacted>)")
    }
}

/// What a capture file holds for the selected target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeEvidence {
    /// A complete WPA handshake.
    Handshake,
    /// A PMKID without a complete handshake; enough for an offline audit.
    Pmkid,
    /// The target is in the capture, without handshake material.
    NoHandshake,
    /// The capture holds nothing from the target.
    TargetAbsent,
    /// aircrack-ng gave no usable answer.
    Inconclusive,
}

impl HandshakeEvidence {
    /// `Some(true)` when the capture can be audited, `Some(false)` when it
    /// cannot, `None` when that is not known.
    pub fn verdict(self) -> Option<bool> {
        match self {
            Self::Handshake | Self::Pmkid => Some(true),
            Self::NoHandshake | Self::TargetAbsent => Some(false),
            Self::Inconclusive => None,
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Handshake => "WPA handshake found in the capture.",
            Self::Pmkid => {
                "PMKID found in the capture (no complete handshake); it can be audited offline."
            }
            Self::NoHandshake => "The capture holds the target but no WPA handshake or PMKID yet.",
            Self::TargetAbsent => "The capture holds no frames from the selected target.",
            Self::Inconclusive => {
                "Handshake validation was inconclusive; review the capture before auditing."
            }
        }
    }

    pub fn event_label(self) -> &'static str {
        match self {
            Self::Handshake => "handshake found",
            Self::Pmkid => "PMKID found",
            Self::NoHandshake => "no handshake",
            Self::TargetAbsent => "target not in capture",
            Self::Inconclusive => "inconclusive",
        }
    }
}

#[derive(Clone, Debug)]
pub struct CaptureValidation {
    pub evidence: HandshakeEvidence,
    pub message: String,
}

/// How an offline dictionary audit ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditOutcome {
    /// The dictionary contained the passphrase.
    Recovered,
    /// Every candidate was tested and none matched.
    Exhausted,
    /// The capture has no handshake material for the target.
    NoHandshake,
    /// The capture holds nothing from the target.
    TargetMissing,
    /// The operator stopped the audit before it finished.
    Stopped,
}

#[derive(Debug)]
pub struct AuditResult {
    pub outcome: AuditOutcome,
    pub secret: Option<RecoveredSecret>,
    pub guesses: Option<u64>,
    pub elapsed_seconds: u64,
    pub keys_per_second: Option<f64>,
    pub message: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EngagementEvent {
    pub at: DateTime<Utc>,
    pub event: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Engagement {
    pub engagement_id: String,
    pub created_at: DateTime<Utc>,
    pub operator: String,
    pub authorization_reference: String,
    pub scope_note: String,
    #[serde(default)]
    pub in_scope_targets: String,
    #[serde(default)]
    pub rules_of_engagement: String,
    pub workspace: PathBuf,
    pub interface: Option<String>,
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
    pub audit_recovered_secret: Option<RecoveredSecret>,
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

    /// Whether a capture or an audit is recorded for the current target.
    pub fn has_target_results(&self) -> bool {
        self.capture_prefix.is_some()
            || self.capture_sha256.is_some()
            || self.capture_handshake_validated.is_some()
            || self.audit_capture_path.is_some()
            || self.audit_recovered.is_some()
            || self.audit_recovered_secret.is_some()
            || self.audit_outcome.is_some()
    }

    /// Takes out of the record what was established about the current
    /// target: the capture, its verdict and the audit, with a recovered
    /// passphrase. For the moment another target is selected, so that one
    /// network's results are never reported under another's name. The
    /// recorded files and the event history are left alone.
    pub fn clear_target_results(&mut self) {
        self.capture_prefix = None;
        self.capture_sha256 = None;
        self.capture_bytes = None;
        self.capture_handshake_validated = None;
        self.capture_validation_message = None;
        self.audit_capture_path = None;
        self.audit_wordlist = None;
        self.audit_wordlist_sha256 = None;
        self.audit_tool_version = None;
        self.audit_recovered = None;
        self.audit_recovered_secret = None;
        self.audit_guesses = None;
        self.audit_elapsed_seconds = None;
        self.audit_keys_per_second = None;
        self.audit_outcome = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovered_secret_is_redacted_in_debug_and_plain_in_json() {
        let secret = RecoveredSecret("synthetic-fixture".to_owned());
        assert!(!format!("{secret:?}").contains("synthetic-fixture"));
        assert_eq!(
            serde_json::to_string(&secret).unwrap(),
            "\"synthetic-fixture\""
        );
        let parsed: RecoveredSecret = serde_json::from_str("\"synthetic-fixture\"").unwrap();
        assert_eq!(parsed, secret);
    }

    #[test]
    fn handshake_verdicts_distinguish_unknown_from_absent() {
        assert_eq!(HandshakeEvidence::Handshake.verdict(), Some(true));
        assert_eq!(HandshakeEvidence::Pmkid.verdict(), Some(true));
        assert_eq!(HandshakeEvidence::NoHandshake.verdict(), Some(false));
        assert_eq!(HandshakeEvidence::TargetAbsent.verdict(), Some(false));
        assert_eq!(HandshakeEvidence::Inconclusive.verdict(), None);
    }
}
