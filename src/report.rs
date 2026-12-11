use crate::model::Engagement;
use crate::store::write_private;
use anyhow::Result;
use chrono::Utc;
use std::path::PathBuf;

fn value(value: Option<&str>) -> &str {
    value
        .filter(|item| !item.is_empty())
        .unwrap_or("Not recorded")
}

fn value_owned(value: &str) -> &str {
    if value.trim().is_empty() {
        "Not recorded"
    } else {
        value.trim()
    }
}

pub fn build_markdown(engagement: &Engagement) -> String {
    let audit_result = match (
        engagement.audit_recovered,
        engagement.audit_outcome.as_deref(),
    ) {
        (Some(true), Some(msg)) => format!("Passphrase recovered. {msg}"),
        (Some(true), None) => "Passphrase recovered.".to_owned(),
        (Some(false), Some(msg)) => msg.to_owned(),
        (Some(false), None) => "Passphrase not recovered with the supplied dictionary.".to_owned(),
        (None, _) => "Not run".to_owned(),
    };
    let recovered_secret = if engagement.audit_recovered == Some(true) {
        value(engagement.audit_recovered_secret.as_deref())
    } else {
        "N/A"
    };
    let events = engagement
        .events
        .iter()
        .map(|event| {
            format!(
                "| {} | {} | {} |",
                event.at.to_rfc3339(),
                event.event.replace('|', "\\|"),
                event.detail.replace('|', "\\|")
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let channel = engagement
        .target_channel
        .map(|number| number.to_string())
        .unwrap_or_else(|| "Not recorded".to_owned());
    let capture_prefix = engagement
        .capture_prefix
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "Not recorded".to_owned());
    let capture_path = engagement
        .audit_capture_path
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "Not recorded".to_owned());
    let capture_hash = value(engagement.capture_sha256.as_deref());
    let capture_bytes = engagement
        .capture_bytes
        .map(|n| n.to_string())
        .unwrap_or_else(|| "Not recorded".to_owned());
    let capture_validation = match engagement.capture_handshake_validated {
        Some(true) => "Valid WPA handshake/EAPOL evidence detected",
        Some(false) => "No valid WPA handshake detected",
        None => "Not validated",
    };
    let capture_validation_message = value(engagement.capture_validation_message.as_deref());
    let guesses = engagement
        .audit_guesses
        .map(|number| number.to_string())
        .unwrap_or_else(|| "Not recorded".to_owned());
    let elapsed = engagement
        .audit_elapsed_seconds
        .map(|number| number.to_string())
        .unwrap_or_else(|| "Not recorded".to_owned());
    let kps = engagement
        .audit_keys_per_second
        .map(|number| format!("{number:.2} k/s"))
        .unwrap_or_else(|| "Not recorded".to_owned());
    let wordlist = value(engagement.audit_wordlist.as_deref());
    let wordlist_sha256 = value(engagement.audit_wordlist_sha256.as_deref());
    let tool_version = value(engagement.audit_tool_version.as_deref());
    format!(
        "# WiFiStriker assessment report\n\n\
Generated: {}  \n\
Engagement ID: `{}`\n\n\
## Authorization and scope\n\n\
- Operator: {}\n\
- Operator contact: {}\n\
- Authorization reference: {}\n\
- Authorized scope: {}\n\
- Authorized test window: {}\n\
- In-scope targets (SSID/BSSID/identifiers): {}\n\
- Rules of engagement: {}\n\
- Operator acknowledgment: written authorization confirmed; sole legal responsibility accepted\n\n\
## Target and evidence\n\n\
- Interface: `{}`\n\
- SSID: {}\n\
- BSSID: `{}`\n\
- Channel: {}\n\
- Capture prefix: `{}`\n\
- Audit capture file: `{}`\n\
- Capture bytes: {}\n\
- Capture SHA-256: `{}`\n\
- Handshake validation: {}\n\
- Validation note: {}\n\n\
## Offline dictionary audit\n\n\
- Tool: {}\n\
- Wordlist: {}\n\
- Verified SHA-256: `{}`\n\
- Result: **{}**\n\
- Recovered passphrase: `{}`\n\
- Guesses tested: {}\n\
- Elapsed seconds: {}\n\
- Key rate: {}\n\n\
The recovered passphrase is included for the authorized operator's remediation use. Handle this report as sensitive evidence and store/share it only under the engagement agreement.\n\n\
## Remediation guidance\n\n\
- Rotate the recovered/weak passphrase immediately and invalidate old credentials on all authorized clients.\n\
- Use a long random passphrase (or WPA3-SAE with strong credentials) appropriate to the environment.\n\
- Disable WPS where feasible and verify management interfaces are not exposed.\n\
- Prefer WPA3-Personal/Enterprise where supported; enforce Protected Management Frames (PMF) where compatible.\n\
- Review SSID naming, guest isolation, and client device posture as part of the authorized assessment follow-up.\n\n\
## Activity log\n\n\
| Timestamp (UTC) | Event | Detail |\n\
|---|---|---|\n\
{}\n\n\
## Method and limitations\n\n\
WiFiStriker performed passive discovery and capture only. It did not transmit \
deauthentication frames, inject packets, or attempt to disconnect clients. A \
dictionary result only establishes whether the supplied candidate list contained \
the passphrase; failure to recover a key does not prove that the passphrase is \
strong. Captures and reports must be retained and shared according to the \
engagement agreement.\n\n\
The operator acts independently and bears sole responsibility for authorization, \
scope, legal compliance, and all consequences of use. The author and contributors \
do not authorize misuse and disclaim liability to the maximum extent permitted by \
applicable law. See DISCLAIMER.md in the WiFiStriker repository.\n",
        Utc::now().to_rfc3339(),
        engagement.engagement_id,
        engagement.operator,
        value_owned(&engagement.operator_contact),
        engagement.authorization_reference,
        engagement.scope_note,
        value_owned(&engagement.authorized_window),
        value_owned(&engagement.in_scope_targets),
        value_owned(&engagement.rules_of_engagement),
        value(engagement.interface.as_deref()),
        value(engagement.target_essid.as_deref()),
        value(engagement.target_bssid.as_deref()),
        channel,
        capture_prefix,
        capture_path,
        capture_bytes,
        capture_hash,
        capture_validation,
        capture_validation_message,
        tool_version,
        wordlist,
        wordlist_sha256,
        audit_result,
        recovered_secret,
        guesses,
        elapsed,
        kps,
        events,
    )
}

pub fn write_report(engagement: &mut Engagement) -> Result<PathBuf> {
    engagement.add_event("report_generated", "Markdown assessment report generated");
    let destination = engagement.workspace.join("assessment-report.md");
    write_private(&destination, build_markdown(engagement).as_bytes())?;
    Ok(destination)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn report_includes_recovered_value_for_authorized_operator() {
        let mut engagement = Engagement {
            engagement_id: "test".into(),
            created_at: Utc::now(),
            operator: "operator".into(),
            operator_contact: "op@example.test".into(),
            authorization_reference: "SOW-1".into(),
            scope_note: "authorized scope".into(),
            authorized_window: "window".into(),
            in_scope_targets: "AA:BB:CC:DD:EE:FF".into(),
            rules_of_engagement: "passive only".into(),
            workspace: PathBuf::from("/tmp/test"),
            interface: None,
            original_mode: None,
            target_bssid: None,
            target_essid: None,
            target_channel: None,
            scan_prefix: None,
            capture_prefix: None,
            capture_sha256: None,
            capture_bytes: None,
            capture_handshake_validated: Some(true),
            capture_validation_message: Some("ok".into()),
            audit_capture_path: None,
            audit_wordlist: Some("fixture.txt".into()),
            audit_wordlist_sha256: None,
            audit_tool_version: Some("aircrack-ng 1.7".into()),
            audit_recovered: Some(true),
            audit_recovered_secret: Some("synthetic-fixture".into()),
            audit_guesses: Some(42),
            audit_elapsed_seconds: Some(1),
            audit_keys_per_second: Some(1.0),
            audit_outcome: Some("Recovered".into()),
            events: vec![],
        };
        let report = build_markdown(&engagement);
        assert!(report.contains("synthetic-fixture"));
        assert!(report.contains("op@example.test"));
        assert!(report.contains("passive only"));
        engagement.audit_recovered_secret = None;
        engagement.audit_recovered = Some(false);
        let report2 = build_markdown(&engagement);
        assert!(!report2.contains("synthetic-fixture"));
    }
}
