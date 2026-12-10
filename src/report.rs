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

pub fn build_markdown(engagement: &Engagement) -> String {
    let audit_result = match engagement.audit_recovered {
        Some(true) => "Passphrase recovered; value intentionally redacted",
        Some(false) => "Passphrase not recovered with the supplied dictionary",
        None => "Not run",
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
    let capture = engagement
        .capture_prefix
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "Not recorded".to_owned());
    let guesses = engagement
        .audit_guesses
        .map(|number| number.to_string())
        .unwrap_or_else(|| "Not recorded".to_owned());
    let elapsed = engagement
        .audit_elapsed_seconds
        .map(|number| number.to_string())
        .unwrap_or_else(|| "Not recorded".to_owned());
    let wordlist = value(engagement.audit_wordlist.as_deref());
    let wordlist_sha256 = value(engagement.audit_wordlist_sha256.as_deref());
    format!(
        "# WiFiStriker assessment report\n\n\
Generated: {}  \n\
Engagement ID: `{}`\n\n\
## Authorization and scope\n\n\
- Operator: {}\n\
- Authorization reference: {}\n\
- Authorized scope: {}\n\
- Operator acknowledgment: written authorization confirmed; sole legal responsibility accepted\n\n\
## Target and evidence\n\n\
- Interface: `{}`\n\
- SSID: {}\n\
- BSSID: `{}`\n\
- Channel: {}\n\
- Capture prefix: `{}`\n\n\
## Offline dictionary audit\n\n\
- Wordlist: {}\n\
- Verified SHA-256: `{}`\n\
- Result: **{}**\n\
- Guesses tested: {}\n\
- Elapsed seconds: {}\n\n\
Recovered credentials are never written to engagement metadata or this report.\n\n\
## Activity log\n\n\
| Timestamp (UTC) | Event | Detail |\n\
|---|---|---|\n\
{}\n\n\
## Method and limitations\n\n\
WiFiStriker performed passive discovery and capture only. It did not transmit \
deauthentication frames or attempt to disconnect clients. A dictionary result \
only establishes whether the supplied candidate list contained the passphrase; \
failure to recover a key does not prove that the passphrase is strong. Captures \
and reports must be retained and shared according to the engagement agreement.\n\n\
The operator acts independently and bears sole responsibility for authorization, \
scope, legal compliance, and all consequences of use. The author and contributors \
do not authorize misuse and disclaim liability to the maximum extent permitted by \
applicable law. See DISCLAIMER.md in the WiFiStriker repository.\n",
        Utc::now().to_rfc3339(),
        engagement.engagement_id,
        engagement.operator,
        engagement.authorization_reference,
        engagement.scope_note,
        value(engagement.interface.as_deref()),
        value(engagement.target_essid.as_deref()),
        value(engagement.target_bssid.as_deref()),
        channel,
        capture,
        wordlist,
        wordlist_sha256,
        audit_result,
        guesses,
        elapsed,
        events,
    )
}

pub fn write_report(engagement: &mut Engagement) -> Result<PathBuf> {
    engagement.add_event("report_generated", "Redacted Markdown report");
    let destination = engagement.workspace.join("assessment-report.md");
    write_private(&destination, build_markdown(engagement).as_bytes())?;
    Ok(destination)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn report_marks_recovered_value_as_redacted() {
        let engagement = Engagement {
            engagement_id: "test".into(),
            created_at: Utc::now(),
            operator: "operator".into(),
            authorization_reference: "SOW-1".into(),
            scope_note: "authorized scope".into(),
            workspace: PathBuf::from("/tmp/test"),
            interface: None,
            original_mode: None,
            target_bssid: None,
            target_essid: None,
            target_channel: None,
            scan_prefix: None,
            capture_prefix: None,
            audit_wordlist: Some("fixture.txt".into()),
            audit_wordlist_sha256: None,
            audit_recovered: Some(true),
            audit_guesses: Some(42),
            audit_elapsed_seconds: Some(1),
            events: vec![],
        };
        assert!(build_markdown(&engagement).contains("intentionally redacted"));
    }
}
