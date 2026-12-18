use crate::model::Engagement;
use crate::parser::sanitize_label;
use crate::store::write_private;
use anyhow::Result;
use chrono::Utc;
use std::path::PathBuf;

pub(crate) const NOT_RECORDED: &str = "Not recorded";

/// Text that did not originate in this program (a network name, a tool
/// banner, a file name), reduced to one clean line.
pub(crate) fn one_line(value: &str) -> String {
    let spaced: String = value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    sanitize_label(&spaced)
}

/// The outcome of the dictionary audit as one sentence.
pub(crate) fn audit_summary(engagement: &Engagement) -> String {
    match (
        engagement.audit_recovered,
        engagement.audit_outcome.as_deref(),
    ) {
        (Some(true), Some(message)) => format!("Passphrase recovered. {message}"),
        (Some(true), None) => "Passphrase recovered.".to_owned(),
        (Some(false), Some(message)) => message.to_owned(),
        (Some(false), None) => "Passphrase not recovered with the supplied dictionary.".to_owned(),
        // An audit that was stopped, or could not run, says so itself.
        (None, Some(message)) => message.to_owned(),
        (None, None) => "Not run".to_owned(),
    }
}

/// Whether an audit attempt, complete or not, is on record.
pub(crate) fn has_audit_record(engagement: &Engagement) -> bool {
    engagement.audit_recovered.is_some() || engagement.audit_outcome.is_some()
}

pub(crate) fn validation_summary(engagement: &Engagement) -> &'static str {
    match engagement.capture_handshake_validated {
        Some(true) => "Handshake material for the target is present",
        Some(false) => "No handshake material for the target",
        None => "Not confirmed",
    }
}

/// The recovered passphrase, exactly as recovered.
pub(crate) fn recovered_passphrase(engagement: &Engagement) -> Option<&str> {
    if engagement.audit_recovered != Some(true) {
        return None;
    }
    engagement
        .audit_recovered_secret
        .as_ref()
        .map(|secret| secret.0.as_str())
        .filter(|secret| !secret.is_empty())
}

/// Running text. Characters that Markdown gives a meaning to are escaped, so
/// a value can never start a link, a table cell or formatting of its own.
fn md_text(value: &str) -> String {
    let flat = one_line(value);
    if flat.is_empty() {
        return NOT_RECORDED.to_owned();
    }
    let mut escaped = String::with_capacity(flat.len() + 8);
    for character in flat.chars() {
        if matches!(
            character,
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|' | '~' | '&'
        ) {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

/// A code span that shows `value` character for character, whatever it
/// contains. Nothing inside a code span is interpreted as Markdown.
fn md_code(value: &str) -> String {
    let content: String = value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    if content.is_empty() {
        return NOT_RECORDED.to_owned();
    }
    let mut longest_run = 0;
    let mut run = 0;
    for character in content.chars() {
        run = if character == '`' { run + 1 } else { 0 };
        longest_run = longest_run.max(run);
    }
    let fence = "`".repeat(longest_run + 1);
    // One space of padding is removed again by the reader, and keeps a
    // leading or trailing backtick or space from being lost.
    let needs_padding = content.chars().any(|character| character != ' ')
        && (content.starts_with(['`', ' ']) || content.ends_with(['`', ' ']));
    if needs_padding {
        format!("{fence} {content} {fence}")
    } else {
        format!("{fence}{content}{fence}")
    }
}

/// A code span for a value that carries no significant outer whitespace.
fn md_label(value: Option<&str>) -> String {
    md_code(&value.map(one_line).unwrap_or_default())
}

fn number<T: ToString>(value: Option<T>) -> String {
    value
        .map(|number| number.to_string())
        .unwrap_or_else(|| NOT_RECORDED.to_owned())
}

pub fn build_markdown(engagement: &Engagement) -> String {
    let passphrase = recovered_passphrase(engagement);
    let events = engagement
        .events
        .iter()
        .map(|event| {
            format!(
                "| {} | {} | {} |",
                event.at.to_rfc3339(),
                md_text(&event.event),
                md_text(&event.detail)
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let path = |value: &Option<PathBuf>| {
        md_code(
            &value
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_default(),
        )
    };
    let handling = if passphrase.is_some() {
        "The recovered passphrase is included for the authorized operator's remediation use. Handle this report as sensitive evidence and store/share it only under the engagement agreement."
    } else {
        "No passphrase is recorded in this report. Handle it as engagement evidence and store/share it only under the engagement agreement."
    };
    format!(
        "# WiFiStriker assessment report\n\n\
Generated: {}  \n\
Engagement ID: {}\n\n\
## Authorization and scope\n\n\
- Operator: {}\n\
- Authorization reference: {}\n\
- Authorized scope: {}\n\
- Selected Wi-Fi name (SSID): {}\n\
- Rules of engagement: {}\n\
- Operator acknowledgment: written authorization confirmed; sole legal responsibility accepted\n\n\
## Target and evidence\n\n\
- Interface: {}\n\
- SSID: {}\n\
- BSSID: {}\n\
- Channel: {}\n\
- Capture prefix: {}\n\
- Audit capture file: {}\n\
- Capture bytes: {}\n\
- Capture SHA-256: {}\n\
- Handshake validation: {}\n\
- Validation note: {}\n\n\
## Offline dictionary audit\n\n\
- Tool: {}\n\
- Wordlist: {}\n\
- Wordlist SHA-256: {}\n\
- Result: **{}**\n\
- Recovered passphrase: {}\n\
- Guesses tested: {}\n\
- Elapsed seconds: {}\n\
- Key rate: {}\n\n\
{}\n\n\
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
        md_label(Some(&engagement.engagement_id)),
        md_text(&engagement.operator),
        md_text(&engagement.authorization_reference),
        md_text(&engagement.scope_note),
        md_label(Some(&engagement.in_scope_targets)),
        md_text(&engagement.rules_of_engagement),
        md_label(engagement.interface.as_deref()),
        md_label(engagement.target_essid.as_deref()),
        md_label(engagement.target_bssid.as_deref()),
        number(engagement.target_channel),
        path(&engagement.capture_prefix),
        path(&engagement.audit_capture_path),
        number(engagement.capture_bytes),
        md_label(engagement.capture_sha256.as_deref()),
        validation_summary(engagement),
        md_text(
            engagement
                .capture_validation_message
                .as_deref()
                .unwrap_or_default()
        ),
        md_text(engagement.audit_tool_version.as_deref().unwrap_or_default()),
        md_label(engagement.audit_wordlist.as_deref()),
        md_label(engagement.audit_wordlist_sha256.as_deref()),
        md_text(&audit_summary(engagement)),
        passphrase.map_or_else(|| "N/A".to_owned(), md_code),
        number(engagement.audit_guesses),
        number(engagement.audit_elapsed_seconds),
        engagement
            .audit_keys_per_second
            .map(|rate| format!("{rate:.2} keys/s"))
            .unwrap_or_else(|| NOT_RECORDED.to_owned()),
        handling,
        events,
    )
}

pub fn write_report(engagement: &mut Engagement) -> Result<PathBuf> {
    engagement.add_event("report_generated", "Markdown assessment report generated");
    let destination = engagement.workspace.join("assessment-report.md");
    let mut markdown = build_markdown(engagement).into_bytes();
    let result = write_private(&destination, &markdown);
    // The report can hold a recovered passphrase.
    zeroize::Zeroize::zeroize(&mut markdown);
    result?;
    Ok(destination)
}

#[cfg(test)]
pub(crate) fn sample_engagement() -> Engagement {
    use crate::model::RecoveredSecret;
    Engagement {
        engagement_id: "20261218T100000Z-abcd1234".into(),
        created_at: Utc::now(),
        operator: "operator".into(),
        authorization_reference: "SOW-1".into(),
        scope_note: "authorized scope".into(),
        in_scope_targets: "OfficeWiFi".into(),
        rules_of_engagement: "passive only".into(),
        workspace: PathBuf::from("/tmp/test"),
        interface: Some("wlan0".into()),
        target_bssid: Some("02:00:00:00:00:01".into()),
        target_essid: Some("OfficeWiFi".into()),
        target_channel: Some(6),
        scan_prefix: None,
        capture_prefix: None,
        capture_sha256: None,
        capture_bytes: Some(1024),
        capture_handshake_validated: Some(true),
        capture_validation_message: Some("WPA handshake found in the capture.".into()),
        audit_capture_path: None,
        audit_wordlist: Some("fixture.txt".into()),
        audit_wordlist_sha256: None,
        audit_tool_version: Some("Aircrack-ng 1.7".into()),
        audit_recovered: Some(true),
        audit_recovered_secret: Some(RecoveredSecret("synthetic-fixture".into())),
        audit_guesses: Some(42),
        audit_elapsed_seconds: Some(1),
        audit_keys_per_second: Some(1.0),
        audit_outcome: Some("The supplied dictionary contained the passphrase.".into()),
        events: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RecoveredSecret;

    #[test]
    fn report_includes_recovered_value_for_authorized_operator() {
        let mut engagement = sample_engagement();
        let report = build_markdown(&engagement);
        assert!(report.contains("- Recovered passphrase: `synthetic-fixture`"));
        assert!(report.contains("passive only"));
        assert!(report.contains("**Passphrase recovered. The supplied dictionary"));
        assert!(!report.contains("Operator contact"));
        assert!(!report.contains("Authorized test window"));
        engagement.audit_recovered_secret = None;
        engagement.audit_recovered = Some(false);
        engagement.audit_outcome = None;
        let report = build_markdown(&engagement);
        assert!(!report.contains("synthetic-fixture"));
        assert!(report.contains("- Recovered passphrase: N/A"));
        assert!(report.contains("No passphrase is recorded in this report."));
    }

    #[test]
    fn an_audit_that_did_not_finish_is_reported_as_such() {
        let mut engagement = sample_engagement();
        engagement.audit_recovered = None;
        engagement.audit_recovered_secret = None;
        engagement.capture_handshake_validated = None;
        engagement.audit_outcome = Some(
            "Audit stopped by the operator after 10 candidates; the dictionary was not exhausted."
                .into(),
        );
        let report = build_markdown(&engagement);
        assert!(report.contains("- Result: **Audit stopped by the operator after 10 candidates"));
        assert!(report.contains("- Handshake validation: Not confirmed"));
        assert!(has_audit_record(&engagement));

        engagement.audit_outcome = None;
        assert!(build_markdown(&engagement).contains("- Result: **Not run**"));
        assert!(!has_audit_record(&engagement));
    }

    #[test]
    fn network_names_cannot_inject_markdown() {
        let mut engagement = sample_engagement();
        let hostile = "x`](http://evil.example) **b** | <img src=x>";
        engagement.target_essid = Some(hostile.into());
        engagement.in_scope_targets = hostile.into();
        engagement.add_event("target_selected", format!("{hostile} (02:00:00:00:00:01)"));
        let report = build_markdown(&engagement);
        // In the lists the name sits in a code span fenced with more
        // backticks than it contains.
        assert!(report.contains(&format!("- SSID: ``{hostile}``\n")));
        // In the table every character with a Markdown meaning is escaped.
        assert!(report.contains(
            "| target\\_selected | x\\`\\](http://evil.example) \\*\\*b\\*\\* \\| \\<img src=x\\> (02:00:00:00:00:01) |"
        ));
        let table_row = report
            .lines()
            .find(|line| line.contains("target\\_selected"))
            .unwrap();
        assert_eq!(table_row.matches(" | ").count(), 2, "{table_row}");
    }

    #[test]
    fn code_spans_survive_backticks_and_outer_spaces() {
        assert_eq!(md_code("plain"), "`plain`");
        assert_eq!(md_code("a`b"), "``a`b``");
        assert_eq!(md_code("`edge`"), "`` `edge` ``");
        assert_eq!(md_code("a``b`"), "``` a``b` ```");
        assert_eq!(md_code(" padded "), "`  padded  `");
        assert_eq!(md_code("   "), "`   `");
        assert_eq!(md_code("line\nbreak"), "`line break`");
        assert_eq!(md_code(""), NOT_RECORDED);
    }

    #[test]
    fn a_passphrase_is_reported_exactly() {
        let mut engagement = sample_engagement();
        engagement.audit_recovered_secret = Some(RecoveredSecret("pa`ss word ".into()));
        let report = build_markdown(&engagement);
        assert!(report.contains("- Recovered passphrase: `` pa`ss word  ``\n"));
    }

    #[test]
    fn running_text_is_flattened_and_escaped() {
        assert_eq!(md_text("a_b*c"), "a\\_b\\*c");
        assert_eq!(md_text("two\nlines\u{202E}"), "two lines");
        assert_eq!(md_text("  "), NOT_RECORDED);
    }
}
