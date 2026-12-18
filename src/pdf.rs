use crate::model::Engagement;
use crate::report::{
    NOT_RECORDED, audit_summary, has_audit_record, one_line, recovered_passphrase,
    validation_summary,
};
use crate::store::write_private;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use printpdf::{
    BuiltinFont, Color, DateTime, Mm, Op, PaintMode, ParsedFont, PdfDocument, PdfFontHandle,
    PdfPage, PdfSaveOptions, Point, Pt, Rect, Rgb, TextItem,
};
use std::path::PathBuf;
use zeroize::Zeroize;

const PAGE_WIDTH: f32 = 210.0;
const PAGE_HEIGHT: f32 = 297.0;
const LEFT_MARGIN: f32 = 16.0;
const RIGHT_MARGIN: f32 = 194.0;
/// Characters of the body font that fit between the margins.
const BODY_COLUMNS: usize = 82;

enum Line {
    Heading(String),
    Body(String),
}

fn ink(r: f32, g: f32, b: f32) -> Color {
    Color::Rgb(Rgb {
        r,
        g,
        b,
        icc_profile: None,
    })
}

fn crimson() -> Color {
    ink(0.72, 0.06, 0.18)
}

fn rectangle(ops: &mut Vec<Op>, left: f32, bottom: f32, right: f32, top: f32, color: Color) {
    ops.push(Op::SetFillColor { col: color });
    ops.push(Op::DrawRectangle {
        rectangle: Rect {
            x: Mm(left).into(),
            y: Mm(bottom).into(),
            width: Mm(right - left).into(),
            height: Mm(top - bottom).into(),
            mode: Some(PaintMode::Fill),
            winding_order: None,
        },
    });
}

fn text(
    ops: &mut Vec<Op>,
    value: &str,
    size: f32,
    x: f32,
    y: f32,
    font: &PdfFontHandle,
    color: Color,
) {
    ops.extend([
        Op::StartTextSection,
        Op::SetTextCursor {
            pos: Point::new(Mm(x), Mm(y)),
        },
        Op::SetFont {
            font: font.clone(),
            size: Pt(size),
        },
        Op::SetFillColor { col: color },
        Op::ShowText {
            items: vec![TextItem::Text(value.to_owned())],
        },
        Op::EndTextSection,
    ]);
}

fn recorded(value: Option<&str>) -> String {
    let value = value.map(one_line).unwrap_or_default();
    if value.is_empty() {
        NOT_RECORDED.to_owned()
    } else {
        value
    }
}

fn number<T: ToString>(value: Option<T>) -> String {
    value
        .map(|number| number.to_string())
        .unwrap_or_else(|| NOT_RECORDED.to_owned())
}

fn path(value: &Option<PathBuf>) -> String {
    recorded(
        value
            .as_ref()
            .map(|path| path.display().to_string())
            .as_deref(),
    )
}

fn wrapped(value: &str) -> Vec<Line> {
    textwrap::wrap(&one_line(value), BODY_COLUMNS)
        .into_iter()
        .map(|line| Line::Body(line.into_owned()))
        .collect()
}

fn section(lines: &mut Vec<Line>, heading: &str, values: Vec<String>) {
    lines.push(Line::Heading(heading.to_owned()));
    for value in values {
        lines.extend(wrapped(&value));
    }
}

/// The report as headings and lines that fit the page width.
fn layout(e: &Engagement) -> Vec<Line> {
    let passphrase = recovered_passphrase(e);
    let mut lines = Vec::new();

    section(&mut lines, "Assessment result", vec![audit_summary(e)]);
    match passphrase {
        Some(secret) => {
            lines.extend(wrapped(&format!(
                "Recovered passphrase ({} characters, shown on the next line):",
                secret.chars().count()
            )));
            // On a line of its own and never re-wrapped, so that every
            // character of it, spaces included, is where the reader expects.
            lines.push(Line::Body(
                secret
                    .chars()
                    .map(|character| {
                        if character.is_control() {
                            ' '
                        } else {
                            character
                        }
                    })
                    .collect(),
            ));
        }
        None => lines.extend(wrapped("Recovered passphrase: N/A")),
    }
    lines.extend(wrapped(
        "Handle this document as sensitive evidence. Share/retain only per the engagement agreement.",
    ));

    section(
        &mut lines,
        "Authorization and scope",
        vec![
            format!("Engagement: {}", e.engagement_id),
            format!("Started (UTC): {}", e.created_at.to_rfc3339()),
            format!("Operator: {}", recorded(Some(&e.operator))),
            format!(
                "Authorization reference: {}",
                recorded(Some(&e.authorization_reference))
            ),
            format!("Authorized scope: {}", recorded(Some(&e.scope_note))),
            format!(
                "Selected Wi-Fi name (SSID): {}",
                recorded(Some(&e.in_scope_targets))
            ),
            format!(
                "Rules of engagement: {}",
                recorded(Some(&e.rules_of_engagement))
            ),
            "Operator acknowledgment: written authorization confirmed; sole legal responsibility accepted.".to_owned(),
        ],
    );
    section(
        &mut lines,
        "Wireless target and evidence",
        vec![
            format!("SSID: {}", recorded(e.target_essid.as_deref())),
            format!("BSSID: {}", recorded(e.target_bssid.as_deref())),
            format!("Channel: {}", number(e.target_channel)),
            format!("Adapter: {}", recorded(e.interface.as_deref())),
            format!("Capture prefix: {}", path(&e.capture_prefix)),
            format!("Audit capture file: {}", path(&e.audit_capture_path)),
            format!("Capture bytes: {}", number(e.capture_bytes)),
            format!("Capture SHA-256: {}", recorded(e.capture_sha256.as_deref())),
            format!("Handshake validation: {}", validation_summary(e)),
            format!(
                "Validation note: {}",
                recorded(e.capture_validation_message.as_deref())
            ),
        ],
    );
    section(
        &mut lines,
        "Offline dictionary audit",
        vec![
            format!("Tool: {}", recorded(e.audit_tool_version.as_deref())),
            format!("Dictionary: {}", recorded(e.audit_wordlist.as_deref())),
            format!(
                "Dictionary SHA-256: {}",
                recorded(e.audit_wordlist_sha256.as_deref())
            ),
            format!(
                "Result: {}",
                match e.audit_recovered {
                    Some(true) => "Recovered (see Assessment result)",
                    Some(false) => "Not recovered with the supplied dictionary",
                    None => "Not completed (see Assessment result)",
                }
            ),
            format!("Guesses tested: {}", number(e.audit_guesses)),
            format!("Elapsed seconds: {}", number(e.audit_elapsed_seconds)),
            format!(
                "Key rate: {}",
                e.audit_keys_per_second
                    .map(|rate| format!("{rate:.2} keys/s"))
                    .unwrap_or_else(|| NOT_RECORDED.to_owned())
            ),
        ],
    );
    section(
        &mut lines,
        "Remediation guidance",
        vec![
            "Rotate recovered/weak passphrases immediately and update all authorized clients.".to_owned(),
            "Use long random passphrases; prefer WPA3-SAE/Enterprise where supported.".to_owned(),
            "Disable WPS where feasible and enforce Protected Management Frames (PMF) where compatible.".to_owned(),
            "Review guest isolation, SSID exposure, and management-plane access controls.".to_owned(),
        ],
    );
    section(
        &mut lines,
        "Method and limitations",
        vec![
            "WiFiStriker performed passive discovery and capture only. It did not transmit deauthentication frames, inject packets, or attempt to disconnect clients.".to_owned(),
            "A dictionary result only establishes whether the supplied candidate list contained the passphrase; failure to recover a key does not prove that the passphrase is strong.".to_owned(),
            "Captures and reports must be retained and shared according to the engagement agreement.".to_owned(),
            "The operator acts independently and bears sole responsibility for authorization, scope, legal compliance, and all consequences of use. The author and contributors do not authorize misuse and disclaim liability to the maximum extent permitted by applicable law.".to_owned(),
        ],
    );
    section(
        &mut lines,
        "Activity timeline (UTC)",
        e.events
            .iter()
            .map(|event| {
                format!(
                    "{}  {}  {}",
                    event.at.to_rfc3339(),
                    event.event,
                    event.detail
                )
            })
            .collect(),
    );
    lines
}

/// Renders the report as PDF bytes.
fn render(e: &Engagement) -> Result<Vec<u8>> {
    if !has_audit_record(e) {
        bail!("Audit incomplete");
    }
    let mut document = PdfDocument::new("WiFiStriker assessment");
    let now = DateTime::now();
    let info = &mut document.metadata.info;
    info.producer = format!("WiFiStriker {}", env!("CARGO_PKG_VERSION"));
    info.creator = info.producer.clone();
    info.creation_date = now;
    info.modification_date = now;
    info.metadata_date = now;
    let body_font = ParsedFont::from_bytes(
        include_bytes!("../assets/fonts/LiberationMono-Regular.ttf"),
        0,
        &mut Vec::new(),
    )
    .context("the embedded report font could not be read")?;
    let body = PdfFontHandle::External(document.add_font(&body_font));
    let title = PdfFontHandle::Builtin(BuiltinFont::HelveticaBold);
    let generated = format!("Generated (UTC): {}", Utc::now().to_rfc3339());
    let footer_id = format!("Engagement {}", one_line(&e.engagement_id));

    let lines = layout(e);
    let mut pages = Vec::new();
    let mut offset = 0;
    while offset < lines.len() {
        let mut ops = Vec::new();
        rectangle(
            &mut ops,
            0.0,
            268.0,
            PAGE_WIDTH,
            PAGE_HEIGHT,
            ink(0.07, 0.07, 0.08),
        );
        rectangle(&mut ops, 0.0, 267.0, PAGE_WIDTH, 268.0, crimson());
        rectangle(&mut ops, 0.0, 0.0, PAGE_WIDTH, 14.0, ink(0.13, 0.13, 0.15));
        rectangle(&mut ops, 0.0, 14.0, PAGE_WIDTH, 14.8, crimson());
        let muted = || ink(0.74, 0.74, 0.76);
        text(
            &mut ops,
            "WIFISTRIKER",
            9.0,
            LEFT_MARGIN,
            287.0,
            &title,
            muted(),
        );
        text(
            &mut ops,
            &format!("CONFIDENTIAL     /     PAGE {}", pages.len() + 1),
            9.0,
            150.0,
            287.0,
            &title,
            muted(),
        );
        text(
            &mut ops,
            "Authorized wireless security assessment",
            8.5,
            LEFT_MARGIN,
            5.2,
            &title,
            muted(),
        );
        text(&mut ops, &footer_id, 8.5, 126.0, 5.2, &title, muted());
        text(
            &mut ops,
            "Wireless assessment report",
            21.0,
            LEFT_MARGIN,
            276.0,
            &title,
            ink(1.0, 1.0, 1.0),
        );
        text(
            &mut ops,
            &generated,
            8.5,
            LEFT_MARGIN,
            271.0,
            &body,
            ink(0.84, 0.84, 0.86),
        );

        let mut y = 257.0;
        while let Some(line) = lines.get(offset) {
            match line {
                Line::Heading(heading) => {
                    if y < 36.0 {
                        break;
                    }
                    y -= 2.0;
                    rectangle(
                        &mut ops,
                        LEFT_MARGIN,
                        y - 1.8,
                        RIGHT_MARGIN,
                        y - 1.2,
                        ink(0.65, 0.05, 0.16),
                    );
                    text(
                        &mut ops,
                        heading,
                        13.0,
                        LEFT_MARGIN,
                        y,
                        &title,
                        ink(0.65, 0.05, 0.16),
                    );
                    y -= 8.0;
                }
                Line::Body(value) => {
                    if y < 24.0 {
                        break;
                    }
                    text(
                        &mut ops,
                        value,
                        9.2,
                        LEFT_MARGIN,
                        y,
                        &body,
                        ink(0.14, 0.14, 0.16),
                    );
                    y -= 5.0;
                }
            }
            offset += 1;
        }
        pages.push(PdfPage::new(Mm(PAGE_WIDTH), Mm(PAGE_HEIGHT), ops));
    }
    Ok(document
        .with_pages(pages)
        .save(&PdfSaveOptions::default(), &mut Vec::new()))
}

pub fn export(e: &Engagement) -> Result<PathBuf> {
    let mut bytes = render(e)?;
    let destination = e.workspace.join("assessment-report.pdf");
    let result = write_private(&destination, &bytes);
    // The report can hold a recovered passphrase.
    bytes.zeroize();
    result?;
    Ok(destination)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RecoveredSecret;
    use crate::report::sample_engagement;
    use printpdf::PdfParseOptions;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn body(lines: &[Line]) -> Vec<&str> {
        lines
            .iter()
            .filter_map(|line| match line {
                Line::Body(value) => Some(value.as_str()),
                Line::Heading(_) => None,
            })
            .collect()
    }

    #[test]
    fn exports_a_private_pdf() {
        let workspace = tempfile::tempdir().unwrap();
        let mut engagement = sample_engagement();
        engagement.workspace = workspace.path().to_owned();
        for index in 0..120 {
            engagement.add_event("filler", format!("event number {index}"));
        }
        let path = export(&engagement).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.starts_with(b"%PDF-"));
        assert!(bytes.len() > 10_000);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Read it back: enough events for several pages, and real metadata.
        let parsed =
            PdfDocument::parse(&bytes, &PdfParseOptions::default(), &mut Vec::new()).unwrap();
        assert!(parsed.pages.len() >= 3, "{} page(s)", parsed.pages.len());
        assert!(parsed.metadata.info.producer.starts_with("WiFiStriker "));
        assert!(parsed.metadata.info.creation_date.year() >= 2026);
    }

    #[test]
    fn the_passphrase_gets_an_unwrapped_line_of_its_own() {
        let mut engagement = sample_engagement();
        let secret = "correct horse battery staple and a very long passphrase to wrap ";
        engagement.audit_recovered_secret = Some(RecoveredSecret(secret.to_owned()));
        let lines = layout(&engagement);
        let body = body(&lines);
        assert!(body.contains(&secret));
        assert!(body.contains(&"Recovered passphrase (64 characters, shown on the next line):"));
    }

    #[test]
    fn reports_an_audit_that_did_not_finish_and_refuses_when_none_ran() {
        let workspace = tempfile::tempdir().unwrap();
        let mut engagement = sample_engagement();
        engagement.workspace = workspace.path().to_owned();
        engagement.audit_recovered = None;
        engagement.audit_recovered_secret = None;
        engagement.audit_outcome =
            Some("Audit stopped by the operator after 10 candidates.".into());
        let lines = layout(&engagement);
        let text = body(&lines);
        assert!(text.contains(&"Audit stopped by the operator after 10 candidates."));
        assert!(text.contains(&"Result: Not completed (see Assessment result)"));
        assert!(text.contains(&"Recovered passphrase: N/A"));
        assert!(export(&engagement).is_ok());

        engagement.audit_outcome = None;
        let error = export(&engagement).unwrap_err();
        assert_eq!(error.to_string(), "Audit incomplete");
    }

    #[test]
    fn long_and_hostile_values_stay_inside_the_page() {
        let mut engagement = sample_engagement();
        engagement.target_essid = Some("evil\u{202E}name\x1b[2J".into());
        engagement.add_event("note", "x".repeat(400));
        let lines = layout(&engagement);
        for line in body(&lines) {
            assert!(line.chars().count() <= BODY_COLUMNS, "{line}");
            assert!(!line.chars().any(char::is_control));
            assert!(!line.contains('\u{202E}'));
        }
    }
}
