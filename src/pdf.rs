use crate::model::Engagement;
use anyhow::Result;
use chrono::Utc;
use printpdf::*;
use std::{
    fs,
    io::{Cursor, Write},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
};

fn ink(r: f32, g: f32, b: f32) -> Color {
    Color::Rgb(Rgb::new(r, g, b, None))
}

fn band(layer: &PdfLayerReference, bottom: f32, top: f32, color: Color) {
    layer.set_fill_color(color);
    layer.add_rect(Rect::new(Mm(0.), Mm(bottom), Mm(210.), Mm(top)));
}

fn v(v: Option<&str>) -> String {
    v.filter(|s| !s.trim().is_empty())
        .unwrap_or("Not recorded")
        .to_owned()
}
fn vs(v: &str) -> String {
    if v.trim().is_empty() {
        "Not recorded".to_owned()
    } else {
        v.trim().to_owned()
    }
}

pub fn export(e: &Engagement) -> Result<PathBuf> {
    let (doc, mut page, mut layer_id) =
        PdfDocument::new("WiFiStriker assessment", Mm(210.), Mm(297.), "Report");
    let body = doc.add_external_font(Cursor::new(
        include_bytes!("../assets/fonts/LiberationMono-Regular.ttf").as_slice(),
    ))?;
    let title = doc.add_builtin_font(BuiltinFont::HelveticaBold)?;
    let result_line = match (e.audit_recovered, e.audit_outcome.as_deref()) {
        (Some(true), Some(msg)) => format!("Recovered. {msg}"),
        (Some(true), None) => "Recovered.".to_owned(),
        (Some(false), Some(msg)) => msg.to_owned(),
        (Some(false), None) => "No recovery was recorded with the supplied dictionary.".to_owned(),
        (None, _) => anyhow::bail!("Audit incomplete"),
    };
    let recovered = if e.audit_recovered == Some(true) {
        v(e.audit_recovered_secret.as_deref())
    } else {
        "N/A".to_owned()
    };
    let mut sections = vec![
        ("Assessment result", vec![
            result_line,
            format!("Recovered passphrase: {recovered}"),
            "Handle this document as sensitive evidence. Share/retain only per the engagement agreement.".into(),
        ]),
        ("Authorization and scope", vec![
            format!("Engagement: {}", e.engagement_id),
            format!("Started (UTC): {}", e.created_at.to_rfc3339()),
            format!("Operator: {}", e.operator),
            format!("Operator contact: {}", vs(&e.operator_contact)),
            format!("Authorization reference: {}", e.authorization_reference),
            format!("Authorized scope: {}", e.scope_note),
            format!("Authorized test window: {}", vs(&e.authorized_window)),
            format!("Authorized Wi-Fi names (SSIDs): {}", vs(&e.in_scope_targets)),
            format!("Rules of engagement: {}", vs(&e.rules_of_engagement)),
            "Operator acknowledgment: written authorization confirmed; sole legal responsibility accepted.".into(),
        ]),
        ("Wireless target and evidence", vec![
            format!("SSID: {}", e.target_essid.as_deref().unwrap_or("Not recorded")),
            format!("BSSID: {}", e.target_bssid.as_deref().unwrap_or("Not recorded")),
            format!("Channel: {}", e.target_channel.map(|c| c.to_string()).unwrap_or_else(|| "Not recorded".into())),
            format!("Adapter: {}", e.interface.as_deref().unwrap_or("Not recorded")),
            format!("Capture prefix: {}", e.capture_prefix.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "Not recorded".into())),
            format!("Audit capture file: {}", e.audit_capture_path.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "Not recorded".into())),
            format!("Capture bytes: {}", e.capture_bytes.map(|n| n.to_string()).unwrap_or_else(|| "Not recorded".into())),
            format!("Capture SHA-256: {}", v(e.capture_sha256.as_deref())),
            format!("Handshake validation: {}", match e.capture_handshake_validated { Some(true) => "Valid WPA handshake/EAPOL evidence detected", Some(false) => "No valid WPA handshake detected", None => "Not validated" }),
            format!("Validation note: {}", v(e.capture_validation_message.as_deref())),
        ]),
        ("Offline dictionary audit", vec![
            format!("Tool: {}", v(e.audit_tool_version.as_deref())),
            format!("Dictionary: {}", e.audit_wordlist.as_deref().unwrap_or("Not recorded")),
            format!("Dictionary SHA-256: {}", e.audit_wordlist_sha256.as_deref().unwrap_or("Not recorded")),
            format!("Result: {}", match e.audit_recovered { Some(true) => "Recovered", Some(false) => "Not recovered with supplied dictionary", None => "Not run" }),
            format!("Recovered passphrase: {recovered}"),
            format!("Guesses tested: {}", e.audit_guesses.map(|n| n.to_string()).unwrap_or_else(|| "Not recorded".into())),
            format!("Elapsed seconds: {}", e.audit_elapsed_seconds.map(|n| n.to_string()).unwrap_or_else(|| "Not recorded".into())),
            format!("Key rate: {}", e.audit_keys_per_second.map(|n| format!("{n:.2} k/s")).unwrap_or_else(|| "Not recorded".into())),
        ]),
        ("Remediation guidance", vec![
            "Rotate recovered/weak passphrases immediately and update all authorized clients.".into(),
            "Use long random passphrases; prefer WPA3-SAE/Enterprise where supported.".into(),
            "Disable WPS where feasible and enforce Protected Management Frames (PMF) where compatible.".into(),
            "Review guest isolation, SSID exposure, and management-plane access controls.".into(),
        ]),
        ("Method and limitations", vec![
            "WiFiStriker performed passive discovery and capture only. It did not transmit deauthentication frames, inject packets, or attempt to disconnect clients.".into(),
            "A dictionary result only establishes whether the supplied candidate list contained the passphrase; failure to recover a key does not prove that the passphrase is strong.".into(),
            "Captures and reports must be retained and shared according to the engagement agreement.".into(),
            "The operator acts independently and bears sole responsibility for authorization, scope, legal compliance, and all consequences of use. The author and contributors do not authorize misuse and disclaim liability to the maximum extent permitted by applicable law.".into(),
        ]),
    ];
    sections.push((
        "Activity timeline (UTC)",
        e.events
            .iter()
            .map(|v| format!("{}  {}  {}", v.at.to_rfc3339(), v.event, v.detail))
            .collect(),
    ));
    let mut lines = Vec::new();
    for (heading, values) in sections {
        lines.push((true, heading.to_owned()));
        for value in values {
            let clean: String = value
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            lines.extend(
                textwrap::wrap(&clean, 82)
                    .into_iter()
                    .map(|s| (false, s.into_owned())),
            );
        }
    }
    let mut offset = 0;
    let mut number = 1;
    while offset < lines.len() {
        let layer = doc.get_page(page).get_layer(layer_id);
        band(&layer, 268., 297., ink(0.07, 0.07, 0.08));
        band(&layer, 267., 268., ink(0.72, 0.06, 0.18));
        band(&layer, 0., 14., ink(0.13, 0.13, 0.15));
        band(&layer, 14., 14.8, ink(0.72, 0.06, 0.18));
        layer.set_fill_color(ink(0.74, 0.74, 0.76));
        layer.use_text("WIFISTRIKER", 9., Mm(16.), Mm(287.), &title);
        layer.use_text(
            format!("CONFIDENTIAL     /     PAGE {number}"),
            9.,
            Mm(150.),
            Mm(287.),
            &title,
        );
        layer.use_text(
            "Authorized wireless security assessment",
            8.5,
            Mm(16.),
            Mm(5.2),
            &title,
        );
        layer.use_text(
            format!("Engagement {}", e.engagement_id),
            8.5,
            Mm(126.),
            Mm(5.2),
            &title,
        );
        layer.set_fill_color(ink(1., 1., 1.));
        layer.use_text("Wireless assessment report", 21., Mm(16.), Mm(276.), &title);
        layer.set_fill_color(ink(0.84, 0.84, 0.86));
        layer.use_text(
            format!("Generated (UTC): {}", Utc::now().to_rfc3339()),
            8.5,
            Mm(16.),
            Mm(271.),
            &body,
        );
        let mut y = 257.;
        while let Some((heading, line)) = lines.get(offset) {
            if y < if *heading { 36. } else { 24. } {
                break;
            }
            if *heading {
                y -= 2.;
                layer.set_fill_color(ink(0.65, 0.05, 0.16));
                layer.add_rect(Rect::new(Mm(16.), Mm(y - 1.8), Mm(194.), Mm(y - 1.2)));
                layer.use_text(line, 13., Mm(16.), Mm(y), &title);
                y -= 8.;
            } else {
                layer.set_fill_color(ink(0.14, 0.14, 0.16));
                layer.use_text(line, 9.2, Mm(16.), Mm(y), &body);
                y -= 5.;
            }
            offset += 1;
        }
        if offset < lines.len() {
            (page, layer_id) = doc.add_page(Mm(210.), Mm(297.), "Report");
            number += 1;
        }
    }
    let path = e.workspace.join("assessment-report.pdf");
    let mut tmp = tempfile::NamedTempFile::new_in(&e.workspace)?;
    tmp.write_all(&doc.save_to_bytes()?)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    Ok(path)
}
