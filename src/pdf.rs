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

pub fn export(e: &Engagement) -> Result<PathBuf> {
    let (doc, mut page, mut layer_id) =
        PdfDocument::new("WiFiStriker assessment", Mm(210.), Mm(297.), "Report");
    let body = doc.add_external_font(Cursor::new(
        include_bytes!("../assets/fonts/LiberationMono-Regular.ttf").as_slice(),
    ))?;
    let title = doc.add_builtin_font(BuiltinFont::HelveticaBold)?;
    let mut sections = vec![
        ("Assessment result", vec![match e.audit_recovered {
            Some(true) => "The audit recovered the passphrase. Rotate it, update authorized clients, and retest. The recovered credential is intentionally omitted from this document.",
            Some(false) => "No recovery was recorded with the supplied dictionary. This result is limited to the evidence and candidates used and does not establish passphrase strength.",
            None => anyhow::bail!("Audit incomplete"),
        }.into()]),
        ("Authorization and scope", vec![
            format!("Engagement: {}", e.engagement_id),
            format!("Started (UTC): {}", e.created_at.to_rfc3339()),
            format!("Operator: {}", e.operator),
            format!("Authorization reference: {}", e.authorization_reference),
            format!("Authorized scope: {}", e.scope_note),
            "Operator acknowledgment: written authorization confirmed; sole legal responsibility accepted.".into(),
        ]),
        ("Wireless target and evidence", vec![
            format!("SSID: {}", e.target_essid.as_deref().unwrap_or("Not recorded")),
            format!("BSSID: {}", e.target_bssid.as_deref().unwrap_or("Not recorded")),
            format!("Channel: {}", e.target_channel.map(|c| c.to_string()).unwrap_or_else(|| "Not recorded".into())),
            format!("Adapter: {}", e.interface.as_deref().unwrap_or("Not recorded")),
            format!("Capture prefix: {}", e.capture_prefix.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "Not recorded".into())),
            format!("Scan prefix: {}", e.scan_prefix.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "Not recorded".into())),
        ]),
        ("Offline dictionary audit", vec![
            format!("Dictionary: {}", e.audit_wordlist.as_deref().unwrap_or("Not recorded")),
            format!("Dictionary SHA-256: {}", e.audit_wordlist_sha256.as_deref().unwrap_or("Not recorded")),
            format!("Result: {}", match e.audit_recovered { Some(true) => "Recovered (redacted)", Some(false) => "Not recovered with supplied dictionary", None => "Not run" }),
            format!("Guesses tested: {}", e.audit_guesses.map(|n| n.to_string()).unwrap_or_else(|| "Not recorded".into())),
            format!("Elapsed seconds: {}", e.audit_elapsed_seconds.map(|n| n.to_string()).unwrap_or_else(|| "Not recorded".into())),
            "Recovered credentials are never written to engagement metadata or this report.".into(),
        ]),
        ("Method and limitations", vec![
            "WiFiStriker performed passive discovery and capture only. It did not transmit deauthentication frames or attempt to disconnect clients.".into(),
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
