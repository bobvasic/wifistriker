//! The screens of the README recording, `assets/wifistriker-tui.gif`.
//!
//! Each screen is staged with demonstration data, drawn by the interface's
//! own code and written to JSON cell by cell (symbol, colours, weight), one
//! file per screen, for `render.py` beside this file to draw. The data must
//! stay fictional. Run on demand: `cargo test readme_screens -- --ignored`;
//! see `README.md` beside this file.
use super::*;
use crate::ui::draw;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::{Color, Modifier};
use std::path::{Path, PathBuf};

/// The terminal size of every screen.
const WIDTH: u16 = 120;
const HEIGHT: u16 = 47;
const ID: &str = "20261218T094512Z-7c3e9a1f";
const WORKSPACE: &str = "/secure/wifistriker/engagements/20261218T094512Z-7c3e9a1f-SOW-0417";
const IFACE: &str = "wlan1";
const ESSID: &str = "LAB-CORP";
const BSSID: &str = "02:1A:7D:4C:9E:11";
const CHANNEL: u16 = 6;
const CAPTURE_SHA: &str = "9f2c41d07ab35e88c1d2f6a04b7e913d5c60a8f2e47b19d3a6c5f08e2b714d90";
const CAPTURE_BYTES: u64 = 287_464;

fn capture_file() -> String {
    format!("{WORKSPACE}/capture-20261218T095230Z-01.cap")
}

fn rgb(color: Color) -> serde_json::Value {
    match color {
        Color::Rgb(r, g, b) => serde_json::json!([r, g, b]),
        _ => serde_json::Value::Null,
    }
}

/// Where the screens go: `README_GIF_DIR`, or `target/readme-gif`.
fn out_dir() -> PathBuf {
    std::env::var_os("README_GIF_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("target/readme-gif"))
}

fn dump(out: &Path, app: &App, name: &str) {
    let mut terminal = Terminal::new(TestBackend::new(WIDTH, HEIGHT)).unwrap();
    terminal.draw(|frame| draw(frame, app)).unwrap();
    let cells: Vec<_> = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|cell| {
            serde_json::json!({
                "s": cell.symbol(),
                "fg": rgb(cell.fg),
                "bg": rgb(cell.bg),
                "b": cell.modifier.contains(Modifier::BOLD),
            })
        })
        .collect();
    let screen = serde_json::json!({"name": name, "w": WIDTH, "h": HEIGHT, "cells": cells});
    std::fs::write(
        out.join(format!("{name}.json")),
        serde_json::to_vec(&screen).unwrap(),
    )
    .unwrap();
}

fn fresh(root: &Path) -> App {
    let mut app = App::new(Some(root.to_owned())).unwrap();
    app.logs = vec![
        "LEGAL NOTICE: authorized use only; operator accepts sole responsibility. Run wifistriker --legal for full terms."
            .to_owned(),
        "Preflight passed. Required Linux wireless tools are available.".to_owned(),
    ];
    app.wordlist_cached = [true, false, false, true, false];
    app
}

fn authorized(root: &Path) -> App {
    let mut app = fresh(root);
    app.operator = "Alex Rivera".to_owned();
    app.authorization_reference = "SOW-0417".to_owned();
    app.authorization_confirmed = true;
    app.authorization_field = 2;
    let mut engagement = app.store.create("Alex Rivera", "SOW-0417").unwrap();
    engagement.engagement_id = ID.to_owned();
    engagement.workspace = PathBuf::from(WORKSPACE);
    app.engagement = Some(engagement);
    app.log(format!("Engagement created: {ID}"));
    app.status = format!("Active engagement: {ID}");
    app
}

fn with_adapters(root: &Path) -> App {
    let mut app = authorized(root);
    app.tab = Tab::Adapter;
    app.interfaces = vec![
        WirelessInterface {
            name: "wlp2s0".to_owned(),
            phy: "phy0".to_owned(),
            mode: "managed".to_owned(),
            channel: Some(36),
            mac: "02:00:00:00:10:01".to_owned(),
            is_default_route: true,
            is_active_connection: true,
        },
        WirelessInterface {
            name: IFACE.to_owned(),
            phy: "phy1".to_owned(),
            mode: "managed".to_owned(),
            channel: None,
            mac: "02:00:00:00:10:02".to_owned(),
            is_default_route: false,
            is_active_connection: false,
        },
    ];
    app.interface_index = 1;
    app.log("Enumerating wireless adapters and checking connectivity guards (ip/iw/nmcli).");
    app.log("$ /usr/sbin/ip route show default");
    app.log("$ /usr/sbin/iw dev");
    app.log("$ /usr/bin/nmcli -t -f DEVICE,TYPE,STATE device status");
    app.status = "Found 2 wireless interface(s).".to_owned();
    app
}

fn adapter_selected(root: &Path) -> App {
    let mut app = with_adapters(root);
    app.engagement.as_mut().unwrap().interface = Some(IFACE.to_owned());
    app.status = format!("Selected dedicated adapter: {IFACE}");
    app.tab = Tab::Discover;
    app
}

/// A task that looks as it does while it runs: the kind, how long ago it
/// started, its planned length and the note it last reported.
#[allow(clippy::too_many_arguments)]
fn running(
    app: &mut App,
    kind: TaskKind,
    status: &str,
    detail: String,
    elapsed_ms: u64,
    total: Option<u64>,
    note: &str,
    ratio: Option<f64>,
) {
    let progress = Progress::default();
    progress.set(note);
    progress.set_ratio(ratio);
    app.task = Some(RunningTask {
        kind,
        cancel: CancelToken::new(),
        progress,
        handle: thread::spawn(|| {}),
        owns_engagement: true,
    });
    app.task_running = true;
    app.task_kind = Some(kind);
    app.task_detail = detail.clone();
    app.task_started_at = Some(Instant::now() - Duration::from_millis(elapsed_ms));
    app.task_total_secs = total;
    app.status = status.to_owned();
    app.log(detail);
}

/// A scan reads what it has seen every two seconds, strongest first: the
/// count it has reached `elapsed_ms` into the scan.
fn seen_after(elapsed_ms: u64) -> usize {
    (5 + elapsed_ms.saturating_sub(14_000) / 2000).min(7) as usize
}

fn scanning(root: &Path, elapsed_ms: u64) -> App {
    let mut app = adapter_selected(root);
    app.monitor.set(Some(IFACE.to_owned()));
    let seen = seen_after(elapsed_ms);
    running(
        &mut app,
        TaskKind::Scan,
        "Passive discovery in progress",
        "Passive discovery on all bands for up to 60s (receiver-only: no deauth, no injection). Esc twice stops it and keeps the results."
            .to_owned(),
        elapsed_ms,
        Some(60),
        &format!("{seen} network(s) seen so far · scan data 1.{} KiB", 2 + seen),
        None,
    );
    let mut networks = lab_networks();
    networks.truncate(seen);
    app.task.as_ref().unwrap().progress.set_networks(networks);
    app
}

fn access_point(
    power: i16,
    channel: u16,
    essid: &str,
    bssid: &str,
    security: [&str; 3],
    beacons: u64,
) -> AccessPoint {
    AccessPoint {
        bssid: bssid.to_owned(),
        channel,
        privacy: security[0].to_owned(),
        cipher: security[1].to_owned(),
        authentication: security[2].to_owned(),
        power,
        beacons,
        essid: essid.to_owned(),
    }
}

fn discovered(root: &Path) -> App {
    let mut app = adapter_selected(root);
    app.monitor.set(Some(IFACE.to_owned()));
    app.log(
        "Passive discovery on all bands for up to 60s (receiver-only: no deauth, no injection). Esc twice stops it and keeps the results.",
    );
    app.log(format!("$ # privileged helper: monitor-start {IFACE}"));
    app.log(format!(
        "$ # privileged helper: scan {IFACE} 60 {WORKSPACE}/scan-20261218T094805Z"
    ));
    app.log("Passive discovery found 7 AP(s).");
    app.access_points = lab_networks();
    app.access_point_index = 1;
    app.status = "Passive discovery found 7 AP(s).".to_owned();
    app
}

/// The networks of the demonstration, strongest first.
fn lab_networks() -> Vec<AccessPoint> {
    let wpa2 = ["WPA2", "CCMP", "PSK"];
    vec![
        access_point(-38, 36, "LAB-CORP-5G", "02:1A:7D:4C:9E:10", wpa2, 412),
        access_point(-44, CHANNEL, ESSID, BSSID, wpa2, 388),
        access_point(-57, 1, "LAB-IOT", "02:1A:7D:4C:9E:12", wpa2, 301),
        access_point(
            -61,
            11,
            "LAB-GUEST",
            "02:6B:F1:08:3A:C4",
            ["WPA3", "CCMP", "SAE"],
            274,
        ),
        access_point(-66, 44, "WAREHOUSE-AP-02", "02:6B:F1:08:3A:C7", wpa2, 190),
        access_point(
            -72,
            6,
            "PRINTER-SETUP-7F",
            "02:D4:55:9A:E0:21",
            ["OPN", "", ""],
            97,
        ),
        access_point(
            -79,
            149,
            "LAB-MGMT",
            "02:1A:7D:4C:9E:1F",
            ["WPA2", "CCMP", "MGT"],
            64,
        ),
    ]
}

fn targeted(root: &Path) -> App {
    let mut app = discovered(root);
    let engagement = app.engagement.as_mut().unwrap();
    engagement.target_essid = Some(ESSID.to_owned());
    engagement.target_bssid = Some(BSSID.to_owned());
    engagement.target_channel = Some(CHANNEL);
    app.status = format!("Target: {ESSID} · {BSSID} · channel {CHANNEL} (selected)");
    app.tab = Tab::Capture;
    app
}

fn capturing(root: &Path, elapsed_ms: u64) -> App {
    let mut app = targeted(root);
    running(
        &mut app,
        TaskKind::Capture,
        "Passive handshake capture in progress",
        format!(
            "Passive capture of {ESSID} ({BSSID}) on channel {CHANNEL} for up to 1800s; it ends as soon as a handshake or PMKID is recorded (no deauth, no injection). Esc twice stops it and keeps the capture."
        ),
        elapsed_ms,
        Some(1800),
        "capture 212.4 KiB · 2 client(s) seen · handshake not seen yet (3 check(s))",
        None,
    );
    app
}

fn captured(root: &Path) -> App {
    let mut app = targeted(root);
    app.log(format!(
        "Passive capture of {ESSID} ({BSSID}) on channel {CHANNEL} for up to 1800s; it ends as soon as a handshake or PMKID is recorded (no deauth, no injection). Esc twice stops it and keeps the capture."
    ));
    app.log(format!(
        "$ # privileged helper: capture {IFACE} 1800 {BSSID} {CHANNEL} {WORKSPACE}/capture-20261218T095230Z"
    ));
    app.log(format!(
        "Saved capture {} ({CAPTURE_BYTES} bytes, sha256 {}) (ended early: handshake material seen).",
        capture_file(),
        &CAPTURE_SHA[..12]
    ));
    app.capture_path = capture_file();
    let engagement = app.engagement.as_mut().unwrap();
    engagement.capture_sha256 = Some(CAPTURE_SHA.to_owned());
    engagement.capture_bytes = Some(CAPTURE_BYTES);
    engagement.capture_handshake_validated = Some(true);
    engagement.capture_validation_message = Some(HandshakeEvidence::Handshake.message().to_owned());
    app.status = format!(
        "Capture ended early. {} Choose a wordlist to audit it.",
        HandshakeEvidence::Handshake.message()
    );
    app.tab = Tab::Audit;
    app
}

fn choosing_all(root: &Path) -> App {
    let mut app = captured(root);
    app.wordlist_index = 5;
    app
}

fn all_ready(root: &Path) -> App {
    let mut app = choosing_all(root);
    app.wordlist_cached = [true; 5];
    app.log("Verified and cached all 5 managed dictionaries.");
    app.log("Dictionary 1 of 5: Probable WPA 204K.");
    app.log("Audit ended after 17s: 203809 candidates tested at 11840 keys/s.");
    app.log("The passphrase was not in the supplied dictionary (203809 candidates tested).");
    app.log("Dictionary 2 of 5: SecLists Xato 10M.");
    app.log("Audit ended after 438s: 5189454 candidates tested at 11840 keys/s.");
    app.log("The passphrase was not in the supplied dictionary (5189454 candidates tested).");
    app.log("Dictionary 3 of 5: Ignis 10M.");
    app
}

fn auditing(root: &Path, elapsed_ms: u64) -> App {
    let mut app = all_ready(root);
    running(
        &mut app,
        TaskKind::Audit,
        "Offline dictionary audit in progress",
        "Offline dictionary audit with aircrack-ng on this machine's CPU: capture capture-20261218T095230Z-01.cap, all 5 managed dictionaries in turn, stopping at the first match. Esc twice stops it."
            .to_owned(),
        elapsed_ms,
        None,
        "Dictionary 3 of 5 · Ignis 10M · 5000000 of 10000000 candidates tested · 11840 keys/s",
        Some((50_434_643.0 + 0.5 * 94_461_698.0) / 1_002_043_832.0),
    );
    app
}

fn recovered(root: &Path) -> App {
    let mut app = all_ready(root);
    app.log("Tool: Aircrack-ng 1.7");
    app.log("Audit ended after 542s: 6412077 candidates tested at 11840 keys/s.");
    app.log("The supplied dictionary contained the passphrase.");
    app.log(
        "The passphrase is shown on screen and stored in engagement.json; it is not written to this log.",
    );
    app.log("Ignis 10M contained the passphrase (dictionary 3 of 5).");
    let engagement = app.engagement.as_mut().unwrap();
    engagement.audit_recovered = Some(true);
    engagement.audit_outcome =
        Some("Ignis 10M contained the passphrase (dictionary 3 of 5).".to_owned());
    engagement.audit_guesses = Some(11_805_340);
    engagement.audit_elapsed_seconds = Some(997);
    engagement.capture_validation_message = Some("Capture used for offline audit.".to_owned());
    app.status =
        "Passphrase recovered after 11805340 guesses in 16m 37s at 11840 keys/s.".to_owned();
    app.tab = Tab::Report;
    app
}

#[test]
#[ignore = "writes the screens of the README recording; see tools/readme-gif/README.md"]
fn dump_screens() {
    let out = out_dir();
    std::fs::create_dir_all(&out).unwrap();
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path();

    let mut app = authorized(root);
    app.engagement = None;
    app.logs.pop();
    app.status = "Fill 2 fields, confirm authorization, then press Enter to continue.".to_owned();
    dump(&out, &app, "authorize");
    dump(&out, &with_adapters(root), "adapter");

    let mut app = discovered(root);
    app.tab = Tab::Discover;
    dump(&out, &app, "discover");

    dump(&out, &targeted(root), "capture-ready");
    dump(&out, &captured(root), "audit");
    dump(&out, &choosing_all(root), "audit-all");
    dump(&out, &auditing(root, 878_100), "audit-running");

    let mut app = recovered(root);
    dump(&out, &app, "report");
    app.secret = Some(RecoveredSecret("sunflower2024".to_owned()));
    dump(&out, &app, "report-secret");

    // One turn of the capture radar, whose beam turns every 4.8 s: a frame
    // every 100 ms, the interface's redraw interval. The 50 ms keeps each
    // frame clear of a change of second or spinner frame.
    for frame in 0..48 {
        let elapsed = 86 * 4800 + frame * 100 + 50;
        dump(
            &out,
            &capturing(root, elapsed),
            &format!("capture-f{frame:02}"),
        );
    }
    // One turn of the discovery radar, 14 s into a 60 s scan, as above.
    // Two networks come into view during it.
    for frame in 0..48 {
        let elapsed = 3 * 4800 + frame * 100 + 50;
        dump(
            &out,
            &scanning(root, elapsed),
            &format!("sweep-f{frame:02}"),
        );
    }
}
