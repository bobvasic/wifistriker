use crate::model::{
    AccessPoint, AuditOutcome, HandshakeEvidence, RecoveredSecret, WirelessInterface,
};
use anyhow::{Result, bail};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

static BSSID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$").unwrap());
static ANSI_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]").unwrap());
/// aircrack-ng redraws its screen with cursor movements, so a "line" of its
/// output ends at an escape sequence as often as at a line break.
static SEGMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]|[\r\n]+").unwrap());
/// `   1  00:0D:93:EB:B0:8C  <ESSID, padded>  <encryption>`
static TABLE_ROW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*\d+\s{2}((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})\s{2}(.*)$").unwrap()
});
/// The encryption column closes the row, so anchoring at the end of the line
/// keeps a network name that imitates it from being read as the verdict.
static ENCRYPTION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:EAPOL\+)?(?:WPA \((\d+) handshake(, with PMKID)?\)|WEP \(-?\d+ IVs\)|None \(\d+\.\d+\.\d+\.\d+\)|No data - WEP or WPA|Unknown)\s*$",
    )
    .unwrap()
});
/// `[00:01:17] 415145/14344391 keys tested (5423.01 k/s)`; the total is
/// absent when aircrack-ng cannot size the dictionary.
static PROGRESS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\[\d{2,}:\d{2}:\d{2}\]\s+(\d+)(?:/(\d+))?\s+keys tested\s+\((\d+(?:\.\d+)?)\s+k/s\)",
    )
    .unwrap()
});

pub fn validate_bssid(value: &str) -> Result<String> {
    let value = value.trim().to_ascii_uppercase();
    if !BSSID_RE.is_match(&value) {
        bail!("invalid BSSID: {value}");
    }
    Ok(value)
}

pub fn strip_terminal_control(text: &str) -> String {
    ANSI_RE
        .replace_all(text, "")
        .chars()
        .filter(|character| matches!(character, '\n' | '\r' | '\t') || !character.is_control())
        .collect()
}

/// Makes text from the air (a network name) safe to show and to store:
/// control characters and characters that reorder the text around them are
/// dropped.
pub fn sanitize_label(text: &str) -> String {
    text.chars()
        .filter(|character| {
            !character.is_control()
                && !matches!(
                    character,
                    '\u{061C}'
                        | '\u{200E}'
                        | '\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                )
        })
        .collect::<String>()
        .trim()
        .to_owned()
}

pub fn parse_default_routes(text: &str) -> HashSet<String> {
    let mut routes = HashSet::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if let Some(position) = fields.iter().position(|field| *field == "dev")
            && let Some(interface) = fields.get(position + 1)
        {
            routes.insert((*interface).to_owned());
        }
    }
    routes
}

pub fn parse_active_wifi_connections(text: &str) -> HashSet<String> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.splitn(3, ':');
            let device = fields.next()?;
            let connection_type = fields.next()?;
            let state = fields.next()?;
            (connection_type == "wifi"
                && (state.starts_with("connected") || state.starts_with("connecting")))
            .then(|| device.to_owned())
        })
        .collect()
}

pub fn parse_iw_dev(
    text: &str,
    default_routes: &HashSet<String>,
    active_connections: &HashSet<String>,
) -> Vec<WirelessInterface> {
    let mut interfaces = Vec::new();
    let mut phy = String::new();
    let mut current: Option<WirelessInterface> = None;

    let finish = |current: &mut Option<WirelessInterface>, output: &mut Vec<WirelessInterface>| {
        if let Some(interface) = current.take() {
            output.push(interface);
        }
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.starts_with("phy#") {
            finish(&mut current, &mut interfaces);
            phy = line.to_owned();
        } else if let Some(name) = line.strip_prefix("Interface ") {
            finish(&mut current, &mut interfaces);
            current = Some(WirelessInterface {
                name: name.to_owned(),
                phy: phy.clone(),
                mode: "unknown".to_owned(),
                is_default_route: default_routes.contains(name),
                is_active_connection: active_connections.contains(name),
                ..WirelessInterface::default()
            });
        } else if let Some(interface) = current.as_mut() {
            if let Some(mac) = line.strip_prefix("addr ") {
                interface.mac = mac.to_owned();
            } else if let Some(mode) = line.strip_prefix("type ") {
                interface.mode = mode.to_owned();
            } else if let Some(channel) = line.strip_prefix("channel ") {
                interface.channel = channel
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok());
            }
        }
    }
    finish(&mut current, &mut interfaces);
    interfaces
}

/// Reads the access-point section of an airodump-ng CSV file.
///
/// The file is taken as bytes: a network name is whatever a nearby device
/// chose to broadcast and need not be valid UTF-8.
pub fn parse_airodump_csv(data: &[u8]) -> Vec<AccessPoint> {
    let text = String::from_utf8_lossy(data);
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        // airodump-ng does not quote fields, so a quote is part of a name.
        .quoting(false)
        .from_reader(text.as_bytes());
    let mut in_access_points = false;
    let mut access_points: HashMap<String, AccessPoint> = HashMap::new();

    for row in reader.records().flatten() {
        let first = row.get(0).unwrap_or_default().trim();
        if first == "BSSID" {
            in_access_points = true;
            continue;
        }
        if first == "Station MAC" {
            break;
        }
        if !in_access_points || row.len() < 14 {
            continue;
        }
        let Ok(bssid) = validate_bssid(first) else {
            continue;
        };
        let (Ok(channel), Ok(power), Ok(beacons)) = (
            row.get(3).unwrap_or_default().trim().parse::<u16>(),
            row.get(8).unwrap_or_default().trim().parse::<i16>(),
            row.get(9).unwrap_or_default().trim().parse::<u64>(),
        ) else {
            continue;
        };
        // The name sits between the ID-length field and the closing key
        // field. airodump-ng writes a printable name as it is, so a comma in
        // the name shows up as extra fields.
        let essid = if row.len() >= 15 {
            (13..row.len() - 1)
                .map(|index| row.get(index).unwrap_or_default())
                .collect::<Vec<_>>()
                .join(",")
        } else {
            row.get(13).unwrap_or_default().to_owned()
        };
        let essid = sanitize_label(&essid);
        let candidate = AccessPoint {
            bssid: bssid.clone(),
            channel,
            privacy: row.get(5).unwrap_or_default().trim().to_owned(),
            cipher: row.get(6).unwrap_or_default().trim().to_owned(),
            authentication: row.get(7).unwrap_or_default().trim().to_owned(),
            power,
            beacons,
            essid: if essid.is_empty() {
                "<hidden>".to_owned()
            } else {
                essid
            },
        };
        if access_points
            .get(&bssid)
            .is_none_or(|previous| candidate.beacons > previous.beacons)
        {
            access_points.insert(bssid, candidate);
        }
    }
    let mut values: Vec<_> = access_points.into_values().collect();
    values.sort_by_key(|ap| std::cmp::Reverse((ap.power, ap.beacons)));
    values
}

/// Counts the client rows of an airodump-ng CSV file.
pub fn count_airodump_stations(data: &[u8]) -> usize {
    let text = String::from_utf8_lossy(data);
    let Some((_, stations)) = text.split_once("Station MAC") else {
        return 0;
    };
    stations
        .lines()
        .skip(1)
        .filter(|line| {
            line.split(',')
                .next()
                .is_some_and(|first| BSSID_RE.is_match(first.trim()))
        })
        .count()
}

/// Reads the network table `aircrack-ng CAPTURE` prints and says what the
/// capture holds for `bssid`.
pub fn handshake_evidence(output: &str, bssid: &str) -> HandshakeEvidence {
    let clean = strip_terminal_control(output);
    let mut table_seen = false;
    for line in clean.lines() {
        let Some(row) = TABLE_ROW_RE.captures(line) else {
            continue;
        };
        table_seen = true;
        if !row[1].eq_ignore_ascii_case(bssid) {
            continue;
        }
        let Some(encryption) = ENCRYPTION_RE.captures(&row[2]) else {
            return HandshakeEvidence::Inconclusive;
        };
        let handshakes = encryption
            .get(1)
            .and_then(|count| count.as_str().parse::<u32>().ok())
            .unwrap_or(0);
        return if handshakes > 0 {
            HandshakeEvidence::Handshake
        } else if encryption.get(2).is_some() {
            HandshakeEvidence::Pmkid
        } else {
            HandshakeEvidence::NoHandshake
        };
    }
    if table_seen || clean.contains("No networks found") {
        HandshakeEvidence::TargetAbsent
    } else {
        HandshakeEvidence::Inconclusive
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AircrackProgress {
    pub tested: u64,
    pub total: Option<u64>,
    pub keys_per_second: f64,
}

/// The most recent progress line of a running or finished dictionary audit.
pub fn last_aircrack_progress(output: &str) -> Option<AircrackProgress> {
    let frame = PROGRESS_RE.captures_iter(output).last()?;
    Some(AircrackProgress {
        tested: frame[1].parse().ok()?,
        total: frame.get(2).and_then(|total| total.as_str().parse().ok()),
        keys_per_second: frame[3].parse().ok()?,
    })
}

#[derive(Debug)]
pub struct AircrackAudit {
    /// `None` when the output matches no known ending, which means the audit
    /// itself failed and nothing may be concluded from it.
    pub outcome: Option<AuditOutcome>,
    pub secret: Option<RecoveredSecret>,
    pub progress: Option<AircrackProgress>,
    /// The last lines aircrack-ng printed, for an error message. Never holds
    /// key material.
    pub tail: String,
}

fn recovered_key(segments: &[&str]) -> Option<RecoveredSecret> {
    // The passphrase may itself contain " ]", so take everything up to the
    // last closing bracket of the segment.
    let segment = segments
        .iter()
        .rev()
        .find(|segment| segment.contains("KEY FOUND! [ "))?;
    let start = segment.find("KEY FOUND! [ ")? + "KEY FOUND! [ ".len();
    let rest = &segment[start..];
    let end = rest.rfind(" ]")?;
    Some(RecoveredSecret(rest[..end].to_owned()))
}

/// Interprets what `aircrack-ng -w LIST -b BSSID CAPTURE` printed.
pub fn parse_aircrack_audit(output: &str) -> AircrackAudit {
    let segments: Vec<&str> = SEGMENT_RE
        .split(output)
        .map(|segment| {
            segment.trim_matches(|character: char| character == '\t' || character == ' ')
        })
        .filter(|segment| !segment.is_empty())
        .collect();
    let has = |needle: &str| segments.iter().any(|segment| segment.contains(needle));
    let secret = recovered_key(&segments);
    let progress = last_aircrack_progress(output);
    let outcome = if secret.is_some() {
        Some(AuditOutcome::Recovered)
    } else if has("KEY NOT FOUND") || has("Passphrase not in dictionary") {
        Some(AuditOutcome::Exhausted)
    } else if has("No valid WPA handshakes found") || has("Packets contained no EAPOL data") {
        Some(AuditOutcome::NoHandshake)
    } else if has("No matching network found") || has("No networks found") {
        Some(AuditOutcome::TargetMissing)
    } else {
        None
    };
    // Leave out the screen aircrack-ng redraws while it works: it shows the
    // candidate being tested and derived key bytes.
    let tail = segments
        .iter()
        .filter(|segment| {
            ![
                "keys tested",
                "Time left",
                "Current passphrase",
                "Master Key",
                "Transient Key",
                "EAPOL HMAC",
                "KEY FOUND",
            ]
            .iter()
            .any(|noise| segment.contains(noise))
                && !segment
                    .split_whitespace()
                    .all(|word| word.len() == 2 && word.chars().all(|c| c.is_ascii_hexdigit()))
        })
        .map(|segment| strip_terminal_control(segment))
        .filter(|segment| !segment.trim().is_empty())
        .collect::<Vec<_>>();
    // What went wrong is said in an error line, which is not always among
    // the last lines: keep those, then the end of the output.
    let mut explanation: Vec<&str> = Vec::new();
    let errors = tail
        .iter()
        .filter(|segment| segment.to_ascii_lowercase().contains("error"));
    for segment in errors.chain(&tail[tail.len().saturating_sub(4)..]) {
        if !explanation.contains(&segment.as_str()) && explanation.len() < 6 {
            explanation.push(segment);
        }
    }
    let tail = explanation.join(" · ");
    AircrackAudit {
        outcome,
        secret,
        progress,
        tail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE_HANDSHAKE: &str = include_str!("../tests/fixtures/aircrack/table-handshake.txt");
    const TABLE_NO_HANDSHAKE: &str =
        include_str!("../tests/fixtures/aircrack/table-no-handshake.txt");
    const TABLE_PMKID: &str = include_str!("../tests/fixtures/aircrack/table-pmkid.txt");
    const TABLE_TWO_NETWORKS: &str =
        include_str!("../tests/fixtures/aircrack/table-two-networks.txt");
    const TABLE_EMPTY: &str = include_str!("../tests/fixtures/aircrack/table-empty.txt");
    const AUDIT_KEY_FOUND: &str = include_str!("../tests/fixtures/aircrack/audit-key-found.txt");
    const AUDIT_KEY_NOT_FOUND: &str =
        include_str!("../tests/fixtures/aircrack/audit-key-not-found.txt");
    const AUDIT_PMKID_KEY_NOT_FOUND: &str =
        include_str!("../tests/fixtures/aircrack/audit-pmkid-key-not-found.txt");
    const AUDIT_TARGET_MISSING: &str =
        include_str!("../tests/fixtures/aircrack/audit-target-missing.txt");
    const AUDIT_MISSING_DICTIONARY: &str =
        include_str!("../tests/fixtures/aircrack/audit-missing-dictionary.txt");

    #[test]
    fn parses_interfaces_and_default_route() {
        let routes = parse_default_routes("default via 10.0.0.1 dev wlp5s0 proto dhcp\n");
        let active = parse_active_wifi_connections(
            "wlp5s0:wifi:connected\nwlx123:wifi:disconnected\nenp4s0:ethernet:connected\nwlx456:wifi:connecting (configuring)\n",
        );
        let parsed = parse_iw_dev(
            "phy#1\n\tInterface wlx123\n\t\taddr aa:bb:cc:dd:ee:ff\n\t\ttype monitor\n\t\tchannel 36 (5180 MHz)\nphy#0\n\tInterface wlp5s0\n\t\ttype managed\n",
            &routes,
            &active,
        );
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].channel, Some(36));
        assert!(parsed[1].is_default_route);
        assert!(parsed[1].is_active_connection);
        assert!(active.contains("wlx456"));
    }

    #[test]
    fn finds_a_handshake_in_the_real_network_table() {
        assert_eq!(
            handshake_evidence(TABLE_HANDSHAKE, "00:0D:93:EB:B0:8C"),
            HandshakeEvidence::Handshake
        );
        assert_eq!(
            handshake_evidence(TABLE_HANDSHAKE, "00:0d:93:eb:b0:8c"),
            HandshakeEvidence::Handshake
        );
    }

    #[test]
    fn tells_a_missing_handshake_from_a_missing_target() {
        assert_eq!(
            handshake_evidence(TABLE_NO_HANDSHAKE, "00:0B:86:C2:A4:85"),
            HandshakeEvidence::NoHandshake
        );
        assert_eq!(
            handshake_evidence(TABLE_HANDSHAKE, "AA:BB:CC:DD:EE:FF"),
            HandshakeEvidence::TargetAbsent
        );
        assert_eq!(
            handshake_evidence(TABLE_EMPTY, "AA:BB:CC:DD:EE:FF"),
            HandshakeEvidence::TargetAbsent
        );
    }

    #[test]
    fn reads_each_row_of_a_table_with_several_networks() {
        assert_eq!(
            handshake_evidence(TABLE_TWO_NETWORKS, "00:12:BF:77:16:2D"),
            HandshakeEvidence::Pmkid
        );
        assert_eq!(
            handshake_evidence(TABLE_TWO_NETWORKS, "00:14:6C:7E:40:80"),
            HandshakeEvidence::Handshake
        );
        assert_eq!(
            handshake_evidence(TABLE_PMKID, "00:12:BF:77:16:2D"),
            HandshakeEvidence::Pmkid
        );
    }

    #[test]
    fn output_without_a_table_is_inconclusive() {
        assert_eq!(
            handshake_evidence("aircrack-ng: something unexpected\n", "AA:BB:CC:DD:EE:FF"),
            HandshakeEvidence::Inconclusive
        );
        assert_eq!(
            handshake_evidence("", "AA:BB:CC:DD:EE:FF"),
            HandshakeEvidence::Inconclusive
        );
    }

    #[test]
    fn a_network_name_cannot_forge_the_handshake_verdict() {
        let forged = "   #  BSSID              ESSID                     Encryption\n\n   1  AA:BB:CC:DD:EE:FF  WPA (1 handshake)         WPA (0 handshake)\n";
        assert_eq!(
            handshake_evidence(forged, "AA:BB:CC:DD:EE:FF"),
            HandshakeEvidence::NoHandshake
        );
        let other_row = "   1  11:22:33:44:55:66  x  AA:BB:CC:DD:EE:FF  y    WPA (1 handshake)\n   2  AA:BB:CC:DD:EE:FF  target                    Unknown\n";
        assert_eq!(
            handshake_evidence(other_row, "AA:BB:CC:DD:EE:FF"),
            HandshakeEvidence::NoHandshake
        );
    }

    #[test]
    fn parses_a_recovered_key_from_real_output() {
        let parsed = parse_aircrack_audit(AUDIT_KEY_FOUND);
        assert_eq!(parsed.outcome, Some(AuditOutcome::Recovered));
        assert_eq!(
            parsed.secret.as_ref().map(|s| s.0.as_str()),
            Some("biscotte")
        );
        // The last frame, not the first: every candidate was tested.
        let progress = parsed.progress.unwrap();
        assert_eq!(progress.tested, 2294);
        assert_eq!(progress.total, Some(2294));
        assert!((progress.keys_per_second - 5854.04).abs() < 0.001);
        assert!(!parsed.tail.contains("biscotte"));
    }

    #[test]
    fn parses_an_exhausted_dictionary() {
        for output in [AUDIT_KEY_NOT_FOUND, AUDIT_PMKID_KEY_NOT_FOUND] {
            let parsed = parse_aircrack_audit(output);
            assert_eq!(parsed.outcome, Some(AuditOutcome::Exhausted));
            assert!(parsed.secret.is_none());
            assert!(parsed.progress.is_some());
        }
        let progress = parse_aircrack_audit(AUDIT_KEY_NOT_FOUND).progress.unwrap();
        assert_eq!((progress.tested, progress.total), (1, Some(1)));
    }

    #[test]
    fn a_failed_audit_is_not_reported_as_an_exhausted_dictionary() {
        let missing_target = parse_aircrack_audit(AUDIT_TARGET_MISSING);
        assert_eq!(missing_target.outcome, Some(AuditOutcome::TargetMissing));
        assert!(missing_target.progress.is_none());

        let missing_dictionary = parse_aircrack_audit(AUDIT_MISSING_DICTIONARY);
        assert_eq!(missing_dictionary.outcome, None);
        assert!(
            missing_dictionary
                .tail
                .contains("Please specify a dictionary")
        );
        assert!(missing_dictionary.tail.contains("Opening dictionary"));

        let no_handshake = parse_aircrack_audit("Opening x.cap\nNo valid WPA handshakes found.\n");
        assert_eq!(no_handshake.outcome, Some(AuditOutcome::NoHandshake));
        let no_eapol =
            parse_aircrack_audit("Packets contained no EAPOL data; unable to process this AP.\n");
        assert_eq!(no_eapol.outcome, Some(AuditOutcome::NoHandshake));
        assert_eq!(parse_aircrack_audit("").outcome, None);
    }

    #[test]
    fn reads_progress_without_a_known_total() {
        let progress = last_aircrack_progress(
            "[00:00:01] 10 keys tested (100.00 k/s) \x1b[6;7HTime left: --\x1b[4;7H[00:01:17] 415145 keys tested (5423.01 k/s) ",
        )
        .unwrap();
        assert_eq!(progress.tested, 415_145);
        assert_eq!(progress.total, None);
        assert!((progress.keys_per_second - 5423.01).abs() < 0.001);
        assert!(last_aircrack_progress("Reading packets, please wait...").is_none());
    }

    #[test]
    fn keeps_brackets_that_belong_to_the_passphrase() {
        let parsed = parse_aircrack_audit("\x1b[8;28H\x1b[2KKEY FOUND! [ pass ] word ]\n\x1b[11B");
        assert_eq!(
            parsed.secret.as_ref().map(|s| s.0.as_str()),
            Some("pass ] word")
        );
    }

    #[test]
    fn parses_airodump_access_points_only() {
        let csv = "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\r\n02:00:00:00:00:01, x, x, 36, 866, WPA2, CCMP, PSK, -42, 100, 0, 0.0.0.0, 14, Synthetic Test, \r\n\r\nStation MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\r\n02:00:00:00:00:99, x, x, -50, 12, 02:00:00:00:00:01,\r\n";
        let parsed = parse_airodump_csv(csv.as_bytes());
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].essid, "Synthetic Test");
        assert_eq!(count_airodump_stations(csv.as_bytes()), 1);
        assert_eq!(count_airodump_stations(b"BSSID, x\r\n"), 0);
    }

    #[test]
    fn survives_network_names_that_are_not_text() {
        let mut csv = b"BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\r\n".to_vec();
        // Invalid UTF-8 in a name must not hide the other networks.
        csv.extend_from_slice(b"02:00:00:00:00:01, x, x, 1, 54, WPA2, CCMP, PSK, -40, 10, 0, 0.0.0.0, 4, caf\xC0\xAF, \r\n");
        csv.extend_from_slice(b"02:00:00:00:00:02, x, x, 6, 54, WPA2, CCMP, PSK, -50, 9, 0, 0.0.0.0, 9, Cafe, Bar, \r\n");
        csv.extend_from_slice(b"02:00:00:00:00:03, x, x, 11, 54, WPA2, CCMP, PSK, -60, 8, 0, 0.0.0.0, 8, My \"Lab\", \r\n");
        csv.extend_from_slice("02:00:00:00:00:04, x, x, 11, 54, WPA2, CCMP, PSK, -70, 7, 0, 0.0.0.0, 9, evil\u{202E}txt.exe, \r\n".as_bytes());
        csv.extend_from_slice(
            b"02:00:00:00:00:05, x, x, 11, 54, OPN, , , -80, 6, 0, 0.0.0.0, 0, , \r\n",
        );
        let parsed = parse_airodump_csv(&csv);
        assert_eq!(parsed.len(), 5);
        assert!(parsed[0].essid.starts_with("caf"));
        assert_eq!(parsed[1].essid, "Cafe, Bar");
        assert_eq!(parsed[2].essid, "My \"Lab\"");
        assert_eq!(parsed[3].essid, "eviltxt.exe");
        assert_eq!(parsed[4].essid, "<hidden>");
    }

    #[test]
    fn strips_control_and_reordering_characters_from_labels() {
        assert_eq!(sanitize_label(" a\x1b[2Jb\u{202E}c\u{2066}\n "), "a[2Jbc");
        assert_eq!(sanitize_label("Ünïcödé 日本"), "Ünïcödé 日本");
    }
}
