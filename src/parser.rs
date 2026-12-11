use crate::model::{AccessPoint, AuditResult, RecoveredSecret, WirelessInterface};
use anyhow::{Result, bail};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

static BSSID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$").unwrap());
static ANSI_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]").unwrap());
static KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)KEY FOUND!\s*\[\s*(.*?)\s*\]").unwrap());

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

pub fn sanitize_aircrack_output(text: &str) -> String {
    strip_terminal_control(text)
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
            (connection_type == "wifi" && state.starts_with("connected")).then(|| device.to_owned())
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

pub fn parse_airodump_csv(text: &str) -> Vec<AccessPoint> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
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
        let candidate = AccessPoint {
            bssid: bssid.clone(),
            channel,
            privacy: row.get(5).unwrap_or_default().trim().to_owned(),
            cipher: row.get(6).unwrap_or_default().trim().to_owned(),
            authentication: row.get(7).unwrap_or_default().trim().to_owned(),
            power,
            beacons,
            essid: match row.get(13).unwrap_or_default().trim() {
                "" => "<hidden>".to_owned(),
                value => value.to_owned(),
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

pub fn parse_aircrack_output(text: &str) -> AuditResult {
    let clean = strip_terminal_control(text);
    let secret = KEY_RE
        .captures(&clean)
        .and_then(|captures| captures.get(1))
        .map(|value| RecoveredSecret(value.as_str().to_owned()));
    let guesses = Regex::new(r"(?i)([\d,]+)\s+(?:keys|passwords)\s+(?:tested|tried)")
        .unwrap()
        .captures(&clean)
        .and_then(|captures| captures.get(1))
        .and_then(|value| value.as_str().replace(',', "").parse().ok());
    let keys_per_second = Regex::new(r"(?i)([\d,.]+)\s+k/s")
        .unwrap()
        .captures(&clean)
        .and_then(|captures| captures.get(1))
        .and_then(|value| value.as_str().replace(',', "").parse().ok());
    let elapsed_seconds = Regex::new(r"(?i)(?:(\d+)\s*h\s*)?(?:(\d+)\s*m\s*)?(\d+)\s*s")
        .unwrap()
        .captures(&clean)
        .map(|captures| {
            let number = |index| {
                captures
                    .get(index)
                    .and_then(|value| value.as_str().parse::<u64>().ok())
                    .unwrap_or(0)
            };
            number(1) * 3600 + number(2) * 60 + number(3)
        });
    let recovered = secret.is_some();
    let message = if recovered {
        "The supplied dictionary recovered the target passphrase."
    } else if clean
        .to_ascii_lowercase()
        .contains("no valid wpa handshakes found")
    {
        "No valid WPA handshake was found in the capture."
    } else {
        "The passphrase was not present in the supplied dictionary."
    };
    AuditResult {
        recovered,
        secret,
        guesses,
        elapsed_seconds,
        keys_per_second,
        message: message.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_interfaces_and_default_route() {
        let routes = parse_default_routes("default via 10.0.0.1 dev wlp5s0 proto dhcp\n");
        let active = parse_active_wifi_connections(
            "wlp5s0:wifi:connected\nwlx123:wifi:disconnected\nenp4s0:ethernet:connected\n",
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
    }

    #[test]
    fn parses_recovered_key_and_sanitizes_output() {
        let output =
            "415,145 keys tested (5,423.01 k/s)\nKEY FOUND! [ synthetic-fixture ]\n1 m 18 s";
        let parsed = parse_aircrack_output(output);
        assert!(parsed.recovered);
        assert_eq!(
            parsed.secret.as_ref().map(|s| s.0.as_str()),
            Some("synthetic-fixture")
        );
        assert_eq!(parsed.guesses, Some(415_145));
        assert_eq!(parsed.elapsed_seconds, Some(78));
        let sanitized = sanitize_aircrack_output(output);
        assert!(sanitized.contains("synthetic-fixture"));
        assert!(!sanitized.contains("\x1b"));
    }

    #[test]
    fn parses_airodump_access_points_only() {
        let csv = "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\n02:00:00:00:00:01, x, x, 36, 866, WPA2, CCMP, PSK, -42, 100, 0, 0.0.0.0, 14, Synthetic Test,\nStation MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\n";
        let parsed = parse_airodump_csv(csv);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].essid, "Synthetic Test");
    }
}
