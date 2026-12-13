use crate::command::{
    binary, format_command, privileged_helper, run_owned, run_privileged, run_privileged_helper,
    run_privileged_script, shell_quote,
};
use crate::model::{AccessPoint, AuditResult, CaptureValidation, Engagement, WirelessInterface};
use crate::parser::{
    parse_active_wifi_connections, parse_aircrack_output, parse_airodump_csv, parse_default_routes,
    parse_iw_dev, sanitize_aircrack_output, validate_bssid,
};
use crate::store::EngagementStore;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

struct RemoveOnDrop(Option<PathBuf>);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

#[derive(Debug)]
pub struct WorkflowOutput<T> {
    pub value: T,
    pub logs: Vec<String>,
}

pub fn inventory() -> Result<WorkflowOutput<Vec<WirelessInterface>>> {
    let ip = binary("ip")?;
    let iw = binary("iw")?;
    let nmcli = binary("nmcli")?;
    let routes = run_owned(
        ip.clone(),
        vec!["route".into(), "show".into(), "default".into()],
        &[0],
    )?;
    let devices = run_owned(iw.clone(), vec!["dev".into()], &[0])?;
    let connections = run_owned(
        nmcli.clone(),
        vec![
            "-t".into(),
            "-f".into(),
            "DEVICE,TYPE,STATE".into(),
            "device".into(),
            "status".into(),
        ],
        &[0],
    )?;
    Ok(WorkflowOutput {
        value: parse_iw_dev(
            &devices.stdout,
            &parse_default_routes(&routes.stdout),
            &parse_active_wifi_connections(&connections.stdout),
        ),
        logs: vec![
            format!("$ {} route show default", ip.display()),
            format!("$ {} dev", iw.display()),
            format!(
                "$ {} -t -f DEVICE,TYPE,STATE device status",
                nmcli.display()
            ),
        ],
    })
}

fn privileged_display(args: &[String]) -> String {
    if std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                let rest = line.strip_prefix("Uid:")?;
                rest.split_whitespace().next().map(|uid| uid == "0")
            })
        })
        .unwrap_or(false)
    {
        return format_command(
            OsStr::new("sh"),
            [
                OsStr::new("-c"),
                OsStr::new(&format_command(
                    OsStr::new(&args[0]),
                    args[1..].iter().map(OsStr::new),
                )),
            ],
        );
    }
    // Keep logs explicit without depending on runtime sudo cache state.
    format!(
        "# privileged: {}",
        format_command(OsStr::new(&args[0]), args[1..].iter().map(OsStr::new))
    )
}

fn run_privileged_logged(
    logs: &mut Vec<String>,
    args: Vec<String>,
    accepted: &[i32],
) -> Result<()> {
    logs.push(format!("$ {}", privileged_display(&args)));
    run_privileged(args, accepted)?;
    Ok(())
}

fn run_privileged_batch(
    logs: &mut Vec<String>,
    commands: Vec<Vec<String>>,
    accepted: &[i32],
) -> Result<()> {
    if commands.is_empty() {
        return Ok(());
    }
    for command in &commands {
        logs.push(format!("$ {}", privileged_display(command)));
    }
    let script = commands
        .iter()
        .map(|command| {
            command
                .iter()
                .map(|arg| shell_quote(arg))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join(" && ");
    run_privileged_script(&script, accepted).map(|_| ())
}

fn run_privileged_best_effort_batch(
    logs: &mut Vec<String>,
    commands: Vec<Vec<String>>,
) -> Result<()> {
    if commands.is_empty() {
        return Ok(());
    }
    for command in &commands {
        logs.push(format!("$ {}", privileged_display(command)));
    }
    let operations = commands
        .iter()
        .map(|command| {
            format!(
                "{} || status=1",
                command
                    .iter()
                    .map(|arg| shell_quote(arg))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    let script = format!("status=0; {operations}; exit \"$status\"");
    run_privileged_script(&script, &[0]).map(|_| ())
}

fn rfkill_unblock_commands(interface: &str) -> Result<Vec<Vec<String>>> {
    let directory = Path::new("/sys/class/net").join(interface).join("phy80211");
    let Ok(entries) = fs::read_dir(directory) else {
        return Ok(Vec::new());
    };
    let mut commands = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("rfkill") {
            continue;
        }
        let path = entry.path();
        if fs::read_to_string(path.join("hard"))?.trim() == "1" {
            bail!(
                "{interface} is hardware-blocked; enable the physical Wi-Fi switch before scanning"
            );
        }
        if fs::read_to_string(path.join("soft"))?.trim() == "1" {
            let index = fs::read_to_string(path.join("index"))?.trim().to_owned();
            commands.push(vec![
                binary("rfkill")?.display().to_string(),
                "unblock".into(),
                index,
            ]);
        }
    }
    Ok(commands)
}

pub fn enable_monitor_mode(
    engagement: &mut Engagement,
    store: &EngagementStore,
) -> Result<WorkflowOutput<()>> {
    let interface = engagement
        .interface
        .clone()
        .context("select a wireless interface first")?;
    let ip = binary("ip")?.display().to_string();
    let iw = binary("iw")?.display().to_string();
    let nmcli = binary("nmcli")?.display().to_string();
    let mut logs = Vec::new();
    let current_inventory = inventory()?;
    logs.extend(current_inventory.logs);
    let current_interface = current_inventory
        .value
        .iter()
        .find(|candidate| candidate.name == interface)
        .context("selected wireless interface is no longer present")?;
    if current_interface.is_default_route || current_interface.is_active_connection {
        bail!(
            "{} is now carrying live connectivity; monitor-mode transition refused",
            interface
        );
    }
    let transition = (|| {
        if privileged_helper().is_some() {
            logs.push(format!(
                "$ # scoped helper: monitor-start {}",
                shell_quote(&interface)
            ));
            run_privileged_helper(vec!["monitor-start".into(), interface.clone()], &[0])?;
        } else {
            let mut commands = vec![vec![
                nmcli,
                "device".into(),
                "set".into(),
                interface.clone(),
                "managed".into(),
                "no".into(),
            ]];
            commands.extend(rfkill_unblock_commands(&interface)?);
            commands.extend([
                vec![
                    ip.clone(),
                    "link".into(),
                    "set".into(),
                    interface.clone(),
                    "down".into(),
                ],
                vec![
                    iw,
                    "dev".into(),
                    interface.clone(),
                    "set".into(),
                    "type".into(),
                    "monitor".into(),
                ],
                vec![
                    ip,
                    "link".into(),
                    "set".into(),
                    interface.clone(),
                    "up".into(),
                ],
            ]);
            run_privileged_batch(&mut logs, commands, &[0])?;
        }

        let verified = inventory()?
            .value
            .into_iter()
            .find(|candidate| candidate.name == interface)
            .context("wireless interface disappeared during monitor-mode transition")?;
        if verified.mode != "monitor" {
            bail!(
                "monitor-mode verification failed for {interface}: interface type is {}",
                verified.mode
            );
        }
        Ok::<(), anyhow::Error>(())
    })();
    if let Err(error) = transition {
        let _ = restore_interface(engagement, store);
        return Err(error.context("monitor-mode transition failed; restoration was attempted"));
    }
    engagement.add_event("monitor_mode_enabled", &interface);
    store.save(engagement)?;
    Ok(WorkflowOutput { value: (), logs })
}

pub fn restore_interface(
    engagement: &mut Engagement,
    store: &EngagementStore,
) -> Result<WorkflowOutput<()>> {
    let interface = engagement
        .interface
        .clone()
        .context("no selected interface to restore")?;
    if privileged_helper().is_some() {
        let mut logs = vec![format!(
            "$ # scoped helper: monitor-stop {}",
            shell_quote(&interface)
        )];
        run_privileged_helper(vec!["monitor-stop".into(), interface.clone()], &[0])?;
        engagement.add_event("interface_restore", "completed");
        store.save(engagement)?;
        logs.push(format!("Restored {interface} to managed mode."));
        return Ok(WorkflowOutput { value: (), logs });
    }

    let mut commands = rfkill_unblock_commands(&interface)?;
    commands.extend([
        vec![
            binary("ip")?.display().to_string(),
            "link".into(),
            "set".into(),
            interface.clone(),
            "down".into(),
        ],
        vec![
            binary("iw")?.display().to_string(),
            "dev".into(),
            interface.clone(),
            "set".into(),
            "type".into(),
            "managed".into(),
        ],
        vec![
            binary("ip")?.display().to_string(),
            "link".into(),
            "set".into(),
            interface.clone(),
            "up".into(),
        ],
        vec![
            binary("nmcli")?.display().to_string(),
            "device".into(),
            "set".into(),
            interface,
            "managed".into(),
            "yes".into(),
        ],
    ]);
    let mut logs = Vec::new();
    let restore = run_privileged_best_effort_batch(&mut logs, commands);
    engagement.add_event(
        "interface_restore",
        if restore.is_ok() {
            "completed".to_owned()
        } else {
            "completed with one or more errors".to_owned()
        },
    );
    store.save(engagement)?;
    restore?;
    Ok(WorkflowOutput { value: (), logs })
}

pub fn passive_scan(
    engagement: &mut Engagement,
    store: &EngagementStore,
    duration_seconds: u64,
) -> Result<WorkflowOutput<Vec<AccessPoint>>> {
    let interface = engagement
        .interface
        .clone()
        .context("select an interface first")?;
    let duration = duration_seconds.clamp(15, 900);
    let prefix = engagement
        .workspace
        .join(format!("scan-{}", Utc::now().format("%Y%m%dT%H%M%SZ")));
    let mut logs = Vec::new();
    if privileged_helper().is_some() {
        logs.push(format!(
            "$ # scoped helper: scan {} {} {}",
            shell_quote(&interface),
            duration,
            shell_quote(&prefix.display().to_string())
        ));
        run_privileged_helper(
            vec![
                "scan".into(),
                interface,
                duration.to_string(),
                prefix.display().to_string(),
            ],
            &[0, 124, 130],
        )?;
    } else {
        let args = vec![
            binary("timeout")?.display().to_string(),
            "--signal=INT".into(),
            duration.to_string(),
            binary("airodump-ng")?.display().to_string(),
            "--band".into(),
            "abg".into(),
            "--write-interval".into(),
            "1".into(),
            "--write".into(),
            prefix.display().to_string(),
            "--output-format".into(),
            "csv".into(),
            interface,
        ];
        run_privileged_logged(&mut logs, args, &[0, 124, 130])?;
    }
    let csv = matching_files(&engagement.workspace, prefix.file_name().unwrap(), ".csv")?
        .pop()
        .context("discovery completed without an airodump CSV file")?;
    let access_points = parse_airodump_csv(&fs::read_to_string(csv)?);
    engagement.scan_prefix = Some(prefix);
    engagement.add_event(
        "passive_discovery",
        format!("{duration}s; {} APs", access_points.len()),
    );
    store.save(engagement)?;
    logs.push(format!(
        "Passive discovery found {} AP(s).",
        access_points.len()
    ));
    Ok(WorkflowOutput {
        value: access_points,
        logs,
    })
}

pub fn capture_handshake(
    engagement: &mut Engagement,
    store: &EngagementStore,
    duration_seconds: u64,
) -> Result<WorkflowOutput<Vec<PathBuf>>> {
    let interface = engagement
        .interface
        .clone()
        .context("select an interface first")?;
    let bssid = validate_bssid(
        engagement
            .target_bssid
            .as_deref()
            .context("select a discovered target first")?,
    )?;
    let channel = engagement
        .target_channel
        .context("target channel is missing")?;
    let duration = duration_seconds.clamp(30, 7200);
    let prefix = engagement
        .workspace
        .join(format!("capture-{}", Utc::now().format("%Y%m%dT%H%M%SZ")));
    let mut logs = Vec::new();
    if privileged_helper().is_some() {
        logs.push(format!(
            "$ # scoped helper: capture {} {} {} {} {}",
            shell_quote(&interface),
            duration,
            bssid,
            channel,
            shell_quote(&prefix.display().to_string())
        ));
        run_privileged_helper(
            vec![
                "capture".into(),
                interface,
                duration.to_string(),
                bssid.clone(),
                channel.to_string(),
                prefix.display().to_string(),
            ],
            &[0, 124, 130],
        )?;
    } else {
        let args = vec![
            binary("timeout")?.display().to_string(),
            "--signal=INT".into(),
            duration.to_string(),
            binary("airodump-ng")?.display().to_string(),
            "--bssid".into(),
            bssid.clone(),
            "--channel".into(),
            channel.to_string(),
            "--write-interval".into(),
            "1".into(),
            "--write".into(),
            prefix.display().to_string(),
            "--output-format".into(),
            "pcap,csv".into(),
            interface,
        ];
        run_privileged_logged(&mut logs, args, &[0, 124, 130])?;
    }
    let captures = matching_files(&engagement.workspace, prefix.file_name().unwrap(), ".cap")?;
    if captures.is_empty() {
        bail!("capture completed without a .cap file");
    }
    let latest = captures
        .last()
        .context("capture list was unexpectedly empty")?;
    let metadata = fs::metadata(latest)?;
    let size = metadata.len();
    let hash = sha256_file(latest)?;

    engagement.capture_prefix = Some(prefix);
    engagement.capture_sha256 = Some(hash.clone());
    engagement.capture_bytes = Some(size);
    engagement.capture_validation_message =
        Some("Capture saved; handshake validation pending.".to_owned());
    engagement.capture_handshake_validated = None;
    engagement.add_event(
        "passive_capture",
        format!(
            "{duration}s; {} capture file(s); latest {} ({} bytes, sha256 {})",
            captures.len(),
            latest.display(),
            size,
            short_hash(&hash)
        ),
    );
    store.save(engagement)?;
    logs.push(format!(
        "Saved capture {} ({} bytes, sha256 {}).",
        latest.display(),
        size,
        short_hash(&hash)
    ));
    Ok(WorkflowOutput {
        value: captures,
        logs,
    })
}

pub fn validate_capture(
    engagement: &mut Engagement,
    store: &EngagementStore,
    capture: &Path,
) -> Result<WorkflowOutput<CaptureValidation>> {
    let bssid = validate_bssid(
        engagement
            .target_bssid
            .as_deref()
            .context("select a target first")?,
    )?;
    if !capture.is_file() {
        bail!("capture does not exist: {}", capture.display());
    }
    let metadata = fs::metadata(capture)?;
    let hash = sha256_file(capture)?;

    // Use an empty dictionary so aircrack exits quickly while still reporting handshake presence.
    let empty_wordlist = engagement.workspace.join(".handshake-check.txt");
    fs::write(&empty_wordlist, b"wifistriker-handshake-check\n")?;
    let _cleanup = RemoveOnDrop(Some(empty_wordlist.clone()));

    let timeout = binary("timeout")?;
    let aircrack = binary("aircrack-ng")?;
    let args = vec![
        "--signal=KILL".into(),
        "15s".into(),
        aircrack.display().to_string(),
        "-a".into(),
        "2".into(),
        "-w".into(),
        empty_wordlist.display().to_string(),
        "-b".into(),
        bssid,
        capture.display().to_string(),
    ];
    let command_display = format_command(timeout.as_os_str(), args.iter().map(OsStr::new));
    let output = run_owned(timeout, args, &[0, 1, 124, 137])?;
    let clean = sanitize_aircrack_output(&output.combined());
    let lower = clean.to_ascii_lowercase();
    let no_handshake = lower.contains("no valid wpa handshakes found")
        || lower.contains("0 handshake")
        || lower.contains("0 potential targets")
        || lower.contains("no networks found");
    let handshake_detected = !no_handshake
        && (lower.contains("1 handshake")
            || lower.contains("handshake)")
            || (lower.contains("handshake") && lower.contains("wpa")));
    let inconclusive = !handshake_detected && !no_handshake;
    let message = if handshake_detected {
        "Valid WPA handshake/EAPOL exchange detected in capture.".to_owned()
    } else if no_handshake {
        "No valid WPA handshake was found in the selected capture.".to_owned()
    } else {
        "Handshake validation inconclusive; review the capture manually before auditing.".to_owned()
    };
    let validation = CaptureValidation {
        checked_at: Some(Utc::now()),
        handshake_detected,
        message: message.clone(),
        capture_path: Some(capture.to_owned()),
        capture_bytes: Some(metadata.len()),
        capture_sha256: Some(hash.clone()),
    };
    engagement.capture_sha256 = Some(hash.clone());
    engagement.capture_bytes = Some(metadata.len());
    engagement.capture_handshake_validated = if inconclusive {
        None
    } else {
        Some(handshake_detected)
    };
    engagement.capture_validation_message = Some(message.clone());
    engagement.add_event(
        "capture_validated",
        format!(
            "{}; {} bytes; sha256 {}",
            if handshake_detected {
                "handshake detected"
            } else {
                "no handshake detected"
            },
            metadata.len(),
            short_hash(&hash)
        ),
    );
    store.save(engagement)?;
    let mut logs = vec![format!("$ {command_display}")];
    logs.push(message.clone());
    logs.push(format!(
        "Capture: {} ({} bytes, sha256 {})",
        capture.display(),
        metadata.len(),
        short_hash(&hash)
    ));
    Ok(WorkflowOutput {
        value: validation,
        logs,
    })
}

pub fn audit(
    engagement: &mut Engagement,
    store: &EngagementStore,
    capture: &Path,
    wordlist: &Path,
) -> Result<WorkflowOutput<AuditResult>> {
    let bssid = validate_bssid(
        engagement
            .target_bssid
            .as_deref()
            .context("select a target first")?,
    )?;
    if !capture.is_file() {
        bail!("capture does not exist: {}", capture.display());
    }
    if !wordlist.is_file() {
        bail!("wordlist does not exist: {}", wordlist.display());
    }
    let mut temporary_wordlist = RemoveOnDrop(None);
    let prepared = if wordlist.extension() == Some(OsStr::new("gz")) {
        let path = engagement.workspace.join(".wordlist.txt");
        let source = fs::File::open(wordlist)?;
        let mut decoder = GzDecoder::new(source);
        let mut target = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        io::copy(&mut decoder, &mut target)?;
        temporary_wordlist.0 = Some(path.clone());
        path
    } else {
        wordlist.to_owned()
    };
    let aircrack = binary("aircrack-ng")?;
    let tool_version = aircrack_version(&aircrack).ok();
    let args = vec![
        "-w".into(),
        prepared.display().to_string(),
        "-b".into(),
        bssid,
        capture.display().to_string(),
    ];
    let command_display = format_command(aircrack.as_os_str(), args.iter().map(OsStr::new));
    let output = run_owned(aircrack, args, &[0, 1])?;
    let combined = output.combined();
    let result = parse_aircrack_output(&combined);
    let capture_hash = sha256_file(capture).ok();
    let capture_bytes = fs::metadata(capture).ok().map(|m| m.len());

    engagement.audit_capture_path = Some(capture.to_owned());
    engagement.capture_sha256 = capture_hash;
    engagement.capture_bytes = capture_bytes;
    engagement.capture_handshake_validated = Some(
        !combined
            .to_ascii_lowercase()
            .contains("no valid wpa handshakes found"),
    );
    engagement.capture_validation_message =
        Some(if engagement.capture_handshake_validated == Some(false) {
            "No valid WPA handshake was found in the selected capture.".to_owned()
        } else {
            "Capture used for offline audit.".to_owned()
        });
    engagement.audit_tool_version = tool_version.clone();
    engagement.audit_recovered = Some(result.recovered);
    engagement.audit_recovered_secret = result.secret.as_ref().map(|s| s.0.clone());
    engagement.audit_guesses = result.guesses;
    engagement.audit_elapsed_seconds = result.elapsed_seconds;
    engagement.audit_keys_per_second = result.keys_per_second;
    engagement.audit_outcome = Some(result.message.clone());
    engagement.add_event(
        "offline_dictionary_audit",
        format!(
            "{}{}",
            result.message,
            tool_version
                .as_ref()
                .map(|v| format!("; {v}"))
                .unwrap_or_default()
        ),
    );
    store.save(engagement)?;
    let mut logs = vec![format!("$ {command_display}")];
    if let Some(version) = tool_version {
        logs.push(format!("Tool: {version}"));
    }
    logs.extend(
        sanitize_aircrack_output(&combined)
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_owned),
    );
    Ok(WorkflowOutput {
        value: result,
        logs,
    })
}

fn matching_files(directory: &Path, prefix: &OsStr, suffix: &str) -> Result<Vec<PathBuf>> {
    let prefix = prefix.to_string_lossy();
    let mut paths = fs::read_dir(directory)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name().is_some_and(|name| {
                let name = name.to_string_lossy();
                name.starts_with(prefix.as_ref()) && name.ends_with(suffix)
            })
        })
        .collect::<Vec<_>>();
    paths.sort();
    Ok(paths)
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let mut out = String::with_capacity(64);
    for byte in hasher.finalize() {
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

fn short_hash(hash: &str) -> &str {
    hash.get(..12).unwrap_or(hash)
}

fn aircrack_version(aircrack: &Path) -> Result<String> {
    let output = run_owned(aircrack.to_path_buf(), vec!["--help".into()], &[0])?;
    let combined = sanitize_aircrack_output(&output.combined());
    let line = combined
        .lines()
        .find(|line| line.to_ascii_lowercase().contains("aircrack"))
        .unwrap_or("aircrack-ng")
        .trim();
    Ok(line.chars().take(120).collect())
}
