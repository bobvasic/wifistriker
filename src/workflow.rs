use crate::command::{binary, format_command, run_owned, run_privileged};
use crate::model::{AccessPoint, AuditResult, Engagement, WirelessInterface};
use crate::parser::{
    parse_active_wifi_connections, parse_aircrack_output, parse_airodump_csv, parse_default_routes,
    parse_iw_dev, redact_aircrack_output, validate_bssid,
};
use crate::store::EngagementStore;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use flate2::read::GzDecoder;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io;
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

fn privileged_command(args: &[String]) -> Result<String> {
    let pkexec = binary("pkexec")?;
    Ok(format_command(
        pkexec.as_os_str(),
        args.iter().map(OsStr::new),
    ))
}

fn run_privileged_logged(
    logs: &mut Vec<String>,
    args: Vec<String>,
    accepted: &[i32],
) -> Result<()> {
    logs.push(format!("$ {}", privileged_command(&args)?));
    run_privileged(args, accepted)?;
    Ok(())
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
        run_privileged_logged(
            &mut logs,
            vec![
                nmcli,
                "device".into(),
                "set".into(),
                interface.clone(),
                "managed".into(),
                "no".into(),
            ],
            &[0],
        )?;
        run_privileged_logged(
            &mut logs,
            vec![
                ip.clone(),
                "link".into(),
                "set".into(),
                interface.clone(),
                "down".into(),
            ],
            &[0],
        )?;
        run_privileged_logged(
            &mut logs,
            vec![
                iw,
                "dev".into(),
                interface.clone(),
                "set".into(),
                "type".into(),
                "monitor".into(),
            ],
            &[0],
        )?;
        run_privileged_logged(
            &mut logs,
            vec![
                ip,
                "link".into(),
                "set".into(),
                interface.clone(),
                "up".into(),
            ],
            &[0],
        )?;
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
    let commands = vec![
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
    ];
    let mut logs = Vec::new();
    let mut errors = Vec::new();
    for command in commands {
        if let Err(error) = run_privileged_logged(&mut logs, command, &[0]) {
            errors.push(error.to_string());
        }
    }
    engagement.add_event(
        "interface_restore",
        if errors.is_empty() {
            "completed".to_owned()
        } else {
            format!("completed with {} error(s)", errors.len())
        },
    );
    store.save(engagement)?;
    if !errors.is_empty() {
        bail!("{}", errors.join("; "));
    }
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
    let mut logs = Vec::new();
    run_privileged_logged(&mut logs, args, &[0, 124, 130])?;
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
    let args = vec![
        binary("timeout")?.display().to_string(),
        "--signal=INT".into(),
        duration.to_string(),
        binary("airodump-ng")?.display().to_string(),
        "--bssid".into(),
        bssid,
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
    let mut logs = Vec::new();
    run_privileged_logged(&mut logs, args, &[0, 124, 130])?;
    let captures = matching_files(&engagement.workspace, prefix.file_name().unwrap(), ".cap")?;
    if captures.is_empty() {
        bail!("capture completed without a .cap file");
    }
    engagement.capture_prefix = Some(prefix);
    engagement.add_event(
        "passive_capture",
        format!("{duration}s; {} capture file(s)", captures.len()),
    );
    store.save(engagement)?;
    Ok(WorkflowOutput {
        value: captures,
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
    let args = vec![
        "-w".into(),
        prepared.display().to_string(),
        "-b".into(),
        bssid,
        capture.display().to_string(),
    ];
    let command_display = format_command(aircrack.as_os_str(), args.iter().map(OsStr::new));
    let output = run_owned(aircrack, args, &[0, 1]);
    let output = output?;
    let result = parse_aircrack_output(&output.combined());
    engagement.audit_recovered = Some(result.recovered);
    engagement.audit_guesses = result.guesses;
    engagement.audit_elapsed_seconds = result.elapsed_seconds;
    engagement.add_event(
        "offline_dictionary_audit",
        if result.recovered {
            "passphrase recovered; value not persisted".to_owned()
        } else {
            result.message.clone()
        },
    );
    store.save(engagement)?;
    let mut logs = vec![format!("$ {command_display}")];
    logs.extend(
        redact_aircrack_output(&output.combined())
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
