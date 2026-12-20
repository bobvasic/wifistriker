use crate::command::{CancelToken, HELPER_ADAPTER_IN_USE, Invocation, RunOutput, Stopped, System};
use crate::model::{
    AccessPoint, AuditOutcome, AuditResult, CaptureValidation, Engagement, HandshakeEvidence,
    WirelessInterface,
};
use crate::parser::{
    count_airodump_stations, handshake_evidence, last_aircrack_progress,
    parse_active_wifi_connections, parse_aircrack_audit, parse_airodump_csv, parse_default_routes,
    parse_iw_dev, strip_terminal_control, validate_bssid,
};
use crate::store::EngagementStore;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// Read-only queries (`ip`, `iw`, `nmcli`, `aircrack-ng --help`).
const QUERY_LIMIT: Duration = Duration::from_secs(20);
/// Switching an adapter is quick; the allowance covers a pkexec prompt.
const MONITOR_LIMIT: Duration = Duration::from_secs(120);
/// After its input closes the helper stops airodump-ng (escalating after 15
/// seconds) and starts copying the recording into the workspace. A copy that
/// is still advancing when this time is up is waited for.
const SESSION_STOP_GRACE: Duration = if cfg!(test) {
    Duration::from_secs(3)
} else {
    Duration::from_secs(60)
};
/// The helper times the session itself; this only catches a helper that hangs.
const SESSION_MARGIN: Duration = Duration::from_secs(120);
/// How often the workspace is checked for the recording arriving in it.
const DELIVERY_CHECK: Duration = if cfg!(test) {
    Duration::from_millis(100)
} else {
    Duration::from_secs(1)
};
const VALIDATION_LIMIT: Duration = Duration::from_secs(180);
const LIVE_CHECK_LIMIT: Duration = Duration::from_secs(30);
const LIVE_REFRESH: Duration = Duration::from_secs(2);
/// How soon a running capture is first inspected for a handshake, and the
/// shortest pause between inspections after that.
const FIRST_HANDSHAKE_CHECK: Duration = if cfg!(test) {
    Duration::from_millis(100)
} else {
    Duration::from_secs(4)
};
const HANDSHAKE_CHECK_PAUSE: Duration = if cfg!(test) {
    Duration::from_millis(200)
} else {
    Duration::from_secs(5)
};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What a running task wants the interface to show. The task writes it; the
/// interface only reads it, so drawing never touches the disk.
#[derive(Clone, Debug, Default)]
pub struct Progress(Arc<Mutex<ProgressState>>);

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProgressState {
    pub note: String,
    /// The completed share of the work, when the task itself knows it.
    pub ratio: Option<f64>,
    /// The networks a running discovery has seen so far, for its radar.
    pub networks: Arc<Vec<AccessPoint>>,
    stage: Option<Stage>,
}

/// One part of a task that does several things in turn.
#[derive(Clone, Debug, Default, PartialEq)]
struct Stage {
    label: String,
    /// The share of the whole task done before this part began.
    start: f64,
    /// The share of the whole task this part makes up.
    share: f64,
}

impl Progress {
    pub fn set(&self, note: impl Into<String>) {
        lock(&self.0).note = note.into();
    }

    /// Begins one part of a task made of several. Until the next part
    /// begins, notes are shown after `label`, and ratios count within this
    /// part's `share` of the whole.
    pub fn set_stage(&self, label: impl Into<String>, start: f64, share: f64) {
        *lock(&self.0) = ProgressState {
            stage: Some(Stage {
                label: label.into(),
                start,
                share,
            }),
            ..ProgressState::default()
        };
    }

    pub fn set_ratio(&self, ratio: Option<f64>) {
        lock(&self.0).ratio = ratio.map(|value| value.clamp(0.0, 1.0));
    }

    pub fn set_networks(&self, networks: Vec<AccessPoint>) {
        lock(&self.0).networks = Arc::new(networks);
    }

    pub fn snapshot(&self) -> ProgressState {
        let mut state = lock(&self.0).clone();
        if let Some(stage) = state.stage.take() {
            state.note = if state.note.is_empty() {
                stage.label
            } else {
                format!("{} · {}", stage.label, state.note)
            };
            let done = stage.start + stage.share * state.ratio.unwrap_or(0.0);
            state.ratio = Some(done.clamp(0.0, 1.0));
        }
        state
    }
}

/// The adapter this session has switched to monitor mode. It is shared with
/// background tasks so that leaving the program restores the adapter no
/// matter which step was running.
#[derive(Clone, Debug, Default)]
pub struct MonitorState(Arc<Mutex<Option<String>>>);

impl MonitorState {
    pub fn get(&self) -> Option<String> {
        lock(&self.0).clone()
    }

    pub fn set(&self, interface: Option<String>) {
        *lock(&self.0) = interface;
    }
}

/// Everything a background task needs besides the engagement itself.
#[derive(Debug)]
pub struct TaskContext {
    pub system: System,
    pub store: EngagementStore,
    pub cancel: CancelToken,
    pub progress: Progress,
    pub monitor: MonitorState,
    /// Lines for the activity log. They are kept when the task fails.
    pub logs: Vec<String>,
}

struct RemoveOnDrop(Option<PathBuf>);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_file(path);
        }
    }
}

fn run_logged(context: &mut TaskContext, invocation: &Invocation) -> Result<RunOutput> {
    context.logs.push(format!("$ {}", invocation.display()));
    invocation.run(&context.cancel)
}

/// Runs a short helper action. It is not interruptible: an adapter must not
/// be left halfway between two modes.
fn run_helper(context: &mut TaskContext, arguments: &[&str]) -> Result<RunOutput> {
    let invocation = context.system.helper(arguments)?.time_limit(MONITOR_LIMIT);
    context.logs.push(format!("$ {}", invocation.display()));
    invocation
        .run(&CancelToken::new())
        .map_err(|error| context.system.explain_helper_failure(error))
}

pub fn inventory(context: &mut TaskContext) -> Result<Vec<WirelessInterface>> {
    let ip = context.system.tool("ip")?;
    let iw = context.system.tool("iw")?;
    let nmcli = context.system.tool("nmcli")?;
    let routes = run_logged(
        context,
        &Invocation::new(ip)
            .args(["route", "show", "default"])
            .time_limit(QUERY_LIMIT),
    )?;
    let devices = run_logged(
        context,
        &Invocation::new(iw).arg("dev").time_limit(QUERY_LIMIT),
    )?;
    let connections = run_logged(
        context,
        &Invocation::new(nmcli)
            .args(["-t", "-f", "DEVICE,TYPE,STATE", "device", "status"])
            .time_limit(QUERY_LIMIT),
    )?;
    Ok(parse_iw_dev(
        &devices.stdout,
        &parse_default_routes(&routes.stdout),
        &parse_active_wifi_connections(&connections.stdout),
    ))
}

/// Makes sure the selected adapter is in monitor mode, switching it if
/// needed. The helper refuses an adapter that carries a live connection.
pub fn ensure_monitor_mode(context: &mut TaskContext, engagement: &mut Engagement) -> Result<()> {
    let interface = engagement
        .interface
        .clone()
        .context("select a wireless interface first")?;
    let current = inventory(context)?
        .into_iter()
        .find(|candidate| candidate.name == interface)
        .context("the selected wireless interface is no longer present")?;
    if current.mode == "monitor" && context.monitor.get().as_deref() == Some(interface.as_str()) {
        return Ok(());
    }
    if current.is_default_route || current.is_active_connection {
        bail!("{interface} is now carrying live connectivity; monitor-mode transition refused");
    }

    // From here on the adapter may be left partly switched, so leaving the
    // program has to restore it.
    context.monitor.set(Some(interface.clone()));
    context
        .progress
        .set(format!("Switching {interface} to monitor mode."));
    let transition = (|| -> Result<()> {
        run_helper(context, &["monitor-start", &interface])?;
        let verified = inventory(context)?
            .into_iter()
            .find(|candidate| candidate.name == interface)
            .context("the wireless interface disappeared during the monitor-mode transition")?;
        if verified.mode != "monitor" {
            bail!(
                "monitor-mode verification failed for {interface}: interface type is {}",
                verified.mode
            );
        }
        Ok(())
    })();
    if let Err(error) = transition {
        return Err(error.context(match restore_interface(context, &interface) {
            Ok(Restoration::Restored) => "monitor-mode transition failed; the adapter was restored",
            Ok(Restoration::InUse) => {
                "monitor-mode transition failed; the adapter is in normal use and was left as it is"
            }
            Err(_) => "monitor-mode transition failed and the adapter could not be restored",
        }));
    }
    engagement.add_event("monitor_mode_enabled", &interface);
    context.store.save(engagement)?;
    Ok(())
}

/// How a request to hand an adapter back ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restoration {
    /// The adapter was returned to managed mode and to NetworkManager.
    Restored,
    /// The adapter had already left monitor mode and carries a connection.
    /// Nothing was changed, and nothing is left for this session to undo.
    InUse,
}

/// Returns `interface` to managed mode and to NetworkManager. The helper
/// refuses an adapter that is not in monitor mode and carries a connection;
/// such an adapter needs no restoring, so the session stops tracking it.
pub fn restore_interface(context: &mut TaskContext, interface: &str) -> Result<Restoration> {
    let restoration = match run_helper(context, &["monitor-stop", interface]) {
        Ok(_) => Restoration::Restored,
        Err(error) if format!("{error:#}").contains(HELPER_ADAPTER_IN_USE) => Restoration::InUse,
        Err(error) => return Err(error),
    };
    if context.monitor.get().as_deref() == Some(interface) {
        context.monitor.set(None);
    }
    context.logs.push(match restoration {
        Restoration::Restored => format!("Restored {interface} to managed mode."),
        Restoration::InUse => format!(
            "{interface} is no longer in monitor mode and carries a connection; nothing to restore."
        ),
    });
    Ok(restoration)
}

/// Files of the running session that the helper has made readable.
#[derive(Debug, Default)]
struct LiveFiles {
    csv: Option<PathBuf>,
    capture: Option<PathBuf>,
}

impl LiveFiles {
    fn read(stdout: &str) -> Self {
        let mut files = Self::default();
        for path in stdout
            .lines()
            .filter_map(|line| line.strip_prefix("live "))
            .map(PathBuf::from)
        {
            match path.extension().and_then(OsStr::to_str) {
                Some("csv") => files.csv = Some(path),
                Some("cap") => files.capture = Some(path),
                _ => {}
            }
        }
        files
    }
}

#[derive(Debug)]
struct SessionSummary {
    elapsed: Duration,
    stopped_by_operator: bool,
    stopped_by_task: bool,
}

/// The combined size of the files in the workspace that carry `prefix`.
fn delivered_bytes(prefix: &Path) -> u64 {
    let (Some(directory), Some(name)) =
        (prefix.parent(), prefix.file_name().and_then(OsStr::to_str))
    else {
        return 0;
    };
    fs::read_dir(directory).map_or(0, |entries| {
        entries
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(name))
            .filter_map(|entry| entry.metadata().ok())
            .map(|data| data.len())
            .sum()
    })
}

/// Runs a helper recording session (scan or capture) that names its files
/// after `prefix`. `watch` is called about every two seconds with the live
/// files; it returns `true` to end the session early. The recording is kept
/// however the session ends.
fn run_session(
    context: &mut TaskContext,
    arguments: &[&str],
    duration: u64,
    prefix: &Path,
    watch: &mut dyn FnMut(&LiveFiles, Duration) -> bool,
) -> Result<SessionSummary> {
    let invocation = context
        .system
        .helper(arguments)?
        .stop_by_closing_stdin(SESSION_STOP_GRACE)
        .time_limit(Duration::from_secs(duration) + SESSION_MARGIN);
    context.logs.push(format!("$ {}", invocation.display()));
    let operator = context.cancel.clone();
    let progress = context.progress.clone();
    let session = CancelToken::new();
    let started = Instant::now();
    let mut last_watch: Option<Instant> = None;
    let mut stopped_by_task = false;
    let mut delivered = 0_u64;
    let mut last_delivery_check: Option<Instant> = None;
    let output = invocation
        .run_observed(&session, &mut |live| {
            // When the session ends, the helper copies the recording into
            // the workspace. A large one takes a while: as long as it keeps
            // arriving, the helper is at work, neither late nor stuck.
            if last_delivery_check.is_none_or(|at| at.elapsed() >= DELIVERY_CHECK) {
                last_delivery_check = Some(Instant::now());
                let arrived = delivered_bytes(prefix);
                if arrived != delivered {
                    delivered = arrived;
                    live.report_progress();
                    progress.set(format!(
                        "Saving the recording: {} copied",
                        format_bytes(arrived)
                    ));
                }
            }
            if operator.is_cancelled() {
                session.cancel();
                return;
            }
            // Once the recording is being handed over there is nothing new
            // to look at, and the note above says what is going on.
            if delivered > 0
                || session.is_cancelled()
                || last_watch.is_some_and(|at| at.elapsed() < LIVE_REFRESH)
            {
                return;
            }
            last_watch = Some(Instant::now());
            if watch(&LiveFiles::read(&live.stdout()), started.elapsed()) {
                stopped_by_task = true;
                session.cancel();
            }
        })
        .map_err(|error| context.system.explain_helper_failure(error))?;
    // Without an exit status the helper was killed, not finished.
    if output.timed_out || output.status.is_none() {
        bail!(
            "the privileged helper did not end the session on time; the recording may be incomplete"
        );
    }
    Ok(SessionSummary {
        elapsed: output.elapsed,
        stopped_by_operator: operator.is_cancelled(),
        stopped_by_task,
    })
}

/// A file-name prefix in `workspace` that no existing file starts with.
fn unique_prefix(workspace: &Path, kind: &str) -> PathBuf {
    let base = format!("{kind}-{}", Utc::now().format("%Y%m%dT%H%M%SZ"));
    let taken = |name: &str| {
        fs::read_dir(workspace).is_ok_and(|entries| {
            entries
                .filter_map(Result::ok)
                .any(|entry| entry.file_name().to_string_lossy().starts_with(name))
        })
    };
    let mut name = base.clone();
    let mut attempt = 2;
    while taken(&name) {
        name = format!("{base}-{attempt}");
        attempt += 1;
    }
    workspace.join(name)
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    let value = bytes as f64;
    if value >= KIB * KIB {
        format!("{:.1} MiB", value / (KIB * KIB))
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{bytes} B")
    }
}

#[derive(Debug)]
pub struct ScanSummary {
    pub access_points: Vec<AccessPoint>,
    pub stopped_early: bool,
}

pub fn passive_scan(
    context: &mut TaskContext,
    engagement: &mut Engagement,
    duration_seconds: u64,
) -> Result<ScanSummary> {
    let interface = engagement
        .interface
        .clone()
        .context("select an interface first")?;
    let duration = duration_seconds.clamp(15, 900);
    let prefix = unique_prefix(&engagement.workspace, "scan");
    let prefix_text = prefix.display().to_string();
    let progress = context.progress.clone();
    progress.set("Listening on all bands; no frames are transmitted.");
    let session = run_session(
        context,
        &["scan", &interface, &duration.to_string(), &prefix_text],
        duration,
        &prefix,
        &mut |live, _| {
            if let Some(csv) = &live.csv
                && let Ok(data) = fs::read(csv)
            {
                let networks = parse_airodump_csv(&data);
                progress.set(format!(
                    "{} network(s) seen so far · scan data {}",
                    networks.len(),
                    format_bytes(data.len() as u64)
                ));
                progress.set_networks(networks);
            }
            false
        },
    )?;
    let Some(csv) = matching_files(&engagement.workspace, &prefix, ".csv")?.pop() else {
        if session.stopped_by_operator {
            // Stopped before airodump-ng had written anything.
            context
                .logs
                .push("Discovery was stopped before anything was recorded.".to_owned());
            return Err(Stopped.into());
        }
        bail!("discovery completed without an airodump CSV file");
    };
    let access_points = parse_airodump_csv(&fs::read(&csv)?);
    engagement.scan_prefix = Some(prefix);
    engagement.add_event(
        "passive_discovery",
        format!(
            "{}s{}; {} APs",
            session.elapsed.as_secs(),
            if session.stopped_by_operator {
                " (stopped early by the operator)"
            } else {
                ""
            },
            access_points.len()
        ),
    );
    context.store.save(engagement)?;
    context.logs.push(format!(
        "Passive discovery found {} AP(s){}.",
        access_points.len(),
        if session.stopped_by_operator {
            " before it was stopped"
        } else {
            ""
        }
    ));
    Ok(ScanSummary {
        access_points,
        stopped_early: session.stopped_by_operator,
    })
}

/// Asks aircrack-ng what `capture` holds for `bssid`, without a dictionary.
fn inspect_capture(
    system: &System,
    cancel: &CancelToken,
    capture: &Path,
    bssid: &str,
    limit: Duration,
) -> Result<(HandshakeEvidence, String)> {
    let aircrack = system.tool("aircrack-ng")?;
    let invocation = Invocation::new(aircrack)
        .arg(capture)
        .accept_any()
        .time_limit(limit);
    let output = invocation.run_observed(cancel, &mut |_| {})?;
    if output.cancelled {
        return Err(Stopped.into());
    }
    let evidence = if output.timed_out {
        HandshakeEvidence::Inconclusive
    } else {
        handshake_evidence(&output.combined(), bssid)
    };
    Ok((evidence, invocation.display()))
}

#[derive(Debug)]
pub struct CaptureSummary {
    pub captures: Vec<PathBuf>,
    /// `None` when the saved capture could not be inspected.
    pub validation: Option<CaptureValidation>,
    pub stopped_by_operator: bool,
    pub stopped_on_handshake: bool,
}

pub fn capture_handshake(
    context: &mut TaskContext,
    engagement: &mut Engagement,
    duration_seconds: u64,
) -> Result<CaptureSummary> {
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
    let prefix = unique_prefix(&engagement.workspace, "capture");
    let prefix_text = prefix.display().to_string();

    let progress = context.progress.clone();
    let system = context.system.clone();
    let operator = context.cancel.clone();
    progress.set("Waiting for the first frames from the target.");
    let mut next_check = FIRST_HANDSHAKE_CHECK;
    let mut checked_size = 0_u64;
    let mut checks = 0_u32;
    let session = run_session(
        context,
        &[
            "capture",
            &interface,
            &duration.to_string(),
            &bssid,
            &channel.to_string(),
            &prefix_text,
        ],
        duration,
        &prefix,
        &mut |live, elapsed| {
            let Some(capture) = &live.capture else {
                return false;
            };
            let size = fs::metadata(capture).map(|data| data.len()).unwrap_or(0);
            let stations = live
                .csv
                .as_ref()
                .and_then(|csv| fs::read(csv).ok())
                .map(|data| count_airodump_stations(&data))
                .unwrap_or(0);
            let mut note = format!(
                "capture {} · {stations} client(s) seen · handshake not seen yet",
                format_bytes(size)
            );
            // Inspect the growing capture so the session can end as soon as
            // it holds what the audit needs.
            if elapsed >= next_check && size != checked_size {
                checked_size = size;
                checks += 1;
                let check_started = Instant::now();
                let found = matches!(
                    inspect_capture(&system, &operator, capture, &bssid, LIVE_CHECK_LIMIT),
                    Ok((HandshakeEvidence::Handshake | HandshakeEvidence::Pmkid, _))
                );
                next_check = elapsed + HANDSHAKE_CHECK_PAUSE.max(check_started.elapsed() * 5);
                if found {
                    progress.set(format!(
                        "capture {} · handshake material seen; saving the capture",
                        format_bytes(size)
                    ));
                    return true;
                }
                let _ = write!(note, " ({checks} check(s))");
            }
            progress.set(note);
            false
        },
    )?;

    let captures = matching_files(&engagement.workspace, &prefix, ".cap")?;
    let Some(latest) = captures.last().cloned() else {
        if session.stopped_by_operator {
            // Stopped before airodump-ng had written anything.
            context
                .logs
                .push("The capture was stopped before anything was recorded.".to_owned());
            return Err(Stopped.into());
        }
        bail!("capture completed without a .cap file");
    };
    let size = fs::metadata(&latest)?.len();
    let hash = sha256_file(&latest)?;
    engagement.capture_prefix = Some(prefix);
    engagement.capture_sha256 = Some(hash.clone());
    engagement.capture_bytes = Some(size);
    engagement.capture_validation_message =
        Some("Capture saved; handshake validation pending.".to_owned());
    engagement.capture_handshake_validated = None;
    let ending = if session.stopped_by_task {
        " (ended early: handshake material seen)"
    } else if session.stopped_by_operator {
        " (stopped early by the operator)"
    } else {
        ""
    };
    engagement.add_event(
        "passive_capture",
        format!(
            "{}s{ending}; {} capture file(s); latest {} ({} bytes, sha256 {})",
            session.elapsed.as_secs(),
            captures.len(),
            latest.display(),
            size,
            short_hash(&hash)
        ),
    );
    context.store.save(engagement)?;
    context.logs.push(format!(
        "Saved capture {} ({} bytes, sha256 {}){ending}.",
        latest.display(),
        size,
        short_hash(&hash)
    ));

    // The operator asked for the capture to stop, not for the saved file to
    // be left unchecked. That request is dealt with; another one, made from
    // here on, stops the check.
    context.cancel.rearm();
    context
        .progress
        .set("Checking the saved capture for a handshake.");
    let validation = match validate_capture(context, engagement, &latest) {
        Ok(validation) => Some(validation),
        Err(error) => {
            context
                .logs
                .push(format!("The saved capture could not be checked: {error:#}"));
            None
        }
    };
    Ok(CaptureSummary {
        captures,
        validation,
        stopped_by_operator: session.stopped_by_operator,
        stopped_on_handshake: session.stopped_by_task,
    })
}

pub fn validate_capture(
    context: &mut TaskContext,
    engagement: &mut Engagement,
    capture: &Path,
) -> Result<CaptureValidation> {
    let bssid = validate_bssid(
        engagement
            .target_bssid
            .as_deref()
            .context("select a target first")?,
    )?;
    if !capture.is_file() {
        bail!("capture does not exist: {}", capture.display());
    }
    let capture_bytes = fs::metadata(capture)?.len();
    let hash = sha256_file(capture)?;
    let (evidence, command) = inspect_capture(
        &context.system,
        &context.cancel,
        capture,
        &bssid,
        VALIDATION_LIMIT,
    )?;
    let message = evidence.message().to_owned();
    engagement.capture_sha256 = Some(hash.clone());
    engagement.capture_bytes = Some(capture_bytes);
    engagement.capture_handshake_validated = evidence.verdict();
    engagement.capture_validation_message = Some(message.clone());
    engagement.add_event(
        "capture_validated",
        format!(
            "{}; {} bytes; sha256 {}",
            evidence.event_label(),
            capture_bytes,
            short_hash(&hash)
        ),
    );
    context.store.save(engagement)?;
    context.logs.push(format!("$ {command}"));
    context.logs.push(message.clone());
    context.logs.push(format!(
        "Capture: {} ({} bytes, sha256 {})",
        capture.display(),
        capture_bytes,
        short_hash(&hash)
    ));
    Ok(CaptureValidation { evidence, message })
}

/// Expands a gzip dictionary into a private file, watching for a stop.
fn expand_wordlist(context: &TaskContext, source: &Path, target: &Path) -> Result<()> {
    let mut decoder = GzDecoder::new(BufReader::new(fs::File::open(source)?));
    let mut output = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(target)?;
    let mut buffer = vec![0_u8; 1024 * 1024];
    let mut written = 0_u64;
    loop {
        if context.cancel.is_cancelled() {
            return Err(Stopped.into());
        }
        let count = decoder
            .read(&mut buffer)
            .with_context(|| format!("could not expand {}", source.display()))?;
        if count == 0 {
            break;
        }
        output.write_all(&buffer[..count])?;
        written += count as u64;
        context.progress.set(format!(
            "Expanding the compressed dictionary: {}",
            format_bytes(written)
        ));
    }
    Ok(())
}

/// How the dictionary is to be named in the engagement record.
#[derive(Clone, Debug)]
pub struct WordlistRecord {
    pub name: Option<String>,
    /// The checksum pinned for a managed dictionary. The file is hashed
    /// before the audit; the name above is kept only if that hash matches.
    pub sha256: Option<String>,
}

/// One dictionary of an audit that tries several in turn.
#[derive(Clone, Debug)]
pub struct AuditDictionary {
    pub path: PathBuf,
    pub record: WordlistRecord,
    /// Its size, by which the progress bar is shared out.
    pub bytes: u64,
}

/// Audits the capture against each dictionary in turn and stops at the first
/// that holds the passphrase. The engagement records the whole run: every
/// dictionary that was used, and the candidates and time of all of them.
pub fn audit_all(
    context: &mut TaskContext,
    engagement: &mut Engagement,
    capture: &Path,
    dictionaries: Vec<AuditDictionary>,
) -> Result<AuditResult> {
    let count = dictionaries.len();
    let total_bytes = dictionaries
        .iter()
        .map(|dictionary| dictionary.bytes.max(1))
        .sum::<u64>() as f64;
    let mut done_bytes = 0.0;
    let mut names = Vec::new();
    let mut hashes = Vec::new();
    let mut guesses: Option<u64> = None;
    let mut elapsed_seconds = 0;
    let mut last = None;
    for (index, dictionary) in dictionaries.into_iter().enumerate() {
        let label = dictionary.record.name.clone().unwrap_or_else(|| {
            dictionary
                .path
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| "dictionary".to_owned())
        });
        let position = format!("Dictionary {} of {count}", index + 1);
        let bytes = dictionary.bytes.max(1) as f64;
        context.progress.set_stage(
            format!("{position} · {label}"),
            done_bytes / total_bytes,
            bytes / total_bytes,
        );
        context.logs.push(format!("{position}: {label}."));
        let result = audit(
            context,
            engagement,
            capture,
            &dictionary.path,
            dictionary.record,
        )?;
        names.push(engagement.audit_wordlist.clone().unwrap_or(label));
        hashes.push(
            engagement
                .audit_wordlist_sha256
                .clone()
                .unwrap_or_else(|| "not recorded".to_owned()),
        );
        if let Some(tested) = result.guesses {
            guesses = Some(guesses.unwrap_or(0) + tested);
        }
        elapsed_seconds += result.elapsed_seconds;
        done_bytes += bytes;
        let ended = result.outcome != AuditOutcome::Exhausted;
        last = Some(result);
        if ended {
            break;
        }
    }
    let mut result = last.context("no dictionary was given")?;
    let tried = names.len();
    let latest = names.last().cloned().unwrap_or_default();
    let tested = guesses
        .map(|count| count.to_string())
        .unwrap_or_else(|| "an unknown number of".to_owned());
    result.message = match result.outcome {
        AuditOutcome::Recovered => {
            format!("{latest} contained the passphrase (dictionary {tried} of {count}).")
        }
        AuditOutcome::Exhausted => format!(
            "The passphrase was not in any of the {count} dictionaries ({tested} candidates tested)."
        ),
        AuditOutcome::Stopped => format!(
            "Audit stopped by the operator during {latest} (dictionary {tried} of {count}), after {tested} candidates; the dictionaries were not exhausted."
        ),
        AuditOutcome::NoHandshake | AuditOutcome::TargetMissing => result.message,
    };
    result.guesses = guesses;
    result.elapsed_seconds = elapsed_seconds;
    engagement.audit_wordlist = Some(names.join(", "));
    engagement.audit_wordlist_sha256 = Some(hashes.join(", "));
    engagement.audit_guesses = guesses;
    engagement.audit_elapsed_seconds = Some(elapsed_seconds);
    engagement.audit_outcome = Some(result.message.clone());
    engagement.add_event("offline_dictionary_audit", result.message.clone());
    context.store.save(engagement)?;
    context.logs.push(result.message.clone());
    Ok(result)
}

pub fn audit(
    context: &mut TaskContext,
    engagement: &mut Engagement,
    capture: &Path,
    wordlist: &Path,
    record: WordlistRecord,
) -> Result<AuditResult> {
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
    let wordlist = std::path::absolute(wordlist)?;
    // The record names the file that is really used: its hash is taken
    // here, whatever the caller takes the file to be.
    context
        .progress
        .set("Hashing the dictionary for the record.");
    let wordlist_sha256 = sha256_file(&wordlist).ok();
    let mut record = record;
    if let Some(pinned) = record.sha256.take()
        && wordlist_sha256.as_deref() != Some(pinned.as_str())
    {
        context.logs.push(format!(
            "{} does not have the checksum pinned for {}; it is recorded as a local file.",
            wordlist.display(),
            record.name.as_deref().unwrap_or("the managed dictionary")
        ));
        record.name = wordlist
            .file_name()
            .map(|name| name.to_string_lossy().into_owned());
    }
    let mut temporary_wordlist = RemoveOnDrop(None);
    let prepared = if wordlist.extension() == Some(OsStr::new("gz")) {
        let path = engagement.workspace.join(".wordlist.txt");
        temporary_wordlist.0 = Some(path.clone());
        expand_wordlist(context, &wordlist, &path)?;
        path
    } else {
        wordlist.clone()
    };
    let aircrack = context.system.tool("aircrack-ng")?;
    let tool_version = aircrack_version(context, &aircrack).ok();
    let invocation = Invocation::new(&aircrack)
        .arg("-w")
        .arg(&prepared)
        .arg("-b")
        .arg(&bssid)
        .arg(capture)
        .accept_any();
    context.logs.push(format!("$ {}", invocation.display()));
    if let Some(version) = &tool_version {
        context.logs.push(format!("Tool: {version}"));
    }
    let progress = context.progress.clone();
    progress.set("Reading the capture and the dictionary.");
    let mut output = invocation.run_observed(&context.cancel, &mut |live| {
        let mut screen = live.stdout();
        if let Some(frame) = last_aircrack_progress(&screen) {
            progress.set(match frame.total {
                Some(total) => format!(
                    "{} of {} candidates tested · {:.0} keys/s",
                    frame.tested, total, frame.keys_per_second
                ),
                None => format!(
                    "{} candidates tested · {:.0} keys/s",
                    frame.tested, frame.keys_per_second
                ),
            });
            progress.set_ratio(
                frame
                    .total
                    .filter(|total| *total > 0)
                    .map(|total| frame.tested as f64 / total as f64),
            );
        }
        screen.zeroize();
    })?;
    // aircrack-ng prints the candidate it is testing and, at the end, the
    // key itself: none of this text is logged, and it is wiped once read.
    let mut combined = output.combined();
    let mut parsed = parse_aircrack_audit(&combined);
    combined.zeroize();
    output.wipe();

    let outcome = match parsed.outcome {
        Some(outcome) => outcome,
        None if output.cancelled => AuditOutcome::Stopped,
        None => bail!(
            "aircrack-ng did not complete the audit ({}): {}",
            match output.status {
                Some(status) => format!("exit status {status}"),
                None => "terminated by a signal".to_owned(),
            },
            if parsed.tail.is_empty() {
                "no explanation was printed"
            } else {
                &parsed.tail
            }
        ),
    };
    let guesses = parsed.progress.map(|frame| frame.tested);
    let keys_per_second = parsed.progress.map(|frame| frame.keys_per_second);
    let elapsed_seconds = output.elapsed.as_secs();
    let tested = guesses
        .map(|count| count.to_string())
        .unwrap_or_else(|| "an unknown number of".to_owned());
    let message = match outcome {
        AuditOutcome::Recovered => "The supplied dictionary contained the passphrase.".to_owned(),
        AuditOutcome::Exhausted => {
            format!(
                "The passphrase was not in the supplied dictionary ({tested} candidates tested)."
            )
        }
        AuditOutcome::NoHandshake => {
            "Audit not run: the capture has no WPA handshake or PMKID for the target.".to_owned()
        }
        AuditOutcome::TargetMissing => {
            "Audit not run: the capture holds no frames from the selected target.".to_owned()
        }
        AuditOutcome::Stopped => format!(
            "Audit stopped by the operator after {tested} candidates; the dictionary was not exhausted."
        ),
    };

    engagement.audit_capture_path = Some(capture.to_owned());
    engagement.capture_sha256 = sha256_file(capture).ok();
    engagement.capture_bytes = fs::metadata(capture).ok().map(|data| data.len());
    match outcome {
        AuditOutcome::NoHandshake | AuditOutcome::TargetMissing => {
            engagement.capture_handshake_validated = Some(false);
            engagement.capture_validation_message = Some(
                if outcome == AuditOutcome::NoHandshake {
                    HandshakeEvidence::NoHandshake
                } else {
                    HandshakeEvidence::TargetAbsent
                }
                .message()
                .to_owned(),
            );
        }
        // Candidates can only be tested against handshake material.
        _ if outcome == AuditOutcome::Recovered || guesses.is_some_and(|count| count > 0) => {
            engagement.capture_handshake_validated = Some(true);
            engagement.capture_validation_message =
                Some("Capture used for offline audit.".to_owned());
        }
        _ => {}
    }
    engagement.audit_wordlist = record.name;
    engagement.audit_wordlist_sha256 = wordlist_sha256;
    engagement.audit_tool_version = tool_version.clone();
    engagement.audit_recovered = match outcome {
        AuditOutcome::Recovered => Some(true),
        AuditOutcome::Exhausted => Some(false),
        _ => None,
    };
    engagement.audit_recovered_secret = parsed.secret.clone();
    engagement.audit_guesses = guesses;
    engagement.audit_elapsed_seconds = Some(elapsed_seconds);
    engagement.audit_keys_per_second = keys_per_second;
    engagement.audit_outcome = Some(message.clone());
    engagement.add_event(
        "offline_dictionary_audit",
        format!(
            "{message}{}",
            tool_version
                .as_ref()
                .map(|version| format!("; {version}"))
                .unwrap_or_default()
        ),
    );
    context.store.save(engagement)?;
    context.logs.push(format!(
        "Audit ended after {elapsed_seconds}s: {tested} candidates tested{}.",
        keys_per_second
            .map(|rate| format!(" at {rate:.0} keys/s"))
            .unwrap_or_default()
    ));
    context.logs.push(message.clone());
    if outcome == AuditOutcome::Recovered {
        context.logs.push(
            "The passphrase is shown on screen and stored in engagement.json; it is not written to this log."
                .to_owned(),
        );
    }
    Ok(AuditResult {
        outcome,
        secret: parsed.secret.take(),
        guesses,
        elapsed_seconds,
        keys_per_second,
        message,
    })
}

/// Files in the workspace that airodump-ng wrote for `prefix`, oldest first.
fn matching_files(directory: &Path, prefix: &Path, suffix: &str) -> Result<Vec<PathBuf>> {
    let prefix = prefix
        .file_name()
        .context("output prefix has no file name")?
        .to_string_lossy()
        .into_owned();
    let marker = format!("{prefix}-");
    let mut paths = fs::read_dir(directory)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name().is_some_and(|name| {
                let name = name.to_string_lossy();
                name.strip_prefix(marker.as_str()).is_some_and(|rest| {
                    rest.strip_suffix(suffix)
                        .is_some_and(|number| number.chars().all(|c| c.is_ascii_digit()))
                })
            })
        })
        .collect::<Vec<_>>();
    paths.sort();
    Ok(paths)
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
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

fn aircrack_version(context: &TaskContext, aircrack: &Path) -> Result<String> {
    let output = Invocation::new(aircrack)
        .arg("--help")
        .accept_any()
        .time_limit(QUERY_LIMIT)
        .run(&context.cancel)?;
    let combined = strip_terminal_control(&output.combined());
    let line = combined
        .lines()
        .find(|line| line.to_ascii_lowercase().contains("aircrack"))
        .unwrap_or("aircrack-ng")
        .trim();
    Ok(line.chars().take(120).collect())
}

/// Stand-ins for the privileged helper and for every external tool, so the
/// workflows can be exercised without privileges or a wireless adapter.
#[cfg(test)]
pub(crate) mod stubs {
    use crate::command::System;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    pub(crate) const AIRODUMP_CSV: &str = "BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key\r\n00:0D:93:EB:B0:8C, x, x, 6, 54, WPA2, CCMP, PSK, -42, 100, 0, 0.0.0.0, 4, test, \r\n\r\nStation MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs\r\n02:00:00:00:00:99, x, x, -50, 12, 00:0D:93:EB:B0:8C,\r\n";

    /// Writes the stand-ins below `root` and returns a `System` that uses
    /// only them. Their behaviour is read from files in `root/state`:
    /// `type` (the adapter's mode), `routes`, `nm`, `refuse` (a reason for
    /// the helper to refuse monitor mode), `stop.refuse`, `stop.fail` and
    /// `stop.hangup-once` (monitor-stop refuses an adapter in use, fails, or
    /// dies of a hangup the first time), `wait` (scans run
    /// until stopped), `session` (how a recording session goes: `absent`
    /// ends at once with nothing recorded, `empty` records nothing until it
    /// is stopped, `slow` delivers over several seconds, `stall` never
    /// finishes), `csv`, `table` and `audit` (which recorded aircrack-ng
    /// output to replay), `table.delay` (seconds aircrack-ng takes to answer)
    /// and `audit.status`.
    pub(crate) fn install(root: &Path) -> System {
        let tools = root.join("tools");
        let state = root.join("state");
        let staging = root.join("staging");
        for directory in [&tools, &state, &staging] {
            fs::create_dir_all(directory).unwrap();
        }
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/aircrack");
        let script = |name: &str, body: String| {
            let path = tools.join(name);
            fs::write(
                &path,
                format!("#!/bin/sh\nstate='{}'\n{body}", state.display()),
            )
            .unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path
        };
        script(
            "aircrack-ng",
            format!(
                r#"fixtures='{}'
printf '%s\n' "$*" >> "$state/aircrack.calls"
if [ "$1" = --help ]; then echo '  Aircrack-ng 1.7  - (C) 2006-2022 Thomas d Otreppe'; exit 0; fi
if [ "$1" = -w ]; then
  cat "$fixtures/$(cat "$state/audit").txt"
  exit "$(cat "$state/audit.status" 2>/dev/null || echo 0)"
fi
[ ! -f "$state/table.delay" ] || sleep "$(cat "$state/table.delay")"
cat "$fixtures/$(cat "$state/table").txt"
"#,
                fixtures.display()
            ),
        );
        script(
            "ip",
            r#"[ ! -f "$state/routes" ] || cat "$state/routes"
"#
            .to_owned(),
        );
        script(
            "iw",
            r#"printf 'phy#0\n\tInterface wlan-test\n\t\taddr 02:00:00:00:00:10\n\t\ttype %s\n' "$(cat "$state/type" 2>/dev/null || echo managed)"
"#
            .to_owned(),
        );
        script(
            "nmcli",
            r#"[ ! -f "$state/nm" ] || cat "$state/nm"
"#
            .to_owned(),
        );
        let helper = script(
            "helper",
            format!(
                r#"staging='{}'
printf '%s\n' "$*" >> "$state/helper.calls"
[ "$1" = protocol-2 ] || {{ echo 'wifistriker-privileged: protocol mismatch' >&2; exit 1; }}
shift
session=$(cat "$state/session" 2>/dev/null || echo normal)
case "$1" in
  monitor-start)
    [ ! -f "$state/refuse" ] || {{ echo "wifistriker-privileged: $(cat "$state/refuse")" >&2; exit 1; }}
    echo monitor > "$state/type" ;;
  monitor-stop)
    [ ! -f "$state/stop.refuse" ] || {{ echo "wifistriker-privileged: refusing to reset $2: it is not in monitor mode and carries a live connection" >&2; exit 1; }}
    [ ! -f "$state/stop.fail" ] || {{ echo 'wifistriker-privileged: stub failure' >&2; exit 1; }}
    [ ! -f "$state/stop.hangup-once" ] || {{ rm -f "$state/stop.hangup-once"; kill -HUP $$; }}
    echo managed > "$state/type" ;;
  scan)
    name=$(basename "$4")
    case "$session" in
      absent) exit 0 ;;
      empty) cat > /dev/null; exit 0 ;;
      stall) cat > /dev/null; exec sleep 60 ;;
    esac
    cat "$state/csv" > "$staging/$name-01.csv"
    echo "live $staging/$name-01.csv"
    [ ! -f "$state/wait" ] || cat > /dev/null
    if [ "$session" = slow ]; then
      # A recording that takes longer to copy than a stop is given.
      for part in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do printf 'filler %s\r\n' "$part" >> "$4-01.csv.part"; sleep 0.3; done
      rm "$4-01.csv.part"
    fi
    cp "$staging/$name-01.csv" "$4-01.csv" ;;
  capture)
    name=$(basename "$6")
    [ "$session" != empty ] || {{ cat > /dev/null; exit 0; }}
    printf 'capture-bytes' > "$staging/$name-01.cap"
    cat "$state/csv" > "$staging/$name-01.csv"
    echo "live $staging/$name-01.cap"
    echo "live $staging/$name-01.csv"
    cat > /dev/null
    cp "$staging/$name-01.cap" "$6-01.cap"
    cp "$staging/$name-01.csv" "$6-01.csv" ;;
  *) echo 'wifistriker-privileged: unsupported action or argument count' >&2; exit 1 ;;
esac
"#,
                staging.display()
            ),
        );
        fs::write(state.join("csv"), AIRODUMP_CSV).unwrap();
        fs::write(state.join("table"), "table-handshake").unwrap();
        fs::write(state.join("audit"), "audit-key-found").unwrap();
        System::stub(helper, tools)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    struct Sandbox {
        root: tempfile::TempDir,
        context: TaskContext,
        engagement: Engagement,
    }

    impl Sandbox {
        /// A workspace with stand-ins for the helper and for every tool. The
        /// stand-ins read what to do from files in `state/`.
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let system = stubs::install(root.path());
            let store = EngagementStore::new(Some(root.path().join("data"))).unwrap();
            let mut engagement = store.create("Operator", "SOW-42").unwrap();
            engagement.interface = Some("wlan-test".to_owned());
            engagement.target_bssid = Some("00:0D:93:EB:B0:8C".to_owned());
            engagement.target_essid = Some("test".to_owned());
            engagement.target_channel = Some(6);
            let context = TaskContext {
                system,
                store,
                cancel: CancelToken::new(),
                progress: Progress::default(),
                monitor: MonitorState::default(),
                logs: Vec::new(),
            };
            Self {
                root,
                context,
                engagement,
            }
        }

        fn set(&self, name: &str, value: &str) {
            fs::write(self.root.path().join("state").join(name), value).unwrap();
        }

        fn calls(&self, name: &str) -> String {
            fs::read_to_string(self.root.path().join("state").join(name)).unwrap_or_default()
        }

        fn file(&self, name: &str, contents: &[u8]) -> PathBuf {
            let path = self.engagement.workspace.join(name);
            fs::write(&path, contents).unwrap();
            path
        }

        fn events(&self) -> String {
            self.engagement
                .events
                .iter()
                .map(|event| format!("{}: {}\n", event.event, event.detail))
                .collect()
        }
    }

    #[test]
    fn validation_confirms_a_handshake() {
        let mut sandbox = Sandbox::new();
        let capture = sandbox.file("manual.cap", b"capture");
        let validation =
            validate_capture(&mut sandbox.context, &mut sandbox.engagement, &capture).unwrap();
        assert_eq!(validation.evidence, HandshakeEvidence::Handshake);
        assert_eq!(sandbox.engagement.capture_handshake_validated, Some(true));
        assert!(
            sandbox
                .events()
                .contains("capture_validated: handshake found")
        );
        // No dictionary and no BSSID filter: aircrack-ng prints its table.
        assert_eq!(
            sandbox.calls("aircrack.calls").trim(),
            capture.display().to_string()
        );
    }

    #[test]
    fn validation_tells_no_handshake_from_inconclusive() {
        let mut sandbox = Sandbox::new();
        let capture = sandbox.file("manual.cap", b"capture");
        sandbox.engagement.target_bssid = Some("00:0B:86:C2:A4:85".to_owned());
        sandbox.set("table", "table-no-handshake");
        let validation =
            validate_capture(&mut sandbox.context, &mut sandbox.engagement, &capture).unwrap();
        assert_eq!(validation.evidence, HandshakeEvidence::NoHandshake);
        assert_eq!(sandbox.engagement.capture_handshake_validated, Some(false));
        assert!(
            sandbox
                .events()
                .contains("capture_validated: no handshake;")
        );

        // Output that is not a network table decides nothing.
        sandbox.set("table", "audit-missing-dictionary");
        let validation =
            validate_capture(&mut sandbox.context, &mut sandbox.engagement, &capture).unwrap();
        assert_eq!(validation.evidence, HandshakeEvidence::Inconclusive);
        assert_eq!(sandbox.engagement.capture_handshake_validated, None);
        assert!(
            sandbox
                .events()
                .contains("capture_validated: inconclusive;")
        );
    }

    #[test]
    fn audit_records_a_recovered_key_without_logging_it() {
        let mut sandbox = Sandbox::new();
        let capture = sandbox.file("manual.cap", b"capture");
        let wordlist = sandbox.file("list.txt", b"one\ntwo\n");
        let result = audit(
            &mut sandbox.context,
            &mut sandbox.engagement,
            &capture,
            &wordlist,
            WordlistRecord {
                name: Some("list.txt".to_owned()),
                sha256: None,
            },
        )
        .unwrap();
        assert_eq!(result.outcome, AuditOutcome::Recovered);
        assert_eq!(
            result.secret.as_ref().map(|s| s.0.as_str()),
            Some("biscotte")
        );
        assert_eq!(result.guesses, Some(2294));
        let engagement = &sandbox.engagement;
        assert_eq!(engagement.audit_recovered, Some(true));
        assert_eq!(
            engagement
                .audit_recovered_secret
                .as_ref()
                .map(|s| s.0.as_str()),
            Some("biscotte")
        );
        assert_eq!(engagement.audit_guesses, Some(2294));
        assert_eq!(engagement.capture_handshake_validated, Some(true));
        assert_eq!(engagement.audit_wordlist.as_deref(), Some("list.txt"));
        assert!(
            engagement
                .audit_tool_version
                .as_deref()
                .is_some_and(|version| version.contains("Aircrack-ng 1.7"))
        );
        // Neither the key nor aircrack-ng's screen reaches the activity log.
        let logs = sandbox.context.logs.join("\n");
        assert!(!logs.contains("biscotte"), "{logs}");
        assert!(!logs.contains("Master Key"), "{logs}");
        assert!(!sandbox.events().contains("biscotte"));
        let saved = fs::read_to_string(engagement.workspace.join("engagement.json")).unwrap();
        assert!(saved.contains("\"audit_recovered_secret\": \"biscotte\""));
    }

    #[test]
    fn audit_reports_an_exhausted_dictionary_with_real_counts() {
        let mut sandbox = Sandbox::new();
        sandbox.set("audit", "audit-key-not-found");
        let capture = sandbox.file("manual.cap", b"capture");
        let wordlist = sandbox.file("list.txt", b"one\n");
        let record = WordlistRecord {
            name: None,
            sha256: None,
        };
        let result = audit(
            &mut sandbox.context,
            &mut sandbox.engagement,
            &capture,
            &wordlist,
            record,
        )
        .unwrap();
        assert_eq!(result.outcome, AuditOutcome::Exhausted);
        assert_eq!(result.guesses, Some(1));
        assert_eq!(sandbox.engagement.audit_recovered, Some(false));
        assert!(result.message.contains("1 candidates tested"));
    }

    fn two_dictionaries(sandbox: &Sandbox) -> Vec<AuditDictionary> {
        ["first.txt", "second.txt"]
            .into_iter()
            .map(|name| AuditDictionary {
                path: sandbox.file(name, b"one\n"),
                record: WordlistRecord {
                    name: Some(name.to_owned()),
                    sha256: None,
                },
                bytes: 4,
            })
            .collect()
    }

    #[test]
    fn an_audit_of_several_dictionaries_tries_each_and_adds_them_up() {
        let mut sandbox = Sandbox::new();
        sandbox.set("audit", "audit-key-not-found");
        let capture = sandbox.file("manual.cap", b"capture");
        let dictionaries = two_dictionaries(&sandbox);
        let result = audit_all(
            &mut sandbox.context,
            &mut sandbox.engagement,
            &capture,
            dictionaries,
        )
        .unwrap();
        assert_eq!(result.outcome, AuditOutcome::Exhausted);
        assert_eq!(result.guesses, Some(2));
        assert!(
            result
                .message
                .contains("not in any of the 2 dictionaries (2 candidates tested)"),
            "{}",
            result.message
        );
        let engagement = &sandbox.engagement;
        assert_eq!(
            engagement.audit_wordlist.as_deref(),
            Some("first.txt, second.txt")
        );
        assert_eq!(engagement.audit_guesses, Some(2));
        assert_eq!(engagement.audit_recovered, Some(false));
        assert_eq!(
            engagement
                .audit_wordlist_sha256
                .as_deref()
                .map(|hashes| hashes.split(", ").count()),
            Some(2)
        );
        // The second dictionary starts at half of the whole.
        let progress = sandbox.context.progress.snapshot();
        assert!(progress.note.starts_with("Dictionary 2 of 2 · second.txt"));
        assert!(progress.ratio.is_some_and(|ratio| ratio >= 0.5));
    }

    #[test]
    fn an_audit_of_several_dictionaries_stops_at_the_first_match() {
        let mut sandbox = Sandbox::new();
        let capture = sandbox.file("manual.cap", b"capture");
        let dictionaries = two_dictionaries(&sandbox);
        let result = audit_all(
            &mut sandbox.context,
            &mut sandbox.engagement,
            &capture,
            dictionaries,
        )
        .unwrap();
        assert_eq!(result.outcome, AuditOutcome::Recovered);
        assert_eq!(
            result.message,
            "first.txt contained the passphrase (dictionary 1 of 2)."
        );
        assert_eq!(
            sandbox.engagement.audit_wordlist.as_deref(),
            Some("first.txt")
        );
        assert_eq!(sandbox.engagement.audit_recovered, Some(true));
        assert!(!sandbox.context.logs.join("\n").contains("second.txt"));
    }

    #[test]
    fn a_failed_audit_is_an_error_and_records_no_result() {
        let mut sandbox = Sandbox::new();
        sandbox.set("audit", "audit-missing-dictionary");
        let capture = sandbox.file("manual.cap", b"capture");
        let wordlist = sandbox.file("list.txt", b"one\n");
        let record = WordlistRecord {
            name: None,
            sha256: None,
        };
        let error = audit(
            &mut sandbox.context,
            &mut sandbox.engagement,
            &capture,
            &wordlist,
            record,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("did not complete the audit"),
            "{error}"
        );
        assert_eq!(sandbox.engagement.audit_recovered, None);
        assert_eq!(sandbox.engagement.audit_outcome, None);
        assert_eq!(sandbox.engagement.capture_handshake_validated, None);
    }

    #[test]
    fn an_audit_without_the_target_is_not_an_exhausted_dictionary() {
        let mut sandbox = Sandbox::new();
        sandbox.set("audit", "audit-target-missing");
        sandbox.set("audit.status", "1");
        let capture = sandbox.file("manual.cap", b"capture");
        let wordlist = sandbox.file("list.txt", b"one\n");
        let record = WordlistRecord {
            name: None,
            sha256: None,
        };
        let result = audit(
            &mut sandbox.context,
            &mut sandbox.engagement,
            &capture,
            &wordlist,
            record,
        )
        .unwrap();
        assert_eq!(result.outcome, AuditOutcome::TargetMissing);
        assert_eq!(sandbox.engagement.audit_recovered, None);
        assert_eq!(sandbox.engagement.capture_handshake_validated, Some(false));
        assert!(
            sandbox
                .engagement
                .audit_outcome
                .as_deref()
                .is_some_and(|outcome| outcome.starts_with("Audit not run"))
        );
    }

    #[test]
    fn audit_expands_a_compressed_dictionary_and_removes_the_copy() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        let mut sandbox = Sandbox::new();
        let capture = sandbox.file("manual.cap", b"capture");
        let wordlist = sandbox.engagement.workspace.join("list.txt.gz");
        let mut encoder = GzEncoder::new(fs::File::create(&wordlist).unwrap(), Compression::fast());
        encoder.write_all(b"one\ntwo\n").unwrap();
        encoder.finish().unwrap();
        let record = WordlistRecord {
            name: None,
            sha256: None,
        };
        audit(
            &mut sandbox.context,
            &mut sandbox.engagement,
            &capture,
            &wordlist,
            record,
        )
        .unwrap();
        assert!(
            sandbox
                .calls("aircrack.calls")
                .contains("/.wordlist.txt -b ")
        );
        assert!(!sandbox.engagement.workspace.join(".wordlist.txt").exists());
    }

    #[test]
    fn scan_reads_what_the_helper_delivers() {
        let mut sandbox = Sandbox::new();
        let summary = passive_scan(&mut sandbox.context, &mut sandbox.engagement, 60).unwrap();
        assert!(!summary.stopped_early);
        assert_eq!(summary.access_points.len(), 1);
        assert_eq!(summary.access_points[0].essid, "test");
        let call = sandbox.calls("helper.calls");
        assert!(call.starts_with("protocol-2 scan wlan-test 60 /"), "{call}");
        assert!(sandbox.engagement.scan_prefix.is_some());
        assert!(sandbox.events().contains("passive_discovery"));
    }

    #[test]
    fn a_stopped_scan_keeps_its_partial_results() {
        let mut sandbox = Sandbox::new();
        sandbox.set("wait", "");
        let cancel = sandbox.context.cancel.clone();
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(400));
            cancel.cancel();
        });
        let started = Instant::now();
        let summary = passive_scan(&mut sandbox.context, &mut sandbox.engagement, 900).unwrap();
        stopper.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(30));
        assert!(summary.stopped_early);
        assert_eq!(summary.access_points.len(), 1);
        assert!(sandbox.events().contains("stopped early by the operator"));
    }

    #[test]
    fn capture_ends_as_soon_as_the_handshake_is_recorded() {
        let mut sandbox = Sandbox::new();
        let started = Instant::now();
        let summary =
            capture_handshake(&mut sandbox.context, &mut sandbox.engagement, 7200).unwrap();
        assert!(started.elapsed() < Duration::from_secs(60));
        assert!(summary.stopped_on_handshake);
        assert!(!summary.stopped_by_operator);
        assert_eq!(summary.captures.len(), 1);
        assert_eq!(
            summary.validation.map(|validation| validation.evidence),
            Some(HandshakeEvidence::Handshake)
        );
        assert_eq!(sandbox.engagement.capture_handshake_validated, Some(true));
        assert_eq!(sandbox.engagement.capture_bytes, Some(13));
        assert!(
            sandbox
                .events()
                .contains("ended early: handshake material seen")
        );
        let call = sandbox.calls("helper.calls");
        assert!(
            call.starts_with("protocol-2 capture wlan-test 7200 00:0D:93:EB:B0:8C 6 /"),
            "{call}"
        );
    }

    #[test]
    fn a_stopped_capture_is_saved_and_checked() {
        let mut sandbox = Sandbox::new();
        sandbox.engagement.target_bssid = Some("00:0B:86:C2:A4:85".to_owned());
        sandbox.set("table", "table-no-handshake");
        let cancel = sandbox.context.cancel.clone();
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(600));
            cancel.cancel();
        });
        let summary =
            capture_handshake(&mut sandbox.context, &mut sandbox.engagement, 7200).unwrap();
        stopper.join().unwrap();
        assert!(summary.stopped_by_operator);
        assert!(!summary.stopped_on_handshake);
        assert_eq!(
            summary.validation.map(|validation| validation.evidence),
            Some(HandshakeEvidence::NoHandshake)
        );
        assert_eq!(sandbox.engagement.capture_handshake_validated, Some(false));
    }

    #[test]
    fn a_scan_stopped_before_anything_was_recorded_is_a_stop_not_an_error() {
        let mut sandbox = Sandbox::new();
        sandbox.set("session", "empty");
        let cancel = sandbox.context.cancel.clone();
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            cancel.cancel();
        });
        let error = passive_scan(&mut sandbox.context, &mut sandbox.engagement, 900).unwrap_err();
        stopper.join().unwrap();
        assert!(error.is::<Stopped>(), "{error:#}");
        assert!(sandbox.engagement.scan_prefix.is_none());
        assert!(
            sandbox
                .context
                .logs
                .iter()
                .any(|line| line.contains("stopped before anything was recorded"))
        );
    }

    #[test]
    fn a_capture_stopped_before_anything_was_recorded_is_a_stop_not_an_error() {
        let mut sandbox = Sandbox::new();
        sandbox.set("session", "empty");
        let cancel = sandbox.context.cancel.clone();
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            cancel.cancel();
        });
        let error =
            capture_handshake(&mut sandbox.context, &mut sandbox.engagement, 7200).unwrap_err();
        stopper.join().unwrap();
        assert!(error.is::<Stopped>(), "{error:#}");
        assert!(sandbox.engagement.capture_prefix.is_none());
    }

    #[test]
    fn a_session_that_ends_by_itself_without_a_recording_is_an_error() {
        let mut sandbox = Sandbox::new();
        sandbox.set("session", "absent");
        let error = passive_scan(&mut sandbox.context, &mut sandbox.engagement, 60).unwrap_err();
        assert!(!error.is::<Stopped>());
        assert!(
            error.to_string().contains("without an airodump CSV file"),
            "{error:#}"
        );
    }

    #[test]
    fn a_recording_that_takes_long_to_copy_is_waited_for() {
        let mut sandbox = Sandbox::new();
        sandbox.set("wait", "");
        sandbox.set("session", "slow");
        let cancel = sandbox.context.cancel.clone();
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            cancel.cancel();
        });
        let started = Instant::now();
        let summary = passive_scan(&mut sandbox.context, &mut sandbox.engagement, 900).unwrap();
        stopper.join().unwrap();
        // The copy outlasts the time a stop is given, and is not cut short.
        assert!(started.elapsed() > SESSION_STOP_GRACE);
        assert!(summary.stopped_early);
        assert_eq!(summary.access_points.len(), 1);
    }

    #[test]
    fn a_helper_that_stalls_after_a_stop_is_given_up_on() {
        let mut sandbox = Sandbox::new();
        sandbox.set("session", "stall");
        let cancel = sandbox.context.cancel.clone();
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            cancel.cancel();
        });
        let started = Instant::now();
        let error = passive_scan(&mut sandbox.context, &mut sandbox.engagement, 900).unwrap_err();
        stopper.join().unwrap();
        assert!(!error.is::<Stopped>());
        assert!(
            error
                .to_string()
                .contains("did not end the session on time"),
            "{error:#}"
        );
        assert!(started.elapsed() >= SESSION_STOP_GRACE);
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    #[test]
    fn a_second_stop_ends_the_check_of_a_stopped_capture() {
        let mut sandbox = Sandbox::new();
        sandbox.engagement.target_bssid = Some("00:0B:86:C2:A4:85".to_owned());
        sandbox.set("table", "table-no-handshake");
        // aircrack-ng takes far longer than the test may: only a stop that
        // still reaches the task after the capture has ended gets it done.
        sandbox.set("table.delay", "40");
        let cancel = sandbox.context.cancel.clone();
        let progress = sandbox.context.progress.clone();
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(600));
            cancel.cancel();
            let deadline = Instant::now() + Duration::from_secs(20);
            while !progress
                .snapshot()
                .note
                .starts_with("Checking the saved capture")
                && Instant::now() < deadline
            {
                thread::sleep(Duration::from_millis(20));
            }
            // The first request was for the capture; this one is for the check.
            assert!(!cancel.is_cancelled());
            thread::sleep(Duration::from_millis(200));
            cancel.cancel();
        });
        let started = Instant::now();
        let summary =
            capture_handshake(&mut sandbox.context, &mut sandbox.engagement, 7200).unwrap();
        stopper.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(30));
        assert!(summary.stopped_by_operator);
        assert!(summary.validation.is_none());
        // The capture itself is saved, with its verdict still open.
        assert_eq!(summary.captures.len(), 1);
        assert!(sandbox.engagement.capture_sha256.is_some());
        assert_eq!(sandbox.engagement.capture_handshake_validated, None);
        assert!(
            sandbox
                .context
                .logs
                .iter()
                .any(|line| line.contains("could not be checked"))
        );
    }

    #[test]
    fn the_dictionary_is_recorded_by_what_it_holds_not_by_where_it_lies() {
        let mut sandbox = Sandbox::new();
        let capture = sandbox.file("manual.cap", b"capture");
        let wordlist = sandbox.file("managed-name.txt", b"password\nbiscotte\n");
        let actual = sha256_file(&wordlist).unwrap();

        // A file at a managed dictionary's place with other contents.
        audit(
            &mut sandbox.context,
            &mut sandbox.engagement,
            &capture,
            &wordlist,
            WordlistRecord {
                name: Some("Managed list".to_owned()),
                sha256: Some("0".repeat(64)),
            },
        )
        .unwrap();
        assert_eq!(
            sandbox.engagement.audit_wordlist.as_deref(),
            Some("managed-name.txt")
        );
        assert_eq!(
            sandbox.engagement.audit_wordlist_sha256.as_deref(),
            Some(actual.as_str())
        );
        assert!(
            sandbox
                .context
                .logs
                .iter()
                .any(|line| line.contains("does not have the checksum pinned for Managed list"))
        );

        // The same file under the checksum it really has keeps its name.
        audit(
            &mut sandbox.context,
            &mut sandbox.engagement,
            &capture,
            &wordlist,
            WordlistRecord {
                name: Some("Managed list".to_owned()),
                sha256: Some(actual.clone()),
            },
        )
        .unwrap();
        assert_eq!(
            sandbox.engagement.audit_wordlist.as_deref(),
            Some("Managed list")
        );
        assert_eq!(
            sandbox.engagement.audit_wordlist_sha256.as_deref(),
            Some(actual.as_str())
        );
    }

    #[test]
    fn monitor_mode_is_tracked_for_restoration() {
        let mut sandbox = Sandbox::new();
        ensure_monitor_mode(&mut sandbox.context, &mut sandbox.engagement).unwrap();
        assert_eq!(sandbox.context.monitor.get().as_deref(), Some("wlan-test"));
        assert!(sandbox.events().contains("monitor_mode_enabled: wlan-test"));
        // A second request finds the adapter ready and changes nothing.
        ensure_monitor_mode(&mut sandbox.context, &mut sandbox.engagement).unwrap();
        assert_eq!(
            sandbox
                .calls("helper.calls")
                .matches("monitor-start")
                .count(),
            1
        );

        assert_eq!(
            restore_interface(&mut sandbox.context, "wlan-test").unwrap(),
            Restoration::Restored
        );
        assert_eq!(sandbox.context.monitor.get(), None);
        assert!(
            sandbox
                .calls("helper.calls")
                .contains("protocol-2 monitor-stop wlan-test")
        );
    }

    #[test]
    fn monitor_mode_is_refused_on_a_connected_adapter() {
        let mut sandbox = Sandbox::new();
        sandbox.set("nm", "wlan-test:wifi:connected\n");
        let error = ensure_monitor_mode(&mut sandbox.context, &mut sandbox.engagement).unwrap_err();
        assert!(error.to_string().contains("live connectivity"), "{error}");
        assert_eq!(sandbox.context.monitor.get(), None);
        assert!(sandbox.calls("helper.calls").is_empty());
    }

    #[test]
    fn a_refused_monitor_switch_restores_the_adapter_and_explains_itself() {
        let mut sandbox = Sandbox::new();
        sandbox.set("refuse", "wlan-test is hardware-blocked");
        let error = ensure_monitor_mode(&mut sandbox.context, &mut sandbox.engagement).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("the adapter was restored"), "{text}");
        assert!(text.contains("wlan-test is hardware-blocked"), "{text}");
        assert_eq!(sandbox.context.monitor.get(), None);
        assert!(
            sandbox
                .calls("helper.calls")
                .contains("monitor-stop wlan-test")
        );
    }

    #[test]
    fn a_refused_switch_on_an_adapter_in_use_does_not_leave_it_claimed() {
        let mut sandbox = Sandbox::new();
        // The helper sees a connection that the first look did not, refuses
        // the switch, and then refuses to reset an adapter that is in use.
        sandbox.set(
            "refuse",
            "refusing monitor mode on an active interface: wlan-test",
        );
        sandbox.set("stop.refuse", "");
        let error = ensure_monitor_mode(&mut sandbox.context, &mut sandbox.engagement).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("was left as it is"), "{text}");
        assert!(text.contains("active interface"), "{text}");
        assert_eq!(sandbox.context.monitor.get(), None);
    }

    #[test]
    fn an_adapter_that_is_back_in_use_is_no_longer_tracked() {
        let mut sandbox = Sandbox::new();
        ensure_monitor_mode(&mut sandbox.context, &mut sandbox.engagement).unwrap();
        assert_eq!(sandbox.context.monitor.get().as_deref(), Some("wlan-test"));
        sandbox.set("stop.refuse", "");
        assert_eq!(
            restore_interface(&mut sandbox.context, "wlan-test").unwrap(),
            Restoration::InUse
        );
        assert_eq!(sandbox.context.monitor.get(), None);
        assert!(
            sandbox
                .context
                .logs
                .iter()
                .any(|line| line.contains("nothing to restore"))
        );
    }

    #[test]
    fn a_restoration_that_fails_keeps_the_adapter_tracked() {
        let mut sandbox = Sandbox::new();
        ensure_monitor_mode(&mut sandbox.context, &mut sandbox.engagement).unwrap();
        sandbox.set("stop.fail", "");
        let error = restore_interface(&mut sandbox.context, "wlan-test").unwrap_err();
        assert!(error.to_string().contains("stub failure"), "{error:#}");
        // Leaving the program must still try to hand it back.
        assert_eq!(sandbox.context.monitor.get().as_deref(), Some("wlan-test"));
    }

    #[test]
    fn output_prefixes_never_collide() {
        let directory = tempfile::tempdir().unwrap();
        let first = unique_prefix(directory.path(), "scan");
        fs::write(format!("{}-01.csv", first.display()), b"").unwrap();
        let second = unique_prefix(directory.path(), "scan");
        assert_ne!(first, second);
        assert!(
            matching_files(directory.path(), &first, ".csv")
                .unwrap()
                .len()
                == 1
        );
        assert!(
            matching_files(directory.path(), &second, ".csv")
                .unwrap()
                .is_empty()
        );
    }
}
