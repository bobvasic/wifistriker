use crate::command::{CancelToken, Stopped, System};
use crate::model::{
    AccessPoint, AuditOutcome, AuditResult, CaptureValidation, Engagement, HandshakeEvidence,
    RecoveredSecret, WirelessInterface,
};
use crate::report::{has_audit_record, write_report};
use crate::store::EngagementStore;
use crate::wordlists::{TOP_WORDLISTS, download_wordlist, write_catalog_attribution};
use crate::workflow::{
    self, AuditDictionary, CaptureSummary, MonitorState, Progress, Restoration, ScanSummary,
    TaskContext, WordlistRecord,
};
use anyhow::{Context, Result};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::any::Any;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// How long a first Esc or Q press stays armed for its confirming press.
const CONFIRM_WINDOW: Duration = Duration::from_secs(5);
/// How long leaving the program waits for a running task to wind down.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(90);
/// How long leaving waits before it tries once more to return the adapter.
const RESTORE_RETRY_PAUSE: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 500 });
const LOG_LIMIT: usize = 4000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tab {
    #[default]
    Authorize,
    Adapter,
    Discover,
    Capture,
    Audit,
    Report,
}

impl Tab {
    pub const ALL: [Tab; 6] = [
        Tab::Authorize,
        Tab::Adapter,
        Tab::Discover,
        Tab::Capture,
        Tab::Audit,
        Tab::Report,
    ];

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|tab| *tab == self).unwrap_or(0)
    }

    pub fn title(self) -> &'static str {
        match self {
            Tab::Authorize => "1  Authorize",
            Tab::Adapter => "2  Adapter",
            Tab::Discover => "3  Discover",
            Tab::Capture => "4  Capture",
            Tab::Audit => "5  Audit",
            Tab::Report => "6  Report",
        }
    }
}

/// The background work the interface can be waiting for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskKind {
    Inventory,
    Scan,
    Capture,
    Validate,
    Audit,
    Wordlist,
    Restore,
}

impl TaskKind {
    /// The name shown in the narrow state badge.
    pub fn badge(self) -> &'static str {
        match self {
            Self::Inventory => "ADAPTER CHECK",
            Self::Scan => "PASSIVE DISCOVERY",
            Self::Capture => "PASSIVE CAPTURE",
            Self::Validate => "CAPTURE CHECK",
            Self::Audit => "OFFLINE AUDIT",
            Self::Wordlist => "WORDLIST",
            Self::Restore => "RESTORING ADAPTER",
        }
    }

    /// The heading of the progress panel.
    pub fn title(self) -> &'static str {
        match self {
            Self::Inventory => "ADAPTER INSPECTION — IN PROGRESS",
            Self::Scan => "PASSIVE DISCOVERY — IN PROGRESS",
            Self::Capture => "HANDSHAKE CAPTURE — IN PROGRESS",
            Self::Validate => "CAPTURE VALIDATION — IN PROGRESS",
            Self::Audit => "OFFLINE AUDIT — IN PROGRESS",
            Self::Wordlist => "WORDLIST DOWNLOAD — IN PROGRESS",
            Self::Restore => "ADAPTER RESTORATION — IN PROGRESS",
        }
    }

    pub fn phase(self) -> &'static str {
        match self {
            Self::Inventory => "inspecting",
            Self::Scan => "scanning",
            Self::Capture => "capturing",
            Self::Validate => "validating",
            Self::Audit => "auditing",
            Self::Wordlist => "preparing",
            Self::Restore => "restoring",
        }
    }

    fn noun(self) -> &'static str {
        match self {
            Self::Inventory => "adapter inspection",
            Self::Scan => "passive discovery",
            Self::Capture => "capture",
            Self::Validate => "capture validation",
            Self::Audit => "audit",
            Self::Wordlist => "wordlist download",
            Self::Restore => "adapter restoration",
        }
    }

    /// Whether the operator may stop the task part-way. The two that cannot
    /// be stopped are short and leave an adapter in a known state.
    pub fn stoppable(self) -> bool {
        !matches!(self, Self::Inventory | Self::Restore)
    }

    /// What is kept when the task is stopped.
    fn stop_note(self) -> &'static str {
        match self {
            Self::Scan => "Networks seen so far are kept.",
            Self::Capture => "What was recorded is saved and checked.",
            Self::Audit => "The audit is recorded as stopped, not as a result.",
            Self::Wordlist => "The partial download is kept and resumes next time.",
            Self::Inventory | Self::Validate | Self::Restore => "",
        }
    }
}

enum TaskOutcome {
    Inventory(Vec<WirelessInterface>),
    Scan(ScanSummary),
    Capture(CaptureSummary),
    Validate(CaptureValidation),
    Audit(AuditResult),
    Wordlist {
        path: PathBuf,
        name: String,
        audit_after: bool,
    },
    AllWordlists {
        audit_after: bool,
    },
    Restore {
        interface: String,
        restoration: Restoration,
    },
}

enum TaskFailure {
    Stopped,
    Failed(String),
}

struct TaskReport {
    /// The task's working copy of the engagement, with what it recorded.
    engagement: Option<Engagement>,
    logs: Vec<String>,
    result: Result<TaskOutcome, TaskFailure>,
}

struct RunningTask {
    kind: TaskKind,
    cancel: CancelToken,
    progress: Progress,
    handle: JoinHandle<()>,
    /// The task works on a copy of the engagement that replaces the current
    /// one when it ends, so the engagement must not change meanwhile.
    owns_engagement: bool,
}

pub struct App {
    pub tab: Tab,
    pub should_quit: bool,
    pub task_running: bool,
    pub task_kind: Option<TaskKind>,
    pub task_detail: String,
    pub task_started_at: Option<Instant>,
    pub task_total_secs: Option<u64>,
    pub status: String,
    pub logs: Vec<String>,
    pub operator: String,
    pub authorization_reference: String,
    pub authorization_confirmed: bool,
    pub authorization_field: usize,
    pub engagement: Option<Engagement>,
    pub interfaces: Vec<WirelessInterface>,
    pub interface_index: usize,
    pub access_points: Vec<AccessPoint>,
    pub access_point_index: usize,
    pub scan_duration: u64,
    pub capture_duration: u64,
    pub capture_path: String,
    pub wordlist_path: String,
    pub wordlist_index: usize,
    /// Which managed wordlists are present on disk, as of the last check.
    pub wordlist_cached: [bool; TOP_WORDLISTS.len()],
    pub audit_manual_edit: bool,
    pub secret: Option<RecoveredSecret>,
    pub store: EngagementStore,
    system: System,
    monitor: MonitorState,
    task: Option<RunningTask>,
    stop_armed: Option<Instant>,
    quit_armed: Option<Instant>,
    /// The network whose selection awaits a confirming Enter, because it
    /// takes the audit result of the current target out of the record.
    retarget_armed: Option<(Instant, String)>,
    quitting: bool,
    sender: Sender<TaskReport>,
    receiver: Receiver<TaskReport>,
}

impl App {
    pub fn new(data_dir: Option<PathBuf>) -> Result<Self> {
        Self::with_system(data_dir, System::detect())
    }

    pub fn with_system(data_dir: Option<PathBuf>, system: System) -> Result<Self> {
        let store = EngagementStore::new(data_dir)?;
        let (sender, receiver) = mpsc::channel();
        let mut logs = vec![
            "LEGAL NOTICE: authorized use only; operator accepts sole responsibility. Run wifistriker --legal for full terms."
                .to_owned(),
        ];
        let missing: Vec<_> = system
            .preflight()
            .into_iter()
            .filter_map(|(name, path)| path.is_none().then_some(name))
            .collect();
        if missing.is_empty() {
            logs.push("Preflight passed. Required Linux wireless tools are available.".to_owned());
        } else {
            logs.push(format!("Missing required commands: {}", missing.join(", ")));
        }
        let mut app = Self {
            tab: Tab::Authorize,
            should_quit: false,
            task_running: false,
            task_kind: None,
            task_detail: String::new(),
            task_started_at: None,
            task_total_secs: None,
            status: "Fill 2 fields, confirm authorization, then press Enter to continue."
                .to_owned(),
            logs,
            operator: String::new(),
            authorization_reference: String::new(),
            authorization_confirmed: false,
            authorization_field: 0,
            engagement: None,
            interfaces: Vec::new(),
            interface_index: 0,
            access_points: Vec::new(),
            access_point_index: 0,
            scan_duration: 60,
            capture_duration: 1800,
            capture_path: String::new(),
            wordlist_path: String::new(),
            wordlist_index: 0,
            wordlist_cached: [false; TOP_WORDLISTS.len()],
            audit_manual_edit: false,
            secret: None,
            store,
            system,
            monitor: MonitorState::default(),
            task: None,
            stop_armed: None,
            quit_armed: None,
            retarget_armed: None,
            quitting: false,
            sender,
            receiver,
        };
        app.refresh_wordlist_cache();
        Ok(app)
    }

    /// The adapter this session has put into monitor mode, if any.
    pub fn monitor_interface(&self) -> Option<String> {
        self.monitor.get()
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if self.secret.is_some() {
            self.handle_secret(key);
            return;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('c' | 'C'))
        {
            self.request_quit();
            return;
        }
        if self.tab == Tab::Audit && self.audit_manual_edit {
            self.handle_audit(key);
            return;
        }
        if key.code == KeyCode::Esc && self.task.is_some() {
            self.request_stop();
            return;
        }

        let typing = self.tab == Tab::Authorize && self.authorization_field < 2;
        if !typing {
            if matches!(key.code, KeyCode::Char('q' | 'Q')) {
                self.request_quit();
                return;
            }
            if let KeyCode::Char(character @ '1'..='6') = key.code {
                self.navigate_to(Tab::ALL[(character as u8 - b'1') as usize]);
                return;
            }
            match key.code {
                KeyCode::Left if self.tab.index() > 0 => {
                    self.navigate_to(Tab::ALL[self.tab.index() - 1]);
                    return;
                }
                KeyCode::Right if self.tab.index() + 1 < Tab::ALL.len() => {
                    self.navigate_to(Tab::ALL[self.tab.index() + 1]);
                    return;
                }
                _ => {}
            }
        }

        match self.tab {
            Tab::Authorize => self.handle_authorize(key),
            Tab::Adapter => self.handle_adapter(key),
            Tab::Discover => self.handle_discover(key),
            Tab::Capture => self.handle_capture(key),
            Tab::Audit => self.handle_audit(key),
            Tab::Report => self.handle_report(key),
        }
    }

    fn handle_secret(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Enter | KeyCode::Esc | KeyCode::Char('c') | KeyCode::Char('C') => {
                self.secret = None;
                // Hiding it is all this does: the record and the reports
                // keep the passphrase, which is their purpose.
                self.status = "Passphrase hidden. It stays in engagement.json and in the reports you generate; a clipboard copy stays until you clear it.".to_owned();
            }
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                let Some(secret) = &self.secret else {
                    return;
                };
                match copy_to_clipboard(&secret.0) {
                    Some(tool) => {
                        self.status = format!(
                            "Passphrase copied to the clipboard with {tool}. It stays there until you clear or replace it."
                        );
                        self.log(
                            "Recovered passphrase copied to the clipboard by operator request.",
                        );
                    }
                    None => self.fail(
                        "Could not copy: none of wl-copy, xclip or xsel accepted the passphrase.",
                    ),
                }
            }
            _ => {}
        }
    }

    /// Esc: stop the running task, after a confirming second press.
    fn request_stop(&mut self) {
        let Some(task) = &self.task else {
            return;
        };
        let kind = task.kind;
        if !kind.stoppable() {
            self.status = format!(
                "The {} ends on its own in a moment and cannot be interrupted.",
                kind.noun()
            );
            return;
        }
        if task.cancel.is_cancelled() {
            self.status = format!("Stopping the {}…", kind.noun());
            return;
        }
        if self
            .stop_armed
            .is_some_and(|at| at.elapsed() <= CONFIRM_WINDOW)
        {
            task.cancel.cancel();
            self.stop_armed = None;
            self.status = format!("Stopping the {}. {}", kind.noun(), kind.stop_note())
                .trim_end()
                .to_owned();
            self.log(self.status.clone());
        } else {
            self.stop_armed = Some(Instant::now());
            self.status = format!(
                "Press Esc again within {} seconds to stop the {}. {}",
                CONFIRM_WINDOW.as_secs(),
                kind.noun(),
                kind.stop_note()
            )
            .trim_end()
            .to_owned();
        }
    }

    /// Q or Ctrl+C: quit. With a task running this takes a confirming second
    /// press, and the interface stays until the task has wound down. Asking
    /// once more closes the interface at once; the task then gets a bounded
    /// wait on the way out.
    fn request_quit(&mut self) {
        let Some(task) = &self.task else {
            self.should_quit = true;
            return;
        };
        let kind = task.kind;
        if self.quitting {
            self.should_quit = true;
            return;
        }
        if self
            .quit_armed
            .is_some_and(|at| at.elapsed() <= CONFIRM_WINDOW)
        {
            self.request_shutdown();
        } else {
            self.quit_armed = Some(Instant::now());
            self.status = format!(
                "The {} is still running. Press Q again within {} seconds to stop it, restore the adapter and quit.",
                kind.noun(),
                CONFIRM_WINDOW.as_secs()
            );
        }
    }

    /// Stops the running task, if any, and quits as soon as it has ended.
    fn request_shutdown(&mut self) {
        if self.quitting {
            return;
        }
        match &self.task {
            Some(task) => {
                task.cancel.cancel();
                let kind = task.kind;
                self.quitting = true;
                self.status = format!(
                    "Stopping the {} and quitting once it has ended. Q again leaves now.",
                    kind.noun()
                );
                self.log(self.status.clone());
            }
            None => self.should_quit = true,
        }
    }

    fn set_tab(&mut self, tab: Tab) {
        self.tab = tab;
        if tab == Tab::Audit {
            self.refresh_wordlist_cache();
        }
    }

    fn navigate_to(&mut self, destination: Tab) {
        if destination == Tab::Authorize || self.engagement.is_some() {
            self.set_tab(destination);
            return;
        }

        if self.tab == Tab::Authorize && self.authorization_confirmed {
            self.create_engagement();
            if self.engagement.is_some() {
                self.set_tab(destination);
            }
            return;
        }

        self.redirect_to_authorize();
    }

    fn redirect_to_authorize(&mut self) {
        self.tab = Tab::Authorize;
        self.status =
            "Complete Step 1 and confirm written authorization before continuing.".to_owned();
        self.log(self.status.clone());
    }

    fn handle_authorize(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Tab | KeyCode::Down => {
                self.authorization_field = (self.authorization_field + 1) % 3
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.authorization_field = (self.authorization_field + 2) % 3
            }
            KeyCode::Char(' ') if self.authorization_field == 2 => {
                self.authorization_confirmed = !self.authorization_confirmed;
            }
            KeyCode::Enter if self.authorization_field == 2 => {
                self.authorization_confirmed = true;
                self.create_engagement();
            }
            KeyCode::Backspace if self.authorization_field < 2 => {
                self.current_authorization_input().pop();
            }
            KeyCode::Char(character) if self.authorization_field < 2 => {
                self.current_authorization_input().push(character)
            }
            KeyCode::Enter if self.authorization_field < 2 => {
                self.authorization_field += 1;
            }
            _ => {}
        }
    }

    fn current_authorization_input(&mut self) -> &mut String {
        match self.authorization_field {
            0 => &mut self.operator,
            _ => &mut self.authorization_reference,
        }
    }

    fn create_engagement(&mut self) {
        if !self.authorization_confirmed {
            self.fail("Confirm written authorization and sole responsibility before continuing.");
            return;
        }
        if self.engagement.is_some() {
            self.set_tab(Tab::Adapter);
            return;
        }
        match self
            .store
            .create(&self.operator, &self.authorization_reference)
        {
            Ok(engagement) => {
                self.log(format!("Engagement created: {}", engagement.engagement_id));
                self.status = format!("Active engagement: {}", engagement.engagement_id);
                self.engagement = Some(engagement);
                self.tab = Tab::Adapter;
            }
            Err(error) => self.fail(error),
        }
    }

    fn handle_adapter(&mut self, key: KeyEvent) {
        if self.engagement.is_none() {
            self.redirect_to_authorize();
            return;
        }
        match key.code {
            KeyCode::Char('r') | KeyCode::Char('R') => self.spawn_inventory(),
            KeyCode::Up => self.interface_index = self.interface_index.saturating_sub(1),
            KeyCode::Down if self.interface_index + 1 < self.interfaces.len() => {
                self.interface_index += 1
            }
            KeyCode::Enter => self.select_interface(),
            KeyCode::Char('x') | KeyCode::Char('X') => self.restore_highlighted_interface(),
            _ => {}
        }
    }

    fn spawn_inventory(&mut self) {
        if !self.ready_for_task() {
            return;
        }
        self.spawn_task(
            TaskKind::Inventory,
            "Inspecting wireless adapters",
            "Enumerating wireless adapters and checking connectivity guards (ip/iw/nmcli).",
            None,
            None,
            |context, _| workflow::inventory(context).map(TaskOutcome::Inventory),
        );
    }

    fn select_interface(&mut self) {
        if !self.engagement_is_free() {
            return;
        }
        let Some(interface) = self.interfaces.get(self.interface_index).cloned() else {
            self.fail("Press R to refresh adapters, then select one.");
            return;
        };
        if interface.is_default_route || interface.is_active_connection {
            self.fail(format!(
                "{} is carrying live connectivity. Select a disconnected dedicated adapter.",
                interface.name
            ));
            return;
        }
        // Only one adapter is tracked for restoration, so a second one must
        // not be taken while the first is still in monitor mode.
        if let Some(active) = self.monitor.get()
            && active != interface.name
        {
            self.fail(format!(
                "{active} is still in monitor mode. Highlight it and press X to restore it before selecting another adapter."
            ));
            return;
        }
        let Some(engagement) = self.engagement.as_mut() else {
            self.fail("Create an authorized engagement first.");
            return;
        };
        engagement.interface = Some(interface.name.clone());
        engagement.add_event(
            "interface_selected",
            format!("{} ({})", interface.name, interface.mode),
        );
        if let Err(error) = self.store.save(engagement) {
            self.fail(error);
            return;
        }
        self.status = format!("Selected dedicated adapter: {}", interface.name);
        self.tab = Tab::Discover;
    }

    /// X on the adapter list: return the highlighted adapter to managed mode
    /// when it is in monitor mode, whichever session left it there.
    fn restore_highlighted_interface(&mut self) {
        let highlighted = self.interfaces.get(self.interface_index);
        let target = match highlighted {
            Some(interface)
                if interface.mode == "monitor"
                    || self.monitor.get().as_deref() == Some(interface.name.as_str()) =>
            {
                Some(interface.name.clone())
            }
            _ => self.monitor.get(),
        };
        match target {
            Some(interface) => self.spawn_restore(interface),
            None => {
                self.status = "The highlighted adapter is not in monitor mode; nothing to restore."
                    .to_owned();
            }
        }
    }

    fn handle_discover(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('s') | KeyCode::Char('S') => self.spawn_scan(),
            KeyCode::Char('+') => self.scan_duration = (self.scan_duration + 15).min(900),
            KeyCode::Char('-') => {
                self.scan_duration = self.scan_duration.saturating_sub(15).max(15)
            }
            KeyCode::Up => self.access_point_index = self.access_point_index.saturating_sub(1),
            KeyCode::Down if self.access_point_index + 1 < self.access_points.len() => {
                self.access_point_index += 1
            }
            KeyCode::Enter => self.select_access_point(),
            _ => {}
        }
    }

    fn spawn_scan(&mut self) {
        if !self.ready_for_task() {
            return;
        }
        let Some(engagement) = self.engagement.clone() else {
            self.fail("Create an engagement and select an adapter first.");
            return;
        };
        if engagement.interface.is_none() {
            self.fail("Select a dedicated adapter first.");
            return;
        }
        let duration = self.scan_duration;
        let detail = format!(
            "Passive discovery on all bands for up to {duration}s (receiver-only: no deauth, no injection). Esc twice stops it and keeps the results."
        );
        self.spawn_task(
            TaskKind::Scan,
            "Passive discovery in progress",
            detail,
            Some(duration),
            Some(engagement),
            move |context, engagement| {
                let engagement = engagement.context("no engagement is active")?;
                workflow::ensure_monitor_mode(context, engagement)?;
                workflow::passive_scan(context, engagement, duration).map(TaskOutcome::Scan)
            },
        );
    }

    fn select_access_point(&mut self) {
        if !self.engagement_is_free() {
            return;
        }
        let Some(target) = self.access_points.get(self.access_point_index).cloned() else {
            self.fail("Press S to run passive discovery first.");
            return;
        };
        let Some(engagement) = self.engagement.as_mut() else {
            self.fail("Create an authorized engagement first.");
            return;
        };
        let previous = engagement
            .target_bssid
            .clone()
            .map(|bssid| (engagement.target_essid.clone().unwrap_or_default(), bssid));
        let changed = previous
            .as_ref()
            .is_none_or(|(_, bssid)| *bssid != target.bssid);
        // An audit result belongs to the network it was obtained for, and
        // another target takes it out of the record. That takes a second
        // Enter.
        if let Some((essid, _)) = &previous
            && changed
            && has_audit_record(engagement)
        {
            let confirmed = self.retarget_armed.as_ref().is_some_and(|(at, bssid)| {
                at.elapsed() <= CONFIRM_WINDOW && *bssid == target.bssid
            });
            if !confirmed {
                self.retarget_armed = Some((Instant::now(), target.bssid.clone()));
                // What to do comes first: the status line can be cut short.
                self.status = format!(
                    "Press Enter again within {} seconds to select {}. The audit result and the capture recorded for {essid} then leave the engagement record and the reports; the files and the event history stay.",
                    CONFIRM_WINDOW.as_secs(),
                    target.essid
                );
                let notice = format!(
                    "An audit result is recorded for {essid}. Selecting {} takes it, with the capture details, out of the engagement record and the reports. Generate the report first if it is still needed.",
                    target.essid
                );
                self.log(notice);
                return;
            }
        }
        self.retarget_armed = None;
        engagement.in_scope_targets = target.essid.clone();
        engagement.scope_note = format!(
            "Target selected after passive discovery: {} ({})",
            target.essid, target.bssid
        );
        engagement.target_bssid = Some(target.bssid.clone());
        engagement.target_essid = Some(target.essid.clone());
        engagement.target_channel = Some(target.channel);
        let mut results_cleared = false;
        if changed {
            // What was recorded belongs to the target it was recorded for.
            if let Some((essid, bssid)) = &previous
                && engagement.has_target_results()
            {
                results_cleared = true;
                engagement.add_event(
                    "target_results_cleared",
                    format!(
                        "the target changed from {essid} ({bssid}) to {} ({}); the capture and audit results recorded for the previous target were taken out of the record",
                        target.essid, target.bssid
                    ),
                );
            }
            engagement.clear_target_results();
            if previous.is_some() {
                // The capture at hand was made for the previous target.
                self.capture_path.clear();
            }
        }
        engagement.add_event(
            "target_selected",
            format!(
                "{}; {}; channel {} (selected after passive discovery)",
                target.essid, target.bssid, target.channel
            ),
        );
        if let Err(error) = self.store.save(engagement) {
            self.fail(error);
            return;
        }
        self.status = format!(
            "Target: {} · {} · channel {} (selected){}",
            target.essid,
            target.bssid,
            target.channel,
            if results_cleared {
                ". The results recorded for the previous target were taken out of the record."
            } else {
                ""
            }
        );
        self.tab = Tab::Capture;
    }

    fn handle_capture(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('+') => self.capture_duration = (self.capture_duration + 60).min(7200),
            KeyCode::Char('-') => {
                self.capture_duration = self.capture_duration.saturating_sub(60).max(30)
            }
            KeyCode::Char('v') | KeyCode::Char('V') => self.spawn_capture_validation(),
            KeyCode::Char('c') | KeyCode::Char('C') | KeyCode::Enter => self.spawn_capture(),
            _ => {}
        }
    }

    fn spawn_capture(&mut self) {
        if !self.ready_for_task() {
            return;
        }
        let Some(engagement) = self.engagement.clone() else {
            self.fail("Create an engagement first.");
            return;
        };
        if engagement.interface.is_none() {
            self.fail("Select a dedicated adapter first.");
            return;
        }
        let (Some(bssid), Some(channel)) =
            (engagement.target_bssid.clone(), engagement.target_channel)
        else {
            self.fail("Select a discovered target first (step 3).");
            return;
        };
        let duration = self.capture_duration;
        let detail = format!(
            "Passive capture of {} ({bssid}) on channel {channel} for up to {duration}s; it ends as soon as a handshake or PMKID is recorded (no deauth, no injection). Esc twice stops it and keeps the capture.",
            engagement
                .target_essid
                .as_deref()
                .unwrap_or("the selected target"),
        );
        self.spawn_task(
            TaskKind::Capture,
            "Passive handshake capture in progress",
            detail,
            Some(duration),
            Some(engagement),
            move |context, engagement| {
                let engagement = engagement.context("no engagement is active")?;
                workflow::ensure_monitor_mode(context, engagement)?;
                workflow::capture_handshake(context, engagement, duration).map(TaskOutcome::Capture)
            },
        );
    }

    fn spawn_capture_validation(&mut self) {
        if !self.ready_for_task() {
            return;
        }
        let Some(engagement) = self.engagement.clone() else {
            self.fail("Create an engagement first.");
            return;
        };
        if engagement.target_bssid.is_none() {
            self.fail("Select a discovered target first (step 3).");
            return;
        }
        if self.capture_path.is_empty() {
            self.fail("Select or capture a .cap file first.");
            return;
        }
        let capture = expand_tilde(&self.capture_path);
        let detail = format!(
            "Checking {} for a WPA handshake or PMKID of the target.",
            capture.display()
        );
        self.spawn_task(
            TaskKind::Validate,
            "Validating capture handshake",
            detail,
            None,
            Some(engagement),
            move |context, engagement| {
                let engagement = engagement.context("no engagement is active")?;
                workflow::validate_capture(context, engagement, &capture).map(TaskOutcome::Validate)
            },
        );
    }

    fn handle_audit(&mut self, key: KeyEvent) {
        if self.audit_manual_edit {
            match key.code {
                KeyCode::Esc => self.audit_manual_edit = false,
                KeyCode::Backspace => {
                    self.wordlist_path.pop();
                }
                KeyCode::Enter => self.spawn_audit(),
                KeyCode::Char(character) => self.wordlist_path.push(character),
                _ => {}
            }
            return;
        }
        match key.code {
            KeyCode::Up => self.wordlist_index = self.wordlist_index.saturating_sub(1),
            // One row past the catalogue stands for all of it.
            KeyCode::Down if self.wordlist_index < TOP_WORDLISTS.len() => self.wordlist_index += 1,
            KeyCode::Char('d') | KeyCode::Char('D') => self.spawn_wordlist_download(false),
            KeyCode::Char('v') | KeyCode::Char('V') => self.spawn_capture_validation(),
            KeyCode::Char('l') | KeyCode::Char('L') => self.select_latest_capture(),
            KeyCode::Char('m') | KeyCode::Char('M') => {
                self.audit_manual_edit = true;
                self.status = "Manual wordlist path entry enabled.".to_owned();
            }
            KeyCode::Enter => self.spawn_wordlist_download(true),
            _ => {}
        }
    }

    /// Why an audit cannot start right now, if it cannot.
    fn audit_obstacle(&self) -> Option<&'static str> {
        let Some(engagement) = &self.engagement else {
            return Some("Create an engagement first.");
        };
        if engagement.target_bssid.is_none() {
            return Some("Select a discovered target first (step 3).");
        }
        if self.capture_path.is_empty() {
            return Some("Capture a handshake first, or press L to select the latest capture.");
        }
        if engagement.capture_handshake_validated == Some(false) {
            return Some(
                "The selected capture holds no handshake or PMKID for the target. Capture again, or press V to re-check it.",
            );
        }
        None
    }

    fn spawn_wordlist_download(&mut self, audit_after: bool) {
        if !self.ready_for_task() {
            return;
        }
        // Find out now, not after a long download.
        if audit_after && let Some(obstacle) = self.audit_obstacle() {
            self.fail(obstacle);
            return;
        }
        if self.all_wordlists_selected() {
            self.spawn_all_wordlists(audit_after);
            return;
        }
        let spec = TOP_WORDLISTS[self.wordlist_index];
        let detail = format!(
            "Preparing managed wordlist {}: verifying the cached copy, or downloading it and checking its SHA-256. Esc twice stops; a partial download resumes later.",
            spec.name
        );
        self.spawn_task(
            TaskKind::Wordlist,
            &format!("Preparing {}", spec.name),
            detail,
            None,
            None,
            move |context, _| {
                write_catalog_attribution(&context.store)?;
                let path = download_wordlist(context, spec)?;
                Ok(TaskOutcome::Wordlist {
                    path,
                    name: spec.name.to_owned(),
                    audit_after,
                })
            },
        );
    }

    /// Whether the row that stands for every managed dictionary is selected.
    pub fn all_wordlists_selected(&self) -> bool {
        self.wordlist_index >= TOP_WORDLISTS.len()
    }

    fn spawn_all_wordlists(&mut self, audit_after: bool) {
        let count = TOP_WORDLISTS.len();
        let detail = format!(
            "Preparing all {count} managed dictionaries: verifying each cached copy, or downloading it and checking its SHA-256. Esc twice stops; a partial download resumes later."
        );
        self.spawn_task(
            TaskKind::Wordlist,
            &format!("Preparing all {count} managed dictionaries"),
            detail,
            None,
            None,
            move |context, _| {
                write_catalog_attribution(&context.store)?;
                let total = TOP_WORDLISTS
                    .iter()
                    .map(|spec| spec.download_bytes)
                    .sum::<u64>() as f64;
                let mut done = 0.0;
                for (index, spec) in TOP_WORDLISTS.into_iter().enumerate() {
                    let share = spec.download_bytes as f64 / total;
                    context.progress.set_stage(
                        format!("Dictionary {} of {count}", index + 1),
                        done,
                        share,
                    );
                    download_wordlist(context, spec)?;
                    done += share;
                }
                Ok(TaskOutcome::AllWordlists { audit_after })
            },
        );
    }

    fn spawn_audit_all(&mut self) {
        if !self.ready_for_task() {
            return;
        }
        if let Some(obstacle) = self.audit_obstacle() {
            self.fail(obstacle);
            return;
        }
        let Some(engagement) = self.engagement.clone() else {
            return;
        };
        let capture = expand_tilde(&self.capture_path);
        let dictionaries: Vec<AuditDictionary> = TOP_WORDLISTS
            .iter()
            .map(|spec| AuditDictionary {
                path: spec.local_path(&self.store),
                record: WordlistRecord {
                    name: Some(spec.name.to_owned()),
                    sha256: Some(spec.sha256.to_owned()),
                },
                bytes: spec.expanded(),
            })
            .collect();
        let detail = format!(
            "Offline dictionary audit with aircrack-ng on this machine's CPU: capture {}, all {} managed dictionaries in turn, stopping at the first match. Esc twice stops it.",
            capture
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("capture"),
            dictionaries.len()
        );
        self.spawn_task(
            TaskKind::Audit,
            "Offline dictionary audit in progress",
            detail,
            None,
            Some(engagement),
            move |context, engagement| {
                let engagement = engagement.context("no engagement is active")?;
                workflow::audit_all(context, engagement, &capture, dictionaries)
                    .map(TaskOutcome::Audit)
            },
        );
    }

    fn spawn_audit(&mut self) {
        if !self.ready_for_task() {
            return;
        }
        if let Some(obstacle) = self.audit_obstacle() {
            self.fail(obstacle);
            return;
        }
        let Some(engagement) = self.engagement.clone() else {
            return;
        };
        if self.wordlist_path.trim().is_empty() {
            self.fail("A wordlist path is required.");
            return;
        }
        let capture = expand_tilde(&self.capture_path);
        let wordlist = expand_tilde(self.wordlist_path.trim());
        let record = match TOP_WORDLISTS
            .iter()
            .find(|spec| spec.local_path(&self.store) == wordlist)
        {
            Some(spec) => WordlistRecord {
                name: Some(spec.name.to_owned()),
                sha256: Some(spec.sha256.to_owned()),
            },
            None => WordlistRecord {
                name: wordlist
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned()),
                sha256: None,
            },
        };
        let detail = format!(
            "Offline dictionary audit with aircrack-ng on this machine's CPU: capture {}, wordlist {}. Esc twice stops it.",
            capture
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("capture"),
            wordlist
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("wordlist")
        );
        self.spawn_task(
            TaskKind::Audit,
            "Offline dictionary audit in progress",
            detail,
            None,
            Some(engagement),
            move |context, engagement| {
                let engagement = engagement.context("no engagement is active")?;
                workflow::audit(context, engagement, &capture, &wordlist, record)
                    .map(TaskOutcome::Audit)
            },
        );
    }

    fn handle_report(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('p' | 'P') => self.export_pdf(),
            KeyCode::Enter | KeyCode::Char('g') | KeyCode::Char('G') => self.generate_report(),
            KeyCode::Char('x') | KeyCode::Char('X') => match self.monitor.get() {
                Some(interface) => self.spawn_restore(interface),
                None => self.status = "No adapter is in monitor mode.".to_owned(),
            },
            _ => {}
        }
    }

    fn export_pdf(&mut self) {
        let Some(engagement) = self
            .engagement
            .as_ref()
            .filter(|engagement| has_audit_record(engagement))
        else {
            self.fail("Run an audit before exporting its PDF.");
            return;
        };
        let holds_secret = engagement.audit_recovered_secret.is_some();
        match crate::pdf::export(engagement) {
            Ok(path) => {
                self.status = format!(
                    "PDF saved: {}{}",
                    path.display(),
                    report_caution(holds_secret)
                );
                self.log(self.status.clone());
            }
            Err(error) => self.fail(error),
        }
    }

    fn generate_report(&mut self) {
        if !self.engagement_is_free() {
            return;
        }
        let Some(engagement) = self.engagement.as_mut() else {
            self.fail("Create an engagement first.");
            return;
        };
        let holds_secret = engagement.audit_recovered_secret.is_some();
        match write_report(engagement).and_then(|path| {
            self.store.save(engagement)?;
            Ok(path)
        }) {
            Ok(path) => {
                self.status = format!(
                    "Assessment report saved: {}{}",
                    path.display(),
                    report_caution(holds_secret)
                );
                self.log(self.status.clone());
            }
            Err(error) => self.fail(error),
        }
    }

    fn spawn_restore(&mut self, interface: String) {
        if !self.ready_for_task() {
            return;
        }
        let detail =
            format!("Restoring {interface} to managed mode and returning it to NetworkManager.");
        // The engagement is only touched to note the restoration of its own
        // adapter; restoring a leftover from another session leaves it alone.
        let engagement = self
            .engagement
            .clone()
            .filter(|engagement| engagement.interface.as_deref() == Some(interface.as_str()));
        self.spawn_task(
            TaskKind::Restore,
            "Restoring adapter to managed mode",
            detail,
            None,
            engagement,
            move |context, engagement| {
                let restoration = workflow::restore_interface(context, &interface)?;
                if restoration == Restoration::Restored
                    && let Some(engagement) = engagement
                {
                    engagement.add_event(
                        "interface_restore",
                        format!("{interface} returned to managed mode"),
                    );
                    context.store.save(engagement)?;
                }
                Ok(TaskOutcome::Restore {
                    interface,
                    restoration,
                })
            },
        );
    }

    /// Starts `work` on a background thread. `status` is the short line
    /// shown while it runs and `detail` what it sets out to do. `engagement`
    /// is the copy the task works on; it replaces the current engagement
    /// when the task ends.
    fn spawn_task<F>(
        &mut self,
        kind: TaskKind,
        status: &str,
        detail: impl Into<String>,
        total_secs: Option<u64>,
        engagement: Option<Engagement>,
        work: F,
    ) where
        F: FnOnce(&mut TaskContext, Option<&mut Engagement>) -> Result<TaskOutcome>
            + Send
            + 'static,
    {
        let detail = detail.into();
        let cancel = CancelToken::new();
        let progress = Progress::default();
        let mut context = self.task_context(cancel.clone(), progress.clone());
        let sender = self.sender.clone();
        let owns_engagement = engagement.is_some();
        let handle = thread::spawn(move || {
            let mut engagement = engagement;
            let result = work(&mut context, engagement.as_mut()).map_err(|error| {
                if error.is::<Stopped>() {
                    TaskFailure::Stopped
                } else {
                    TaskFailure::Failed(format!("{error:#}"))
                }
            });
            let _ = sender.send(TaskReport {
                engagement,
                logs: std::mem::take(&mut context.logs),
                result,
            });
        });
        self.task = Some(RunningTask {
            kind,
            cancel,
            progress,
            handle,
            owns_engagement,
        });
        self.task_running = true;
        self.task_kind = Some(kind);
        self.task_detail = detail.clone();
        self.task_started_at = Some(Instant::now());
        self.task_total_secs = total_secs;
        self.stop_armed = None;
        self.quit_armed = None;
        // Show the progress of what was just started, not the path editor.
        self.audit_manual_edit = false;
        self.status = status.to_owned();
        self.log(detail);
    }

    fn task_context(&self, cancel: CancelToken, progress: Progress) -> TaskContext {
        TaskContext {
            system: self.system.clone(),
            store: self.store.clone(),
            cancel,
            progress,
            monitor: self.monitor.clone(),
            logs: Vec::new(),
        }
    }

    pub fn poll_tasks(&mut self) {
        while let Ok(report) = self.receiver.try_recv() {
            self.finish_task(report);
        }
        if !self
            .task
            .as_ref()
            .is_some_and(|task| task.handle.is_finished())
        {
            return;
        }
        // The worker has ended. A report it sent is in the channel by now;
        // without one, it died before it could send it.
        if let Ok(report) = self.receiver.try_recv() {
            self.finish_task(report);
            return;
        }
        let Some(task) = self.task.take() else {
            return;
        };
        let reason = match task.handle.join() {
            Err(payload) => panic_text(payload.as_ref()),
            Ok(()) => "it ended without reporting a result".to_owned(),
        };
        self.clear_task();
        self.fail(format!(
            "The {} failed unexpectedly: {reason}. Files it recorded are in the engagement workspace.",
            task.kind.noun()
        ));
        if self.quitting {
            self.should_quit = true;
        }
    }

    fn finish_task(&mut self, report: TaskReport) {
        let kind = self.task.take().map(|task| task.kind);
        self.clear_task();
        if let Some(engagement) = report.engagement {
            self.engagement = Some(engagement);
        }
        for line in report.logs {
            self.log(line);
        }
        match report.result {
            Ok(outcome) => self.apply_outcome(outcome),
            Err(TaskFailure::Stopped) => {
                self.status = format!("The {} was stopped.", kind.map_or("task", TaskKind::noun));
                self.log(self.status.clone());
            }
            Err(TaskFailure::Failed(message)) => self.fail(message),
        }
        if self.quitting {
            self.should_quit = true;
        }
    }

    fn apply_outcome(&mut self, outcome: TaskOutcome) {
        match outcome {
            TaskOutcome::Inventory(interfaces) => {
                let highlighted = self
                    .interfaces
                    .get(self.interface_index)
                    .map(|interface| interface.name.clone());
                self.interfaces = interfaces;
                self.interface_index = highlighted
                    .and_then(|name| {
                        self.interfaces
                            .iter()
                            .position(|interface| interface.name == name)
                    })
                    .unwrap_or(0);
                self.status = format!("Found {} wireless interface(s).", self.interfaces.len());
            }
            TaskOutcome::Scan(summary) => {
                self.access_points = summary.access_points;
                self.access_point_index = 0;
                self.status = format!(
                    "Passive discovery found {} AP(s){}.",
                    self.access_points.len(),
                    if summary.stopped_early {
                        " before it was stopped early"
                    } else {
                        ""
                    }
                );
            }
            TaskOutcome::Capture(summary) => {
                if let Some(latest) = summary.captures.last() {
                    self.capture_path = latest.display().to_string();
                }
                let ending = if summary.stopped_on_handshake {
                    "Capture ended early. "
                } else if summary.stopped_by_operator {
                    "Capture stopped. "
                } else {
                    ""
                };
                match summary.validation.map(|validation| validation.evidence) {
                    Some(evidence @ (HandshakeEvidence::Handshake | HandshakeEvidence::Pmkid)) => {
                        self.status = format!(
                            "{ending}{} Choose a wordlist to audit it.",
                            evidence.message()
                        );
                        self.set_tab(Tab::Audit);
                    }
                    Some(evidence) => {
                        // Stay here: the next step is another capture.
                        self.status = format!(
                            "{ending}{} The file is saved; capture again to wait for a handshake.",
                            evidence.message()
                        );
                    }
                    None => {
                        self.status = format!(
                            "{ending}The capture is saved, but it could not be checked. Press V to validate it."
                        );
                    }
                }
            }
            TaskOutcome::Validate(validation) => {
                self.status = validation.message;
            }
            TaskOutcome::Audit(mut result) => match result.outcome {
                AuditOutcome::Recovered => {
                    let rate = result
                        .keys_per_second
                        .map(|value| format!(" at {value:.0} keys/s"))
                        .unwrap_or_default();
                    self.status = format!(
                        "Passphrase recovered after {} guesses in {}{rate}.",
                        result
                            .guesses
                            .map(|value| value.to_string())
                            .unwrap_or_else(|| "an unknown number of".to_owned()),
                        format_duration(result.elapsed_seconds),
                    );
                    self.secret = result.secret.take();
                    self.tab = Tab::Report;
                }
                AuditOutcome::Exhausted => {
                    self.status = result.message.clone();
                    self.tab = Tab::Report;
                }
                AuditOutcome::NoHandshake | AuditOutcome::TargetMissing => {
                    self.fail(result.message.clone());
                }
                AuditOutcome::Stopped => {
                    self.status = result.message.clone();
                }
            },
            TaskOutcome::Wordlist {
                path,
                name,
                audit_after,
            } => {
                self.wordlist_path = path.display().to_string();
                self.refresh_wordlist_cache();
                self.status = format!("Verified and cached {name}.");
                if audit_after && !self.quitting {
                    self.spawn_audit();
                }
            }
            TaskOutcome::AllWordlists { audit_after } => {
                self.refresh_wordlist_cache();
                self.status = format!(
                    "Verified and cached all {} managed dictionaries.",
                    TOP_WORDLISTS.len()
                );
                if audit_after && !self.quitting {
                    self.spawn_audit_all();
                }
            }
            TaskOutcome::Restore {
                interface,
                restoration,
            } => {
                let outcome = match restoration {
                    Restoration::Restored => format!("{interface} restored to managed mode"),
                    Restoration::InUse => format!(
                        "{interface} has already left monitor mode and is in use; nothing to restore"
                    ),
                };
                self.status = format!("{outcome}.");
                // Show the adapter list as it is now.
                if self.tab == Tab::Adapter && !self.quitting {
                    self.spawn_inventory();
                    self.status = format!("{outcome}; refreshing adapters.");
                }
            }
        }
    }

    /// Ends background work and returns the adapter to managed mode. Meant
    /// for the moment the interface has closed, however that came about.
    /// `notify` is told what is being waited for; the return value is what
    /// the operator still needs to know afterwards.
    pub fn shutdown(&mut self, mut notify: impl FnMut(&str)) -> Vec<String> {
        let mut warnings = Vec::new();
        self.quitting = true;
        // A report may have arrived since the interface last looked.
        self.poll_tasks();
        if let Some(task) = &self.task {
            task.cancel.cancel();
            let kind = task.kind;
            notify(&format!(
                "stopping the {} (waiting up to {} seconds)",
                kind.noun(),
                SHUTDOWN_WAIT.as_secs()
            ));
            let deadline = Instant::now() + SHUTDOWN_WAIT;
            while self.task.is_some() && Instant::now() < deadline {
                self.poll_tasks();
                // A task that moves on to a further step takes the request
                // so far as dealt with. Leaving stops every step.
                if let Some(task) = &self.task {
                    task.cancel.cancel();
                }
                thread::sleep(Duration::from_millis(50));
            }
            if self.task.is_some() {
                warnings.push(format!(
                    "the {} did not stop within {} seconds and was left behind",
                    kind.noun(),
                    SHUTDOWN_WAIT.as_secs()
                ));
            }
        }
        let Some(interface) = self.monitor.get() else {
            return warnings;
        };
        notify(&format!("returning {interface} to managed mode"));
        let mut context = self.task_context(CancelToken::new(), Progress::default());
        let mut outcome = workflow::restore_interface(&mut context, &interface);
        if outcome.is_err() {
            // A closing terminal hangs up twice, some milliseconds apart, and
            // the second hangup can end the call above before it has begun.
            thread::sleep(RESTORE_RETRY_PAUSE);
            outcome = workflow::restore_interface(&mut context, &interface);
        }
        match outcome {
            // Already back in normal use; nothing was changed.
            Ok(Restoration::InUse) => {}
            Ok(Restoration::Restored) => {
                if let Some(engagement) = self.engagement.as_mut() {
                    engagement.add_event(
                        "interface_restore",
                        format!("{interface} returned to managed mode on exit"),
                    );
                    if let Err(error) = self.store.save(engagement) {
                        warnings.push(format!("the engagement record was not updated: {error:#}"));
                    }
                }
            }
            Err(error) => warnings.push(format!(
                "{interface} could not be returned to managed mode: {error:#}"
            )),
        }
        warnings
    }

    pub fn task_elapsed_secs(&self) -> u64 {
        self.task_started_at
            .map(|started| started.elapsed().as_secs())
            .unwrap_or(0)
    }

    fn task_progress(&self) -> Option<workflow::ProgressState> {
        self.task.as_ref().map(|task| task.progress.snapshot())
    }

    /// The completed share of the running task: reported by the task when it
    /// can tell, otherwise the share of its planned time.
    pub fn task_progress_ratio(&self) -> Option<f64> {
        if let Some(ratio) = self.task_progress().and_then(|progress| progress.ratio) {
            return Some(ratio);
        }
        let total = self.task_total_secs? as f64;
        if total <= 0.0 {
            return None;
        }
        Some((self.task_elapsed_secs() as f64 / total).min(1.0))
    }

    pub fn task_progress_label(&self) -> String {
        let Some(ratio) = self.task_progress_ratio() else {
            return "working…".to_owned();
        };
        if self.task_total_secs.is_some() {
            format!("{:.0}% of the planned window", ratio * 100.0)
        } else {
            format!("{:.0}% complete", ratio * 100.0)
        }
    }

    /// What is known about the time the running task still needs.
    pub fn task_time_left(&self) -> String {
        let elapsed = self.task_elapsed_secs();
        if let Some(total) = self.task_total_secs {
            let left = format_duration(total.saturating_sub(elapsed));
            return if self.task_kind == Some(TaskKind::Capture) {
                format!("ends on a handshake, or in {left}")
            } else {
                format!("{left} left")
            };
        }
        match self.task_progress().and_then(|progress| progress.ratio) {
            Some(ratio) if ratio >= 0.02 && elapsed >= 3 => {
                let left = (elapsed as f64 * (1.0 - ratio) / ratio).round() as u64;
                format!("about {} left", format_duration(left))
            }
            Some(_) => "estimating time left".to_owned(),
            None => String::new(),
        }
    }

    pub fn task_phase(&self) -> &'static str {
        self.task_kind.map_or("working", TaskKind::phase)
    }

    /// The latest note from the running task, or what the task set out to do.
    pub fn task_live_detail(&self) -> String {
        let note = self
            .task_progress()
            .map(|progress| progress.note)
            .unwrap_or_default();
        if !note.is_empty() {
            note
        } else if self.task_detail.is_empty() {
            self.status.clone()
        } else {
            self.task_detail.clone()
        }
    }

    /// The networks the running discovery has seen so far.
    pub fn task_networks(&self) -> Arc<Vec<AccessPoint>> {
        self.task_progress()
            .map(|progress| progress.networks)
            .unwrap_or_default()
    }

    fn clear_task(&mut self) {
        self.task = None;
        self.task_running = false;
        self.task_kind = None;
        self.task_detail.clear();
        self.task_started_at = None;
        self.task_total_secs = None;
        self.stop_armed = None;
        self.quit_armed = None;
    }

    fn ready_for_task(&mut self) -> bool {
        match &self.task {
            Some(task) => {
                let hint = if task.kind.stoppable() {
                    ", or press Esc twice to stop it"
                } else {
                    ""
                };
                self.fail(format!(
                    "The {} is still running. Wait for it to finish{hint}.",
                    task.kind.noun()
                ));
                false
            }
            None => true,
        }
    }

    /// Whether the engagement may be changed now. A running task that works
    /// on the engagement replaces it when it ends, which would silently undo
    /// a change made in between.
    fn engagement_is_free(&mut self) -> bool {
        match &self.task {
            Some(task) if task.owns_engagement => {
                self.fail(format!(
                    "The {} is still running and is recording into the engagement. Wait for it to finish, or press Esc twice to stop it.",
                    task.kind.noun()
                ));
                false
            }
            _ => true,
        }
    }

    fn refresh_wordlist_cache(&mut self) {
        for (cached, spec) in self.wordlist_cached.iter_mut().zip(TOP_WORDLISTS) {
            *cached = spec.local_path(&self.store).is_file();
        }
    }

    fn select_latest_capture(&mut self) {
        if !self.engagement_is_free() {
            return;
        }
        let Some(engagement) = self.engagement.as_mut() else {
            self.fail("Create an engagement first.");
            return;
        };
        let mut captures = std::fs::read_dir(&engagement.workspace)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "cap"))
            .collect::<Vec<_>>();
        captures.sort_by_key(|path| {
            std::fs::metadata(path)
                .and_then(|data| data.modified())
                .ok()
        });
        let Some(path) = captures.last() else {
            self.fail("No .cap captures found in the engagement workspace.");
            return;
        };
        let selected = path.display().to_string();
        if selected != self.capture_path {
            // What was established about the previous file says nothing
            // about this one.
            engagement.capture_handshake_validated = None;
            engagement.capture_validation_message = None;
            engagement.capture_sha256 = None;
            engagement.capture_bytes = std::fs::metadata(path).ok().map(|data| data.len());
            if let Err(error) = self.store.save(engagement) {
                self.fail(error);
                return;
            }
        }
        self.capture_path = selected;
        self.status = format!(
            "Selected capture: {}. Press V to validate it.",
            path.display()
        );
    }

    fn log(&mut self, line: impl Into<String>) {
        self.logs.push(line.into());
        if self.logs.len() > LOG_LIMIT {
            let excess = self.logs.len() - LOG_LIMIT / 2;
            self.logs.drain(..excess);
        }
    }

    fn fail(&mut self, error: impl std::fmt::Display) {
        let message = error.to_string();
        self.status = format!("ERROR: {message}");
        self.log(self.status.clone());
    }
}

fn report_caution(holds_secret: bool) -> &'static str {
    if holds_secret {
        " — it contains the recovered passphrase; store and share it accordingly."
    } else {
        ""
    }
}

fn format_duration(seconds: u64) -> String {
    match seconds {
        0..60 => format!("{seconds}s"),
        60..3600 => format!("{}m {:02}s", seconds / 60, seconds % 60),
        _ => format!("{}h {:02}m", seconds / 3600, seconds % 3600 / 60),
    }
}

fn panic_text(payload: &(dyn Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "an internal error".to_owned())
}

fn expand_tilde(value: &str) -> PathBuf {
    if value == "~" {
        return dirs::home_dir().unwrap_or_else(|| PathBuf::from(value));
    }
    if let Some(relative) = value.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(relative);
    }
    PathBuf::from(value)
}

/// Hands `text` to the first clipboard tool that takes it and returns that
/// tool's name.
fn copy_to_clipboard(text: &str) -> Option<&'static str> {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let candidates: &[(&'static str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];
    for (tool, arguments) in candidates {
        let Ok(mut child) = Command::new(tool)
            .args(*arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        let written = child
            .stdin
            .take()
            .is_some_and(|mut stdin| stdin.write_all(text.as_bytes()).is_ok());
        if child.wait().is_ok_and(|status| status.success()) && written {
            return Some(tool);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workflow::stubs;
    use std::fs;
    use std::path::Path;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn wait_until(app: &mut App, what: &str, mut done: impl FnMut(&mut App) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            app.poll_tasks();
            if done(app) {
                return;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// An app wired to stand-in tools, with an engagement and an adapter.
    fn stubbed_app(root: &Path) -> App {
        let system = stubs::install(root);
        let mut app = App::with_system(Some(root.join("data")), system).unwrap();
        let mut engagement = app.store.create("Operator", "SOW-42").unwrap();
        engagement.interface = Some("wlan-test".to_owned());
        app.engagement = Some(engagement);
        app
    }

    fn helper_calls(root: &Path) -> String {
        fs::read_to_string(root.join("state/helper.calls")).unwrap_or_default()
    }

    fn access_point(bssid: &str) -> AccessPoint {
        AccessPoint {
            bssid: bssid.into(),
            channel: 6,
            privacy: "WPA2".into(),
            cipher: "CCMP".into(),
            authentication: "PSK".into(),
            power: -42,
            beacons: 100,
            essid: "OfficeWiFi".into(),
        }
    }

    /// A second network beside the one `access_point` describes.
    fn other_access_point() -> AccessPoint {
        AccessPoint {
            essid: "Warehouse".into(),
            channel: 11,
            ..access_point("11:22:33:44:55:66")
        }
    }

    /// An app with two discovered networks, the first of them selected.
    fn app_with_a_selected_target(root: &Path) -> App {
        let mut app = App::new(Some(root.to_owned())).unwrap();
        app.engagement = Some(app.store.create("Operator", "SOW-42").unwrap());
        app.access_points = vec![access_point("AA:BB:CC:DD:EE:FF"), other_access_point()];
        app.select_access_point();
        let engagement = app.engagement.as_mut().unwrap();
        engagement.capture_prefix = Some(engagement.workspace.join("capture-20260101T000000Z"));
        engagement.capture_sha256 = Some("ab".repeat(32));
        engagement.capture_bytes = Some(4096);
        engagement.capture_handshake_validated = Some(true);
        engagement.capture_validation_message = Some("A complete WPA handshake.".into());
        app.capture_path = "/tmp/capture-01.cap".into();
        app.tab = Tab::Discover;
        app
    }

    fn saved_record(app: &App) -> String {
        let workspace = &app.engagement.as_ref().unwrap().workspace;
        fs::read_to_string(workspace.join("engagement.json")).unwrap()
    }

    #[test]
    fn another_target_takes_the_capture_of_the_previous_one_out_of_the_record() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = app_with_a_selected_target(temporary.path());

        // Selecting the same network again changes nothing.
        app.handle_key(key(KeyCode::Enter));
        let engagement = app.engagement.as_ref().unwrap();
        assert_eq!(engagement.capture_handshake_validated, Some(true));
        assert_eq!(engagement.capture_bytes, Some(4096));
        assert_eq!(app.capture_path, "/tmp/capture-01.cap");
        assert!(saved_record(&app).contains(&"ab".repeat(32)));

        // Another network does, at once: no audit result is at stake.
        app.tab = Tab::Discover;
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Enter));
        let engagement = app.engagement.as_ref().unwrap();
        assert_eq!(engagement.target_essid.as_deref(), Some("Warehouse"));
        assert_eq!(engagement.target_channel, Some(11));
        assert!(!engagement.has_target_results());
        assert_eq!(engagement.capture_bytes, None);
        assert_eq!(engagement.capture_validation_message, None);
        assert!(app.capture_path.is_empty());
        assert!(engagement.events.iter().any(|event| {
            event.event == "target_results_cleared"
                && event.detail.contains("OfficeWiFi (AA:BB:CC:DD:EE:FF)")
        }));
        assert!(
            app.status.contains("taken out of the record"),
            "{}",
            app.status
        );
        assert_eq!(app.tab, Tab::Capture);
        assert!(!saved_record(&app).contains(&"ab".repeat(32)));
        // The audit step asks for a capture of the new target.
        assert_eq!(
            app.audit_obstacle(),
            Some("Capture a handshake first, or press L to select the latest capture.")
        );
    }

    #[test]
    fn another_target_after_an_audit_takes_a_second_enter() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = app_with_a_selected_target(temporary.path());
        {
            let engagement = app.engagement.as_mut().unwrap();
            engagement.audit_capture_path = Some(PathBuf::from("/tmp/capture-01.cap"));
            engagement.audit_wordlist = Some("list.txt".into());
            engagement.audit_wordlist_sha256 = Some("cd".repeat(32));
            engagement.audit_tool_version = Some("Aircrack-ng 1.7".into());
            engagement.audit_recovered = Some(true);
            engagement.audit_recovered_secret = Some(RecoveredSecret("synthetic-fixture".into()));
            engagement.audit_guesses = Some(2);
            engagement.audit_elapsed_seconds = Some(1);
            engagement.audit_keys_per_second = Some(2.0);
            engagement.audit_outcome = Some("Passphrase recovered.".into());
            app.store.save(engagement).unwrap();
        }

        // The first Enter only says what is at stake.
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Enter));
        let engagement = app.engagement.as_ref().unwrap();
        assert_eq!(engagement.target_essid.as_deref(), Some("OfficeWiFi"));
        assert_eq!(engagement.audit_recovered, Some(true));
        assert_eq!(app.tab, Tab::Discover);
        assert_eq!(app.capture_path, "/tmp/capture-01.cap");
        assert!(
            app.status
                .starts_with("Press Enter again within 5 seconds to select Warehouse.")
                && app.status.contains("recorded for OfficeWiFi"),
            "{}",
            app.status
        );
        assert!(
            app.logs
                .iter()
                .any(|line| line.contains("Generate the report first"))
        );
        assert!(saved_record(&app).contains("synthetic-fixture"));

        // A confirmation that comes too late is a first Enter again.
        let (at, _) = app.retarget_armed.as_mut().unwrap();
        *at = at
            .checked_sub(CONFIRM_WINDOW + Duration::from_secs(1))
            .unwrap();
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(
            app.engagement.as_ref().unwrap().target_essid.as_deref(),
            Some("OfficeWiFi")
        );
        assert!(saved_record(&app).contains("synthetic-fixture"));

        // The second Enter in time selects the network.
        app.handle_key(key(KeyCode::Enter));
        let engagement = app.engagement.as_ref().unwrap();
        assert_eq!(engagement.target_essid.as_deref(), Some("Warehouse"));
        assert_eq!(
            engagement.target_bssid.as_deref(),
            Some("11:22:33:44:55:66")
        );
        assert!(!engagement.has_target_results());
        assert!(!has_audit_record(engagement));
        for absent in [
            engagement.audit_wordlist.is_none(),
            engagement.audit_wordlist_sha256.is_none(),
            engagement.audit_tool_version.is_none(),
            engagement.audit_guesses.is_none(),
            engagement.audit_elapsed_seconds.is_none(),
            engagement.audit_keys_per_second.is_none(),
        ] {
            assert!(absent);
        }
        assert!(app.retarget_armed.is_none());
        assert!(app.capture_path.is_empty());
        assert_eq!(app.tab, Tab::Capture);
        let saved = saved_record(&app);
        assert!(!saved.contains("synthetic-fixture"));
        assert!(saved.contains("target_results_cleared"));
    }

    #[test]
    fn records_target_only_after_discovery_selection() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = App::new(Some(temporary.path().to_owned())).unwrap();
        app.engagement = Some(app.store.create("Operator", "SOW-42").unwrap());
        app.access_points.push(access_point("AA:BB:CC:DD:EE:FF"));

        app.select_access_point();

        let engagement = app.engagement.as_ref().unwrap();
        assert_eq!(engagement.in_scope_targets, "OfficeWiFi");
        assert_eq!(engagement.target_essid.as_deref(), Some("OfficeWiFi"));
        assert_eq!(
            engagement.target_bssid.as_deref(),
            Some("AA:BB:CC:DD:EE:FF")
        );
        assert_eq!(engagement.target_channel, Some(6));
        assert_eq!(app.tab, Tab::Capture);
    }

    #[test]
    fn blocks_adapter_navigation_until_step_one_is_complete() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = App::new(Some(temporary.path().to_owned())).unwrap();
        app.authorization_field = 2;

        app.handle_key(key(KeyCode::Char('2')));

        assert_eq!(app.tab, Tab::Authorize);
        assert!(app.engagement.is_none());
        assert!(app.status.contains("Complete Step 1"));
    }

    #[test]
    fn confirmed_navigation_creates_engagement_before_opening_adapter() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = App::new(Some(temporary.path().to_owned())).unwrap();
        app.operator = "Operator".into();
        app.authorization_reference = "SOW-42".into();
        app.authorization_confirmed = true;
        app.authorization_field = 2;

        app.handle_key(key(KeyCode::Char('2')));

        assert_eq!(app.tab, Tab::Adapter);
        assert!(app.engagement.is_some());
        assert!(!app.status.starts_with("ERROR:"));
    }

    #[test]
    fn adapter_actions_redirect_invalid_state_to_authorize() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = App::new(Some(temporary.path().to_owned())).unwrap();
        app.tab = Tab::Adapter;

        app.handle_key(key(KeyCode::Char('r')));

        assert_eq!(app.tab, Tab::Authorize);
        assert!(!app.task_running);
        assert!(app.status.contains("Complete Step 1"));
    }

    #[test]
    fn a_second_adapter_is_refused_while_the_first_is_in_monitor_mode() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        app.monitor.set(Some("wlan-test".to_owned()));
        app.interfaces = vec![WirelessInterface {
            name: "wlan-other".into(),
            mode: "managed".into(),
            ..WirelessInterface::default()
        }];
        app.tab = Tab::Adapter;

        app.handle_key(key(KeyCode::Enter));

        assert!(
            app.status.contains("wlan-test is still in monitor mode"),
            "{}",
            app.status
        );
        assert_eq!(
            app.engagement.as_ref().unwrap().interface.as_deref(),
            Some("wlan-test")
        );
        assert_eq!(app.tab, Tab::Adapter);
    }

    #[test]
    fn x_restores_the_highlighted_monitor_adapter_and_refreshes_the_list() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        fs::write(temporary.path().join("state/type"), "monitor").unwrap();
        app.monitor.set(Some("wlan-test".to_owned()));
        app.interfaces = vec![WirelessInterface {
            name: "wlan-test".into(),
            mode: "monitor".into(),
            ..WirelessInterface::default()
        }];
        app.tab = Tab::Adapter;

        app.handle_key(key(KeyCode::Char('x')));
        assert_eq!(app.task_kind, Some(TaskKind::Restore));
        // A restoration is never interrupted half-way.
        app.handle_key(key(KeyCode::Esc));
        app.handle_key(key(KeyCode::Esc));
        wait_until(&mut app, "the restoration and the refresh", |app| {
            !app.task_running && app.status.starts_with("Found")
        });

        assert!(helper_calls(temporary.path()).contains("protocol-2 monitor-stop wlan-test"));
        assert_eq!(app.monitor_interface(), None);
        assert_eq!(app.interfaces[0].mode, "managed");
        let engagement = app.engagement.as_ref().unwrap();
        assert!(
            engagement
                .events
                .iter()
                .any(|event| event.event == "interface_restore")
        );
    }

    #[test]
    fn x_on_an_adapter_that_is_back_in_use_claims_no_restoration() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        // The adapter left monitor mode behind the program's back and is
        // connected again: the helper refuses to reset it.
        fs::write(temporary.path().join("state/type"), "managed").unwrap();
        fs::write(temporary.path().join("state/stop.refuse"), "").unwrap();
        app.monitor.set(Some("wlan-test".to_owned()));
        app.interfaces = vec![WirelessInterface {
            name: "wlan-test".into(),
            mode: "managed".into(),
            ..WirelessInterface::default()
        }];
        app.tab = Tab::Adapter;

        app.handle_key(key(KeyCode::Char('x')));
        assert_eq!(app.task_kind, Some(TaskKind::Restore));
        wait_until(&mut app, "the restoration and the refresh", |app| {
            !app.task_running && app.status.starts_with("Found")
        });

        assert!(helper_calls(temporary.path()).contains("protocol-2 monitor-stop wlan-test"));
        // Nothing is left to hand back, and nothing is said to have been.
        assert_eq!(app.monitor_interface(), None);
        assert!(
            app.logs
                .iter()
                .any(|line| line.contains("nothing to restore"))
        );
        assert!(app.logs.iter().all(|line| !line.contains("ERROR")));
        let engagement = app.engagement.as_ref().unwrap();
        assert!(
            engagement
                .events
                .iter()
                .all(|event| event.event != "interface_restore")
        );
        // Leaving the program has nothing more to do for the adapter.
        let calls_before = helper_calls(temporary.path());
        let mut notices = Vec::new();
        let warnings = app.shutdown(|notice| notices.push(notice.to_owned()));
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(notices.is_empty(), "{notices:?}");
        assert_eq!(helper_calls(temporary.path()), calls_before);
    }

    #[test]
    fn leaving_with_an_adapter_that_is_back_in_use_is_not_a_failure() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        fs::write(temporary.path().join("state/stop.refuse"), "").unwrap();
        app.monitor.set(Some("wlan-test".to_owned()));

        let warnings = app.shutdown(|_| {});

        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(app.monitor_interface(), None);
        let engagement = app.engagement.as_ref().unwrap();
        assert!(
            engagement
                .events
                .iter()
                .all(|event| event.event != "interface_restore")
        );
    }

    #[test]
    fn leaving_with_an_adapter_that_cannot_be_restored_says_so() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        fs::write(temporary.path().join("state/stop.fail"), "").unwrap();
        app.monitor.set(Some("wlan-test".to_owned()));

        let warnings = app.shutdown(|_| {});

        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("wlan-test could not be returned to managed mode"),
            "{warnings:?}"
        );
        assert_eq!(app.monitor_interface().as_deref(), Some("wlan-test"));
    }

    #[test]
    fn leaving_tries_again_when_a_hangup_ends_the_first_restoration() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        fs::write(temporary.path().join("state/stop.hangup-once"), "").unwrap();
        fs::write(temporary.path().join("state/type"), "monitor\n").unwrap();
        app.monitor.set(Some("wlan-test".to_owned()));

        let warnings = app.shutdown(|_| {});

        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(app.monitor_interface(), None);
        // The first call was the one that died.
        assert!(!temporary.path().join("state/stop.hangup-once").exists());
        assert_eq!(
            fs::read_to_string(temporary.path().join("state/type"))
                .unwrap()
                .trim(),
            "managed"
        );
    }

    #[test]
    fn esc_twice_stops_a_scan_keeps_its_results_and_exit_restores_the_adapter() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        fs::write(temporary.path().join("state/wait"), "").unwrap();
        app.tab = Tab::Discover;

        app.handle_key(key(KeyCode::Char('s')));
        assert!(app.task_running);
        assert_eq!(app.task_kind, Some(TaskKind::Scan));
        assert_eq!(app.task_phase(), "scanning");

        // While the scan records into the engagement, nothing else may.
        app.access_points.push(access_point("AA:BB:CC:DD:EE:FF"));
        app.handle_key(key(KeyCode::Enter));
        assert!(app.status.contains("still running"), "{}", app.status);
        assert!(app.engagement.as_ref().unwrap().target_bssid.is_none());
        app.handle_key(key(KeyCode::Char('s')));
        assert!(app.status.contains("press Esc twice"), "{}", app.status);

        let root = temporary.path().to_owned();
        wait_until(&mut app, "the scan to start", |_| {
            helper_calls(&root).contains(" scan ")
        });
        app.handle_key(key(KeyCode::Esc));
        assert!(app.task_running);
        assert!(app.status.contains("Press Esc again"), "{}", app.status);
        app.handle_key(key(KeyCode::Esc));
        assert!(app.status.starts_with("Stopping"), "{}", app.status);
        wait_until(&mut app, "the scan to stop", |app| !app.task_running);

        assert_eq!(app.access_points.len(), 1);
        assert_eq!(app.access_points[0].essid, "test");
        assert!(app.status.contains("stopped early"), "{}", app.status);
        assert_eq!(app.monitor_interface().as_deref(), Some("wlan-test"));
        assert!(!app.should_quit);

        assert!(app.shutdown(|_| {}).is_empty());
        assert_eq!(app.monitor_interface(), None);
        assert!(helper_calls(temporary.path()).contains("protocol-2 monitor-stop wlan-test"));
    }

    #[test]
    fn leaving_during_a_capture_does_not_wait_for_the_check_of_the_saved_file() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        {
            let engagement = app.engagement.as_mut().unwrap();
            engagement.target_bssid = Some("00:0B:86:C2:A4:85".into());
            engagement.target_essid = Some("test".into());
            engagement.target_channel = Some(6);
        }
        fs::write(temporary.path().join("state/table"), "table-no-handshake").unwrap();
        // The check of the saved capture would take far longer than this
        // test may: leaving has to stop it, not only the recording.
        fs::write(temporary.path().join("state/table.delay"), "40").unwrap();
        app.tab = Tab::Capture;
        app.handle_key(key(KeyCode::Char('c')));
        assert_eq!(app.task_kind, Some(TaskKind::Capture));
        let root = temporary.path().to_owned();
        wait_until(&mut app, "the capture to start", |_| {
            helper_calls(&root).contains(" capture ")
        });

        let started = Instant::now();
        let warnings = app.shutdown(|_| {});

        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "leaving took {:?}",
            started.elapsed()
        );
        assert!(!app.task_running);
        assert_eq!(app.monitor_interface(), None);
        // The recording itself was saved and adopted, with its verdict open.
        let engagement = app.engagement.as_ref().unwrap();
        assert!(engagement.capture_sha256.is_some());
        assert_eq!(engagement.capture_handshake_validated, None);
    }

    #[test]
    fn q_twice_stops_the_running_task_and_then_quits() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        fs::write(temporary.path().join("state/wait"), "").unwrap();
        app.tab = Tab::Discover;
        app.handle_key(key(KeyCode::Char('s')));
        let root = temporary.path().to_owned();
        wait_until(&mut app, "the scan to start", |_| {
            helper_calls(&root).contains(" scan ")
        });

        app.handle_key(key(KeyCode::Char('q')));
        assert!(!app.should_quit);
        assert!(app.status.contains("Press Q again"), "{}", app.status);
        app.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(!app.should_quit, "quits only after the task has ended");
        wait_until(&mut app, "the app to quit", |app| app.should_quit);
        assert!(!app.task_running);
        // What the scan recorded was adopted before quitting.
        assert!(app.engagement.as_ref().unwrap().scan_prefix.is_some());
    }

    #[test]
    fn quitting_without_a_task_is_immediate() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        app.tab = Tab::Report;
        app.handle_key(key(KeyCode::Char('q')));
        assert!(app.should_quit);
        assert!(app.shutdown(|_| {}).is_empty());
        assert!(helper_calls(temporary.path()).is_empty());
    }

    #[test]
    fn a_worker_that_dies_is_reported_instead_of_hanging_the_interface() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        app.spawn_task(TaskKind::Validate, "Test", "test", None, None, |_, _| {
            panic!("synthetic failure")
        });
        wait_until(&mut app, "the dead worker to be noticed", |app| {
            !app.task_running
        });
        assert!(app.status.contains("failed unexpectedly"), "{}", app.status);
        assert!(app.status.contains("synthetic failure"), "{}", app.status);
        // The interface is usable again.
        app.tab = Tab::Adapter;
        app.handle_key(key(KeyCode::Char('r')));
        assert_eq!(app.task_kind, Some(TaskKind::Inventory));
        wait_until(&mut app, "the inventory", |app| !app.task_running);
        assert_eq!(app.interfaces.len(), 1);
    }

    #[test]
    fn a_capture_leads_to_the_audit_only_when_it_can_be_audited() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        app.tab = Tab::Capture;
        let summary = |evidence| CaptureSummary {
            captures: vec![PathBuf::from("/tmp/capture-01.cap")],
            validation: Some(CaptureValidation {
                evidence,
                message: String::new(),
            }),
            stopped_by_operator: false,
            stopped_on_handshake: false,
        };

        app.apply_outcome(TaskOutcome::Capture(summary(
            HandshakeEvidence::NoHandshake,
        )));
        assert_eq!(app.tab, Tab::Capture);
        assert!(app.status.contains("no WPA handshake"), "{}", app.status);
        assert_eq!(app.capture_path, "/tmp/capture-01.cap");

        app.apply_outcome(TaskOutcome::Capture(summary(HandshakeEvidence::Pmkid)));
        assert_eq!(app.tab, Tab::Audit);
        assert!(app.status.contains("PMKID"), "{}", app.status);
    }

    #[test]
    fn an_audit_is_refused_for_a_capture_without_handshake_material() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        app.tab = Tab::Audit;
        app.handle_key(key(KeyCode::Enter));
        assert!(
            app.status.contains("Select a discovered target"),
            "{}",
            app.status
        );

        let engagement = app.engagement.as_mut().unwrap();
        engagement.target_bssid = Some("00:0D:93:EB:B0:8C".into());
        engagement.capture_handshake_validated = Some(false);
        app.capture_path = "/tmp/capture-01.cap".into();
        app.handle_key(key(KeyCode::Enter));
        assert!(
            app.status.contains("no handshake or PMKID"),
            "{}",
            app.status
        );
        assert!(
            !app.task_running,
            "nothing is downloaded for an audit that cannot run"
        );
    }

    #[test]
    fn an_audit_runs_from_the_keyboard_and_shows_the_passphrase_honestly() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        let workspace = app.engagement.as_ref().unwrap().workspace.clone();
        let capture = workspace.join("manual.cap");
        let wordlist = workspace.join("list.txt");
        fs::write(&capture, b"capture").unwrap();
        fs::write(&wordlist, b"one\ntwo\n").unwrap();
        app.engagement.as_mut().unwrap().target_bssid = Some("00:0D:93:EB:B0:8C".into());
        app.capture_path = capture.display().to_string();
        app.tab = Tab::Audit;

        app.handle_key(key(KeyCode::Char('m')));
        for character in wordlist.display().to_string().chars() {
            app.handle_key(key(KeyCode::Char(character)));
        }
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.task_kind, Some(TaskKind::Audit));
        assert!(
            !app.audit_manual_edit,
            "the progress view replaces the path editor"
        );
        wait_until(&mut app, "the audit", |app| !app.task_running);

        assert_eq!(app.tab, Tab::Report);
        assert_eq!(
            app.secret.as_ref().map(|secret| secret.0.as_str()),
            Some("biscotte")
        );
        assert!(app.logs.iter().all(|line| !line.contains("biscotte")));
        let engagement = app.engagement.as_ref().unwrap();
        assert_eq!(engagement.audit_wordlist.as_deref(), Some("list.txt"));
        assert_eq!(
            engagement.audit_wordlist_sha256.as_deref().map(str::len),
            Some(64)
        );

        app.handle_key(key(KeyCode::Enter));
        assert!(app.secret.is_none());
        assert!(
            app.status.contains("stays in engagement.json"),
            "{}",
            app.status
        );
        assert!(!app.status.contains("cleared from memory"));

        app.handle_key(key(KeyCode::Char('g')));
        assert!(
            app.status.starts_with("Assessment report saved:"),
            "{}",
            app.status
        );
        assert!(app.status.contains("contains the recovered passphrase"));
        app.handle_key(key(KeyCode::Char('p')));
        assert!(app.status.starts_with("PDF saved:"), "{}", app.status);
        assert!(workspace.join("assessment-report.pdf").is_file());
    }

    #[test]
    fn selecting_another_capture_forgets_the_previous_verdict() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = stubbed_app(temporary.path());
        let workspace = app.engagement.as_ref().unwrap().workspace.clone();
        fs::write(workspace.join("capture-20260101T000000Z-01.cap"), b"new").unwrap();
        app.capture_path = "/somewhere/else.cap".into();
        app.engagement.as_mut().unwrap().capture_handshake_validated = Some(true);
        app.tab = Tab::Audit;

        app.handle_key(key(KeyCode::Char('l')));

        assert!(
            app.capture_path
                .ends_with("capture-20260101T000000Z-01.cap")
        );
        let engagement = app.engagement.as_ref().unwrap();
        assert_eq!(engagement.capture_handshake_validated, None);
        assert_eq!(engagement.capture_bytes, Some(3));
    }

    #[test]
    fn the_activity_log_is_bounded() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = App::new(Some(temporary.path().to_owned())).unwrap();
        for index in 0..(LOG_LIMIT * 3) {
            app.log(format!("line {index}"));
        }
        assert!(app.logs.len() <= LOG_LIMIT);
        assert_eq!(
            app.logs.last().unwrap(),
            &format!("line {}", LOG_LIMIT * 3 - 1)
        );
    }

    #[test]
    fn formats_time_left() {
        assert_eq!(format_duration(45), "45s");
        assert_eq!(format_duration(125), "2m 05s");
        assert_eq!(format_duration(3725), "1h 02m");
    }
}

/// The screens of the README recording, staged with demonstration data; see
/// `tools/readme-gif/README.md`.
#[cfg(test)]
#[path = "../tools/readme-gif/screens.rs"]
mod readme_screens;
