use crate::command::preflight;
use crate::model::{AccessPoint, AuditResult, Engagement, RecoveredSecret, WirelessInterface};
use crate::report::write_report;
use crate::store::EngagementStore;
use crate::wordlists::{TOP_WORDLISTS, download_wordlist, write_catalog_attribution};
use crate::workflow::{
    self, audit, capture_handshake, enable_monitor_mode, passive_scan, restore_interface,
};
use anyhow::{Context, Result};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Instant;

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

#[derive(Debug)]
enum TaskMessage {
    Inventory {
        result: Result<Vec<WirelessInterface>, String>,
        logs: Vec<String>,
    },
    Scan {
        engagement: Engagement,
        result: Result<Vec<AccessPoint>, String>,
        logs: Vec<String>,
        monitor_active: bool,
    },
    Capture {
        engagement: Engagement,
        result: Result<Vec<PathBuf>, String>,
        logs: Vec<String>,
    },
    ValidateCapture {
        engagement: Engagement,
        result: Result<crate::model::CaptureValidation, String>,
        logs: Vec<String>,
    },
    Audit {
        engagement: Engagement,
        result: Result<AuditResult, String>,
        logs: Vec<String>,
    },
    Wordlist {
        result: Result<PathBuf, String>,
        logs: Vec<String>,
        name: String,
        audit_after: bool,
    },
    Restore {
        engagement: Engagement,
        result: Result<(), String>,
        logs: Vec<String>,
    },
}

pub struct App {
    pub tab: Tab,
    pub should_quit: bool,
    pub task_running: bool,
    pub task_label: String,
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
    pub audit_manual_edit: bool,
    pub monitor_active: bool,
    pub secret: Option<RecoveredSecret>,
    pub store: EngagementStore,
    sender: Sender<TaskMessage>,
    receiver: Receiver<TaskMessage>,
}

impl App {
    pub fn new(data_dir: Option<PathBuf>) -> Result<Self> {
        let store = EngagementStore::new(data_dir)?;
        let (sender, receiver) = mpsc::channel();
        let mut logs = vec![
            "LEGAL NOTICE: authorized use only; operator accepts sole responsibility. Run wifistriker --legal for full terms."
                .to_owned(),
        ];
        let missing: Vec<_> = preflight()
            .into_iter()
            .filter_map(|(name, path)| path.is_none().then_some(name))
            .collect();
        if missing.is_empty() {
            logs.push("Preflight passed. Required Linux wireless tools are available.".to_owned());
        } else {
            logs.push(format!("Missing required commands: {}", missing.join(", ")));
        }
        Ok(Self {
            tab: Tab::Authorize,
            should_quit: false,
            task_running: false,
            task_label: String::new(),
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
            audit_manual_edit: false,
            monitor_active: false,
            secret: None,
            store,
            sender,
            receiver,
        })
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if self.secret.is_some() {
            match key.code {
                KeyCode::Enter | KeyCode::Esc | KeyCode::Char('c') | KeyCode::Char('C') => {
                    self.secret = None;
                    self.status = "Recovered value dismissed and cleared from memory.".to_owned();
                }
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    if let Some(secret) = &self.secret {
                        copy_to_clipboard(&secret.0);
                        self.status = "Recovered passphrase copied to clipboard (session memory will clear on dismiss).".to_owned();
                        self.logs.push(
                            "Recovered passphrase copied to clipboard by operator request."
                                .to_owned(),
                        );
                    }
                }
                _ => {}
            }
            return;
        }
        if self.tab == Tab::Audit && self.audit_manual_edit {
            self.handle_audit(key);
            return;
        }

        let typing = self.tab == Tab::Authorize && self.authorization_field < 2;

        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c')) {
            if self.task_running {
                self.fail("A task is running. Wait for its bounded timeout before quitting.");
            } else {
                self.should_quit = true;
            }
            return;
        }

        if !typing {
            if matches!(key.code, KeyCode::Char('q')) {
                if self.task_running {
                    self.fail("A task is running. Wait for its bounded timeout before quitting.");
                } else {
                    self.should_quit = true;
                }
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

    fn navigate_to(&mut self, destination: Tab) {
        if destination == Tab::Authorize || self.engagement.is_some() {
            self.tab = destination;
            return;
        }

        if self.tab == Tab::Authorize && self.authorization_confirmed {
            self.create_engagement();
            if self.engagement.is_some() {
                self.tab = destination;
            }
            return;
        }

        self.redirect_to_authorize();
    }

    fn redirect_to_authorize(&mut self) {
        self.tab = Tab::Authorize;
        self.status =
            "Complete Step 1 and confirm written authorization before continuing.".to_owned();
        self.logs.push(self.status.clone());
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
        match self
            .store
            .create(&self.operator, &self.authorization_reference)
        {
            Ok(engagement) => {
                self.logs
                    .push(format!("Engagement created: {}", engagement.engagement_id));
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
            _ => {}
        }
    }

    fn spawn_inventory(&mut self) {
        if !self.ready_for_task() {
            return;
        }
        self.begin_task_with(
            "Inspecting wireless adapters",
            "Enumerating wireless adapters and checking connectivity guards (ip/iw/nmcli).",
            None,
        );
        let sender = self.sender.clone();
        thread::spawn(move || match workflow::inventory() {
            Ok(output) => {
                let _ = sender.send(TaskMessage::Inventory {
                    result: Ok(output.value),
                    logs: output.logs,
                });
            }
            Err(error) => {
                let _ = sender.send(TaskMessage::Inventory {
                    result: Err(format!("{error:#}")),
                    logs: vec![],
                });
            }
        });
    }

    fn select_interface(&mut self) {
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
        let Some(engagement) = self.engagement.as_mut() else {
            self.fail("Create an authorized engagement first.");
            return;
        };
        engagement.interface = Some(interface.name.clone());
        engagement.original_mode = Some(interface.mode.clone());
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
        let Some(mut engagement) = self.engagement.clone() else {
            self.fail("Create an engagement and select an adapter first.");
            return;
        };
        if engagement.interface.is_none() {
            self.fail("Select a dedicated adapter first.");
            return;
        }
        let duration = self.scan_duration;
        let was_active = self.monitor_active;
        let stage = if was_active {
            "Passive discovery sweep in progress"
        } else {
            "Preparing adapter for passive discovery (monitor mode + scan)"
        };
        let detail = format!(
            "{stage}: band abg, duration {duration}s, output prefix {} (passive/receiver-only; no deauth, no injection).",
            engagement.workspace.display()
        );
        self.begin_task_with("Passive discovery in progress", detail, Some(duration));
        let sender = self.sender.clone();
        let store = self.store.clone();
        thread::spawn(move || {
            let mut logs = Vec::new();
            let mut monitor_active = was_active;
            if !monitor_active {
                match enable_monitor_mode(&mut engagement, &store) {
                    Ok(output) => {
                        logs.extend(output.logs);
                        monitor_active = true;
                    }
                    Err(error) => {
                        let _ = sender.send(TaskMessage::Scan {
                            engagement,
                            result: Err(format!("{error:#}")),
                            logs,
                            monitor_active,
                        });
                        return;
                    }
                }
            }
            match passive_scan(&mut engagement, &store, duration) {
                Ok(output) => {
                    logs.extend(output.logs);
                    let _ = sender.send(TaskMessage::Scan {
                        engagement,
                        result: Ok(output.value),
                        logs,
                        monitor_active,
                    });
                }
                Err(error) => {
                    let _ = sender.send(TaskMessage::Scan {
                        engagement,
                        result: Err(format!("{error:#}")),
                        logs,
                        monitor_active,
                    });
                }
            }
        });
    }

    fn select_access_point(&mut self) {
        let Some(target) = self.access_points.get(self.access_point_index).cloned() else {
            self.fail("Press S to run passive discovery first.");
            return;
        };
        let Some(engagement) = self.engagement.as_mut() else {
            self.fail("Create an authorized engagement first.");
            return;
        };
        engagement.in_scope_targets = target.essid.clone();
        engagement.scope_note = format!(
            "Target selected after passive discovery: {} ({})",
            target.essid, target.bssid
        );
        engagement.target_bssid = Some(target.bssid.clone());
        engagement.target_essid = Some(target.essid.clone());
        engagement.target_channel = Some(target.channel);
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
            "Target: {} · {} · channel {} (selected)",
            target.essid, target.bssid, target.channel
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
        let Some(mut engagement) = self.engagement.clone() else {
            self.fail("Create an engagement first.");
            return;
        };
        let duration = self.capture_duration;
        let detail = format!(
            "Passive handshake capture in progress: target {} ({}) channel {}, duration {}s; listening for a natural WPA handshake (no deauth/injection).",
            engagement
                .target_essid
                .as_deref()
                .unwrap_or("selected target"),
            engagement.target_bssid.as_deref().unwrap_or("—"),
            engagement
                .target_channel
                .map(|v| v.to_string())
                .unwrap_or_else(|| "—".into()),
            duration
        );
        self.begin_task_with(
            "Passive handshake capture in progress",
            detail,
            Some(duration),
        );
        let sender = self.sender.clone();
        let store = self.store.clone();
        thread::spawn(
            move || match capture_handshake(&mut engagement, &store, duration) {
                Ok(output) => {
                    let _ = sender.send(TaskMessage::Capture {
                        engagement,
                        result: Ok(output.value),
                        logs: output.logs,
                    });
                }
                Err(error) => {
                    let _ = sender.send(TaskMessage::Capture {
                        engagement,
                        result: Err(format!("{error:#}")),
                        logs: vec![],
                    });
                }
            },
        );
    }

    fn spawn_capture_validation(&mut self) {
        if !self.ready_for_task() {
            return;
        }
        let Some(mut engagement) = self.engagement.clone() else {
            self.fail("Create an engagement first.");
            return;
        };
        if self.capture_path.is_empty() {
            self.fail("Select or capture a .cap file first.");
            return;
        }
        let capture = expand_tilde(&self.capture_path);
        let detail = format!(
            "Validating capture for WPA handshake/EAPOL evidence: {}",
            capture.display()
        );
        self.begin_task_with("Validating capture handshake", detail, None);
        let sender = self.sender.clone();
        let store = self.store.clone();
        thread::spawn(move || {
            match workflow::validate_capture(&mut engagement, &store, &capture) {
                Ok(output) => {
                    let _ = sender.send(TaskMessage::ValidateCapture {
                        engagement,
                        result: Ok(output.value),
                        logs: output.logs,
                    });
                }
                Err(error) => {
                    let _ = sender.send(TaskMessage::ValidateCapture {
                        engagement,
                        result: Err(format!("{error:#}")),
                        logs: vec![],
                    });
                }
            }
        });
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
            KeyCode::Down if self.wordlist_index + 1 < TOP_WORDLISTS.len() => {
                self.wordlist_index += 1
            }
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

    fn spawn_wordlist_download(&mut self, audit_after: bool) {
        if !self.ready_for_task() {
            return;
        }
        let spec = TOP_WORDLISTS[self.wordlist_index];
        self.begin_task_with(
            &format!("Preparing {}", spec.name),
            format!(
                "Preparing managed wordlist {}: verifying cache or downloading/verifying SHA-256 before use.",
                spec.name
            ),
            None,
        );
        let sender = self.sender.clone();
        let store = self.store.clone();
        thread::spawn(move || {
            let mut logs = Vec::new();
            let result = match write_catalog_attribution(&store) {
                Ok(()) => match download_wordlist(spec, &store) {
                    Ok((path, download_logs)) => {
                        logs.extend(download_logs);
                        Ok(path)
                    }
                    Err(error) => Err(format!("{error:#}")),
                },
                Err(error) => Err(format!("{error:#}")),
            };
            let _ = sender.send(TaskMessage::Wordlist {
                result,
                logs,
                name: spec.name.to_owned(),
                audit_after,
            });
        });
    }

    fn spawn_audit(&mut self) {
        if !self.ready_for_task() {
            return;
        }
        let Some(mut engagement) = self.engagement.clone() else {
            self.fail("Create an engagement first.");
            return;
        };
        if self.capture_path.is_empty() || self.wordlist_path.is_empty() {
            self.fail("A capture and wordlist path are required.");
            return;
        }
        if engagement.capture_handshake_validated == Some(false) {
            self.fail("Selected capture has no validated WPA handshake. Capture/validate a handshake before auditing.");
            return;
        }
        let capture = expand_tilde(&self.capture_path);
        let wordlist = expand_tilde(&self.wordlist_path);
        if let Some(spec) = TOP_WORDLISTS
            .iter()
            .find(|spec| spec.local_path(&self.store) == wordlist)
        {
            engagement.audit_wordlist = Some(spec.name.to_owned());
            engagement.audit_wordlist_sha256 = Some(spec.sha256.to_owned());
        } else {
            engagement.audit_wordlist = wordlist
                .file_name()
                .map(|name| name.to_string_lossy().into_owned());
            engagement.audit_wordlist_sha256 = None;
        }
        let detail = format!(
            "Offline dictionary audit in progress: capture {}, wordlist {}, engine aircrack-ng (local CPU; recovered credentials are shown to the operator and recorded in engagement evidence).",
            capture
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("capture"),
            wordlist
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("wordlist")
        );
        self.begin_task_with("Offline dictionary audit in progress", detail, None);
        let sender = self.sender.clone();
        let store = self.store.clone();
        thread::spawn(
            move || match audit(&mut engagement, &store, &capture, &wordlist) {
                Ok(output) => {
                    let _ = sender.send(TaskMessage::Audit {
                        engagement,
                        result: Ok(output.value),
                        logs: output.logs,
                    });
                }
                Err(error) => {
                    let _ = sender.send(TaskMessage::Audit {
                        engagement,
                        result: Err(format!("{error:#}")),
                        logs: vec![],
                    });
                }
            },
        );
    }

    fn handle_report(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('p' | 'P') => {
                let Some(e) = self
                    .engagement
                    .as_ref()
                    .filter(|e| e.audit_recovered.is_some())
                else {
                    self.fail("Complete an audit before exporting its PDF.");
                    return;
                };
                match crate::pdf::export(e) {
                    Ok(path) => {
                        self.status = format!("PDF saved: {}", path.display());
                        self.logs.push(self.status.clone());
                    }
                    Err(error) => self.fail(error),
                }
            }
            KeyCode::Enter | KeyCode::Char('g') | KeyCode::Char('G') => self.generate_report(),
            KeyCode::Char('x') | KeyCode::Char('X') => self.spawn_restore(),
            _ => {}
        }
    }

    fn generate_report(&mut self) {
        let Some(engagement) = self.engagement.as_mut() else {
            self.fail("Create an engagement first.");
            return;
        };
        match write_report(engagement).and_then(|path| {
            self.store.save(engagement)?;
            Ok(path)
        }) {
            Ok(path) => {
                self.status = format!("Redacted report: {}", path.display());
                self.logs.push(self.status.clone());
            }
            Err(error) => self.fail(error),
        }
    }

    fn spawn_restore(&mut self) {
        if !self.ready_for_task() {
            return;
        }
        if !self.monitor_active {
            self.status = "Adapter is already in managed mode.".to_owned();
            return;
        }
        let Some(mut engagement) = self.engagement.clone() else {
            self.fail("No engagement adapter is available to restore.");
            return;
        };
        self.begin_task_with(
            "Restoring adapter to managed mode",
            "Restoring adapter to managed mode and returning NetworkManager control.",
            None,
        );
        let sender = self.sender.clone();
        let store = self.store.clone();
        thread::spawn(move || match restore_interface(&mut engagement, &store) {
            Ok(output) => {
                let _ = sender.send(TaskMessage::Restore {
                    engagement,
                    result: Ok(()),
                    logs: output.logs,
                });
            }
            Err(error) => {
                let _ = sender.send(TaskMessage::Restore {
                    engagement,
                    result: Err(format!("{error:#}")),
                    logs: vec![],
                });
            }
        });
    }

    pub fn poll_tasks(&mut self) {
        while let Ok(message) = self.receiver.try_recv() {
            self.clear_task();
            match message {
                TaskMessage::Inventory { result, logs } => {
                    self.logs.extend(logs);
                    match result {
                        Ok(interfaces) => {
                            self.interfaces = interfaces;
                            self.interface_index = 0;
                            self.status =
                                format!("Found {} wireless interface(s).", self.interfaces.len());
                        }
                        Err(error) => self.fail(error),
                    }
                }
                TaskMessage::Scan {
                    engagement,
                    result,
                    logs,
                    monitor_active,
                } => {
                    self.engagement = Some(engagement);
                    self.monitor_active = monitor_active;
                    self.logs.extend(logs);
                    match result {
                        Ok(access_points) => {
                            self.access_points = access_points;
                            self.access_point_index = 0;
                            self.status = format!(
                                "Passive discovery found {} AP(s).",
                                self.access_points.len()
                            );
                        }
                        Err(error) => self.fail(error),
                    }
                }
                TaskMessage::Capture {
                    engagement,
                    result,
                    logs,
                } => {
                    self.engagement = Some(engagement);
                    self.logs.extend(logs);
                    match result {
                        Ok(captures) => {
                            if let Some(latest) = captures.last() {
                                self.capture_path = latest.display().to_string();
                            }
                            self.status = format!(
                                "Saved {} capture file(s). Press V to validate handshake before audit.",
                                captures.len()
                            );
                            self.tab = Tab::Audit;
                        }
                        Err(error) => self.fail(error),
                    }
                }
                TaskMessage::ValidateCapture {
                    engagement,
                    result,
                    logs,
                } => {
                    self.engagement = Some(engagement);
                    self.logs.extend(logs);
                    match result {
                        Ok(validation) => {
                            self.status = validation.message;
                        }
                        Err(error) => self.fail(error),
                    }
                }
                TaskMessage::Audit {
                    engagement,
                    result,
                    logs,
                } => {
                    self.engagement = Some(engagement);
                    self.logs.extend(logs);
                    match result {
                        Ok(mut audit_result) => {
                            if audit_result.recovered {
                                let rate = audit_result
                                    .keys_per_second
                                    .map(|value| format!(" at {value:.2} k/s"))
                                    .unwrap_or_default();
                                self.status = format!(
                                    "Passphrase recovered after {} guesses{}.",
                                    audit_result
                                        .guesses
                                        .map(|value| value.to_string())
                                        .unwrap_or_else(|| "an unknown number of".to_owned()),
                                    rate,
                                );
                                self.secret = audit_result.secret.take();
                            } else {
                                self.status = audit_result.message.clone();
                            }
                            self.tab = Tab::Report;
                        }
                        Err(error) => self.fail(error),
                    }
                }
                TaskMessage::Wordlist {
                    result,
                    logs,
                    name,
                    audit_after,
                } => {
                    self.logs.extend(logs);
                    match result {
                        Ok(path) => {
                            self.wordlist_path = path.display().to_string();
                            self.status = format!("Verified and cached {name}.");
                            if audit_after {
                                self.spawn_audit();
                            }
                        }
                        Err(error) => self.fail(error),
                    }
                }
                TaskMessage::Restore {
                    engagement,
                    result,
                    logs,
                } => {
                    self.engagement = Some(engagement);
                    self.logs.extend(logs);
                    match result {
                        Ok(()) => {
                            self.monitor_active = false;
                            self.status = "Adapter restored to managed mode.".to_owned();
                        }
                        Err(error) => self.fail(error),
                    }
                }
            }
        }
    }

    fn begin_task_with(&mut self, label: &str, detail: impl Into<String>, total_secs: Option<u64>) {
        let detail = detail.into();
        self.task_running = true;
        self.task_label = label.to_owned();
        self.task_detail = detail.clone();
        self.task_started_at = Some(Instant::now());
        self.task_total_secs = total_secs;
        self.status = detail.clone();
        self.logs.push(detail);
    }

    pub fn task_elapsed_secs(&self) -> u64 {
        self.task_started_at
            .map(|started| started.elapsed().as_secs())
            .unwrap_or(0)
    }

    pub fn task_eta_secs(&self) -> Option<u64> {
        let total = self.task_total_secs?;
        Some(total.saturating_sub(self.task_elapsed_secs()))
    }

    pub fn task_progress_ratio(&self) -> Option<f64> {
        let total = self.task_total_secs? as f64;
        if total <= 0.0 {
            return None;
        }
        Some((self.task_elapsed_secs() as f64 / total).min(1.0))
    }

    pub fn task_phase(&self) -> &'static str {
        let label = self.task_label.to_ascii_lowercase();
        if label.contains("scan") || label.contains("discover") {
            "scanning"
        } else if label.contains("capture") || label.contains("handshake") {
            "capturing"
        } else if label.contains("audit") || label.contains("dictionary") {
            "auditing"
        } else if label.contains("wordlist") || label.contains("download") {
            "preparing"
        } else if label.contains("restor") {
            "restoring"
        } else {
            "working"
        }
    }

    pub fn task_live_detail(&self) -> String {
        let mut detail = if self.task_detail.is_empty() {
            self.status.clone()
        } else {
            self.task_detail.clone()
        };
        if !self.task_running {
            return detail;
        }
        let label = self.task_label.to_ascii_lowercase();
        let Some(engagement) = self.engagement.as_ref() else {
            return detail;
        };
        if label.contains("capture") || label.contains("handshake") {
            if let Some((path, bytes)) = latest_workspace_file(&engagement.workspace, ".cap") {
                detail.push_str(&format!(
                    "  |  capture {} ({} bytes)",
                    path.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("capture"),
                    bytes
                ));
            }
            if let Some((_, csv_bytes)) = latest_workspace_file(&engagement.workspace, ".csv") {
                if let Some(frames) = csv_frame_hint(&engagement.workspace) {
                    detail.push_str(&format!("  |  csv {} bytes  |  {}", csv_bytes, frames));
                } else {
                    detail.push_str(&format!("  |  csv {} bytes", csv_bytes));
                }
            }
        } else if (label.contains("scan") || label.contains("discover"))
            && let Some((_, bytes)) = latest_workspace_file(&engagement.workspace, ".csv")
        {
            detail.push_str(&format!("  |  scan csv {} bytes", bytes));
        }
        detail
    }

    fn clear_task(&mut self) {
        self.task_running = false;
        self.task_label.clear();
        self.task_detail.clear();
        self.task_started_at = None;
        self.task_total_secs = None;
    }

    fn ready_for_task(&mut self) -> bool {
        if self.task_running {
            self.fail("Wait for the current task to finish.");
            false
        } else {
            true
        }
    }

    fn fail(&mut self, error: impl std::fmt::Display) {
        let message = error.to_string();
        self.status = format!("ERROR: {message}");
        self.logs.push(self.status.clone());
    }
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

fn latest_workspace_file(workspace: &std::path::Path, suffix: &str) -> Option<(PathBuf, u64)> {
    let mut files = std::fs::read_dir(workspace)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().ends_with(suffix))
        })
        .collect::<Vec<_>>();
    files.sort();
    let path = files.pop()?;
    let bytes = std::fs::metadata(&path).ok()?.len();
    Some((path, bytes))
}

fn csv_frame_hint(workspace: &std::path::Path) -> Option<String> {
    let (path, _) = latest_workspace_file(workspace, ".csv")?;
    let text = std::fs::read_to_string(path).ok()?;
    // Best-effort: count station rows after "Station MAC" header.
    if let Some((_, stations)) = text.split_once("Station MAC") {
        let rows = stations
            .lines()
            .filter(|l| {
                let l = l.trim();
                !l.is_empty() && !l.starts_with("Station MAC") && l.contains(',')
            })
            .count();
        if rows > 0 {
            return Some(format!("{rows} station rows seen"));
        }
    }
    None
}

pub fn cleanup_on_exit(app: &mut App) -> Result<()> {
    if !app.monitor_active {
        return Ok(());
    }
    let engagement = app
        .engagement
        .as_mut()
        .context("monitor mode is active but no engagement state exists")?;
    restore_interface(engagement, &app.store)?;
    app.monitor_active = false;
    Ok(())
}

fn copy_to_clipboard(text: &str) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let candidates: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];
    for (cmd, args) in candidates {
        let Ok(mut child) = Command::new(cmd)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            continue;
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(text.as_bytes());
        }
        if child.wait().is_ok_and(|s| s.success()) {
            return;
        }
    }
}

impl App {
    fn select_latest_capture(&mut self) {
        let Some(engagement) = self.engagement.as_ref() else {
            self.fail("Create an engagement first.");
            return;
        };
        let workspace = engagement.workspace.clone();
        let mut captures = std::fs::read_dir(&workspace)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "cap"))
            .collect::<Vec<_>>();
        captures.sort();
        if let Some(path) = captures.last() {
            self.capture_path = path.display().to_string();
            self.status = format!("Selected capture: {}", path.display());
        } else {
            self.fail("No .cap captures found in the engagement workspace.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_target_only_after_discovery_selection() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = App::new(Some(temporary.path().to_owned())).unwrap();
        app.engagement = Some(app.store.create("Operator", "SOW-42").unwrap());
        app.access_points.push(AccessPoint {
            bssid: "AA:BB:CC:DD:EE:FF".into(),
            channel: 6,
            privacy: "WPA2".into(),
            cipher: "CCMP".into(),
            authentication: "PSK".into(),
            power: -42,
            beacons: 100,
            essid: "OfficeWiFi".into(),
        });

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

        app.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));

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

        app.handle_key(KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE));

        assert_eq!(app.tab, Tab::Adapter);
        assert!(app.engagement.is_some());
        assert!(!app.status.starts_with("ERROR:"));
    }

    #[test]
    fn adapter_actions_redirect_invalid_state_to_authorize() {
        let temporary = tempfile::tempdir().unwrap();
        let mut app = App::new(Some(temporary.path().to_owned())).unwrap();
        app.tab = Tab::Adapter;

        app.handle_key(KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE));

        assert_eq!(app.tab, Tab::Authorize);
        assert!(!app.task_running);
        assert!(app.status.contains("Complete Step 1"));
    }
}
