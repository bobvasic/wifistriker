use anyhow::{Context, Result, bail};
use std::cell::Cell;
use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

/// The privileged helper, embedded so that a source build runs the same
/// validated script as an installed release.
const EMBEDDED_HELPER: &str = include_str!("../packaging/wifistriker-privileged");
/// Must match `PROTOCOL` in packaging/wifistriker-privileged.
pub const HELPER_PROTOCOL: &str = "protocol-2";
/// How the helper words its refusal to reset an adapter that has left monitor
/// mode and is in use again. Must match `stop_monitor` in the same script.
pub const HELPER_ADAPTER_IN_USE: &str = "it is not in monitor mode and carries a live connection";
/// Where sudo, pkexec and the tools the helper runs as root are looked up.
const SYSTEM_DIRECTORIES: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Output is kept as the first and the last part of each stream, so a chatty
/// or runaway tool cannot exhaust memory.
const HEAD_LIMIT: usize = 16 * 1024;
const TAIL_LIMIT: usize = 48 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const OBSERVE_INTERVAL: Duration = Duration::from_millis(250);
const KILL_WAIT: Duration = Duration::from_secs(5);
const DRAIN_WAIT: Duration = Duration::from_secs(2);
/// How long a command that reported progress is left alone: within this
/// time it is neither timed out nor killed for being slow to stop.
const PROGRESS_HOLD: Duration = if cfg!(test) {
    Duration::from_secs(3)
} else {
    Duration::from_secs(30)
};

/// A request to stop the work in progress, shared between the interface and
/// a background task.
#[derive(Clone, Debug, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Takes a stop request as dealt with, so that the next one counts
    /// again. For a task whose later steps the operator may stop separately.
    pub fn rearm(&self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// The operator stopped a command before it finished.
#[derive(Debug)]
pub struct Stopped;

impl fmt::Display for Stopped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("stopped by the operator")
    }
}

impl std::error::Error for Stopped {}

/// A command ended with a status the caller did not accept.
#[derive(Debug)]
pub struct CommandFailed {
    pub command: String,
    pub status: Option<i32>,
    pub output: String,
}

impl fmt::Display for CommandFailed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.status {
            Some(status) => write!(formatter, "command failed ({status}): {}", self.command)?,
            None => write!(
                formatter,
                "command was terminated by a signal: {}",
                self.command
            )?,
        }
        if !self.output.is_empty() {
            write!(formatter, "\n{}", self.output)?;
        }
        Ok(())
    }
}

impl std::error::Error for CommandFailed {}

#[derive(Debug)]
pub struct RunOutput {
    pub stdout: String,
    pub stderr: String,
    /// The exit status, or `None` when a signal ended the command.
    pub status: Option<i32>,
    /// The command ran past its time limit and was stopped.
    pub timed_out: bool,
    /// The operator asked for the command to stop.
    pub cancelled: bool,
    pub elapsed: Duration,
}

impl RunOutput {
    pub fn combined(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }

    /// Overwrites the captured text; used for output that can hold a
    /// recovered passphrase.
    pub fn wipe(&mut self) {
        self.stdout.zeroize();
        self.stderr.zeroize();
    }
}

#[derive(Default)]
struct BoundedBuffer {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    dropped: u64,
}

impl BoundedBuffer {
    fn push(&mut self, mut chunk: &[u8]) {
        if self.head.len() < HEAD_LIMIT {
            let take = (HEAD_LIMIT - self.head.len()).min(chunk.len());
            self.head.extend_from_slice(&chunk[..take]);
            chunk = &chunk[take..];
        }
        if chunk.len() > TAIL_LIMIT {
            self.dropped += (chunk.len() - TAIL_LIMIT) as u64;
            chunk = &chunk[chunk.len() - TAIL_LIMIT..];
        }
        let overflow = (self.tail.len() + chunk.len()).saturating_sub(TAIL_LIMIT);
        if overflow > 0 {
            self.tail.drain(..overflow);
            self.dropped += overflow as u64;
        }
        self.tail.extend(chunk);
    }

    fn text(&self) -> String {
        let mut bytes = Vec::with_capacity(self.head.len() + self.tail.len() + 32);
        bytes.extend_from_slice(&self.head);
        if self.dropped > 0 {
            bytes.extend_from_slice(b"\n[... output truncated ...]\n");
        }
        bytes.extend(self.tail.iter());
        let text = String::from_utf8_lossy(&bytes).into_owned();
        bytes.zeroize();
        text
    }
}

impl Drop for BoundedBuffer {
    fn drop(&mut self) {
        self.head.zeroize();
        self.tail.make_contiguous().zeroize();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn spawn_reader<R>(source: Option<R>, buffer: Arc<Mutex<BoundedBuffer>>) -> thread::JoinHandle<()>
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let Some(mut source) = source else {
            return;
        };
        let mut chunk = [0_u8; 8192];
        loop {
            match source.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => lock(&buffer).push(&chunk[..count]),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        chunk.zeroize();
    })
}

/// What a running command has printed so far.
pub struct LiveOutput<'a> {
    stdout: &'a Mutex<BoundedBuffer>,
    stderr: &'a Mutex<BoundedBuffer>,
    progress: &'a Cell<bool>,
}

impl LiveOutput<'_> {
    pub fn stdout(&self) -> String {
        lock(self.stdout).text()
    }

    /// Tells the runner that the command is visibly getting on with its
    /// work, for example that a file it is writing has grown. For a while
    /// the command is then neither timed out nor killed for being slow to
    /// stop; a command that stalls loses that protection.
    pub fn report_progress(&self) {
        self.progress.set(true);
    }

    #[allow(dead_code)]
    pub fn stderr(&self) -> String {
        lock(self.stderr).text()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StopMode {
    /// Kill the command. Used for tools that run as the operator.
    Kill,
    /// Close the command's standard input and give it time to finish. A
    /// root-owned helper cannot be signalled by the user who started it, but
    /// it always sees its input close, and it then saves what it recorded.
    CloseStdin { grace: Duration },
}

#[derive(Clone, Debug)]
pub struct Invocation {
    program: PathBuf,
    arguments: Vec<OsString>,
    /// Whether an exit status other than zero is an error.
    require_success: bool,
    time_limit: Option<Duration>,
    stop: StopMode,
    removed_environment: Vec<&'static str>,
    description: Option<String>,
}

impl Invocation {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            arguments: Vec::new(),
            require_success: true,
            time_limit: None,
            stop: StopMode::Kill,
            removed_environment: Vec::new(),
            description: None,
        }
    }

    pub fn arg(mut self, value: impl Into<OsString>) -> Self {
        self.arguments.push(value.into());
        self
    }

    pub fn args<I, S>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.arguments.extend(values.into_iter().map(Into::into));
        self
    }

    /// Leave the interpretation of the exit status to the caller. Without
    /// this, any status other than zero is an error.
    pub fn accept_any(mut self) -> Self {
        self.require_success = false;
        self
    }

    pub fn time_limit(mut self, limit: Duration) -> Self {
        self.time_limit = Some(limit);
        self
    }

    pub fn stop_by_closing_stdin(mut self, grace: Duration) -> Self {
        self.stop = StopMode::CloseStdin { grace };
        self
    }

    fn without_environment(mut self, names: &[&'static str]) -> Self {
        self.removed_environment.extend_from_slice(names);
        self
    }

    fn described_as(mut self, description: String) -> Self {
        self.description = Some(description);
        self
    }

    /// The command as shown in the activity log.
    pub fn display(&self) -> String {
        self.description
            .clone()
            .unwrap_or_else(|| format_command(self.program.as_os_str(), &self.arguments))
    }

    /// Runs the command to completion. A command that ran past its time
    /// limit or was stopped by the operator is an error.
    pub fn run(&self, cancel: &CancelToken) -> Result<RunOutput> {
        let output = self.run_observed(cancel, &mut |_| {})?;
        if output.timed_out {
            bail!(
                "{} did not finish within {} seconds",
                self.display(),
                self.time_limit.unwrap_or_default().as_secs()
            );
        }
        if output.cancelled && output.status.is_none() {
            return Err(Stopped.into());
        }
        Ok(output)
    }

    /// Runs the command, calling `observe` a few times per second with the
    /// output so far. A command that was stopped or timed out is returned
    /// with `cancelled` or `timed_out` set, together with what it printed.
    pub fn run_observed(
        &self,
        cancel: &CancelToken,
        observe: &mut dyn FnMut(&LiveOutput<'_>),
    ) -> Result<RunOutput> {
        let mut command = Command::new(&self.program);
        command
            .args(&self.arguments)
            // Parsers below read tool output; keep it in one language.
            .env("LC_ALL", "C")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(match self.stop {
                StopMode::Kill => Stdio::null(),
                StopMode::CloseStdin { .. } => Stdio::piped(),
            });
        for name in &self.removed_environment {
            command.env_remove(name);
        }
        let mut child = command
            .spawn()
            .with_context(|| format!("failed to start {}", self.program.display()))?;
        let mut stdin = child.stdin.take();
        let stdout = Arc::new(Mutex::new(BoundedBuffer::default()));
        let stderr = Arc::new(Mutex::new(BoundedBuffer::default()));
        let readers = [
            spawn_reader(child.stdout.take(), Arc::clone(&stdout)),
            spawn_reader(child.stderr.take(), Arc::clone(&stderr)),
        ];

        let started = Instant::now();
        let mut cancelled = false;
        let mut timed_out = false;
        let mut kill_sent = false;
        let mut stop_deadline: Option<Instant> = None;
        let mut last_observation: Option<Instant> = None;
        let mut held_until: Option<Instant> = None;
        let progress = Cell::new(false);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {}
                Err(error) => {
                    let _ = child.kill();
                    return Err(error).with_context(|| format!("lost track of {}", self.display()));
                }
            }
            let now = Instant::now();
            let held = held_until.is_some_and(|until| now < until);
            match stop_deadline {
                None => {
                    let cancel_now = cancel.is_cancelled();
                    let overdue = !held
                        && self
                            .time_limit
                            .is_some_and(|limit| started.elapsed() >= limit);
                    if cancel_now || overdue {
                        cancelled = cancel_now;
                        timed_out = !cancel_now;
                        match self.stop {
                            StopMode::Kill => {
                                let _ = child.kill();
                                kill_sent = true;
                                stop_deadline = Some(now + KILL_WAIT);
                            }
                            StopMode::CloseStdin { grace } => {
                                drop(stdin.take());
                                stop_deadline = Some(now + grace);
                            }
                        }
                    }
                }
                Some(deadline) if now >= deadline => {
                    if kill_sent {
                        // A root-owned process cannot be signalled by the
                        // operator; leave it and report that plainly.
                        bail!("{} did not stop when asked to", self.display());
                    }
                    // Still visibly finishing its work: not stuck.
                    if !held {
                        let _ = child.kill();
                        kill_sent = true;
                        stop_deadline = Some(now + KILL_WAIT);
                    }
                }
                Some(_) => {}
            }
            if last_observation.is_none_or(|at| at.elapsed() >= OBSERVE_INTERVAL) {
                progress.set(false);
                observe(&LiveOutput {
                    stdout: &stdout,
                    stderr: &stderr,
                    progress: &progress,
                });
                last_observation = Some(Instant::now());
                if progress.get() {
                    held_until = Some(Instant::now() + PROGRESS_HOLD);
                }
            }
            thread::sleep(POLL_INTERVAL);
        };
        drop(stdin);

        // The pipes normally close with the command. A stray grandchild that
        // kept one open must not hold the result back.
        let drain_deadline = Instant::now() + DRAIN_WAIT;
        while readers.iter().any(|reader| !reader.is_finished()) && Instant::now() < drain_deadline
        {
            thread::sleep(Duration::from_millis(10));
        }

        let mut output = RunOutput {
            stdout: lock(&stdout).text(),
            stderr: lock(&stderr).text(),
            status: status.code(),
            timed_out,
            cancelled,
            elapsed: started.elapsed(),
        };
        let interrupted = cancelled || timed_out;
        let failed = match output.status {
            // A signal ended it: expected when we stopped it ourselves.
            None => !interrupted,
            Some(status) => self.require_success && status != 0 && !(interrupted && kill_sent),
        };
        if failed {
            let failure = CommandFailed {
                command: self.display(),
                status: output.status,
                output: output.combined().trim().to_owned(),
            };
            output.wipe();
            return Err(failure.into());
        }
        Ok(output)
    }
}

pub fn format_command<I, S>(program: &OsStr, args: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut fields = vec![program.to_string_lossy().into_owned()];
    fields.extend(
        args.into_iter()
            .map(|arg| shell_quote(&arg.as_ref().to_string_lossy())),
    );
    fields.join(" ")
}

pub fn shell_quote(value: &str) -> String {
    if value.is_empty() {
        return "''".to_owned();
    }
    if value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || "_@%+=:,./-".contains(character))
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                // "Uid:" lists the real, effective, saved and filesystem IDs.
                let rest = line.strip_prefix("Uid:")?;
                rest.split_whitespace().nth(1).map(|uid| uid == "0")
            })
        })
        .unwrap_or(false)
}

/// sudo and pkexec are only ever taken from the system directories, never
/// from a directory the operator's `PATH` happens to list first.
fn system_tool(name: &str) -> Option<PathBuf> {
    which::which_in(name, Some(SYSTEM_DIRECTORIES), "/").ok()
}

fn installed_helper() -> Option<PathBuf> {
    let executable = std::env::current_exe().ok()?.canonicalize().ok()?;
    let prefix = executable.parent()?.parent()?;
    let helper = prefix.join("libexec/wifistriker-privileged");
    let helper_directory = helper.parent()?.metadata().ok()?;
    let metadata = helper.metadata().ok()?;
    if !helper_directory.is_dir()
        || helper_directory.uid() != 0
        || helper_directory.permissions().mode() & 0o022 != 0
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.permissions().mode() & 0o022 != 0
    {
        return None;
    }
    Some(helper)
}

#[derive(Clone, Debug)]
enum HelperMode {
    /// A root-owned helper installed beside the binary, reached through the
    /// scoped sudoers rule the installer writes.
    Installed(PathBuf),
    /// A source build: the embedded copy of the helper, started through
    /// cached sudo credentials or pkexec.
    Embedded,
    /// Tests: a stand-in script, run without privileges.
    #[cfg(test)]
    Stub(PathBuf),
}

/// How this process reaches the tools it depends on.
#[derive(Clone, Debug)]
pub struct System {
    helper: HelperMode,
    /// Tests: the only directory tools are taken from.
    tool_directory: Option<PathBuf>,
}

impl System {
    pub fn detect() -> Self {
        Self {
            helper: installed_helper().map_or(HelperMode::Embedded, HelperMode::Installed),
            tool_directory: None,
        }
    }

    #[cfg(test)]
    pub fn stub(helper: PathBuf, tool_directory: PathBuf) -> Self {
        Self {
            helper: HelperMode::Stub(helper),
            tool_directory: Some(tool_directory),
        }
    }

    /// A tool this process runs as the operator. Distributions that keep
    /// `/usr/sbin` out of a user's `PATH` still have `iw` and `ip` there.
    pub fn tool(&self, name: &str) -> Result<PathBuf> {
        let found = match &self.tool_directory {
            Some(directory) => which::which_in(name, Some(directory), "/").ok(),
            None => which::which(name).ok().or_else(|| system_tool(name)),
        };
        found.with_context(|| format!("required command is missing: {name}"))
    }

    /// Builds a call to the privileged helper. The helper validates every
    /// argument again as root; nothing here is trusted by it.
    pub fn helper(&self, arguments: &[&str]) -> Result<Invocation> {
        if arguments.is_empty() {
            bail!("refusing to run the privileged helper without an action");
        }
        let embedded = ["-c", EMBEDDED_HELPER, "wifistriker-privileged"];
        // When this process is root itself, it is the caller: do not let an
        // inherited sudo or pkexec variable name somebody else.
        let caller_variables = ["SUDO_UID", "SUDO_GID", "PKEXEC_UID"];
        let invocation = match &self.helper {
            HelperMode::Installed(helper) => {
                if is_root() {
                    Invocation::new(helper).without_environment(&caller_variables)
                } else {
                    let sudo = system_tool("sudo").context(
                        "sudo is required for the scoped WiFiStriker privilege helper; reinstall WiFiStriker",
                    )?;
                    Invocation::new(sudo).arg("-n").arg(helper)
                }
            }
            HelperMode::Embedded => {
                if is_root() {
                    Invocation::new("/bin/sh")
                        .args(embedded)
                        .without_environment(&caller_variables)
                } else if let Some(sudo) = system_tool("sudo").filter(|sudo| sudo_is_ready(sudo)) {
                    Invocation::new(sudo)
                        .arg("-n")
                        .arg("/bin/sh")
                        .args(embedded)
                } else if let Some(pkexec) = system_tool("pkexec") {
                    Invocation::new(pkexec).arg("/bin/sh").args(embedded)
                } else {
                    bail!(
                        "privileges are required, but this is not root, sudo has no cached credentials (run `sudo -v` first), and pkexec is not installed"
                    );
                }
            }
            #[cfg(test)]
            HelperMode::Stub(script) => Invocation::new("/bin/sh").arg(script),
        };
        let description = format!(
            "# privileged helper: {}",
            arguments
                .iter()
                .map(|argument| shell_quote(argument))
                .collect::<Vec<_>>()
                .join(" ")
        );
        Ok(invocation
            .arg(HELPER_PROTOCOL)
            .args(arguments.iter().copied())
            .described_as(description))
    }

    /// Turns a failed helper call into a message the operator can act on.
    pub fn explain_helper_failure(&self, error: anyhow::Error) -> anyhow::Error {
        let Some(failure) = error.downcast_ref::<CommandFailed>() else {
            return error;
        };
        let output = failure.output.clone();
        let installed = matches!(self.helper, HelperMode::Installed(_));
        let message = if output.contains("protocol mismatch")
            || output.contains("unsupported action or argument count")
        {
            "the installed privilege helper does not match this version of WiFiStriker; run the installer again".to_owned()
        } else if output.contains("password is required")
            || output.contains("authentication is required")
        {
            if installed {
                "passwordless access to the scoped WiFiStriker helper is not configured; run the installer again".to_owned()
            } else {
                "sudo asked for a password; run `sudo -v` first, or install a release so the scoped helper is used".to_owned()
            }
        } else {
            // The helper explains itself on its last lines.
            let reason = output
                .lines()
                .rev()
                .filter(|line| !line.trim().is_empty())
                .take(6)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .map(|line| {
                    line.trim()
                        .trim_start_matches("wifistriker-privileged: ")
                        .to_owned()
                })
                .collect::<Vec<_>>()
                .join(" · ");
            if reason.is_empty() {
                return error;
            }
            reason
        };
        anyhow::anyhow!(message)
    }

    /// Reports which required commands are present.
    pub fn preflight(&self) -> Vec<(String, Option<PathBuf>)> {
        const AS_OPERATOR: &[&str] = &["aircrack-ng", "curl", "ip", "iw", "nmcli"];
        const AS_ROOT: &[&str] = &["airodump-ng", "rfkill", "setpriv", "timeout"];
        let mut checks: Vec<(String, Option<PathBuf>)> = AS_OPERATOR
            .iter()
            .map(|name| ((*name).to_owned(), self.tool(name).ok()))
            .collect();
        checks.extend(
            AS_ROOT
                .iter()
                .map(|name| ((*name).to_owned(), system_tool(name))),
        );
        // Installed releases use the scoped helper. Source builds fall back
        // to the embedded copy through sudo or pkexec.
        let escalation = match &self.helper {
            HelperMode::Installed(helper) => Some(helper.clone()),
            HelperMode::Embedded if is_root() => Some(PathBuf::from("root")),
            HelperMode::Embedded => system_tool("sudo").or_else(|| system_tool("pkexec")),
            #[cfg(test)]
            HelperMode::Stub(script) => Some(script.clone()),
        };
        checks.push(("scoped helper/sudo/pkexec".to_owned(), escalation));
        checks
    }
}

fn sudo_is_ready(sudo: &Path) -> bool {
    Invocation::new(sudo)
        .args(["-n", "true"])
        .time_limit(Duration::from_secs(10))
        .run(&CancelToken::new())
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shell(script: &str) -> Invocation {
        Invocation::new("/bin/sh").args(["-c", script])
    }

    #[test]
    fn captures_output_and_status() {
        let output = shell("printf out; printf err >&2; exit 3")
            .accept_any()
            .run(&CancelToken::new())
            .unwrap();
        assert_eq!(output.stdout, "out");
        assert_eq!(output.stderr, "err");
        assert_eq!(output.status, Some(3));
        assert!(!output.cancelled && !output.timed_out);
    }

    #[test]
    fn reports_unaccepted_status_with_output() {
        let error = shell("echo refused >&2; exit 7")
            .run(&CancelToken::new())
            .unwrap_err();
        let failure = error.downcast_ref::<CommandFailed>().unwrap();
        assert_eq!(failure.status, Some(7));
        assert!(failure.output.contains("refused"));
    }

    #[test]
    fn bounds_the_memory_used_by_runaway_output() {
        let output =
            shell("printf 'first-line\\n'; yes filler | head -c 1000000; printf 'last-line\\n'")
                .run(&CancelToken::new())
                .unwrap();
        assert!(output.stdout.len() < HEAD_LIMIT + TAIL_LIMIT + 64);
        assert!(output.stdout.starts_with("first-line\n"));
        assert!(output.stdout.ends_with("last-line\n"));
        assert!(output.stdout.contains("[... output truncated ...]"));
    }

    #[test]
    fn stops_a_command_that_runs_past_its_time_limit() {
        let started = Instant::now();
        let error = shell("sleep 30")
            .time_limit(Duration::from_millis(200))
            .run(&CancelToken::new())
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(error.to_string().contains("did not finish"), "{error}");
    }

    #[test]
    fn stops_a_command_when_the_operator_cancels() {
        let cancel = CancelToken::new();
        let trigger = cancel.clone();
        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            trigger.cancel();
        });
        let started = Instant::now();
        let error = shell("sleep 30").run(&cancel).unwrap_err();
        canceller.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(error.is::<Stopped>());
    }

    #[test]
    fn keeps_partial_output_of_a_cancelled_command() {
        let cancel = CancelToken::new();
        let mut seen = String::new();
        let output = shell("echo progress; sleep 30")
            .accept_any()
            .run_observed(&cancel, &mut |live| {
                seen = live.stdout();
                if seen.contains("progress") {
                    cancel.cancel();
                }
            })
            .unwrap();
        assert!(output.cancelled);
        assert_eq!(output.status, None);
        assert_eq!(output.stdout, "progress\n");
    }

    #[test]
    fn closing_standard_input_lets_the_command_finish_its_work() {
        let cancel = CancelToken::new();
        let output = shell("echo started; cat >/dev/null; echo saved")
            .stop_by_closing_stdin(Duration::from_secs(10))
            .run_observed(&cancel, &mut |live| {
                if live.stdout().contains("started") {
                    cancel.cancel();
                }
            })
            .unwrap();
        assert!(output.cancelled);
        assert_eq!(output.status, Some(0));
        assert_eq!(output.stdout, "started\nsaved\n");
    }

    #[test]
    fn kills_a_command_that_ignores_its_closed_input() {
        let cancel = CancelToken::new();
        cancel.cancel();
        let started = Instant::now();
        let output = shell("sleep 30")
            .stop_by_closing_stdin(Duration::from_millis(200))
            .run_observed(&cancel, &mut |_| {})
            .unwrap();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(output.cancelled);
        assert_eq!(output.status, None);
    }

    #[test]
    fn a_command_that_reports_progress_is_not_timed_out() {
        let started = Instant::now();
        let output = shell("sleep 1; echo finished")
            .time_limit(Duration::from_millis(200))
            .run_observed(&CancelToken::new(), &mut |live| live.report_progress())
            .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(900));
        assert!(!output.timed_out && !output.cancelled);
        assert_eq!(output.status, Some(0));
        assert_eq!(output.stdout, "finished\n");
    }

    #[test]
    fn a_command_that_reports_progress_may_take_longer_to_stop() {
        let cancel = CancelToken::new();
        cancel.cancel();
        let output = shell("cat >/dev/null; sleep 1; echo saved")
            .stop_by_closing_stdin(Duration::from_millis(200))
            .run_observed(&cancel, &mut |live| live.report_progress())
            .unwrap();
        assert!(output.cancelled);
        assert_eq!(output.status, Some(0));
        assert_eq!(output.stdout, "saved\n");
    }

    #[test]
    fn a_command_that_stalls_after_progress_is_stopped_all_the_same() {
        let started = Instant::now();
        let mut reports = 0;
        // `exec`, so that the command is the process that is stopped and
        // nothing is left holding its output open.
        let output = shell("exec sleep 60")
            .time_limit(Duration::from_millis(200))
            .run_observed(&CancelToken::new(), &mut |live| {
                // Progress at first, then nothing more.
                if reports < 2 {
                    reports += 1;
                    live.report_progress();
                }
            })
            .unwrap();
        assert!(output.timed_out);
        assert_eq!(output.status, None);
        assert!(started.elapsed() >= PROGRESS_HOLD);
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn a_stop_request_can_be_rearmed() {
        let cancel = CancelToken::new();
        let shared = cancel.clone();
        cancel.cancel();
        assert!(shared.is_cancelled());
        shared.rearm();
        assert!(!cancel.is_cancelled());
        cancel.cancel();
        assert!(shared.is_cancelled());
    }

    #[test]
    fn quotes_arguments_for_display() {
        let invocation = Invocation::new("/usr/bin/tool").args(["plain", "two words", ""]);
        assert_eq!(invocation.display(), "/usr/bin/tool plain 'two words' ''");
    }

    #[test]
    fn helper_calls_carry_the_protocol_and_hide_the_script() {
        let system = System::stub(
            PathBuf::from("/nonexistent/helper"),
            PathBuf::from("/nonexistent"),
        );
        let invocation = system.helper(&["scan", "wlan0", "60", "/tmp/a b"]).unwrap();
        assert_eq!(
            invocation.display(),
            "# privileged helper: scan wlan0 60 '/tmp/a b'"
        );
        let arguments: Vec<_> = invocation
            .arguments
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            arguments,
            [
                "/nonexistent/helper",
                HELPER_PROTOCOL,
                "scan",
                "wlan0",
                "60",
                "/tmp/a b"
            ]
        );
        assert!(system.helper(&[]).is_err());
    }

    #[test]
    fn embedded_helper_speaks_the_protocol_this_binary_sends() {
        assert!(EMBEDDED_HELPER.starts_with("#!/bin/sh\n"));
        assert!(EMBEDDED_HELPER.contains(&format!("\nPROTOCOL={HELPER_PROTOCOL}\n")));
        assert!(EMBEDDED_HELPER.contains("\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\n"));
    }

    #[test]
    fn embedded_helper_words_its_refusals_as_this_binary_expects() {
        assert!(EMBEDDED_HELPER.contains(&format!(
            "fail \"refusing to reset $interface: {HELPER_ADAPTER_IN_USE}\""
        )));
    }

    #[test]
    fn explains_helper_failures() {
        let system = System::stub(
            PathBuf::from("/nonexistent/helper"),
            PathBuf::from("/nonexistent"),
        );
        let failure = |output: &str| {
            anyhow::Error::from(CommandFailed {
                command: "# privileged helper: scan".to_owned(),
                status: Some(1),
                output: output.to_owned(),
            })
        };
        let refused = system.explain_helper_failure(failure(
            "wifistriker-privileged: refusing monitor mode on an active interface: wlan0",
        ));
        assert_eq!(
            refused.to_string(),
            "refusing monitor mode on an active interface: wlan0"
        );
        let outdated = system.explain_helper_failure(failure(
            "wifistriker-privileged: unsupported action or argument count",
        ));
        assert!(outdated.to_string().contains("run the installer again"));
        let locked = system.explain_helper_failure(failure("sudo: a password is required"));
        assert!(locked.to_string().contains("sudo -v"));
    }
}
