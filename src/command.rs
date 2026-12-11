use anyhow::{Context, Result, bail};
use std::ffi::OsStr;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug)]
pub struct RunOutput {
    pub stdout: String,
    pub stderr: String,
}

impl RunOutput {
    pub fn combined(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

pub fn binary(name: &str) -> Result<PathBuf> {
    which::which(name).with_context(|| format!("required command is missing: {name}"))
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
                let rest = line.strip_prefix("Uid:")?;
                rest.split_whitespace().next().map(|uid| uid == "0")
            })
        })
        .unwrap_or(false)
}

fn sudo_available() -> bool {
    binary("sudo").is_ok()
}

pub fn run(program: &OsStr, args: &[&OsStr], accepted: &[i32]) -> Result<RunOutput> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to start {}", program.to_string_lossy()))?;
    let status = output.status.code().unwrap_or(-1);
    let result = RunOutput {
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    };
    if !accepted.contains(&status) {
        bail!(
            "command failed ({status}): {}\n{}",
            format_command(program, args),
            result.combined().trim()
        );
    }
    Ok(result)
}

pub fn run_owned(program: PathBuf, args: Vec<String>, accepted: &[i32]) -> Result<RunOutput> {
    let refs: Vec<_> = args.iter().map(OsStr::new).collect();
    run(program.as_os_str(), &refs, accepted)
}

pub fn run_privileged(args: Vec<String>, accepted: &[i32]) -> Result<RunOutput> {
    if args.is_empty() {
        bail!("refusing to run an empty privileged command");
    }

    if is_root() {
        return run_owned(PathBuf::from(&args[0]), args[1..].to_vec(), accepted);
    }

    if let Ok(sudo) = binary("sudo") {
        // Prefer non-interactive sudo when credentials are already cached.
        // This avoids repeated polkit prompts inside a TUI session.
        let probe = run(
            sudo.as_os_str(),
            &[OsStr::new("-n"), OsStr::new("true")],
            &[0],
        );
        if probe.is_ok() {
            let mut argv = vec!["-n".to_owned()];
            argv.extend(args);
            return run_owned(sudo, argv, accepted);
        }
    }

    // Fallback to pkexec. For a normal command argv, keep direct execution.
    // For a batched shell script (/bin/sh -c ...), pass it through as-is so
    // we only trigger one authentication prompt.
    let pkexec = binary("pkexec").context(
        "privilege escalation is required but neither root, cached sudo, nor pkexec is available",
    )?;
    run_owned(pkexec, args, accepted)
}

pub fn run_privileged_script(script: &str, accepted: &[i32]) -> Result<RunOutput> {
    run_privileged(
        vec!["/bin/sh".into(), "-c".into(), script.to_owned()],
        accepted,
    )
}

pub fn preflight() -> Vec<(String, Option<PathBuf>)> {
    const REQUIRED: &[&str] = &[
        "aircrack-ng",
        "airodump-ng",
        "curl",
        "ip",
        "iw",
        "nmcli",
        "timeout",
    ];
    let mut checks: Vec<(String, Option<PathBuf>)> = REQUIRED
        .iter()
        .map(|name| ((*name).to_owned(), binary(name).ok()))
        .collect();
    // pkexec is required only when we cannot use root/sudo.
    let escalation = if is_root() {
        Some(PathBuf::from("root"))
    } else if sudo_available() {
        binary("sudo").ok()
    } else {
        binary("pkexec").ok()
    };
    checks.push(("pkexec/sudo".to_owned(), escalation));
    checks
}
