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

fn shell_quote(value: &str) -> String {
    if value
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || "_@%+=:,./-".contains(character))
    {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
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
    run_owned(binary("pkexec")?, args, accepted)
}

pub fn preflight() -> Vec<(String, Option<PathBuf>)> {
    const REQUIRED: &[&str] = &[
        "aircrack-ng",
        "airodump-ng",
        "curl",
        "ip",
        "iw",
        "nmcli",
        "pkexec",
        "timeout",
    ];
    REQUIRED
        .iter()
        .map(|name| ((*name).to_owned(), binary(name).ok()))
        .collect()
}
