use crate::command::{CommandFailed, Invocation, Stopped};
use crate::store::{EngagementStore, write_private};
use crate::workflow::{TaskContext, sha256_file};
use anyhow::{Context, Result, bail};
use std::fmt::Write as _;
use std::fs::{self, DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug)]
pub struct WordlistSpec {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub source: &'static str,
    pub url: &'static str,
    pub sha256: &'static str,
    pub filename: &'static str,
    pub download_bytes: u64,
    pub expanded_bytes: Option<u64>,
    pub candidates: &'static str,
    pub license: &'static str,
}

impl WordlistSpec {
    pub fn local_path(self, store: &EngagementStore) -> PathBuf {
        store.wordlists_dir().join(self.filename)
    }

    /// Its size once expanded, which is what an audit reads.
    pub fn expanded(self) -> u64 {
        self.expanded_bytes.unwrap_or(self.download_bytes)
    }

    pub fn download_size(self) -> String {
        human_bytes(self.download_bytes)
    }

    pub fn expanded_size(self) -> String {
        self.expanded_bytes
            .map(human_bytes)
            .unwrap_or_else(|| self.download_size())
    }
}

pub const TOP_WORDLISTS: [WordlistSpec; 5] = [
    WordlistSpec {
        id: "probable-wpa-204k",
        name: "Probable WPA 204K",
        description: "High-probability real passwords filtered to WPA-valid lengths.",
        source: "berzerk0/Probable-Wordlists",
        url: "https://raw.githubusercontent.com/berzerk0/Probable-Wordlists/2df55facf06c7742f2038a8f6607ea9071596128/Real-Passwords/WPA-Length/Top204Thousand-WPA-probable-v2.txt",
        sha256: "e416890a4742481971ba6d85039e0072111c92cb46c8cb7f3f8f22b865f48bf4",
        filename: "probable-wpa-204k.txt",
        download_bytes: 2_121_750,
        expanded_bytes: None,
        candidates: "204K",
        license: "CC-BY-SA-4.0",
    },
    WordlistSpec {
        id: "seclists-xato-10m",
        name: "SecLists Xato 10M",
        description: "A broad, deduplicated common-credential list from SecLists.",
        source: "danielmiessler/SecLists",
        url: "https://raw.githubusercontent.com/danielmiessler/SecLists/71e15663e90f800cfe7b48dd321387537316fb6a/Passwords/Common-Credentials/xato-net-10-million-passwords.txt",
        sha256: "c95989fecfae9c91aa9f5c730344d5cabd6335bb094c9c60aba16bf1742a72fe",
        filename: "seclists-xato-10m.txt",
        download_bytes: 48_312_893,
        expanded_bytes: None,
        candidates: "~10M",
        license: "MIT",
    },
    WordlistSpec {
        id: "ignis-10m",
        name: "Ignis 10M",
        description: "Modern frequency-ranked passwords derived from large-scale analysis.",
        source: "ignis-sec/Pwdb-Public",
        url: "https://raw.githubusercontent.com/ignis-sec/Pwdb-Public/9b53917431ed5cd57cd6cbec8c3a19cf9a5cd8dd/wordlists/ignis-10M.txt",
        sha256: "18dc49ca32b62455a61e3398f4ab9f93eb700ff142fa0d4b9fd11a727f3b80e4",
        filename: "ignis-10m.txt",
        download_bytes: 94_461_698,
        expanded_bytes: None,
        candidates: "10M",
        license: "MIT",
    },
    WordlistSpec {
        id: "rockyou",
        name: "Kali RockYou",
        description: "The established baseline of real-world leaked passwords.",
        source: "Kali Linux wordlists",
        url: "https://gitlab.com/kalilinux/packages/wordlists/-/raw/18e28f9053a2449451e39a15210d168224a703d1/rockyou.txt.gz",
        sha256: "ded2d962815e1256df8f3a0d25173c4b21b6eee636117c36999246725a6d8f9f",
        filename: "rockyou.txt.gz",
        download_bytes: 53_357_341,
        expanded_bytes: Some(139_921_507),
        candidates: "14.3M",
        license: "Kali redistribution",
    },
    WordlistSpec {
        id: "crackstation-human",
        name: "CrackStation Human",
        description: "The human-password-only edition of CrackStation's dictionary.",
        source: "CrackStation",
        url: "https://crackstation.net/files/crackstation-human-only.txt.gz",
        sha256: "201f8815c71a47d39775304aa422a505fc4cca18493cfaf5a76e608a72920267",
        filename: "crackstation-human-only.txt.gz",
        download_bytes: 257_973_006,
        expanded_bytes: Some(717_225_984),
        candidates: "~64M",
        license: "CC-BY-SA-3.0",
    },
];

/// What the catalogue's last row stands for: every managed dictionary, tried
/// one after another.
pub const ALL_NAME: &str = "All five in turn";
/// The candidates of all five. The lists overlap, so fewer are distinct.
pub const ALL_CANDIDATES: &str = "~98M";

pub fn all_download_size() -> String {
    human_bytes(TOP_WORDLISTS.iter().map(|spec| spec.download_bytes).sum())
}

pub fn all_expanded_size() -> String {
    human_bytes(TOP_WORDLISTS.iter().map(|spec| spec.expanded()).sum())
}

fn file_size(path: &Path) -> u64 {
    fs::metadata(path).map(|data| data.len()).unwrap_or(0)
}

/// Downloads `spec` into the managed wordlist directory, resuming a partial
/// download when there is one, and keeps the file only if its SHA-256 matches
/// the pinned value.
pub fn download_wordlist(context: &mut TaskContext, spec: WordlistSpec) -> Result<PathBuf> {
    let directory = context.store.wordlists_dir();
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    let destination = spec.local_path(&context.store);
    let partial = directory.join(format!(".{}.part", spec.filename));

    if destination.is_file() {
        context.progress.set(format!("Verifying {}.", spec.name));
        if verify_sha256(&destination, spec.sha256)? {
            context
                .logs
                .push(format!("Using verified cached wordlist: {}", spec.name));
            return Ok(destination);
        }
        fs::remove_file(&destination)?;
        context.logs.push(format!(
            "Removed a checksum-mismatched copy of {}.",
            spec.name
        ));
    }

    // A download that finished but was never verified (the program was
    // closed at that moment) must not be sent back to the server: asking to
    // resume past the end of a file is an error.
    if partial.is_file() && file_size(&partial) >= spec.download_bytes {
        context
            .progress
            .set(format!("Verifying the earlier download of {}.", spec.name));
        if verify_sha256(&partial, spec.sha256)? {
            fs::set_permissions(&partial, fs::Permissions::from_mode(0o600))?;
            fs::rename(&partial, &destination)?;
            context.logs.push(format!(
                "Verified the earlier download of {} ({}, {}, {}).",
                spec.name,
                spec.download_size(),
                spec.candidates,
                spec.license
            ));
            return Ok(destination);
        }
        fs::remove_file(&partial)?;
        context.logs.push(format!(
            "Removed an earlier download of {} that failed verification.",
            spec.name
        ));
    }

    let curl = context.system.tool("curl")?;
    let mut resuming = file_size(&partial) > 0;
    loop {
        // Created here so that the file is private from its first byte.
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&partial)
            .with_context(|| format!("could not create {}", partial.display()))?;
        let invocation = Invocation::new(&curl)
            .args([
                "--fail",
                "--location",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--tlsv1.2",
                "--silent",
                "--show-error",
                "--retry",
                "3",
                "--connect-timeout",
                "20",
                // Give up on a transfer that stalls instead of waiting forever.
                "--speed-limit",
                "1024",
                "--speed-time",
                "60",
                "--continue-at",
                "-",
                "--output",
            ])
            .arg(&partial)
            .arg(spec.url);
        context.logs.push(format!("$ {}", invocation.display()));
        let progress = context.progress.clone();
        let result = invocation.run_observed(&context.cancel, &mut |_| {
            let received = file_size(&partial);
            progress.set(format!(
                "{} of {} downloaded",
                precise_bytes(received),
                precise_bytes(spec.download_bytes)
            ));
            progress.set_ratio(Some(received as f64 / spec.download_bytes.max(1) as f64));
        });
        match result {
            Ok(output) if output.cancelled => {
                context.logs.push(format!(
                    "Download of {} stopped; the partial file is kept and the next download resumes it.",
                    spec.name
                ));
                return Err(Stopped.into());
            }
            Ok(_) => break,
            // The server may refuse to continue a partial file; start over
            // once before giving up. Any other failure (no network, a
            // stalled transfer) leaves what was received for the next try.
            Err(error) if resuming && resume_was_refused(&error) => {
                resuming = false;
                fs::remove_file(&partial)?;
                context.logs.push(format!(
                    "Could not resume the partial download ({}); starting over.",
                    last_line(&format!("{error:#}"))
                ));
            }
            Err(error) => {
                if file_size(&partial) > 0 {
                    context.logs.push(format!(
                        "Download of {} failed; the partial file is kept and the next download resumes it.",
                        spec.name
                    ));
                }
                return Err(error.context(format!("failed to download {}", spec.name)));
            }
        }
    }

    context.progress.set(format!("Verifying {}.", spec.name));
    context.progress.set_ratio(None);
    if !verify_sha256(&partial, spec.sha256)? {
        fs::remove_file(&partial)?;
        bail!(
            "SHA-256 verification failed for {}; the download was discarded",
            spec.name
        );
    }
    fs::rename(&partial, &destination)?;
    context.logs.push(format!(
        "Verified {} ({}, {}, {}).",
        spec.name,
        spec.download_size(),
        spec.candidates,
        spec.license
    ));
    Ok(destination)
}

/// Whether curl failed because the server would not continue the partial
/// file, as opposed to failing for a reason that leaves the file usable.
fn resume_was_refused(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<CommandFailed>()
        .is_some_and(|failure| match failure.status {
            // 33: the server does not serve ranges. 36: the download cannot
            // be continued.
            Some(33 | 36) => true,
            // With --fail an HTTP error is status 22, and 416 is the answer
            // to a range that cannot be served.
            Some(22) => failure.output.contains("416"),
            _ => false,
        })
}

fn last_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .unwrap_or("no details")
        .chars()
        .take(160)
        .collect()
}

pub fn verify_sha256(path: &Path, expected: &str) -> Result<bool> {
    Ok(sha256_file(path)? == expected)
}

pub fn write_catalog_attribution(store: &EngagementStore) -> Result<()> {
    let directory = store.wordlists_dir();
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&directory)?;
    let mut contents = String::from(
        "WiFiStriker managed wordlists\n\nUse only within an explicitly authorized assessment.\n\n",
    );
    for spec in TOP_WORDLISTS {
        writeln!(
            &mut contents,
            "{}\nCatalog ID: {}\nSource: {}\nURL: {}\nSHA-256: {}\nLicense: {}\n",
            spec.name, spec.id, spec.source, spec.url, spec.sha256, spec.license
        )?;
    }
    write_private(&directory.join("SOURCES.txt"), contents.as_bytes())
}

fn human_bytes(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * MIB;
    if bytes as f64 >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB)
    } else {
        format!("{:.0} MiB", bytes as f64 / MIB)
    }
}

fn precise_bytes(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command::{CancelToken, System};
    use crate::workflow::{MonitorState, Progress};
    use std::thread;
    use std::time::{Duration, Instant};

    /// "wifistriker\n"
    const FIXTURE_SHA256: &str = "4bb97e06abac2c82df8e7d41fe50d675f18d1f24fe98147cf68fdb6c1b701e33";
    const FIXTURE: WordlistSpec = WordlistSpec {
        id: "fixture",
        name: "Fixture",
        description: "",
        source: "",
        url: "https://wordlists.invalid/fixture.txt",
        sha256: FIXTURE_SHA256,
        filename: "fixture.txt",
        download_bytes: 12,
        expanded_bytes: None,
        candidates: "1",
        license: "test",
    };

    struct Sandbox {
        root: tempfile::TempDir,
        context: TaskContext,
    }

    impl Sandbox {
        /// A data directory and a stand-in `curl` whose behaviour is read
        /// from `state/curl.mode`.
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let tools = root.path().join("tools");
            let state = root.path().join("state");
            fs::create_dir_all(&tools).unwrap();
            fs::create_dir_all(&state).unwrap();
            let curl = tools.join("curl");
            fs::write(
                &curl,
                format!(
                    "#!/bin/sh\nstate='{}'\nprintf '%s\\n' \"$*\" >> \"$state/curl.calls\"\nout=\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in --output) out=$2; shift ;; esac\n  shift\ndone\ncase \"$(cat \"$state/curl.mode\" 2>/dev/null || echo ok)\" in\n  ok) printf 'wifistriker\\n' > \"$out\" ;;\n  no-resume)\n    if [ -s \"$out\" ]; then echo 'curl: (33) HTTP server does not seem to support byte ranges. Cannot resume.' >&2; exit 33; fi\n    printf 'wifistriker\\n' > \"$out\" ;;\n  corrupt) printf 'tampered\\n' > \"$out\" ;;\n  slow) printf 'wifi' > \"$out\"; exec sleep 30 ;;\n  offline) echo 'curl: (6) Could not resolve host' >&2; exit 6 ;;\n  stalled) printf 'str' >> \"$out\"; echo 'curl: (28) Operation too slow. Less than 1024 bytes/sec transferred the last 60 seconds' >&2; exit 28 ;;\n  bad-range)\n    if [ -s \"$out\" ]; then echo 'curl: (22) The requested URL returned error: 416' >&2; exit 22; fi\n    printf 'wifistriker\\n' > \"$out\" ;;\nesac\n",
                    state.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&curl, fs::Permissions::from_mode(0o755)).unwrap();
            let store = EngagementStore::new(Some(root.path().join("data"))).unwrap();
            let context = TaskContext {
                system: System::stub(PathBuf::from("/nonexistent/helper"), tools),
                store,
                cancel: CancelToken::new(),
                progress: Progress::default(),
                monitor: MonitorState::default(),
                logs: Vec::new(),
            };
            Self { root, context }
        }

        fn mode(&self, mode: &str) {
            fs::write(self.root.path().join("state/curl.mode"), mode).unwrap();
        }

        fn curl_calls(&self) -> usize {
            fs::read_to_string(self.root.path().join("state/curl.calls"))
                .map(|calls| calls.lines().count())
                .unwrap_or(0)
        }

        fn partial(&self) -> PathBuf {
            let directory = self.context.store.wordlists_dir();
            fs::create_dir_all(&directory).unwrap();
            directory.join(".fixture.txt.part")
        }
    }

    #[test]
    fn catalog_has_five_unique_pinned_entries() {
        assert_eq!(TOP_WORDLISTS.len(), 5);
        for (index, item) in TOP_WORDLISTS.iter().enumerate() {
            assert!(item.url.starts_with("https://"));
            assert_eq!(item.sha256.len(), 64);
            assert!(!item.id.is_empty());
            assert!(
                TOP_WORDLISTS[..index]
                    .iter()
                    .all(|other| other.id != item.id)
            );
        }
    }

    #[test]
    fn verifies_known_sha256() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().join("fixture.txt");
        fs::write(&path, b"wifistriker\n").unwrap();
        assert!(verify_sha256(&path, FIXTURE_SHA256).unwrap());
        assert!(!verify_sha256(&path, &"0".repeat(64)).unwrap());
    }

    #[test]
    fn downloads_verifies_and_keeps_the_file_private() {
        let mut sandbox = Sandbox::new();
        let path = download_wordlist(&mut sandbox.context, FIXTURE).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"wifistriker\n");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!sandbox.partial().exists());
        let calls = fs::read_to_string(sandbox.root.path().join("state/curl.calls")).unwrap();
        assert!(calls.contains("--proto =https --proto-redir =https --tlsv1.2"));
        assert!(calls.contains("--speed-limit 1024 --speed-time 60"));

        // A verified copy is reused without another download.
        download_wordlist(&mut sandbox.context, FIXTURE).unwrap();
        assert_eq!(sandbox.curl_calls(), 1);
    }

    #[test]
    fn a_complete_leftover_download_is_verified_instead_of_resumed() {
        let mut sandbox = Sandbox::new();
        fs::write(sandbox.partial(), b"wifistriker\n").unwrap();
        let path = download_wordlist(&mut sandbox.context, FIXTURE).unwrap();
        assert!(path.is_file());
        assert_eq!(sandbox.curl_calls(), 0);
    }

    #[test]
    fn a_corrupt_leftover_download_is_replaced() {
        let mut sandbox = Sandbox::new();
        fs::write(sandbox.partial(), b"tampered-and-longer\n").unwrap();
        let path = download_wordlist(&mut sandbox.context, FIXTURE).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"wifistriker\n");
        assert_eq!(sandbox.curl_calls(), 1);
    }

    #[test]
    fn a_refused_resume_starts_the_download_over() {
        let mut sandbox = Sandbox::new();
        sandbox.mode("no-resume");
        fs::write(sandbox.partial(), b"wifi").unwrap();
        let path = download_wordlist(&mut sandbox.context, FIXTURE).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"wifistriker\n");
        assert_eq!(sandbox.curl_calls(), 2);
        assert!(
            sandbox
                .context
                .logs
                .iter()
                .any(|line| line.contains("starting over"))
        );
    }

    #[test]
    fn a_range_the_server_cannot_serve_starts_the_download_over() {
        let mut sandbox = Sandbox::new();
        sandbox.mode("bad-range");
        fs::write(sandbox.partial(), b"wifi").unwrap();
        let path = download_wordlist(&mut sandbox.context, FIXTURE).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"wifistriker\n");
        assert_eq!(sandbox.curl_calls(), 2);
    }

    #[test]
    fn a_network_failure_while_resuming_keeps_what_was_received() {
        for mode in ["offline", "stalled"] {
            let mut sandbox = Sandbox::new();
            sandbox.mode(mode);
            fs::write(sandbox.partial(), b"wifi").unwrap();
            let error = download_wordlist(&mut sandbox.context, FIXTURE).unwrap_err();
            let text = format!("{error:#}");
            assert!(
                text.contains("failed to download Fixture"),
                "{mode}: {text}"
            );
            // One attempt, and the earlier bytes are still there to resume.
            assert_eq!(sandbox.curl_calls(), 1, "{mode}");
            let kept = fs::read(sandbox.partial()).unwrap();
            assert!(kept.starts_with(b"wifi"), "{mode}: {kept:?}");
            assert!(
                sandbox
                    .context
                    .logs
                    .iter()
                    .any(|line| line.contains("the partial file is kept")),
                "{mode}"
            );
        }
    }

    #[test]
    fn a_download_that_fails_verification_is_discarded() {
        let mut sandbox = Sandbox::new();
        sandbox.mode("corrupt");
        let error = download_wordlist(&mut sandbox.context, FIXTURE).unwrap_err();
        assert!(error.to_string().contains("SHA-256 verification failed"));
        assert!(!sandbox.partial().exists());
        assert!(!FIXTURE.local_path(&sandbox.context.store).exists());
    }

    #[test]
    fn a_failed_download_reports_the_reason() {
        let mut sandbox = Sandbox::new();
        sandbox.mode("offline");
        let error = download_wordlist(&mut sandbox.context, FIXTURE).unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("failed to download Fixture"), "{text}");
        assert!(text.contains("Could not resolve host"), "{text}");
        assert_eq!(sandbox.curl_calls(), 1);
    }

    #[test]
    fn stopping_a_download_keeps_the_partial_file() {
        let mut sandbox = Sandbox::new();
        sandbox.mode("slow");
        let cancel = sandbox.context.cancel.clone();
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(400));
            cancel.cancel();
        });
        let started = Instant::now();
        let error = download_wordlist(&mut sandbox.context, FIXTURE).unwrap_err();
        stopper.join().unwrap();
        assert!(error.is::<Stopped>());
        assert!(started.elapsed() < Duration::from_secs(20));
        assert_eq!(fs::read(sandbox.partial()).unwrap(), b"wifi");
    }

    #[test]
    fn writes_the_attribution_file() {
        let sandbox = Sandbox::new();
        write_catalog_attribution(&sandbox.context.store).unwrap();
        let sources =
            fs::read_to_string(sandbox.context.store.wordlists_dir().join("SOURCES.txt")).unwrap();
        for spec in TOP_WORDLISTS {
            assert!(sources.contains(spec.sha256));
        }
    }
}
