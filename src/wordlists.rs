use crate::command::{binary, format_command, run_owned};
use crate::store::EngagementStore;
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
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

pub fn download_wordlist(
    spec: WordlistSpec,
    store: &EngagementStore,
) -> Result<(PathBuf, Vec<String>)> {
    let directory = store.wordlists_dir();
    fs::create_dir_all(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    let destination = spec.local_path(store);
    let partial = directory.join(format!(".{}.part", spec.filename));
    let mut logs = Vec::new();

    if destination.is_file() && verify_sha256(&destination, spec.sha256)? {
        logs.push(format!("Using verified cached wordlist: {}", spec.name));
        return Ok((destination, logs));
    }
    if destination.exists() {
        fs::remove_file(&destination)?;
        logs.push(format!(
            "Removed a checksum-mismatched copy of {}.",
            spec.name
        ));
    }

    let curl = binary("curl")?;
    let arguments = vec![
        "--fail".to_owned(),
        "--location".to_owned(),
        "--proto".to_owned(),
        "=https".to_owned(),
        "--tlsv1.2".to_owned(),
        "--retry".to_owned(),
        "3".to_owned(),
        "--continue-at".to_owned(),
        "-".to_owned(),
        "--output".to_owned(),
        partial.display().to_string(),
        spec.url.to_owned(),
    ];
    logs.push(format!(
        "$ {}",
        format_command(curl.as_os_str(), arguments.iter().map(String::as_str))
    ));
    run_owned(curl, arguments, &[0])
        .with_context(|| format!("failed to download {}", spec.name))?;
    fs::set_permissions(&partial, fs::Permissions::from_mode(0o600))?;
    if !verify_sha256(&partial, spec.sha256)? {
        fs::remove_file(&partial)?;
        bail!("SHA-256 verification failed for {}", spec.name);
    }
    fs::rename(&partial, &destination)?;
    logs.push(format!(
        "Verified {} ({}, {}, {}).",
        spec.name,
        spec.download_size(),
        spec.candidates,
        spec.license
    ));
    Ok((destination, logs))
}

pub fn verify_sha256(path: &Path, expected: &str) -> Result<bool> {
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 1024 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    let digest = hasher.finalize();
    let mut actual = String::with_capacity(64);
    for byte in digest {
        write!(&mut actual, "{byte:02x}")?;
    }
    Ok(actual == expected)
}

pub fn write_catalog_attribution(store: &EngagementStore) -> Result<()> {
    let directory = store.wordlists_dir();
    fs::create_dir_all(&directory)?;
    let destination = directory.join("SOURCES.txt");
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
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(destination)?;
    use std::io::Write as IoWrite;
    IoWrite::write_all(&mut file, contents.as_bytes())?;
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(
            verify_sha256(
                &path,
                "4bb97e06abac2c82df8e7d41fe50d675f18d1f24fe98147cf68fdb6c1b701e33"
            )
            .unwrap()
        );
    }
}
