use crate::model::Engagement;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::Zeroize;

#[derive(Clone, Debug)]
pub struct EngagementStore {
    data_dir: PathBuf,
}

impl EngagementStore {
    pub fn new(data_dir: Option<PathBuf>) -> Result<Self> {
        let data_dir = match data_dir {
            // The privileged helper only accepts absolute output paths, so a
            // relative --data-dir is resolved once, here.
            Some(path) => std::path::absolute(&path)
                .with_context(|| format!("invalid data directory: {}", path.display()))?,
            None => dirs::data_local_dir()
                .context("could not determine the local data directory")?
                .join("wifistriker"),
        };
        Ok(Self { data_dir })
    }

    pub fn create(&self, operator: &str, authorization_reference: &str) -> Result<Engagement> {
        if operator.trim().is_empty() {
            bail!("operator name is required");
        }
        if authorization_reference.trim().len() < 3 {
            bail!("authorization reference is required (SOW/ticket)");
        }
        let now = Utc::now();
        let engagement_id = format!(
            "{}-{}",
            now.format("%Y%m%dT%H%M%SZ"),
            &Uuid::new_v4().simple().to_string()[..8]
        );
        let engagements = self.data_dir.join("engagements");
        private_directory(&engagements)?;
        let workspace = engagements.join(format!(
            "{}-{}",
            engagement_id,
            slug(authorization_reference)
        ));
        private_directory(&workspace)?;
        let mut engagement = Engagement {
            engagement_id,
            created_at: now,
            operator: operator.trim().to_owned(),
            authorization_reference: authorization_reference.trim().to_owned(),
            scope_note: "Target pending passive discovery selection".to_owned(),
            in_scope_targets: String::new(),
            rules_of_engagement:
                "Passive receiver-only assessment; no deauth/injection; authorized targets only; stop on request."
                    .to_owned(),
            workspace,
            interface: None,
            target_bssid: None,
            target_essid: None,
            target_channel: None,
            scan_prefix: None,
            capture_prefix: None,
            capture_sha256: None,
            capture_bytes: None,
            capture_handshake_validated: None,
            capture_validation_message: None,
            audit_capture_path: None,
            audit_wordlist: None,
            audit_wordlist_sha256: None,
            audit_tool_version: None,
            audit_recovered: None,
            audit_recovered_secret: None,
            audit_guesses: None,
            audit_elapsed_seconds: None,
            audit_keys_per_second: None,
            audit_outcome: None,
            events: Vec::new(),
        };
        engagement.add_event(
            "engagement_created",
            "Written authorization confirmed; target will be recorded from passive discovery; operator accepted sole responsibility",
        );
        self.save(&engagement)?;
        Ok(engagement)
    }

    pub fn wordlists_dir(&self) -> PathBuf {
        self.data_dir.join("wordlists")
    }

    pub fn save(&self, engagement: &Engagement) -> Result<()> {
        let destination = engagement.workspace.join("engagement.json");
        let mut payload = serde_json::to_vec_pretty(engagement)?;
        payload.push(b'\n');
        let result = write_private(&destination, &payload);
        // The record can hold a recovered passphrase.
        payload.zeroize();
        result
    }
}

/// Creates `path` (and its parents) and makes it readable by the owner only.
fn private_directory(path: &Path) -> Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .with_context(|| format!("could not create {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("could not restrict {}", path.display()))?;
    Ok(())
}

fn slug(value: &str) -> String {
    let mut result = String::new();
    let mut previous_dash = false;
    for character in value.trim().chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
            result.push(character);
            previous_dash = false;
        } else if !previous_dash {
            result.push('-');
            previous_dash = true;
        }
        if result.len() >= 48 {
            break;
        }
    }
    let result = result.trim_matches(['-', '.']);
    if result.is_empty() {
        "engagement".to_owned()
    } else {
        result.to_owned()
    }
}

/// Writes `contents` to `path` with mode 0600, replacing any previous file in
/// one step. Each write uses its own temporary file, so two writers can never
/// interleave.
pub fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    let directory = path
        .parent()
        .with_context(|| format!("{} has no parent directory", path.display()))?;
    let mut temporary = tempfile::Builder::new()
        .prefix(".wifistriker-")
        .suffix(".tmp")
        .tempfile_in(directory)
        .with_context(|| {
            format!(
                "could not create a temporary file in {}",
                directory.display()
            )
        })?;
    temporary.write_all(contents)?;
    temporary.as_file().sync_all()?;
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o600))?;
    temporary
        .persist(path)
        .with_context(|| format!("could not write {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn creates_private_engagement_state() {
        let temporary = tempfile::tempdir().unwrap();
        let store = EngagementStore::new(Some(temporary.path().to_owned())).unwrap();
        let engagement = store.create("Operator", "SOW-42").unwrap();
        assert!(engagement.workspace.join("engagement.json").is_file());
        assert_eq!(mode(&engagement.workspace.join("engagement.json")), 0o600);
        assert_eq!(mode(&engagement.workspace), 0o700);
        assert_eq!(mode(&temporary.path().join("engagements")), 0o700);
        assert_eq!(engagement.authorization_reference, "SOW-42");
        assert!(engagement.in_scope_targets.is_empty());
        assert!(engagement.target_bssid.is_none());
    }

    #[test]
    fn names_the_workspace_after_the_authorization_reference() {
        let temporary = tempfile::tempdir().unwrap();
        let store = EngagementStore::new(Some(temporary.path().to_owned())).unwrap();
        let engagement = store.create("Operator", "SOW 42 / Acme").unwrap();
        let name = engagement
            .workspace
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(name.starts_with(&engagement.engagement_id));
        assert!(name.ends_with("-SOW-42-Acme"), "{name}");
    }

    #[test]
    fn resolves_a_relative_data_directory() {
        let store = EngagementStore::new(Some(PathBuf::from("relative/data"))).unwrap();
        assert!(store.wordlists_dir().is_absolute());
    }

    #[test]
    fn saving_leaves_no_temporary_files_and_replaces_the_record() {
        let temporary = tempfile::tempdir().unwrap();
        let store = EngagementStore::new(Some(temporary.path().to_owned())).unwrap();
        let mut engagement = store.create("Operator", "SOW-42").unwrap();
        engagement.add_event("test", "second save");
        store.save(&engagement).unwrap();
        let names: Vec<_> = fs::read_dir(&engagement.workspace)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["engagement.json".to_owned()]);
        let saved = fs::read_to_string(engagement.workspace.join("engagement.json")).unwrap();
        assert!(saved.contains("second save"));
    }
}
