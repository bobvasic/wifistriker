use crate::model::Engagement;
use anyhow::{Context, Result, bail};
use chrono::Utc;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct EngagementStore {
    data_dir: PathBuf,
}

impl EngagementStore {
    pub fn new(data_dir: Option<PathBuf>) -> Result<Self> {
        let data_dir = match data_dir {
            Some(path) => path,
            None => dirs::data_local_dir()
                .context("could not determine the local data directory")?
                .join("wifistriker"),
        };
        Ok(Self { data_dir })
    }

    pub fn create(
        &self,
        operator: &str,
        authorization_reference: &str,
        scope_note: &str,
    ) -> Result<Engagement> {
        if operator.trim().is_empty() {
            bail!("operator name is required");
        }
        if authorization_reference.trim().len() < 3 {
            bail!("an authorization reference is required");
        }
        if scope_note.trim().len() < 8 {
            bail!("describe the authorized wireless scope");
        }
        let now = Utc::now();
        let engagement_id = format!(
            "{}-{}",
            now.format("%Y%m%dT%H%M%SZ"),
            &Uuid::new_v4().simple().to_string()[..8]
        );
        let workspace = self.data_dir.join("engagements").join(format!(
            "{}-{}",
            engagement_id,
            slug(scope_note)
        ));
        fs::create_dir_all(&workspace)
            .with_context(|| format!("could not create {}", workspace.display()))?;
        fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700))?;
        let mut engagement = Engagement {
            engagement_id,
            created_at: now,
            operator: operator.trim().to_owned(),
            authorization_reference: authorization_reference.trim().to_owned(),
            scope_note: scope_note.trim().to_owned(),
            workspace,
            interface: None,
            original_mode: None,
            target_bssid: None,
            target_essid: None,
            target_channel: None,
            scan_prefix: None,
            capture_prefix: None,
            audit_wordlist: None,
            audit_wordlist_sha256: None,
            audit_recovered: None,
            audit_guesses: None,
            audit_elapsed_seconds: None,
            events: Vec::new(),
        };
        engagement.add_event(
            "engagement_created",
            "Written authorization confirmed; operator accepted sole responsibility",
        );
        self.save(&engagement)?;
        Ok(engagement)
    }

    pub fn wordlists_dir(&self) -> PathBuf {
        self.data_dir.join("wordlists")
    }

    pub fn save(&self, engagement: &Engagement) -> Result<()> {
        let destination = engagement.workspace.join("engagement.json");
        let temporary = engagement.workspace.join(".engagement.json.tmp");
        let payload = serde_json::to_vec_pretty(engagement)?;
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(&payload)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::rename(&temporary, &destination)?;
        fs::set_permissions(destination, fs::Permissions::from_mode(0o600))?;
        Ok(())
    }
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

pub fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_private_engagement_state() {
        let temporary = tempfile::tempdir().unwrap();
        let store = EngagementStore::new(Some(temporary.path().to_owned())).unwrap();
        let engagement = store
            .create("Operator", "SOW-42", "Office AP BSSID scope")
            .unwrap();
        assert!(engagement.workspace.join("engagement.json").is_file());
        let mode = fs::metadata(engagement.workspace.join("engagement.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}
