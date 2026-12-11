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

    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &self,
        operator: &str,
        operator_contact: &str,
        authorization_reference: &str,
        scope_note: &str,
        authorized_window: &str,
        in_scope_targets: &str,
        rules_of_engagement: &str,
    ) -> Result<Engagement> {
        if operator.trim().is_empty() {
            bail!("operator name is required");
        }
        if operator_contact.trim().len() < 3 {
            bail!("operator contact is required");
        }
        if authorization_reference.trim().len() < 3 {
            bail!("an authorization reference is required");
        }
        if scope_note.trim().len() < 8 {
            bail!("describe the authorized wireless scope");
        }
        if authorized_window.trim().len() < 3 {
            bail!("authorized test window is required");
        }
        if in_scope_targets.trim().len() < 3 {
            bail!("list in-scope SSIDs/BSSIDs or target identifiers");
        }
        if rules_of_engagement.trim().len() < 8 {
            bail!("rules of engagement are required");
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
            operator_contact: operator_contact.trim().to_owned(),
            authorization_reference: authorization_reference.trim().to_owned(),
            scope_note: scope_note.trim().to_owned(),
            authorized_window: authorized_window.trim().to_owned(),
            in_scope_targets: in_scope_targets.trim().to_owned(),
            rules_of_engagement: rules_of_engagement.trim().to_owned(),
            workspace,
            interface: None,
            original_mode: None,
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
            "Written authorization confirmed; scope/rules recorded; operator accepted sole responsibility",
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
            .create(
                "Operator",
                "operator@example.test",
                "SOW-42",
                "Office AP BSSID scope",
                "2026-12-10 09:00-11:00 UTC",
                "AA:BB:CC:DD:EE:FF OfficeWiFi",
                "Passive assessment only; stop on request; retain evidence privately",
            )
            .unwrap();
        assert!(engagement.workspace.join("engagement.json").is_file());
        let mode = fs::metadata(engagement.workspace.join("engagement.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(engagement.operator_contact, "operator@example.test");
    }
}
