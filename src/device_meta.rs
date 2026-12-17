use crate::crypto::{set_private_dir_permissions, set_private_file_permissions};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_TAGS_PER_DEVICE: usize = 12;
const MAX_TAG_LEN: usize = 24;
const MAX_NOTES_CHARS: usize = 2000;

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct DeviceMeta {
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub updated_at: u64,
}

pub fn sanitize_tags(raw: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for t in raw {
        let clean: String = t
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .take(MAX_TAG_LEN)
            .collect();
        if !clean.is_empty() && !out.contains(&clean) {
            out.push(clean);
            if out.len() >= MAX_TAGS_PER_DEVICE {
                break;
            }
        }
    }
    out
}

pub fn sanitize_notes(raw: &str) -> String {
    raw.trim().chars().take(MAX_NOTES_CHARS).collect()
}

pub struct DeviceMetaStore {
    path: PathBuf,
    entries: Mutex<HashMap<String, DeviceMeta>>,
}

impl DeviceMetaStore {
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(data_dir).map_err(|e| {
            format!(
                "Failed to create data directory '{}': {}",
                data_dir.display(),
                e
            )
        })?;
        set_private_dir_permissions(data_dir);
        let path = data_dir.join("device_meta.json");
        let entries: HashMap<String, DeviceMeta> = if path.exists() {
            fs::read_to_string(&path)
                .ok()
                .and_then(|raw| serde_json::from_str(&raw).ok())
                .unwrap_or_default()
        } else {
            HashMap::new()
        };
        Ok(Self {
            path,
            entries: Mutex::new(entries),
        })
    }

    fn persist_map(&self, map: &HashMap<String, DeviceMeta>) -> Result<(), String> {
        let json = serde_json::to_string_pretty(map)
            .map_err(|e| format!("Failed to serialize device metadata: {}", e))?;
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, json.as_bytes())
            .map_err(|e| format!("Failed to write '{}': {}", tmp.display(), e))?;
        set_private_file_permissions(&tmp);
        fs::rename(&tmp, &self.path)
            .map_err(|e| format!("Failed to commit '{}': {}", self.path.display(), e))?;
        set_private_file_permissions(&self.path);
        Ok(())
    }

    pub fn get(&self, device_id: &str) -> DeviceMeta {
        self.entries
            .lock()
            .ok()
            .and_then(|g| g.get(device_id).cloned())
            .unwrap_or_default()
    }

    pub fn set(
        &self,
        device_id: &str,
        tags: Vec<String>,
        notes: String,
    ) -> Result<DeviceMeta, String> {
        let clean_id = device_id.trim();
        if clean_id.is_empty() || clean_id.len() > 128 {
            return Err("Invalid device ID".to_string());
        }
        let meta = DeviceMeta {
            tags: sanitize_tags(&tags),
            notes: sanitize_notes(&notes),
            updated_at: now_epoch_secs(),
        };
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| "Device metadata lock poisoned".to_string())?;
        if meta.tags.is_empty() && meta.notes.is_empty() {
            guard.remove(clean_id);
        } else {
            guard.insert(clean_id.to_string(), meta.clone());
        }
        self.persist_map(&guard)?;
        Ok(meta)
    }

    pub fn remove(&self, device_id: &str) {
        if let Ok(mut guard) = self.entries.lock() {
            if guard.remove(device_id).is_some() {
                let _ = self.persist_map(&guard);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_meta_sanitizes_and_persists_across_reload() {
        let dir = std::env::temp_dir().join(format!(
            "tether_devmeta_test_{}_{}",
            std::process::id(),
            now_epoch_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        let store = DeviceMetaStore::open(&dir).unwrap();
        let saved = store
            .set(
                "mtls_workstation_1",
                vec![
                    "  Prod ".to_string(),
                    "prod".to_string(),
                    "finance!!@2026".to_string(),
                    "   ".to_string(),
                ],
                "  Accounting desktop in Room 204  ".to_string(),
            )
            .unwrap();
        assert_eq!(saved.tags, vec!["prod", "finance2026"]);
        assert_eq!(saved.notes, "Accounting desktop in Room 204");

        let reloaded = DeviceMetaStore::open(&dir).unwrap();
        let got = reloaded.get("mtls_workstation_1");
        assert_eq!(got.tags, vec!["prod", "finance2026"]);
        assert_eq!(got.notes, "Accounting desktop in Room 204");

        reloaded.remove("mtls_workstation_1");
        assert!(reloaded.get("mtls_workstation_1").tags.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
