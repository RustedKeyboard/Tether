use crate::crypto::{set_private_dir_permissions, set_private_file_permissions};
use argon2::Argon2;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::rand::{generate as rand_generate, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const BACKUP_FORMAT: &str = "tether-backup-v1";
pub const BACKUP_ALG: &str = "argon2id-chacha20-poly1305";
const BACKUP_AAD: &[u8] = b"tether-backup-v1";
pub const MIN_BACKUP_PASSPHRASE_LEN: usize = 12;

/// Strict allowlist of server state files included in encrypted backups and permitted on restore.
pub const BACKUP_ALLOWLIST: &[&str] = &[
    "master.key",
    "pki_store.json",
    "auth.json",
    "settings.json",
    "scripts.json",
    "jobs.json",
    "device_meta.json",
    "audit.jsonl",
    "web_tls_cert.pem",
    "web_tls_key.pem",
    "acme_config.json",
    "acme_cert.pem",
    "acme_key.pem",
    "acme_account.pkcs8",
];

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupEnvelope {
    pub format: String,
    pub alg: String,
    pub server_version: String,
    pub created_at: u64,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BackupPayload {
    version: u32,
    created_at: u64,
    /// filename -> hex-encoded raw file bytes
    files: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RestoreSummary {
    pub restored_files: Vec<String>,
    pub pre_restore_backup_dir: Option<String>,
    pub backup_created_at: u64,
    pub backup_server_version: String,
}

fn derive_backup_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    if passphrase.len() < MIN_BACKUP_PASSPHRASE_LEN {
        return Err(format!(
            "Backup passphrase must be at least {} characters",
            MIN_BACKUP_PASSPHRASE_LEN
        ));
    }
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| format!("Argon2id key derivation failed: {}", e))?;
    Ok(key)
}

pub fn create_encrypted_backup(
    data_dir: &Path,
    server_version: &str,
    passphrase: &str,
) -> Result<(Vec<u8>, usize), String> {
    let mut files = BTreeMap::new();
    for &name in BACKUP_ALLOWLIST {
        let p = data_dir.join(name);
        if p.is_file() {
            let bytes = fs::read(&p)
                .map_err(|e| format!("Failed reading '{}' for backup: {}", p.display(), e))?;
            files.insert(name.to_string(), hex::encode(bytes));
        }
    }

    if files.is_empty() {
        return Err("No server state files found in data directory to back up".to_string());
    }

    let now = now_epoch_secs();
    let count = files.len();
    let payload = BackupPayload {
        version: 1,
        created_at: now,
        files,
    };
    let plaintext = serde_json::to_vec(&payload)
        .map_err(|e| format!("Failed to serialize backup payload: {}", e))?;

    let rng = SystemRandom::new();
    let salt: [u8; 16] = rand_generate(&rng)
        .map_err(|_| "CSPRNG failure generating backup salt".to_string())?
        .expose();
    let nonce_bytes: [u8; 12] = rand_generate(&rng)
        .map_err(|_| "CSPRNG failure generating backup nonce".to_string())?
        .expose();

    let key = derive_backup_key(passphrase, &salt)?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key)
        .map_err(|_| "Failed to initialize backup AEAD cipher".to_string())?;
    let sealing_key = LessSafeKey::new(unbound);

    let mut in_out = plaintext;
    sealing_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(BACKUP_AAD),
            &mut in_out,
        )
        .map_err(|_| "Backup AEAD encryption failed".to_string())?;

    let env = BackupEnvelope {
        format: BACKUP_FORMAT.to_string(),
        alg: BACKUP_ALG.to_string(),
        server_version: server_version.to_string(),
        created_at: now,
        salt: hex::encode(salt),
        nonce: hex::encode(nonce_bytes),
        ciphertext: hex::encode(in_out),
    };
    let json = serde_json::to_vec_pretty(&env)
        .map_err(|e| format!("Failed to serialize backup envelope: {}", e))?;
    Ok((json, count))
}

pub fn restore_encrypted_backup(
    data_dir: &Path,
    archive_bytes: &[u8],
    passphrase: &str,
) -> Result<RestoreSummary, String> {
    let env: BackupEnvelope = serde_json::from_slice(archive_bytes)
        .map_err(|e| format!("Invalid backup archive format: {}", e))?;
    if env.format != BACKUP_FORMAT {
        return Err(format!("Unsupported backup format '{}'", env.format));
    }

    let salt = hex::decode(&env.salt).map_err(|_| "Corrupted backup salt".to_string())?;
    if salt.len() < 8 {
        return Err("Invalid backup salt length".to_string());
    }
    let nonce_vec = hex::decode(&env.nonce).map_err(|_| "Corrupted backup nonce".to_string())?;
    if nonce_vec.len() != 12 {
        return Err("Invalid backup AEAD nonce length".to_string());
    }
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&nonce_vec);

    let mut ct =
        hex::decode(&env.ciphertext).map_err(|_| "Corrupted backup ciphertext".to_string())?;
    let key = derive_backup_key(passphrase, &salt)?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, &key)
        .map_err(|_| "Failed to initialize backup AEAD cipher".to_string())?;
    let opening_key = LessSafeKey::new(unbound);

    let plaintext = opening_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(BACKUP_AAD),
            &mut ct,
        )
        .map_err(|_| "Backup decryption failed: wrong passphrase or tampered archive".to_string())?;

    let payload: BackupPayload = serde_json::from_slice(plaintext)
        .map_err(|e| format!("Failed to parse decrypted backup payload: {}", e))?;

    if payload.files.is_empty() {
        return Err("Backup archive contains no files".to_string());
    }

    // Validate EVERY entry strictly against the allowlist before touching disk!
    let mut decoded_files: Vec<(String, Vec<u8>)> = Vec::with_capacity(payload.files.len());
    for (name, hex_data) in &payload.files {
        if !BACKUP_ALLOWLIST.contains(&name.as_str()) {
            return Err(format!(
                "Refusing backup: entry '{}' is not in the server state allowlist",
                name
            ));
        }
        let bytes = hex::decode(hex_data)
            .map_err(|_| format!("Corrupted file payload for '{}'", name))?;
        decoded_files.push((name.clone(), bytes));
    }

    fs::create_dir_all(data_dir).map_err(|e| {
        format!(
            "Failed to create target data directory '{}': {}",
            data_dir.display(),
            e
        )
    })?;
    set_private_dir_permissions(data_dir);

    // Snapshot existing state files before overwriting so recovery is always possible.
    let pre_dir: PathBuf = data_dir.join(format!("pre-restore-{}", now_epoch_secs()));
    let mut created_pre_dir = false;
    for &name in BACKUP_ALLOWLIST {
        let existing = data_dir.join(name);
        if existing.is_file() {
            if !created_pre_dir {
                fs::create_dir_all(&pre_dir).map_err(|e| {
                    format!(
                        "Failed to create pre-restore snapshot directory '{}': {}",
                        pre_dir.display(),
                        e
                    )
                })?;
                set_private_dir_permissions(&pre_dir);
                created_pre_dir = true;
            }
            let _ = fs::copy(&existing, pre_dir.join(name));
            set_private_file_permissions(&pre_dir.join(name));
        }
    }

    let mut restored_names = Vec::with_capacity(decoded_files.len());
    for (name, bytes) in decoded_files {
        let dest = data_dir.join(&name);
        let tmp = data_dir.join(format!("{}.restore.tmp", name));
        fs::write(&tmp, &bytes)
            .map_err(|e| format!("Failed to write staging file '{}': {}", tmp.display(), e))?;
        set_private_file_permissions(&tmp);
        fs::rename(&tmp, &dest)
            .map_err(|e| format!("Failed to commit restored file '{}': {}", dest.display(), e))?;
        set_private_file_permissions(&dest);
        restored_names.push(name);
    }

    Ok(RestoreSummary {
        restored_files: restored_names,
        pre_restore_backup_dir: if created_pre_dir {
            Some(pre_dir.display().to_string())
        } else {
            None
        },
        backup_created_at: env.created_at,
        backup_server_version: env.server_version,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKey;
    use crate::pki::PkiStore;
    use std::sync::Arc;

    #[test]
    fn encrypted_backup_round_trip_and_tamper_rejection() {
        let base = std::env::temp_dir().join(format!(
            "tether_backup_test_{}_{}",
            std::process::id(),
            now_epoch_secs()
        ));
        let src_dir = base.join("src");
        let dst_dir = base.join("dst");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&src_dir).unwrap();

        let mk = Arc::new(MasterKey::load_or_create(&src_dir).unwrap());
        let mut pki = PkiStore::load_or_create(&src_dir, Arc::clone(&mk)).unwrap();
        let grp = pki
            .create_group("MigratedGroup".to_string(), "Survives host move".to_string(), None)
            .unwrap();
        fs::write(src_dir.join("settings.json"), b"{\"cors_enabled\":false}").unwrap();

        // Short passphrase rejected
        assert!(create_encrypted_backup(&src_dir, "1.4.0", "short").is_err());

        let (archive, count) =
            create_encrypted_backup(&src_dir, "1.4.0", "BackupPassphrase1234!").unwrap();
        assert!(count >= 3);

        // Wrong passphrase rejected before touching destination
        assert!(restore_encrypted_backup(&dst_dir, &archive, "WrongPassphrase9999!").is_err());
        assert!(!dst_dir.exists());

        // Tampered archive rejected
        let mut tampered = archive.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        assert!(restore_encrypted_backup(&dst_dir, &tampered, "BackupPassphrase1234!").is_err());

        // Valid restore into clean host decrypts PKI store seamlessly using restored master.key
        let summary =
            restore_encrypted_backup(&dst_dir, &archive, "BackupPassphrase1234!").unwrap();
        assert!(summary.restored_files.contains(&"pki_store.json".to_string()));
        assert!(summary.restored_files.contains(&"master.key".to_string()));

        let dst_mk = Arc::new(MasterKey::load_or_create(&dst_dir).unwrap());
        let dst_pki = PkiStore::load_or_create(&dst_dir, dst_mk).unwrap();
        assert_eq!(dst_pki.groups().len(), 1);
        assert_eq!(dst_pki.groups()[0].id, grp.id);

        let _ = fs::remove_dir_all(&base);
    }
}
