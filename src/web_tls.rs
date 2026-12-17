use crate::crypto::{set_private_dir_permissions, set_private_file_permissions};
use rcgen::{
    date_time_ymd, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use tether_common::{pem_to_private_key_der, sha256_hex};
#[allow(deprecated)]
use rustls::crypto::ring::default_provider;
use rustls::ServerConfig;
use rustls_pki_types::CertificateDer;
use serde::Serialize;
use std::fs;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Serialize)]
pub struct TlsStatusView {
    pub enabled: bool,
    pub mode: String,
    pub source: String,
    pub fingerprint_sha256: String,
    pub acme_domain: Option<String>,
    pub last_updated_epoch: u64,
}

pub struct ReloadableWebTls {
    data_dir: PathBuf,
    inner: RwLock<(Arc<ServerConfig>, TlsStatusView)>,
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn build_web_server_config_from_pem(
    cert_pem: &str,
    key_pem: &str,
) -> Result<(Arc<ServerConfig>, String), String> {
    let certs = parse_cert_chain_pem(cert_pem)?;
    let leaf_fp = sha256_hex(certs[0].as_ref());
    let key_der = pem_to_private_key_der(key_pem)?;

    #[allow(deprecated)]
    let provider = Arc::new(default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed to configure web TLS protocol versions: {}", e))?
        .with_no_client_auth()
        .with_single_cert(certs, key_der)
        .map_err(|e| format!("Failed to load web TLS cert/key: {}", e))?;

    Ok((Arc::new(cfg), leaf_fp))
}

impl ReloadableWebTls {
    /// Load ACME cert (if configured & present), custom cert/key, or persistent self-signed
    /// ECDSA P-256 cert in `<data_dir>/web_tls_{cert,key}.pem`.
    pub fn load_or_generate(
        data_dir: &Path,
        bind_addr: SocketAddr,
        custom_cert: Option<&PathBuf>,
        custom_key: Option<&PathBuf>,
        acme_domain: Option<&str>,
    ) -> Result<Arc<Self>, String> {
        fs::create_dir_all(data_dir).map_err(|e| {
            format!(
                "Failed to create data dir '{}': {}",
                data_dir.display(),
                e
            )
        })?;
        set_private_dir_permissions(data_dir);

        let acme_cert_path = data_dir.join("acme_cert.pem");
        let acme_key_path = data_dir.join("acme_key.pem");

        let (cert_pem, key_pem, mode, source_desc) = match (custom_cert, custom_key) {
            (Some(c), Some(k)) => {
                let cert = fs::read_to_string(c)
                    .map_err(|e| format!("Failed to read --tls-cert '{}': {}", c.display(), e))?;
                let key = fs::read_to_string(k)
                    .map_err(|e| format!("Failed to read --tls-key '{}': {}", k.display(), e))?;
                (
                    cert,
                    key,
                    "custom".to_string(),
                    format!("custom ({})", c.display()),
                )
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err("Both --tls-cert and --tls-key must be provided together".to_string());
            }
            (None, None) => {
                if acme_domain.is_some() && acme_cert_path.exists() && acme_key_path.exists() {
                    let cert = fs::read_to_string(&acme_cert_path).map_err(|e| {
                        format!("Failed to read '{}': {}", acme_cert_path.display(), e)
                    })?;
                    let key = fs::read_to_string(&acme_key_path).map_err(|e| {
                        format!("Failed to read '{}': {}", acme_key_path.display(), e)
                    })?;
                    set_private_file_permissions(&acme_key_path);
                    (
                        cert,
                        key,
                        "acme".to_string(),
                        format!("ACME / Let's Encrypt ({})", acme_cert_path.display()),
                    )
                } else {
                    let cert_path = data_dir.join("web_tls_cert.pem");
                    let key_path = data_dir.join("web_tls_key.pem");
                    if cert_path.exists() && key_path.exists() {
                        let cert = fs::read_to_string(&cert_path).map_err(|e| {
                            format!("Failed to read '{}': {}", cert_path.display(), e)
                        })?;
                        let key = fs::read_to_string(&key_path).map_err(|e| {
                            format!("Failed to read '{}': {}", key_path.display(), e)
                        })?;
                        set_private_file_permissions(&key_path);
                        let m = if acme_domain.is_some() {
                            "acme_pending".to_string()
                        } else {
                            "self_signed".to_string()
                        };
                        (
                            cert,
                            key,
                            m,
                            format!("self-signed ({})", cert_path.display()),
                        )
                    } else {
                        let (cert, key) = generate_self_signed_web_cert(bind_addr.ip())?;
                        fs::write(&cert_path, cert.as_bytes()).map_err(|e| {
                            format!("Failed to write '{}': {}", cert_path.display(), e)
                        })?;
                        fs::write(&key_path, key.as_bytes()).map_err(|e| {
                            format!("Failed to write '{}': {}", key_path.display(), e)
                        })?;
                        set_private_file_permissions(&key_path);
                        let m = if acme_domain.is_some() {
                            "acme_pending".to_string()
                        } else {
                            "self_signed".to_string()
                        };
                        (
                            cert,
                            key,
                            m,
                            format!("self-signed ({})", cert_path.display()),
                        )
                    }
                }
            }
        };

        let (cfg, fp) = build_web_server_config_from_pem(&cert_pem, &key_pem)?;
        let status = TlsStatusView {
            enabled: true,
            mode,
            source: source_desc,
            fingerprint_sha256: fp,
            acme_domain: acme_domain.map(str::to_string),
            last_updated_epoch: now_epoch_secs(),
        };

        Ok(Arc::new(Self {
            data_dir: data_dir.to_path_buf(),
            inner: RwLock::new((cfg, status)),
        }))
    }

    pub fn current_server_config(&self) -> Arc<ServerConfig> {
        self.inner.read().unwrap().0.clone()
    }

    pub fn status(&self) -> TlsStatusView {
        self.inner.read().unwrap().1.clone()
    }

    /// Validate a new PEM certificate chain + private key, persist atomically, and hot-swap
    /// the live `rustls::ServerConfig` without restarting `tether-server`.
    pub fn reload_from_pem(
        &self,
        cert_pem: &str,
        key_pem: &str,
        mode: &str,
        source_label: &str,
        acme_domain: Option<String>,
        cert_filename: &str,
        key_filename: &str,
    ) -> Result<TlsStatusView, String> {
        let (cfg, fp) = build_web_server_config_from_pem(cert_pem, key_pem)?;

        let cert_path = self.data_dir.join(cert_filename);
        let key_path = self.data_dir.join(key_filename);
        let cert_tmp = cert_path.with_extension("pem.tmp");
        let key_tmp = key_path.with_extension("pem.tmp");

        fs::write(&cert_tmp, cert_pem.as_bytes())
            .map_err(|e| format!("Failed writing '{}': {}", cert_tmp.display(), e))?;
        fs::write(&key_tmp, key_pem.as_bytes())
            .map_err(|e| format!("Failed writing '{}': {}", key_tmp.display(), e))?;
        set_private_file_permissions(&key_tmp);
        fs::rename(&cert_tmp, &cert_path)
            .map_err(|e| format!("Failed committing '{}': {}", cert_path.display(), e))?;
        fs::rename(&key_tmp, &key_path)
            .map_err(|e| format!("Failed committing '{}': {}", key_path.display(), e))?;
        set_private_file_permissions(&key_path);

        let next_status = TlsStatusView {
            enabled: true,
            mode: mode.to_string(),
            source: format!("{} ({})", source_label, cert_path.display()),
            fingerprint_sha256: fp,
            acme_domain,
            last_updated_epoch: now_epoch_secs(),
        };

        let mut guard = self
            .inner
            .write()
            .map_err(|_| "TLS config lock poisoned".to_string())?;
        *guard = (cfg, next_status.clone());
        Ok(next_status)
    }
}

fn parse_cert_chain_pem(pem: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let mut cursor = Cursor::new(pem.as_bytes());
    let mut certs = Vec::new();
    for item in rustls_pemfile::certs(&mut cursor) {
        let cert = item.map_err(|e| format!("Invalid PEM certificate: {}", e))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err("No certificates found in web TLS PEM file".to_string());
    }
    Ok(certs)
}

pub fn generate_self_signed_web_cert(bind_ip: IpAddr) -> Result<(String, String), String> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("Failed to generate web TLS ECDSA keypair: {}", e))?;

    let mut params = CertificateParams::new(vec!["localhost".to_string()])
        .map_err(|e| format!("Failed to create web TLS cert params: {}", e))?;
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    params
        .subject_alt_names
        .push(SanType::IpAddress(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    if !bind_ip.is_unspecified() && !bind_ip.is_loopback() {
        params.subject_alt_names.push(SanType::IpAddress(bind_ip));
    }

    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params
        .distinguished_name
        .push(DnType::CommonName, "Tether Web Dashboard");
    params.not_before = date_time_ymd(2025, 1, 1);
    params.not_after = date_time_ymd(2036, 12, 31);

    let cert = params
        .self_signed(&key)
        .map_err(|e| format!("Failed to self-sign web TLS cert: {}", e))?;
    Ok((cert.pem(), key.serialize_pem()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reloadable_tls_hot_swaps_and_rejects_mismatched_key() {
        let dir = std::env::temp_dir().join(format!(
            "tether_tls_reload_test_{}_{}",
            std::process::id(),
            now_epoch_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let mgr = ReloadableWebTls::load_or_generate(&dir, addr, None, None, None).unwrap();
        let fp1 = mgr.status().fingerprint_sha256;

        let (cert2, key2) = generate_self_signed_web_cert(addr.ip()).unwrap();
        let (_cert3, wrong_key) = generate_self_signed_web_cert(addr.ip()).unwrap();

        // Mismatched cert/key must be rejected without modifying live status
        assert!(mgr
            .reload_from_pem(
                &cert2,
                &wrong_key,
                "custom",
                "uploaded",
                None,
                "web_tls_cert.pem",
                "web_tls_key.pem"
            )
            .is_err());
        assert_eq!(mgr.status().fingerprint_sha256, fp1);

        // Matching PEM pair hot-swaps cleanly
        let st2 = mgr
            .reload_from_pem(
                &cert2,
                &key2,
                "custom",
                "uploaded",
                None,
                "web_tls_cert.pem",
                "web_tls_key.pem",
            )
            .unwrap();
        assert_ne!(st2.fingerprint_sha256, fp1);
        assert_eq!(st2.mode, "custom");

        let _ = fs::remove_dir_all(&dir);
    }
}
