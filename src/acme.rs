//! Pure-Rust RFC 8555 ACME (Let's Encrypt) HTTP-01 automated HTTPS provisioning and renewal.
use crate::audit::AuditLog;
use crate::crypto::set_private_file_permissions;
use crate::web_tls::ReloadableWebTls;
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair as RingKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
#[allow(deprecated)]
use rustls::crypto::ring::default_provider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time;
use tokio_rustls::TlsConnector;

const LETS_ENCRYPT_PROD_DIR: &str = "https://acme-v02.api.letsencrypt.org/directory";
const LETS_ENCRYPT_STAGING_DIR: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
const RENEW_AGE_SECS: u64 = 60 * 24 * 3600; // Renew 90-day Let's Encrypt certs at 60 days

#[derive(Clone, Debug)]
pub struct AcmeConfig {
    pub domain: String,
    pub email: String,
    pub http_port: u16,
    pub staging: bool,
    pub data_dir: PathBuf,
}

#[derive(Default)]
pub struct AcmeChallengeStore {
    tokens: Mutex<HashMap<String, String>>,
}

impl AcmeChallengeStore {
    pub fn insert(&self, token: String, key_auth: String) {
        if let Ok(mut g) = self.tokens.lock() {
            g.insert(token, key_auth);
        }
    }

    pub fn remove(&self, token: &str) {
        if let Ok(mut g) = self.tokens.lock() {
            g.remove(token);
        }
    }

    pub fn get(&self, token: &str) -> Option<String> {
        self.tokens.lock().ok().and_then(|g| g.get(token).cloned())
    }
}

pub fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() {
            input[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            input[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        }
        i += 3;
    }
    out
}

fn load_or_create_account_key(data_dir: &Path) -> Result<EcdsaKeyPair, String> {
    let key_path = data_dir.join("acme_account.pkcs8");
    let rng = SystemRandom::new();
    let pkcs8_bytes = if key_path.exists() {
        fs::read(&key_path)
            .map_err(|e| format!("Failed reading ACME account key '{}': {}", key_path.display(), e))?
    } else {
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "Failed generating ACME ES256 account key".to_string())?;
        fs::write(&key_path, doc.as_ref())
            .map_err(|e| format!("Failed writing ACME account key '{}': {}", key_path.display(), e))?;
        set_private_file_permissions(&key_path);
        doc.as_ref().to_vec()
    };
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8_bytes, &rng)
        .map_err(|_| "Failed loading ACME ES256 account key".to_string())
}

pub fn es256_jwk(key: &EcdsaKeyPair) -> Result<serde_json::Value, String> {
    let pub_bytes = key.public_key().as_ref();
    if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
        return Err("Unexpected P-256 public key encoding".to_string());
    }
    let x = base64url_encode(&pub_bytes[1..33]);
    let y = base64url_encode(&pub_bytes[33..65]);
    Ok(serde_json::json!({
        "crv": "P-256",
        "kty": "EC",
        "x": x,
        "y": y
    }))
}

pub fn es256_jwk_thumbprint(key: &EcdsaKeyPair) -> Result<String, String> {
    let jwk = es256_jwk(key)?;
    let canonical = format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
        jwk["x"].as_str().unwrap_or(""),
        jwk["y"].as_str().unwrap_or("")
    );
    let d = digest::digest(&digest::SHA256, canonical.as_bytes());
    Ok(base64url_encode(d.as_ref()))
}

pub fn sign_jws_es256(
    key: &EcdsaKeyPair,
    url: &str,
    nonce: &str,
    kid: Option<&str>,
    payload: Option<&str>,
) -> Result<String, String> {
    let protected_val = match kid {
        Some(k) => serde_json::json!({
            "alg": "ES256",
            "kid": k,
            "nonce": nonce,
            "url": url
        }),
        None => serde_json::json!({
            "alg": "ES256",
            "jwk": es256_jwk(key)?,
            "nonce": nonce,
            "url": url
        }),
    };
    let protected_b64 = base64url_encode(protected_val.to_string().as_bytes());
    let payload_b64 = match payload {
        Some(p) => base64url_encode(p.as_bytes()),
        None => String::new(),
    };
    let signing_input = format!("{}.{}", protected_b64, payload_b64);
    let rng = SystemRandom::new();
    let sig = key
        .sign(&rng, signing_input.as_bytes())
        .map_err(|_| "ES256 JWS signing failed".to_string())?;
    let sig_b64 = base64url_encode(sig.as_ref());
    Ok(serde_json::json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": sig_b64
    })
    .to_string())
}

struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("ACME endpoint must use https:// (got '{}')", url))?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rfind(':') {
        Some(i) => {
            if let Ok(p) = authority[i + 1..].parse::<u16>() {
                (&authority[..i], p)
            } else {
                (authority, 443)
            }
        }
        None => (authority, 443),
    };
    Ok((host.to_string(), port, path.to_string()))
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < raw.len() {
        let Some(crlf) = raw[idx..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_str = String::from_utf8_lossy(&raw[idx..idx + crlf]);
        let size_hex = len_str.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        idx += crlf + 2;
        if size == 0 || idx + size > raw.len() {
            break;
        }
        out.extend_from_slice(&raw[idx..idx + size]);
        idx += size + 2;
    }
    out
}

async fn acme_https_request(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    body: Option<&str>,
) -> Result<HttpResp, String> {
    let (host, port, path) = parse_https_url(url)?;
    let tcp = time::timeout(
        Duration::from_secs(15),
        TcpStream::connect(format!("{}:{}", host, port)),
    )
    .await
    .map_err(|_| format!("Timed out connecting to ACME host {}", host))?
    .map_err(|e| format!("Failed connecting to ACME host {}: {}", host, e))?;

    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    #[allow(deprecated)]
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config error: {}", e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let sni = ServerName::try_from(host.clone())
        .map_err(|_| format!("Invalid ACME SNI host '{}'", host))?;
    let mut tls = time::timeout(Duration::from_secs(15), connector.connect(sni, tcp))
        .await
        .map_err(|_| "ACME TLS handshake timed out".to_string())?
        .map_err(|e| format!("ACME TLS handshake failed: {}", e))?;

    let payload = body.unwrap_or("");
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Tether/1.4\r\nAccept: application/json, application/pem-certificate-chain\r\nConnection: close\r\n",
        method, path, host
    );
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {}\r\n", ct));
    }
    if !payload.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("ACME write failed: {}", e))?;
    tls.flush().await.ok();

    let mut raw = Vec::new();
    let _ = time::timeout(Duration::from_secs(20), tls.read_to_end(&mut raw)).await;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response from ACME server".to_string())?;
    let hdr_txt = String::from_utf8_lossy(&raw[..split]);
    let mut lines = hdr_txt.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body_slice = &raw[split + 4..];
    let body_bytes = if headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false)
    {
        decode_chunked_body(body_slice)
    } else {
        body_slice.to_vec()
    };

    Ok(HttpResp {
        status,
        headers,
        body: body_bytes,
    })
}

async fn run_http01_challenge_server(listener: TcpListener, challenges: Arc<AcmeChallengeStore>) {
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let store = Arc::clone(&challenges);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let Ok(Ok(n)) = time::timeout(Duration::from_secs(5), sock.read(&mut buf)).await else {
                return;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let first = req.lines().next().unwrap_or("");
            let path = first.split_whitespace().nth(1).unwrap_or("");
            if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
                let clean = token.split('?').next().unwrap_or(token).trim();
                if let Some(key_auth) = store.get(clean) {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        key_auth.len(),
                        key_auth
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
            }
            let _ = sock
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found")
                .await;
        });
    }
}

fn acme_cert_needs_renewal(data_dir: &Path) -> bool {
    let cert_path = data_dir.join("acme_cert.pem");
    let key_path = data_dir.join("acme_key.pem");
    if !cert_path.exists() || !key_path.exists() {
        return true;
    }
    match fs::metadata(&cert_path).and_then(|m| m.modified()) {
        Ok(mtime) => {
            let age = SystemTime::now()
                .duration_since(mtime)
                .map(|d| d.as_secs())
                .unwrap_or(RENEW_AGE_SECS);
            age >= RENEW_AGE_SECS
        }
        Err(_) => true,
    }
}

async fn provision_acme_cert_once(
    cfg: &AcmeConfig,
    challenges: &Arc<AcmeChallengeStore>,
    tls: &Arc<ReloadableWebTls>,
) -> Result<(), String> {
    let dir_url = if cfg.staging {
        LETS_ENCRYPT_STAGING_DIR
    } else {
        LETS_ENCRYPT_PROD_DIR
    };
    let account_key = load_or_create_account_key(&cfg.data_dir)?;
    let thumbprint = es256_jwk_thumbprint(&account_key)?;

    // 1. Fetch ACME directory
    let dir_resp = acme_https_request("GET", dir_url, None, None).await?;
    let dir_json: serde_json::Value = serde_json::from_slice(&dir_resp.body)
        .map_err(|e| format!("Invalid ACME directory JSON: {}", e))?;
    let new_nonce_url = dir_json["newNonce"]
        .as_str()
        .ok_or("Missing newNonce in ACME directory")?;
    let new_account_url = dir_json["newAccount"]
        .as_str()
        .ok_or("Missing newAccount in ACME directory")?;
    let new_order_url = dir_json["newOrder"]
        .as_str()
        .ok_or("Missing newOrder in ACME directory")?;

    // 2. Get initial replay nonce
    let nonce_resp = acme_https_request("HEAD", new_nonce_url, None, None).await?;
    let mut nonce = nonce_resp
        .headers
        .get("replay-nonce")
        .cloned()
        .ok_or("ACME server did not return Replay-Nonce")?;

    // 3. Register / lookup ACME account
    let acct_payload = serde_json::json!({
        "termsOfServiceAgreed": true,
        "contact": [format!("mailto:{}", cfg.email)]
    })
    .to_string();
    let jws_acct = sign_jws_es256(&account_key, new_account_url, &nonce, None, Some(&acct_payload))?;
    let acct_resp = acme_https_request(
        "POST",
        new_account_url,
        Some("application/jose+json"),
        Some(&jws_acct),
    )
    .await?;
    if let Some(n) = acct_resp.headers.get("replay-nonce") {
        nonce = n.clone();
    }
    let kid = acct_resp
        .headers
        .get("location")
        .cloned()
        .ok_or_else(|| {
            format!(
                "ACME account registration failed (HTTP {}): {}",
                acct_resp.status,
                String::from_utf8_lossy(&acct_resp.body)
            )
        })?;

    // 4. Create new order for domain
    let order_payload = serde_json::json!({
        "identifiers": [{ "type": "dns", "value": cfg.domain }]
    })
    .to_string();
    let jws_order = sign_jws_es256(
        &account_key,
        new_order_url,
        &nonce,
        Some(&kid),
        Some(&order_payload),
    )?;
    let order_resp = acme_https_request(
        "POST",
        new_order_url,
        Some("application/jose+json"),
        Some(&jws_order),
    )
    .await?;
    if let Some(n) = order_resp.headers.get("replay-nonce") {
        nonce = n.clone();
    }
    if !(200..300).contains(&order_resp.status) {
        return Err(format!(
            "ACME newOrder failed (HTTP {}): {}",
            order_resp.status,
            String::from_utf8_lossy(&order_resp.body)
        ));
    }
    let order_url = order_resp.headers.get("location").cloned().unwrap_or_default();
    let order_json: serde_json::Value = serde_json::from_slice(&order_resp.body)
        .map_err(|e| format!("Invalid ACME order JSON: {}", e))?;
    let finalize_url = order_json["finalize"]
        .as_str()
        .ok_or("Missing finalize URL in ACME order")?
        .to_string();

    // 5. Complete HTTP-01 authorizations
    if let Some(authzs) = order_json["authorizations"].as_array() {
        for authz_val in authzs {
            let authz_url = match authz_val.as_str() {
                Some(u) => u,
                None => continue,
            };
            let jws_authz = sign_jws_es256(&account_key, authz_url, &nonce, Some(&kid), None)?;
            let authz_resp = acme_https_request(
                "POST",
                authz_url,
                Some("application/jose+json"),
                Some(&jws_authz),
            )
            .await?;
            if let Some(n) = authz_resp.headers.get("replay-nonce") {
                nonce = n.clone();
            }
            let authz_json: serde_json::Value = serde_json::from_slice(&authz_resp.body)
                .map_err(|e| format!("Invalid ACME authz JSON: {}", e))?;
            if authz_json["status"].as_str() == Some("valid") {
                continue;
            }
            let http_chal = authz_json["challenges"]
                .as_array()
                .and_then(|arr| arr.iter().find(|c| c["type"].as_str() == Some("http-01")))
                .ok_or("ACME authorization does not offer http-01 challenge")?;
            let token = http_chal["token"]
                .as_str()
                .ok_or("Missing challenge token")?
                .to_string();
            let chal_url = http_chal["url"]
                .as_str()
                .ok_or("Missing challenge URL")?
                .to_string();
            let key_auth = format!("{}.{}", token, thumbprint);
            challenges.insert(token.clone(), key_auth);

            let jws_chal =
                sign_jws_es256(&account_key, &chal_url, &nonce, Some(&kid), Some("{}"))?;
            let chal_resp = acme_https_request(
                "POST",
                &chal_url,
                Some("application/jose+json"),
                Some(&jws_chal),
            )
            .await?;
            if let Some(n) = chal_resp.headers.get("replay-nonce") {
                nonce = n.clone();
            }

            // Poll authorization status
            let mut valid = false;
            for _ in 0..20 {
                time::sleep(Duration::from_secs(2)).await;
                let jws_poll = sign_jws_es256(&account_key, authz_url, &nonce, Some(&kid), None)?;
                let poll_resp = acme_https_request(
                    "POST",
                    authz_url,
                    Some("application/jose+json"),
                    Some(&jws_poll),
                )
                .await?;
                if let Some(n) = poll_resp.headers.get("replay-nonce") {
                    nonce = n.clone();
                }
                if let Ok(pj) = serde_json::from_slice::<serde_json::Value>(&poll_resp.body) {
                    match pj["status"].as_str() {
                        Some("valid") => {
                            valid = true;
                            break;
                        }
                        Some("invalid") => {
                            challenges.remove(&token);
                            return Err(format!("ACME HTTP-01 challenge failed: {}", pj));
                        }
                        _ => {}
                    }
                }
            }
            challenges.remove(&token);
            if !valid {
                return Err("Timed out waiting for ACME HTTP-01 validation".to_string());
            }
        }
    }

    // 6. Generate leaf ECDSA P-256 keypair + CSR and finalize order
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("Failed generating ACME leaf key: {}", e))?;
    let mut csr_params = CertificateParams::new(vec![cfg.domain.clone()])
        .map_err(|e| format!("CSR params error: {}", e))?;
    csr_params.distinguished_name = DistinguishedName::new();
    let csr = csr_params
        .serialize_request(&leaf_key)
        .map_err(|e| format!("CSR generation error: {}", e))?;
    let finalize_payload = serde_json::json!({
        "csr": base64url_encode(csr.der())
    })
    .to_string();
    let jws_fin = sign_jws_es256(
        &account_key,
        &finalize_url,
        &nonce,
        Some(&kid),
        Some(&finalize_payload),
    )?;
    let fin_resp = acme_https_request(
        "POST",
        &finalize_url,
        Some("application/jose+json"),
        Some(&jws_fin),
    )
    .await?;
    if let Some(n) = fin_resp.headers.get("replay-nonce") {
        nonce = n.clone();
    }
    let mut fin_json: serde_json::Value = serde_json::from_slice(&fin_resp.body)
        .map_err(|e| format!("Invalid ACME finalize JSON: {}", e))?;

    let mut cert_url = fin_json["certificate"].as_str().map(str::to_string);
    if cert_url.is_none() && !order_url.is_empty() {
        for _ in 0..15 {
            time::sleep(Duration::from_secs(2)).await;
            let jws_poll = sign_jws_es256(&account_key, &order_url, &nonce, Some(&kid), None)?;
            let poll_resp = acme_https_request(
                "POST",
                &order_url,
                Some("application/jose+json"),
                Some(&jws_poll),
            )
            .await?;
            if let Some(n) = poll_resp.headers.get("replay-nonce") {
                nonce = n.clone();
            }
            if let Ok(pj) = serde_json::from_slice::<serde_json::Value>(&poll_resp.body) {
                fin_json = pj;
                if let Some(cu) = fin_json["certificate"].as_str() {
                    cert_url = Some(cu.to_string());
                    break;
                }
            }
        }
    }

    let cert_download_url = cert_url.ok_or("ACME order did not return certificate URL")?;
    let jws_dl = sign_jws_es256(&account_key, &cert_download_url, &nonce, Some(&kid), None)?;
    let dl_resp = acme_https_request(
        "POST",
        &cert_download_url,
        Some("application/jose+json"),
        Some(&jws_dl),
    )
    .await?;
    let cert_chain_pem = String::from_utf8(dl_resp.body)
        .map_err(|_| "ACME certificate chain was not valid UTF-8 PEM".to_string())?;
    let leaf_key_pem = leaf_key.serialize_pem();

    tls.reload_from_pem(
        &cert_chain_pem,
        &leaf_key_pem,
        "acme",
        "ACME / Let's Encrypt",
        Some(cfg.domain.clone()),
        "acme_cert.pem",
        "acme_key.pem",
    )?;
    Ok(())
}

pub fn spawn_acme_manager(
    cfg: AcmeConfig,
    tls: Arc<ReloadableWebTls>,
    audit: Arc<AuditLog>,
) {
    let challenges = Arc::new(AcmeChallengeStore::default());
    let chal_srv = Arc::clone(&challenges);
    let http_port = cfg.http_port;

    tokio::spawn(async move {
        let bind_addr = SocketAddr::from(([0, 0, 0, 0], http_port));
        match TcpListener::bind(bind_addr).await {
            Ok(listener) => {
                println!(
                    "[ACME] HTTP-01 challenge listener active on http://0.0.0.0:{}",
                    http_port
                );
                tokio::spawn(run_http01_challenge_server(listener, chal_srv));
            }
            Err(e) => {
                eprintln!(
                    "[ACME] Failed to bind HTTP-01 challenge listener on port {}: {}",
                    http_port, e
                );
                return;
            }
        }

        loop {
            if acme_cert_needs_renewal(&cfg.data_dir) {
                println!(
                    "[ACME] Provisioning/renewing Let's Encrypt certificate for '{}'...",
                    cfg.domain
                );
                match provision_acme_cert_once(&cfg, &challenges, &tls).await {
                    Ok(()) => {
                        println!("[ACME] Hot-reloaded trusted TLS cert for '{}'", cfg.domain);
                        audit.record(
                            "acme",
                            "127.0.0.1",
                            "tls.acme_renewed",
                            &cfg.domain,
                            "ok",
                            "Issued & hot-reloaded ACME TLS certificate",
                        );
                    }
                    Err(e) => {
                        eprintln!("[ACME] Certificate provisioning failed: {}", e);
                        audit.record(
                            "acme",
                            "127.0.0.1",
                            "tls.acme_failed",
                            &cfg.domain,
                            "error",
                            &e,
                        );
                    }
                }
            }
            time::sleep(Duration::from_secs(12 * 3600)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn acme_jws_signing_and_http01_challenge_server() {
        let dir = std::env::temp_dir().join(format!("tether_acme_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let key = load_or_create_account_key(&dir).unwrap();
        let tp = es256_jwk_thumbprint(&key).unwrap();
        assert_eq!(tp.len(), 43); // 32-byte SHA-256 base64url without padding

        let jws = sign_jws_es256(&key, "https://example.test/acme", "nonce123", None, Some("{}")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&jws).unwrap();
        assert!(!v["protected"].as_str().unwrap().is_empty());
        assert!(!v["signature"].as_str().unwrap().is_empty());

        let store = Arc::new(AcmeChallengeStore::default());
        store.insert("tok_abc".to_string(), format!("tok_abc.{}", tp));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let store_clone = Arc::clone(&store);
        tokio::spawn(run_http01_challenge_server(listener, store_clone));

        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(b"GET /.well-known/acme-challenge/tok_abc HTTP/1.1\r\nHost: test\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        sock.read_to_end(&mut resp).await.unwrap();
        let txt = String::from_utf8_lossy(&resp);
        assert!(txt.starts_with("HTTP/1.1 200 OK"), "txt={}", txt);
        assert!(txt.contains(&format!("tok_abc.{}", tp)));

        let _ = fs::remove_dir_all(&dir);
    }
}
