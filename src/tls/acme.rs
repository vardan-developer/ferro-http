//! Zero-dependency RFC 8555 ACME v2 (Let's Encrypt) client, `HTTP-01` & `DNS-01` (wildcard)
//! challenge support, persistent `0600` account keys, automatic `badNonce` retry, PKCS#10 ECDSA
//! CSR generator, pure-Rust X.509 `NotAfter` expiry parser, and zero-downtime background renewal.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::async_rt::{sleep, spawn, BoxFuture};
use crate::client::{Client, ClientConfig};
use crate::error::{Error, Result};
use crate::handlers::auth::{
    base64_decode, base64url_encode, crypto_ffi, der_bit_string, der_seq, der_tlv,
    ecdsa_der_to_raw64, sha256,
};
use crate::http::{JsonObject, JsonValue, Method, Request, Response, StatusCode};
use crate::routing::{AsyncNext, Middleware, Next};
use crate::runtime::ServerHandle;
use crate::tls::TlsConfig;

/// Let's Encrypt production ACME v2 directory URL.
pub const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Let's Encrypt staging ACME v2 directory URL (recommended for testing).
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// Pluggable DNS provider for RFC 8555 §8.4 `DNS-01` challenges (required for wildcard `*.domain`
/// certificates or servers without public port 80).
pub trait Dns01Provider: Send + Sync + 'static {
    /// Creates the `_acme-challenge.<domain>` TXT record holding `txt_value`
    /// (`base64url(sha256(key_authorization))`).
    fn present(&self, domain: &str, txt_value: &str) -> Result<()>;

    /// Removes the `_acme-challenge.<domain>` TXT record after validation finishes or fails.
    fn cleanup(&self, domain: &str) -> Result<()>;
}

/// Configuration for [`AcmeClient`] automatic certificate provisioning & renewal.
#[derive(Debug, Clone)]
pub struct AcmeConfig {
    /// ACME v2 directory URL (e.g. [`LETS_ENCRYPT_PRODUCTION`] or [`LETS_ENCRYPT_STAGING`]).
    pub directory_url: String,
    /// DNS domain names to include in the certificate's Subject Alternative Name (SAN) list
    /// (wildcards like `"*.example.com"` are supported when a [`Dns01Provider`] is configured).
    pub domains: Vec<String>,
    /// Optional ACME account contact email (e.g. `"ops@example.com"`).
    pub contact_email: Option<String>,
    /// Path where the provisioned PEM certificate chain is persisted.
    pub cert_path: PathBuf,
    /// Path where the provisioned PEM EC P-256 private key is persisted (mode `0600` on Unix).
    pub key_path: PathBuf,
    /// Optional path to persist and reuse the EC P-256 ACME account key across restarts
    /// (mode `0600` on Unix). Strongly recommended in production to avoid CA account rate limits.
    pub account_key_path: Option<PathBuf>,
    /// Maximum time to poll authorization and order status transitions. Default: `60s`.
    pub poll_timeout: Duration,
    /// Interval between renewal checks in [`AcmeClient::spawn_auto_renew`]. Default: `12h`.
    pub renew_check_interval: Duration,
    /// Renew once the parsed X.509 `NotAfter` timestamp is within this window of now. Default: `30 days`.
    pub renew_before: Duration,
    /// Fallback age threshold if the on-disk certificate's `NotAfter` cannot be parsed. Default: `60 days`.
    pub renew_after_age: Duration,
    /// HTTP client configuration used to talk to the ACME server (supports custom CA bundles).
    pub client_config: ClientConfig,
}

impl AcmeConfig {
    pub fn new(
        directory_url: impl Into<String>,
        domains: Vec<String>,
        cert_path: impl Into<PathBuf>,
        key_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            directory_url: directory_url.into(),
            domains,
            contact_email: None,
            cert_path: cert_path.into(),
            key_path: key_path.into(),
            account_key_path: None,
            poll_timeout: Duration::from_secs(60),
            renew_check_interval: Duration::from_secs(12 * 3600),
            renew_before: Duration::from_secs(30 * 86_400),
            renew_after_age: Duration::from_secs(60 * 86_400),
            client_config: ClientConfig::default(),
        }
    }

    pub fn contact_email(mut self, email: impl Into<String>) -> Self {
        self.contact_email = Some(email.into());
        self
    }

    pub fn account_key_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.account_key_path = Some(path.into());
        self
    }

    pub fn renew_before(mut self, window: Duration) -> Self {
        self.renew_before = window;
        self
    }

    pub fn client_config(mut self, cfg: ClientConfig) -> Self {
        self.client_config = cfg;
        self
    }

    pub fn poll_timeout(mut self, timeout: Duration) -> Self {
        self.poll_timeout = timeout;
        self
    }
}

/// Shared thread-safe store of active RFC 8555 `HTTP-01` challenge responses (`token -> key_auth`).
#[derive(Clone, Default)]
pub struct AcmeChallengeStore {
    tokens: Arc<RwLock<HashMap<String, String>>>,
}

impl AcmeChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, token: String, key_auth: String) {
        self.tokens
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(token, key_auth);
    }

    pub fn remove(&self, token: &str) {
        self.tokens
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(token);
    }

    pub fn get(&self, token: &str) -> Option<String> {
        self.tokens
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(token)
            .cloned()
    }

    /// Creates an [`AcmeChallengeMiddleware`] serving `GET /.well-known/acme-challenge/<token>`.
    pub fn middleware(&self) -> AcmeChallengeMiddleware {
        AcmeChallengeMiddleware {
            store: self.clone(),
        }
    }
}

/// Middleware answering RFC 8555 §8.3 `HTTP-01` challenges at `/.well-known/acme-challenge/:token`.
#[derive(Clone)]
pub struct AcmeChallengeMiddleware {
    store: AcmeChallengeStore,
}

impl AcmeChallengeMiddleware {
    fn match_challenge(&self, req: &Request) -> Option<Response> {
        if *req.method() != Method::Get {
            return None;
        }
        let token = req.path().strip_prefix("/.well-known/acme-challenge/")?;
        if token.is_empty() || token.contains('/') {
            return None;
        }
        let key_auth = self.store.get(token)?;
        Some(Response::ok().text(key_auth))
    }
}

impl Middleware for AcmeChallengeMiddleware {
    fn handle(&self, req: Request, next: Next<'_>) -> Response {
        if let Some(resp) = self.match_challenge(&req) {
            return resp;
        }
        next.run(req)
    }

    fn handle_async(&self, req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        if let Some(resp) = self.match_challenge(&req) {
            return Box::pin(async move { resp });
        }
        next.run(req)
    }
}

/// Builds a DER-encoded PKCS#10 Certificate Signing Request (RFC 2986) for an EC P-256 keypair
/// containing `CN=<domains[0]>` and a `subjectAltName` extension (`2.5.29.17`) for all `domains`.
pub fn build_ec_p256_csr_der(
    domains: &[String],
    spki_der: &[u8],
    private_key_pem: &str,
) -> Result<Vec<u8>> {
    let first = domains
        .first()
        .ok_or_else(|| Error::Config("ACME requires at least one domain".into()))?;

    // Version INTEGER 0
    let version = &[0x02, 0x01, 0x00];

    // Subject: SEQUENCE { SET { SEQUENCE { OID 2.5.4.3 (CN), UTF8String first } } }
    const OID_CN: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
    let cn_val = der_tlv(0x0C, first.as_bytes());
    let atv = der_seq(&[OID_CN, &cn_val]);
    let rdn = der_tlv(0x31, &atv);
    let subject = der_seq(&[&rdn]);

    // extensionRequest attribute (OID 1.2.840.113549.1.9.14) with subjectAltName (OID 2.5.29.17)
    let mut san_entries = Vec::new();
    for d in domains {
        // GeneralName dNSName [2] IMPLICIT IA5String (context-specific primitive tag 0x82)
        san_entries.extend_from_slice(&der_tlv(0x82, d.as_bytes()));
    }
    let san_seq = der_tlv(0x30, &san_entries);
    let san_octet = der_tlv(0x04, &san_seq);
    const OID_SAN: &[u8] = &[0x06, 0x03, 0x55, 0x1D, 0x11];
    let ext_san = der_seq(&[OID_SAN, &san_octet]);
    let exts_seq = der_seq(&[&ext_san]);
    let exts_set = der_tlv(0x31, &exts_seq);
    const OID_EXT_REQ: &[u8] = &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E];
    let attr_seq = der_seq(&[OID_EXT_REQ, &exts_set]);
    // attributes [0] IMPLICIT Attributes (tag 0xA0)
    let attrs = der_tlv(0xA0, &attr_seq);

    let cri = der_seq(&[version, &subject, spki_der, &attrs]);

    // Sign CertificationRequestInfo with ECDSA-SHA256 (OID 1.2.840.10045.4.3.2)
    let sig_der = crypto_ffi::sign_sha256_pem(private_key_pem.as_bytes(), &cri)?;
    const OID_ECDSA_SHA256_ALG: &[u8] = &[
        0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02,
    ];
    let sig_bits = der_bit_string(&sig_der);
    Ok(der_seq(&[&cri, OID_ECDSA_SHA256_ALG, &sig_bits]))
}

/// Zero-dependency RFC 8555 ACME v2 client supporting `HTTP-01` and `DNS-01` (wildcard) validation,
/// persistent `0600` account keys, automatic `badNonce` retries, real X.509 `NotAfter` renewal
/// checks, and zero-downtime TLS certificate hot-reloading into a running [`ServerHandle`].
#[derive(Clone)]
pub struct AcmeClient {
    config: AcmeConfig,
    challenges: AcmeChallengeStore,
    dns01: Option<Arc<dyn Dns01Provider>>,
    client: Client,
}

impl AcmeClient {
    pub fn new(config: AcmeConfig, challenges: AcmeChallengeStore) -> Self {
        let client = Client::with_config(config.client_config.clone());
        Self {
            config,
            challenges,
            dns01: None,
            client,
        }
    }

    /// Configures a [`Dns01Provider`] to solve RFC 8555 §8.4 `DNS-01` challenges (enabling
    /// wildcard `*.example.com` certificates).
    pub fn with_dns01(mut self, provider: impl Dns01Provider) -> Self {
        self.dns01 = Some(Arc::new(provider));
        self
    }

    pub fn challenges(&self) -> &AcmeChallengeStore {
        &self.challenges
    }

    /// Returns `true` when the on-disk certificate at `cert_path` is missing, unreadable,
    /// expired, or within [`AcmeConfig::renew_before`] of its X.509 `NotAfter` timestamp.
    pub fn cert_needs_renewal(&self) -> bool {
        let Ok(pem) = fs::read_to_string(&self.config.cert_path) else {
            return true;
        };
        if let Ok(not_after) = parse_x509_not_after_unix(&pem) {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            return now.saturating_add(self.config.renew_before.as_secs()) >= not_after;
        }
        match fs::metadata(&self.config.cert_path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok())
        {
            Some(age) => age >= self.config.renew_after_age,
            None => true,
        }
    }

    fn load_or_create_account_key(&self) -> Result<crypto_ffi::P256Keypair> {
        if let Some(ref path) = self.config.account_key_path {
            if path.exists() {
                let pem = fs::read(path)?;
                return crypto_ffi::p256_from_private_pem(&pem);
            }
            let kp = crypto_ffi::generate_p256_keypair()?;
            atomic_write(path, kp.private_key_pem.as_bytes(), true)?;
            return Ok(kp);
        }
        crypto_ffi::generate_p256_keypair()
    }

    /// Runs the full RFC 8555 ACME v2 issuance flow (`directory` → `newNonce` → `newAccount` →
    /// `newOrder` → `HTTP-01` / `DNS-01` challenges → PKCS#10 CSR `finalize` → download PEM chain),
    /// persists the cert & `0600` key atomically to `cert_path`/`key_path`, and returns `(cert_pem, key_pem)`.
    pub async fn obtain_certificate(&self) -> Result<(String, String)> {
        if self.config.domains.is_empty() {
            return Err(Error::Config("AcmeConfig.domains must not be empty".into()));
        }

        // 1. Load persisted (or generate fresh) EC P-256 account keypair + RFC 7638 JWK thumbprint.
        let acct_kp = self.load_or_create_account_key()?;
        let x_b64 = base64url_encode(&acct_kp.x);
        let y_b64 = base64url_encode(&acct_kp.y);
        let jwk_canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#
        );
        let thumbprint = base64url_encode(&sha256(jwk_canonical.as_bytes()));
        let jwk_value = JsonObject::new()
            .field("kty", "EC")
            .field("crv", "P-256")
            .field("x", x_b64)
            .field("y", y_b64)
            .build();

        // 2. Discover ACME v2 directory endpoints.
        let dir_resp = self
            .client
            .get(&self.config.directory_url)
            .send()
            .await?;
        if dir_resp.status() != StatusCode::OK {
            return Err(Error::Tls(format!(
                "ACME directory failed with HTTP {}",
                dir_resp.status().as_u16()
            )));
        }
        let dir = dir_resp
            .json()
            .map_err(|e| Error::Tls(format!("invalid ACME directory JSON: {e}")))?;
        let new_nonce_url = dir
            .get("newNonce")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| Error::Tls("ACME directory missing newNonce".into()))?
            .to_owned();
        let new_account_url = dir
            .get("newAccount")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| Error::Tls("ACME directory missing newAccount".into()))?
            .to_owned();
        let new_order_url = dir
            .get("newOrder")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| Error::Tls("ACME directory missing newOrder".into()))?
            .to_owned();

        // 3. Fetch initial Replay-Nonce.
        let mut nonce = self.fetch_nonce(&new_nonce_url).await?;

        // 4. Register (or fetch existing) ACME account.
        let mut acct_payload = JsonObject::new().field("termsOfServiceAgreed", true);
        if let Some(ref email) = self.config.contact_email {
            let contact = if email.starts_with("mailto:") {
                email.clone()
            } else {
                format!("mailto:{email}")
            };
            acct_payload = acct_payload.field("contact", vec![JsonValue::String(contact)]);
        }
        let acct_resp = self
            .post_jws(
                &new_account_url,
                &new_nonce_url,
                Some(&acct_payload.build().to_json_string()),
                &acct_kp.private_key_pem,
                &mut nonce,
                JwsKey::Jwk(&jwk_value),
            )
            .await?;
        if !matches!(acct_resp.status().as_u16(), 200 | 201) {
            return Err(Error::Tls(format!(
                "ACME newAccount rejected with HTTP {}",
                acct_resp.status().as_u16()
            )));
        }
        let kid = acct_resp
            .header("location")
            .ok_or_else(|| Error::Tls("ACME newAccount response missing Location header".into()))?
            .to_owned();

        // 5. Create certificate order.
        let identifiers: Vec<JsonValue> = self
            .config
            .domains
            .iter()
            .map(|d| {
                JsonObject::new()
                    .field("type", "dns")
                    .field("value", d.as_str())
                    .build()
            })
            .collect();
        let order_payload = JsonObject::new()
            .field("identifiers", identifiers)
            .build()
            .to_json_string();
        let order_resp = self
            .post_jws(
                &new_order_url,
                &new_nonce_url,
                Some(&order_payload),
                &acct_kp.private_key_pem,
                &mut nonce,
                JwsKey::Kid(&kid),
            )
            .await?;
        if !matches!(order_resp.status().as_u16(), 200 | 201) {
            return Err(Error::Tls(format!(
                "ACME newOrder rejected with HTTP {}",
                order_resp.status().as_u16()
            )));
        }
        let order_url = order_resp.header("location").map(str::to_owned);
        let order_json = order_resp
            .json()
            .map_err(|e| Error::Tls(format!("invalid ACME order JSON: {e}")))?;
        let finalize_url = order_json
            .get("finalize")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| Error::Tls("ACME order missing finalize URL".into()))?
            .to_owned();
        let authz_urls: Vec<String> = order_json
            .get("authorizations")
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();

        // 6. Complete DNS-01 (when Dns01Provider is configured) or HTTP-01 challenge for each authz.
        let mut installed_tokens = Vec::new();
        let mut installed_dns: Vec<String> = Vec::new();
        for authz_url in &authz_urls {
            let authz_resp = self
                .post_jws(
                    authz_url,
                    &new_nonce_url,
                    None,
                    &acct_kp.private_key_pem,
                    &mut nonce,
                    JwsKey::Kid(&kid),
                )
                .await?;
            let authz = authz_resp
                .json()
                .map_err(|e| Error::Tls(format!("invalid ACME authz JSON: {e}")))?;
            if authz.get("status").and_then(JsonValue::as_str) == Some("valid") {
                continue;
            }
            let authz_domain = authz
                .get("identifier")
                .and_then(|id| id.get("value"))
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_owned();
            let challenges = authz
                .get("challenges")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| Error::Tls("ACME authz missing challenges array".into()))?;

            let dns_chall = self.dns01.as_ref().and_then(|_| {
                challenges
                    .iter()
                    .find(|c| c.get("type").and_then(JsonValue::as_str) == Some("dns-01"))
            });
            let (selected, is_dns) = if let Some(c) = dns_chall {
                (c, true)
            } else {
                let http01 = challenges
                    .iter()
                    .find(|c| c.get("type").and_then(JsonValue::as_str) == Some("http-01"))
                    .ok_or_else(|| {
                        Error::Tls("ACME authz missing usable dns-01/http-01 challenge".into())
                    })?;
                (http01, false)
            };

            let chall_url = selected
                .get("url")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| Error::Tls("ACME challenge missing url".into()))?;
            let token = selected
                .get("token")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| Error::Tls("ACME challenge missing token".into()))?;

            let key_auth = format!("{token}.{thumbprint}");
            if is_dns {
                let dns_domain = authz_domain.trim_start_matches("*.").to_owned();
                let txt_value = base64url_encode(&sha256(key_auth.as_bytes()));
                if let Some(ref provider) = self.dns01 {
                    if let Err(e) = provider.present(&dns_domain, &txt_value) {
                        self.clear_challenges(&installed_tokens, &installed_dns);
                        return Err(e);
                    }
                    installed_dns.push(dns_domain);
                }
            } else {
                self.challenges.insert(token.to_owned(), key_auth);
                installed_tokens.push(token.to_owned());
            }

            let trig = match self
                .post_jws(
                    chall_url,
                    &new_nonce_url,
                    Some("{}"),
                    &acct_kp.private_key_pem,
                    &mut nonce,
                    JwsKey::Kid(&kid),
                )
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    self.clear_challenges(&installed_tokens, &installed_dns);
                    return Err(e);
                }
            };
            if !matches!(trig.status().as_u16(), 200..=299) {
                self.clear_challenges(&installed_tokens, &installed_dns);
                return Err(Error::Tls(format!(
                    "ACME challenge trigger failed with HTTP {}",
                    trig.status().as_u16()
                )));
            }

            // Poll authorization until valid.
            let deadline = std::time::Instant::now() + self.config.poll_timeout;
            loop {
                let poll = match self
                    .post_jws(
                        authz_url,
                        &new_nonce_url,
                        None,
                        &acct_kp.private_key_pem,
                        &mut nonce,
                        JwsKey::Kid(&kid),
                    )
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        self.clear_challenges(&installed_tokens, &installed_dns);
                        return Err(e);
                    }
                };
                let pj = match poll.json() {
                    Ok(v) => v,
                    Err(e) => {
                        self.clear_challenges(&installed_tokens, &installed_dns);
                        return Err(Error::Tls(format!("invalid ACME authz poll JSON: {e}")));
                    }
                };
                match pj.get("status").and_then(JsonValue::as_str) {
                    Some("valid") => break,
                    Some("invalid") => {
                        self.clear_challenges(&installed_tokens, &installed_dns);
                        return Err(Error::Tls("ACME challenge failed (invalid)".into()));
                    }
                    _ => {
                        if std::time::Instant::now() >= deadline {
                            self.clear_challenges(&installed_tokens, &installed_dns);
                            return Err(Error::Tls("ACME authorization poll timed out".into()));
                        }
                        sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        }
        self.clear_challenges(&installed_tokens, &installed_dns);

        // 7. Generate domain EC P-256 keypair + PKCS#10 CSR and finalize order.
        let domain_kp = crypto_ffi::generate_p256_keypair()?;
        let csr_der = build_ec_p256_csr_der(
            &self.config.domains,
            &domain_kp.spki_der,
            &domain_kp.private_key_pem,
        )?;
        let finalize_payload = JsonObject::new()
            .field("csr", base64url_encode(&csr_der))
            .build()
            .to_json_string();
        let fin_resp = self
            .post_jws(
                &finalize_url,
                &new_nonce_url,
                Some(&finalize_payload),
                &acct_kp.private_key_pem,
                &mut nonce,
                JwsKey::Kid(&kid),
            )
            .await?;
        if !matches!(fin_resp.status().as_u16(), 200..=299) {
            return Err(Error::Tls(format!(
                "ACME finalize failed with HTTP {}",
                fin_resp.status().as_u16()
            )));
        }
        let mut final_order = fin_resp
            .json()
            .map_err(|e| Error::Tls(format!("invalid ACME finalize JSON: {e}")))?;

        let cert_url = {
            let deadline = std::time::Instant::now() + self.config.poll_timeout;
            loop {
                if final_order.get("status").and_then(JsonValue::as_str) == Some("valid") {
                    if let Some(u) = final_order.get("certificate").and_then(JsonValue::as_str) {
                        break u.to_owned();
                    }
                }
                if final_order.get("status").and_then(JsonValue::as_str) == Some("invalid") {
                    return Err(Error::Tls(
                        "ACME order became invalid during finalization".into(),
                    ));
                }
                let Some(ref poll_url) = order_url else {
                    return Err(Error::Tls(
                        "ACME order not ready and missing order Location URL".into(),
                    ));
                };
                if std::time::Instant::now() >= deadline {
                    return Err(Error::Tls("ACME order finalization timed out".into()));
                }
                sleep(Duration::from_millis(50)).await;
                let poll = self
                    .post_jws(
                        poll_url,
                        &new_nonce_url,
                        None,
                        &acct_kp.private_key_pem,
                        &mut nonce,
                        JwsKey::Kid(&kid),
                    )
                    .await?;
                final_order = poll
                    .json()
                    .map_err(|e| Error::Tls(format!("invalid ACME order poll JSON: {e}")))?;
            }
        };

        // 8. Download PEM certificate chain and persist atomically to disk (`0600` for key).
        let cert_resp = self
            .post_jws(
                &cert_url,
                &new_nonce_url,
                None,
                &acct_kp.private_key_pem,
                &mut nonce,
                JwsKey::Kid(&kid),
            )
            .await?;
        if cert_resp.status() != StatusCode::OK {
            return Err(Error::Tls(format!(
                "ACME certificate download failed with HTTP {}",
                cert_resp.status().as_u16()
            )));
        }
        let cert_pem = cert_resp
            .text()
            .map_err(|_| Error::Tls("ACME certificate response was not UTF-8".into()))?
            .to_owned();

        atomic_write(&self.config.cert_path, cert_pem.as_bytes(), false)?;
        atomic_write(
            &self.config.key_path,
            domain_kp.private_key_pem.as_bytes(),
            true,
        )?;

        Ok((cert_pem, domain_kp.private_key_pem))
    }

    /// Spawns a background renewal loop that checks the parsed X.509 `NotAfter` expiry
    /// (falling back to file age), renews when within `renew_before`, atomically reloads TLS
    /// with zero downtime, and stops cooperatively when `handle` shuts down.
    pub fn spawn_auto_renew(self, handle: ServerHandle, base_tls: TlsConfig) {
        let shutdown = handle.shutdown_signal();
        spawn(async move {
            while !shutdown.is_triggered() {
                if self.cert_needs_renewal() && self.obtain_certificate().await.is_ok() {
                    let mut next_tls = base_tls.clone();
                    next_tls.cert_pem = self.config.cert_path.clone();
                    next_tls.key_pem = self.config.key_path.clone();
                    let _ = handle.reload_tls(&next_tls);
                }
                sleep(self.config.renew_check_interval).await;
            }
        });
    }

    fn clear_challenges(&self, tokens: &[String], dns_domains: &[String]) {
        for t in tokens {
            self.challenges.remove(t);
        }
        if let Some(ref provider) = self.dns01 {
            for d in dns_domains {
                let _ = provider.cleanup(d);
            }
        }
    }

    async fn fetch_nonce(&self, url: &str) -> Result<String> {
        let resp = self.client.request(Method::Head, url).send().await?;
        resp.header("replay-nonce")
            .map(str::to_owned)
            .ok_or_else(|| Error::Tls("ACME newNonce response missing Replay-Nonce header".into()))
    }

    async fn post_jws(
        &self,
        url: &str,
        new_nonce_url: &str,
        payload_json: Option<&str>,
        private_key_pem: &str,
        nonce: &mut String,
        key: JwsKey<'_>,
    ) -> Result<crate::client::ClientResponse> {
        const MAX_BAD_NONCE_RETRIES: usize = 3;
        for attempt in 0..=MAX_BAD_NONCE_RETRIES {
            let mut prot = JsonObject::new()
                .field("alg", "ES256")
                .field("nonce", nonce.as_str())
                .field("url", url);
            prot = match key {
                JwsKey::Jwk(v) => prot.field("jwk", v.clone()),
                JwsKey::Kid(k) => prot.field("kid", k),
            };
            let protected_b64 = base64url_encode(prot.build().to_json_string().as_bytes());
            let payload_b64 = match payload_json {
                Some(p) => base64url_encode(p.as_bytes()),
                None => String::new(), // RFC 8555 §6.3 POST-as-GET uses empty payload
            };
            let signing_input = format!("{protected_b64}.{payload_b64}");
            let der_sig =
                crypto_ffi::sign_sha256_pem(private_key_pem.as_bytes(), signing_input.as_bytes())?;
            let raw64 = ecdsa_der_to_raw64(&der_sig)
                .ok_or_else(|| Error::Tls("failed to encode ACME ES256 signature".into()))?;
            let body = JsonObject::new()
                .field("protected", protected_b64)
                .field("payload", payload_b64)
                .field("signature", base64url_encode(&raw64))
                .build()
                .to_json_string();

            let resp = self
                .client
                .post(url)
                .set_header("Content-Type", "application/jose+json")
                .body(body.into_bytes())
                .send()
                .await?;
            let had_header_nonce = if let Some(next_nonce) = resp.header("replay-nonce") {
                *nonce = next_nonce.to_owned();
                true
            } else {
                false
            };

            // RFC 8555 §6.5: automatically retry on `badNonce` with a fresh Replay-Nonce.
            if attempt < MAX_BAD_NONCE_RETRIES && is_bad_nonce_response(&resp) {
                if !had_header_nonce {
                    *nonce = self.fetch_nonce(new_nonce_url).await?;
                }
                continue;
            }
            return Ok(resp);
        }
        unreachable!()
    }
}

fn is_bad_nonce_response(resp: &crate::client::ClientResponse) -> bool {
    if resp.status() != StatusCode::BAD_REQUEST {
        return false;
    }
    if let Ok(json) = resp.json() {
        if json.get("type").and_then(JsonValue::as_str)
            == Some("urn:ietf:params:acme:error:badNonce")
        {
            return true;
        }
    }
    resp.text()
        .is_ok_and(|t| t.contains("urn:ietf:params:acme:error:badNonce"))
}

enum JwsKey<'a> {
    Jwk(&'a JsonValue),
    Kid(&'a str),
}

// ---------------------------------------------------------------------------
// Pure-Rust ASN.1 DER X.509 `NotAfter` Parser (RFC 5280)
// ---------------------------------------------------------------------------

/// Parses the leaf X.509 certificate in `cert_pem` and returns its `Validity.notAfter` expiry
/// as a Unix timestamp in seconds (UTC). Supports both ASN.1 `UTCTime` (`0x17`) and
/// `GeneralizedTime` (`0x18`) across X.509 v1, v2, and v3 certificates.
pub fn parse_x509_not_after_unix(cert_pem: &str) -> Result<u64> {
    let der = decode_first_pem_cert(cert_pem)?;
    parse_x509_der_not_after_unix(&der)
}

fn decode_first_pem_cert(pem: &str) -> Result<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem
        .find(BEGIN)
        .ok_or_else(|| Error::Tls("PEM missing BEGIN CERTIFICATE marker".into()))?;
    let rest = &pem[start + BEGIN.len()..];
    let end = rest
        .find(END)
        .ok_or_else(|| Error::Tls("PEM missing END CERTIFICATE marker".into()))?;
    let b64: String = rest[..end]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if b64.is_empty() {
        return Err(Error::Tls("empty PEM certificate block".into()));
    }
    base64_decode(&b64, false)
        .ok_or_else(|| Error::Tls("invalid base64 in PEM certificate".into()))
}

fn parse_x509_der_not_after_unix(der: &[u8]) -> Result<u64> {
    let (cert_tag, cert_body, _) = der_read_tlv(der)?;
    if cert_tag != 0x30 {
        return Err(Error::Tls("X.509 Certificate must be a DER SEQUENCE".into()));
    }
    let (tbs_tag, tbs_body, _) = der_read_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err(Error::Tls(
            "X.509 TBSCertificate must be a DER SEQUENCE".into(),
        ));
    }

    // Optional explicit [0] version, followed by serialNumber INTEGER (0x02).
    let (first_tag, _, mut rest) = der_read_tlv(tbs_body)?;
    if first_tag == 0xA0 {
        let (serial_tag, _, after_serial) = der_read_tlv(rest)?;
        if serial_tag != 0x02 {
            return Err(Error::Tls("X.509 serialNumber must be INTEGER".into()));
        }
        rest = after_serial;
    } else if first_tag != 0x02 {
        return Err(Error::Tls(
            "X.509 TBSCertificate missing version/serialNumber".into(),
        ));
    }

    // signature AlgorithmIdentifier (SEQUENCE)
    let (sig_tag, _, rest) = der_read_tlv(rest)?;
    if sig_tag != 0x30 {
        return Err(Error::Tls("X.509 signature must be SEQUENCE".into()));
    }
    // issuer Name (SEQUENCE)
    let (issuer_tag, _, rest) = der_read_tlv(rest)?;
    if issuer_tag != 0x30 {
        return Err(Error::Tls("X.509 issuer must be SEQUENCE".into()));
    }
    // validity Validity (SEQUENCE { notBefore Time, notAfter Time })
    let (val_tag, val_body, _) = der_read_tlv(rest)?;
    if val_tag != 0x30 {
        return Err(Error::Tls("X.509 validity must be SEQUENCE".into()));
    }
    let (nb_tag, _, after_nb) = der_read_tlv(val_body)?;
    if !matches!(nb_tag, 0x17 | 0x18) {
        return Err(Error::Tls("X.509 notBefore must be UTCTime/GeneralizedTime".into()));
    }
    let (na_tag, na_bytes, _) = der_read_tlv(after_nb)?;
    parse_asn1_time_unix(na_tag, na_bytes)
}

fn der_read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return Err(Error::Tls("truncated DER TLV header".into()));
    }
    let tag = input[0];
    let b1 = input[1];
    let (header_len, len) = if b1 & 0x80 == 0 {
        (2usize, b1 as usize)
    } else {
        let num_octets = (b1 & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(Error::Tls("invalid DER length encoding".into()));
        }
        let mut l = 0usize;
        for &b in &input[2..2 + num_octets] {
            l = (l << 8) | (b as usize);
        }
        (2 + num_octets, l)
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| Error::Tls("DER length overflow".into()))?;
    if end > input.len() {
        return Err(Error::Tls("truncated DER TLV payload".into()));
    }
    Ok((tag, &input[header_len..end], &input[end..]))
}

fn parse_asn1_time_unix(tag: u8, bytes: &[u8]) -> Result<u64> {
    let parse_2 = |s: &[u8]| -> Result<u32> {
        if s.len() != 2 || !s[0].is_ascii_digit() || !s[1].is_ascii_digit() {
            return Err(Error::Tls("invalid ASCII digits in ASN.1 time".into()));
        }
        Ok(((s[0] - b'0') as u32) * 10 + ((s[1] - b'0') as u32))
    };

    let (year, month, day, hour, minute, second) = match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ (13 bytes)
            if bytes.len() != 13 || bytes[12] != b'Z' {
                return Err(Error::Tls("invalid UTCTime length or timezone".into()));
            }
            let yy = parse_2(&bytes[0..2])? as i64;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (
                year,
                parse_2(&bytes[2..4])?,
                parse_2(&bytes[4..6])?,
                parse_2(&bytes[6..8])?,
                parse_2(&bytes[8..10])?,
                parse_2(&bytes[10..12])?,
            )
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ (15 bytes)
            if bytes.len() != 15 || bytes[14] != b'Z' {
                return Err(Error::Tls(
                    "invalid GeneralizedTime length or timezone".into(),
                ));
            }
            let hi = parse_2(&bytes[0..2])? as i64;
            let lo = parse_2(&bytes[2..4])? as i64;
            (
                hi * 100 + lo,
                parse_2(&bytes[4..6])?,
                parse_2(&bytes[6..8])?,
                parse_2(&bytes[8..10])?,
                parse_2(&bytes[10..12])?,
                parse_2(&bytes[12..14])?,
            )
        }
        _ => {
            return Err(Error::Tls(
                "X.509 notAfter must be UTCTime or GeneralizedTime".into(),
            ));
        }
    };

    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(Error::Tls("out-of-range calendar fields in X.509 time".into()));
    }

    let days = days_from_civil(year, month, day);
    let secs_of_day = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second.min(59));
    let unix = days
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(secs_of_day))
        .ok_or_else(|| Error::Tls("X.509 timestamp overflow".into()))?;
    u64::try_from(unix).map_err(|_| Error::Tls("X.509 timestamp predates Unix epoch".into()))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn atomic_write(path: &Path, bytes: &[u8], secret: bool) -> Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("acme");
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{pid}.{seq}"));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}
