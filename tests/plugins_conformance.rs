#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(feature = "acme")]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
#[cfg(feature = "acme")]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(feature = "acme")]
use ferro_http::{
    base64url_decode, parse_x509_not_after_unix, AcmeChallengeStore, AcmeClient, AcmeConfig,
    Dns01Provider,
};
use ferro_http::{
    base64url_encode, block_on, decompress_body, ferro_json, sha256, App, Backend, BearerAuth,
    BodySink, BodyStream, Client, ClientConfig, Compression, CsrfProtection, CsrfToken, Encoding,
    Error, FromJson, HeaderMap, HealthPlugin, JsonObject, JsonValue, Method, MultipartBodySink,
    MultipartEvent, MultipartPartHeader, MultipartSink, Plugin, PluginContext, Request, Response,
    Result, ReverseProxy, Router, ServerConfig, SseEvent, StatusCode, StreamingMultipartParser,
    TlsConfig, ToJson, Uri, Version,
};

static TMP_SEQ: AtomicUsize = AtomicUsize::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn openssl_bin() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        if Path::new("/opt/homebrew/opt/openssl@3/bin/openssl").exists() {
            return "/opt/homebrew/opt/openssl@3/bin/openssl";
        }
        if Path::new("/opt/homebrew/bin/openssl").exists() {
            return "/opt/homebrew/bin/openssl";
        }
    }
    "openssl"
}

fn run_openssl(args: &[&str]) -> Vec<u8> {
    let out = Command::new(openssl_bin())
        .args(args)
        .output()
        .expect("openssl binary must be installed");
    assert!(
        out.status.success(),
        "openssl {:?} failed:\n{}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn gen_self_signed(dir: &Path, cn: &str, days: &str, prefix: &str) -> (PathBuf, PathBuf) {
    let cert = dir.join(format!("{prefix}.crt"));
    let key = dir.join(format!("{prefix}.key"));
    run_openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        key.to_str().unwrap(),
        "-out",
        cert.to_str().unwrap(),
        "-days",
        days,
        "-subj",
        &format!("/CN={cn}"),
    ]);
    (cert, key)
}

fn test_backends() -> Vec<Backend> {
    #[cfg(target_os = "linux")]
    {
        vec![Backend::IoUring, Backend::Epoll]
    }
    #[cfg(target_os = "macos")]
    {
        vec![Backend::Auto]
    }
}

fn cfg_for(backend: Backend) -> ServerConfig {
    let mut cfg = ServerConfig {
        backend,
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ..ServerConfig::default()
    };
    cfg.scaling.min_workers = 1;
    cfg.scaling.max_workers = 2;
    cfg
}

// ---------------------------------------------------------------------------
// 1. `ferro_json!` Macro Tests
// ---------------------------------------------------------------------------

ferro_json! {
    #[derive(Debug, Clone, PartialEq)]
    struct AddressDto {
        city: String,
        zip: Option<String>,
    }
}

ferro_json! {
    #[derive(Debug, Clone, PartialEq)]
    struct ProfileDto {
        id: u64,
        name: String,
        active: bool,
        nickname: Option<String>,
        tags: Vec<String>,
        address: AddressDto,
    }
}

#[test]
fn phase11_ferro_json_macro_roundtrip_and_optionals() {
    let full = ProfileDto {
        id: 42,
        name: "Ada \"Lovelace\"".to_owned(),
        active: true,
        nickname: Some("Countess".to_owned()),
        tags: vec!["math".to_owned(), "engine".to_owned()],
        address: AddressDto {
            city: "London".to_owned(),
            zip: Some("SW1A".to_owned()),
        },
    };
    let wire = full.to_json_string();
    let parsed = ProfileDto::from_json_str(&wire).expect("roundtrip parse");
    assert_eq!(parsed, full);

    // Omitted Option<T> + explicit null Option<T> + unknown fields skipped cleanly.
    let partial_json = r#"{
        "unknown_obj": {"nested": [1, 2, true]},
        "id": 7,
        "name": "Grace",
        "active": false,
        "nickname": null,
        "tags": [],
        "address": {"city": "NYC", "extra": 999}
    }"#;
    let parsed2 = ProfileDto::from_json_str(partial_json).expect("optional fields parse");
    assert_eq!(parsed2.id, 7);
    assert_eq!(parsed2.nickname, None);
    assert_eq!(parsed2.address.city, "NYC");
    assert_eq!(parsed2.address.zip, None);

    // Missing required field must fail cleanly.
    let missing_req = r#"{"id": 1, "active": true, "tags": [], "address": {"city": "Paris"}}"#;
    let err = ProfileDto::from_json_str(missing_req).unwrap_err();
    assert!(err.message.contains("missing required JSON field"));
}

// ---------------------------------------------------------------------------
// 2. Plugin Architecture, ServiceRegistry DI, Lifecycle Hooks, Background Tasks, HealthPlugin
// ---------------------------------------------------------------------------

struct CounterService {
    hits: AtomicUsize,
}

struct AlphaPlugin;
impl Plugin for AlphaPlugin {
    fn name(&self) -> &'static str {
        "test.alpha"
    }

    fn register(&self, ctx: &mut PluginContext<'_>) -> Result<()> {
        ctx.provide(CounterService {
            hits: AtomicUsize::new(0),
        });
        ctx.get("/alpha", |req| {
            let svc = match req.require_service::<CounterService>() {
                Ok(s) => s,
                Err(r) => return r,
            };
            let n = svc.hits.fetch_add(1, Ordering::Relaxed) + 1;
            Response::ok().text(format!("alpha:{n}"))
        })?;
        ctx.get_async("/alpha-async", |req| async move {
            let svc = req.service_arc::<CounterService>().unwrap();
            let n = svc.hits.fetch_add(1, Ordering::Relaxed) + 1;
            Response::ok().text(format!("async:{n}"))
        })?;
        Ok(())
    }
}

struct BetaPlugin;
impl Plugin for BetaPlugin {
    fn name(&self) -> &'static str {
        "test.beta"
    }

    fn register(&self, ctx: &mut PluginContext<'_>) -> Result<()> {
        ctx.require_plugin("test.alpha")?;
        ctx.get("/beta", |req| {
            let n = req
                .service::<CounterService>()
                .map(|s| s.hits.load(Ordering::Relaxed))
                .unwrap_or(999);
            Response::ok().text(format!("beta:{n}"))
        })?;
        Ok(())
    }
}

#[test]
fn phase11_plugins_di_lifecycle_health_and_background_service() {
    // 1. Plugin dependency check + duplicate guard + rollback on failure.
    let mut bad_app = App::new();
    assert!(bad_app.plugin(BetaPlugin).is_err());
    assert!(!bad_app.has_plugin("test.beta")); // rolled back cleanly

    bad_app.plugin(AlphaPlugin).unwrap();
    assert!(bad_app.plugin(AlphaPlugin).is_err()); // duplicate rejected
    bad_app.plugin(BetaPlugin).unwrap();
    assert_eq!(bad_app.plugins(), &["test.alpha", "test.beta"]);

    // In-memory dispatch injects ServiceRegistry without opening a socket!
    let r1 = bad_app.handle_in_memory(Request::new(
        Method::Get,
        Uri::parse("/alpha").unwrap(),
        Version::Http11,
        HeaderMap::new(),
    ));
    assert_eq!(r1.status_code(), StatusCode::OK);
    let r2 = bad_app.handle_in_memory(Request::new(
        Method::Get,
        Uri::parse("/beta").unwrap(),
        Version::Http11,
        HeaderMap::new(),
    ));
    assert_eq!(r2.status_code(), StatusCode::OK);

    // 2. Failing `on_start` hook aborts server start before binding.
    let mut fail_start = App::with_config(cfg_for(test_backends()[0]));
    fail_start.on_start(|_| Err(Error::Config("db unreachable".into())));
    assert!(fail_start.start_background().is_err());

    // 3. Full live server test across all backends: DI + HealthPlugin + lifecycle hooks + bg service.
    for backend in test_backends() {
        let events = Arc::new(Mutex::new(Vec::<String>::new()));
        let bg_exited = Arc::new(AtomicBool::new(false));
        let ready_flag = Arc::new(AtomicBool::new(true));

        let mut app = App::with_config(cfg_for(backend));
        app.plugin(HealthPlugin::new()).unwrap();
        app.plugin(AlphaPlugin).unwrap();
        app.plugin(BetaPlugin).unwrap();

        let rf = Arc::clone(&ready_flag);
        app.health_check("db", move || {
            if rf.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err("pool exhausted".to_owned())
            }
        });

        let ev = Arc::clone(&events);
        app.on_start(move |lc| {
            assert!(lc.addr().is_none());
            assert!(lc.service::<CounterService>().is_some());
            ev.lock().unwrap().push("start".to_owned());
            Ok(())
        });
        let ev = Arc::clone(&events);
        app.on_ready(move |lc| {
            assert!(lc.addr().is_some());
            ev.lock().unwrap().push("ready".to_owned());
        });
        let ev = Arc::clone(&events);
        app.on_shutdown(move |_| {
            ev.lock().unwrap().push("shutdown-1".to_owned());
        });
        let ev = Arc::clone(&events);
        app.on_shutdown(move |_| {
            ev.lock().unwrap().push("shutdown-2".to_owned());
        });

        let bg_done = Arc::clone(&bg_exited);
        app.spawn_service("worker-bg", move |services, shutdown| async move {
            assert!(services.get::<CounterService>().is_some());
            shutdown.notified().await;
            bg_done.store(true, Ordering::Release);
        });

        let handle = app.start_background().unwrap();
        let base = format!("http://{}", handle.addr());
        let client = Client::new();

        block_on(async {
            let r = client.get(format!("{base}/alpha")).send().await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.text().unwrap(), "alpha:1");

            let r = client
                .get(format!("{base}/alpha-async"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.text().unwrap(), "async:2");

            let r = client.get(format!("{base}/beta")).send().await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.text().unwrap(), "beta:2");

            // Health endpoints: /healthz 200, /readyz 200 -> flip unhealthy -> /readyz 503!
            let hz = client.get(format!("{base}/healthz")).send().await.unwrap();
            assert_eq!(hz.status(), StatusCode::OK);
            assert!(hz.text().unwrap().contains("\"ok\""));

            let rz = client.get(format!("{base}/readyz")).send().await.unwrap();
            assert_eq!(rz.status(), StatusCode::OK);
            let rz_json = rz.json().unwrap();
            assert_eq!(
                rz_json.get("status").and_then(JsonValue::as_str),
                Some("ready")
            );

            ready_flag.store(false, Ordering::Release);
            let rz2 = client.get(format!("{base}/readyz")).send().await.unwrap();
            assert_eq!(rz2.status(), StatusCode::SERVICE_UNAVAILABLE);
            let rz2_json = rz2.json().unwrap();
            assert_eq!(
                rz2_json.get("status").and_then(JsonValue::as_str),
                Some("degraded")
            );
        });

        assert!(handle.service::<CounterService>().is_some());
        handle.shutdown();

        assert!(bg_exited.load(Ordering::Acquire));
        // Shutdown hooks must run in LIFO order: shutdown-2 before shutdown-1.
        let log = events.lock().unwrap().clone();
        assert_eq!(log, vec!["start", "ready", "shutdown-2", "shutdown-1"]);
    }
}

// ---------------------------------------------------------------------------
// 3. Scoped Route Groups & Middleware Isolation + CsrfProtection
// ---------------------------------------------------------------------------

#[test]
fn phase11_scoped_groups_and_csrf_protection() {
    for backend in test_backends() {
        let mut app = App::with_config(cfg_for(backend));

        // Public route (no auth, no CSRF).
        app.get("/public", |_| Response::ok().text("open")).unwrap();

        // Scoped API group with BearerAuth + custom header middleware + nested inner scope.
        app.scope("/api", |api| {
            api.use_middleware(BearerAuth::static_token("top-secret"));
            api.use_middleware(|req, next: ferro_http::Next<'_>| {
                next.run(req).set_header("X-Scope", "api")
            });
            api.get("/me", |_| Response::ok().text("sync-me"))?;
            api.get_async("/async-me", |_| async { Response::ok().text("async-me") })?;

            let mut v2 = Router::new();
            v2.use_middleware(|req, next: ferro_http::Next<'_>| {
                next.run(req).set_header("X-Version", "v2")
            });
            v2.get("/info", |_| Response::ok().text("nested-v2"))?;
            api.nest("/v2", v2)?;
            Ok(())
        })
        .unwrap();

        // Scoped forms group with CsrfProtection (double-submit signed cookie + X-CSRF-Token).
        app.scope("/forms", |forms| {
            forms.use_middleware(CsrfProtection::new("super-secret-csrf-hmac-key").secure(false));
            forms.get("/form", |req| {
                let tok = req
                    .extensions()
                    .get::<CsrfToken>()
                    .map(|t| t.0.clone())
                    .unwrap_or_default();
                Response::ok().text(tok)
            })?;
            forms.post("/submit", |_| Response::ok().text("submitted"))?;
            forms.post_async("/submit-async", |_| async {
                Response::ok().text("submitted-async")
            })?;
            Ok(())
        })
        .unwrap();

        let handle = app.start_background().unwrap();
        let base = format!("http://{}", handle.addr());
        let client = Client::new();

        block_on(async {
            // Public route must NOT trigger scoped BearerAuth or X-Scope header.
            let pub_r = client.get(format!("{base}/public")).send().await.unwrap();
            assert_eq!(pub_r.status(), StatusCode::OK);
            assert_eq!(pub_r.header("x-scope"), None);

            // Scoped API rejects unauthenticated requests, allows valid Bearer token.
            let unauth = client.get(format!("{base}/api/me")).send().await.unwrap();
            assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

            let ok = client
                .get(format!("{base}/api/me"))
                .header("Authorization", "Bearer top-secret")
                .send()
                .await
                .unwrap();
            assert_eq!(ok.status(), StatusCode::OK);
            assert_eq!(ok.header("x-scope"), Some("api"));
            assert_eq!(ok.text().unwrap(), "sync-me");

            let ok_async = client
                .get(format!("{base}/api/async-me"))
                .header("Authorization", "Bearer top-secret")
                .send()
                .await
                .unwrap();
            assert_eq!(ok_async.status(), StatusCode::OK);
            assert_eq!(ok_async.text().unwrap(), "async-me");

            // Nested scope runs BOTH outer (`api`) and inner (`v2`) middleware!
            let nested = client
                .get(format!("{base}/api/v2/info"))
                .header("Authorization", "Bearer top-secret")
                .send()
                .await
                .unwrap();
            assert_eq!(nested.status(), StatusCode::OK);
            assert_eq!(nested.header("x-scope"), Some("api"));
            assert_eq!(nested.header("x-version"), Some("v2"));
            assert_eq!(nested.text().unwrap(), "nested-v2");

            // CSRF protection: GET issues signed cookie + matching CsrfToken extension.
            let form_r = client
                .get(format!("{base}/forms/form"))
                .send()
                .await
                .unwrap();
            assert_eq!(form_r.status(), StatusCode::OK);
            let set_cookie = form_r.header("set-cookie").unwrap().to_owned();
            let token = form_r.text().unwrap().to_owned();
            assert!(!token.is_empty());
            assert!(set_cookie.contains(&format!("ferro_csrf={token}")));

            // POST without cookie/header -> 403 Forbidden.
            let no_csrf = client
                .post(format!("{base}/forms/submit"))
                .send()
                .await
                .unwrap();
            assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);

            // POST with forged (unsigned) cookie & matching header -> 403 Forbidden!
            let forged = client
                .post(format!("{base}/forms/submit"))
                .header("Cookie", "ferro_csrf=forged.invalidsig")
                .header("X-CSRF-Token", "forged.invalidsig")
                .send()
                .await
                .unwrap();
            assert_eq!(forged.status(), StatusCode::FORBIDDEN);

            // POST with valid signed cookie + matching X-CSRF-Token -> 200 OK (sync & async)!
            let valid_sync = client
                .post(format!("{base}/forms/submit"))
                .header("Cookie", format!("ferro_csrf={token}"))
                .header("X-CSRF-Token", &token)
                .send()
                .await
                .unwrap();
            assert_eq!(valid_sync.status(), StatusCode::OK);
            assert_eq!(valid_sync.text().unwrap(), "submitted");

            let valid_async = client
                .post(format!("{base}/forms/submit-async"))
                .header("Cookie", format!("ferro_csrf={token}"))
                .header("X-CSRF-Token", &token)
                .send()
                .await
                .unwrap();
            assert_eq!(valid_async.status(), StatusCode::OK);
            assert_eq!(valid_async.text().unwrap(), "submitted-async");
        });

        handle.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 4. ACME v2 Hardening: Persistent 0600 Account Key, badNonce Retry, X.509 NotAfter, DNS-01 Wildcard
// ---------------------------------------------------------------------------

#[cfg(feature = "acme")]
struct RecordingDns01 {
    presented: Arc<Mutex<Vec<(String, String)>>>,
    cleaned: Arc<Mutex<Vec<String>>>,
}

#[cfg(feature = "acme")]
impl Dns01Provider for RecordingDns01 {
    fn present(&self, domain: &str, txt_value: &str) -> Result<()> {
        self.presented
            .lock()
            .unwrap()
            .push((domain.to_owned(), txt_value.to_owned()));
        Ok(())
    }

    fn cleanup(&self, domain: &str) -> Result<()> {
        self.cleaned.lock().unwrap().push(domain.to_owned());
        Ok(())
    }
}

#[cfg(feature = "acme")]
#[test]
fn phase11_x509_not_after_parser_and_renewal_window() {
    let dir = TempDir::new("ferro-p11-x509");
    let (cert_path, _key_path) = gen_self_signed(dir.path(), "expiry.test", "10", "ten");
    let pem = fs::read_to_string(&cert_path).unwrap();
    let not_after = parse_x509_not_after_unix(&pem).expect("parse real OpenSSL X.509 NotAfter");

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // 10-day cert should expire roughly 9..11 days from now.
    assert!(not_after > now + 8 * 86_400);
    assert!(not_after < now + 12 * 86_400);

    // Renewal check: renew_before = 30 days -> needs renewal! renew_before = 2 days -> fresh!
    let cfg_due = AcmeConfig::new(
        "http://127.0.0.1:1/dir",
        vec!["expiry.test".into()],
        &cert_path,
        dir.path().join("unused.key"),
    )
    .renew_before(Duration::from_secs(30 * 86_400));
    let client_due = AcmeClient::new(cfg_due, AcmeChallengeStore::new());
    assert!(client_due.cert_needs_renewal());

    let cfg_fresh = AcmeConfig::new(
        "http://127.0.0.1:1/dir",
        vec!["expiry.test".into()],
        &cert_path,
        dir.path().join("unused.key"),
    )
    .renew_before(Duration::from_secs(2 * 86_400));
    let client_fresh = AcmeClient::new(cfg_fresh, AcmeChallengeStore::new());
    assert!(!client_fresh.cert_needs_renewal());

    // Malformed PEM must error cleanly without panic.
    assert!(parse_x509_not_after_unix("not a pem").is_err());
}

#[cfg(feature = "acme")]
#[test]
fn phase11_acme_persistent_account_key_bad_nonce_and_dns01_wildcard() {
    let dir = TempDir::new("ferro-p11-acme");
    let (issued_cert_path, _) = gen_self_signed(dir.path(), "wild.example.test", "90", "issued");
    let issued_pem = fs::read_to_string(&issued_cert_path).unwrap();

    let seen_jwks: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let bad_nonce_hits = Arc::new(AtomicUsize::new(0)); // reject first 2 attempts with badNonce!
    let nonce_seq = Arc::new(AtomicUsize::new(1));
    let dns_presented = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let dns_cleaned = Arc::new(Mutex::new(Vec::<String>::new()));

    // Start mock RFC 8555 ACME v2 server supporting DNS-01 + injecting 2x badNonce errors!
    let mut mock_acme = App::with_config(cfg_for(test_backends()[0]));
    let base_cell: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));

    let bc = Arc::clone(&base_cell);
    mock_acme
        .get("/directory", move |_| {
            let b = bc.lock().unwrap().clone();
            let dir_json = JsonObject::new()
                .field("newNonce", format!("{b}/new-nonce"))
                .field("newAccount", format!("{b}/new-account"))
                .field("newOrder", format!("{b}/new-order"))
                .build();
            Response::ok().json(&dir_json)
        })
        .unwrap();

    let ns = Arc::clone(&nonce_seq);
    mock_acme
        .head("/new-nonce", move |_| {
            let n = ns.fetch_add(1, Ordering::Relaxed);
            Response::ok().set_header("Replay-Nonce", format!("nonce-{n}"))
        })
        .unwrap();

    let bc = Arc::clone(&base_cell);
    let jwks = Arc::clone(&seen_jwks);
    let ns = Arc::clone(&nonce_seq);
    mock_acme
        .post("/new-account", move |req| {
            let body = req.json().unwrap();
            let prot_b64 = body.get("protected").and_then(JsonValue::as_str).unwrap();
            let prot_bytes = base64url_decode(prot_b64).unwrap();
            let prot = JsonValue::parse_bytes(&prot_bytes).unwrap();
            let jwk = prot.get("jwk").unwrap().to_json_string();
            jwks.lock().unwrap().push(jwk);
            let b = bc.lock().unwrap().clone();
            let n = ns.fetch_add(1, Ordering::Relaxed);
            Response::created()
                .set_header("Location", format!("{b}/acct/1"))
                .set_header("Replay-Nonce", format!("nonce-{n}"))
                .json(&JsonObject::new().field("status", "valid").build())
        })
        .unwrap();

    let bc = Arc::clone(&base_cell);
    let bn = Arc::clone(&bad_nonce_hits);
    let ns = Arc::clone(&nonce_seq);
    mock_acme
        .post("/new-order", move |_| {
            let n = ns.fetch_add(1, Ordering::Relaxed);
            if bn.fetch_add(1, Ordering::AcqRel) < 2 {
                let err = JsonObject::new()
                    .field("type", "urn:ietf:params:acme:error:badNonce")
                    .field("detail", "stale nonce, please retry")
                    .build();
                return Response::new(StatusCode::BAD_REQUEST)
                    .set_header("Replay-Nonce", format!("fresh-nonce-{n}"))
                    .json(&err);
            }
            let b = bc.lock().unwrap().clone();
            let order = JsonObject::new()
                .field("status", "pending")
                .field(
                    "authorizations",
                    vec![JsonValue::String(format!("{b}/authz/1"))],
                )
                .field("finalize", format!("{b}/finalize/1"))
                .build();
            Response::created()
                .set_header("Location", format!("{b}/order/1"))
                .set_header("Replay-Nonce", format!("nonce-{n}"))
                .json(&order)
        })
        .unwrap();

    let authz_valid = Arc::new(AtomicBool::new(false));
    let bc = Arc::clone(&base_cell);
    let av = Arc::clone(&authz_valid);
    let ns = Arc::clone(&nonce_seq);
    mock_acme
        .post("/authz/1", move |_| {
            let b = bc.lock().unwrap().clone();
            let n = ns.fetch_add(1, Ordering::Relaxed);
            let status = if av.load(Ordering::Acquire) {
                "valid"
            } else {
                "pending"
            };
            let chall = JsonObject::new()
                .field("type", "dns-01")
                .field("url", format!("{b}/chall/1"))
                .field("token", "dns01-wildcard-token")
                .build();
            let authz = JsonObject::new()
                .field("status", status)
                .field(
                    "identifier",
                    JsonObject::new()
                        .field("type", "dns")
                        .field("value", "*.wild.example.test"),
                )
                .field("challenges", vec![chall])
                .build();
            Response::ok()
                .set_header("Replay-Nonce", format!("nonce-{n}"))
                .json(&authz)
        })
        .unwrap();

    let av = Arc::clone(&authz_valid);
    let ns = Arc::clone(&nonce_seq);
    mock_acme
        .post("/chall/1", move |_| {
            av.store(true, Ordering::Release);
            let n = ns.fetch_add(1, Ordering::Relaxed);
            Response::ok()
                .set_header("Replay-Nonce", format!("nonce-{n}"))
                .json(&JsonObject::new().field("status", "valid").build())
        })
        .unwrap();

    let bc = Arc::clone(&base_cell);
    let ns = Arc::clone(&nonce_seq);
    mock_acme
        .post("/finalize/1", move |_| {
            let b = bc.lock().unwrap().clone();
            let n = ns.fetch_add(1, Ordering::Relaxed);
            let order = JsonObject::new()
                .field("status", "valid")
                .field("certificate", format!("{b}/cert/1"))
                .build();
            Response::ok()
                .set_header("Replay-Nonce", format!("nonce-{n}"))
                .json(&order)
        })
        .unwrap();

    let pem_copy = issued_pem.clone();
    let ns = Arc::clone(&nonce_seq);
    mock_acme
        .post("/cert/1", move |_| {
            let n = ns.fetch_add(1, Ordering::Relaxed);
            Response::ok()
                .set_header("Replay-Nonce", format!("nonce-{n}"))
                .set_header("Content-Type", "application/pem-certificate-chain")
                .text(pem_copy.clone())
        })
        .unwrap();

    let handle = mock_acme.start_background().unwrap();
    let base = format!("http://{}", handle.addr());
    *base_cell.lock().unwrap() = base.clone();

    let cert_out = dir.path().join("out/cert.pem");
    let key_out = dir.path().join("out/key.pem");
    let acct_key_out = dir.path().join("out/account.key");

    let acme_cfg = AcmeConfig::new(
        format!("{base}/directory"),
        vec!["*.wild.example.test".to_owned()],
        &cert_out,
        &key_out,
    )
    .account_key_path(&acct_key_out);

    let acme =
        AcmeClient::new(acme_cfg.clone(), AcmeChallengeStore::new()).with_dns01(RecordingDns01 {
            presented: Arc::clone(&dns_presented),
            cleaned: Arc::clone(&dns_cleaned),
        });

    block_on(async {
        // Run 1: triggers 2x badNonce retries, creates 0600 account key, solves DNS-01 wildcard!
        let (cert1, _key1) = acme.obtain_certificate().await.expect("ACME run 1");
        assert!(cert1.contains("BEGIN CERTIFICATE"));
        assert_eq!(bad_nonce_hits.load(Ordering::Acquire), 3);

        // Verify 0600 permissions on BOTH account key and domain key!
        let acct_mode = fs::metadata(&acct_key_out).unwrap().permissions().mode() & 0o777;
        let key_mode = fs::metadata(&key_out).unwrap().permissions().mode() & 0o777;
        assert_eq!(acct_mode, 0o600, "account key must be 0600");
        assert_eq!(key_mode, 0o600, "domain key must be 0600");

        // Verify DNS-01 received stripped wildcard apex domain ("wild.example.test") + cleanup ran!
        let pres = dns_presented.lock().unwrap().clone();
        assert_eq!(pres.len(), 1);
        assert_eq!(pres[0].0, "wild.example.test");
        assert_eq!(pres[0].1.len(), 43); // base64url(sha256) is always 43 chars!
        assert_eq!(*dns_cleaned.lock().unwrap(), vec!["wild.example.test"]);

        // Run 2: must reload and reuse the EXACT same persistent account key!
        authz_valid.store(false, Ordering::Release);
        let acme2 =
            AcmeClient::new(acme_cfg, AcmeChallengeStore::new()).with_dns01(RecordingDns01 {
                presented: Arc::clone(&dns_presented),
                cleaned: Arc::clone(&dns_cleaned),
            });
        acme2.obtain_certificate().await.expect("ACME run 2");

        let jwks = seen_jwks.lock().unwrap();
        assert_eq!(jwks.len(), 2);
        assert_eq!(
            jwks[0], jwks[1],
            "second ACME run must reuse persisted account key JWK"
        );
    });

    handle.shutdown();
}

// ---------------------------------------------------------------------------
// 5. Streaming Gzip Compression on `Body::Stream` (H1 + H2) & SSE Exclusion
// ---------------------------------------------------------------------------

struct ChunkedLinesStream {
    remaining: usize,
    line_num: usize,
}

impl BodyStream for ChunkedLinesStream {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        self.line_num += 1;
        Some(
            format!(
                "streaming-line-{:04}: the quick brown fox jumps over the lazy dog!\n",
                self.line_num
            )
            .into_bytes(),
        )
    }
}

#[test]
fn phase11_streaming_gzip_compression_and_sse_untouched() {
    let dir = TempDir::new("ferro-p11-gzip");
    let (cert, key) = gen_self_signed(dir.path(), "localhost", "1", "srv");

    for backend in test_backends() {
        let mut cfg = cfg_for(backend);
        cfg.tls = Some(TlsConfig::new(&cert, &key));
        let mut app = App::with_config(cfg);
        app.use_middleware(Compression::new());

        app.get("/stream", |_| {
            Response::ok()
                .set_header("Content-Type", "text/plain; charset=utf-8")
                .stream(ChunkedLinesStream {
                    remaining: 40,
                    line_num: 0,
                })
        })
        .unwrap();

        app.get("/events", |_| {
            let (tx, resp) = Response::sse(4);
            let _ = tx.send(SseEvent::data("live-tick-1"));
            let _ = tx.send(SseEvent::data("live-tick-2"));
            drop(tx);
            resp
        })
        .unwrap();

        let handle = app.start_background().unwrap();
        let base = format!("https://{}", handle.addr());
        let raw_client = Client::with_config(ClientConfig {
            insecure_skip_verify: true,
            auto_decompress: false,
            ..ClientConfig::default()
        });

        let expected: String = (1..=40)
            .map(|i| {
                format!("streaming-line-{i:04}: the quick brown fox jumps over the lazy dog!\n")
            })
            .collect();

        block_on(async {
            // HTTP/1.1 streaming gzip
            let r1 = raw_client
                .get(format!("{base}/stream"))
                .header("Accept-Encoding", "gzip")
                .send()
                .await
                .unwrap();
            assert_eq!(r1.status(), StatusCode::OK);
            assert_eq!(r1.header("content-encoding"), Some("gzip"));
            assert!(r1.body_bytes().len() < expected.len() / 3);
            let dec1 = decompress_body(Encoding::Gzip, r1.body_bytes(), 1024 * 1024).unwrap();
            assert_eq!(String::from_utf8(dec1).unwrap(), expected);

            // HTTP/2 streaming gzip
            let r2 = raw_client
                .get(format!("{base}/stream"))
                .http2()
                .header("Accept-Encoding", "gzip")
                .send()
                .await
                .unwrap();
            assert_eq!(r2.status(), StatusCode::OK);
            assert_eq!(r2.header("content-encoding"), Some("gzip"));
            let dec2 = decompress_body(Encoding::Gzip, r2.body_bytes(), 1024 * 1024).unwrap();
            assert_eq!(String::from_utf8(dec2).unwrap(), expected);

            // SSE (`text/event-stream`) must NEVER be wrapped in gzip!
            let sse = raw_client
                .get(format!("{base}/events"))
                .header("Accept-Encoding", "gzip")
                .send()
                .await
                .unwrap();
            assert_eq!(sse.status(), StatusCode::OK);
            assert_eq!(sse.header("content-encoding"), None);
            assert!(sse.text().unwrap().contains("data: live-tick-1"));
        });

        handle.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 6. Incremental O(1)-RAM `StreamingMultipartParser` & `MultipartBodySink`
// ---------------------------------------------------------------------------

#[test]
fn phase11_streaming_multipart_1byte_splits_and_live_upload() {
    // 1. Unit torture test: 1-byte chunk splits with empty part, trailing CRLF, false-positive
    //    `\r\n--BOUNDXYZ` inside file payload, and RFC 5987 `filename*`.
    let boundary = "FerroBoundary99";
    let ct = format!("multipart/form-data; boundary={boundary}");
    let tricky_file_data = b"line1\r\n--FerroBoundary99NOT_A_BOUNDARY\r\nline2\r\n";

    let mut payload = Vec::new();
    payload.extend_from_slice(b"preamble ignored\r\n");
    payload.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"empty\"\r\n\r\n\r\n\
             --{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"fallback.bin\"; filename*=UTF-8''hello%20world.bin\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    payload.extend_from_slice(tricky_file_data);
    payload.extend_from_slice(format!("\r\n--{boundary}--\r\nepilogue").as_bytes());

    let mut parser = StreamingMultipartParser::new(&ct).unwrap();
    let mut parts: Vec<(MultipartPartHeader, Vec<u8>)> = Vec::new();
    let mut cur: Option<(MultipartPartHeader, Vec<u8>)> = None;

    for byte in payload.chunks(1) {
        parser
            .feed::<ferro_http::MultipartError, _>(byte, |ev| {
                match ev {
                    MultipartEvent::PartStart(hdr) => cur = Some((hdr, Vec::new())),
                    MultipartEvent::PartData(d) => {
                        cur.as_mut().unwrap().1.extend_from_slice(d);
                    }
                    MultipartEvent::PartEnd => parts.push(cur.take().unwrap()),
                }
                Ok(())
            })
            .unwrap();
    }
    parser.finish().unwrap();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].0.name, "empty");
    assert!(parts[0].1.is_empty());
    assert_eq!(parts[1].0.name, "file");
    assert_eq!(parts[1].0.filename.as_deref(), Some("hello world.bin"));
    assert_eq!(
        parts[1].0.content_type.as_deref(),
        Some("application/octet-stream")
    );
    assert_eq!(parts[1].1.as_slice(), tricky_file_data);

    // 2. Live HTTP server test with `post_stream` + `MultipartBodySink` (O(1) RAM counting sink).
    struct HashCountingSink {
        parts: HashMap<String, (Option<String>, usize)>,
        cur_name: String,
        cur_filename: Option<String>,
        cur_len: usize,
    }
    impl MultipartSink for HashCountingSink {
        fn on_part_start(
            &mut self,
            part: MultipartPartHeader,
        ) -> std::result::Result<(), Response> {
            self.cur_name = part.name;
            self.cur_filename = part.filename;
            self.cur_len = 0;
            Ok(())
        }
        fn on_part_data(&mut self, chunk: &[u8]) -> std::result::Result<(), Response> {
            self.cur_len += chunk.len();
            Ok(())
        }
        fn on_part_end(&mut self) -> std::result::Result<(), Response> {
            self.parts.insert(
                std::mem::take(&mut self.cur_name),
                (self.cur_filename.take(), self.cur_len),
            );
            Ok(())
        }
        fn on_finish(self: Box<Self>) -> Response {
            let mut obj = JsonObject::new();
            for (k, (fname, len)) in self.parts {
                obj = obj.field(
                    k,
                    JsonObject::new()
                        .field("filename", fname.unwrap_or_default())
                        .field("bytes", len as u64),
                );
            }
            Response::ok().json(&obj.build())
        }
    }

    for backend in test_backends() {
        let mut app = App::with_config(cfg_for(backend));
        app.post_stream("/upload", 16 * 1024 * 1024, |req| {
            Ok(Box::new(MultipartBodySink::new(
                req,
                Box::new(HashCountingSink {
                    parts: HashMap::new(),
                    cur_name: String::new(),
                    cur_filename: None,
                    cur_len: 0,
                }),
            )?))
        })
        .unwrap();

        let handle = app.start_background().unwrap();
        let base = format!("http://{}", handle.addr());
        let client = Client::new();

        // Build a 1.5 MiB multipart body.
        let big_blob = vec![b'Z'; 1_500_000];
        let mut body = Vec::new();
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nstreamed\r\n\
                 --{boundary}\r\nContent-Disposition: form-data; name=\"blob\"; filename=\"big.dat\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(&big_blob);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        block_on(async {
            let resp = client
                .post(format!("{base}/upload"))
                .set_header("Content-Type", &ct)
                .body(body)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let j = resp.json().unwrap();
            assert_eq!(
                j.get("note")
                    .and_then(|v| v.get("bytes"))
                    .and_then(JsonValue::as_u64),
                Some(8)
            );
            assert_eq!(
                j.get("blob")
                    .and_then(|v| v.get("filename"))
                    .and_then(JsonValue::as_str),
                Some("big.dat")
            );
            assert_eq!(
                j.get("blob")
                    .and_then(|v| v.get("bytes"))
                    .and_then(JsonValue::as_u64),
                Some(1_500_000)
            );

            // Truncated multipart (no closing `--boundary--`) must return 400 Bad Request!
            let trunc = client
                .post(format!("{base}/upload"))
                .set_header("Content-Type", &ct)
                .body(format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nabc"
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(trunc.status(), StatusCode::BAD_REQUEST);
        });

        handle.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 7. Non-Blocking O(1)-RAM Inbound Request Streaming in `ReverseProxy` (H1 + H2)
// ---------------------------------------------------------------------------

struct CountingUploadSink {
    total: usize,
    hash_acc: Vec<u8>,
}

impl BodySink for CountingUploadSink {
    fn on_chunk(&mut self, chunk: &[u8]) -> std::result::Result<(), Response> {
        self.total += chunk.len();
        self.hash_acc.extend_from_slice(chunk);
        Ok(())
    }

    fn on_finish(self: Box<Self>, _trailers: HeaderMap) -> Response {
        let digest = base64url_encode(&sha256(&self.hash_acc));
        Response::ok().json(
            &JsonObject::new()
                .field("bytes", self.total as u64)
                .field("sha256", digest)
                .build(),
        )
    }
}

struct RepeatBodyStream {
    chunk: Vec<u8>,
    remaining: usize,
}

impl BodyStream for RepeatBodyStream {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        Some(self.chunk.clone())
    }
}

#[test]
fn phase11_reverse_proxy_streaming_request_body_h1_and_h2() {
    let dir = TempDir::new("ferro-p11-proxy");
    let (cert, key) = gen_self_signed(dir.path(), "localhost", "1", "proxy");

    for backend in test_backends() {
        // Upstream server with streaming upload endpoint (accepts > 2 MiB via `post_stream`).
        let mut upstream_app = App::with_config(cfg_for(backend));
        upstream_app
            .post_stream("/ingest", 32 * 1024 * 1024, |_req| {
                Ok(Box::new(CountingUploadSink {
                    total: 0,
                    hash_acc: Vec::new(),
                }))
            })
            .unwrap();
        let upstream = upstream_app.start_background().unwrap();
        let upstream_url = format!("http://{}", upstream.addr());

        // Edge reverse proxy with small default buffered body limit (64 KiB!), proving that
        // `stream_request_body(true)` streams a 2 MiB upload straight through without buffering!
        let mut edge_cfg = cfg_for(backend);
        edge_cfg.limits.max_body_bytes = 64 * 1024;
        edge_cfg.tls = Some(TlsConfig::new(&cert, &key));
        let mut edge_app = App::with_config(edge_cfg);
        edge_app
            .proxy_handler(
                "/edge",
                ReverseProxy::new(&upstream_url)
                    .strip_prefix("/edge")
                    .stream_request_body(true),
            )
            .unwrap();
        let edge = edge_app.start_background().unwrap();
        let edge_base = format!("https://{}", edge.addr());

        let chunk = (0..32_768).map(|i| (i % 251) as u8).collect::<Vec<u8>>();
        let chunks = 64usize; // 64 * 32 KiB = 2,097,152 bytes (32x larger than edge max_body_bytes!)
        let mut expected_all = Vec::with_capacity(chunk.len() * chunks);
        for _ in 0..chunks {
            expected_all.extend_from_slice(&chunk);
        }
        let expected_digest = base64url_encode(&sha256(&expected_all));

        let client = Client::with_config(ClientConfig {
            insecure_skip_verify: true,
            ..ClientConfig::default()
        });

        block_on(async {
            // HTTP/1.1 streaming upload through proxy
            let r1 = client
                .post(format!("{edge_base}/edge/ingest"))
                .body_stream(RepeatBodyStream {
                    chunk: chunk.clone(),
                    remaining: chunks,
                })
                .send()
                .await
                .unwrap();
            assert_eq!(r1.status(), StatusCode::OK);
            let j1 = r1.json().unwrap();
            assert_eq!(
                j1.get("bytes").and_then(JsonValue::as_u64),
                Some(expected_all.len() as u64)
            );
            assert_eq!(
                j1.get("sha256").and_then(JsonValue::as_str),
                Some(expected_digest.as_str())
            );

            // HTTP/2 streaming upload through proxy
            let r2 = client
                .post(format!("{edge_base}/edge/ingest"))
                .http2()
                .body_stream(RepeatBodyStream {
                    chunk: chunk.clone(),
                    remaining: chunks,
                })
                .send()
                .await
                .unwrap();
            assert_eq!(r2.status(), StatusCode::OK);
            let j2 = r2.json().unwrap();
            assert_eq!(
                j2.get("bytes").and_then(JsonValue::as_u64),
                Some(expected_all.len() as u64)
            );
            assert_eq!(
                j2.get("sha256").and_then(JsonValue::as_str),
                Some(expected_digest.as_str())
            );
        });

        edge.shutdown();
        upstream.shutdown();
    }
}
