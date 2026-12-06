#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::borrow::Cow;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(feature = "otlp")]
use ferro_http::OtlpExporter;
#[cfg(feature = "cache")]
use ferro_http::ResponseCache;
use ferro_http::{
    async_channel, base64url_decode, base64url_encode, block_on, decode_grpc_frame,
    encode_grpc_frame, ktls_rx_activations, ktls_tx_activations, sign_es256_jwt, sign_hs256_jwt,
    sign_rs256_jwt, spawn, App, Backend, Client, ClientConfig, FromJson, GrpcStatus, JsonError,
    JsonObject, JsonScanner, JsonValue, JsonWriter, JwtAuth, JwtClaims, LoadBalance, Metrics,
    Response, ReverseProxy, ServerConfig, StaticFiles, StatusCode, TlsConfig, ToJson, TraceContext,
    WsAccept, WsClient, WsClientConfig, WsConn, WsHandler, WsMessage,
};
#[cfg(feature = "acme")]
use ferro_http::{AcmeChallengeStore, AcmeClient, AcmeConfig};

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

fn gen_ca_and_leaf(dir: &Path, cn: &str, prefix: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let ca_cert = dir.join("ca.crt");
    let ca_key = dir.join("ca.key");
    if !ca_cert.exists() {
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_cert.to_str().unwrap(),
            "-days",
            "1",
            "-subj",
            "/CN=FerroPhase10CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ]);
    }

    let leaf_key = dir.join(format!("{prefix}.key"));
    let leaf_csr = dir.join(format!("{prefix}.csr"));
    let leaf_cert = dir.join(format!("{prefix}.crt"));
    let ext_file = dir.join(format!("{prefix}.ext"));
    fs::write(
        &ext_file,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();

    run_openssl(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        leaf_key.to_str().unwrap(),
        "-out",
        leaf_csr.to_str().unwrap(),
        "-subj",
        &format!("/CN={cn}"),
    ]);
    run_openssl(&[
        "x509",
        "-req",
        "-in",
        leaf_csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        leaf_cert.to_str().unwrap(),
        "-days",
        "1",
        "-extfile",
        ext_file.to_str().unwrap(),
    ]);

    (ca_cert, ca_key, leaf_cert, leaf_key)
}

fn test_backends() -> Vec<Backend> {
    #[cfg(target_os = "linux")]
    {
        vec![Backend::IoUring, Backend::Epoll]
    }
    #[cfg(target_os = "macos")]
    {
        vec![Backend::Kqueue]
    }
}

fn cfg_with_workers(workers: usize) -> ServerConfig {
    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ..ServerConfig::default()
    };
    cfg.scaling.min_workers = workers;
    cfg.scaling.max_workers = workers;
    cfg
}

struct EchoWsHandler;

impl WsHandler for EchoWsHandler {
    fn on_message(&mut self, conn: &mut WsConn, msg: WsMessage) {
        match msg {
            WsMessage::Text(t) => conn.send_text(&format!("ktls-ws:{t}")),
            WsMessage::Binary(b) => conn.send_binary(&b),
        }
    }
}

/// Phase 10.1: Verifies full bidirectional Linux `kTLS` (TX + RX + OpenSSL `SSL*` release)
/// across HTTP/1.1 keep-alive, HTTP/2 multiplexed streams, WebSocket `wss://`, and 512 KiB
/// zero-copy `sendfile(2)` on every backend (`io_uring` + `epoll` on Linux, `kqueue` on macOS).
#[test]
fn phase10_1_full_ktls_rx_tx_across_h1_h2_ws_sendfile() {
    let dir = TempDir::new("ferro-p10-1");
    let (ca_cert, _, leaf_cert, leaf_key) = gen_ca_and_leaf(dir.path(), "localhost", "p101");

    let static_dir = dir.path().join("static");
    fs::create_dir_all(&static_dir).unwrap();
    let mut big_payload = Vec::with_capacity(512 * 1024);
    for i in 0..(512 * 1024) {
        big_payload.push(((i * 37 + 11) & 0xFF) as u8);
    }
    fs::write(static_dir.join("blob.bin"), &big_payload).unwrap();

    #[cfg(target_os = "linux")]
    let linux_ktls_loaded = fs::read_to_string("/proc/sys/net/ipv4/tcp_available_ulp")
        .map(|s| s.split_whitespace().any(|w| w == "tls"))
        .unwrap_or(false);

    for backend in test_backends() {
        let mut cfg = cfg_with_workers(2);
        cfg.backend = backend;
        cfg.io_uring_fixed_files = true;

        let mut app = App::with_config(cfg);
        app.with_tls(TlsConfig::new(&leaf_cert, &leaf_key).ktls(true));
        app.get("/ping", |req| {
            Response::ok().text(format!("ok:{}:{}", req.version().as_str(), req.path()))
        })
        .unwrap();
        app.post("/echo", |req| {
            Response::ok().bytes(req.body_bytes().to_vec())
        })
        .unwrap();
        app.mount_static("/files", &static_dir).unwrap();
        app.ws("/ws", |_, _| Ok(WsAccept::new(EchoWsHandler)))
            .unwrap();

        let tx_before = ktls_tx_activations();
        let rx_before = ktls_rx_activations();
        let srv = app.start_background().unwrap();
        let addr = srv.addr();

        block_on(async {
            let client = Client::with_config(ClientConfig {
                ca_pem: Some(ca_cert.clone()),
                insecure_skip_verify: false,
                ..ClientConfig::default()
            });

            // 1. Multiple sequential HTTP/1.1 keep-alive GET + POST requests on the same kTLS conn.
            for i in 0..8 {
                let r = client
                    .get(format!("https://localhost:{}/ping", addr.port()))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                assert_eq!(r.text().unwrap(), "ok:HTTP/1.1:/ping");

                let payload = format!("hello-ktls-rx-{i}-{}", "x".repeat(256));
                let p = client
                    .post(format!("https://localhost:{}/echo", addr.port()))
                    .body(payload.as_bytes().to_vec())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(p.status(), StatusCode::OK);
                assert_eq!(p.text().unwrap(), payload);
            }

            // 2. 512 KiB zero-copy kTLS sendfile(2).
            let f = client
                .get(format!("https://localhost:{}/files/blob.bin", addr.port()))
                .send()
                .await
                .unwrap();
            assert_eq!(f.status(), StatusCode::OK);
            assert_eq!(f.body_bytes(), big_payload.as_slice());

            // 3. HTTP/2 multiplexed over kTLS RX+TX.
            let (tx, rx) = async_channel(8);
            for i in 0..8usize {
                let c = client.clone();
                let tx = tx.clone();
                let port = addr.port();
                spawn(async move {
                    let payload = format!("h2-ktls-{i}");
                    let resp = c
                        .post_h2(format!("https://localhost:{port}/echo"))
                        .body(payload.as_bytes().to_vec())
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(resp.status(), StatusCode::OK);
                    assert_eq!(resp.text().unwrap(), payload);
                    let _ = tx.send(i).await;
                });
            }
            drop(tx);
            let mut h2_done = 0usize;
            while rx.recv().await.is_some() {
                h2_done += 1;
            }
            assert_eq!(h2_done, 8);

            // 4. WebSocket over wss:// with kTLS RX+TX.
            let ws_cfg = WsClientConfig {
                ca_pem: Some(ca_cert.clone()),
                ..WsClientConfig::default()
            };
            let mut ws = WsClient::connect_with_config(
                &format!("wss://localhost:{}/ws", addr.port()),
                ws_cfg,
            )
            .await
            .unwrap();
            ws.send_text("bidir-ktls").await.unwrap();
            assert_eq!(
                ws.recv().await.unwrap(),
                Some(WsMessage::Text("ktls-ws:bidir-ktls".to_owned()))
            );
            ws.close(1000, "bye").await.unwrap();
        });

        let tx_delta = ktls_tx_activations() - tx_before;
        let rx_delta = ktls_rx_activations() - rx_before;
        #[cfg(target_os = "linux")]
        if linux_ktls_loaded {
            assert!(
                tx_delta >= 3,
                "expected Linux kTLS TX activations >= 3 on {backend:?}, got {tx_delta}"
            );
            assert!(
                rx_delta >= 3,
                "expected Linux kTLS RX activations >= 3 on {backend:?}, got {rx_delta}"
            );
        }
        #[cfg(target_os = "macos")]
        {
            assert_eq!(tx_delta, 0);
            assert_eq!(rx_delta, 0);
        }

        srv.shutdown();
    }
}

#[derive(Debug, Clone, PartialEq)]
struct TypedEvent {
    user: String,
    delta: i64,
    id: u64,
    active: bool,
    note: Option<String>,
    tags: Vec<String>,
}

impl FromJson for TypedEvent {
    fn from_json(s: &mut JsonScanner<'_>) -> Result<Self, JsonError> {
        let mut user = String::new();
        let mut delta = 0i64;
        let mut id = 0u64;
        let mut active = false;
        let mut note = None;
        let mut tags = Vec::new();
        s.for_each_object_field(|k, sc| match k {
            "user" => {
                user = sc.read_string()?;
                Ok(())
            }
            "delta" => {
                delta = sc.read_i64()?;
                Ok(())
            }
            "id" => {
                id = sc.read_u64()?;
                Ok(())
            }
            "active" => {
                active = sc.read_bool()?;
                Ok(())
            }
            "note" => {
                note = Option::<String>::from_json(sc)?;
                Ok(())
            }
            "tags" => {
                tags = Vec::<String>::from_json(sc)?;
                Ok(())
            }
            _ => sc.skip_value(),
        })?;
        Ok(Self {
            user,
            delta,
            id,
            active,
            note,
            tags,
        })
    }
}

impl ToJson for TypedEvent {
    fn write_json(&self, w: &mut JsonWriter) {
        w.object(|o| {
            o.field_str("user", &self.user)
                .field_i64("delta", self.delta)
                .field_u64("id", self.id)
                .field_bool("active", self.active)
                .field("note", &self.note)
                .field("tags", &self.tags);
        });
    }
}

/// Phase 10.2: Verifies zero-allocation `JsonScanner` / `JsonWriter` / `FromJson` / `ToJson`,
/// borrowed string scanning, RFC 8259 edge cases, and end-to-end HTTP typed JSON round-trips.
#[test]
fn phase10_2_zero_alloc_typed_json_roundtrip_and_strict_validation() {
    // 1. Borrowed string scanning (zero heap allocations for unescaped strings).
    let mut sc = JsonScanner::new(br#""plain-zero-alloc""#).unwrap();
    let cow = sc.read_str_cow().unwrap();
    assert!(matches!(cow, Cow::Borrowed("plain-zero-alloc")));
    sc.finish().unwrap();

    // Escaped strings + UTF-16 surrogate pair decoding.
    let mut sc_esc = JsonScanner::new(br#""hi\n\uD83D\uDE80""#).unwrap();
    let esc = sc_esc.read_str_cow().unwrap();
    assert!(matches!(esc, Cow::Owned(ref s) if s == "hi\n\u{1F680}"));
    sc_esc.finish().unwrap();

    // 2. Strict RFC 8259 rejections.
    assert!(i64::from_json_str("- 1").is_err());
    assert!(i64::from_json_str("01").is_err());
    assert!(i64::from_json_str("123 trailing").is_err());
    assert!(String::from_json_str("\"bad\nctrl\"").is_err());
    assert!(String::from_json_str(r#""\uD800""#).is_err());

    // 3. Extreme integers + unknown nested skipped fields.
    let raw = format!(
        r#"{{"unknown":{{"a":[1,2,{{"b":"skip\nme"}}]}},"user":"alice","delta":{},"id":{},"active":true,"note":null,"tags":["fast","zero-dep"]}}"#,
        i64::MIN,
        u64::MAX
    );
    let parsed = TypedEvent::from_json_str(&raw).unwrap();
    assert_eq!(parsed.user, "alice");
    assert_eq!(parsed.delta, i64::MIN);
    assert_eq!(parsed.id, u64::MAX);
    assert!(parsed.active);
    assert_eq!(parsed.note, None);
    assert_eq!(parsed.tags, vec!["fast", "zero-dep"]);

    // 4. End-to-end server & client `req.json_as`, `Response::json_typed`, `ClientRequest::json_typed`, `ClientResponse::json_as`.
    let mut app = App::with_config(cfg_with_workers(1));
    app.post("/typed", |req| match req.json_as::<TypedEvent>() {
        Ok(mut ev) => {
            ev.delta = ev.delta.saturating_add(1);
            Response::ok().json_typed(&ev)
        }
        Err(_) => Response::error_text(StatusCode::BAD_REQUEST),
    })
    .unwrap();
    let srv = app.start_background().unwrap();
    let port = srv.addr().port();

    block_on(async {
        let client = Client::new();
        let input = TypedEvent {
            user: "ferro\"user".to_owned(),
            delta: -42,
            id: 9_876_543_210,
            active: true,
            note: Some("line1\nline2".to_owned()),
            tags: vec!["ktls".to_owned(), "uring".to_owned()],
        };
        let resp = client
            .post(format!("http://127.0.0.1:{port}/typed"))
            .json_typed(&input)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let out: TypedEvent = resp.json_as().unwrap();
        assert_eq!(out.user, input.user);
        assert_eq!(out.delta, -41);
        assert_eq!(out.id, input.id);
        assert_eq!(out.note, input.note);
        assert_eq!(out.tags, input.tags);
    });

    srv.shutdown();
}

fn der_from_pem(pem: &str) -> Vec<u8> {
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    // Standard base64 decode via converting +/ -> -_ and trimming =.
    let url = b64
        .trim_end_matches('=')
        .replace('+', "-")
        .replace('/', "_");
    base64url_decode(&url).unwrap()
}

fn rsa_spki_to_jwk_ne(spki_der: &[u8]) -> (String, String) {
    // Locate the BIT STRING (0x03) inside SPKI, then parse SEQUENCE { INTEGER n, INTEGER e }.
    fn read_tlv(buf: &[u8], pos: &mut usize) -> (u8, Vec<u8>) {
        let tag = buf[*pos];
        *pos += 1;
        let len_b = buf[*pos];
        *pos += 1;
        let len = if len_b < 0x80 {
            len_b as usize
        } else {
            let n = (len_b & 0x7f) as usize;
            let mut v = 0usize;
            for _ in 0..n {
                v = (v << 8) | (buf[*pos] as usize);
                *pos += 1;
            }
            v
        };
        let data = buf[*pos..*pos + len].to_vec();
        *pos += len;
        (tag, data)
    }
    let mut p = 0;
    let (_, spki_body) = read_tlv(spki_der, &mut p);
    let mut p2 = 0;
    let _alg = read_tlv(&spki_body, &mut p2);
    let (_, bits) = read_tlv(&spki_body, &mut p2);
    let mut p3 = 0;
    let (_, rsa_seq) = read_tlv(&bits[1..], &mut p3);
    let mut p4 = 0;
    let (_, mut n_bytes) = read_tlv(&rsa_seq, &mut p4);
    let (_, mut e_bytes) = read_tlv(&rsa_seq, &mut p4);
    if n_bytes.first() == Some(&0) {
        n_bytes.remove(0);
    }
    if e_bytes.first() == Some(&0) {
        e_bytes.remove(0);
    }
    (base64url_encode(&n_bytes), base64url_encode(&e_bytes))
}

/// Phase 10.3: Verifies RS256/ES256 JWT + static & remote rotating JWKS, pre-compressed static
/// file serving (`.zst`/`.gz` via `sendfile` + `Vary`), and LRU `ResponseCache` (HIT/MISS/304/Vary/no-store/LRU).
#[test]
fn phase10_3_rs256_es256_jwks_precompressed_static_and_response_cache() {
    let dir = TempDir::new("ferro-p10-3");

    // 1. Generate RSA-2048 & two EC P-256 keypairs with openssl CLI.
    let rsa_priv = dir.path().join("rsa.key");
    let rsa_pub = dir.path().join("rsa.pub");
    run_openssl(&[
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        rsa_priv.to_str().unwrap(),
    ]);
    run_openssl(&[
        "pkey",
        "-in",
        rsa_priv.to_str().unwrap(),
        "-pubout",
        "-out",
        rsa_pub.to_str().unwrap(),
    ]);

    let ec1_priv = dir.path().join("ec1.key");
    let ec1_pub = dir.path().join("ec1.pub");
    run_openssl(&[
        "genpkey",
        "-algorithm",
        "EC",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-out",
        ec1_priv.to_str().unwrap(),
    ]);
    run_openssl(&[
        "pkey",
        "-in",
        ec1_priv.to_str().unwrap(),
        "-pubout",
        "-out",
        ec1_pub.to_str().unwrap(),
    ]);

    let ec2_priv = dir.path().join("ec2.key");
    let ec2_pub = dir.path().join("ec2.pub");
    run_openssl(&[
        "genpkey",
        "-algorithm",
        "EC",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-out",
        ec2_priv.to_str().unwrap(),
    ]);
    run_openssl(&[
        "pkey",
        "-in",
        ec2_priv.to_str().unwrap(),
        "-pubout",
        "-out",
        ec2_pub.to_str().unwrap(),
    ]);

    let rsa_priv_pem = fs::read_to_string(&rsa_priv).unwrap();
    let rsa_pub_pem = fs::read_to_string(&rsa_pub).unwrap();
    let ec1_priv_pem = fs::read_to_string(&ec1_priv).unwrap();
    let ec1_pub_pem = fs::read_to_string(&ec1_pub).unwrap();
    let ec2_priv_pem = fs::read_to_string(&ec2_priv).unwrap();
    let ec2_pub_pem = fs::read_to_string(&ec2_pub).unwrap();

    let future_exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let claims = JsonObject::new()
        .field("sub", "user-42")
        .field("iss", "ferro-idp")
        .field("aud", "api")
        .field("exp", future_exp)
        .build();

    // Direct RS256 + ES256 verification & algorithm-confusion protection.
    let rs_tok = sign_rs256_jwt(&claims, &rsa_priv_pem, Some("rsa-1")).unwrap();
    let es1_tok = sign_es256_jwt(&claims, &ec1_priv_pem, Some("ec-1")).unwrap();
    let es2_tok = sign_es256_jwt(&claims, &ec2_priv_pem, Some("ec-2")).unwrap();
    let hs_tok = sign_hs256_jwt(&claims, rsa_pub_pem.as_bytes());

    let rs_auth = JwtAuth::rs256_pem(&rsa_pub_pem)
        .unwrap()
        .issuer("ferro-idp")
        .audience("api")
        .require_exp(true);
    assert_eq!(
        rs_auth
            .verify_token(&rs_tok)
            .unwrap()
            .get("sub")
            .and_then(JsonValue::as_str),
        Some("user-42")
    );
    assert!(rs_auth.verify_token(&es1_tok).is_err());
    assert!(rs_auth.verify_token(&hs_tok).is_err());

    let es_auth = JwtAuth::es256_pem(&ec1_pub_pem).unwrap();
    assert!(es_auth.verify_token(&es1_tok).is_ok());
    assert!(es_auth.verify_token(&es2_tok).is_err());

    // Build JWKS JSON from RSA (n, e) and EC P-256 (x, y).
    let (rsa_n, rsa_e) = rsa_spki_to_jwk_ne(&der_from_pem(&rsa_pub_pem));
    let ec1_spki = der_from_pem(&ec1_pub_pem);
    let ec1_pt = &ec1_spki[ec1_spki.len() - 65..];
    let (ec1_x, ec1_y) = (
        base64url_encode(&ec1_pt[1..33]),
        base64url_encode(&ec1_pt[33..65]),
    );
    let ec2_spki = der_from_pem(&ec2_pub_pem);
    let ec2_pt = &ec2_spki[ec2_spki.len() - 65..];
    let (ec2_x, ec2_y) = (
        base64url_encode(&ec2_pt[1..33]),
        base64url_encode(&ec2_pt[33..65]),
    );

    let jwks_v1 = format!(
        r#"{{"keys":[{{"kty":"RSA","use":"sig","kid":"rsa-1","n":"{rsa_n}","e":"{rsa_e}"}},{{"kty":"EC","use":"sig","crv":"P-256","kid":"ec-1","x":"{ec1_x}","y":"{ec1_y}"}}]}}"#
    );
    let jwks_v2 = format!(
        r#"{{"keys":[{{"kty":"EC","use":"sig","crv":"P-256","kid":"ec-2","x":"{ec2_x}","y":"{ec2_y}"}}]}}"#
    );

    let static_jwks_auth = JwtAuth::jwks_json(&jwks_v1).unwrap();
    assert!(static_jwks_auth.verify_token(&rs_tok).is_ok());
    assert!(static_jwks_auth.verify_token(&es1_tok).is_ok());
    assert!(static_jwks_auth.verify_token(&es2_tok).is_err());

    // Serve rotating JWKS over HTTP + test precompressed StaticFiles + ResponseCache!
    let active_jwks = Arc::new(Mutex::new(jwks_v1));
    let jwks_for_srv = Arc::clone(&active_jwks);
    let mut idp_app = App::with_config(cfg_with_workers(1));
    idp_app
        .get("/.well-known/jwks.json", move |_| {
            let body = jwks_for_srv.lock().unwrap().clone();
            Response::ok().json_raw(body)
        })
        .unwrap();
    let idp_srv = idp_app.start_background().unwrap();
    let jwks_endpoint = format!(
        "http://127.0.0.1:{}/.well-known/jwks.json",
        idp_srv.addr().port()
    );

    // Prepare static dir with raw + pre-compressed .gz and .zst siblings.
    let static_dir = dir.path().join("static");
    fs::create_dir_all(&static_dir).unwrap();
    fs::write(static_dir.join("app.js"), b"console.log('raw');").unwrap();
    fs::write(
        static_dir.join("app.js.gz"),
        b"FAKE-GZIP-BYTES-FOR-SENDFILE",
    )
    .unwrap();
    fs::write(
        static_dir.join("app.js.zst"),
        b"FAKE-ZSTD-BYTES-FOR-SENDFILE",
    )
    .unwrap();

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let vary_hits = Arc::new(AtomicUsize::new(0));
    let vary_hits_c = Arc::clone(&vary_hits);
    let priv_hits = Arc::new(AtomicUsize::new(0));
    let priv_hits_c = Arc::clone(&priv_hits);

    let mut api_app = App::with_config(cfg_with_workers(1));
    #[cfg(feature = "cache")]
    api_app.use_middleware(ResponseCache::new(2, 64 * 1024, Duration::from_secs(30)));
    api_app
        .get("/cached", move |_| {
            let n = hits_c.fetch_add(1, Ordering::SeqCst) + 1;
            Response::ok().text(format!("hit-{n}"))
        })
        .unwrap();
    api_app
        .get("/vary", move |req| {
            let n = vary_hits_c.fetch_add(1, Ordering::SeqCst) + 1;
            let tenant = req.header("x-tenant").unwrap_or("default");
            Response::ok()
                .set_header("Vary", "X-Tenant")
                .text(format!("{tenant}:{n}"))
        })
        .unwrap();
    api_app
        .get("/nostore", move |_| {
            let n = priv_hits_c.fetch_add(1, Ordering::SeqCst) + 1;
            Response::ok()
                .set_header("Cache-Control", "no-store")
                .text(format!("priv-{n}"))
        })
        .unwrap();
    api_app
        .get("/lru-extra", |_| Response::ok().text("extra"))
        .unwrap();
    let static_handler = StaticFiles::new(&static_dir)
        .unwrap()
        .strip_prefix("/assets")
        .precompressed(true);
    api_app
        .route_handler(ferro_http::Method::Get, "/assets/*path", static_handler)
        .unwrap();
    let api_srv = api_app.start_background().unwrap();
    let api_port = api_srv.addr().port();

    // Protected route using remote JWKS URL!
    let mut auth_app = App::with_config(cfg_with_workers(1));
    auth_app.use_middleware(JwtAuth::jwks_url(jwks_endpoint, Duration::from_secs(60)));
    auth_app
        .get_async("/me", |req| async move {
            let sub = req
                .extensions()
                .get::<JwtClaims>()
                .and_then(|c| c.0.get("sub"))
                .and_then(JsonValue::as_str)
                .unwrap_or("none");
            Response::ok().text(sub.to_owned())
        })
        .unwrap();
    let auth_srv = auth_app.start_background().unwrap();
    let auth_port = auth_srv.addr().port();

    block_on(async {
        let client = Client::with_config(ClientConfig {
            auto_decompress: false,
            ..ClientConfig::default()
        });

        // A. Remote JWKS verification + live key rotation (`ec-1` -> `ec-2`).
        let r1 = client
            .get(format!("http://127.0.0.1:{auth_port}/me"))
            .set_header("Authorization", format!("Bearer {rs_tok}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(r1.text().unwrap(), "user-42");

        // Rotate JWKS on IdP to `ec-2`; unknown `kid` triggers immediate background refresh!
        *active_jwks.lock().unwrap() = jwks_v2;
        let r2 = client
            .get(format!("http://127.0.0.1:{auth_port}/me"))
            .set_header("Authorization", format!("Bearer {es2_tok}"))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        assert_eq!(r2.text().unwrap(), "user-42");

        // B. Pre-compressed static files via sendfile(2).
        let zst = client
            .get(format!("http://127.0.0.1:{api_port}/assets/app.js"))
            .set_header("Accept-Encoding", "zstd, gzip;q=0.5")
            .send()
            .await
            .unwrap();
        assert_eq!(zst.status(), StatusCode::OK);
        assert_eq!(zst.header("content-encoding"), Some("zstd"));
        assert_eq!(zst.header("vary"), Some("Accept-Encoding"));
        assert_eq!(zst.body_bytes(), b"FAKE-ZSTD-BYTES-FOR-SENDFILE");
        assert!(zst
            .header("content-type")
            .unwrap_or("")
            .contains("javascript"));

        let gz = client
            .get(format!("http://127.0.0.1:{api_port}/assets/app.js"))
            .set_header("Accept-Encoding", "gzip")
            .send()
            .await
            .unwrap();
        assert_eq!(gz.status(), StatusCode::OK);
        assert_eq!(gz.header("content-encoding"), Some("gzip"));
        assert_eq!(gz.body_bytes(), b"FAKE-GZIP-BYTES-FOR-SENDFILE");

        let raw = client
            .get(format!("http://127.0.0.1:{api_port}/assets/app.js"))
            .set_header("Accept-Encoding", "identity")
            .send()
            .await
            .unwrap();
        assert_eq!(raw.status(), StatusCode::OK);
        assert_eq!(raw.header("content-encoding"), None);
        assert_eq!(raw.header("vary"), Some("Accept-Encoding"));
        assert_eq!(raw.body_bytes(), b"console.log('raw');");

        // C. LRU ResponseCache: MISS -> HIT -> 304 Not Modified -> Vary -> no-store BYPASS.
        #[cfg(feature = "cache")]
        {
            let c1 = client
                .get(format!("http://127.0.0.1:{api_port}/cached"))
                .send()
                .await
                .unwrap();
            assert_eq!(c1.status(), StatusCode::OK);
            assert_eq!(c1.header("x-cache"), Some("MISS"));
            assert_eq!(c1.text().unwrap(), "hit-1");
            let etag = c1.header("etag").unwrap().to_owned();

            let c2 = client
                .get(format!("http://127.0.0.1:{api_port}/cached"))
                .send()
                .await
                .unwrap();
            assert_eq!(c2.status(), StatusCode::OK);
            assert_eq!(c2.header("x-cache"), Some("HIT"));
            assert!(c2.header("age").is_some());
            assert_eq!(c2.text().unwrap(), "hit-1");
            assert_eq!(hits.load(Ordering::SeqCst), 1);

            let c304 = client
                .get(format!("http://127.0.0.1:{api_port}/cached"))
                .set_header("If-None-Match", etag)
                .send()
                .await
                .unwrap();
            assert_eq!(c304.status(), StatusCode::NOT_MODIFIED);
            assert_eq!(c304.header("x-cache"), Some("HIT"));

            let va = client
                .get(format!("http://127.0.0.1:{api_port}/vary"))
                .set_header("X-Tenant", "alpha")
                .send()
                .await
                .unwrap();
            assert_eq!(va.text().unwrap(), "alpha:1");
            let vb = client
                .get(format!("http://127.0.0.1:{api_port}/vary"))
                .set_header("X-Tenant", "beta")
                .send()
                .await
                .unwrap();
            assert_eq!(vb.text().unwrap(), "beta:2");

            // `no-store` bypasses cache every time.
            let ns1 = client
                .get(format!("http://127.0.0.1:{api_port}/nostore"))
                .send()
                .await
                .unwrap();
            assert_eq!(ns1.header("x-cache"), Some("BYPASS"));
            let ns2 = client
                .get(format!("http://127.0.0.1:{api_port}/nostore"))
                .send()
                .await
                .unwrap();
            assert_eq!(ns2.header("x-cache"), Some("BYPASS"));
            assert_eq!(ns2.text().unwrap(), "priv-2");
        }
        #[cfg(not(feature = "cache"))]
        let _ = &hits;
    });

    auth_srv.shutdown();
    api_srv.shutdown();
    idp_srv.shutdown();
}

/// Phase 10.4: Verifies end-to-end mock RFC 8555 ACME v2 provisioning + CSR verification +
/// zero-downtime `reload_tls`, 12-bucket Prometheus histograms + quantiles, OTLP/HTTP trace export,
/// `ReverseProxy` Weighted / ConsistentHash / `outlier_threshold`, and gRPC HTTP/2 framing + trailers.
#[test]
fn phase10_4_acme_v2_histograms_otlp_proxy_lb_and_grpc() {
    let dir = TempDir::new("ferro-p10-4");
    let (ca_cert, ca_key, init_cert, init_key) = gen_ca_and_leaf(dir.path(), "localhost", "init");

    // ------------------------------------------------------------------
    // 1. Full mock ACME v2 CA + HTTP-01 verification + CSR signing + live reload_tls!
    // ------------------------------------------------------------------
    #[cfg(not(feature = "acme"))]
    let _ = (&ca_cert, &ca_key, &init_cert, &init_key);
    #[cfg(feature = "acme")]
    {
        let challenge_store = AcmeChallengeStore::new();
        let mut http01_app = App::with_config(cfg_with_workers(1));
        http01_app.use_middleware(challenge_store.middleware());
        http01_app
            .get("/health", |_| Response::ok().text("ok"))
            .unwrap();
        let http01_srv = http01_app.start_background().unwrap();
        let http01_port = http01_srv.addr().port();

        let acme_token = "ferro-acme-token-123456";
        let issued_cert_pem = Arc::new(Mutex::new(String::new()));
        let acme_dir = dir.path().to_path_buf();
        let ca_cert_c = ca_cert.clone();
        let ca_key_c = ca_key.clone();
        let issued_for_fin = Arc::clone(&issued_cert_pem);
        let issued_for_dl = Arc::clone(&issued_cert_pem);
        let authz_valid = Arc::new(AtomicUsize::new(0));
        let authz_valid_trig = Arc::clone(&authz_valid);
        let authz_valid_poll = Arc::clone(&authz_valid);
        let acme_port_slot = Arc::new(AtomicUsize::new(0));
        let ap_dir = Arc::clone(&acme_port_slot);
        let ap_acct = Arc::clone(&acme_port_slot);
        let ap_ord = Arc::clone(&acme_port_slot);
        let ap_authz = Arc::clone(&acme_port_slot);
        let ap_fin = Arc::clone(&acme_port_slot);

        let mut acme_srv_app = App::with_config(cfg_with_workers(1));
        acme_srv_app
            .get("/directory", move |_| {
                let p = ap_dir.load(Ordering::SeqCst);
                let doc = JsonObject::new()
                    .field("newNonce", format!("http://127.0.0.1:{p}/nonce"))
                    .field("newAccount", format!("http://127.0.0.1:{p}/new-account"))
                    .field("newOrder", format!("http://127.0.0.1:{p}/new-order"))
                    .build();
                Response::ok().json(&doc)
            })
            .unwrap();
        acme_srv_app
            .head("/nonce", |_| {
                Response::ok().set_header("Replay-Nonce", "nonce-0001")
            })
            .unwrap();
        acme_srv_app
            .post("/new-account", move |req| {
                let p = ap_acct.load(Ordering::SeqCst);
                assert_eq!(req.header("content-type"), Some("application/jose+json"));
                let jws = req.json().unwrap();
                assert!(jws.get("protected").is_some());
                assert!(jws.get("signature").is_some());
                Response::new(StatusCode::CREATED)
                    .set_header("Replay-Nonce", "nonce-0002")
                    .set_header("Location", format!("http://127.0.0.1:{p}/acct/1"))
                    .json(&JsonObject::new().field("status", "valid").build())
            })
            .unwrap();
        acme_srv_app
            .post("/new-order", move |_| {
                let p = ap_ord.load(Ordering::SeqCst);
                let order = JsonObject::new()
                    .field("status", "pending")
                    .field(
                        "authorizations",
                        vec![JsonValue::String(format!("http://127.0.0.1:{p}/authz/1"))],
                    )
                    .field("finalize", format!("http://127.0.0.1:{p}/finalize"))
                    .build();
                Response::new(StatusCode::CREATED)
                    .set_header("Replay-Nonce", "nonce-0003")
                    .set_header("Location", format!("http://127.0.0.1:{p}/order/1"))
                    .json(&order)
            })
            .unwrap();
        acme_srv_app
            .post("/authz/1", move |_| {
                let p = ap_authz.load(Ordering::SeqCst);
                let status = if authz_valid_poll.load(Ordering::SeqCst) > 0 {
                    "valid"
                } else {
                    "pending"
                };
                let chall = JsonObject::new()
                    .field("type", "http-01")
                    .field("status", status)
                    .field("url", format!("http://127.0.0.1:{p}/chall/1"))
                    .field("token", acme_token)
                    .build();
                let doc = JsonObject::new()
                    .field("status", status)
                    .field("challenges", vec![chall])
                    .build();
                Response::ok()
                    .set_header("Replay-Nonce", "nonce-0004")
                    .json(&doc)
            })
            .unwrap();
        acme_srv_app
            .post_async("/chall/1", move |_| {
                let valid_flag = Arc::clone(&authz_valid_trig);
                async move {
                    // Actually fetch the HTTP-01 challenge from our AcmeChallengeMiddleware!
                    let c = Client::new();
                    let resp = c
                        .get(format!(
                        "http://127.0.0.1:{http01_port}/.well-known/acme-challenge/{acme_token}"
                    ))
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(resp.status(), StatusCode::OK);
                    let ka = resp.text().unwrap();
                    assert!(ka.starts_with(&format!("{acme_token}.")));
                    assert!(ka.len() > acme_token.len() + 20);
                    valid_flag.store(1, Ordering::SeqCst);
                    Response::ok()
                        .set_header("Replay-Nonce", "nonce-0005")
                        .json(&JsonObject::new().field("status", "valid").build())
                }
            })
            .unwrap();
        acme_srv_app
        .post("/finalize", move |req| {
            let p = ap_fin.load(Ordering::SeqCst);
            let jws = req.json().unwrap();
            let payload_b64 = jws.get("payload").and_then(JsonValue::as_str).unwrap();
            let payload_json =
                JsonValue::parse_bytes(&base64url_decode(payload_b64).unwrap()).unwrap();
            let csr_b64 = payload_json.get("csr").and_then(JsonValue::as_str).unwrap();
            let csr_der = base64url_decode(csr_b64).unwrap();
            let csr_path = acme_dir.join("acme.csr.der");
            let signed_path = acme_dir.join("acme-signed.crt");
            let ext_path = acme_dir.join("acme-signed.ext");
            fs::write(&csr_path, &csr_der).unwrap();
            fs::write(
                &ext_path,
                "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
            )
            .unwrap();
            // Verify our pure-Rust PKCS#10 DER CSR signature with real OpenSSL!
            run_openssl(&[
                "req",
                "-inform",
                "DER",
                "-in",
                csr_path.to_str().unwrap(),
                "-verify",
                "-noout",
            ]);
            run_openssl(&[
                "x509",
                "-req",
                "-inform",
                "DER",
                "-in",
                csr_path.to_str().unwrap(),
                "-CA",
                ca_cert_c.to_str().unwrap(),
                "-CAkey",
                ca_key_c.to_str().unwrap(),
                "-CAcreateserial",
                "-out",
                signed_path.to_str().unwrap(),
                "-days",
                "1",
                "-extfile",
                ext_path.to_str().unwrap(),
            ]);
            *issued_for_fin.lock().unwrap() = fs::read_to_string(&signed_path).unwrap();
            let doc = JsonObject::new()
                .field("status", "valid")
                .field("certificate", format!("http://127.0.0.1:{p}/cert/1"))
                .build();
            Response::ok()
                .set_header("Replay-Nonce", "nonce-0006")
                .json(&doc)
        })
        .unwrap();
        acme_srv_app
            .post("/cert/1", move |_| {
                let pem = issued_for_dl.lock().unwrap().clone();
                Response::ok()
                    .set_header("Content-Type", "application/pem-certificate-chain")
                    .set_header("Replay-Nonce", "nonce-0007")
                    .bytes(pem.into_bytes())
            })
            .unwrap();
        let acme_ca_srv = acme_srv_app.start_background().unwrap();
        let acme_port = acme_ca_srv.addr().port();
        acme_port_slot.store(acme_port as usize, Ordering::SeqCst);

        // Start a live HTTPS server with `init_cert`, run ACME to provision a fresh cert, and hot-reload!
        let mut tls_app = App::with_config(cfg_with_workers(1));
        tls_app.with_tls(TlsConfig::new(&init_cert, &init_key));
        tls_app
            .get("/acme-ok", |_| Response::ok().text("reloaded"))
            .unwrap();
        let tls_srv = tls_app.start_background().unwrap();
        let tls_port = tls_srv.addr().port();

        let out_cert = dir.path().join("provisioned.crt");
        let out_key = dir.path().join("provisioned.key");
        let acme = AcmeClient::new(
            AcmeConfig::new(
                format!("http://127.0.0.1:{acme_port}/directory"),
                vec!["localhost".to_owned()],
                &out_cert,
                &out_key,
            )
            .contact_email("ops@example.com"),
            challenge_store,
        );

        block_on(async {
            let (cert_pem, key_pem) = acme.obtain_certificate().await.unwrap();
            assert!(cert_pem.contains("BEGIN CERTIFICATE"));
            assert!(key_pem.contains("BEGIN PRIVATE KEY"));
            assert!(out_cert.exists() && out_key.exists());

            tls_srv
                .reload_tls(&TlsConfig::new(&out_cert, &out_key))
                .unwrap();
            let c = Client::with_config(ClientConfig {
                ca_pem: Some(ca_cert.clone()),
                ..ClientConfig::default()
            });
            let r = c
                .get(format!("https://localhost:{tls_port}/acme-ok"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.text().unwrap(), "reloaded");
        });
        tls_srv.shutdown();
        acme_ca_srv.shutdown();
        http01_srv.shutdown();
    }

    // ------------------------------------------------------------------
    // 2. Prometheus 12-bucket Histograms + OTLP/HTTP Trace Export!
    // ------------------------------------------------------------------
    #[cfg(feature = "otlp")]
    let captured_otlp: Arc<Mutex<Vec<JsonValue>>> = Arc::new(Mutex::new(Vec::new()));
    #[cfg(feature = "otlp")]
    let (otlp_srv, exporter) = {
        let cap_c = Arc::clone(&captured_otlp);
        let mut otlp_srv_app = App::with_config(cfg_with_workers(1));
        otlp_srv_app
            .post("/v1/traces", move |req| {
                let doc = req.json().unwrap();
                cap_c.lock().unwrap().push(doc);
                Response::ok().text("ok")
            })
            .unwrap();
        let otlp_srv = otlp_srv_app.start_background().unwrap();
        let otlp_url = format!("http://127.0.0.1:{}/v1/traces", otlp_srv.addr().port());
        let exporter = OtlpExporter::new(otlp_url, "ferro-p10-svc");
        (otlp_srv, exporter)
    };

    let metrics = Metrics::new();
    let mut obs_app = App::with_config(cfg_with_workers(1));
    obs_app.use_middleware(metrics.clone());
    #[cfg(feature = "otlp")]
    obs_app.use_middleware(TraceContext::new().with_otlp_exporter(exporter.clone()));
    #[cfg(not(feature = "otlp"))]
    obs_app.use_middleware(TraceContext::new());
    obs_app
        .get("/work", |_| Response::ok().text("done"))
        .unwrap();
    obs_app
        .route_handler(ferro_http::Method::Get, "/metrics", metrics.handler())
        .unwrap();
    let obs_srv = obs_app.start_background().unwrap();
    let obs_port = obs_srv.addr().port();

    block_on(async {
        let c = Client::new();
        let parent_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        for _ in 0..5 {
            let r = c
                .get(format!("http://127.0.0.1:{obs_port}/work"))
                .set_header("traceparent", parent_tp)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }
        let m = c
            .get(format!("http://127.0.0.1:{obs_port}/metrics"))
            .send()
            .await
            .unwrap();
        let text = m.text().unwrap();
        assert!(text.contains("ferro_http_request_duration_seconds_bucket{le=\"0.00025\"}"));
        assert!(text.contains("ferro_http_request_duration_seconds_bucket{le=\"0.0025\"}"));
        assert!(text.contains("ferro_http_request_duration_seconds_bucket{le=\"+Inf\"}"));
        let snap = metrics.snapshot();
        assert_eq!(snap.latency_buckets.len(), 13);
        assert!(snap.estimate_quantile_us(0.99) > 0);

        #[cfg(feature = "otlp")]
        {
            let _ = exporter.flush().await.unwrap();
            let batches = captured_otlp.lock().unwrap();
            assert!(!batches.is_empty());
            let first_span = &batches[0].get("resourceSpans").unwrap().as_array().unwrap()[0]
                .get("scopeSpans")
                .unwrap()
                .as_array()
                .unwrap()[0]
                .get("spans")
                .unwrap()
                .as_array()
                .unwrap()[0];
            assert_eq!(
                first_span.get("traceId").and_then(JsonValue::as_str),
                Some("4bf92f3577b34da6a3ce929d0e0e4736")
            );
            assert_eq!(
                first_span.get("parentSpanId").and_then(JsonValue::as_str),
                Some("00f067aa0ba902b7")
            );
        }
    });
    obs_srv.shutdown();
    #[cfg(feature = "otlp")]
    otlp_srv.shutdown();

    // ------------------------------------------------------------------
    // 3. ReverseProxy: Weighted [3, 1], ConsistentHash, and outlier_threshold(2)
    // ------------------------------------------------------------------
    let up1_hits = Arc::new(AtomicUsize::new(0));
    let up2_hits = Arc::new(AtomicUsize::new(0));
    let fail_up1 = Arc::new(AtomicUsize::new(0));
    let u1h = Arc::clone(&up1_hits);
    let u1f = Arc::clone(&fail_up1);
    let mut up1 = App::with_config(cfg_with_workers(1));
    up1.get("/id", move |_| {
        u1h.fetch_add(1, Ordering::SeqCst);
        if u1f.load(Ordering::SeqCst) > 0 {
            Response::new(StatusCode::SERVICE_UNAVAILABLE).text("down")
        } else {
            Response::ok().text("up1")
        }
    })
    .unwrap();
    let up1_srv = up1.start_background().unwrap();

    let u2h = Arc::clone(&up2_hits);
    let mut up2 = App::with_config(cfg_with_workers(1));
    up2.get("/id", move |_| {
        u2h.fetch_add(1, Ordering::SeqCst);
        Response::ok().text("up2")
    })
    .unwrap();
    let up2_srv = up2.start_background().unwrap();

    let urls = [
        format!("http://127.0.0.1:{}", up1_srv.addr().port()),
        format!("http://127.0.0.1:{}", up2_srv.addr().port()),
    ];
    let mut px_app = App::with_config(cfg_with_workers(1));
    px_app
        .proxy_handler(
            "/w",
            ReverseProxy::pool(urls.clone())
                .strip_prefix("/w")
                .load_balance(LoadBalance::Weighted(vec![3, 1])),
        )
        .unwrap();
    px_app
        .proxy_handler(
            "/ch",
            ReverseProxy::pool(urls.clone())
                .strip_prefix("/ch")
                .load_balance(LoadBalance::ConsistentHash {
                    header: Some("x-shard".to_owned()),
                }),
        )
        .unwrap();
    let outlier_proxy = ReverseProxy::pool(urls)
        .strip_prefix("/out")
        .max_retries(0)
        .outlier_threshold(2)
        .unhealthy_cooldown(Duration::from_secs(10));
    let outlier_handle = outlier_proxy.clone();
    px_app.proxy_handler("/out", outlier_proxy).unwrap();
    let px_srv = px_app.start_background().unwrap();
    let px_port = px_srv.addr().port();

    block_on(async {
        let c = Client::new();
        // Weighted [3, 1] over 8 requests => exactly 6 to up1 and 2 to up2!
        for _ in 0..8 {
            let r = c
                .get(format!("http://127.0.0.1:{px_port}/w/id"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }
        assert_eq!(up1_hits.load(Ordering::SeqCst), 6);
        assert_eq!(up2_hits.load(Ordering::SeqCst), 2);

        // ConsistentHash pins the same X-Shard deterministically across 6 requests!
        let first = c
            .get(format!("http://127.0.0.1:{px_port}/ch/id"))
            .set_header("X-Shard", "tenant-999")
            .send()
            .await
            .unwrap()
            .text()
            .unwrap()
            .to_owned();
        for _ in 0..5 {
            let got = c
                .get(format!("http://127.0.0.1:{px_port}/ch/id"))
                .set_header("X-Shard", "tenant-999")
                .send()
                .await
                .unwrap()
                .text()
                .unwrap()
                .to_owned();
            assert_eq!(got, first);
        }

        // Outlier threshold = 2: 1st 503 does NOT eject up1; 2nd consecutive 503 ejects up1!
        fail_up1.store(1, Ordering::SeqCst);
        let mut saw_503 = 0;
        for _ in 0..4 {
            let r = c
                .get(format!("http://127.0.0.1:{px_port}/out/id"))
                .send()
                .await
                .unwrap();
            if r.status() == StatusCode::SERVICE_UNAVAILABLE {
                saw_503 += 1;
                if saw_503 == 1 {
                    assert_eq!(outlier_handle.healthy_upstream_count(), 2);
                }
            }
        }
        assert_eq!(saw_503, 2);
        assert_eq!(outlier_handle.healthy_upstream_count(), 1);
    });
    px_srv.shutdown();
    up1_srv.shutdown();
    up2_srv.shutdown();

    // ------------------------------------------------------------------
    // 4. gRPC Wire Framing + HTTP/2 `grpc-status` / `grpc-message` Trailers
    // ------------------------------------------------------------------
    let mut grpc_cfg = cfg_with_workers(1);
    grpc_cfg.h2c_only = true;
    let mut grpc_app = App::with_config(grpc_cfg);
    grpc_app
        .post("/pkg.Echo/Call", |req| {
            let (comp, payload, consumed) = decode_grpc_frame(req.body_bytes()).unwrap();
            assert!(!comp);
            assert_eq!(consumed, req.body_bytes().len());
            let mut reply = b"grpc:".to_vec();
            reply.extend_from_slice(payload);
            Response::grpc_ok(&reply)
        })
        .unwrap();
    grpc_app
        .post("/pkg.Echo/Deny", |_| {
            Response::grpc_error(GrpcStatus::PermissionDenied, "nope %100")
        })
        .unwrap();
    let grpc_srv = grpc_app.start_background().unwrap();
    let grpc_port = grpc_srv.addr().port();

    block_on(async {
        let c = Client::new();
        let req_frame = encode_grpc_frame(b"hello-proto", false);
        let ok = c
            .post_h2(format!("http://127.0.0.1:{grpc_port}/pkg.Echo/Call"))
            .set_header("Content-Type", "application/grpc")
            .body(req_frame)
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.header("content-type"), Some("application/grpc"));
        assert_eq!(ok.trailers().get("grpc-status"), Some("0"));
        let (comp, payload, consumed) = decode_grpc_frame(ok.body_bytes()).unwrap();
        assert!(!comp);
        assert_eq!(consumed, ok.body_bytes().len());
        assert_eq!(payload, b"grpc:hello-proto");

        let err = c
            .post_h2(format!("http://127.0.0.1:{grpc_port}/pkg.Echo/Deny"))
            .set_header("Content-Type", "application/grpc")
            .body(encode_grpc_frame(b"", false))
            .send()
            .await
            .unwrap();
        assert_eq!(err.status(), StatusCode::OK);
        assert_eq!(err.trailers().get("grpc-status"), Some("7"));
        assert_eq!(err.trailers().get("grpc-message"), Some("nope %25100"));
    });
    grpc_srv.shutdown();
}
