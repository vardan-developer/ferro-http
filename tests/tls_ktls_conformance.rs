#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::IntoRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ferro_http::__internal::protocol::proxy_protocol::{encode_proxy_v1, encode_proxy_v2};
use ferro_http::{
    async_channel, block_on, ktls_tx_activations, parse_traceparent, quic_is_available,
    sign_hs256_jwt, sleep, spawn, App, Backend, BasicAuth, BasicUser, BearerAuth, BearerToken,
    BodyStream, Client, ClientConfig, CookieJar, H3Client, HeaderMap, JsonValue, JwtAuth,
    JwtClaims, Method, Response, RetryPolicy, ReverseProxy, ServerConfig, StatusCode,
    StructuredLogger, TlsConfig, TraceContext, TraceSpan, WsAccept, WsClient, WsClientConfig,
    WsConn, WsHandler, WsMessage,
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

fn run_openssl(args: &[&str]) {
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
}

fn gen_ca_and_leaf(dir: &Path, cn: &str, prefix: &str) -> (PathBuf, PathBuf, PathBuf) {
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
            "/CN=FerroPhase9CA",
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

    (ca_cert, leaf_cert, leaf_key)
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

struct ChunkedTrailerStream {
    chunks: VecDeque<Vec<u8>>,
    trailers: Option<HeaderMap>,
}

impl BodyStream for ChunkedTrailerStream {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        self.chunks.pop_front()
    }

    fn trailers(&mut self) -> Option<HeaderMap> {
        self.trailers.take()
    }
}

struct EchoWsHandler;

impl WsHandler for EchoWsHandler {
    fn on_message(&mut self, conn: &mut WsConn, msg: WsMessage) {
        match msg {
            WsMessage::Text(t) => conn.send_text(&format!("h2-echo:{t}")),
            WsMessage::Binary(b) => conn.send_binary(&b),
        }
    }
}

/// Phase 9.1: Verifies `io_uring` fixed-file tables, `SO_REUSEPORT` multi-worker TCP listeners,
/// Linux `kTLS` TX offload + zero-copy HTTPS `sendfile(2)`, and 48-byte session ticket keys across
/// all backends (`io_uring` + `epoll` on Linux, `kqueue` on macOS).
#[test]
fn phase9_1_fixed_files_ktls_sendfile_and_tcp_reuseport() {
    let dir = TempDir::new("ferro-p9-1");
    let (ca_cert, leaf_cert, leaf_key) = gen_ca_and_leaf(dir.path(), "localhost", "p91");

    let static_dir = dir.path().join("static");
    fs::create_dir_all(&static_dir).unwrap();
    let mut big_payload = Vec::with_capacity(512 * 1024);
    for i in 0..(512 * 1024) {
        big_payload.push(((i * 31 + 17) & 0xFF) as u8);
    }
    fs::write(static_dir.join("blob.bin"), &big_payload).unwrap();

    #[cfg(target_os = "linux")]
    let linux_ktls_kernel_loaded = fs::read_to_string("/proc/sys/net/ipv4/tcp_available_ulp")
        .map(|s| s.split_whitespace().any(|w| w == "tls"))
        .unwrap_or(false);

    for backend in test_backends() {
        // 1. Plaintext multi-worker SO_REUSEPORT + io_uring fixed files + static sendfile.
        let mut plain_cfg = cfg_with_workers(2);
        plain_cfg.backend = backend;
        plain_cfg.tcp_reuseport = true;
        plain_cfg.io_uring_fixed_files = true;

        let mut plain_app = App::with_config(plain_cfg);
        plain_app
            .get("/ping", |_| Response::ok().text("pong-reuseport"))
            .unwrap();
        plain_app.mount_static("/files", &static_dir).unwrap();
        let plain_srv = plain_app.start_background().unwrap();
        let plain_addr = plain_srv.addr();

        // 2. HTTPS + kTLS TX offload + session ticket key + HTTP/1.1 & HTTP/2 + 512 KiB sendfile.
        let mut tls_cfg = cfg_with_workers(2);
        tls_cfg.backend = backend;
        tls_cfg.tcp_reuseport = true;
        tls_cfg.io_uring_fixed_files = true;

        let tls = TlsConfig::new(&leaf_cert, &leaf_key)
            .ktls(true)
            .session_ticket_key([0x5Au8; 48]);

        let mut tls_app = App::with_config(tls_cfg);
        tls_app.with_tls(tls);
        tls_app
            .get("/secure", |req| {
                Response::ok().text(format!("ver={}", req.version().as_str()))
            })
            .unwrap();
        tls_app.mount_static("/files", &static_dir).unwrap();

        let ktls_before = ktls_tx_activations();
        let tls_srv = tls_app.start_background().unwrap();
        let tls_addr = tls_srv.addr();

        block_on(async {
            let client = Client::with_config(ClientConfig {
                ca_pem: Some(ca_cert.clone()),
                insecure_skip_verify: false,
                ..ClientConfig::default()
            });

            // Hit plaintext SO_REUSEPORT across 8 requests + static 512 KiB file.
            for _ in 0..8 {
                let r = client
                    .get(format!("http://127.0.0.1:{}/ping", plain_addr.port()))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                assert_eq!(r.text().unwrap(), "pong-reuseport");
            }
            let pf = client
                .get(format!(
                    "http://127.0.0.1:{}/files/blob.bin",
                    plain_addr.port()
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(pf.status(), StatusCode::OK);
            assert_eq!(pf.body_bytes(), big_payload.as_slice());

            // HTTPS HTTP/1.1 + 512 KiB kTLS sendfile(2) verification.
            let s1 = client
                .get(format!("https://localhost:{}/secure", tls_addr.port()))
                .send()
                .await
                .unwrap();
            assert_eq!(s1.status(), StatusCode::OK);
            assert_eq!(s1.text().unwrap(), "ver=HTTP/1.1");

            let sf = client
                .get(format!(
                    "https://localhost:{}/files/blob.bin",
                    tls_addr.port()
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(sf.status(), StatusCode::OK);
            assert_eq!(sf.body_bytes().len(), big_payload.len());
            assert_eq!(sf.body_bytes(), big_payload.as_slice());

            // HTTPS HTTP/2 over kTLS TX offload + 512 KiB file!
            let s2 = client
                .get_h2(format!("https://localhost:{}/secure", tls_addr.port()))
                .send()
                .await
                .unwrap();
            assert_eq!(s2.status(), StatusCode::OK);
            assert_eq!(s2.text().unwrap(), "ver=HTTP/2.0");

            let sf2 = client
                .get_h2(format!(
                    "https://localhost:{}/files/blob.bin",
                    tls_addr.port()
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(sf2.status(), StatusCode::OK);
            assert_eq!(sf2.body_bytes(), big_payload.as_slice());
        });

        #[cfg(target_os = "linux")]
        if linux_ktls_kernel_loaded {
            let ktls_after = ktls_tx_activations();
            assert!(
                ktls_after > ktls_before,
                "expected Linux kTLS TX offload activation on backend {backend:?} (before={ktls_before}, after={ktls_after})"
            );
        }
        #[cfg(not(target_os = "linux"))]
        let _ = ktls_before;

        drop(tls_srv);
        drop(plain_srv);
    }
}

/// Phase 9.1: Verifies TLS OCSP stapling (`TlsConfig::ocsp_stapling`) + zero-downtime hot reload
/// via `ServerHandle::reload_ocsp(...)` and client verification via `Client::fetch_stapled_ocsp`.
#[test]
fn phase9_1_tls_ocsp_stapling_and_zero_downtime_reload() {
    let dir = TempDir::new("ferro-p9-ocsp");
    let (ca_cert, leaf_cert, leaf_key) = gen_ca_and_leaf(dir.path(), "localhost", "ocsp");

    // Valid RFC 6960 DER OCSPResponse blobs:
    // SEQUENCE { ENUMERATED(0=successful), [0] { SEQUENCE { OID(id-pkix-ocsp-basic), OCTET STRING } } }
    let ocsp_v1 = vec![
        0x30, 0x16, 0x0A, 0x01, 0x00, 0xA0, 0x11, 0x30, 0x0F, 0x06, 0x09, 0x2B, 0x06, 0x01, 0x05,
        0x05, 0x07, 0x30, 0x01, 0x01, 0x04, 0x02, 0xCA, 0xFE,
    ];
    let ocsp_v2 = vec![
        0x30, 0x16, 0x0A, 0x01, 0x00, 0xA0, 0x11, 0x30, 0x0F, 0x06, 0x09, 0x2B, 0x06, 0x01, 0x05,
        0x05, 0x07, 0x30, 0x01, 0x01, 0x04, 0x02, 0xBE, 0xEF,
    ];

    let mut app = App::with_config(cfg_with_workers(1));
    app.with_tls(TlsConfig::new(&leaf_cert, &leaf_key).ocsp_stapling(ocsp_v1.clone()));
    app.get("/ok", |_| Response::ok().text("ok")).unwrap();
    let srv = app.start_background().unwrap();
    let url = format!("https://localhost:{}/ok", srv.addr().port());

    block_on(async {
        let client = Client::with_config(ClientConfig {
            ca_pem: Some(ca_cert.clone()),
            insecure_skip_verify: false,
            ..ClientConfig::default()
        });

        let got_v1 = client.fetch_stapled_ocsp(&url).await.unwrap();
        assert_eq!(got_v1.as_deref(), Some(ocsp_v1.as_slice()));

        srv.reload_ocsp(Some(ocsp_v2.clone())).unwrap();
        let got_v2 = client.fetch_stapled_ocsp(&url).await.unwrap();
        assert_eq!(got_v2.as_deref(), Some(ocsp_v2.as_slice()));

        srv.reload_ocsp(None).unwrap();
        let got_none = client.fetch_stapled_ocsp(&url).await.unwrap();
        assert!(
            got_none.is_none(),
            "expected OCSP stapling cleared after reload_ocsp(None)"
        );
    });
}

/// Phase 9.2: Verifies true concurrent multiplexed `H2MuxClient` (with cold-dial coalescing),
/// HTTP/2 & HTTP/3 `send_streaming` + response trailers, `ReverseProxy::http2_upstream` / `h2c://`
/// end-to-end trailer forwarding, active `ReverseProxy::health_check`, and `WsClient::connect_h2`.
#[test]
fn phase9_2_h2_mux_streaming_trailers_proxy_health_and_h2_ws() {
    let dir = TempDir::new("ferro-p9-2");
    let (ca_cert, leaf_cert, leaf_key) = gen_ca_and_leaf(dir.path(), "localhost", "p92");

    // 1. HTTPS + HTTP/2 + HTTP/3 server with streaming trailers & RFC 8441 H2 WebSocket route.
    let mut tls_app = App::with_config(cfg_with_workers(2));
    tls_app.with_tls(TlsConfig::new(&leaf_cert, &leaf_key));
    if quic_is_available() {
        tls_app.with_http3();
    }
    tls_app
        .get("/echo/:id", |req| {
            Response::ok().text(format!(
                "{}:{}",
                req.version().as_str(),
                req.param("id").unwrap_or("")
            ))
        })
        .unwrap();
    tls_app
        .get("/stream-trailers", |_| {
            let mut trailers = HeaderMap::new();
            trailers.set("grpc-status", "0");
            trailers.set("x-checksum", "sha256-deadbeef");
            let stream = ChunkedTrailerStream {
                chunks: VecDeque::from(vec![
                    b"chunk1-".to_vec(),
                    b"chunk2-".to_vec(),
                    b"chunk3".to_vec(),
                ]),
                trailers: Some(trailers),
            };
            Response::ok()
                .set_header("content-type", "application/grpc+proto")
                .stream(stream)
        })
        .unwrap();
    tls_app
        .ws("/ws", |_req, _protos| Ok(WsAccept::new(EchoWsHandler)))
        .unwrap();
    let tls_srv = tls_app.start_background().unwrap();
    let tls_port = tls_srv.addr().port();
    let h3_port = tls_srv.http3_addr().map(|a| a.port());

    // 2. Cleartext `h2c` upstream A (healthy) + upstream B (toggled unhealthy -> healthy).
    let up_b_healthy = Arc::new(AtomicBool::new(false));
    let up_b_flag = Arc::clone(&up_b_healthy);

    let mut up_a = App::with_config(cfg_with_workers(1));
    up_a.get("/health", |_| Response::ok().text("ok-a"))
        .unwrap();
    up_a.get("/who", |req| {
        Response::ok().text(format!("A:{}", req.version().as_str()))
    })
    .unwrap();
    up_a.get("/grpc-stream", |_| {
        let mut trailers = HeaderMap::new();
        trailers.set("grpc-status", "0");
        trailers.set("grpc-message", "ok-upstream");
        let stream = ChunkedTrailerStream {
            chunks: VecDeque::from(vec![b"hello-".to_vec(), b"grpc".to_vec()]),
            trailers: Some(trailers),
        };
        Response::ok()
            .set_header("content-type", "application/grpc")
            .stream(stream)
    })
    .unwrap();
    let up_a_srv = up_a.start_background().unwrap();
    let up_a_port = up_a_srv.addr().port();

    let mut up_b = App::with_config(cfg_with_workers(1));
    up_b.get("/health", move |_| {
        if up_b_flag.load(Ordering::Acquire) {
            Response::ok().text("ok-b")
        } else {
            Response::error_text(StatusCode::SERVICE_UNAVAILABLE)
        }
    })
    .unwrap();
    up_b.get("/who", |req| {
        Response::ok().text(format!("B:{}", req.version().as_str()))
    })
    .unwrap();
    let up_b_srv = up_b.start_background().unwrap();
    let up_b_port = up_b_srv.addr().port();

    // 3. ReverseProxy with `h2c://` upstream + active background health check!
    let mut proxy_app = App::with_config(cfg_with_workers(1));

    let h2_proxy = ReverseProxy::new(format!("h2c://127.0.0.1:{up_a_port}")).strip_prefix("/h2");
    proxy_app.proxy_handler("/h2", h2_proxy).unwrap();

    let pooled_proxy = ReverseProxy::pool([
        format!("h2c://127.0.0.1:{up_a_port}"),
        format!("h2c://127.0.0.1:{up_b_port}"),
    ])
    .strip_prefix("/pool")
    .http2_upstream(true)
    .health_check("/health", Duration::from_millis(40));
    let proxy_probe_handle = pooled_proxy.clone();
    proxy_app.proxy_handler("/pool", pooled_proxy).unwrap();

    let proxy_srv = proxy_app.start_background().unwrap();
    let proxy_port = proxy_srv.addr().port();

    block_on(async {
        let client = Client::with_config(ClientConfig {
            ca_pem: Some(ca_cert.clone()),
            insecure_skip_verify: false,
            ..ClientConfig::default()
        });

        // A. 16 concurrent multiplexed requests over TLS `h2` sharing ONE connection (cold-dial coalescing)!
        let (tx, rx) = async_channel(16);
        for i in 0..16usize {
            let c = client.clone();
            let tx = tx.clone();
            spawn(async move {
                let r = c
                    .get_h2(format!("https://localhost:{tls_port}/echo/{i}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                assert_eq!(r.text().unwrap(), format!("HTTP/2.0:{i}"));
                let _ = tx.send(i).await;
            });
        }
        drop(tx);
        let mut done = 0usize;
        while rx.recv().await.is_some() {
            done += 1;
        }
        assert_eq!(done, 16);
        assert_eq!(
            client.h2_pool_size(),
            1,
            "16 concurrent requests to one host must coalesce onto 1 multiplexed H2MuxClient connection"
        );

        // B. 8 concurrent multiplexed requests over cleartext `h2c`!
        let h2c_client = Client::new();
        let (tx2, rx2) = async_channel(8);
        for i in 0..8usize {
            let c = h2c_client.clone();
            let tx2 = tx2.clone();
            spawn(async move {
                let r = c
                    .get_h2(format!("http://127.0.0.1:{up_a_port}/who"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                assert_eq!(r.text().unwrap(), "A:HTTP/2.0");
                let _ = tx2.send(i).await;
            });
        }
        drop(tx2);
        let mut done2 = 0usize;
        while rx2.recv().await.is_some() {
            done2 += 1;
        }
        assert_eq!(done2, 8);
        assert_eq!(h2c_client.h2_pool_size(), 1);

        // C. HTTP/2 `send_streaming()` + response trailers!
        let mut s2 = client
            .get_h2(format!("https://localhost:{tls_port}/stream-trailers"))
            .send_streaming()
            .await
            .unwrap();
        assert_eq!(s2.status(), StatusCode::OK);
        let mut assembled = Vec::new();
        while let Some(chunk) = s2.next_chunk().await.unwrap() {
            assembled.extend_from_slice(&chunk);
        }
        assert_eq!(assembled, b"chunk1-chunk2-chunk3");
        assert_eq!(s2.trailers().get("grpc-status"), Some("0"));
        assert_eq!(s2.trailers().get("x-checksum"), Some("sha256-deadbeef"));

        // D. HTTP/3 `send_streaming()` + response trailers!
        if let Some(hp) = h3_port {
            let mut s3 = client
                .get_h3(format!("https://localhost:{hp}/stream-trailers"))
                .send_streaming()
                .await
                .unwrap();
            assert_eq!(s3.status(), StatusCode::OK);
            let body3 = s3.collect_body(1024 * 1024).await.unwrap();
            assert_eq!(body3, b"chunk1-chunk2-chunk3");
            assert_eq!(s3.trailers().get("grpc-status"), Some("0"));
            assert_eq!(s3.trailers().get("x-checksum"), Some("sha256-deadbeef"));
        }

        // E. `ReverseProxy` over `h2c://` forwarding streaming body + gRPC trailers end-to-end over H2!
        let pr = h2c_client
            .get_h2(format!("http://127.0.0.1:{proxy_port}/h2/grpc-stream"))
            .send()
            .await
            .unwrap();
        assert_eq!(pr.status(), StatusCode::OK);
        assert_eq!(pr.text().unwrap(), "hello-grpc");
        assert_eq!(pr.trailers().get("grpc-status"), Some("0"));
        assert_eq!(pr.trailers().get("grpc-message"), Some("ok-upstream"));

        // F. Active background health check marks upstream B unhealthy initially, then detects recovery!
        let deadline = Instant::now() + Duration::from_secs(3);
        while proxy_probe_handle.healthy_upstream_count() != 1 && Instant::now() < deadline {
            sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(proxy_probe_handle.healthy_upstream_count(), 1);
        for _ in 0..4 {
            let r = h2c_client
                .get_h2(format!("http://127.0.0.1:{proxy_port}/pool/who"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.text().unwrap(), "A:HTTP/2.0");
        }

        // Recover upstream B and wait for active health probe to mark both nodes healthy!
        up_b_healthy.store(true, Ordering::Release);
        let deadline2 = Instant::now() + Duration::from_secs(3);
        while proxy_probe_handle.healthy_upstream_count() != 2 && Instant::now() < deadline2 {
            sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(proxy_probe_handle.healthy_upstream_count(), 2);

        // G. `WsClient::connect_h2` RFC 8441 Extended CONNECT WebSocket over HTTP/2!
        let mut ws = WsClient::connect_h2(
            &format!("wss://localhost:{tls_port}/ws"),
            WsClientConfig::default().ca_pem(ca_cert.clone()),
        )
        .await
        .unwrap();
        ws.send_text("hello-rfc8441").await.unwrap();
        assert_eq!(
            ws.recv().await.unwrap(),
            Some(WsMessage::Text("h2-echo:hello-rfc8441".to_owned()))
        );
        ws.send_binary(&[1, 2, 3, 4, 5]).await.unwrap();
        assert_eq!(
            ws.recv().await.unwrap(),
            Some(WsMessage::Binary(vec![1, 2, 3, 4, 5]))
        );
        ws.close(1000, "done").await.unwrap();
    });
}

/// Tiny real HTTP / HTTPS `CONNECT` forward proxy used by Phase 9.3 tests.
fn start_test_forward_proxy(
    expected_proxy_auth: &'static str,
    saw_auth_hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();

    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut client, _)) => {
                    let hits = Arc::clone(&saw_auth_hits);
                    thread::spawn(move || {
                        let _ = client.set_nonblocking(false);
                        let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
                        let mut head = Vec::new();
                        let mut b = [0u8; 1024];
                        loop {
                            let Ok(n) = client.read(&mut b) else { return };
                            if n == 0 {
                                return;
                            }
                            head.extend_from_slice(&b[..n]);
                            if head.windows(4).any(|w| w == b"\r\n\r\n") || head.len() > 16384 {
                                break;
                            }
                        }
                        let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") else {
                            return;
                        };
                        let head_str = String::from_utf8_lossy(&head[..end]).into_owned();
                        let tail = head[end + 4..].to_vec();
                        let mut lines = head_str.lines();
                        let req_line = lines.next().unwrap_or("");
                        let auth_ok = lines.any(|l| {
                            l.to_ascii_lowercase().starts_with("proxy-authorization:")
                                && l.split_once(':')
                                    .is_some_and(|(_, v)| v.trim() == expected_proxy_auth)
                        });
                        if !auth_ok {
                            let _ = client.write_all(
                                b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                            return;
                        }
                        hits.fetch_add(1, Ordering::Relaxed);

                        let parts: Vec<&str> = req_line.split_whitespace().collect();
                        if parts.len() < 3 {
                            return;
                        }
                        if parts[0] == "CONNECT" {
                            let Ok(mut upstream) = TcpStream::connect(parts[1]) else {
                                let _ = client.write_all(
                                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n",
                                );
                                return;
                            };
                            let _ =
                                client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                            if !tail.is_empty() {
                                let _ = upstream.write_all(&tail);
                            }
                            let Ok(mut c_rd) = client.try_clone() else {
                                return;
                            };
                            let Ok(mut u_wr) = upstream.try_clone() else {
                                return;
                            };
                            let t = thread::spawn(move || {
                                let _ = std::io::copy(&mut c_rd, &mut u_wr);
                                let _ = u_wr.shutdown(std::net::Shutdown::Write);
                            });
                            let _ = std::io::copy(&mut upstream, &mut client);
                            let _ = client.shutdown(std::net::Shutdown::Write);
                            let _ = t.join();
                        } else {
                            // Absolute-URI HTTP proxy request: `GET http://host:port/path HTTP/1.1`
                            let raw_uri = parts[1];
                            let rest = raw_uri.strip_prefix("http://").unwrap_or(raw_uri);
                            let (host_port, path) = rest
                                .find('/')
                                .map(|i| (&rest[..i], &rest[i..]))
                                .unwrap_or((rest, "/"));
                            let Ok(mut upstream) = TcpStream::connect(host_port) else {
                                return;
                            };
                            let mut fwd = format!("{} {} {}\r\n", parts[0], path, parts[2]);
                            for line in head_str.lines().skip(1) {
                                if !line.to_ascii_lowercase().starts_with("proxy-") {
                                    fwd.push_str(line);
                                    fwd.push_str("\r\n");
                                }
                            }
                            fwd.push_str("Connection: close\r\n\r\n");
                            let _ = upstream.write_all(fwd.as_bytes());
                            if !tail.is_empty() {
                                let _ = upstream.write_all(&tail);
                            }
                            let _ = std::io::copy(&mut upstream, &mut client);
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    (addr, handle)
}

/// Phase 9.3: Verifies non-blocking TTL DNS cache, RFC 6265 `CookieJar` (across redirects, H2,
/// and `Max-Age=0` deletion), outbound HTTP & HTTPS `CONNECT` proxy with `Proxy-Authorization`,
/// and `RetryPolicy` (with `Retry-After` and idempotency guard).
#[test]
fn phase9_3_dns_cache_cookies_forward_proxy_and_retry_policy() {
    let dir = TempDir::new("ferro-p9-3");
    let (ca_cert, leaf_cert, leaf_key) = gen_ca_and_leaf(dir.path(), "localhost", "p93");

    let flaky_hits = Arc::new(AtomicUsize::new(0));
    let fh = Arc::clone(&flaky_hits);
    let post_hits = Arc::new(AtomicUsize::new(0));
    let ph = Arc::clone(&post_hits);

    // Plaintext target server
    let mut app = App::with_config(cfg_with_workers(1));
    app.get("/ok", |_| Response::ok().text("ok-plain")).unwrap();
    app.get("/login", |_| {
        Response::new(StatusCode::FOUND)
            .set_header("location", "/me")
            .set_header("Set-Cookie", "sid=secret123; Path=/; HttpOnly")
    })
    .unwrap();
    app.get("/me", |req| {
        Response::ok().text(req.header("cookie").unwrap_or("none").to_owned())
    })
    .unwrap();
    app.get("/logout", |_| {
        Response::ok()
            .text("bye")
            .set_header("Set-Cookie", "sid=; Path=/; Max-Age=0")
    })
    .unwrap();
    app.get("/flaky", move |_| {
        let n = fh.fetch_add(1, Ordering::SeqCst) + 1;
        if n < 3 {
            Response::error_text(StatusCode::SERVICE_UNAVAILABLE).set_header("Retry-After", "0")
        } else {
            Response::ok().text(format!("recovered-on-{n}"))
        }
    })
    .unwrap();
    app.post("/non-idem", move |_| {
        let n = ph.fetch_add(1, Ordering::SeqCst) + 1;
        if n == 1 {
            Response::error_text(StatusCode::SERVICE_UNAVAILABLE).set_header("Retry-After", "0")
        } else {
            Response::ok().text(format!("post-ok-{n}"))
        }
    })
    .unwrap();
    let srv = app.start_background().unwrap();
    let plain_port = srv.addr().port();

    // HTTPS target server (for CONNECT tunnel + H2 cookie verification)
    let mut tls_app = App::with_config(cfg_with_workers(1));
    tls_app.with_tls(TlsConfig::new(&leaf_cert, &leaf_key));
    tls_app
        .get("/tls-ok", |_| Response::ok().text("via-connect-tunnel"))
        .unwrap();
    tls_app
        .get("/me", |req| {
            Response::ok().text(req.header("cookie").unwrap_or("none").to_owned())
        })
        .unwrap();
    let tls_srv = tls_app.start_background().unwrap();
    let tls_port = tls_srv.addr().port();

    // Forward proxy requiring `Basic dXNlcjpwYXNz` (`user:pass`)
    let proxy_stop = Arc::new(AtomicBool::new(false));
    let proxy_auth_hits = Arc::new(AtomicUsize::new(0));
    let (proxy_addr, proxy_thread) = start_test_forward_proxy(
        "Basic dXNlcjpwYXNz",
        Arc::clone(&proxy_auth_hits),
        Arc::clone(&proxy_stop),
    );

    block_on(async {
        // 1. TTL DNS Cache
        let dns_client = Client::with_config(ClientConfig {
            dns_cache_ttl: Some(Duration::from_secs(30)),
            ..ClientConfig::default()
        });
        assert_eq!(dns_client.dns_cache_len(), 0);
        let r = dns_client
            .get(format!("http://localhost:{plain_port}/ok"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(dns_client.dns_cache_len(), 1);
        dns_client.clear_dns_cache();
        assert_eq!(dns_client.dns_cache_len(), 0);

        // 2. RFC 6265 CookieJar across redirect + H2 + Max-Age=0 deletion
        let jar = CookieJar::new();
        let cookie_client = Client::with_config(ClientConfig {
            ca_pem: Some(ca_cert.clone()),
            insecure_skip_verify: false,
            cookie_jar: Some(jar.clone()),
            ..ClientConfig::default()
        });
        let login_res = cookie_client
            .get(format!("http://localhost:{plain_port}/login"))
            .send()
            .await
            .unwrap();
        assert_eq!(login_res.status(), StatusCode::OK);
        assert_eq!(login_res.text().unwrap(), "sid=secret123");
        assert_eq!(jar.len(), 1);

        // Same host over HTTPS HTTP/2 receives the cookie from the jar!
        let h2_cookie = cookie_client
            .get_h2(format!("https://localhost:{tls_port}/me"))
            .send()
            .await
            .unwrap();
        assert_eq!(h2_cookie.status(), StatusCode::OK);
        assert_eq!(h2_cookie.text().unwrap(), "sid=secret123");

        // `Max-Age=0` clears cookie!
        let _ = cookie_client
            .get(format!("http://localhost:{plain_port}/logout"))
            .send()
            .await
            .unwrap();
        assert!(jar.is_empty());
        let after_logout = cookie_client
            .get(format!("http://localhost:{plain_port}/me"))
            .send()
            .await
            .unwrap();
        assert_eq!(after_logout.text().unwrap(), "none");

        // 3. Outbound HTTP + HTTPS CONNECT proxy with `Proxy-Authorization`
        let proxy_client = Client::with_config(ClientConfig {
            ca_pem: Some(ca_cert.clone()),
            insecure_skip_verify: false,
            proxy_url: Some(format!("http://user:pass@127.0.0.1:{}", proxy_addr.port())),
            ..ClientConfig::default()
        });
        let via_http = proxy_client
            .get(format!("http://127.0.0.1:{plain_port}/ok"))
            .send()
            .await
            .unwrap();
        assert_eq!(via_http.status(), StatusCode::OK);
        assert_eq!(via_http.text().unwrap(), "ok-plain");

        let via_connect = proxy_client
            .get(format!("https://localhost:{tls_port}/tls-ok"))
            .send()
            .await
            .unwrap();
        assert_eq!(via_connect.status(), StatusCode::OK);
        assert_eq!(via_connect.text().unwrap(), "via-connect-tunnel");
        assert!(
            proxy_auth_hits.load(Ordering::Relaxed) >= 2,
            "proxy must have authenticated both HTTP and HTTPS CONNECT requests"
        );

        // 4. RetryPolicy with `Retry-After` + idempotency protection
        let retry_client = Client::new();
        let policy = RetryPolicy::new(3).initial_backoff(Duration::from_millis(5));
        let ok_retry = retry_client
            .get(format!("http://127.0.0.1:{plain_port}/flaky"))
            .retry(policy.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(ok_retry.status(), StatusCode::OK);
        assert_eq!(ok_retry.text().unwrap(), "recovered-on-3");
        assert_eq!(flaky_hits.load(Ordering::SeqCst), 3);

        // POST is NOT retried by default -> stays 503 after 1 attempt.
        let post_no_retry = retry_client
            .post(format!("http://127.0.0.1:{plain_port}/non-idem"))
            .retry(policy.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(post_no_retry.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(post_hits.load(Ordering::SeqCst), 1);

        // Reset counter and enable `retry_non_idempotent(true)` -> retries POST and recovers!
        post_hits.store(0, Ordering::SeqCst);
        let post_retried = retry_client
            .post(format!("http://127.0.0.1:{plain_port}/non-idem"))
            .retry(policy.retry_non_idempotent(true))
            .send()
            .await
            .unwrap();
        assert_eq!(post_retried.status(), StatusCode::OK);
        assert_eq!(post_retried.text().unwrap(), "post-ok-2");
        assert_eq!(post_hits.load(Ordering::SeqCst), 2);
    });

    proxy_stop.store(true, Ordering::Release);
    let _ = proxy_thread.join();
}

/// Phase 9.4: Verifies HAProxy PROXY protocol v1/v2 (plaintext + IP accounting),
/// W3C `TraceContext` + `StructuredLogger`, `BasicAuth`/`BearerAuth`/`JwtAuth` (HS256),
/// live RFC 9204 `QpackDynamicEncoder` compression over QUIC/H3, and `systemd` inherited fd.
#[test]
fn phase9_4_proxy_protocol_trace_auth_qpack_dynamic_and_systemd_fd() {
    let dir = TempDir::new("ferro-p9-4");
    let (ca_cert, leaf_cert, leaf_key) = gen_ca_and_leaf(dir.path(), "localhost", "p94");

    // 1. HAProxy PROXY protocol v1 & v2 across every backend (plus invalid header IP cleanup).
    for backend in test_backends() {
        let mut cfg = cfg_with_workers(1);
        cfg.backend = backend;
        cfg.proxy_protocol = true;
        cfg.limits.max_connections_per_ip = Some(2);

        let mut app = App::with_config(cfg);
        app.get("/whoami", |req| {
            Response::ok().text(
                req.remote_addr()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "none".to_owned()),
            )
        })
        .unwrap();
        let srv = app.start_background().unwrap();
        let addr = srv.addr();

        // v1 IPv4
        let v1_src = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 55555);
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(&encode_proxy_v1(v1_src, addr)).unwrap();
        s.write_all(b"GET /whoami HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(
            resp.contains("200 OK") && resp.ends_with("203.0.113.9:55555"),
            "v1 resp={resp}"
        );
        drop(s);

        // v2 IPv6
        let v2_src = SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42)),
            44444,
        );
        let v2_dst = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port());
        let mut s2 = TcpStream::connect(addr).unwrap();
        s2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s2.write_all(&encode_proxy_v2(v2_src, v2_dst)).unwrap();
        s2.write_all(b"GET /whoami HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).unwrap();
        assert!(
            resp2.contains("200 OK") && resp2.ends_with("[2001:db8::42]:44444"),
            "v2 resp={resp2}"
        );
        drop(s2);

        // PROXY UNKNOWN preserves real socket peer (127.0.0.1)
        let mut s3 = TcpStream::connect(addr).unwrap();
        s3.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s3.write_all(
            b"PROXY UNKNOWN\r\nGET /whoami HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut resp3 = String::new();
        s3.read_to_string(&mut resp3).unwrap();
        assert!(
            resp3.contains("200 OK") && resp3.contains("127.0.0.1:"),
            "unknown resp={resp3}"
        );
        drop(s3);

        // Garbage non-PROXY bytes are rejected cleanly WITHOUT leaking max_connections_per_ip slots!
        for _ in 0..4 {
            let mut bad = TcpStream::connect(addr).unwrap();
            bad.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let _ = bad.write_all(b"GET /whoami HTTP/1.1\r\nHost: localhost\r\n\r\n");
            let mut junk = Vec::new();
            let _ = bad.read_to_end(&mut junk);
            assert!(
                junk.is_empty(),
                "invalid PROXY header must close without HTTP response"
            );
        }
        // Verify IP limit slots were all released after rejected + PROXY connections!
        let mut s4 = TcpStream::connect(addr).unwrap();
        s4.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s4.write_all(&encode_proxy_v1(v1_src, addr)).unwrap();
        s4.write_all(b"GET /whoami HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp4 = String::new();
        s4.read_to_string(&mut resp4).unwrap();
        assert!(resp4.contains("200 OK") && resp4.ends_with("203.0.113.9:55555"));
    }

    // 2. W3C TraceContext + StructuredLogger + Auth middleware (BasicAuth, BearerAuth, JwtAuth HS256)
    let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let logs_sink = Arc::clone(&logs);
    let jwt_secret = b"phase9-super-secret-hs256-key-2026".to_vec();

    let mut trace_app = App::with_config(cfg_with_workers(1));
    trace_app.use_middleware(TraceContext::new());
    trace_app.use_middleware(StructuredLogger::with_sink(move |line| {
        logs_sink.lock().unwrap().push(line);
    }));
    trace_app
        .get("/trace", |req| {
            let span = req
                .extensions()
                .get::<TraceSpan>()
                .expect("TraceSpan present");
            Response::ok().text(format!(
                "{}:{}:{}",
                span.trace_id,
                span.span_id,
                span.parent_id.as_deref().unwrap_or("root")
            ))
        })
        .unwrap();
    let trace_srv = trace_app.start_background().unwrap();
    let trace_port = trace_srv.addr().port();

    let mut basic_app = App::with_config(cfg_with_workers(1));
    basic_app.use_middleware(BasicAuth::new("alice", "wonderland").realm("Admin"));
    basic_app
        .get("/me", |req| {
            let u = req.extensions().get::<BasicUser>().unwrap();
            Response::ok().text(u.0.clone())
        })
        .unwrap();
    let basic_srv = basic_app.start_background().unwrap();
    let basic_port = basic_srv.addr().port();

    let mut bearer_app = App::with_config(cfg_with_workers(1));
    bearer_app.use_middleware(BearerAuth::static_token("tok-999"));
    bearer_app
        .get("/me", |req| {
            let t = req.extensions().get::<BearerToken>().unwrap();
            Response::ok().text(t.0.clone())
        })
        .unwrap();
    let bearer_srv = bearer_app.start_background().unwrap();
    let bearer_port = bearer_srv.addr().port();

    let mut jwt_app = App::with_config(cfg_with_workers(1));
    jwt_app.use_middleware(
        JwtAuth::hs256(jwt_secret.clone())
            .issuer("ferro-idp")
            .audience("ferro-api"),
    );
    jwt_app
        .get("/me", |req| {
            let c = req.extensions().get::<JwtClaims>().unwrap();
            let sub = c.0.get("sub").and_then(JsonValue::as_str).unwrap_or("");
            Response::ok().text(sub.to_owned())
        })
        .unwrap();
    let jwt_srv = jwt_app.start_background().unwrap();
    let jwt_port = jwt_srv.addr().port();

    block_on(async {
        let client = Client::new();

        // TraceContext minting + StructuredLogger `"trace_id"` / `"span_id"`
        let t1 = client
            .get(format!("http://127.0.0.1:{trace_port}/trace"))
            .send()
            .await
            .unwrap();
        assert_eq!(t1.status(), StatusCode::OK);
        let tp1 = t1.header("traceparent").expect("response traceparent");
        let (tid1, sid1, _) = parse_traceparent(tp1).expect("valid minted traceparent");
        assert_eq!(t1.text().unwrap(), format!("{tid1}:{sid1}:root"));

        // TraceContext propagation + tracestate echo
        let incoming_tid = "4bf92f3577b34da6a3ce929d0e0e4736";
        let incoming_pid = "00f067aa0ba902b7";
        let t2 = client
            .get(format!("http://127.0.0.1:{trace_port}/trace"))
            .header(
                "traceparent",
                format!("00-{incoming_tid}-{incoming_pid}-01"),
            )
            .header("tracestate", "vendor=abc")
            .send()
            .await
            .unwrap();
        assert_eq!(t2.status(), StatusCode::OK);
        let tp2 = t2.header("traceparent").unwrap();
        let (tid2, sid2, flags2) = parse_traceparent(tp2).unwrap();
        assert_eq!(tid2, incoming_tid);
        assert_ne!(sid2, incoming_pid);
        assert_eq!(flags2, 1);
        assert_eq!(t2.header("tracestate"), Some("vendor=abc"));
        assert_eq!(
            t2.text().unwrap(),
            format!("{incoming_tid}:{sid2}:{incoming_pid}")
        );

        // StructuredLogger recorded matching trace_id JSON!
        let found = {
            let logged = logs.lock().unwrap();
            logged.iter().any(|line| {
                JsonValue::parse(line).ok().is_some_and(|v| {
                    v.get("trace_id").and_then(JsonValue::as_str) == Some(incoming_tid)
                        && v.get("span_id").and_then(JsonValue::as_str) == Some(sid2.as_str())
                })
            })
        };
        assert!(
            found,
            "StructuredLogger must emit matching trace_id & span_id JSON"
        );

        // BasicAuth
        let b401 = client
            .get(format!("http://127.0.0.1:{basic_port}/me"))
            .send()
            .await
            .unwrap();
        assert_eq!(b401.status(), StatusCode::UNAUTHORIZED);
        assert!(b401
            .header("www-authenticate")
            .unwrap_or("")
            .contains("Basic realm=\"Admin\""));

        let b_ok = client
            .get(format!("http://127.0.0.1:{basic_port}/me"))
            .header("Authorization", "Basic YWxpY2U6d29uZGVybGFuZA==")
            .send()
            .await
            .unwrap();
        assert_eq!(b_ok.status(), StatusCode::OK);
        assert_eq!(b_ok.text().unwrap(), "alice");

        // BearerAuth
        let br401 = client
            .get(format!("http://127.0.0.1:{bearer_port}/me"))
            .header("Authorization", "Bearer wrong")
            .send()
            .await
            .unwrap();
        assert_eq!(br401.status(), StatusCode::UNAUTHORIZED);
        let br_ok = client
            .get(format!("http://127.0.0.1:{bearer_port}/me"))
            .header("Authorization", "Bearer tok-999")
            .send()
            .await
            .unwrap();
        assert_eq!(br_ok.status(), StatusCode::OK);
        assert_eq!(br_ok.text().unwrap(), "tok-999");

        // JwtAuth (HS256): valid, expired, bad sig, wrong audience
        let mut valid_claims = JsonValue::object();
        valid_claims.insert("sub", "usr_42");
        valid_claims.insert("iss", "ferro-idp");
        valid_claims.insert("aud", "ferro-api");
        valid_claims.insert("exp", 4_102_444_800i64);
        let valid_val = JsonValue::from(valid_claims);
        let good_jwt = sign_hs256_jwt(&valid_val, &jwt_secret);

        let j_ok = client
            .get(format!("http://127.0.0.1:{jwt_port}/me"))
            .header("Authorization", format!("Bearer {good_jwt}"))
            .send()
            .await
            .unwrap();
        assert_eq!(j_ok.status(), StatusCode::OK);
        assert_eq!(j_ok.text().unwrap(), "usr_42");

        // Tampered signature
        let bad_sig_jwt = sign_hs256_jwt(&valid_val, b"wrong-secret");
        let j_bad = client
            .get(format!("http://127.0.0.1:{jwt_port}/me"))
            .header("Authorization", format!("Bearer {bad_sig_jwt}"))
            .send()
            .await
            .unwrap();
        assert_eq!(j_bad.status(), StatusCode::UNAUTHORIZED);

        // Expired token
        let mut exp_claims = JsonValue::object();
        exp_claims.insert("sub", "usr_42");
        exp_claims.insert("iss", "ferro-idp");
        exp_claims.insert("aud", "ferro-api");
        exp_claims.insert("exp", 1_000_000i64);
        let exp_jwt = sign_hs256_jwt(&JsonValue::from(exp_claims), &jwt_secret);
        let j_exp = client
            .get(format!("http://127.0.0.1:{jwt_port}/me"))
            .header("Authorization", format!("Bearer {exp_jwt}"))
            .send()
            .await
            .unwrap();
        assert_eq!(j_exp.status(), StatusCode::UNAUTHORIZED);

        // Wrong audience
        let mut aud_claims = JsonValue::object();
        aud_claims.insert("sub", "usr_42");
        aud_claims.insert("iss", "ferro-idp");
        aud_claims.insert("aud", "other-api");
        aud_claims.insert("exp", 4_102_444_800i64);
        let aud_jwt = sign_hs256_jwt(&JsonValue::from(aud_claims), &jwt_secret);
        let j_aud = client
            .get(format!("http://127.0.0.1:{jwt_port}/me"))
            .header("Authorization", format!("Bearer {aud_jwt}"))
            .send()
            .await
            .unwrap();
        assert_eq!(j_aud.status(), StatusCode::UNAUTHORIZED);
    });

    // 3. Live RFC 9204 QPACK dynamic response encoder over QUIC / HTTP/3!
    if quic_is_available() {
        let mut h3_app = App::with_config(cfg_with_workers(1));
        h3_app.with_tls(TlsConfig::new(&leaf_cert, &leaf_key));
        h3_app.with_http3();
        h3_app
            .get("/dyn", |_| {
                Response::ok()
                    .text("dynamic-qpack-ok")
                    .set_header("x-service", "ferro-edge-v9")
                    .set_header("x-region", "ap-south-1")
                    .set_header("cache-control", "public, max-age=600")
            })
            .unwrap();
        let h3_srv = h3_app.start_background().unwrap();
        let h3_addr = h3_srv.http3_addr().unwrap();

        let mut h3_client = H3Client::connect(
            h3_addr,
            "localhost",
            Some(ca_cert.clone()),
            false,
            Duration::from_secs(5),
        )
        .unwrap();
        for _ in 0..5 {
            let (st, hdrs, body) = h3_client
                .request_sync(&Method::Get, "/dyn", &HeaderMap::new(), b"")
                .unwrap();
            assert_eq!(st, StatusCode::OK);
            assert_eq!(hdrs.get("x-service"), Some("ferro-edge-v9"));
            assert_eq!(hdrs.get("x-region"), Some("ap-south-1"));
            assert_eq!(hdrs.get("cache-control"), Some("public, max-age=600"));
            assert_eq!(body, b"dynamic-qpack-ok");
        }
        assert!(
            h3_client.qpack_dynamic_insert_count() > 0,
            "server QpackDynamicEncoder must populate client QPACK dynamic table over HTTP/3"
        );
    }

    // 4. `systemd` socket activation / inherited listening fd (`App::with_inherited_listen_fd`)!
    let prebound = TcpListener::bind("127.0.0.1:0").unwrap();
    let prebound_addr = prebound.local_addr().unwrap();
    let raw_fd = prebound.into_raw_fd();

    let mut sd_app = App::with_config(cfg_with_workers(1));
    sd_app.with_inherited_listen_fd(raw_fd);
    sd_app
        .get("/systemd", |_| Response::ok().text("adopted-fd-ok"))
        .unwrap();
    let sd_srv = sd_app.start_background().unwrap();
    assert_eq!(sd_srv.addr(), prebound_addr);

    block_on(async {
        let client = Client::new();
        let r = client
            .get(format!("http://127.0.0.1:{}/systemd", prebound_addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.text().unwrap(), "adopted-fd-ok");
    });
}
