#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::collections::VecDeque;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferro_http::__internal::protocol::h3::frame::{write_h3_frame, H3_FRAME_HEADERS};
use ferro_http::__internal::protocol::h3::qpack::{
    decode_qpack_block_with_table, encode_qpack_duplicate, encode_qpack_field,
    encode_qpack_indexed_dynamic, encode_qpack_indexed_post_base, encode_qpack_insert_literal,
    encode_qpack_insert_name_ref, encode_qpack_prefix, encode_qpack_section_ack,
    encode_qpack_set_capacity, QpackDynamicTable, QpackError,
};
use ferro_http::__internal::protocol::ws::frame::{
    encode_client_frame, WsDecodeResult, WsDecoder, WsEvent, OP_BINARY, OP_CLOSE, OP_TEXT,
};
use ferro_http::{
    block_on, quic_is_available, sleep, spawn, App, Backend, BodySink, BodyStream, Client,
    ClientConfig, H2ClientConn, H3Client, HeaderMap, JsonValue, Method, RequestId, Response,
    ReverseProxy, ServerConfig, StatusCode, StructuredLogger, TlsConfig, WsAccept, WsConn,
    WsHandler, WsHub, WsMessage,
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
            "/CN=FerroPhase8CA",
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

fn backends_to_test() -> Vec<Backend> {
    #[cfg(target_os = "linux")]
    {
        vec![Backend::IoUring, Backend::Epoll]
    }
    #[cfg(target_os = "macos")]
    {
        vec![Backend::Kqueue]
    }
}

struct VecChunkStream {
    chunks: VecDeque<Vec<u8>>,
    trailers: Option<HeaderMap>,
}

impl VecChunkStream {
    fn new(chunks: Vec<Vec<u8>>) -> Self {
        Self {
            chunks: VecDeque::from(chunks),
            trailers: None,
        }
    }
}

impl BodyStream for VecChunkStream {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        self.chunks.pop_front()
    }

    fn trailers(&mut self) -> Option<HeaderMap> {
        self.trailers.take()
    }
}

struct HashSink {
    total: usize,
    xor: u8,
    reject_forbidden: bool,
}

impl BodySink for HashSink {
    fn on_chunk(&mut self, chunk: &[u8]) -> Result<(), Response> {
        if self.reject_forbidden && chunk.windows(6).any(|w| w == b"REJECT") {
            return Err(Response::bad_request("rejected-chunk"));
        }
        self.total += chunk.len();
        for &b in chunk {
            self.xor ^= b;
        }
        Ok(())
    }

    fn on_finish(self: Box<Self>, _trailers: HeaderMap) -> Response {
        Response::ok().text(format!("bytes={},xor={}", self.total, self.xor))
    }
}

// ---------------------------------------------------------------------------
// 1. Phase 8.1: Darwin/Linux zero-copy sendfile, io_uring SEND_ZC + DEFER_TASKRUN,
//    kqueue changelist batching, sharded ClientReactor pool
// ---------------------------------------------------------------------------

#[test]
fn phase8_sendfile_send_zc_and_kqueue_batching() {
    let dir = TempDir::new("ferro-p8-sendfile");
    let big_file: Vec<u8> = (0..(512 * 1024))
        .map(|i| ((i * 31 + 7) & 0xFF) as u8)
        .collect();
    fs::write(dir.path().join("payload.bin"), &big_file).unwrap();

    let big_dynamic: Vec<u8> = (0..(128 * 1024))
        .map(|i| ((i * 17 + 3) & 0xFF) as u8)
        .collect();

    for backend in backends_to_test() {
        let mut cfg = ServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            backend,
            io_uring_send_zc_min_bytes: Some(16 * 1024),
            ..ServerConfig::default()
        };
        cfg.scaling.min_workers = 2;
        cfg.scaling.max_workers = 2;

        let dyn_clone = big_dynamic.clone();
        let mut app = App::with_config(cfg);
        app.mount_static("/files", dir.path()).unwrap();
        app.get("/big-dyn", move |_| {
            Response::ok()
                .header("Content-Type", "application/octet-stream")
                .bytes(dyn_clone.clone())
        })
        .unwrap();
        app.get("/big-stream", |_| {
            let chunks: Vec<Vec<u8>> = (0..8)
                .map(|i| vec![(i as u8).wrapping_add(b'A'); 24 * 1024])
                .collect();
            Response::ok().stream(VecChunkStream::new(chunks))
        })
        .unwrap();

        let handle = app.start_background().unwrap();
        let addr = handle.addr();

        block_on(async {
            let client = Client::new();

            // 1. 512 KiB static file (Darwin sendfile on macOS / Linux sendfile on io_uring & epoll).
            let r = client
                .get(format!("http://{addr}/files/payload.bin"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.body_bytes(), big_file.as_slice());

            // 2. Partial Range 206 over sendfile.
            let r = client
                .get(format!("http://{addr}/files/payload.bin"))
                .header("Range", "bytes=100000-165535")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::PARTIAL_CONTENT);
            assert_eq!(r.body_bytes(), &big_file[100_000..=165_535]);

            // 3. 128 KiB dynamic payload (exercises io_uring IORING_OP_SEND_ZC >= 16 KiB + kqueue EVFILT_WRITE).
            let r = client
                .get(format!("http://{addr}/big-dyn"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.body_bytes(), big_dynamic.as_slice());

            // 4. 192 KiB streaming response (exercises 64 KiB stream fill + SEND_ZC).
            let r = client
                .get(format!("http://{addr}/big-stream"))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.body_bytes().len(), 8 * 24 * 1024);
            assert_eq!(r.body_bytes()[0], b'A');
            assert_eq!(r.body_bytes()[7 * 24 * 1024], b'H');

            // 5. 32 concurrent requests across sharded ClientReactor pool.
            let (tx, rx) = ferro_http::async_channel(64);
            for i in 0..32usize {
                let c = client.clone();
                let t = tx.clone();
                let url = format!("http://{addr}/big-dyn");
                spawn(async move {
                    let ok = c
                        .get(url)
                        .send()
                        .await
                        .map(|r| r.status() == StatusCode::OK && r.body_bytes().len() == 128 * 1024)
                        .unwrap_or(false);
                    let _ = t.send((i, ok)).await;
                });
            }
            for _ in 0..32 {
                let (i, ok) = rx.recv().await.unwrap();
                assert!(ok, "concurrent large request {i} failed on {backend:?}");
            }
        });

        handle.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 2. Phase 8.2: Multi-worker SO_REUSEPORT HTTP/3, H3 BodySink streaming upload,
//    zero-downtime H3 reload_tls, RFC 9204 QPACK dynamic table + Section Ack
// ---------------------------------------------------------------------------

#[test]
fn phase8_http3_multiworker_body_sink_reload_tls_and_dynamic_qpack() {
    // A. Pure-Rust RFC 9204 QPACK dynamic table unit tests (eviction, Blocked, Section Ack).
    {
        let mut table = QpackDynamicTable::new(4096);
        let mut enc_stream = Vec::new();
        encode_qpack_set_capacity(4096, &mut enc_stream);
        encode_qpack_insert_literal(b"x-custom-dyn", b"alpha", &mut enc_stream);
        encode_qpack_insert_name_ref(true, 1, b"/v3/dyn", &mut enc_stream);
        encode_qpack_duplicate(1, &mut enc_stream);

        // Partial chunk feeding: feed byte-by-byte to prove streaming resilience.
        let mut partial_buf = Vec::new();
        for &byte in &enc_stream {
            partial_buf.push(byte);
            let consumed = table.decode_encoder_stream(&partial_buf).unwrap();
            partial_buf.drain(..consumed);
        }
        assert!(partial_buf.is_empty());
        assert_eq!(table.insert_count(), 3);

        // Decode a dynamic block referencing relative index (base=2 -> abs 1, 0) + post-base (abs 2).
        let mut blk = Vec::new();
        encode_qpack_prefix(3, 2, table.max_entries(), &mut blk);
        encode_qpack_indexed_dynamic(0, &mut blk); // abs 1: (:path, /v3/dyn)
        encode_qpack_indexed_dynamic(1, &mut blk); // abs 0: (x-custom-dyn, alpha)
        encode_qpack_indexed_post_base(0, &mut blk); // abs 2: (x-custom-dyn, alpha)
        let (fields, used_dyn) = decode_qpack_block_with_table(&blk, &table, 4096, 64).unwrap();
        assert!(used_dyn);
        assert_eq!(fields[0], (b":path".to_vec(), b"/v3/dyn".to_vec()));
        assert_eq!(fields[1], (b"x-custom-dyn".to_vec(), b"alpha".to_vec()));
        assert_eq!(fields[2], (b"x-custom-dyn".to_vec(), b"alpha".to_vec()));

        // Blocked error when RIC > current insert_count.
        let mut blocked_blk = Vec::new();
        encode_qpack_prefix(5, 5, table.max_entries(), &mut blocked_blk);
        assert_eq!(
            decode_qpack_block_with_table(&blocked_blk, &table, 4096, 64),
            Err(QpackError::Blocked(5))
        );

        // Section Acknowledgment encoding (RFC 9204 §4.4.1: `1 StreamID(7+)`).
        let mut ack = Vec::new();
        encode_qpack_section_ack(4, &mut ack);
        assert_eq!(ack, vec![0x84]);

        // FIFO eviction when capacity shrinks.
        table.set_capacity(64).unwrap();
        assert!(table.size() <= 64);
    }

    if !quic_is_available() {
        eprintln!("skipping live HTTP/3 multi-worker test: OpenSSL 3.5+ not present on host");
        return;
    }

    let dir = TempDir::new("ferro-p8-h3");
    let (ca_cert, cert_v1, key_v1) = gen_ca_and_leaf(dir.path(), "localhost", "leaf_v1");
    let (_ca2, cert_v2, key_v2) = gen_ca_and_leaf(dir.path(), "reloaded-h3.local", "leaf_v2");

    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        tls: Some(TlsConfig::new(&cert_v1, &key_v1)),
        http3: true,
        http3_workers: 2,
        ..ServerConfig::default()
    };
    cfg.limits.max_body_bytes = 32 * 1024; // Small default limit to prove H3 BodySink bypasses it!

    let mut app = App::with_config(cfg);
    app.get("/dyn", |req| {
        let dyn_hdr = req.header("x-qpack-dyn").unwrap_or("missing");
        Response::ok().text(format!("dyn={dyn_hdr}"))
    })
    .unwrap();
    app.post_stream("/h3-upload", 512 * 1024, |_req| {
        Ok(Box::new(HashSink {
            total: 0,
            xor: 0,
            reject_forbidden: true,
        }))
    })
    .unwrap();

    let handle = app.start_background().unwrap();
    let h3_addr = handle.http3_addr().expect("HTTP/3 address");
    assert!(handle.http3_workers() >= 1);
    #[cfg(target_os = "linux")]
    assert_eq!(handle.http3_workers(), 2);

    // 1. Live HTTP/3 BodySink streaming upload (192 KiB > 32 KiB default max_body_bytes!).
    let upload_data: Vec<u8> = (0..(192 * 1024))
        .map(|i| ((i * 13 + 5) & 0xFF) as u8)
        .collect();
    let expected_xor = upload_data.iter().fold(0u8, |acc, &b| acc ^ b);

    let mut h3c = H3Client::connect(
        h3_addr,
        "localhost",
        Some(ca_cert.clone()),
        false,
        Duration::from_secs(5),
    )
    .unwrap();

    let subj_v1 = h3c.peer_cert_subject().expect("v1 cert subject");
    assert!(
        subj_v1.contains("localhost"),
        "expected v1 CN=localhost, got {subj_v1}"
    );

    let (st, _hdrs, body) = h3c
        .request_sync(&Method::Post, "/h3-upload", &HeaderMap::new(), &upload_data)
        .unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        format!("bytes={},xor={}", upload_data.len(), expected_xor)
    );

    // 2. Live HTTP/3 BodySink early rejection mid-stream.
    let (st, _hdrs, body) = h3c
        .request_sync(
            &Method::Post,
            "/h3-upload",
            &HeaderMap::new(),
            b"hello REJECT world",
        )
        .unwrap();
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(body, b"rejected-chunk");

    // 3. Live RFC 9204 QPACK Dynamic Table over real OpenSSL QUIC!
    let mut enc_bytes = Vec::new();
    encode_qpack_set_capacity(4096, &mut enc_bytes);
    encode_qpack_insert_literal(b"x-qpack-dyn", b"dynamic-ok", &mut enc_bytes);
    encode_qpack_insert_name_ref(true, 1, b"/dyn", &mut enc_bytes);
    h3c.write_qpack_encoder_bytes(&enc_bytes).unwrap();

    let mut h3_blk = Vec::new();
    encode_qpack_prefix(2, 2, 4096 / 32, &mut h3_blk);
    encode_qpack_field(b":method", b"GET", &mut h3_blk);
    encode_qpack_field(b":scheme", b"https", &mut h3_blk);
    encode_qpack_field(b":authority", b"localhost", &mut h3_blk);
    encode_qpack_indexed_dynamic(0, &mut h3_blk); // abs 1: (:path, /dyn)
    encode_qpack_indexed_dynamic(1, &mut h3_blk); // abs 0: (x-qpack-dyn, dynamic-ok)
    let mut raw_stream = Vec::new();
    write_h3_frame(H3_FRAME_HEADERS, &h3_blk, &mut raw_stream);

    let (st, _hdrs, body) = h3c.send_raw_stream_sync(&raw_stream).unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"dyn=dynamic-ok");

    // 4. Zero-downtime ServerHandle::reload_tls() rotates QUIC certificate live!
    let tls_v2 = TlsConfig::new(&cert_v2, &key_v2);
    handle.reload_tls(&tls_v2).unwrap();

    // Existing H3 connection continues working cleanly after reload!
    let (st, _hdrs, body) = h3c
        .request_sync(&Method::Get, "/dyn", &HeaderMap::new(), b"")
        .unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"dyn=missing");

    // New QUIC handshake immediately serves the reloaded leaf certificate (`CN=reloaded-h3.local`)!
    let mut h3c_new = H3Client::connect(
        h3_addr,
        "localhost",
        Some(ca_cert.clone()),
        false,
        Duration::from_secs(5),
    )
    .unwrap();
    let subj_v2 = h3c_new.peer_cert_subject().expect("v2 cert subject");
    assert!(
        subj_v2.contains("reloaded-h3.local"),
        "expected reloaded CN=reloaded-h3.local, got {subj_v2}"
    );
    let (st, _hdrs, body) = h3c_new
        .request_sync(&Method::Get, "/dyn", &HeaderMap::new(), b"")
        .unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, b"dyn=missing");

    drop(h3c);
    drop(h3c_new);
    handle.shutdown();
}

// ---------------------------------------------------------------------------
// 3. Phase 8.3: Outbound HTTP/2 (h2 & h2c), Pooled H3Client, ClientRequest::body_stream,
//    and Multi-Upstream Round-Robin Failover ReverseProxy::pool
// ---------------------------------------------------------------------------

#[test]
fn phase8_outbound_h2_pooled_h3_streaming_uploads_and_proxy_pool() {
    let dir = TempDir::new("ferro-p8-client");
    let (ca_cert, leaf_cert, leaf_key) = gen_ca_and_leaf(dir.path(), "localhost", "leaf");

    for backend in backends_to_test() {
        // A. TLS + HTTP/2 + HTTP/3 server for outbound h2 + pooled h3 + streaming upload tests.
        let tls_cfg = ServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            backend,
            tls: Some(TlsConfig::new(&leaf_cert, &leaf_key)),
            http3: true,
            http3_workers: 2,
            ..ServerConfig::default()
        };

        let mut tls_app = App::with_config(tls_cfg);
        tls_app
            .get("/proto", |req| Response::ok().text(req.version().as_str()))
            .unwrap();
        tls_app
            .post("/echo", |req| {
                Response::ok().bytes(req.body_bytes().to_vec())
            })
            .unwrap();
        tls_app
            .post_stream("/stream-up", 512 * 1024, |_req| {
                Ok(Box::new(HashSink {
                    total: 0,
                    xor: 0,
                    reject_forbidden: false,
                }))
            })
            .unwrap();
        let tls_handle = tls_app.start_background().unwrap();
        let tls_addr = tls_handle.addr();
        let h3_addr = tls_handle.http3_addr().unwrap();

        // B. Plaintext h2c + HTTP/1.1 server.
        let plain_cfg = ServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            backend,
            ..ServerConfig::default()
        };
        let mut plain_app = App::with_config(plain_cfg);
        plain_app
            .get("/proto", |req| Response::ok().text(req.version().as_str()))
            .unwrap();
        plain_app
            .post("/echo", |req| {
                Response::ok().bytes(req.body_bytes().to_vec())
            })
            .unwrap();
        plain_app
            .post_stream("/stream-up", 512 * 1024, |_req| {
                Ok(Box::new(HashSink {
                    total: 0,
                    xor: 0,
                    reject_forbidden: false,
                }))
            })
            .unwrap();
        let plain_handle = plain_app.start_background().unwrap();
        let plain_addr = plain_handle.addr();

        block_on(async {
            let client = Client::with_config(ClientConfig {
                ca_pem: Some(ca_cert.clone()),
                timeout: Duration::from_secs(5),
                ..ClientConfig::default()
            });

            // 1. Outbound TLS HTTP/2 (`h2`) with pooled reuse + large 128 KiB POST (flow control).
            for _ in 0..4 {
                let r = client
                    .get_h2(format!("https://localhost:{}/proto", tls_addr.port()))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                assert_eq!(r.text().unwrap(), "HTTP/2.0");
            }

            let big_post: Vec<u8> = (0..(128 * 1024)).map(|i| (i & 0xFF) as u8).collect();
            let r = client
                .post_h2(format!("https://localhost:{}/echo", tls_addr.port()))
                .body(big_post.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.body_bytes(), big_post.as_slice());

            // 2. Outbound cleartext HTTP/2 (`h2c`) with pooled reuse.
            for _ in 0..3 {
                let r = client
                    .get_h2(format!("http://{plain_addr}/proto"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                assert_eq!(r.text().unwrap(), "HTTP/2.0");
            }

            // 3. Pooled persistent HTTP/3 client inside `Client` across 6 sequential requests.
            for i in 0..6 {
                let r = client
                    .post_h3(format!("https://localhost:{}/echo", h3_addr.port()))
                    .body(format!("h3-pooled-{i}"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                assert_eq!(r.text().unwrap(), format!("h3-pooled-{i}"));
            }

            // 4. Client-side streaming request upload (`ClientRequest::body_stream`) over HTTP/1.1 & HTTP/2!
            let chunks_h1: Vec<Vec<u8>> = (0..6)
                .map(|i| vec![(i as u8).wrapping_add(11); 16 * 1024])
                .collect();
            let exp_h1_xor = chunks_h1
                .iter()
                .flat_map(|c| c.iter())
                .fold(0u8, |acc, &b| acc ^ b);
            let r = client
                .post(format!("http://{plain_addr}/stream-up"))
                .body_stream(VecChunkStream::new(chunks_h1))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(
                r.text().unwrap(),
                format!("bytes={},xor={}", 6 * 16 * 1024, exp_h1_xor)
            );

            let chunks_h2: Vec<Vec<u8>> = (0..6)
                .map(|i| vec![(i as u8).wrapping_add(23); 16 * 1024])
                .collect();
            let exp_h2_xor = chunks_h2
                .iter()
                .flat_map(|c| c.iter())
                .fold(0u8, |acc, &b| acc ^ b);
            let r = client
                .post_h2(format!("https://localhost:{}/stream-up", tls_addr.port()))
                .body_stream(VecChunkStream::new(chunks_h2))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(
                r.text().unwrap(),
                format!("bytes={},xor={}", 6 * 16 * 1024, exp_h2_xor)
            );
        });

        tls_handle.shutdown();
        plain_handle.shutdown();

        // C. Multi-upstream load-balanced failover ReverseProxy::pool!
        let up1_cfg = ServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            backend,
            ..ServerConfig::default()
        };
        let mut up1_app = App::with_config(up1_cfg);
        up1_app
            .get("/id", |_| Response::ok().text("backend-1"))
            .unwrap();
        let up1_handle = up1_app.start_background().unwrap();
        let up1_addr = up1_handle.addr();

        let up2_cfg = ServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            backend,
            ..ServerConfig::default()
        };
        let mut up2_app = App::with_config(up2_cfg);
        up2_app
            .get("/id", |_| Response::ok().text("backend-2"))
            .unwrap();
        let up2_handle = up2_app.start_background().unwrap();
        let up2_addr = up2_handle.addr();

        let px_cfg = ServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            backend,
            ..ServerConfig::default()
        };
        let mut px_app = App::with_config(px_cfg);
        let pool_proxy =
            ReverseProxy::pool([format!("http://{up1_addr}"), format!("http://{up2_addr}")])
                .unhealthy_cooldown(Duration::from_secs(5));
        px_app.proxy_handler("/", pool_proxy).unwrap();
        let px_handle = px_app.start_background().unwrap();
        let px_addr = px_handle.addr();

        let mut up1_opt = Some(up1_handle);
        block_on(async {
            let client = Client::new();
            let mut hit_1 = 0usize;
            let mut hit_2 = 0usize;
            for _ in 0..6 {
                let r = client
                    .get(format!("http://{px_addr}/id"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                match r.text().unwrap() {
                    "backend-1" => hit_1 += 1,
                    "backend-2" => hit_2 += 1,
                    other => panic!("unexpected backend: {other}"),
                }
            }
            assert_eq!(hit_1, 3, "round-robin should hit backend-1 3 times");
            assert_eq!(hit_2, 3, "round-robin should hit backend-2 3 times");

            // Kill backend-1 completely -> proxy must transparently fail over 100% to backend-2!
            up1_opt.take().unwrap().shutdown();

            for _ in 0..6 {
                let r = client
                    .get(format!("http://{px_addr}/id"))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                assert_eq!(r.text().unwrap(), "backend-2");
            }
        });

        px_handle.shutdown();
        up2_handle.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 4. Phase 8.4: RFC 8441 Extended CONNECT WebSockets over HTTP/2 + StructuredLogger
// ---------------------------------------------------------------------------

struct H2EchoWsHandler {
    hub: WsHub,
}

impl WsHandler for H2EchoWsHandler {
    fn on_open(&mut self, conn: &mut WsConn<'_>) {
        self.hub.subscribe("room", &conn.sender());
        conn.send_text("welcome-h2-ws");
    }

    fn on_message(&mut self, conn: &mut WsConn<'_>, msg: WsMessage) {
        match msg {
            WsMessage::Text(t) => conn.send_text(&format!("h2-echo:{t}")),
            WsMessage::Binary(b) => conn.send_binary(&b),
        }
    }
}

async fn read_h2_ws_event(
    conn: &mut H2ClientConn,
    sid: u32,
    dec: &mut WsDecoder,
    buf: &mut Vec<u8>,
    deadline: Instant,
) -> WsEvent {
    loop {
        match dec.decode(buf) {
            WsDecodeResult::Event { event, consumed } => {
                buf.drain(..consumed);
                return event;
            }
            WsDecodeResult::FragmentConsumed(n) => {
                buf.drain(..n);
            }
            WsDecodeResult::NeedMore => {
                let chunk = conn
                    .read_stream_data(sid, deadline)
                    .await
                    .unwrap()
                    .expect("unexpected H2 WS stream EOF");
                buf.extend_from_slice(&chunk);
            }
            WsDecodeResult::ProtocolError { reason, .. } => {
                panic!("WS decode error over H2: {reason}");
            }
        }
    }
}

#[test]
fn phase8_rfc8441_h2_websockets_and_structured_logger() {
    let dir = TempDir::new("ferro-p8-h2ws");
    let (ca_cert, leaf_cert, leaf_key) = gen_ca_and_leaf(dir.path(), "localhost", "leaf");

    for backend in backends_to_test() {
        let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let logs_sink = Arc::clone(&logs);
        let hub = WsHub::new();
        let hub_ws = hub.clone();

        let cfg = ServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            backend,
            tls: Some(TlsConfig::new(&leaf_cert, &leaf_key)),
            ..ServerConfig::default()
        };

        let mut app = App::with_config(cfg);
        app.use_middleware(RequestId::new());
        app.use_middleware(StructuredLogger::with_sink(move |line| {
            logs_sink.lock().unwrap().push(line);
        }));
        app.get("/sync", |_| Response::ok().text("sync-ok"))
            .unwrap();
        app.get_async("/async", |_| async {
            sleep(Duration::from_millis(2)).await;
            Response::created().text("async-ok")
        })
        .unwrap();
        app.ws("/ws", move |_req, protos| {
            let mut acc = WsAccept::new(H2EchoWsHandler {
                hub: hub_ws.clone(),
            });
            if let Some(p) = protos.first() {
                acc = acc.subprotocol(p.clone());
            }
            Ok(acc)
        })
        .unwrap();

        let handle = app.start_background().unwrap();
        let addr = handle.addr();

        block_on(async {
            let client = Client::with_config(ClientConfig {
                ca_pem: Some(ca_cert.clone()),
                timeout: Duration::from_secs(5),
                ..ClientConfig::default()
            });

            // 1. StructuredLogger JSON verification on sync + async routes.
            let r1 = client
                .get_h2(format!("https://localhost:{}/sync", addr.port()))
                .header("X-Request-Id", "req-sync-1")
                .send()
                .await
                .unwrap();
            assert_eq!(r1.status(), StatusCode::OK);
            assert_eq!(r1.header("x-request-id"), Some("req-sync-1"));

            let r2 = client
                .get_h2(format!("https://localhost:{}/async", addr.port()))
                .header("X-Request-Id", "req-async-2")
                .send()
                .await
                .unwrap();
            assert_eq!(r2.status(), StatusCode::CREATED);
            assert_eq!(r2.header("x-request-id"), Some("req-async-2"));

            {
                let captured = logs.lock().unwrap();
                assert_eq!(captured.len(), 2, "expected 2 JSON access log entries");
                let j1 = JsonValue::parse(&captured[0]).expect("valid JSON log line 1");
                assert_eq!(j1.get("method").and_then(|v| v.as_str()), Some("GET"));
                assert_eq!(j1.get("path").and_then(|v| v.as_str()), Some("/sync"));
                assert_eq!(j1.get("status").and_then(|v| v.as_f64()), Some(200.0));
                assert_eq!(j1.get("proto").and_then(|v| v.as_str()), Some("HTTP/2.0"));
                assert_eq!(
                    j1.get("request_id").and_then(|v| v.as_str()),
                    Some("req-sync-1")
                );
                assert!(j1.get("ts_ms").and_then(|v| v.as_f64()).is_some());
                assert!(j1.get("latency_us").and_then(|v| v.as_f64()).is_some());

                let j2 = JsonValue::parse(&captured[1]).expect("valid JSON log line 2");
                assert_eq!(j2.get("path").and_then(|v| v.as_str()), Some("/async"));
                assert_eq!(j2.get("status").and_then(|v| v.as_f64()), Some(201.0));
                assert_eq!(
                    j2.get("request_id").and_then(|v| v.as_str()),
                    Some("req-async-2")
                );
            }

            // 2. RFC 8441 Extended CONNECT WebSocket over TLS 1.3 HTTP/2 (`h2`)!
            let mut h2 = client
                .connect_h2(&format!("https://localhost:{}/ws", addr.port()))
                .await
                .unwrap();
            assert!(
                h2.peer_enable_connect_protocol(),
                "server must advertise SETTINGS_ENABLE_CONNECT_PROTOCOL = 1"
            );

            let deadline = Instant::now() + Duration::from_secs(5);
            let mut hdrs = HeaderMap::new();
            hdrs.set("sec-websocket-version", "13");
            hdrs.set("sec-websocket-protocol", "chat.v2");

            let (sid, st, resp_hdrs) = h2
                .open_extended_connect(
                    "https",
                    &format!("localhost:{}", addr.port()),
                    "/ws",
                    "websocket",
                    &hdrs,
                    deadline,
                )
                .await
                .unwrap();
            assert_eq!(st, StatusCode::OK);
            assert_eq!(resp_hdrs.get("sec-websocket-protocol"), Some("chat.v2"));

            let mut ws_dec = WsDecoder::new_client(64 * 1024, false);
            let mut ws_buf = Vec::new();

            // Receive initial server greeting emitted in `on_open`.
            assert_eq!(
                read_h2_ws_event(&mut h2, sid, &mut ws_dec, &mut ws_buf, deadline).await,
                WsEvent::Text("welcome-h2-ws".to_owned())
            );

            // Send masked Text frame over H2 DATA -> verify echoed reply.
            let mut frame = Vec::new();
            encode_client_frame(OP_TEXT, false, b"hello-rfc8441", [1, 2, 3, 4], &mut frame);
            h2.send_stream_data(sid, &frame, false, deadline)
                .await
                .unwrap();
            assert_eq!(
                read_h2_ws_event(&mut h2, sid, &mut ws_dec, &mut ws_buf, deadline).await,
                WsEvent::Text("h2-echo:hello-rfc8441".to_owned())
            );

            // Send masked Binary frame over H2 DATA -> verify echoed binary reply.
            frame.clear();
            encode_client_frame(
                OP_BINARY,
                false,
                &[0xDE, 0xAD, 0xBE, 0xEF],
                [5, 6, 7, 8],
                &mut frame,
            );
            h2.send_stream_data(sid, &frame, false, deadline)
                .await
                .unwrap();
            assert_eq!(
                read_h2_ws_event(&mut h2, sid, &mut ws_dec, &mut ws_buf, deadline).await,
                WsEvent::Binary(vec![0xDE, 0xAD, 0xBE, 0xEF])
            );

            // Asynchronous server-push via WsHub::publish_text wakes H2 stream directly!
            let sent = hub.publish_text("room", "push-over-h2");
            assert_eq!(sent, 1);
            assert_eq!(
                read_h2_ws_event(&mut h2, sid, &mut ws_dec, &mut ws_buf, deadline).await,
                WsEvent::Text("push-over-h2".to_owned())
            );

            // Clean RFC 6455 Close handshake over H2 DATA.
            frame.clear();
            encode_client_frame(
                OP_CLOSE,
                false,
                &1000u16.to_be_bytes(),
                [9, 8, 7, 6],
                &mut frame,
            );
            h2.send_stream_data(sid, &frame, true, deadline)
                .await
                .unwrap();
            match read_h2_ws_event(&mut h2, sid, &mut ws_dec, &mut ws_buf, deadline).await {
                WsEvent::Close { code, .. } => assert_eq!(code, Some(1000)),
                other => panic!("expected Close frame, got {other:?}"),
            }
        });

        handle.shutdown();
    }
}
