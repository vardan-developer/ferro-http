#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ferro_http::__internal::protocol::h2::frame::{
    write_data_frame, write_headers_block, write_rst_stream, write_settings, write_settings_ack,
    FrameHeader, CLIENT_PREFACE, ERR_ENHANCE_YOUR_CALM, ERR_NO_ERROR, FLAG_ACK, FLAG_END_STREAM,
    FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_HEADER_LEN, FRAME_RST_STREAM, FRAME_SETTINGS,
    FRAME_WINDOW_UPDATE,
};
use ferro_http::__internal::protocol::h2::hpack::{HpackDecoder, HpackEncoder};
use ferro_http::__internal::protocol::ws::frame::{apply_mask_in_place, OP_TEXT};
use ferro_http::__internal::protocol::ws::handshake::compute_accept_key;
use ferro_http::{
    available_encodings, block_on, sleep, App, Backend, BodySink, Client, ClientConfig,
    Compression, Encoding, HeaderMap, Method, Metrics, PanicRecovery, RateLimiter, RequestId,
    RequestIdValue, Response, ReverseProxy, ServerConfig, SseEvent, StatusCode, TlsConfig,
    WsAccept, WsClient, WsClientConfig, WsConn, WsHandler, WsMessage,
};

const ERR_CANCEL: u32 = 0x8;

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

fn gen_self_signed(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
    let cert = dir.join(format!("{name}.crt"));
    let key = dir.join(format!("{name}.key"));
    let out = Command::new(openssl_bin())
        .args([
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
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ])
        .output()
        .expect("openssl binary must be installed");
    assert!(
        out.status.success(),
        "openssl failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (cert, key)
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

fn base_config(backend: Backend) -> ServerConfig {
    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend,
        ..ServerConfig::default()
    };
    cfg.scaling.min_workers = 1;
    cfg.scaling.max_workers = 2;
    cfg.timeouts.keep_alive_idle = Duration::from_secs(5);
    cfg.timeouts.shutdown_drain = Duration::from_secs(2);
    cfg
}

// ---------------------------------------------------------------------------
// 1. Client auto-decompression (gzip/zstd/br) + incremental send_streaming()
// ---------------------------------------------------------------------------

#[test]
fn client_auto_decompression_and_streaming_sse() {
    for backend in backends_to_test() {
        let mut app = App::with_config(base_config(backend));
        app.use_middleware(Compression::new());

        let payload = "ferro-http-compressible-line-0123456789abcdef\n".repeat(200);
        let expected_payload = payload.clone();
        app.get("/data", move |_| Response::ok().text(payload.clone()))
            .unwrap();

        app.get("/events", |_| {
            let (tx, resp) = Response::sse(8);
            thread::spawn(move || {
                for i in 1..=3 {
                    let _ = tx.send(SseEvent::data(format!("tick-{i}")).event("ping"));
                    thread::sleep(Duration::from_millis(60));
                }
            });
            resp
        })
        .unwrap();

        let server = app.start_background().unwrap();
        let addr = server.addr();

        block_on(async {
            // Auto-decompressing client (default).
            let client = Client::new();
            for enc in available_encodings() {
                let resp = client
                    .get(format!("http://{addr}/data"))
                    .header("Accept-Encoding", enc.header_value())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                assert!(
                    resp.header("content-encoding").is_none(),
                    "auto_decompress must strip content-encoding for {enc:?}"
                );
                assert_eq!(resp.text().unwrap(), expected_payload);
            }

            // Raw client with auto_decompress disabled keeps compressed wire bytes.
            if available_encodings().contains(&Encoding::Gzip) {
                let raw_client = Client::with_config(ClientConfig {
                    auto_decompress: false,
                    ..ClientConfig::default()
                });
                let resp = raw_client
                    .get(format!("http://{addr}/data"))
                    .header("Accept-Encoding", "gzip")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.header("content-encoding"), Some("gzip"));
                assert!(resp.body_bytes().len() < expected_payload.len() / 2);
            }

            // Incremental SSE consumption via send_streaming().
            let mut stream_resp = client
                .get(format!("http://{addr}/events"))
                .send_streaming()
                .await
                .unwrap();
            assert_eq!(stream_resp.status(), StatusCode::OK);

            let t0 = Instant::now();
            let first = stream_resp
                .next_chunk()
                .await
                .unwrap()
                .expect("first chunk");
            let first_ms = t0.elapsed().as_millis();
            assert!(
                String::from_utf8_lossy(&first).contains("tick-1"),
                "expected tick-1 in first chunk, got {:?}",
                String::from_utf8_lossy(&first)
            );
            assert!(
                first_ms < 100,
                "first SSE chunk should arrive immediately before stream closes, took {first_ms}ms"
            );

            let mut all = first;
            while let Some(chunk) = stream_resp.next_chunk().await.unwrap() {
                all.extend_from_slice(&chunk);
            }
            let text = String::from_utf8(all).unwrap();
            assert!(text.contains("tick-1"));
            assert!(text.contains("tick-2"));
            assert!(text.contains("tick-3"));
        });

        server.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 2. ReverseProxy live SSE streaming pass-through & disconnect cancellation
// ---------------------------------------------------------------------------

#[test]
fn reverse_proxy_live_sse_streaming_and_disconnect_cancellation() {
    for backend in backends_to_test() {
        let upstream_closed_flag = Arc::new(AtomicBool::new(false));
        let upstream_closed_clone = Arc::clone(&upstream_closed_flag);

        let mut upstream = App::with_config(base_config(backend));
        upstream
            .get("/events", |_| {
                let (tx, resp) = Response::sse(8);
                thread::spawn(move || {
                    for i in 1..=3 {
                        let _ = tx.send(SseEvent::data(format!("proxied-{i}")));
                        thread::sleep(Duration::from_millis(70));
                    }
                });
                resp
            })
            .unwrap();
        upstream
            .get("/infinite", move |_| {
                let flag = Arc::clone(&upstream_closed_clone);
                let (tx, resp) = Response::sse(4);
                thread::spawn(move || {
                    let mut n = 0usize;
                    while tx.send(SseEvent::data(format!("beat-{n}"))).is_ok() {
                        n += 1;
                        thread::sleep(Duration::from_millis(25));
                        if n > 200 {
                            break;
                        }
                    }
                    flag.store(true, Ordering::SeqCst);
                });
                resp
            })
            .unwrap();
        let big_body: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        let big_expected = big_body.clone();
        upstream
            .get("/big", move |_| {
                let data = big_body.clone();
                let mut offset = 0usize;
                Response::ok().stream(move || {
                    if offset >= data.len() {
                        return None;
                    }
                    let end = (offset + 16384).min(data.len());
                    let chunk = data[offset..end].to_vec();
                    offset = end;
                    Some(chunk)
                })
            })
            .unwrap();

        let up_handle = upstream.start_background().unwrap();
        let up_addr = up_handle.addr();

        let mut proxy_app = App::with_config(base_config(backend));
        proxy_app.fallback(ReverseProxy::new(format!("http://{up_addr}")));
        let proxy_handle = proxy_app.start_background().unwrap();
        let proxy_addr = proxy_handle.addr();

        block_on(async {
            let client = Client::new();

            // 1. Live SSE events flow incrementally through ReverseProxy.
            let mut resp = client
                .get(format!("http://{proxy_addr}/events"))
                .send_streaming()
                .await
                .unwrap();
            let t0 = Instant::now();
            let first = resp.next_chunk().await.unwrap().expect("proxied chunk 1");
            let first_ms = t0.elapsed().as_millis();
            assert!(
                String::from_utf8_lossy(&first).contains("proxied-1"),
                "expected proxied-1 immediately, got {:?}",
                String::from_utf8_lossy(&first)
            );
            assert!(
                first_ms < 120,
                "proxied SSE must stream before upstream closes, took {first_ms}ms"
            );
            let mut rest = first;
            while let Some(c) = resp.next_chunk().await.unwrap() {
                rest.extend_from_slice(&c);
            }
            let full = String::from_utf8(rest).unwrap();
            assert!(full.contains("proxied-2") && full.contains("proxied-3"));

            // 2. Large chunked download streams intact.
            let big = client
                .get(format!("http://{proxy_addr}/big"))
                .send()
                .await
                .unwrap();
            assert_eq!(big.status(), StatusCode::OK);
            assert_eq!(big.body_bytes(), big_expected.as_slice());

            // 3. Client disconnect immediately stops upstream producer.
            let mut inf = client
                .get(format!("http://{proxy_addr}/infinite"))
                .send_streaming()
                .await
                .unwrap();
            let beat0 = inf.next_chunk().await.unwrap().expect("beat-0");
            assert!(String::from_utf8_lossy(&beat0).contains("beat-0"));
            drop(inf);

            let wait_start = Instant::now();
            while !upstream_closed_flag.load(Ordering::SeqCst)
                && wait_start.elapsed() < Duration::from_secs(3)
            {
                sleep(Duration::from_millis(20)).await;
            }
            assert!(
                upstream_closed_flag.load(Ordering::SeqCst),
                "dropping downstream SSE client must propagate close to upstream producer"
            );
        });

        proxy_handle.shutdown();
        up_handle.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 3. ReverseProxy bidirectional WebSocket pass-through (ws:// and wss://)
// ---------------------------------------------------------------------------

struct EchoWs;

impl WsHandler for EchoWs {
    fn on_message(&mut self, conn: &mut WsConn<'_>, msg: WsMessage) {
        match msg {
            WsMessage::Text(t) => conn.send_text(&format!("echo:{t}")),
            WsMessage::Binary(mut b) => {
                b.reverse();
                conn.send_binary(&b);
            }
        }
    }
}

#[test]
fn reverse_proxy_bidirectional_websocket_ws_and_wss() {
    let dir = TempDir::new("ferro-prod-ws-proxy");
    let (cert, key) = gen_self_signed(dir.path(), "server");

    for backend in backends_to_test() {
        for use_tls in [false, true] {
            let mut up_cfg = base_config(backend);
            if use_tls {
                up_cfg.tls = Some(TlsConfig::new(&cert, &key));
            }
            let mut upstream = App::with_config(up_cfg);
            upstream
                .get("/health", |_| Response::ok().text("ok"))
                .unwrap();
            upstream
                .ws("/chat", |_req, _protos| Ok(WsAccept::new(EchoWs)))
                .unwrap();
            let up_handle = upstream.start_background().unwrap();
            let up_addr = up_handle.addr();

            let mut proxy_cfg = base_config(backend);
            if use_tls {
                proxy_cfg.tls = Some(TlsConfig::new(&cert, &key));
            }
            let mut proxy_app = App::with_config(proxy_cfg);
            let up_url = if use_tls {
                format!("https://127.0.0.1:{}", up_addr.port())
            } else {
                format!("http://127.0.0.1:{}", up_addr.port())
            };
            proxy_app.fallback(ReverseProxy::new(up_url).insecure_skip_verify(true));
            let proxy_handle = proxy_app.start_background().unwrap();
            let proxy_addr = proxy_handle.addr();

            block_on(async {
                // Regular HTTP traffic through the same ReverseProxy still works.
                let http_client = Client::with_config(ClientConfig {
                    insecure_skip_verify: true,
                    ..ClientConfig::default()
                });
                let http_url = if use_tls {
                    format!("https://127.0.0.1:{}/health", proxy_addr.port())
                } else {
                    format!("http://127.0.0.1:{}/health", proxy_addr.port())
                };
                let health = http_client.get(http_url).send().await.unwrap();
                assert_eq!(health.status(), StatusCode::OK);
                assert_eq!(health.text().unwrap(), "ok");

                // WebSocket traffic upgrades and bridges bidirectionally through ReverseProxy.
                let ws_url = if use_tls {
                    format!("wss://127.0.0.1:{}/chat", proxy_addr.port())
                } else {
                    format!("ws://127.0.0.1:{}/chat", proxy_addr.port())
                };
                let mut ws = WsClient::connect_with_config(
                    &ws_url,
                    WsClientConfig::default().insecure_skip_verify(true),
                )
                .await
                .unwrap();

                ws.send_text("hello-through-proxy").await.unwrap();
                assert_eq!(
                    ws.recv().await.unwrap(),
                    Some(WsMessage::Text("echo:hello-through-proxy".to_owned()))
                );

                // Compressible large text message over bridged WS.
                let big = "ws-bridge-compress-me-".repeat(200);
                ws.send_text(&big).await.unwrap();
                assert_eq!(
                    ws.recv().await.unwrap(),
                    Some(WsMessage::Text(format!("echo:{big}")))
                );

                ws.send_binary(&[1, 2, 3, 4, 5]).await.unwrap();
                assert_eq!(
                    ws.recv().await.unwrap(),
                    Some(WsMessage::Binary(vec![5, 4, 3, 2, 1]))
                );

                ws.close(1000, "done").await.unwrap();
            });

            proxy_handle.shutdown();
            up_handle.shutdown();
        }
    }
}

// ---------------------------------------------------------------------------
// 4. WebSocket permessage-deflate (RFC 7692) + WsClient + RSV1 enforcement
// ---------------------------------------------------------------------------

#[test]
fn websocket_permessage_deflate_and_rsv1_validation() {
    for backend in backends_to_test() {
        let mut app = App::with_config(base_config(backend));
        app.ws("/ws-deflate", |_req, _protos| {
            Ok(WsAccept::new(EchoWs).compress(true))
        })
        .unwrap();
        app.ws("/ws-plain", |_req, _protos| {
            Ok(WsAccept::new(EchoWs).compress(false))
        })
        .unwrap();
        let server = app.start_background().unwrap();
        let addr = server.addr();

        block_on(async {
            // Compressed WS route negotiates permessage-deflate when libz is available.
            let mut ws = WsClient::connect(&format!("ws://{addr}/ws-deflate"))
                .await
                .unwrap();
            if available_encodings().contains(&Encoding::Gzip) {
                assert!(
                    ws.is_compressed(),
                    "expected permessage-deflate negotiation to succeed"
                );
            }
            let big = "permessage-deflate-payload-chunk-".repeat(300);
            ws.send_text(&big).await.unwrap();
            assert_eq!(
                ws.recv().await.unwrap(),
                Some(WsMessage::Text(format!("echo:{big}")))
            );
            ws.close(1000, "bye").await.unwrap();

            // Uncompressed WS route refuses permessage-deflate.
            let mut plain = WsClient::connect(&format!("ws://{addr}/ws-plain"))
                .await
                .unwrap();
            assert!(!plain.is_compressed());
            plain.send_text("plain-hi").await.unwrap();
            assert_eq!(
                plain.recv().await.unwrap(),
                Some(WsMessage::Text("echo:plain-hi".to_owned()))
            );
            plain.close(1000, "bye").await.unwrap();
        });

        // Raw socket check: unnegotiated RSV1=1 MUST be rejected with 1002 Protocol Error.
        let mut raw = TcpStream::connect(addr).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        write!(
            raw,
            "GET /ws-plain HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .unwrap();
        let mut resp = [0u8; 1024];
        let n = loop {
            match raw.read(&mut resp) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                other => break other.unwrap(),
            }
        };
        let head = String::from_utf8_lossy(&resp[..n]);
        assert!(head.contains("101 Switching Protocols"));
        assert!(head.contains(&compute_accept_key(key)));

        // Send masked text frame with RSV1=1 (0xC1) when deflate was NOT negotiated.
        let mask = [0x11, 0x22, 0x33, 0x44];
        let mut payload = b"bad".to_vec();
        apply_mask_in_place(&mut payload, mask);
        let mut frame = vec![0x80 | 0x40 | OP_TEXT, 0x80 | (payload.len() as u8)];
        frame.extend_from_slice(&mask);
        frame.extend_from_slice(&payload);
        raw.write_all(&frame).unwrap();

        let mut close_resp = [0u8; 64];
        let cn = loop {
            match raw.read(&mut close_resp) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                other => break other.unwrap(),
            }
        };
        assert!(cn >= 4, "expected close frame response, got {cn} bytes");
        assert_eq!(close_resp[0] & 0x0F, 0x8); // OP_CLOSE
        let close_code = u16::from_be_bytes([close_resp[2], close_resp[3]]);
        assert_eq!(close_code, 1002);

        server.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 5. HTTP/2 Rapid Reset (CVE-2023-44487) + H2 Streaming Upload (`BodySink`)
// ---------------------------------------------------------------------------

struct ChecksumSink {
    max_allowed: usize,
    total: usize,
    checksum: u32,
}

impl BodySink for ChecksumSink {
    fn on_chunk(&mut self, chunk: &[u8]) -> Result<(), Response> {
        self.total += chunk.len();
        if self.total > self.max_allowed {
            return Err(Response::error_text(StatusCode::PAYLOAD_TOO_LARGE));
        }
        for &b in chunk {
            self.checksum = self.checksum.wrapping_add(u32::from(b));
        }
        Ok(())
    }

    fn on_finish(self: Box<Self>, _trailers: HeaderMap) -> Response {
        Response::ok().text(format!("bytes={} sum={}", self.total, self.checksum))
    }
}

fn read_h2_frame(sock: &mut TcpStream) -> std::io::Result<(FrameHeader, Vec<u8>)> {
    let mut hdr_buf = [0u8; FRAME_HEADER_LEN];
    sock.read_exact(&mut hdr_buf)?;
    let hdr = FrameHeader::parse(&hdr_buf).unwrap();
    let mut payload = vec![0u8; hdr.length];
    if hdr.length > 0 {
        sock.read_exact(&mut payload)?;
    }
    Ok((hdr, payload))
}

#[test]
fn h2_rapid_reset_defense_and_streaming_body_sink_uploads() {
    for backend in backends_to_test() {
        let mut cfg = base_config(backend);
        cfg.h2c_only = true;
        cfg.limits.max_body_bytes = 16 * 1024; // Small 16 KiB global limit.
        cfg.limits.h2_max_rst_per_sec = 15; // Strict rapid-reset threshold for test.

        let mut app = App::with_config(cfg);
        app.get("/ok", |_| Response::ok().text("hi")).unwrap();
        app.post_stream("/upload", 2 * 1024 * 1024, |_req| {
            Ok(Box::new(ChecksumSink {
                max_allowed: 2 * 1024 * 1024,
                total: 0,
                checksum: 0,
            }))
        })
        .unwrap();
        app.post_stream("/upload-reject", 2 * 1024 * 1024, |_req| {
            Ok(Box::new(ChecksumSink {
                max_allowed: 8 * 1024,
                total: 0,
                checksum: 0,
            }))
        })
        .unwrap();

        let server = app.start_background().unwrap();
        let addr = server.addr();

        // Part A: Rapid Reset attack -> server MUST send GOAWAY(ENHANCE_YOUR_CALM) and close.
        {
            let mut sock = TcpStream::connect(addr).unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut wire = Vec::new();
            wire.extend_from_slice(CLIENT_PREFACE);
            write_settings(&[], &mut wire);

            let mut enc = HpackEncoder::new(4096);
            for i in 0..25u32 {
                let sid = 1 + i * 2;
                let mut block = Vec::new();
                enc.begin_block(&mut block);
                enc.encode_lower_header(b":method", b"GET", &mut block);
                enc.encode_lower_header(b":scheme", b"http", &mut block);
                enc.encode_lower_header(b":path", b"/ok", &mut block);
                enc.encode_lower_header(b":authority", b"localhost", &mut block);
                write_headers_block(sid, &block, false, 16384, &mut wire);
                write_rst_stream(sid, ERR_CANCEL, &mut wire);
            }
            sock.write_all(&wire).unwrap();

            let mut saw_enhance_your_calm = false;
            for _ in 0..64 {
                match read_h2_frame(&mut sock) {
                    Ok((hdr, payload)) => {
                        if hdr.frame_type == FRAME_GOAWAY && payload.len() >= 8 {
                            let err_code = u32::from_be_bytes([
                                payload[4], payload[5], payload[6], payload[7],
                            ]);
                            if err_code == ERR_ENHANCE_YOUR_CALM {
                                saw_enhance_your_calm = true;
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
            assert!(
                saw_enhance_your_calm,
                "Rapid Reset flood must trigger GOAWAY(ENHANCE_YOUR_CALM)"
            );
        }

        // Part B: 256 KiB streaming upload over H2 (16x larger than default max_body_bytes!)
        {
            let mut sock = TcpStream::connect(addr).unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut wire = Vec::new();
            wire.extend_from_slice(CLIENT_PREFACE);
            write_settings(&[], &mut wire);
            sock.write_all(&wire).unwrap();

            // Read server's initial SETTINGS and SETTINGS ACK.
            let mut acked = false;
            while !acked {
                let (hdr, _) = read_h2_frame(&mut sock).unwrap();
                if hdr.frame_type == FRAME_SETTINGS && (hdr.flags & FLAG_ACK) == 0 {
                    let mut ack = Vec::new();
                    write_settings_ack(&mut ack);
                    sock.write_all(&ack).unwrap();
                } else if hdr.frame_type == FRAME_SETTINGS && (hdr.flags & FLAG_ACK) != 0 {
                    acked = true;
                }
            }

            let upload_len = 256 * 1024usize;
            let upload_data: Vec<u8> = (0..upload_len).map(|i| (i % 251) as u8).collect();
            let expected_sum: u32 = upload_data
                .iter()
                .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)));

            let mut enc = HpackEncoder::new(4096);
            let mut block = Vec::new();
            enc.begin_block(&mut block);
            enc.encode_lower_header(b":method", b"POST", &mut block);
            enc.encode_lower_header(b":scheme", b"http", &mut block);
            enc.encode_lower_header(b":path", b"/upload", &mut block);
            enc.encode_lower_header(b":authority", b"localhost", &mut block);
            enc.encode_lower_header(
                b"content-length",
                upload_len.to_string().as_bytes(),
                &mut block,
            );
            let mut head_wire = Vec::new();
            write_headers_block(1, &block, false, 16384, &mut head_wire);
            sock.write_all(&head_wire).unwrap();

            // Stream 16 KiB DATA frames while respecting flow-control WINDOW_UPDATEs.
            let mut sent = 0usize;
            let mut send_window = 65_535usize;
            while sent < upload_len {
                while send_window == 0 {
                    let (hdr, payload) = read_h2_frame(&mut sock).unwrap();
                    if hdr.frame_type == FRAME_WINDOW_UPDATE && hdr.stream_id == 1 {
                        let inc =
                            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                                & 0x7FFF_FFFF;
                        send_window += inc as usize;
                    }
                }
                let chunk_len = (upload_len - sent).min(16384).min(send_window);
                let is_last = sent + chunk_len == upload_len;
                let mut df = Vec::new();
                write_data_frame(1, &upload_data[sent..sent + chunk_len], is_last, &mut df);
                sock.write_all(&df).unwrap();
                sent += chunk_len;
                send_window -= chunk_len;
            }

            let mut dec = HpackDecoder::new(4096);
            let mut status = String::new();
            let mut resp_body = Vec::new();
            loop {
                let (hdr, payload) = read_h2_frame(&mut sock).unwrap();
                match hdr.frame_type {
                    FRAME_HEADERS if hdr.stream_id == 1 => {
                        let fields = dec.decode(&payload, 16384, 64).unwrap();
                        for (k, v) in fields {
                            if k == b":status" {
                                status = String::from_utf8(v).unwrap();
                            }
                        }
                        if (hdr.flags & FLAG_END_STREAM) != 0 {
                            break;
                        }
                    }
                    FRAME_DATA if hdr.stream_id == 1 => {
                        resp_body.extend_from_slice(&payload);
                        if (hdr.flags & FLAG_END_STREAM) != 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            assert_eq!(status, "200");
            assert_eq!(
                String::from_utf8(resp_body).unwrap(),
                format!("bytes={upload_len} sum={expected_sum}")
            );

            // Part C: Early rejection inside BodySink::on_chunk sends 413 + RST_STREAM(NO_ERROR).
            let mut block2 = Vec::new();
            enc.begin_block(&mut block2);
            enc.encode_lower_header(b":method", b"POST", &mut block2);
            enc.encode_lower_header(b":scheme", b"http", &mut block2);
            enc.encode_lower_header(b":path", b"/upload-reject", &mut block2);
            enc.encode_lower_header(b":authority", b"localhost", &mut block2);
            let mut req2 = Vec::new();
            write_headers_block(3, &block2, false, 16384, &mut req2);
            write_data_frame(3, &[0x41u8; 12_000], false, &mut req2);
            sock.write_all(&req2).unwrap();

            let mut status2 = String::new();
            let mut saw_rst_no_error = false;
            for _ in 0..16 {
                let (hdr, payload) = read_h2_frame(&mut sock).unwrap();
                if hdr.frame_type == FRAME_HEADERS && hdr.stream_id == 3 {
                    let fields = dec.decode(&payload, 16384, 64).unwrap();
                    for (k, v) in fields {
                        if k == b":status" {
                            status2 = String::from_utf8(v).unwrap();
                        }
                    }
                } else if hdr.frame_type == FRAME_RST_STREAM && hdr.stream_id == 3 {
                    let code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    if code == ERR_NO_ERROR {
                        saw_rst_no_error = true;
                        break;
                    }
                }
            }
            assert_eq!(status2, "413");
            assert!(
                saw_rst_no_error,
                "early BodySink rejection on Open H2 stream must emit RST_STREAM(NO_ERROR)"
            );
        }

        server.shutdown();
    }
}

// ---------------------------------------------------------------------------
// 6. Production middleware: RateLimiter, Metrics (+ /metrics), RequestId
// ---------------------------------------------------------------------------

#[test]
fn production_middleware_rate_limiter_metrics_and_request_id() {
    for backend in backends_to_test() {
        let metrics = Metrics::new();
        let mut app = App::with_config(base_config(backend));
        app.use_middleware(RequestId::new());
        app.use_middleware(metrics.clone());
        app.use_middleware(PanicRecovery);
        app.use_middleware(RateLimiter::new(20.0, 3));

        app.get("/ok", |req| {
            let rid = req
                .extensions()
                .get::<RequestIdValue>()
                .map(|v| v.0.clone())
                .unwrap_or_default();
            Response::ok().text(format!("rid={rid}"))
        })
        .unwrap();

        app.get_async("/async", |req| async move {
            let rid = req
                .extensions()
                .get::<RequestIdValue>()
                .map(|v| v.0.clone())
                .unwrap_or_default();
            sleep(Duration::from_millis(5)).await;
            Response::ok().text(format!("async-rid={rid}"))
        })
        .unwrap();

        app.get("/panic", |_| -> Response {
            panic!("intentional test panic");
        })
        .unwrap();

        app.route_handler(Method::Get, "/metrics", metrics.handler())
            .unwrap();

        let server = app.start_background().unwrap();
        let addr = server.addr();

        block_on(async {
            let client = Client::new();

            // 1. RequestId propagation on sync route + rate limit burst #1.
            let r1 = client
                .get(format!("http://{addr}/ok"))
                .header("X-Request-Id", "trace-abc-123")
                .send()
                .await
                .unwrap();
            assert_eq!(r1.status(), StatusCode::OK);
            assert_eq!(r1.header("x-request-id"), Some("trace-abc-123"));
            assert_eq!(r1.text().unwrap(), "rid=trace-abc-123");
            assert_eq!(r1.header("x-ratelimit-limit"), Some("3"));
            assert_eq!(r1.header("x-ratelimit-remaining"), Some("2"));

            // 2. RequestId auto-generation on async route + burst #2.
            let r2 = client
                .get(format!("http://{addr}/async"))
                .send()
                .await
                .unwrap();
            assert_eq!(r2.status(), StatusCode::OK);
            let gen_id = r2
                .header("x-request-id")
                .expect("auto generated request id");
            assert!(!gen_id.is_empty());
            assert_eq!(r2.text().unwrap(), format!("async-rid={gen_id}"));
            assert_eq!(r2.header("x-ratelimit-remaining"), Some("1"));

            // 3. Panic route (caught by PanicRecovery) + burst #3.
            let r3 = client
                .get(format!("http://{addr}/panic"))
                .send()
                .await
                .unwrap();
            assert_eq!(r3.status(), StatusCode::INTERNAL_SERVER_ERROR);

            // 4. 4th immediate request hits RateLimiter -> 429 + Retry-After!
            let r4 = client
                .get(format!("http://{addr}/ok"))
                .send()
                .await
                .unwrap();
            assert_eq!(r4.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(r4.header("retry-after"), Some("1"));
            assert_eq!(r4.header("x-ratelimit-remaining"), Some("0"));

            // 5. After 80ms refill (20 req/s => >=1.6 tokens), /metrics succeeds!
            sleep(Duration::from_millis(80)).await;
            let prom = client
                .get(format!("http://{addr}/metrics"))
                .send()
                .await
                .unwrap();
            assert_eq!(prom.status(), StatusCode::OK);
            assert!(prom
                .header("content-type")
                .unwrap_or("")
                .starts_with("text/plain; version=0.0.4"));
            let body = prom.text().unwrap();
            assert!(body.contains("ferro_http_requests_total 4"), "got:\n{body}");
            assert!(
                body.contains("ferro_http_responses_total{class=\"2xx\"} 2"),
                "got:\n{body}"
            );
            assert!(
                body.contains("ferro_http_responses_total{class=\"4xx\"} 1"),
                "got:\n{body}"
            );
            assert!(
                body.contains("ferro_http_responses_total{class=\"5xx\"} 1"),
                "got:\n{body}"
            );
            assert!(
                body.contains("ferro_http_request_duration_seconds_count 4"),
                "got:\n{body}"
            );

            // After /metrics completes, snapshot must show in_flight == 0 (no leaks from panic).
            let snap = metrics.snapshot();
            assert_eq!(snap.in_flight, 0);
            assert_eq!(snap.requests_total, 5);
        });

        server.shutdown();
    }
}

#[test]
fn worker_survives_uncaught_handler_panic_without_panic_recovery() {
    for backend in backends_to_test() {
        // Deliberately 1 worker and NO PanicRecovery middleware: an uncaught panic must return
        // 500 without terminating the worker thread.
        let mut cfg = base_config(backend);
        cfg.scaling.min_workers = 1;
        cfg.scaling.max_workers = 1;
        let mut app = App::with_config(cfg);
        app.get("/panic-sync", |_| -> Response {
            panic!("uncaught sync handler panic");
        })
        .unwrap();
        app.get_async::<_, _, Response>("/panic-async", |_| async move {
            sleep(Duration::from_millis(5)).await;
            panic!("uncaught async handler panic");
        })
        .unwrap();
        app.get("/ok", |_| "still-alive").unwrap();

        let server = app.start_background().unwrap();
        let addr = server.addr();

        block_on(async {
            let client = Client::new();

            let r1 = client
                .get(format!("http://{addr}/panic-sync"))
                .timeout(Duration::from_secs(3))
                .send()
                .await
                .expect("panicking sync handler must return 500, not hang");
            assert_eq!(r1.status(), StatusCode::INTERNAL_SERVER_ERROR);

            let r2 = client
                .get(format!("http://{addr}/ok"))
                .timeout(Duration::from_secs(3))
                .send()
                .await
                .expect("worker must remain alive after sync panic");
            assert_eq!(r2.status(), StatusCode::OK);
            assert_eq!(r2.text().unwrap(), "still-alive");

            let r3 = client
                .get(format!("http://{addr}/panic-async"))
                .timeout(Duration::from_secs(3))
                .send()
                .await
                .expect("panicking async handler must return 500, not hang");
            assert_eq!(r3.status(), StatusCode::INTERNAL_SERVER_ERROR);

            let r4 = client
                .get(format!("http://{addr}/ok"))
                .timeout(Duration::from_secs(3))
                .send()
                .await
                .expect("worker must remain alive after async panic");
            assert_eq!(r4.status(), StatusCode::OK);
            assert_eq!(r4.text().unwrap(), "still-alive");
        });

        server.shutdown();
    }
}
