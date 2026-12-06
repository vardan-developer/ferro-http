#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ferro_http::protocol::h3::frame::{
    parse_h3_frame, parse_h3_settings, write_h3_settings, H3FrameParse, H3_FRAME_SETTINGS,
    H3_SETTINGS_ERROR, H3_SETTINGS_MAX_FIELD_SECTION_SIZE, H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY,
};
use ferro_http::protocol::h3::qpack::{
    decode_qpack_block, encode_qpack_headers, QpackError, QPACK_STATIC_TABLE,
};
use ferro_http::protocol::h3::varint::{decode_varint, encode_varint, MAX_VARINT};
use ferro_http::{
    block_on, quic_is_available, sleep, App, Backend, Client, ClientConfig, Compression, H3Client,
    HeaderMap, JsonValue, Method, Response, ServerConfig, StatusCode, TlsConfig,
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

fn gen_ca_and_leaf(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let ca_cert = dir.join("ca.crt");
    let ca_key = dir.join("ca.key");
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
        "/CN=FerroH3TestCA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);

    let leaf_key = dir.join("leaf.key");
    let leaf_csr = dir.join("leaf.csr");
    let leaf_cert = dir.join("leaf.crt");
    let ext_file = dir.join("leaf.ext");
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
        "/CN=localhost",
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

fn curl_supports_http3() -> bool {
    Command::new("curl")
        .arg("--version")
        .output()
        .map(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).contains("HTTP3")
        })
        .unwrap_or(false)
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

// ---------------------------------------------------------------------------
// 1. Pure-Rust QUIC varint, QPACK (99 static entries + Huffman), RFC 9114 framing
// ---------------------------------------------------------------------------

#[test]
fn h3_varint_qpack_and_frame_codec_vectors() {
    // RFC 9000 §16 boundary values.
    let cases = [
        (0u64, 1usize),
        (37, 1),
        (63, 1),
        (64, 2),
        (15293, 2),
        (16383, 2),
        (16384, 4),
        (494_878_333, 4),
        (1_073_741_823, 4),
        (1_073_741_824, 8),
        (151_288_809_941_952_652, 8),
        (MAX_VARINT, 8),
    ];
    for (val, expected_len) in cases {
        let mut buf = Vec::new();
        encode_varint(val, &mut buf);
        assert_eq!(buf.len(), expected_len, "varint length mismatch for {val}");
        assert_eq!(decode_varint(&buf), Some((val, expected_len)));
        if expected_len > 1 {
            assert_eq!(decode_varint(&buf[..expected_len - 1]), None);
        }
    }

    // QPACK RFC 9204 round-trip across ALL 99 static entries + custom headers + Huffman strings.
    let mut headers: Vec<(&[u8], &[u8])> = QPACK_STATIC_TABLE.to_vec();
    headers.push((b"x-custom-h3", b"hello-world-from-ferro-http-qpack"));
    headers.push((b":path", b"/api/v3/items?filter=active&sort=desc"));
    headers.push((b":authority", b"localhost:8443"));

    let mut block = Vec::new();
    encode_qpack_headers(&headers, &mut block);
    let decoded = decode_qpack_block(&block, 64 * 1024, 256).unwrap();
    assert_eq!(decoded.len(), headers.len());
    for ((en, ev), (dn, dv)) in headers.iter().zip(decoded.iter()) {
        assert_eq!(*en, dn.as_slice());
        assert_eq!(*ev, dv.as_slice());
    }

    // Non-zero Required Insert Count must fail cleanly when dynamic table capacity = 0.
    assert_eq!(
        decode_qpack_block(&[0x01, 0x00], 4096, 64),
        Err(QpackError::DecompressionFailed)
    );

    // RFC 9114 SETTINGS validation: valid passes, reserved H2 setting (0x02..=0x05) fails with H3_SETTINGS_ERROR.
    let mut frame = Vec::new();
    write_h3_settings(
        &[
            (H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY, 0),
            (H3_SETTINGS_MAX_FIELD_SECTION_SIZE, 16384),
        ],
        &mut frame,
    );
    match parse_h3_frame(&frame, 4096) {
        H3FrameParse::Frame {
            frame_type,
            payload,
            consumed,
        } => {
            assert_eq!(frame_type, H3_FRAME_SETTINGS);
            assert_eq!(consumed, frame.len());
            let parsed = parse_h3_settings(payload).unwrap();
            assert_eq!(parsed.len(), 2);
        }
        other => panic!("unexpected frame parse: {other:?}"),
    }

    let mut bad_settings = Vec::new();
    write_h3_settings(&[(0x02, 0)], &mut bad_settings);
    if let H3FrameParse::Frame { payload, .. } = parse_h3_frame(&bad_settings, 4096) {
        assert_eq!(parse_h3_settings(payload), Err(H3_SETTINGS_ERROR));
    } else {
        panic!("expected settings frame");
    }
}

// ---------------------------------------------------------------------------
// 2. Live HTTP/3 Server + Native Client + Multiplexing + CA Verify + Alt-Svc
// ---------------------------------------------------------------------------

#[test]
fn http3_live_server_client_multiplexing_and_curl_interop() {
    assert!(
        quic_is_available(),
        "OpenSSL 3.5+ QUIC must be available on test host"
    );

    let dir = TempDir::new("ferro-h3-test");
    let (ca_cert, leaf_cert, leaf_key) = gen_ca_and_leaf(dir.path());

    let static_dir = dir.path().join("static");
    fs::create_dir_all(&static_dir).unwrap();
    fs::write(static_dir.join("hello.txt"), "hello-static-over-http3\n").unwrap();

    for backend in backends_to_test() {
        let mut cfg = ServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            backend,
            tls: Some(TlsConfig::new(&leaf_cert, &leaf_key)),
            http3: true,
            ..ServerConfig::default()
        };
        cfg.scaling.min_workers = 1;
        cfg.scaling.max_workers = 2;
        cfg.timeouts.shutdown_drain = Duration::from_secs(2);

        let mut app = App::with_config(cfg);
        app.use_middleware(Compression::new());

        app.get("/hello", |req| {
            let ver = req.version().as_str();
            let alpn = req.alpn().unwrap_or("none");
            Response::ok()
                .header("X-Proto", ver)
                .header("X-Alpn", alpn)
                .text(format!("hello over {ver} ({alpn})"))
        })
        .unwrap();

        app.post("/echo", |req| {
            let body = req.body_bytes().to_vec();
            Response::ok()
                .header("X-Version", req.version().as_str())
                .bytes(body)
        })
        .unwrap();

        app.post("/json", |req| {
            let val = req.json().unwrap();
            let mut resp = JsonValue::object();
            resp.insert("ok", true);
            resp.insert("version", req.version().as_str());
            resp.insert("echo", val);
            Response::ok().json(&JsonValue::from(resp))
        })
        .unwrap();

        app.get_async("/async", |req| async move {
            let id = req.query_param("id").unwrap_or_else(|| "0".to_owned());
            sleep(Duration::from_millis(20)).await;
            Response::ok().text(format!("async-h3-{id}"))
        })
        .unwrap();

        app.get_blocking("/blocking", |_| {
            std::thread::sleep(Duration::from_millis(10));
            Response::ok().text("blocking-h3-ok")
        })
        .unwrap();

        app.get("/stream", |_| {
            let mut i = 0u32;
            Response::ok()
                .set_header("Content-Type", "text/plain")
                .stream(move || {
                    if i >= 5 {
                        return None;
                    }
                    i += 1;
                    Some(format!("chunk-{i}\n").into_bytes())
                })
        })
        .unwrap();

        let compressible = "http3-compressible-payload-0123456789abcdef\n".repeat(120);
        let expected_compressible = compressible.clone();
        app.get("/big-text", move |_| {
            Response::ok().text(compressible.clone())
        })
        .unwrap();

        app.mount_static("/static", &static_dir).unwrap();

        let server = app.start_background().unwrap();
        let tcp_addr = server.addr();
        let h3_addr = server.http3_addr().expect("HTTP/3 UDP address must be bound");

        block_on(async {
            // 1. TCP HTTPS response MUST advertise `Alt-Svc: h3=":<h3_port>"; ma=86400`.
            let ca_client = Client::with_config(ClientConfig {
                ca_pem: Some(ca_cert.clone()),
                insecure_skip_verify: false,
                ..ClientConfig::default()
            });
            let tcp_resp = ca_client
                .get(format!("https://localhost:{}/hello", tcp_addr.port()))
                .send()
                .await
                .unwrap();
            assert_eq!(tcp_resp.status(), StatusCode::OK);
            assert_eq!(
                tcp_resp.header("alt-svc"),
                Some(format!("h3=\":{}\"; ma=86400", h3_addr.port()).as_str())
            );

            // 2. Native HTTP/3 client with REAL CA verification (`localhost` + CA cert)!
            let h3_resp = ca_client
                .get_h3(format!("https://localhost:{}/hello", h3_addr.port()))
                .send()
                .await
                .unwrap();
            assert_eq!(h3_resp.status(), StatusCode::OK);
            assert_eq!(h3_resp.header("x-proto"), Some("HTTP/3.0"));
            assert_eq!(h3_resp.header("x-alpn"), Some("h3"));
            assert_eq!(h3_resp.text().unwrap(), "hello over HTTP/3.0 (h3)");
            assert!(
                h3_resp.header("alt-svc").is_none(),
                "HTTP/3 responses do not need to re-advertise Alt-Svc"
            );

            // 3. Untrusted CA must fail verification when insecure_skip_verify == false.
            let untrusted_client = Client::with_config(ClientConfig {
                insecure_skip_verify: false,
                timeout: Duration::from_secs(3),
                ..ClientConfig::default()
            });
            let bad_res = untrusted_client
                .get_h3(format!("https://localhost:{}/hello", h3_addr.port()))
                .send()
                .await;
            assert!(bad_res.is_err(), "untrusted self-signed CA must fail QUIC verify");

            // 4. POST JSON + auto-decompression + async + blocking + stream + static file over HTTP/3.
            let mut req_json = JsonValue::object();
            req_json.insert("hello", "quic");
            let jresp = ca_client
                .post_h3(format!("https://localhost:{}/json", h3_addr.port()))
                .json(&JsonValue::from(req_json))
                .send()
                .await
                .unwrap();
            assert_eq!(jresp.status(), StatusCode::OK);
            let parsed = jresp.json().unwrap();
            assert_eq!(parsed.get("ok").and_then(JsonValue::as_bool), Some(true));
            assert_eq!(
                parsed.get("version").and_then(JsonValue::as_str),
                Some("HTTP/3.0")
            );

            let comp_resp = ca_client
                .get_h3(format!("https://localhost:{}/big-text", h3_addr.port()))
                .send()
                .await
                .unwrap();
            assert_eq!(comp_resp.status(), StatusCode::OK);
            assert_eq!(comp_resp.text().unwrap(), expected_compressible);

            let async_resp = ca_client
                .get_h3(format!("https://localhost:{}/async?id=42", h3_addr.port()))
                .send()
                .await
                .unwrap();
            assert_eq!(async_resp.text().unwrap(), "async-h3-42");

            let blocking_resp = ca_client
                .get_h3(format!("https://localhost:{}/blocking", h3_addr.port()))
                .send()
                .await
                .unwrap();
            assert_eq!(blocking_resp.text().unwrap(), "blocking-h3-ok");

            let stream_resp = ca_client
                .get_h3(format!("https://localhost:{}/stream", h3_addr.port()))
                .send()
                .await
                .unwrap();
            assert_eq!(
                stream_resp.text().unwrap(),
                "chunk-1\nchunk-2\nchunk-3\nchunk-4\nchunk-5\n"
            );

            let file_resp = ca_client
                .get_h3(format!(
                    "https://localhost:{}/static/hello.txt",
                    h3_addr.port()
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(file_resp.status(), StatusCode::OK);
            assert_eq!(file_resp.text().unwrap(), "hello-static-over-http3\n");

            let not_found = ca_client
                .get_h3(format!("https://localhost:{}/missing", h3_addr.port()))
                .send()
                .await
                .unwrap();
            assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
        });

        // 5. True QUIC stream multiplexing: 12 concurrent requests on ONE H3Client connection!
        {
            let mut mux = H3Client::connect(
                h3_addr,
                "localhost",
                Some(ca_cert.clone()),
                false,
                Duration::from_secs(10),
            )
            .unwrap();
            let empty_hdrs = HeaderMap::new();
            let payload_64k: Vec<u8> = (0..(64 * 1024)).map(|i| (i % 251) as u8).collect();
            let paths: Vec<String> = (0..10).map(|i| format!("/async?id={i}")).collect();
            let mut batch: Vec<(&Method, &str, &HeaderMap, &[u8])> = Vec::new();
            for p in &paths {
                batch.push((&Method::Get, p.as_str(), &empty_hdrs, &[]));
            }
            batch.push((&Method::Post, "/echo", &empty_hdrs, &payload_64k));
            batch.push((&Method::Get, "/hello", &empty_hdrs, &[]));

            let results = mux.request_batch_sync(&batch).unwrap();
            assert_eq!(results.len(), 12);
            for (i, (st, _, body)) in results[..10].iter().enumerate() {
                assert_eq!(*st, StatusCode::OK);
                assert_eq!(body.as_slice(), format!("async-h3-{i}").as_bytes());
            }
            assert_eq!(results[10].0, StatusCode::OK);
            assert_eq!(results[10].2, payload_64k);
            assert_eq!(results[11].0, StatusCode::OK);
            assert_eq!(results[11].2, b"hello over HTTP/3.0 (h3)");
        }

        // 6. Real `curl --http3-only` interop (ngtcp2 + nghttp3) when supported (e.g. Linux fedora-vm)!
        #[cfg(target_os = "linux")]
        assert!(
            curl_supports_http3(),
            "expected curl with HTTP3 (ngtcp2 + nghttp3) on Linux test host"
        );
        if curl_supports_http3() {
            let ca_str = ca_cert.to_str().unwrap();
            let port = h3_addr.port();

            // 6a. GET /hello — also assert curl reports HTTP version "3"
            let out = Command::new("curl")
                .args([
                    "--silent",
                    "--show-error",
                    "--http3-only",
                    "--cacert",
                    ca_str,
                    "--resolve",
                    &format!("localhost:{port}:127.0.0.1"),
                    "-w",
                    "|v=%{http_version}",
                    &format!("https://localhost:{port}/hello"),
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "curl --http3-only GET failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(out.stdout, b"hello over HTTP/3.0 (h3)|v=3");

            // 6b. POST 64 KiB binary echo
            let bin_path = dir.path().join("echo64k.bin");
            let bin_data: Vec<u8> = (0..(64 * 1024)).map(|i| ((i * 31) % 256) as u8).collect();
            fs::write(&bin_path, &bin_data).unwrap();
            let out = Command::new("curl")
                .args([
                    "--silent",
                    "--show-error",
                    "--http3-only",
                    "--cacert",
                    ca_str,
                    "--resolve",
                    &format!("localhost:{port}:127.0.0.1"),
                    "-X",
                    "POST",
                    "--data-binary",
                    &format!("@{}", bin_path.display()),
                    &format!("https://localhost:{port}/echo"),
                ])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "curl --http3-only POST 64k failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(out.stdout, bin_data);

            // 6c. Compressed response + streaming response + static file via curl --http3-only
            let out = Command::new("curl")
                .args([
                    "--silent",
                    "--show-error",
                    "--http3-only",
                    "--compressed",
                    "--cacert",
                    ca_str,
                    "--resolve",
                    &format!("localhost:{port}:127.0.0.1"),
                    &format!("https://localhost:{port}/big-text"),
                ])
                .output()
                .unwrap();
            assert!(out.status.success());
            assert_eq!(String::from_utf8(out.stdout).unwrap(), expected_compressible);

            let out = Command::new("curl")
                .args([
                    "--silent",
                    "--show-error",
                    "--http3-only",
                    "--cacert",
                    ca_str,
                    "--resolve",
                    &format!("localhost:{port}:127.0.0.1"),
                    &format!("https://localhost:{port}/stream"),
                ])
                .output()
                .unwrap();
            assert!(out.status.success());
            assert_eq!(out.stdout, b"chunk-1\nchunk-2\nchunk-3\nchunk-4\nchunk-5\n");

            let out = Command::new("curl")
                .args([
                    "--silent",
                    "--show-error",
                    "--http3-only",
                    "--cacert",
                    ca_str,
                    "--resolve",
                    &format!("localhost:{port}:127.0.0.1"),
                    &format!("https://localhost:{port}/static/hello.txt"),
                ])
                .output()
                .unwrap();
            assert!(out.status.success());
            assert_eq!(out.stdout, b"hello-static-over-http3\n");

            // 6d. Parallel multiplexed curl --http3-only requests!
            let mut args = vec![
                "--silent".to_owned(),
                "--show-error".to_owned(),
                "--http3-only".to_owned(),
                "--parallel".to_owned(),
                "--cacert".to_owned(),
                ca_str.to_owned(),
                "--resolve".to_owned(),
                format!("localhost:{port}:127.0.0.1"),
            ];
            for i in 0..8 {
                args.push(format!("https://localhost:{port}/async?id={i}"));
            }
            let out = Command::new("curl").args(&args).output().unwrap();
            assert!(
                out.status.success(),
                "curl --http3-only --parallel failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let combined = String::from_utf8(out.stdout).unwrap();
            for i in 0..8 {
                assert!(
                    combined.contains(&format!("async-h3-{i}")),
                    "missing async-h3-{i} in parallel curl output: {combined}"
                );
            }
        }

        server.shutdown();
    }
}
