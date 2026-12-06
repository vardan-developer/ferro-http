#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ferro_http::{
    App, Backend, BodyStream, HeaderMap, Response, ServerConfig, ServerHandle, TlsConfig,
    TlsVersion,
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

    fn path(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn generate_self_signed_cert(dir: &TempDir) -> (PathBuf, PathBuf) {
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    let status = Command::new("openssl")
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
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("openssl CLI must be installed");
    assert!(status.success(), "openssl cert generation failed");
    (cert, key)
}

struct TrailerStream {
    chunks: Vec<Vec<u8>>,
    idx: usize,
}

impl BodyStream for TrailerStream {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        if self.idx < self.chunks.len() {
            let c = self.chunks[self.idx].clone();
            self.idx += 1;
            Some(c)
        } else {
            None
        }
    }

    fn trailers(&mut self) -> Option<HeaderMap> {
        let mut h = HeaderMap::new();
        h.append("x-h2-trailer", "passed");
        Some(h)
    }
}

fn start_h2_server(
    backend: Backend,
    dir: &TempDir,
    tls: Option<TlsConfig>,
    h2c_only: bool,
) -> ServerHandle {
    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend,
        tls,
        h2c_only,
        ..ServerConfig::default()
    };
    cfg.scaling.min_workers = 2;
    cfg.scaling.max_workers = 2;

    let mut app = App::with_config(cfg);
    app.get("/", |req| {
        Response::ok().text(format!(
            "ver={} tls={} alpn={}",
            req.version(),
            req.is_tls(),
            req.alpn().unwrap_or("none")
        ))
    })
    .unwrap();
    app.post("/", |mut req| Response::ok().bytes(req.take_body()))
        .unwrap();
    app.post("/echo", |mut req| Response::ok().bytes(req.take_body()))
        .unwrap();
    app.get("/cookie", |req| {
        Response::ok().text(format!(
            "a={} b={}",
            req.cookie("a").unwrap_or(""),
            req.cookie("b").unwrap_or("")
        ))
    })
    .unwrap();
    app.get("/hints", |_| {
        Response::ok()
            .early_hint("link", "</app.css>; rel=preload; as=style")
            .text("with-early-hints")
    })
    .unwrap();
    app.get("/stream", |_| {
        Response::ok()
            .header("trailer", "x-h2-trailer")
            .stream(TrailerStream {
                chunks: vec![b"h2-part-1-".to_vec(), b"h2-part-2".to_vec()],
                idx: 0,
            })
    })
    .unwrap();
    app.get_blocking("/slow", |req| {
        let ms: u64 = req
            .query_param("ms")
            .and_then(|s| s.parse().ok())
            .unwrap_or(40);
        std::thread::sleep(Duration::from_millis(ms));
        Response::ok().text(format!("slow-done-{ms}"))
    })
    .unwrap();
    app.mount_static("/files", dir.path()).unwrap();

    app.start_background().unwrap()
}

fn find_h2spec() -> Option<PathBuf> {
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join(".local/bin/h2spec");
        if p.exists() {
            return Some(p);
        }
    }
    let status = Command::new("which")
        .arg("h2spec")
        .stdout(std::process::Stdio::piped())
        .output()
        .ok()?;
    if status.status.success() {
        let s = String::from_utf8_lossy(&status.stdout).trim().to_owned();
        if !s.is_empty() {
            return Some(PathBuf::from(s));
        }
    }
    None
}

fn run_h2_suite(backend: Backend) {
    let dir = TempDir::new("ferro-h2-test");
    let (cert, key) = generate_self_signed_cert(&dir);

    let big_file = dir.path().join("big.bin");
    let big_bytes: Vec<u8> = (0..(1024 * 1024usize))
        .map(|i| ((i * 19 + 7) % 251) as u8)
        .collect();
    fs::write(&big_file, &big_bytes).unwrap();

    // 1. Cleartext dual-mode HTTP/1.1 + h2c prior-knowledge server.
    let dual_server = start_h2_server(backend, &dir, None, false);
    let dual_port = dual_server.addr().port();

    // 2. Cleartext h2c-only server (for full 147/147 cleartext h2spec including invalid preface).
    let h2c_server = start_h2_server(backend, &dir, None, true);
    let h2c_port = h2c_server.addr().port();

    // 3. TLS 1.3 + ALPN h2 / http/1.1 server.
    let tls_cfg = TlsConfig::new(&cert, &key)
        .min_version(TlsVersion::Tls13)
        .alpn(["h2", "http/1.1"]);
    let h2_server = start_h2_server(backend, &dir, Some(tls_cfg), false);
    let h2_port = h2_server.addr().port();

    // (a) curl --http2 over TLS 1.3 ALPN h2: GET, 128 KiB POST echo, 1 MiB static file, 103 Early Hints, stream, offload.
    let mut cmd = Command::new("curl");
    cmd.args(["-sS", "-k", "--http2"]);
    #[cfg(target_os = "linux")]
    cmd.arg("--tlsv1.3");
    let get_out = cmd
        .args(["-D", "-", &format!("https://127.0.0.1:{h2_port}/")])
        .output()
        .expect("curl GET h2");
    assert!(
        get_out.status.success(),
        "curl h2 GET failed: {}",
        String::from_utf8_lossy(&get_out.stderr)
    );
    let get_str = String::from_utf8_lossy(&get_out.stdout);
    assert!(get_str.starts_with("HTTP/2 200"), "got:\n{get_str}");
    assert!(
        get_str.contains("ver=HTTP/2.0 tls=true alpn=h2"),
        "got:\n{get_str}"
    );

    // 128 KiB POST echo over HTTP/2 (exercises flow-control WINDOW_UPDATE replenishment!).
    let post_payload = dir.path().join("post128k.bin");
    let post_bytes: Vec<u8> = (0..(128 * 1024usize)).map(|i| (i % 251) as u8).collect();
    fs::write(&post_payload, &post_bytes).unwrap();
    let post_out = Command::new("curl")
        .args([
            "-sS",
            "-k",
            "--http2",
            "--data-binary",
            &format!("@{}", post_payload.display()),
            &format!("https://127.0.0.1:{h2_port}/echo"),
        ])
        .output()
        .expect("curl POST h2");
    assert!(post_out.status.success());
    assert_eq!(post_out.stdout, post_bytes);

    // 1 MiB static file download over HTTP/2 (exercises outbound flow control + chunking).
    let file_out = Command::new("curl")
        .args([
            "-sS",
            "-k",
            "--http2",
            &format!("https://127.0.0.1:{h2_port}/files/big.bin"),
        ])
        .output()
        .expect("curl 1MiB file h2");
    assert!(file_out.status.success());
    assert_eq!(file_out.stdout.len(), big_bytes.len());
    assert_eq!(file_out.stdout, big_bytes);

    // 103 Early Hints + streamed body + blocking offload over HTTP/2.
    let hints_out = Command::new("curl")
        .args([
            "-sS",
            "-k",
            "--http2",
            "-D",
            "-",
            &format!("https://127.0.0.1:{h2_port}/hints"),
        ])
        .output()
        .expect("curl hints h2");
    assert!(hints_out.status.success());
    let hints_str = String::from_utf8_lossy(&hints_out.stdout);
    assert!(
        hints_str.contains("HTTP/2 103"),
        "missing 103:\n{hints_str}"
    );
    assert!(hints_str.contains("with-early-hints"), "got:\n{hints_str}");

    let stream_out = Command::new("curl")
        .args([
            "-sS",
            "-k",
            "--http2",
            &format!("https://127.0.0.1:{h2_port}/stream"),
        ])
        .output()
        .expect("curl stream h2");
    assert!(stream_out.status.success());
    assert_eq!(stream_out.stdout, b"h2-part-1-h2-part-2");

    let slow_out = Command::new("curl")
        .args([
            "-sS",
            "-k",
            "--http2",
            &format!("https://127.0.0.1:{h2_port}/slow?ms=20"),
        ])
        .output()
        .expect("curl offload h2");
    assert!(slow_out.status.success());
    assert_eq!(slow_out.stdout, b"slow-done-20");

    // (b) curl --http2-prior-knowledge AND --http1.1 on the SAME cleartext dual-mode port!
    let h2c_out = Command::new("curl")
        .args([
            "-sS",
            "--http2-prior-knowledge",
            "-H",
            "Cookie: a=1",
            "-H",
            "Cookie: b=2",
            &format!("http://127.0.0.1:{dual_port}/cookie"),
        ])
        .output()
        .expect("curl h2c");
    assert!(h2c_out.status.success());
    assert_eq!(h2c_out.stdout, b"a=1 b=2");

    let dual_h1 = Command::new("curl")
        .args([
            "-sS",
            "--http1.1",
            &format!("http://127.0.0.1:{dual_port}/"),
        ])
        .output()
        .expect("curl dual h1");
    assert!(dual_h1.status.success());
    assert_eq!(dual_h1.stdout, b"ver=HTTP/1.1 tls=false alpn=none");

    // Verify HTTP/1.1 fallback still works on the TLS ALPN h2/http1.1 port too!
    let h1_out = Command::new("curl")
        .args([
            "-sS",
            "-k",
            "--http1.1",
            &format!("https://127.0.0.1:{h2_port}/"),
        ])
        .output()
        .expect("curl h1 fallback");
    assert!(h1_out.status.success());
    assert_eq!(h1_out.stdout, b"ver=HTTP/1.1 tls=true alpn=http/1.1");

    // (c) nghttp multiplexed streams (including trailers verification and concurrent blocking + fast streams).
    if Command::new("nghttp")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok()
    {
        let ng_out = Command::new("nghttp")
            .args([
                "-v",
                "-m",
                "4",
                &format!("https://127.0.0.1:{h2_port}/stream"),
                &format!("https://127.0.0.1:{h2_port}/slow?ms=15"),
                &format!("https://127.0.0.1:{h2_port}/"),
            ])
            .output()
            .expect("nghttp multiplexed");
        assert!(
            ng_out.status.success(),
            "nghttp failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&ng_out.stdout),
            String::from_utf8_lossy(&ng_out.stderr)
        );
        let ng_str = String::from_utf8_lossy(&ng_out.stdout);
        assert!(
            ng_str.contains("x-h2-trailer: passed"),
            "missing trailer in nghttp:\n{ng_str}"
        );
        assert!(ng_str.contains("slow-done-15"), "missing offload result");
    }

    // (d) Official h2spec RFC 7540/9113 + HPACK strict conformance suite on BOTH h2c and TLS h2!
    if let Some(h2spec) = find_h2spec() {
        let spec_h2c = Command::new(&h2spec)
            .args([
                "-h",
                "127.0.0.1",
                "-p",
                &h2c_port.to_string(),
                "-o",
                "5",
                "--strict",
            ])
            .output()
            .expect("run h2spec h2c");
        assert!(
            spec_h2c.status.success(),
            "h2spec h2c ({backend:?}) failed:\n{}\n{}",
            String::from_utf8_lossy(&spec_h2c.stdout),
            String::from_utf8_lossy(&spec_h2c.stderr)
        );

        let spec_tls = Command::new(&h2spec)
            .args([
                "-h",
                "127.0.0.1",
                "-p",
                &h2_port.to_string(),
                "-t",
                "-k",
                "-o",
                "5",
                "--strict",
            ])
            .output()
            .expect("run h2spec tls");
        assert!(
            spec_tls.status.success(),
            "h2spec tls ({backend:?}) failed:\n{}\n{}",
            String::from_utf8_lossy(&spec_tls.stdout),
            String::from_utf8_lossy(&spec_tls.stderr)
        );
    }

    h2_server.shutdown();
    h2c_server.shutdown();
    dual_server.shutdown();
}

#[cfg(target_os = "linux")]
#[test]
fn h2_and_h2spec_conformance_io_uring() {
    run_h2_suite(Backend::IoUring);
}

#[cfg(target_os = "linux")]
#[test]
fn h2_and_h2spec_conformance_epoll() {
    run_h2_suite(Backend::Epoll);
}

#[cfg(target_os = "macos")]
#[test]
fn h2_and_h2spec_conformance_kqueue() {
    run_h2_suite(Backend::Kqueue);
}
