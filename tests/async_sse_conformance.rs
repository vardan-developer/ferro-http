#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ferro_http::{
    async_channel, sleep, spawn_blocking, yield_now, App, Backend, Cors, PanicRecovery, Response,
    ServerConfig, ServerHandle, SseEvent, SseSender, TlsConfig, TlsVersion,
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
        .expect("openssl CLI required");
    assert!(status.success());
    (cert, key)
}

fn read_all_retry(stream: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => panic!("read error: {e}"),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn start_async_sse_server(
    backend: Backend,
    tls: Option<TlsConfig>,
    disconnect_seen: Arc<AtomicBool>,
    live_sender_slot: Arc<Mutex<Option<SseSender>>>,
) -> ServerHandle {
    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend,
        tls,
        ..ServerConfig::default()
    };
    cfg.scaling.min_workers = 2;
    cfg.scaling.max_workers = 2;

    let mut app = App::with_config(cfg);
    app.use_middleware(PanicRecovery);
    app.use_middleware(Cors::permissive());
    app.use_async_middleware(|req, next| async move {
        let resp = next.run(req).await;
        resp.header("X-Async-Layer", "active")
    });

    app.get_async("/delay/:ms", |req| async move {
        let ms: u64 = req.param("ms").and_then(|s| s.parse().ok()).unwrap_or(50);
        sleep(Duration::from_millis(ms)).await;
        Response::ok().text(format!("slept:{ms}:{}", req.version()))
    })
    .unwrap();

    app.get_async("/pipeline", |_req| async move {
        yield_now().await;
        let (tx, rx) = async_channel::<u32>(4);
        let bg = spawn_blocking(move || {
            for i in 1..=3 {
                let _ = tx.try_send(i * 10);
            }
            "bg-ok"
        });
        let mut sum = 0u32;
        while let Some(v) = rx.recv().await {
            sum += v;
        }
        let tag = bg.await.unwrap();
        Response::ok().text(format!("{tag}:{sum}"))
    })
    .unwrap();

    app.get_async::<_, _, Response>("/panic-async", |_req| async move {
        sleep(Duration::from_millis(5)).await;
        panic!("simulated async panic");
    })
    .unwrap();

    // Push-based SSE ticker emitting 4 structured events from a background producer.
    app.get("/sse/ticks", |req| {
        let tag = req.query_param("tag").unwrap_or_else(|| "a".to_owned());
        let (tx, resp) = Response::sse(8);
        thread::spawn(move || {
            let _ = tx.comment("ready");
            for i in 1..=4 {
                if tx.is_closed() {
                    break;
                }
                let ev = SseEvent::data(format!("{tag}-line1\n{tag}-line2-{i}"))
                    .event("tick")
                    .id(i.to_string());
                if tx.send(ev).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(12));
            }
            tx.close();
        });
        resp
    })
    .unwrap();

    // SSE endpoint that stays open until client disconnects, setting `disconnect_seen`.
    app.get("/sse/watch-disconnect", move |_req| {
        let (tx, resp) = Response::sse(8);
        let _ = tx.send(SseEvent::data("connected").id("0"));
        *live_sender_slot.lock().unwrap() = Some(tx.clone());
        let flag = Arc::clone(&disconnect_seen);
        thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if tx.is_closed() {
                    flag.store(true, Ordering::Release);
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
        });
        resp
    })
    .unwrap();

    app.start_background().unwrap()
}

fn run_async_sse_suite(backend: Backend) {
    let dir = TempDir::new("ferro-async-sse");
    let (cert, key) = generate_self_signed_cert(&dir);

    let disc_h1 = Arc::new(AtomicBool::new(false));
    let slot_h1 = Arc::new(Mutex::new(None));
    let plain_server =
        start_async_sse_server(backend, None, Arc::clone(&disc_h1), Arc::clone(&slot_h1));
    let plain_addr = plain_server.addr();

    let disc_h2 = Arc::new(AtomicBool::new(false));
    let slot_h2 = Arc::new(Mutex::new(None));
    let tls_cfg = TlsConfig::new(&cert, &key)
        .min_version(TlsVersion::Tls13)
        .alpn(["h2", "http/1.1"]);
    let tls_server = start_async_sse_server(
        backend,
        Some(tls_cfg),
        Arc::clone(&disc_h2),
        Arc::clone(&slot_h2),
    );
    let tls_port = tls_server.addr().port();

    // 1. Non-blocking concurrency proof: 200 concurrent 80ms async sleeps on ONLY 2 workers.
    //    If workers blocked, 200 * 80ms / 2 = 8,000ms; non-blocking reactor finishes in ~150-350ms!
    {
        let start = Instant::now();
        let mut threads = Vec::with_capacity(200);
        for _ in 0..200 {
            threads.push(thread::spawn(move || {
                let mut s = TcpStream::connect(plain_addr).unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                s.write_all(
                    b"GET /delay/80 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
                let resp = read_all_retry(&mut s);
                assert!(resp.starts_with("HTTP/1.1 200 OK"), "got: {resp}");
                assert!(resp.contains("slept:80:HTTP/1.1"), "got: {resp}");
                assert!(resp.contains("X-Async-Layer: active"), "got: {resp}");
                assert!(
                    resp.contains("Access-Control-Allow-Origin: *"),
                    "got: {resp}"
                );
            }));
        }
        for t in threads {
            t.join().unwrap();
        }
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "200 concurrent 80ms async requests took {:?} (expected non-blocking << 2s!)",
            elapsed
        );
    }

    // 2. Async pipeline (yield_now + async_channel + spawn_blocking) and post-await panic recovery.
    {
        let mut s = TcpStream::connect(plain_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"GET /pipeline HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let resp = read_all_retry(&mut s);
        assert!(resp.contains("bg-ok:60"), "got: {resp}");

        let mut s2 = TcpStream::connect(plain_addr).unwrap();
        s2.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s2.write_all(b"GET /panic-async HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let resp2 = read_all_retry(&mut s2);
        assert!(resp2.starts_with("HTTP/1.1 500 "), "got: {resp2}");
    }

    // 3. Push-based SSE over HTTP/1.1 via `curl -N`.
    {
        let out = Command::new("curl")
            .args([
                "-sS",
                "-N",
                "--http1.1",
                "-D",
                "-",
                &format!("http://127.0.0.1:{}/sse/ticks?tag=h1", plain_addr.port()),
            ])
            .output()
            .expect("curl SSE HTTP/1.1");
        assert!(out.status.success());
        let body = String::from_utf8_lossy(&out.stdout);
        assert!(body.contains("text/event-stream"), "got:\n{body}");
        assert!(body.contains(": ready\n\n"), "got:\n{body}");
        assert!(
            body.contains("event: tick\nid: 1\ndata: h1-line1\ndata: h1-line2-1\n\n"),
            "got:\n{body}"
        );
        assert!(
            body.contains("event: tick\nid: 4\ndata: h1-line1\ndata: h1-line2-4\n\n"),
            "got:\n{body}"
        );
    }

    // 4. SSE client disconnect detection on HTTP/1.1 (drops socket mid-stream -> producer detects < 500ms).
    {
        let mut s = TcpStream::connect(plain_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"GET /sse/watch-disconnect HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 512];
        while !String::from_utf8_lossy(&buf).contains("data: connected") {
            let n = s.read(&mut tmp).unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
        }
        drop(s);

        let deadline = Instant::now() + Duration::from_secs(2);
        while !disc_h1.load(Ordering::Acquire) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            disc_h1.load(Ordering::Acquire),
            "SSE producer did not detect HTTP/1.1 client disconnect ({backend:?})"
        );
    }

    // 5. Push-based SSE + async handlers multiplexed over ONE TLS 1.3 HTTP/2 connection (`nghttp`)!
    {
        let mut cmd = Command::new("curl");
        cmd.args(["-sS", "-k", "-N", "--http2"]);
        #[cfg(target_os = "linux")]
        cmd.arg("--tlsv1.3");
        let out = cmd
            .args([
                "-D",
                "-",
                &format!("https://127.0.0.1:{tls_port}/sse/ticks?tag=h2"),
            ])
            .output()
            .expect("curl SSE HTTP/2");
        assert!(out.status.success());
        let body = String::from_utf8_lossy(&out.stdout);
        assert!(body.starts_with("HTTP/2 200"), "got:\n{body}");
        assert!(body.contains("text/event-stream"), "got:\n{body}");
        assert!(
            body.contains("event: tick\nid: 4\ndata: h2-line1\ndata: h2-line2-4\n\n"),
            "got:\n{body}"
        );

        if Command::new("nghttp")
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok()
        {
            // 3 concurrent SSE streams + 2 async sleep streams multiplexed on 1 TLS 1.3 H2 socket!
            let ng = Command::new("nghttp")
                .args([
                    &format!("https://127.0.0.1:{tls_port}/sse/ticks?tag=s1"),
                    &format!("https://127.0.0.1:{tls_port}/sse/ticks?tag=s2"),
                    &format!("https://127.0.0.1:{tls_port}/sse/ticks?tag=s3"),
                    &format!("https://127.0.0.1:{tls_port}/delay/30"),
                    &format!("https://127.0.0.1:{tls_port}/pipeline"),
                ])
                .output()
                .expect("nghttp multiplexed async + SSE");
            assert!(
                ng.status.success(),
                "nghttp failed: {}",
                String::from_utf8_lossy(&ng.stderr)
            );
            let out_s = String::from_utf8_lossy(&ng.stdout);
            assert!(out_s.contains("s1-line2-4"), "missing s1:\n{out_s}");
            assert!(out_s.contains("s2-line2-4"), "missing s2:\n{out_s}");
            assert!(out_s.contains("s3-line2-4"), "missing s3:\n{out_s}");
            assert!(
                out_s.contains("slept:30:HTTP/2.0"),
                "missing async delay:\n{out_s}"
            );
            assert!(
                out_s.contains("bg-ok:60"),
                "missing async pipeline:\n{out_s}"
            );
        }
    }

    // Drop held SseSender refs cleanly before shutdown.
    *slot_h1.lock().unwrap() = None;
    *slot_h2.lock().unwrap() = None;

    tls_server.shutdown();
    plain_server.shutdown();
}

#[cfg(target_os = "linux")]
#[test]
fn async_and_sse_conformance_io_uring() {
    run_async_sse_suite(Backend::IoUring);
}

#[cfg(target_os = "linux")]
#[test]
fn async_and_sse_conformance_epoll() {
    run_async_sse_suite(Backend::Epoll);
}

#[cfg(target_os = "macos")]
#[test]
fn async_and_sse_conformance_kqueue() {
    run_async_sse_suite(Backend::Kqueue);
}
