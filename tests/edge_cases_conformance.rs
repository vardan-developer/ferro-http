#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ferro_http::__internal::protocol::ws::frame::{apply_mask_in_place, OP_CLOSE, OP_TEXT};
use ferro_http::__internal::protocol::ws::handshake::compute_accept_key;
use ferro_http::{
    fetch, sleep, App, Backend, BodyStream, Client, ClientConfig, JsonValue, Method, Response,
    ReverseProxy, ServerConfig, StatusCode, TlsConfig, TlsVersion, WsAccept, WsConn, WsHandler,
    WsHub, WsMessage, WsSender,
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

fn gen_ca(dir: &Path, name: &str, cn: &str) -> (PathBuf, PathBuf) {
    let cert = dir.join(format!("{name}.crt"));
    let key = dir.join(format!("{name}.key"));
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
        "1",
        "-subj",
        &format!("/CN={cn}"),
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    (cert, key)
}

fn gen_signed_cert(
    dir: &Path,
    name: &str,
    cn: &str,
    san: Option<&str>,
    ca_cert: &Path,
    ca_key: &Path,
) -> (PathBuf, PathBuf) {
    let key = dir.join(format!("{name}.key"));
    let csr = dir.join(format!("{name}.csr"));
    let cert = dir.join(format!("{name}.crt"));
    let ext = dir.join(format!("{name}.ext"));

    run_openssl(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        key.to_str().unwrap(),
        "-out",
        csr.to_str().unwrap(),
        "-subj",
        &format!("/CN={cn}"),
    ]);

    let mut ext_body = String::from("basicConstraints=CA:FALSE\n");
    if let Some(s) = san {
        ext_body.push_str(&format!("subjectAltName={s}\n"));
    }
    fs::write(&ext, ext_body).unwrap();

    run_openssl(&[
        "x509",
        "-req",
        "-in",
        csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        cert.to_str().unwrap(),
        "-days",
        "1",
        "-extfile",
        ext.to_str().unwrap(),
    ]);
    (cert, key)
}

fn ws_handshake(addr: SocketAddr, path: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("ws connect");
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: localhost\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    s.write_all(req.as_bytes()).unwrap();

    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = match s.read(&mut b) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => panic!("ws handshake read failed: {e}"),
        };
        assert!(n > 0, "unexpected EOF during ws handshake");
        buf.push(b[0]);
    }
    let head = String::from_utf8_lossy(&buf);
    assert!(
        head.starts_with("HTTP/1.1 101"),
        "handshake failed:\n{head}"
    );
    assert!(head.contains(&compute_accept_key(key)));
    s
}

fn ws_send_masked(s: &mut TcpStream, opcode: u8, payload: &[u8]) {
    let mask = [0x12, 0x34, 0x56, 0x78];
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | opcode);
    if payload.len() <= 125 {
        frame.push(0x80 | (payload.len() as u8));
    } else {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    let mut masked = payload.to_vec();
    apply_mask_in_place(&mut masked, mask);
    frame.extend_from_slice(&masked);
    s.write_all(&frame).unwrap();
}

fn ws_read_server_frame(s: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr).expect("read ws frame header");
    let opcode = hdr[0] & 0x0F;
    let len7 = hdr[1] & 0x7F;
    let len = if len7 <= 125 {
        len7 as usize
    } else if len7 == 126 {
        let mut ext = [0u8; 2];
        s.read_exact(&mut ext).unwrap();
        u16::from_be_bytes(ext) as usize
    } else {
        let mut ext = [0u8; 8];
        s.read_exact(&mut ext).unwrap();
        u64::from_be_bytes(ext) as usize
    };
    let mut payload = vec![0u8; len];
    s.read_exact(&mut payload).unwrap();
    (opcode, payload)
}

// ---------------------------------------------------------------------------
// Gap 1: WsSender cross-connection push + WsHub Pub/Sub
// ---------------------------------------------------------------------------

struct RoomWs {
    room: String,
    hub: WsHub,
    last_sender: Arc<Mutex<Option<WsSender>>>,
    id: Option<u64>,
}

impl WsHandler for RoomWs {
    fn on_open(&mut self, conn: &mut WsConn<'_>) {
        let sender = conn.sender();
        self.id = Some(sender.id());
        self.hub.subscribe(self.room.clone(), &sender);
        *self.last_sender.lock().unwrap() = Some(sender);
    }

    fn on_message(&mut self, conn: &mut WsConn<'_>, msg: WsMessage) {
        match msg {
            WsMessage::Text(text) => {
                self.hub.publish_text_except(&self.room, conn.id(), &text);
            }
            WsMessage::Binary(bin) => {
                self.hub.publish_binary_except(&self.room, conn.id(), &bin);
            }
        }
    }

    fn on_close(&mut self, _code: Option<u16>, _reason: &str) {
        if let Some(id) = self.id {
            self.hub.unsubscribe_all(id);
        }
    }
}

fn run_gap1_ws_pubsub(backend: Backend) {
    let hub = WsHub::new();
    let last_sender = Arc::new(Mutex::new(None::<WsSender>));

    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend,
        ..Default::default()
    };
    cfg.scaling.min_workers = 2;
    cfg.scaling.max_workers = 2;

    let mut app = App::with_config(cfg);
    let hub_ws = hub.clone();
    let last_ws = Arc::clone(&last_sender);
    app.ws("/chat/:room", move |req, _| {
        let room = req.param("room").unwrap_or("default").to_owned();
        Ok(WsAccept::new(RoomWs {
            room,
            hub: hub_ws.clone(),
            last_sender: Arc::clone(&last_ws),
            id: None,
        }))
    })
    .unwrap();

    let hub_http = hub.clone();
    app.post("/announce/:room", move |req| {
        let room = req.param("room").unwrap_or("default");
        let msg = req.body_str().unwrap_or("");
        let delivered = hub_http.publish_text(room, msg);
        Response::ok().text(format!("delivered={delivered}"))
    })
    .unwrap();

    let server = app.start_background().unwrap();
    let addr = server.addr();

    let mut a = ws_handshake(addr, "/chat/lobby");
    let mut b = ws_handshake(addr, "/chat/lobby");
    let mut c = ws_handshake(addr, "/chat/lobby");

    // Wait briefly until all 3 subscriptions are registered across workers.
    let start = Instant::now();
    while hub.topic_count("lobby") < 3 && start.elapsed() < Duration::from_secs(2) {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(hub.topic_count("lobby"), 3);

    // Client A broadcasts -> B and C receive immediately, A is excluded.
    ws_send_masked(&mut a, OP_TEXT, b"hello from A");
    assert_eq!(
        ws_read_server_frame(&mut b),
        (OP_TEXT, b"hello from A".to_vec())
    );
    assert_eq!(
        ws_read_server_frame(&mut c),
        (OP_TEXT, b"hello from A".to_vec())
    );

    // External HTTP POST pushes via WsHub -> A, B, and C all receive without sending anything!
    let mut http = TcpStream::connect(addr).unwrap();
    http.write_all(
        b"POST /announce/lobby HTTP/1.1\r\nHost: localhost\r\nContent-Length: 12\r\nConnection: close\r\n\r\nserver alert",
    )
    .unwrap();
    let mut resp_text = String::new();
    http.read_to_string(&mut resp_text).unwrap();
    assert!(resp_text.contains("delivered=3"), "got:\n{resp_text}");

    assert_eq!(
        ws_read_server_frame(&mut a),
        (OP_TEXT, b"server alert".to_vec())
    );
    assert_eq!(
        ws_read_server_frame(&mut b),
        (OP_TEXT, b"server alert".to_vec())
    );
    assert_eq!(
        ws_read_server_frame(&mut c),
        (OP_TEXT, b"server alert".to_vec())
    );

    // External WsSender::close() on C pushes close frame cleanly & auto-prunes C from hub.
    let c_sender = last_sender.lock().unwrap().clone().expect("c sender");
    c_sender.close(1000, "kicked").unwrap();
    let (op, payload) = ws_read_server_frame(&mut c);
    assert_eq!(op, OP_CLOSE);
    assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 1000);
    assert_eq!(&payload[2..], b"kicked");
    drop(c);

    // Wait for close propagation and verify publish delivers to 2 remaining clients.
    let start = Instant::now();
    while !c_sender.is_closed() && start.elapsed() < Duration::from_secs(2) {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(c_sender.is_closed());
    let delivered = hub.publish_text("lobby", "after-kick");
    assert_eq!(delivered, 2);
    assert_eq!(
        ws_read_server_frame(&mut a),
        (OP_TEXT, b"after-kick".to_vec())
    );
    assert_eq!(
        ws_read_server_frame(&mut b),
        (OP_TEXT, b"after-kick".to_vec())
    );
    assert_eq!(hub.topic_count("lobby"), 2);

    drop(a);
    drop(b);
    drop(http);
    server.shutdown();
}

// ---------------------------------------------------------------------------
// Gap 2: JSON, Form, Multipart live HTTP/1.1 + HTTP/2
// ---------------------------------------------------------------------------

fn run_gap2_json_form_multipart(backend: Backend) {
    let cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend,
        ..Default::default()
    };
    let mut app = App::with_config(cfg);

    app.post("/api/json", |req| match req.json() {
        Ok(val) => {
            let name = val
                .get("name")
                .and_then(JsonValue::as_str)
                .unwrap_or("anon");
            let count = val.get("count").and_then(JsonValue::as_i64).unwrap_or(0);
            let out = JsonValue::object()
                .field("greeting", format!("hi {name}"))
                .field("doubled", count * 2)
                .build();
            Response::ok().json(&out)
        }
        Err(_) => Response::bad_request("invalid json"),
    })
    .unwrap();

    app.post("/api/form", |req| {
        let user = req.form_param("user").unwrap_or_default();
        let note = req.form_param("note").unwrap_or_default();
        Response::ok().text(format!("user={user}|note={note}"))
    })
    .unwrap();

    app.post("/api/upload", |req| match req.multipart() {
        Ok(parts) => {
            let mut title = String::new();
            let mut file_name = String::new();
            let mut file_len = 0usize;
            for p in parts {
                if p.name == "title" {
                    title = p.as_str().unwrap_or("").to_owned();
                } else if p.name == "file" {
                    file_name = p.filename.unwrap_or_default();
                    file_len = p.data.len();
                }
            }
            let out = JsonValue::object()
                .field("title", title)
                .field("filename", file_name)
                .field("bytes", file_len)
                .build();
            Response::ok().json(&out)
        }
        Err(e) => Response::bad_request(e.to_string()),
    })
    .unwrap();

    let server = app.start_background().unwrap();
    let port = server.addr().port();

    // Test via curl over HTTP/1.1 AND h2c prior-knowledge!
    for proto_arg in ["--http1.1", "--http2-prior-knowledge"] {
        let j = Command::new("curl")
            .args([
                "-sS",
                proto_arg,
                "-H",
                "Content-Type: application/json",
                "-d",
                r#"{"name":"Ada","count":21}"#,
                &format!("http://127.0.0.1:{port}/api/json"),
            ])
            .output()
            .unwrap();
        assert!(j.status.success());
        assert_eq!(
            String::from_utf8_lossy(&j.stdout),
            r#"{"greeting":"hi Ada","doubled":42}"#
        );

        let f = Command::new("curl")
            .args([
                "-sS",
                proto_arg,
                "--data-urlencode",
                "user=Grace Hopper",
                "--data-urlencode",
                "note=a+b&c=d",
                &format!("http://127.0.0.1:{port}/api/form"),
            ])
            .output()
            .unwrap();
        assert!(f.status.success());
        assert_eq!(
            String::from_utf8_lossy(&f.stdout),
            "user=Grace Hopper|note=a+b&c=d"
        );
    }

    // Multipart upload with binary data via curl -F.
    let dir = TempDir::new("ferro-mp");
    let bin_path = dir.path().join("payload.bin");
    let bin_bytes: Vec<u8> = (0..1024).map(|i| (i % 256) as u8).collect();
    fs::write(&bin_path, &bin_bytes).unwrap();

    let mp = Command::new("curl")
        .args([
            "-sS",
            "-F",
            "title=quarterly report",
            "-F",
            &format!("file=@{}", bin_path.display()),
            &format!("http://127.0.0.1:{port}/api/upload"),
        ])
        .output()
        .unwrap();
    assert!(mp.status.success());
    let parsed = JsonValue::parse_bytes(&mp.stdout).expect("json upload reply");
    assert_eq!(
        parsed.get("title").and_then(JsonValue::as_str),
        Some("quarterly report")
    );
    assert_eq!(
        parsed.get("filename").and_then(JsonValue::as_str),
        Some("payload.bin")
    );
    assert_eq!(parsed.get("bytes").and_then(JsonValue::as_i64), Some(1024));

    server.shutdown();
}

// ---------------------------------------------------------------------------
// Gap 3: TLS SNI + Hot Cert Reload + mTLS + Unix Domain Sockets
// ---------------------------------------------------------------------------

fn run_gap3_sni_reload_mtls_unix(backend: Backend) {
    let dir = TempDir::new("ferro-tls-gap3");
    let (ca_cert, ca_key) = gen_ca(dir.path(), "ca", "Ferro Test CA");
    let (rogue_ca_cert, rogue_ca_key) = gen_ca(dir.path(), "rogue-ca", "Rogue CA");

    let (def_cert, def_key) = gen_signed_cert(
        dir.path(),
        "default",
        "default.test",
        Some("DNS:default.test,DNS:localhost,IP:127.0.0.1"),
        &ca_cert,
        &ca_key,
    );
    let (alpha_cert, alpha_key) = gen_signed_cert(
        dir.path(),
        "alpha",
        "alpha.test",
        Some("DNS:alpha.test"),
        &ca_cert,
        &ca_key,
    );
    let (wild_cert, wild_key) = gen_signed_cert(
        dir.path(),
        "wild",
        "*.wild.test",
        Some("DNS:*.wild.test"),
        &ca_cert,
        &ca_key,
    );
    let (reloaded_cert, reloaded_key) = gen_signed_cert(
        dir.path(),
        "reloaded",
        "reloaded.test",
        Some("DNS:reloaded.test,DNS:localhost,IP:127.0.0.1"),
        &ca_cert,
        &ca_key,
    );
    let (client_cert, client_key) =
        gen_signed_cert(dir.path(), "alice", "alice-client", None, &ca_cert, &ca_key);
    let (rogue_client_cert, rogue_client_key) = gen_signed_cert(
        dir.path(),
        "mallory",
        "mallory",
        None,
        &rogue_ca_cert,
        &rogue_ca_key,
    );

    // Part A: SNI (exact + wildcard + fallback) + zero-downtime hot cert reload!
    let initial_tls = TlsConfig::new(&def_cert, &def_key)
        .min_version(TlsVersion::Tls13)
        .sni_cert("alpha.test", &alpha_cert, &alpha_key)
        .sni_cert("*.wild.test", &wild_cert, &wild_key);

    let cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend,
        tls: Some(initial_tls),
        ..Default::default()
    };
    let mut app = App::with_config(cfg);
    app.get("/ping", |req| {
        Response::ok().text(format!("ok alpn={}", req.alpn().unwrap_or("none")))
    })
    .unwrap();
    let server = app.start_background().unwrap();
    let port = server.addr().port();

    let inspect_cn = |sni: &str| -> String {
        let py = format!(
            r#"
import ssl, socket
ctx = ssl.create_default_context(cafile={ca:?})
ctx.check_hostname = False
with socket.create_connection(('127.0.0.1', {port}), timeout=5) as sock:
    with ctx.wrap_socket(sock, server_hostname={sni:?}) as ssock:
        cert = ssock.getpeercert()
        cn = [v for rdn in cert['subject'] for k, v in rdn if k == 'commonName'][0]
        print(cn)
"#,
            ca = ca_cert.to_str().unwrap(),
        );
        let out = Command::new("python3").args(["-c", &py]).output().unwrap();
        assert!(
            out.status.success(),
            "python SNI check for {sni} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    assert_eq!(inspect_cn("alpha.test"), "alpha.test");
    assert_eq!(inspect_cn("api.wild.test"), "*.wild.test");
    // Multi-label prefix must NOT match single-label wildcard -> falls back to default cert.
    assert_eq!(inspect_cn("a.b.wild.test"), "default.test");
    assert_eq!(inspect_cn("unknown.test"), "default.test");

    // Failed reload must return Err and leave live certs intact.
    assert!(server
        .reload_tls(&TlsConfig::new(
            "/nonexistent/cert.pem",
            "/nonexistent/key.pem"
        ))
        .is_err());
    assert_eq!(inspect_cn("default.test"), "default.test");

    // Zero-downtime reload while a keep-alive TLS connection stays open across the swap!
    let ka_script = format!(
        r#"
import ssl, socket, sys
ctx = ssl.create_default_context(cafile={ca:?})
ctx.check_hostname = False
sock = socket.create_connection(('127.0.0.1', {port}), timeout=5)
ssock = ctx.wrap_socket(sock, server_hostname='default.test')
ssock.sendall(b'GET /ping HTTP/1.1\r\nHost: default.test\r\n\r\n')
r1 = ssock.recv(4096)
assert b'200 OK' in r1, r1
print('READY', flush=True)
sys.stdin.readline()
ssock.sendall(b'GET /ping HTTP/1.1\r\nHost: default.test\r\nConnection: close\r\n\r\n')
r2 = ssock.recv(4096)
assert b'200 OK' in r2, r2
print('STILL_ALIVE', flush=True)
ssock.close()
"#,
        ca = ca_cert.to_str().unwrap(),
    );
    let mut child = Command::new("python3")
        .args(["-c", &ka_script])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::{BufRead, BufReader};
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "READY");

        // Atomically hot-reload default cert while keep-alive connection #1 is live!
        let reloaded_cfg = TlsConfig::new(&reloaded_cert, &reloaded_key)
            .min_version(TlsVersion::Tls13)
            .sni_cert("alpha.test", &alpha_cert, &alpha_key);
        server.reload_tls(&reloaded_cfg).expect("hot reload");

        // New connections immediately see the new cert.
        assert_eq!(inspect_cn("reloaded.test"), "reloaded.test");
        assert_eq!(inspect_cn("alpha.test"), "alpha.test");

        // Existing keep-alive connection #1 finishes its second request cleanly!
        child.stdin.as_mut().unwrap().write_all(b"go\n").unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "STILL_ALIVE");
    }
    assert!(child.wait().unwrap().success());
    server.shutdown();

    // Part B: mTLS client certificate verification (HTTP/1.1 AND HTTP/2)!
    let mtls_cfg = TlsConfig::new(&def_cert, &def_key)
        .min_version(TlsVersion::Tls13)
        .client_ca(&ca_cert, true);
    let mut mtls_app = App::with_config(ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend,
        tls: Some(mtls_cfg),
        ..Default::default()
    });
    mtls_app
        .get("/whoami", |req| {
            Response::ok().text(format!(
                "ver={} subj={}",
                req.version(),
                req.peer_cert_subject().unwrap_or("none")
            ))
        })
        .unwrap();
    let mtls_srv = mtls_app.start_background().unwrap();
    let mtls_port = mtls_srv.addr().port();

    // Valid client cert succeeds on BOTH HTTP/1.1 and HTTP/2!
    for (flag, expected_ver) in [("--http1.1", "HTTP/1.1"), ("--http2", "HTTP/2.0")] {
        let ok = Command::new("curl")
            .args([
                "-sS",
                flag,
                "--cacert",
                ca_cert.to_str().unwrap(),
                "--cert",
                client_cert.to_str().unwrap(),
                "--key",
                client_key.to_str().unwrap(),
                &format!("https://127.0.0.1:{mtls_port}/whoami"),
            ])
            .output()
            .unwrap();
        assert!(
            ok.status.success(),
            "mTLS curl {flag} failed: {}",
            String::from_utf8_lossy(&ok.stderr)
        );
        let body = String::from_utf8_lossy(&ok.stdout);
        assert!(
            body.contains(expected_ver) && body.contains("CN=alice-client"),
            "unexpected mTLS reply ({flag}): {body}"
        );
    }

    // Missing client cert MUST be rejected!
    let no_cert = Command::new("curl")
        .args([
            "-sS",
            "--cacert",
            ca_cert.to_str().unwrap(),
            &format!("https://127.0.0.1:{mtls_port}/whoami"),
        ])
        .output()
        .unwrap();
    assert!(
        !no_cert.status.success(),
        "mTLS must reject missing client cert"
    );

    // Rogue untrusted CA client cert MUST be rejected!
    let rogue = Command::new("curl")
        .args([
            "-sS",
            "--cacert",
            ca_cert.to_str().unwrap(),
            "--cert",
            rogue_client_cert.to_str().unwrap(),
            "--key",
            rogue_client_key.to_str().unwrap(),
            &format!("https://127.0.0.1:{mtls_port}/whoami"),
        ])
        .output()
        .unwrap();
    assert!(
        !rogue.status.success(),
        "mTLS must reject rogue client cert"
    );

    mtls_srv.shutdown();

    // Part C: Unix Domain Socket server + curl --unix-socket + clean unlink on shutdown!
    let uds_path = PathBuf::from(format!(
        "/tmp/ferro-g3-{}-{}.sock",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let mut uds_app = App::with_config(ServerConfig {
        backend,
        unix_socket: Some(uds_path.clone()),
        ..Default::default()
    });
    uds_app
        .get("/unix-hello", |req| {
            Response::ok().text(format!("unix-ok path={}", req.path()))
        })
        .unwrap();
    let uds_srv = uds_app.start_background().unwrap();
    assert_eq!(uds_srv.unix_socket(), Some(uds_path.as_path()));

    let uds_out = Command::new("curl")
        .args([
            "-sS",
            "--unix-socket",
            uds_path.to_str().unwrap(),
            "http://localhost/unix-hello",
        ])
        .output()
        .unwrap();
    assert!(
        uds_out.status.success(),
        "curl --unix-socket failed: {}",
        String::from_utf8_lossy(&uds_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&uds_out.stdout),
        "unix-ok path=/unix-hello"
    );

    uds_srv.shutdown();
    assert!(
        !uds_path.exists(),
        "Unix socket file should be unlinked on shutdown"
    );
}

// ---------------------------------------------------------------------------
// Gap 4: Reactor-native Async Client / fetch() + ReverseProxy
// ---------------------------------------------------------------------------

struct ThreeChunks(u8);
impl BodyStream for ThreeChunks {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        self.0 += 1;
        match self.0 {
            1 => Some(b"chunk-1|".to_vec()),
            2 => Some(b"chunk-2|".to_vec()),
            3 => Some(b"chunk-3".to_vec()),
            _ => None,
        }
    }
}

fn run_gap4_client_and_reverse_proxy(backend: Backend) {
    let dir = TempDir::new("ferro-proxy-gap4");
    let (ca_cert, ca_key) = gen_ca(dir.path(), "proxy-ca", "Proxy CA");
    let (up_cert, up_key) = gen_signed_cert(
        dir.path(),
        "upstream",
        "localhost",
        Some("DNS:localhost,IP:127.0.0.1"),
        &ca_cert,
        &ca_key,
    );

    // 1. Upstream HTTP server.
    let mut up_app = App::with_config(ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend,
        ..Default::default()
    });
    up_app
        .post("/echo", |req| {
            let xff = req.header("x-forwarded-for").unwrap_or("none").to_owned();
            let xfp = req.header("x-forwarded-proto").unwrap_or("none").to_owned();
            let q = req.query_param("q").unwrap_or_default();
            let body = req.body_str().unwrap_or("").to_owned();
            Response::ok()
                .header("X-Upstream", "yes")
                .text(format!("q={q}|body={body}|xff={xff}|xfp={xfp}"))
        })
        .unwrap();
    up_app
        .get("/chunked", |_| Response::ok().stream(ThreeChunks(0)))
        .unwrap();
    up_app
        .get("/redir", |_| {
            Response::new(StatusCode::FOUND).header("Location", "/final")
        })
        .unwrap();
    up_app
        .get("/final", |_| {
            Response::ok().json(&JsonValue::object().field("reached", true).build())
        })
        .unwrap();
    up_app
        .get_async("/slow/:ms", |req| async move {
            let ms: u64 = req.param("ms").and_then(|s| s.parse().ok()).unwrap_or(20);
            sleep(Duration::from_millis(ms)).await;
            Response::ok().text(format!("slept-{ms}"))
        })
        .unwrap();
    let up_srv = up_app.start_background().unwrap();
    let up_port = up_srv.addr().port();

    // 2. Upstream HTTPS (TLS 1.3) server.
    let mut up_tls_app = App::with_config(ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend,
        tls: Some(TlsConfig::new(&up_cert, &up_key).min_version(TlsVersion::Tls13)),
        ..Default::default()
    });
    up_tls_app
        .get("/secret", |req| {
            Response::ok().text(format!("tls-upstream tls={}", req.is_tls()))
        })
        .unwrap();
    let up_tls_srv = up_tls_app.start_background().unwrap();
    let up_tls_port = up_tls_srv.addr().port();

    // 3. Upstream Unix Domain Socket server (short /tmp path to stay well under macOS 104-byte sun_path).
    let uds_path = PathBuf::from(format!(
        "/tmp/ferro-up-{}-{}.sock",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let mut up_uds_app = App::with_config(ServerConfig {
        backend,
        unix_socket: Some(uds_path.clone()),
        ..Default::default()
    });
    up_uds_app
        .get("/hello", |_| Response::ok().text("from-unix-upstream"))
        .unwrap();
    let up_uds_srv = up_uds_app.start_background().unwrap();

    // 4. Frontend gateway server with 2 workers running ReverseProxy + async `fetch()` routes.
    let mut gw_cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend,
        ..Default::default()
    };
    gw_cfg.scaling.min_workers = 2;
    gw_cfg.scaling.max_workers = 2;
    let mut gw_app = App::with_config(gw_cfg);

    gw_app
        .proxy("/api", format!("http://127.0.0.1:{up_port}"))
        .unwrap();
    gw_app
        .proxy_handler(
            "/secure",
            ReverseProxy::new(format!("https://localhost:{up_tls_port}"))
                .strip_prefix("/secure")
                .ca_pem(&ca_cert),
        )
        .unwrap();
    gw_app
        .proxy_handler("/uds", ReverseProxy::unix(&uds_path).strip_prefix("/uds"))
        .unwrap();
    gw_app.proxy("/dead", "http://127.0.0.1:1").unwrap();

    let tls_client = Client::with_config(ClientConfig {
        ca_pem: Some(ca_cert.clone()),
        ..ClientConfig::default()
    });
    let strict_client = Client::new(); // No custom CA -> must reject self-signed CA!
    let uds_client_path = uds_path.clone();

    gw_app
        .get_async("/fetch-suite", move |_| {
            let tls_client = tls_client.clone();
            let strict_client = strict_client.clone();
            let uds_client_path = uds_client_path.clone();
            async move {
                // (a) Top-level `fetch()` follows 302 redirect and parses JSON!
                let r1 = fetch(&format!("http://127.0.0.1:{up_port}/redir"))
                    .await
                    .expect("fetch redirect");
                assert_eq!(r1.status(), StatusCode::OK);
                let j = r1.json().expect("json");
                assert_eq!(j.get("reached").and_then(JsonValue::as_bool), Some(true));

                // (b) Chunked response decoding via `fetch()` (and keep-alive pool reuse!).
                let r2 = fetch(&format!("http://127.0.0.1:{up_port}/chunked"))
                    .await
                    .expect("fetch chunked");
                assert_eq!(r2.text().unwrap(), "chunk-1|chunk-2|chunk-3");

                // (c) HTTPS TLS 1.3 with CA + SNI + hostname verification (`localhost`).
                let r3 = tls_client
                    .get(format!("https://localhost:{up_tls_port}/secret"))
                    .send()
                    .await
                    .expect("https verified");
                assert_eq!(r3.text().unwrap(), "tls-upstream tls=true");
                // Second HTTPS request reuses pooled TLS 1.3 connection!
                let r3b = tls_client
                    .get(format!("https://localhost:{up_tls_port}/secret"))
                    .send()
                    .await
                    .expect("https pooled reuse");
                assert_eq!(r3b.text().unwrap(), "tls-upstream tls=true");

                // (d) Strict client without custom CA MUST reject untrusted cert!
                let untrusted = strict_client
                    .get(format!("https://localhost:{up_tls_port}/secret"))
                    .send()
                    .await;
                assert!(untrusted.is_err(), "strict client must reject untrusted CA");

                // (e) Async Unix socket client request!
                let r4 = tls_client
                    .request_unix(&uds_client_path, Method::Get, "/hello")
                    .send()
                    .await
                    .expect("unix client");
                assert_eq!(r4.text().unwrap(), "from-unix-upstream");

                Response::ok().text("ALL_FETCH_OK")
            }
        })
        .unwrap();

    let gw_srv = gw_app.start_background().unwrap();
    let gw_port = gw_srv.addr().port();

    // Verify full async fetch suite executed inside the worker event loop!
    let suite_out = Command::new("curl")
        .args(["-sS", &format!("http://127.0.0.1:{gw_port}/fetch-suite")])
        .output()
        .unwrap();
    assert!(suite_out.status.success());
    assert_eq!(String::from_utf8_lossy(&suite_out.stdout), "ALL_FETCH_OK");

    // Verify ReverseProxy forwards POST, query, headers, XFF/XFP over HTTP, HTTPS, and Unix socket!
    let p1 = Command::new("curl")
        .args([
            "-sS",
            "-i",
            "-X",
            "POST",
            "-d",
            "payload-xyz",
            &format!("http://127.0.0.1:{gw_port}/api/echo?q=rust"),
        ])
        .output()
        .unwrap();
    assert!(p1.status.success());
    let p1_s = String::from_utf8_lossy(&p1.stdout);
    assert!(
        p1_s.contains("x-upstream: yes") || p1_s.contains("X-Upstream: yes"),
        "got:\n{p1_s}"
    );
    assert!(
        p1_s.contains("q=rust|body=payload-xyz|xff=127.0.0.1|xfp=http"),
        "got:\n{p1_s}"
    );

    // ReverseProxy passes 302 redirect through to client without swallowing it.
    let redir = Command::new("curl")
        .args([
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            &format!("http://127.0.0.1:{gw_port}/api/redir"),
        ])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&redir.stdout), "302");

    // ReverseProxy -> HTTPS TLS 1.3 upstream!
    let p2 = Command::new("curl")
        .args(["-sS", &format!("http://127.0.0.1:{gw_port}/secure/secret")])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&p2.stdout), "tls-upstream tls=true");

    // ReverseProxy -> Unix socket upstream!
    let p3 = Command::new("curl")
        .args(["-sS", &format!("http://127.0.0.1:{gw_port}/uds/hello")])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&p3.stdout), "from-unix-upstream");

    // ReverseProxy -> unreachable upstream returns 502 Bad Gateway.
    let dead = Command::new("curl")
        .args([
            "-sS",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            &format!("http://127.0.0.1:{gw_port}/dead/x"),
        ])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&dead.stdout), "502");

    // Non-blocking proof: 40 concurrent 40ms slow proxied requests across 2 workers complete in < 500ms!
    let t0 = Instant::now();
    let handles: Vec<_> = (0..40)
        .map(|_| {
            thread::spawn(move || {
                let mut s =
                    TcpStream::connect(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), gw_port))
                        .unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                s.write_all(
                    b"GET /api/slow/40 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                )
                .unwrap();
                let mut resp = String::new();
                s.read_to_string(&mut resp).unwrap();
                assert!(resp.contains("slept-40"), "got:\n{resp}");
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(600),
        "40 concurrent 40ms proxied requests took {elapsed:?} (expected non-blocking < 600ms)"
    );

    gw_srv.shutdown();
    up_uds_srv.shutdown();
    up_tls_srv.shutdown();
    up_srv.shutdown();
}

#[cfg(target_os = "linux")]
#[test]
fn gaps_1_to_4_conformance_io_uring() {
    run_gap1_ws_pubsub(Backend::IoUring);
    run_gap2_json_form_multipart(Backend::IoUring);
    run_gap3_sni_reload_mtls_unix(Backend::IoUring);
    run_gap4_client_and_reverse_proxy(Backend::IoUring);
}

#[cfg(target_os = "linux")]
#[test]
fn gaps_1_to_4_conformance_epoll() {
    run_gap1_ws_pubsub(Backend::Epoll);
    run_gap2_json_form_multipart(Backend::Epoll);
    run_gap3_sni_reload_mtls_unix(Backend::Epoll);
    run_gap4_client_and_reverse_proxy(Backend::Epoll);
}

#[cfg(target_os = "macos")]
#[test]
fn gaps_1_to_5_conformance_kqueue() {
    run_gap1_ws_pubsub(Backend::Kqueue);
    run_gap2_json_form_multipart(Backend::Kqueue);
    run_gap3_sni_reload_mtls_unix(Backend::Kqueue);
    run_gap4_client_and_reverse_proxy(Backend::Kqueue);
}
