#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ferro_http::__internal::protocol::ws::frame::{
    apply_mask_in_place, OP_BINARY, OP_CLOSE, OP_CONT, OP_PING, OP_PONG, OP_TEXT,
};
use ferro_http::__internal::protocol::ws::handshake::compute_accept_key;
use ferro_http::{
    App, Backend, BodyStream, HeaderMap, Response, ServerConfig, ServerHandle, StatusCode,
    TlsConfig, TlsVersion, WsAccept, WsConn, WsHandler, WsMessage,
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
        .expect("openssl CLI must be installed for TLS tests");
    assert!(status.success(), "openssl cert generation failed");
    (cert, key)
}

fn read_retry(stream: &mut TcpStream, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match stream.read(buf) {
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

fn read_until_double_crlf(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos + 4]).into_owned();
            let rest = buf[pos + 4..].to_vec();
            return (head, rest);
        }
        let n = read_retry(stream, &mut tmp).expect("read HTTP head");
        assert!(
            n > 0,
            "EOF before end of headers; got {:?}",
            String::from_utf8_lossy(&buf)
        );
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn build_client_frame(
    fin: bool,
    rsv: u8,
    opcode: u8,
    masked: bool,
    mask: [u8; 4],
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push((if fin { 0x80 } else { 0 }) | (rsv & 0x70) | (opcode & 0x0F));
    let mask_bit = if masked { 0x80 } else { 0 };
    if payload.len() <= 125 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if masked {
        out.extend_from_slice(&mask);
        let start = out.len();
        out.extend_from_slice(payload);
        apply_mask_in_place(&mut out[start..], mask);
    } else {
        out.extend_from_slice(payload);
    }
    out
}

fn read_server_frame(stream: &mut TcpStream, leftover: &mut Vec<u8>) -> (u8, Vec<u8>) {
    let mut ensure = |need: usize, buf: &mut Vec<u8>| {
        let mut tmp = [0u8; 4096];
        while buf.len() < need {
            let n = read_retry(stream, &mut tmp).expect("read server ws frame");
            assert!(
                n > 0,
                "unexpected EOF waiting for {need} bytes (have {})",
                buf.len()
            );
            buf.extend_from_slice(&tmp[..n]);
        }
    };

    ensure(2, leftover);
    let b0 = leftover[0];
    let b1 = leftover[1];
    assert_eq!(b0 & 0x80, 0x80, "server frames must have FIN=1");
    assert_eq!(b0 & 0x70, 0, "server frames must have RSV=0");
    assert_eq!(
        b1 & 0x80,
        0,
        "server frames MUST NOT be masked (RFC 6455 §5.1)"
    );
    let opcode = b0 & 0x0F;
    let len7 = b1 & 0x7F;
    let (plen, hdr_len) = match len7 {
        0..=125 => (len7 as usize, 2),
        126 => {
            ensure(4, leftover);
            (u16::from_be_bytes([leftover[2], leftover[3]]) as usize, 4)
        }
        _ => {
            ensure(10, leftover);
            (
                u64::from_be_bytes([
                    leftover[2],
                    leftover[3],
                    leftover[4],
                    leftover[5],
                    leftover[6],
                    leftover[7],
                    leftover[8],
                    leftover[9],
                ]) as usize,
                10,
            )
        }
    };
    ensure(hdr_len + plen, leftover);
    let payload = leftover[hdr_len..hdr_len + plen].to_vec();
    leftover.drain(..hdr_len + plen);
    (opcode, payload)
}

struct RoomHandler {
    room: String,
    closed: Arc<AtomicUsize>,
}

impl WsHandler for RoomHandler {
    fn on_open(&mut self, conn: &mut WsConn<'_>) {
        conn.send_text(&format!("welcome:{}", self.room));
    }

    fn on_message(&mut self, conn: &mut WsConn<'_>, msg: WsMessage) {
        match msg {
            WsMessage::Text(t) => conn.send_text(&format!("{}:{t}", self.room)),
            WsMessage::Binary(b) => conn.send_binary(&b),
        }
    }

    fn on_close(&mut self, _code: Option<u16>, _reason: &str) {
        self.closed.fetch_add(1, Ordering::Relaxed);
    }
}

fn start_ws_server(backend: Backend, closed_counter: Arc<AtomicUsize>) -> ServerHandle {
    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend,
        ..ServerConfig::default()
    };
    cfg.scaling.min_workers = 2;
    cfg.scaling.max_workers = 2;

    let mut app = App::with_config(cfg);
    app.ws_fn("/echo", |conn, msg| match msg {
        WsMessage::Text(t) => conn.send_text(&t),
        WsMessage::Binary(b) => conn.send_binary(&b),
    })
    .unwrap();

    app.ws("/room/:name", move |req, protos| {
        if req.query_param("deny").as_deref() == Some("1") {
            return Err(Response::new(StatusCode::UNAUTHORIZED).text("denied\n"));
        }
        let room = req.param("name").unwrap().to_owned();
        let mut accept = WsAccept::new(RoomHandler {
            room,
            closed: Arc::clone(&closed_counter),
        })
        .max_message_bytes(1024);
        if protos.iter().any(|p| p == "chat") {
            accept = accept.subprotocol("chat");
        }
        Ok(accept)
    })
    .unwrap();

    app.start_background().unwrap()
}

fn connect_ws(addr: SocketAddr, path: &str, extra_headers: &str) -> (TcpStream, String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{extra_headers}\r\n"
    );
    s.write_all(req.as_bytes()).unwrap();
    let (head, rest) = read_until_double_crlf(&mut s);
    (s, head, rest)
}

fn run_ws_plain_suite(backend: Backend) {
    let closed = Arc::new(AtomicUsize::new(0));
    let server = start_ws_server(backend, Arc::clone(&closed));
    let addr = server.addr();

    // 1. Non-upgrade GET /echo -> 426 Upgrade Required.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"GET /echo HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let (head, _) = read_until_double_crlf(&mut s);
        assert!(head.starts_with("HTTP/1.1 426 "), "got: {head}");
    }

    // 2. Wrong Sec-WebSocket-Version -> 426 + Sec-WebSocket-Version: 13.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(
            b"GET /echo HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n",
        )
        .unwrap();
        let (head, _) = read_until_double_crlf(&mut s);
        assert!(head.starts_with("HTTP/1.1 426 "), "got: {head}");
        assert!(head.contains("Sec-WebSocket-Version: 13"), "got: {head}");
    }

    // 3. Invalid Sec-WebSocket-Key -> 400 Bad Request.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(
            b"GET /echo HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: invalid\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .unwrap();
        let (head, _) = read_until_double_crlf(&mut s);
        assert!(head.starts_with("HTTP/1.1 400 "), "got: {head}");
    }

    // 4. POST /echo -> 405 Method Not Allowed.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        let (head, _) = read_until_double_crlf(&mut s);
        assert!(head.starts_with("HTTP/1.1 405 "), "got: {head}");
    }

    // 5. Auth rejection before upgrade -> 401 Unauthorized.
    {
        let (_s, head, _) = connect_ws(addr, "/room/secret?deny=1", "");
        assert!(head.starts_with("HTTP/1.1 401 "), "got: {head}");
    }

    // 6. Full RFC 6455 session: subprotocol, on_open, text, fragmented + interleaved ping, clean close.
    {
        let (mut s, head, mut rest) =
            connect_ws(addr, "/room/lobby", "Sec-WebSocket-Protocol: foo, chat\r\n");
        let expected_accept = compute_accept_key("dGhlIHNhbXBsZSBub25jZQ==");
        assert!(
            head.starts_with("HTTP/1.1 101 Switching Protocols"),
            "got: {head}"
        );
        assert!(head.contains(&format!("Sec-WebSocket-Accept: {expected_accept}")));
        assert!(head.contains("Sec-WebSocket-Protocol: chat"));

        let (op, welcome) = read_server_frame(&mut s, &mut rest);
        assert_eq!(op, OP_TEXT);
        assert_eq!(welcome, b"welcome:lobby");

        // Send 3-part fragmented UTF-8 text message with interleaved Ping in the middle.
        let mut batch = Vec::new();
        batch.extend_from_slice(&build_client_frame(
            false,
            0,
            OP_TEXT,
            true,
            [1, 2, 3, 4],
            b"frag-",
        ));
        batch.extend_from_slice(&build_client_frame(
            true,
            0,
            OP_PING,
            true,
            [5, 6, 7, 8],
            b"ping-mid",
        ));
        batch.extend_from_slice(&build_client_frame(
            false,
            0,
            OP_CONT,
            true,
            [9, 10, 11, 12],
            "🦀".as_bytes(),
        ));
        batch.extend_from_slice(&build_client_frame(
            true,
            0,
            OP_CONT,
            true,
            [13, 14, 15, 16],
            b"-end",
        ));
        s.write_all(&batch).unwrap();

        let (op1, p1) = read_server_frame(&mut s, &mut rest);
        assert_eq!(op1, OP_PONG);
        assert_eq!(p1, b"ping-mid");

        let (op2, p2) = read_server_frame(&mut s, &mut rest);
        assert_eq!(op2, OP_TEXT);
        assert_eq!(std::str::from_utf8(&p2).unwrap(), "lobby:frag-🦀-end");

        // Clean Close(1000) handshake.
        let mut close_payload = 1000u16.to_be_bytes().to_vec();
        close_payload.extend_from_slice(b"bye");
        s.write_all(&build_client_frame(
            true,
            0,
            OP_CLOSE,
            true,
            [7, 7, 7, 7],
            &close_payload,
        ))
        .unwrap();
        let (op3, p3) = read_server_frame(&mut s, &mut rest);
        assert_eq!(op3, OP_CLOSE);
        assert_eq!(&p3[..2], &1000u16.to_be_bytes());
        let mut eof_buf = [0u8; 16];
        assert_eq!(read_retry(&mut s, &mut eof_buf).unwrap(), 0);
    }

    // 7. Pipelined upgrade + first frame + 70,000-byte binary frame (extended 64-bit/16-bit length).
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut wire = Vec::new();
        wire.extend_from_slice(
            b"GET /echo HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        );
        wire.extend_from_slice(&build_client_frame(
            true,
            0,
            OP_TEXT,
            true,
            [0xAA, 0xBB, 0xCC, 0xDD],
            b"pipelined-hello",
        ));
        s.write_all(&wire).unwrap();

        let (head, mut rest) = read_until_double_crlf(&mut s);
        assert!(head.starts_with("HTTP/1.1 101 "));
        let (op, body) = read_server_frame(&mut s, &mut rest);
        assert_eq!(op, OP_TEXT);
        assert_eq!(body, b"pipelined-hello");

        let big: Vec<u8> = (0..70_000usize).map(|i| (i * 31 % 251) as u8).collect();
        s.write_all(&build_client_frame(
            true,
            0,
            OP_BINARY,
            true,
            [0x12, 0x34, 0x56, 0x78],
            &big,
        ))
        .unwrap();
        let (op2, echoed) = read_server_frame(&mut s, &mut rest);
        assert_eq!(op2, OP_BINARY);
        assert_eq!(echoed, big);
    }

    // 8. Protocol error cases: unmasked(1002), RSV1(1002), invalid UTF-8(1007), invalid close code(1002), too big(1009).
    let error_cases: &[(&str, Vec<u8>, u16)] = &[
        (
            "/echo",
            build_client_frame(true, 0, OP_TEXT, false, [0; 4], b"unmasked"),
            1002,
        ),
        (
            "/echo",
            build_client_frame(true, 0x40, OP_TEXT, true, [1, 2, 3, 4], b"rsv"),
            1002,
        ),
        (
            "/echo",
            build_client_frame(true, 0, OP_TEXT, true, [1, 2, 3, 4], &[0xFF, 0xFE, 0xFD]),
            1007,
        ),
        (
            "/echo",
            build_client_frame(
                true,
                0,
                OP_CLOSE,
                true,
                [1, 2, 3, 4],
                &1005u16.to_be_bytes(),
            ),
            1002,
        ),
        (
            "/room/cap",
            build_client_frame(true, 0, OP_BINARY, true, [1, 2, 3, 4], &vec![b'x'; 2048]),
            1009,
        ),
    ];
    for (path, bad_frame, expected_code) in error_cases {
        let (mut s, head, mut rest) = connect_ws(addr, path, "");
        assert!(head.starts_with("HTTP/1.1 101 "));
        if path.starts_with("/room/") {
            let (op, _) = read_server_frame(&mut s, &mut rest);
            assert_eq!(op, OP_TEXT);
        }
        s.write_all(bad_frame).unwrap();
        let (op, payload) = read_server_frame(&mut s, &mut rest);
        assert_eq!(op, OP_CLOSE, "expected Close for {path}");
        assert!(payload.len() >= 2);
        let code = u16::from_be_bytes([payload[0], payload[1]]);
        assert_eq!(code, *expected_code, "wrong close code for {path}");
    }

    assert!(closed.load(Ordering::Relaxed) >= 2);

    // 9. Concurrent full-duplex burst (8 clients x 40 pipelined frames each -> stresses `pending_out`).
    let mut handles = Vec::new();
    for cid in 0..8usize {
        handles.push(std::thread::spawn(move || {
            let (mut s, head, mut rest) = connect_ws(addr, "/echo", "");
            assert!(head.starts_with("HTTP/1.1 101 "));
            let mut burst = Vec::new();
            for seq in 0..40usize {
                let msg = format!("c{cid}-m{seq}-{}", "x".repeat(256));
                burst.extend_from_slice(&build_client_frame(
                    true,
                    0,
                    OP_TEXT,
                    true,
                    [cid as u8, seq as u8, 0x5A, 0xA5],
                    msg.as_bytes(),
                ));
            }
            s.write_all(&burst).unwrap();
            for seq in 0..40usize {
                let (op, payload) = read_server_frame(&mut s, &mut rest);
                assert_eq!(op, OP_TEXT);
                let expected = format!("c{cid}-m{seq}-{}", "x".repeat(256));
                assert_eq!(payload, expected.as_bytes());
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    server.shutdown();
}

struct SimpleStream {
    chunks: Vec<Vec<u8>>,
    idx: usize,
}

impl BodyStream for SimpleStream {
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
        h.append("X-Tls-Trailer", "verified");
        Some(h)
    }
}

fn run_tls_and_wss_suite(backend: Backend) {
    let dir = TempDir::new("ferro-tls-ws");
    let (cert, key) = generate_self_signed_cert(&dir);

    let big_file = dir.path().join("big.bin");
    let big_bytes: Vec<u8> = (0..(1024 * 1024usize))
        .map(|i| ((i * 17 + 3) % 251) as u8)
        .collect();
    fs::write(&big_file, &big_bytes).unwrap();

    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend,
        tls: Some(
            TlsConfig::new(&cert, &key)
                .min_version(TlsVersion::Tls13)
                .alpn(["http/1.1"]),
        ),
        ..ServerConfig::default()
    };
    cfg.scaling.min_workers = 2;
    cfg.scaling.max_workers = 2;

    let mut app = App::with_config(cfg);
    app.get("/info", |req| {
        Response::ok().text(format!(
            "tls={} alpn={}",
            req.is_tls(),
            req.alpn().unwrap_or("none")
        ))
    })
    .unwrap();
    app.post("/echo", |mut req| Response::ok().bytes(req.take_body()))
        .unwrap();
    app.get("/stream", |_| {
        Response::ok()
            .header("Trailer", "X-Tls-Trailer")
            .stream(SimpleStream {
                chunks: vec![b"chunk-one-".to_vec(), b"chunk-two".to_vec()],
                idx: 0,
            })
    })
    .unwrap();
    app.mount_static("/files", dir.path()).unwrap();

    let closed = Arc::new(AtomicUsize::new(0));
    app.ws("/ws/room/:name", move |req, protos| {
        assert!(req.is_tls(), "wss request must report is_tls() == true");
        let room = req.param("name").unwrap().to_owned();
        let mut accept = WsAccept::new(RoomHandler {
            room,
            closed: Arc::clone(&closed),
        });
        if protos.iter().any(|p| p == "chat") {
            accept = accept.subprotocol("chat");
        }
        Ok(accept)
    })
    .unwrap();

    let server = app.start_background().unwrap();
    let port = server.addr().port();

    // 1. Verify curl TLS 1.3 --http1.1 interop (including keep-alive reuse + 1 MiB file download).
    let mut cmd = Command::new("curl");
    cmd.args(["-sS", "-k"]);
    #[cfg(target_os = "linux")]
    cmd.arg("--tlsv1.3");
    let out = cmd
        .args(["--http1.1", &format!("https://127.0.0.1:{port}/info")])
        .output()
        .expect("curl must be installed");
    assert!(
        out.status.success(),
        "curl failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "tls=true alpn=http/1.1"
    );

    let mut cmd = Command::new("curl");
    cmd.args(["-sS", "-k"]);
    #[cfg(target_os = "linux")]
    cmd.arg("--tlsv1.3");
    let big_out = cmd
        .args([
            "--http1.1",
            &format!("https://127.0.0.1:{port}/files/big.bin"),
        ])
        .output()
        .expect("curl big file");
    assert!(big_out.status.success());
    assert_eq!(big_out.stdout.len(), big_bytes.len());
    assert_eq!(big_out.stdout, big_bytes);

    // 2. Python 3 OpenSSL client: verify TLSv1.3 + ALPN, TLS 1.2 rejection, Expect: 100-continue over TLS,
    //    chunked stream + trailer over TLS, clean close_notify, AND full wss:// WebSocket session!
    let py_script = r#"
import hashlib, socket, ssl, struct, sys

port = int(sys.argv[1])

def make_ctx(max_ver=None, alpn=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if max_ver is not None:
        ctx.maximum_version = max_ver
    if alpn is not None:
        ctx.set_alpn_protocols(alpn)
    return ctx

# (a) TLS 1.2 must be rejected when server enforces min_version = TLS 1.3.
rejected = False
try:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        ctx12 = make_ctx(max_ver=ssl.TLSVersion.TLSv1_2, alpn=["http/1.1"])
        with ctx12.wrap_socket(raw, server_hostname="localhost"):
            pass
except (ssl.SSLError, OSError):
    rejected = True
assert rejected, "TLS 1.2 should have been rejected"

# (b) TLS 1.3 + ALPN http/1.1 + keep-alive + Expect: 100-continue + chunked trailer + clean close_notify.
ctx = make_ctx(alpn=["h2", "http/1.1"])
with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
    with ctx.wrap_socket(raw, server_hostname="localhost") as s:
        assert s.version() == "TLSv1.3", f"got version {s.version()}"
        assert s.selected_alpn_protocol() == "http/1.1", f"got alpn {s.selected_alpn_protocol()}"

        def recv_until(buf, marker):
            while marker not in buf:
                chunk = s.recv(4096)
                assert chunk, f"unexpected EOF, buf={buf!r}"
                buf += chunk
            idx = buf.index(marker) + len(marker)
            return buf[:idx], buf[idx:]

        # Keep-alive req #1: GET /info
        s.sendall(b"GET /info HTTP/1.1\r\nHost: localhost\r\n\r\n")
        head, rest = recv_until(b"", b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200 OK"), head
        cl = int([l.split(b":", 1)[1].strip() for l in head.split(b"\r\n") if l.lower().startswith(b"content-length:")][0])
        while len(rest) < cl:
            rest += s.recv(4096)
        assert rest[:cl] == b"tls=true alpn=http/1.1", rest[:cl]
        rest = rest[cl:]

        # Keep-alive req #2: POST /echo with Expect: 100-continue over TLS
        payload = b"Z" * 65536
        s.sendall(f"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(payload)}\r\nExpect: 100-continue\r\n\r\n".encode())
        cont, rest = recv_until(rest, b"\r\n\r\n")
        assert cont.startswith(b"HTTP/1.1 100 Continue"), cont
        s.sendall(payload)
        head, rest = recv_until(rest, b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200 OK"), head
        while len(rest) < len(payload):
            rest += s.recv(16384)
        assert rest[:len(payload)] == payload
        rest = rest[len(payload):]

        # Keep-alive req #3: GET /stream with Connection: close -> verify trailers + clean TLS close_notify!
        s.sendall(b"GET /stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        all_data = rest
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            all_data += chunk
        assert b"chunk-one-" in all_data and b"chunk-two" in all_data, all_data
        assert b"X-Tls-Trailer: verified" in all_data, all_data

# (c) wss:// WebSockets over TLS 1.3 (text, 70 KiB binary, fragmented + interleaved Ping, clean Close).
def mask_frame(fin, opcode, payload, mask=b"\x13\x37\xca\xfe"):
    hdr = bytearray([((0x80 if fin else 0) | opcode)])
    n = len(payload)
    if n <= 125:
        hdr.append(0x80 | n)
    elif n <= 65535:
        hdr.append(0x80 | 126)
        hdr += struct.pack("!H", n)
    else:
        hdr.append(0x80 | 127)
        hdr += struct.pack("!Q", n)
    hdr += mask
    masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
    return bytes(hdr) + masked

def read_ws_frame(s, buf):
    def need(k):
        nonlocal buf
        while len(buf) < k:
            c = s.recv(16384)
            assert c, "unexpected EOF on wss"
            buf += c
    need(2)
    b0, b1 = buf[0], buf[1]
    assert (b1 & 0x80) == 0, "server frame must not be masked"
    op = b0 & 0x0f
    l7 = b1 & 0x7f
    if l7 <= 125:
        plen, off = l7, 2
    elif l7 == 126:
        need(4)
        plen, off = struct.unpack("!H", buf[2:4])[0], 4
    else:
        need(10)
        plen, off = struct.unpack("!Q", buf[2:10])[0], 10
    need(off + plen)
    payload = buf[off:off + plen]
    return op, payload, buf[off + plen:]

with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
    with ctx.wrap_socket(raw, server_hostname="localhost") as s:
        assert s.version() == "TLSv1.3"
        s.sendall(
            b"GET /ws/room/secure HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Upgrade: websocket\r\n"
            b"Connection: Upgrade\r\n"
            b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            b"Sec-WebSocket-Version: 13\r\n"
            b"Sec-WebSocket-Protocol: chat\r\n\r\n"
        )
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += s.recv(4096)
        idx = buf.index(b"\r\n\r\n") + 4
        head, buf = buf[:idx], buf[idx:]
        assert head.startswith(b"HTTP/1.1 101 Switching Protocols"), head
        assert b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" in head
        assert b"Sec-WebSocket-Protocol: chat" in head

        op, data, buf = read_ws_frame(s, buf)
        assert op == 1 and data == b"welcome:secure", (op, data)

        # Fragmented UTF-8 + interleaved Ping over wss://
        s.sendall(
            mask_frame(False, 1, b"wss-")
            + mask_frame(True, 9, b"hb-tls")
            + mask_frame(True, 0, "ok-🔐".encode())
        )
        op1, d1, buf = read_ws_frame(s, buf)
        assert op1 == 10 and d1 == b"hb-tls", (op1, d1)
        op2, d2, buf = read_ws_frame(s, buf)
        assert op2 == 1 and d2.decode() == "secure:wss-ok-🔐", (op2, d2)

        # 70 KiB binary echo over wss://
        big_bin = bytes((i * 29) % 251 for i in range(70000))
        s.sendall(mask_frame(True, 2, big_bin))
        op3, d3, buf = read_ws_frame(s, buf)
        assert op3 == 2 and d3 == big_bin

        # Clean WS Close(1000) + clean TLS close_notify
        s.sendall(mask_frame(True, 8, struct.pack("!H", 1000) + b"done"))
        op4, d4, buf = read_ws_frame(s, buf)
        assert op4 == 8 and d4[:2] == struct.pack("!H", 1000)
        assert s.recv(1024) == b""

print("OK")
"#;

    let py_out = Command::new("python3")
        .args(["-c", py_script, &port.to_string()])
        .output()
        .expect("python3 must be installed");
    assert!(
        py_out.status.success(),
        "python TLS/WSS test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&py_out.stdout),
        String::from_utf8_lossy(&py_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&py_out.stdout).trim(), "OK");

    server.shutdown();
}

#[cfg(target_os = "linux")]
#[test]
fn ws_rfc6455_conformance_io_uring() {
    run_ws_plain_suite(Backend::IoUring);
}

#[cfg(target_os = "linux")]
#[test]
fn ws_rfc6455_conformance_epoll() {
    run_ws_plain_suite(Backend::Epoll);
}

#[cfg(target_os = "macos")]
#[test]
fn ws_rfc6455_conformance_kqueue() {
    run_ws_plain_suite(Backend::Kqueue);
}

#[cfg(target_os = "linux")]
#[test]
fn tls13_alpn_and_wss_conformance_io_uring() {
    run_tls_and_wss_suite(Backend::IoUring);
}

#[cfg(target_os = "linux")]
#[test]
fn tls13_alpn_and_wss_conformance_epoll() {
    run_tls_and_wss_suite(Backend::Epoll);
}

#[cfg(target_os = "macos")]
#[test]
fn tls13_alpn_and_wss_conformance_kqueue() {
    run_tls_and_wss_suite(Backend::Kqueue);
}

#[test]
fn tls_invalid_cert_path_fails_fast() {
    let cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        tls: Some(TlsConfig::new(
            "/nonexistent/cert.pem",
            "/nonexistent/key.pem",
        )),
        ..ServerConfig::default()
    };
    let app = App::with_config(cfg);
    match app.start_background() {
        Err(ferro_http::Error::Tls(_)) => {}
        Ok(_) => panic!("expected TLS startup error"),
        Err(other) => panic!("expected Error::Tls, got {other}"),
    }
}

fn generate_ca_and_san_leaf(
    dir: &TempDir,
    prefix: &str,
    san: &str,
    ca_cert: &std::path::Path,
    ca_key: &std::path::Path,
) -> (PathBuf, PathBuf) {
    let key = dir.path().join(format!("{prefix}.key"));
    let csr = dir.path().join(format!("{prefix}.csr"));
    let cert = dir.path().join(format!("{prefix}.crt"));
    let ext = dir.path().join(format!("{prefix}.ext"));

    fs::write(
        &ext,
        format!(
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName={san}\n"
        ),
    )
    .unwrap();

    let run = |args: &[&str]| {
        let st = Command::new("openssl")
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .expect("openssl CLI must be installed");
        assert!(st.success(), "openssl {args:?} failed");
    };

    run(&[
        "req",
        "-new",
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
        "/CN=wrong.example",
    ]);
    run(&[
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

#[test]
fn tls_client_verifies_ip_literal_san_and_rejects_mismatch() {
    let dir = TempDir::new("ferro-ip-san");
    let ca_cert = dir.path().join("ca.crt");
    let ca_key = dir.path().join("ca.key");
    let st = Command::new("openssl")
        .args([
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
            "/CN=Ferro Test CA",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("openssl CLI must be installed");
    assert!(st.success(), "openssl CA generation failed");

    let (bad_cert, bad_key) =
        generate_ca_and_san_leaf(&dir, "bad", "DNS:wrong.example", &ca_cert, &ca_key);
    let (good_cert, good_key) =
        generate_ca_and_san_leaf(&dir, "good", "IP:127.0.0.1", &ca_cert, &ca_key);

    // 1. Server with cert signed by trusted CA, but SAN only has DNS:wrong.example.
    //    Client connecting to https://127.0.0.1:<port> with verification enabled MUST reject it!
    let mut bad_cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        tls: Some(TlsConfig::new(&bad_cert, &bad_key)),
        ..ServerConfig::default()
    };
    bad_cfg.scaling.min_workers = 1;
    bad_cfg.scaling.max_workers = 1;
    let mut bad_app = App::with_config(bad_cfg);
    bad_app.get("/ok", |_| "nope").unwrap();
    let bad_srv = bad_app.start_background().unwrap();
    let bad_port = bad_srv.addr().port();

    // 2. Server with cert signed by trusted CA with IP:127.0.0.1 SAN MUST succeed!
    let mut good_cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        tls: Some(TlsConfig::new(&good_cert, &good_key)),
        ..ServerConfig::default()
    };
    good_cfg.scaling.min_workers = 1;
    good_cfg.scaling.max_workers = 1;
    let mut good_app = App::with_config(good_cfg);
    good_app.get("/ok", |_| "verified-ip").unwrap();
    let good_srv = good_app.start_background().unwrap();
    let good_port = good_srv.addr().port();

    ferro_http::block_on(async {
        let client = ferro_http::Client::with_config(ferro_http::ClientConfig {
            ca_pem: Some(ca_cert.clone()),
            insecure_skip_verify: false,
            ..ferro_http::ClientConfig::default()
        });

        let mismatch = client
            .get(format!("https://127.0.0.1:{bad_port}/ok"))
            .send()
            .await;
        assert!(
            mismatch.is_err(),
            "HTTPS client to IP literal must reject cert lacking matching IP SAN, got {mismatch:?}"
        );

        let matched = client
            .get(format!("https://127.0.0.1:{good_port}/ok"))
            .send()
            .await
            .expect("HTTPS client to IP literal must accept cert with matching IP:127.0.0.1 SAN");
        assert_eq!(matched.status(), StatusCode::OK);
        assert_eq!(matched.text().unwrap(), "verified-ip");
    });

    bad_srv.shutdown();
    good_srv.shutdown();
}
