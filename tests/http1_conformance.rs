#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ferro_http::{
    App, Backend, BodySink, BodyStream, Compression, Cors, HeaderMap, Method, PanicRecovery,
    Response, SameSite, ServerConfig, ServerHandle, SetCookie, StatusCode,
};

struct RawResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn send_and_read(addr: SocketAddr, raw_req: &[u8]) -> RawResponse {
    let mut stream = TcpStream::connect(addr).expect("connect failed");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(raw_req).expect("write failed");
    read_one_response(&mut stream, raw_req.starts_with(b"HEAD "))
}

fn read_retry(stream: &mut TcpStream, buf: &mut [u8]) -> usize {
    loop {
        match stream.read(buf) {
            Ok(n) => return n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => panic!("read failed: {e}"),
        }
    }
}

fn read_one_response(stream: &mut TcpStream, is_head: bool) -> RawResponse {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        let n = read_retry(stream, &mut tmp);
        assert!(
            n > 0,
            "EOF before response headers; got {:?}",
            String::from_utf8_lossy(&buf)
        );
        buf.extend_from_slice(&tmp[..n]);
    };

    let head_str = std::str::from_utf8(&buf[..head_end - 4]).expect("non-utf8 headers");
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().expect("missing status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("missing status code")
        .parse()
        .expect("bad status code");

    let mut headers = Vec::new();
    for line in lines {
        let (k, v) = line.split_once(':').expect("malformed response header");
        headers.push((k.trim().to_owned(), v.trim().to_owned()));
    }

    let mut rest = buf[head_end..].to_vec();
    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked")
    });
    let content_length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse::<usize>().ok());

    let body = if is_head || matches!(status, 100..=199 | 204 | 304) {
        Vec::new()
    } else if is_chunked {
        loop {
            if let Some(decoded) = try_decode_chunked(&rest) {
                break decoded;
            }
            let n = read_retry(stream, &mut tmp);
            assert!(n > 0, "unexpected EOF in chunked body");
            rest.extend_from_slice(&tmp[..n]);
        }
    } else if let Some(cl) = content_length {
        while rest.len() < cl {
            let n = read_retry(stream, &mut tmp);
            assert!(n > 0, "unexpected EOF reading body ({}/{cl})", rest.len());
            rest.extend_from_slice(&tmp[..n]);
        }
        rest.truncate(cl);
        rest
    } else {
        loop {
            let n = read_retry(stream, &mut tmp);
            if n == 0 {
                break;
            }
            rest.extend_from_slice(&tmp[..n]);
        }
        rest
    };

    RawResponse {
        status,
        headers,
        body,
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn try_decode_chunked(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let crlf = find_subslice(&data[pos..], b"\r\n")?;
        let size_str = std::str::from_utf8(&data[pos..pos + crlf]).ok()?;
        let size = usize::from_str_radix(size_str.split(';').next()?.trim(), 16).ok()?;
        pos += crlf + 2;
        if size == 0 {
            if data.len() < pos + 2 || &data[pos..pos + 2] != b"\r\n" {
                return None;
            }
            return Some(out);
        }
        if data.len() < pos + size + 2 {
            return None;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2;
    }
}

struct TempDocroot {
    dir: PathBuf,
    outside: PathBuf,
}

impl TempDocroot {
    fn create(tag: &str) -> Self {
        let base =
            std::env::temp_dir().join(format!("ferro_http_test_{}_{}", std::process::id(), tag));
        let dir = base.join("www");
        let outside = base.join("secret.txt");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("index.html"), b"<html>hello ferro</html>\n").unwrap();
        fs::write(dir.join("sub/index.html"), b"sub-index").unwrap();
        fs::write(&outside, b"TOP_SECRET").unwrap();
        let _ = symlink(&outside, dir.join("escape.txt"));

        // 1 MiB deterministic file for sendfile verification.
        let mut big = Vec::with_capacity(1024 * 1024);
        for i in 0..(1024 * 1024) {
            big.push((i % 251) as u8);
        }
        fs::write(dir.join("big.bin"), &big).unwrap();

        Self { dir, outside }
    }
}

impl Drop for TempDocroot {
    fn drop(&mut self) {
        if let Some(parent) = self.dir.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }
}

struct TrailingStream {
    sent: bool,
}

impl BodyStream for TrailingStream {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        if self.sent {
            None
        } else {
            self.sent = true;
            Some(b"streamed-payload".to_vec())
        }
    }

    fn trailers(&mut self) -> Option<HeaderMap> {
        let mut h = HeaderMap::new();
        h.append("X-Stream-Digest", "ok42");
        Some(h)
    }
}

struct UploadCounter {
    bytes: usize,
}

impl BodySink for UploadCounter {
    fn on_chunk(&mut self, chunk: &[u8]) -> Result<(), Response> {
        self.bytes += chunk.len();
        Ok(())
    }

    fn on_finish(self: Box<Self>, _trailers: HeaderMap) -> Response {
        Response::created().text(format!("uploaded:{}", self.bytes))
    }
}

fn start_test_app(backend: Backend, docroot: &PathBuf) -> ServerHandle {
    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend,
        ..Default::default()
    };
    cfg.scaling.min_workers = 2;
    cfg.scaling.max_workers = 6; // Intentionally > 2 cores on test VM.
    cfg.offload.threads = 8;
    cfg.limits.max_body_bytes = 64 * 1024;
    cfg.timeouts.keep_alive_idle = Duration::from_secs(2);
    cfg.timeouts.read_headers = Duration::from_secs(2);
    cfg.timeouts.lingering_close = Duration::from_millis(500);

    let mut app = App::with_config(cfg);
    app.use_middleware(PanicRecovery);
    app.use_middleware(Compression::new().min_bytes(64));
    app.use_middleware(Cors::permissive());

    app.get("/health", |_| Response::ok().text("ok")).unwrap();
    app.get("/meta", |req| {
        let peer = req
            .remote_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_default();
        let client = req
            .client_ip(true)
            .map(|ip| ip.to_string())
            .unwrap_or_default();
        let sid = req.cookie("sid").unwrap_or("none").to_owned();
        Response::ok()
            .set_cookie(
                SetCookie::new("resp", "1")
                    .path("/")
                    .http_only(true)
                    .same_site(SameSite::Lax),
            )
            .text(format!("peer={peer};client={client};sid={sid}"))
    })
    .unwrap();
    app.get("/early", |_| {
        Response::ok()
            .early_hint("Link", "</app.css>; rel=preload; as=style")
            .text("after-hints")
    })
    .unwrap();
    app.get("/compressible", |_| {
        Response::ok()
            .header("ETag", "\"strong-etag\"")
            .text("hello ferro-http compression! ".repeat(40))
    })
    .unwrap();
    app.get("/stream-trailers", |_| {
        Response::ok()
            .header("Trailer", "X-Stream-Digest")
            .stream(TrailingStream { sent: false })
    })
    .unwrap();
    app.post_stream("/upload-big", 4 * 1024 * 1024, |req| {
        if req.header("authorization") != Some("Bearer secret") {
            return Err(Response::error_text(StatusCode::UNAUTHORIZED));
        }
        Ok(Box::new(UploadCounter { bytes: 0 }))
    })
    .unwrap();
    app.mount_static_cached("/cached", docroot, 64, 64 * 1024, Duration::from_secs(5))
        .unwrap();
    app.get("/users/:id", |req| {
        let id = req.param("id").unwrap_or("");
        let role = req.query_param("role").unwrap_or_else(|| "guest".into());
        Response::ok().json_raw(format!(r#"{{"id":"{id}","role":"{role}"}}"#))
    })
    .unwrap();
    app.post("/echo", |req| {
        let trailers = req.trailers().get("x-sig").unwrap_or("none").to_owned();
        Response::created()
            .header("X-Echo-Trailer", trailers)
            .bytes(req.body_bytes().to_vec())
    })
    .unwrap();
    app.put("/items/:id", |req| {
        Response::ok().text(format!(
            "put:{}:{}",
            req.param("id").unwrap(),
            String::from_utf8_lossy(req.body_bytes())
        ))
    })
    .unwrap();
    app.patch("/items/:id", |req| {
        Response::ok().text(format!(
            "patch:{}:{}",
            req.param("id").unwrap(),
            String::from_utf8_lossy(req.body_bytes())
        ))
    })
    .unwrap();
    app.delete("/items/:id", |_| Response::no_content())
        .unwrap();
    app.route(Method::Custom("PURGE".into()), "/cache", |_| {
        Response::ok().text("purged")
    })
    .unwrap();
    app.get("/stream", |_| {
        let mut n = 0u32;
        Response::ok()
            .header("Content-Type", "text/plain")
            .stream(move || {
                if n >= 4 {
                    return None;
                }
                n += 1;
                Some(format!("part-{n};").into_bytes())
            })
    })
    .unwrap();
    app.post_blocking("/slow-work", |req| {
        std::thread::sleep(Duration::from_millis(40));
        Response::ok().text(format!("done:{}", req.body_bytes().len()))
    })
    .unwrap();
    app.mount_static("/static", docroot).unwrap();

    app.start_background().expect("server failed to start")
}

fn run_conformance_suite(backend: Backend, tag: &str) {
    let doc = TempDocroot::create(tag);
    let _ = &doc.outside;
    let handle = start_test_app(backend, &doc.dir);
    let addr = handle.addr();

    // 1. Core methods: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS, custom PURGE.
    let r = send_and_read(
        addr,
        b"GET /users/42?role=admin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.body, br#"{"id":"42","role":"admin"}"#);
    assert!(r.header("date").is_some());
    assert!(r.header("server").is_some());

    let r = send_and_read(
        addr,
        b"HEAD /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-length"), Some("2"));
    assert!(r.body.is_empty());

    let r = send_and_read(
        addr,
        b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world",
    );
    assert_eq!(r.status, 201);
    assert_eq!(r.body, b"hello world");

    let r = send_and_read(
        addr,
        b"PUT /items/7 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nfoo",
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"put:7:foo");

    let r = send_and_read(
        addr,
        b"PATCH /items/7 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbar",
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"patch:7:bar");

    let r = send_and_read(
        addr,
        b"DELETE /items/7 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 204);
    assert!(r.header("content-length").is_none());

    let r = send_and_read(
        addr,
        b"PURGE /cache HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"purged");

    let r = send_and_read(
        addr,
        b"OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 204);
    let allow = r.header("allow").unwrap();
    assert!(allow.contains("GET") && allow.contains("POST") && allow.contains("PURGE"));

    // 405 Method Not Allowed includes accurate Allow header.
    let r = send_and_read(
        addr,
        b"DELETE /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 405);
    assert!(r.header("allow").unwrap().contains("GET"));

    // 2. Chunked request body with extensions & trailers.
    let r = send_and_read(
        addr,
        b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
          5;foo=bar\r\nferro\r\n5\r\n-http\r\n0\r\nX-Sig: ok99\r\n\r\n",
    );
    assert_eq!(r.status, 201);
    assert_eq!(r.body, b"ferro-http");
    assert_eq!(r.header("x-echo-trailer"), Some("ok99"));

    // 3. Chunked streaming response on HTTP/1.1 AND close-delimited fallback on HTTP/1.0.
    let r = send_and_read(
        addr,
        b"GET /stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.header("transfer-encoding"), Some("chunked"));
    assert_eq!(r.body, b"part-1;part-2;part-3;part-4;");

    let r = send_and_read(addr, b"GET /stream HTTP/1.0\r\n\r\n");
    assert_eq!(r.status, 200);
    assert!(r.header("transfer-encoding").is_none());
    assert_eq!(r.body, b"part-1;part-2;part-3;part-4;");

    // 4. Expect: 100-continue (happy path, 405 early reject, 413 early reject, 417 bad expect).
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(
            b"POST /echo HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 4\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut interim = [0u8; 64];
        let n = s.read(&mut interim).unwrap();
        assert!(std::str::from_utf8(&interim[..n])
            .unwrap()
            .starts_with("HTTP/1.1 100 Continue"));
        s.write_all(b"ping").unwrap();
        let final_r = read_one_response(&mut s, false);
        assert_eq!(final_r.status, 201);
        assert_eq!(final_r.body, b"ping");
    }
    let r = send_and_read(
        addr,
        b"POST /health HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 10\r\n\r\n",
    );
    assert_eq!(r.status, 405);

    let r = send_and_read(
        addr,
        b"POST /echo HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 999999\r\n\r\n",
    );
    assert_eq!(r.status, 413);

    let r = send_and_read(
        addr,
        b"POST /echo HTTP/1.1\r\nHost: localhost\r\nExpect: something-weird\r\nContent-Length: 2\r\n\r\n",
    );
    assert_eq!(r.status, 417);

    // 5. Pipelined requests in one packet + HTTP/1.0 keep-alive echo.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(
            b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n\
              POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nhi\
              GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8(raw).unwrap();
        assert_eq!(text.matches("HTTP/1.1 ").count(), 3, "got: {text}");
        assert!(text.contains("HTTP/1.1 201 Created"));
    }
    let r = send_and_read(
        addr,
        b"GET /health HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.header("connection"), Some("keep-alive"));

    // 6. Strict RFC 9112 syntax & anti-smuggling rejections.
    for (name, payload, expected) in [
        ("missing host", &b"GET /health HTTP/1.1\r\n\r\n"[..], 400u16),
        ("dup host", &b"GET /health HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"[..], 400),
        ("bare lf", &b"GET /health HTTP/1.1\nHost: a\n\n"[..], 400),
        ("obs-fold", &b"GET /health HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n 2\r\n\r\n"[..], 400),
        ("te+cl", &b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n"[..], 400),
        ("te on 1.0", &b"POST /echo HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n"[..], 400),
        ("te not chunked", &b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n"[..], 400),
        ("te gzip,chunked", &b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"[..], 501),
        ("mismatched cl", &b"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n"[..], 400),
        ("bad version", &b"GET /health HTTP/2.0\r\nHost: a\r\n\r\n"[..], 505),
        ("asterisk on GET", &b"GET * HTTP/1.1\r\nHost: a\r\n\r\n"[..], 400),
    ] {
        let r = send_and_read(addr, payload);
        assert_eq!(r.status, expected, "case '{name}' failed on backend {backend:?}");
    }

    // Oversized URI (414) and oversized headers (431).
    let long_uri = format!("GET /{} HTTP/1.1\r\nHost: a\r\n\r\n", "a".repeat(9000));
    assert_eq!(send_and_read(addr, long_uri.as_bytes()).status, 414);

    let mut many_headers = String::from("GET /health HTTP/1.1\r\nHost: a\r\n");
    for i in 0..105 {
        many_headers.push_str(&format!("X-H{i}: v\r\n"));
    }
    many_headers.push_str("\r\n");
    assert_eq!(send_and_read(addr, many_headers.as_bytes()).status, 431);

    // 7. Static files: index.html, traversal blocked, ETag 304, If-Match 412, Range 206/416, 1 MiB sendfile.
    let r = send_and_read(
        addr,
        b"GET /static/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"<html>hello ferro</html>\n");
    let etag = r.header("etag").unwrap().to_owned();

    let r = send_and_read(
        addr,
        format!("GET /static/ HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: W/{etag}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    );
    assert_eq!(r.status, 304);

    let r = send_and_read(
        addr,
        b"GET /static/ HTTP/1.1\r\nHost: localhost\r\nIf-Match: \"wrong\"\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 412);

    let r = send_and_read(
        addr,
        b"GET /static/escape.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 404);

    let r = send_and_read(
        addr,
        b"GET /static/../secret.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 404);

    let r = send_and_read(
        addr,
        b"GET /static/index.html HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-5\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 206);
    assert_eq!(r.body, b"<html>");
    assert_eq!(r.header("content-range"), Some("bytes 0-5/25"));

    let r = send_and_read(
        addr,
        b"GET /static/index.html HTTP/1.1\r\nHost: localhost\r\nRange: bytes=999-1000\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 416);

    // 1 MiB zero-copy sendfile verification.
    let r = send_and_read(
        addr,
        b"GET /static/big.bin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.body.len(), 1024 * 1024);
    assert!(r
        .body
        .iter()
        .enumerate()
        .all(|(i, &b)| b == (i % 251) as u8));

    // 8. Lingering close: oversized request with trailing unread bytes still delivers 413 cleanly (no RST loss).
    let mut big_bad =
        b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 999999\r\n\r\n".to_vec();
    big_bad.extend_from_slice(&vec![b'x'; 8192]);
    let r = send_and_read(addr, &big_bad);
    assert_eq!(r.status, 413);

    // 9. Offload pool: 8 concurrent 40ms blocking POSTs run in parallel while fast `/health` stays snappy.
    let start = Instant::now();
    let fast_ok = Arc::new(AtomicUsize::new(0));
    let mut threads = Vec::new();
    for _ in 0..8 {
        threads.push(std::thread::spawn(move || {
            let r = send_and_read(
                addr,
                b"POST /slow-work HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\nwork",
            );
            assert_eq!(r.status, 200);
            assert_eq!(r.body, b"done:4");
        }));
    }
    std::thread::sleep(Duration::from_millis(10));
    let fast_start = Instant::now();
    let hr = send_and_read(
        addr,
        b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(hr.status, 200);
    assert!(
        fast_start.elapsed() < Duration::from_millis(30),
        "fast route was stalled by blocking handlers: {:?}",
        fast_start.elapsed()
    );
    fast_ok.fetch_add(1, Ordering::Relaxed);
    for t in threads {
        t.join().unwrap();
    }
    assert!(
        start.elapsed() < Duration::from_millis(250),
        "8x 40ms blocking handlers did not execute in parallel: {:?}",
        start.elapsed()
    );

    // 10. Phase 1: remote_addr, Forwarded client_ip, Cookie/Set-Cookie.
    let r = send_and_read(
        addr,
        b"GET /meta HTTP/1.1\r\nHost: localhost\r\nForwarded: for=203.0.113.9\r\nCookie: sid=xyz\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"peer=127.0.0.1;client=203.0.113.9;sid=xyz");
    assert_eq!(
        r.header("set-cookie"),
        Some("resp=1; Path=/; HttpOnly; SameSite=Lax")
    );

    // 11. Phase 1: 103 Early Hints emitted ahead of 200 OK.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(b"GET /early HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8(raw).unwrap();
        assert!(text.starts_with("HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload; as=style\r\n\r\nHTTP/1.1 200 OK\r\n"));
        assert!(text.ends_with("after-hints"));
    }

    // 12. Phase 1: Chunked response trailers.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(
            b"GET /stream-trailers HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8(raw).unwrap();
        assert!(text.contains("Transfer-Encoding: chunked\r\n"));
        assert!(
            text.contains("streamed-payload\r\n0\r\nX-Stream-Digest: ok42\r\n\r\n"),
            "got: {text}"
        );
    }

    // 13. Phase 1: Streaming large upload (2 MiB > 64 KiB global limit) + early 401 reject on Expect: 100-continue.
    {
        let r = send_and_read(
            addr,
            b"POST /upload-big HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(r.status, 401);

        let payload_len = 2 * 1024 * 1024;
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let hdr = format!(
            "POST /upload-big HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret\r\nContent-Length: {payload_len}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(hdr.as_bytes()).unwrap();
        let chunk = vec![b'A'; 64 * 1024];
        for _ in 0..(payload_len / chunk.len()) {
            s.write_all(&chunk).unwrap();
        }
        let resp = read_one_response(&mut s, false);
        assert_eq!(resp.status, 201);
        assert_eq!(resp.body, format!("uploaded:{payload_len}").as_bytes());
    }

    // 14. Phase 1: Multipart byte ranges & cached StaticFiles.
    let r = send_and_read(
        addr,
        b"GET /static/index.html HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-5, 18-24\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 206);
    assert!(r
        .header("content-type")
        .unwrap()
        .starts_with("multipart/byteranges; boundary="));
    let body_text = String::from_utf8(r.body).unwrap();
    assert!(body_text.contains("Content-Range: bytes 0-5/25"));
    assert!(body_text.contains("Content-Range: bytes 18-24/25"));

    let r1 = send_and_read(
        addr,
        b"GET /cached/index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let r2 = send_and_read(
        addr,
        b"GET /cached/index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r1.status, 200);
    assert_eq!(r2.status, 200);
    assert_eq!(r2.body, b"<html>hello ferro</html>\n");
    assert_eq!(
        send_and_read(
            addr,
            b"GET /cached/escape.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        )
        .status,
        404
    );

    // 15. Phase 1: Compression middleware (zstd, br, gzip) + Vary + weakened ETag.
    for enc in ["zstd", "br", "gzip"] {
        let req = format!(
            "GET /compressible HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: {enc}\r\nConnection: close\r\n\r\n"
        );
        let r = send_and_read(addr, req.as_bytes());
        assert_eq!(r.status, 200);
        assert_eq!(r.header("content-encoding"), Some(enc));
        assert_eq!(r.header("vary"), Some("Accept-Encoding"));
        assert_eq!(r.header("etag"), Some("W/\"strong-etag\""));
        assert!(
            r.body.len() < 120,
            "{enc} did not compress effectively: {} bytes",
            r.body.len()
        );
    }

    handle.shutdown();
}

#[cfg(target_os = "linux")]
#[test]
fn conformance_io_uring_backend() {
    run_conformance_suite(Backend::IoUring, "uring");
}

#[cfg(target_os = "linux")]
#[test]
fn conformance_epoll_backend() {
    run_conformance_suite(Backend::Epoll, "epoll");
}

#[cfg(target_os = "macos")]
#[test]
fn conformance_kqueue_backend() {
    run_conformance_suite(Backend::Kqueue, "kqueue");
}

#[test]
fn oversubscribed_workers_exceed_cpu_cores() {
    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend: Backend::Auto,
        ..Default::default()
    };
    cfg.scaling.min_workers = 6;
    cfg.scaling.max_workers = 8;

    let mut app = App::with_config(cfg);
    app.get("/ping", |_| Response::ok().text("pong")).unwrap();

    let handle = app.start_background().unwrap();
    assert_eq!(handle.running_workers(), 6);

    for _ in 0..24 {
        let r = send_and_read(
            handle.addr(),
            b"GET /ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"pong");
    }

    handle.shutdown();
}

#[test]
fn ipv6_dual_stack_slowloris_and_per_ip_limit() {
    // 1. IPv6 dual-stack (`[::]:0`) accepts both IPv6 `[::1]` and IPv4 `127.0.0.1`.
    let cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        backend: Backend::Auto,
        ..Default::default()
    };
    let mut app = App::with_config(cfg);
    app.get("/ip", |req| {
        Response::ok().text(
            req.remote_addr()
                .map(|a| a.ip().to_string())
                .unwrap_or_default(),
        )
    })
    .unwrap();
    let handle = app.start_background().unwrap();
    let port = handle.addr().port();

    let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
    let r6 = send_and_read(
        v6_addr,
        b"GET /ip HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r6.status, 200);
    assert_eq!(r6.body, b"::1");

    let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let r4 = send_and_read(
        v4_addr,
        b"GET /ip HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r4.status, 200);
    assert_eq!(r4.body, b"127.0.0.1");
    handle.shutdown();

    // 2. Slowloris total request deadline returns 408 even while client keeps trickling bytes.
    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend: Backend::Auto,
        ..Default::default()
    };
    cfg.timeouts.read_headers = Duration::from_secs(5);
    cfg.timeouts.read_body_or_write = Duration::from_secs(5);
    cfg.timeouts.request_total = Duration::from_millis(250);
    let mut app = App::with_config(cfg);
    app.post("/slow", |req| {
        Response::ok().bytes(req.body_bytes().to_vec())
    })
    .unwrap();
    let handle = app.start_background().unwrap();
    {
        let mut s = TcpStream::connect(handle.addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(b"POST /slow HTTP/1.1\r\nHost: a\r\nContent-Length: 100\r\n\r\n")
            .unwrap();
        for _ in 0..8 {
            std::thread::sleep(Duration::from_millis(50));
            if s.write_all(b"x").is_err() {
                break;
            }
        }
        let r = read_one_response(&mut s, false);
        assert_eq!(r.status, 408);
    }
    handle.shutdown();

    // 3. Per-IP connection cap rejects the 3rd simultaneous connection with 429.
    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend: Backend::Auto,
        ..Default::default()
    };
    cfg.limits.max_connections_per_ip = Some(2);
    let mut app = App::with_config(cfg);
    app.get("/ok", |_| Response::ok().text("ok")).unwrap();
    let handle = app.start_background().unwrap();
    let _c1 = TcpStream::connect(handle.addr()).unwrap();
    let _c2 = TcpStream::connect(handle.addr()).unwrap();
    std::thread::sleep(Duration::from_millis(40));
    let r = send_and_read(
        handle.addr(),
        b"GET /ok HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r.status, 429);
    drop(_c1);
    drop(_c2);
    std::thread::sleep(Duration::from_millis(40));
    let r_after = send_and_read(
        handle.addr(),
        b"GET /ok HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(r_after.status, 200);
    handle.shutdown();
}

#[test]
fn pipelining_16_deep_and_partial_tail() {
    let cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        backend: Backend::Auto,
        ..Default::default()
    };
    let mut app = App::with_config(cfg);
    app.get("/p/:n", |req| {
        Response::ok().text(req.param("n").unwrap_or("").to_string())
    })
    .unwrap();
    let handle = app.start_background().unwrap();

    let mut s = TcpStream::connect(handle.addr()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut batch = Vec::new();
    for i in 0..16 {
        batch.extend_from_slice(
            format!("GET /p/{i} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes(),
        );
    }
    // Append partial 17th request right after the 16 complete pipelined requests.
    batch.extend_from_slice(b"GET /p/16 HTTP/1.1\r\nHost: loca");
    s.write_all(&batch).unwrap();

    let mut rx = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut parsed_bodies = Vec::new();
    while parsed_bodies.len() < 16 {
        let n = read_retry(&mut s, &mut tmp);
        assert!(
            n > 0,
            "unexpected EOF after {} responses",
            parsed_bodies.len()
        );
        rx.extend_from_slice(&tmp[..n]);
        while let Some(head_pos) = find_subslice(&rx, b"\r\n\r\n") {
            let head_end = head_pos + 4;
            let head_str = std::str::from_utf8(&rx[..head_pos]).unwrap();
            assert!(head_str.starts_with("HTTP/1.1 200 OK\r\n"));
            let cl = head_str
                .split("\r\n")
                .skip(1)
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().unwrap())
                })
                .unwrap();
            if rx.len() < head_end + cl {
                break;
            }
            parsed_bodies.push(rx[head_end..head_end + cl].to_vec());
            rx.drain(..head_end + cl);
        }
    }
    for (i, body) in parsed_bodies.iter().enumerate() {
        assert_eq!(body.as_slice(), format!("{i}").as_bytes());
    }
    assert!(rx.is_empty());

    // Complete the 17th request with Connection: close.
    s.write_all(b"lhost\r\nConnection: close\r\n\r\n").unwrap();
    let r16 = read_one_response(&mut s, false);
    assert_eq!(r16.status, 200);
    assert_eq!(r16.body, b"16");
    handle.shutdown();
}
