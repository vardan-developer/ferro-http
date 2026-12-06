use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use ferro_http::{
    ferro_json, ktls_rx_activations, ktls_tx_activations, App, Backend, BodySink, BodyStream,
    HeaderMap, Request, Response, ReverseProxy, ServerConfig, StaticFiles, StreamRefPoll,
    TlsConfig, WsConn, WsMessage,
};

ferro_json! {
    struct JsonIn {
        user: String,
        id: u64,
        score: u64,
        tags: Vec<String>,
    }
}

ferro_json! {
    struct JsonOut {
        ok: bool,
        user: String,
        next_id: u64,
        tag_count: u64,
        doubled: u64,
    }
}

struct Chunk16Stream {
    remaining: usize,
    chunk: Arc<Vec<u8>>,
}

impl BodyStream for Chunk16Stream {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        Some((*self.chunk).clone())
    }

    fn poll_chunk_ref(&mut self, _waker: &std::task::Waker) -> Option<StreamRefPoll<'_>> {
        if self.remaining == 0 {
            return Some(StreamRefPoll::Done);
        }
        self.remaining -= 1;
        Some(StreamRefPoll::Ready(&self.chunk))
    }
}

struct Sse50Stream {
    idx: usize,
}

impl BodyStream for Sse50Stream {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        if self.idx >= 50 {
            return None;
        }
        let i = self.idx;
        self.idx += 1;
        Some(format!("data: event-{i:02}\n\n").into_bytes())
    }
}

struct UploadSink {
    bytes: u64,
    checksum: u64,
}

impl BodySink for UploadSink {
    fn on_chunk(&mut self, chunk: &[u8]) -> std::result::Result<(), Response> {
        self.bytes += chunk.len() as u64;
        // Fast 8-byte folding checksum
        let mut h = self.checksum;
        for &b in chunk {
            h = h.wrapping_mul(31).wrapping_add(u64::from(b));
        }
        self.checksum = h;
        Ok(())
    }

    fn on_finish(self: Box<Self>, _trailers: HeaderMap) -> Response {
        Response::ok().json_raw(format!(
            r#"{{"bytes":{},"checksum":{}}}"#,
            self.bytes, self.checksum
        ))
    }
}

fn main() -> ferro_http::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut port: u16 = 8080;
    let mut workers: usize = 6;
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut ktls = false;
    let mut http3 = false;
    let mut static_dir = PathBuf::from("/tmp/bench-data");
    let mut upstream: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                port = args[i].parse().unwrap();
            }
            "--workers" => {
                i += 1;
                workers = args[i].parse().unwrap();
            }
            "--cert" => {
                i += 1;
                tls_cert = Some(PathBuf::from(&args[i]));
            }
            "--key" => {
                i += 1;
                tls_key = Some(PathBuf::from(&args[i]));
            }
            "--ktls" => ktls = true,
            "--no-ktls" => ktls = false,
            "--http3" => http3 = true,
            "--static-dir" => {
                i += 1;
                static_dir = PathBuf::from(&args[i]);
            }
            "--upstream" => {
                i += 1;
                upstream = Some(args[i].clone());
            }
            _ => {}
        }
        i += 1;
    }

    let mut cfg = ServerConfig {
        backend: Backend::Auto,
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        server_name: String::new(),
        tcp_reuseport: true,
        io_uring_fixed_files: false,
        ..ServerConfig::default()
    };
    cfg.scaling.min_workers = workers;
    cfg.scaling.max_workers = workers;
    cfg.limits.max_connections_per_ip = None;
    cfg.limits.max_connections = 65_536;

    if let (Some(cert), Some(key)) = (tls_cert, tls_key) {
        cfg.tls = Some(TlsConfig::new(cert, key).ktls(ktls));
        if http3 {
            cfg.http3 = true;
            cfg.http3_workers = workers;
        }
    }

    let mut app = App::with_config(cfg);

    app.get("/health", |_| Response::ok().text("ok\n"))?;

    app.get("/ktls-stats", |_| {
        Response::ok().json_raw(format!(
            r#"{{"tx":{},"rx":{}}}"#,
            ktls_tx_activations(),
            ktls_rx_activations()
        ))
    })?;

    app.post("/json", |req: Request| match req.json_as::<JsonIn>() {
        Ok(input) => {
            let out = JsonOut {
                ok: true,
                user: input.user,
                next_id: input.id + 1,
                tag_count: input.tags.len() as u64,
                doubled: input.score * 2,
            };
            Response::ok().json_typed(&out)
        }
        Err(_) => Response::bad_request("bad json"),
    })?;

    let static_handler = StaticFiles::new(&static_dir)?.strip_prefix("/static");
    app.route_handler(ferro_http::Method::Get, "/static/*filepath", static_handler)?;

    let chunk_8k = Arc::new(vec![b'A'; 8192]);
    app.get("/stream", move |_| {
        Response::ok()
            .set_header("Content-Type", "application/octet-stream")
            .stream(Chunk16Stream {
                remaining: 16,
                chunk: Arc::clone(&chunk_8k),
            })
    })?;

    app.get("/sse", |_| {
        Response::ok()
            .set_header("Content-Type", "text/event-stream; charset=utf-8")
            .set_header("Cache-Control", "no-cache")
            .stream(Sse50Stream { idx: 0 })
    })?;

    app.post_stream("/upload", 64 * 1024 * 1024, |_req| {
        Ok(Box::new(UploadSink {
            bytes: 0,
            checksum: 0,
        }))
    })?;

    app.ws_fn("/ws", |conn: &mut WsConn<'_>, msg: WsMessage| match msg {
        WsMessage::Text(t) => conn.send_text(&t),
        WsMessage::Binary(b) => conn.send_binary(&b),
    })?;

    if let Some(up) = upstream {
        app.proxy_handler("/proxy", ReverseProxy::new(up).strip_prefix("/proxy"))?;
    }

    app.run()
}
