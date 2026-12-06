//! Full-stack server showcasing WebSocket Pub/Sub (`WsHub`), native JSON/Form/Multipart
//! parsing, async `fetch()`, `ReverseProxy`, and Unix domain sockets.
//!
//! Run:
//! ```bash
//! cargo run --release --example full_stack -- --port 8080
//! cargo run --release --example full_stack -- --port 8081 --upstream http://127.0.0.1:8080
//! ```
//!
//! Try it:
//! ```bash
//! curl -s http://127.0.0.1:8080/health
//! curl -s -X POST http://127.0.0.1:8080/json -H 'Content-Type: application/json' -d '{"name":"ferro","n":41}'
//! curl -s -X POST http://127.0.0.1:8080/form -d 'a=1&b=hello+world'
//! curl -s -X POST http://127.0.0.1:8080/upload -F 'field=value'
//! curl -s -X POST http://127.0.0.1:8080/publish/lobby -d 'hello room'
//! ```

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ferro_http::{
    fetch, App, Cors, JsonValue, PanicRecovery, Response, ServerConfig, WsAccept, WsConn,
    WsHandler, WsHub, WsMessage,
};

struct ChatClient {
    room: String,
    hub: WsHub,
    id: Option<u64>,
}

impl WsHandler for ChatClient {
    fn on_open(&mut self, conn: &mut WsConn<'_>) {
        self.id = Some(conn.id());
        self.hub.subscribe(&self.room, &conn.sender());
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

fn main() -> ferro_http::Result<()> {
    let mut port: u16 = 8080;
    let mut upstream: Option<String> = None;
    let mut unix_socket: Option<String> = None;
    let mut workers: usize = 2;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-p" | "--port" => {
                if let Some(v) = args.next() {
                    port = v.parse().unwrap_or(port);
                }
            }
            "--upstream" => upstream = args.next(),
            "--unix" => unix_socket = args.next(),
            "-w" | "--workers" => {
                if let Some(v) = args.next() {
                    workers = v.parse().unwrap_or(workers);
                }
            }
            _ => {}
        }
    }

    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
        ..Default::default()
    };
    cfg.scaling.min_workers = workers;
    cfg.scaling.max_workers = workers;
    if let Some(sock) = unix_socket {
        cfg.unix_socket = Some(sock.into());
    }

    let hub = WsHub::new();
    let mut app = App::with_config(cfg);
    app.use_middleware(Cors::permissive());
    app.use_middleware(PanicRecovery);

    app.get("/health", |_| Response::ok().text("ok\n"))?;

    // Pure-Rust RFC 8259 JSON parse & serialize.
    app.post("/json", |req| match req.json() {
        Ok(val) => {
            let name = val
                .get("name")
                .and_then(JsonValue::as_str)
                .unwrap_or("world");
            let n = val.get("n").and_then(JsonValue::as_i64).unwrap_or(0);
            let out = JsonValue::object()
                .field("ok", true)
                .field("hello", name)
                .field("next", n + 1)
                .build();
            Response::ok().json(&out)
        }
        Err(e) => Response::bad_request(e.to_string()),
    })?;

    // URL-encoded form body.
    app.post("/form", |req| {
        let pairs = req.form();
        let mut obj = JsonValue::object();
        for (k, v) in pairs {
            obj.insert(k, v);
        }
        Response::ok().json(&obj.build())
    })?;

    // RFC 7578 multipart/form-data upload.
    app.post("/upload", |req| match req.multipart() {
        Ok(parts) => {
            let items: Vec<JsonValue> = parts
                .into_iter()
                .map(|p| {
                    JsonValue::object()
                        .field("name", p.name)
                        .field("filename", p.filename)
                        .field("bytes", p.data.len())
                        .build()
                })
                .collect();
            Response::ok().json(&JsonValue::Array(items))
        }
        Err(e) => Response::bad_request(e.to_string()),
    })?;

    // WebSocket Pub/Sub room + HTTP broadcast trigger.
    let ws_hub = hub.clone();
    app.ws("/ws/:room", move |req, _| {
        let room = req.param("room").unwrap_or("lobby").to_owned();
        Ok(WsAccept::new(ChatClient {
            room,
            hub: ws_hub.clone(),
            id: None,
        }))
    })?;

    let pub_hub = hub.clone();
    app.post("/publish/:room", move |req| {
        let room = req.param("room").unwrap_or("lobby");
        let sent = pub_hub.publish_text(room, req.body_str().unwrap_or(""));
        Response::ok().json(&JsonValue::object().field("delivered", sent).build())
    })?;

    // Optional reverse proxy + outbound async fetch() route when --upstream is supplied.
    if let Some(ref up) = upstream {
        app.proxy("/proxy", up.clone())?;
        let fetch_url = format!("{}/health", up.trim_end_matches('/'));
        app.get_async("/fetch-upstream", move |_| {
            let url = fetch_url.clone();
            async move {
                match fetch(&url).await {
                    Ok(r) => Response::ok().text(r.text().unwrap_or("").to_owned()),
                    Err(e) => Response::internal_error().text(e.to_string()),
                }
            }
        })?;
    }

    if let Some(ref p) = app.config().unix_socket {
        eprintln!("ferro-http full_stack listening on unix://{}", p.display());
    } else {
        eprintln!("ferro-http full_stack listening on http://0.0.0.0:{port}");
    }
    app.run()
}
