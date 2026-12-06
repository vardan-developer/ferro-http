//! HTTP/1.1, HTTP/2 (ALPN), TLS 1.2/1.3, and RFC 6455 WebSocket echo & chat-room example.
//!
//! Run (plain HTTP/WS on port 8443, or pass `<bind> <cert.pem> <key.pem>` for HTTPS/WSS + HTTP/2):
//! ```bash
//! cargo run --example tls_and_ws -- 127.0.0.1:8443
//! cargo run --example tls_and_ws -- 127.0.0.1:8443 cert.pem key.pem
//! ```
//!
//! Try it:
//! ```bash
//! curl -s http://127.0.0.1:8443/health
//! curl -k --http2 https://127.0.0.1:8443/health
//! curl -s -X POST http://127.0.0.1:8443/echo -d 'ping'
//! ```

use std::net::SocketAddr;

use ferro_http::{
    App, JsonValue, PanicRecovery, Response, ServerConfig, TlsConfig, TlsVersion, WsAccept, WsConn,
    WsHandler, WsMessage,
};

struct RoomSession {
    room: String,
    messages_seen: usize,
}

impl WsHandler for RoomSession {
    fn on_open(&mut self, conn: &mut WsConn<'_>) {
        conn.send_text(&format!("joined room '{}'", self.room));
    }

    fn on_message(&mut self, conn: &mut WsConn<'_>, msg: WsMessage) {
        self.messages_seen += 1;
        match msg {
            WsMessage::Text(text) => {
                if text == "/quit" {
                    conn.close(1000, "goodbye");
                } else {
                    conn.send_text(&format!("[{} #{}] {}", self.room, self.messages_seen, text));
                }
            }
            WsMessage::Binary(bin) => conn.send_binary(&bin),
        }
    }
}

fn main() -> ferro_http::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let bind: SocketAddr = args
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| "0.0.0.0:8443".parse().unwrap());

    let mut cfg = ServerConfig {
        bind_addr: bind,
        ..ServerConfig::default()
    };
    cfg.scaling.min_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    if cfg.scaling.max_workers < cfg.scaling.min_workers {
        cfg.scaling.max_workers = cfg.scaling.min_workers;
    }

    if let (Some(cert), Some(key)) = (args.get(2), args.get(3)) {
        cfg.tls = Some(
            TlsConfig::new(cert, key)
                .min_version(TlsVersion::Tls12)
                .alpn(["h2", "http/1.1"]),
        );
    }

    let mut app = App::with_config(cfg);
    app.use_middleware(PanicRecovery);

    app.get("/health", |req| {
        let body = JsonValue::object()
            .field("ok", true)
            .field("tls", req.is_tls())
            .field("alpn", req.alpn())
            .build();
        Response::ok().json(&body)
    })?;

    app.post("/echo", |mut req| {
        let body = req.take_body();
        Response::ok().bytes(body)
    })?;

    app.ws_fn("/ws/echo", |conn, msg| match msg {
        WsMessage::Text(text) => conn.send_text(&text),
        WsMessage::Binary(bin) => conn.send_binary(&bin),
    })?;

    app.ws("/ws/room/:name", |req, subprotocols| {
        let room = req.param("name").unwrap_or("general").to_owned();
        let mut accept = WsAccept::new(RoomSession {
            room,
            messages_seen: 0,
        });
        if subprotocols.iter().any(|p| p == "chat.v1") {
            accept = accept.subprotocol("chat.v1");
        }
        Ok(accept)
    })?;

    let scheme = if app.config().tls.is_some() {
        "https/wss"
    } else {
        "http/ws"
    };
    eprintln!("Listening ({scheme}) on {bind}");
    app.run()
}
