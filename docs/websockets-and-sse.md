# WebSockets, SSE and Streaming Uploads

This chapter covers three long-lived or streaming patterns: RFC 6455 WebSockets (`ws://`, `wss://`, and RFC 8441 HTTP/2 WebSockets), Server-Sent Events (`text/event-stream`), and constant-memory (`O(1)` RAM) streaming uploads.

## WebSockets

### Quick Echo with `app.ws_fn`

For simple stateless handlers that only need to reply to incoming frames, use `app.ws_fn`:

```rust,no_run
use ferro_http::prelude::*;
use ferro_http::WsMessage;

fn main() -> Result<()> {
    let mut app = App::new();
    app.ws_fn("/ws/echo", |conn, msg| match msg {
        WsMessage::Text(text) => conn.send_text(&text),
        WsMessage::Binary(bin) => conn.send_binary(&bin),
    })?;
    app.listen(([127, 0, 0, 1], 8080))
}
```

### Multi-Room Chat with `app.ws`, `WsHandler`, and `WsHub`

For stateful connections, subprotocol negotiation, or broadcasting across clients, implement `WsHandler` and mount it with `app.ws(path, |req, subprotocols| -> Result<WsAccept, Response>)`.

Note two exact signatures:
- The upgrade closure takes **two** arguments: `|req, subprotocols|`.
- It returns `Ok(WsAccept::new(handler))` (optionally chaining `.subprotocol(...)`, `.max_message_bytes(...)`, or `.compress(true)`), or `Err(Response)` to reject the upgrade before switching protocols.

```rust,no_run
use ferro_http::prelude::*;
use ferro_http::{WsAccept, WsConn, WsHandler, WsHub, WsMessage};

struct RoomMember {
    room: String,
    hub: WsHub,
    conn_id: Option<u64>,
}

impl WsHandler for RoomMember {
    fn on_open(&mut self, conn: &mut WsConn<'_>) {
        self.conn_id = Some(conn.id());
        self.hub.subscribe(&self.room, &conn.sender());
        conn.send_text(&format!("joined {}", self.room));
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
        if let Some(id) = self.conn_id {
            self.hub.unsubscribe_all(id);
        }
    }
}

fn main() -> Result<()> {
    let hub = WsHub::new();
    let mut app = App::new();

    let ws_hub = hub.clone();
    app.ws("/chat/:room", move |req, subprotocols| {
        let room = req.param("room").unwrap_or("lobby").to_owned();
        let mut accept = WsAccept::new(RoomMember {
            room,
            hub: ws_hub.clone(),
            conn_id: None,
        });
        if subprotocols.iter().any(|p| p == "chat.v1") {
            accept = accept.subprotocol("chat.v1");
        }
        Ok(accept)
    })?;

    // Broadcast from a regular HTTP endpoint into the same WebSocket room.
    let http_hub = hub.clone();
    app.post("/broadcast/:room", move |req| {
        let room = req.param("room").unwrap_or("lobby");
        let body = req.body_str().unwrap_or("");
        let delivered = http_hub.publish_text(room, body);
        format!("delivered={delivered}\n")
    })?;

    app.listen(([127, 0, 0, 1], 8080))
}
```

## Server-Sent Events (SSE)

`Response::sse(capacity)` returns a `(SseSender, Response)` pair with `Content-Type: text/event-stream; charset=utf-8`, `Cache-Control: no-cache`, and `X-Accel-Buffering: no` already set. `SseSender` is `Clone + Send + Sync` and wakes the worker reactor whenever you push an event — works over HTTP/1.1, TLS 1.3, and multiplexed HTTP/2.

```rust,no_run
use std::time::Duration;

use ferro_http::prelude::*;
use ferro_http::{sleep, SseEvent};

fn main() -> Result<()> {
    let mut app = App::new();

    app.get("/events", |req| {
        let count: usize = req
            .query_param("n")
            .and_then(|s| s.parse().ok())
            .unwrap_or(5)
            .min(100);

        let (tx, resp) = Response::sse(16);
        ferro_http::spawn(async move {
            for i in 1..=count {
                if tx.is_closed() {
                    break;
                }
                let ev = SseEvent::data(format!("tick #{i}"))
                    .event("update")
                    .id(i.to_string());
                if tx.send_async(ev).await.is_err() {
                    break;
                }
                sleep(Duration::from_millis(250)).await;
            }
            tx.close();
        });
        resp
    })?;

    app.listen(([127, 0, 0, 1], 8080))
}
```

Test it with `curl -N` (unbuffered streaming output):

```bash
curl -N 'http://127.0.0.1:8080/events?n=3'
```

```text
id: 1
event: update
data: tick #1

id: 2
event: update
data: tick #2

id: 3
event: update
data: tick #3
```

## O(1)-RAM Streaming Uploads (`BodySink` & `post_stream`)

Regular `post(...)` routes buffer the entire request body up to `Limits::max_body_bytes` (default `1 MiB`). For large uploads — gigabyte files, video ingestion, or checksum pipelines — use `app.post_stream(path, max_body_bytes, factory)` with a `BodySink`:

- `app.post_stream` takes **three** arguments: `(path, max_body_bytes, factory)`.
- `BodySink` requires two methods: `on_chunk(&mut self, chunk: &[u8]) -> Result<(), Response>` and `on_finish(self: Box<Self>, trailers: HeaderMap) -> Response`.
- The factory runs as soon as headers arrive (before `100 Continue`), so you can reject unauthorized or oversized uploads before reading the body.

```rust,no_run
use ferro_http::prelude::*;
use ferro_http::{BodySink, HeaderMap};

ferro_json! {
    struct UploadSummary {
        bytes: usize,
        checksum: u64,
    }
}

struct ChecksumSink {
    total: usize,
    checksum: u64,
}

impl BodySink for ChecksumSink {
    fn on_chunk(&mut self, chunk: &[u8]) -> std::result::Result<(), Response> {
        self.total += chunk.len();
        for &b in chunk {
            self.checksum = self.checksum.wrapping_add(u64::from(b));
        }
        Ok(())
    }

    fn on_finish(self: Box<Self>, _trailers: HeaderMap) -> Response {
        Response::ok().json_typed(&UploadSummary {
            bytes: self.total,
            checksum: self.checksum,
        })
    }
}

fn main() -> Result<()> {
    let mut app = App::new();

    // Accept up to 64 MiB without buffering the upload in memory.
    app.post_stream("/upload", 64 * 1024 * 1024, |_req| {
        Ok(Box::new(ChecksumSink {
            total: 0,
            checksum: 0,
        }))
    })?;

    app.listen(([127, 0, 0, 1], 8081))
}
```

Test it:

```bash
curl -s -X POST http://127.0.0.1:8081/upload --data-binary @Cargo.toml
# {"bytes":919,"checksum":81234}
```

### Streaming `multipart/form-data` with `MultipartBodySink`

Wrap a `MultipartSink` inside `MultipartBodySink::new(req, Box::new(sink))` to stream multi-file form uploads with constant memory:

```rust,no_run
use ferro_http::prelude::*;
use ferro_http::{MultipartBodySink, MultipartPartHeader, MultipartSink};

struct PartCounter {
    parts: usize,
    total_bytes: usize,
}

impl MultipartSink for PartCounter {
    fn on_part_start(&mut self, _part: MultipartPartHeader) -> std::result::Result<(), Response> {
        self.parts += 1;
        Ok(())
    }

    fn on_part_data(&mut self, chunk: &[u8]) -> std::result::Result<(), Response> {
        self.total_bytes += chunk.len();
        Ok(())
    }

    fn on_part_end(&mut self) -> std::result::Result<(), Response> {
        Ok(())
    }

    fn on_finish(self: Box<Self>) -> Response {
        Response::ok().text(format!("parts={} bytes={}\n", self.parts, self.total_bytes))
    }
}

fn main() -> Result<()> {
    let mut app = App::new();
    app.post_stream("/multipart", 128 * 1024 * 1024, |req| {
        let sink = MultipartBodySink::new(
            req,
            Box::new(PartCounter {
                parts: 0,
                total_bytes: 0,
            }),
        )?;
        Ok(Box::new(sink))
    })?;
    app.listen(([127, 0, 0, 1], 8081))
}
```
