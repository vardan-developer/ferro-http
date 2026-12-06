# WebSockets, SSE, Streaming, Reverse Proxy & Async Client

## WebSockets (`ws://`, `wss://`, RFC 8441 H2) & `WsHub` Pub/Sub

Implement `WsHandler` and mount with `app.ws(...)`. Supports RFC 6455, RFC 7692 `permessage-deflate` (`WsAccept::new().compress(true)`), RFC 8441 HTTP/2 Extended `CONNECT` WebSockets, cross-thread `WsSender`, and topic-based `WsHub` Pub/Sub:

```rust
use ferro_http::{App, WsAccept, WsConn, WsHandler, WsHub, WsMessage};

struct RoomMember {
    room: String,
    hub: WsHub,
    id: Option<u64>,
}

impl WsHandler for RoomMember {
    fn on_open(&mut self, conn: &mut WsConn<'_>) {
        self.id = Some(conn.id());
        self.hub.subscribe(&self.room, &conn.sender());
    }

    fn on_message(&mut self, conn: &mut WsConn<'_>, msg: WsMessage) {
        if let WsMessage::Text(text) = msg {
            self.hub.publish_text_except(&self.room, conn.id(), &text);
        }
    }

    fn on_close(&mut self, _code: Option<u16>, _reason: &str) {
        if let Some(id) = self.id {
            self.hub.unsubscribe_all(id);
        }
    }
}

let hub = WsHub::new();
app.ws("/chat/:room", move |req| {
    let room = req.param("room").unwrap_or("lobby").to_owned();
    Ok((
        WsAccept::new(),
        Box::new(RoomMember { room, hub: hub.clone(), id: None }),
    ))
})?;
```

## Push Server-Sent Events (SSE)

Works identically over HTTP/1.1, TLS 1.3, and multiplexed HTTP/2 with automatic client-disconnect detection (`tx.is_closed()`):

```rust
use std::time::Duration;
use ferro_http::{Response, SseEvent};

app.get("/events", |_req| {
    let (tx, resp) = Response::sse(32); // bounded backpressure queue
    std::thread::spawn(move || {
        for i in 1..=10 {
            if tx.is_closed() {
                break;
            }
            let ev = SseEvent::data(format!("tick {i}")).event("update").id(i.to_string());
            if tx.send(ev).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        tx.close();
    });
    resp
})?;
```

## O(1)-RAM Streaming Uploads (`BodySink` & `MultipartBodySink`)

Consume multi-gigabyte uploads incrementally without buffering the request body in RAM (works across HTTP/1.1 `Content-Length` & chunked, HTTP/2, and HTTP/3):

```rust
use ferro_http::{BodySink, BodySinkFinish, Response};

struct ChecksumSink {
    bytes: u64,
    sum: u64,
}

impl BodySink for ChecksumSink {
    fn on_chunk(&mut self, chunk: &[u8]) -> Result<(), Response> {
        self.bytes += chunk.len() as u64;
        for &b in chunk {
            self.sum = self.sum.wrapping_add(u64::from(b));
        }
        Ok(())
    }

    fn finish(self: Box<Self>, _trailers: ferro_http::HeaderMap) -> BodySinkFinish {
        BodySinkFinish::Ready(
            Response::ok().json_raw(format!(r#"{{"bytes":{},"sum":{}}}"#, self.bytes, self.sum)),
        )
    }
}

app.post_stream("/upload", |_req| Ok(Box::new(ChecksumSink { bytes: 0, sum: 0 })))?;
```

For streaming `multipart/form-data` uploads with arbitrary 1-byte chunk splits and RFC 5987 `filename*` UTF-8 support, use `MultipartBodySink` + `MultipartSink`.

## High-Speed Reverse Proxy (`ReverseProxy`)

On Linux `io_uring`, HTTP/1.1 reverse-proxy routes automatically execute on a **same-worker zero-allocation `io_uring` fast path** with per-worker lock-free keep-alive upstream pools (`263,249 RPS`, `8.7 MB RSS` — +35.8% faster than `nginx 1.30`).

Full feature set includes HTTP/1.1, HTTPS, HTTP/2 (`http2_upstream(true)` / `h2c://` / gRPC trailers), Unix Domain Sockets (`ReverseProxy::unix`), load balancing (`RoundRobin`, `Weighted`, `ConsistentHash`), circuit-breaker outlier ejection, active background health probes, O(1)-RAM inbound upload streaming (`stream_request_body(true)`), live SSE pass-through, and bidirectional WebSocket upgrade pass-through:

```rust
use std::time::Duration;
use ferro_http::{App, LoadBalance, ReverseProxy};

// Simple single-upstream proxy
app.proxy("/api", "http://127.0.0.1:9000")?;

// Load-balanced pool with active health checks & circuit-breaking
let pool = ReverseProxy::pool(["http://10.0.0.1:8080", "http://10.0.0.2:8080"])?
    .load_balance(LoadBalance::RoundRobin)
    .outlier_threshold(3, Duration::from_secs(15))
    .health_check("/health", Duration::from_secs(5))
    .stream_request_body(true);
app.mount_proxy("/v2", pool)?;
```

## Outbound Async HTTP/1.1, HTTP/2, HTTP/3 & WebSocket Client

Non-blocking multi-reactor client with connection pooling, multiplexed HTTP/2 (`H2MuxClient`), pooled HTTP/3 (`get_h3`), non-blocking TTL DNS cache, `CookieJar`, HTTP/`CONNECT` proxy support, `RetryPolicy`, auto-decompression (`gzip`/`zstd`/`br`), streaming uploads & responses, and `WsClient` (`ws://`, `wss://`, Unix, and RFC 8441 `WsClient::connect_h2`):

```rust
use ferro_http::{fetch, Client, ClientConfig, Response};

// One-liner inside any async handler
app.get_async("/upstream", |_req| async move {
    match fetch("https://example.com/api").await {
        Ok(res) => Response::ok().bytes(res.body),
        Err(e) => Response::internal_error(e.to_string()),
    }
})?;

// Reusable pooled Client (store in ServiceRegistry via `app.provide(client)`)
let client = Client::with_config(ClientConfig::default());
```
