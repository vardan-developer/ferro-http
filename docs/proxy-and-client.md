# Reverse Proxy and HTTP Client

`ferro-http` includes an async reverse proxy (with connection pooling, load balancing, health checks, and WebSocket/SSE pass-through) and an outbound async HTTP/1.1, HTTP/2, HTTP/3, and WebSocket client.

## Reverse Proxy

### Single Upstream (`app.proxy`)

`app.proxy(prefix, upstream_url)` forwards all standard HTTP methods under `prefix` and strips `prefix` automatically before forwarding upstream (so `/api/users` goes to `http://127.0.0.1:9000/users`):

```rust,no_run
use ferro_http::prelude::*;

fn main() -> Result<()> {
    let mut app = App::new();
    app.proxy("/api", "http://127.0.0.1:9000")?;
    app.listen(([127, 0, 0, 1], 8080))
}
```

### Load-Balanced Upstream Pool (`ReverseProxy::pool` + `app.proxy_handler`)

For multiple upstreams, health checks, circuit-breaking outlier ejection, or custom timeouts, configure a `ReverseProxy` and mount it with `app.proxy_handler(prefix, proxy)`:

- `ReverseProxy::pool(...)` returns `ReverseProxy` directly (not a `Result`).
- `.outlier_threshold(n)` takes the consecutive error count; pair it with `.unhealthy_cooldown(Duration)`.
- `app.proxy_handler` does **not** automatically strip `mount_prefix`, so call `.strip_prefix("/v2")` if the upstream expects `/items` instead of `/v2/items`.

```rust,no_run
use std::time::Duration;

use ferro_http::prelude::*;
use ferro_http::{LoadBalance, ReverseProxy};

fn main() -> Result<()> {
    let pool = ReverseProxy::pool([
        "http://10.0.0.11:9000",
        "http://10.0.0.12:9000",
        "http://10.0.0.13:9000",
    ])
    .strip_prefix("/v2")
    .load_balance(LoadBalance::Weighted(vec![3, 2, 1]))
    .health_check("/healthz", Duration::from_secs(5))
    .outlier_threshold(3)
    .unhealthy_cooldown(Duration::from_secs(15))
    .max_retries(1)
    .timeout(Duration::from_secs(10));

    let mut app = App::new();
    app.proxy_handler("/v2", pool)?;
    app.listen(([0, 0, 0, 0], 8080))
}
```

Other `ReverseProxy` options:

- `ReverseProxy::unix("/var/run/backend.sock")` — forward to an upstream Unix domain socket.
- `.load_balance(LoadBalance::ConsistentHash { header: Some("X-Tenant-Id".into()) })` — sticky routing by header (or path + client IP when `header: None`).
- `.http2_upstream(true)` — use HTTP/2 toward upstream servers (including gRPC pass-through).
- `.stream_request_body(true)` + `.max_request_body_bytes(limit)` — stream large upload bodies directly to the upstream without buffering.
- `.ca_pem("/etc/certs/internal-ca.pem")` — verify upstream HTTPS certificates against a private CA.

## Outbound Async HTTP Client (`Client` and `fetch`)

### One-Shot `fetch()`

Inside any `*_async` handler (or `ferro_http::block_on`), `fetch(url)` sends a `GET` request using a shared pooled client:

```rust,no_run
use ferro_http::prelude::*;
use ferro_http::fetch;

fn main() -> Result<()> {
    let mut app = App::new();
    app.get_async("/proxy-health", |_req| async move {
        match fetch("http://127.0.0.1:9000/health").await {
            Ok(resp) => {
                let status = resp.status();
                let body = resp.into_body();
                Response::new(status).bytes(body)
            }
            Err(e) => Response::internal_error().text(format!("upstream error: {e}\n")),
        }
    })?;
    app.listen(([127, 0, 0, 1], 8080))
}
```

`ClientResponse` keeps its body field private; read it via `resp.body_bytes()`, `resp.text()`, `resp.json()`, `resp.json_as::<T>()`, or `resp.into_body()`.

### Reusable `Client` with Retries, JSON, and Streaming

For custom timeouts, custom CA bundles, cookies, or `POST` requests, build a `Client` once (stored via `app.provide(client)`):

```rust,no_run
use std::time::Duration;

use ferro_http::prelude::*;
use ferro_http::{block_on, Client, ClientConfig, RetryPolicy};

ferro_json! {
    struct EventPayload {
        kind: String,
        value: u64,
    }
}

fn main() -> Result<()> {
    let mut cfg = ClientConfig::default();
    cfg.timeout = Duration::from_secs(10);
    let client = Client::with_config(cfg);

    block_on(async move {
        let resp = client
            .post("https://api.example.com/events")
            .header("Authorization", "Bearer my-token")
            .json_typed(&EventPayload {
                kind: "signup".to_owned(),
                value: 1,
            })
            .retry(RetryPolicy::new(2).initial_backoff(Duration::from_millis(100)))
            .send()
            .await?;

        eprintln!("status={} body={:?}", resp.status().as_u16(), resp.text());
        Ok(())
    })
}
```

- Use `.http2()` or `.http3()` on `ClientRequest` to request HTTP/2 or HTTP/3 explicitly.
- Use `.send_streaming().await` to iterate over response chunks with `stream.next_chunk().await` without buffering large downloads in RAM.

## Outbound WebSocket Client (`WsClient`)

```rust,no_run
use std::time::Duration;

use ferro_http::{block_on, Result, WsClient, WsClientConfig, WsMessage};

fn main() -> Result<()> {
    block_on(async {
        let cfg = WsClientConfig::default()
            .timeout(Duration::from_secs(10))
            .protocol("chat.v1");

        let mut ws = WsClient::connect_with_config("ws://127.0.0.1:8080/ws/echo", cfg).await?;
        ws.send_text("hello").await?;
        if let Some(WsMessage::Text(reply)) = ws.recv().await? {
            eprintln!("received: {reply}");
        }
        ws.close(1000, "done").await
    })
}
```

## Multiplexed HTTP/2 Client (`H2MuxClient`)

When sending many concurrent requests over a single HTTP/2 connection, open an `H2MuxClient` via `client.connect_h2_mux(url)`:

```rust,no_run
use std::time::{Duration, Instant};

use ferro_http::{block_on, Client, HeaderMap, Method, Result};

fn main() -> Result<()> {
    block_on(async {
        let client = Client::new();
        let mux = client.connect_h2_mux("https://127.0.0.1:8443").await?;
        let deadline = Instant::now() + Duration::from_secs(5);

        let resp = mux
            .send_request(
                Method::Get,
                "https".to_owned(),
                "127.0.0.1:8443".to_owned(),
                "/health".to_owned(),
                HeaderMap::new(),
                Vec::new(),
                None,
                "ferro-http-client/0.1".to_owned(),
                true,
                1024 * 1024,
                deadline,
            )
            .await?;
        eprintln!("h2 status={}", resp.status().as_u16());
        Ok(())
    })
}
```
