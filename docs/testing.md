# Testing Your App

`ferro-http` supports two testing styles out of the box:

1. **In-memory unit tests (`app.handle_in_memory`)** — zero sockets, runs in microseconds, ideal for routing, validation, auth middleware, JSON serialization, and `ServiceRegistry` logic.
2. **Live socket integration tests (`app.start_background`)** — binds an ephemeral port (`127.0.0.1:0`), runs the full reactor and protocol stack, and stops cleanly with `handle.shutdown()`.

## Unit Testing Routes with `app.handle_in_memory`

Factor your `App` builder into a function (`fn build_app() -> App`) so both `main()` and `#[cfg(test)]` share the exact same routes, middleware, and services.

Use `Request::set_remote_addr(...)` when testing IP-dependent behavior such as `RateLimiter` or `req.client_ip(...)`, and inspect response bodies by matching `Body`:

```rust
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ferro_http::prelude::*;
use ferro_http::{Body, HeaderMap, RateLimiter, Uri, Version};

ferro_json! {
    struct EchoOut {
        ip: String,
        msg: String,
    }
}

fn build_app() -> App {
    let mut app = App::new();
    app.use_middleware(RateLimiter::new(10.0, 2));
    app.post("/echo/:tag", |req| {
        let ip = req
            .remote_addr()
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "unknown".to_owned());
        let tag = req.param("tag").unwrap_or("");
        let body = req.body_str().unwrap_or("");
        Response::ok().json_typed(&EchoOut {
            ip,
            msg: format!("{tag}:{body}"),
        })
    })
    .unwrap();
    app
}

fn body_text(resp: &Response) -> &str {
    match resp.body() {
        Body::Bytes(b) => std::str::from_utf8(b).unwrap_or(""),
        Body::Static(b) => std::str::from_utf8(b).unwrap_or(""),
        _ => "",
    }
}

let app = build_app();

let mut req = Request::new(
    Method::Post,
    Uri::parse("/echo/greet").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
req.set_remote_addr(Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321)));
req.set_body(b"hello".to_vec());

let resp = app.handle_in_memory(req);
assert_eq!(resp.status_code(), StatusCode::OK);
assert_eq!(body_text(&resp), r#"{"ip":"127.0.0.1","msg":"greet:hello"}"#);
```

Keep in mind that `handle_in_memory` executes the router and synchronous middleware stack directly without opening sockets. Use live integration tests below for streaming uploads (`post_stream`), WebSockets, TLS, HTTP/2, or `*_async` handlers that perform network I/O.

## Integration Testing with `app.start_background`

Binding port `0` (`127.0.0.1:0`) asks the OS for an unused ephemeral port so parallel `cargo test` cases never collide. `app.start_background()` returns a `ServerHandle` with `handle.addr()` and `handle.shutdown()`:

```rust
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use ferro_http::prelude::*;
use ferro_http::{block_on, fetch};

let mut cfg = ServerConfig {
    bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    ..Default::default()
};
cfg.scaling.min_workers = 1;
cfg.scaling.max_workers = 1;

let mut app = App::with_config(cfg);
app.get("/health", |_| "ok\n").unwrap();
app.get_async("/hello/:name", |req| async move {
    let name = req.param("name").unwrap_or("world").to_owned();
    format!("hello {name}\n")
})
.unwrap();

let handle = app.start_background().unwrap();
let base = format!("http://{}", handle.addr());

block_on(async {
    let r1 = fetch(&format!("{base}/health")).await.unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r1.text().unwrap(), "ok\n");

    let r2 = fetch(&format!("{base}/hello/ferro%20dev")).await.unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(r2.text().unwrap(), "hello ferro dev\n");
});

handle.shutdown();
```

`ServerHandle` also calls shutdown in `Drop`, so even if an assertion fails mid-test, background workers and sockets are torn down cleanly.
