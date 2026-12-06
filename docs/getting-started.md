# Getting Started

## Requirements

- **Rust 1.82+** (2021 edition)
- **OS:** Linux (6.0+ recommended for `io_uring` + kTLS; older Linux automatically falls back to edge-triggered `epoll`) or macOS (`kqueue` + Darwin `sendfile(2)`).
- **Optional runtime system libraries** (loaded lazily via `dlopen` only when those features are enabled — **zero Cargo crate dependencies**):
  - OpenSSL 3 (`libssl.so.3` / `libssl.3.dylib`) for TLS 1.2/1.3, mTLS, OCSP, ACME, JWT RS256/ES256
  - OpenSSL 3.5+ for native HTTP/3 (QUIC)
  - `libz`, `libzstd`, `libbrotlienc` / `libbrotlidec` for HTTP compression & WebSocket `permessage-deflate`

## Installation

Add `ferro-http` to your `Cargo.toml`:

```toml
[dependencies]
ferro-http = { git = "https://github.com/vardan-developer/ferro-http" }
```

## Your First Server

```rust
use std::net::{Ipv4Addr, SocketAddrV4};
use ferro_http::{App, Cors, PanicRecovery, Response};

fn main() -> ferro_http::Result<()> {
    let mut app = App::new();
    app.use_middleware(PanicRecovery);
    app.use_middleware(Cors::permissive());

    app.get("/health", |_| Response::ok().text("ok"))?;

    app.get("/users/:id", |req| {
        let id = req.param("id").unwrap_or("unknown");
        Response::ok().json_raw(format!(r#"{{"id":"{id}"}}"#))
    })?;

    app.listen(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8080))
}
```

## Routing

`ferro-http` uses a compressed radix-tree router supporting static paths, named parameters (`:param`), catch-all wildcards (`*path`), automatic `HEAD` → `GET` fallback, automatic `OPTIONS`, and RFC `405 Method Not Allowed` with `Allow` headers.

```rust
// Path params & wildcards
app.get("/orgs/:org/repos/:repo", |req| {
    let org = req.param("org").unwrap_or("");
    let repo = req.param("repo").unwrap_or("");
    Response::ok().text(format!("{org}/{repo}"))
})?;
app.get("/files/*rest", |req| {
    let path = req.param("rest").unwrap_or("");
    Response::ok().text(path.to_owned())
})?;

// HTTP methods
app.post("/items", |req| Response::created().bytes(req.body_bytes().to_vec()))?;
app.put("/items/:id", |_| Response::ok())?;
app.patch("/items/:id", |_| Response::ok())?;
app.delete("/items/:id", |_| Response::no_content())?;

// Scoped route groups with isolated middleware
app.scope("/api/v1", |g| {
    g.use_middleware(ferro_http::BearerAuth::static_token("secret"));
    g.get("/me", |_| Response::ok().text("authenticated"))?;
    Ok(())
})?;
```

## Handler Models

Choose the handler model that fits each route:

| Method | Best For | Execution |
|---|---|---|
| `app.get` / `post` / `put` / ... | Fast in-memory / cache / JSON handlers | Runs directly on the I/O reactor (zero task overhead) |
| `app.get_async` / `post_async` / ... | Async I/O, timers (`sleep`), outbound `fetch()`, DB drivers | Runs on per-worker local `Future` executor (thousands concurrent per worker) |
| `app.get_blocking` / `post_blocking` / ... | Heavy CPU work, synchronous libraries, blocking disk I/O | Offloaded to dedicated bounded `OffloadPool` without stalling the reactor |
| `app.post_stream` / `put_stream` / ... | Large uploads (GBs) with O(1) RAM | Incremental `BodySink::on_chunk` streaming without buffering the body |

```rust
use std::time::Duration;
use ferro_http::{sleep, spawn_blocking, Response};

// Non-blocking async handler
app.get_async("/delay/:ms", |req| async move {
    let ms = req.param("ms").and_then(|s| s.parse().ok()).unwrap_or(50);
    sleep(Duration::from_millis(ms)).await;
    Response::ok().text("done")
})?;

// Offload CPU work inside an async handler
app.post_async("/hash", |mut req| async move {
    let bytes = req.take_body();
    let len = spawn_blocking(move || bytes.len()).await.unwrap_or(0);
    Response::ok().text(format!("{len}"))
})?;
```

## Reading Requests

```rust
app.get("/inspect", |req| {
    let page = req.query_param("page").unwrap_or("1");
    let ua = req.header("user-agent").unwrap_or("");
    let session = req.cookie("session").unwrap_or("");
    let client_ip = req.remote_addr().map(|a| a.to_string()).unwrap_or_default();
    Response::ok().text(format!("page={page} ua={ua} session={session} ip={client_ip}"))
})?;
```

## Typed Zero-Dependency JSON (`ferro_json!`)

No `serde` or `serde_json` required. Use the declarative `ferro_json!` macro to auto-generate zero-DOM `FromJson` / `ToJson` implementations (including `Option<T>`, `Vec<T>`, nested structs, and numbers):

```rust
use ferro_http::{ferro_json, Response, StatusCode};

ferro_json! {
    struct CreateUser {
        name: String,
        age: u32,
        bio: Option<String>,
    }
}

ferro_json! {
    struct UserOut {
        ok: bool,
        name: String,
        age: u32,
    }
}

app.post("/users", |req| {
    let input: CreateUser = match req.json_as() {
        Ok(v) => v,
        Err(e) => return Response::bad_request(format!("bad json: {e}")),
    };
    Response::new(StatusCode::CREATED).json_typed(&UserOut {
        ok: true,
        name: input.name,
        age: input.age,
    })
})?;
```

Dynamic JSON (`req.json() -> Result<JsonValue, JsonError>`) and low-level `JsonScanner` / `JsonWriter` are also available.

## Forms, Cookies & Multipart Uploads

```rust
use ferro_http::{Response, SameSite, SetCookie};

// application/x-www-form-urlencoded
app.post("/login", |req| {
    let user = req.form_param("user").unwrap_or_default();
    Response::ok()
        .cookie(
            SetCookie::new("sid", "abc123")
                .http_only(true)
                .same_site(SameSite::Lax)
                .path("/"),
        )
        .text(format!("welcome {user}"))
})?;

// Buffered multipart/form-data (for small forms)
app.post("/upload-small", |req| match req.multipart() {
    Ok(parts) => Response::ok().text(format!("received {} parts", parts.len())),
    Err(e) => Response::bad_request(e.to_string()),
})?;
```

For large file uploads with **O(1) RAM**, see `MultipartBodySink` / `StreamingMultipartParser` and `post_stream` in [WebSockets, SSE, Streaming, Proxy & Client](realtime-proxy-client.md).
