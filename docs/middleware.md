# Middleware

Middleware wraps route handlers so you can run code before a request reaches a handler, inspect or modify the response on the way out, or short-circuit early (for example, returning `401 Unauthorized` or `429 Too Many Requests`).

## Execution Order (Onion Model)

Middleware executes in **registration order on the way in** and **reverse order on the way out**. The first middleware registered with `app.use_middleware(...)` is the outermost layer:

```text
Request  -> [MW 1: Logging] -> [MW 2: CORS] -> [MW 3: PanicRecovery] -> Handler
Response <- [MW 1: Logging] <- [MW 2: CORS] <- [MW 3: PanicRecovery] <- Handler
```

Because outer middleware sees the response produced by inner middleware, placement matters:

- Register logging, request IDs, metrics, and CORS **first** (outermost) so error responses and recovered `500`s still get logged and receive CORS headers.
- Register `PanicRecovery` **inside** logging and CORS when customizing panic handling.
- Register route-specific middleware (such as auth or CSRF) inside `app.scope("/api", |g| { ... })` so public routes like `/health` are unaffected.

Note that transport-level rejections that happen before routing — such as `413 Payload Too Large` when a buffered request exceeds `Limits::max_body_bytes` — return before middleware runs.

## Writing Custom Middleware

### 1. Closure Middleware (Quickest for Sync Routes)

Any closure with signature `Fn(Request, Next<'_>) -> Response + Send + Sync + 'static` implements `Middleware`:

```rust
use std::time::Instant;

use ferro_http::prelude::*;
use ferro_http::{HeaderMap, Uri, Version};

let mut app = App::new();

app.use_middleware(|req: Request, next: Next<'_>| {
    let start = Instant::now();
    let resp = next.run(req);
    let us = start.elapsed().as_micros();
    resp.set_header("X-Response-Time-Us", us.to_string())
});

app.get("/ping", |_| "pong").unwrap();

let req = Request::new(
    Method::Get,
    Uri::parse("/ping").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
let resp = app.handle_in_memory(req);
assert_eq!(resp.status_code(), StatusCode::OK);
assert!(resp.headers().get("x-response-time-us").is_some());
```

A closure registered with `use_middleware` runs for synchronous and blocking routes. For `*_async` routes, implement the `Middleware` trait with `handle_async` (below) or register an async closure with `app.use_async_middleware(|req, next| async move { ... })`.

### 2. Struct Middleware (Works for Both Sync and Async Routes)

Implement the `Middleware` trait when you need configuration fields, per-request extensions, or uniform behavior across both sync (`get`) and async (`get_async`) routes:

```rust
use ferro_http::prelude::*;
use ferro_http::{AsyncNext, BoxFuture, HeaderMap, Uri, Version};

struct ApiKeyGuard {
    expected: String,
}

impl ApiKeyGuard {
    fn check(&self, req: &Request) -> Option<Response> {
        match req.header("x-api-key") {
            Some(key) if key == self.expected => None,
            _ => Some(Response::new(StatusCode::UNAUTHORIZED).text("missing or invalid API key\n")),
        }
    }
}

impl Middleware for ApiKeyGuard {
    fn handle(&self, req: Request, next: Next<'_>) -> Response {
        if let Some(reject) = self.check(&req) {
            return reject;
        }
        next.run(req)
    }

    fn handle_async(&self, req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        if let Some(reject) = self.check(&req) {
            return Box::pin(std::future::ready(reject));
        }
        next.run(req)
    }
}

let mut app = App::new();
app.use_middleware(ApiKeyGuard {
    expected: "secret-123".to_owned(),
});
app.get("/private", |_| "ok").unwrap();

let missing = Request::new(
    Method::Get,
    Uri::parse("/private").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
assert_eq!(app.handle_in_memory(missing).status_code(), StatusCode::UNAUTHORIZED);

let mut hdrs = HeaderMap::new();
hdrs.set("X-Api-Key", "secret-123");
let ok = Request::new(Method::Get, Uri::parse("/private").unwrap(), Version::Http11, hdrs);
assert_eq!(app.handle_in_memory(ok).status_code(), StatusCode::OK);
```

Middleware can pass typed data to downstream handlers via `req.extensions_mut().insert(value)` and handlers read it with `req.extensions().get::<T>()`.

## Built-In Middleware

| Middleware | Purpose |
|---|---|
| `RequestLogger` | Prints `METHOD /path -> STATUS (us)` lines to `stderr` |
| `StructuredLogger` | Emits single-line JSON access logs (`stderr` or custom sink via `StructuredLogger::with_sink`) |
| `RequestId` | Propagates or generates `X-Request-Id`, stores `RequestIdValue` in `req.extensions()` |
| `TraceContext` | Parses/mints W3C `traceparent` / `tracestate`, stores `TraceSpan` in `req.extensions()` |
| `Metrics` | Tracks in-flight requests, status counts, and latency histograms for `/metrics` |
| `Compression` | Negotiates `zstd`, `br`, or `gzip` via `Accept-Encoding` (including streaming `gzip`) |
| `Cors` | Handles `OPTIONS` preflight requests and sets `Access-Control-Allow-*` headers |
| `PanicRecovery` | Catches downstream handler panics inside the middleware chain and returns `500` |
| `BasicAuth`, `BearerAuth`, `JwtAuth` | Authentication middleware (see [Authentication and Security](auth-and-security.md)) |
| `CsrfProtection`, `RateLimiter` | CSRF double-submit check and per-IP token-bucket rate limiter |

### Configuring `Cors`

Avoid `Cors::permissive()` (`Access-Control-Allow-Origin: *`) for authenticated APIs. Restrict origins explicitly:

```rust,no_run
use ferro_http::prelude::*;

fn main() -> Result<()> {
    let mut app = App::new();
    app.use_middleware(
        Cors::permissive()
            .allow_origin("https://app.example.com")
            .allow_methods("GET, POST, PATCH, DELETE, OPTIONS")
            .allow_headers("Content-Type, Authorization"),
    );
    app.get("/health", |_| "ok")?;
    app.listen(([127, 0, 0, 1], 8080))
}
```

**Current `Cors` limitation:** `Cors` supports a single origin string (`*` or one exact origin) and does not yet emit `Access-Control-Allow-Credentials`, `Access-Control-Max-Age`, or `Vary: Origin`. If you need dynamic origin allow-lists or credentialed cross-origin cookies, write a small custom `Middleware` struct that validates the `Origin` header and sets `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials: true`, and `Vary: Origin`.

### Default Panic Containment vs `PanicRecovery`

By default, `ferro-http` catches panics in worker dispatch loops (sync, async, offload, HTTP/1.1, HTTP/2, and HTTP/3) and returns `500 Internal Server Error` without killing the worker thread.

Registering `PanicRecovery` inside your middleware stack is still useful when you want outer middleware (such as `StructuredLogger`, `Metrics`, `RequestId`, or `Cors`) to observe the `500` response and attach headers to it. If you want a custom JSON `500` body on panic, write a 10-line custom middleware using `std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| next.run(req)))`.

### Enabling `Compression`, `RequestId`, and `StructuredLogger`

```rust,no_run
use ferro_http::prelude::*;
use ferro_http::{Compression, RequestId, StructuredLogger};

fn main() -> Result<()> {
    let mut app = App::new();
    app.use_middleware(RequestId::new())
        .use_middleware(StructuredLogger::new())
        .use_middleware(Compression::new().min_bytes(512))
        .use_middleware(PanicRecovery);

    app.get("/health", |_| "ok\n")?;
    app.listen(([127, 0, 0, 1], 8080))
}
```
