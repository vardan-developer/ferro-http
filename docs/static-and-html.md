# Static Files and HTML

`ferro-http` serves static directories directly from disk using `sendfile(2)` (and zero-copy Linux kTLS TX when HTTPS + kTLS is active), with automatic MIME detection, `ETag` / `If-None-Match` (`304 Not Modified`), `Last-Modified`, and HTTP `Range` (`206 Partial Content`) support.

## Mounting a Static Directory

The simplest way to serve files from disk is `app.mount_static(prefix, dir)`:

```rust,no_run
use ferro_http::prelude::*;

fn main() -> Result<()> {
    let mut app = App::new();

    // Serve `./public/app.css` at `GET /static/app.css`.
    app.mount_static("/static", "./public")?;

    // API routes live side by side on the same App.
    app.get("/api/health", |_| "ok")?;

    app.listen(([127, 0, 0, 1], 8080))
}
```

For hot small files (CSS, JS bundles, icons), `mount_static_cached` adds a bounded in-memory file cache so repeated requests skip disk syscalls:

```rust,no_run
use std::time::Duration;
use ferro_http::prelude::*;

fn main() -> Result<()> {
    let mut app = App::new();
    // Up to 512 files, each <= 64 KiB, cached for 30 seconds.
    app.mount_static_cached("/assets", "./dist/assets", 512, 64 * 1024, Duration::from_secs(30))?;
    app.listen(([127, 0, 0, 1], 8080))
}
```

### Customizing `StaticFiles` (Pre-Compressed `.br`/`.zst`/`.gz` & Custom Index)

When you need finer control — such as serving pre-compressed `.br`, `.zst`, or `.gz` sidecar files produced by your bundler — build a `StaticFiles` handler and register it with `app.route_handler(...)` (remember to call `.strip_prefix(...)` so the route prefix is removed before resolving the file path):

```rust,no_run
use std::time::Duration;
use ferro_http::prelude::*;

fn main() -> Result<()> {
    let mut app = App::new();

    let files = StaticFiles::new("./public")?
        .strip_prefix("/static")
        .index_file("index.html")
        .precompressed(true)
        .with_cache(512, 64 * 1024, Duration::from_secs(30));

    app.route_handler(Method::Get, "/static/*filepath", files)?;
    app.listen(([127, 0, 0, 1], 8080))
}
```

Note that `app.get(...)` expects a handler closure, whereas `StaticFiles` implements `Handler` directly — always mount a custom `StaticFiles` with `app.route_handler(...)`, or use `app.mount_static(...)` / `app.mount_static_cached(...)`.

## Returning HTML

Use `Response::html(...)` to return server-rendered HTML or embedded pages (`include_str!`):

```rust
use ferro_http::prelude::*;
use ferro_http::{HeaderMap, Uri, Version};

let mut app = App::new();
app.get("/", |_| {
    Response::ok().html("<!doctype html><h1>Hello from ferro-http</h1>")
})
.unwrap();

let req = Request::new(
    Method::Get,
    Uri::parse("/").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
let resp = app.handle_in_memory(req);
assert_eq!(resp.status_code(), StatusCode::OK);
assert_eq!(
    resp.headers().get("content-type"),
    Some("text/html; charset=utf-8")
);
```

## Serving a Built React / Vite SPA with Fallback

Single-page applications need two things:

1. Static assets under `/assets/*` (plus root files like `/favicon.ico`) served from `./dist`.
2. Client-side routes like `/settings/profile` falling back to `dist/index.html` while keeping `/api/*` returning `404` JSON.

Combine `mount_static_cached`, your `/api` scope, and `app.fallback(...)`:

```rust,no_run
use std::sync::Arc;
use std::time::Duration;

use ferro_http::prelude::*;

fn main() -> Result<()> {
    let index_html = Arc::new(
        std::fs::read_to_string("./dist/index.html")
            .unwrap_or_else(|_| "<!doctype html><div id=\"root\"></div>".to_owned()),
    );

    let mut app = App::new();

    // 1. Backend API routes.
    app.scope("/api", |api| {
        api.get("/health", |_| "ok")?;
        Ok(())
    })?;

    // 2. Hashed Vite/Webpack build assets with in-memory caching.
    app.mount_static_cached("/assets", "./dist/assets", 512, 128 * 1024, Duration::from_secs(60))?;

    // 3. Root index and SPA client-side route fallback.
    let root_html = Arc::clone(&index_html);
    app.get("/", move |_| Response::ok().html(root_html.as_str().to_owned()))?;

    app.fallback(move |req: Request| {
        if req.path().starts_with("/api/") {
            Response::new(StatusCode::NOT_FOUND).json_raw(r#"{"error":"not found"}"#)
        } else if *req.method() == Method::Get {
            Response::ok().html(index_html.as_str().to_owned())
        } else {
            Response::not_found()
        }
    });

    app.listen(([127, 0, 0, 1], 8080))
}
```

## Security and Transfer Details

- **Path confinement:** On Linux, `StaticFiles` opens files with `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)` so `..` traversal and symlinks pointing outside the docroot are blocked at the kernel level. On macOS, paths are canonicalized and verified to stay within the docroot.
- **Byte-range requests (`Range` / `If-Range`):** Single ranges stream directly via `sendfile(2)` from the requested offset. Disjoint multi-range requests return `206 Partial Content` with `multipart/byteranges`; overlapping or sum-exceeding multi-range headers are ignored and served as a normal `200 OK` (RFC 9110 §14.2) to prevent memory amplification.
- **Dotfiles:** Be mindful not to place `.env` or `.git` inside your static docroot — point `mount_static` at a dedicated public output directory like `./dist` or `./public`.

Try the standalone static server example:

```bash
cargo run --example static_server -- -p 8080 -r .
curl -i -H 'Range: bytes=0-63' http://127.0.0.1:8080/Cargo.toml
```
