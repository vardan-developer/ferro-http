# Routing

`ferro-http` matches incoming paths with a per-method radix tree. Static segments always take precedence over `:param` segments, and `:param` takes precedence over `*wildcard`.

## HTTP Method Helpers

Register routes on `App` (or a standalone `Router`) with method helpers:

- `get`, `head`, `post`, `put`, `patch`, `delete`, `options`
- `route(Method::..., path, handler)` for a specific `Method`
- `any(path, handler)` to match all standard methods on one path

Every route registration returns `Result<&mut Self>` so duplicate or invalid patterns fail at startup rather than silently shadowing earlier routes.

## Static Paths, `:param`, and `*wildcard`

- **Static path:** `/health`, `/api/v1/users`
- **Named parameter (`:name`):** matches a single path segment up to the next `/`. Read it with `req.param("name")`.
- **Catch-all wildcard (`*name`):** matches the remainder of the path, including slashes. Must be the final segment of the pattern.

### Percent Decoding of Path Parameters

`req.param("name")` returns the RFC 3986 percent-decoded string (`%20` becomes a space, `%C3%A9` becomes `é`, and `+` remains a literal `+` because `+` is only a space in form/query strings). If a client sends malformed `%` escapes or non-UTF-8 bytes, `param` returns the raw wire bytes without panicking.

If you need the exact undecoded wire segment (for example, to check signatures or forward a raw key), call `req.param_raw("name")`.

```rust
use ferro_http::prelude::*;
use ferro_http::{Body, HeaderMap, Uri, Version};

let mut app = App::new();
app.get("/users/:name", |req| {
    let decoded = req.param("name").unwrap_or("");
    let raw = req.param_raw("name").unwrap_or("");
    format!("decoded={decoded};raw={raw}")
})
.unwrap();
app.get("/files/*filepath", |req| {
    req.param("filepath").unwrap_or("").to_owned()
})
.unwrap();

let req = Request::new(
    Method::Get,
    Uri::parse("/users/ada%20lovelace").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
let resp = app.handle_in_memory(req);
assert_eq!(resp.status_code(), StatusCode::OK);
assert!(matches!(
    resp.body(),
    Body::Bytes(b) if b == b"decoded=ada lovelace;raw=ada%20lovelace"
));

let file_req = Request::new(
    Method::Get,
    Uri::parse("/files/docs/2026/report.pdf").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
let file_resp = app.handle_in_memory(file_req);
assert!(matches!(
    file_resp.body(),
    Body::Bytes(b) if b == b"docs/2026/report.pdf"
));
```

## Grouping Routes with `scope` and `nest`

Use `scope` to mount a prefix and attach middleware that only runs for routes inside that group. Use `nest` when you prefer constructing a standalone `Router` in another module and attaching it under a prefix.

```rust
use ferro_http::prelude::*;
use ferro_http::{BearerAuth, HeaderMap, Uri, Version};

fn admin_routes() -> Result<Router> {
    let mut r = Router::new();
    r.get("/stats", |_| "ok")?;
    Ok(r)
}

let mut app = App::new();

// Inline scoped group with group-only middleware.
app.scope("/api/v1", |g| {
    g.use_middleware(BearerAuth::static_token("secret-token"));
    g.get("/ping", |_| "pong")?;
    Ok(())
})
.unwrap();

// Detached Router mounted under `/admin`.
app.nest("/admin", admin_routes().unwrap()).unwrap();

// Unauthenticated request to `/api/v1/ping` is rejected by scoped middleware.
let unauth = Request::new(
    Method::Get,
    Uri::parse("/api/v1/ping").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
assert_eq!(app.handle_in_memory(unauth).status_code(), StatusCode::UNAUTHORIZED);

// `/admin/stats` is unaffected by `/api/v1` middleware.
let stats = Request::new(
    Method::Get,
    Uri::parse("/admin/stats").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
assert_eq!(app.handle_in_memory(stats).status_code(), StatusCode::OK);
```

## Automatic `HEAD`, `OPTIONS`, and `405 Method Not Allowed`

You do not need to write boilerplate `HEAD` or `OPTIONS` routes:

- **`HEAD`:** If a `GET` route exists without an explicit `HEAD` route, the router runs the `GET` handler and strips the response body on the wire while preserving headers such as `Content-Length`.
- **`OPTIONS`:** Automatically responds with `204 No Content` and an `Allow` header listing every registered method for that path.
- **`405 Method Not Allowed`:** If the path matches another method, the router returns `405` with an accurate `Allow` header (including `HEAD` and `OPTIONS` when applicable).

```rust
use ferro_http::prelude::*;
use ferro_http::{HeaderMap, Uri, Version};

let mut app = App::new();
app.get("/items", |_| "list").unwrap();

let wrong_method = Request::new(
    Method::Post,
    Uri::parse("/items").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
let resp = app.handle_in_memory(wrong_method);
assert_eq!(resp.status_code(), StatusCode::METHOD_NOT_ALLOWED);
assert!(resp.headers().get("allow").unwrap().contains("GET"));
```

## Custom `404` Fallback

By default, unmatched paths return a `404 Not Found` plain-text response. Register `app.fallback(...)` to return JSON, HTML, or an SPA `index.html` instead:

```rust
use ferro_http::prelude::*;
use ferro_http::{HeaderMap, Uri, Version};

ferro_json! {
    struct NotFoundBody {
        error: String,
        path: String,
    }
}

let mut app = App::new();
app.get("/health", |_| "ok").unwrap();
app.fallback(|req: Request| {
    Response::new(StatusCode::NOT_FOUND).json_typed(&NotFoundBody {
        error: "not found".to_owned(),
        path: req.path().to_owned(),
    })
});

let req = Request::new(
    Method::Get,
    Uri::parse("/missing").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
let resp = app.handle_in_memory(req);
assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);
assert_eq!(resp.headers().get("content-type"), Some("application/json"));
```

Note that `fallback` runs inside the global middleware stack, so CORS, logging, and request-ID middleware still apply to custom `404` responses.
