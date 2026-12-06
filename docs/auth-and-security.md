# Authentication and Security

This chapter covers the built-in authentication middleware, CSRF protection, rate limiting, connection limits, and recommended security defaults.

## Basic and Bearer Authentication

Both `BasicAuth` and `BearerAuth` implement `Middleware` (for both sync and async routes) and attach the verified identity to `req.extensions()`:

- `BasicAuth` stores `BasicUser(username)`.
- `BearerAuth` stores `BearerToken(token)`.

```rust
use ferro_http::prelude::*;
use ferro_http::{BasicAuth, BasicUser, BearerAuth, BearerToken, HeaderMap, Uri, Version};

let mut app = App::new();

app.scope("/basic", |g| {
    g.use_middleware(BasicAuth::new("admin", "s3cr3t").realm("Admin Area"));
    g.get("/me", |req| {
        let user = req
            .extensions()
            .get::<BasicUser>()
            .map(|u| u.0.as_str())
            .unwrap_or("unknown");
        format!("user={user}")
    })?;
    Ok(())
})
.unwrap();

app.scope("/api", |g| {
    g.use_middleware(BearerAuth::static_token("dev-token-123"));
    g.get("/secret", |req| {
        let tok = req
            .extensions()
            .get::<BearerToken>()
            .map(|t| t.0.as_str())
            .unwrap_or("");
        format!("ok len={}", tok.len())
    })?;
    Ok(())
})
.unwrap();

// Dynamic verification callbacks are also supported via `with_verifier`.
let _dynamic = BearerAuth::with_verifier(|token| token.starts_with("live_"));

let mut hdrs = HeaderMap::new();
hdrs.set("Authorization", "Bearer dev-token-123");
let req = Request::new(Method::Get, Uri::parse("/api/secret").unwrap(), Version::Http11, hdrs);
assert_eq!(app.handle_in_memory(req).status_code(), StatusCode::OK);
```

## JWT and JWKS (`JwtAuth`)

`JwtAuth` verifies signed JWTs from `Authorization: Bearer <token>` and stores parsed claims as `JwtClaims(JsonValue)` in `req.extensions()`. Algorithm pinning is enforced — `alg: none` and cross-algorithm key confusion are rejected.

Constructors:

- `JwtAuth::hs256(secret)` — HMAC-SHA256 shared secret.
- `JwtAuth::rs256_pem(pub_key_pem)` — RSA PKCS#1 v1.5 SHA-256 public key.
- `JwtAuth::es256_pem(pub_key_pem)` — ECDSA P-256 SHA-256 public key.
- `JwtAuth::jwks_json(json)` — static JWKS key set.
- `JwtAuth::jwks_url(url, ttl)` — remote JWKS URL with cached refresh.

> **Important:** `require_exp` defaults to `false` for backward compatibility with test tokens. For real applications, always call `.require_exp(true)` and pin `.issuer(...)` and `.audience(...)`.

```rust
use ferro_http::prelude::*;
use ferro_http::{sign_hs256_jwt, HeaderMap, JwtAuth, JwtClaims, Uri, Version};

let secret = b"replace-with-a-32-byte-secret-key!";
let claims = JsonValue::object()
    .field("sub", "user-42")
    .field("iss", "https://auth.example.com")
    .field("aud", "my-api")
    .field("exp", 4_102_444_800i64)
    .build();
let token = sign_hs256_jwt(&claims, secret);

let jwt = JwtAuth::hs256(secret.to_vec())
    .issuer("https://auth.example.com")
    .audience("my-api")
    .leeway_secs(30)
    .require_exp(true);

let mut app = App::new();
app.scope("/v1", move |g| {
    g.use_middleware(jwt);
    g.get("/profile", |req| {
        let sub = req
            .extensions()
            .get::<JwtClaims>()
            .and_then(|c| c.0.get("sub"))
            .and_then(JsonValue::as_str)
            .unwrap_or("unknown");
        format!("sub={sub}")
    })?;
    Ok(())
})
.unwrap();

let mut hdrs = HeaderMap::new();
hdrs.set("Authorization", format!("Bearer {token}"));
let req = Request::new(Method::Get, Uri::parse("/v1/profile").unwrap(), Version::Http11, hdrs);
assert_eq!(app.handle_in_memory(req).status_code(), StatusCode::OK);
```

## CSRF Protection (`CsrfProtection`)

For cookie-authenticated browser forms, `CsrfProtection` implements signed double-submit cookie verification. On safe methods (`GET`, `HEAD`, `OPTIONS`), it mints an HMAC-signed cookie and attaches `CsrfToken` to `req.extensions()`. On mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`), it verifies that the `X-CSRF-Token` header matches the signed cookie.

```rust,no_run
use ferro_http::prelude::*;
use ferro_http::{CsrfProtection, CsrfToken, SameSite};

fn main() -> Result<()> {
    let mut app = App::new();
    app.scope("/forms", |g| {
        g.use_middleware(
            CsrfProtection::new("use-a-long-random-secret-key-here")
                .cookie_name("csrf_token")
                .header_name("X-CSRF-Token")
                .same_site(SameSite::Lax)
                .secure(true), // set `false` only for plain HTTP localhost development
        );
        g.get("/token", |req| {
            let tok = req
                .extensions()
                .get::<CsrfToken>()
                .map(|t| t.0.as_str())
                .unwrap_or("");
            Response::ok().text(tok.to_owned())
        })?;
        g.post("/submit", |_| "accepted\n")?;
        Ok(())
    })?;
    app.listen(([127, 0, 0, 1], 8080))
}
```

## Per-IP Rate Limiting (`RateLimiter`)

`RateLimiter` enforces a token bucket per client IP and returns `429 Too Many Requests` with `Retry-After` when exhausted:

```rust,no_run
use ferro_http::prelude::*;
use ferro_http::RateLimiter;

fn main() -> Result<()> {
    let mut app = App::new();
    app.use_middleware(
        RateLimiter::new(20.0, 40) // 20 req/s steady, burst of 40
            .max_tracked_ips(100_000)
            .trust_proxy(false), // set `true` ONLY when behind a trusted reverse proxy
    );
    app.get("/api", |_| "ok\n")?;
    app.listen(([127, 0, 0, 1], 8080))
}
```

Do not set `.trust_proxy(true)` on a directly exposed server, because an untrusted client could spoof `X-Forwarded-For` to bypass per-IP limits.

## Limits, Timeouts, and Slowloris Defense

Configure defensive caps via `ServerConfig::limits` and `ServerConfig::timeouts`:

| Field | Default | Purpose |
|---|---|---|
| `limits.max_request_line` | `8 KiB` | Maximum HTTP/1.1 request line size |
| `limits.max_header_bytes` | `16 KiB` | Total header block cap |
| `limits.max_header_count` | `100` | Maximum header lines per request |
| `limits.max_body_bytes` | `1 MiB` | Buffered body cap (`413` above this; streaming routes set their own cap) |
| `limits.max_ws_message_bytes` | `16 MiB` | Max reassembled WebSocket message size |
| `limits.max_connections` | `10,000` | Global concurrent connection cap |
| `limits.max_connections_per_ip` | `None` | Per-IP connection cap (set `Some(64)` or similar for internet-facing services) |
| `limits.h2_max_rst_per_sec` | `500` | Combined client + server reset budget (Rapid Reset / MadeYouReset defense) |
| `limits.h2_max_empty_data_frames` | `64` | Consecutive empty HTTP/2 `DATA` frame cap |
| `timeouts.read_headers` | `10 s` | Deadline for receiving request headers |
| `timeouts.read_body_or_write` | `10 s` | Per-step read/write idle deadline |
| `timeouts.request_total` | `60 s` | Hard total cap from first byte to complete request body (Slowloris defense) |
| `timeouts.keep_alive_idle` | `15 s` | Idle keep-alive timeout |
| `timeouts.shutdown_drain` | `10 s` | Active request drain window on `SIGINT`/`SIGTERM` |
| `timeouts.websocket_idle` | `Some(300 s)` | Idle timeout for open WebSocket connections |

```rust,no_run
use std::time::Duration;
use ferro_http::prelude::*;

fn main() -> Result<()> {
    let mut cfg = ServerConfig::default();
    cfg.limits.max_body_bytes = 512 * 1024;
    cfg.limits.max_connections = 5_000;
    cfg.limits.max_connections_per_ip = Some(64);
    cfg.timeouts.read_headers = Duration::from_secs(5);
    cfg.timeouts.request_total = Duration::from_secs(30);

    let mut app = App::with_config(cfg);
    app.get("/health", |_| "ok\n")?;
    app.listen(([0, 0, 0, 0], 8080))
}
```

## Security Posture in `v0.1.0`

- **Built-in protections:** strict HTTP/1.1 parser rejecting `Content-Length` + `Transfer-Encoding` smuggling, duplicate `Content-Length`, `obs-fold`, and bare `LF`; HTTP/2 Rapid Reset and MadeYouReset reset budgets; bounded HPACK/QPACK decoders; IP-literal and hostname TLS certificate verification on outbound clients; `openat2(RESOLVE_BENEATH)` static file confinement on Linux; multi-range overlap rejection; and default panic containment in worker dispatch loops.
- **Pre-1.0 guidance:** `ferro-http` has not yet had an independent third-party security audit of its `unsafe` OS/TLS FFI. For public internet workloads, place `ferro-http` behind a hardened reverse proxy (nginx, Caddy, Envoy, or a cloud load balancer) and review [`SECURITY.md`](https://github.com/vardan-developer/ferro-http/blob/main/SECURITY.md).
