# Experimental Features

In `v0.1.0`, three extra modules are disabled by default behind opt-in Cargo feature flags so that core users do not compile or accidentally depend on features that have narrower test coverage or evolving APIs:

| Feature | Exports | Why it is opt-in in `v0.1.0` |
|---|---|---|
| `acme` | `AcmeClient`, `AcmeConfig`, `AcmeChallengeStore`, `AcmeChallengeMiddleware`, `Dns01Provider`, `LETS_ENCRYPT_PRODUCTION`, `LETS_ENCRYPT_STAGING`, `build_ec_p256_csr_der`, `parse_x509_not_after_unix` | Tested against an in-repo mock ACME v2 server in CI; not yet exercised against Pebble or live Let's Encrypt staging in automated CI |
| `otlp` | `OtlpExporter`, `TraceContext::with_otlp_exporter` | Hand-rolled OTLP/HTTP JSON (`v1/traces`) exporter; no live OpenTelemetry Collector integration job in CI yet (core W3C `TraceContext` and `Metrics` stay enabled by default) |
| `cache` | `ResponseCache` | In-memory LRU HTTP response cache; RFC 9111 shared-cache privacy rules (bypassing `Authorization`/`Cookie` and `Set-Cookie`, keying by `Host`) were recently hardened and are still stabilizing |
| `experimental` | Enables `acme`, `otlp`, and `cache` together | Convenience bundle |

## Enabling Experimental Features

In `Cargo.toml`, opt into only the features you need:

```toml
[dependencies]
ferro-http = { version = "0.1", features = ["acme", "otlp", "cache"] }
# Or enable all three at once:
# ferro-http = { version = "0.1", features = ["experimental"] }
```

## `acme` — Automatic Let's Encrypt Certificates (RFC 8555)

`AcmeClient` provisions and renews EC P-256 certificates using HTTP-01 (`AcmeChallengeMiddleware`) or DNS-01 (`Dns01Provider` for wildcards), persisting account keys with `0600` permissions and hot-reloading certificates via `ServerHandle::reload_tls`.

Always test against `LETS_ENCRYPT_STAGING` first to avoid Let's Encrypt production rate limits, and set `.account_key_path(...)` so your account key survives restarts:

```rust,no_run
use std::time::Duration;

use ferro_http::prelude::*;
use ferro_http::{
    AcmeChallengeStore, AcmeClient, AcmeConfig, TlsConfig, LETS_ENCRYPT_STAGING,
};

fn main() -> Result<()> {
    let challenges = AcmeChallengeStore::new();

    // Port 80 listener answering `/.well-known/acme-challenge/:token`.
    let mut http_app = App::new();
    http_app.use_middleware(challenges.middleware());
    http_app.get("/health", |_| "ok\n")?;
    let _http_handle = http_app.start_background()?;

    let acme_cfg = AcmeConfig::new(
        LETS_ENCRYPT_STAGING,
        vec!["example.com".to_owned()],
        "/var/lib/ferro/fullchain.pem",
        "/var/lib/ferro/privkey.pem",
    )
    .contact_email("ops@example.com")
    .account_key_path("/var/lib/ferro/account.key")
    .renew_before(Duration::from_secs(30 * 86_400));

    let acme = AcmeClient::new(acme_cfg, challenges);

    let mut https_app = App::new();
    https_app.with_tls(TlsConfig::new(
        "/var/lib/ferro/fullchain.pem",
        "/var/lib/ferro/privkey.pem",
    ));
    https_app.get("/", |_| "hello over HTTPS\n")?;

    let https_handle = https_app.start_background()?;
    let base_tls = TlsConfig::new(
        "/var/lib/ferro/fullchain.pem",
        "/var/lib/ferro/privkey.pem",
    );
    // Spawns a background task that checks expiry and calls `reload_tls` on renewal.
    acme.spawn_auto_renew(https_handle, base_tls);
    Ok(())
}
```

**Current limitations:**

- Only EC P-256 certificates are minted.
- No multi-node distributed lock for certificate renewal across replicas (use an external manager such as `cert-manager` or Caddy for multi-instance clusters).

## `otlp` — OpenTelemetry OTLP/HTTP Span Exporter

Attach `OtlpExporter` to `TraceContext` to batch and ship server spans to an OTLP/HTTP JSON endpoint (such as OpenTelemetry Collector, Jaeger, Tempo, or Honeycomb):

```rust,no_run
use ferro_http::prelude::*;
use ferro_http::{OtlpExporter, TraceContext};

fn main() -> Result<()> {
    let exporter = OtlpExporter::new("http://127.0.0.1:4318/v1/traces", "orders-api");

    let mut app = App::new();
    app.use_middleware(TraceContext::new().with_otlp_exporter(exporter));
    app.get("/orders", |_| "[]\n")?;
    app.listen(([127, 0, 0, 1], 8080))
}
```

**Current limitations:**

- Exports OTLP/HTTP JSON (`application/json`), not gRPC/protobuf (`4317`).
- Drops oldest buffered spans silently if the exporter queue fills up while the collector is unreachable.

## `cache` — In-Memory LRU Response Cache (`ResponseCache`)

`ResponseCache::new(max_entries, max_bytes, default_ttl)` caches public `GET`/`HEAD` responses in memory, emits `X-Cache: HIT|MISS|BYPASS` and `Age`, and supports `ETag` / `If-None-Match` (`304 Not Modified`):

```rust
use std::time::Duration;

use ferro_http::prelude::*;
use ferro_http::{HeaderMap, ResponseCache, Uri, Version};

let cache = ResponseCache::new(1024, 32 * 1024 * 1024, Duration::from_secs(60))
    .max_entry_bytes(512 * 1024)
    .respect_cache_control(true);

let mut app = App::new();
app.use_middleware(cache);
app.get("/catalog", |_| {
    Response::ok()
        .set_header("Cache-Control", "public, max-age=60")
        .text("catalog-v1".to_owned())
})
.unwrap();

let req1 = Request::new(Method::Get, Uri::parse("/catalog").unwrap(), Version::Http11, HeaderMap::new());
let resp1 = app.handle_in_memory(req1);
assert_eq!(resp1.headers().get("x-cache"), Some("MISS"));

let req2 = Request::new(Method::Get, Uri::parse("/catalog").unwrap(), Version::Http11, HeaderMap::new());
let resp2 = app.handle_in_memory(req2);
assert_eq!(resp2.headers().get("x-cache"), Some("HIT"));
```

**Privacy and limitations:**

- Requests carrying `Authorization` or `Cookie` headers bypass the cache, responses with `Set-Cookie` or `Cache-Control: private` / `no-store` are not stored, and keys include the `Host` header plus `Vary` headers.
- Only buffered `Body::Bytes` responses (for example `json_typed`, `json`, `String`, or `Vec<u8>`) within `max_entry_bytes` are cached; `Body::File`, `Body::Stream`, and `&'static` literals bypass the cache.
- Process-local only (not shared across multiple server instances). For shared multi-node caching, place a CDN or reverse proxy cache in front.
