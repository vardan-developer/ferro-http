<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg" />
    <img alt="ferro-http — Zero-dependency Rust HTTP/1.1, HTTP/2, HTTP/3, TLS 1.3, WebSocket & Reverse Proxy engine" src="assets/hero-dark.svg" width="100%" />
  </picture>
</p>

<p align="center">
  <a href="https://github.com/vardan-developer/ferro-http/actions/workflows/ci.yml"><img src="https://github.com/vardan-developer/ferro-http/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-FF6A1F.svg" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/dependencies-0_crates-252423.svg" alt="0 external dependencies" />
  <img src="https://img.shields.io/badge/rust-1.82%2B-B4B1AF.svg" alt="Rust 1.82+" />
  <img src="https://img.shields.io/badge/h2spec-147%2F147_strict-4ECDC4.svg" alt="h2spec 147/147" />
  <a href="https://vardan-developer.github.io/ferro-http/"><img src="https://img.shields.io/badge/docs-online-FF6A1F.svg" alt="Documentation" /></a>
</p>

<p align="center">
  <a href="https://vardan-developer.github.io/ferro-http/"><strong>Documentation Site</strong></a> ·
  <a href="docs/getting-started.md">Getting Started</a> ·
  <a href="docs/plugins-and-di.md">Plugins &amp; DI</a> ·
  <a href="docs/tls-http2-http3.md">TLS / H2 / H3</a> ·
  <a href="docs/realtime-proxy-client.md">WS / SSE / Proxy</a> ·
  <a href="BENCHMARKS.md">Full Benchmarks</a>
</p>

---

**`ferro-http`** is a **zero-dependency** HTTP/1.1, HTTP/2, HTTP/3 (QUIC), TLS 1.3 (`FastTls13` + Linux kTLS), WebSocket, SSE, Reverse Proxy, and Async Client framework written from scratch in Rust on native Linux `io_uring` / `epoll` and macOS `kqueue`.

`[dependencies]` in [`Cargo.toml`](Cargo.toml) is completely empty — it compiles from scratch in ~25 seconds into a **1.68 MB** stripped release binary.

## Benchmarks

Verified independently on Google Cloud 12-vCPU Intel Ice Lake (`n2-custom-12-24576`) across **two unmodified public benchmark harnesses** (against maintainer-written upstream competitor code) plus a **12-workload full-stack production suite**. Every raw JSON artifact is archived in [`benchmarks/`](benchmarks/).

### 1. Official Unmodified TechEmpower Framework Benchmarks (`./tfb`)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench-techempower-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/bench-techempower-light.svg" />
  <img alt="Official TechEmpower Framework Benchmarks results" src="assets/bench-techempower-dark.svg" width="100%" />
</picture>

- **#1 overall on `/json` (`567,591 req/s`, 0 errors):** beats `actix` (+17.0%), `may-minihttp` (+17.1%), `hyper` (+25.6%), `axum` (+34.0%), `fasthttp` (+50.5%), `bun` (+73.4%), `go` (2.93×), and `nodejs` (3.38×).
- **#1 zero-error on `/plaintext` (`3,092,201 req/s`, 0 errors up to 16,384 conns):** beats `hyper` (+19.3%), `fasthttp` (+44.9%), `axum` (+47.8%), `actix` (+50.5%), `bun` (2.69×), `go` (11.2×), and `nodejs` (14.0×), with 2.35× lower average latency than `may-minihttp` (which had 3,360 errors).

### 2. Official Unmodified `the-benchmarker/web-frameworks` (`zrk 3.0.5`)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench-webframeworks-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/bench-webframeworks-light.svg" />
  <img alt="Official the-benchmarker/web-frameworks results" src="assets/bench-webframeworks-dark.svg" width="100%" />
</picture>

- **#1 production framework across all 3 routes (`--cpuset-cpus=0-3` server pinning):** `403.2k req/s` (`GET /`), `399.5k req/s` (`GET /user/:id`), `382.3k req/s` (`POST /user`) — beating `actix` (+21% to +37%), `hyper` (+29% to +35%), `Bun` (+52% to +71%), and `axum` (+60% to +73%), and ranking **#1 overall at `c=256` and `c=512`** on `GET /` and `GET /user/:id`.

### 3. 12-Workload Full-Stack Production Suite (TLS 1.3, H2, H3, WSS, SSE, Static, Streaming, Proxy)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench-fullstack-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/bench-fullstack-light.svg" />
  <img alt="12-vCPU Full-Stack Production Benchmarks" src="assets/bench-fullstack-dark.svg" width="100%" />
</picture>

| Workload (`6w` servers on cores `0–2` vs `6t` loadgen on cores `3–5`) | `ferro-http` (**0 deps, 1.68 MB**) | `nginx 1.30` | `hyper 1.x` | `actix-web 4` | `axum 0.8` | `Bun 1.4.5` | `Go 1.26` | `Node.js v22` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Plaintext HTTP/1.1** (`GET /health`) | **816,181 RPS** (**11.3 MB**) | 714,791 | 613,695 | 672,570 | 506,144 | 450,958 | 251,886 | 134,788 |
| **HTTPS TLS 1.3 HTTP/1.1** (`GET /health`) | **486,453 RPS** (**#1 p99 0.81 ms**) | 374,048 | **504,969** | 370,732 | 453,737 | 377,216 | 229,305 | 89,080 |
| **HTTPS TLS 1.3 JSON** (`POST /json`) | **491,262 RPS** (**#1 p99 0.81 ms**) | — | 473,402 | 302,157 | 372,078 | 265,760 | 162,012 | 57,677 |
| **HTTPS TLS 1.3 HTTP/2 (`h2`)** (`h2load`) | **1,912,568 RPS** (**Max 8.7 ms**) | 560,431 | 603,926 | 499,368 | 481,346 | *(no H2)* | 122,276 | 80,632 |
| **HTTPS 512 KiB / 4 MiB Static** (disk) | **7.15 / 8.60 GB/s** (**51.7 MB**) | 5.52 / 5.77 | 5.15 / 5.43 | 3.69 / 3.78 | 3.85 / 4.77 | 6.80 / 7.37 | 5.15 / 5.60 | 2.38 / 2.85 |
| **HTTPS 128 KiB Chunked Stream** | **7.88 GB/s** (**#1 p99 2.04 ms**) | — | **8.50 GB/s** *(720 MB)* | 5.03 GB/s | 0.80 GB/s | 5.48 GB/s | 2.09 GB/s | 2.86 GB/s |
| **HTTPS Live SSE** (50 events/stream) | **9.10M ev/s** (**p50 0.28 ms**) | — | 6.11M | 8.65M | 78.0k | 5.69M | 861k | 1.44M |
| **HTTPS 1 MiB Streaming Upload** (O(1) RAM) | **3.165 GB/s** (p99 18.98 ms) | — | **3.344 GB/s** | 2.912 GB/s | 3.308 GB/s | 0.030 GB/s | 2.865 GB/s | 0.026 GB/s |
| **WSS TLS 1.3 WebSockets Echo** | **377,590 msg/s** (**Max 6.49 ms**) | — | — | 291,224 | 309,066 | 326,462 | 341,229 | 144,585 |
| **Reverse Proxy** (`4w` → `2w`) | **263,249 RPS** (**8.7 MB RSS**) | 193,906 *(40 MB)* | — | 97,011 | 81,374 | 106,670 | 32,540 | 20,790 |
| **HTTP/3 (QUIC / UDP TLS 1.3)** | **63,480 RPS** (`curl --http3-only` OK) | *(optional)* | *(no H3)* | *(no H3)* | *(no H3)* | *(no H3)* | *(no H3)* | *(no H3)* |

See **[`BENCHMARKS.md`](BENCHMARKS.md)** for complete tables, per-concurrency curves, latencies, RSS footprints, and reproduction steps.

---

## Quick Start

Add `ferro-http` to `Cargo.toml`:

```toml
[dependencies]
ferro-http = { git = "https://github.com/vardan-developer/ferro-http" }
```

Create a server in 15 lines:

```rust
use std::net::{Ipv4Addr, SocketAddrV4};
use ferro_http::{App, Cors, PanicRecovery, Response};

fn main() -> ferro_http::Result<()> {
    let mut app = App::new();
    app.use_middleware(PanicRecovery);
    app.use_middleware(Cors::permissive());

    app.get("/health", |_| Response::ok().text("ok"))?;
    app.get("/users/:id", |req| {
        let id = req.param("id").unwrap_or("");
        Response::ok().json_raw(format!(r#"{{"id":"{id}"}}"#))
    })?;

    app.listen(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8080))
}
```

### Extending with Plugins, Typed DI & `ferro_json!`

```rust
use std::sync::atomic::{AtomicU64, Ordering};
use ferro_http::{
    ferro_json, App, BearerAuth, HealthPlugin, Plugin, PluginContext, Response, Result,
};

ferro_json! {
    struct PingOut { ok: bool, count: u64, note: Option<String> }
}

struct HitCounter(AtomicU64);

struct ApiPlugin;
impl Plugin for ApiPlugin {
    fn name(&self) -> &'static str { "acme.api" }

    fn register(&self, ctx: &mut PluginContext<'_>) -> Result<()> {
        ctx.require_plugin("ferro.health")?;
        ctx.provide(HitCounter(AtomicU64::new(0)));
        ctx.health_check("api", || Ok(()));
        ctx.scope("/api/v1", |g| {
            g.use_middleware(BearerAuth::static_token("secret"));
            g.get("/ping", |req| {
                let hits = req.service::<HitCounter>().unwrap().0.fetch_add(1, Ordering::Relaxed) + 1;
                Response::ok().json_typed(&PingOut { ok: true, count: hits, note: None })
            })?;
            Ok(())
        })?;
        Ok(())
    }
}
```

---

## Documentation

Browse the interactive **[Documentation Website](https://vardan-developer.github.io/ferro-http/)** or read the Markdown guides directly:

- **[Getting Started](docs/getting-started.md)** — installation, radix routing, sync/async/blocking/streaming handlers, `ferro_json!`, forms, cookies & multipart
- **[Plugins, Typed DI & Lifecycle](docs/plugins-and-di.md)** — `Plugin`, `ServiceRegistry`, scoped middleware groups, `on_start`/`on_ready`/`on_shutdown`, `spawn_service`, and `HealthPlugin` (`/healthz`, `/readyz`)
- **[TLS 1.3, HTTP/2, gRPC & HTTP/3](docs/tls-http2-http3.md)** — `FastTls13` + automatic lazy Linux kTLS, SNI, mTLS, hot reload, OCSP stapling, Let's Encrypt ACME v2 (HTTP-01 & DNS-01 wildcards), `h2`/`h2c`, gRPC framing, and QUIC
- **[WebSockets, SSE, Streaming, Proxy & Client](docs/realtime-proxy-client.md)** — `ws://`/`wss://`/H2 WebSockets + `WsHub`, push SSE, O(1)-RAM `BodySink`, same-worker `io_uring` `ReverseProxy`, and async `Client`/`fetch()`/`WsClient`
- **[Production & Deployment](docs/production-deployment.md)** — `ServerConfig` tuning, `JwtAuth`/JWKS, `CsrfProtection`, `RateLimiter`, `StaticFiles`, `ResponseCache`, Prometheus `Metrics`, `OtlpExporter`, `systemd` activation, PROXY protocol, and Unix sockets

---

## Key Capabilities

- **Cross-platform native reactors:** Linux `io_uring` (multishot accept/recv, `PBUF_RING`, `DEFER_TASKRUN`, `MSG_RING`, `SO_REUSEPORT`, 1:1 CPU affinity pinning, `sendfile(2)`), edge-triggered `epoll`, and macOS `kqueue` (changelist batching + Darwin `sendfile(2)`).
- **Full HTTP stack:** RFC 9110/9112 HTTP/1.1 (with batched pipelining & O(1)-RAM streaming), pure-Rust RFC 9113 HTTP/2 + HPACK (**147/147 `h2spec --strict`**) + gRPC + RFC 8441 H2 WebSockets + CVE-2023-44487 Rapid Reset defense, and pure-Rust RFC 9114/9204 HTTP/3 + dynamic QPACK over OpenSSL 3.5+ multi-worker QUIC.
- **Hybrid TLS 1.3 engine:** Zero-copy custom OpenSSL `BIO_METHOD` + post-handshake **`FastTls13`** AVX-512/AES-NI AEAD record engine (immediately releasing OpenSSL's `SSL*`) + automatic lazy Linux **kTLS** upgrade (RX+TX for `h2`, TX `sendfile` for `Body::File`), SNI, mTLS, OCSP stapling, zero-downtime `reload_tls`, and built-in ACME v2 Let's Encrypt auto-renewal.
- **Zero-dependency payloads & middleware:** Declarative `ferro_json!` macro, `StreamingMultipartParser` / `MultipartBodySink`, `zstd`/`br`/`gzip` (including live streaming `gzip`), `StaticFiles` (`openat2(RESOLVE_BENEATH)` + pre-compressed `sendfile`), LRU `ResponseCache`, `JwtAuth` (HS256/RS256/ES256/JWKS), `CsrfProtection`, `RateLimiter`, `Metrics` (12-bucket Prometheus histograms), `StructuredLogger`, and W3C `TraceContext` + `OtlpExporter`.
- **High-speed `ReverseProxy` & Async `Client`:** Same-worker zero-alloc `io_uring` HTTP/1.1 proxy fast path (+35.8% over `nginx` at 8.7 MB RSS), load-balanced pools (`RoundRobin`, `Weighted`, `ConsistentHash`), circuit breakers, active health checks, H2/gRPC/SSE/WS pass-through, plus pooled async `Client` / `fetch()` / `H2MuxClient` / `H3Client` / `WsClient`.

## Build & Test

```bash
cargo clippy --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
cargo test
cargo run --release --example plugin_service
```

## Production Readiness Note

`ferro-http` v0.1 is verified with **0 warnings**, **147/147 `h2spec --strict`**, **400,000 deterministic parser fuzz cases**, `curl --http3-only`, and official TechEmpower / `web-frameworks` compliance checks. Because it has zero external crate dependencies, its custom `unsafe` OS/TLS FFI has not yet had an independent third-party security audit or multi-day internet-edge soak run; see [Production & Deployment](docs/production-deployment.md) for rollout guidance.

## License

Licensed under the [MIT License](LICENSE).
