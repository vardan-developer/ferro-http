<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg" />
  <img alt="ferro-http — Zero-Cargo-dependency Rust web server and HTTP client" src="assets/hero-dark.svg" width="100%" />
</picture>

[![CI](https://github.com/vardan-developer/ferro-http/actions/workflows/ci.yml/badge.svg)](https://github.com/vardan-developer/ferro-http/actions/workflows/ci.yml) [![Crates.io](https://img.shields.io/badge/crates.io-v0.1.0-FF6A1F.svg)](https://crates.io/crates/ferro-http) [![docs.rs](https://img.shields.io/badge/docs.rs-ferro--http-252423.svg)](https://docs.rs/ferro-http) [![Guide](https://img.shields.io/badge/guide-online-FF6A1F.svg)](https://vardan-developer.github.io/ferro-http/) [![License: MIT](https://img.shields.io/badge/license-MIT-4ECDC4.svg)](LICENSE)

`ferro-http` is a Rust web server library with HTTP/1.1, HTTP/2, HTTP/3, WebSockets, SSE, TLS, static file serving, and a reverse proxy built in — with zero Cargo crate dependencies.

> **Status & Runtime Libraries:** `v0.1.0` is pre-1.0; APIs may change before `1.0`, and the codebase has not had an independent third-party security audit (place behind a hardened reverse proxy for untrusted internet traffic). **Platforms:** Linux (`io_uring` / `epoll`) and macOS (`kqueue`); Windows is not supported. `[dependencies]` is empty (zero Cargo crates). Plain HTTP/1.1, `h2c`, WebSockets, SSE, JSON, and routing need no system libraries; optional features lazily `dlopen` system libraries at runtime:
>
> | Feature | System library (`dlopen`) | Notes |
> |---|---|---|
> | TLS 1.2 / 1.3 (`https://`, `h2`) | OpenSSL 3 (`libssl.so.3` / `libssl.3.dylib`) | Handshake + AEAD; Linux kTLS optional |
> | HTTP/3 (QUIC) | OpenSSL >= 3.5 | QUIC/TLS in OpenSSL; H3 + QPACK in Rust |
> | Compression (`gzip`, `zstd`, `br`) | `libz`, `libzstd`, `libbrotlienc` / `libbrotlidec` | Negotiated from installed libs |

## Quick Start

```bash
cargo new my-api && cd my-api
cargo add ferro-http   # or add `ferro-http = "0.1"` to Cargo.toml
```

```rust,no_run
use ferro_http::prelude::*;

ferro_json! { struct Health { status: String } }
ferro_json! { struct UserReply { id: String } }

fn main() -> Result<()> {
    let mut app = App::new();
    app.get("/health", |_| Response::ok().json_typed(&Health { status: "ok".into() }))?;
    app.get("/users/:id", |req| {
        let id = req.param("id").unwrap_or("unknown").to_owned();
        Response::ok().json_typed(&UserReply { id })
    })?;
    app.listen(([127, 0, 0, 1], 8080))
}
```

```bash
cargo run
curl -i http://127.0.0.1:8080/health
# HTTP/1.1 200 OK | Content-Type: application/json | {"status":"ok"}
```

Tip: run `cargo watch -x run` during development — Cargo caches `ferro-http`, so edits only recompile your app (~1 s).

## What's Included

- **Routing, payloads & errors:** Radix router (`:param` percent-decoded, `*wildcard`, `scope`, `nest`), `IntoResponse` + `Result<T, E>` with `?`, typed `ferro_json!` (or bring `serde_json`), forms, cookies, and O(1)-RAM streaming uploads.
- **Sync, async & blocking handlers:** Inline sync handlers, non-blocking per-worker async handlers (`get_async`), bounded offload pool (`post_blocking`), and worker panic containment by default.
- **Full HTTP stack:** HTTP/1.1, HTTP/2 (`h2`/`h2c`, gRPC framing), HTTP/3 (QUIC), TLS 1.2/1.3 (SNI, mTLS, OCSP, hot reload), WebSockets (`WsHub`), and push SSE.
- **Middleware, auth & state:** Built-in CORS, compression, rate limiting, Basic/Bearer/JWT/JWKS auth, CSRF, Prometheus metrics, structured logging, W3C tracing, typed DI (`app.provide`), and `Plugin` lifecycle hooks.
- **Static files, proxy & client:** `sendfile(2)` static server with ETag/Range, load-balanced `ReverseProxy`, and async outbound `Client` / `fetch()` / `WsClient` / `H2MuxClient`.
- **Opt-in experimental Cargo features (off by default):** `acme` (Let's Encrypt), `otlp` (OpenTelemetry trace exporter), `cache` (`ResponseCache`), or `experimental` for all three.

## When Not to Use `ferro-http`

- You need **Windows** support (Linux and macOS only).
- You rely on **Tokio-only async crates** like `sqlx` or `sea-orm` without bridging a `tokio::runtime::Runtime` (see [Databases](docs/databases.md)).
- You need a **third-party security-audited** internet-facing edge server today without a reverse proxy in front.
- You need the **Tower** middleware ecosystem (use `axum` / `hyper` instead).

## Performance

In self-run benchmarks on a 12-vCPU GCP Ice Lake VM (`n2-custom-12-24576`), `ferro-http` ranked `#1` on TechEmpower `/json` (`567.6k req/s`), `#2` overall and `#1` zero-error on `/plaintext` (`3.09M req/s`), and led `8/11` contested workloads in the 12-workload full-stack suite (with `hyper` ahead on TLS HTTP/1.1, 128 KiB streaming, and 1 MiB uploads). See [BENCHMARKS.md](BENCHMARKS.md) for caveats, losses, raw JSON data, and reproduction steps.

## Release Profile

Cargo ignores a dependency's `[profile.release]`; add this to your app's `Cargo.toml` for small, fast release binaries:

```toml
[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
strip = "symbols"
```

## Documentation & Examples

Read the **[Online Guide](https://vardan-developer.github.io/ferro-http/guide/)**, browse [docs/SUMMARY.md](docs/SUMMARY.md), or see [ARCHITECTURE.md](ARCHITECTURE.md), [BENCHMARKS.md](BENCHMARKS.md), and [SECURITY.md](SECURITY.md).

| Example | Demonstrates | Command |
|---|---|---|
| [`hello.rs`](examples/hello.rs) | Minimal starter server & `ferro_json!` | `cargo run --example hello` |
| [`todo_api.rs`](examples/todo_api.rs) | CRUD API, `app.provide`, `Result`/`?`, custom middleware | `cargo run --example todo_api` |
| [`rest_api.rs`](examples/rest_api.rs) | Nested `Router`, compression, blocking offload | `cargo run --example rest_api` |
| [`streaming.rs`](examples/streaming.rs) | Streaming responses & O(1)-RAM `BodySink` uploads | `cargo run --example streaming` |
| [`async_and_sse.rs`](examples/async_and_sse.rs) | `get_async`, `spawn_blocking`, push SSE | `cargo run --example async_and_sse` |
| [`plugin_service.rs`](examples/plugin_service.rs) | `Plugin`, `HealthPlugin`, CSRF, lifecycle hooks | `cargo run --example plugin_service` |
| [`static_server.rs`](examples/static_server.rs) | `mount_static` / `mount_static_cached` & Range | `cargo run --example static_server -- -p 8080 -r .` |
| [`tls_and_ws.rs`](examples/tls_and_ws.rs) | TLS 1.2/1.3, HTTP/2 ALPN, WebSocket rooms | `cargo run --example tls_and_ws -- 127.0.0.1:8443` |
| [`full_stack.rs`](examples/full_stack.rs) | `WsHub`, multipart, `ReverseProxy`, `fetch()`, Unix sockets | `cargo run --example full_stack -- --port 8080` |

Licensed under the [MIT License](LICENSE).
