# Introduction

`ferro-http` is a Rust web server and HTTP client library with HTTP/1.1, HTTP/2, HTTP/3 (QUIC), TLS 1.2/1.3, WebSockets, Server-Sent Events (SSE), typed JSON, static file serving, middleware, plugins, and a reverse proxy built in.

Its `Cargo.toml` has an empty `[dependencies]` table. You compile one crate instead of a large dependency graph, while optional features that rely on C libraries load those libraries from the operating system at runtime via `dlopen`.

## Who `ferro-http` Is For

`ferro-http` fits best if you want:

- **One self-contained library** for HTTP APIs, real-time WebSocket or SSE services, static file serving, or internal reverse proxies.
- **Fast clean builds and small binaries** with zero third-party Cargo crates in your `Cargo.lock`.
- **Direct access to native OS reactors** (`io_uring` or `epoll` on Linux, `kqueue` on macOS) without tuning a separate async runtime for HTTP I/O.
- **Predictable memory and latency** for high-concurrency workloads, streaming uploads, and static file delivery.

## When Not to Use `ferro-http`

Choose a different stack if any of these apply:

- **You need Windows support.** `ferro-http` targets Linux and macOS only.
- **Your app depends heavily on Tokio-only async crates** (such as `sqlx`, `sea-orm`, or `deadpool`). `ferro-http` runs its own zero-dependency executor; awaiting a Tokio future directly inside `get_async` panics unless you explicitly bridge a `tokio::runtime::Runtime` (covered in [Databases](databases.md)).
- **You need a third-party security-audited internet edge server today.** `ferro-http` is pre-1.0 and has not undergone an external audit. For untrusted public traffic, run it behind a hardened reverse proxy such as nginx, Caddy, or Envoy.
- **You need the Tower middleware ecosystem.** If you rely on `tower-http` layers, use `axum` or `hyper`.

## Platform and Runtime Library Matrix

Plain HTTP/1.1, cleartext HTTP/2 (`h2c`), WebSockets, SSE, JSON, forms, multipart parsing, and routing run with no runtime libraries beyond `libc`. Optional features lazily `dlopen` system libraries only when used:

| Platform | Event reactor | TLS 1.2 / 1.3 (`dlopen`) | HTTP/3 QUIC (`dlopen`) | Compression (`dlopen`) | Linux kTLS |
|---|---|---|---|---|---|
| Linux (kernel >= 6.0) | `io_uring` (auto fallback to `epoll`) | OpenSSL 3 (`libssl.so.3`) | OpenSSL >= 3.5 | `libz`, `libzstd`, `libbrotli*` | Optional (`tls` kernel module) |
| Linux (older kernels / containers without `io_uring`) | `epoll` | OpenSSL 3 (`libssl.so.3`) | OpenSSL >= 3.5 | `libz`, `libzstd`, `libbrotli*` | Optional (`tls` kernel module) |
| macOS | `kqueue` | OpenSSL 3 (`libssl.3.dylib`, e.g. Homebrew) | OpenSSL >= 3.5 | `libz`, `libzstd`, `libbrotli*` | Not available |
| Windows | Not supported | Not supported | Not supported | Not supported | Not supported |

See [HTTPS, HTTP/2 and HTTP/3](https-http2-http3.md) for package names on Ubuntu, Debian, Fedora, and macOS.

## Pre-1.0 Status and MSRV

- **Version:** `0.1.x` (pre-1.0). Public APIs may change in minor releases prior to `1.0`.
- **MSRV:** Rust `1.82` (2021 edition), verified in CI.
- **Experimental features:** `acme`, `otlp`, and `cache` are disabled by default and live behind opt-in Cargo feature flags. See [Experimental Features](experimental-features.md).
- **Security:** See [`SECURITY.md`](https://github.com/vardan-developer/ferro-http/blob/main/SECURITY.md) for reporting vulnerabilities and recommended deployment posture.
