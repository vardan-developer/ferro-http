# Architecture

This document is a one-page map of `ferro-http` for contributors and reviewers.

## Module Map

`ferro-http` is a single Rust crate (~52.4k LOC across `src/`) with zero external `[dependencies]`. Optional C libraries (OpenSSL 3, `libz`, `libzstd`, `libbrotli*`) are loaded lazily at runtime via `dlopen`.

| Path | LOC | Responsibility |
|---|---:|---|
| `src/runtime/` | ~9.7k | `App`, `ServerHandle`, supervisor pool, worker event loops (`worker.rs`), acceptor, connection state, slab, timer wheel, blocking offload pool (`offload.rs`), fast same-worker proxy (`fast_proxy.rs`) |
| `src/protocol/` | ~8.7k | Pure-Rust wire codecs: HTTP/1.1 parser/chunked/serializer, HTTP/2 state machine + HPACK, HTTP/3 framing + QPACK + varints, WebSocket framing/handshake/`WsHub`, gRPC framing, PROXY protocol v1/v2 |
| `src/tls/` | ~7.8k | OpenSSL 3 `dlopen` bindings, `DirectBioState`, post-handshake `FastTls13`, Linux kTLS TX/RX offload (`mod.rs`), OpenSSL 3.5+ QUIC/HTTP/3 server & client (`quic.rs`), opt-in ACME v2 (`acme.rs`, `feature = "acme"`) |
| `src/handlers/` | ~7.5k | Built-in middleware & handlers: `Cors`, `PanicRecovery`, `RequestLogger`, `StructuredLogger`, `RequestId`, `TraceContext`, opt-in `OtlpExporter` (`common.rs`), `BasicAuth`/`BearerAuth`/`JwtAuth` (`auth.rs`), `CsrfProtection`, `RateLimiter`, `Compression`, `Metrics`, `StaticFiles`, `ReverseProxy`, opt-in `ResponseCache` |
| `src/client/` | ~6.9k | Outbound async `Client` / `fetch()`, `H2ClientConn` / `H2MuxClient`, `WsClient`, client reactor, retry policy, and `CookieJar` |
| `src/http/` | ~5.1k | Core HTTP types: `Request`, `Response`, `IntoResponse`, `Body`, `HeaderMap`, `Method`, `StatusCode`, `Uri`, `SetCookie`, `SseEvent`/`SseSender`, `ferro_json!` + `JsonScanner`/`JsonWriter`, `StreamingMultipartParser` / `MultipartBodySink` |
| `src/platform/` | ~2.9k | `pub(crate)` OS bindings: Linux `io_uring` (`PBUF_RING`, fixed files, `SEND_ZC`), Linux `epoll`, macOS `kqueue`, socket/fd wrappers (`sys.rs`) |
| `src/routing/` | ~2.0k | Per-method radix tree (`radix.rs`), `Router`, `scope`/`nest`, `Handler` / `Middleware` / `Next` / `AsyncNext` / `BodySink` (`middleware.rs`) |
| `src/plugin.rs` | ~0.7k | `Plugin`, `PluginContext`, `ServiceRegistry`, `HealthPlugin`, `LifecycleContext`, `ShutdownSignal` |
| `src/async_rt/` | ~0.6k | Lightweight zero-dep executor primitives: `sleep`, `spawn`, `spawn_blocking`, `async_channel`, `block_on` |
| `src/config.rs`, `src/error.rs`, `src/lib.rs` | ~0.6k | `ServerConfig`, `Limits`, `Timeouts`, `ScalingConfig`, `OffloadConfig`, `Error`/`Result`, `prelude`, crate re-exports |

## Request Lifecycle

```text
TCP / UDP / Unix socket
  │
  ▼
Acceptor (or per-worker SO_REUSEPORT accept)
  │  └─ optional HAProxy PROXY protocol v1/v2 header
  ▼
Worker Reactor (Linux io_uring / epoll, macOS kqueue; or QUIC worker for HTTP/3)
  │  └─ optional TLS 1.2/1.3 (OpenSSL handshake -> FastTls13 -> lazy Linux kTLS)
  ▼
Protocol Codec (HTTP/1.1 | HTTP/2 | HTTP/3 | WebSocket upgrade)
  │  └─ framing checks, Limits, Timeouts, optional BodySink streaming pre-check
  ▼
Router + Middleware Chain (per-method radix lookup; outermost -> innermost)
  │
  ├─ Sync Handler       -> inline on worker thread (wrapped in catch_unwind)
  ├─ Async Handler      -> polled directly on worker reactor (wrapped in catch_unwind)
  ├─ Blocking Handler   -> dispatched to bounded offload thread pool (offload.rs)
  └─ Streaming / WS     -> incremental BodySink / WsHandler callbacks
  │
  ▼
Response Encoding (HTTP/1.1 bytes/chunked/sendfile | H2 DATA+trailers | H3 DATA+trailers)
```

## `unsafe` Inventory by Module

`ferro-http` contains 609 occurrences of the `unsafe` keyword across `src/`, concentrated in OS syscalls and runtime `dlopen` FFI:

| Module | `unsafe` count | Why `unsafe` is used |
|---|---:|---|
| `src/tls/` (`mod.rs`: 188, `quic.rs`: 177) | 365 | `dlopen`/`dlsym` OpenSSL 3 / 3.5 calls, custom `BIO_METHOD` callbacks, `EVP_CIPHER_CTX` AEAD, Linux `setsockopt(SOL_TLS)` kTLS setup |
| `src/platform/` (`sys.rs`: 71, `io_uring/`: 34, `epoll.rs`: 6, `kqueue.rs`: 5) | 116 | Raw POSIX/Linux/macOS syscalls (`socket`, `accept4`, `sendfile`, `openat2`, `epoll`, `kqueue`), `io_uring` ring memory mapping and SQE/CQE pointers |
| `src/handlers/` (`compression.rs`: 42, `auth.rs`: 33) | 75 | `dlopen` FFI for `libz`/`libzstd`/`libbrotli*`, OpenSSL `libcrypto` RSA/ECDSA JWT verification |
| `src/runtime/` (`worker.rs`: 38, `acceptor.rs`: 8, `server.rs`: 3) | 49 | `io_uring` buffer-ring ownership, `RawFd` lifecycle, `SIGINT`/`SIGTERM` signal registration |
| `src/client/` (`reactor.rs`: 3) | 3 | Outbound client non-blocking reactor syscalls |
| `src/routing/` (`router.rs`: 1) | 1 | Scoped middleware helper |

Pure-Rust protocol codecs (`src/protocol/`), core HTTP/JSON/multipart (`src/http/`), plugins (`src/plugin.rs`), config (`src/config.rs`), and `src/async_rt/` contain **zero `unsafe` blocks**.

## Where Do I Change X?

| Task | Starting file(s) |
|---|---|
| Add or adjust a `Request` / `Response` / `IntoResponse` method | `src/http/request.rs`, `src/http/response.rs` |
| Change route matching, `:param` decoding, or `405` / `OPTIONS` | `src/routing/radix.rs`, `src/routing/router.rs`, `src/http/request.rs` |
| Add or modify built-in middleware (CORS, logging, metrics, rate limit, auth) | `src/handlers/common.rs`, `src/handlers/auth.rs`, `src/handlers/rate_limit.rs`, `src/handlers/metrics.rs` |
| Extend `ferro_json!` types or JSON parser/writer | `src/http/json.rs` |
| Modify HTTP/1.1 framing or smuggling checks | `src/protocol/http1/parser.rs`, `src/protocol/http1/chunked.rs`, `src/protocol/http1/mod.rs` |
| Modify HTTP/2 flow control, HPACK, or reset limits | `src/protocol/h2/mod.rs`, `src/protocol/h2/frame.rs`, `src/protocol/h2/hpack/` |
| Modify HTTP/3 framing, QPACK, or QUIC listener | `src/protocol/h3/`, `src/tls/quic.rs` |
| Change static file serving, `Range` handling, or cache | `src/handlers/static_files.rs` |
| Change reverse proxy pooling, retries, or fast path | `src/handlers/proxy.rs`, `src/runtime/fast_proxy.rs` |
| Change worker scaling, `io_uring`/`epoll`/`kqueue` loops, or panic containment | `src/runtime/worker.rs`, `src/runtime/pool.rs`, `src/runtime/offload.rs`, `src/platform/` |
| Update `ServerConfig` / `Limits` / `Timeouts` defaults | `src/config.rs` |

## Testing Layout

- **Unit tests (`src/`):** 39 fast `#[cfg(test)]` unit tests inline across `src/http/{json,request,response}.rs`, `src/routing/{radix,router}.rs`, `src/protocol/http1/{parser,chunked}.rs`, `src/protocol/h2/mod.rs`, and `src/handlers/{cache,static_files}.rs`.
- **Integration & conformance tests (`tests/`):** 13 feature-grouped suites covering live sockets across `io_uring`, `epoll`, and `kqueue`:
  - `http1_conformance.rs`, `h2_conformance.rs` (runs `h2spec --strict` when installed), `h3_conformance.rs` (runs live QUIC + `curl --http3-only` when OpenSSL >= 3.5)
  - `tls_ws_conformance.rs`, `tls_ktls_conformance.rs`, `async_sse_conformance.rs`
  - `router_tests.rs`, `middleware_conformance.rs`, `plugins_conformance.rs`, `features_conformance.rs`, `production_conformance.rs`, `edge_cases_conformance.rs`
  - `fuzz_parsers.rs` (400,000 deterministic seeded randomized cases across HTTP/1.1, HPACK, QPACK, HTTP/2, HTTP/3, WebSocket, JSON, multipart, and JWT parsers)
- **Doctests (`src/lib.rs` `mod doc_tests`):** Compiles and runs every Rust snippet in `README.md` and all 18 chapters under `docs/` via `cargo test --doc --all-features`.
