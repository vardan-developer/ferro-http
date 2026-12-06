# Changelog

All notable changes to `ferro-http` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (pre-1.0 `0.1.x` minor releases may introduce breaking changes).

## [0.1.0] - 2026-12-07

Initial public pre-1.0 release of `ferro-http` — a zero-Cargo-dependency Rust web server and async HTTP client library for Linux (`io_uring` / `epoll`) and macOS (`kqueue`).

### Added

- **Core HTTP server & native reactors:**
  - Thread-per-core worker pool with Linux `io_uring` (provided buffer rings, multishot accept/recv, fixed files, `SEND_ZC`, `SO_REUSEPORT`), automatic fallback to `epoll`, and macOS `kqueue`.
  - Dynamic worker scaling (`ScalingConfig`), bounded blocking offload pool (`OffloadConfig`), Unix domain sockets (`bind_unix`), `systemd` socket activation (`systemd_listen_fd` / `with_inherited_listen_fd`), HAProxy PROXY protocol v1/v2, and `SIGINT`/`SIGTERM` graceful shutdown draining.
- **Protocol stack:**
  - HTTP/1.1 (RFC 9110/9112) with pipelining, chunked streaming, `100 Continue`, and `103 Early Hints`.
  - HTTP/2 (RFC 9113) + HPACK (`h2` ALPN and `h2c` prior knowledge), `147/147` `h2spec --strict`, gRPC framing helpers (`decode_grpc_frame`, `encode_grpc_frame`, `Response::grpc_ok`/`grpc_error`), and RFC 8441 HTTP/2 WebSockets.
  - HTTP/3 (RFC 9114) + dynamic QPACK (RFC 9204) over OpenSSL 3.5+ QUIC/UDP with `Alt-Svc` advertisement.
  - TLS 1.2 / 1.3 via runtime `dlopen` of OpenSSL 3 with custom `BIO_METHOD`, post-handshake `FastTls13`, optional lazy/immediate Linux kTLS TX/RX offload, SNI, mTLS, OCSP stapling, and zero-downtime `reload_tls` / `reload_ocsp`.
  - RFC 6455 WebSockets (`ws_fn`, `WsHandler`, `WsHub`, `permessage-deflate`) and push Server-Sent Events (`Response::sse`, `SseSender`, `SseEvent`).
- **Ergonomic API & developer experience:**
  - Curated `ferro_http::prelude` exporting core types.
  - `IntoResponse` trait implemented for `Response`, `String`, `&'static str`, `(StatusCode, ...)`, `()`, `JsonError`, and `Result<T, E>` (enabling `?` in handlers).
  - RFC 3986 percent-decoding in `Request::param()` with undecoded wire bytes available via `Request::param_raw()`.
  - Radix router (`:param`, `*wildcard`, `scope`, `nest`, `fallback`, automatic `HEAD`/`OPTIONS`/405 `Allow`), `ferro_json!` zero-DOM typed JSON, `JsonValue`/`JsonScanner`/`JsonWriter`, forms, cookies, and O(1)-RAM `BodySink` / `MultipartBodySink` uploads.
  - `Plugin` trait, typed `ServiceRegistry` (`app.provide` / `req.service`), lifecycle hooks (`on_start`, `on_ready`, `on_shutdown`, `spawn_service`), and `HealthPlugin` (`/healthz`, `/readyz`).
  - In-memory unit testing via `App::handle_in_memory(req)` and live background testing via `App::start_background()`.
- **Built-in middleware, static files, reverse proxy & outbound client:**
  - `Cors`, `Compression` (`zstd`, `br`, `gzip` + streaming `gzip` via runtime `dlopen`), `RequestLogger`, `StructuredLogger`, `RequestId`, `TraceContext` (W3C `traceparent`), `Metrics` (Prometheus text exposition), `PanicRecovery`, `BasicAuth`, `BearerAuth`, `JwtAuth` (HS256/RS256/ES256/JWKS), `CsrfProtection`, and `RateLimiter`.
  - `StaticFiles` (`mount_static` / `mount_static_cached`) with `sendfile(2)`, `ETag`/`If-None-Match`, `Range`, and pre-compressed asset negotiation.
  - `ReverseProxy` (`RoundRobin`, `Weighted`, `ConsistentHash`, active health checks, outlier ejection, same-worker `io_uring` fast path) and outbound async `Client`, `fetch()`, `H2MuxClient`, `H3Client`, and `WsClient`.
- **Opt-in experimental Cargo features (disabled by default):**
  - `acme` — RFC 8555 ACME v2 Let's Encrypt client (`HTTP-01` and `DNS-01`).
  - `otlp` — Async OpenTelemetry OTLP/HTTP JSON trace exporter (`OtlpExporter`).
  - `cache` — In-memory LRU HTTP response cache (`ResponseCache`).
  - `experimental` — Convenience bundle enabling `acme`, `otlp`, and `cache`.
- **Documentation & examples:**
  - 18-chapter mdBook guide (`docs/`), 9 runnable examples (`examples/`), `ARCHITECTURE.md`, `SECURITY.md`, and doctest compilation covering `README.md` and every guide chapter.

### Security

- **HTTP/2 MadeYouReset & Rapid Reset defense:** Server-initiated stream resets share the per-second reset budget (`h2_max_rst_per_sec`) with client `RST_STREAM` frames, and reset streams are dropped before handler dispatch.
- **Outbound TLS IP-literal verification:** Client TLS checks IP SANs via OpenSSL's `SSL_get0_param` + `X509_VERIFY_PARAM_set1_ip_asc` (with optional `SSL_set1_ip_asc`) and treats hostname/IP verification setup failures as hard errors.
- **Multi-range amplification guard:** Overlapping or sum-exceeding `Range` headers in `StaticFiles` fall back to a normal `200 OK` response (RFC 9110 §14.2).
- **Default worker panic containment:** Unhandled handler panics are caught inside worker dispatch loops across HTTP/1.1, HTTP/2, HTTP/3, async, and blocking offload so a single panicking route returns `500` instead of terminating a worker thread.
- **Shared-cache privacy (`feature = "cache"`):** `ResponseCache` keys include `Host`, bypasses requests with `Authorization` or `Cookie`, refuses to cache `Set-Cookie` or `private`/`no-store` responses, and bounds `Vary` tracking.
- **Static file confinement:** Uses `openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS)` on Linux and canonical path checks on macOS.
