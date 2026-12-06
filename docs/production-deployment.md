# Production Configuration & Deployment

## Tuning `ServerConfig`

```rust
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use ferro_http::{Backend, ServerConfig};

let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
let mut cfg = ServerConfig {
    bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8080)),
    backend: Backend::Auto,     // io_uring (Linux 6.0+) -> epoll (older Linux) -> kqueue (macOS)
    server_name: "ferro-http".into(),
    tcp_reuseport: true,        // per-worker SO_REUSEPORT listeners + 1:1 CPU affinity pinning
    ..Default::default()
};

// Worker pool & blocking offload pool
cfg.scaling.min_workers = cores;
cfg.scaling.max_workers = cores;
cfg.offload.threads = (cores * 4).clamp(4, 64);

// Hardening & DoS limits
cfg.limits.max_connections = 65_536;
cfg.limits.max_connections_per_ip = Some(512);
cfg.limits.max_header_bytes = 16 * 1024;
cfg.limits.max_body_bytes = 4 * 1024 * 1024;
cfg.limits.listen_backlog = 8192;
cfg.limits.h2_max_rst_per_sec = 500;          // CVE-2023-44487 Rapid Reset defense

// Slowloris & idle timeouts
cfg.timeouts.read_headers = Duration::from_secs(10);
cfg.timeouts.read_body_or_write = Duration::from_secs(15);
cfg.timeouts.request_total = Duration::from_secs(60); // hard Slowloris cap (408)
cfg.timeouts.keep_alive_idle = Duration::from_secs(30);
cfg.timeouts.shutdown_drain = Duration::from_secs(15);
```

> **Docker & `io_uring` note:** Docker's default seccomp profile blocks `io_uring_setup(2)` with `EPERM`, causing `Backend::Auto` to fall back cleanly to `epoll`. To enable `io_uring` inside containers, allow `io_uring_setup`, `io_uring_enter`, and `io_uring_register` in your seccomp profile (or pass `--security-opt seccomp=unconfined` in trusted environments).

## Built-in Production Middleware

| Middleware | Purpose |
|---|---|
| `PanicRecovery` | Catches panics in handlers and returns `500` without crashing worker threads |
| `RateLimiter` | Sharded per-IP token bucket (`429 Too Many Requests` + `Retry-After` + `X-RateLimit-*`) |
| `JwtAuth` | HS256, RS256, ES256 verification + static and auto-rotating remote `JWKS` |
| `BearerAuth` / `BasicAuth` | Constant-time token & Basic auth extractors |
| `CsrfProtection` | Signed HMAC double-submit cookie CSRF protection |
| `Cors` | RFC CORS preflight & origin/header/credential policies |
| `Compression` | `zstd`, `br`, `gzip` (including live O(1)-RAM streaming `gzip` on `Body::Stream`, skipping SSE) |
| `ResponseCache` | Bounded in-memory LRU cache (`Cache-Control`, `Vary`, auto `ETag` / `304`, `Age`, `X-Cache`) |
| `RequestId` | Propagates or generates `X-Request-Id` |
| `Metrics` | Lock-free atomic counters + 12-bucket Prometheus latency histograms (`metrics.prometheus_response()`) |
| `StructuredLogger` | Single-line RFC 8259 JSON access logs with `trace_id` / `span_id` |
| `TraceContext` + `OtlpExporter` | W3C `traceparent`/`tracestate` propagation + async batched OTLP/HTTP trace export |

## Static File Serving (`StaticFiles`)

Serves directories safely using `openat2(RESOLVE_BENEATH)` on Linux (canonical prefix confinement on macOS), supporting pre-compressed `.zst`/`.br`/`.gz` sibling zero-copy `sendfile(2)`, optional hot-file RAM cache, `ETag` / `If-Modified-Since`, and single + multipart `Range` requests:

```rust
use ferro_http::StaticFiles;

let files = StaticFiles::new("./public")?
    .precompressed(true)   // zero-copy sendfile of .zst/.br/.gz siblings
    .hot_cache(64 * 1024, 32 * 1024 * 1024); // cache files <= 64 KiB up to 32 MiB
app.get("/static/*path", files)?;
```

## `systemd` Socket Activation, PROXY Protocol & Unix Sockets

- **`systemd` zero-downtime restarts (`LISTEN_FDS`):** Call `ServerConfig::systemd_listen_fd()` or `app.with_inherited_listen_fd(fd)` so `systemd` owns port `80`/`443` and hands the socket to `ferro-http` without dropping connections or requiring root privileges.
- **HAProxy / ALB PROXY protocol v1 & v2:** Enable via `app.with_proxy_protocol(true)` to preserve real client IPs (`req.remote_addr()`) behind L4 load balancers (plaintext & TLS).
- **Unix Domain Sockets (`AF_UNIX`):** Call `app.listen_unix("/run/ferro.sock")` (cleans stale sockets on bind and unlinks cleanly on shutdown).

## Production Readiness Notes

`ferro-http` v0.1 is **production-featured and protocol-verified**:
- Passes **147/147 `h2spec --strict`** across `io_uring`, `epoll`, and `kqueue`, `curl --http3-only` QUIC interop, official TechEmpower `./tfb --mode verify`, and 400,000 deterministic parser fuzz cases.
- **Honest maturity note:** Because `ferro-http` has zero external crate dependencies, its OS reactors (`src/platform/`), OpenSSL `dlopen` bindings, kTLS hooks, and `FastTls13` AEAD record engine contain custom `unsafe` FFI that has not yet undergone a third-party security audit or multi-day internet-edge soak testing. For public internet-facing Tier-1 deployments, we recommend running ASan/LSan + soak tests first or fronting with an edge CDN/firewall during initial rollout.
