# Deployment and Operations

This chapter covers building release binaries, running in Docker or `systemd`, Unix sockets, reverse proxy integration, graceful shutdown, and Prometheus metrics.

## Release Profile Tuning

Cargo ignores `[profile.release]` inside dependencies. Add this block to your application's `Cargo.toml` for optimized, stripped binaries:

```toml
[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
strip = "symbols"
```

## Docker and `io_uring` Seccomp

Many default Docker seccomp profiles block `io_uring_setup(2)` with `EPERM`. When `ServerConfig::backend` is `Backend::Auto` (the default), `ferro-http` probes `io_uring` at startup and automatically falls back to `epoll` if `io_uring` is disallowed — your container still starts and serves traffic normally.

If you want `io_uring` inside Docker on Linux 6.0+, allow `io_uring_setup`, `io_uring_enter`, and `io_uring_register` in your container seccomp profile (or pass `--security-opt seccomp=unconfined` only in trusted environments).

Example multi-stage Debian Dockerfile (installing `libssl3` and compression libraries only if your app uses TLS or compression):

```dockerfile
FROM rust:1.86-slim AS builder
WORKDIR /app
COPY . .
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates libssl3 zlib1g libzstd1 libbrotli1 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/my-api /usr/local/bin/my-api
EXPOSE 8080
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/my-api"]
```

## `systemd` Socket Activation

`ServerConfig::systemd_listen_fd()` checks `LISTEN_PID` and `LISTEN_FDS` and returns `Some(3)` when started by `systemd` socket activation. Pass it to `app.with_inherited_listen_fd(fd)` so the binary can bind privileged ports like `80` or `443` without running as root and restart with zero dropped connections:

```rust,no_run
use ferro_http::prelude::*;

fn main() -> Result<()> {
    let mut app = App::new();
    app.get("/health", |_| "ok\n")?;

    if let Some(fd) = ServerConfig::systemd_listen_fd() {
        app.with_inherited_listen_fd(fd);
        app.run()
    } else {
        app.listen(([127, 0, 0, 1], 8080))
    }
}
```

Example unit pair (`/etc/systemd/system/my-api.socket` and `my-api.service`):

```ini
# my-api.socket
[Unit]
Description=my-api listening socket

[Socket]
ListenStream=0.0.0.0:8080
ReusePort=true

[Install]
WantedBy=sockets.target
```

```ini
# my-api.service
[Unit]
Description=my-api HTTP service
Requires=my-api.socket
After=network.target

[Service]
ExecStart=/usr/local/bin/my-api
User=myapi
Group=myapi
LimitNOFILE=65536
Restart=on-failure
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
```

## Unix Domain Sockets

When nginx or Caddy runs on the same host, bind a Unix domain socket (`AF_UNIX`) with `app.bind_unix(...)` + `app.run()` (or `app.listen_unix(...)`):

```rust,no_run
use ferro_http::prelude::*;

fn main() -> Result<()> {
    let mut app = App::new();
    app.get("/health", |_| "ok\n")?;
    app.bind_unix("/run/my-api/app.sock");
    app.run()
}
```

## Running Behind nginx, Caddy, or Cloudflare

For internet-facing workloads, fronting `ferro-http` with nginx, Caddy, Envoy, or a cloud load balancer is recommended prior to `1.0`.

- **HAProxy PROXY protocol v1/v2:** If your load balancer sends PROXY headers on TCP connections, enable `app.with_proxy_protocol(true)` so `req.remote_addr()` reflects the original client IP. **Only enable this on ports reachable exclusively from your load balancer**, because any direct client can otherwise spoof its source address.
- **`Forwarded` / `X-Forwarded-For`:** If your proxy terminates HTTP and appends headers, read `req.client_ip(true)` (and pass `.trust_proxy(true)` to `RateLimiter`) only when direct external access to the backend port is blocked by firewall or Unix socket.

## Graceful Shutdown

`app.listen(...)` and `app.run()` install handlers for `SIGINT` and `SIGTERM` automatically:

1. Stop accepting new connections.
2. Trigger `ShutdownSignal` so background tasks registered with `spawn_service` exit.
3. Drain in-flight requests for up to `ServerConfig::timeouts.shutdown_drain` (default `10 s`).
4. Run `on_shutdown` hooks and exit cleanly.

If you embed the server via `app.start_background()`, call `handle.shutdown()` to trigger the same drain sequence programmatically.

## Prometheus Metrics and Health Probes

Combine `Metrics`, `HealthPlugin`, `RequestId`, `TraceContext`, and `StructuredLogger` to expose `/metrics`, `/healthz`, and `/readyz`:

```rust,no_run
use std::time::Duration;

use ferro_http::prelude::*;
use ferro_http::{HealthPlugin, Metrics, RequestId, StructuredLogger, TraceContext};

fn main() -> Result<()> {
    let mut cfg = ServerConfig::default();
    cfg.scaling.min_workers = 2;
    cfg.scaling.max_workers = 8;
    cfg.limits.max_connections = 20_000;
    cfg.limits.max_connections_per_ip = Some(128);
    cfg.timeouts.shutdown_drain = Duration::from_secs(15);

    let metrics = Metrics::new();
    let mut app = App::with_config(cfg);

    app.use_middleware(RequestId::new())
        .use_middleware(TraceContext::new())
        .use_middleware(StructuredLogger::new())
        .use_middleware(metrics.clone())
        .use_middleware(PanicRecovery);

    app.plugin(HealthPlugin::new())?;
    app.get("/metrics", move |_| metrics.prometheus_response())?;
    app.get("/api/ping", |_| "pong\n")?;

    app.listen(([0, 0, 0, 0], 8080))
}
```

Protect `/metrics` behind an internal port, network policy, or `BasicAuth` / `BearerAuth` middleware so operational telemetry is not exposed publicly.
