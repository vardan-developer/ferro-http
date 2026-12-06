# `ferro-http` Documentation

Welcome to the user documentation for **`ferro-http`** — a zero-dependency HTTP/1.1, HTTP/2, HTTP/3 (QUIC), TLS 1.3, WebSocket, SSE, and Reverse Proxy framework written from scratch in Rust.

## Guides

| Guide | What You'll Learn |
|---|---|
| **[Getting Started](getting-started.md)** | Installation, first server, radix routing (`:param`, `*wildcard`, `scope`, `nest`), sync/async/blocking handlers, `ferro_json!`, forms, and O(1)-RAM multipart uploads |
| **[Plugins, Services & Extensibility](plugins-and-di.md)** | Modular `Plugin` trait, typed `ServiceRegistry` dependency injection, scoped middleware groups, lifecycle hooks (`on_start`, `on_ready`, `on_shutdown`), background services (`spawn_service`), and `/healthz` + `/readyz` probes |
| **[TLS 1.3, HTTP/2, gRPC & HTTP/3](tls-http2-http3.md)** | HTTPS with `FastTls13` + automatic lazy Linux kTLS, SNI, mTLS, zero-downtime hot reload, OCSP stapling, Let's Encrypt ACME v2 (HTTP-01 & DNS-01 wildcards), HTTP/2 (`h2`/`h2c`), gRPC framing, and HTTP/3 (QUIC) |
| **[WebSockets, SSE, Streaming, Proxy & Client](realtime-proxy-client.md)** | `ws://` / `wss://` / H2 WebSockets + `WsHub` Pub/Sub, push Server-Sent Events, O(1)-RAM `BodySink` streaming uploads, high-speed `ReverseProxy`, and async outbound `Client` / `fetch()` / `WsClient` |
| **[Production & Deployment](production-deployment.md)** | Tuning `ServerConfig` (`io_uring`, `SO_REUSEPORT`, limits & Slowloris defense), Auth (`JWT`/`JWKS`, `BasicAuth`, `BearerAuth`, `CsrfProtection`, `RateLimiter`), `StaticFiles`, `ResponseCache`, Prometheus `Metrics`, JSON logs, OpenTelemetry OTLP, `systemd` activation, PROXY protocol, and Unix sockets |
| **[Benchmarks](../BENCHMARKS.md)** | Official TechEmpower (`./tfb`), `the-benchmarker/web-frameworks`, and 12-workload 12-vCPU multi-provider results + raw JSON artifacts |

## Runnable Examples

Every major feature has a runnable example under [`examples/`](../examples/):

```bash
cargo run --example rest_api
cargo run --example plugin_service
cargo run --example streaming
cargo run --example async_and_sse
cargo run --example tls_and_ws
cargo run --example full_stack
cargo run --example static_server -- -p 8080 -r ./www
```

You can also browse full rustdoc API documentation locally:

```bash
cargo doc --no-deps --open
```
