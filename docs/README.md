# `ferro-http` Documentation

Read the formatted guide online at **[vardan-developer.github.io/ferro-http/guide/](https://vardan-developer.github.io/ferro-http/guide/)** or browse the chapters directly below. Every Rust snippet in these pages is compiled by `cargo test --doc --all-features`.

## Table of Contents

See [`SUMMARY.md`](SUMMARY.md) for the mdBook outline:

1. [Introduction](introduction.md) — what `ferro-http` is, who it is for, when not to use it, platform matrix, and pre-1.0 status
2. [Getting Started](getting-started.md) — installation, first server, `curl` walkthrough, `cargo watch`, and a CRUD Todo API
3. [Routing](routing.md) — static paths, percent-decoded `:param`, `*wildcard`, `any`, `scope`, `nest`, automatic `HEAD`/`OPTIONS`/405, and `fallback`
4. [Requests and Responses](requests-responses.md) — query params, headers, cookies, forms, body, builders, `IntoResponse`, and `Result<T, E>` with `?`
5. [JSON Handling](json.md) — `ferro_json!` supported types and limits, dynamic `JsonValue`, `JsonScanner`/`JsonWriter`, and using `serde_json`
6. [Middleware](middleware.md) — onion execution order, custom closure and struct middleware, and built-in middleware
7. [State and Plugins](state-and-plugins.md) — `app.provide` / `req.service`, `Plugin`, lifecycle hooks, `spawn_service`, and `HealthPlugin`
8. [Handlers and Async](handlers-and-async.md) — choosing between sync, async, blocking offload, and streaming handlers
9. [Databases](databases.md) — sync drivers via `*_blocking` and bridging a `tokio::runtime::Runtime`
10. [Static Files and HTML](static-and-html.md) — `mount_static`, `mount_static_cached`, `Response::html`, SPA fallback, and `sendfile`
11. [Authentication and Security](auth-and-security.md) — Basic, Bearer, JWT/JWKS, CSRF, rate limiting, limits/timeouts, and security posture
12. [WebSockets, SSE and Streaming Uploads](websockets-and-sse.md) — `ws_fn`, `WsHandler` + `WsHub`, `Response::sse`, `BodySink`, and `MultipartBodySink`
13. [Reverse Proxy and HTTP Client](proxy-and-client.md) — `app.proxy`, `ReverseProxy::pool`, `proxy_handler`, `Client`, `fetch()`, `WsClient`, and `H2MuxClient`
14. [HTTPS, HTTP/2 and HTTP/3](https-http2-http3.md) — `TlsConfig`, SNI, mTLS, hot reload, runtime `dlopen` packages, `h2`/`h2c`, gRPC framing, and HTTP/3
15. [Testing Your App](testing.md) — in-memory route tests with `handle_in_memory` and live integration tests with `start_background`
16. [Deployment and Operations](deployment.md) — Docker + `io_uring` seccomp, `systemd`, Unix sockets, PROXY protocol, graceful shutdown, `/metrics`, and release builds
17. [Experimental Features](experimental-features.md) — opt-in `acme`, `otlp`, `cache`, and `experimental` Cargo features
18. [Internals and FAQ](internals-and-faq.md) — under-the-hood reactor/TLS overview and frequently asked questions

## Additional References

- [Architecture Overview](../ARCHITECTURE.md) — module map, request lifecycle, and `unsafe` inventory
- [Benchmarks](../BENCHMARKS.md) — self-run results, caveats, losses, and reproduction instructions
- [Security Policy](../SECURITY.md) — vulnerability reporting and pre-1.0 guidance
- [Runnable Examples](../examples/) — 9 standalone apps runnable with `cargo run --example <name>`

Build the local API docs with:

```bash
cargo doc --no-deps --all-features --open
```
