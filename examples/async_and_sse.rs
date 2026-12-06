//! Async handlers (`get_async` / `post_async`), background CPU offloading (`spawn_blocking`),
//! and push-based Server-Sent Events (`Response::sse`).
//!
//! Run:
//! ```bash
//! cargo run --example async_and_sse -- 127.0.0.1:8080
//! ```
//!
//! Try it:
//! ```bash
//! curl -s http://127.0.0.1:8080/delay/50
//! curl -s -X POST http://127.0.0.1:8080/hash -d 'ferro-http'
//! curl -N http://127.0.0.1:8080/events?n=3
//! ```

use std::net::SocketAddr;
use std::time::Duration;

use ferro_http::{
    sleep, spawn_blocking, App, Cors, PanicRecovery, Response, ServerConfig, SseEvent, TlsConfig,
};

fn main() -> ferro_http::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let bind: SocketAddr = args
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| "0.0.0.0:8080".parse().unwrap());

    let mut cfg = ServerConfig {
        bind_addr: bind,
        ..ServerConfig::default()
    };
    cfg.scaling.min_workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    if let (Some(cert), Some(key)) = (args.get(2), args.get(3)) {
        cfg.tls = Some(TlsConfig::new(cert, key));
    }

    let mut app = App::with_config(cfg);
    app.use_middleware(PanicRecovery);
    app.use_middleware(Cors::permissive());

    // Non-blocking async handler: hundreds/thousands can sleep concurrently on 2 I/O workers.
    app.get_async("/delay/:ms", |req| async move {
        let ms: u64 = req
            .param("ms")
            .and_then(|s| s.parse().ok())
            .unwrap_or(50)
            .min(10_000);
        sleep(Duration::from_millis(ms)).await;
        Response::ok().json_raw(format!(
            r#"{{"slept_ms":{ms},"proto":"{}"}}"#,
            req.version()
        ))
    })?;

    // Mixing async I/O with background CPU work via `spawn_blocking`.
    app.post_async("/hash", |mut req| async move {
        let data = req.take_body();
        let digest = spawn_blocking(move || {
            data.iter().fold(0xcbf2_9ce4_8422_2325u64, |acc, &b| {
                (acc ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
            })
        })
        .await
        .unwrap_or(0);
        Response::ok().json_raw(format!(r#"{{"fnv1a":"{digest:016x}"}}"#))
    })?;

    // Push-based Server-Sent Events (works over HTTP/1.1, TLS 1.3, and multiplexed HTTP/2).
    app.get("/events", |req| {
        let count: usize = req
            .query_param("n")
            .and_then(|s| s.parse().ok())
            .unwrap_or(5)
            .min(100);
        let (tx, resp) = Response::sse(16);
        std::thread::spawn(move || {
            for i in 1..=count {
                if tx.is_closed() {
                    break;
                }
                let ev = SseEvent::data(format!("token #{i}"))
                    .event("chunk")
                    .id(i.to_string());
                if tx.send(ev).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            tx.close();
        });
        resp
    })?;

    eprintln!("Async + SSE server listening on {bind}");
    app.run()
}
