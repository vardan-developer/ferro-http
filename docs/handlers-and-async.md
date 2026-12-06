# Handlers and Async

`ferro-http` provides four handler execution models. Picking the right one keeps worker reactor loops responsive without adding unnecessary thread hops.

## Choosing the Right Handler Model

| What your handler does | Method family | Where it runs | Avoid doing here |
|---|---|---|---|
| Fast in-memory logic, JSON serialization, cache reads, `StaticFiles` | `get`, `post`, `put`, `patch`, `delete` | Directly on the I/O worker thread | Blocking I/O, slow locks, heavy CPU work |
| Waiting on `ferro-http` async I/O (`fetch`, `Client`, `sleep`, `async_channel`, `spawn_blocking`, bridged Tokio tasks) | `get_async`, `post_async`, `put_async`, `patch_async`, `delete_async` | Polled on the worker's own reactor | `std::thread::sleep`, blocking sockets/DBs, direct Tokio futures |
| Synchronous database drivers (`rusqlite`, `postgres`), filesystem work, password hashing, compression, CPU work | `get_blocking`, `post_blocking`, `put_blocking`, `patch_blocking`, `delete_blocking` | Bounded offload thread pool (`ServerConfig::offload`) | Unbounded thread spawning |
| Large uploads (tens of MBs to GBs) that must not be buffered in memory | `post_stream`, `put_stream`, `route_stream` | Incremental `BodySink` callbacks as chunks arrive | Buffering all chunks into a `Vec<u8>` |

**Rule of thumb:**

1. If the handler finishes in microseconds using only memory → **sync (`get` / `post`)**.
2. If the handler awaits timers, `ferro_http::Client`, or `spawn_blocking` → **async (`get_async` / `post_async`)**.
3. If the handler calls blocking libraries (SQLite, synchronous Postgres, bcrypt/Argon2, PDF generation) → **blocking (`get_blocking` / `post_blocking`)**.
4. If the client sends large uploads that exceed `Limits::max_body_bytes` (default 1 MiB) → **streaming (`post_stream`)**.

## Async Handlers (`get_async`, `post_async`)

Async handlers return any `Future<Output = impl IntoResponse> + Send + 'static` and are polled directly on the worker's event loop (`io_uring`, `epoll`, or `kqueue`). Thousands of concurrent `get_async` requests can wait on timers or outbound HTTP calls without blocking worker threads.

`ferro-http` ships four lightweight async primitives in the crate root:

- `sleep(Duration)` / `sleep_until(Instant)` — non-blocking timer futures.
- `spawn_blocking(move || ...)` — runs a blocking closure on the background offload pool and resolves to `Result<T, ...>` when done.
- `async_channel::<T>(capacity)` — bounded async MPSC/MPMC channel returning `(AsyncSender<T>, AsyncReceiver<T>)`.
- `spawn(future)` / `yield_now()` — spawns detached background futures on the internal async pool.

```rust,no_run
use std::time::Duration;

use ferro_http::prelude::*;
use ferro_http::{async_channel, fetch, sleep, spawn_blocking};

ferro_json! {
    struct HashReply {
        fnv1a_hex: String,
    }
}

fn main() -> Result<()> {
    let mut app = App::new();

    // 1. Non-blocking timer wait on the reactor.
    app.get_async("/delay/:ms", |req| async move {
        let ms: u64 = req
            .param("ms")
            .and_then(|s| s.parse().ok())
            .unwrap_or(50)
            .min(5_000);
        sleep(Duration::from_millis(ms)).await;
        format!("slept {ms} ms\n")
    })?;

    // 2. Async handler offloading CPU work with `spawn_blocking`.
    app.post_async("/hash", |mut req| async move {
        let bytes = req.take_body();
        let digest = spawn_blocking(move || {
            bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |acc, &b| {
                (acc ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
            })
        })
        .await
        .unwrap_or(0);
        Response::ok().json_typed(&HashReply {
            fnv1a_hex: format!("{digest:016x}"),
        })
    })?;

    // 3. Async handler making an outbound HTTP request with `fetch`.
    app.get_async("/upstream-status", |_| async move {
        match fetch("http://127.0.0.1:9000/health").await {
            Ok(resp) => format!("upstream status: {}\n", resp.status().as_u16()),
            Err(e) => format!("upstream error: {e}\n"),
        }
    })?;

    // 4. Passing work across an `async_channel`.
    let (tx, rx) = async_channel::<String>(64);
    ferro_http::spawn(async move {
        while let Some(job) = rx.recv().await {
            eprintln!("processed background job: {job}");
        }
    });
    app.post_async("/jobs", move |req| {
        let tx = tx.clone();
        async move {
            let payload = req.body_str().unwrap_or("").to_owned();
            if tx.send(payload).await.is_ok() {
                (StatusCode::ACCEPTED, "queued\n")
            } else {
                (StatusCode::SERVICE_UNAVAILABLE, "worker stopped\n")
            }
        }
    })?;

    app.listen(([127, 0, 0, 1], 8080))
}
```

## Blocking Handlers (`get_blocking`, `post_blocking`)

When a route performs synchronous I/O or CPU-bound work from start to finish, register it with `get_blocking` / `post_blocking`. The worker dispatches the request to the dedicated offload pool (`ServerConfig::offload`), freeing the reactor thread to keep serving other connections.

```rust,no_run
use ferro_http::prelude::*;

fn main() -> Result<()> {
    let mut cfg = ServerConfig::default();
    cfg.offload.threads = 16;
    cfg.offload.max_queued_jobs = 2048;

    let mut app = App::with_config(cfg);
    app.post_blocking("/checksum", |req| {
        let sum: u64 = req.body_bytes().iter().map(|&b| u64::from(b)).sum();
        format!("{sum}\n")
    })?;

    app.listen(([127, 0, 0, 1], 8080))
}
```

If `offload.max_queued_jobs` is saturated under overload, new blocking requests fail fast with `503 Service Unavailable` instead of growing memory without bound.

## Streaming Handlers (`post_stream`, `put_stream`)

Buffered routes reject bodies larger than `Limits::max_body_bytes` (default `1 MiB`) with `413 Payload Too Large`. Streaming routes accept an explicit per-route byte cap and feed chunks into a `BodySink` as they arrive from the socket. See [WebSockets, SSE and Streaming Uploads](websockets-and-sse.md) for complete `BodySink` and `MultipartBodySink` examples.

## Important Note on Tokio Crates

`ferro-http`'s async executor is completely separate from Tokio. Do **not** `.await` Tokio timers, sockets, or Tokio-based database clients (`sqlx`, `sea-orm`, `reqwest`) directly inside `get_async`. See [Databases](databases.md) for the supported patterns.
