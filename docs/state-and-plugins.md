# State and Plugins

Most applications need shared state — configuration, an in-memory cache, a database pool, or an HTTP client — accessible from any handler. Start with `app.provide(...)` for simple shared state, and move to `Plugin` when you want reusable modules with lifecycle hooks and background tasks.

## Sharing State with `app.provide`

Register any `Send + Sync + 'static` value on `App` with `app.provide(value)` (or `app.provide_arc(arc)` if you already have an `Arc<T>`). Values are keyed by their Rust type inside `ServiceRegistry`, so give each distinct service its own struct type (or newtype wrapper).

Inside handlers, fetch services in three ways:

- `req.service::<T>()` → `Option<&T>`
- `req.require_service::<T>()` → `Result<&T, Response>` (returns `500` if missing; works directly with `?`)
- `req.service_arc::<T>()` → `Option<Arc<T>>` (use this inside `*_async` handlers so the `Arc` can live across `.await` points)

```rust
use std::sync::atomic::{AtomicU64, Ordering};

use ferro_http::prelude::*;
use ferro_http::{HeaderMap, Uri, Version};

struct AppConfig {
    app_name: String,
}

struct HitCounter(AtomicU64);

let mut app = App::new();
app.provide(AppConfig {
    app_name: "billing-api".to_owned(),
});
app.provide(HitCounter(AtomicU64::new(0)));

app.get("/info", |req| -> std::result::Result<String, Response> {
    let cfg = req.require_service::<AppConfig>()?;
    let hits = req.require_service::<HitCounter>()?;
    let n = hits.0.fetch_add(1, Ordering::Relaxed) + 1;
    Ok(format!("{} (request #{n})", cfg.app_name))
})
.unwrap();

let req = Request::new(
    Method::Get,
    Uri::parse("/info").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
let resp = app.handle_in_memory(req);
assert_eq!(resp.status_code(), StatusCode::OK);
```

## Packaging Features with the `Plugin` Trait

As an application grows, registering routes, middleware, services, health checks, and shutdown cleanup in `main()` gets crowded. The `Plugin` trait bundles all of those into a self-contained unit with dependency checking (`ctx.require_plugin("...")`).

### Lifecycle Hooks and Background Tasks

Both `App` and `PluginContext` expose four lifecycle methods:

1. `on_start(|lc| -> Result<()>)` — runs synchronously **before** binding sockets. Return `Err(...)` to abort startup (for example, failed migrations or missing config).
2. `on_ready(|lc|)` — runs once the listener has bound (`lc.addr()` returns the bound `SocketAddr`).
3. `spawn_service(name, |services, shutdown| async move { ... })` — launches a cooperative background future that receives the `Arc<ServiceRegistry>` and a `ShutdownSignal`. Check `shutdown.is_triggered()` or await `shutdown.notified()` to exit cleanly on `SIGINT`/`SIGTERM`.
4. `on_shutdown(|lc|)` — runs during graceful shutdown after active requests drain.

### Built-In `HealthPlugin` (`/healthz` and `/readyz`)

`HealthPlugin` mounts two Kubernetes-style probe endpoints:

- `GET /healthz` — liveness probe (`200 OK`, `{"status":"ok"}`).
- `GET /readyz` — runs every check registered with `app.health_check(...)` or `ctx.health_check(...)`, returning `200 OK` if all pass or `503 Service Unavailable` with per-check status JSON if any check returns `Err(reason)`.

Paths can be customized with `.liveness_path(...)` and `.readiness_path(...)`.

### Complete Plugin Example

```rust,no_run
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use ferro_http::prelude::*;
use ferro_http::{sleep, HealthPlugin, Plugin, PluginContext};

ferro_json! {
    struct PingReply {
        ok: bool,
        hits: u64,
    }
}

struct CounterService {
    ready: AtomicBool,
    hits: AtomicU64,
}

struct CounterPlugin;

impl Plugin for CounterPlugin {
    fn name(&self) -> &'static str {
        "example.counter"
    }

    fn register(&self, ctx: &mut PluginContext<'_>) -> Result<()> {
        // Fail fast at startup if HealthPlugin was not registered first.
        ctx.require_plugin("ferro.health")?;

        ctx.provide(CounterService {
            ready: AtomicBool::new(false),
            hits: AtomicU64::new(0),
        });

        let svc = ctx.service_arc::<CounterService>().unwrap();
        ctx.health_check("counter", move || {
            if svc.ready.load(Ordering::Acquire) {
                Ok(())
            } else {
                Err("warming up".to_owned())
            }
        });

        ctx.on_start(|lc| {
            if let Some(svc) = lc.service::<CounterService>() {
                svc.ready.store(true, Ordering::Release);
            }
            Ok(())
        });

        ctx.on_ready(|lc| {
            if let Some(addr) = lc.addr() {
                eprintln!("counter plugin listening on http://{addr}");
            }
        });

        ctx.on_shutdown(|lc| {
            if let Some(svc) = lc.service::<CounterService>() {
                svc.ready.store(false, Ordering::Release);
            }
        });

        ctx.spawn_service("counter-heartbeat", |services, shutdown| async move {
            while !shutdown.is_triggered() {
                if let Some(svc) = services.get::<CounterService>() {
                    let _ = svc.hits.load(Ordering::Relaxed);
                }
                sleep(Duration::from_secs(10)).await;
            }
        });

        ctx.scope("/api", |g| {
            g.get("/ping", |req| -> std::result::Result<Response, Response> {
                let svc = req.require_service::<CounterService>()?;
                let hits = svc.hits.fetch_add(1, Ordering::Relaxed) + 1;
                Ok(Response::ok().json_typed(&PingReply { ok: true, hits }))
            })?;
            Ok(())
        })?;

        Ok(())
    }
}

fn main() -> Result<()> {
    let mut app = App::new();
    app.plugin(HealthPlugin::new())?;
    app.plugin(CounterPlugin)?;
    app.listen(([127, 0, 0, 1], 8080))
}
```

See [`examples/plugin_service.rs`](https://github.com/vardan-developer/ferro-http/blob/main/examples/plugin_service.rs) for a runnable server combining `HealthPlugin`, scoped `BearerAuth`, `CsrfProtection`, `Metrics`, and cooperative shutdown.
