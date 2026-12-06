# Plugins, Dependency Injection & Lifecycle Hooks

`ferro-http` is built to be extended cleanly. You can package routes, middleware, shared services, health checks, lifecycle hooks, and background workers into reusable **`Plugin`** modules without global static state.

## Writing a Plugin

Implement the `Plugin` trait and register everything through `PluginContext`:

```rust
use std::sync::atomic::{AtomicU64, Ordering};
use ferro_http::{
    ferro_json, App, BearerAuth, HealthPlugin, Plugin, PluginContext, Request, Response, Result,
};

ferro_json! {
    struct PingOut { ok: bool, hits: u64 }
}

struct HitCounter(AtomicU64);

pub struct ApiPlugin {
    pub token: String,
}

impl Plugin for ApiPlugin {
    fn name(&self) -> &'static str {
        "acme.api"
    }

    fn register(&self, ctx: &mut PluginContext<'_>) -> Result<()> {
        // 1. Enforce plugin dependencies (fails fast if missing)
        ctx.require_plugin("ferro.health")?;

        // 2. Register a typed singleton in ServiceRegistry
        ctx.provide(HitCounter(AtomicU64::new(0)));

        // 3. Register a readiness check wired into `/readyz`
        ctx.health_check("api-ready", || Ok(()));

        // 4. Scoped route group with isolated middleware
        let token = self.token.clone();
        ctx.scope("/api/v1", move |g| {
            g.use_middleware(BearerAuth::static_token(token));
            g.get("/ping", |req: Request| {
                let counter = match req.require_service::<HitCounter>() {
                    Ok(c) => c,
                    Err(resp) => return resp,
                };
                let hits = counter.0.fetch_add(1, Ordering::Relaxed) + 1;
                Response::ok().json_typed(&PingOut { ok: true, hits })
            })?;
            Ok(())
        })?;

        Ok(())
    }
}
```

Mount plugins onto `App`:

```rust
let mut app = App::new();
app.plugin(HealthPlugin::new())?;
app.plugin(ApiPlugin { token: "secret".into() })?;
```

- **Duplicate protection:** Registering two plugins with the same `name()` returns an error.
- **Plugin composition:** A plugin can install sub-plugins inside `register()` via `ctx.plugin(SubPlugin)?`.
- **Clean rollback:** If `register()` returns `Err(...)`, routes and hooks from that plugin are not committed partially.

## Typed Dependency Injection (`ServiceRegistry`)

Register any `Send + Sync + 'static` value once at startup and retrieve it lock-free on any handler or hook:

```rust
// On App or PluginContext:
app.provide(MyDbPool::connect()?);

// Inside any sync, async, blocking, or streaming handler:
let db = req.service::<MyDbPool>();              // Option<&MyDbPool>
let db_arc = req.service_arc::<MyDbPool>();      // Option<Arc<MyDbPool>> (for async tasks)
let db = req.require_service::<MyDbPool>()?;     // Result<&MyDbPool, Response> (500 if missing)
```

## Lifecycle Hooks & Background Services

Wire startup warm-ups, readiness logs, graceful LIFO teardown, and cooperative async background jobs:

```rust
use std::time::Duration;
use ferro_http::sleep;

// Runs before binding the listening socket; returning Err aborts startup cleanly.
ctx.on_start(|lc| {
    if let Some(cache) = lc.service::<MyCache>() {
        cache.warm_up()?;
    }
    Ok(())
});

// Runs once sockets are bound and accepting traffic.
ctx.on_ready(|lc| {
    if let Some(addr) = lc.addr() {
        eprintln!("listening on http://{addr}");
    }
});

// Runs in LIFO order during graceful shutdown (after active requests drain).
ctx.on_shutdown(|lc| {
    if let Some(cache) = lc.service::<MyCache>() {
        cache.flush();
    }
});

// Cooperative async task automatically notified via `ShutdownSignal`.
ctx.spawn_service("cache-sweeper", |services, shutdown| async move {
    while !shutdown.is_triggered() {
        if let Some(cache) = services.get::<MyCache>() {
            cache.evict_expired();
        }
        sleep(Duration::from_secs(30)).await;
    }
});
```

## Built-in Kubernetes Health Probes (`HealthPlugin`)

`HealthPlugin::new()` registers two standard endpoints backed by `HealthRegistry`:

- `GET /healthz` — Liveness probe (`200 OK`, `{"status":"ok"}`)
- `GET /readyz` — Readiness probe running every check registered via `app.health_check(name, f)` / `ctx.health_check(name, f)`: returns `200 OK` if all pass, or `503 Service Unavailable` with per-check failure reasons in JSON.

See [`examples/plugin_service.rs`](../examples/plugin_service.rs) for a complete runnable application combining all of the above.
