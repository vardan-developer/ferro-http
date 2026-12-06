//! Extensible multi-service HTTP application showcasing ferro-http's Plugin architecture,
//! typed `ServiceRegistry` dependency injection, scoped route groups, `ferro_json!` zero-alloc
//! DTOs, Kubernetes `HealthPlugin`, `CsrfProtection`, lifecycle hooks, and cooperative
//! background tasks.
//!
//! Run:
//! ```bash
//! cargo run --example plugin_service
//! ```
//!
//! Try it:
//! ```bash
//! curl -s http://127.0.0.1:8080/healthz
//! curl -s http://127.0.0.1:8080/readyz
//! curl -s http://127.0.0.1:8080/api/v1/items -H 'Authorization: Bearer dev-secret-token'
//! curl -s -X POST http://127.0.0.1:8080/api/v1/items \
//!   -H 'Authorization: Bearer dev-secret-token' \
//!   -H 'Content-Type: application/json' \
//!   -d '{"title":"Demo item","tags":["rust"]}'
//! curl -s http://127.0.0.1:8080/metrics
//! ```

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::Duration;

use ferro_http::{
    ferro_json, sleep, App, BearerAuth, Compression, CsrfProtection, CsrfToken, HealthPlugin,
    Metrics, PanicRecovery, Plugin, PluginContext, Request, RequestId, Response, Result,
    StatusCode,
};

// ---------------------------------------------------------------------------
// 1. Zero-dependency typed JSON DTOs via `ferro_json!`
// ---------------------------------------------------------------------------

ferro_json! {
    #[derive(Debug, Clone)]
    struct CreateItemReq {
        title: String,
        tags: Option<Vec<String>>,
    }
}

ferro_json! {
    #[derive(Debug, Clone)]
    struct ItemDto {
        id: u64,
        title: String,
        tags: Vec<String>,
    }
}

// ---------------------------------------------------------------------------
// 2. Shared Domain Service (injected into `App` via `ServiceRegistry`)
// ---------------------------------------------------------------------------

struct ItemStore {
    next_id: AtomicU64,
    ready: AtomicBool,
    items: RwLock<HashMap<u64, ItemDto>>,
}

impl ItemStore {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            ready: AtomicBool::new(false),
            items: RwLock::new(HashMap::new()),
        }
    }

    fn mark_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    fn create(&self, title: String, tags: Vec<String>) -> ItemDto {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let item = ItemDto { id, title, tags };
        self.items
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, item.clone());
        item
    }

    fn list(&self) -> Vec<ItemDto> {
        let g = self.items.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<ItemDto> = g.values().cloned().collect();
        out.sort_by_key(|i| i.id);
        out
    }
}

// ---------------------------------------------------------------------------
// 3. Modular Reusable Plugin (`ItemsPlugin`)
// ---------------------------------------------------------------------------

struct ItemsPlugin {
    api_token: String,
}

impl Plugin for ItemsPlugin {
    fn name(&self) -> &'static str {
        "example.items"
    }

    fn register(&self, ctx: &mut PluginContext<'_>) -> Result<()> {
        // Ensure HealthPlugin was installed before us.
        ctx.require_plugin("ferro.health")?;

        // Provide the typed store service so any route or hook can fetch `req.service::<ItemStore>()`.
        ctx.provide(ItemStore::new());

        // Wire a live readiness probe into `/readyz`.
        let store_for_health = ctx.service_arc::<ItemStore>().unwrap();
        ctx.health_check("item-store", move || {
            if store_for_health.is_ready() {
                Ok(())
            } else {
                Err("store warm-up incomplete".to_owned())
            }
        });

        // Lifecycle hooks: warm up before binding, log on ready, flush cleanly on shutdown.
        ctx.on_start(|lc| {
            if let Some(store) = lc.service::<ItemStore>() {
                store.create("Bootstrap item".to_owned(), vec!["system".to_owned()]);
                store.mark_ready(true);
            }
            Ok(())
        });

        ctx.on_ready(|lc| {
            if let Some(addr) = lc.addr() {
                eprintln!("[items-plugin] ready on http://{addr}");
            }
        });

        ctx.on_shutdown(|lc| {
            if let Some(store) = lc.service::<ItemStore>() {
                store.mark_ready(false);
                eprintln!(
                    "[items-plugin] cleanly flushed {} items on shutdown",
                    store.list().len()
                );
            }
        });

        // Cooperative background service automatically notified on graceful shutdown.
        ctx.spawn_service("items-metrics-heartbeat", |services, shutdown| async move {
            while !shutdown.is_triggered() {
                if let Some(store) = services.get::<ItemStore>() {
                    let _count = store.list().len();
                }
                // Wait briefly or wake immediately when shutdown triggers.
                let mut wait = std::pin::pin!(shutdown.notified());
                let mut tick = std::pin::pin!(sleep(Duration::from_secs(30)));
                std::future::poll_fn(|cx| {
                    use std::future::Future;
                    use std::task::Poll;
                    if wait.as_mut().poll(cx).is_ready() || tick.as_mut().poll(cx).is_ready() {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
                .await;
            }
        });

        // Public read-only routes + authenticated scoped write group under `/api/v1`.
        let token = self.api_token.clone();
        ctx.scope("/api/v1", move |g| {
            g.use_middleware(BearerAuth::static_token(token));

            g.get("/items", |req: Request| {
                let store = match req.require_service::<ItemStore>() {
                    Ok(s) => s,
                    Err(resp) => return resp,
                };
                Response::ok().json_typed(&store.list())
            })?;

            g.post("/items", |req: Request| {
                let store = match req.require_service::<ItemStore>() {
                    Ok(s) => s,
                    Err(resp) => return resp,
                };
                let input: CreateItemReq = match req.json_as() {
                    Ok(v) => v,
                    Err(e) => return Response::bad_request(format!("invalid JSON: {e}")),
                };
                let item = store.create(input.title, input.tags.unwrap_or_default());
                Response::new(StatusCode::CREATED).json_typed(&item)
            })?;
            Ok(())
        })?;

        // Browser form routes protected by double-submit signed `CsrfProtection`.
        ctx.scope("/forms", |g| {
            g.use_middleware(CsrfProtection::new("change-me-32-byte-secret-key!").secure(false));
            g.get("/token", |req: Request| {
                let tok = req
                    .extensions()
                    .get::<CsrfToken>()
                    .map(|t| t.0.as_str())
                    .unwrap_or("");
                Response::ok().text(tok.to_owned())
            })?;
            g.post("/submit", |_req: Request| Response::ok().text("accepted"))?;
            Ok(())
        })?;

        Ok(())
    }
}

fn main() -> Result<()> {
    let mut app = App::new();

    // Global observability & resilience middleware.
    let metrics = Metrics::new();
    app.use_middleware(PanicRecovery)
        .use_middleware(RequestId::new())
        .use_middleware(metrics.clone())
        .use_middleware(Compression::new());

    app.get("/metrics", move |_| metrics.prometheus_response())?;

    // Compose plugins cleanly!
    app.plugin(HealthPlugin::new())?;
    app.plugin(ItemsPlugin {
        api_token: "dev-secret-token".to_owned(),
    })?;

    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    eprintln!("Listening on http://{addr} (plugins: {:?})", app.plugins());
    app.listen(addr)
}
