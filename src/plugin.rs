//! First-class plugin system, typed dependency injection (`ServiceRegistry`), graceful shutdown
//! signaling (`ShutdownSignal`), lifecycle hooks, and Kubernetes-ready `HealthPlugin`.

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, Waker};

use crate::async_rt::BoxFuture;
use crate::config::ServerConfig;
use crate::error::{Error, Result};
use crate::handlers::{ReverseProxy, StaticFiles};
use crate::http::{IntoResponse, JsonObject, JsonValue, Method, Request, Response, StatusCode};
use crate::protocol::ws::{WsAccept, WsConn, WsMessage};
use crate::routing::{AsyncNext, BodySink, Handler, Middleware, Router};
use crate::runtime::App;

// ---------------------------------------------------------------------------
// Typed Application Dependency Injection (`ServiceRegistry`)
// ---------------------------------------------------------------------------

/// Type-safe shared service / dependency-injection registry attached to an [`App`] and readable
/// from every request (`req.service::<T>()`) as well as plugin lifecycle hooks and background tasks.
///
/// Once the server starts, the registry is immutable and lock-free to read across all workers.
#[derive(Default, Clone)]
pub struct ServiceRegistry {
    map: HashMap<TypeId, Arc<dyn Any + Send + Sync>>,
}

impl std::fmt::Debug for ServiceRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceRegistry")
            .field("count", &self.map.len())
            .finish()
    }
}

impl ServiceRegistry {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
        }
    }

    /// Registers a service value, wrapping it in `Arc::new(service)`. Replaces any prior value of `T`.
    pub fn insert<T: Send + Sync + 'static>(&mut self, service: T) -> &mut Self {
        self.map.insert(TypeId::of::<T>(), Arc::new(service));
        self
    }

    /// Registers an already-`Arc`-wrapped shared service of type `T`.
    pub fn insert_arc<T: Send + Sync + 'static>(&mut self, service: Arc<T>) -> &mut Self {
        self.map.insert(TypeId::of::<T>(), service);
        self
    }

    /// Borrows a registered service of type `T` without cloning its `Arc`.
    #[inline]
    pub fn get<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.map
            .get(&TypeId::of::<T>())
            .and_then(|v| v.downcast_ref::<T>())
    }

    /// Clones the `Arc<T>` handle for a registered service (handy inside async tasks).
    #[inline]
    pub fn get_arc<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.map
            .get(&TypeId::of::<T>())
            .and_then(|v| Arc::clone(v).downcast::<T>().ok())
    }

    #[inline]
    pub fn contains<T: Send + Sync + 'static>(&self) -> bool {
        self.map.contains_key(&TypeId::of::<T>())
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Cooperative Async + Sync Graceful Shutdown Signal
// ---------------------------------------------------------------------------

struct ShutdownInner {
    triggered: AtomicBool,
    wakers: Mutex<Vec<Waker>>,
}

/// Cloneable graceful-shutdown signal passed to background plugin services and lifecycle hooks.
#[derive(Clone)]
pub struct ShutdownSignal {
    inner: Arc<ShutdownInner>,
}

impl Default for ShutdownSignal {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownSignal {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(ShutdownInner {
                triggered: AtomicBool::new(false),
                wakers: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Returns `true` once server shutdown has been initiated.
    #[inline]
    pub fn is_triggered(&self) -> bool {
        self.inner.triggered.load(Ordering::Acquire)
    }

    /// Triggers shutdown and wakes all tasks awaiting [`Self::notified`].
    pub fn trigger(&self) {
        if !self.inner.triggered.swap(true, Ordering::AcqRel) {
            let wakers = {
                let mut g = self.inner.wakers.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *g)
            };
            for w in wakers {
                w.wake();
            }
        }
    }

    /// Returns a `Future` that completes as soon as shutdown is triggered.
    pub fn notified(&self) -> ShutdownFuture {
        ShutdownFuture {
            inner: Arc::clone(&self.inner),
        }
    }
}

/// Future returned by [`ShutdownSignal::notified`].
pub struct ShutdownFuture {
    inner: Arc<ShutdownInner>,
}

impl Future for ShutdownFuture {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.inner.triggered.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        {
            let mut g = self.inner.wakers.lock().unwrap_or_else(|e| e.into_inner());
            if self.inner.triggered.load(Ordering::Acquire) {
                return Poll::Ready(());
            }
            g.push(cx.waker().clone());
        }
        Poll::Pending
    }
}

// ---------------------------------------------------------------------------
// Lifecycle Hooks & Background Services
// ---------------------------------------------------------------------------

/// Context passed to `on_start`, `on_ready`, and `on_shutdown` lifecycle hooks.
pub struct LifecycleContext {
    services: Arc<ServiceRegistry>,
    addr: Option<SocketAddr>,
    shutdown: ShutdownSignal,
}

impl LifecycleContext {
    pub(crate) fn new(
        services: Arc<ServiceRegistry>,
        addr: Option<SocketAddr>,
        shutdown: ShutdownSignal,
    ) -> Self {
        Self {
            services,
            addr,
            shutdown,
        }
    }

    #[inline]
    pub fn service<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.services.get::<T>()
    }

    #[inline]
    pub fn service_arc<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.services.get_arc::<T>()
    }

    #[inline]
    pub fn services(&self) -> &Arc<ServiceRegistry> {
        &self.services
    }

    /// Bound TCP address (available in `on_ready` and `on_shutdown`; `None` in `on_start`).
    #[inline]
    pub fn addr(&self) -> Option<SocketAddr> {
        self.addr
    }

    #[inline]
    pub fn shutdown_signal(&self) -> ShutdownSignal {
        self.shutdown.clone()
    }
}

pub(crate) type StartHook = Box<dyn FnOnce(&LifecycleContext) -> Result<()> + Send + 'static>;
pub(crate) type ReadyHook = Box<dyn FnOnce(&LifecycleContext) + Send + 'static>;
pub(crate) type ShutdownHook = Box<dyn FnOnce(&LifecycleContext) + Send + 'static>;
pub(crate) type BackgroundServiceFactory = Box<
    dyn FnOnce(Arc<ServiceRegistry>, ShutdownSignal) -> BoxFuture<'static, ()> + Send + 'static,
>;

pub(crate) struct RegisteredBgService {
    pub(crate) name: String,
    pub(crate) factory: BackgroundServiceFactory,
}

// ---------------------------------------------------------------------------
// Aggregated Health & Readiness Probes (`HealthRegistry` + `HealthPlugin`)
// ---------------------------------------------------------------------------

type HealthCheckFn = Arc<dyn Fn() -> std::result::Result<(), String> + Send + Sync + 'static>;

/// Thread-safe registry of named readiness checks populated by plugins via `ctx.health_check(...)`.
#[derive(Clone, Default)]
pub struct HealthRegistry {
    checks: Arc<RwLock<Vec<(String, HealthCheckFn)>>>,
}

impl HealthRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a named health check (`Ok(())` = healthy, `Err(reason)` = unhealthy).
    pub fn register<F>(&self, name: impl Into<String>, check: F)
    where
        F: Fn() -> std::result::Result<(), String> + Send + Sync + 'static,
    {
        let mut g = self.checks.write().unwrap_or_else(|e| e.into_inner());
        g.push((name.into(), Arc::new(check)));
    }

    /// Runs every registered health check, returning `(all_healthy, json_report)`.
    pub fn evaluate(&self) -> (bool, JsonValue) {
        let snapshot: Vec<(String, HealthCheckFn)> = self
            .checks
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut all_ok = true;
        let mut checks_obj = JsonObject::new();
        for (name, check) in snapshot {
            match check() {
                Ok(()) => {
                    checks_obj = checks_obj.field(name, "ok");
                }
                Err(reason) => {
                    all_ok = false;
                    checks_obj = checks_obj.field(
                        name,
                        JsonObject::new()
                            .field("status", "fail")
                            .field("error", reason),
                    );
                }
            }
        }
        let body = JsonObject::new()
            .field("status", if all_ok { "ready" } else { "degraded" })
            .field("checks", checks_obj)
            .build();
        (all_ok, body)
    }
}

/// Drop-in Kubernetes/load-balancer probe [`Plugin`] exposing liveness (`/healthz`) and
/// readiness (`/readyz`) endpoints aggregating all plugin health checks.
#[derive(Debug, Clone)]
pub struct HealthPlugin {
    liveness_path: String,
    readiness_path: String,
}

impl Default for HealthPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl HealthPlugin {
    pub fn new() -> Self {
        Self {
            liveness_path: "/healthz".to_owned(),
            readiness_path: "/readyz".to_owned(),
        }
    }

    pub fn liveness_path(mut self, path: impl Into<String>) -> Self {
        self.liveness_path = path.into();
        self
    }

    pub fn readiness_path(mut self, path: impl Into<String>) -> Self {
        self.readiness_path = path.into();
        self
    }
}

impl Plugin for HealthPlugin {
    fn name(&self) -> &'static str {
        "ferro.health"
    }

    fn register(&self, ctx: &mut PluginContext<'_>) -> Result<()> {
        let registry = ctx.health_registry();
        ctx.provide(registry.clone());
        ctx.get(&self.liveness_path, |_| {
            Response::ok().json_raw(r#"{"status":"ok"}"#)
        })?;
        ctx.get(&self.readiness_path, move |_| {
            let (ok, report) = registry.evaluate();
            let status = if ok {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            Response::new(status).json(&report)
        })?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Extensible `Plugin` Trait & `PluginContext`
// ---------------------------------------------------------------------------

/// Modular extension unit that can register routes, scoped route groups, middleware, typed
/// services (`ServiceRegistry`), health probes, lifecycle hooks, and background tasks on an [`App`].
pub trait Plugin: Send + Sync + 'static {
    /// Unique identifier for this plugin (e.g. `"acme.users"`, `"ferro.health"`).
    fn name(&self) -> &'static str;

    /// Configures routes, services, middleware, and hooks on `ctx`.
    fn register(&self, ctx: &mut PluginContext<'_>) -> Result<()>;
}

/// Builder context passed into [`Plugin::register`].
pub struct PluginContext<'a> {
    app: &'a mut App,
}

impl<'a> PluginContext<'a> {
    pub(crate) fn new(app: &'a mut App) -> Self {
        Self { app }
    }

    pub fn config(&self) -> &ServerConfig {
        self.app.config()
    }

    pub fn config_mut(&mut self) -> &mut ServerConfig {
        self.app.config_mut()
    }

    pub fn has_plugin(&self, name: &str) -> bool {
        self.app.has_plugin(name)
    }

    pub fn provide<T: Send + Sync + 'static>(&mut self, service: T) -> &mut Self {
        self.app.provide(service);
        self
    }

    pub fn provide_arc<T: Send + Sync + 'static>(&mut self, service: Arc<T>) -> &mut Self {
        self.app.provide_arc(service);
        self
    }

    pub fn service<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.app.service::<T>()
    }

    pub fn service_arc<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.app.service_arc::<T>()
    }

    pub fn health_registry(&self) -> HealthRegistry {
        self.app.health_registry()
    }

    pub fn health_check<F>(&mut self, name: impl Into<String>, check: F) -> &mut Self
    where
        F: Fn() -> std::result::Result<(), String> + Send + Sync + 'static,
    {
        self.app.health_check(name, check);
        self
    }

    pub fn on_start<F>(&mut self, hook: F) -> &mut Self
    where
        F: FnOnce(&LifecycleContext) -> Result<()> + Send + 'static,
    {
        self.app.on_start(hook);
        self
    }

    pub fn on_ready<F>(&mut self, hook: F) -> &mut Self
    where
        F: FnOnce(&LifecycleContext) + Send + 'static,
    {
        self.app.on_ready(hook);
        self
    }

    pub fn on_shutdown<F>(&mut self, hook: F) -> &mut Self
    where
        F: FnOnce(&LifecycleContext) + Send + 'static,
    {
        self.app.on_shutdown(hook);
        self
    }

    pub fn spawn_service<F, Fut>(&mut self, name: impl Into<String>, task: F) -> &mut Self
    where
        F: FnOnce(Arc<ServiceRegistry>, ShutdownSignal) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.app.spawn_service(name, task);
        self
    }

    pub fn use_middleware(&mut self, mw: impl Middleware) -> &mut Self {
        self.app.use_middleware(mw);
        self
    }

    pub fn use_async_middleware<F, Fut>(&mut self, mw: F) -> &mut Self
    where
        F: Fn(Request, AsyncNext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        self.app.use_async_middleware(mw);
        self
    }

    pub fn scope<F>(&mut self, prefix: &str, configure: F) -> Result<&mut Self>
    where
        F: FnOnce(&mut Router) -> Result<()>,
    {
        self.app.scope(prefix, configure)?;
        Ok(self)
    }

    pub fn nest(&mut self, prefix: &str, sub: Router) -> Result<&mut Self> {
        self.app.nest(prefix, sub)?;
        Ok(self)
    }

    pub fn route<F, R>(&mut self, method: Method, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.app.route(method, path, handler)?;
        Ok(self)
    }

    pub fn route_handler(
        &mut self,
        method: Method,
        path: &str,
        handler: impl Handler,
    ) -> Result<&mut Self> {
        self.app.route_handler(method, path, handler)?;
        Ok(self)
    }

    pub fn any<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.app.any(path, handler)?;
        Ok(self)
    }

    pub fn get<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.app.get(path, handler)?;
        Ok(self)
    }

    pub fn post<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.app.post(path, handler)?;
        Ok(self)
    }

    pub fn put<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.app.put(path, handler)?;
        Ok(self)
    }

    pub fn patch<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.app.patch(path, handler)?;
        Ok(self)
    }

    pub fn delete<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.app.delete(path, handler)?;
        Ok(self)
    }

    pub fn get_async<F, Fut, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.app.get_async(path, f)?;
        Ok(self)
    }

    pub fn post_async<F, Fut, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.app.post_async(path, f)?;
        Ok(self)
    }

    pub fn put_async<F, Fut, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.app.put_async(path, f)?;
        Ok(self)
    }

    pub fn delete_async<F, Fut, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.app.delete_async(path, f)?;
        Ok(self)
    }

    pub fn get_blocking<F, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.app.get_blocking(path, f)?;
        Ok(self)
    }

    pub fn post_blocking<F, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.app.post_blocking(path, f)?;
        Ok(self)
    }

    pub fn post_stream<F>(
        &mut self,
        path: &str,
        max_body_bytes: usize,
        factory: F,
    ) -> Result<&mut Self>
    where
        F: Fn(&Request) -> std::result::Result<Box<dyn BodySink>, Response> + Send + Sync + 'static,
    {
        self.app.post_stream(path, max_body_bytes, factory)?;
        Ok(self)
    }

    pub fn ws<F>(&mut self, path: &str, factory: F) -> Result<&mut Self>
    where
        F: Fn(&Request, &[String]) -> std::result::Result<WsAccept, Response>
            + Send
            + Sync
            + 'static,
    {
        self.app.ws(path, factory)?;
        Ok(self)
    }

    pub fn ws_fn<F>(&mut self, path: &str, on_message: F) -> Result<&mut Self>
    where
        F: Fn(&mut WsConn<'_>, WsMessage) + Send + Sync + 'static,
    {
        self.app.ws_fn(path, on_message)?;
        Ok(self)
    }

    pub fn mount_static(
        &mut self,
        mount_prefix: &str,
        docroot: impl AsRef<Path>,
    ) -> Result<&mut Self> {
        self.app.mount_static(mount_prefix, docroot)?;
        Ok(self)
    }

    pub fn mount_static_custom(
        &mut self,
        mount_prefix: &str,
        handler: StaticFiles,
    ) -> Result<&mut Self> {
        let prefix = mount_prefix.trim_end_matches('/');
        let pattern = if prefix.is_empty() {
            "/*filepath".to_owned()
        } else {
            format!("{prefix}/*filepath")
        };
        self.app
            .route_handler(Method::Get, &pattern, handler.clone())?;
        if !prefix.is_empty() {
            self.app.route_handler(Method::Get, prefix, handler)?;
        }
        Ok(self)
    }

    pub fn proxy(
        &mut self,
        mount_prefix: &str,
        upstream_base_url: impl Into<String>,
    ) -> Result<&mut Self> {
        self.app.proxy(mount_prefix, upstream_base_url)?;
        Ok(self)
    }

    pub fn proxy_handler(&mut self, mount_prefix: &str, proxy: ReverseProxy) -> Result<&mut Self> {
        self.app.proxy_handler(mount_prefix, proxy)?;
        Ok(self)
    }

    /// Installs another plugin from inside `register` (for plugin dependencies / composition).
    pub fn plugin(&mut self, plugin: impl Plugin) -> Result<&mut Self> {
        self.app.plugin(plugin)?;
        Ok(self)
    }

    /// Requires that a named plugin was already installed; returns `Error::Config` otherwise.
    pub fn require_plugin(&self, name: &str) -> Result<()> {
        if self.app.has_plugin(name) {
            Ok(())
        } else {
            Err(Error::Config(format!(
                "required plugin '{name}' is not registered"
            )))
        }
    }
}
