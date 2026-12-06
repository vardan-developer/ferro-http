use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use crate::async_rt::BoxFuture;
use crate::config::ServerConfig;
use crate::error::{Error, Result};
use crate::handlers::{ReverseProxy, StaticFiles};
use crate::http::{IntoResponse, Method, Request, Response, Version};
use crate::platform::{select_backend, ActiveBackend};
use crate::plugin::{
    HealthRegistry, LifecycleContext, Plugin, PluginContext, ReadyHook, RegisteredBgService,
    ServiceRegistry, ShutdownHook, ShutdownSignal, StartHook,
};
use crate::protocol::ws::{WsAccept, WsConn, WsMessage};
use crate::routing::{AsyncNext, BodySink, Handler, Middleware, Next, Router};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::tls::quic::{start_h3_server, H3ServerHandle};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::tls::TlsAcceptor;
use crate::tls::TlsConfig;

#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, OwnedFd};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::thread::{self, JoinHandle};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::Instant;

#[cfg(target_os = "linux")]
use crate::platform::epoll::Epoll;
#[cfg(target_os = "macos")]
use crate::platform::kqueue::{kevent, Kqueue};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::platform::sys::{
    adopt_inherited_listener, block_termination_signals, create_listener,
    create_listener_reuseport, create_unix_listener, ignore_sigpipe, raise_nofile_limit, WakeFd,
};
#[cfg(target_os = "linux")]
use crate::platform::sys::{
    create_periodic_timerfd, create_signalfd, epoll_event, read, signalfd_siginfo, EPOLLIN,
};
#[cfg(target_os = "macos")]
use crate::platform::sys::{SIGINT, SIGTERM};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::runtime::acceptor;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::runtime::offload::OffloadPool;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::runtime::pool::Pool;

/// Express/Node-style application builder that composes a `Router`, middleware stack,
/// plugins, typed services, lifecycle hooks, and `ServerConfig` over the pluggable
/// `io_uring`/`epoll`/`kqueue` runtime.
pub struct App {
    router: Router,
    config: ServerConfig,
    services: ServiceRegistry,
    health: HealthRegistry,
    plugins: Vec<&'static str>,
    start_hooks: Vec<StartHook>,
    ready_hooks: Vec<ReadyHook>,
    shutdown_hooks: Vec<ShutdownHook>,
    bg_services: Vec<RegisteredBgService>,
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

impl App {
    pub fn new() -> Self {
        Self::with_config(ServerConfig::default())
    }

    pub fn with_config(config: ServerConfig) -> Self {
        Self {
            router: Router::new(),
            config,
            services: ServiceRegistry::new(),
            health: HealthRegistry::new(),
            plugins: Vec::new(),
            start_hooks: Vec::new(),
            ready_hooks: Vec::new(),
            shutdown_hooks: Vec::new(),
            bg_services: Vec::new(),
        }
    }

    /// Registers a shared typed application service accessible in handlers via `req.service::<T>()`.
    pub fn provide<T: Send + Sync + 'static>(&mut self, service: T) -> &mut Self {
        self.services.insert(service);
        self
    }

    /// Registers an `Arc`-wrapped typed application service accessible via `req.service::<T>()`.
    pub fn provide_arc<T: Send + Sync + 'static>(&mut self, service: Arc<T>) -> &mut Self {
        self.services.insert_arc(service);
        self
    }

    /// Borrows a previously registered service of type `T`.
    pub fn service<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.services.get::<T>()
    }

    /// Clones an `Arc` handle to a previously registered service of type `T`.
    pub fn service_arc<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.services.get_arc::<T>()
    }

    /// Returns a cloneable handle to the application's aggregated [`HealthRegistry`].
    pub fn health_registry(&self) -> HealthRegistry {
        self.health.clone()
    }

    /// Registers a named readiness check surfaced by [`crate::plugin::HealthPlugin`].
    pub fn health_check<F>(&mut self, name: impl Into<String>, check: F) -> &mut Self
    where
        F: Fn() -> std::result::Result<(), String> + Send + Sync + 'static,
    {
        self.health.register(name, check);
        self
    }

    /// Installs a modular [`Plugin`], rejecting duplicate registrations by [`Plugin::name`].
    pub fn plugin(&mut self, plugin: impl Plugin) -> Result<&mut Self> {
        let name = plugin.name();
        if self.plugins.contains(&name) {
            return Err(Error::Config(format!(
                "plugin '{name}' is already registered"
            )));
        }
        self.plugins.push(name);
        let mut ctx = PluginContext::new(self);
        if let Err(err) = plugin.register(&mut ctx) {
            self.plugins.retain(|&n| n != name);
            return Err(err);
        }
        Ok(self)
    }

    /// Returns `true` if a plugin with `name` has already been installed on this app.
    pub fn has_plugin(&self, name: &str) -> bool {
        self.plugins.contains(&name)
    }

    /// Returns the names of all installed plugins in registration order.
    pub fn plugins(&self) -> &[&'static str] {
        &self.plugins
    }

    /// Registers a startup hook executed before binding sockets. Returning `Err` aborts startup.
    pub fn on_start<F>(&mut self, hook: F) -> &mut Self
    where
        F: FnOnce(&LifecycleContext) -> Result<()> + Send + 'static,
    {
        self.start_hooks.push(Box::new(hook));
        self
    }

    /// Registers a readiness hook executed once sockets and workers are listening.
    pub fn on_ready<F>(&mut self, hook: F) -> &mut Self
    where
        F: FnOnce(&LifecycleContext) + Send + 'static,
    {
        self.ready_hooks.push(Box::new(hook));
        self
    }

    /// Registers a graceful-shutdown hook executed in LIFO order when the server stops.
    pub fn on_shutdown<F>(&mut self, hook: F) -> &mut Self
    where
        F: FnOnce(&LifecycleContext) + Send + 'static,
    {
        self.shutdown_hooks.push(Box::new(hook));
        self
    }

    /// Registers an async background service spawned when the server starts and notified via
    /// [`ShutdownSignal`] during graceful shutdown.
    pub fn spawn_service<F, Fut>(&mut self, name: impl Into<String>, task: F) -> &mut Self
    where
        F: FnOnce(Arc<ServiceRegistry>, ShutdownSignal) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.bg_services.push(RegisteredBgService {
            name: name.into(),
            factory: Box::new(move |services, shutdown| Box::pin(task(services, shutdown))),
        });
        self
    }

    /// Executes a request directly against this app in-memory (including registered services,
    /// global middleware, and scoped route-group middleware) without opening a socket.
    pub fn handle_in_memory(&self, mut req: Request) -> Response {
        if !self.services.is_empty() {
            req.set_services(Some(Arc::new(self.services.clone())));
        }
        self.router.handle_in_memory(req)
    }

    pub fn config(&self) -> &ServerConfig {
        &self.config
    }

    pub fn config_mut(&mut self) -> &mut ServerConfig {
        &mut self.config
    }

    pub fn router(&self) -> &Router {
        &self.router
    }

    pub fn router_mut(&mut self) -> &mut Router {
        &mut self.router
    }

    pub fn with_tls(&mut self, tls: TlsConfig) -> &mut Self {
        self.config.tls = Some(tls);
        self
    }

    /// Enables HTTP/3 (RFC 9114) over QUIC/UDP alongside TCP HTTP/1.1+HTTP/2 (requires TLS).
    pub fn with_http3(&mut self) -> &mut Self {
        self.config.http3 = true;
        self
    }

    /// Enables HTTP/3 on an explicit UDP port (default matches the bound TCP port).
    pub fn with_http3_port(&mut self, port: u16) -> &mut Self {
        self.config.http3 = true;
        self.config.http3_port = Some(port);
        self
    }

    /// Configures the number of parallel `SO_REUSEPORT` QUIC / HTTP/3 worker threads.
    pub fn with_http3_workers(&mut self, workers: usize) -> &mut Self {
        self.config.http3 = true;
        self.config.http3_workers = workers.max(1);
        self
    }

    /// Enables or disables per-worker `SO_REUSEPORT` TCP listeners (accepting directly inside
    /// each worker reactor loop without a separate acceptor thread).
    pub fn with_tcp_reuseport(&mut self, enabled: bool) -> &mut Self {
        self.config.tcp_reuseport = enabled;
        self
    }

    /// Enables or disables Linux `io_uring` registered fixed-file tables (`IORING_REGISTER_FILES`).
    pub fn with_io_uring_fixed_files(&mut self, enabled: bool) -> &mut Self {
        self.config.io_uring_fixed_files = enabled;
        self
    }

    /// Enables HAProxy PROXY protocol v1/v2 parsing on every accepted TCP connection (before TLS
    /// handshake or HTTP parsing), updating `Request::remote_addr()` with the real client address.
    pub fn with_proxy_protocol(&mut self, enabled: bool) -> &mut Self {
        self.config.proxy_protocol = enabled;
        self
    }

    /// Configures this server to adopt an already-bound listening socket fd (e.g. from `systemd`
    /// `LISTEN_FDS` socket activation or zero-downtime process handoff).
    pub fn with_inherited_listen_fd(&mut self, raw_fd: i32) -> &mut Self {
        self.config.inherited_listen_fd = Some(raw_fd);
        self
    }

    /// Configures this app to bind a Unix Domain Socket (`AF_UNIX`) instead of TCP.
    pub fn bind_unix(&mut self, path: impl Into<PathBuf>) -> &mut Self {
        self.config.unix_socket = Some(path.into());
        self
    }

    pub fn ws<F>(&mut self, path: &str, factory: F) -> Result<&mut Self>
    where
        F: Fn(&Request, &[String]) -> std::result::Result<WsAccept, Response>
            + Send
            + Sync
            + 'static,
    {
        self.router.ws(path, factory)?;
        Ok(self)
    }

    pub fn ws_fn<F>(&mut self, path: &str, on_message: F) -> Result<&mut Self>
    where
        F: Fn(&mut WsConn<'_>, WsMessage) + Send + Sync + 'static,
    {
        self.router.ws_fn(path, on_message)?;
        Ok(self)
    }

    pub fn route<F, R>(&mut self, method: Method, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.route(method, path, handler)?;
        Ok(self)
    }

    pub fn route_handler(
        &mut self,
        method: Method,
        path: &str,
        handler: impl Handler,
    ) -> Result<&mut Self> {
        self.router.route_handler(method, path, handler)?;
        Ok(self)
    }

    /// Registers a handler for all standard HTTP methods (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`,
    /// `DELETE`, `OPTIONS`) on `path`.
    pub fn any<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.any(path, handler)?;
        Ok(self)
    }

    pub fn route_blocking<F, R>(&mut self, method: Method, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.route_blocking(method, path, f)?;
        Ok(self)
    }

    pub fn route_async<F, Fut, R>(&mut self, method: Method, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.router.route_async(method, path, f)?;
        Ok(self)
    }

    pub fn get_async<F, Fut, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.router.get_async(path, f)?;
        Ok(self)
    }

    pub fn post_async<F, Fut, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.router.post_async(path, f)?;
        Ok(self)
    }

    pub fn put_async<F, Fut, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.router.put_async(path, f)?;
        Ok(self)
    }

    pub fn delete_async<F, Fut, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.router.delete_async(path, f)?;
        Ok(self)
    }

    pub fn patch_async<F, Fut, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.router.patch_async(path, f)?;
        Ok(self)
    }

    pub fn route_stream<F>(
        &mut self,
        method: Method,
        path: &str,
        max_body_bytes: usize,
        factory: F,
    ) -> Result<&mut Self>
    where
        F: Fn(&Request) -> std::result::Result<Box<dyn BodySink>, Response> + Send + Sync + 'static,
    {
        self.router
            .route_stream(method, path, max_body_bytes, factory)?;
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
        self.router.post_stream(path, max_body_bytes, factory)?;
        Ok(self)
    }

    pub fn put_stream<F>(
        &mut self,
        path: &str,
        max_body_bytes: usize,
        factory: F,
    ) -> Result<&mut Self>
    where
        F: Fn(&Request) -> std::result::Result<Box<dyn BodySink>, Response> + Send + Sync + 'static,
    {
        self.router.put_stream(path, max_body_bytes, factory)?;
        Ok(self)
    }

    pub fn get<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.get(path, handler)?;
        Ok(self)
    }

    pub fn head<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.head(path, handler)?;
        Ok(self)
    }

    pub fn post<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.post(path, handler)?;
        Ok(self)
    }

    pub fn put<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.put(path, handler)?;
        Ok(self)
    }

    pub fn delete<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.delete(path, handler)?;
        Ok(self)
    }

    pub fn patch<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.patch(path, handler)?;
        Ok(self)
    }

    pub fn options<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.options(path, handler)?;
        Ok(self)
    }

    pub fn get_blocking<F, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.get_blocking(path, f)?;
        Ok(self)
    }

    pub fn post_blocking<F, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.post_blocking(path, f)?;
        Ok(self)
    }

    pub fn put_blocking<F, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.put_blocking(path, f)?;
        Ok(self)
    }

    pub fn delete_blocking<F, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.delete_blocking(path, f)?;
        Ok(self)
    }

    pub fn patch_blocking<F, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.router.patch_blocking(path, f)?;
        Ok(self)
    }

    pub fn use_middleware(&mut self, mw: impl Middleware) -> &mut Self {
        self.router.use_middleware(mw);
        self
    }

    pub fn use_async_middleware<F, Fut>(&mut self, mw: F) -> &mut Self
    where
        F: Fn(Request, AsyncNext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        self.router.use_async_middleware(mw);
        self
    }

    pub fn fallback(&mut self, handler: impl Handler) -> &mut Self {
        self.router.fallback(handler);
        self
    }

    pub fn nest(&mut self, prefix: &str, sub: Router) -> Result<&mut Self> {
        self.router.nest(prefix, sub)?;
        Ok(self)
    }

    /// Creates a scoped route group under `prefix` with its own isolated middleware stack.
    pub fn scope<F>(&mut self, prefix: &str, configure: F) -> Result<&mut Self>
    where
        F: FnOnce(&mut Router) -> Result<()>,
    {
        self.router.scope(prefix, configure)?;
        Ok(self)
    }

    /// Mounts a directory of static files at `mount_prefix` (e.g. `"/"` or `"/assets"`).
    pub fn mount_static(
        &mut self,
        mount_prefix: &str,
        docroot: impl AsRef<Path>,
    ) -> Result<&mut Self> {
        let prefix = mount_prefix.trim_end_matches('/');
        let static_handler = if prefix.is_empty() {
            StaticFiles::new(docroot)?
        } else {
            StaticFiles::new(docroot)?.strip_prefix(prefix)
        };
        self.mount_static_handler(prefix, static_handler)
    }

    /// Mounts a directory of static files with an in-memory cache for hot small files.
    pub fn mount_static_cached(
        &mut self,
        mount_prefix: &str,
        docroot: impl AsRef<Path>,
        max_entries: usize,
        max_file_bytes: usize,
        ttl: Duration,
    ) -> Result<&mut Self> {
        let prefix = mount_prefix.trim_end_matches('/');
        let static_handler = if prefix.is_empty() {
            StaticFiles::new(docroot)?
        } else {
            StaticFiles::new(docroot)?.strip_prefix(prefix)
        }
        .with_cache(max_entries, max_file_bytes, ttl);
        self.mount_static_handler(prefix, static_handler)
    }

    fn mount_static_handler(
        &mut self,
        prefix: &str,
        static_handler: StaticFiles,
    ) -> Result<&mut Self> {
        let pattern = if prefix.is_empty() {
            "/*filepath".to_owned()
        } else {
            format!("{prefix}/*filepath")
        };
        self.router
            .route_handler(Method::Get, &pattern, static_handler.clone())?;
        if !prefix.is_empty() {
            self.router
                .route_handler(Method::Get, prefix, static_handler)?;
        }
        Ok(self)
    }

    /// Mounts a non-blocking async reverse proxy at `mount_prefix` (e.g. `"/api"` -> `"http://127.0.0.1:9000"`).
    /// Automatically strips `mount_prefix` before forwarding upstream.
    pub fn proxy(
        &mut self,
        mount_prefix: &str,
        upstream_base_url: impl Into<String>,
    ) -> Result<&mut Self> {
        let prefix = mount_prefix.trim_end_matches('/');
        let proxy = if prefix.is_empty() {
            ReverseProxy::new(upstream_base_url)
        } else {
            ReverseProxy::new(upstream_base_url).strip_prefix(prefix)
        };
        self.proxy_handler(prefix, proxy)
    }

    /// Mounts a custom-configured [`ReverseProxy`] at `mount_prefix` for all standard HTTP methods.
    pub fn proxy_handler(&mut self, mount_prefix: &str, proxy: ReverseProxy) -> Result<&mut Self> {
        let prefix = mount_prefix.trim_end_matches('/');
        let wildcard = if prefix.is_empty() {
            "/*proxy_rest".to_owned()
        } else {
            format!("{prefix}/*proxy_rest")
        };
        let methods = [
            Method::Get,
            Method::Head,
            Method::Post,
            Method::Put,
            Method::Delete,
            Method::Patch,
            Method::Options,
        ];
        for method in methods {
            self.router
                .route_handler(method.clone(), &wildcard, proxy.clone())?;
            if !prefix.is_empty() {
                self.router.route_handler(method, prefix, proxy.clone())?;
            }
        }
        Ok(self)
    }

    pub fn listen(mut self, addr: impl Into<SocketAddr>) -> Result<()> {
        self.config.unix_socket = None;
        self.config.bind_addr = addr.into();
        self.run()
    }

    pub fn listen_unix(mut self, path: impl Into<PathBuf>) -> Result<()> {
        self.config.unix_socket = Some(path.into());
        self.run()
    }

    pub fn run(self) -> Result<()> {
        let handle = self.start_inner(true)?;
        handle.wait()
    }

    /// Starts the server in a background supervisor thread without blocking the caller
    /// (ideal for integration tests and embedded services).
    pub fn start_background(self) -> Result<ServerHandle> {
        self.start_inner(false)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn start_inner(self, _install_signals: bool) -> Result<ServerHandle> {
        self.config.validate()?;
        let _ = select_backend(self.config.backend)?;
        unreachable!()
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn start_inner(mut self, install_signals: bool) -> Result<ServerHandle> {
        self.config.validate()?;
        let backend = select_backend(self.config.backend)?;

        let services = Arc::new(self.services);
        if !services.is_empty() {
            self.router.set_services(Arc::clone(&services));
        }
        let shutdown_signal = ShutdownSignal::new();

        if !self.start_hooks.is_empty() {
            let lc = LifecycleContext::new(Arc::clone(&services), None, shutdown_signal.clone());
            for hook in self.start_hooks {
                hook(&lc)?;
            }
        }

        let _ = raise_nofile_limit();
        ignore_sigpipe()?;

        #[cfg(target_os = "linux")]
        let signal_fd = if install_signals {
            let mask = block_termination_signals()?;
            Some(create_signalfd(&mask)?)
        } else {
            None
        };
        #[cfg(target_os = "macos")]
        if install_signals {
            let _ = block_termination_signals()?;
        }

        let tls_acceptor = match self.config.tls {
            Some(ref tls_cfg) => Some(crate::tls::build_acceptor(tls_cfg)?),
            None => None,
        };

        let unix_socket = self.config.unix_socket.clone();
        let inherited_fd = self.config.inherited_listen_fd;
        let use_tcp_reuseport =
            self.config.tcp_reuseport && unix_socket.is_none() && inherited_fd.is_none();
        let (listen_fd, bound_addr) = if let Some(raw_fd) = inherited_fd {
            adopt_inherited_listener(raw_fd)?
        } else if let Some(ref unix_path) = unix_socket {
            let fd = create_unix_listener(unix_path, self.config.limits.listen_backlog)?;
            (fd, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        } else if use_tcp_reuseport {
            create_listener_reuseport(self.config.bind_addr, self.config.limits.listen_backlog)?
        } else {
            create_listener(self.config.bind_addr, self.config.limits.listen_backlog)?
        };

        let h3_port_cell = if self.config.http3 {
            let cell = Arc::new(AtomicU16::new(0));
            self.router.use_middleware(AltSvcMiddleware {
                h3_port: Arc::clone(&cell),
            });
            Some(cell)
        } else {
            None
        };

        let config = Arc::new(self.config);
        let router = Arc::new(self.router);

        let (h3_server, h3_addr) = if config.http3 {
            let tls_cfg = config
                .tls
                .as_ref()
                .ok_or_else(|| Error::Config("http3 requires tls".into()))?;
            let (udp_port, allow_fallback) = match config.http3_port {
                Some(p) => (p, false),
                None => (bound_addr.port(), config.bind_addr.port() == 0),
            };
            let udp_bind = SocketAddr::new(bound_addr.ip(), udp_port);
            let h3 = start_h3_server(
                udp_bind,
                allow_fallback,
                tls_cfg,
                Arc::clone(&router),
                Arc::clone(&config),
            )?;
            let addr = h3.addr();
            if let Some(cell) = h3_port_cell {
                cell.store(addr.port(), Ordering::Release);
            }
            (Some(h3), Some(addr))
        } else {
            (None, None)
        };

        let offload = OffloadPool::new(&config.offload);
        let (reuseport_for_pool, acceptor_fd) = if use_tcp_reuseport {
            (Some((listen_fd, bound_addr)), None)
        } else {
            (None, Some(listen_fd))
        };
        let pool = Pool::new(
            backend,
            Arc::clone(&config),
            router,
            Arc::clone(&offload),
            tls_acceptor.clone(),
            reuseport_for_pool,
        )?;
        pool.start_initial()?;

        let acc_stop_fd = Arc::new(WakeFd::new()?);
        let acc_stopping = Arc::new(AtomicBool::new(false));

        let sup_stop_fd = Arc::new(WakeFd::new()?);
        let sup_stopping = Arc::new(AtomicBool::new(false));

        let accept_thread = if let Some(lfd) = acceptor_fd {
            let acc_pool = Arc::clone(&pool);
            let acc_cfg = Arc::clone(&config);
            let acc_flag = Arc::clone(&acc_stopping);
            let acc_stop_child = Arc::clone(&acc_stop_fd);
            Some(
                thread::Builder::new()
                    .name("ferro-acceptor".to_owned())
                    .spawn(move || {
                        acceptor::run_acceptor(
                            backend,
                            lfd,
                            acc_stop_child,
                            acc_flag,
                            acc_pool,
                            acc_cfg,
                        );
                    })?,
            )
        } else {
            None
        };

        let sup_pool = Arc::clone(&pool);
        let sup_cfg = Arc::clone(&config);
        let sup_flag = Arc::clone(&sup_stopping);
        let sup_stop_child = Arc::clone(&sup_stop_fd);
        let sup_unix = unix_socket.clone();
        let sup_thread = thread::Builder::new()
            .name("ferro-supervisor".to_owned())
            .spawn(move || {
                #[cfg(target_os = "linux")]
                run_supervisor_linux(
                    signal_fd,
                    sup_stop_child,
                    sup_flag,
                    acc_stop_fd,
                    acc_stopping,
                    accept_thread,
                    sup_pool,
                    offload,
                    sup_cfg,
                    sup_unix,
                );
                #[cfg(target_os = "macos")]
                run_supervisor_macos(
                    install_signals,
                    sup_stop_child,
                    sup_flag,
                    acc_stop_fd,
                    acc_stopping,
                    accept_thread,
                    sup_pool,
                    offload,
                    sup_cfg,
                    sup_unix,
                );
            })?;

        let active_bg = Arc::new(AtomicUsize::new(0));
        for bg in self.bg_services {
            let _service_name = bg.name;
            let fut = (bg.factory)(Arc::clone(&services), shutdown_signal.clone());
            active_bg.fetch_add(1, Ordering::AcqRel);
            let counter = Arc::clone(&active_bg);
            crate::async_rt::spawn(async move {
                struct BgGuard(Arc<AtomicUsize>);
                impl Drop for BgGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _guard = BgGuard(counter);
                fut.await;
            });
        }

        if !self.ready_hooks.is_empty() {
            let lc = LifecycleContext::new(
                Arc::clone(&services),
                Some(bound_addr),
                shutdown_signal.clone(),
            );
            for hook in self.ready_hooks {
                hook(&lc);
            }
        }

        Ok(ServerHandle {
            addr: bound_addr,
            h3_addr,
            unix_socket,
            backend,
            services,
            shutdown_signal,
            tls: tls_acceptor,
            h3_server,
            pool,
            stop_fd: sup_stop_fd,
            stopping: sup_stopping,
            supervisor: Some(sup_thread),
            active_bg,
            shutdown_hooks: self.shutdown_hooks,
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct AltSvcMiddleware {
    h3_port: Arc<AtomicU16>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl AltSvcMiddleware {
    fn apply(&self, is_tls: bool, version: Version, resp: Response) -> Response {
        if !is_tls || version == Version::Http3 || resp.headers().contains("alt-svc") {
            return resp;
        }
        let port = self.h3_port.load(Ordering::Acquire);
        if port == 0 {
            return resp;
        }
        resp.set_header("Alt-Svc", format!("h3=\":{port}\"; ma=86400"))
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Middleware for AltSvcMiddleware {
    fn handle(&self, req: Request, next: Next<'_>) -> Response {
        let is_tls = req.is_tls();
        let version = req.version();
        let resp = next.run(req);
        self.apply(is_tls, version, resp)
    }

    fn handle_async(&self, req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        let is_tls = req.is_tls();
        let version = req.version();
        let h3_port = Arc::clone(&self.h3_port);
        Box::pin(async move {
            let resp = next.run(req).await;
            if !is_tls || version == Version::Http3 || resp.headers().contains("alt-svc") {
                return resp;
            }
            let port = h3_port.load(Ordering::Acquire);
            if port == 0 {
                return resp;
            }
            resp.set_header("Alt-Svc", format!("h3=\":{port}\"; ma=86400"))
        })
    }
}

pub struct ServerHandle {
    addr: SocketAddr,
    h3_addr: Option<SocketAddr>,
    unix_socket: Option<PathBuf>,
    backend: ActiveBackend,
    services: Arc<ServiceRegistry>,
    shutdown_signal: ShutdownSignal,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    tls: Option<Arc<TlsAcceptor>>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    h3_server: Option<H3ServerHandle>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pool: Arc<Pool>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    stop_fd: Arc<WakeFd>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    stopping: Arc<AtomicBool>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    supervisor: Option<JoinHandle<()>>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    active_bg: Arc<AtomicUsize>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    shutdown_hooks: Vec<ShutdownHook>,
}

impl ServerHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns a clone of the cooperative graceful-shutdown signal for this server.
    pub fn shutdown_signal(&self) -> ShutdownSignal {
        self.shutdown_signal.clone()
    }

    /// Borrows a typed application service registered on the [`App`].
    pub fn service<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.services.get::<T>()
    }

    /// Clones an `Arc` handle to a typed application service registered on the [`App`].
    pub fn service_arc<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.services.get_arc::<T>()
    }

    /// Returns the bound UDP socket address when HTTP/3 (QUIC) is enabled.
    pub fn http3_addr(&self) -> Option<SocketAddr> {
        self.h3_addr
    }

    pub fn unix_socket(&self) -> Option<&Path> {
        self.unix_socket.as_deref()
    }

    pub fn backend(&self) -> ActiveBackend {
        self.backend
    }

    /// Returns the number of active QUIC / HTTP/3 worker threads (`0` when HTTP/3 is disabled).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn http3_workers(&self) -> usize {
        self.h3_server
            .as_ref()
            .map_or(0, H3ServerHandle::worker_count)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub fn http3_workers(&self) -> usize {
        0
    }

    /// Zero-downtime hot reload of TLS certificates, SNI hosts, and mTLS CA bundles across BOTH
    /// TCP (HTTP/1.1 + HTTP/2) and UDP (HTTP/3 QUIC) listeners.
    /// Existing connections finish uninterrupted; new TLS/QUIC handshakes immediately use `config`.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn reload_tls(&self, config: &TlsConfig) -> Result<()> {
        let Some(ref acceptor) = self.tls else {
            return Err(Error::Tls("TLS is not enabled on this server".into()));
        };
        acceptor.reload(config)?;
        if let Some(ref h3) = self.h3_server {
            h3.reload_tls(config)?;
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub fn reload_tls(&self, _config: &TlsConfig) -> Result<()> {
        Err(Error::UnsupportedPlatform(
            "TLS hot reload requires Linux or macOS",
        ))
    }

    /// Atomically updates (or clears with `None`) the stapled DER-encoded OCSP response
    /// served during future TLS handshakes without rebuilding the TLS context.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn reload_ocsp(&self, der_response: Option<Vec<u8>>) -> Result<()> {
        let Some(ref acceptor) = self.tls else {
            return Err(Error::Tls("TLS is not enabled on this server".into()));
        };
        acceptor.reload_ocsp(der_response);
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub fn reload_ocsp(&self, _der_response: Option<Vec<u8>>) -> Result<()> {
        Err(Error::UnsupportedPlatform(
            "TLS OCSP stapling requires Linux or macOS",
        ))
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn running_workers(&self) -> usize {
        self.pool.running_count()
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn active_connections(&self) -> usize {
        self.pool.total_connections()
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn shutdown(mut self) {
        self.shutdown_signal.trigger();
        if let Some(mut h3) = self.h3_server.take() {
            h3.shutdown();
        }
        self.trigger_stop();
        if let Some(h) = self.supervisor.take() {
            let _ = h.join();
        }
        self.finish_lifecycle_shutdown();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn wait(mut self) -> Result<()> {
        if let Some(h) = self.supervisor.take() {
            let _ = h.join();
        }
        self.shutdown_signal.trigger();
        if let Some(mut h3) = self.h3_server.take() {
            h3.shutdown();
        }
        self.finish_lifecycle_shutdown();
        Ok(())
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub fn wait(self) -> Result<()> {
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn finish_lifecycle_shutdown(&mut self) {
        self.shutdown_signal.trigger();
        if self.active_bg.load(Ordering::Acquire) > 0 {
            let deadline = Instant::now() + Duration::from_millis(500);
            while self.active_bg.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(5));
            }
        }
        if !self.shutdown_hooks.is_empty() {
            let lc = LifecycleContext::new(
                Arc::clone(&self.services),
                Some(self.addr),
                self.shutdown_signal.clone(),
            );
            let hooks = std::mem::take(&mut self.shutdown_hooks);
            for hook in hooks.into_iter().rev() {
                hook(&lc);
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn trigger_stop(&self) {
        if !self.stopping.swap(true, Ordering::AcqRel) {
            self.stop_fd.signal();
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.shutdown_signal.trigger();
        if let Some(mut h3) = self.h3_server.take() {
            h3.shutdown();
        }
        if self.supervisor.is_some() {
            self.trigger_stop();
            if let Some(h) = self.supervisor.take() {
                let _ = h.join();
            }
        }
        self.finish_lifecycle_shutdown();
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn finish_supervisor_shutdown(
    acc_stop_fd: &WakeFd,
    acc_stopping: &AtomicBool,
    accept_thread: Option<JoinHandle<()>>,
    pool: &Pool,
    offload: &OffloadPool,
    config: &ServerConfig,
    unix_socket: Option<PathBuf>,
) {
    // 1. Stop accepting new connections first and remove Unix socket path if bound.
    acc_stopping.store(true, Ordering::Release);
    acc_stop_fd.signal();
    if let Some(handle) = accept_thread {
        let _ = handle.join();
    }
    if let Some(path) = unix_socket {
        let _ = std::fs::remove_file(path);
    }

    // 2. Gracefully drain active workers up to `shutdown_drain`.
    pool.drain_all();
    let deadline = Instant::now() + config.timeouts.shutdown_drain;
    while !pool.all_stopped() && Instant::now() < deadline {
        pool.join_finished();
        thread::sleep(Duration::from_millis(25));
    }

    // 3. Force-close any remaining stragglers and join workers + offload pool.
    pool.stop_all();
    pool.join_all();
    offload.shutdown();
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn run_supervisor_linux(
    signal_fd: Option<OwnedFd>,
    stop_fd: Arc<WakeFd>,
    stopping: Arc<AtomicBool>,
    acc_stop_fd: Arc<WakeFd>,
    acc_stopping: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
    pool: Arc<Pool>,
    offload: Arc<OffloadPool>,
    config: Arc<ServerConfig>,
    unix_socket: Option<PathBuf>,
) {
    const TOK_TIMER: u64 = 1;
    const TOK_SIGNAL: u64 = 2;
    const TOK_STOP: u64 = 3;

    let ep = match Epoll::new() {
        Ok(e) => e,
        Err(_) => {
            finish_supervisor_shutdown(
                &acc_stop_fd,
                &acc_stopping,
                accept_thread,
                &pool,
                &offload,
                &config,
                unix_socket,
            );
            return;
        }
    };
    let timer_fd = match create_periodic_timerfd(Duration::from_secs(1)) {
        Ok(t) => t,
        Err(_) => {
            finish_supervisor_shutdown(
                &acc_stop_fd,
                &acc_stopping,
                accept_thread,
                &pool,
                &offload,
                &config,
                unix_socket,
            );
            return;
        }
    };

    let _ = ep.add(timer_fd.as_raw_fd(), EPOLLIN, TOK_TIMER);
    let _ = ep.add(stop_fd.read_raw_fd(), EPOLLIN, TOK_STOP);
    if let Some(ref sfd) = signal_fd {
        let _ = ep.add(sfd.as_raw_fd(), EPOLLIN, TOK_SIGNAL);
    }

    let mut events = [epoll_event { events: 0, data: 0 }; 8];
    let mut last_tick = Instant::now();

    while !stopping.load(Ordering::Acquire) {
        let ready = match ep.wait(&mut events, -1) {
            Ok(n) => n,
            Err(_) => break,
        };
        for ev in &events[..ready] {
            match ev.data {
                TOK_TIMER => {
                    let mut exp: u64 = 0;
                    let _ = unsafe {
                        read(
                            timer_fd.as_raw_fd(),
                            (&mut exp as *mut u64).cast(),
                            std::mem::size_of::<u64>(),
                        )
                    };
                    let now = Instant::now();
                    let wall_ns = now.duration_since(last_tick).as_nanos() as u64;
                    last_tick = now;
                    pool.tick(wall_ns);
                }
                TOK_SIGNAL => {
                    if let Some(ref sfd) = signal_fd {
                        let mut info: signalfd_siginfo = unsafe { std::mem::zeroed() };
                        let _ = unsafe {
                            read(
                                sfd.as_raw_fd(),
                                (&mut info as *mut signalfd_siginfo).cast(),
                                std::mem::size_of::<signalfd_siginfo>(),
                            )
                        };
                    }
                    stopping.store(true, Ordering::Release);
                    break;
                }
                TOK_STOP => {
                    stop_fd.drain();
                    stopping.store(true, Ordering::Release);
                    break;
                }
                _ => {}
            }
        }
    }

    finish_supervisor_shutdown(
        &acc_stop_fd,
        &acc_stopping,
        accept_thread,
        &pool,
        &offload,
        &config,
        unix_socket,
    );
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
fn run_supervisor_macos(
    install_signals: bool,
    stop_fd: Arc<WakeFd>,
    stopping: Arc<AtomicBool>,
    acc_stop_fd: Arc<WakeFd>,
    acc_stopping: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
    pool: Arc<Pool>,
    offload: Arc<OffloadPool>,
    config: Arc<ServerConfig>,
    unix_socket: Option<PathBuf>,
) {
    const TOK_TIMER: u64 = 1;
    const TOK_SIGNAL: u64 = 2;
    const TOK_STOP: u64 = 3;

    let kq = match Kqueue::new() {
        Ok(k) => k,
        Err(_) => {
            finish_supervisor_shutdown(
                &acc_stop_fd,
                &acc_stopping,
                accept_thread,
                &pool,
                &offload,
                &config,
                unix_socket,
            );
            return;
        }
    };

    let _ = kq.add_timer_ms(TOK_TIMER as usize, 1000, TOK_TIMER);
    let _ = kq.add_read(stop_fd.read_raw_fd(), TOK_STOP, false);
    if install_signals {
        let _ = kq.add_signal(SIGINT, TOK_SIGNAL);
        let _ = kq.add_signal(SIGTERM, TOK_SIGNAL);
    }

    let mut events = [kevent::zeroed(); 8];
    let mut last_tick = Instant::now();

    while !stopping.load(Ordering::Acquire) {
        let ready = match kq.wait(&mut events, -1) {
            Ok(n) => n,
            Err(_) => break,
        };
        for ev in &events[..ready] {
            match ev.token() {
                TOK_TIMER => {
                    let now = Instant::now();
                    let wall_ns = now.duration_since(last_tick).as_nanos() as u64;
                    last_tick = now;
                    pool.tick(wall_ns);
                }
                TOK_SIGNAL => {
                    stopping.store(true, Ordering::Release);
                    break;
                }
                TOK_STOP => {
                    stop_fd.drain();
                    stopping.store(true, Ordering::Release);
                    break;
                }
                _ => {}
            }
        }
    }

    finish_supervisor_shutdown(
        &acc_stop_fd,
        &acc_stopping,
        accept_thread,
        &pool,
        &offload,
        &config,
        unix_socket,
    );
}
