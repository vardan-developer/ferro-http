use std::future::Future;
use std::sync::Arc;

use crate::async_rt::BoxFuture;
use crate::error::Result;
use crate::http::{IntoResponse, Method, PathParams, Request, Response, StatusCode, TargetForm};
use crate::protocol::ws::handshake::validate_upgrade;
use crate::protocol::ws::{FnWsHandler, WsAccept, WsConn, WsMessage, WsUpgradeHandler};
use crate::routing::middleware::{
    AsyncHandler, AsyncMiddlewareFn, AsyncNext, BlockingHandler, BodySink, Handler, Middleware,
    Next, StreamHandler,
};
use crate::routing::radix::{RadixLookup, RadixLookupRef, RadixTree};

pub enum WsPrecheck {
    NotWebSocket,
    Upgrade {
        accept_key: String,
        accept: WsAccept,
        deflate: bool,
    },
    Reject(Response),
}

pub enum StreamPrecheck {
    Stream {
        sink: Box<dyn BodySink>,
        max_body: usize,
    },
    Reject(Response),
    Buffered {
        max_body: Option<usize>,
    },
}

pub enum ResolvedRoute {
    Inline {
        handler: Arc<dyn Handler>,
        params: PathParams,
    },
    Blocking {
        handler: Arc<dyn Handler>,
        params: PathParams,
    },
    Async {
        handler: Arc<dyn Handler>,
        params: PathParams,
    },
    BuiltIn(Response),
}

/// Zero-atomic borrowed route resolution for the hot reactor dispatch path.
pub enum ResolvedRouteRef<'a> {
    Inline {
        handler: &'a dyn Handler,
        params: PathParams,
    },
    Blocking {
        handler: Arc<dyn Handler>,
        params: PathParams,
    },
    Async {
        handler: Arc<dyn Handler>,
        params: PathParams,
    },
    FastProxy {
        proxy: &'a crate::handlers::ReverseProxy,
        handler: &'a Arc<dyn Handler>,
        params: PathParams,
    },
    BuiltIn(Response),
}

struct RegisteredRoute {
    method: Method,
    path: String,
    handler: Arc<dyn Handler>,
}

pub struct Router {
    tree: RadixTree,
    routes: Vec<RegisteredRoute>,
    middlewares: Vec<Arc<dyn Middleware>>,
    middlewares_arc: Arc<[Arc<dyn Middleware>]>,
    fallback: Option<Arc<dyn Handler>>,
    services: Option<Arc<crate::plugin::ServiceRegistry>>,
    has_ws: bool,
    has_body_precheck: bool,
}

impl Default for Router {
    fn default() -> Self {
        Self::new()
    }
}

impl Router {
    pub fn new() -> Self {
        Self {
            tree: RadixTree::new(),
            routes: Vec::new(),
            middlewares: Vec::new(),
            middlewares_arc: Arc::from([]),
            fallback: None,
            services: None,
            has_ws: false,
            has_body_precheck: false,
        }
    }

    pub fn set_services(&mut self, services: Arc<crate::plugin::ServiceRegistry>) {
        self.services = Some(services);
    }

    #[inline]
    pub fn has_ws_routes(&self) -> bool {
        self.has_ws
    }

    #[inline]
    pub fn needs_body_precheck(&self, expect_continue: bool) -> bool {
        self.has_body_precheck || expect_continue
    }

    /// Fast zero-alloc check whether `(method, path)` actually requires body prechecking
    /// (streaming body sink, custom `max_body_bytes`, or `Expect: 100-continue`).
    #[inline]
    pub fn needs_body_precheck_for(
        &self,
        method: &Method,
        path: &str,
        expect_continue: bool,
    ) -> bool {
        if expect_continue {
            return true;
        }
        if !self.has_body_precheck {
            return false;
        }
        match self.tree.lookup_ref(method, path) {
            RadixLookupRef::Matched { handler, .. } => handler.wants_body_precheck(),
            RadixLookupRef::NotFound => self
                .fallback
                .as_ref()
                .is_some_and(|fb| fb.wants_body_precheck()),
            RadixLookupRef::MethodNotAllowed { .. } => false,
        }
    }

    pub fn is_ws_route(&self, method: &Method, target: &str) -> bool {
        if !self.has_ws || target == "*" {
            return false;
        }
        if target.starts_with('/') {
            let path = target.split('?').next().unwrap_or(target);
            return match self.tree.lookup_ref(method, path) {
                RadixLookupRef::Matched { handler, .. } => handler.accepts_websocket_upgrade(),
                RadixLookupRef::NotFound => self
                    .fallback
                    .as_ref()
                    .is_some_and(|fb| fb.accepts_websocket_upgrade()),
                RadixLookupRef::MethodNotAllowed { .. } => false,
            };
        }
        let Some(uri) = crate::http::Uri::parse(target) else {
            return false;
        };
        match self.tree.lookup_ref(method, uri.path()) {
            RadixLookupRef::Matched { handler, .. } => handler.accepts_websocket_upgrade(),
            RadixLookupRef::NotFound => self
                .fallback
                .as_ref()
                .is_some_and(|fb| fb.accepts_websocket_upgrade()),
            RadixLookupRef::MethodNotAllowed { .. } => false,
        }
    }

    pub fn route<F, R>(&mut self, method: Method, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.route_handler(method, path, handler)
    }

    pub fn route_handler(
        &mut self,
        method: Method,
        path: &str,
        handler: impl Handler,
    ) -> Result<&mut Self> {
        if handler.accepts_websocket_upgrade() {
            self.has_ws = true;
        }
        if handler.wants_body_precheck() {
            self.has_body_precheck = true;
        }
        let arc: Arc<dyn Handler> = Arc::new(handler);
        self.tree.insert(path, method.clone(), Arc::clone(&arc))?;
        self.routes.push(RegisteredRoute {
            method,
            path: path.to_owned(),
            handler: arc,
        });
        Ok(self)
    }

    /// Registers a handler for all standard HTTP methods (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`,
    /// `DELETE`, `OPTIONS`) on `path`.
    pub fn any<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        let arc: Arc<dyn Handler> = Arc::new(handler);
        for method in [
            Method::Get,
            Method::Head,
            Method::Post,
            Method::Put,
            Method::Patch,
            Method::Delete,
            Method::Options,
        ] {
            self.tree.insert(path, method.clone(), Arc::clone(&arc))?;
            self.routes.push(RegisteredRoute {
                method,
                path: path.to_owned(),
                handler: Arc::clone(&arc),
            });
        }
        Ok(self)
    }

    pub fn route_blocking<F, R>(&mut self, method: Method, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.route_handler(method, path, BlockingHandler(f))
    }

    pub fn route_async<F, Fut, R>(&mut self, method: Method, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.route_handler(method, path, AsyncHandler::new(f))
    }

    pub fn get_async<F, Fut, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.route_async(Method::Get, path, f)
    }

    pub fn post_async<F, Fut, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.route_async(Method::Post, path, f)
    }

    pub fn put_async<F, Fut, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.route_async(Method::Put, path, f)
    }

    pub fn delete_async<F, Fut, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.route_async(Method::Delete, path, f)
    }

    pub fn patch_async<F, Fut, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = R> + Send + 'static,
        R: IntoResponse,
    {
        self.route_async(Method::Patch, path, f)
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
        self.route_handler(method, path, StreamHandler::new(max_body_bytes, factory))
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
        self.route_stream(Method::Post, path, max_body_bytes, factory)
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
        self.route_stream(Method::Put, path, max_body_bytes, factory)
    }

    pub fn ws<F>(&mut self, path: &str, factory: F) -> Result<&mut Self>
    where
        F: Fn(&Request, &[String]) -> std::result::Result<WsAccept, Response>
            + Send
            + Sync
            + 'static,
    {
        self.route_handler(Method::Get, path, WsUpgradeHandler::new(factory))
    }

    pub fn ws_fn<F>(&mut self, path: &str, on_message: F) -> Result<&mut Self>
    where
        F: Fn(&mut WsConn<'_>, WsMessage) + Send + Sync + 'static,
    {
        let cb = Arc::new(on_message);
        self.ws(path, move |_req, _protos| {
            Ok(WsAccept::new(FnWsHandler(Arc::clone(&cb))))
        })
    }

    pub fn get<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.route(Method::Get, path, handler)
    }

    pub fn head<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.route(Method::Head, path, handler)
    }

    pub fn post<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.route(Method::Post, path, handler)
    }

    pub fn put<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.route(Method::Put, path, handler)
    }

    pub fn delete<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.route(Method::Delete, path, handler)
    }

    pub fn patch<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.route(Method::Patch, path, handler)
    }

    pub fn options<F, R>(&mut self, path: &str, handler: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.route(Method::Options, path, handler)
    }

    pub fn get_blocking<F, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.route_blocking(Method::Get, path, f)
    }

    pub fn post_blocking<F, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.route_blocking(Method::Post, path, f)
    }

    pub fn put_blocking<F, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.route_blocking(Method::Put, path, f)
    }

    pub fn delete_blocking<F, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.route_blocking(Method::Delete, path, f)
    }

    pub fn patch_blocking<F, R>(&mut self, path: &str, f: F) -> Result<&mut Self>
    where
        F: Fn(Request) -> R + Send + Sync + 'static,
        R: IntoResponse,
    {
        self.route_blocking(Method::Patch, path, f)
    }

    pub fn use_middleware(&mut self, middleware: impl Middleware) -> &mut Self {
        self.middlewares.push(Arc::new(middleware));
        self.middlewares_arc = Arc::from(self.middlewares.as_slice());
        self
    }

    pub fn use_async_middleware<F, Fut>(&mut self, middleware: F) -> &mut Self
    where
        F: Fn(Request, AsyncNext) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Response> + Send + 'static,
    {
        self.use_middleware(AsyncMiddlewareFn::new(middleware))
    }

    pub fn fallback(&mut self, handler: impl Handler) -> &mut Self {
        if handler.accepts_websocket_upgrade() {
            self.has_ws = true;
        }
        if handler.wants_body_precheck() {
            self.has_body_precheck = true;
        }
        self.fallback = Some(Arc::new(handler));
        self
    }

    /// Mounts all routes from a child router under `prefix` (e.g. `"/api/v1"`).
    /// Any middleware registered on `sub` runs exclusively for routes mounted from `sub`.
    pub fn nest(&mut self, prefix: &str, sub: Router) -> Result<&mut Self> {
        if sub.has_ws {
            self.has_ws = true;
        }
        if sub.has_body_precheck {
            self.has_body_precheck = true;
        }
        let has_scoped_mw = !sub.middlewares.is_empty();
        let scoped_mw = sub.middlewares;
        let scoped_mw_arc = sub.middlewares_arc;
        let base = prefix.trim_end_matches('/');
        for route in sub.routes {
            let combined = if route.path == "/" && !base.is_empty() {
                base.to_owned()
            } else {
                format!("{base}{}", route.path)
            };
            let handler: Arc<dyn Handler> = if has_scoped_mw {
                Arc::new(ScopedMiddlewareHandler {
                    inner: route.handler,
                    middlewares: scoped_mw.clone(),
                    middlewares_arc: Arc::clone(&scoped_mw_arc),
                })
            } else {
                route.handler
            };
            self.tree
                .insert(&combined, route.method.clone(), Arc::clone(&handler))?;
            self.routes.push(RegisteredRoute {
                method: route.method,
                path: combined,
                handler,
            });
        }
        Ok(self)
    }

    /// Creates a scoped route group under `prefix` with its own isolated middleware stack.
    pub fn scope<F>(&mut self, prefix: &str, configure: F) -> Result<&mut Self>
    where
        F: FnOnce(&mut Router) -> Result<()>,
    {
        let mut sub = Router::new();
        configure(&mut sub)?;
        self.nest(prefix, sub)
    }

    /// Checks whether the matched route is a WebSocket endpoint and validates RFC 6455 upgrade headers.
    pub fn prepare_ws(&self, req: &mut Request) -> WsPrecheck {
        if *req.uri().form() == TargetForm::Asterisk {
            return WsPrecheck::NotWebSocket;
        }
        let (handler, params) = match self.tree.lookup(req.method(), req.path()) {
            RadixLookup::Matched { handler, params } if handler.accepts_websocket_upgrade() => {
                (handler, params)
            }
            RadixLookup::NotFound => match &self.fallback {
                Some(fb) if fb.accepts_websocket_upgrade() => (Arc::clone(fb), PathParams::new()),
                _ => return WsPrecheck::NotWebSocket,
            },
            _ => return WsPrecheck::NotWebSocket,
        };

        // Opportunistic handlers (such as `ReverseProxy`) handle regular HTTP requests unless
        // the client explicitly requests `Upgrade: websocket`.
        if !handler.is_websocket() {
            let wants_ws = req.headers().get_all("upgrade").any(|v| {
                v.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
            });
            if !wants_ws {
                return WsPrecheck::NotWebSocket;
            }
        }

        req.set_params(params);
        if let Some(ref svc) = self.services {
            req.set_services(Some(Arc::clone(svc)));
        }
        match validate_upgrade(req) {
            Ok(info) => match handler.begin_websocket(req, &info.protocols) {
                Some(Ok(accept)) => {
                    let deflate = info.client_offers_deflate && accept.compress;
                    WsPrecheck::Upgrade {
                        accept_key: info.accept_key,
                        accept,
                        deflate,
                    }
                }
                Some(Err(resp)) => WsPrecheck::Reject(resp),
                None => WsPrecheck::NotWebSocket,
            },
            Err(resp) => WsPrecheck::Reject(resp),
        }
    }

    /// Validates and prepares an RFC 8441 Extended `CONNECT` (`:protocol = websocket`) WebSocket
    /// tunnel over HTTP/2 against registered WebSocket routes or WebSocket-capable fallbacks.
    pub fn prepare_h2_ws(&self, req: &mut Request) -> WsPrecheck {
        if *req.uri().form() == TargetForm::Asterisk {
            return WsPrecheck::NotWebSocket;
        }
        let (handler, params) = match self.tree.lookup(&Method::Get, req.path()) {
            RadixLookup::Matched { handler, params } if handler.accepts_websocket_upgrade() => {
                (handler, params)
            }
            RadixLookup::NotFound => match &self.fallback {
                Some(fb) if fb.accepts_websocket_upgrade() => (Arc::clone(fb), PathParams::new()),
                _ => return WsPrecheck::NotWebSocket,
            },
            _ => return WsPrecheck::NotWebSocket,
        };

        if let Some(ver) = req.header("sec-websocket-version") {
            if ver.trim() != "13" {
                return WsPrecheck::Reject(
                    Response::error_text(StatusCode::BAD_REQUEST)
                        .header("Sec-WebSocket-Version", "13"),
                );
            }
        }

        let protocols: Vec<String> = req
            .headers()
            .get_all("sec-websocket-protocol")
            .flat_map(|v| v.split(','))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();

        let client_offers_deflate = req.headers().get_all("sec-websocket-extensions").any(|v| {
            v.split(',').any(|ext| {
                ext.split(';')
                    .next()
                    .is_some_and(|name| name.trim().eq_ignore_ascii_case("permessage-deflate"))
            })
        });

        req.set_params(params);
        if let Some(ref svc) = self.services {
            req.set_services(Some(Arc::clone(svc)));
        }
        match handler.begin_websocket(req, &protocols) {
            Some(Ok(accept)) => {
                let deflate = client_offers_deflate && accept.compress;
                WsPrecheck::Upgrade {
                    accept_key: String::new(),
                    accept,
                    deflate,
                }
            }
            Some(Err(resp)) => WsPrecheck::Reject(resp),
            None => WsPrecheck::NotWebSocket,
        }
    }

    /// Inspects a request head before reading its body: rejects disallowed methods on
    /// `Expect: 100-continue`, or initializes a `BodySink` for streaming upload routes.
    pub fn prepare_body(&self, req: &mut Request, expect_continue: bool) -> StreamPrecheck {
        if *req.uri().form() == TargetForm::Asterisk && *req.method() == Method::Options {
            return StreamPrecheck::Buffered { max_body: None };
        }
        match self.tree.lookup(req.method(), req.path()) {
            RadixLookup::Matched { handler, params } => {
                req.set_params(params);
                if let Some(ref svc) = self.services {
                    req.set_services(Some(Arc::clone(svc)));
                }
                let max_body = handler.max_body_bytes();
                if let Some(res) = handler.begin_stream(req) {
                    match res {
                        Ok(sink) => StreamPrecheck::Stream {
                            sink,
                            max_body: max_body.unwrap_or(usize::MAX),
                        },
                        Err(resp) => StreamPrecheck::Reject(resp),
                    }
                } else {
                    StreamPrecheck::Buffered { max_body }
                }
            }
            RadixLookup::MethodNotAllowed { allow, .. } => {
                if expect_continue && *req.method() != Method::Options {
                    StreamPrecheck::Reject(
                        Response::error_text(StatusCode::METHOD_NOT_ALLOWED).header("Allow", allow),
                    )
                } else {
                    StreamPrecheck::Buffered { max_body: None }
                }
            }
            RadixLookup::NotFound => {
                if let Some(ref fb) = self.fallback {
                    if fb.wants_body_precheck() {
                        if let Some(ref svc) = self.services {
                            req.set_services(Some(Arc::clone(svc)));
                        }
                        let max_body = fb.max_body_bytes();
                        if let Some(res) = fb.begin_stream(req) {
                            return match res {
                                Ok(sink) => StreamPrecheck::Stream {
                                    sink,
                                    max_body: max_body.unwrap_or(usize::MAX),
                                },
                                Err(resp) => StreamPrecheck::Reject(resp),
                            };
                        }
                        return StreamPrecheck::Buffered { max_body };
                    }
                }
                StreamPrecheck::Buffered { max_body: None }
            }
        }
    }

    #[inline]
    pub fn has_middlewares(&self) -> bool {
        !self.middlewares.is_empty()
    }

    /// Borrowed zero-atomic route lookup (no cross-core `Arc` refcount updates on inline or
    /// fast-proxy routes).
    #[inline]
    pub fn resolve_ref(&self, req: &Request) -> ResolvedRouteRef<'_> {
        if *req.uri().form() == TargetForm::Asterisk && *req.method() == Method::Options {
            let allow = self.tree.all_methods_allow_header();
            return ResolvedRouteRef::BuiltIn(Response::no_content().header("Allow", allow));
        }

        match self.tree.lookup_ref(req.method(), req.path()) {
            RadixLookupRef::Matched { handler, params } => {
                if self.middlewares.is_empty() {
                    if let Some(proxy) = handler.as_reverse_proxy() {
                        return ResolvedRouteRef::FastProxy {
                            proxy,
                            handler,
                            params,
                        };
                    }
                }
                if handler.is_async() {
                    ResolvedRouteRef::Async {
                        handler: Arc::clone(handler),
                        params,
                    }
                } else if handler.is_blocking() {
                    ResolvedRouteRef::Blocking {
                        handler: Arc::clone(handler),
                        params,
                    }
                } else {
                    ResolvedRouteRef::Inline {
                        handler: handler.as_ref(),
                        params,
                    }
                }
            }
            RadixLookupRef::MethodNotAllowed { allow, .. } => {
                if *req.method() == Method::Options {
                    ResolvedRouteRef::BuiltIn(Response::no_content().header("Allow", allow))
                } else {
                    ResolvedRouteRef::BuiltIn(
                        Response::error_text(StatusCode::METHOD_NOT_ALLOWED).header("Allow", allow),
                    )
                }
            }
            RadixLookupRef::NotFound => {
                if let Some(fb) = &self.fallback {
                    if self.middlewares.is_empty() {
                        if let Some(proxy) = fb.as_reverse_proxy() {
                            return ResolvedRouteRef::FastProxy {
                                proxy,
                                handler: fb,
                                params: PathParams::new(),
                            };
                        }
                    }
                    if fb.is_async() {
                        ResolvedRouteRef::Async {
                            handler: Arc::clone(fb),
                            params: PathParams::new(),
                        }
                    } else if fb.is_blocking() {
                        ResolvedRouteRef::Blocking {
                            handler: Arc::clone(fb),
                            params: PathParams::new(),
                        }
                    } else {
                        ResolvedRouteRef::Inline {
                            handler: fb.as_ref(),
                            params: PathParams::new(),
                        }
                    }
                } else {
                    ResolvedRouteRef::BuiltIn(Response::not_found())
                }
            }
        }
    }

    pub fn resolve(&self, req: &Request) -> ResolvedRoute {
        if *req.uri().form() == TargetForm::Asterisk && *req.method() == Method::Options {
            let allow = self.tree.all_methods_allow_header();
            return ResolvedRoute::BuiltIn(Response::no_content().header("Allow", allow));
        }

        match self.tree.lookup(req.method(), req.path()) {
            RadixLookup::Matched { handler, params } => {
                if handler.is_async() {
                    ResolvedRoute::Async { handler, params }
                } else if handler.is_blocking() {
                    ResolvedRoute::Blocking { handler, params }
                } else {
                    ResolvedRoute::Inline { handler, params }
                }
            }
            RadixLookup::MethodNotAllowed { allow, .. } => {
                if *req.method() == Method::Options {
                    ResolvedRoute::BuiltIn(Response::no_content().header("Allow", allow))
                } else {
                    ResolvedRoute::BuiltIn(
                        Response::error_text(StatusCode::METHOD_NOT_ALLOWED).header("Allow", allow),
                    )
                }
            }
            RadixLookup::NotFound => {
                if let Some(fb) = &self.fallback {
                    let handler = Arc::clone(fb);
                    if handler.is_async() {
                        ResolvedRoute::Async {
                            handler,
                            params: PathParams::new(),
                        }
                    } else if handler.is_blocking() {
                        ResolvedRoute::Blocking {
                            handler,
                            params: PathParams::new(),
                        }
                    } else {
                        ResolvedRoute::Inline {
                            handler,
                            params: PathParams::new(),
                        }
                    }
                } else {
                    ResolvedRoute::BuiltIn(Response::not_found())
                }
            }
        }
    }

    #[inline]
    pub fn execute_handler(
        &self,
        mut req: Request,
        handler: &dyn Handler,
        params: PathParams,
    ) -> Response {
        if !params.is_empty() {
            req.set_params(params);
        }
        if let Some(ref svc) = self.services {
            req.set_services(Some(Arc::clone(svc)));
        }
        if self.middlewares.is_empty() {
            handler.call(req)
        } else {
            Next::new(&self.middlewares, handler).run(req)
        }
    }

    pub fn execute_async(
        &self,
        mut req: Request,
        handler: Arc<dyn Handler>,
        params: PathParams,
    ) -> BoxFuture<'static, Response> {
        req.set_params(params);
        if let Some(ref svc) = self.services {
            req.set_services(Some(Arc::clone(svc)));
        }
        if self.middlewares_arc.is_empty() {
            handler.call_async(req)
        } else {
            AsyncNext::new(Arc::clone(&self.middlewares_arc), handler).run(req)
        }
    }

    pub fn execute_builtin(&self, mut req: Request, response: Response) -> Response {
        if self.middlewares.is_empty() {
            return response;
        }
        if let Some(ref svc) = self.services {
            req.set_services(Some(Arc::clone(svc)));
        }
        let cell = std::sync::Mutex::new(Some(response));
        let static_handler = move |_req: Request| -> Response {
            cell.lock()
                .ok()
                .and_then(|mut g| g.take())
                .unwrap_or_else(Response::internal_error)
        };
        Next::new(&self.middlewares, &static_handler).run(req)
    }

    /// Runs a request directly in-memory without a socket (great for unit testing apps).
    pub fn handle_in_memory(&self, req: Request) -> Response {
        match self.resolve(&req) {
            ResolvedRoute::Inline { handler, params }
            | ResolvedRoute::Blocking { handler, params } => {
                self.execute_handler(req, handler.as_ref(), params)
            }
            ResolvedRoute::Async { handler, params } => {
                block_on_simple(self.execute_async(req, handler, params))
            }
            ResolvedRoute::BuiltIn(resp) => self.execute_builtin(req, resp),
        }
    }
}

struct ScopedMiddlewareHandler {
    inner: Arc<dyn Handler>,
    middlewares: Vec<Arc<dyn Middleware>>,
    middlewares_arc: Arc<[Arc<dyn Middleware>]>,
}

impl Handler for ScopedMiddlewareHandler {
    fn call(&self, req: Request) -> Response {
        Next::new(&self.middlewares, self.inner.as_ref()).run(req)
    }

    fn is_blocking(&self) -> bool {
        self.inner.is_blocking()
    }

    fn is_async(&self) -> bool {
        self.inner.is_async()
    }

    fn call_async(&self, req: Request) -> BoxFuture<'static, Response> {
        AsyncNext::new(Arc::clone(&self.middlewares_arc), Arc::clone(&self.inner)).run(req)
    }

    fn begin_stream(
        &self,
        req: &Request,
    ) -> Option<std::result::Result<Box<dyn BodySink>, Response>> {
        self.inner.begin_stream(req)
    }

    fn max_body_bytes(&self) -> Option<usize> {
        self.inner.max_body_bytes()
    }

    fn wants_body_precheck(&self) -> bool {
        self.inner.wants_body_precheck()
    }

    fn is_websocket(&self) -> bool {
        self.inner.is_websocket()
    }

    fn accepts_websocket_upgrade(&self) -> bool {
        self.inner.accepts_websocket_upgrade()
    }

    fn begin_websocket(
        &self,
        req: &Request,
        subprotocols: &[String],
    ) -> Option<std::result::Result<WsAccept, Response>> {
        self.inner.begin_websocket(req, subprotocols)
    }
}

fn block_on_simple<F: Future>(mut fut: F) -> F::Output {
    use std::sync::{Condvar, Mutex};
    use std::task::{Context, Poll, Wake, Waker};

    struct ThreadSignal {
        ready: Mutex<bool>,
        cvar: Condvar,
    }
    impl Wake for ThreadSignal {
        fn wake(self: Arc<Self>) {
            let mut g = self.ready.lock().unwrap_or_else(|e| e.into_inner());
            *g = true;
            self.cvar.notify_one();
        }
    }

    let sig = Arc::new(ThreadSignal {
        ready: Mutex::new(false),
        cvar: Condvar::new(),
    });
    let waker = Waker::from(Arc::clone(&sig));
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is shadowed and never moved after pinning.
    let mut fut = unsafe { std::pin::Pin::new_unchecked(&mut fut) };
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
        let mut g = sig.ready.lock().unwrap_or_else(|e| e.into_inner());
        while !*g {
            g = sig.cvar.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        *g = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Body, HeaderMap, Uri, Version};

    fn make_req(method: Method, path: &str) -> Request {
        Request::new(
            method,
            Uri::parse(path).unwrap(),
            Version::Http11,
            HeaderMap::new(),
        )
    }

    fn resp_body(r: Response) -> String {
        match r.into_parts().3 {
            Body::Bytes(b) => String::from_utf8(b).unwrap(),
            Body::Static(b) => String::from_utf8(b.to_vec()).unwrap(),
            Body::Empty => String::new(),
            _ => panic!("unexpected body"),
        }
    }

    #[test]
    fn into_response_handlers_and_any_route() {
        let mut r = Router::new();
        r.get("/str", |_| "hello").unwrap();
        r.get("/tuple", |_| (StatusCode::CREATED, "made")).unwrap();
        r.get(
            "/try/:n",
            |req| -> std::result::Result<Response, Response> {
                let n: u32 = req
                    .param("n")
                    .unwrap_or("")
                    .parse()
                    .map_err(|_| Response::bad_request("invalid number"))?;
                Ok(Response::ok().text(format!("n={n}")))
            },
        )
        .unwrap();
        r.any("/echo", |req| req.method().as_str().to_owned())
            .unwrap();

        let res = r.handle_in_memory(make_req(Method::Get, "/str"));
        assert_eq!(res.status_code(), StatusCode::OK);
        assert_eq!(resp_body(res), "hello");

        let res = r.handle_in_memory(make_req(Method::Get, "/tuple"));
        assert_eq!(res.status_code(), StatusCode::CREATED);
        assert_eq!(resp_body(res), "made");

        let ok = r.handle_in_memory(make_req(Method::Get, "/try/7"));
        assert_eq!(ok.status_code(), StatusCode::OK);
        assert_eq!(resp_body(ok), "n=7");

        let bad = r.handle_in_memory(make_req(Method::Get, "/try/abc"));
        assert_eq!(bad.status_code(), StatusCode::BAD_REQUEST);

        for m in [Method::Get, Method::Post, Method::Put, Method::Delete] {
            let expected = m.as_str().to_owned();
            let res = r.handle_in_memory(make_req(m, "/echo"));
            assert_eq!(res.status_code(), StatusCode::OK);
            assert_eq!(resp_body(res), expected);
        }
    }

    #[test]
    fn async_handler_supports_into_response_result() {
        let mut r = Router::new();
        r.get_async("/async/:id", |req| async move {
            let id = req.param("id").unwrap_or("").to_owned();
            if id == "bad" {
                Err((StatusCode::BAD_REQUEST, "nope"))
            } else {
                Ok(format!("ok:{id}"))
            }
        })
        .unwrap();

        let ok = r.handle_in_memory(make_req(Method::Get, "/async/alice%20smith"));
        assert_eq!(ok.status_code(), StatusCode::OK);
        assert_eq!(resp_body(ok), "ok:alice smith");

        let err = r.handle_in_memory(make_req(Method::Get, "/async/bad"));
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(resp_body(err), "nope");
    }

    #[test]
    fn scoped_middleware_applies_only_to_group() {
        let mut r = Router::new();
        r.get("/public", |_| "pub").unwrap();
        r.scope("/admin", |sub| {
            sub.use_middleware(|req, next: Next<'_>| next.run(req).set_header("X-Scope", "admin"));
            sub.get("/dash", |_| "secret")?;
            Ok(())
        })
        .unwrap();

        let pub_resp = r.handle_in_memory(make_req(Method::Get, "/public"));
        assert_eq!(pub_resp.headers().get("x-scope"), None);

        let adm_resp = r.handle_in_memory(make_req(Method::Get, "/admin/dash"));
        assert_eq!(adm_resp.headers().get("x-scope"), Some("admin"));
        assert_eq!(resp_body(adm_resp), "secret");
    }
}
