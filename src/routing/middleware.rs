use std::future::Future;
use std::sync::Arc;

use crate::async_rt::BoxFuture;
use crate::http::{HeaderMap, IntoResponse, Request, Response};
use crate::protocol::ws::WsAccept;

/// Outcome returned by [`BodySink::finish`] once an inbound streaming request body completes.
pub enum BodySinkFinish {
    /// Response is immediately available without async suspension.
    Ready(Response),
    /// Response will be produced asynchronously on the reactor (zero worker thread blocking).
    Async(BoxFuture<'static, Response>),
}

/// Incremental consumer for large streaming request bodies (O(1) RAM regardless of upload size).
pub trait BodySink: Send {
    fn on_chunk(&mut self, chunk: &[u8]) -> std::result::Result<(), Response>;
    fn on_finish(self: Box<Self>, trailers: HeaderMap) -> Response;

    /// Non-blocking completion hook polled directly by the H1/H2/H3 async reactors when returning
    /// [`BodySinkFinish::Async`]. Defaults to calling [`Self::on_finish`] synchronously.
    fn finish(self: Box<Self>, trailers: HeaderMap) -> BodySinkFinish {
        BodySinkFinish::Ready(self.on_finish(trailers))
    }
}

pub trait Handler: Send + Sync + 'static {
    fn call(&self, req: Request) -> Response;

    /// When true, the runtime dispatches this handler onto the offload thread pool
    /// so blocking I/O or heavy CPU work never stalls an I/O reactor worker.
    fn is_blocking(&self) -> bool {
        false
    }

    /// When true, the runtime polls `call_async(req)` directly on the worker's
    /// `io_uring`/`epoll` reactor without blocking any thread.
    fn is_async(&self) -> bool {
        false
    }

    fn call_async(&self, req: Request) -> BoxFuture<'static, Response> {
        let resp = self.call(req);
        Box::pin(std::future::ready(resp))
    }

    /// Optional streaming upload hook invoked as soon as request headers are validated
    /// (and before sending `100 Continue`). Returning `Some(Err(resp))` rejects immediately.
    fn begin_stream(
        &self,
        _req: &Request,
    ) -> Option<std::result::Result<Box<dyn BodySink>, Response>> {
        None
    }

    /// Per-route maximum body size override (primarily for streaming upload endpoints).
    fn max_body_bytes(&self) -> Option<usize> {
        None
    }

    /// Returns `true` when this handler requires pre-body inspection (`begin_stream` or
    /// custom `max_body_bytes`). Regular buffered handlers skip per-request header cloning.
    fn wants_body_precheck(&self) -> bool {
        self.max_body_bytes().is_some()
    }

    fn is_websocket(&self) -> bool {
        false
    }

    /// Returns `true` when this handler can accept RFC 6455 WebSocket upgrades (either
    /// exclusively like `WsUpgradeHandler` or opportunistically like `ReverseProxy`).
    fn accepts_websocket_upgrade(&self) -> bool {
        self.is_websocket()
    }

    /// Optional WebSocket upgrade hook invoked after RFC 6455 handshake validation succeeds.
    fn begin_websocket(
        &self,
        _req: &Request,
        _subprotocols: &[String],
    ) -> Option<std::result::Result<WsAccept, Response>> {
        None
    }

    /// Internal hook exposing direct [`crate::handlers::ReverseProxy`] metadata to the worker
    /// reactor for zero-hop same-worker `io_uring` upstream forwarding.
    #[doc(hidden)]
    fn as_reverse_proxy(&self) -> Option<&crate::handlers::ReverseProxy> {
        None
    }
}

impl<F, R> Handler for F
where
    F: Fn(Request) -> R + Send + Sync + 'static,
    R: IntoResponse,
{
    #[inline]
    fn call(&self, req: Request) -> Response {
        (self)(req).into_response()
    }
}

pub struct BlockingHandler<F>(pub F);

impl<F, R> Handler for BlockingHandler<F>
where
    F: Fn(Request) -> R + Send + Sync + 'static,
    R: IntoResponse,
{
    #[inline]
    fn call(&self, req: Request) -> Response {
        (self.0)(req).into_response()
    }

    #[inline]
    fn is_blocking(&self) -> bool {
        true
    }
}

pub struct AsyncHandler<F, Fut> {
    f: F,
    _marker: std::marker::PhantomData<fn() -> Fut>,
}

impl<F, Fut, R> AsyncHandler<F, Fut>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoResponse,
{
    pub fn new(f: F) -> Self {
        Self {
            f,
            _marker: std::marker::PhantomData,
        }
    }
}

impl<F, Fut, R> Handler for AsyncHandler<F, Fut>
where
    F: Fn(Request) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = R> + Send + 'static,
    R: IntoResponse,
{
    fn call(&self, _req: Request) -> Response {
        Response::internal_error()
    }

    #[inline]
    fn is_async(&self) -> bool {
        true
    }

    fn call_async(&self, req: Request) -> BoxFuture<'static, Response> {
        let fut = (self.f)(req);
        Box::pin(async move { fut.await.into_response() })
    }
}

pub struct StreamHandler<F> {
    factory: F,
    max_body: usize,
}

impl<F> StreamHandler<F>
where
    F: Fn(&Request) -> std::result::Result<Box<dyn BodySink>, Response> + Send + Sync + 'static,
{
    pub fn new(max_body: usize, factory: F) -> Self {
        Self { factory, max_body }
    }
}

impl<F> Handler for StreamHandler<F>
where
    F: Fn(&Request) -> std::result::Result<Box<dyn BodySink>, Response> + Send + Sync + 'static,
{
    fn call(&self, req: Request) -> Response {
        match (self.factory)(&req) {
            Ok(mut sink) => {
                if !req.body_bytes().is_empty() {
                    if let Err(resp) = sink.on_chunk(req.body_bytes()) {
                        return resp;
                    }
                }
                sink.on_finish(req.trailers().clone())
            }
            Err(resp) => resp,
        }
    }

    fn begin_stream(
        &self,
        req: &Request,
    ) -> Option<std::result::Result<Box<dyn BodySink>, Response>> {
        Some((self.factory)(req))
    }

    fn max_body_bytes(&self) -> Option<usize> {
        Some(self.max_body)
    }
}

pub trait Middleware: Send + Sync + 'static {
    fn handle(&self, req: Request, next: Next<'_>) -> Response;

    /// Async middleware chain hook used automatically for `*_async` routes.
    fn handle_async(&self, req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        next.run(req)
    }
}

impl<F> Middleware for F
where
    F: Fn(Request, Next<'_>) -> Response + Send + Sync + 'static,
{
    #[inline]
    fn handle(&self, req: Request, next: Next<'_>) -> Response {
        (self)(req, next)
    }
}

/// Wraps an `async fn(Request, AsyncNext) -> Response` closure as a `Middleware`.
pub struct AsyncMiddlewareFn<F, Fut> {
    f: F,
    _marker: std::marker::PhantomData<fn() -> Fut>,
}

impl<F, Fut> AsyncMiddlewareFn<F, Fut>
where
    F: Fn(Request, AsyncNext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    pub fn new(f: F) -> Self {
        Self {
            f,
            _marker: std::marker::PhantomData,
        }
    }
}

impl<F, Fut> Middleware for AsyncMiddlewareFn<F, Fut>
where
    F: Fn(Request, AsyncNext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    fn handle(&self, req: Request, next: Next<'_>) -> Response {
        next.run(req)
    }

    fn handle_async(&self, req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        Box::pin((self.f)(req, next))
    }
}

pub struct Next<'a> {
    middlewares: &'a [Arc<dyn Middleware>],
    handler: &'a dyn Handler,
}

impl<'a> Next<'a> {
    pub(crate) fn new(middlewares: &'a [Arc<dyn Middleware>], handler: &'a dyn Handler) -> Self {
        Self {
            middlewares,
            handler,
        }
    }

    #[inline]
    pub fn run(self, req: Request) -> Response {
        if let Some((first, rest)) = self.middlewares.split_first() {
            first.handle(
                req,
                Next {
                    middlewares: rest,
                    handler: self.handler,
                },
            )
        } else {
            self.handler.call(req)
        }
    }
}

pub struct AsyncNext {
    middlewares: Arc<[Arc<dyn Middleware>]>,
    index: usize,
    handler: Arc<dyn Handler>,
}

impl AsyncNext {
    pub(crate) fn new(middlewares: Arc<[Arc<dyn Middleware>]>, handler: Arc<dyn Handler>) -> Self {
        Self {
            middlewares,
            index: 0,
            handler,
        }
    }

    pub fn run(self, req: Request) -> BoxFuture<'static, Response> {
        if let Some(mw) = self.middlewares.get(self.index).cloned() {
            let next = AsyncNext {
                middlewares: self.middlewares,
                index: self.index + 1,
                handler: self.handler,
            };
            mw.handle_async(req, next)
        } else {
            self.handler.call_async(req)
        }
    }
}
