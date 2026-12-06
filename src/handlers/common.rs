use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
#[cfg(feature = "otlp")]
use std::sync::Mutex;
use std::task::{Context, Poll};
#[cfg(feature = "otlp")]
use std::time::Duration;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::async_rt::BoxFuture;
#[cfg(feature = "otlp")]
use crate::async_rt::{sleep, spawn};
#[cfg(feature = "otlp")]
use crate::client::{Client, ClientConfig};
#[cfg(feature = "otlp")]
use crate::error::Result as FerroResult;
#[cfg(feature = "otlp")]
use crate::http::JsonObject;
use crate::http::{JsonValue, Method, Request, Response};
use crate::routing::{AsyncNext, Middleware, Next};

struct CatchUnwindFuture(BoxFuture<'static, Response>);

impl Future for CatchUnwindFuture {
    type Output = Response;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match catch_unwind(AssertUnwindSafe(|| self.0.as_mut().poll(cx))) {
            Ok(p) => p,
            Err(_) => Poll::Ready(Response::internal_error()),
        }
    }
}

/// Catches panics in downstream handlers so a single faulty route returns 500 instead
/// of tearing down the worker thread.
pub struct PanicRecovery;

impl Middleware for PanicRecovery {
    fn handle(&self, req: Request, next: Next<'_>) -> Response {
        match catch_unwind(AssertUnwindSafe(|| next.run(req))) {
            Ok(res) => res,
            Err(_) => Response::internal_error(),
        }
    }

    fn handle_async(&self, req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        match catch_unwind(AssertUnwindSafe(|| next.run(req))) {
            Ok(fut) => Box::pin(CatchUnwindFuture(fut)),
            Err(_) => Box::pin(std::future::ready(Response::internal_error())),
        }
    }
}

pub struct Cors {
    allow_origin: String,
    allow_methods: String,
    allow_headers: String,
}

impl Cors {
    pub fn permissive() -> Self {
        Self {
            allow_origin: "*".to_owned(),
            allow_methods: "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS".to_owned(),
            allow_headers: "Content-Type, Authorization, X-Requested-With".to_owned(),
        }
    }

    pub fn allow_origin(mut self, origin: impl Into<String>) -> Self {
        self.allow_origin = origin.into();
        self
    }

    pub fn allow_methods(mut self, methods: impl Into<String>) -> Self {
        self.allow_methods = methods.into();
        self
    }

    pub fn allow_headers(mut self, headers: impl Into<String>) -> Self {
        self.allow_headers = headers.into();
        self
    }
}

impl Middleware for Cors {
    fn handle(&self, req: Request, next: Next<'_>) -> Response {
        let is_preflight = *req.method() == Method::Options
            && req.header("origin").is_some()
            && req.header("access-control-request-method").is_some();

        let resp = if is_preflight {
            Response::no_content()
        } else {
            next.run(req)
        };

        resp.set_header("Access-Control-Allow-Origin", self.allow_origin.clone())
            .set_header("Access-Control-Allow-Methods", self.allow_methods.clone())
            .set_header("Access-Control-Allow-Headers", self.allow_headers.clone())
    }

    fn handle_async(&self, req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        let is_preflight = *req.method() == Method::Options
            && req.header("origin").is_some()
            && req.header("access-control-request-method").is_some();
        let origin = self.allow_origin.clone();
        let methods = self.allow_methods.clone();
        let headers = self.allow_headers.clone();

        Box::pin(async move {
            let resp = if is_preflight {
                Response::no_content()
            } else {
                next.run(req).await
            };
            resp.set_header("Access-Control-Allow-Origin", origin)
                .set_header("Access-Control-Allow-Methods", methods)
                .set_header("Access-Control-Allow-Headers", headers)
        })
    }
}

pub struct RequestLogger;

impl Middleware for RequestLogger {
    fn handle(&self, req: Request, next: Next<'_>) -> Response {
        let method = req.method().clone();
        let path = req.path().to_owned();
        let start = Instant::now();
        let res = next.run(req);
        let elapsed_us = start.elapsed().as_micros();
        eprintln!(
            "{} {} -> {} ({}us)",
            method,
            path,
            res.status_code().as_u16(),
            elapsed_us
        );
        res
    }

    fn handle_async(&self, req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        let method = req.method().clone();
        let path = req.path().to_owned();
        let start = Instant::now();
        Box::pin(async move {
            let res = next.run(req).await;
            let elapsed_us = start.elapsed().as_micros();
            eprintln!(
                "{} {} -> {} ({}us)",
                method,
                path,
                res.status_code().as_u16(),
                elapsed_us
            );
            res
        })
    }
}

/// Request correlation ID attached to [`Request::extensions`] by [`RequestId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestIdValue(pub String);

/// Middleware that propagates (or generates) a unique `X-Request-Id` header on every request,
/// attaching [`RequestIdValue`] to `req.extensions()` and echoing it on the response.
#[derive(Clone)]
pub struct RequestId {
    header_name: String,
    trust_incoming: bool,
}

impl Default for RequestId {
    fn default() -> Self {
        Self::new()
    }
}

impl RequestId {
    pub fn new() -> Self {
        Self {
            header_name: "X-Request-Id".to_owned(),
            trust_incoming: true,
        }
    }

    pub fn header_name(mut self, name: impl Into<String>) -> Self {
        self.header_name = name.into();
        self
    }

    /// Controls whether a sanitized incoming request ID header is reused (default `true`).
    pub fn trust_incoming(mut self, trust: bool) -> Self {
        self.trust_incoming = trust;
        self
    }

    fn resolve_id(&self, req: &Request) -> String {
        if self.trust_incoming {
            if let Some(incoming) = req.header(&self.header_name) {
                let trimmed = incoming.trim();
                if !trimmed.is_empty()
                    && trimmed.len() <= 128
                    && trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b))
                {
                    return trimmed.to_owned();
                }
            }
        }
        generate_request_id()
    }
}

impl Middleware for RequestId {
    fn handle(&self, mut req: Request, next: Next<'_>) -> Response {
        let id = self.resolve_id(&req);
        req.extensions_mut().insert(RequestIdValue(id.clone()));
        next.run(req).set_header(self.header_name.clone(), id)
    }

    fn handle_async(&self, mut req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        let id = self.resolve_id(&req);
        let header_name = self.header_name.clone();
        req.extensions_mut().insert(RequestIdValue(id.clone()));
        Box::pin(async move { next.run(req).await.set_header(header_name, id) })
    }
}

fn generate_request_id() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{nanos:016x}-{seq:08x}")
}

type LogSinkFn = Arc<dyn Fn(String) + Send + Sync>;

/// Structured single-line JSON access-log middleware compatible with both sync and async routes.
///
/// Emits RFC 8259 JSON records containing `ts_ms`, `method`, `path`, `status`, `proto`,
/// `latency_us`, and optional `remote_ip` / `request_id` (read from [`RequestIdValue`] or
/// `X-Request-Id`). Defaults to `stderr`, or routes lines to a custom sink via [`Self::with_sink`].
#[derive(Clone)]
pub struct StructuredLogger {
    sink: Option<LogSinkFn>,
}

impl Default for StructuredLogger {
    fn default() -> Self {
        Self::new()
    }
}

impl StructuredLogger {
    pub fn new() -> Self {
        Self { sink: None }
    }

    pub fn with_sink<F>(sink: F) -> Self
    where
        F: Fn(String) + Send + Sync + 'static,
    {
        Self {
            sink: Some(Arc::new(sink)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn format_entry(
        method: &str,
        path: &str,
        proto: &str,
        remote_ip: Option<&str>,
        request_id: Option<&str>,
        trace_id: Option<&str>,
        span_id: Option<&str>,
        status: u16,
        latency_us: u64,
    ) -> String {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let mut entries = Vec::with_capacity(10);
        entries.push(("ts_ms".to_owned(), JsonValue::Number(ts_ms as f64)));
        entries.push(("method".to_owned(), JsonValue::String(method.to_owned())));
        entries.push(("path".to_owned(), JsonValue::String(path.to_owned())));
        entries.push(("status".to_owned(), JsonValue::Number(f64::from(status))));
        entries.push(("proto".to_owned(), JsonValue::String(proto.to_owned())));
        entries.push((
            "latency_us".to_owned(),
            JsonValue::Number(latency_us as f64),
        ));
        if let Some(ip) = remote_ip {
            entries.push(("remote_ip".to_owned(), JsonValue::String(ip.to_owned())));
        }
        if let Some(rid) = request_id {
            entries.push(("request_id".to_owned(), JsonValue::String(rid.to_owned())));
        }
        if let Some(tid) = trace_id {
            entries.push(("trace_id".to_owned(), JsonValue::String(tid.to_owned())));
        }
        if let Some(sid) = span_id {
            entries.push(("span_id".to_owned(), JsonValue::String(sid.to_owned())));
        }
        JsonValue::Object(entries).to_json_string()
    }

    fn emit_line(sink: Option<&LogSinkFn>, line: String) {
        if let Some(s) = sink {
            s(line);
        } else {
            eprintln!("{line}");
        }
    }
}

impl Middleware for StructuredLogger {
    fn handle(&self, req: Request, next: Next<'_>) -> Response {
        let method = req.method().as_str().to_owned();
        let path = req.path().to_owned();
        let proto = req.version().as_str().to_owned();
        let remote_ip = req.remote_addr().map(|a| a.ip().to_string());
        let request_id = req
            .extensions()
            .get::<RequestIdValue>()
            .map(|v| v.0.clone())
            .or_else(|| req.header("x-request-id").map(ToOwned::to_owned));
        let trace = req
            .extensions()
            .get::<TraceSpan>()
            .map(|s| (s.trace_id.clone(), s.span_id.clone()));
        let start = Instant::now();
        let res = next.run(req);
        let latency_us = start.elapsed().as_micros() as u64;
        let final_rid =
            request_id.or_else(|| res.headers().get("x-request-id").map(ToOwned::to_owned));
        let (trace_id, span_id) = match trace {
            Some((t, s)) => (Some(t), Some(s)),
            None => res
                .headers()
                .get("traceparent")
                .and_then(parse_traceparent)
                .map_or((None, None), |(t, s, _)| (Some(t), Some(s))),
        };
        let line = Self::format_entry(
            &method,
            &path,
            &proto,
            remote_ip.as_deref(),
            final_rid.as_deref(),
            trace_id.as_deref(),
            span_id.as_deref(),
            res.status_code().as_u16(),
            latency_us,
        );
        Self::emit_line(self.sink.as_ref(), line);
        res
    }

    fn handle_async(&self, req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        let method = req.method().as_str().to_owned();
        let path = req.path().to_owned();
        let proto = req.version().as_str().to_owned();
        let remote_ip = req.remote_addr().map(|a| a.ip().to_string());
        let request_id = req
            .extensions()
            .get::<RequestIdValue>()
            .map(|v| v.0.clone())
            .or_else(|| req.header("x-request-id").map(ToOwned::to_owned));
        let trace = req
            .extensions()
            .get::<TraceSpan>()
            .map(|s| (s.trace_id.clone(), s.span_id.clone()));
        let sink = self.sink.clone();
        let start = Instant::now();
        Box::pin(async move {
            let res = next.run(req).await;
            let latency_us = start.elapsed().as_micros() as u64;
            let final_rid =
                request_id.or_else(|| res.headers().get("x-request-id").map(ToOwned::to_owned));
            let (trace_id, span_id) = match trace {
                Some((t, s)) => (Some(t), Some(s)),
                None => res
                    .headers()
                    .get("traceparent")
                    .and_then(parse_traceparent)
                    .map_or((None, None), |(t, s, _)| (Some(t), Some(s))),
            };
            let line = Self::format_entry(
                &method,
                &path,
                &proto,
                remote_ip.as_deref(),
                final_rid.as_deref(),
                trace_id.as_deref(),
                span_id.as_deref(),
                res.status_code().as_u16(),
                latency_us,
            );
            Self::emit_line(sink.as_ref(), line);
            res
        })
    }
}

// ---------------------------------------------------------------------------
// W3C Trace Context (`traceparent` / `tracestate`) distributed tracing middleware
// ---------------------------------------------------------------------------

/// Active W3C Trace Context span attached to `Request::extensions()` by [`TraceContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceSpan {
    /// 32-character lowercase hex W3C trace ID (128-bit, non-zero).
    pub trace_id: String,
    /// 16-character lowercase hex W3C span ID created for this request (64-bit, non-zero).
    pub span_id: String,
    /// Optional 16-character lowercase hex upstream parent span ID from incoming `traceparent`.
    pub parent_id: Option<String>,
    /// 8-bit W3C trace-flags (bit 0 = sampled, e.g. `0x01`).
    pub trace_flags: u8,
    /// Optional incoming W3C `tracestate` header value.
    pub tracestate: Option<String>,
}

impl TraceSpan {
    /// Formats this span as a W3C `traceparent` header value (`00-<trace_id>-<span_id>-<flags>`).
    pub fn traceparent(&self) -> String {
        format!(
            "00-{}-{}-{:02x}",
            self.trace_id, self.span_id, self.trace_flags
        )
    }
}

/// Parses a W3C `traceparent` header (`version-trace_id-parent_id-flags`) strictly per the
/// W3C Trace Context Level 1 specification, returning `(trace_id, parent_id, trace_flags)`.
pub fn parse_traceparent(raw: &str) -> Option<(String, String, u8)> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags_hex = parts.next()?;
    // Version `00` allows exactly 4 fields; higher non-`ff` versions allow trailing fields.
    if version.len() != 2 || !version.bytes().all(is_lower_hex) || version == "ff" {
        return None;
    }
    if version == "00" && parts.next().is_some() {
        return None;
    }
    if trace_id.len() != 32
        || !trace_id.bytes().all(is_lower_hex)
        || trace_id.bytes().all(|b| b == b'0')
    {
        return None;
    }
    if parent_id.len() != 16
        || !parent_id.bytes().all(is_lower_hex)
        || parent_id.bytes().all(|b| b == b'0')
    {
        return None;
    }
    if flags_hex.len() != 2 || !flags_hex.bytes().all(is_lower_hex) {
        return None;
    }
    let flags = u8::from_str_radix(flags_hex, 16).ok()?;
    Some((trace_id.to_owned(), parent_id.to_owned(), flags))
}

#[inline]
fn is_lower_hex(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'a'..=b'f')
}

fn next_trace_u64() -> u64 {
    static TRACE_SEQ: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9_7F4A_7C15);
    let seq = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut x = nanos ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    if x == 0 {
        1
    } else {
        x
    }
}

/// Completed trace span queued for OTLP/HTTP export.
#[derive(Debug, Clone)]
pub struct ExportedSpan {
    pub trace_id: String,
    pub span_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub method: String,
    pub path: String,
    pub status_code: u16,
    pub start_unix_nanos: u128,
    pub end_unix_nanos: u128,
}

#[cfg(feature = "otlp")]
struct OtlpInner {
    endpoint: String,
    service_name: String,
    headers: Vec<(String, String)>,
    batch_size: usize,
    max_queue: usize,
    client: Client,
    queue: Mutex<Vec<ExportedSpan>>,
}

/// Experimental OpenTelemetry OTLP/HTTP JSON (`v1/traces`) async batch span exporter.
///
/// Batches spans recorded by [`TraceContext::with_otlp_exporter`] and ships them asynchronously
/// over HTTP/HTTPS (`application/json`) without ever blocking worker threads.
///
/// Requires the `otlp` Cargo feature.
#[cfg(feature = "otlp")]
#[derive(Clone)]
pub struct OtlpExporter {
    inner: Arc<OtlpInner>,
}

#[cfg(feature = "otlp")]
impl std::fmt::Debug for OtlpExporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtlpExporter")
            .field("endpoint", &self.inner.endpoint)
            .field("service_name", &self.inner.service_name)
            .finish()
    }
}

#[cfg(feature = "otlp")]
impl OtlpExporter {
    /// Creates an OTLP/HTTP exporter targeting `endpoint` (e.g. `"http://127.0.0.1:4318/v1/traces"`)
    /// and spawns a lightweight background flush task (automatically stops once all clones drop).
    pub fn new(endpoint: impl Into<String>, service_name: impl Into<String>) -> Self {
        Self::with_options(
            endpoint,
            service_name,
            64,
            Duration::from_millis(250),
            ClientConfig::default(),
            Vec::new(),
        )
    }

    /// Creates an OTLP/HTTP exporter with custom batch size, flush interval, HTTP client config,
    /// and extra headers (such as API tokens).
    pub fn with_options(
        endpoint: impl Into<String>,
        service_name: impl Into<String>,
        batch_size: usize,
        flush_interval: Duration,
        client_config: ClientConfig,
        headers: Vec<(String, String)>,
    ) -> Self {
        let inner = Arc::new(OtlpInner {
            endpoint: endpoint.into(),
            service_name: service_name.into(),
            headers,
            batch_size: batch_size.max(1),
            max_queue: batch_size.max(1).saturating_mul(16).max(1024),
            client: Client::with_config(client_config),
            queue: Mutex::new(Vec::with_capacity(batch_size.min(128))),
        });
        let weak = Arc::downgrade(&inner);
        let interval = flush_interval.max(Duration::from_millis(25));
        spawn(async move {
            while let Some(strong) = weak.upgrade() {
                let exporter = OtlpExporter { inner: strong };
                let _ = exporter.flush().await;
                drop(exporter);
                sleep(interval).await;
            }
        });
        Self { inner }
    }

    /// Enqueues one completed span non-blockingly, dropping oldest spans if the queue is saturated.
    pub fn record(&self, span: ExportedSpan) {
        let should_flush = {
            let mut q = self.inner.queue.lock().unwrap_or_else(|e| e.into_inner());
            if q.len() >= self.inner.max_queue {
                let drop_n = q.len() / 2;
                q.drain(..drop_n);
            }
            q.push(span);
            q.len() >= self.inner.batch_size
        };
        if should_flush {
            let exp = self.clone();
            spawn(async move {
                let _ = exp.flush().await;
            });
        }
    }

    /// Returns the number of buffered spans awaiting export.
    pub fn queued_len(&self) -> usize {
        self.inner
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Encodes `spans` into the OpenTelemetry OTLP/HTTP JSON `ExportTraceServiceRequest` schema.
    pub fn encode_otlp_json(&self, spans: &[ExportedSpan]) -> String {
        let span_vals: Vec<JsonValue> = spans
            .iter()
            .map(|s| {
                let mut attrs = vec![
                    JsonObject::new()
                        .field("key", "http.request.method")
                        .field(
                            "value",
                            JsonObject::new().field("stringValue", s.method.as_str()),
                        )
                        .build(),
                    JsonObject::new()
                        .field("key", "url.path")
                        .field(
                            "value",
                            JsonObject::new().field("stringValue", s.path.as_str()),
                        )
                        .build(),
                    JsonObject::new()
                        .field("key", "http.response.status_code")
                        .field(
                            "value",
                            JsonObject::new().field("intValue", s.status_code.to_string()),
                        )
                        .build(),
                ];
                let status_code = if s.status_code >= 500 { 2 } else { 1 }; // OTLP ERROR=2, OK=1
                let mut obj = JsonObject::new()
                    .field("traceId", s.trace_id.as_str())
                    .field("spanId", s.span_id.as_str())
                    .field("name", s.name.as_str())
                    .field("kind", 2) // SPAN_KIND_SERVER
                    .field("startTimeUnixNano", s.start_unix_nanos.to_string())
                    .field("endTimeUnixNano", s.end_unix_nanos.to_string())
                    .field("attributes", std::mem::take(&mut attrs))
                    .field("status", JsonObject::new().field("code", status_code));
                if let Some(ref pid) = s.parent_id {
                    obj = obj.field("parentSpanId", pid.as_str());
                }
                obj.build()
            })
            .collect();

        let resource = JsonObject::new().field(
            "attributes",
            vec![JsonObject::new()
                .field("key", "service.name")
                .field(
                    "value",
                    JsonObject::new().field("stringValue", self.inner.service_name.as_str()),
                )
                .build()],
        );
        let scope_span = JsonObject::new()
            .field("scope", JsonObject::new().field("name", "ferro-http"))
            .field("spans", span_vals);
        JsonObject::new()
            .field(
                "resourceSpans",
                vec![JsonObject::new()
                    .field("resource", resource)
                    .field("scopeSpans", vec![scope_span.build()])
                    .build()],
            )
            .build()
            .to_json_string()
    }

    /// Immediately flushes all queued spans to the OTLP/HTTP endpoint, returning the span count sent.
    pub async fn flush(&self) -> FerroResult<usize> {
        let batch: Vec<ExportedSpan> = {
            let mut q = self.inner.queue.lock().unwrap_or_else(|e| e.into_inner());
            if q.is_empty() {
                return Ok(0);
            }
            std::mem::take(&mut *q)
        };
        let count = batch.len();
        let payload = self.encode_otlp_json(&batch);
        let mut req = self
            .inner
            .client
            .post(&self.inner.endpoint)
            .set_header("Content-Type", "application/json")
            .timeout(Duration::from_secs(5))
            .body(payload.into_bytes());
        for (k, v) in &self.inner.headers {
            req = req.header(k.clone(), v.clone());
        }
        let _ = req.send().await?;
        Ok(count)
    }
}

#[cfg(feature = "otlp")]
fn unix_nanos_now() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// W3C Trace Context (`traceparent` / `tracestate`) distributed-tracing middleware.
///
/// Propagates valid incoming `traceparent` trace IDs (or mints a new 128-bit trace ID), creates
/// a fresh 64-bit `span_id`, stores [`TraceSpan`] in `Request::extensions()`, and sets
/// `traceparent` (plus echoed `tracestate`) on responses. Integrates automatically with
/// [`StructuredLogger`] (and optional `OtlpExporter` when the `otlp` feature is enabled).
#[derive(Debug, Clone)]
pub struct TraceContext {
    sampled_by_default: bool,
    #[cfg(feature = "otlp")]
    otlp: Option<OtlpExporter>,
}

impl Default for TraceContext {
    fn default() -> Self {
        Self::new()
    }
}

impl TraceContext {
    pub fn new() -> Self {
        Self {
            sampled_by_default: true,
            #[cfg(feature = "otlp")]
            otlp: None,
        }
    }

    pub fn sampled_by_default(mut self, sampled: bool) -> Self {
        self.sampled_by_default = sampled;
        self
    }

    /// Attaches an async [`OtlpExporter`] so every sampled span is exported to an OTLP/HTTP collector.
    #[cfg(feature = "otlp")]
    pub fn with_otlp_exporter(mut self, exporter: OtlpExporter) -> Self {
        self.otlp = Some(exporter);
        self
    }

    fn resolve_span(&self, req: &Request) -> TraceSpan {
        let span_id = format!("{:016x}", next_trace_u64());
        let tracestate = req
            .header("tracestate")
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 512)
            .map(ToOwned::to_owned);

        if let Some((trace_id, parent_id, trace_flags)) =
            req.header("traceparent").and_then(parse_traceparent)
        {
            TraceSpan {
                trace_id,
                span_id,
                parent_id: Some(parent_id),
                trace_flags,
                tracestate,
            }
        } else {
            let hi = next_trace_u64();
            let lo = next_trace_u64();
            TraceSpan {
                trace_id: format!("{hi:016x}{lo:016x}"),
                span_id,
                parent_id: None,
                trace_flags: u8::from(self.sampled_by_default),
                tracestate: None,
            }
        }
    }
}

impl Middleware for TraceContext {
    fn handle(&self, mut req: Request, next: Next<'_>) -> Response {
        let span = self.resolve_span(&req);
        let tp = span.traceparent();
        let ts = span.tracestate.clone();
        #[cfg(feature = "otlp")]
        let sampled_meta = if self.otlp.is_some() && (span.trace_flags & 1) != 0 {
            Some((
                span.trace_id.clone(),
                span.span_id.clone(),
                span.parent_id.clone(),
                req.method().as_str().to_owned(),
                req.path().to_owned(),
                unix_nanos_now(),
            ))
        } else {
            None
        };
        req.extensions_mut().insert(span);
        let mut resp = next.run(req).set_header("traceparent", tp);
        if let Some(state) = ts {
            resp = resp.set_header("tracestate", state);
        }
        #[cfg(feature = "otlp")]
        if let (Some(exp), Some((trace_id, span_id, parent_id, method, path, start_ns))) =
            (&self.otlp, sampled_meta)
        {
            exp.record(ExportedSpan {
                trace_id,
                span_id,
                parent_id,
                name: format!("{method} {path}"),
                method,
                path,
                status_code: resp.status_code().as_u16(),
                start_unix_nanos: start_ns,
                end_unix_nanos: unix_nanos_now(),
            });
        }
        resp
    }

    fn handle_async(&self, mut req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        let span = self.resolve_span(&req);
        let tp = span.traceparent();
        let ts = span.tracestate.clone();
        #[cfg(feature = "otlp")]
        let otlp = self.otlp.clone();
        #[cfg(feature = "otlp")]
        let sampled_meta = if otlp.is_some() && (span.trace_flags & 1) != 0 {
            Some((
                span.trace_id.clone(),
                span.span_id.clone(),
                span.parent_id.clone(),
                req.method().as_str().to_owned(),
                req.path().to_owned(),
                unix_nanos_now(),
            ))
        } else {
            None
        };
        req.extensions_mut().insert(span);
        Box::pin(async move {
            let mut resp = next.run(req).await.set_header("traceparent", tp);
            if let Some(state) = ts {
                resp = resp.set_header("tracestate", state);
            }
            #[cfg(feature = "otlp")]
            if let (Some(exp), Some((trace_id, span_id, parent_id, method, path, start_ns))) =
                (otlp, sampled_meta)
            {
                exp.record(ExportedSpan {
                    trace_id,
                    span_id,
                    parent_id,
                    name: format!("{method} {path}"),
                    method,
                    path,
                    status_code: resp.status_code().as_u16(),
                    start_unix_nanos: start_ns,
                    end_unix_nanos: unix_nanos_now(),
                });
            }
            resp
        })
    }
}
