use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::async_rt::BoxFuture;
use crate::http::{Request, Response};
use crate::routing::{AsyncNext, Handler, Middleware, Next};

/// High-resolution latency histogram bucket upper bounds in microseconds:
/// 250us, 500us, 1ms, 2.5ms, 5ms, 10ms, 25ms, 50ms, 100ms, 250ms, 500ms, 2s.
const BUCKET_BOUNDS_US: [u64; 12] = [
    250, 500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 2_000_000,
];
const BUCKET_LABELS_SEC: [&str; 12] = [
    "0.00025", "0.0005", "0.001", "0.0025", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5",
    "2",
];

struct MetricsInner {
    requests_total: AtomicU64,
    in_flight: AtomicU64,
    status_1xx: AtomicU64,
    status_2xx: AtomicU64,
    status_3xx: AtomicU64,
    status_4xx: AtomicU64,
    status_5xx: AtomicU64,
    bytes_sent_total: AtomicU64,
    latency_sum_us: AtomicU64,
    /// Non-cumulative per-bucket counts (12 bounded buckets + 1 overflow bucket for `+Inf`).
    latency_buckets: [AtomicU64; 13],
}

impl MetricsInner {
    fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            status_1xx: AtomicU64::new(0),
            status_2xx: AtomicU64::new(0),
            status_3xx: AtomicU64::new(0),
            status_4xx: AtomicU64::new(0),
            status_5xx: AtomicU64::new(0),
            bytes_sent_total: AtomicU64::new(0),
            latency_sum_us: AtomicU64::new(0),
            latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    fn record_response(&self, status: u16, bytes: u64, elapsed_us: u64) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        match status {
            100..=199 => self.status_1xx.fetch_add(1, Ordering::Relaxed),
            200..=299 => self.status_2xx.fetch_add(1, Ordering::Relaxed),
            300..=399 => self.status_3xx.fetch_add(1, Ordering::Relaxed),
            400..=499 => self.status_4xx.fetch_add(1, Ordering::Relaxed),
            _ => self.status_5xx.fetch_add(1, Ordering::Relaxed),
        };
        if bytes > 0 {
            self.bytes_sent_total.fetch_add(bytes, Ordering::Relaxed);
        }
        self.latency_sum_us.fetch_add(elapsed_us, Ordering::Relaxed);
        let idx = BUCKET_BOUNDS_US
            .iter()
            .position(|&bound| elapsed_us <= bound)
            .unwrap_or(BUCKET_BOUNDS_US.len());
        self.latency_buckets[idx].fetch_add(1, Ordering::Relaxed);
    }
}

struct InFlightGuard {
    inner: Arc<MetricsInner>,
}

impl InFlightGuard {
    fn enter(inner: Arc<MetricsInner>) -> Self {
        inner.in_flight.fetch_add(1, Ordering::Relaxed);
        Self { inner }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.inner.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Point-in-time snapshot of [`Metrics`] counters and cumulative latency histogram buckets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub requests_total: u64,
    pub in_flight: u64,
    pub status_1xx: u64,
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub bytes_sent_total: u64,
    pub latency_sum_us: u64,
    /// Cumulative `(upper_bound_us, count)` histogram pairs (final entry has `upper_bound_us == u64::MAX` for `+Inf`).
    pub latency_buckets: Vec<(u64, u64)>,
}

impl MetricsSnapshot {
    /// Estimates a latency quantile (e.g. `0.50`, `0.95`, `0.99`) in microseconds from the histogram buckets.
    pub fn estimate_quantile_us(&self, q: f64) -> u64 {
        let total = self.latency_buckets.last().map(|&(_, c)| c).unwrap_or(0);
        if total == 0 {
            return 0;
        }
        let target = ((total as f64) * q.clamp(0.0, 1.0)).ceil() as u64;
        for &(bound, cum) in &self.latency_buckets {
            if cum >= target {
                return if bound == u64::MAX {
                    *BUCKET_BOUNDS_US.last().unwrap_or(&2_000_000)
                } else {
                    bound
                };
            }
        }
        *BUCKET_BOUNDS_US.last().unwrap_or(&2_000_000)
    }
}

/// Lock-free atomic HTTP observability middleware + Prometheus `/metrics` endpoint exporter.
#[derive(Clone)]
pub struct Metrics {
    inner: Arc<MetricsInner>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(MetricsInner::new()),
        }
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let mut buckets = Vec::with_capacity(BUCKET_BOUNDS_US.len() + 1);
        let mut cumulative = 0u64;
        for (i, &bound) in BUCKET_BOUNDS_US.iter().enumerate() {
            cumulative += self.inner.latency_buckets[i].load(Ordering::Relaxed);
            buckets.push((bound, cumulative));
        }
        cumulative += self.inner.latency_buckets[BUCKET_BOUNDS_US.len()].load(Ordering::Relaxed);
        buckets.push((u64::MAX, cumulative));

        MetricsSnapshot {
            requests_total: self.inner.requests_total.load(Ordering::Relaxed),
            in_flight: self.inner.in_flight.load(Ordering::Relaxed),
            status_1xx: self.inner.status_1xx.load(Ordering::Relaxed),
            status_2xx: self.inner.status_2xx.load(Ordering::Relaxed),
            status_3xx: self.inner.status_3xx.load(Ordering::Relaxed),
            status_4xx: self.inner.status_4xx.load(Ordering::Relaxed),
            status_5xx: self.inner.status_5xx.load(Ordering::Relaxed),
            bytes_sent_total: self.inner.bytes_sent_total.load(Ordering::Relaxed),
            latency_sum_us: self.inner.latency_sum_us.load(Ordering::Relaxed),
            latency_buckets: buckets,
        }
    }

    /// Renders all metrics in Prometheus text exposition format (`0.0.4`).
    pub fn prometheus_text(&self) -> String {
        let snap = self.snapshot();
        let mut out = String::with_capacity(1024);

        let _ = writeln!(
            out,
            "# HELP ferro_http_requests_total Total number of HTTP responses sent."
        );
        let _ = writeln!(out, "# TYPE ferro_http_requests_total counter");
        let _ = writeln!(out, "ferro_http_requests_total {}", snap.requests_total);

        let _ = writeln!(
            out,
            "# HELP ferro_http_requests_in_flight Currently executing HTTP requests."
        );
        let _ = writeln!(out, "# TYPE ferro_http_requests_in_flight gauge");
        let _ = writeln!(out, "ferro_http_requests_in_flight {}", snap.in_flight);

        let _ = writeln!(
            out,
            "# HELP ferro_http_responses_total HTTP responses grouped by status class."
        );
        let _ = writeln!(out, "# TYPE ferro_http_responses_total counter");
        let _ = writeln!(
            out,
            "ferro_http_responses_total{{class=\"1xx\"}} {}",
            snap.status_1xx
        );
        let _ = writeln!(
            out,
            "ferro_http_responses_total{{class=\"2xx\"}} {}",
            snap.status_2xx
        );
        let _ = writeln!(
            out,
            "ferro_http_responses_total{{class=\"3xx\"}} {}",
            snap.status_3xx
        );
        let _ = writeln!(
            out,
            "ferro_http_responses_total{{class=\"4xx\"}} {}",
            snap.status_4xx
        );
        let _ = writeln!(
            out,
            "ferro_http_responses_total{{class=\"5xx\"}} {}",
            snap.status_5xx
        );

        let _ = writeln!(
            out,
            "# HELP ferro_http_response_bytes_total Total known response body bytes sent."
        );
        let _ = writeln!(out, "# TYPE ferro_http_response_bytes_total counter");
        let _ = writeln!(
            out,
            "ferro_http_response_bytes_total {}",
            snap.bytes_sent_total
        );

        let _ = writeln!(
            out,
            "# HELP ferro_http_request_duration_seconds HTTP request latency histogram in seconds."
        );
        let _ = writeln!(out, "# TYPE ferro_http_request_duration_seconds histogram");
        let mut cumulative = 0u64;
        for (i, label) in BUCKET_LABELS_SEC.iter().enumerate() {
            cumulative += self.inner.latency_buckets[i].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "ferro_http_request_duration_seconds_bucket{{le=\"{label}\"}} {cumulative}"
            );
        }
        cumulative += self.inner.latency_buckets[BUCKET_BOUNDS_US.len()].load(Ordering::Relaxed);
        let _ = writeln!(
            out,
            "ferro_http_request_duration_seconds_bucket{{le=\"+Inf\"}} {cumulative}"
        );
        let sum_secs = (snap.latency_sum_us as f64) / 1_000_000.0;
        let _ = writeln!(
            out,
            "ferro_http_request_duration_seconds_sum {sum_secs:.6}"
        );
        let _ = writeln!(
            out,
            "ferro_http_request_duration_seconds_count {cumulative}"
        );

        out
    }

    /// Builds a `200 OK` Prometheus exposition [`Response`] (`text/plain; version=0.0.4`).
    pub fn prometheus_response(&self) -> Response {
        Response::ok()
            .set_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            .bytes(self.prometheus_text().into_bytes())
    }

    /// Returns a [`Handler`] suitable for mounting on `/metrics` via `route_handler`.
    pub fn handler(&self) -> MetricsHandler {
        MetricsHandler {
            metrics: self.clone(),
        }
    }
}

/// Prometheus `/metrics` exposition endpoint handler produced by [`Metrics::handler`].
#[derive(Clone)]
pub struct MetricsHandler {
    metrics: Metrics,
}

impl Handler for MetricsHandler {
    fn call(&self, _req: Request) -> Response {
        self.metrics.prometheus_response()
    }
}

impl Middleware for Metrics {
    fn handle(&self, req: Request, next: Next<'_>) -> Response {
        let _guard = InFlightGuard::enter(Arc::clone(&self.inner));
        let start = Instant::now();
        let resp = next.run(req);
        let elapsed_us = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        let bytes = resp.body().known_len().unwrap_or(0);
        self.inner
            .record_response(resp.status_code().as_u16(), bytes, elapsed_us);
        resp
    }

    fn handle_async(&self, req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let _guard = InFlightGuard::enter(Arc::clone(&inner));
            let start = Instant::now();
            let resp = next.run(req).await;
            let elapsed_us = start.elapsed().as_micros().min(u64::MAX as u128) as u64;
            let bytes = resp.body().known_len().unwrap_or(0);
            inner.record_response(resp.status_code().as_u16(), bytes, elapsed_us);
            resp
        })
    }
}
