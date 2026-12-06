use std::collections::VecDeque;
use std::future::{poll_fn, Future};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use crate::async_rt::{async_channel, sleep, spawn, AsyncSender, BoxFuture};
use crate::client::ws::{WsBridgeMsg, WsClient, WsClientConfig};
use crate::client::{Client, ClientConfig, StreamingClientResponse};
use crate::http::{BodyStream, HeaderMap, Method, Request, Response, StatusCode, StreamPoll};
use crate::protocol::http1::serialize::push_u64;
use crate::protocol::ws::{WsAccept, WsConn, WsHandler, WsMessage};
use crate::routing::{BodySink, BodySinkFinish, Handler};

const PROXY_FAST_BUFFER_LIMIT: usize = 64 * 1024;
const PROXY_STREAM_QUEUE_CAP: usize = 32;
const DEFAULT_UNHEALTHY_COOLDOWN: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct ParsedUpstreamUrl {
    base: String,
    h2c: bool,
    is_https: bool,
    host_header: String,
    base_path: String,
    direct_addr: Option<SocketAddr>,
}

impl ParsedUpstreamUrl {
    fn parse(raw: String) -> Self {
        let trimmed = raw.trim_end_matches('/');
        let (base, h2c, is_https, rest) = if let Some(r) = trimmed.strip_prefix("h2c://") {
            (format!("http://{r}"), true, false, r)
        } else if let Some(r) = trimmed.strip_prefix("https://") {
            (trimmed.to_owned(), false, true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (trimmed.to_owned(), false, false, r)
        } else {
            return Self {
                base: trimmed.to_owned(),
                h2c: false,
                is_https: false,
                host_header: String::new(),
                base_path: String::new(),
                direct_addr: None,
            };
        };

        let auth_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let tail = &rest[auth_end..];
        let base_path = if tail.starts_with('/') {
            tail.trim_end_matches('/').to_owned()
        } else {
            String::new()
        };
        let default_port = if is_https { 443u16 } else { 80u16 };

        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            if let Some(close) = stripped.find(']') {
                let h = &stripped[..close];
                let after = &stripped[close + 1..];
                let p = after
                    .strip_prefix(':')
                    .and_then(|ps| ps.parse::<u16>().ok())
                    .unwrap_or(default_port);
                (h, p)
            } else {
                (authority, default_port)
            }
        } else if let Some((h, ps)) = authority.rsplit_once(':') {
            if let Ok(p) = ps.parse::<u16>() {
                (h, p)
            } else {
                (authority, default_port)
            }
        } else {
            (authority, default_port)
        };

        let is_default = (!is_https && port == 80) || (is_https && port == 443);
        let is_v6 = host.contains(':');
        let host_header = match (is_v6, is_default) {
            (true, true) => format!("[{host}]"),
            (true, false) => format!("[{host}]:{port}"),
            (false, true) => host.to_owned(),
            (false, false) => format!("{host}:{port}"),
        };
        let direct_addr = host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, port));

        Self {
            base,
            h2c,
            is_https,
            host_header,
            base_path,
            direct_addr,
        }
    }
}

#[derive(Clone)]
enum UpstreamTarget {
    Url(ParsedUpstreamUrl),
    Unix(PathBuf),
}

impl UpstreamTarget {
    fn from_url(raw: String) -> Self {
        Self::Url(ParsedUpstreamUrl::parse(raw))
    }
}

/// Upstream load-balancing policy for [`ReverseProxy::pool`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum LoadBalance {
    /// Uniform round-robin across healthy upstreams (default).
    #[default]
    RoundRobin,
    /// Smooth weighted round-robin; `weights[i]` is the relative weight of upstream `i` (0 skips).
    Weighted(Vec<usize>),
    /// Deterministic FNV-1a consistent hashing keyed by an optional request header
    /// (falling back to request path + client IP when `header` is `None` or absent).
    ConsistentHash { header: Option<String> },
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Builds a smooth interleaved weighted schedule (Nginx smooth WRR) so weights like `[3, 1]`
/// yield `[0, 0, 1, 0]` rather than clumping consecutive hits on one backend.
fn build_smooth_weighted_schedule(n: usize, weights: &[usize]) -> Vec<usize> {
    if n == 0 {
        return Vec::new();
    }
    let eff: Vec<isize> = (0..n)
        .map(|i| weights.get(i).copied().unwrap_or(1).min(64) as isize)
        .collect();
    let total: isize = eff.iter().sum();
    if total <= 0 {
        return (0..n).collect();
    }
    let mut cur = vec![0isize; n];
    let mut out = Vec::with_capacity(total as usize);
    for _ in 0..total {
        let mut best_idx = 0usize;
        let mut best_val = isize::MIN;
        for i in 0..n {
            if eff[i] == 0 {
                continue;
            }
            cur[i] += eff[i];
            if cur[i] > best_val {
                best_val = cur[i];
                best_idx = i;
            }
        }
        cur[best_idx] -= total;
        out.push(best_idx);
    }
    out
}

struct UpstreamNode {
    target: UpstreamTarget,
    unhealthy_until_ms: AtomicU64,
    consecutive_failures: AtomicUsize,
}

pub(crate) struct UpstreamPool {
    nodes: Vec<UpstreamNode>,
    cursor: AtomicUsize,
    epoch: Instant,
    cooldown_ms: u64,
    max_retries: usize,
    outlier_threshold: usize,
    load_balance: LoadBalance,
    weighted_schedule: Vec<usize>,
}

/// Metadata returned by [`ReverseProxy::prepare_fast_http1`] for the same-worker `io_uring` fast path.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct FastProxyPlan {
    pub(crate) pool: Arc<UpstreamPool>,
    pub(crate) node_idx: usize,
    pub(crate) addr: SocketAddr,
    pub(crate) timeout: Duration,
    pub(crate) is_head: bool,
}

impl UpstreamPool {
    fn single(target: UpstreamTarget) -> Self {
        Self {
            nodes: vec![UpstreamNode {
                target,
                unhealthy_until_ms: AtomicU64::new(0),
                consecutive_failures: AtomicUsize::new(0),
            }],
            cursor: AtomicUsize::new(0),
            epoch: Instant::now(),
            cooldown_ms: DEFAULT_UNHEALTHY_COOLDOWN.as_millis() as u64,
            max_retries: 0,
            outlier_threshold: 1,
            load_balance: LoadBalance::RoundRobin,
            weighted_schedule: Vec::new(),
        }
    }

    fn many(targets: Vec<UpstreamTarget>) -> Self {
        let retries = targets.len().saturating_sub(1);
        let nodes = targets
            .into_iter()
            .map(|target| UpstreamNode {
                target,
                unhealthy_until_ms: AtomicU64::new(0),
                consecutive_failures: AtomicUsize::new(0),
            })
            .collect();
        Self {
            nodes,
            cursor: AtomicUsize::new(0),
            epoch: Instant::now(),
            cooldown_ms: DEFAULT_UNHEALTHY_COOLDOWN.as_millis() as u64,
            max_retries: retries,
            outlier_threshold: 1,
            load_balance: LoadBalance::RoundRobin,
            weighted_schedule: Vec::new(),
        }
    }

    fn clone_config_with_targets(&self) -> Self {
        let nodes = self
            .nodes
            .iter()
            .map(|n| UpstreamNode {
                target: n.target.clone(),
                unhealthy_until_ms: AtomicU64::new(0),
                consecutive_failures: AtomicUsize::new(0),
            })
            .collect();
        Self {
            nodes,
            cursor: AtomicUsize::new(0),
            epoch: Instant::now(),
            cooldown_ms: self.cooldown_ms,
            max_retries: self.max_retries,
            outlier_threshold: self.outlier_threshold,
            load_balance: self.load_balance.clone(),
            weighted_schedule: self.weighted_schedule.clone(),
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64 + 1
    }

    fn mark_unhealthy(&self, idx: usize) {
        if let Some(node) = self.nodes.get(idx) {
            let until = self.now_ms().saturating_add(self.cooldown_ms);
            node.unhealthy_until_ms.store(until, Ordering::Relaxed);
        }
    }

    /// Records a passive request failure and trips the outlier circuit breaker once
    /// `consecutive_failures >= outlier_threshold`.
    pub(crate) fn record_failure(&self, idx: usize) {
        if let Some(node) = self.nodes.get(idx) {
            let fails = node.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
            if fails >= self.outlier_threshold.max(1) {
                node.consecutive_failures.store(0, Ordering::Relaxed);
                let until = self.now_ms().saturating_add(self.cooldown_ms);
                node.unhealthy_until_ms.store(until, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn mark_healthy(&self, idx: usize) {
        if let Some(node) = self.nodes.get(idx) {
            if node.consecutive_failures.load(Ordering::Relaxed) != 0 {
                node.consecutive_failures.store(0, Ordering::Relaxed);
            }
            if node.unhealthy_until_ms.load(Ordering::Relaxed) != 0 {
                node.unhealthy_until_ms.store(0, Ordering::Relaxed);
            }
        }
    }

    fn healthy_count(&self) -> usize {
        let now = self.now_ms();
        self.nodes
            .iter()
            .filter(|n| n.unhealthy_until_ms.load(Ordering::Relaxed) <= now)
            .count()
    }

    /// Selects up to `1 + max_retries` candidate upstream indices according to [`LoadBalance`],
    /// preferring healthy backends and falling back to all backends if every node is in cooldown.
    fn pick_candidates(&self, req: Option<&Request>) -> Vec<usize> {
        let n = self.nodes.len();
        if n == 0 {
            return Vec::new();
        }
        if n == 1 {
            return vec![0];
        }
        let start = match &self.load_balance {
            LoadBalance::RoundRobin => self.cursor.fetch_add(1, Ordering::Relaxed) % n,
            LoadBalance::Weighted(_) if !self.weighted_schedule.is_empty() => {
                let tick = self.cursor.fetch_add(1, Ordering::Relaxed);
                self.weighted_schedule[tick % self.weighted_schedule.len()]
            }
            LoadBalance::Weighted(_) => self.cursor.fetch_add(1, Ordering::Relaxed) % n,
            LoadBalance::ConsistentHash { header } => {
                let hash = if let Some(r) = req {
                    if let Some(h) = header.as_deref().and_then(|name| r.header(name)) {
                        fnv1a_64(h.as_bytes())
                    } else {
                        let mut key = r.path().to_owned();
                        if let Some(addr) = r.remote_addr() {
                            key.push('|');
                            key.push_str(&addr.ip().to_string());
                        }
                        fnv1a_64(key.as_bytes())
                    }
                } else {
                    self.cursor.fetch_add(1, Ordering::Relaxed) as u64
                };
                (hash as usize) % n
            }
        };
        let now = self.now_ms();
        let limit = (1 + self.max_retries).min(n);

        let mut healthy = Vec::with_capacity(limit);
        for offset in 0..n {
            let idx = (start + offset) % n;
            let until = self.nodes[idx].unhealthy_until_ms.load(Ordering::Relaxed);
            if until <= now {
                healthy.push(idx);
                if healthy.len() == limit {
                    return healthy;
                }
            }
        }
        if !healthy.is_empty() {
            return healthy;
        }
        (0..limit).map(|offset| (start + offset) % n).collect()
    }
}

/// Non-blocking, keep-alive pooled async reverse proxy handler with live HTTP streaming
/// (SSE / chunked / large bodies), bidirectional WebSocket (`ws://`/`wss://`) pass-through,
/// and optional multi-upstream round-robin load balancing with automatic circuit-breaker failover.
///
/// Forwards incoming requests to one or more HTTP, HTTPS, or Unix domain socket upstreams without
/// blocking any worker thread, stripping RFC 9110 §7.6.1 hop-by-hop headers and setting
/// `X-Forwarded-For` / `X-Forwarded-Proto`.
#[derive(Clone)]
pub struct ReverseProxy {
    pool: Arc<UpstreamPool>,
    strip_prefix: String,
    preserve_host: bool,
    http2_upstream: bool,
    stream_request_body: bool,
    max_request_body_bytes: Option<usize>,
    client_config: ClientConfig,
    client: Client,
}

impl ReverseProxy {
    /// Creates a reverse proxy targeting an HTTP, HTTPS, or `h2c://` base URL
    /// (e.g. `"http://127.0.0.1:9000"` or `"h2c://127.0.0.1:50051"`).
    pub fn new(upstream_base_url: impl Into<String>) -> Self {
        let target = UpstreamTarget::from_url(upstream_base_url.into());
        // Reverse proxies forward 3xx redirects and Content-Encoding untouched to the client.
        let cfg = ClientConfig {
            max_redirects: 0,
            auto_decompress: false,
            ..ClientConfig::default()
        };
        let client = Client::with_config(cfg.clone());
        Self {
            pool: Arc::new(UpstreamPool::single(target)),
            strip_prefix: String::new(),
            preserve_host: false,
            http2_upstream: false,
            stream_request_body: false,
            max_request_body_bytes: None,
            client_config: cfg,
            client,
        }
    }

    /// Creates a multi-upstream round-robin load-balanced reverse proxy with automatic failover
    /// and passive circuit-breaker cooldown when an upstream fails or returns 502/503/504.
    pub fn pool<I, S>(upstreams: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let targets: Vec<UpstreamTarget> = upstreams
            .into_iter()
            .map(|u| UpstreamTarget::from_url(u.into()))
            .collect();
        let cfg = ClientConfig {
            max_redirects: 0,
            auto_decompress: false,
            ..ClientConfig::default()
        };
        let client = Client::with_config(cfg.clone());
        Self {
            pool: Arc::new(UpstreamPool::many(targets)),
            strip_prefix: String::new(),
            preserve_host: false,
            http2_upstream: false,
            stream_request_body: false,
            max_request_body_bytes: None,
            client_config: cfg,
            client,
        }
    }

    /// Creates a reverse proxy targeting a local Unix Domain Socket (`AF_UNIX`) HTTP service.
    pub fn unix(socket_path: impl Into<PathBuf>) -> Self {
        let cfg = ClientConfig {
            max_redirects: 0,
            auto_decompress: false,
            ..ClientConfig::default()
        };
        let client = Client::with_config(cfg.clone());
        Self {
            pool: Arc::new(UpstreamPool::single(UpstreamTarget::Unix(
                socket_path.into(),
            ))),
            strip_prefix: String::new(),
            preserve_host: false,
            http2_upstream: false,
            stream_request_body: false,
            max_request_body_bytes: None,
            client_config: cfg,
            client,
        }
    }

    /// Forces multiplexed HTTP/2 (`h2` over TLS ALPN or `h2c` over plaintext) for all TCP upstreams
    /// (enabling gRPC / HTTP/2 trailer forwarding and single-connection upstream multiplexing).
    pub fn http2_upstream(mut self, enabled: bool) -> Self {
        self.http2_upstream = enabled;
        self
    }

    /// Enables true O(1)-RAM end-to-end streaming of inbound request uploads directly to the
    /// upstream without buffering the full request body in memory.
    pub fn stream_request_body(mut self, enabled: bool) -> Self {
        self.stream_request_body = enabled;
        self
    }

    /// Overrides the maximum accepted inbound request body size for this proxy route.
    pub fn max_request_body_bytes(mut self, max_bytes: usize) -> Self {
        self.max_request_body_bytes = Some(max_bytes);
        self
    }

    /// Starts a lightweight active background health-check loop that sends `GET <path>` to every
    /// upstream every `interval`, proactively marking nodes healthy (`2xx`/`3xx`) or unhealthy
    /// (error/`4xx`/`5xx`). Automatically stops when this `ReverseProxy` (and its clones) drops.
    pub fn health_check(self, path: impl Into<String>, interval: Duration) -> Self {
        let raw_path = path.into();
        let probe_path = if raw_path.starts_with('/') {
            raw_path
        } else {
            format!("/{raw_path}")
        };
        let probe_interval = interval.max(Duration::from_millis(25));
        let probe_timeout = probe_interval.min(Duration::from_secs(5));
        let weak_pool = Arc::downgrade(&self.pool);
        let client = self.client.clone();
        let force_h2 = self.http2_upstream;

        spawn(async move {
            while let Some(pool) = weak_pool.upgrade() {
                for (idx, node) in pool.nodes.iter().enumerate() {
                    let req = match &node.target {
                        UpstreamTarget::Url(u) => {
                            let r = client
                                .request(Method::Get, format!("{}{probe_path}", u.base))
                                .timeout(probe_timeout);
                            if force_h2 || u.h2c {
                                r.http2()
                            } else {
                                r
                            }
                        }
                        UpstreamTarget::Unix(sock) => client
                            .request_unix(sock.clone(), Method::Get, probe_path.clone())
                            .timeout(probe_timeout),
                    };
                    match req.send().await {
                        Ok(resp) if resp.status().as_u16() < 400 => pool.mark_healthy(idx),
                        _ => pool.mark_unhealthy(idx),
                    }
                }
                drop(pool);
                sleep(probe_interval).await;
            }
        });
        self
    }

    /// Returns the number of upstream nodes currently considered healthy.
    pub fn healthy_upstream_count(&self) -> usize {
        self.pool.healthy_count()
    }

    /// Sets how long an upstream marked unhealthy after a connection error or 502/503/504 stays
    /// skipped before receiving traffic again (default: 5 seconds).
    pub fn unhealthy_cooldown(mut self, cooldown: Duration) -> Self {
        let mut p = self.pool.clone_config_with_targets();
        p.cooldown_ms = cooldown.as_millis().max(1) as u64;
        self.pool = Arc::new(p);
        self
    }

    /// Sets the maximum number of failover attempts to other upstreams on failure.
    pub fn max_retries(mut self, retries: usize) -> Self {
        let mut p = self.pool.clone_config_with_targets();
        p.max_retries = retries;
        self.pool = Arc::new(p);
        self
    }

    /// Selects the upstream load-balancing algorithm (`RoundRobin`, `Weighted`, or `ConsistentHash`).
    pub fn load_balance(mut self, policy: LoadBalance) -> Self {
        let mut p = self.pool.clone_config_with_targets();
        let schedule = match &policy {
            LoadBalance::Weighted(w) => build_smooth_weighted_schedule(p.nodes.len(), w),
            _ => Vec::new(),
        };
        p.load_balance = policy;
        p.weighted_schedule = schedule;
        self.pool = Arc::new(p);
        self
    }

    /// Sets how many consecutive upstream errors / 502-504 responses are required before ejecting
    /// an upstream for [`Self::unhealthy_cooldown`] (default: `1`).
    pub fn outlier_threshold(mut self, consecutive_errors: usize) -> Self {
        let mut p = self.pool.clone_config_with_targets();
        p.outlier_threshold = consecutive_errors.max(1);
        self.pool = Arc::new(p);
        self
    }

    pub fn strip_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.strip_prefix = prefix.into().trim_end_matches('/').to_owned();
        self
    }

    pub fn preserve_host(mut self, preserve: bool) -> Self {
        self.preserve_host = preserve;
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.client_config.timeout = timeout;
        self.client = Client::with_config(self.client_config.clone());
        self
    }

    pub fn insecure_skip_verify(mut self, insecure: bool) -> Self {
        self.client_config.insecure_skip_verify = insecure;
        self.client = Client::with_config(self.client_config.clone());
        self
    }

    pub fn ca_pem(mut self, ca_pem: impl Into<PathBuf>) -> Self {
        self.client_config.ca_pem = Some(ca_pem.into());
        self.client = Client::with_config(self.client_config.clone());
        self
    }

    pub fn with_client(mut self, client: Client) -> Self {
        self.client = client;
        self
    }

    fn build_forward_path(&self, req: &Request) -> String {
        let orig_path = req.path();
        let stripped = if !self.strip_prefix.is_empty() {
            orig_path
                .strip_prefix(&self.strip_prefix)
                .unwrap_or(orig_path)
        } else {
            orig_path
        };
        let forward_path = if stripped.is_empty() {
            "/".to_owned()
        } else if stripped.starts_with('/') {
            stripped.to_owned()
        } else {
            format!("/{stripped}")
        };
        match req.query() {
            Some(q) => format!("{forward_path}?{q}"),
            None => forward_path,
        }
    }

    /// Attempts to format a direct same-worker HTTP/1.1 upstream request into `wire_out` with
    /// zero intermediate allocations. Returns `None` for HTTPS/H2/gRPC/Unix/multi-node-retry
    /// upstreams so those seamlessly use the general async `Client` path.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn prepare_fast_http1(
        &self,
        req: &Request,
        wire_out: &mut Vec<u8>,
    ) -> Option<FastProxyPlan> {
        if self.http2_upstream
            || self.stream_request_body
            || self.client_config.proxy_url.is_some()
            || self.client_config.cookie_jar.is_some()
            || self.client_config.retry_policy.is_some()
        {
            return None;
        }
        if self.pool.nodes.len() != 1 {
            return None;
        }
        let UpstreamTarget::Url(ref up) = self.pool.nodes[0].target else {
            return None;
        };
        if up.is_https || up.h2c {
            return None;
        }
        let addr = up.direct_addr?;

        if let Some(ct) = req.header("content-type") {
            if ct.len() >= 16 && ct[..16].eq_ignore_ascii_case("application/grpc") {
                return None;
            }
        }

        // Reject custom hop-by-hop headers (other than keep-alive/close) onto slow path or filter inline.
        let mut custom_conn_hops = false;
        if req.headers().contains("connection") {
            for v in req.headers().get_all("connection") {
                for tok in v.split(',') {
                    let t = tok.trim();
                    if !t.is_empty()
                        && !t.eq_ignore_ascii_case("keep-alive")
                        && !t.eq_ignore_ascii_case("close")
                    {
                        custom_conn_hops = true;
                        break;
                    }
                }
            }
        }

        let orig_path = req.path();
        let stripped = if !self.strip_prefix.is_empty() {
            orig_path
                .strip_prefix(&self.strip_prefix)
                .unwrap_or(orig_path)
        } else {
            orig_path
        };

        wire_out.clear();
        let body = req.body_bytes();
        wire_out.reserve(256 + body.len());

        wire_out.extend_from_slice(req.method().as_str().as_bytes());
        wire_out.push(b' ');
        if !up.base_path.is_empty() {
            wire_out.extend_from_slice(up.base_path.as_bytes());
        }
        if stripped.is_empty() {
            wire_out.push(b'/');
        } else if stripped.starts_with('/') {
            wire_out.extend_from_slice(stripped.as_bytes());
        } else {
            wire_out.push(b'/');
            wire_out.extend_from_slice(stripped.as_bytes());
        }
        if let Some(q) = req.query() {
            wire_out.push(b'?');
            wire_out.extend_from_slice(q.as_bytes());
        }
        wire_out.extend_from_slice(b" HTTP/1.1\r\n");

        let mut has_host = false;
        let mut has_ua = false;
        let mut prev_xff: Option<&str> = None;

        for (name, val) in req.headers().iter() {
            if is_hop_by_hop_ci(name)
                || name.eq_ignore_ascii_case("content-length")
                || name.eq_ignore_ascii_case("x-forwarded-proto")
            {
                continue;
            }
            if name.eq_ignore_ascii_case("x-forwarded-for") {
                prev_xff = Some(val);
                continue;
            }
            if custom_conn_hops && is_listed_in_connection(req.headers(), name) {
                continue;
            }
            if name.eq_ignore_ascii_case("host") {
                if !self.preserve_host {
                    continue;
                }
                has_host = true;
            } else if name.eq_ignore_ascii_case("user-agent") {
                has_ua = true;
            }
            wire_out.extend_from_slice(name.as_bytes());
            wire_out.extend_from_slice(b": ");
            wire_out.extend_from_slice(val.as_bytes());
            wire_out.extend_from_slice(b"\r\n");
        }

        if !has_host {
            wire_out.extend_from_slice(b"Host: ");
            wire_out.extend_from_slice(up.host_header.as_bytes());
            wire_out.extend_from_slice(b"\r\n");
        }
        if !has_ua && !self.client_config.user_agent.is_empty() {
            wire_out.extend_from_slice(b"User-Agent: ");
            wire_out.extend_from_slice(self.client_config.user_agent.as_bytes());
            wire_out.extend_from_slice(b"\r\n");
        }
        if let Some(remote) = req.remote_addr() {
            wire_out.extend_from_slice(b"X-Forwarded-For: ");
            if let Some(prev) = prev_xff {
                wire_out.extend_from_slice(prev.as_bytes());
                wire_out.extend_from_slice(b", ");
            }
            let _ = write!(wire_out, "{}\r\n", remote.ip());
        } else if let Some(prev) = prev_xff {
            wire_out.extend_from_slice(b"X-Forwarded-For: ");
            wire_out.extend_from_slice(prev.as_bytes());
            wire_out.extend_from_slice(b"\r\n");
        }
        if req.is_tls() {
            wire_out.extend_from_slice(b"X-Forwarded-Proto: https\r\n");
        } else {
            wire_out.extend_from_slice(b"X-Forwarded-Proto: http\r\n");
        }
        wire_out.extend_from_slice(b"Connection: keep-alive\r\n");
        if !body.is_empty() || matches!(req.method(), Method::Post | Method::Put | Method::Patch) {
            wire_out.extend_from_slice(b"Content-Length: ");
            push_u64(body.len() as u64, wire_out);
            wire_out.extend_from_slice(b"\r\n");
        }
        wire_out.extend_from_slice(b"\r\n");
        if !body.is_empty() {
            wire_out.extend_from_slice(body);
        }

        Some(FastProxyPlan {
            pool: Arc::clone(&self.pool),
            node_idx: 0,
            addr,
            timeout: self.client_config.timeout,
            is_head: *req.method() == Method::Head,
        })
    }
}

fn target_to_ws(target: &UpstreamTarget, path_and_query: &str) -> WsUpstreamTarget {
    match target {
        UpstreamTarget::Url(u) => {
            let ws_base = if let Some(rest) = u.base.strip_prefix("https://") {
                format!("wss://{rest}")
            } else if let Some(rest) = u.base.strip_prefix("http://") {
                format!("ws://{rest}")
            } else {
                u.base.clone()
            };
            WsUpstreamTarget::Url(format!("{ws_base}{path_and_query}"))
        }
        UpstreamTarget::Unix(sock) => WsUpstreamTarget::Unix {
            socket: sock.clone(),
            path: path_and_query.to_owned(),
        },
    }
}

impl Handler for ReverseProxy {
    fn call(&self, _req: Request) -> Response {
        Response::error_text(StatusCode::BAD_GATEWAY)
    }

    fn is_async(&self) -> bool {
        true
    }

    fn as_reverse_proxy(&self) -> Option<&ReverseProxy> {
        Some(self)
    }

    fn wants_body_precheck(&self) -> bool {
        self.stream_request_body || self.max_request_body_bytes.is_some()
    }

    fn max_body_bytes(&self) -> Option<usize> {
        if self.max_request_body_bytes.is_some() {
            self.max_request_body_bytes
        } else if self.stream_request_body {
            Some(usize::MAX)
        } else {
            None
        }
    }

    fn begin_stream(
        &self,
        req: &Request,
    ) -> Option<std::result::Result<Box<dyn BodySink>, Response>> {
        if !self.stream_request_body {
            return None;
        }
        // Bodyless GET/HEAD/OPTIONS stay on the zero-spawn buffered failover path.
        if matches!(req.method(), Method::Get | Method::Head | Method::Options)
            && req.header("content-length").is_none()
            && req.header("transfer-encoding").is_none()
        {
            return None;
        }
        let candidates = self.pool.pick_candidates(Some(req));
        let Some(&node_idx) = candidates.first() else {
            return Some(Err(Response::error_text(StatusCode::BAD_GATEWAY)));
        };

        let path_and_query = self.build_forward_path(req);
        let is_grpc = req
            .header("content-type")
            .is_some_and(|v| v.to_ascii_lowercase().starts_with("application/grpc"));
        let extra_hop: Vec<String> = if req.headers().contains("connection") {
            req.headers()
                .get_all("connection")
                .flat_map(|v| v.split(','))
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty() && s != "keep-alive" && s != "close")
                .collect()
        } else {
            Vec::new()
        };

        let target = &self.pool.nodes[node_idx].target;
        let mut creq = match target {
            UpstreamTarget::Url(u) => {
                let r = self
                    .client
                    .request(req.method().clone(), format!("{}{path_and_query}", u.base));
                if self.http2_upstream || u.h2c || is_grpc {
                    r.http2()
                } else {
                    r
                }
            }
            UpstreamTarget::Unix(sock) => {
                self.client
                    .request_unix(sock.clone(), req.method().clone(), path_and_query)
            }
        };

        for (name, val) in req.headers().iter() {
            let lower = name.to_ascii_lowercase();
            if is_hop_by_hop(&lower)
                || extra_hop.iter().any(|h| h == &lower)
                || (lower == "host" && !self.preserve_host)
                || lower == "content-length"
            {
                continue;
            }
            creq = creq.header(name, val);
        }
        if let Some(remote) = req.remote_addr() {
            let ip = remote.ip().to_string();
            let xff = match req.header("x-forwarded-for") {
                Some(prev) => format!("{prev}, {ip}"),
                None => ip,
            };
            creq = creq.set_header("X-Forwarded-For", xff);
        }
        creq = creq.set_header(
            "X-Forwarded-Proto",
            if req.is_tls() { "https" } else { "http" },
        );

        let upload_state = Arc::new(Mutex::new(ProxyUploadState {
            queue: VecDeque::with_capacity(16),
            trailers: None,
            eof: false,
            consumer_dropped: false,
            consumer_waker: None,
        }));
        creq = creq.body_stream(ProxyUploadBodyStream {
            state: Arc::clone(&upload_state),
        });

        let resp_slot = Arc::new(Mutex::new(ProxyRespSlot {
            response: None,
            waker: None,
        }));
        let resp_slot_bg = Arc::clone(&resp_slot);
        let pool = Arc::clone(&self.pool);

        spawn(async move {
            let resp = match creq.send_streaming().await {
                Ok(up) => {
                    if matches!(up.status().as_u16(), 502..=504) {
                        pool.record_failure(node_idx);
                    } else {
                        pool.mark_healthy(node_idx);
                    }
                    build_proxy_response(up).await
                }
                Err(_) => {
                    pool.record_failure(node_idx);
                    Response::error_text(StatusCode::BAD_GATEWAY)
                }
            };
            let wake = {
                let mut g = resp_slot_bg.lock().unwrap_or_else(|e| e.into_inner());
                g.response = Some(resp);
                g.waker.take()
            };
            if let Some(w) = wake {
                w.wake();
            }
        });

        Some(Ok(Box::new(ProxyUploadSink {
            upload_state,
            resp_slot,
            finished: false,
        })))
    }

    fn accepts_websocket_upgrade(&self) -> bool {
        true
    }

    fn begin_websocket(
        &self,
        req: &Request,
        subprotocols: &[String],
    ) -> Option<std::result::Result<WsAccept, Response>> {
        let path_and_query = self.build_forward_path(req);
        let candidates = self.pool.pick_candidates(Some(req));
        if candidates.is_empty() {
            return Some(Err(Response::error_text(StatusCode::BAD_GATEWAY)));
        }
        let ws_targets: Vec<(usize, WsUpstreamTarget)> = candidates
            .into_iter()
            .map(|idx| {
                (
                    idx,
                    target_to_ws(&self.pool.nodes[idx].target, &path_and_query),
                )
            })
            .collect();

        let mut ws_cfg = WsClientConfig {
            timeout: self.client_config.timeout,
            insecure_skip_verify: self.client_config.insecure_skip_verify,
            ca_pem: self.client_config.ca_pem.clone(),
            protocols: subprotocols.to_vec(),
            ..WsClientConfig::default()
        };

        for (name, val) in req.headers().iter() {
            let lower = name.to_ascii_lowercase();
            if is_hop_by_hop(&lower)
                || lower.starts_with("sec-websocket-")
                || (lower == "host" && !self.preserve_host)
            {
                continue;
            }
            ws_cfg.headers.append(name, val);
        }
        if let Some(remote) = req.remote_addr() {
            let ip = remote.ip().to_string();
            let xff = match req.header("x-forwarded-for") {
                Some(prev) => format!("{prev}, {ip}"),
                None => ip,
            };
            ws_cfg.headers.set("X-Forwarded-For", xff);
        }
        ws_cfg.headers.set(
            "X-Forwarded-Proto",
            if req.is_tls() { "https" } else { "http" },
        );

        let (tx, rx) = async_channel::<WsBridgeMsg>(128);
        let handler = ProxyWsHandler {
            tx,
            boot: Some((Arc::clone(&self.pool), ws_targets, ws_cfg, rx)),
        };
        let mut accept = WsAccept::new(handler);
        if let Some(first) = subprotocols.first() {
            accept = accept.subprotocol(first.clone());
        }
        Some(Ok(accept))
    }

    fn call_async(&self, mut req: Request) -> BoxFuture<'static, Response> {
        let pool = Arc::clone(&self.pool);
        let preserve_host = self.preserve_host;
        let force_h2 = self.http2_upstream;
        let client = self.client.clone();
        let path_and_query = self.build_forward_path(&req);

        Box::pin(async move {
            let candidates = pool.pick_candidates(Some(&req));
            if candidates.is_empty() {
                return Response::error_text(StatusCode::BAD_GATEWAY);
            }

            let is_grpc = req
                .header("content-type")
                .is_some_and(|v| v.to_ascii_lowercase().starts_with("application/grpc"));

            // Collect custom hop-by-hop header names listed in `Connection:` (skip alloc on hot path).
            let extra_hop: Vec<String> = if req.headers().contains("connection") {
                req.headers()
                    .get_all("connection")
                    .flat_map(|v| v.split(','))
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty() && s != "keep-alive" && s != "close")
                    .collect()
            } else {
                Vec::new()
            };

            let xff = req.remote_addr().map(|remote| {
                let ip = remote.ip().to_string();
                match req.header("x-forwarded-for") {
                    Some(prev) => format!("{prev}, {ip}"),
                    None => ip,
                }
            });
            let xf_proto = if req.is_tls() { "https" } else { "http" };
            let mut body_opt = Some(req.take_body());
            let method = req.method().clone();

            let mut upstream_resp = None;
            let total_attempts = candidates.len();

            for (attempt_i, &node_idx) in candidates.iter().enumerate() {
                let target = &pool.nodes[node_idx].target;
                let mut creq = match target {
                    UpstreamTarget::Url(u) => {
                        let r =
                            client.request(method.clone(), format!("{}{path_and_query}", u.base));
                        if force_h2 || u.h2c || is_grpc {
                            r.http2()
                        } else {
                            r
                        }
                    }
                    UpstreamTarget::Unix(sock) => {
                        client.request_unix(sock.clone(), method.clone(), path_and_query.clone())
                    }
                };

                for (name, val) in req.headers().iter() {
                    let lower = name.to_ascii_lowercase();
                    if is_hop_by_hop(&lower)
                        || extra_hop.iter().any(|h| h == &lower)
                        || (lower == "host" && !preserve_host)
                        || lower == "content-length"
                    {
                        continue;
                    }
                    creq = creq.header(name, val);
                }

                if let Some(ref xff_val) = xff {
                    creq = creq.set_header("X-Forwarded-For", xff_val.clone());
                }
                creq = creq.set_header("X-Forwarded-Proto", xf_proto);

                let has_more = attempt_i + 1 < total_attempts;
                if let Some(ref b) = body_opt {
                    if !b.is_empty() {
                        if !has_more {
                            creq = creq.body(body_opt.take().unwrap());
                        } else {
                            creq = creq.body(b.clone());
                        }
                    }
                }
                match creq.send_streaming().await {
                    Ok(up) => {
                        if matches!(up.status().as_u16(), 502..=504) {
                            pool.record_failure(node_idx);
                            if has_more {
                                continue;
                            }
                        } else {
                            pool.mark_healthy(node_idx);
                        }
                        upstream_resp = Some(up);
                        break;
                    }
                    Err(_) => {
                        pool.record_failure(node_idx);
                        if !has_more {
                            break;
                        }
                    }
                }
            }

            let Some(up) = upstream_resp else {
                return Response::error_text(StatusCode::BAD_GATEWAY);
            };
            build_proxy_response(up).await
        })
    }
}

async fn build_proxy_response(mut up: StreamingClientResponse) -> Response {
    let resp_extra_hop: Vec<String> = if up.headers().contains("connection") {
        up.headers()
            .get_all("connection")
            .flat_map(|v| v.split(','))
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "keep-alive" && s != "close")
            .collect()
    } else {
        Vec::new()
    };

    let mut resp = Response::new(up.status());
    for (name, val) in up.headers().iter() {
        let lower = name.to_ascii_lowercase();
        if is_hop_by_hop(&lower)
            || resp_extra_hop.iter().any(|h| h == &lower)
            || lower == "content-length"
            || lower == "date"
            || lower == "server"
        {
            continue;
        }
        resp = resp.header(name, val);
    }

    let is_sse = up
        .headers()
        .get("content-type")
        .is_some_and(|v| v.to_ascii_lowercase().contains("text/event-stream"));

    // Fast path: small known-length non-SSE, non-H2 responses stay zero-spawn buffered.
    if !is_sse
        && !up.is_chunked()
        && !up.is_http2()
        && up
            .content_length()
            .is_some_and(|n| n <= PROXY_FAST_BUFFER_LIMIT)
    {
        match up.collect_body(PROXY_FAST_BUFFER_LIMIT).await {
            Ok(bytes) => {
                let trailers = up.take_trailers();
                if !trailers.is_empty() {
                    return resp.stream(BufferedTrailerStream {
                        data: if bytes.is_empty() { None } else { Some(bytes) },
                        trailers: Some(trailers),
                    });
                }
                if !bytes.is_empty() {
                    resp = resp.bytes(bytes);
                }
                return resp;
            }
            Err(_) => return Response::error_text(StatusCode::BAD_GATEWAY),
        }
    }

    // Streaming pass-through path: SSE, HTTP/2/gRPC (preserving trailers), chunked, or large bodies.
    let state = Arc::new(Mutex::new(ProxyStreamState {
        queue: VecDeque::with_capacity(PROXY_STREAM_QUEUE_CAP),
        capacity: PROXY_STREAM_QUEUE_CAP,
        trailers: None,
        closed: false,
        consumer_dropped: false,
        consumer_waker: None,
        producer_waker: None,
    }));
    let state_bg = Arc::clone(&state);

    spawn(async move {
        loop {
            let can_continue = poll_fn(|cx| {
                let mut st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                if st.consumer_dropped {
                    return Poll::Ready(false);
                }
                if st.queue.len() < st.capacity {
                    return Poll::Ready(true);
                }
                st.producer_waker = Some(cx.waker().clone());
                Poll::Pending
            })
            .await;
            if !can_continue {
                break;
            }

            let read_res = {
                let mut next_fut = std::pin::pin!(up.next_chunk());
                poll_fn(|cx| {
                    {
                        let mut st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                        if st.consumer_dropped {
                            return Poll::Ready(None);
                        }
                        st.producer_waker = Some(cx.waker().clone());
                    }
                    match next_fut.as_mut().poll(cx) {
                        Poll::Ready(r) => Poll::Ready(Some(r)),
                        Poll::Pending => Poll::Pending,
                    }
                })
                .await
            };

            match read_res {
                Some(Ok(Some(chunk))) => {
                    let wake = {
                        let mut st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
                        if st.consumer_dropped {
                            break;
                        }
                        st.queue.push_back(chunk);
                        st.consumer_waker.take()
                    };
                    if let Some(w) = wake {
                        w.wake();
                    }
                }
                Some(Ok(None)) | Some(Err(_)) | None => break,
            }
        }

        let trailers = up.take_trailers();
        let wake = {
            let mut st = state_bg.lock().unwrap_or_else(|e| e.into_inner());
            if !trailers.is_empty() {
                st.trailers = Some(trailers);
            }
            st.closed = true;
            st.producer_waker = None;
            st.consumer_waker.take()
        };
        if let Some(w) = wake {
            w.wake();
        }
    });

    resp.stream(ProxyStream { state })
}

struct ProxyUploadState {
    queue: VecDeque<Vec<u8>>,
    trailers: Option<HeaderMap>,
    eof: bool,
    consumer_dropped: bool,
    consumer_waker: Option<Waker>,
}

struct ProxyUploadBodyStream {
    state: Arc<Mutex<ProxyUploadState>>,
}

impl BodyStream for ProxyUploadBodyStream {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .queue
            .pop_front()
    }

    fn poll_chunk(&mut self, waker: &Waker) -> StreamPoll {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(chunk) = st.queue.pop_front() {
            StreamPoll::Ready(chunk)
        } else if st.eof {
            StreamPoll::Done
        } else {
            st.consumer_waker = Some(waker.clone());
            StreamPoll::Pending
        }
    }

    fn trailers(&mut self) -> Option<HeaderMap> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .trailers
            .take()
    }
}

impl Drop for ProxyUploadBodyStream {
    fn drop(&mut self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.consumer_dropped = true;
        st.queue.clear();
        st.consumer_waker = None;
    }
}

struct ProxyRespSlot {
    response: Option<Response>,
    waker: Option<Waker>,
}

struct ProxyUploadSink {
    upload_state: Arc<Mutex<ProxyUploadState>>,
    resp_slot: Arc<Mutex<ProxyRespSlot>>,
    finished: bool,
}

impl ProxyUploadSink {
    fn close_input(&mut self, trailers: HeaderMap) {
        if self.finished {
            return;
        }
        self.finished = true;
        let wake = {
            let mut st = self.upload_state.lock().unwrap_or_else(|e| e.into_inner());
            if !trailers.is_empty() {
                st.trailers = Some(trailers);
            }
            st.eof = true;
            st.consumer_waker.take()
        };
        if let Some(w) = wake {
            w.wake();
        }
    }

    fn await_response_future(resp_slot: Arc<Mutex<ProxyRespSlot>>) -> BoxFuture<'static, Response> {
        Box::pin(poll_fn(move |cx| {
            let mut g = resp_slot.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(resp) = g.response.take() {
                Poll::Ready(resp)
            } else {
                g.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }))
    }
}

impl BodySink for ProxyUploadSink {
    fn on_chunk(&mut self, chunk: &[u8]) -> std::result::Result<(), Response> {
        if chunk.is_empty() {
            return Ok(());
        }
        let wake = {
            let mut st = self.upload_state.lock().unwrap_or_else(|e| e.into_inner());
            if st.consumer_dropped {
                return Ok(());
            }
            st.queue.push_back(chunk.to_vec());
            st.consumer_waker.take()
        };
        if let Some(w) = wake {
            w.wake();
        }
        Ok(())
    }

    fn on_finish(mut self: Box<Self>, trailers: HeaderMap) -> Response {
        self.close_input(trailers);
        crate::async_rt::block_on(Self::await_response_future(Arc::clone(&self.resp_slot)))
    }

    fn finish(mut self: Box<Self>, trailers: HeaderMap) -> BodySinkFinish {
        self.close_input(trailers);
        BodySinkFinish::Async(Self::await_response_future(Arc::clone(&self.resp_slot)))
    }
}

impl Drop for ProxyUploadSink {
    fn drop(&mut self) {
        if !self.finished {
            self.close_input(HeaderMap::new());
        }
    }
}

struct BufferedTrailerStream {
    data: Option<Vec<u8>>,
    trailers: Option<HeaderMap>,
}

impl BodyStream for BufferedTrailerStream {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        self.data.take()
    }

    fn trailers(&mut self) -> Option<HeaderMap> {
        self.trailers.take()
    }
}

struct ProxyStreamState {
    queue: VecDeque<Vec<u8>>,
    capacity: usize,
    trailers: Option<HeaderMap>,
    closed: bool,
    consumer_dropped: bool,
    consumer_waker: Option<Waker>,
    producer_waker: Option<Waker>,
}

struct ProxyStream {
    state: Arc<Mutex<ProxyStreamState>>,
}

impl BodyStream for ProxyStream {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        let (chunk, wake) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let chunk = st.queue.pop_front();
            let wake = if chunk.is_some() {
                st.producer_waker.take()
            } else {
                None
            };
            (chunk, wake)
        };
        if let Some(w) = wake {
            w.wake();
        }
        chunk
    }

    fn poll_chunk(&mut self, waker: &Waker) -> StreamPoll {
        let (res, wake) = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(chunk) = st.queue.pop_front() {
                (StreamPoll::Ready(chunk), st.producer_waker.take())
            } else if st.closed {
                (StreamPoll::Done, None)
            } else {
                st.consumer_waker = Some(waker.clone());
                (StreamPoll::Pending, None)
            }
        };
        if let Some(w) = wake {
            w.wake();
        }
        res
    }

    fn trailers(&mut self) -> Option<HeaderMap> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .trailers
            .take()
    }
}

impl Drop for ProxyStream {
    fn drop(&mut self) {
        let wake = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.consumer_dropped = true;
            st.queue.clear();
            st.consumer_waker = None;
            st.producer_waker.take()
        };
        if let Some(w) = wake {
            w.wake();
        }
    }
}

enum WsUpstreamTarget {
    Url(String),
    Unix { socket: PathBuf, path: String },
}

type ProxyWsBoot = (
    Arc<UpstreamPool>,
    Vec<(usize, WsUpstreamTarget)>,
    WsClientConfig,
    crate::async_rt::AsyncReceiver<WsBridgeMsg>,
);

struct ProxyWsHandler {
    tx: AsyncSender<WsBridgeMsg>,
    boot: Option<ProxyWsBoot>,
}

impl WsHandler for ProxyWsHandler {
    fn on_open(&mut self, conn: &mut WsConn<'_>) {
        let Some((pool, targets, cfg, rx)) = self.boot.take() else {
            return;
        };
        let downstream_tx = conn.sender();
        spawn(async move {
            let mut connected = None;
            for (node_idx, target) in targets {
                let attempt_cfg = cfg.clone();
                let connect_res = match target {
                    WsUpstreamTarget::Url(url) => {
                        WsClient::connect_with_config(&url, attempt_cfg).await
                    }
                    WsUpstreamTarget::Unix { socket, path } => {
                        WsClient::connect_unix(socket, &path, attempt_cfg).await
                    }
                };
                match connect_res {
                    Ok(ws_client) => {
                        pool.mark_healthy(node_idx);
                        connected = Some(ws_client);
                        break;
                    }
                    Err(_) => {
                        pool.mark_unhealthy(node_idx);
                    }
                }
            }
            match connected {
                Some(ws_client) => ws_client.bridge_with_server(downstream_tx, rx).await,
                None => {
                    let _ = downstream_tx.close(1011, "upstream websocket connect failed");
                }
            }
        });
    }

    fn on_message(&mut self, conn: &mut WsConn<'_>, msg: WsMessage) {
        let bridge_msg = match msg {
            WsMessage::Text(s) => WsBridgeMsg::Text(s),
            WsMessage::Binary(b) => WsBridgeMsg::Binary(b),
        };
        if self.tx.try_send(bridge_msg).is_err() {
            conn.close(1011, "upstream websocket queue unavailable");
        }
    }

    fn on_close(&mut self, code: Option<u16>, reason: &str) {
        let _ = self.tx.try_send(WsBridgeMsg::Close {
            code,
            reason: reason.to_owned(),
        });
    }
}

#[inline]
pub(crate) fn is_hop_by_hop_ci(name: &str) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-authenticate")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("upgrade")
}

#[inline]
fn is_listed_in_connection(headers: &HeaderMap, name: &str) -> bool {
    headers.get_all("connection").any(|v| {
        v.split(',').any(|tok| {
            let t = tok.trim();
            !t.is_empty()
                && !t.eq_ignore_ascii_case("keep-alive")
                && !t.eq_ignore_ascii_case("close")
                && t.eq_ignore_ascii_case(name)
        })
    })
}

fn is_hop_by_hop(lower: &str) -> bool {
    matches!(
        lower,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}
