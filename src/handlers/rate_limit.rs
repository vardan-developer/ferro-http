use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::async_rt::BoxFuture;
use crate::http::{Request, Response, StatusCode};
use crate::routing::{AsyncNext, Middleware, Next};

const NUM_SHARDS: usize = 16;
const DEFAULT_MAX_TRACKED_IPS: usize = 65_536;

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

struct RateLimiterInner {
    rate_per_sec: f64,
    burst: f64,
    burst_u32: u32,
    trust_proxy: bool,
    max_per_shard: usize,
    shards: [Mutex<HashMap<IpAddr, Bucket>>; NUM_SHARDS],
}

/// Sharded, per-IP token-bucket rate limiter middleware emitting RFC 6585 `429 Too Many Requests`,
/// `Retry-After`, and `X-RateLimit-*` headers.
#[derive(Clone)]
pub struct RateLimiter {
    inner: Arc<RateLimiterInner>,
}

impl RateLimiter {
    /// Creates a per-IP token-bucket rate limiter refilling at `requests_per_sec` with `burst` capacity.
    pub fn new(requests_per_sec: f64, burst: u32) -> Self {
        let rate = if requests_per_sec.is_finite() && requests_per_sec > 0.0 {
            requests_per_sec
        } else {
            1.0
        };
        let burst_u32 = burst.max(1);
        Self {
            inner: Arc::new(RateLimiterInner {
                rate_per_sec: rate,
                burst: f64::from(burst_u32),
                burst_u32,
                trust_proxy: false,
                max_per_shard: (DEFAULT_MAX_TRACKED_IPS / NUM_SHARDS).max(64),
                shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            }),
        }
    }

    /// When `true`, trusts `X-Forwarded-For` (leftmost IP) or `X-Real-IP` before falling back
    /// to the socket peer address. Default `false` (secure against header spoofing).
    pub fn trust_proxy(self, trust: bool) -> Self {
        Self {
            inner: Arc::new(RateLimiterInner {
                rate_per_sec: self.inner.rate_per_sec,
                burst: self.inner.burst,
                burst_u32: self.inner.burst_u32,
                trust_proxy: trust,
                max_per_shard: self.inner.max_per_shard,
                shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            }),
        }
    }

    /// Sets the maximum number of distinct client IPs retained across all shards (default 65,536).
    pub fn max_tracked_ips(self, max_ips: usize) -> Self {
        let max_per_shard = (max_ips / NUM_SHARDS).max(16);
        Self {
            inner: Arc::new(RateLimiterInner {
                rate_per_sec: self.inner.rate_per_sec,
                burst: self.inner.burst,
                burst_u32: self.inner.burst_u32,
                trust_proxy: self.inner.trust_proxy,
                max_per_shard,
                shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
            }),
        }
    }

    fn client_ip(&self, req: &Request) -> IpAddr {
        if self.inner.trust_proxy {
            if let Some(xff) = req.header("x-forwarded-for") {
                if let Some(first) = xff.split(',').next() {
                    if let Ok(ip) = first.trim().parse::<IpAddr>() {
                        return ip;
                    }
                }
            }
            if let Some(xri) = req.header("x-real-ip") {
                if let Ok(ip) = xri.trim().parse::<IpAddr>() {
                    return ip;
                }
            }
        }
        req.remote_addr()
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    /// Attempts to consume 1 token for `ip`. Returns `Ok(remaining)` or `Err(retry_after_secs)`.
    fn check(&self, ip: IpAddr) -> Result<u32, u64> {
        let shard_idx = hash_ip(ip) % NUM_SHARDS;
        let now = Instant::now();
        let mut map = self.inner.shards[shard_idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        if map.len() >= self.inner.max_per_shard && !map.contains_key(&ip) {
            let full_secs = self.inner.burst / self.inner.rate_per_sec;
            map.retain(|_, b| {
                let elapsed = now.saturating_duration_since(b.last_refill).as_secs_f64();
                b.tokens + elapsed * self.inner.rate_per_sec < self.inner.burst
                    && elapsed < full_secs.max(60.0)
            });
            if map.len() >= self.inner.max_per_shard {
                // Evict oldest entry if still full under distributed flood.
                if let Some(oldest_ip) = map
                    .iter()
                    .min_by_key(|(_, b)| b.last_refill)
                    .map(|(k, _)| *k)
                {
                    map.remove(&oldest_ip);
                }
            }
        }

        let bucket = map.entry(ip).or_insert_with(|| Bucket {
            tokens: self.inner.burst,
            last_refill: now,
        });
        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            bucket.tokens =
                (bucket.tokens + elapsed * self.inner.rate_per_sec).min(self.inner.burst);
            bucket.last_refill = now;
        }

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(bucket.tokens.floor().max(0.0) as u32)
        } else {
            let needed = (1.0 - bucket.tokens).max(0.0);
            let wait_secs = (needed / self.inner.rate_per_sec).ceil().max(1.0) as u64;
            Err(wait_secs)
        }
    }

    fn rejected_response(&self, retry_after: u64) -> Response {
        Response::error_text(StatusCode::TOO_MANY_REQUESTS)
            .set_header("Retry-After", retry_after.to_string())
            .set_header("X-RateLimit-Limit", self.inner.burst_u32.to_string())
            .set_header("X-RateLimit-Remaining", "0")
    }
}

impl Middleware for RateLimiter {
    fn handle(&self, req: Request, next: Next<'_>) -> Response {
        let ip = self.client_ip(&req);
        match self.check(ip) {
            Ok(rem) => next
                .run(req)
                .set_header("X-RateLimit-Limit", self.inner.burst_u32.to_string())
                .set_header("X-RateLimit-Remaining", rem.to_string()),
            Err(retry) => self.rejected_response(retry),
        }
    }

    fn handle_async(&self, req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        let ip = self.client_ip(&req);
        match self.check(ip) {
            Ok(rem) => {
                let limit = self.inner.burst_u32.to_string();
                let rem_s = rem.to_string();
                Box::pin(async move {
                    next.run(req)
                        .await
                        .set_header("X-RateLimit-Limit", limit)
                        .set_header("X-RateLimit-Remaining", rem_s)
                })
            }
            Err(retry) => Box::pin(std::future::ready(self.rejected_response(retry))),
        }
    }
}

fn hash_ip(ip: IpAddr) -> usize {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ip.hash(&mut h);
    h.finish() as usize
}
