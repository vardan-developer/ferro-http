//! Bounded in-memory LRU HTTP response caching middleware (RFC 9111).
//!
//! Caches `GET` / `HEAD` responses bounded by both entry count and total byte budget, honoring
//! `Cache-Control` (`no-store`, `private`, `no-cache`, `max-age`, `s-maxage`), `Vary`, automatic
//! `ETag` synthesis + `If-None-Match` → `304 Not Modified`, `Age`, and `X-Cache: HIT|MISS|BYPASS`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::async_rt::BoxFuture;
use crate::handlers::auth::sha256;
use crate::http::{Body, HeaderMap, Method, Request, Response, StatusCode};
use crate::routing::{AsyncNext, Middleware, Next};

#[derive(Clone)]
struct CachedResponse {
    status: StatusCode,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    etag: String,
    vary_headers: Vec<String>,
    stored_at: Instant,
    expires_at: Instant,
    last_used: u64,
}

struct CacheInner {
    entries: HashMap<String, CachedResponse>,
    /// Tracks `Vary` header names discovered for a base path+query key so lookups incorporate them.
    vary_map: HashMap<String, Vec<String>>,
    total_bytes: usize,
    tick: u64,
}

/// Bounded in-memory LRU HTTP response cache middleware.
#[derive(Clone)]
pub struct ResponseCache {
    inner: Arc<Mutex<CacheInner>>,
    max_entries: usize,
    max_bytes: usize,
    max_entry_bytes: usize,
    default_ttl: Duration,
    respect_cache_control: bool,
}

impl ResponseCache {
    /// Creates an LRU response cache bounded by `max_entries`, total `max_bytes`, and `default_ttl`.
    pub fn new(max_entries: usize, max_bytes: usize, default_ttl: Duration) -> Self {
        let max_entries = max_entries.max(1);
        let max_bytes = max_bytes.max(1024);
        Self {
            inner: Arc::new(Mutex::new(CacheInner {
                entries: HashMap::with_capacity(max_entries.min(256)),
                vary_map: HashMap::new(),
                total_bytes: 0,
                tick: 0,
            })),
            max_entries,
            max_bytes,
            max_entry_bytes: (max_bytes / 4).max(1024),
            default_ttl,
            respect_cache_control: true,
        }
    }

    /// Sets the maximum size of any single cached response body.
    pub fn max_entry_bytes(mut self, bytes: usize) -> Self {
        self.max_entry_bytes = bytes;
        self
    }

    /// Controls whether `Cache-Control` directives override `default_ttl` (default: `true`).
    pub fn respect_cache_control(mut self, enabled: bool) -> Self {
        self.respect_cache_control = enabled;
        self
    }

    /// Removes all cached responses.
    pub fn clear(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.entries.clear();
        g.vary_map.clear();
        g.total_bytes = 0;
    }

    /// Returns the number of entries currently stored in the cache.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// Returns `true` if no responses are currently cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the total cached body bytes currently held in memory.
    pub fn bytes_used(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_bytes
    }

    fn base_key(req: &Request) -> String {
        match req.query() {
            Some(q) => format!("{}?{q}", req.path()),
            None => req.path().to_owned(),
        }
    }

    fn full_key(base: &str, req: &Request, vary_headers: &[String]) -> String {
        if vary_headers.is_empty() {
            return base.to_owned();
        }
        let mut key = String::with_capacity(base.len() + vary_headers.len() * 24);
        key.push_str(base);
        for hdr in vary_headers {
            key.push('\x1f');
            key.push_str(hdr);
            key.push('=');
            if let Some(v) = req.header(hdr) {
                key.push_str(v.trim());
            }
        }
        key
    }

    fn req_bypasses_cache(&self, req: &Request) -> bool {
        if !matches!(*req.method(), Method::Get | Method::Head) {
            return true;
        }
        if self.respect_cache_control {
            if let Some(cc) = req.header("cache-control") {
                let lower = cc.to_ascii_lowercase();
                if lower.contains("no-store") || lower.contains("no-cache") {
                    return true;
                }
            }
        }
        false
    }

    fn lookup(&self, req: &Request, base: &str) -> Option<Response> {
        let now = Instant::now();
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let vary_headers = g.vary_map.get(base).cloned().unwrap_or_default();
        let key = Self::full_key(base, req, &vary_headers);

        let is_expired = g.entries.get(&key)?.expires_at <= now;
        if is_expired {
            if let Some(removed) = g.entries.remove(&key) {
                g.total_bytes = g.total_bytes.saturating_sub(removed.body.len());
            }
            return None;
        }

        g.tick = g.tick.wrapping_add(1);
        let tick = g.tick;
        let entry = g.entries.get_mut(&key)?;
        entry.last_used = tick;
        let age_secs = now.saturating_duration_since(entry.stored_at).as_secs();

        // RFC 9110 §13.1.2 `If-None-Match` → 304 Not Modified on strong/weak ETag match.
        if let Some(inm) = req.header("if-none-match") {
            if etag_matches(inm, &entry.etag) {
                let mut resp = Response::new(StatusCode::NOT_MODIFIED)
                    .set_header("ETag", entry.etag.clone())
                    .set_header("Age", age_secs.to_string())
                    .set_header("X-Cache", "HIT");
                if !entry.vary_headers.is_empty() {
                    resp = resp.set_header("Vary", entry.vary_headers.join(", "));
                }
                return Some(resp);
            }
        }

        let mut resp = Response::new(entry.status);
        for (k, v) in &entry.headers {
            resp = resp.header(k.clone(), v.clone());
        }
        resp = resp
            .set_header("ETag", entry.etag.clone())
            .set_header("Age", age_secs.to_string())
            .set_header("X-Cache", "HIT");
        if *req.method() == Method::Head {
            resp = resp.set_header("Content-Length", entry.body.len().to_string());
        } else {
            resp = resp.bytes(entry.body.clone());
        }
        Some(resp)
    }

    fn store_and_decorate(&self, req: &Request, base: &str, resp: Response) -> Response {
        let status = resp.status_code();
        if !is_cacheable_status(status) {
            return resp.set_header("X-Cache", "BYPASS");
        }
        if *req.method() == Method::Head {
            return resp.set_header("X-Cache", "MISS");
        }

        let ttl = if self.respect_cache_control {
            match parse_response_cc(resp.headers(), self.default_ttl) {
                Some(d) => d,
                None => return resp.set_header("X-Cache", "BYPASS"),
            }
        } else {
            self.default_ttl
        };
        if ttl.is_zero() {
            return resp.set_header("X-Cache", "BYPASS");
        }

        // Only cache buffered in-memory bodies within our single-entry budget.
        let body_bytes = match resp.body() {
            Body::Empty => Vec::new(),
            Body::Bytes(b) if b.len() <= self.max_entry_bytes => b.clone(),
            _ => return resp.set_header("X-Cache", "BYPASS"),
        };

        // Respect RFC 9110 `Vary: *` (uncacheable).
        let vary_headers = parse_vary_headers(resp.headers());
        if vary_headers.iter().any(|h| h == "*") {
            return resp.set_header("X-Cache", "BYPASS");
        }

        let etag = resp
            .headers()
            .get("etag")
            .map(str::to_owned)
            .unwrap_or_else(|| compute_etag(&body_bytes));

        let stored_headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter(|(k, _)| {
                !k.eq_ignore_ascii_case("x-cache")
                    && !k.eq_ignore_ascii_case("age")
                    && !k.eq_ignore_ascii_case("etag")
                    && !k.eq_ignore_ascii_case("content-length")
            })
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();

        let key = Self::full_key(base, req, &vary_headers);
        let now = Instant::now();

        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = g.entries.remove(&key) {
                g.total_bytes = g.total_bytes.saturating_sub(prev.body.len());
            }

            // Evict expired first, then least-recently-used until both budgets are satisfied.
            let needed = body_bytes.len();
            if g.entries.len() >= self.max_entries || g.total_bytes + needed > self.max_bytes {
                let expired_keys: Vec<String> = g
                    .entries
                    .iter()
                    .filter(|(_, v)| now >= v.expires_at)
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in expired_keys {
                    if let Some(rem) = g.entries.remove(&k) {
                        g.total_bytes = g.total_bytes.saturating_sub(rem.body.len());
                    }
                }
            }
            while (g.entries.len() >= self.max_entries || g.total_bytes + needed > self.max_bytes)
                && !g.entries.is_empty()
            {
                let lru_key = g
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.last_used)
                    .map(|(k, _)| k.clone());
                let Some(evict) = lru_key else { break };
                if let Some(rem) = g.entries.remove(&evict) {
                    g.total_bytes = g.total_bytes.saturating_sub(rem.body.len());
                }
            }

            if g.total_bytes + needed <= self.max_bytes && g.entries.len() < self.max_entries {
                g.tick = g.tick.wrapping_add(1);
                let tick = g.tick;
                g.total_bytes += needed;
                if !vary_headers.is_empty() {
                    g.vary_map.insert(base.to_owned(), vary_headers.clone());
                }
                g.entries.insert(
                    key,
                    CachedResponse {
                        status,
                        headers: stored_headers,
                        body: body_bytes,
                        etag: etag.clone(),
                        vary_headers,
                        stored_at: now,
                        expires_at: now + ttl,
                        last_used: tick,
                    },
                );
            }
        }

        resp.set_header("ETag", etag).set_header("X-Cache", "MISS")
    }
}

impl Middleware for ResponseCache {
    fn handle(&self, req: Request, next: Next<'_>) -> Response {
        if self.req_bypasses_cache(&req) {
            return next.run(req).set_header("X-Cache", "BYPASS");
        }
        let base = Self::base_key(&req);
        if let Some(hit) = self.lookup(&req, &base) {
            return hit;
        }
        let vary_probe = req.clone_for_cache_key();
        let resp = next.run(req);
        self.store_and_decorate(&vary_probe, &base, resp)
    }

    fn handle_async(&self, req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        if self.req_bypasses_cache(&req) {
            let fut = next.run(req);
            return Box::pin(async move { fut.await.set_header("X-Cache", "BYPASS") });
        }
        let base = Self::base_key(&req);
        if let Some(hit) = self.lookup(&req, &base) {
            return Box::pin(async move { hit });
        }
        let cache = self.clone();
        let vary_probe = req.clone_for_cache_key();
        let fut = next.run(req);
        Box::pin(async move {
            let resp = fut.await;
            cache.store_and_decorate(&vary_probe, &base, resp)
        })
    }
}

fn is_cacheable_status(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        200 | 203 | 204 | 206 | 300 | 301 | 404 | 410
    )
}

fn parse_response_cc(headers: &HeaderMap, default_ttl: Duration) -> Option<Duration> {
    let Some(cc) = headers.get("cache-control") else {
        return Some(default_ttl);
    };
    let mut max_age: Option<u64> = None;
    let mut s_maxage: Option<u64> = None;
    for dir in cc.split(',') {
        let d = dir.trim();
        let lower = d.to_ascii_lowercase();
        if lower == "no-store" || lower == "private" || lower == "no-cache" {
            return None;
        }
        if let Some(v) = lower.strip_prefix("s-maxage=") {
            if let Ok(secs) = v.trim_matches('"').parse::<u64>() {
                s_maxage = Some(secs);
            }
        } else if let Some(v) = lower.strip_prefix("max-age=") {
            if let Ok(secs) = v.trim_matches('"').parse::<u64>() {
                max_age = Some(secs);
            }
        }
    }
    match s_maxage.or(max_age) {
        Some(0) => None,
        Some(secs) => Some(Duration::from_secs(secs)),
        None => Some(default_ttl),
    }
}

fn parse_vary_headers(headers: &HeaderMap) -> Vec<String> {
    let mut out = Vec::new();
    for hdr in headers.get_all("vary") {
        for part in hdr.split(',') {
            let name = part.trim().to_ascii_lowercase();
            if !name.is_empty() && !out.contains(&name) {
                out.push(name);
            }
        }
    }
    out.sort();
    out
}

fn compute_etag(body: &[u8]) -> String {
    let digest = sha256(body);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(34);
    out.push('"');
    for &b in &digest[..16] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out.push('"');
    out
}

fn etag_matches(header: &str, etag: &str) -> bool {
    let norm = etag.strip_prefix("W/").unwrap_or(etag).trim();
    for item in header.split(',') {
        let cand = item.trim();
        if cand == "*" {
            return true;
        }
        let cand_norm = cand.strip_prefix("W/").unwrap_or(cand).trim();
        if cand_norm == norm {
            return true;
        }
    }
    false
}
