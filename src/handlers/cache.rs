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
    base_key: String,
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
    /// Tracks `Vary` header names discovered for a base host+path+query key so lookups incorporate
    /// them. Bounded by `max_entries` and cleaned up whenever backing entries are evicted/expired.
    vary_map: HashMap<String, Vec<String>>,
    total_bytes: usize,
    tick: u64,
}

impl CacheInner {
    fn remove_entry(&mut self, key: &str) {
        if let Some(removed) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.body.len());
            if !removed.vary_headers.is_empty()
                && !self
                    .entries
                    .values()
                    .any(|e| e.base_key == removed.base_key)
            {
                self.vary_map.remove(&removed.base_key);
            }
        }
    }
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
        let host = req
            .header("host")
            .map(|h| h.trim().to_ascii_lowercase())
            .unwrap_or_default();
        match req.query() {
            Some(q) => format!("{host}\x1e{}?{q}", req.path()),
            None => format!("{host}\x1e{}", req.path()),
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
        // RFC 9111 shared-cache privacy & range safety: never serve or store responses for
        // authenticated, cookie-bearing, or partial-range requests.
        if req.header("authorization").is_some()
            || req.header("cookie").is_some()
            || req.header("range").is_some()
        {
            return true;
        }
        if self.respect_cache_control {
            for cc in req.headers().get_all("cache-control") {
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
            g.remove_entry(&key);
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
        // Never cache responses to authenticated requests or responses carrying private/session
        // state (`Set-Cookie`, `Cache-Control: private`, `Cache-Control: no-store`).
        if req.header("authorization").is_some()
            || req.header("cookie").is_some()
            || resp.headers().get("set-cookie").is_some()
            || response_forbids_shared_cache(resp.headers())
        {
            return resp.set_header("X-Cache", "BYPASS");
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
        let Some(expires_at) = now.checked_add(ttl) else {
            return resp.set_header("X-Cache", "BYPASS");
        };

        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.remove_entry(&key);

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
                    g.remove_entry(&k);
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
                g.remove_entry(&evict);
            }

            if g.total_bytes + needed <= self.max_bytes && g.entries.len() < self.max_entries {
                g.tick = g.tick.wrapping_add(1);
                let tick = g.tick;
                g.total_bytes += needed;
                if !vary_headers.is_empty() {
                    if g.vary_map.len() >= self.max_entries && !g.vary_map.contains_key(base) {
                        let live_bases: std::collections::HashSet<&str> =
                            g.entries.values().map(|e| e.base_key.as_str()).collect();
                        let stale: Vec<String> = g
                            .vary_map
                            .keys()
                            .filter(|k| !live_bases.contains(k.as_str()))
                            .cloned()
                            .collect();
                        for k in stale {
                            g.vary_map.remove(&k);
                        }
                    }
                    if g.vary_map.len() < self.max_entries || g.vary_map.contains_key(base) {
                        g.vary_map.insert(base.to_owned(), vary_headers.clone());
                    }
                }
                g.entries.insert(
                    key,
                    CachedResponse {
                        base_key: base.to_owned(),
                        status,
                        headers: stored_headers,
                        body: body_bytes,
                        etag: etag.clone(),
                        vary_headers,
                        stored_at: now,
                        expires_at,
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
    matches!(status.as_u16(), 200 | 203 | 204 | 300 | 301 | 404 | 410)
}

fn response_forbids_shared_cache(headers: &HeaderMap) -> bool {
    for cc in headers.get_all("cache-control") {
        for dir in cc.split(',') {
            let lower = dir.trim().to_ascii_lowercase();
            if lower == "no-store" || lower == "private" || lower.starts_with("private=") {
                return true;
            }
        }
    }
    false
}

fn parse_response_cc(headers: &HeaderMap, default_ttl: Duration) -> Option<Duration> {
    let mut saw_cc = false;
    let mut max_age: Option<u64> = None;
    let mut s_maxage: Option<u64> = None;
    for cc in headers.get_all("cache-control") {
        saw_cc = true;
        for dir in cc.split(',') {
            let d = dir.trim();
            let lower = d.to_ascii_lowercase();
            if lower == "no-store"
                || lower == "private"
                || lower.starts_with("private=")
                || lower == "no-cache"
                || lower.starts_with("no-cache=")
            {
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
    }
    if !saw_cc {
        return Some(default_ttl);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{SameSite, SetCookie, Uri, Version};
    use crate::routing::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn make_req(path: &str, headers: &[(&str, &str)]) -> Request {
        let mut h = HeaderMap::new();
        for &(k, v) in headers {
            h.append(k, v);
        }
        Request::new(Method::Get, Uri::parse(path).unwrap(), Version::Http11, h)
    }

    fn body_string(resp: Response) -> String {
        match resp.into_parts().3 {
            Body::Bytes(b) => String::from_utf8(b).unwrap(),
            Body::Static(b) => String::from_utf8(b.to_vec()).unwrap(),
            _ => String::new(),
        }
    }

    #[test]
    fn authorization_and_cookie_bypass_lookup_and_store() {
        let cache = ResponseCache::new(16, 64 * 1024, Duration::from_secs(60));
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let mut router = Router::new();
        router.use_middleware(cache.clone());
        router
            .get("/profile", move |req| {
                let n = hits_c.fetch_add(1, Ordering::SeqCst) + 1;
                let user = req
                    .header("authorization")
                    .or_else(|| req.header("cookie"))
                    .unwrap_or("anon");
                Response::ok().text(format!("{user}:{n}"))
            })
            .unwrap();

        // Prime cache with anonymous response.
        let r1 = router.handle_in_memory(make_req("/profile", &[("Host", "app.example")]));
        assert_eq!(r1.headers().get("x-cache"), Some("MISS"));
        assert_eq!(body_string(r1), "anon:1");

        // Second anonymous request hits cache.
        let r2 = router.handle_in_memory(make_req("/profile", &[("Host", "app.example")]));
        assert_eq!(r2.headers().get("x-cache"), Some("HIT"));
        assert_eq!(body_string(r2), "anon:1");

        // Request with Authorization MUST bypass lookup AND NOT overwrite cache.
        let r3 = router.handle_in_memory(make_req(
            "/profile",
            &[
                ("Host", "app.example"),
                ("Authorization", "Bearer secret-a"),
            ],
        ));
        assert_eq!(r3.headers().get("x-cache"), Some("BYPASS"));
        assert_eq!(body_string(r3), "Bearer secret-a:2");

        // Request with Cookie MUST bypass lookup AND NOT store private body.
        let r4 = router.handle_in_memory(make_req(
            "/profile",
            &[("Host", "app.example"), ("Cookie", "sid=user-b")],
        ));
        assert_eq!(r4.headers().get("x-cache"), Some("BYPASS"));
        assert_eq!(body_string(r4), "sid=user-b:3");

        // Authenticated request on an uncached route must never populate cache for others.
        let r5 = router.handle_in_memory(make_req(
            "/profile?fresh=1",
            &[
                ("Host", "app.example"),
                ("Authorization", "Bearer secret-c"),
            ],
        ));
        assert_eq!(r5.headers().get("x-cache"), Some("BYPASS"));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn set_cookie_private_and_no_store_are_never_cached() {
        let cache = ResponseCache::new(16, 64 * 1024, Duration::from_secs(60));
        let mut router = Router::new();
        router.use_middleware(cache.clone());
        router
            .get("/set-cookie", |_| {
                Response::ok()
                    .set_cookie(SetCookie::new("sid", "abc").same_site(SameSite::Lax))
                    .text("logged-in")
            })
            .unwrap();
        router
            .get("/private", |_| {
                Response::ok()
                    .header("Cache-Control", "max-age=60")
                    .header("Cache-Control", "private")
                    .text("secret")
            })
            .unwrap();
        router
            .get("/no-store", |_| {
                Response::ok()
                    .header("Cache-Control", "no-store")
                    .text("ephemeral")
            })
            .unwrap();

        for path in ["/set-cookie", "/private", "/no-store"] {
            let resp = router.handle_in_memory(make_req(path, &[("Host", "app.example")]));
            assert_eq!(
                resp.headers().get("x-cache"),
                Some("BYPASS"),
                "path {path} must not be stored"
            );
        }
        assert!(cache.is_empty());

        // Even with respect_cache_control(false), Set-Cookie / private / no-store stay uncached.
        let lenient =
            ResponseCache::new(16, 64 * 1024, Duration::from_secs(60)).respect_cache_control(false);
        let mut r2 = Router::new();
        r2.use_middleware(lenient.clone());
        r2.get("/set-cookie", |_| {
            Response::ok()
                .set_cookie(SetCookie::new("sid", "xyz"))
                .text("x")
        })
        .unwrap();
        r2.get("/private", |_| {
            Response::ok()
                .header("Cache-Control", "private=\"Set-Cookie\", max-age=30")
                .text("x")
        })
        .unwrap();
        assert_eq!(
            r2.handle_in_memory(make_req("/set-cookie", &[]))
                .headers()
                .get("x-cache"),
            Some("BYPASS")
        );
        assert_eq!(
            r2.handle_in_memory(make_req("/private", &[]))
                .headers()
                .get("x-cache"),
            Some("BYPASS")
        );
        assert!(lenient.is_empty());
    }

    #[test]
    fn cache_keys_isolate_by_normalized_host() {
        let cache = ResponseCache::new(16, 64 * 1024, Duration::from_secs(60));
        let mut router = Router::new();
        router.use_middleware(cache.clone());
        router
            .get("/tenant", |req| {
                Response::ok().text(req.header("host").unwrap_or("none").to_owned())
            })
            .unwrap();

        let a1 = router.handle_in_memory(make_req("/tenant", &[("Host", "Alpha.Example")]));
        assert_eq!(a1.headers().get("x-cache"), Some("MISS"));
        assert_eq!(body_string(a1), "Alpha.Example");

        // Same host in different casing hits the same entry.
        let a2 = router.handle_in_memory(make_req("/tenant", &[("Host", "alpha.example")]));
        assert_eq!(a2.headers().get("x-cache"), Some("HIT"));
        assert_eq!(body_string(a2), "Alpha.Example");

        // Different host must NOT collide with Alpha.Example.
        let b1 = router.handle_in_memory(make_req("/tenant", &[("Host", "beta.example")]));
        assert_eq!(b1.headers().get("x-cache"), Some("MISS"));
        assert_eq!(body_string(b1), "beta.example");
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn vary_map_is_bounded_by_max_entries() {
        let max_entries = 4;
        let cache = ResponseCache::new(max_entries, 64 * 1024, Duration::from_secs(60));
        let mut router = Router::new();
        router.use_middleware(cache.clone());
        router
            .get("/item/:id", |req| {
                let id = req.param("id").unwrap_or("0").to_owned();
                Response::ok()
                    .header("Vary", "Accept-Encoding")
                    .text(format!("item-{id}"))
            })
            .unwrap();

        for i in 0..50 {
            let path = format!("/item/{i}");
            let _ = router.handle_in_memory(make_req(
                &path,
                &[("Host", "cdn.example"), ("Accept-Encoding", "gzip")],
            ));
        }

        let (entries_len, vary_len) = {
            let g = cache.inner.lock().unwrap();
            (g.entries.len(), g.vary_map.len())
        };
        assert!(entries_len <= max_entries);
        assert!(
            vary_len <= max_entries,
            "vary_map grew unbounded: {vary_len} > {max_entries}"
        );
    }

    #[test]
    fn range_206_and_huge_max_age_do_not_poison_or_panic() {
        let cache = ResponseCache::new(16, 64 * 1024, Duration::from_secs(60));
        let mut router = Router::new();
        router.use_middleware(cache.clone());
        router
            .get("/file", |req| {
                if req.header("range").is_some() {
                    Response::new(StatusCode::PARTIAL_CONTENT).text("part")
                } else {
                    Response::ok().text("full-file")
                }
            })
            .unwrap();
        router
            .get("/huge-ttl", |_req| {
                Response::ok()
                    .header("Cache-Control", "public, max-age=18446744073709551615")
                    .text("ok")
            })
            .unwrap();

        let partial = router.handle_in_memory(make_req(
            "/file",
            &[("Host", "a.example"), ("Range", "bytes=0-3")],
        ));
        assert_eq!(partial.status_code(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(partial.headers().get("x-cache"), Some("BYPASS"));
        assert_eq!(cache.len(), 0);

        let full = router.handle_in_memory(make_req("/file", &[("Host", "a.example")]));
        assert_eq!(full.status_code(), StatusCode::OK);
        assert_eq!(body_string(full), "full-file");

        let huge = router.handle_in_memory(make_req("/huge-ttl", &[("Host", "a.example")]));
        assert_eq!(huge.status_code(), StatusCode::OK);
        assert_eq!(huge.headers().get("x-cache"), Some("BYPASS"));
    }
}
