use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::error::{Error, Result};
use crate::http::{HeaderMap, Method};
use crate::protocol::ws::handshake::base64_encode;

/// Configurable automatic retry and exponential-backoff policy for [`crate::Client`].
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    pub max_retries: usize,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    /// When `false` (default), only idempotent methods (`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`)
    /// are retried automatically.
    pub retry_non_idempotent: bool,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_retries: 2,
            initial_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_secs(2),
            retry_non_idempotent: false,
        }
    }
}

impl RetryPolicy {
    pub fn new(max_retries: usize) -> Self {
        Self {
            max_retries,
            ..Self::default()
        }
    }

    pub fn initial_backoff(mut self, duration: Duration) -> Self {
        self.initial_backoff = duration;
        self
    }

    pub fn max_backoff(mut self, duration: Duration) -> Self {
        self.max_backoff = duration;
        self
    }

    pub fn retry_non_idempotent(mut self, allow: bool) -> Self {
        self.retry_non_idempotent = allow;
        self
    }

    pub(crate) fn allows_method(&self, method: &Method) -> bool {
        self.retry_non_idempotent
            || matches!(
                method,
                Method::Get | Method::Head | Method::Put | Method::Delete | Method::Options
            )
    }

    pub(crate) fn is_retryable_status(status: u16) -> bool {
        matches!(status, 429 | 502 | 503 | 504)
    }

    pub(crate) fn backoff_delay(&self, attempt: usize, retry_after_secs: Option<u64>) -> Duration {
        static JITTER_SEQ: AtomicU64 = AtomicU64::new(1);
        if let Some(secs) = retry_after_secs {
            return Duration::from_secs(secs).min(self.max_backoff);
        }
        let mult = 1u32.checked_shl(attempt.min(16) as u32).unwrap_or(u32::MAX);
        let base_ms = self
            .initial_backoff
            .as_millis()
            .saturating_mul(mult as u128)
            .min(self.max_backoff.as_millis()) as u64;
        if base_ms == 0 {
            return Duration::ZERO;
        }
        // Lightweight deterministic +/-20% jitter without external RNG dependencies.
        let n = JITTER_SEQ.fetch_add(1, Ordering::Relaxed);
        let mix = n.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let pct = 80 + ((mix >> 33) % 41); // 80..=120%
        let jittered = (base_ms.saturating_mul(pct)) / 100;
        Duration::from_millis(jittered).min(self.max_backoff)
    }
}

#[derive(Debug, Clone)]
struct StoredCookie {
    name: String,
    value: String,
    domain: String,
    host_only: bool,
    path: String,
    secure: bool,
    expires_at: Option<SystemTime>,
}

/// Thread-safe RFC 6265 cookie jar for [`crate::Client`], supporting `Domain`, `Path`, `Secure`,
/// `Max-Age`, and `Expires` across HTTP/1.1 (including redirects), HTTP/2, and HTTP/3.
#[derive(Debug, Clone, Default)]
pub struct CookieJar {
    inner: Arc<Mutex<Vec<StoredCookie>>>,
}

impl CookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = SystemTime::now();
        guard.retain(|c| c.expires_at.is_none_or(|t| t > now));
        guard.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Parses all `Set-Cookie` headers from a response for `(req_host, req_path)` and updates the jar.
    pub fn store_from_headers(&self, req_host: &str, req_path: &str, headers: &HeaderMap) {
        let now = SystemTime::now();
        let norm_host = req_host.trim_end_matches('.').to_ascii_lowercase();
        let default_path = default_cookie_path(req_path);
        let mut parsed_batch = Vec::new();

        for raw in headers.get_all("set-cookie") {
            let mut parts = raw.split(';');
            let Some(nv) = parts.next() else {
                continue;
            };
            let Some((name_raw, val_raw)) = nv.split_once('=') else {
                continue;
            };
            let name = name_raw.trim();
            if name.is_empty() {
                continue;
            }
            let value = val_raw.trim().to_owned();

            let mut domain = norm_host.clone();
            let mut host_only = true;
            let mut path = default_path.clone();
            let mut secure = false;
            let mut expires_at: Option<SystemTime> = None;
            let mut has_max_age = false;

            for attr in parts {
                let attr = attr.trim();
                if attr.is_empty() {
                    continue;
                }
                if let Some((ak, av)) = attr.split_once('=') {
                    let ak = ak.trim();
                    let av = av.trim();
                    if ak.eq_ignore_ascii_case("domain") && !av.is_empty() {
                        let d = av
                            .trim_start_matches('.')
                            .trim_end_matches('.')
                            .to_ascii_lowercase();
                        if !d.is_empty() && domain_matches(&norm_host, &d) {
                            domain = d;
                            host_only = false;
                        }
                    } else if ak.eq_ignore_ascii_case("path") && av.starts_with('/') {
                        path = av.to_owned();
                    } else if ak.eq_ignore_ascii_case("max-age") {
                        if let Ok(secs) = av.parse::<i64>() {
                            has_max_age = true;
                            if secs <= 0 {
                                expires_at = Some(UNIX_EPOCH);
                            } else {
                                expires_at = now.checked_add(Duration::from_secs(secs as u64));
                            }
                        }
                    } else if ak.eq_ignore_ascii_case("expires") && !has_max_age {
                        if let Some(ts) = parse_imf_fixdate(av) {
                            expires_at = Some(ts);
                        }
                    }
                } else if attr.eq_ignore_ascii_case("secure") {
                    secure = true;
                }
            }

            parsed_batch.push(StoredCookie {
                name: name.to_owned(),
                value,
                domain,
                host_only,
                path,
                secure,
                expires_at,
            });
        }

        if parsed_batch.is_empty() {
            return;
        }
        let mut jar = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        jar.retain(|c| c.expires_at.is_none_or(|t| t > now));
        for cookie in parsed_batch {
            jar.retain(|existing| {
                !(existing.name == cookie.name
                    && existing.domain == cookie.domain
                    && existing.path == cookie.path)
            });
            if cookie.expires_at.is_none_or(|t| t > now) {
                jar.push(cookie);
            }
        }
    }

    /// Formats the RFC 6265 `Cookie` header value matching `(req_host, req_path, is_https)`.
    pub fn cookie_header(&self, req_host: &str, req_path: &str, is_https: bool) -> Option<String> {
        let now = SystemTime::now();
        let norm_host = req_host.trim_end_matches('.').to_ascii_lowercase();
        let clean_path = req_path.split('?').next().unwrap_or("/");
        let mut jar = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        jar.retain(|c| c.expires_at.is_none_or(|t| t > now));

        let mut matched: Vec<(&str, &str, usize)> = Vec::new();
        for c in jar.iter() {
            if c.secure && !is_https {
                continue;
            }
            let host_ok = if c.host_only {
                norm_host == c.domain
            } else {
                domain_matches(&norm_host, &c.domain)
            };
            if host_ok && path_matches(clean_path, &c.path) {
                matched.push((&c.name, &c.value, c.path.len()));
            }
        }
        if matched.is_empty() {
            return None;
        }
        // RFC 6265 §5.4: longer paths first.
        matched.sort_by_key(|a| std::cmp::Reverse(a.2));
        let mut out = String::new();
        for (i, (k, v, _)) in matched.into_iter().enumerate() {
            if i > 0 {
                out.push_str("; ");
            }
            out.push_str(k);
            out.push('=');
            out.push_str(v);
        }
        Some(out)
    }
}

fn default_cookie_path(req_path: &str) -> String {
    let clean = req_path.split('?').next().unwrap_or("/");
    if !clean.starts_with('/') {
        return "/".to_owned();
    }
    match clean.rfind('/') {
        Some(0) | None => "/".to_owned(),
        Some(idx) => clean[..idx].to_owned(),
    }
}

fn domain_matches(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    host.len() > domain.len()
        && host.ends_with(domain)
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

fn path_matches(req_path: &str, cookie_path: &str) -> bool {
    if req_path == cookie_path {
        return true;
    }
    if let Some(rest) = req_path.strip_prefix(cookie_path) {
        cookie_path.ends_with('/') || rest.starts_with('/')
    } else {
        false
    }
}

/// Minimal RFC 7231 IMF-fixdate parser (`Sun, 06 Nov 1994 08:49:37 GMT`) for cookie `Expires`.
fn parse_imf_fixdate(s: &str) -> Option<SystemTime> {
    let (_, rest) = s.split_once(',')?;
    let mut parts = rest.split_ascii_whitespace();
    let day: i64 = parts.next()?.parse().ok()?;
    let mon_str = parts.next()?;
    let year: i64 = parts.next()?.parse().ok()?;
    let time = parts.next()?;
    let mut hms = time.split(':');
    let hour: i64 = hms.next()?.parse().ok()?;
    let min: i64 = hms.next()?.parse().ok()?;
    let sec: i64 = hms.next()?.parse().ok()?;

    let month: i64 = match mon_str.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    if !(1..=31).contains(&day)
        || !(1970..=9999).contains(&year)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    // Howard Hinnant's civil-to-days algorithm (zero dependencies).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    if days < 0 {
        return Some(UNIX_EPOCH);
    }
    let total_secs = (days as u64) * 86400 + (hour as u64) * 3600 + (min as u64) * 60 + (sec as u64);
    Some(UNIX_EPOCH + Duration::from_secs(total_secs))
}

#[derive(Debug, Clone)]
pub(crate) struct ParsedProxy {
    pub host: String,
    pub port: u16,
    pub basic_auth: Option<String>,
}

impl ParsedProxy {
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        let rest = raw
            .trim()
            .strip_prefix("http://")
            .ok_or_else(|| {
                Error::Config(format!(
                    "outbound proxy_url must start with http:// (got '{raw}')"
                ))
            })?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() {
            return Err(Error::Config(format!("missing host in proxy_url '{raw}'")));
        }
        let (basic_auth, hostport) = match authority.rsplit_once('@') {
            Some((userinfo, hp)) => {
                let b64 = base64_encode(userinfo.as_bytes());
                (Some(format!("Basic {b64}")), hp)
            }
            None => (None, authority),
        };
        let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
            let close = stripped
                .find(']')
                .ok_or_else(|| Error::Config(format!("invalid IPv6 proxy host: '{raw}'")))?;
            let h = &stripped[..close];
            let after = &stripped[close + 1..];
            let p = if after.is_empty() {
                8080
            } else if let Some(ps) = after.strip_prefix(':') {
                ps.parse::<u16>()
                    .map_err(|_| Error::Config(format!("invalid proxy port in '{raw}'")))?
            } else {
                return Err(Error::Config(format!("invalid proxy authority: '{raw}'")));
            };
            (h.to_owned(), p)
        } else if let Some((h, ps)) = hostport.rsplit_once(':') {
            let p = ps
                .parse::<u16>()
                .map_err(|_| Error::Config(format!("invalid proxy port in '{raw}'")))?;
            (h.to_owned(), p)
        } else {
            (hostport.to_owned(), 8080)
        };
        if host.is_empty() {
            return Err(Error::Config(format!("empty proxy host in '{raw}'")));
        }
        Ok(Self {
            host,
            port,
            basic_auth,
        })
    }
}
