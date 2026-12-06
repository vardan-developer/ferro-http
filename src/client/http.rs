use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use crate::async_rt::{sleep, spawn_blocking};
use crate::client::ergonomics::{CookieJar, ParsedProxy, RetryPolicy};
use crate::client::h2::{H2ClientConn, H2MuxClient, H2StreamHandle};
use crate::client::reactor::AsyncSocket;
use crate::client::stream::{AsyncStream, AsyncTlsStream};
use crate::error::{Error, Result};
use crate::handlers::{available_encodings, decompress_body, Encoding};
use crate::http::{BodyStream, HeaderMap, JsonError, JsonValue, Method, StatusCode, StreamPoll};
use crate::protocol::http1::chunked::ChunkedDecoder;
use crate::protocol::BodyDecode;
use crate::tls::quic::H3Client;
use crate::tls::TlsClientConfig;

const IDLE_POOL_TTL: Duration = Duration::from_secs(60);
const MAX_RESPONSE_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Scheme {
    Http,
    Https,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PoolKey {
    Tcp {
        scheme: Scheme,
        host: String,
        port: u16,
    },
    Unix(PathBuf),
}

struct ParsedUrl {
    scheme: Scheme,
    host: String,
    port: u16,
    path_and_query: String,
}

impl ParsedUrl {
    fn parse(raw: &str) -> Result<Self> {
        let (scheme, rest) = if let Some(r) = raw.strip_prefix("http://") {
            (Scheme::Http, r)
        } else if let Some(r) = raw.strip_prefix("https://") {
            (Scheme::Https, r)
        } else {
            return Err(Error::Config(format!(
                "unsupported URL scheme (expected http:// or https://): '{raw}'"
            )));
        };

        let rest_no_frag = match rest.find('#') {
            Some(i) => &rest[..i],
            None => rest,
        };
        let auth_end = rest_no_frag
            .find(['/', '?'])
            .unwrap_or(rest_no_frag.len());
        let authority = &rest_no_frag[..auth_end];
        if authority.is_empty() {
            return Err(Error::Config(format!("missing host in URL: '{raw}'")));
        }

        let tail = &rest_no_frag[auth_end..];
        let path_and_query = if tail.is_empty() {
            "/".to_owned()
        } else if tail.starts_with('?') {
            format!("/{tail}")
        } else {
            tail.to_owned()
        };

        let default_port = match scheme {
            Scheme::Http => 80,
            Scheme::Https => 443,
        };

        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let close = stripped
                .find(']')
                .ok_or_else(|| Error::Config(format!("invalid IPv6 host in URL: '{raw}'")))?;
            let h = &stripped[..close];
            let after = &stripped[close + 1..];
            let p = if after.is_empty() {
                default_port
            } else if let Some(ps) = after.strip_prefix(':') {
                ps.parse::<u16>()
                    .map_err(|_| Error::Config(format!("invalid port in URL: '{raw}'")))?
            } else {
                return Err(Error::Config(format!("invalid authority in URL: '{raw}'")));
            };
            (h.to_owned(), p)
        } else if let Some((h, ps)) = authority.rsplit_once(':') {
            if h.is_empty() {
                return Err(Error::Config(format!("empty host in URL: '{raw}'")));
            }
            let p = ps
                .parse::<u16>()
                .map_err(|_| Error::Config(format!("invalid port in URL: '{raw}'")))?;
            (h.to_owned(), p)
        } else {
            (authority.to_owned(), default_port)
        };

        Ok(Self {
            scheme,
            host,
            port,
            path_and_query,
        })
    }

    fn host_header(&self) -> String {
        let is_default = (self.scheme == Scheme::Http && self.port == 80)
            || (self.scheme == Scheme::Https && self.port == 443);
        let is_v6 = self.host.contains(':');
        match (is_v6, is_default) {
            (true, true) => format!("[{}]", self.host),
            (true, false) => format!("[{}]:{}", self.host, self.port),
            (false, true) => self.host.clone(),
            (false, false) => format!("{}:{}", self.host, self.port),
        }
    }

    fn resolve_redirect(&self, location: &str) -> Result<Self> {
        let loc = location.trim();
        if loc.starts_with("http://") || loc.starts_with("https://") {
            return Self::parse(loc);
        }
        let scheme_str = match self.scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
        };
        if let Some(proto_rel) = loc.strip_prefix("//") {
            return Self::parse(&format!("{scheme_str}://{proto_rel}"));
        }
        let path_and_query = if loc.starts_with('/') {
            loc.to_owned()
        } else {
            let base_path = self
                .path_and_query
                .split('?')
                .next()
                .unwrap_or("/");
            let dir_end = base_path.rfind('/').map(|i| i + 1).unwrap_or(1);
            format!("{}{}", &base_path[..dir_end], loc)
        };
        Ok(Self {
            scheme: self.scheme,
            host: self.host.clone(),
            port: self.port,
            path_and_query,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub timeout: Duration,
    pub max_redirects: usize,
    pub insecure_skip_verify: bool,
    pub ca_pem: Option<PathBuf>,
    pub max_idle_per_host: usize,
    pub max_response_bytes: usize,
    pub user_agent: String,
    /// When `true` (default), advertises supported encodings and decompresses `gzip`/`zstd`/`br` responses.
    pub auto_decompress: bool,
    /// TTL for the non-blocking async DNS resolution cache (`None` disables caching). Default: `Some(30s)`.
    pub dns_cache_ttl: Option<Duration>,
    /// Optional RFC 6265 cookie jar shared across requests and redirects.
    pub cookie_jar: Option<CookieJar>,
    /// Optional outbound HTTP/HTTPS `CONNECT` proxy URL (`"http://[user:pass@]host:port"`).
    pub proxy_url: Option<String>,
    /// Optional default automatic retry / exponential-backoff policy for idempotent requests.
    pub retry_policy: Option<RetryPolicy>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            max_redirects: 10,
            insecure_skip_verify: false,
            ca_pem: None,
            max_idle_per_host: 128,
            max_response_bytes: 16 * 1024 * 1024,
            user_agent: "ferro-http/0.1".to_owned(),
            auto_decompress: true,
            dns_cache_ttl: Some(Duration::from_secs(30)),
            cookie_jar: None,
            proxy_url: None,
            retry_policy: None,
        }
    }
}

struct PooledEntry {
    stream: AsyncStream,
    idle_since: Instant,
}

struct PooledH3Entry {
    client: H3Client,
    idle_since: Instant,
}

type H3PoolKey = (String, u16);
type DnsCache = Mutex<HashMap<(String, u16), (Vec<SocketAddr>, Instant)>>;

struct ClientInner {
    config: ClientConfig,
    pool: Mutex<HashMap<PoolKey, Vec<PooledEntry>>>,
    /// Shared concurrently-multiplexed HTTP/2 connections keyed by `(scheme, host, port)`.
    h2_pool: Mutex<HashMap<PoolKey, Vec<H2MuxClient>>>,
    /// Coalesces concurrent cold HTTP/2 dials to the same origin onto one multiplexed connection.
    h2_dialing: Mutex<HashMap<PoolKey, Vec<Waker>>>,
    h3_pool: Mutex<HashMap<H3PoolKey, Vec<PooledH3Entry>>>,
    /// Non-blocking TTL DNS cache keyed by `(lowercase_host, port)`.
    dns_cache: DnsCache,
}

struct H2DialGuard {
    inner: Arc<ClientInner>,
    key: PoolKey,
}

impl Drop for H2DialGuard {
    fn drop(&mut self) {
        let waiters = {
            let mut map = self
                .inner
                .h2_dialing
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.remove(&self.key).unwrap_or_default()
        };
        for w in waiters {
            w.wake();
        }
    }
}

/// Non-blocking, keep-alive pooled HTTP/1.1, HTTP/2 (`h2`/`h2c`), HTTP/3 (QUIC), and Unix client
/// running on the native sharded client I/O reactor pool.
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    pub fn new() -> Self {
        Self::with_config(ClientConfig::default())
    }

    pub fn with_config(config: ClientConfig) -> Self {
        Self {
            inner: Arc::new(ClientInner {
                config,
                pool: Mutex::new(HashMap::new()),
                h2_pool: Mutex::new(HashMap::new()),
                h2_dialing: Mutex::new(HashMap::new()),
                h3_pool: Mutex::new(HashMap::new()),
                dns_cache: Mutex::new(HashMap::new()),
            }),
        }
    }

    /// Creates a client using an RFC 6265 [`CookieJar`].
    pub fn with_cookie_jar(jar: CookieJar) -> Self {
        Self::with_config(ClientConfig {
            cookie_jar: Some(jar),
            ..ClientConfig::default()
        })
    }

    /// Returns a reference to this client's configured cookie jar, if enabled.
    pub fn cookie_jar(&self) -> Option<&CookieJar> {
        self.inner.config.cookie_jar.as_ref()
    }

    /// Clears all cached DNS entries held by this client.
    pub fn clear_dns_cache(&self) {
        self.inner
            .dns_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Returns the number of live (non-expired) host entries in this client's DNS cache.
    pub fn dns_cache_len(&self) -> usize {
        let now = Instant::now();
        let mut cache = self
            .inner
            .dns_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.retain(|_, (_, exp)| *exp > now);
        cache.len()
    }

    fn parsed_proxy(&self) -> Result<Option<ParsedProxy>> {
        match self.inner.config.proxy_url.as_deref() {
            Some(raw) => Ok(Some(ParsedProxy::parse(raw)?)),
            None => Ok(None),
        }
    }

    async fn resolve_cached(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let ttl = self.inner.config.dns_cache_ttl;
        let key = (host.to_ascii_lowercase(), port);
        if ttl.is_some() {
            let now = Instant::now();
            let cache = self
                .inner
                .dns_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((addrs, expires_at)) = cache.get(&key) {
                if *expires_at > now {
                    return Ok(addrs.clone());
                }
            }
        }
        let resolved = resolve_host(host, port).await?;
        if let Some(ttl_dur) = ttl {
            let now = Instant::now();
            let mut cache = self
                .inner
                .dns_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if cache.len() >= 1024 {
                cache.retain(|_, (_, exp)| *exp > now);
            }
            cache.insert(key, (resolved.clone(), now + ttl_dur));
        }
        Ok(resolved)
    }

    /// Returns the total number of live multiplexed HTTP/2 connections currently held in the pool.
    pub fn h2_pool_size(&self) -> usize {
        let mut map = self
            .inner
            .h2_pool
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut total = 0usize;
        for list in map.values_mut() {
            list.retain(H2MuxClient::is_reusable);
            total += list.len();
        }
        total
    }

    /// Opens a standalone concurrently multiplexed [`H2MuxClient`] directly to `raw_url`.
    pub async fn connect_h2_mux(&self, raw_url: &str) -> Result<H2MuxClient> {
        let conn = self.connect_h2(raw_url).await?;
        Ok(conn.into_mux())
    }

    /// Performs a TLS handshake against `raw_url` and returns any stapled DER-encoded OCSP response.
    pub async fn fetch_stapled_ocsp(&self, raw_url: &str) -> Result<Option<Vec<u8>>> {
        let url = ParsedUrl::parse(raw_url)?;
        if url.scheme != Scheme::Https {
            return Err(Error::Config(
                "OCSP stapling inspection requires an https:// URL".into(),
            ));
        }
        let deadline = Instant::now() + self.inner.config.timeout;
        let stream = self
            .open_tcp_stream_with_alpn(Scheme::Https, &url.host, url.port, &["http/1.1"], deadline)
            .await?;
        Ok(stream.stapled_ocsp_response())
    }

    pub fn request(&self, method: Method, url: impl Into<String>) -> ClientRequest {
        ClientRequest {
            client: self.clone(),
            method,
            target: RequestTarget::Url(url.into()),
            headers: HeaderMap::new(),
            body: Vec::new(),
            body_stream: None,
            timeout: None,
            use_http2: false,
            use_http3: false,
            retry_policy: None,
        }
    }

    /// Creates an HTTP/2 (`h2` over TLS ALPN, or `h2c` prior-knowledge over plaintext) request.
    pub fn request_h2(&self, method: Method, url: impl Into<String>) -> ClientRequest {
        self.request(method, url).http2()
    }

    pub fn get_h2(&self, url: impl Into<String>) -> ClientRequest {
        self.request(Method::Get, url).http2()
    }

    pub fn post_h2(&self, url: impl Into<String>) -> ClientRequest {
        self.request(Method::Post, url).http2()
    }

    /// Opens a dedicated RFC 9113 HTTP/2 (`h2` or `h2c`) connection to `url`.
    pub async fn connect_h2(&self, raw_url: &str) -> Result<H2ClientConn> {
        let url = ParsedUrl::parse(raw_url)?;
        let deadline = Instant::now() + self.inner.config.timeout;
        let stream = self
            .open_tcp_stream_with_alpn(url.scheme, &url.host, url.port, &["h2"], deadline)
            .await?;
        H2ClientConn::connect(stream, deadline).await
    }

    /// Creates an HTTP/3 (QUIC/UDP) request targeting an `https://` URL (reusing pooled QUIC sessions).
    pub fn request_h3(&self, method: Method, url: impl Into<String>) -> ClientRequest {
        self.request(method, url).http3()
    }

    pub fn get_h3(&self, url: impl Into<String>) -> ClientRequest {
        self.request(Method::Get, url).http3()
    }

    pub fn post_h3(&self, url: impl Into<String>) -> ClientRequest {
        self.request(Method::Post, url).http3()
    }

    /// Creates an HTTP/1.1 request over a local Unix Domain Socket (`AF_UNIX`).
    pub fn request_unix(
        &self,
        socket_path: impl Into<PathBuf>,
        method: Method,
        path_and_query: impl Into<String>,
    ) -> ClientRequest {
        ClientRequest {
            client: self.clone(),
            method,
            target: RequestTarget::Unix {
                socket: socket_path.into(),
                path: path_and_query.into(),
            },
            headers: HeaderMap::new(),
            body: Vec::new(),
            body_stream: None,
            timeout: None,
            use_http2: false,
            use_http3: false,
            retry_policy: None,
        }
    }

    pub fn get(&self, url: impl Into<String>) -> ClientRequest {
        self.request(Method::Get, url)
    }

    pub fn post(&self, url: impl Into<String>) -> ClientRequest {
        self.request(Method::Post, url)
    }

    pub fn put(&self, url: impl Into<String>) -> ClientRequest {
        self.request(Method::Put, url)
    }

    pub fn delete(&self, url: impl Into<String>) -> ClientRequest {
        self.request(Method::Delete, url)
    }

    pub fn patch(&self, url: impl Into<String>) -> ClientRequest {
        self.request(Method::Patch, url)
    }

    pub fn head(&self, url: impl Into<String>) -> ClientRequest {
        self.request(Method::Head, url)
    }

    fn take_pooled(&self, key: &PoolKey) -> Option<AsyncStream> {
        let mut map = self.inner.pool.lock().unwrap_or_else(|e| e.into_inner());
        let list = map.get_mut(key)?;
        while let Some(entry) = list.pop() {
            if entry.idle_since.elapsed() > IDLE_POOL_TTL {
                continue;
            }
            if entry.stream.is_probably_alive() {
                return Some(entry.stream);
            }
        }
        None
    }

    fn put_pooled(&self, key: PoolKey, stream: AsyncStream) {
        let cap = self.inner.config.max_idle_per_host;
        if cap == 0 {
            return;
        }
        let mut map = self.inner.pool.lock().unwrap_or_else(|e| e.into_inner());
        let list = map.entry(key).or_default();
        list.retain(|e| e.idle_since.elapsed() <= IDLE_POOL_TTL);
        if list.len() < cap {
            list.push(PooledEntry {
                stream,
                idle_since: Instant::now(),
            });
        }
    }

    fn find_pooled_h2_mux(&self, key: &PoolKey) -> Option<H2MuxClient> {
        let mut map = self
            .inner
            .h2_pool
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let list = map.get_mut(key)?;
        list.retain(H2MuxClient::is_reusable);
        list.iter()
            .filter(|c| c.has_capacity())
            .min_by_key(|c| c.in_flight())
            .cloned()
    }

    fn insert_pooled_h2_mux(&self, key: PoolKey, mux: H2MuxClient) {
        let cap = self.inner.config.max_idle_per_host;
        if cap == 0 || !mux.is_reusable() {
            return;
        }
        let mut map = self
            .inner
            .h2_pool
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let list = map.entry(key).or_default();
        list.retain(H2MuxClient::is_reusable);
        if list.len() < cap {
            list.push(mux);
        }
    }

    async fn get_or_connect_h2_mux(
        &self,
        key: &PoolKey,
        scheme: Scheme,
        host: &str,
        port: u16,
        allow_pooled: bool,
        deadline: Instant,
    ) -> Result<(H2MuxClient, bool)> {
        if allow_pooled {
            if let Some(mux) = self.find_pooled_h2_mux(key) {
                return Ok((mux, true));
            }
            // Coalesce concurrent cold dials to the same origin onto a single multiplexed connection.
            loop {
                let mut guard_opt = None;
                let waited = std::future::poll_fn(|cx| {
                    if let Some(mux) = self.find_pooled_h2_mux(key) {
                        return Poll::Ready(Some(mux));
                    }
                    let mut dialing = self
                        .inner
                        .h2_dialing
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if let Some(waiters) = dialing.get_mut(key) {
                        waiters.push(cx.waker().clone());
                        Poll::Pending
                    } else {
                        dialing.insert(key.clone(), Vec::new());
                        guard_opt = Some(H2DialGuard {
                            inner: Arc::clone(&self.inner),
                            key: key.clone(),
                        });
                        Poll::Ready(None)
                    }
                })
                .await;

                if let Some(mux) = waited {
                    return Ok((mux, true));
                }
                if let Some(_guard) = guard_opt {
                    let s = self
                        .open_tcp_stream_with_alpn(scheme, host, port, &["h2"], deadline)
                        .await?;
                    let mux = H2MuxClient::connect(s, deadline).await?;
                    self.insert_pooled_h2_mux(key.clone(), mux.clone());
                    return Ok((mux, false));
                }
            }
        }

        let s = self
            .open_tcp_stream_with_alpn(scheme, host, port, &["h2"], deadline)
            .await?;
        let mux = H2MuxClient::connect(s, deadline).await?;
        self.insert_pooled_h2_mux(key.clone(), mux.clone());
        Ok((mux, false))
    }

    fn take_pooled_h3(&self, key: &H3PoolKey) -> Option<H3Client> {
        let mut map = self
            .inner
            .h3_pool
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let list = map.get_mut(key)?;
        while let Some(entry) = list.pop() {
            if entry.idle_since.elapsed() > IDLE_POOL_TTL {
                continue;
            }
            return Some(entry.client);
        }
        None
    }

    fn put_pooled_h3(&self, key: H3PoolKey, client: H3Client) {
        let cap = self.inner.config.max_idle_per_host;
        if cap == 0 {
            return;
        }
        let mut map = self
            .inner
            .h3_pool
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let list = map.entry(key).or_default();
        list.retain(|e| e.idle_since.elapsed() <= IDLE_POOL_TTL);
        if list.len() < cap {
            list.push(PooledH3Entry {
                client,
                idle_since: Instant::now(),
            });
        }
    }

    async fn open_tcp_stream(
        &self,
        scheme: Scheme,
        host: &str,
        port: u16,
        deadline: Instant,
    ) -> Result<AsyncStream> {
        self.open_tcp_stream_with_alpn(scheme, host, port, &["http/1.1"], deadline)
            .await
    }

    async fn open_tcp_stream_with_alpn(
        &self,
        scheme: Scheme,
        host: &str,
        port: u16,
        alpn: &[&str],
        deadline: Instant,
    ) -> Result<AsyncStream> {
        let proxy = self.parsed_proxy()?;
        let (dial_host, dial_port) = match proxy {
            Some(ref p) => (p.host.as_str(), p.port),
            None => (host, port),
        };
        let addrs = self.resolve_cached(dial_host, dial_port).await?;

        let mut last_err = None;
        let mut connected_sock = None;
        for addr in addrs {
            match AsyncSocket::connect_tcp(addr, deadline).await {
                Ok(s) => {
                    connected_sock = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let sock = match connected_sock {
            Some(s) => s,
            None => {
                return Err(Error::Io(last_err.unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::ConnectionRefused, "failed to connect")
                })));
            }
        };

        // Tunnel HTTPS or HTTP/2 through the configured HTTP proxy using RFC 9110 CONNECT.
        let need_connect = proxy.is_some() && (scheme == Scheme::Https || alpn.contains(&"h2"));
        if need_connect {
            let p = proxy.as_ref().unwrap();
            let authority = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            let mut req = format!(
                "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
            );
            if let Some(ref auth) = p.basic_auth {
                req.push_str("Proxy-Authorization: ");
                req.push_str(auth);
                req.push_str("\r\n");
            }
            req.push_str("\r\n");
            sock.write_all(req.as_bytes(), deadline).await?;

            let mut buf = Vec::with_capacity(512);
            let mut tmp = [0u8; 1024];
            let head_end = loop {
                if let Some(end) = find_header_end(&buf) {
                    break end;
                }
                if buf.len() > MAX_RESPONSE_HEADER_BYTES {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "proxy CONNECT response headers too large",
                    )));
                }
                let n = sock.read(&mut tmp, deadline).await?;
                if n == 0 {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "proxy closed connection during CONNECT",
                    )));
                }
                buf.extend_from_slice(&tmp[..n]);
            };
            let (status, _, _) = parse_response_head(&buf[..head_end])?;
            if !(200..300).contains(&status.as_u16()) {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("HTTP proxy CONNECT rejected with status {}", status.as_u16()),
                )));
            }
        }

        match scheme {
            Scheme::Http => Ok(AsyncStream::Plain(sock)),
            Scheme::Https => {
                let tls_cfg = TlsClientConfig {
                    server_name: host.to_owned(),
                    insecure_skip_verify: self.inner.config.insecure_skip_verify,
                    ca_pem: self.inner.config.ca_pem.clone(),
                    alpn_protocols: alpn.iter().map(|s| (*s).to_owned()).collect(),
                };
                let tls = AsyncTlsStream::connect(sock, &tls_cfg, deadline).await?;
                Ok(AsyncStream::Tls(Box::new(tls)))
            }
        }
    }

    async fn execute_once_streaming_body(
        &self,
        key: PoolKey,
        head_wire: &[u8],
        mut body_stream: Box<dyn BodyStream>,
        is_head: bool,
        deadline: Instant,
    ) -> Result<ClientResponse> {
        let max_body = self.inner.config.max_response_bytes;
        let mut stream = if let Some(mut pooled) = self.take_pooled(&key) {
            if pooled.write_all(head_wire, deadline).await.is_ok() {
                pooled
            } else {
                let mut fresh = self.connect_key(&key, deadline).await?;
                fresh.write_all(head_wire, deadline).await?;
                fresh
            }
        } else {
            let mut fresh = self.connect_key(&key, deadline).await?;
            fresh.write_all(head_wire, deadline).await?;
            fresh
        };

        // Stream chunks as HTTP/1.1 Transfer-Encoding: chunked in O(1) RAM.
        loop {
            let next = std::future::poll_fn(|cx| match body_stream.poll_chunk(cx.waker()) {
                StreamPoll::Ready(chunk) => Poll::Ready(Some(chunk)),
                StreamPoll::Pending => Poll::Pending,
                StreamPoll::Done => Poll::Ready(None),
            })
            .await;
            match next {
                Some(chunk) => {
                    if !chunk.is_empty() {
                        let hdr = format!("{:x}\r\n", chunk.len());
                        stream.write_all(hdr.as_bytes(), deadline).await?;
                        stream.write_all(&chunk, deadline).await?;
                        stream.write_all(b"\r\n", deadline).await?;
                    }
                }
                None => {
                    let mut end = Vec::with_capacity(64);
                    end.extend_from_slice(b"0\r\n");
                    if let Some(trailers) = body_stream.trailers() {
                        for (k, v) in trailers.iter() {
                            end.extend_from_slice(k.as_bytes());
                            end.extend_from_slice(b": ");
                            end.extend_from_slice(v.as_bytes());
                            end.extend_from_slice(b"\r\n");
                        }
                    }
                    end.extend_from_slice(b"\r\n");
                    stream.write_all(&end, deadline).await?;
                    break;
                }
            }
        }

        match read_http_response(&mut stream, is_head, max_body, deadline).await {
            Ok((resp, keep_alive)) => {
                if keep_alive {
                    self.put_pooled(key, stream);
                }
                Ok(resp)
            }
            Err(ReadRespError::StaleConnection) => Err(Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream closed connection before sending response",
            ))),
            Err(ReadRespError::Other(e)) => Err(e),
        }
    }

    async fn execute_once(
        &self,
        key: PoolKey,
        wire_req: &[u8],
        is_head: bool,
        deadline: Instant,
    ) -> Result<ClientResponse> {
        let max_body = self.inner.config.max_response_bytes;

        for attempt in 0..2 {
            let (mut stream, from_pool) = if attempt == 0 {
                if let Some(s) = self.take_pooled(&key) {
                    (s, true)
                } else {
                    (self.connect_key(&key, deadline).await?, false)
                }
            } else {
                (self.connect_key(&key, deadline).await?, false)
            };

            if let Err(e) = stream.write_all(wire_req, deadline).await {
                if from_pool {
                    continue;
                }
                return Err(e);
            }

            match read_http_response(&mut stream, is_head, max_body, deadline).await {
                Ok((resp, keep_alive)) => {
                    if keep_alive {
                        self.put_pooled(key, stream);
                    }
                    return Ok(resp);
                }
                Err(ReadRespError::StaleConnection) if from_pool => continue,
                Err(ReadRespError::StaleConnection) => {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "upstream closed connection before sending response",
                    )));
                }
                Err(ReadRespError::Other(e)) => return Err(e),
            }
        }

        Err(Error::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "failed to read upstream response",
        )))
    }

    async fn connect_key(&self, key: &PoolKey, deadline: Instant) -> Result<AsyncStream> {
        match key {
            PoolKey::Tcp { scheme, host, port } => {
                self.open_tcp_stream(*scheme, host, *port, deadline).await
            }
            PoolKey::Unix(path) => {
                let sock = AsyncSocket::connect_unix(path, deadline).await?;
                Ok(AsyncStream::Plain(sock))
            }
        }
    }

    async fn execute_streaming_once(
        &self,
        key: PoolKey,
        wire_req: &[u8],
        is_head: bool,
        deadline: Instant,
    ) -> Result<StreamingClientResponse> {
        for attempt in 0..2 {
            let (mut stream, from_pool) = if attempt == 0 {
                if let Some(s) = self.take_pooled(&key) {
                    (s, true)
                } else {
                    (self.connect_key(&key, deadline).await?, false)
                }
            } else {
                (self.connect_key(&key, deadline).await?, false)
            };

            if let Err(e) = stream.write_all(wire_req, deadline).await {
                if from_pool {
                    continue;
                }
                return Err(e);
            }

            match read_http_response_head(&mut stream, deadline).await {
                Ok((status, is_http11, headers, leftover)) => {
                    return build_streaming_response(
                        self.clone(),
                        key,
                        stream,
                        status,
                        is_http11,
                        headers,
                        leftover,
                        is_head,
                        deadline,
                    );
                }
                Err(ReadRespError::StaleConnection) if from_pool => continue,
                Err(ReadRespError::StaleConnection) => {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "upstream closed connection before sending response",
                    )));
                }
                Err(ReadRespError::Other(e)) => return Err(e),
            }
        }
        Err(Error::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "failed to read upstream response headers",
        )))
    }
}

#[derive(Clone)]
enum RequestTarget {
    Url(String),
    Unix { socket: PathBuf, path: String },
}

pub struct ClientRequest {
    client: Client,
    method: Method,
    target: RequestTarget,
    headers: HeaderMap,
    body: Vec<u8>,
    body_stream: Option<Box<dyn BodyStream>>,
    timeout: Option<Duration>,
    use_http2: bool,
    use_http3: bool,
    retry_policy: Option<RetryPolicy>,
}

impl ClientRequest {
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.append(name, value);
        self
    }

    pub fn set_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.set(name, value);
        self
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body_stream = None;
        self.body = body.into();
        self
    }

    /// Streams the outbound request body chunk-by-chunk in O(1) RAM (`Transfer-Encoding: chunked`
    /// on HTTP/1.1, or incremental `DATA` frames on HTTP/2).
    pub fn body_stream<S: BodyStream + 'static>(mut self, stream: S) -> Self {
        self.body.clear();
        self.body_stream = Some(Box::new(stream));
        self
    }

    pub fn json(mut self, value: &JsonValue) -> Self {
        self.body_stream = None;
        self.headers.set("Content-Type", "application/json");
        self.body = value.to_json_string().into_bytes();
        self
    }

    /// Serializes a typed `ToJson` value directly as an `application/json` request body.
    pub fn json_typed<T: crate::http::json::ToJson + ?Sized>(mut self, value: &T) -> Self {
        self.body_stream = None;
        self.headers.set("Content-Type", "application/json");
        self.body = value.to_json_bytes();
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Overrides the automatic retry/backoff policy for this request.
    pub fn retry(mut self, policy: RetryPolicy) -> Self {
        self.retry_policy = Some(policy);
        self
    }

    /// Sends this request over HTTP/2 (`h2` via TLS ALPN for `https://`, or `h2c` prior knowledge
    /// for `http://`), reusing pooled HTTP/2 connections per host.
    pub fn http2(mut self) -> Self {
        self.use_http2 = true;
        self.use_http3 = false;
        self
    }

    /// Sends this request over HTTP/3 (RFC 9114 + QUIC/UDP), reusing pooled QUIC sessions per host.
    pub fn http3(mut self) -> Self {
        self.use_http3 = true;
        self.use_http2 = false;
        self
    }

    pub async fn send(mut self) -> Result<ClientResponse> {
        let timeout = self.timeout.unwrap_or(self.client.inner.config.timeout);
        let deadline = Instant::now() + timeout;
        let policy = self
            .retry_policy
            .take()
            .or_else(|| self.client.inner.config.retry_policy.clone());

        let can_retry = policy.as_ref().is_some_and(|p| {
            p.max_retries > 0 && self.body_stream.is_none() && p.allows_method(&self.method)
        });
        if !can_retry {
            return self.send_once(timeout, deadline).await;
        }

        let policy = policy.unwrap();
        for attempt in 0..=policy.max_retries {
            let req_clone = ClientRequest {
                client: self.client.clone(),
                method: self.method.clone(),
                target: self.target.clone(),
                headers: self.headers.clone(),
                body: self.body.clone(),
                body_stream: None,
                timeout: self.timeout,
                use_http2: self.use_http2,
                use_http3: self.use_http3,
                retry_policy: None,
            };
            match req_clone.send_once(timeout, deadline).await {
                Ok(resp) => {
                    if attempt < policy.max_retries
                        && RetryPolicy::is_retryable_status(resp.status.as_u16())
                    {
                        let retry_after = resp
                            .header("retry-after")
                            .and_then(|v| v.trim().parse::<u64>().ok());
                        let delay = policy.backoff_delay(attempt, retry_after);
                        if Instant::now() + delay < deadline {
                            if !delay.is_zero() {
                                sleep(delay).await;
                            }
                            continue;
                        }
                    }
                    return Ok(resp);
                }
                Err(Error::Io(e)) if attempt < policy.max_retries => {
                    let delay = policy.backoff_delay(attempt, None);
                    if Instant::now() + delay < deadline {
                        if !delay.is_zero() {
                            sleep(delay).await;
                        }
                        continue;
                    }
                    return Err(Error::Io(e));
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    fn headers_with_cookies(
        client: &Client,
        base_headers: &HeaderMap,
        url: &ParsedUrl,
    ) -> HeaderMap {
        let mut hdrs = base_headers.clone();
        if let Some(ref jar) = client.inner.config.cookie_jar {
            if let Some(cookie_val) =
                jar.cookie_header(&url.host, &url.path_and_query, url.scheme == Scheme::Https)
            {
                let merged = match hdrs.get("cookie") {
                    Some(existing) if !existing.trim().is_empty() => {
                        format!("{existing}; {cookie_val}")
                    }
                    _ => cookie_val,
                };
                hdrs.set("Cookie", merged);
            }
        }
        hdrs
    }

    fn store_response_cookies(client: &Client, url: &ParsedUrl, resp_headers: &HeaderMap) {
        if let Some(ref jar) = client.inner.config.cookie_jar {
            jar.store_from_headers(&url.host, &url.path_and_query, resp_headers);
        }
    }

    async fn send_once(self, timeout: Duration, deadline: Instant) -> Result<ClientResponse> {
        let auto_decomp = self.client.inner.config.auto_decompress;
        let max_body = self.client.inner.config.max_response_bytes;

        if self.use_http2 {
            let RequestTarget::Url(ref raw_url) = self.target else {
                return Err(Error::Config(
                    "HTTP/2 client requires an http:// or https:// URL".into(),
                ));
            };
            let url = ParsedUrl::parse(raw_url)?;
            let scheme_str = match url.scheme {
                Scheme::Http => "http",
                Scheme::Https => "https",
            };
            let key = PoolKey::Tcp {
                scheme: url.scheme,
                host: url.host.clone(),
                port: url.port,
            };
            let authority = url.host_header();
            let ua = self.client.inner.config.user_agent.clone();
            let req_headers = Self::headers_with_cookies(&self.client, &self.headers, &url);

            let mut body_stream = self.body_stream;
            let mut resp = None;
            let max_attempts = if body_stream.is_some() { 1 } else { 2 };
            let mut last_err = None;
            for attempt in 0..max_attempts {
                let (mux, from_pool) = self
                    .client
                    .get_or_connect_h2_mux(
                        &key,
                        url.scheme,
                        &url.host,
                        url.port,
                        attempt == 0,
                        deadline,
                    )
                    .await?;

                match mux
                    .send_request(
                        self.method.clone(),
                        scheme_str.to_owned(),
                        authority.clone(),
                        url.path_and_query.clone(),
                        req_headers.clone(),
                        self.body.clone(),
                        body_stream.take(),
                        ua.clone(),
                        auto_decomp,
                        max_body,
                        deadline,
                    )
                    .await
                {
                    Ok(r) => {
                        resp = Some(r);
                        break;
                    }
                    Err(e) if from_pool && attempt + 1 < max_attempts => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            let mut resp = match resp {
                Some(r) => r,
                None => {
                    return Err(last_err.unwrap_or_else(|| {
                        Error::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "HTTP/2 request failed",
                        ))
                    }));
                }
            };
            Self::store_response_cookies(&self.client, &url, &resp.headers);
            if auto_decomp && !resp.body.is_empty() {
                maybe_decompress_response(&mut resp, max_body)?;
            }
            return Ok(resp);
        }

        if self.use_http3 {
            let RequestTarget::Url(ref raw_url) = self.target else {
                return Err(Error::Config("HTTP/3 requires an https:// URL".into()));
            };
            let url = ParsedUrl::parse(raw_url)?;
            if url.scheme != Scheme::Https {
                return Err(Error::Config(
                    "HTTP/3 requires an https:// URL scheme".into(),
                ));
            }
            let mut hdrs = Self::headers_with_cookies(&self.client, &self.headers, &url);
            let mut body = self.body;
            if let Some(mut bs) = self.body_stream {
                loop {
                    let next = std::future::poll_fn(|cx| match bs.poll_chunk(cx.waker()) {
                        StreamPoll::Ready(chunk) => Poll::Ready(Some(chunk)),
                        StreamPoll::Pending => Poll::Pending,
                        StreamPoll::Done => Poll::Ready(None),
                    })
                    .await;
                    match next {
                        Some(chunk) => body.extend_from_slice(&chunk),
                        None => break,
                    }
                }
            }

            if !hdrs.contains("user-agent") && !self.client.inner.config.user_agent.is_empty() {
                hdrs.set("user-agent", self.client.inner.config.user_agent.clone());
            }
            if auto_decomp && !hdrs.contains("accept-encoding") {
                let encs: Vec<&str> = available_encodings()
                    .iter()
                    .map(|e| e.header_value())
                    .collect();
                if !encs.is_empty() {
                    hdrs.set("accept-encoding", encs.join(", "));
                }
            }

            let h3_key: H3PoolKey = (url.host.clone(), url.port);

            // Fast path: reuse a live pooled QUIC session for this host:port.
            let mut h3_out = None;
            if let Some(mut pooled_h3) = self.client.take_pooled_h3(&h3_key) {
                let m = self.method.clone();
                let pq = url.path_and_query.clone();
                let h = hdrs.clone();
                let b = body.clone();
                let res = spawn_blocking(move || {
                    let r = pooled_h3.request_with_trailers_sync(&m, &pq, &h, &b);
                    (pooled_h3, r)
                })
                .await;
                if let Ok((h3_conn, Ok(ok))) = res {
                    self.client.put_pooled_h3(h3_key.clone(), h3_conn);
                    h3_out = Some(ok);
                }
            }

            if h3_out.is_none() {
                let addrs = self.client.resolve_cached(&url.host, url.port).await?;
                let tls_cfg = TlsClientConfig {
                    server_name: url.host.clone(),
                    insecure_skip_verify: self.client.inner.config.insecure_skip_verify,
                    ca_pem: self.client.inner.config.ca_pem.clone(),
                    alpn_protocols: vec!["h3".to_owned()],
                };
                let mut last_err = None;
                for addr in addrs {
                    let auth = url.host_header();
                    let pq = url.path_and_query.clone();
                    let m = self.method.clone();
                    let h = hdrs.clone();
                    let b = body.clone();
                    let tcfg = tls_cfg.clone();
                    let res = spawn_blocking(move || {
                        let mut c = H3Client::connect_sync(addr, auth, &tcfg, timeout, max_body)?;
                        let out = c.request_with_trailers_sync(&m, &pq, &h, &b)?;
                        Ok::<_, Error>((c, out))
                    })
                    .await
                    .map_err(|_| Error::Io(io::Error::other("HTTP/3 client task panicked")))?;
                    match res {
                        Ok((h3_conn, ok)) => {
                            self.client.put_pooled_h3(h3_key.clone(), h3_conn);
                            h3_out = Some(ok);
                            break;
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
                if h3_out.is_none() {
                    return Err(last_err.unwrap_or_else(|| {
                        Error::Config(format!("failed to connect HTTP/3 host '{}'", url.host))
                    }));
                }
            }

            let (status, headers, body, trailers) = h3_out.unwrap();
            Self::store_response_cookies(&self.client, &url, &headers);
            let mut resp = ClientResponse {
                status,
                headers,
                body,
                trailers,
            };
            if auto_decomp && !resp.body.is_empty() {
                maybe_decompress_response(&mut resp, max_body)?;
            }
            return Ok(resp);
        }

        let proxy = self.client.parsed_proxy()?;

        if let Some(body_stream) = self.body_stream {
            let (key, head_wire, url_opt) = match self.target {
                RequestTarget::Unix { socket, path } => {
                    let target_path = if path.starts_with('/') {
                        path
                    } else {
                        format!("/{path}")
                    };
                    let head = serialize_request_head_chunked(
                        &self.method,
                        &target_path,
                        "localhost",
                        &self.headers,
                        &self.client.inner.config.user_agent,
                        auto_decomp,
                    );
                    (PoolKey::Unix(socket), head, None)
                }
                RequestTarget::Url(ref raw_url) => {
                    let url = ParsedUrl::parse(raw_url)?;
                    let mut req_headers = Self::headers_with_cookies(&self.client, &self.headers, &url);
                    let target_uri = if let Some(ref p) = proxy {
                        if url.scheme == Scheme::Http {
                            if let Some(ref auth) = p.basic_auth {
                                req_headers.set("Proxy-Authorization", auth.clone());
                            }
                            format!("http://{}{}", url.host_header(), url.path_and_query)
                        } else {
                            url.path_and_query.clone()
                        }
                    } else {
                        url.path_and_query.clone()
                    };
                    let head = serialize_request_head_chunked(
                        &self.method,
                        &target_uri,
                        &url.host_header(),
                        &req_headers,
                        &self.client.inner.config.user_agent,
                        auto_decomp,
                    );
                    (
                        PoolKey::Tcp {
                            scheme: url.scheme,
                            host: url.host.clone(),
                            port: url.port,
                        },
                        head,
                        Some(url),
                    )
                }
            };
            let is_head = self.method == Method::Head;
            let mut resp = self
                .client
                .execute_once_streaming_body(key, &head_wire, body_stream, is_head, deadline)
                .await?;
            if let Some(ref url) = url_opt {
                Self::store_response_cookies(&self.client, url, &resp.headers);
            }
            if auto_decomp && !resp.body.is_empty() {
                maybe_decompress_response(&mut resp, max_body)?;
            }
            return Ok(resp);
        }

        let mut resp = match self.target {
            RequestTarget::Unix { socket, path } => {
                let target_path = if path.starts_with('/') {
                    path
                } else {
                    format!("/{path}")
                };
                let wire = serialize_request(
                    &self.method,
                    &target_path,
                    "localhost",
                    &self.headers,
                    &self.body,
                    &self.client.inner.config.user_agent,
                    auto_decomp,
                );
                let is_head = self.method == Method::Head;
                self.client
                    .execute_once(PoolKey::Unix(socket), &wire, is_head, deadline)
                    .await?
            }
            RequestTarget::Url(ref raw_url) => {
                let mut current_url = ParsedUrl::parse(raw_url)?;
                let mut method = self.method.clone();
                let mut body = self.body.clone();
                let max_redirects = self.client.inner.config.max_redirects;

                let mut final_resp = None;
                for redirects in 0..=max_redirects {
                    let mut req_headers =
                        Self::headers_with_cookies(&self.client, &self.headers, &current_url);
                    let target_uri = if let Some(ref p) = proxy {
                        if current_url.scheme == Scheme::Http {
                            if let Some(ref auth) = p.basic_auth {
                                req_headers.set("Proxy-Authorization", auth.clone());
                            }
                            format!(
                                "http://{}{}",
                                current_url.host_header(),
                                current_url.path_and_query
                            )
                        } else {
                            current_url.path_and_query.clone()
                        }
                    } else {
                        current_url.path_and_query.clone()
                    };
                    let wire = serialize_request(
                        &method,
                        &target_uri,
                        &current_url.host_header(),
                        &req_headers,
                        &body,
                        &self.client.inner.config.user_agent,
                        auto_decomp,
                    );
                    let key = PoolKey::Tcp {
                        scheme: current_url.scheme,
                        host: current_url.host.clone(),
                        port: current_url.port,
                    };
                    let is_head = method == Method::Head;
                    let resp = self
                        .client
                        .execute_once(key, &wire, is_head, deadline)
                        .await?;
                    Self::store_response_cookies(&self.client, &current_url, &resp.headers);

                    let code = resp.status.as_u16();
                    let is_redirect = matches!(code, 301 | 302 | 303 | 307 | 308);
                    if !is_redirect || redirects >= max_redirects {
                        final_resp = Some(resp);
                        break;
                    }
                    let Some(loc) = resp.header("location") else {
                        final_resp = Some(resp);
                        break;
                    };
                    current_url = current_url.resolve_redirect(loc)?;
                    if code == 303 || ((code == 301 || code == 302) && method == Method::Post) {
                        method = Method::Get;
                        body.clear();
                    }
                }
                final_resp.unwrap()
            }
        };

        if auto_decomp && !resp.body.is_empty() {
            maybe_decompress_response(&mut resp, max_body)?;
        }
        Ok(resp)
    }

    /// Sends the request and returns headers immediately for O(1)-RAM chunk-by-chunk / SSE / gRPC
    /// streaming across HTTP/1.1, HTTP/2 (`h2`/`h2c`), and HTTP/3 (QUIC).
    pub async fn send_streaming(self) -> Result<StreamingClientResponse> {
        let timeout = self.timeout.unwrap_or(self.client.inner.config.timeout);
        let deadline = Instant::now() + timeout;
        let auto_decomp = self.client.inner.config.auto_decompress;

        if self.use_http2 {
            let RequestTarget::Url(raw_url) = self.target else {
                return Err(Error::Config(
                    "HTTP/2 streaming client requires an http:// or https:// URL".into(),
                ));
            };
            let url = ParsedUrl::parse(&raw_url)?;
            let scheme_str = match url.scheme {
                Scheme::Http => "http",
                Scheme::Https => "https",
            };
            let key = PoolKey::Tcp {
                scheme: url.scheme,
                host: url.host.clone(),
                port: url.port,
            };
            let authority = url.host_header();
            let ua = self.client.inner.config.user_agent.clone();
            let mut body_stream = self.body_stream;
            let max_attempts = if body_stream.is_some() { 1 } else { 2 };
            let mut last_err = None;
            for attempt in 0..max_attempts {
                let (mux, from_pool) = self
                    .client
                    .get_or_connect_h2_mux(
                        &key,
                        url.scheme,
                        &url.host,
                        url.port,
                        attempt == 0,
                        deadline,
                    )
                    .await?;
                match mux
                    .open_request(
                        self.method.clone(),
                        scheme_str.to_owned(),
                        authority.clone(),
                        url.path_and_query.clone(),
                        self.headers.clone(),
                        self.body.clone(),
                        body_stream.take(),
                        ua.clone(),
                        auto_decomp,
                        deadline,
                    )
                    .await
                {
                    Ok(handle) => {
                        let status = handle.status();
                        let headers = handle.headers().clone();
                        let content_length = headers
                            .get("content-length")
                            .and_then(|s| s.trim().parse::<usize>().ok());
                        return Ok(StreamingClientResponse {
                            status,
                            headers,
                            trailers: HeaderMap::new(),
                            content_length,
                            is_chunked: false,
                            source: StreamSource::Http2(handle),
                        });
                    }
                    Err(e) if from_pool && attempt + 1 < max_attempts => {
                        last_err = Some(e);
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            return Err(last_err.unwrap_or_else(|| {
                Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "HTTP/2 streaming request failed",
                ))
            }));
        }

        if self.use_http3 {
            let resp = self.send().await?;
            let content_length = Some(resp.body.len());
            let body_opt = if resp.body.is_empty() {
                None
            } else {
                Some(resp.body)
            };
            return Ok(StreamingClientResponse {
                status: resp.status,
                headers: resp.headers,
                trailers: resp.trailers,
                content_length,
                is_chunked: false,
                source: StreamSource::Http3 { body: body_opt },
            });
        }

        if let Some(body_stream) = self.body_stream {
            let (key, head_wire) = match self.target {
                RequestTarget::Unix { socket, path } => {
                    let target_path = if path.starts_with('/') {
                        path
                    } else {
                        format!("/{path}")
                    };
                    let head = serialize_request_head_chunked(
                        &self.method,
                        &target_path,
                        "localhost",
                        &self.headers,
                        &self.client.inner.config.user_agent,
                        auto_decomp,
                    );
                    (PoolKey::Unix(socket), head)
                }
                RequestTarget::Url(raw_url) => {
                    let url = ParsedUrl::parse(&raw_url)?;
                    let head = serialize_request_head_chunked(
                        &self.method,
                        &url.path_and_query,
                        &url.host_header(),
                        &self.headers,
                        &self.client.inner.config.user_agent,
                        auto_decomp,
                    );
                    (
                        PoolKey::Tcp {
                            scheme: url.scheme,
                            host: url.host,
                            port: url.port,
                        },
                        head,
                    )
                }
            };
            let is_head = self.method == Method::Head;
            let mut stream = self.client.connect_key(&key, deadline).await?;
            stream.write_all(&head_wire, deadline).await?;
            let mut bs = body_stream;
            loop {
                let next = std::future::poll_fn(|cx| match bs.poll_chunk(cx.waker()) {
                    StreamPoll::Ready(chunk) => Poll::Ready(Some(chunk)),
                    StreamPoll::Pending => Poll::Pending,
                    StreamPoll::Done => Poll::Ready(None),
                })
                .await;
                match next {
                    Some(chunk) if !chunk.is_empty() => {
                        let mut frame = Vec::with_capacity(chunk.len() + 24);
                        frame.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                        frame.extend_from_slice(&chunk);
                        frame.extend_from_slice(b"\r\n");
                        stream.write_all(&frame, deadline).await?;
                    }
                    Some(_) => {}
                    None => {
                        stream.write_all(b"0\r\n\r\n", deadline).await?;
                        break;
                    }
                }
            }
            return match read_http_response_head(&mut stream, deadline).await {
                Ok((status, is_http11, headers, leftover)) => build_streaming_response(
                    self.client,
                    key,
                    stream,
                    status,
                    is_http11,
                    headers,
                    leftover,
                    is_head,
                    deadline,
                ),
                Err(ReadRespError::StaleConnection) => Err(Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "upstream closed connection before response headers",
                ))),
                Err(ReadRespError::Other(e)) => Err(e),
            };
        }

        match self.target {
            RequestTarget::Unix { socket, path } => {
                let target_path = if path.starts_with('/') {
                    path
                } else {
                    format!("/{path}")
                };
                let wire = serialize_request(
                    &self.method,
                    &target_path,
                    "localhost",
                    &self.headers,
                    &self.body,
                    &self.client.inner.config.user_agent,
                    auto_decomp,
                );
                let is_head = self.method == Method::Head;
                self.client
                    .execute_streaming_once(PoolKey::Unix(socket), &wire, is_head, deadline)
                    .await
            }
            RequestTarget::Url(raw_url) => {
                let url = ParsedUrl::parse(&raw_url)?;
                let wire = serialize_request(
                    &self.method,
                    &url.path_and_query,
                    &url.host_header(),
                    &self.headers,
                    &self.body,
                    &self.client.inner.config.user_agent,
                    auto_decomp,
                );
                let key = PoolKey::Tcp {
                    scheme: url.scheme,
                    host: url.host,
                    port: url.port,
                };
                let is_head = self.method == Method::Head;
                self.client
                    .execute_streaming_once(key, &wire, is_head, deadline)
                    .await
            }
        }
    }
}

fn maybe_decompress_response(resp: &mut ClientResponse, max_bytes: usize) -> Result<()> {
    let Some(ce) = resp.headers.get("content-encoding") else {
        return Ok(());
    };
    let enc = match ce.trim().to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => Encoding::Gzip,
        "zstd" => Encoding::Zstd,
        "br" => Encoding::Brotli,
        _ => return Ok(()),
    };
    let decoded = decompress_body(enc, &resp.body, max_bytes).ok_or_else(|| {
        Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "failed to decompress upstream response body (corrupt or exceeded max_response_bytes)",
        ))
    })?;
    resp.body = decoded;
    resp.headers.remove("content-encoding");
    resp.headers.remove("content-length");
    Ok(())
}

enum StreamFraming {
    Done,
    ContentLength(usize),
    Chunked(ChunkedDecoder),
    CloseDelimited,
}

enum StreamSource {
    Http1 {
        client: Client,
        pool_key: PoolKey,
        stream: Option<AsyncStream>,
        keep_alive: bool,
        buf: Vec<u8>,
        pos: usize,
        framing: StreamFraming,
        deadline: Instant,
    },
    Http2(H2StreamHandle),
    Http3 {
        body: Option<Vec<u8>>,
    },
}

/// Incremental HTTP/1.1, HTTP/2, or HTTP/3 client response yielding body chunks as they arrive
/// (for SSE, gRPC, and O(1)-RAM streaming reverse proxies), plus trailing headers after EOF.
pub struct StreamingClientResponse {
    status: StatusCode,
    headers: HeaderMap,
    trailers: HeaderMap,
    content_length: Option<usize>,
    is_chunked: bool,
    source: StreamSource,
}

impl StreamingClientResponse {
    #[inline]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    #[inline]
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    #[inline]
    pub fn trailers(&self) -> &HeaderMap {
        &self.trailers
    }

    pub fn take_trailers(&mut self) -> HeaderMap {
        std::mem::take(&mut self.trailers)
    }

    #[inline]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)
    }

    #[inline]
    pub fn content_length(&self) -> Option<usize> {
        self.content_length
    }

    #[inline]
    pub fn is_chunked(&self) -> bool {
        self.is_chunked
    }

    /// True if this streaming response is backed by HTTP/2 (where response trailers may arrive
    /// after the body even when `Content-Length` is known).
    #[inline]
    pub fn is_http2(&self) -> bool {
        matches!(self.source, StreamSource::Http2(_))
    }

    fn return_to_pool_if_clean(&mut self) {
        if let StreamSource::Http1 {
            client,
            pool_key,
            stream,
            keep_alive,
            buf,
            pos,
            ..
        } = &mut self.source
        {
            if *keep_alive && *pos == buf.len() {
                if let Some(s) = stream.take() {
                    client.put_pooled(pool_key.clone(), s);
                }
            } else {
                *stream = None;
            }
        }
    }

    /// Reads the next decoded body chunk as soon as bytes arrive on the wire.
    /// Returns `Ok(None)` cleanly at end-of-body (populating [`Self::trailers`]) and returns
    /// keep-alive sockets to the pool.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        match &mut self.source {
            StreamSource::Http2(handle) => match handle.next_chunk().await? {
                Some(chunk) => Ok(Some(chunk)),
                None => {
                    let tr = handle.take_trailers();
                    for (k, v) in tr.iter() {
                        self.trailers.append(k, v);
                    }
                    Ok(None)
                }
            },
            StreamSource::Http3 { body } => Ok(body.take()),
            StreamSource::Http1 { .. } => {
                let mut tmp = [0u8; 64 * 1024];
                loop {
                    let StreamSource::Http1 {
                        stream,
                        buf,
                        pos,
                        framing,
                        deadline,
                        ..
                    } = &mut self.source
                    else {
                        unreachable!()
                    };
                    match framing {
                        StreamFraming::Done => {
                            self.return_to_pool_if_clean();
                            return Ok(None);
                        }
                        StreamFraming::ContentLength(0) => {
                            *framing = StreamFraming::Done;
                            self.return_to_pool_if_clean();
                            return Ok(None);
                        }
                        StreamFraming::ContentLength(ref mut rem) => {
                            if *pos < buf.len() {
                                let avail = buf.len() - *pos;
                                let take = avail.min(*rem);
                                let chunk = buf[*pos..*pos + take].to_vec();
                                *pos += take;
                                *rem -= take;
                                if *pos == buf.len() {
                                    buf.clear();
                                    *pos = 0;
                                }
                                if *rem == 0 {
                                    *framing = StreamFraming::Done;
                                    self.return_to_pool_if_clean();
                                }
                                return Ok(Some(chunk));
                            }
                            let Some(ref mut s) = stream else {
                                return Ok(None);
                            };
                            let want = (*rem).min(tmp.len());
                            let n = s.read(&mut tmp[..want], *deadline).await?;
                            if n == 0 {
                                *stream = None;
                                *framing = StreamFraming::Done;
                                return Err(Error::Io(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "upstream EOF before Content-Length satisfied",
                                )));
                            }
                            *rem -= n;
                            let chunk = tmp[..n].to_vec();
                            if *rem == 0 {
                                *framing = StreamFraming::Done;
                                self.return_to_pool_if_clean();
                            }
                            return Ok(Some(chunk));
                        }
                        StreamFraming::Chunked(ref mut dec) => {
                            let mut out = Vec::new();
                            match dec.decode(&buf[*pos..], &mut out) {
                                BodyDecode::Complete { consumed, trailers } => {
                                    *pos += consumed;
                                    if *pos == buf.len() {
                                        buf.clear();
                                        *pos = 0;
                                    }
                                    for (k, v) in trailers.iter() {
                                        self.trailers.append(k, v);
                                    }
                                    *framing = StreamFraming::Done;
                                    self.return_to_pool_if_clean();
                                    if !out.is_empty() {
                                        return Ok(Some(out));
                                    }
                                    return Ok(None);
                                }
                                BodyDecode::NeedMore { consumed } => {
                                    *pos += consumed;
                                    if *pos == buf.len() {
                                        buf.clear();
                                        *pos = 0;
                                    } else if *pos >= 4096 {
                                        buf.drain(..*pos);
                                        *pos = 0;
                                    }
                                    if !out.is_empty() {
                                        return Ok(Some(out));
                                    }
                                    let Some(ref mut s) = stream else {
                                        return Ok(None);
                                    };
                                    let n = s.read(&mut tmp, *deadline).await?;
                                    if n == 0 {
                                        *stream = None;
                                        *framing = StreamFraming::Done;
                                        return Err(Error::Io(io::Error::new(
                                            io::ErrorKind::UnexpectedEof,
                                            "upstream EOF during chunked response",
                                        )));
                                    }
                                    buf.extend_from_slice(&tmp[..n]);
                                }
                                BodyDecode::Error { .. } => {
                                    *stream = None;
                                    *framing = StreamFraming::Done;
                                    return Err(Error::Io(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "malformed chunked response from upstream",
                                    )));
                                }
                            }
                        }
                        StreamFraming::CloseDelimited => {
                            if *pos < buf.len() {
                                let chunk = buf[*pos..].to_vec();
                                buf.clear();
                                *pos = 0;
                                return Ok(Some(chunk));
                            }
                            let Some(ref mut s) = stream else {
                                *framing = StreamFraming::Done;
                                return Ok(None);
                            };
                            let n = s.read(&mut tmp, *deadline).await?;
                            if n == 0 {
                                *stream = None;
                                *framing = StreamFraming::Done;
                                return Ok(None);
                            }
                            return Ok(Some(tmp[..n].to_vec()));
                        }
                    }
                }
            }
        }
    }

    /// Reads the entire remaining body into memory (up to `max_bytes`).
    pub async fn collect_body(&mut self, max_bytes: usize) -> Result<Vec<u8>> {
        if let StreamSource::Http1 {
            buf,
            pos,
            framing: StreamFraming::ContentLength(rem),
            ..
        } = &mut self.source
        {
            let rem_val = *rem;
            if rem_val > max_bytes {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "upstream response exceeded max_response_bytes",
                )));
            }
            let avail = buf.len().saturating_sub(*pos);
            if avail >= rem_val {
                let out = if *pos == 0 && buf.len() == rem_val {
                    std::mem::take(buf)
                } else {
                    let v = buf[*pos..*pos + rem_val].to_vec();
                    *pos += rem_val;
                    if *pos == buf.len() {
                        buf.clear();
                        *pos = 0;
                    }
                    v
                };
                if let StreamSource::Http1 { framing, .. } = &mut self.source {
                    *framing = StreamFraming::Done;
                }
                self.return_to_pool_if_clean();
                return Ok(out);
            }
        }
        let cap = self.content_length.unwrap_or(0).min(max_bytes);
        let mut out = Vec::with_capacity(cap);
        while let Some(chunk) = self.next_chunk().await? {
            if out.len() + chunk.len() > max_bytes {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "upstream response exceeded max_response_bytes",
                )));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone)]
pub struct ClientResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
    trailers: HeaderMap,
}

impl ClientResponse {
    #[allow(dead_code)]
    pub(crate) fn from_parts(status: StatusCode, headers: HeaderMap, body: Vec<u8>) -> Self {
        Self {
            status,
            headers,
            body,
            trailers: HeaderMap::new(),
        }
    }

    pub(crate) fn from_parts_with_trailers(
        status: StatusCode,
        headers: HeaderMap,
        body: Vec<u8>,
        trailers: HeaderMap,
    ) -> Self {
        Self {
            status,
            headers,
            body,
            trailers,
        }
    }

    #[inline]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    #[inline]
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    #[inline]
    pub fn trailers(&self) -> &HeaderMap {
        &self.trailers
    }

    #[inline]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)
    }

    #[inline]
    pub fn body_bytes(&self) -> &[u8] {
        &self.body
    }

    pub fn text(&self) -> std::result::Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.body)
    }

    pub fn json(&self) -> std::result::Result<JsonValue, JsonError> {
        JsonValue::parse_bytes(&self.body)
    }

    /// Deserializes the response body directly into a typed `FromJson` value with zero DOM allocations.
    pub fn json_as<T: crate::http::json::FromJson>(&self) -> std::result::Result<T, JsonError> {
        T::from_json_bytes(&self.body)
    }

    pub fn into_body(self) -> Vec<u8> {
        self.body
    }
}

/// Top-level convenience helper (analogous to JS/Bun `fetch(url)`) using a shared pooled [`Client`].
pub async fn fetch(url: &str) -> Result<ClientResponse> {
    static DEFAULT_CLIENT: OnceLock<Client> = OnceLock::new();
    let client = DEFAULT_CLIENT.get_or_init(Client::new);
    client.get(url).send().await
}

fn serialize_request(
    method: &Method,
    path_and_query: &str,
    default_host: &str,
    headers: &HeaderMap,
    body: &[u8],
    user_agent: &str,
    auto_decompress: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(method.as_str().as_bytes());
    out.push(b' ');
    out.extend_from_slice(path_and_query.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");

    let mut has_host = false;
    let mut has_ua = false;
    let mut has_connection = false;
    let mut has_accept_encoding = false;
    for (name, val) in headers.iter() {
        let lower = name.to_ascii_lowercase();
        if lower == "content-length" || lower == "transfer-encoding" {
            continue;
        }
        if lower == "host" {
            has_host = true;
        } else if lower == "user-agent" {
            has_ua = true;
        } else if lower == "connection" {
            has_connection = true;
        } else if lower == "accept-encoding" {
            has_accept_encoding = true;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(val.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    if !has_host {
        out.extend_from_slice(b"Host: ");
        out.extend_from_slice(default_host.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !has_ua && !user_agent.is_empty() {
        out.extend_from_slice(b"User-Agent: ");
        out.extend_from_slice(user_agent.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if auto_decompress && !has_accept_encoding {
        let encs = available_encodings();
        if !encs.is_empty() {
            out.extend_from_slice(b"Accept-Encoding: ");
            for (i, e) in encs.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                out.extend_from_slice(e.header_value().as_bytes());
            }
            out.extend_from_slice(b"\r\n");
        }
    }
    if !has_connection {
        out.extend_from_slice(b"Connection: keep-alive\r\n");
    }
    if !body.is_empty() || matches!(method, Method::Post | Method::Put | Method::Patch) {
        out.extend_from_slice(b"Content-Length: ");
        out.extend_from_slice(body.len().to_string().as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

fn serialize_request_head_chunked(
    method: &Method,
    path_and_query: &str,
    default_host: &str,
    headers: &HeaderMap,
    user_agent: &str,
    auto_decompress: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(method.as_str().as_bytes());
    out.push(b' ');
    out.extend_from_slice(path_and_query.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");

    let mut has_host = false;
    let mut has_ua = false;
    let mut has_connection = false;
    let mut has_accept_encoding = false;
    for (name, val) in headers.iter() {
        let lower = name.to_ascii_lowercase();
        if lower == "content-length" || lower == "transfer-encoding" {
            continue;
        }
        if lower == "host" {
            has_host = true;
        } else if lower == "user-agent" {
            has_ua = true;
        } else if lower == "connection" {
            has_connection = true;
        } else if lower == "accept-encoding" {
            has_accept_encoding = true;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(val.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    if !has_host {
        out.extend_from_slice(b"Host: ");
        out.extend_from_slice(default_host.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !has_ua && !user_agent.is_empty() {
        out.extend_from_slice(b"User-Agent: ");
        out.extend_from_slice(user_agent.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if auto_decompress && !has_accept_encoding {
        let encs = available_encodings();
        if !encs.is_empty() {
            out.extend_from_slice(b"Accept-Encoding: ");
            for (i, e) in encs.iter().enumerate() {
                if i > 0 {
                    out.extend_from_slice(b", ");
                }
                out.extend_from_slice(e.header_value().as_bytes());
            }
            out.extend_from_slice(b"\r\n");
        }
    }
    if !has_connection {
        out.extend_from_slice(b"Connection: keep-alive\r\n");
    }
    out.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
    out
}

async fn read_http_response_head(
    stream: &mut AsyncStream,
    deadline: Instant,
) -> std::result::Result<(StatusCode, bool, HeaderMap, Vec<u8>), ReadRespError> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];

    loop {
        if let Some(end) = find_header_end(&buf) {
            let head_slice = &buf[..end];
            let next_pos = end + 4;
            let (status, is_http11, headers) =
                parse_response_head(head_slice).map_err(ReadRespError::Other)?;
            let code = status.as_u16();
            if (100..200).contains(&code) && code != 101 {
                buf.drain(..next_pos);
                continue;
            }
            let leftover = buf.split_off(next_pos);
            return Ok((status, is_http11, headers, leftover));
        }

        if buf.len() > MAX_RESPONSE_HEADER_BYTES {
            return Err(ReadRespError::Other(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "upstream response headers exceeded limit",
            ))));
        }

        let n = match stream.read(&mut tmp, deadline).await {
            Ok(n) => n,
            Err(e) => {
                if buf.is_empty() {
                    return Err(ReadRespError::StaleConnection);
                }
                return Err(ReadRespError::Other(e));
            }
        };
        if n == 0 {
            if buf.is_empty() {
                return Err(ReadRespError::StaleConnection);
            }
            return Err(ReadRespError::Other(Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream closed connection mid-headers",
            ))));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

#[allow(clippy::too_many_arguments)]
fn build_streaming_response(
    client: Client,
    pool_key: PoolKey,
    stream: AsyncStream,
    status: StatusCode,
    is_http11: bool,
    headers: HeaderMap,
    leftover: Vec<u8>,
    is_head: bool,
    deadline: Instant,
) -> Result<StreamingClientResponse> {
    let mut conn_keep_alive = is_http11;
    for conn_hdr in headers.get_all("connection") {
        for tok in conn_hdr.split(',') {
            let t = tok.trim();
            if t.eq_ignore_ascii_case("close") {
                conn_keep_alive = false;
            } else if t.eq_ignore_ascii_case("keep-alive") && !is_http11 {
                conn_keep_alive = true;
            }
        }
    }

    let code = status.as_u16();
    let no_body = is_head || code == 204 || code == 304 || (100..200).contains(&code);
    let is_chunked = headers
        .get_all("transfer-encoding")
        .any(|v| v.to_ascii_lowercase().contains("chunked"));

    let (framing, content_length, keep_alive) = if no_body {
        (StreamFraming::Done, Some(0), conn_keep_alive)
    } else if is_chunked {
        // Streaming responses can exceed `max_response_bytes` (e.g. live SSE or multi-GB downloads).
        (
            StreamFraming::Chunked(ChunkedDecoder::new(usize::MAX)),
            None,
            conn_keep_alive,
        )
    } else if let Some(cl_str) = headers.get("content-length") {
        let cl: usize = cl_str.trim().parse().map_err(|_| {
            Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Content-Length from upstream",
            ))
        })?;
        (StreamFraming::ContentLength(cl), Some(cl), conn_keep_alive)
    } else {
        (StreamFraming::CloseDelimited, None, false)
    };

    let done_now = matches!(framing, StreamFraming::Done | StreamFraming::ContentLength(0));
    let mut resp = StreamingClientResponse {
        status,
        headers,
        trailers: HeaderMap::new(),
        content_length,
        is_chunked,
        source: StreamSource::Http1 {
            client,
            pool_key,
            stream: Some(stream),
            keep_alive,
            buf: leftover,
            pos: 0,
            framing: if done_now { StreamFraming::Done } else { framing },
            deadline,
        },
    };
    if done_now {
        resp.return_to_pool_if_clean();
    }
    Ok(resp)
}

enum ReadRespError {
    StaleConnection,
    Other(Error),
}

async fn read_http_response(
    stream: &mut AsyncStream,
    is_head: bool,
    max_body: usize,
    deadline: Instant,
) -> std::result::Result<(ClientResponse, bool), ReadRespError> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];

    let (status, is_http11, headers, body_start) = loop {
        // Check if we already have a complete header block.
        if let Some(end) = find_header_end(&buf) {
            let head_slice = &buf[..end];
            let next_pos = end + 4;
            let (status, is_http11, headers) =
                parse_response_head(head_slice).map_err(ReadRespError::Other)?;
            let code = status.as_u16();
            // Skip interim 1xx responses (e.g. 100 Continue, 103 Early Hints) except 101 Switching Protocols.
            if (100..200).contains(&code) && code != 101 {
                buf.drain(..next_pos);
                continue;
            }
            break (status, is_http11, headers, next_pos);
        }

        if buf.len() > MAX_RESPONSE_HEADER_BYTES {
            return Err(ReadRespError::Other(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "upstream response headers exceeded limit",
            ))));
        }

        let n = match stream.read(&mut tmp, deadline).await {
            Ok(n) => n,
            Err(e) => {
                if buf.is_empty() {
                    return Err(ReadRespError::StaleConnection);
                }
                return Err(ReadRespError::Other(e));
            }
        };
        if n == 0 {
            if buf.is_empty() {
                return Err(ReadRespError::StaleConnection);
            }
            return Err(ReadRespError::Other(Error::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "upstream closed connection mid-headers",
            ))));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let mut conn_keep_alive = is_http11;
    for conn_hdr in headers.get_all("connection") {
        for tok in conn_hdr.split(',') {
            let t = tok.trim();
            if t.eq_ignore_ascii_case("close") {
                conn_keep_alive = false;
            } else if t.eq_ignore_ascii_case("keep-alive") && !is_http11 {
                conn_keep_alive = true;
            }
        }
    }

    let code = status.as_u16();
    let no_body = is_head || code == 204 || code == 304 || (100..200).contains(&code);
    if no_body {
        let extra = buf.len() - body_start;
        return Ok((
            ClientResponse {
                status,
                headers,
                body: Vec::new(),
                trailers: HeaderMap::new(),
            },
            conn_keep_alive && extra == 0,
        ));
    }

    let is_chunked = headers
        .get_all("transfer-encoding")
        .any(|v| v.to_ascii_lowercase().contains("chunked"));

    if is_chunked {
        let mut dec = ChunkedDecoder::new(max_body);
        let mut body = Vec::new();
        let mut pos = body_start;
        loop {
            match dec.decode(&buf[pos..], &mut body) {
                BodyDecode::Complete { consumed, trailers } => {
                    pos += consumed;
                    let extra = buf.len() - pos;
                    return Ok((
                        ClientResponse {
                            status,
                            headers,
                            body,
                            trailers,
                        },
                        conn_keep_alive && extra == 0,
                    ));
                }
                BodyDecode::NeedMore { consumed } => {
                    pos += consumed;
                    if pos > 0 {
                        buf.drain(..pos);
                        pos = 0;
                    }
                    let n = stream
                        .read(&mut tmp, deadline)
                        .await
                        .map_err(ReadRespError::Other)?;
                    if n == 0 {
                        return Err(ReadRespError::Other(Error::Io(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "upstream EOF during chunked response body",
                        ))));
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                BodyDecode::Error { .. } => {
                    return Err(ReadRespError::Other(Error::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "malformed chunked response body from upstream",
                    ))));
                }
            }
        }
    }

    if let Some(cl_str) = headers.get("content-length") {
        let cl: usize = cl_str.trim().parse().map_err(|_| {
            ReadRespError::Other(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Content-Length from upstream",
            )))
        })?;
        if cl > max_body {
            return Err(ReadRespError::Other(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "upstream response exceeded max_response_bytes",
            ))));
        }
        let mut body = Vec::with_capacity(cl);
        let already = (buf.len() - body_start).min(cl);
        body.extend_from_slice(&buf[body_start..body_start + already]);
        let extra = (buf.len() - body_start).saturating_sub(cl);
        while body.len() < cl {
            let n = stream
                .read(&mut tmp, deadline)
                .await
                .map_err(ReadRespError::Other)?;
            if n == 0 {
                return Err(ReadRespError::Other(Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "upstream EOF before Content-Length satisfied",
                ))));
            }
            let take = n.min(cl - body.len());
            body.extend_from_slice(&tmp[..take]);
        }
        return Ok((
            ClientResponse {
                status,
                headers,
                body,
                trailers: HeaderMap::new(),
            },
            conn_keep_alive && extra == 0,
        ));
    }

    // Close-delimited body (cannot return socket to keep-alive pool).
    let mut body = buf[body_start..].to_vec();
    if body.len() > max_body {
        return Err(ReadRespError::Other(Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "upstream response exceeded max_response_bytes",
        ))));
    }
    loop {
        let n = stream
            .read(&mut tmp, deadline)
            .await
            .map_err(ReadRespError::Other)?;
        if n == 0 {
            break;
        }
        if body.len() + n > max_body {
            return Err(ReadRespError::Other(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "upstream response exceeded max_response_bytes",
            ))));
        }
        body.extend_from_slice(&tmp[..n]);
    }
    Ok((
        ClientResponse {
            status,
            headers,
            body,
            trailers: HeaderMap::new(),
        },
        false,
    ))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_response_head(raw: &[u8]) -> Result<(StatusCode, bool, HeaderMap)> {
    let text = std::str::from_utf8(raw).map_err(|_| {
        Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "non-UTF-8 response status/headers",
        ))
    })?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or_else(|| {
        Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty response status line",
        ))
    })?;

    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let is_http11 = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported response HTTP version '{version}'"),
            )));
        }
    };
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .and_then(StatusCode::from_u16)
        .ok_or_else(|| {
            Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP response status code",
            ))
        })?;

    let mut headers = HeaderMap::with_capacity(12);
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.append(k.trim(), v.trim());
        }
    }

    Ok((status, is_http11, headers))
}

async fn resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let host_owned = host.to_owned();
    let resolved = spawn_blocking(move || {
        (host_owned.as_str(), port)
            .to_socket_addrs()
            .map(|it| it.collect::<Vec<_>>())
    })
    .await
    .map_err(|_| Error::Io(io::Error::other("DNS resolution task failed")))??;
    if resolved.is_empty() {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!("DNS resolution returned no addresses for '{host}'"),
        )));
    }
    Ok(resolved)
}
