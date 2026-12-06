use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::http::cookie::parse_cookie_header;
use crate::http::headers::EMPTY_HEADER_MAP;
use crate::http::json::{JsonError, JsonValue};
use crate::http::multipart::{parse_multipart, MultipartError, MultipartField};
use crate::http::uri::percent_decode;
use crate::http::{HeaderMap, Method, Uri, Version};

#[derive(Default)]
pub struct Extensions {
    map: Option<HashMap<TypeId, Box<dyn Any + Send + Sync>>>,
}

impl Extensions {
    pub fn insert<T: Send + Sync + 'static>(&mut self, val: T) -> Option<T> {
        self.map
            .get_or_insert_with(HashMap::new)
            .insert(TypeId::of::<T>(), Box::new(val))
            .and_then(|boxed| boxed.downcast::<T>().ok())
            .map(|b| *b)
    }

    pub fn get<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.map
            .as_ref()?
            .get(&TypeId::of::<T>())
            .and_then(|boxed| boxed.downcast_ref::<T>())
    }

    pub fn get_mut<T: Send + Sync + 'static>(&mut self) -> Option<&mut T> {
        self.map
            .as_mut()?
            .get_mut(&TypeId::of::<T>())
            .and_then(|boxed| boxed.downcast_mut::<T>())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathParams {
    /// Stored as `(name, decoded_value, optional_raw_if_percent_decoded)`.
    entries: Vec<(String, String, Option<String>)>,
}

impl PathParams {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn push(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        let raw = value.into();
        if raw.as_bytes().contains(&b'%') {
            if let Some(decoded) = percent_decode(&raw, false) {
                self.entries.push((name, decoded, Some(raw)));
                return;
            }
        }
        self.entries.push((name, raw, None));
    }

    /// Returns the percent-decoded path parameter value (RFC 3986; `+` stays literal).
    /// Falls back to the raw segment if the parameter contained malformed `%` escapes or
    /// non-UTF-8 bytes.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _, _)| k == name)
            .map(|(_, decoded, _)| decoded.as_str())
    }

    /// Returns the raw, undecoded path parameter segment as received on the wire.
    pub fn get_raw(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _, _)| k == name)
            .map(|(_, decoded, raw)| raw.as_deref().unwrap_or(decoded.as_str()))
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .iter()
            .map(|(k, decoded, _)| (k.as_str(), decoded.as_str()))
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub(crate) fn truncate(&mut self, len: usize) {
        self.entries.truncate(len);
    }
}

#[derive(Clone, Debug)]
pub(crate) enum AlpnValue {
    Static(&'static str),
    Shared(Arc<str>),
}

impl AlpnValue {
    #[inline]
    pub(crate) fn from_str_interned(s: &str) -> Self {
        match s {
            "http/1.1" => Self::Static("http/1.1"),
            "h2" => Self::Static("h2"),
            "h3" => Self::Static("h3"),
            other => Self::Shared(Arc::from(other)),
        }
    }

    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::Static(s) => s,
            Self::Shared(s) => s,
        }
    }
}

pub struct Request {
    method: Method,
    uri: Uri,
    version: Version,
    headers: HeaderMap,
    trailers: Option<Box<HeaderMap>>,
    body: Vec<u8>,
    params: PathParams,
    remote_addr: Option<SocketAddr>,
    is_tls: bool,
    alpn: Option<AlpnValue>,
    peer_cert_subject: Option<Arc<str>>,
    extensions: Extensions,
    services: Option<Arc<crate::plugin::ServiceRegistry>>,
}

impl Request {
    #[inline]
    pub fn new(method: Method, uri: Uri, version: Version, headers: HeaderMap) -> Self {
        Self {
            method,
            uri,
            version,
            headers,
            trailers: None,
            body: Vec::new(),
            params: PathParams::new(),
            remote_addr: None,
            is_tls: false,
            alpn: None,
            peer_cert_subject: None,
            extensions: Extensions::default(),
            services: None,
        }
    }

    #[cfg(feature = "cache")]
    pub(crate) fn clone_for_cache_key(&self) -> Self {
        Self::new(
            self.method.clone(),
            self.uri.clone(),
            self.version,
            self.headers.clone(),
        )
    }

    #[inline]
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote_addr
    }

    /// Sets the peer socket address on this request.
    ///
    /// Intended for constructing synthetic requests in unit tests (e.g. with
    /// [`crate::App::handle_in_memory`]); real network connections populate this automatically.
    pub fn set_remote_addr(&mut self, addr: Option<SocketAddr>) {
        self.remote_addr = addr;
    }

    #[inline]
    pub fn is_tls(&self) -> bool {
        self.is_tls
    }

    #[inline]
    pub fn alpn(&self) -> Option<&str> {
        self.alpn.as_ref().map(AlpnValue::as_str)
    }

    #[allow(dead_code)]
    pub(crate) fn set_tls_info(&mut self, is_tls: bool, alpn: Option<Arc<str>>) {
        self.is_tls = is_tls;
        self.alpn = alpn.map(AlpnValue::Shared);
    }

    #[inline]
    pub(crate) fn set_tls_info_alpn(&mut self, is_tls: bool, alpn: Option<AlpnValue>) {
        self.is_tls = is_tls;
        self.alpn = alpn;
    }

    /// Returns the verified mTLS client certificate subject DN (e.g. `"/CN=alice"`), if any.
    #[inline]
    pub fn peer_cert_subject(&self) -> Option<&str> {
        self.peer_cert_subject.as_deref()
    }

    pub(crate) fn set_peer_cert_subject(&mut self, subject: Option<Arc<str>>) {
        self.peer_cert_subject = subject;
    }

    /// Resolves client IP, optionally honoring RFC 7239 `Forwarded` and `X-Forwarded-For`
    /// when running behind a trusted reverse proxy.
    pub fn client_ip(&self, trust_proxy: bool) -> Option<IpAddr> {
        if trust_proxy {
            if let Some(fwd) = self.header("forwarded") {
                if let Some(ip) = parse_forwarded_for(fwd) {
                    return Some(ip);
                }
            }
            if let Some(xff) = self.header("x-forwarded-for") {
                if let Some(first) = xff.split(',').next() {
                    if let Ok(ip) = first.trim().parse::<IpAddr>() {
                        return Some(ip);
                    }
                }
            }
        }
        self.remote_addr.map(|s| s.ip())
    }

    pub fn cookie(&self, name: &str) -> Option<&str> {
        for hdr in self.headers.get_all("cookie") {
            for (k, v) in parse_cookie_header(hdr) {
                if k == name {
                    return Some(v);
                }
            }
        }
        None
    }

    pub fn cookies(&self) -> Vec<(&str, &str)> {
        let mut out = Vec::new();
        for hdr in self.headers.get_all("cookie") {
            out.extend(parse_cookie_header(hdr));
        }
        out
    }

    #[inline]
    pub fn method(&self) -> &Method {
        &self.method
    }

    #[inline]
    pub fn uri(&self) -> &Uri {
        &self.uri
    }

    #[inline]
    pub fn path(&self) -> &str {
        self.uri.path()
    }

    #[inline]
    pub fn query(&self) -> Option<&str> {
        self.uri.query()
    }

    pub fn query_param(&self, key: &str) -> Option<String> {
        self.uri.query_param(key)
    }

    #[inline]
    pub fn version(&self) -> Version {
        self.version
    }

    #[inline]
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    #[inline]
    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    #[inline]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)
    }

    #[inline]
    pub fn trailers(&self) -> &HeaderMap {
        self.trailers.as_deref().unwrap_or(&EMPTY_HEADER_MAP)
    }

    pub(crate) fn set_trailers(&mut self, trailers: HeaderMap) {
        if trailers.is_empty() {
            self.trailers = None;
        } else {
            self.trailers = Some(Box::new(trailers));
        }
    }

    #[inline]
    pub fn body_bytes(&self) -> &[u8] {
        &self.body
    }

    pub fn body_str(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.body)
    }

    /// Parses the request body as strict RFC 8259 JSON.
    pub fn json(&self) -> Result<JsonValue, JsonError> {
        JsonValue::parse_bytes(&self.body)
    }

    /// Deserializes the request body directly into a typed `FromJson` value with zero DOM allocations.
    #[inline]
    pub fn json_as<T: crate::http::json::FromJson>(&self) -> Result<T, JsonError> {
        T::from_json_bytes(&self.body)
    }

    /// Opens a zero-allocation streaming [`crate::http::json::JsonScanner`] over the request body.
    #[inline]
    pub fn scan_json(&self) -> Result<crate::http::json::JsonScanner<'_>, JsonError> {
        crate::http::json::JsonScanner::new(&self.body)
    }

    /// Parses an `application/x-www-form-urlencoded` request body into decoded key-value pairs.
    pub fn form(&self) -> Vec<(String, String)> {
        let Ok(raw) = std::str::from_utf8(&self.body) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for pair in raw.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.find('=') {
                Some(eq) => (&pair[..eq], &pair[eq + 1..]),
                None => (pair, ""),
            };
            if let (Some(dk), Some(dv)) = (percent_decode(k, true), percent_decode(v, true)) {
                out.push((dk, dv));
            }
        }
        out
    }

    /// Looks up the first matching field in an `application/x-www-form-urlencoded` request body.
    pub fn form_param(&self, key: &str) -> Option<String> {
        let raw = std::str::from_utf8(&self.body).ok()?;
        for pair in raw.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.find('=') {
                Some(eq) => (&pair[..eq], &pair[eq + 1..]),
                None => (pair, ""),
            };
            if percent_decode(k, true).as_deref() == Some(key) {
                return percent_decode(v, true);
            }
        }
        None
    }

    /// Parses an RFC 7578 `multipart/form-data` request body using the `Content-Type` boundary.
    pub fn multipart(&self) -> Result<Vec<MultipartField>, MultipartError> {
        let ct = self
            .header("content-type")
            .ok_or(MultipartError::MissingContentType)?;
        parse_multipart(ct, &self.body)
    }

    pub fn take_body(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.body)
    }

    pub fn set_body(&mut self, body: Vec<u8>) {
        self.body = body;
    }

    #[inline]
    pub fn params(&self) -> &PathParams {
        &self.params
    }

    /// Returns the percent-decoded value of a named route parameter (e.g. `:id` or `*rest`).
    ///
    /// Follows RFC 3986 path semantics (`%20` decodes to a space, `+` remains literal). If the
    /// raw segment contains invalid `%` escapes or non-UTF-8 bytes, returns the raw slice instead
    /// of panicking. Use [`Self::param_raw`] to inspect the undecoded wire segment.
    #[inline]
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name)
    }

    /// Returns the raw, undecoded wire segment of a named route parameter.
    #[inline]
    pub fn param_raw(&self, name: &str) -> Option<&str> {
        self.params.get_raw(name)
    }

    pub(crate) fn set_params(&mut self, params: PathParams) {
        self.params = params;
    }

    #[inline]
    pub fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    #[inline]
    pub fn extensions_mut(&mut self) -> &mut Extensions {
        &mut self.extensions
    }

    pub(crate) fn set_services(&mut self, services: Option<Arc<crate::plugin::ServiceRegistry>>) {
        self.services = services;
    }

    /// Borrows a typed application service registered via `App::provide` or `PluginContext::provide`.
    #[inline]
    pub fn service<T: Send + Sync + 'static>(&self) -> Option<&T> {
        self.services.as_deref()?.get::<T>()
    }

    /// Clones an `Arc<T>` handle to a registered application service (ideal for `async` handlers).
    #[inline]
    pub fn service_arc<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.services.as_deref()?.get_arc::<T>()
    }

    /// Returns a reference to service `T`, or a `500 Internal Server Error` response if unregistered.
    #[inline]
    pub fn require_service<T: Send + Sync + 'static>(
        &self,
    ) -> std::result::Result<&T, crate::http::Response> {
        self.service::<T>().ok_or_else(|| {
            crate::http::Response::internal_error().text(format!(
                "missing required application service: {}",
                std::any::type_name::<T>()
            ))
        })
    }
}

fn parse_forwarded_for(header: &str) -> Option<IpAddr> {
    let first_elem = header.split(',').next()?;
    for param in first_elem.split(';') {
        let Some((k, v)) = param.split_once('=') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("for") {
            continue;
        }
        let mut val = v.trim();
        if val.len() >= 2 && val.starts_with('"') && val.ends_with('"') {
            val = &val[1..val.len() - 1];
        }
        if let Some(rest) = val.strip_prefix('[') {
            let end = rest.find(']')?;
            return rest[..end].parse::<IpAddr>().ok();
        }
        if let Ok(ip) = val.parse::<IpAddr>() {
            return Some(ip);
        }
        if let Some((host, _port)) = val.rsplit_once(':') {
            if let Ok(ip) = host.parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_params_percent_decode_and_preserve_raw() {
        let mut p = PathParams::new();
        p.push("name", "john%20doe");
        p.push("plus", "c++%2B1");
        p.push("utf8", "caf%C3%A9");
        p.push("plain", "42");
        p.push("bad_hex", "100%ZZ");
        p.push("nul", "a%00b");
        p.push("bad_utf8", "%FF%FE");

        assert_eq!(p.get("name"), Some("john doe"));
        assert_eq!(p.get_raw("name"), Some("john%20doe"));

        // RFC 3986: `+` is literal in path segments, only `%2B` decodes to `+`.
        assert_eq!(p.get("plus"), Some("c+++1"));
        assert_eq!(p.get_raw("plus"), Some("c++%2B1"));

        assert_eq!(p.get("utf8"), Some("café"));
        assert_eq!(p.get_raw("utf8"), Some("caf%C3%A9"));

        assert_eq!(p.get("plain"), Some("42"));
        assert_eq!(p.get_raw("plain"), Some("42"));

        // Malformed escapes, NUL bytes, and invalid UTF-8 fall back to raw without panicking.
        assert_eq!(p.get("bad_hex"), Some("100%ZZ"));
        assert_eq!(p.get("nul"), Some("a%00b"));
        assert_eq!(p.get("bad_utf8"), Some("%FF%FE"));
    }
}
