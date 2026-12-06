//! Zero-dependency HMAC-signed double-submit cookie CSRF protection middleware.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::async_rt::BoxFuture;
use crate::handlers::auth::{base64url_encode, constant_time_eq, hmac_sha256};
use crate::http::{Method, Request, Response, SameSite, SetCookie, StatusCode};
use crate::routing::{AsyncNext, Middleware, Next};

/// Active CSRF token exposed in `Request::extensions()` by [`CsrfProtection`] so handlers and
/// templates can embed it in forms or meta tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsrfToken(pub String);

/// Double-submit HMAC-signed cookie CSRF protection middleware.
///
/// - Safe methods (`GET`, `HEAD`, `OPTIONS`) ensure a signed cookie (`ferro_csrf` by default) is
///   issued and insert [`CsrfToken`] into `Request::extensions()`.
/// - State-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`) verify that the `X-CSRF-Token`
///   request header matches the cookie value in constant time AND carries a valid HMAC-SHA256 tag.
#[derive(Clone)]
pub struct CsrfProtection {
    secret: Arc<[u8]>,
    cookie_name: String,
    header_name: String,
    secure: bool,
    same_site: SameSite,
}

impl CsrfProtection {
    pub fn new(secret: impl Into<Vec<u8>>) -> Self {
        Self {
            secret: Arc::from(secret.into().into_boxed_slice()),
            cookie_name: "ferro_csrf".to_owned(),
            header_name: "x-csrf-token".to_owned(),
            secure: false,
            same_site: SameSite::Lax,
        }
    }

    pub fn cookie_name(mut self, name: impl Into<String>) -> Self {
        self.cookie_name = name.into();
        self
    }

    pub fn header_name(mut self, name: impl Into<String>) -> Self {
        self.header_name = name.into().to_ascii_lowercase();
        self
    }

    pub fn secure(mut self, secure: bool) -> Self {
        self.secure = secure;
        self
    }

    pub fn same_site(mut self, same_site: SameSite) -> Self {
        self.same_site = same_site;
        self
    }

    /// Mints a fresh signed CSRF token (`<nonce_b64>.<hmac_b64>`).
    pub fn mint_token(&self) -> String {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x517c_c1b7_2722_0a95);
        let n1 = SEQ.fetch_add(1, Ordering::Relaxed);
        let mut raw = [0u8; 24];
        raw[0..8].copy_from_slice(&mix64(t ^ n1).to_le_bytes());
        raw[8..16]
            .copy_from_slice(&mix64(t.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ n1).to_le_bytes());
        raw[16..24].copy_from_slice(&mix64(n1.wrapping_mul(0xbf58_476d_1ce4_e5b9)).to_le_bytes());
        let nonce_b64 = base64url_encode(&raw);
        let sig = hmac_sha256(&self.secret, nonce_b64.as_bytes());
        format!("{nonce_b64}.{}", base64url_encode(&sig))
    }

    /// Validates that a signed token carries a genuine HMAC-SHA256 signature under `self.secret`.
    pub fn verify_signed_token(&self, token: &str) -> bool {
        let Some((nonce_b64, sig_b64)) = token.split_once('.') else {
            return false;
        };
        if nonce_b64.is_empty() || sig_b64.is_empty() || sig_b64.contains('.') {
            return false;
        }
        let expected = base64url_encode(&hmac_sha256(&self.secret, nonce_b64.as_bytes()));
        constant_time_eq(sig_b64.as_bytes(), expected.as_bytes())
    }

    fn is_safe(method: &Method) -> bool {
        matches!(*method, Method::Get | Method::Head | Method::Options)
    }

    fn check_or_mint(&self, req: &mut Request) -> Result<Option<String>, Response> {
        let cookie_tok = req.cookie(&self.cookie_name).map(str::to_owned);
        if Self::is_safe(req.method()) {
            if let Some(tok) = cookie_tok.filter(|t| self.verify_signed_token(t)) {
                req.extensions_mut().insert(CsrfToken(tok));
                return Ok(None);
            }
            let fresh = self.mint_token();
            req.extensions_mut().insert(CsrfToken(fresh.clone()));
            return Ok(Some(fresh));
        }

        let Some(cookie_val) = cookie_tok else {
            return Err(Response::new(StatusCode::FORBIDDEN).text("CSRF cookie missing"));
        };
        let Some(submitted) = req.header(&self.header_name).map(str::trim) else {
            return Err(Response::new(StatusCode::FORBIDDEN).text("CSRF token header missing"));
        };
        if !self.verify_signed_token(&cookie_val)
            || !constant_time_eq(cookie_val.as_bytes(), submitted.as_bytes())
        {
            return Err(Response::new(StatusCode::FORBIDDEN).text("CSRF token invalid"));
        }
        req.extensions_mut().insert(CsrfToken(cookie_val));
        Ok(None)
    }

    fn attach_cookie(&self, resp: Response, token: String) -> Response {
        let mut cookie = SetCookie::new(self.cookie_name.clone(), token)
            .path("/")
            .same_site(self.same_site);
        if self.secure {
            cookie = cookie.secure(true);
        }
        resp.set_cookie(cookie)
    }
}

impl Middleware for CsrfProtection {
    fn handle(&self, mut req: Request, next: Next<'_>) -> Response {
        match self.check_or_mint(&mut req) {
            Ok(Some(fresh)) => {
                let resp = next.run(req);
                self.attach_cookie(resp, fresh)
            }
            Ok(None) => next.run(req),
            Err(reject) => reject,
        }
    }

    fn handle_async(&self, mut req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        match self.check_or_mint(&mut req) {
            Ok(maybe_fresh) => {
                let this = self.clone();
                Box::pin(async move {
                    let resp = next.run(req).await;
                    match maybe_fresh {
                        Some(fresh) => this.attach_cookie(resp, fresh),
                        None => resp,
                    }
                })
            }
            Err(reject) => Box::pin(async move { reject }),
        }
    }
}

#[inline]
fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}
