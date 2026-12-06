//! Zero-dependency authentication middleware: HTTP Basic Auth, Bearer Token Auth,
//! and RFC 7519 HS256 / RS256 / ES256 JWT + RFC 7517 JWKS verification.

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::async_rt::{block_on, BoxFuture};
use crate::client::{Client, ClientConfig};
use crate::error::{Error, Result as FerroResult};
use crate::http::{JsonValue, Request, Response, StatusCode};
use crate::routing::{AsyncNext, Middleware, Next};

/// Authenticated username inserted into `Request::extensions()` by [`BasicAuth`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicUser(pub String);

/// Authenticated bearer token inserted into `Request::extensions()` by [`BearerAuth`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BearerToken(pub String);

/// Verified JWT payload JSON inserted into `Request::extensions()` by [`JwtAuth`].
#[derive(Debug, Clone, PartialEq)]
pub struct JwtClaims(pub JsonValue);

/// Constant-time byte-slice comparison (prevents timing side-channels on secrets & MACs).
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Pure-Rust FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 (zero external crates)
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Computes the FIPS 180-4 SHA-256 digest of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for block in padded.chunks_exact(64) {
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes RFC 2104 HMAC-SHA256(`key`, `msg`).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = sha256(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Vec::with_capacity(64 + msg.len());
    for &b in &k_block {
        ipad.push(b ^ 0x36);
    }
    ipad.extend_from_slice(msg);
    let inner = sha256(&ipad);

    let mut opad = [0u8; 96];
    for (i, &b) in k_block.iter().enumerate() {
        opad[i] = b ^ 0x5c;
    }
    opad[64..96].copy_from_slice(&inner);
    sha256(&opad)
}

// ---------------------------------------------------------------------------
// Base64 & Base64url helpers (zero dependencies)
// ---------------------------------------------------------------------------

fn decode_b64_char(b: u8, url_safe: bool) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' if !url_safe => Some(62),
        b'/' if !url_safe => Some(63),
        b'-' if url_safe => Some(62),
        b'_' if url_safe => Some(63),
        _ => None,
    }
}

pub(crate) fn base64_decode(input: &str, url_safe: bool) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    let trimmed = if url_safe {
        bytes
    } else {
        let mut end = bytes.len();
        while end > 0 && bytes[end - 1] == b'=' {
            end -= 1;
        }
        &bytes[..end]
    };
    if trimmed.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= trimmed.len() {
        let a = decode_b64_char(trimmed[i], url_safe)?;
        let b = decode_b64_char(trimmed[i + 1], url_safe)?;
        let c = decode_b64_char(trimmed[i + 2], url_safe)?;
        let d = decode_b64_char(trimmed[i + 3], url_safe)?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    match trimmed.len() - i {
        0 => {}
        2 => {
            let a = decode_b64_char(trimmed[i], url_safe)?;
            let b = decode_b64_char(trimmed[i + 1], url_safe)?;
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = decode_b64_char(trimmed[i], url_safe)?;
            let b = decode_b64_char(trimmed[i + 1], url_safe)?;
            let c = decode_b64_char(trimmed[i + 2], url_safe)?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return None,
    }
    Some(out)
}

/// Encodes `input` into unpadded RFC 4648 §5 base64url.
pub fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        }
    }
    out
}

/// Signs an RFC 7519 HS256 JWT from a [`JsonValue`] payload and HMAC secret.
pub fn sign_hs256_jwt(claims: &JsonValue, secret: &[u8]) -> String {
    let hdr = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = base64url_encode(claims.to_json_string().as_bytes());
    let signing_input = format!("{hdr}.{payload}");
    let sig = hmac_sha256(secret, signing_input.as_bytes());
    format!("{signing_input}.{}", base64url_encode(&sig))
}

/// Decodes unpadded RFC 4648 §5 base64url bytes.
pub fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    base64_decode(input, true)
}

/// Signs an RFC 7519 RS256 (RSASSA-PKCS1-v1_5 SHA-256) JWT using a PEM-encoded RSA private key.
pub fn sign_rs256_jwt(
    claims: &JsonValue,
    private_key_pem: &str,
    kid: Option<&str>,
) -> FerroResult<String> {
    let hdr_json = match kid {
        Some(k) => crate::http::JsonObject::new()
            .field("alg", "RS256")
            .field("typ", "JWT")
            .field("kid", k)
            .build()
            .to_json_string(),
        None => r#"{"alg":"RS256","typ":"JWT"}"#.to_owned(),
    };
    let hdr = base64url_encode(hdr_json.as_bytes());
    let payload = base64url_encode(claims.to_json_string().as_bytes());
    let signing_input = format!("{hdr}.{payload}");
    let sig = crypto_ffi::sign_sha256_pem(private_key_pem.as_bytes(), signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", base64url_encode(&sig)))
}

/// Signs an RFC 7519 ES256 (ECDSA P-256 SHA-256) JWT using a PEM-encoded EC private key,
/// encoding the signature in IEEE P1363 raw 64-byte `r || s` format per RFC 7518 §3.4.
pub fn sign_es256_jwt(
    claims: &JsonValue,
    private_key_pem: &str,
    kid: Option<&str>,
) -> FerroResult<String> {
    let hdr_json = match kid {
        Some(k) => crate::http::JsonObject::new()
            .field("alg", "ES256")
            .field("typ", "JWT")
            .field("kid", k)
            .build()
            .to_json_string(),
        None => r#"{"alg":"ES256","typ":"JWT"}"#.to_owned(),
    };
    let hdr = base64url_encode(hdr_json.as_bytes());
    let payload = base64url_encode(claims.to_json_string().as_bytes());
    let signing_input = format!("{hdr}.{payload}");
    let der_sig =
        crypto_ffi::sign_sha256_pem(private_key_pem.as_bytes(), signing_input.as_bytes())?;
    let raw64 = ecdsa_der_to_raw64(&der_sig)
        .ok_or_else(|| Error::Tls("failed to convert ECDSA DER signature to P1363 raw64".into()))?;
    Ok(format!("{signing_input}.{}", base64url_encode(&raw64)))
}

// ---------------------------------------------------------------------------
// ASN.1 DER & OpenSSL libcrypto FFI (RS256, ES256, JWKS, and ACME v2)
// ---------------------------------------------------------------------------

pub(crate) fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 0x10000 {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
}

pub(crate) fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    der_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

pub(crate) fn der_uint(bytes: &[u8]) -> Vec<u8> {
    let mut start = 0;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    let slice = &bytes[start..];
    let mut content = Vec::with_capacity(slice.len() + 1);
    if slice.first().is_some_and(|&b| (b & 0x80) != 0) {
        content.push(0x00);
    }
    content.extend_from_slice(slice);
    der_tlv(0x02, &content)
}

pub(crate) fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(bytes.len() + 1);
    content.push(0x00); // zero unused bits
    content.extend_from_slice(bytes);
    der_tlv(0x03, &content)
}

pub(crate) fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut content = Vec::with_capacity(total);
    for p in parts {
        content.extend_from_slice(p);
    }
    der_tlv(0x30, &content)
}

/// Converts a 64-byte raw IEEE P1363 ECDSA P-256 signature (`r || s`) into ASN.1 DER.
pub(crate) fn raw64_to_ecdsa_der(raw: &[u8]) -> Option<Vec<u8>> {
    if raw.len() != 64 {
        return None;
    }
    let r = der_uint(&raw[0..32]);
    let s = der_uint(&raw[32..64]);
    Some(der_seq(&[&r, &s]))
}

/// Converts an ASN.1 DER ECDSA P-256 signature (`SEQUENCE { INTEGER r, INTEGER s }`) into raw 64-byte `r || s`.
pub(crate) fn ecdsa_der_to_raw64(der: &[u8]) -> Option<[u8; 64]> {
    fn read_len(b: &[u8], pos: &mut usize) -> Option<usize> {
        let first = *b.get(*pos)?;
        *pos += 1;
        if first < 0x80 {
            Some(first as usize)
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 2 {
                return None;
            }
            let mut val = 0usize;
            for _ in 0..n {
                val = (val << 8) | (*b.get(*pos)? as usize);
                *pos += 1;
            }
            Some(val)
        }
    }
    let mut pos = 0;
    if *der.get(pos)? != 0x30 {
        return None;
    }
    pos += 1;
    let seq_len = read_len(der, &mut pos)?;
    if pos + seq_len > der.len() {
        return None;
    }
    let mut out = [0u8; 64];
    for slot in 0..2 {
        if *der.get(pos)? != 0x02 {
            return None;
        }
        pos += 1;
        let ilen = read_len(der, &mut pos)?;
        let raw = der.get(pos..pos + ilen)?;
        pos += ilen;
        let trimmed = if raw.len() == 33 && raw[0] == 0 {
            &raw[1..]
        } else {
            raw
        };
        if trimmed.len() > 32 {
            return None;
        }
        let dst_start = slot * 32 + (32 - trimmed.len());
        out[dst_start..slot * 32 + 32].copy_from_slice(trimmed);
    }
    Some(out)
}

/// Builds a SubjectPublicKeyInfo (SPKI) DER key from RSA JWK `n` and `e` raw bytes.
fn rsa_jwk_to_spki_der(n: &[u8], e: &[u8]) -> Option<Vec<u8>> {
    if n.is_empty() || e.is_empty() {
        return None;
    }
    let n_der = der_uint(n);
    let e_der = der_uint(e);
    let rsa_pub = der_seq(&[&n_der, &e_der]);
    // OID 1.2.840.113549.1.1.1 (rsaEncryption) + NULL
    const RSA_ALG_ID: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let bits = der_bit_string(&rsa_pub);
    Some(der_seq(&[RSA_ALG_ID, &bits]))
}

/// Builds a SubjectPublicKeyInfo (SPKI) DER key from EC P-256 JWK `x` and `y` raw bytes.
fn ec_p256_jwk_to_spki_der(x: &[u8], y: &[u8]) -> Option<Vec<u8>> {
    if x.len() > 32 || y.len() > 32 || x.is_empty() || y.is_empty() {
        return None;
    }
    let mut point = [0u8; 65];
    point[0] = 0x04;
    point[1 + (32 - x.len())..33].copy_from_slice(x);
    point[33 + (32 - y.len())..65].copy_from_slice(y);
    // SEQUENCE { OID 1.2.840.10045.2.1 (id-ecPublicKey), OID 1.2.840.10045.3.1.7 (prime256v1) }
    const EC_P256_ALG_ID: &[u8] = &[
        0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ];
    let bits = der_bit_string(&point);
    Some(der_seq(&[EC_P256_ALG_ID, &bits]))
}

pub(crate) mod crypto_ffi {
    use std::ffi::{c_char, c_int, c_long, c_void};
    use std::ptr;
    use std::sync::OnceLock;

    use crate::error::{Error, Result};

    #[cfg(target_os = "linux")]
    const RTLD_FLAGS: c_int = 1;
    #[cfg(target_os = "macos")]
    const RTLD_FLAGS: c_int = 1 | 4;

    #[cfg(target_os = "linux")]
    const CRYPTO_LIBS: &[&[u8]] = &[b"libcrypto.so.3\0", b"libcrypto.so\0"];
    #[cfg(target_os = "macos")]
    const CRYPTO_LIBS: &[&[u8]] = &[
        b"/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib\0",
        b"/usr/local/opt/openssl@3/lib/libcrypto.3.dylib\0",
        b"libcrypto.3.dylib\0",
        b"libcrypto.dylib\0",
    ];

    #[cfg(feature = "acme")]
    const BIO_CTRL_INFO: c_int = 3;

    extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    }

    type BioNewMemBufFn = unsafe extern "C" fn(*const c_void, c_int) -> *mut c_void;
    #[cfg(feature = "acme")]
    type BioSMemFn = unsafe extern "C" fn() -> *const c_void;
    #[cfg(feature = "acme")]
    type BioNewFn = unsafe extern "C" fn(*const c_void) -> *mut c_void;
    type BioFreeFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    #[cfg(feature = "acme")]
    type BioCtrlFn = unsafe extern "C" fn(*mut c_void, c_int, c_long, *mut c_void) -> c_long;
    type PemReadBioKeyFn = unsafe extern "C" fn(
        *mut c_void,
        *mut *mut c_void,
        *const c_void,
        *mut c_void,
    ) -> *mut c_void;
    #[cfg(feature = "acme")]
    type PemWriteBioPrivFn = unsafe extern "C" fn(
        *mut c_void,
        *const c_void,
        *const c_void,
        *const u8,
        c_int,
        *const c_void,
        *mut c_void,
    ) -> c_int;
    type D2iPubkeyFn =
        unsafe extern "C" fn(*mut *mut c_void, *mut *const u8, c_long) -> *mut c_void;
    type I2dPubkeyFn = unsafe extern "C" fn(*const c_void, *mut *mut u8) -> c_int;
    type EvpPkeyFreeFn = unsafe extern "C" fn(*mut c_void);
    #[cfg(feature = "acme")]
    type EvpPkeyCtxNewFromNameFn =
        unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> *mut c_void;
    #[cfg(feature = "acme")]
    type EvpPkeyCtxFreeFn = unsafe extern "C" fn(*mut c_void);
    #[cfg(feature = "acme")]
    type EvpPkeyKeygenInitFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    #[cfg(feature = "acme")]
    type EvpPkeyCtxSetGroupNameFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
    #[cfg(feature = "acme")]
    type EvpPkeyKeygenFn = unsafe extern "C" fn(*mut c_void, *mut *mut c_void) -> c_int;
    type EvpMdCtxNewFn = unsafe extern "C" fn() -> *mut c_void;
    type EvpMdCtxFreeFn = unsafe extern "C" fn(*mut c_void);
    type EvpDigestInitFn = unsafe extern "C" fn(
        *mut c_void,
        *mut *mut c_void,
        *const c_void,
        *mut c_void,
        *mut c_void,
    ) -> c_int;
    type EvpDigestUpdateFn = unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> c_int;
    type EvpDigestVerifyFinalFn = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
    type EvpDigestSignFinalFn = unsafe extern "C" fn(*mut c_void, *mut u8, *mut usize) -> c_int;
    type EvpSha256Fn = unsafe extern "C" fn() -> *const c_void;

    struct CryptoApi {
        bio_new_mem_buf: BioNewMemBufFn,
        #[cfg(feature = "acme")]
        bio_s_mem: BioSMemFn,
        #[cfg(feature = "acme")]
        bio_new: BioNewFn,
        bio_free: BioFreeFn,
        #[cfg(feature = "acme")]
        bio_ctrl: BioCtrlFn,
        pem_read_bio_pubkey: PemReadBioKeyFn,
        pem_read_bio_privkey: PemReadBioKeyFn,
        #[cfg(feature = "acme")]
        pem_write_bio_privkey: PemWriteBioPrivFn,
        d2i_pubkey: D2iPubkeyFn,
        i2d_pubkey: I2dPubkeyFn,
        evp_pkey_free: EvpPkeyFreeFn,
        #[cfg(feature = "acme")]
        evp_pkey_ctx_new_from_name: Option<EvpPkeyCtxNewFromNameFn>,
        #[cfg(feature = "acme")]
        evp_pkey_ctx_free: Option<EvpPkeyCtxFreeFn>,
        #[cfg(feature = "acme")]
        evp_pkey_keygen_init: Option<EvpPkeyKeygenInitFn>,
        #[cfg(feature = "acme")]
        evp_pkey_ctx_set_group_name: Option<EvpPkeyCtxSetGroupNameFn>,
        #[cfg(feature = "acme")]
        evp_pkey_keygen: Option<EvpPkeyKeygenFn>,
        evp_md_ctx_new: EvpMdCtxNewFn,
        evp_md_ctx_free: EvpMdCtxFreeFn,
        evp_digest_verify_init: EvpDigestInitFn,
        evp_digest_verify_update: EvpDigestUpdateFn,
        evp_digest_verify_final: EvpDigestVerifyFinalFn,
        evp_digest_sign_init: EvpDigestInitFn,
        evp_digest_sign_update: EvpDigestUpdateFn,
        evp_digest_sign_final: EvpDigestSignFinalFn,
        evp_sha256: EvpSha256Fn,
    }

    unsafe impl Send for CryptoApi {}
    unsafe impl Sync for CryptoApi {}

    static CRYPTO: OnceLock<Option<CryptoApi>> = OnceLock::new();

    unsafe fn sym<T>(h: *mut c_void, name: &[u8]) -> Option<T> {
        let p = dlsym(h, name.as_ptr().cast());
        if p.is_null() {
            None
        } else {
            Some(std::mem::transmute_copy::<*mut c_void, T>(&p))
        }
    }

    fn api() -> Result<&'static CryptoApi> {
        CRYPTO
            .get_or_init(|| unsafe {
                let mut h = ptr::null_mut();
                for name in CRYPTO_LIBS {
                    h = dlopen(name.as_ptr().cast(), RTLD_FLAGS);
                    if !h.is_null() {
                        break;
                    }
                }
                if h.is_null() {
                    return None;
                }
                Some(CryptoApi {
                    bio_new_mem_buf: sym(h, b"BIO_new_mem_buf\0")?,
                    #[cfg(feature = "acme")]
                    bio_s_mem: sym(h, b"BIO_s_mem\0")?,
                    #[cfg(feature = "acme")]
                    bio_new: sym(h, b"BIO_new\0")?,
                    bio_free: sym(h, b"BIO_free\0")?,
                    #[cfg(feature = "acme")]
                    bio_ctrl: sym(h, b"BIO_ctrl\0")?,
                    pem_read_bio_pubkey: sym(h, b"PEM_read_bio_PUBKEY\0")?,
                    pem_read_bio_privkey: sym(h, b"PEM_read_bio_PrivateKey\0")?,
                    #[cfg(feature = "acme")]
                    pem_write_bio_privkey: sym(h, b"PEM_write_bio_PrivateKey\0")?,
                    d2i_pubkey: sym(h, b"d2i_PUBKEY\0")?,
                    i2d_pubkey: sym(h, b"i2d_PUBKEY\0")?,
                    evp_pkey_free: sym(h, b"EVP_PKEY_free\0")?,
                    #[cfg(feature = "acme")]
                    evp_pkey_ctx_new_from_name: sym(h, b"EVP_PKEY_CTX_new_from_name\0"),
                    #[cfg(feature = "acme")]
                    evp_pkey_ctx_free: sym(h, b"EVP_PKEY_CTX_free\0"),
                    #[cfg(feature = "acme")]
                    evp_pkey_keygen_init: sym(h, b"EVP_PKEY_keygen_init\0"),
                    #[cfg(feature = "acme")]
                    evp_pkey_ctx_set_group_name: sym(h, b"EVP_PKEY_CTX_set_group_name\0"),
                    #[cfg(feature = "acme")]
                    evp_pkey_keygen: sym(h, b"EVP_PKEY_keygen\0"),
                    evp_md_ctx_new: sym(h, b"EVP_MD_CTX_new\0")?,
                    evp_md_ctx_free: sym(h, b"EVP_MD_CTX_free\0")?,
                    evp_digest_verify_init: sym(h, b"EVP_DigestVerifyInit\0")?,
                    evp_digest_verify_update: sym(h, b"EVP_DigestVerifyUpdate\0")?,
                    evp_digest_verify_final: sym(h, b"EVP_DigestVerifyFinal\0")?,
                    evp_digest_sign_init: sym(h, b"EVP_DigestSignInit\0")?,
                    evp_digest_sign_update: sym(h, b"EVP_DigestSignUpdate\0")?,
                    evp_digest_sign_final: sym(h, b"EVP_DigestSignFinal\0")?,
                    evp_sha256: sym(h, b"EVP_sha256\0")?,
                })
            })
            .as_ref()
            .ok_or_else(|| Error::Tls("OpenSSL libcrypto unavailable".into()))
    }

    /// Converts a PEM-encoded public key (or certificate-extracted SPKI PEM) into canonical SPKI DER.
    pub(crate) fn pubkey_pem_to_spki_der(pem: &[u8]) -> Result<Vec<u8>> {
        let a = api()?;
        if pem.is_empty() || pem.len() > c_int::MAX as usize {
            return Err(Error::Tls("invalid public key PEM length".into()));
        }
        unsafe {
            let bio = (a.bio_new_mem_buf)(pem.as_ptr().cast(), pem.len() as c_int);
            if bio.is_null() {
                return Err(Error::Tls("BIO_new_mem_buf failed".into()));
            }
            let pkey = (a.pem_read_bio_pubkey)(bio, ptr::null_mut(), ptr::null(), ptr::null_mut());
            (a.bio_free)(bio);
            if pkey.is_null() {
                return Err(Error::Tls("failed to parse public key PEM".into()));
            }
            let der = pkey_to_spki_der(a, pkey);
            (a.evp_pkey_free)(pkey);
            der
        }
    }

    unsafe fn pkey_to_spki_der(a: &CryptoApi, pkey: *mut c_void) -> Result<Vec<u8>> {
        let len = (a.i2d_pubkey)(pkey, ptr::null_mut());
        if len <= 0 {
            return Err(Error::Tls("i2d_PUBKEY length failed".into()));
        }
        let mut out = vec![0u8; len as usize];
        let mut out_ptr = out.as_mut_ptr();
        let written = (a.i2d_pubkey)(pkey, &mut out_ptr);
        if written <= 0 {
            return Err(Error::Tls("i2d_PUBKEY encode failed".into()));
        }
        out.truncate(written as usize);
        Ok(out)
    }

    /// Verifies a SHA-256 signature (RSA PKCS#1 v1.5 or ECDSA ASN.1 DER) against a SPKI DER public key.
    pub(crate) fn verify_sha256_spki_der(spki_der: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        if spki_der.is_empty() || spki_der.len() > c_long::MAX as usize {
            return false;
        }
        let Ok(a) = api() else {
            return false;
        };
        unsafe {
            let mut ptr_in = spki_der.as_ptr();
            let pkey = (a.d2i_pubkey)(ptr::null_mut(), &mut ptr_in, spki_der.len() as c_long);
            if pkey.is_null() {
                return false;
            }
            let md_ctx = (a.evp_md_ctx_new)();
            if md_ctx.is_null() {
                (a.evp_pkey_free)(pkey);
                return false;
            }
            let md = (a.evp_sha256)();
            let ok = (a.evp_digest_verify_init)(md_ctx, ptr::null_mut(), md, ptr::null_mut(), pkey)
                == 1
                && (a.evp_digest_verify_update)(md_ctx, msg.as_ptr().cast(), msg.len()) == 1
                && (a.evp_digest_verify_final)(md_ctx, sig.as_ptr(), sig.len()) == 1;
            (a.evp_md_ctx_free)(md_ctx);
            (a.evp_pkey_free)(pkey);
            ok
        }
    }

    /// Signs `msg` with SHA-256 using a PEM-encoded RSA or EC private key.
    pub(crate) fn sign_sha256_pem(private_key_pem: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        let a = api()?;
        if private_key_pem.is_empty() || private_key_pem.len() > c_int::MAX as usize {
            return Err(Error::Tls("invalid private key PEM length".into()));
        }
        unsafe {
            let bio = (a.bio_new_mem_buf)(
                private_key_pem.as_ptr().cast(),
                private_key_pem.len() as c_int,
            );
            if bio.is_null() {
                return Err(Error::Tls("BIO_new_mem_buf failed".into()));
            }
            let pkey = (a.pem_read_bio_privkey)(bio, ptr::null_mut(), ptr::null(), ptr::null_mut());
            (a.bio_free)(bio);
            if pkey.is_null() {
                return Err(Error::Tls("failed to parse private key PEM".into()));
            }
            let res = sign_sha256_pkey(a, pkey, msg);
            (a.evp_pkey_free)(pkey);
            res
        }
    }

    unsafe fn sign_sha256_pkey(a: &CryptoApi, pkey: *mut c_void, msg: &[u8]) -> Result<Vec<u8>> {
        let md_ctx = (a.evp_md_ctx_new)();
        if md_ctx.is_null() {
            return Err(Error::Tls("EVP_MD_CTX_new failed".into()));
        }
        let md = (a.evp_sha256)();
        if (a.evp_digest_sign_init)(md_ctx, ptr::null_mut(), md, ptr::null_mut(), pkey) != 1
            || (a.evp_digest_sign_update)(md_ctx, msg.as_ptr().cast(), msg.len()) != 1
        {
            (a.evp_md_ctx_free)(md_ctx);
            return Err(Error::Tls("EVP_DigestSignInit/Update failed".into()));
        }
        let mut sig_len: usize = 0;
        if (a.evp_digest_sign_final)(md_ctx, ptr::null_mut(), &mut sig_len) != 1 || sig_len == 0 {
            (a.evp_md_ctx_free)(md_ctx);
            return Err(Error::Tls("EVP_DigestSignFinal sizing failed".into()));
        }
        let mut sig = vec![0u8; sig_len];
        if (a.evp_digest_sign_final)(md_ctx, sig.as_mut_ptr(), &mut sig_len) != 1 {
            (a.evp_md_ctx_free)(md_ctx);
            return Err(Error::Tls("EVP_DigestSignFinal failed".into()));
        }
        sig.truncate(sig_len);
        (a.evp_md_ctx_free)(md_ctx);
        Ok(sig)
    }

    #[cfg(feature = "acme")]
    pub(crate) struct P256Keypair {
        pub(crate) private_key_pem: String,
        pub(crate) spki_der: Vec<u8>,
        pub(crate) x: [u8; 32],
        pub(crate) y: [u8; 32],
    }

    /// Generates a fresh EC P-256 keypair via OpenSSL 3 `EVP_PKEY_CTX_new_from_name("EC")`.
    #[cfg(feature = "acme")]
    pub(crate) fn generate_p256_keypair() -> Result<P256Keypair> {
        let a = api()?;
        let (Some(ctx_new), Some(ctx_free), Some(kg_init), Some(set_group), Some(kg_run)) = (
            a.evp_pkey_ctx_new_from_name,
            a.evp_pkey_ctx_free,
            a.evp_pkey_keygen_init,
            a.evp_pkey_ctx_set_group_name,
            a.evp_pkey_keygen,
        ) else {
            return Err(Error::Tls("OpenSSL 3 EC keygen symbols unavailable".into()));
        };
        unsafe {
            let pctx = ctx_new(ptr::null_mut(), c"EC".as_ptr(), ptr::null());
            if pctx.is_null() {
                return Err(Error::Tls("EVP_PKEY_CTX_new_from_name(EC) failed".into()));
            }
            let mut pkey: *mut c_void = ptr::null_mut();
            let ok = kg_init(pctx) == 1
                && set_group(pctx, c"P-256".as_ptr()) == 1
                && kg_run(pctx, &mut pkey) == 1
                && !pkey.is_null();
            ctx_free(pctx);
            if !ok {
                if !pkey.is_null() {
                    (a.evp_pkey_free)(pkey);
                }
                return Err(Error::Tls("OpenSSL 3 P-256 keygen failed".into()));
            }
            let spki = match pkey_to_spki_der(a, pkey) {
                Ok(v) => v,
                Err(e) => {
                    (a.evp_pkey_free)(pkey);
                    return Err(e);
                }
            };
            let bio = (a.bio_new)((a.bio_s_mem)());
            if bio.is_null() {
                (a.evp_pkey_free)(pkey);
                return Err(Error::Tls("BIO_new failed".into()));
            }
            let wrote = (a.pem_write_bio_privkey)(
                bio,
                pkey,
                ptr::null(),
                ptr::null(),
                0,
                ptr::null(),
                ptr::null_mut(),
            );
            let mut data_ptr: *const u8 = ptr::null();
            let pem_len = (a.bio_ctrl)(
                bio,
                BIO_CTRL_INFO,
                0,
                (&mut data_ptr as *mut *const u8).cast(),
            );
            let pem = if wrote == 1 && pem_len > 0 && !data_ptr.is_null() {
                String::from_utf8_lossy(std::slice::from_raw_parts(data_ptr, pem_len as usize))
                    .into_owned()
            } else {
                String::new()
            };
            (a.bio_free)(bio);
            (a.evp_pkey_free)(pkey);

            if pem.is_empty() || spki.len() < 65 || spki[spki.len() - 65] != 0x04 {
                return Err(Error::Tls("unexpected P-256 SPKI encoding".into()));
            }
            let pt = &spki[spki.len() - 65..];
            let mut x = [0u8; 32];
            let mut y = [0u8; 32];
            x.copy_from_slice(&pt[1..33]);
            y.copy_from_slice(&pt[33..65]);
            Ok(P256Keypair {
                private_key_pem: pem,
                spki_der: spki,
                x,
                y,
            })
        }
    }

    /// Loads an existing PEM-encoded EC P-256 private key (e.g., persisted ACME account key)
    /// and extracts its SPKI DER + uncompressed public `(x, y)` coordinates.
    #[cfg(feature = "acme")]
    pub(crate) fn p256_from_private_pem(private_key_pem: &[u8]) -> Result<P256Keypair> {
        let a = api()?;
        if private_key_pem.is_empty() || private_key_pem.len() > c_int::MAX as usize {
            return Err(Error::Tls("invalid private key PEM length".into()));
        }
        let pem = std::str::from_utf8(private_key_pem)
            .map_err(|_| Error::Tls("private key PEM is not valid UTF-8".into()))?
            .to_owned();
        unsafe {
            let bio = (a.bio_new_mem_buf)(
                private_key_pem.as_ptr().cast(),
                private_key_pem.len() as c_int,
            );
            if bio.is_null() {
                return Err(Error::Tls("BIO_new_mem_buf failed".into()));
            }
            let pkey = (a.pem_read_bio_privkey)(bio, ptr::null_mut(), ptr::null(), ptr::null_mut());
            (a.bio_free)(bio);
            if pkey.is_null() {
                return Err(Error::Tls("failed to parse P-256 private key PEM".into()));
            }
            let spki = match pkey_to_spki_der(a, pkey) {
                Ok(v) => v,
                Err(e) => {
                    (a.evp_pkey_free)(pkey);
                    return Err(e);
                }
            };
            (a.evp_pkey_free)(pkey);
            if spki.len() < 65 || spki[spki.len() - 65] != 0x04 {
                return Err(Error::Tls(
                    "private key is not an uncompressed P-256 EC key".into(),
                ));
            }
            let pt = &spki[spki.len() - 65..];
            let mut x = [0u8; 32];
            let mut y = [0u8; 32];
            x.copy_from_slice(&pt[1..33]);
            y.copy_from_slice(&pt[33..65]);
            Ok(P256Keypair {
                private_key_pem: pem,
                spki_der: spki,
                x,
                y,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// BasicAuth middleware
// ---------------------------------------------------------------------------

type BasicVerifier = Arc<dyn Fn(&str, &str) -> bool + Send + Sync + 'static>;

/// HTTP Basic Authentication middleware (RFC 7617) with constant-time secret verification.
#[derive(Clone)]
pub struct BasicAuth {
    realm: String,
    verifier: BasicVerifier,
}

impl BasicAuth {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        let u = username.into().into_bytes();
        let p = password.into().into_bytes();
        Self {
            realm: "Restricted".to_owned(),
            verifier: Arc::new(move |user, pass| {
                constant_time_eq(user.as_bytes(), &u) && constant_time_eq(pass.as_bytes(), &p)
            }),
        }
    }

    pub fn with_verifier<F>(verifier: F) -> Self
    where
        F: Fn(&str, &str) -> bool + Send + Sync + 'static,
    {
        Self {
            realm: "Restricted".to_owned(),
            verifier: Arc::new(verifier),
        }
    }

    pub fn realm(mut self, realm: impl Into<String>) -> Self {
        self.realm = realm.into();
        self
    }

    fn verify_request(&self, req: &Request) -> Option<String> {
        let auth = req.header("authorization")?;
        let b64 = auth
            .strip_prefix("Basic ")
            .or_else(|| auth.strip_prefix("basic "))?
            .trim();
        let decoded = base64_decode(b64, false)?;
        let creds = std::str::from_utf8(&decoded).ok()?;
        let (user, pass) = creds.split_once(':')?;
        if (self.verifier)(user, pass) {
            Some(user.to_owned())
        } else {
            None
        }
    }

    fn unauthorized(&self) -> Response {
        Response::new(StatusCode::UNAUTHORIZED)
            .set_header(
                "WWW-Authenticate",
                format!("Basic realm=\"{}\"", self.realm),
            )
            .text("Unauthorized")
    }
}

impl Middleware for BasicAuth {
    fn handle(&self, mut req: Request, next: Next<'_>) -> Response {
        let Some(user) = self.verify_request(&req) else {
            return self.unauthorized();
        };
        req.extensions_mut().insert(BasicUser(user));
        next.run(req)
    }

    fn handle_async(&self, mut req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        let Some(user) = self.verify_request(&req) else {
            let resp = self.unauthorized();
            return Box::pin(async move { resp });
        };
        req.extensions_mut().insert(BasicUser(user));
        next.run(req)
    }
}

// ---------------------------------------------------------------------------
// BearerAuth middleware
// ---------------------------------------------------------------------------

type BearerVerifier = Arc<dyn Fn(&str) -> bool + Send + Sync + 'static>;

/// HTTP Bearer Token Authentication middleware (RFC 6750) with constant-time token comparison.
#[derive(Clone)]
pub struct BearerAuth {
    realm: String,
    verifier: BearerVerifier,
}

impl BearerAuth {
    pub fn static_token(token: impl Into<String>) -> Self {
        let expected = token.into().into_bytes();
        Self {
            realm: "API".to_owned(),
            verifier: Arc::new(move |tok| constant_time_eq(tok.as_bytes(), &expected)),
        }
    }

    pub fn with_verifier<F>(verifier: F) -> Self
    where
        F: Fn(&str) -> bool + Send + Sync + 'static,
    {
        Self {
            realm: "API".to_owned(),
            verifier: Arc::new(verifier),
        }
    }

    pub fn realm(mut self, realm: impl Into<String>) -> Self {
        self.realm = realm.into();
        self
    }

    fn verify_request(&self, req: &Request) -> Option<String> {
        let auth = req.header("authorization")?;
        let tok = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))?
            .trim();
        if !tok.is_empty() && (self.verifier)(tok) {
            Some(tok.to_owned())
        } else {
            None
        }
    }

    fn unauthorized(&self) -> Response {
        Response::new(StatusCode::UNAUTHORIZED)
            .set_header(
                "WWW-Authenticate",
                format!("Bearer realm=\"{}\"", self.realm),
            )
            .text("Unauthorized")
    }
}

impl Middleware for BearerAuth {
    fn handle(&self, mut req: Request, next: Next<'_>) -> Response {
        let Some(tok) = self.verify_request(&req) else {
            return self.unauthorized();
        };
        req.extensions_mut().insert(BearerToken(tok));
        next.run(req)
    }

    fn handle_async(&self, mut req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        let Some(tok) = self.verify_request(&req) else {
            let resp = self.unauthorized();
            return Box::pin(async move { resp });
        };
        req.extensions_mut().insert(BearerToken(tok));
        next.run(req)
    }
}

// ---------------------------------------------------------------------------
// HS256 / RS256 / ES256 JWT & JWKS Authentication middleware (RFC 7519 / 7517)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum JwtAlg {
    Rs256,
    Es256,
}

#[derive(Clone)]
struct JwkEntry {
    kid: Option<String>,
    alg: JwtAlg,
    spki_der: Arc<[u8]>,
}

struct JwksCacheState {
    keys: Vec<JwkEntry>,
    fetched_at: Option<Instant>,
    last_miss_refresh: Option<Instant>,
}

#[derive(Clone)]
enum JwtVerifier {
    Hs256(Arc<[u8]>),
    StaticKey {
        alg: JwtAlg,
        spki_der: Arc<[u8]>,
    },
    StaticJwks(Arc<Vec<JwkEntry>>),
    RemoteJwks {
        url: Arc<str>,
        ttl: Duration,
        client_config: Option<Box<ClientConfig>>,
        state: Arc<RwLock<JwksCacheState>>,
    },
}

fn parse_jwks_entries(jwks_json: &str) -> FerroResult<Vec<JwkEntry>> {
    let doc = JsonValue::parse(jwks_json)
        .map_err(|e| Error::Config(format!("invalid JWKS JSON: {e}")))?;
    let keys = doc
        .get("keys")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| Error::Config("JWKS JSON missing 'keys' array".into()))?;
    let mut out = Vec::new();
    for k in keys {
        if let Some(use_v) = k.get("use").and_then(JsonValue::as_str) {
            if use_v != "sig" {
                continue;
            }
        }
        let kid = k.get("kid").and_then(JsonValue::as_str).map(str::to_owned);
        let kty = k.get("kty").and_then(JsonValue::as_str).unwrap_or("");
        match kty {
            "RSA" => {
                let (Some(n_b64), Some(e_b64)) = (
                    k.get("n").and_then(JsonValue::as_str),
                    k.get("e").and_then(JsonValue::as_str),
                ) else {
                    continue;
                };
                if let (Some(n), Some(e)) = (base64_decode(n_b64, true), base64_decode(e_b64, true))
                {
                    if let Some(spki) = rsa_jwk_to_spki_der(&n, &e) {
                        out.push(JwkEntry {
                            kid,
                            alg: JwtAlg::Rs256,
                            spki_der: Arc::from(spki.into_boxed_slice()),
                        });
                    }
                }
            }
            "EC" => {
                let crv = k.get("crv").and_then(JsonValue::as_str).unwrap_or("");
                if crv != "P-256" {
                    continue;
                }
                let (Some(x_b64), Some(y_b64)) = (
                    k.get("x").and_then(JsonValue::as_str),
                    k.get("y").and_then(JsonValue::as_str),
                ) else {
                    continue;
                };
                if let (Some(x), Some(y)) = (base64_decode(x_b64, true), base64_decode(y_b64, true))
                {
                    if let Some(spki) = ec_p256_jwk_to_spki_der(&x, &y) {
                        out.push(JwkEntry {
                            kid,
                            alg: JwtAlg::Es256,
                            spki_der: Arc::from(spki.into_boxed_slice()),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    if out.is_empty() {
        return Err(Error::Config(
            "JWKS contained no supported RS256/ES256 signing keys".into(),
        ));
    }
    Ok(out)
}

fn verify_asymmetric_sig(alg: JwtAlg, spki_der: &[u8], signing_input: &[u8], sig: &[u8]) -> bool {
    match alg {
        JwtAlg::Rs256 => crypto_ffi::verify_sha256_spki_der(spki_der, signing_input, sig),
        JwtAlg::Es256 => {
            let Some(der) = raw64_to_ecdsa_der(sig) else {
                return false;
            };
            crypto_ffi::verify_sha256_spki_der(spki_der, signing_input, &der)
        }
    }
}

/// RFC 7519 JWT authentication middleware supporting HS256, RS256, ES256, static JWKS,
/// and cached remote JWKS URLs with `exp`, `nbf`, `iss`, and `aud` claim validation.
#[derive(Clone)]
pub struct JwtAuth {
    verifier: JwtVerifier,
    issuer: Option<String>,
    audience: Option<String>,
    leeway_secs: u64,
    require_exp: bool,
}

impl JwtAuth {
    pub fn hs256(secret: impl Into<Vec<u8>>) -> Self {
        Self {
            verifier: JwtVerifier::Hs256(Arc::from(secret.into().into_boxed_slice())),
            issuer: None,
            audience: None,
            leeway_secs: 0,
            require_exp: false,
        }
    }

    /// Configures RS256 (RSASSA-PKCS1-v1_5 SHA-256) verification using a PEM-encoded RSA public key.
    pub fn rs256_pem(public_key_pem: impl AsRef<str>) -> FerroResult<Self> {
        let spki = crypto_ffi::pubkey_pem_to_spki_der(public_key_pem.as_ref().as_bytes())?;
        Ok(Self {
            verifier: JwtVerifier::StaticKey {
                alg: JwtAlg::Rs256,
                spki_der: Arc::from(spki.into_boxed_slice()),
            },
            issuer: None,
            audience: None,
            leeway_secs: 0,
            require_exp: false,
        })
    }

    /// Configures ES256 (ECDSA P-256 SHA-256) verification using a PEM-encoded EC public key.
    pub fn es256_pem(public_key_pem: impl AsRef<str>) -> FerroResult<Self> {
        let spki = crypto_ffi::pubkey_pem_to_spki_der(public_key_pem.as_ref().as_bytes())?;
        Ok(Self {
            verifier: JwtVerifier::StaticKey {
                alg: JwtAlg::Es256,
                spki_der: Arc::from(spki.into_boxed_slice()),
            },
            issuer: None,
            audience: None,
            leeway_secs: 0,
            require_exp: false,
        })
    }

    /// Configures verification against a static RFC 7517 JWKS JSON document (`{"keys":[...]}`).
    pub fn jwks_json(jwks: &str) -> FerroResult<Self> {
        let entries = parse_jwks_entries(jwks)?;
        Ok(Self {
            verifier: JwtVerifier::StaticJwks(Arc::new(entries)),
            issuer: None,
            audience: None,
            leeway_secs: 0,
            require_exp: false,
        })
    }

    /// Configures verification against a remote JWKS URL cached for `ttl` with automatic refresh
    /// on unknown `kid` rotation (rate-limited to once every 5 seconds).
    pub fn jwks_url(url: impl Into<String>, ttl: Duration) -> Self {
        Self {
            verifier: JwtVerifier::RemoteJwks {
                url: Arc::from(url.into()),
                ttl,
                client_config: None,
                state: Arc::new(RwLock::new(JwksCacheState {
                    keys: Vec::new(),
                    fetched_at: None,
                    last_miss_refresh: None,
                })),
            },
            issuer: None,
            audience: None,
            leeway_secs: 0,
            require_exp: false,
        }
    }

    /// Supplies a custom [`ClientConfig`] (e.g., custom CA bundle) for [`Self::jwks_url`] fetches.
    pub fn jwks_client_config(mut self, cfg: ClientConfig) -> Self {
        if let JwtVerifier::RemoteJwks {
            ref mut client_config,
            ..
        } = self.verifier
        {
            *client_config = Some(Box::new(cfg));
        }
        self
    }

    pub fn issuer(mut self, iss: impl Into<String>) -> Self {
        self.issuer = Some(iss.into());
        self
    }

    pub fn audience(mut self, aud: impl Into<String>) -> Self {
        self.audience = Some(aud.into());
        self
    }

    pub fn leeway_secs(mut self, secs: u64) -> Self {
        self.leeway_secs = secs;
        self
    }

    pub fn require_exp(mut self, required: bool) -> Self {
        self.require_exp = required;
        self
    }

    async fn refresh_remote_jwks(
        url: &str,
        client_config: Option<&ClientConfig>,
        state: &RwLock<JwksCacheState>,
    ) -> Result<Vec<JwkEntry>, &'static str> {
        let client = match client_config {
            Some(c) => Client::with_config(c.clone()),
            None => Client::new(),
        };
        let resp = client
            .get(url)
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|_| "failed to fetch JWKS endpoint")?;
        if resp.status() != StatusCode::OK {
            return Err("JWKS endpoint returned non-200 status");
        }
        let body = resp.text().map_err(|_| "JWKS response was not UTF-8")?;
        let keys = parse_jwks_entries(body).map_err(|_| "invalid JWKS document")?;
        let mut g = state.write().unwrap_or_else(|e| e.into_inner());
        g.keys = keys.clone();
        g.fetched_at = Some(Instant::now());
        Ok(keys)
    }

    fn verify_with_jwks_list(
        keys: &[JwkEntry],
        want_alg: JwtAlg,
        kid: Option<&str>,
        signing_input: &[u8],
        sig_bytes: &[u8],
    ) -> bool {
        if let Some(target_kid) = kid {
            for k in keys {
                if k.alg == want_alg
                    && k.kid.as_deref() == Some(target_kid)
                    && verify_asymmetric_sig(want_alg, &k.spki_der, signing_input, sig_bytes)
                {
                    return true;
                }
            }
            return false;
        }
        for k in keys {
            if k.alg == want_alg
                && verify_asymmetric_sig(want_alg, &k.spki_der, signing_input, sig_bytes)
            {
                return true;
            }
        }
        false
    }

    fn validate_claims(&self, payload_b64: &str) -> Result<JsonValue, &'static str> {
        let payload_bytes =
            base64_decode(payload_b64, true).ok_or("invalid JWT payload base64url")?;
        let claims =
            JsonValue::parse_bytes(&payload_bytes).map_err(|_| "invalid JWT payload JSON")?;
        if claims.as_object().is_none() {
            return Err("JWT payload must be a JSON object");
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as f64)
            .unwrap_or(0.0);
        let leeway = self.leeway_secs as f64;

        match claims.get("exp").and_then(JsonValue::as_f64) {
            Some(exp) if now > exp + leeway => return Err("JWT expired"),
            None if self.require_exp => return Err("JWT missing required exp claim"),
            _ => {}
        }
        if let Some(nbf) = claims.get("nbf").and_then(JsonValue::as_f64) {
            if now + leeway < nbf {
                return Err("JWT not yet valid (nbf)");
            }
        }
        if let Some(ref want_iss) = self.issuer {
            if claims.get("iss").and_then(JsonValue::as_str) != Some(want_iss.as_str()) {
                return Err("JWT issuer mismatch");
            }
        }
        if let Some(ref want_aud) = self.audience {
            let aud_ok = match claims.get("aud") {
                Some(JsonValue::String(s)) => s == want_aud,
                Some(JsonValue::Array(arr)) => {
                    arr.iter().any(|v| v.as_str() == Some(want_aud.as_str()))
                }
                _ => false,
            };
            if !aud_ok {
                return Err("JWT audience mismatch");
            }
        }

        Ok(claims)
    }

    /// Verifies a raw compact JWT (`header.payload.signature`) synchronously and returns its claims.
    pub fn verify_token(&self, token: &str) -> Result<JsonValue, &'static str> {
        let mut parts = token.split('.');
        let (Some(hdr_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("malformed JWT structure");
        };

        let hdr_bytes = base64_decode(hdr_b64, true).ok_or("invalid JWT header base64url")?;
        let hdr_json = JsonValue::parse_bytes(&hdr_bytes).map_err(|_| "invalid JWT header JSON")?;
        let alg_str = hdr_json
            .get("alg")
            .and_then(JsonValue::as_str)
            .ok_or("missing JWT alg")?;
        let kid = hdr_json.get("kid").and_then(JsonValue::as_str);
        let sig_bytes = base64_decode(sig_b64, true).ok_or("invalid JWT signature base64url")?;
        let signing_input = format!("{hdr_b64}.{payload_b64}");

        match &self.verifier {
            JwtVerifier::Hs256(secret) => {
                if alg_str != "HS256" {
                    return Err("unsupported JWT alg (expected HS256)");
                }
                let expected_sig = hmac_sha256(secret, signing_input.as_bytes());
                if !constant_time_eq(&sig_bytes, &expected_sig) {
                    return Err("invalid JWT signature");
                }
            }
            JwtVerifier::StaticKey { alg, spki_der } => {
                let want = match alg {
                    JwtAlg::Rs256 => "RS256",
                    JwtAlg::Es256 => "ES256",
                };
                if alg_str != want {
                    return Err("JWT alg mismatch");
                }
                if !verify_asymmetric_sig(*alg, spki_der, signing_input.as_bytes(), &sig_bytes) {
                    return Err("invalid JWT signature");
                }
            }
            JwtVerifier::StaticJwks(keys) => {
                let want_alg = match alg_str {
                    "RS256" => JwtAlg::Rs256,
                    "ES256" => JwtAlg::Es256,
                    _ => return Err("unsupported JWT alg for JWKS"),
                };
                if !Self::verify_with_jwks_list(
                    keys,
                    want_alg,
                    kid,
                    signing_input.as_bytes(),
                    &sig_bytes,
                ) {
                    return Err("invalid JWT signature");
                }
            }
            JwtVerifier::RemoteJwks {
                url,
                ttl,
                client_config,
                state,
            } => {
                let want_alg = match alg_str {
                    "RS256" => JwtAlg::Rs256,
                    "ES256" => JwtAlg::Es256,
                    _ => return Err("unsupported JWT alg for JWKS"),
                };
                let (cached_keys, is_stale) = {
                    let g = state.read().unwrap_or_else(|e| e.into_inner());
                    let stale = g.fetched_at.is_none_or(|t| t.elapsed() >= *ttl);
                    (g.keys.clone(), stale)
                };
                let keys = if is_stale || cached_keys.is_empty() {
                    block_on(Self::refresh_remote_jwks(
                        url,
                        client_config.as_deref(),
                        state,
                    ))?
                } else {
                    cached_keys
                };
                if !Self::verify_with_jwks_list(
                    &keys,
                    want_alg,
                    kid,
                    signing_input.as_bytes(),
                    &sig_bytes,
                ) {
                    let can_refresh = {
                        let mut g = state.write().unwrap_or_else(|e| e.into_inner());
                        let ok = g
                            .last_miss_refresh
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
                        if ok {
                            g.last_miss_refresh = Some(Instant::now());
                        }
                        ok
                    };
                    if can_refresh {
                        let fresh = block_on(Self::refresh_remote_jwks(
                            url,
                            client_config.as_deref(),
                            state,
                        ))?;
                        if !Self::verify_with_jwks_list(
                            &fresh,
                            want_alg,
                            kid,
                            signing_input.as_bytes(),
                            &sig_bytes,
                        ) {
                            return Err("invalid JWT signature");
                        }
                    } else {
                        return Err("invalid JWT signature");
                    }
                }
            }
        }

        self.validate_claims(payload_b64)
    }

    /// Asynchronously verifies a compact JWT, refreshing remote JWKS without blocking any worker thread.
    pub async fn verify_token_async(&self, token: &str) -> Result<JsonValue, &'static str> {
        if let JwtVerifier::RemoteJwks {
            url,
            ttl,
            client_config,
            state,
        } = &self.verifier
        {
            let needs_prime = {
                let g = state.read().unwrap_or_else(|e| e.into_inner());
                g.keys.is_empty() || g.fetched_at.is_none_or(|t| t.elapsed() >= *ttl)
            };
            if needs_prime {
                let _ = Self::refresh_remote_jwks(url, client_config.as_deref(), state).await?;
            }
            match self.verify_token_cached_only(token) {
                Ok(claims) => return Ok(claims),
                Err("invalid JWT signature") => {
                    let can_refresh = {
                        let mut g = state.write().unwrap_or_else(|e| e.into_inner());
                        let ok = g
                            .last_miss_refresh
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
                        if ok {
                            g.last_miss_refresh = Some(Instant::now());
                        }
                        ok
                    };
                    if can_refresh {
                        let _ =
                            Self::refresh_remote_jwks(url, client_config.as_deref(), state).await?;
                        return self.verify_token_cached_only(token);
                    }
                    return Err("invalid JWT signature");
                }
                Err(e) => return Err(e),
            }
        }
        self.verify_token(token)
    }

    fn verify_token_cached_only(&self, token: &str) -> Result<JsonValue, &'static str> {
        let JwtVerifier::RemoteJwks { state, .. } = &self.verifier else {
            return self.verify_token(token);
        };
        let mut parts = token.split('.');
        let (Some(hdr_b64), Some(payload_b64), Some(sig_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("malformed JWT structure");
        };
        let hdr_bytes = base64_decode(hdr_b64, true).ok_or("invalid JWT header base64url")?;
        let hdr_json = JsonValue::parse_bytes(&hdr_bytes).map_err(|_| "invalid JWT header JSON")?;
        let alg_str = hdr_json
            .get("alg")
            .and_then(JsonValue::as_str)
            .ok_or("missing JWT alg")?;
        let want_alg = match alg_str {
            "RS256" => JwtAlg::Rs256,
            "ES256" => JwtAlg::Es256,
            _ => return Err("unsupported JWT alg for JWKS"),
        };
        let kid = hdr_json.get("kid").and_then(JsonValue::as_str);
        let sig_bytes = base64_decode(sig_b64, true).ok_or("invalid JWT signature base64url")?;
        let signing_input = format!("{hdr_b64}.{payload_b64}");
        let keys = state.read().unwrap_or_else(|e| e.into_inner()).keys.clone();
        if !Self::verify_with_jwks_list(&keys, want_alg, kid, signing_input.as_bytes(), &sig_bytes)
        {
            return Err("invalid JWT signature");
        }
        self.validate_claims(payload_b64)
    }

    fn extract_bearer(req: &Request) -> Result<&str, &'static str> {
        let auth = req
            .header("authorization")
            .ok_or("missing Authorization header")?;
        auth.strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("missing Bearer token")
    }

    fn extract_and_verify(&self, req: &Request) -> Result<JsonValue, &'static str> {
        let token = Self::extract_bearer(req)?;
        self.verify_token(token)
    }

    fn unauthorized(reason: &'static str) -> Response {
        Response::new(StatusCode::UNAUTHORIZED)
            .set_header(
                "WWW-Authenticate",
                format!("Bearer error=\"invalid_token\", error_description=\"{reason}\""),
            )
            .text("Unauthorized")
    }
}

impl Middleware for JwtAuth {
    fn handle(&self, mut req: Request, next: Next<'_>) -> Response {
        match self.extract_and_verify(&req) {
            Ok(claims) => {
                req.extensions_mut().insert(JwtClaims(claims));
                next.run(req)
            }
            Err(reason) => Self::unauthorized(reason),
        }
    }

    fn handle_async(&self, mut req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        if matches!(self.verifier, JwtVerifier::RemoteJwks { .. }) {
            let token = match Self::extract_bearer(&req) {
                Ok(t) => t.to_owned(),
                Err(reason) => {
                    let resp = Self::unauthorized(reason);
                    return Box::pin(async move { resp });
                }
            };
            let auth = self.clone();
            return Box::pin(async move {
                match auth.verify_token_async(&token).await {
                    Ok(claims) => {
                        req.extensions_mut().insert(JwtClaims(claims));
                        next.run(req).await
                    }
                    Err(reason) => Self::unauthorized(reason),
                }
            });
        }
        match self.extract_and_verify(&req) {
            Ok(claims) => {
                req.extensions_mut().insert(JwtClaims(claims));
                next.run(req)
            }
            Err(reason) => {
                let resp = Self::unauthorized(reason);
                Box::pin(async move { resp })
            }
        }
    }
}
