use crate::handlers::{available_encodings, Encoding};
use crate::http::{Method, Request, Response, StatusCode, Version};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

#[derive(Debug, Clone)]
pub struct WsUpgradeInfo {
    pub accept_key: String,
    pub protocols: Vec<String>,
    pub client_offers_deflate: bool,
}

/// Pure-Rust FIPS 180-4 SHA-1 implementation (used exclusively for RFC 6455 Sec-WebSocket-Accept).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6_u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for c in &mut chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    match chunks.remainder() {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Validates that `Sec-WebSocket-Key` is a canonical Base64-encoded 16-byte nonce (RFC 6455 §4.1).
pub fn is_valid_websocket_key(key: &str) -> bool {
    let b = key.as_bytes();
    if b.len() != 24 || b[22] != b'=' || b[23] != b'=' {
        return false;
    }
    for &ch in &b[..21] {
        if b64_val(ch).is_none() {
            return false;
        }
    }
    // 16 bytes = 128 bits; 22 base64 chars = 132 bits -> lowest 4 bits of char 21 must be zero.
    matches!(b64_val(b[21]), Some(v) if (v & 0x0F) == 0)
}

pub fn compute_accept_key(client_key: &str) -> String {
    let mut input = String::with_capacity(client_key.len() + WS_GUID.len());
    input.push_str(client_key);
    input.push_str(WS_GUID);
    base64_encode(&sha1(input.as_bytes()))
}

fn has_header_token(req: &Request, name: &str, token: &str) -> bool {
    for val in req.headers().get_all(name) {
        for part in val.split(',') {
            if part.trim().eq_ignore_ascii_case(token) {
                return true;
            }
        }
    }
    false
}

/// Validates an incoming RFC 6455 §4.2.1 opening handshake request.
pub fn validate_upgrade(req: &Request) -> std::result::Result<WsUpgradeInfo, Response> {
    if *req.method() != Method::Get {
        return Err(Response::error_text(StatusCode::BAD_REQUEST));
    }
    if req.version() != Version::Http11 {
        return Err(Response::error_text(StatusCode::UPGRADE_REQUIRED)
            .header("Upgrade", "websocket")
            .header("Connection", "Upgrade"));
    }
    if !has_header_token(req, "connection", "upgrade")
        || !has_header_token(req, "upgrade", "websocket")
    {
        return Err(Response::error_text(StatusCode::UPGRADE_REQUIRED)
            .header("Upgrade", "websocket")
            .header("Connection", "Upgrade"));
    }

    let version = req.header("sec-websocket-version").map(str::trim);
    if version != Some("13") {
        return Err(Response::error_text(StatusCode::UPGRADE_REQUIRED)
            .header("Sec-WebSocket-Version", "13"));
    }

    let mut keys = req.headers().get_all("sec-websocket-key");
    let Some(key) = keys.next().map(str::trim) else {
        return Err(Response::bad_request("Missing Sec-WebSocket-Key\n"));
    };
    if keys.next().is_some() || !is_valid_websocket_key(key) {
        return Err(Response::bad_request("Invalid Sec-WebSocket-Key\n"));
    }

    let mut protocols = Vec::new();
    for hdr in req.headers().get_all("sec-websocket-protocol") {
        for tok in hdr.split(',') {
            let t = tok.trim();
            if !t.is_empty() {
                protocols.push(t.to_owned());
            }
        }
    }

    let mut client_offers_deflate = false;
    for hdr in req.headers().get_all("sec-websocket-extensions") {
        for offer in hdr.split(',') {
            let ext_name = offer.split(';').next().unwrap_or("").trim();
            if ext_name.eq_ignore_ascii_case("permessage-deflate") {
                client_offers_deflate = available_encodings().contains(&Encoding::Gzip);
                break;
            }
        }
    }

    Ok(WsUpgradeInfo {
        accept_key: compute_accept_key(key),
        protocols,
        client_offers_deflate,
    })
}

pub fn write_upgrade_response(
    accept_key: &str,
    subprotocol: Option<&str>,
    deflate: bool,
    date: &str,
    server_name: &str,
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\n");
    out.extend_from_slice(b"Upgrade: websocket\r\n");
    out.extend_from_slice(b"Connection: Upgrade\r\n");
    out.extend_from_slice(b"Sec-WebSocket-Accept: ");
    out.extend_from_slice(accept_key.as_bytes());
    out.extend_from_slice(b"\r\n");
    if let Some(proto) = subprotocol {
        out.extend_from_slice(b"Sec-WebSocket-Protocol: ");
        out.extend_from_slice(proto.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if deflate {
        out.extend_from_slice(
            b"Sec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover\r\n",
        );
    }
    out.extend_from_slice(b"Date: ");
    out.extend_from_slice(date.as_bytes());
    out.extend_from_slice(b"\r\n");
    if !server_name.is_empty() {
        out.extend_from_slice(b"Server: ");
        out.extend_from_slice(server_name.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
}
