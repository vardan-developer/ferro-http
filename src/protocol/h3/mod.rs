//! Pure-Rust HTTP/3 (RFC 9114) + QPACK (RFC 9204) message framing and validation.

pub mod frame;
pub mod qpack;
pub mod varint;

use std::net::SocketAddr;
use std::sync::Arc;

use crate::http::{HeaderMap, Method, Request, StatusCode, Uri, Version};
use crate::protocol::h3::frame::{
    is_reserved_h2_frame, parse_h3_frame, write_h3_frame, H3FrameParse, H3_FRAME_DATA,
    H3_FRAME_ERROR, H3_FRAME_HEADERS, H3_FRAME_UNEXPECTED, H3_MESSAGE_ERROR,
    H3_QPACK_DECOMPRESSION_FAILED,
};
use crate::protocol::h3::qpack::{
    decode_qpack_block_with_table, encode_qpack_field, encode_qpack_headers, encode_qpack_status,
    QpackDynamicEncoder, QpackDynamicTable, QpackError,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum H3RespDecodeError {
    QpackBlocked,
    Fatal(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H3HeadError {
    /// Header block references a dynamic QPACK entry that has not yet arrived on the encoder stream.
    QpackBlocked,
    /// Protocol or message error code to signal via `RESET_STREAM`.
    Error(u64),
}

/// Decodes an HTTP/3 request `HEADERS` frame payload using `table` (supporting RFC 9204 dynamic table).
/// Returns `(request_without_body, declared_content_length, used_dynamic)`.
#[allow(clippy::too_many_arguments)]
pub fn decode_h3_request_headers(
    header_payload: &[u8],
    table: &QpackDynamicTable,
    remote_addr: Option<SocketAddr>,
    peer_cert_subject: Option<Arc<str>>,
    max_header_bytes: usize,
    max_header_count: usize,
) -> Result<(Request, Option<u64>, bool), H3HeadError> {
    let (decoded, used_dynamic) =
        decode_qpack_block_with_table(header_payload, table, max_header_bytes, max_header_count)
            .map_err(|e| match e {
                QpackError::Blocked(_) => H3HeadError::QpackBlocked,
                QpackError::DecompressionFailed => {
                    H3HeadError::Error(H3_QPACK_DECOMPRESSION_FAILED)
                }
                QpackError::HeaderListTooLarge => H3HeadError::Error(H3_MESSAGE_ERROR),
            })?;

    let mut method_raw: Option<Vec<u8>> = None;
    let mut scheme_raw: Option<Vec<u8>> = None;
    let mut path_raw: Option<Vec<u8>> = None;
    let mut authority_raw: Option<Vec<u8>> = None;
    let mut saw_regular = false;
    let mut headers = HeaderMap::with_capacity(decoded.len());
    let mut cookies: Vec<String> = Vec::new();
    let mut declared_cl: Option<u64> = None;

    for (name, value) in decoded {
        if name.is_empty() {
            return Err(H3HeadError::Error(H3_MESSAGE_ERROR));
        }
        if name[0] == b':' {
            if saw_regular {
                return Err(H3HeadError::Error(H3_MESSAGE_ERROR));
            }
            match name.as_slice() {
                b":method" => {
                    if method_raw.is_some() || value.is_empty() {
                        return Err(H3HeadError::Error(H3_MESSAGE_ERROR));
                    }
                    method_raw = Some(value);
                }
                b":scheme" => {
                    if scheme_raw.is_some() || value.is_empty() {
                        return Err(H3HeadError::Error(H3_MESSAGE_ERROR));
                    }
                    scheme_raw = Some(value);
                }
                b":path" => {
                    if path_raw.is_some() || value.is_empty() {
                        return Err(H3HeadError::Error(H3_MESSAGE_ERROR));
                    }
                    path_raw = Some(value);
                }
                b":authority" => {
                    if authority_raw.is_some() {
                        return Err(H3HeadError::Error(H3_MESSAGE_ERROR));
                    }
                    authority_raw = Some(value);
                }
                _ => return Err(H3HeadError::Error(H3_MESSAGE_ERROR)),
            }
            continue;
        }

        saw_regular = true;
        if !is_valid_h3_header_name(&name) || !is_valid_h3_header_value(&value) {
            return Err(H3HeadError::Error(H3_MESSAGE_ERROR));
        }
        if is_forbidden_h3_header(&name, &value) {
            return Err(H3HeadError::Error(H3_MESSAGE_ERROR));
        }

        let name_str =
            std::str::from_utf8(&name).map_err(|_| H3HeadError::Error(H3_MESSAGE_ERROR))?;
        let val_str =
            std::str::from_utf8(&value).map_err(|_| H3HeadError::Error(H3_MESSAGE_ERROR))?;

        if name_str == "cookie" {
            cookies.push(val_str.to_owned());
            continue;
        }
        if name_str == "content-length" {
            let parsed = val_str
                .trim()
                .parse::<u64>()
                .map_err(|_| H3HeadError::Error(H3_MESSAGE_ERROR))?;
            if let Some(prev) = declared_cl {
                if prev != parsed {
                    return Err(H3HeadError::Error(H3_MESSAGE_ERROR));
                }
            } else {
                declared_cl = Some(parsed);
            }
        }
        headers.append(name_str, val_str);
    }

    let method_bytes = method_raw.ok_or(H3HeadError::Error(H3_MESSAGE_ERROR))?;
    let _scheme_bytes = scheme_raw.ok_or(H3HeadError::Error(H3_MESSAGE_ERROR))?;
    let path_bytes = path_raw.ok_or(H3HeadError::Error(H3_MESSAGE_ERROR))?;

    let method_str =
        std::str::from_utf8(&method_bytes).map_err(|_| H3HeadError::Error(H3_MESSAGE_ERROR))?;
    let method = Method::parse(method_str).ok_or(H3HeadError::Error(H3_MESSAGE_ERROR))?;
    let path_str =
        std::str::from_utf8(&path_bytes).map_err(|_| H3HeadError::Error(H3_MESSAGE_ERROR))?;
    if path_str != "*" && !path_str.starts_with('/') {
        return Err(H3HeadError::Error(H3_MESSAGE_ERROR));
    }
    let uri = Uri::parse(path_str).ok_or(H3HeadError::Error(H3_MESSAGE_ERROR))?;

    if let Some(auth) = authority_raw {
        let auth_str =
            std::str::from_utf8(&auth).map_err(|_| H3HeadError::Error(H3_MESSAGE_ERROR))?;
        if !headers.contains("host") && !auth_str.is_empty() {
            headers.set("host", auth_str);
        }
    }
    if !cookies.is_empty() {
        headers.set("cookie", cookies.join("; "));
    }

    let mut req = Request::new(method, uri, Version::Http3, headers);
    req.set_remote_addr(remote_addr);
    req.set_tls_info_alpn(true, Some(crate::http::request::AlpnValue::Static("h3")));
    req.set_peer_cert_subject(peer_cert_subject);
    Ok((req, declared_cl, used_dynamic))
}

/// Decodes an HTTP/3 trailing `HEADERS` frame payload using `table`.
pub fn decode_h3_trailers(
    trailer_payload: &[u8],
    table: &QpackDynamicTable,
    max_header_bytes: usize,
    max_header_count: usize,
) -> Result<(HeaderMap, bool), H3HeadError> {
    let (tfields, used_dynamic) =
        decode_qpack_block_with_table(trailer_payload, table, max_header_bytes, max_header_count)
            .map_err(|e| match e {
            QpackError::Blocked(_) => H3HeadError::QpackBlocked,
            QpackError::DecompressionFailed => H3HeadError::Error(H3_QPACK_DECOMPRESSION_FAILED),
            QpackError::HeaderListTooLarge => H3HeadError::Error(H3_MESSAGE_ERROR),
        })?;
    let mut trailers = HeaderMap::new();
    for (k, v) in tfields {
        if k.is_empty()
            || k[0] == b':'
            || !is_valid_h3_header_name(&k)
            || !is_valid_h3_header_value(&v)
        {
            return Err(H3HeadError::Error(H3_MESSAGE_ERROR));
        }
        let ks = std::str::from_utf8(&k).map_err(|_| H3HeadError::Error(H3_MESSAGE_ERROR))?;
        let vs = std::str::from_utf8(&v).map_err(|_| H3HeadError::Error(H3_MESSAGE_ERROR))?;
        trailers.append(ks, vs);
    }
    Ok((trailers, used_dynamic))
}

/// Decodes a complete HTTP/3 bidirectional request stream (`HEADERS`, zero or more `DATA`,
/// optional trailing `HEADERS`) into a framework [`Request`] (`Version::Http3`).
#[allow(clippy::too_many_arguments)]
pub fn decode_h3_request_stream(
    stream_bytes: &[u8],
    remote_addr: Option<SocketAddr>,
    peer_cert_subject: Option<Arc<str>>,
    max_header_bytes: usize,
    max_header_count: usize,
    max_body_bytes: usize,
) -> Result<Request, u64> {
    let max_frame = max_body_bytes.max(max_header_bytes).saturating_add(4096);
    let mut pos = 0usize;
    let mut head_block: Option<&[u8]> = None;
    let mut body = Vec::new();
    let mut trailer_block: Option<&[u8]> = None;

    while pos < stream_bytes.len() {
        match parse_h3_frame(&stream_bytes[pos..], max_frame) {
            H3FrameParse::NeedMore => return Err(H3_FRAME_ERROR),
            H3FrameParse::TooLarge => return Err(H3_MESSAGE_ERROR),
            H3FrameParse::Frame {
                frame_type,
                payload,
                consumed,
            } => {
                pos += consumed;
                if is_reserved_h2_frame(frame_type) {
                    return Err(H3_FRAME_UNEXPECTED);
                }
                match frame_type {
                    H3_FRAME_HEADERS => {
                        if head_block.is_none() {
                            head_block = Some(payload);
                        } else if trailer_block.is_none() {
                            trailer_block = Some(payload);
                        } else {
                            return Err(H3_FRAME_UNEXPECTED);
                        }
                    }
                    H3_FRAME_DATA => {
                        if head_block.is_none() || trailer_block.is_some() {
                            return Err(H3_FRAME_UNEXPECTED);
                        }
                        if body.len().saturating_add(payload.len()) > max_body_bytes {
                            return Err(H3_MESSAGE_ERROR);
                        }
                        body.extend_from_slice(payload);
                    }
                    // RFC 9114 §7.2: control-only frames on a request stream are unexpected.
                    0x03 | 0x04 | 0x05 | 0x07 | 0x0D => return Err(H3_FRAME_UNEXPECTED),
                    // RFC 9114 §7.2.8: unknown extension/GREASE frames MUST be ignored.
                    _ => {}
                }
            }
        }
    }

    let empty_table = QpackDynamicTable::new(0);
    let header_payload = head_block.ok_or(H3_MESSAGE_ERROR)?;
    let (mut req, declared_cl, _) = decode_h3_request_headers(
        header_payload,
        &empty_table,
        remote_addr,
        peer_cert_subject,
        max_header_bytes,
        max_header_count,
    )
    .map_err(|e| match e {
        H3HeadError::QpackBlocked => H3_QPACK_DECOMPRESSION_FAILED,
        H3HeadError::Error(c) => c,
    })?;

    if let Some(cl) = declared_cl {
        if cl != body.len() as u64 {
            return Err(H3_MESSAGE_ERROR);
        }
    }

    let trailers = if let Some(tb) = trailer_block {
        let (t, _) = decode_h3_trailers(tb, &empty_table, max_header_bytes, max_header_count)
            .map_err(|e| match e {
                H3HeadError::QpackBlocked => H3_QPACK_DECOMPRESSION_FAILED,
                H3HeadError::Error(c) => c,
            })?;
        t
    } else {
        HeaderMap::new()
    };

    req.set_body(body);
    req.set_trailers(trailers);
    Ok(req)
}

/// Encodes an HTTP/3 response `HEADERS` frame (with optional `content-length`, `date`, `server`).
pub fn encode_h3_response_head(
    status: StatusCode,
    headers: &HeaderMap,
    content_len: Option<u64>,
    date: &str,
    server_name: &str,
    out: &mut Vec<u8>,
) {
    let mut block = Vec::with_capacity(256);
    block.push(0x00);
    block.push(0x00);
    encode_qpack_status(status.as_u16(), &mut block);

    let forbids = status.forbids_body();
    let mut has_cl = false;
    let mut has_date = false;
    let mut has_server = false;

    for (k, v) in headers.iter() {
        let lower = k.to_ascii_lowercase();
        if is_forbidden_h3_response_header(&lower) {
            continue;
        }
        if lower == "content-length" {
            if forbids {
                continue;
            }
            has_cl = true;
        } else if lower == "date" {
            has_date = true;
        } else if lower == "server" {
            has_server = true;
        }
        encode_qpack_field(lower.as_bytes(), v.as_bytes(), &mut block);
    }

    if !has_cl && !forbids {
        if let Some(len) = content_len {
            let s = len.to_string();
            encode_qpack_field(b"content-length", s.as_bytes(), &mut block);
        }
    }
    if !has_date && !date.is_empty() {
        encode_qpack_field(b"date", date.as_bytes(), &mut block);
    }
    if !has_server && !server_name.is_empty() {
        encode_qpack_field(b"server", server_name.as_bytes(), &mut block);
    }

    write_h3_frame(H3_FRAME_HEADERS, &block, out);
}

/// Encodes an HTTP/3 response `HEADERS` frame using a dynamic QPACK encoder (emitting encoder
/// stream instructions into `enc_out` when the peer advertised `SETTINGS_QPACK_MAX_TABLE_CAPACITY > 0`).
#[allow(clippy::too_many_arguments)]
pub fn encode_h3_response_head_dynamic(
    stream_id: u64,
    status: StatusCode,
    headers: &HeaderMap,
    content_len: Option<u64>,
    date: &str,
    server_name: &str,
    qpack_enc: &mut QpackDynamicEncoder,
    enc_out: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    if qpack_enc.active_capacity() == 0 {
        encode_h3_response_head(status, headers, content_len, date, server_name, out);
        return;
    }

    let forbids = status.forbids_body();
    let mut has_cl = false;
    let mut has_date = false;
    let mut has_server = false;
    let mut owned: Vec<(String, String)> = Vec::with_capacity(headers.len() + 3);

    for (k, v) in headers.iter() {
        let lower = k.to_ascii_lowercase();
        if is_forbidden_h3_response_header(&lower) {
            continue;
        }
        if lower == "content-length" {
            if forbids {
                continue;
            }
            has_cl = true;
        } else if lower == "date" {
            has_date = true;
        } else if lower == "server" {
            has_server = true;
        }
        owned.push((lower, v.to_owned()));
    }
    if !has_cl && !forbids {
        if let Some(len) = content_len {
            owned.push(("content-length".to_owned(), len.to_string()));
        }
    }
    if !has_date && !date.is_empty() {
        owned.push(("date".to_owned(), date.to_owned()));
    }
    if !has_server && !server_name.is_empty() {
        owned.push(("server".to_owned(), server_name.to_owned()));
    }

    let refs: Vec<(&[u8], &[u8])> = owned
        .iter()
        .map(|(k, v)| (k.as_bytes(), v.as_bytes()))
        .collect();
    let mut block = Vec::with_capacity(256);
    let ric = qpack_enc.encode_response_block(status.as_u16(), &refs, enc_out, &mut block);
    if ric > 0 {
        qpack_enc.register_stream_ric(stream_id, ric);
    }
    write_h3_frame(H3_FRAME_HEADERS, &block, out);
}

/// Encodes an HTTP/3 `DATA` frame.
pub fn encode_h3_data(payload: &[u8], out: &mut Vec<u8>) {
    if !payload.is_empty() {
        write_h3_frame(H3_FRAME_DATA, payload, out);
    }
}

/// Encodes an HTTP/3 client request (`HEADERS` + optional `DATA`) for outbound `h3` requests.
pub fn encode_h3_request(
    method: &Method,
    authority: &str,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    out: &mut Vec<u8>,
) {
    let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(headers.len() + 6);
    entries.push((b":method".to_vec(), method.as_str().as_bytes().to_vec()));
    entries.push((b":scheme".to_vec(), b"https".to_vec()));
    entries.push((b":authority".to_vec(), authority.as_bytes().to_vec()));
    entries.push((b":path".to_vec(), path_and_query.as_bytes().to_vec()));

    let mut has_cl = false;
    for (k, v) in headers.iter() {
        let lower = k.to_ascii_lowercase();
        if lower == "host" || is_forbidden_h3_response_header(&lower) {
            continue;
        }
        if lower == "content-length" {
            has_cl = true;
        }
        entries.push((lower.into_bytes(), v.as_bytes().to_vec()));
    }
    if !has_cl && !body.is_empty() {
        entries.push((
            b"content-length".to_vec(),
            body.len().to_string().into_bytes(),
        ));
    }

    let refs: Vec<(&[u8], &[u8])> = entries
        .iter()
        .map(|(k, v)| (k.as_slice(), v.as_slice()))
        .collect();
    let mut block = Vec::with_capacity(256);
    encode_qpack_headers(&refs, &mut block);
    write_h3_frame(H3_FRAME_HEADERS, &block, out);

    if !body.is_empty() {
        write_h3_frame(H3_FRAME_DATA, body, out);
    }
}

/// Decoded HTTP/3 response stream including optional trailing headers.
pub struct DecodedH3Response {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub trailers: HeaderMap,
    pub used_dynamic: bool,
}

/// Decodes a complete HTTP/3 response stream (`HEADERS` + `DATA` + optional trailers) using a
/// QPACK dynamic table.
pub fn decode_h3_response_with_table(
    stream_bytes: &[u8],
    qpack_table: &QpackDynamicTable,
    max_header_bytes: usize,
    max_header_count: usize,
    max_response_bytes: usize,
) -> Result<DecodedH3Response, H3RespDecodeError> {
    let max_frame = max_response_bytes
        .max(max_header_bytes)
        .saturating_add(4096);
    let mut pos = 0usize;
    let mut status: Option<StatusCode> = None;
    let mut headers = HeaderMap::new();
    let mut trailers = HeaderMap::new();
    let mut body = Vec::new();
    let mut got_final_headers = false;
    let mut used_dynamic = false;

    while pos < stream_bytes.len() {
        match parse_h3_frame(&stream_bytes[pos..], max_frame) {
            H3FrameParse::NeedMore => {
                return Err(H3RespDecodeError::Fatal(
                    "truncated HTTP/3 response frame".into(),
                ));
            }
            H3FrameParse::TooLarge => {
                return Err(H3RespDecodeError::Fatal(
                    "HTTP/3 response frame exceeds maximum allowed size".into(),
                ));
            }
            H3FrameParse::Frame {
                frame_type,
                payload,
                consumed,
            } => {
                pos += consumed;
                match frame_type {
                    H3_FRAME_HEADERS => {
                        let (fields, dyn_used) = decode_qpack_block_with_table(
                            payload,
                            qpack_table,
                            max_header_bytes,
                            max_header_count,
                        )
                        .map_err(|e| match e {
                            QpackError::Blocked(_) => H3RespDecodeError::QpackBlocked,
                            _ => {
                                H3RespDecodeError::Fatal("QPACK response decode failed".to_owned())
                            }
                        })?;
                        used_dynamic |= dyn_used;
                        if !got_final_headers {
                            let mut st = None;
                            let mut hdrs = HeaderMap::with_capacity(fields.len());
                            for (k, v) in fields {
                                let ks = String::from_utf8(k).map_err(|_| {
                                    H3RespDecodeError::Fatal("invalid UTF-8 header name".to_owned())
                                })?;
                                let vs = String::from_utf8(v).map_err(|_| {
                                    H3RespDecodeError::Fatal(
                                        "invalid UTF-8 header value".to_owned(),
                                    )
                                })?;
                                if ks == ":status" {
                                    let code = vs
                                        .parse::<u16>()
                                        .ok()
                                        .and_then(StatusCode::from_u16)
                                        .ok_or_else(|| {
                                            H3RespDecodeError::Fatal(format!(
                                                "invalid :status '{vs}'"
                                            ))
                                        })?;
                                    st = Some(code);
                                } else if !ks.starts_with(':') {
                                    hdrs.append(ks, vs);
                                }
                            }
                            let code = st.ok_or_else(|| {
                                H3RespDecodeError::Fatal(
                                    "missing :status in HTTP/3 response".to_owned(),
                                )
                            })?;
                            if !code.is_informational() {
                                status = Some(code);
                                headers = hdrs;
                                got_final_headers = true;
                            }
                        } else {
                            for (k, v) in fields {
                                let ks = String::from_utf8(k).map_err(|_| {
                                    H3RespDecodeError::Fatal(
                                        "invalid UTF-8 trailer name".to_owned(),
                                    )
                                })?;
                                let vs = String::from_utf8(v).map_err(|_| {
                                    H3RespDecodeError::Fatal(
                                        "invalid UTF-8 trailer value".to_owned(),
                                    )
                                })?;
                                if !ks.starts_with(':') {
                                    trailers.append(ks, vs);
                                }
                            }
                        }
                    }
                    H3_FRAME_DATA => {
                        if body.len().saturating_add(payload.len()) > max_response_bytes {
                            return Err(H3RespDecodeError::Fatal(
                                "HTTP/3 response body exceeds max_response_bytes".into(),
                            ));
                        }
                        body.extend_from_slice(payload);
                    }
                    _ => {}
                }
            }
        }
    }

    let status = status
        .ok_or_else(|| H3RespDecodeError::Fatal("missing HTTP/3 response headers".to_owned()))?;
    Ok(DecodedH3Response {
        status,
        headers,
        body,
        trailers,
        used_dynamic,
    })
}

pub fn decode_h3_response(
    stream_bytes: &[u8],
    max_header_bytes: usize,
    max_header_count: usize,
    max_response_bytes: usize,
) -> Result<(StatusCode, HeaderMap, Vec<u8>), String> {
    let empty = QpackDynamicTable::new(0);
    decode_h3_response_with_table(
        stream_bytes,
        &empty,
        max_header_bytes,
        max_header_count,
        max_response_bytes,
    )
    .map(|r| (r.status, r.headers, r.body))
    .map_err(|e| match e {
        H3RespDecodeError::QpackBlocked => "QPACK response blocked on dynamic table".to_owned(),
        H3RespDecodeError::Fatal(msg) => msg,
    })
}

fn is_valid_h3_header_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.iter().all(|&b| {
            matches!(
                b,
                b'a'..=b'z'
                    | b'0'..=b'9'
                    | b'!'
                    | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
        })
}

fn is_valid_h3_header_value(val: &[u8]) -> bool {
    val.iter()
        .all(|&b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80)
}

fn is_forbidden_h3_header(name: &[u8], value: &[u8]) -> bool {
    match name {
        b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade" => {
            true
        }
        b"te" => !value.eq_ignore_ascii_case(b"trailers"),
        _ => false,
    }
}

fn is_forbidden_h3_response_header(lower: &str) -> bool {
    matches!(
        lower,
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
    )
}
