use std::io::Write;

use crate::http::{Body, Method, Response, Version};
use crate::protocol::{EncodeContext, EncodedResponse, ResponsePayload};

pub fn encode_response(
    ctx: &EncodeContext<'_>,
    response: Response,
    out: &mut Vec<u8>,
) -> EncodedResponse {
    let req_version = ctx.req_version;
    let req_method = ctx.req_method;
    let mut keep_alive = ctx.keep_alive;
    let echo_keep_alive = ctx.echo_keep_alive;
    let date = ctx.date;
    let server_name = ctx.server_name;
    let (status, headers, early_hints, body, force_close) = response.into_parts();
    if force_close || status.forces_close() {
        keep_alive = false;
    }

    if req_version == Version::Http11 && !early_hints.is_empty() && !status.is_informational() {
        out.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n");
        for (k, v) in early_hints.iter() {
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
    }

    let is_head = *req_method == Method::Head;
    let forbids_body = status.forbids_body();
    let suppress_body = is_head || forbids_body;

    let mut use_chunked = false;
    let mut content_length: Option<u64> = None;

    if !forbids_body {
        match body.known_len() {
            Some(len) => content_length = Some(len),
            None => {
                // HTTP/1.0 does not understand chunked responses; fall back to close-delimited.
                if req_version == Version::Http11 {
                    use_chunked = true;
                } else {
                    keep_alive = false;
                }
            }
        }
    }

    match status.as_u16() {
        200 => out.extend_from_slice(b"HTTP/1.1 200 OK\r\n"),
        201 => out.extend_from_slice(b"HTTP/1.1 201 Created\r\n"),
        204 => out.extend_from_slice(b"HTTP/1.1 204 No Content\r\n"),
        304 => out.extend_from_slice(b"HTTP/1.1 304 Not Modified\r\n"),
        400 => out.extend_from_slice(b"HTTP/1.1 400 Bad Request\r\n"),
        404 => out.extend_from_slice(b"HTTP/1.1 404 Not Found\r\n"),
        500 => out.extend_from_slice(b"HTTP/1.1 500 Internal Server Error\r\n"),
        502 => out.extend_from_slice(b"HTTP/1.1 502 Bad Gateway\r\n"),
        503 => out.extend_from_slice(b"HTTP/1.1 503 Service Unavailable\r\n"),
        _ => {
            let _ = write!(
                out,
                "HTTP/1.1 {} {}\r\n",
                status.as_u16(),
                status.canonical_reason()
            );
        }
    }

    let mut has_date = false;
    let mut has_server = false;
    let mut has_connection = false;
    let mut has_content_length = false;
    let mut has_transfer_encoding = false;

    for (k, v) in headers.iter() {
        if k.eq_ignore_ascii_case("date") {
            has_date = true;
        } else if k.eq_ignore_ascii_case("server") {
            has_server = true;
        } else if k.eq_ignore_ascii_case("connection") {
            has_connection = true;
            if v.eq_ignore_ascii_case("close") {
                keep_alive = false;
            }
        } else if k.eq_ignore_ascii_case("content-length") {
            if forbids_body || use_chunked {
                continue;
            }
            has_content_length = true;
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
        }
        out.extend_from_slice(k.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    if !has_date {
        out.extend_from_slice(b"Date: ");
        out.extend_from_slice(date.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !has_server && !server_name.is_empty() {
        out.extend_from_slice(b"Server: ");
        out.extend_from_slice(server_name.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !forbids_body {
        if use_chunked && !has_transfer_encoding {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        } else if let Some(len) = content_length {
            if !has_content_length {
                out.extend_from_slice(b"Content-Length: ");
                push_u64(len, out);
                out.extend_from_slice(b"\r\n");
            }
        }
    }
    if !has_connection {
        if !keep_alive {
            out.extend_from_slice(b"Connection: close\r\n");
        } else if echo_keep_alive {
            out.extend_from_slice(b"Connection: keep-alive\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");

    let payload = if suppress_body {
        ResponsePayload::None
    } else {
        match body {
            Body::Empty => ResponsePayload::None,
            Body::Static(bytes) => {
                out.extend_from_slice(bytes);
                ResponsePayload::None
            }
            Body::Bytes(bytes) => {
                out.extend_from_slice(&bytes);
                ResponsePayload::None
            }
            Body::File(file) => {
                if file.length == 0 {
                    ResponsePayload::None
                } else {
                    ResponsePayload::File(file)
                }
            }
            Body::Stream(stream) => ResponsePayload::Stream {
                stream,
                chunked: use_chunked,
            },
        }
    };

    EncodedResponse {
        payload,
        keep_alive,
        suppress_body,
    }
}

#[inline]
pub(crate) fn push_u64(mut n: u64, out: &mut Vec<u8>) {
    if n < 10 {
        out.push(b'0' + n as u8);
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    out.extend_from_slice(&buf[i..]);
}
