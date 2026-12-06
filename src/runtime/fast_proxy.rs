#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::io::Write;
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::sync::Arc;
use std::time::Duration;

use crate::handlers::proxy::{is_hop_by_hop_ci, FastProxyPlan, UpstreamPool};
use crate::http::StatusCode;
use crate::protocol::http1::chunked::ChunkedDecoder;
use crate::protocol::http1::serialize::push_u64;

pub(crate) const FAST_PROXY_BUFFER_LIMIT: usize = 64 * 1024;
pub(crate) const FAST_PROXY_BACKPRESSURE_LIMIT: usize = 128 * 1024;
pub(crate) const FAST_PROXY_IDLE_TTL_SECS: u64 = 55;
pub(crate) const FAST_PROXY_MAX_IDLE_PER_ADDR: usize = 256;
pub(crate) const FAST_PROXY_MAX_HEAD_BYTES: usize = 64 * 1024;

pub(crate) enum ProxyStreamMode {
    BufferingHead,
    StreamingFixed { remaining: usize },
    StreamingChunked(Box<ChunkedDecoder>),
    StreamingCloseDelimited,
}

/// Per-connection same-worker `io_uring` upstream proxy state (recycled in a per-worker freelist
/// so steady-state keep-alive proxy requests perform zero heap allocations and zero locks).
pub(crate) struct ActiveProxy {
    pub(crate) pool: Option<Arc<UpstreamPool>>,
    pub(crate) node_idx: usize,
    pub(crate) addr: SocketAddr,
    pub(crate) timeout: Duration,
    pub(crate) is_head: bool,
    pub(crate) up_fd: Option<RawFd>,
    pub(crate) from_pool: bool,
    pub(crate) req_wire: Vec<u8>,
    pub(crate) req_sent: usize,
    pub(crate) resp_buf: Vec<u8>,
    pub(crate) stream_mode: ProxyStreamMode,
    pub(crate) stream_up_keep_alive: bool,
    pub(crate) up_pollout_in_flight: bool,
    pub(crate) up_send_in_flight: bool,
    pub(crate) up_recv_in_flight: bool,
    pub(crate) send_failed: bool,
    /// When `TAG_PROXY_RECV` completes a response before `TAG_PROXY_SEND`'s CQE arrives,
    /// holds `Some(can_pool_fd)` so `TAG_PROXY_SEND` finishes pooling/closing `up_fd`.
    pub(crate) deferred_done: Option<bool>,
    /// When `TAG_PROXY_RECV` detects a stale pooled keep-alive EOF while `TAG_PROXY_SEND` is
    /// still in flight, defers the fresh-socket retry until `TAG_PROXY_SEND` finishes.
    pub(crate) deferred_retry: bool,
    /// True if `on_timer_expired` fired while upstream ops were still in flight.
    pub(crate) timed_out: bool,
    /// True when streaming body recv is paused waiting for the client write buffer to drain.
    pub(crate) recv_paused_backpressure: bool,
}

impl ActiveProxy {
    pub(crate) fn new_empty() -> Self {
        Self {
            pool: None,
            node_idx: 0,
            addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            timeout: Duration::from_secs(30),
            is_head: false,
            up_fd: None,
            from_pool: false,
            req_wire: Vec::with_capacity(512),
            req_sent: 0,
            resp_buf: Vec::new(),
            stream_mode: ProxyStreamMode::BufferingHead,
            stream_up_keep_alive: false,
            up_pollout_in_flight: false,
            up_send_in_flight: false,
            up_recv_in_flight: false,
            send_failed: false,
            deferred_done: None,
            deferred_retry: false,
            timed_out: false,
            recv_paused_backpressure: false,
        }
    }

    pub(crate) fn configure(&mut self, plan: FastProxyPlan) {
        self.pool = Some(plan.pool);
        self.node_idx = plan.node_idx;
        self.addr = plan.addr;
        self.timeout = plan.timeout;
        self.is_head = plan.is_head;
        self.up_fd = None;
        self.from_pool = false;
        self.req_sent = 0;
        self.resp_buf.clear();
        self.stream_mode = ProxyStreamMode::BufferingHead;
        self.stream_up_keep_alive = false;
        self.up_pollout_in_flight = false;
        self.up_send_in_flight = false;
        self.up_recv_in_flight = false;
        self.send_failed = false;
        self.deferred_done = None;
        self.deferred_retry = false;
        self.timed_out = false;
        self.recv_paused_backpressure = false;
    }

    pub(crate) fn reset_for_recycle(&mut self) {
        self.pool = None;
        self.up_fd = None;
        self.from_pool = false;
        self.req_wire.clear();
        self.req_wire.shrink_to(4096);
        self.req_sent = 0;
        self.resp_buf.clear();
        self.resp_buf.shrink_to(8192);
        self.stream_mode = ProxyStreamMode::BufferingHead;
        self.stream_up_keep_alive = false;
        self.up_pollout_in_flight = false;
        self.up_send_in_flight = false;
        self.up_recv_in_flight = false;
        self.send_failed = false;
        self.deferred_done = None;
        self.deferred_retry = false;
        self.timed_out = false;
        self.recv_paused_backpressure = false;
    }

    #[inline]
    pub(crate) fn has_inflight(&self) -> bool {
        self.up_pollout_in_flight || self.up_send_in_flight || self.up_recv_in_flight
    }

    #[inline]
    pub(crate) fn is_streaming(&self) -> bool {
        !matches!(self.stream_mode, ProxyStreamMode::BufferingHead)
    }

    #[inline]
    pub(crate) fn record_health(&self, status: StatusCode) {
        if let Some(ref pool) = self.pool {
            if matches!(status.as_u16(), 502..=504) {
                pool.record_failure(self.node_idx);
            } else {
                pool.mark_healthy(self.node_idx);
            }
        }
    }

    #[inline]
    pub(crate) fn record_error(&self) {
        if let Some(ref pool) = self.pool {
            pool.record_failure(self.node_idx);
        }
    }
}

pub(crate) struct ParsedUpHead {
    pub(crate) status: StatusCode,
    pub(crate) head_start: usize,
    pub(crate) head_end: usize,
    pub(crate) body_start: usize,
    pub(crate) up_keep_alive: bool,
    pub(crate) is_chunked: bool,
    pub(crate) is_sse: bool,
    pub(crate) content_length: Option<usize>,
    pub(crate) has_custom_conn_hops: bool,
}

pub(crate) enum UpHeadScan {
    NeedMore { discard_prefix: usize },
    Complete(ParsedUpHead),
    Invalid,
}

#[inline]
fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    let mut i = 0usize;
    let end = buf.len() - 3;
    while i < end {
        if buf[i] == b'\r' && buf[i + 1] == b'\n' && buf[i + 2] == b'\r' && buf[i + 3] == b'\n' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Zero-allocation parser for upstream HTTP/1.x response headers (skipping interim `1xx` frames
/// except `101`).
pub(crate) fn scan_upstream_head(buf: &[u8]) -> UpHeadScan {
    let mut offset = 0usize;
    loop {
        let slice = &buf[offset..];
        let Some(rel_end) = find_crlf_crlf(slice) else {
            if slice.len() > FAST_PROXY_MAX_HEAD_BYTES {
                return UpHeadScan::Invalid;
            }
            return UpHeadScan::NeedMore {
                discard_prefix: offset,
            };
        };
        let head_start = offset;
        let head_end = offset + rel_end;
        let body_start = head_end + 4;

        let Ok(head_str) = std::str::from_utf8(&buf[head_start..head_end]) else {
            return UpHeadScan::Invalid;
        };
        let mut lines = head_str.split("\r\n");
        let Some(status_line) = lines.next() else {
            return UpHeadScan::Invalid;
        };
        let mut parts = status_line.split_whitespace();
        let Some(ver) = parts.next() else {
            return UpHeadScan::Invalid;
        };
        let is_http11 = if ver.eq_ignore_ascii_case("HTTP/1.1") {
            true
        } else if ver.eq_ignore_ascii_case("HTTP/1.0") {
            false
        } else {
            return UpHeadScan::Invalid;
        };
        let Some(code_str) = parts.next() else {
            return UpHeadScan::Invalid;
        };
        let Ok(code) = code_str.parse::<u16>() else {
            return UpHeadScan::Invalid;
        };
        if !(100..=599).contains(&code) {
            return UpHeadScan::Invalid;
        }
        // Skip interim 1xx informational responses (e.g. 100 Continue, 103 Early Hints).
        if (100..200).contains(&code) && code != 101 {
            offset = body_start;
            continue;
        }

        let mut up_keep_alive = is_http11;
        let mut is_chunked = false;
        let mut is_sse = false;
        let mut content_length: Option<usize> = None;
        let mut has_custom_conn_hops = false;

        for line in lines {
            if line.is_empty() {
                continue;
            }
            let Some((raw_name, raw_val)) = line.split_once(':') else {
                continue;
            };
            let name = raw_name.trim();
            let val = raw_val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let Ok(cl) = val.parse::<usize>() else {
                    return UpHeadScan::Invalid;
                };
                content_length = Some(cl);
            } else if name.eq_ignore_ascii_case("connection") {
                for tok in val.split(',') {
                    let t = tok.trim();
                    if t.eq_ignore_ascii_case("close") {
                        up_keep_alive = false;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        if !is_http11 {
                            up_keep_alive = true;
                        }
                    } else if !t.is_empty() {
                        has_custom_conn_hops = true;
                    }
                }
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                for tok in val.split(',') {
                    if tok.trim().eq_ignore_ascii_case("chunked") {
                        is_chunked = true;
                    }
                }
            } else if name.eq_ignore_ascii_case("content-type")
                && contains_ascii_ci(val.as_bytes(), b"text/event-stream")
            {
                is_sse = true;
            }
        }

        let Some(status) = StatusCode::from_u16(code) else {
            return UpHeadScan::Invalid;
        };
        return UpHeadScan::Complete(ParsedUpHead {
            status,
            head_start,
            head_end,
            body_start,
            up_keep_alive,
            is_chunked,
            is_sse,
            content_length,
            has_custom_conn_hops,
        });
    }
}

#[inline]
fn contains_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

#[inline]
fn raw_head_lists_conn_hop(head_str: &str, target: &str) -> bool {
    for line in head_str.split("\r\n").skip(1) {
        if let Some((raw_name, raw_val)) = line.split_once(':') {
            if raw_name.trim().eq_ignore_ascii_case("connection") {
                for tok in raw_val.split(',') {
                    let t = tok.trim();
                    if !t.is_empty()
                        && !t.eq_ignore_ascii_case("keep-alive")
                        && !t.eq_ignore_ascii_case("close")
                        && t.eq_ignore_ascii_case(target)
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Encodes the proxied client HTTP/1.1 response head directly from the raw upstream header bytes
/// with zero intermediate `HeaderMap` / `String` allocations.
#[allow(clippy::too_many_arguments)]
pub(crate) fn write_proxy_response_head(
    raw_up_head: &[u8],
    parsed: &ParsedUpHead,
    client_keep_alive: bool,
    echo_keep_alive: bool,
    date: &str,
    server_name: &str,
    out_content_length: Option<usize>,
    out_chunked: bool,
    out: &mut Vec<u8>,
) {
    let status = parsed.status;
    out.reserve(raw_up_head.len() + 128);
    match status.as_u16() {
        200 => out.extend_from_slice(b"HTTP/1.1 200 OK\r\n"),
        201 => out.extend_from_slice(b"HTTP/1.1 201 Created\r\n"),
        204 => out.extend_from_slice(b"HTTP/1.1 204 No Content\r\n"),
        302 => out.extend_from_slice(b"HTTP/1.1 302 Found\r\n"),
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

    if let Ok(head_str) = std::str::from_utf8(raw_up_head) {
        for line in head_str.split("\r\n").skip(1) {
            if line.is_empty() {
                continue;
            }
            let Some((raw_name, raw_val)) = line.split_once(':') else {
                continue;
            };
            let name = raw_name.trim();
            if is_hop_by_hop_ci(name)
                || name.eq_ignore_ascii_case("content-length")
                || name.eq_ignore_ascii_case("date")
                || name.eq_ignore_ascii_case("server")
                || (parsed.has_custom_conn_hops && raw_head_lists_conn_hop(head_str, name))
            {
                continue;
            }
            let val = raw_val.trim();
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(val.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }

    out.extend_from_slice(b"Date: ");
    out.extend_from_slice(date.as_bytes());
    out.extend_from_slice(b"\r\n");
    if !server_name.is_empty() {
        out.extend_from_slice(b"Server: ");
        out.extend_from_slice(server_name.as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    if !status.forbids_body() {
        if out_chunked {
            out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
        } else if let Some(cl) = out_content_length {
            out.extend_from_slice(b"Content-Length: ");
            push_u64(cl as u64, out);
            out.extend_from_slice(b"\r\n");
        }
    }

    if !client_keep_alive {
        out.extend_from_slice(b"Connection: close\r\n");
    } else if echo_keep_alive {
        out.extend_from_slice(b"Connection: keep-alive\r\n");
    }
    out.extend_from_slice(b"\r\n");
}
