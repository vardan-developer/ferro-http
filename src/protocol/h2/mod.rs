pub mod frame;
pub mod hpack;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Wake, Waker};
use std::time::{Duration, Instant};

use crate::config::Limits;
use crate::http::{
    Body, BodyStream, FileBody, HeaderMap, Method, Request, Response, StreamPoll, Uri, Version,
};
use crate::protocol::h2::frame::{
    write_data_frame, write_goaway, write_headers_block, write_ping_ack, write_rst_stream,
    write_settings, write_settings_ack, write_window_update, FrameHeader, CLIENT_PREFACE,
    DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE, ERR_COMPRESSION_ERROR,
    ERR_ENHANCE_YOUR_CALM, ERR_FLOW_CONTROL_ERROR, ERR_FRAME_SIZE_ERROR, ERR_INTERNAL_ERROR,
    ERR_NO_ERROR, ERR_PROTOCOL_ERROR, ERR_REFUSED_STREAM, ERR_STREAM_CLOSED, FLAG_ACK,
    FLAG_END_HEADERS, FLAG_END_STREAM, FLAG_PADDED, FLAG_PRIORITY, FRAME_CONTINUATION, FRAME_DATA,
    FRAME_GOAWAY, FRAME_HEADERS, FRAME_HEADER_LEN, FRAME_PING, FRAME_PRIORITY, FRAME_PUSH_PROMISE,
    FRAME_RST_STREAM, FRAME_SETTINGS, FRAME_WINDOW_UPDATE, MAX_ALLOWED_FRAME_SIZE, MAX_WINDOW_SIZE,
    SETTINGS_ENABLE_CONNECT_PROTOCOL, SETTINGS_ENABLE_PUSH, SETTINGS_HEADER_TABLE_SIZE,
    SETTINGS_INITIAL_WINDOW_SIZE, SETTINGS_MAX_CONCURRENT_STREAMS, SETTINGS_MAX_FRAME_SIZE,
    SETTINGS_MAX_HEADER_LIST_SIZE,
};
use crate::protocol::h2::hpack::{HpackDecoder, HpackEncoder, HpackError};
use crate::protocol::ws::frame::{
    encode_close_frame, encode_frame, WsDecodeResult, WsDecoder, WsEvent, OP_PONG,
};
use crate::protocol::ws::{WsConn, WsHandler, WsMessage, WsOutQueue, WsSender};
use crate::routing::router::{StreamPrecheck, WsPrecheck};
use crate::routing::BodySink;

const MAX_CONCURRENT_STREAMS: usize = 128;
const MAX_CLOSED_HISTORY: usize = 2048;
const MAX_CONTINUATION_BYTES: usize = 256 * 1024;
const OUTBOUND_FLUSH_BUDGET: usize = 128 * 1024;
const WINDOW_REPLENISH_THRESHOLD: i64 = 32_768;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamState {
    Open,
    HalfClosedRemote,
}

enum H2Outbound {
    Bytes {
        data: Vec<u8>,
        pos: usize,
    },
    File(FileBody),
    Stream {
        stream: Box<dyn BodyStream>,
        buf: Vec<u8>,
        pos: usize,
    },
}

struct H2WsStream {
    handler: Box<dyn WsHandler>,
    decoder: WsDecoder,
    subprotocol: Option<String>,
    out_queue: WsOutQueue,
    sender: WsSender,
    in_buf: Vec<u8>,
    in_pos: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
    close_sent: bool,
    close_received: bool,
    close_notified: bool,
}

impl Drop for H2WsStream {
    fn drop(&mut self) {
        self.out_queue.mark_closed();
        if !self.close_notified {
            self.close_notified = true;
            self.handler.on_close(None, "");
        }
    }
}

struct H2Stream {
    state: StreamState,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    trailers: HeaderMap,
    body: Vec<u8>,
    sink: Option<Box<dyn BodySink>>,
    ws: Option<Box<H2WsStream>>,
    max_body_bytes: usize,
    early_responded: bool,
    empty_data_frames: u32,
    declared_content_length: Option<u64>,
    received_bytes: u64,
    recv_window: i64,
    recv_consumed: i64,
    send_window: i64,
    suppress_body: bool,
    outbound: Option<H2Outbound>,
    in_writable_queue: bool,
}

struct PendingHeaderBlock {
    stream_id: u32,
    end_stream: bool,
    is_trailer: bool,
    deferred_stream_error: Option<u32>,
    buf: Vec<u8>,
}

pub struct H2ReadyRequest {
    pub stream_id: u32,
    pub request: Request,
}

pub struct H2ImmediateResponse {
    pub stream_id: u32,
    pub outcome: crate::routing::BodySinkFinish,
}

impl H2ImmediateResponse {
    #[inline]
    fn ready(stream_id: u32, response: Response) -> Self {
        Self {
            stream_id,
            outcome: crate::routing::BodySinkFinish::Ready(response),
        }
    }
}

pub struct H2FeedResult {
    pub consumed: usize,
    pub ready_requests: Vec<H2ReadyRequest>,
    pub ready_responses: Vec<H2ImmediateResponse>,
    pub reset_streams: Vec<u32>,
    pub close_after_flush: bool,
}

struct NoopWake;
impl Wake for NoopWake {
    fn wake(self: Arc<Self>) {}
}

fn noop_waker() -> Waker {
    Waker::from(Arc::new(NoopWake))
}

/// Pure-Rust, multiplexed HTTP/2 (RFC 9113) connection state machine.
pub struct H2Connection {
    limits: Limits,
    server_name: String,
    remote_addr: Option<SocketAddr>,
    is_tls: bool,
    alpn: Option<crate::http::request::AlpnValue>,
    peer_cert_subject: Option<Arc<str>>,

    preface_received: bool,
    client_settings_received: bool,
    initial_settings_sent: bool,
    goaway_sent: bool,
    peer_goaway: bool,

    decoder: HpackDecoder,
    encoder: HpackEncoder,
    hdr_scratch: Vec<u8>,
    file_scratch: Vec<u8>,

    local_max_frame_size: usize,
    peer_max_frame_size: usize,
    peer_initial_window_size: i64,

    conn_recv_window: i64,
    conn_recv_consumed: i64,
    conn_send_window: i64,

    last_client_stream_id: u32,
    streams: HashMap<u32, H2Stream>,
    writable_streams: VecDeque<u32>,
    closed_order: VecDeque<u32>,
    closed_set: HashSet<u32>,
    expecting_continuation: Option<PendingHeaderBlock>,

    // CVE-2023-44487 Rapid Reset sliding 1-second counter. Counts BOTH client `RST_STREAM`
    // frames and server-initiated resets (MadeYouReset, CVE-2025-8671).
    rst_window_start: Instant,
    rst_count: u32,
    /// Streams the server itself reset during the current `feed`; drained into
    /// `H2FeedResult::reset_streams` so spawned async tasks are cancelled.
    server_resets: Vec<u32>,
}

impl H2Connection {
    pub fn new(
        limits: Limits,
        server_name: String,
        remote_addr: Option<SocketAddr>,
        is_tls: bool,
        alpn: Option<Arc<str>>,
    ) -> Self {
        Self::new_with_alpn(
            limits,
            server_name,
            remote_addr,
            is_tls,
            alpn.map(crate::http::request::AlpnValue::Shared),
        )
    }

    pub(crate) fn new_with_alpn(
        limits: Limits,
        server_name: String,
        remote_addr: Option<SocketAddr>,
        is_tls: bool,
        alpn: Option<crate::http::request::AlpnValue>,
    ) -> Self {
        Self {
            limits,
            server_name,
            remote_addr,
            is_tls,
            alpn,
            peer_cert_subject: None,
            preface_received: false,
            client_settings_received: false,
            initial_settings_sent: false,
            goaway_sent: false,
            peer_goaway: false,
            decoder: HpackDecoder::new(4096),
            encoder: HpackEncoder::new(4096),
            hdr_scratch: Vec::with_capacity(512),
            file_scratch: Vec::new(),
            local_max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            peer_initial_window_size: DEFAULT_INITIAL_WINDOW_SIZE,
            conn_recv_window: DEFAULT_INITIAL_WINDOW_SIZE,
            conn_recv_consumed: 0,
            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE,
            last_client_stream_id: 0,
            streams: HashMap::with_capacity(16),
            writable_streams: VecDeque::with_capacity(16),
            closed_order: VecDeque::with_capacity(64),
            closed_set: HashSet::with_capacity(64),
            expecting_continuation: None,
            rst_window_start: Instant::now(),
            rst_count: 0,
            server_resets: Vec::new(),
        }
    }

    pub fn with_peer_cert_subject(mut self, subject: Option<Arc<str>>) -> Self {
        self.peer_cert_subject = subject;
        self
    }

    /// Emits the server's initial `SETTINGS` frame once (idempotent).
    pub fn write_initial_settings(&mut self, out_wire: &mut Vec<u8>) {
        if self.initial_settings_sent {
            return;
        }
        self.initial_settings_sent = true;
        let max_hdr = self.limits.max_header_bytes.min(u32::MAX as usize) as u32;
        write_settings(
            &[
                (
                    SETTINGS_MAX_CONCURRENT_STREAMS,
                    MAX_CONCURRENT_STREAMS as u32,
                ),
                (SETTINGS_MAX_FRAME_SIZE, self.local_max_frame_size as u32),
                (SETTINGS_MAX_HEADER_LIST_SIZE, max_hdr),
                (SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
            ],
            out_wire,
        );
    }

    #[inline]
    pub fn is_closing(&self) -> bool {
        self.goaway_sent || (self.peer_goaway && self.streams.is_empty())
    }

    #[inline]
    pub fn has_pending_outbound(&self) -> bool {
        !self.writable_streams.is_empty() && self.conn_send_window > 0
    }

    #[inline]
    pub fn active_stream_count(&self) -> usize {
        self.streams.len()
    }

    /// `true` while `stream_id` is still open (not reset or removed). The worker uses this to skip
    /// dispatching requests whose stream was reset in the same read.
    #[inline]
    pub fn is_stream_active(&self, stream_id: u32) -> bool {
        self.streams.contains_key(&stream_id)
    }

    #[inline]
    pub fn has_live_streams(&self) -> bool {
        self.streams
            .values()
            .any(|s| matches!(s.outbound, Some(H2Outbound::Stream { .. })) || s.ws.is_some())
    }

    /// Re-enqueues a stream parked in `StreamPoll::Pending` (or an RFC 8441 H2 WebSocket stream)
    /// once its producer signals new data.
    pub fn wake_stream(&mut self, stream_id: u32) {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            if (stream.outbound.is_some() || stream.ws.is_some())
                && stream.send_window > 0
                && !stream.in_writable_queue
            {
                stream.in_writable_queue = true;
                self.writable_streams.push_back(stream_id);
            }
        }
    }

    pub fn send_graceful_goaway(&mut self, out_wire: &mut Vec<u8>) {
        if !self.goaway_sent {
            self.goaway_sent = true;
            write_goaway(self.last_client_stream_id, ERR_NO_ERROR, out_wire);
        }
    }

    fn record_closed(&mut self, stream_id: u32) {
        if self.closed_set.insert(stream_id) {
            self.closed_order.push_back(stream_id);
            while self.closed_order.len() > MAX_CLOSED_HISTORY {
                if let Some(old) = self.closed_order.pop_front() {
                    self.closed_set.remove(&old);
                }
            }
        }
    }

    #[inline]
    fn is_explicitly_closed(&self, stream_id: u32) -> bool {
        self.closed_set.contains(&stream_id)
    }

    fn fail_connection(&mut self, error_code: u32, out_wire: &mut Vec<u8>) {
        if !self.goaway_sent {
            self.goaway_sent = true;
            write_goaway(self.last_client_stream_id, error_code, out_wire);
        }
    }

    fn fail_stream(&mut self, stream_id: u32, error_code: u32, out_wire: &mut Vec<u8>) {
        self.streams.remove(&stream_id);
        self.record_closed(stream_id);
        write_rst_stream(stream_id, error_code, out_wire);
        self.server_resets.push(stream_id);
        // MadeYouReset: server-sent resets free a concurrency slot just like client resets, so
        // they share the same abuse budget.
        self.count_reset(out_wire);
    }

    /// CVE-2023-44487 (Rapid Reset) / MadeYouReset defense: cap resets per second.
    fn count_reset(&mut self, out_wire: &mut Vec<u8>) {
        if self.limits.h2_max_rst_per_sec == 0 {
            return;
        }
        let now = Instant::now();
        if now.duration_since(self.rst_window_start) >= Duration::from_secs(1) {
            self.rst_window_start = now;
            self.rst_count = 0;
        }
        self.rst_count = self.rst_count.saturating_add(1);
        if self.rst_count > self.limits.h2_max_rst_per_sec {
            self.fail_connection(ERR_ENHANCE_YOUR_CALM, out_wire);
        }
    }

    /// Moves streams the server reset while handling a frame into `reset_streams` and drops any
    /// request or immediate response already queued for them, so no handler runs for a dead stream.
    fn absorb_server_resets(
        &mut self,
        ready: &mut Vec<H2ReadyRequest>,
        ready_responses: &mut Vec<H2ImmediateResponse>,
        reset_streams: &mut Vec<u32>,
    ) {
        for sid in self.server_resets.drain(..) {
            ready.retain(|r| r.stream_id != sid);
            ready_responses.retain(|r| r.stream_id != sid);
            reset_streams.push(sid);
        }
    }

    /// Consumes as many complete HTTP/2 frames as available in `buf`, writing protocol control
    /// frames (`SETTINGS ACK`, `PING ACK`, `WINDOW_UPDATE`, `RST_STREAM`, `GOAWAY`) and any
    /// newly unblocked outbound `DATA` frames to `out_wire`.
    pub fn feed(&mut self, buf: &[u8], out_wire: &mut Vec<u8>) -> H2FeedResult {
        self.feed_with_waker(buf, out_wire, &mut |_| noop_waker())
    }

    pub fn feed_with_waker(
        &mut self,
        buf: &[u8],
        out_wire: &mut Vec<u8>,
        make_waker: &mut dyn FnMut(u32) -> Waker,
    ) -> H2FeedResult {
        self.feed_with_hooks(buf, out_wire, make_waker, &mut |_| {
            StreamPrecheck::Buffered { max_body: None }
        })
    }

    pub fn feed_with_hooks(
        &mut self,
        buf: &[u8],
        out_wire: &mut Vec<u8>,
        make_waker: &mut dyn FnMut(u32) -> Waker,
        prepare_body: &mut dyn FnMut(&mut Request) -> StreamPrecheck,
    ) -> H2FeedResult {
        self.feed_with_all_hooks(
            buf,
            out_wire,
            make_waker,
            prepare_body,
            &mut |_| WsPrecheck::NotWebSocket,
            "",
        )
    }

    pub fn feed_with_all_hooks(
        &mut self,
        buf: &[u8],
        out_wire: &mut Vec<u8>,
        make_waker: &mut dyn FnMut(u32) -> Waker,
        prepare_body: &mut dyn FnMut(&mut Request) -> StreamPrecheck,
        prepare_ws: &mut dyn FnMut(&mut Request) -> WsPrecheck,
        date: &str,
    ) -> H2FeedResult {
        let mut pos = 0usize;
        let mut ready = Vec::new();
        let mut ready_responses = Vec::new();
        let mut reset_streams = Vec::new();

        if self.goaway_sent {
            return H2FeedResult {
                consumed: buf.len(),
                ready_requests: ready,
                ready_responses,
                reset_streams,
                close_after_flush: true,
            };
        }

        if !self.preface_received {
            let check_len = buf.len().min(CLIENT_PREFACE.len());
            if buf[..check_len] != CLIENT_PREFACE[..check_len] {
                self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
                return H2FeedResult {
                    consumed: buf.len(),
                    ready_requests: ready,
                    ready_responses,
                    reset_streams,
                    close_after_flush: true,
                };
            }
            if buf.len() < CLIENT_PREFACE.len() {
                return H2FeedResult {
                    consumed: 0,
                    ready_requests: ready,
                    ready_responses,
                    reset_streams,
                    close_after_flush: false,
                };
            }
            pos = CLIENT_PREFACE.len();
            self.preface_received = true;
            self.write_initial_settings(out_wire);
        }

        while pos + FRAME_HEADER_LEN <= buf.len() {
            let hdr = FrameHeader::parse(&buf[pos..]).unwrap();
            if hdr.length > self.local_max_frame_size {
                self.fail_connection(ERR_FRAME_SIZE_ERROR, out_wire);
                return H2FeedResult {
                    consumed: buf.len(),
                    ready_requests: ready,
                    ready_responses,
                    reset_streams,
                    close_after_flush: true,
                };
            }
            let frame_end = pos + FRAME_HEADER_LEN + hdr.length;
            if frame_end > buf.len() {
                break;
            }
            let payload = &buf[pos + FRAME_HEADER_LEN..frame_end];
            pos = frame_end;

            if !self.client_settings_received {
                if hdr.frame_type != FRAME_SETTINGS
                    || (hdr.flags & FLAG_ACK) != 0
                    || hdr.stream_id != 0
                {
                    self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
                    return H2FeedResult {
                        consumed: buf.len(),
                        ready_requests: ready,
                        ready_responses,
                        reset_streams,
                        close_after_flush: true,
                    };
                }
                self.client_settings_received = true;
            }

            if let Some(ref pending) = self.expecting_continuation {
                if hdr.frame_type != FRAME_CONTINUATION || hdr.stream_id != pending.stream_id {
                    self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
                    return H2FeedResult {
                        consumed: buf.len(),
                        ready_requests: ready,
                        ready_responses,
                        reset_streams,
                        close_after_flush: true,
                    };
                }
            }

            self.handle_frame(
                hdr,
                payload,
                out_wire,
                &mut ready,
                &mut ready_responses,
                &mut reset_streams,
                make_waker,
                prepare_body,
                prepare_ws,
                date,
            );
            if !self.server_resets.is_empty() {
                self.absorb_server_resets(&mut ready, &mut ready_responses, &mut reset_streams);
            }
            if self.goaway_sent {
                return H2FeedResult {
                    consumed: buf.len(),
                    ready_requests: ready,
                    ready_responses,
                    reset_streams,
                    close_after_flush: true,
                };
            }
        }

        if self.has_pending_outbound() {
            self.flush_outbound_with_waker(out_wire, make_waker);
            if !self.server_resets.is_empty() {
                self.absorb_server_resets(&mut ready, &mut ready_responses, &mut reset_streams);
            }
        }

        H2FeedResult {
            consumed: pos,
            ready_requests: ready,
            ready_responses,
            reset_streams,
            close_after_flush: self.is_closing(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_frame(
        &mut self,
        hdr: FrameHeader,
        payload: &[u8],
        out_wire: &mut Vec<u8>,
        ready: &mut Vec<H2ReadyRequest>,
        ready_responses: &mut Vec<H2ImmediateResponse>,
        reset_streams: &mut Vec<u32>,
        make_waker: &mut dyn FnMut(u32) -> Waker,
        prepare_body: &mut dyn FnMut(&mut Request) -> StreamPrecheck,
        prepare_ws: &mut dyn FnMut(&mut Request) -> WsPrecheck,
        date: &str,
    ) {
        match hdr.frame_type {
            FRAME_DATA => self.on_data(hdr, payload, out_wire, ready, ready_responses),
            FRAME_HEADERS => self.on_headers(
                hdr,
                payload,
                out_wire,
                ready,
                ready_responses,
                make_waker,
                prepare_body,
                prepare_ws,
                date,
            ),
            FRAME_PRIORITY => self.on_priority(hdr, payload, out_wire),
            FRAME_RST_STREAM => self.on_rst_stream(hdr, payload, out_wire, reset_streams),
            FRAME_SETTINGS => self.on_settings(hdr, payload, out_wire),
            FRAME_PUSH_PROMISE => self.fail_connection(ERR_PROTOCOL_ERROR, out_wire),
            FRAME_PING => self.on_ping(hdr, payload, out_wire),
            FRAME_GOAWAY => self.on_goaway(hdr, payload, out_wire),
            FRAME_WINDOW_UPDATE => self.on_window_update(hdr, payload, out_wire),
            FRAME_CONTINUATION => self.on_continuation(
                hdr,
                payload,
                out_wire,
                ready,
                ready_responses,
                make_waker,
                prepare_body,
                prepare_ws,
                date,
            ),
            // RFC 9113 §4.1 / §5.5: ignore unknown extension frame types.
            _ => {}
        }
    }

    fn on_data(
        &mut self,
        hdr: FrameHeader,
        payload: &[u8],
        out_wire: &mut Vec<u8>,
        ready: &mut Vec<H2ReadyRequest>,
        ready_responses: &mut Vec<H2ImmediateResponse>,
    ) {
        if hdr.stream_id == 0 {
            self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
            return;
        }
        let data = match strip_padding(hdr.flags, payload) {
            Ok(d) => d,
            Err(code) => {
                self.fail_connection(code, out_wire);
                return;
            }
        };

        // RFC 9113 §6.9.1: entire DATA frame payload (including padding) counts against flow control.
        let flow_len = hdr.length as i64;
        if flow_len > self.conn_recv_window {
            self.fail_connection(ERR_FLOW_CONTROL_ERROR, out_wire);
            return;
        }
        self.conn_recv_window -= flow_len;
        self.conn_recv_consumed += flow_len;
        if self.conn_recv_consumed >= WINDOW_REPLENISH_THRESHOLD {
            let inc = self.conn_recv_consumed as u32;
            self.conn_recv_window += self.conn_recv_consumed;
            self.conn_recv_consumed = 0;
            write_window_update(0, inc, out_wire);
        }

        let Some(stream) = self.streams.get_mut(&hdr.stream_id) else {
            if self.is_explicitly_closed(hdr.stream_id) {
                self.fail_connection(ERR_STREAM_CLOSED, out_wire);
            } else {
                self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
            }
            return;
        };

        if stream.state == StreamState::HalfClosedRemote {
            self.fail_stream(hdr.stream_id, ERR_STREAM_CLOSED, out_wire);
            return;
        }

        if flow_len > stream.recv_window {
            self.fail_stream(hdr.stream_id, ERR_FLOW_CONTROL_ERROR, out_wire);
            return;
        }
        stream.recv_window -= flow_len;
        stream.recv_consumed += flow_len;

        let end_stream = (hdr.flags & FLAG_END_STREAM) != 0;

        // If the server already decided an early rejection response on this stream, ignore
        // remaining in-flight client DATA frames while keeping flow control consistent.
        if stream.early_responded {
            if end_stream {
                stream.state = StreamState::HalfClosedRemote;
            }
            return;
        }

        // RFC 8441 Extended CONNECT WebSocket tunnel over HTTP/2 DATA frames.
        if let Some(ref mut ws) = stream.ws {
            if !data.is_empty() {
                ws.in_buf.extend_from_slice(data);
            }
            let remote = self.remote_addr;
            while ws.in_pos < ws.in_buf.len() && !ws.close_received {
                match ws.decoder.decode(&ws.in_buf[ws.in_pos..]) {
                    WsDecodeResult::NeedMore => break,
                    WsDecodeResult::FragmentConsumed(n) => {
                        ws.in_pos += n;
                    }
                    WsDecodeResult::ProtocolError { close_code, reason } => {
                        if !ws.close_sent {
                            ws.close_sent = true;
                            encode_close_frame(Some(close_code), reason, &mut ws.out_buf);
                        }
                        ws.close_received = true;
                        if !ws.close_notified {
                            ws.close_notified = true;
                            ws.handler.on_close(Some(close_code), reason);
                        }
                        ws.in_buf.clear();
                        ws.in_pos = 0;
                        break;
                    }
                    WsDecodeResult::Event { event, consumed } => {
                        ws.in_pos += consumed;
                        match event {
                            WsEvent::Text(text) => {
                                let mut ws_conn = WsConn::new(
                                    remote,
                                    ws.subprotocol.as_deref(),
                                    &ws.sender,
                                    &mut ws.out_buf,
                                    &mut ws.close_sent,
                                );
                                ws.handler.on_message(&mut ws_conn, WsMessage::Text(text));
                            }
                            WsEvent::Binary(bin) => {
                                let mut ws_conn = WsConn::new(
                                    remote,
                                    ws.subprotocol.as_deref(),
                                    &ws.sender,
                                    &mut ws.out_buf,
                                    &mut ws.close_sent,
                                );
                                ws.handler.on_message(&mut ws_conn, WsMessage::Binary(bin));
                            }
                            WsEvent::Ping(payload) => {
                                if !ws.close_sent {
                                    encode_frame(OP_PONG, &payload, &mut ws.out_buf);
                                }
                            }
                            WsEvent::Pong(payload) => {
                                let mut ws_conn = WsConn::new(
                                    remote,
                                    ws.subprotocol.as_deref(),
                                    &ws.sender,
                                    &mut ws.out_buf,
                                    &mut ws.close_sent,
                                );
                                ws.handler.on_pong(&mut ws_conn, &payload);
                            }
                            WsEvent::Close { code, reason } => {
                                ws.close_received = true;
                                if !ws.close_sent {
                                    ws.close_sent = true;
                                    encode_close_frame(code, "", &mut ws.out_buf);
                                }
                                if !ws.close_notified {
                                    ws.close_notified = true;
                                    ws.handler.on_close(code, &reason);
                                }
                                break;
                            }
                        }
                    }
                }
            }
            if ws.in_pos == ws.in_buf.len() {
                ws.in_buf.clear();
                ws.in_pos = 0;
            } else if ws.in_pos >= 4096 {
                ws.in_buf.drain(..ws.in_pos);
                ws.in_pos = 0;
            }
            if ws.close_sent {
                ws.out_queue.mark_closed();
            } else if ws.out_queue.has_pending() {
                let (drained_close, _) = ws.out_queue.drain_into(&mut ws.out_buf, ws.close_sent);
                if drained_close {
                    ws.close_sent = true;
                    ws.out_queue.mark_closed();
                }
            }
            if end_stream {
                stream.state = StreamState::HalfClosedRemote;
                ws.close_received = true;
                if !ws.close_notified {
                    ws.close_notified = true;
                    ws.handler.on_close(None, "");
                }
                if !ws.close_sent {
                    ws.close_sent = true;
                    ws.out_queue.mark_closed();
                }
            }
            if !end_stream && stream.recv_consumed >= WINDOW_REPLENISH_THRESHOLD {
                let inc = stream.recv_consumed as u32;
                stream.recv_window += stream.recv_consumed;
                stream.recv_consumed = 0;
                write_window_update(hdr.stream_id, inc, out_wire);
            }
            let need_flush = ws.out_pos < ws.out_buf.len() || ws.close_sent;
            if need_flush && stream.send_window > 0 && !stream.in_writable_queue {
                stream.in_writable_queue = true;
                self.writable_streams.push_back(hdr.stream_id);
            }
            return;
        }

        // Defend against empty DATA frame CPU-burn floods.
        if data.is_empty() && !end_stream {
            stream.empty_data_frames = stream.empty_data_frames.saturating_add(1);
            if self.limits.h2_max_empty_data_frames > 0
                && stream.empty_data_frames > self.limits.h2_max_empty_data_frames
            {
                self.fail_connection(ERR_ENHANCE_YOUR_CALM, out_wire);
                return;
            }
        } else if !data.is_empty() {
            stream.empty_data_frames = 0;
        }

        stream.received_bytes = stream.received_bytes.saturating_add(data.len() as u64);

        if let Some(cl) = stream.declared_content_length {
            if stream.received_bytes > cl || (end_stream && stream.received_bytes != cl) {
                self.fail_stream(hdr.stream_id, ERR_PROTOCOL_ERROR, out_wire);
                return;
            }
        }
        if stream.received_bytes > stream.max_body_bytes as u64 {
            self.fail_stream(hdr.stream_id, ERR_ENHANCE_YOUR_CALM, out_wire);
            return;
        }

        if let Some(ref mut sink) = stream.sink {
            if !data.is_empty() {
                let chunk_res =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sink.on_chunk(data)))
                        .unwrap_or_else(|_| {
                            eprintln!("ferro-http: handler panicked in HTTP/2 BodySink::on_chunk");
                            Err(Response::internal_error())
                        });
                if let Err(resp) = chunk_res {
                    stream.sink = None;
                    stream.early_responded = true;
                    if end_stream {
                        stream.state = StreamState::HalfClosedRemote;
                    }
                    ready_responses.push(H2ImmediateResponse::ready(hdr.stream_id, resp));
                    return;
                }
            }
        } else if !data.is_empty() {
            stream.body.extend_from_slice(data);
        }

        if !end_stream && stream.recv_consumed >= WINDOW_REPLENISH_THRESHOLD {
            let inc = stream.recv_consumed as u32;
            stream.recv_window += stream.recv_consumed;
            stream.recv_consumed = 0;
            write_window_update(hdr.stream_id, inc, out_wire);
        }

        if end_stream {
            stream.state = StreamState::HalfClosedRemote;
            if let Some(sink) = stream.sink.take() {
                let trailers = std::mem::take(&mut stream.trailers);
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    sink.finish(trailers)
                }))
                .unwrap_or_else(|_| {
                    eprintln!("ferro-http: handler panicked in HTTP/2 BodySink::finish");
                    crate::routing::BodySinkFinish::Ready(Response::internal_error())
                });
                ready_responses.push(H2ImmediateResponse {
                    stream_id: hdr.stream_id,
                    outcome,
                });
            } else if let Some(req) = self.finalize_request(hdr.stream_id) {
                ready.push(H2ReadyRequest {
                    stream_id: hdr.stream_id,
                    request: req,
                });
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_headers(
        &mut self,
        hdr: FrameHeader,
        payload: &[u8],
        out_wire: &mut Vec<u8>,
        ready: &mut Vec<H2ReadyRequest>,
        ready_responses: &mut Vec<H2ImmediateResponse>,
        make_waker: &mut dyn FnMut(u32) -> Waker,
        prepare_body: &mut dyn FnMut(&mut Request) -> StreamPrecheck,
        prepare_ws: &mut dyn FnMut(&mut Request) -> WsPrecheck,
        date: &str,
    ) {
        if hdr.stream_id == 0 || (hdr.stream_id % 2) == 0 {
            self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
            return;
        }

        let mut slice = match strip_padding(hdr.flags, payload) {
            Ok(s) => s,
            Err(code) => {
                self.fail_connection(code, out_wire);
                return;
            }
        };

        let mut deferred_stream_error: Option<u32> = None;
        if (hdr.flags & FLAG_PRIORITY) != 0 {
            if slice.len() < 5 {
                self.fail_connection(ERR_FRAME_SIZE_ERROR, out_wire);
                return;
            }
            let dep = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) & 0x7FFF_FFFF;
            if dep == hdr.stream_id {
                deferred_stream_error = Some(ERR_PROTOCOL_ERROR);
            }
            slice = &slice[5..];
        }

        let end_stream = (hdr.flags & FLAG_END_STREAM) != 0;
        let end_headers = (hdr.flags & FLAG_END_HEADERS) != 0;
        let mut is_trailer = false;

        if let Some(existing) = self.streams.get(&hdr.stream_id) {
            if existing.state == StreamState::HalfClosedRemote {
                // RFC 9113 §5.1: HEADERS on half-closed (remote) stream is STREAM_CLOSED.
                deferred_stream_error = Some(ERR_STREAM_CLOSED);
            } else {
                is_trailer = true;
                if !end_stream {
                    deferred_stream_error = Some(ERR_PROTOCOL_ERROR);
                }
            }
        } else if self.is_explicitly_closed(hdr.stream_id) {
            self.fail_connection(ERR_STREAM_CLOSED, out_wire);
            return;
        } else if hdr.stream_id <= self.last_client_stream_id {
            // Skipped (implicitly closed) lower-numbered stream ID (RFC 9113 §5.1.1).
            self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
            return;
        } else {
            self.last_client_stream_id = hdr.stream_id;
            if self.streams.len() >= MAX_CONCURRENT_STREAMS && deferred_stream_error.is_none() {
                deferred_stream_error = Some(ERR_REFUSED_STREAM);
            }
        }

        if end_headers {
            self.process_header_block(
                hdr.stream_id,
                slice,
                end_stream,
                is_trailer,
                deferred_stream_error,
                out_wire,
                ready,
                ready_responses,
                make_waker,
                prepare_body,
                prepare_ws,
                date,
            );
        } else {
            if slice.len() > MAX_CONTINUATION_BYTES {
                self.fail_connection(ERR_ENHANCE_YOUR_CALM, out_wire);
                return;
            }
            self.expecting_continuation = Some(PendingHeaderBlock {
                stream_id: hdr.stream_id,
                end_stream,
                is_trailer,
                deferred_stream_error,
                buf: slice.to_vec(),
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_continuation(
        &mut self,
        hdr: FrameHeader,
        payload: &[u8],
        out_wire: &mut Vec<u8>,
        ready: &mut Vec<H2ReadyRequest>,
        ready_responses: &mut Vec<H2ImmediateResponse>,
        make_waker: &mut dyn FnMut(u32) -> Waker,
        prepare_body: &mut dyn FnMut(&mut Request) -> StreamPrecheck,
        prepare_ws: &mut dyn FnMut(&mut Request) -> WsPrecheck,
        date: &str,
    ) {
        if hdr.stream_id == 0 {
            self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
            return;
        }
        let Some(mut pending) = self.expecting_continuation.take() else {
            self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
            return;
        };
        if pending.stream_id != hdr.stream_id {
            self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
            return;
        }
        if pending.buf.len().saturating_add(payload.len()) > MAX_CONTINUATION_BYTES {
            self.fail_connection(ERR_ENHANCE_YOUR_CALM, out_wire);
            return;
        }
        pending.buf.extend_from_slice(payload);
        if (hdr.flags & FLAG_END_HEADERS) != 0 {
            self.process_header_block(
                pending.stream_id,
                &pending.buf,
                pending.end_stream,
                pending.is_trailer,
                pending.deferred_stream_error,
                out_wire,
                ready,
                ready_responses,
                make_waker,
                prepare_body,
                prepare_ws,
                date,
            );
        } else {
            self.expecting_continuation = Some(pending);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_header_block(
        &mut self,
        stream_id: u32,
        block: &[u8],
        end_stream: bool,
        is_trailer: bool,
        deferred_stream_error: Option<u32>,
        out_wire: &mut Vec<u8>,
        ready: &mut Vec<H2ReadyRequest>,
        ready_responses: &mut Vec<H2ImmediateResponse>,
        make_waker: &mut dyn FnMut(u32) -> Waker,
        prepare_body: &mut dyn FnMut(&mut Request) -> StreamPrecheck,
        prepare_ws: &mut dyn FnMut(&mut Request) -> WsPrecheck,
        date: &str,
    ) {
        let decoded = match self.decoder.decode(
            block,
            self.limits.max_header_bytes,
            self.limits.max_header_count,
        ) {
            Ok(fields) => fields,
            Err(HpackError::CompressionError) => {
                self.fail_connection(ERR_COMPRESSION_ERROR, out_wire);
                return;
            }
            Err(HpackError::HeaderListTooLarge) => {
                self.fail_stream(stream_id, ERR_ENHANCE_YOUR_CALM, out_wire);
                return;
            }
        };

        if let Some(err_code) = deferred_stream_error {
            self.fail_stream(stream_id, err_code, out_wire);
            return;
        }

        if is_trailer {
            let trailers = match validate_trailers(&decoded) {
                Ok(t) => t,
                Err(code) => {
                    self.fail_stream(stream_id, code, out_wire);
                    return;
                }
            };
            let Some(stream) = self.streams.get_mut(&stream_id) else {
                return;
            };
            if stream.early_responded {
                stream.state = StreamState::HalfClosedRemote;
                return;
            }
            if let Some(cl) = stream.declared_content_length {
                if stream.received_bytes != cl {
                    self.fail_stream(stream_id, ERR_PROTOCOL_ERROR, out_wire);
                    return;
                }
            }
            stream.trailers = trailers;
            stream.state = StreamState::HalfClosedRemote;
            if let Some(sink) = stream.sink.take() {
                let tr = std::mem::take(&mut stream.trailers);
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    sink.finish(tr)
                }))
                .unwrap_or_else(|_| {
                    eprintln!("ferro-http: handler panicked in HTTP/2 BodySink::finish (trailers)");
                    crate::routing::BodySinkFinish::Ready(Response::internal_error())
                });
                ready_responses.push(H2ImmediateResponse { stream_id, outcome });
            } else if let Some(req) = self.finalize_request(stream_id) {
                ready.push(H2ReadyRequest {
                    stream_id,
                    request: req,
                });
            }
            return;
        }

        let parsed = match validate_request_headers(&decoded) {
            Ok(p) => p,
            Err(code) => {
                self.fail_stream(stream_id, code, out_wire);
                return;
            }
        };

        // RFC 8441 Extended CONNECT WebSockets over HTTP/2 (`:method=CONNECT`, `:protocol=websocket`).
        if parsed.method == Method::Connect
            && parsed
                .protocol
                .as_deref()
                .is_some_and(|p| p.eq_ignore_ascii_case("websocket"))
        {
            if end_stream {
                self.fail_stream(stream_id, ERR_PROTOCOL_ERROR, out_wire);
                return;
            }
            let mut ws_req = Request::new(
                parsed.method.clone(),
                parsed.uri.clone(),
                Version::Http2,
                parsed.headers.clone(),
            );
            ws_req.set_remote_addr(self.remote_addr);
            ws_req.set_tls_info_alpn(self.is_tls, self.alpn.clone());
            ws_req.set_peer_cert_subject(self.peer_cert_subject.clone());

            match prepare_ws(&mut ws_req) {
                WsPrecheck::Upgrade {
                    accept, deflate, ..
                } => {
                    self.hdr_scratch.clear();
                    self.encoder.begin_block(&mut self.hdr_scratch);
                    self.encoder.encode_status(200, &mut self.hdr_scratch);
                    if let Some(ref proto) = accept.subprotocol {
                        self.encoder.encode_lower_header(
                            b"sec-websocket-protocol",
                            proto.as_bytes(),
                            &mut self.hdr_scratch,
                        );
                    }
                    if deflate {
                        self.encoder.encode_lower_header(
                            b"sec-websocket-extensions",
                            b"permessage-deflate",
                            &mut self.hdr_scratch,
                        );
                    }
                    if !date.is_empty() {
                        self.encoder.encode_lower_header(
                            b"date",
                            date.as_bytes(),
                            &mut self.hdr_scratch,
                        );
                    }
                    if !self.server_name.is_empty() {
                        self.encoder.encode_lower_header(
                            b"server",
                            self.server_name.as_bytes(),
                            &mut self.hdr_scratch,
                        );
                    }
                    write_headers_block(
                        stream_id,
                        &self.hdr_scratch,
                        false,
                        self.peer_max_frame_size,
                        out_wire,
                    );

                    let max_msg = accept
                        .max_message_bytes
                        .unwrap_or(self.limits.max_ws_message_bytes);
                    let (out_queue, sender) = WsOutQueue::new_pair(deflate);
                    out_queue.set_waker(make_waker(stream_id));
                    let mut h2_ws = Box::new(H2WsStream {
                        handler: accept.handler,
                        decoder: WsDecoder::with_deflate(max_msg, deflate),
                        subprotocol: accept.subprotocol,
                        out_queue,
                        sender,
                        in_buf: Vec::new(),
                        in_pos: 0,
                        out_buf: Vec::new(),
                        out_pos: 0,
                        close_sent: false,
                        close_received: false,
                        close_notified: false,
                    });
                    {
                        let mut ws_conn = WsConn::new(
                            self.remote_addr,
                            h2_ws.subprotocol.as_deref(),
                            &h2_ws.sender,
                            &mut h2_ws.out_buf,
                            &mut h2_ws.close_sent,
                        );
                        h2_ws.handler.on_open(&mut ws_conn);
                    }
                    if h2_ws.close_sent {
                        h2_ws.out_queue.mark_closed();
                    } else if h2_ws.out_queue.has_pending() {
                        let (drained_close, _) = h2_ws
                            .out_queue
                            .drain_into(&mut h2_ws.out_buf, h2_ws.close_sent);
                        if drained_close {
                            h2_ws.close_sent = true;
                            h2_ws.out_queue.mark_closed();
                        }
                    }

                    let need_flush = !h2_ws.out_buf.is_empty() || h2_ws.close_sent;
                    let stream = H2Stream {
                        state: StreamState::Open,
                        method: parsed.method,
                        uri: parsed.uri,
                        headers: parsed.headers,
                        trailers: HeaderMap::new(),
                        body: Vec::new(),
                        sink: None,
                        ws: Some(h2_ws),
                        max_body_bytes: self.limits.max_ws_message_bytes,
                        early_responded: false,
                        empty_data_frames: 0,
                        declared_content_length: None,
                        received_bytes: 0,
                        recv_window: DEFAULT_INITIAL_WINDOW_SIZE,
                        recv_consumed: 0,
                        send_window: self.peer_initial_window_size,
                        suppress_body: false,
                        outbound: None,
                        in_writable_queue: need_flush,
                    };
                    self.streams.insert(stream_id, stream);
                    if need_flush {
                        self.writable_streams.push_back(stream_id);
                    }
                    return;
                }
                WsPrecheck::Reject(resp) => {
                    self.insert_early_response_stream(stream_id, parsed);
                    ready_responses.push(H2ImmediateResponse::ready(stream_id, resp));
                    return;
                }
                WsPrecheck::NotWebSocket => {
                    self.insert_early_response_stream(stream_id, parsed);
                    ready_responses
                        .push(H2ImmediateResponse::ready(stream_id, Response::not_found()));
                    return;
                }
            }
        }

        let mut stream_sink: Option<Box<dyn BodySink>> = None;
        let mut effective_max_body = self.limits.max_body_bytes;
        let mut early_reject: Option<Response> = None;

        if !end_stream {
            let mut head_req = Request::new(
                parsed.method.clone(),
                parsed.uri.clone(),
                Version::Http2,
                parsed.headers.clone(),
            );
            head_req.set_remote_addr(self.remote_addr);
            head_req.set_tls_info_alpn(self.is_tls, self.alpn.clone());
            head_req.set_peer_cert_subject(self.peer_cert_subject.clone());
            match prepare_body(&mut head_req) {
                StreamPrecheck::Stream { sink, max_body } => {
                    stream_sink = Some(sink);
                    effective_max_body = max_body;
                }
                StreamPrecheck::Reject(resp) => {
                    early_reject = Some(resp);
                }
                StreamPrecheck::Buffered { max_body } => {
                    if let Some(m) = max_body {
                        effective_max_body = m;
                    }
                }
            }
        }

        if early_reject.is_none() {
            if let Some(cl) = parsed.content_length {
                if cl > effective_max_body as u64 {
                    self.fail_stream(stream_id, ERR_ENHANCE_YOUR_CALM, out_wire);
                    return;
                }
                if end_stream && cl != 0 {
                    self.fail_stream(stream_id, ERR_PROTOCOL_ERROR, out_wire);
                    return;
                }
            }
        }

        let suppress_body = parsed.method == Method::Head;
        let stream = H2Stream {
            state: if end_stream {
                StreamState::HalfClosedRemote
            } else {
                StreamState::Open
            },
            method: parsed.method,
            uri: parsed.uri,
            headers: parsed.headers,
            trailers: HeaderMap::new(),
            body: Vec::new(),
            sink: stream_sink,
            ws: None,
            max_body_bytes: effective_max_body,
            early_responded: early_reject.is_some(),
            empty_data_frames: 0,
            declared_content_length: parsed.content_length,
            received_bytes: 0,
            recv_window: DEFAULT_INITIAL_WINDOW_SIZE,
            recv_consumed: 0,
            send_window: self.peer_initial_window_size,
            suppress_body,
            outbound: None,
            in_writable_queue: false,
        };
        self.streams.insert(stream_id, stream);

        if let Some(resp) = early_reject {
            ready_responses.push(H2ImmediateResponse::ready(stream_id, resp));
            return;
        }

        if end_stream {
            if let Some(req) = self.finalize_request(stream_id) {
                ready.push(H2ReadyRequest {
                    stream_id,
                    request: req,
                });
            }
        }
    }

    fn insert_early_response_stream(&mut self, stream_id: u32, parsed: ParsedH2Headers) {
        self.streams.insert(
            stream_id,
            H2Stream {
                state: StreamState::Open,
                method: parsed.method,
                uri: parsed.uri,
                headers: parsed.headers,
                trailers: HeaderMap::new(),
                body: Vec::new(),
                sink: None,
                ws: None,
                max_body_bytes: self.limits.max_body_bytes,
                early_responded: true,
                empty_data_frames: 0,
                declared_content_length: parsed.content_length,
                received_bytes: 0,
                recv_window: DEFAULT_INITIAL_WINDOW_SIZE,
                recv_consumed: 0,
                send_window: self.peer_initial_window_size,
                suppress_body: false,
                outbound: None,
                in_writable_queue: false,
            },
        );
    }

    fn finalize_request(&mut self, stream_id: u32) -> Option<Request> {
        let stream = self.streams.get_mut(&stream_id)?;
        let method = stream.method.clone();
        let uri = stream.uri.clone();
        let headers = std::mem::take(&mut stream.headers);
        let trailers = std::mem::take(&mut stream.trailers);
        let body = std::mem::take(&mut stream.body);

        let mut req = Request::new(method, uri, Version::Http2, headers);
        req.set_body(body);
        req.set_trailers(trailers);
        req.set_remote_addr(self.remote_addr);
        req.set_tls_info_alpn(self.is_tls, self.alpn.clone());
        req.set_peer_cert_subject(self.peer_cert_subject.clone());
        Some(req)
    }

    fn on_priority(&mut self, hdr: FrameHeader, payload: &[u8], out_wire: &mut Vec<u8>) {
        if hdr.stream_id == 0 {
            self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
            return;
        }
        if payload.len() != 5 {
            self.fail_connection(ERR_FRAME_SIZE_ERROR, out_wire);
            return;
        }
        let dep =
            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7FFF_FFFF;
        if dep == hdr.stream_id {
            self.fail_stream(hdr.stream_id, ERR_PROTOCOL_ERROR, out_wire);
        }
    }

    fn on_rst_stream(
        &mut self,
        hdr: FrameHeader,
        payload: &[u8],
        out_wire: &mut Vec<u8>,
        reset_streams: &mut Vec<u32>,
    ) {
        if hdr.stream_id == 0 {
            self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
            return;
        }
        if payload.len() != 4 {
            self.fail_connection(ERR_FRAME_SIZE_ERROR, out_wire);
            return;
        }
        if self.streams.remove(&hdr.stream_id).is_some() {
            self.record_closed(hdr.stream_id);
            reset_streams.push(hdr.stream_id);
        } else if !self.is_explicitly_closed(hdr.stream_id) {
            // RFC 9113 §5.1: RST_STREAM on an idle stream is a connection PROTOCOL_ERROR.
            self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
            return;
        }

        self.count_reset(out_wire);
    }

    fn on_settings(&mut self, hdr: FrameHeader, payload: &[u8], out_wire: &mut Vec<u8>) {
        if hdr.stream_id != 0 {
            self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
            return;
        }
        if (hdr.flags & FLAG_ACK) != 0 {
            if !payload.is_empty() {
                self.fail_connection(ERR_FRAME_SIZE_ERROR, out_wire);
            }
            return;
        }
        if payload.len() % 6 != 0 {
            self.fail_connection(ERR_FRAME_SIZE_ERROR, out_wire);
            return;
        }

        for chunk in payload.chunks_exact(6) {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            match id {
                SETTINGS_HEADER_TABLE_SIZE => {
                    self.encoder.set_peer_max_table_size(val as usize);
                }
                SETTINGS_ENABLE_PUSH => {
                    if val > 1 {
                        self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
                        return;
                    }
                }
                SETTINGS_INITIAL_WINDOW_SIZE => {
                    if i64::from(val) > MAX_WINDOW_SIZE {
                        self.fail_connection(ERR_FLOW_CONTROL_ERROR, out_wire);
                        return;
                    }
                    let new_win = i64::from(val);
                    let delta = new_win - self.peer_initial_window_size;
                    self.peer_initial_window_size = new_win;
                    for (&sid, stream) in self.streams.iter_mut() {
                        let updated = stream.send_window + delta;
                        if updated > MAX_WINDOW_SIZE {
                            self.fail_connection(ERR_FLOW_CONTROL_ERROR, out_wire);
                            return;
                        }
                        stream.send_window = updated;
                        if (stream.outbound.is_some() || stream.ws.is_some())
                            && stream.send_window > 0
                            && !stream.in_writable_queue
                        {
                            stream.in_writable_queue = true;
                            self.writable_streams.push_back(sid);
                        }
                    }
                }
                SETTINGS_MAX_FRAME_SIZE => {
                    let sz = val as usize;
                    if !(DEFAULT_MAX_FRAME_SIZE..=MAX_ALLOWED_FRAME_SIZE).contains(&sz) {
                        self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
                        return;
                    }
                    self.peer_max_frame_size = sz;
                }
                SETTINGS_MAX_CONCURRENT_STREAMS | SETTINGS_MAX_HEADER_LIST_SIZE => {}
                // RFC 9113 §6.5.2: ignore unknown settings identifiers.
                _ => {}
            }
        }

        write_settings_ack(out_wire);
    }

    fn on_ping(&mut self, hdr: FrameHeader, payload: &[u8], out_wire: &mut Vec<u8>) {
        if hdr.stream_id != 0 {
            self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
            return;
        }
        if payload.len() != 8 {
            self.fail_connection(ERR_FRAME_SIZE_ERROR, out_wire);
            return;
        }
        if (hdr.flags & FLAG_ACK) == 0 {
            let opaque: [u8; 8] = payload.try_into().unwrap();
            write_ping_ack(&opaque, out_wire);
        }
    }

    fn on_goaway(&mut self, hdr: FrameHeader, payload: &[u8], out_wire: &mut Vec<u8>) {
        if hdr.stream_id != 0 {
            self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
            return;
        }
        if payload.len() < 8 {
            self.fail_connection(ERR_FRAME_SIZE_ERROR, out_wire);
            return;
        }
        self.peer_goaway = true;
    }

    fn on_window_update(&mut self, hdr: FrameHeader, payload: &[u8], out_wire: &mut Vec<u8>) {
        if payload.len() != 4 {
            self.fail_connection(ERR_FRAME_SIZE_ERROR, out_wire);
            return;
        }
        let inc = i64::from(
            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7FFF_FFFF,
        );

        if hdr.stream_id == 0 {
            if inc == 0 {
                self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
                return;
            }
            if self.conn_send_window + inc > MAX_WINDOW_SIZE {
                self.fail_connection(ERR_FLOW_CONTROL_ERROR, out_wire);
                return;
            }
            self.conn_send_window += inc;
            return;
        }

        if let Some(stream) = self.streams.get_mut(&hdr.stream_id) {
            if inc == 0 {
                self.fail_stream(hdr.stream_id, ERR_PROTOCOL_ERROR, out_wire);
                return;
            }
            if stream.send_window + inc > MAX_WINDOW_SIZE {
                self.fail_stream(hdr.stream_id, ERR_FLOW_CONTROL_ERROR, out_wire);
                return;
            }
            stream.send_window += inc;
            if (stream.outbound.is_some() || stream.ws.is_some())
                && stream.send_window > 0
                && !stream.in_writable_queue
            {
                stream.in_writable_queue = true;
                self.writable_streams.push_back(hdr.stream_id);
            }
        } else if !self.is_explicitly_closed(hdr.stream_id) {
            // RFC 9113 §5.1: WINDOW_UPDATE on an idle stream is a connection PROTOCOL_ERROR.
            self.fail_connection(ERR_PROTOCOL_ERROR, out_wire);
        }
    }

    /// Encodes a `Response` onto `stream_id` and flushes any flow-control-eligible `DATA` frames.
    pub fn enqueue_response(
        &mut self,
        stream_id: u32,
        response: Response,
        date: &str,
        out_wire: &mut Vec<u8>,
    ) {
        self.enqueue_response_with_waker(stream_id, response, date, out_wire, &mut |_| {
            noop_waker()
        });
    }

    pub fn enqueue_response_with_waker(
        &mut self,
        stream_id: u32,
        response: Response,
        date: &str,
        out_wire: &mut Vec<u8>,
        make_waker: &mut dyn FnMut(u32) -> Waker,
    ) {
        let Some(suppress_body) = self.streams.get(&stream_id).map(|s| s.suppress_body) else {
            return;
        };

        let (status, headers, early_hints, body, _force_close) = response.into_parts();

        // Emit interim 103 Early Hints (RFC 8297) as an informational HEADERS frame.
        if !early_hints.is_empty() {
            self.hdr_scratch.clear();
            self.encoder.begin_block(&mut self.hdr_scratch);
            self.encoder.encode_status(103, &mut self.hdr_scratch);
            for (k, v) in early_hints.iter() {
                if !is_h2_forbidden_response_header(k) {
                    self.encoder.encode_header(k, v, &mut self.hdr_scratch);
                }
            }
            write_headers_block(
                stream_id,
                &self.hdr_scratch,
                false,
                self.peer_max_frame_size,
                out_wire,
            );
        }

        let forbids = status.forbids_body();
        let no_body = suppress_body || forbids;

        let (content_len, outbound): (Option<u64>, Option<H2Outbound>) = match body {
            Body::Empty => (if forbids { None } else { Some(0) }, None),
            Body::Static(b) => {
                let len = b.len() as u64;
                let ob = if no_body || b.is_empty() {
                    None
                } else {
                    Some(H2Outbound::Bytes {
                        data: b.to_vec(),
                        pos: 0,
                    })
                };
                (if forbids { None } else { Some(len) }, ob)
            }
            Body::Bytes(b) => {
                let len = b.len() as u64;
                let ob = if no_body || b.is_empty() {
                    None
                } else {
                    Some(H2Outbound::Bytes { data: b, pos: 0 })
                };
                (if forbids { None } else { Some(len) }, ob)
            }
            Body::File(fb) => {
                let len = fb.length;
                let ob = if no_body || len == 0 {
                    None
                } else {
                    Some(H2Outbound::File(fb))
                };
                (if forbids { None } else { Some(len) }, ob)
            }
            Body::Stream(st) => {
                let ob = if no_body {
                    None
                } else {
                    Some(H2Outbound::Stream {
                        stream: st,
                        buf: Vec::new(),
                        pos: 0,
                    })
                };
                (None, ob)
            }
        };

        self.hdr_scratch.clear();
        self.encoder.begin_block(&mut self.hdr_scratch);
        self.encoder
            .encode_status(status.as_u16(), &mut self.hdr_scratch);

        let mut has_date = false;
        let mut has_server = false;
        let mut has_cl = false;

        for (k, v) in headers.iter() {
            if is_h2_forbidden_response_header(k) {
                continue;
            }
            if k.eq_ignore_ascii_case("content-length") {
                if forbids {
                    continue;
                }
                has_cl = true;
            } else if k.eq_ignore_ascii_case("date") {
                has_date = true;
            } else if k.eq_ignore_ascii_case("server") {
                has_server = true;
            }
            self.encoder.encode_header(k, v, &mut self.hdr_scratch);
        }

        if !has_cl {
            if let Some(len) = content_len {
                let mut num = [0u8; 24];
                let s = format_u64_stack(len, &mut num);
                self.encoder
                    .encode_lower_header(b"content-length", s, &mut self.hdr_scratch);
            }
        }
        if !has_date {
            self.encoder
                .encode_lower_header(b"date", date.as_bytes(), &mut self.hdr_scratch);
        }
        if !has_server && !self.server_name.is_empty() {
            self.encoder.encode_lower_header(
                b"server",
                self.server_name.as_bytes(),
                &mut self.hdr_scratch,
            );
        }

        let end_stream = outbound.is_none();
        write_headers_block(
            stream_id,
            &self.hdr_scratch,
            end_stream,
            self.peer_max_frame_size,
            out_wire,
        );

        if end_stream {
            self.finish_stream_send(stream_id, out_wire);
        } else if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.outbound = outbound;
            if stream.send_window > 0 && !stream.in_writable_queue {
                stream.in_writable_queue = true;
                self.writable_streams.push_back(stream_id);
            }
            self.flush_outbound_with_waker(out_wire, make_waker);
        }
    }

    fn finish_stream_send(&mut self, stream_id: u32, out_wire: &mut Vec<u8>) {
        if let Some(stream) = self.streams.get(&stream_id) {
            if stream.state == StreamState::HalfClosedRemote {
                self.streams.remove(&stream_id);
                self.record_closed(stream_id);
            } else if stream.early_responded {
                // RFC 9113 §8.1: abort remaining client request upload cleanly after early response.
                self.streams.remove(&stream_id);
                self.record_closed(stream_id);
                write_rst_stream(stream_id, ERR_NO_ERROR, out_wire);
            }
        }
    }

    /// Round-robin flushes outbound `DATA` frames across all writable streams up to
    /// `OUTBOUND_FLUSH_BUDGET` bytes while strictly honoring connection and stream flow control.
    pub fn flush_outbound(&mut self, out_wire: &mut Vec<u8>) {
        self.flush_outbound_with_waker(out_wire, &mut |_| noop_waker());
    }

    pub fn flush_outbound_with_waker(
        &mut self,
        out_wire: &mut Vec<u8>,
        make_waker: &mut dyn FnMut(u32) -> Waker,
    ) {
        let mut budget = OUTBOUND_FLUSH_BUDGET;
        let mut spins = self.writable_streams.len();

        while budget > 0 && self.conn_send_window > 0 && spins > 0 {
            let Some(sid) = self.writable_streams.pop_front() else {
                break;
            };
            spins -= 1;

            let Some(stream) = self.streams.get_mut(&sid) else {
                continue;
            };
            stream.in_writable_queue = false;

            if (stream.outbound.is_none() && stream.ws.is_none()) || stream.send_window <= 0 {
                continue;
            }

            let max_chunk = (self.peer_max_frame_size as i64)
                .min(self.conn_send_window)
                .min(stream.send_window)
                .min(budget as i64) as usize;
            if max_chunk == 0 {
                stream.in_writable_queue = true;
                self.writable_streams.push_back(sid);
                break;
            }

            let mut completed = false;
            let mut stream_pending = false;
            let mut stream_err = false;
            let mut trailing_headers: Option<HeaderMap> = None;
            let mut ws_completed = false;

            if let Some(ref mut ws) = stream.ws {
                if !ws.close_sent && ws.out_queue.has_pending() {
                    let (drained_close, _) =
                        ws.out_queue.drain_into(&mut ws.out_buf, ws.close_sent);
                    if drained_close {
                        ws.close_sent = true;
                        ws.out_queue.mark_closed();
                    }
                }
                if ws.out_pos < ws.out_buf.len() {
                    let avail = ws.out_buf.len() - ws.out_pos;
                    let n = avail.min(max_chunk);
                    let end = ws.out_pos + n;
                    let is_last =
                        end == ws.out_buf.len() && ws.close_sent && !ws.out_queue.has_pending();
                    write_data_frame(sid, &ws.out_buf[ws.out_pos..end], is_last, out_wire);
                    ws.out_pos = end;
                    self.conn_send_window -= n as i64;
                    stream.send_window -= n as i64;
                    budget = budget.saturating_sub(n);
                    if ws.out_pos == ws.out_buf.len() {
                        ws.out_buf.clear();
                        ws.out_pos = 0;
                    }
                    if is_last {
                        ws_completed = true;
                    }
                } else if ws.close_sent {
                    write_data_frame(sid, &[], true, out_wire);
                    ws_completed = true;
                } else {
                    stream_pending = true;
                }
            } else {
                match stream.outbound.as_mut().unwrap() {
                    H2Outbound::Bytes { data, pos } => {
                        let avail = data.len() - *pos;
                        let n = avail.min(max_chunk);
                        let end = *pos + n;
                        let is_last = end == data.len();
                        write_data_frame(sid, &data[*pos..end], is_last, out_wire);
                        *pos = end;
                        self.conn_send_window -= n as i64;
                        stream.send_window -= n as i64;
                        budget = budget.saturating_sub(n);
                        completed = is_last;
                    }
                    H2Outbound::File(fb) => {
                        let to_read = (fb.length as usize).min(max_chunk);
                        if self.file_scratch.len() < to_read {
                            self.file_scratch.resize(to_read, 0);
                        }
                        let read_res =
                            read_file_at(&fb.file, fb.offset, &mut self.file_scratch[..to_read]);
                        match read_res {
                            Ok(n) if n > 0 => {
                                fb.offset += n as u64;
                                fb.length -= n as u64;
                                let is_last = fb.length == 0;
                                write_data_frame(sid, &self.file_scratch[..n], is_last, out_wire);
                                self.conn_send_window -= n as i64;
                                stream.send_window -= n as i64;
                                budget = budget.saturating_sub(n);
                                completed = is_last;
                            }
                            _ => {
                                stream_err = true;
                            }
                        }
                    }
                    H2Outbound::Stream {
                        stream: body_stream,
                        buf,
                        pos,
                    } => {
                        while *pos == buf.len() {
                            buf.clear();
                            *pos = 0;
                            let waker = make_waker(sid);
                            match body_stream.poll_chunk(&waker) {
                                StreamPoll::Ready(chunk) => {
                                    if !chunk.is_empty() {
                                        *buf = chunk;
                                        break;
                                    }
                                }
                                StreamPoll::Pending => {
                                    stream_pending = true;
                                    break;
                                }
                                StreamPoll::Done => {
                                    trailing_headers = body_stream.trailers();
                                    completed = true;
                                    break;
                                }
                            }
                        }
                        if !completed && !stream_pending {
                            let avail = buf.len() - *pos;
                            let n = avail.min(max_chunk);
                            let end = *pos + n;
                            write_data_frame(sid, &buf[*pos..end], false, out_wire);
                            *pos = end;
                            self.conn_send_window -= n as i64;
                            stream.send_window -= n as i64;
                            budget = budget.saturating_sub(n);
                        }
                    }
                }
            }

            if stream_err {
                self.fail_stream(sid, ERR_INTERNAL_ERROR, out_wire);
                continue;
            }

            if ws_completed {
                if let Some(s) = self.streams.get_mut(&sid) {
                    s.ws = None;
                    s.early_responded = true;
                }
                self.finish_stream_send(sid, out_wire);
                continue;
            }

            if completed {
                if let Some(trailers) = trailing_headers.filter(|t| !t.is_empty()) {
                    self.hdr_scratch.clear();
                    self.encoder.begin_block(&mut self.hdr_scratch);
                    for (k, v) in trailers.iter() {
                        if !is_h2_forbidden_response_header(k) {
                            self.encoder.encode_header(k, v, &mut self.hdr_scratch);
                        }
                    }
                    write_headers_block(
                        sid,
                        &self.hdr_scratch,
                        true,
                        self.peer_max_frame_size,
                        out_wire,
                    );
                } else if matches!(
                    self.streams.get(&sid).and_then(|s| s.outbound.as_ref()),
                    Some(H2Outbound::Stream { .. })
                ) {
                    write_data_frame(sid, &[], true, out_wire);
                }
                if let Some(s) = self.streams.get_mut(&sid) {
                    s.outbound = None;
                }
                self.finish_stream_send(sid, out_wire);
            } else if !stream_pending {
                if let Some(s) = self.streams.get_mut(&sid) {
                    if s.send_window > 0 {
                        s.in_writable_queue = true;
                        self.writable_streams.push_back(sid);
                        spins = spins.max(self.writable_streams.len());
                    }
                }
            }
        }
    }
}

#[cfg(unix)]
fn read_file_at(file: &std::fs::File, offset: u64, dst: &mut [u8]) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    loop {
        match file.read_at(dst, offset) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

#[cfg(not(unix))]
fn read_file_at(_file: &std::fs::File, _offset: u64, _dst: &mut [u8]) -> std::io::Result<usize> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "pread requires unix",
    ))
}

fn strip_padding(flags: u8, payload: &[u8]) -> Result<&[u8], u32> {
    if (flags & FLAG_PADDED) == 0 {
        return Ok(payload);
    }
    if payload.is_empty() {
        return Err(ERR_PROTOCOL_ERROR);
    }
    let pad_len = payload[0] as usize;
    if 1 + pad_len > payload.len() {
        return Err(ERR_PROTOCOL_ERROR);
    }
    Ok(&payload[1..payload.len() - pad_len])
}

struct ParsedH2Headers {
    method: Method,
    uri: Uri,
    protocol: Option<String>,
    headers: HeaderMap,
    content_length: Option<u64>,
}

fn is_valid_h2_field_name(name: &[u8]) -> bool {
    if name.is_empty() {
        return false;
    }
    for &b in name {
        if b.is_ascii_uppercase() || !is_tchar(b) {
            return false;
        }
    }
    true
}

fn is_valid_h2_field_value(val: &[u8]) -> bool {
    for &b in val {
        if b == 0x00 || b == b'\r' || b == b'\n' {
            return false;
        }
    }
    true
}

#[inline]
fn is_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
            | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

fn is_forbidden_request_header(lower_name: &[u8]) -> bool {
    matches!(
        lower_name,
        b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade"
    )
}

fn is_h2_forbidden_response_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("upgrade")
}

fn validate_request_headers(fields: &[(Vec<u8>, Vec<u8>)]) -> Result<ParsedH2Headers, u32> {
    let mut method: Option<Method> = None;
    let mut scheme: Option<String> = None;
    let mut path: Option<String> = None;
    let mut authority: Option<String> = None;
    let mut protocol: Option<String> = None;
    let mut host_header: Option<String> = None;
    let mut content_length: Option<u64> = None;
    let mut cookies: Vec<String> = Vec::new();
    let mut headers = HeaderMap::with_capacity(fields.len());
    let mut saw_regular = false;

    for (name_bytes, val_bytes) in fields {
        if name_bytes.is_empty() || !is_valid_h2_field_value(val_bytes) {
            return Err(ERR_PROTOCOL_ERROR);
        }
        let val_str = std::str::from_utf8(val_bytes).map_err(|_| ERR_PROTOCOL_ERROR)?;

        if name_bytes[0] == b':' {
            if saw_regular {
                return Err(ERR_PROTOCOL_ERROR);
            }
            match name_bytes.as_slice() {
                b":method" => {
                    if method.is_some() || val_str.is_empty() {
                        return Err(ERR_PROTOCOL_ERROR);
                    }
                    method = Some(Method::parse(val_str).ok_or(ERR_PROTOCOL_ERROR)?);
                }
                b":scheme" => {
                    if scheme.is_some() || val_str.is_empty() {
                        return Err(ERR_PROTOCOL_ERROR);
                    }
                    scheme = Some(val_str.to_owned());
                }
                b":path" => {
                    if path.is_some() || val_str.is_empty() {
                        return Err(ERR_PROTOCOL_ERROR);
                    }
                    path = Some(val_str.to_owned());
                }
                b":authority" => {
                    if authority.is_some() {
                        return Err(ERR_PROTOCOL_ERROR);
                    }
                    authority = Some(val_str.to_owned());
                }
                b":protocol" => {
                    if protocol.is_some() || val_str.is_empty() {
                        return Err(ERR_PROTOCOL_ERROR);
                    }
                    protocol = Some(val_str.to_owned());
                }
                _ => return Err(ERR_PROTOCOL_ERROR),
            }
            continue;
        }

        saw_regular = true;
        if !is_valid_h2_field_name(name_bytes) {
            return Err(ERR_PROTOCOL_ERROR);
        }
        if is_forbidden_request_header(name_bytes) {
            return Err(ERR_PROTOCOL_ERROR);
        }
        if name_bytes == b"te" && !val_str.eq_ignore_ascii_case("trailers") {
            return Err(ERR_PROTOCOL_ERROR);
        }

        let name_str = std::str::from_utf8(name_bytes).map_err(|_| ERR_PROTOCOL_ERROR)?;
        if name_bytes == b"cookie" {
            cookies.push(val_str.to_owned());
            continue;
        }
        if name_bytes == b"content-length" {
            let trimmed = val_str.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ERR_PROTOCOL_ERROR);
            }
            let parsed = trimmed.parse::<u64>().map_err(|_| ERR_PROTOCOL_ERROR)?;
            if let Some(prev) = content_length {
                if prev != parsed {
                    return Err(ERR_PROTOCOL_ERROR);
                }
            } else {
                content_length = Some(parsed);
            }
        } else if name_bytes == b"host" {
            host_header = Some(val_str.to_owned());
        }

        headers.append(name_str, val_str);
    }

    let method = method.ok_or(ERR_PROTOCOL_ERROR)?;
    if protocol.is_some() && method != Method::Connect {
        // RFC 8441 §4: `:protocol` pseudo-header is only permitted on CONNECT requests.
        return Err(ERR_PROTOCOL_ERROR);
    }
    let target = if method == Method::Connect {
        if protocol.is_some() {
            // RFC 8441 §4 Extended CONNECT: requires `:scheme`, `:path`, and `:authority`.
            let _scheme = scheme.ok_or(ERR_PROTOCOL_ERROR)?;
            let _auth = authority.as_ref().ok_or(ERR_PROTOCOL_ERROR)?;
            let p = path.ok_or(ERR_PROTOCOL_ERROR)?;
            if p != "*" && !p.starts_with('/') {
                return Err(ERR_PROTOCOL_ERROR);
            }
            p
        } else {
            if scheme.is_some() || path.is_some() {
                return Err(ERR_PROTOCOL_ERROR);
            }
            authority.clone().ok_or(ERR_PROTOCOL_ERROR)?
        }
    } else {
        let _scheme = scheme.ok_or(ERR_PROTOCOL_ERROR)?;
        let p = path.ok_or(ERR_PROTOCOL_ERROR)?;
        if p != "*" && !p.starts_with('/') {
            return Err(ERR_PROTOCOL_ERROR);
        }
        p
    };

    if let (Some(ref auth), Some(ref host)) = (&authority, &host_header) {
        if !auth.eq_ignore_ascii_case(host) {
            return Err(ERR_PROTOCOL_ERROR);
        }
    } else if let Some(auth) = authority {
        if !auth.is_empty() {
            headers.append("host", auth);
        }
    }

    if !cookies.is_empty() {
        headers.append("cookie", cookies.join("; "));
    }

    let uri = Uri::parse(&target).ok_or(ERR_PROTOCOL_ERROR)?;
    Ok(ParsedH2Headers {
        method,
        uri,
        protocol,
        headers,
        content_length,
    })
}

fn validate_trailers(fields: &[(Vec<u8>, Vec<u8>)]) -> Result<HeaderMap, u32> {
    let mut trailers = HeaderMap::with_capacity(fields.len());
    for (name_bytes, val_bytes) in fields {
        if name_bytes.is_empty()
            || name_bytes[0] == b':'
            || !is_valid_h2_field_name(name_bytes)
            || !is_valid_h2_field_value(val_bytes)
            || is_forbidden_request_header(name_bytes)
            || name_bytes == b"te"
        {
            return Err(ERR_PROTOCOL_ERROR);
        }
        let name_str = std::str::from_utf8(name_bytes).map_err(|_| ERR_PROTOCOL_ERROR)?;
        let val_str = std::str::from_utf8(val_bytes).map_err(|_| ERR_PROTOCOL_ERROR)?;
        trailers.append(name_str, val_str);
    }
    Ok(trailers)
}

fn format_u64_stack(mut n: u64, buf: &mut [u8; 24]) -> &[u8] {
    if n == 0 {
        buf[23] = b'0';
        return &buf[23..];
    }
    let mut i = 24;
    while n > 0 {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &buf[i..]
}

#[inline]
pub fn matches_h2_preface_prefix(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let n = bytes.len().min(CLIENT_PREFACE.len());
    bytes[..n] == CLIENT_PREFACE[..n]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_headers_block(path: &str) -> Vec<u8> {
        let mut enc = HpackEncoder::new(4096);
        let mut block = Vec::new();
        enc.begin_block(&mut block);
        enc.encode_lower_header(b":method", b"GET", &mut block);
        enc.encode_lower_header(b":scheme", b"http", &mut block);
        enc.encode_lower_header(b":path", path.as_bytes(), &mut block);
        enc.encode_lower_header(b":authority", b"localhost", &mut block);
        block
    }

    fn new_conn(limits: Limits) -> (H2Connection, Vec<u8>) {
        let mut conn = H2Connection::new(limits, "test".into(), None, false, None);
        let mut wire = Vec::new();
        wire.extend_from_slice(CLIENT_PREFACE);
        write_settings(&[], &mut wire);
        let mut out = Vec::new();
        let res = conn.feed(&wire, &mut out);
        assert_eq!(res.consumed, wire.len());
        (conn, out)
    }

    /// Frame types found in a server output buffer, with the 4-byte error code of `GOAWAY` /
    /// `RST_STREAM` frames when present.
    fn frames(out: &[u8]) -> Vec<(u8, u32, Option<u32>)> {
        let mut v = Vec::new();
        let mut pos = 0;
        while pos + FRAME_HEADER_LEN <= out.len() {
            let h = FrameHeader::parse(&out[pos..]).unwrap();
            let p = &out[pos + FRAME_HEADER_LEN..pos + FRAME_HEADER_LEN + h.length];
            let code = match h.frame_type {
                FRAME_RST_STREAM if p.len() == 4 => {
                    Some(u32::from_be_bytes([p[0], p[1], p[2], p[3]]))
                }
                FRAME_GOAWAY if p.len() >= 8 => Some(u32::from_be_bytes([p[4], p[5], p[6], p[7]])),
                _ => None,
            };
            v.push((h.frame_type, h.stream_id, code));
            pos += FRAME_HEADER_LEN + h.length;
        }
        v
    }

    /// `HEADERS(END_STREAM)` followed by an illegal `WINDOW_UPDATE(stream, 0)`: the server resets the
    /// stream itself (MadeYouReset), so no request may be dispatched for it.
    fn made_you_reset_burst(stream_ids: impl Iterator<Item = u32>) -> Vec<u8> {
        let mut wire = Vec::new();
        for sid in stream_ids {
            write_headers_block(sid, &request_headers_block("/ok"), true, 16384, &mut wire);
            write_window_update(sid, 0, &mut wire);
        }
        wire
    }

    #[test]
    fn made_you_reset_does_not_dispatch_reset_stream() {
        let (mut conn, _) = new_conn(Limits::default());
        let wire = made_you_reset_burst([1u32].into_iter());
        let mut out = Vec::new();
        let res = conn.feed(&wire, &mut out);

        assert!(
            res.ready_requests.is_empty(),
            "request on a server-reset stream must not be dispatched"
        );
        assert_eq!(res.reset_streams, vec![1]);
        assert!(!conn.is_stream_active(1));
        assert!(frames(&out).contains(&(FRAME_RST_STREAM, 1, Some(ERR_PROTOCOL_ERROR))));
    }

    #[test]
    fn made_you_reset_burst_trips_reset_rate_limit() {
        let limits = Limits {
            h2_max_rst_per_sec: 10,
            ..Limits::default()
        };
        let (mut conn, _) = new_conn(limits);
        let wire = made_you_reset_burst((0..40u32).map(|i| 1 + i * 2));
        let mut out = Vec::new();
        let res = conn.feed(&wire, &mut out);

        assert!(
            res.ready_requests.is_empty(),
            "no handler may run for any reset stream"
        );
        assert!(res.close_after_flush);
        assert!(frames(&out)
            .iter()
            .any(|&(t, _, c)| t == FRAME_GOAWAY && c == Some(ERR_ENHANCE_YOUR_CALM)));
    }

    #[test]
    fn client_reset_after_headers_is_not_active() {
        let (mut conn, _) = new_conn(Limits::default());
        let mut wire = Vec::new();
        write_headers_block(1, &request_headers_block("/ok"), true, 16384, &mut wire);
        write_rst_stream(1, 0x8, &mut wire);
        let mut out = Vec::new();
        let res = conn.feed(&wire, &mut out);
        // The request was produced before the RST arrived; the worker's `is_stream_active` guard
        // is what stops it from running.
        assert!(res
            .ready_requests
            .iter()
            .all(|r| !conn.is_stream_active(r.stream_id)));
        assert_eq!(res.reset_streams, vec![1]);
    }

    #[test]
    fn healthy_request_is_dispatched_and_active() {
        let (mut conn, _) = new_conn(Limits::default());
        let mut wire = Vec::new();
        write_headers_block(1, &request_headers_block("/ok"), true, 16384, &mut wire);
        let mut out = Vec::new();
        let res = conn.feed(&wire, &mut out);
        assert_eq!(res.ready_requests.len(), 1);
        assert_eq!(res.ready_requests[0].stream_id, 1);
        assert!(conn.is_stream_active(1));
        assert!(res.reset_streams.is_empty());
    }

    #[test]
    fn client_rst_flood_still_trips_limit() {
        let limits = Limits {
            h2_max_rst_per_sec: 5,
            ..Limits::default()
        };
        let (mut conn, _) = new_conn(limits);
        let mut wire = Vec::new();
        for i in 0..20u32 {
            let sid = 1 + i * 2;
            write_headers_block(sid, &request_headers_block("/ok"), false, 16384, &mut wire);
            write_rst_stream(sid, 0x8, &mut wire);
        }
        let mut out = Vec::new();
        let res = conn.feed(&wire, &mut out);
        assert!(res.close_after_flush);
        assert!(frames(&out)
            .iter()
            .any(|&(t, _, c)| t == FRAME_GOAWAY && c == Some(ERR_ENHANCE_YOUR_CALM)));
    }

    #[test]
    fn bad_preface_is_rejected() {
        let mut conn = H2Connection::new(Limits::default(), "t".into(), None, false, None);
        let mut out = Vec::new();
        let res = conn.feed(b"GET / HTTP/1.1\r\n\r\nXXXXXXXXXXXX", &mut out);
        assert!(res.close_after_flush);
        assert!(frames(&out).iter().any(|&(t, _, _)| t == FRAME_GOAWAY));
    }

    #[test]
    fn preface_prefix_matcher() {
        assert!(matches_h2_preface_prefix(b"PRI * HT"));
        assert!(matches_h2_preface_prefix(CLIENT_PREFACE));
        assert!(!matches_h2_preface_prefix(b"GET /"));
        assert!(!matches_h2_preface_prefix(b""));
    }
}
