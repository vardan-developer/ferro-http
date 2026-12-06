use std::net::{IpAddr, SocketAddr};
use std::os::fd::RawFd;
use std::sync::Arc;
use std::task::Waker;
use std::time::Instant;

use crate::http::{Method, Version};
use crate::protocol::h2::H2Connection;
use crate::protocol::ws::frame::WsDecoder;
use crate::protocol::ws::{WsHandler, WsOutQueue, WsSender};
use crate::protocol::{ProtocolCodec, RequestHead, ResponsePayload};
use crate::routing::BodySink;
#[cfg(target_os = "linux")]
use crate::runtime::fast_proxy::ActiveProxy;
use crate::tls::TlsSession;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    /// Reading an HAProxy PROXY protocol v1/v2 header before TLS handshake or HTTP parsing.
    ProxyHeader,
    TlsHandshake,
    ReadingHead,
    ReadingBody,
    /// Waiting for an offloaded blocking handler on `OffloadPool` to return a `Response`.
    Offloaded,
    /// Waiting for an `async` handler future parked on the worker's local executor.
    AsyncPending,
    /// Same-worker zero-hop `io_uring` upstream HTTP/1.1 reverse proxy exchange.
    #[cfg(target_os = "linux")]
    Proxying,
    Writing,
    WebSocket,
    Http2,
    /// Flushing a TLS `close_notify` or alert record before closing the TCP socket.
    TlsClosing,
    /// Server sent `shutdown(SHUT_WR)` and is draining client input until EOF or timeout
    /// (RFC 9112 §9.6) to avoid RST-ing an unread response.
    LingeringClose,
    Closing,
}

pub struct ActiveWs {
    pub handler: Box<dyn WsHandler>,
    pub decoder: WsDecoder,
    pub subprotocol: Option<String>,
    pub(crate) out_queue: WsOutQueue,
    pub sender: WsSender,
    pub close_sent: bool,
    pub close_received: bool,
    pub close_notified: bool,
}

impl Drop for ActiveWs {
    fn drop(&mut self) {
        self.out_queue.mark_closed();
    }
}

pub struct Connection {
    pub fd: RawFd,
    pub remote_addr: Option<SocketAddr>,
    /// Original TCP socket peer IP used for per-IP connection accounting (preserved even if
    /// HAProxy PROXY protocol rewrites `remote_addr` to the real client address).
    pub socket_ip: Option<IpAddr>,
    pub state: ConnState,
    pub codec: Box<dyn ProtocolCodec>,
    pub tls: Option<TlsSession>,
    pub ws: Option<ActiveWs>,
    pub h2: Option<H2Connection>,

    pub in_buf: Vec<u8>,
    pub in_pos: usize,
    pub plain_scratch: Vec<u8>,

    pub pending_head: Option<RequestHead>,
    pub body_buf: Vec<u8>,
    pub stream_sink: Option<Box<dyn BodySink>>,
    pub stream_scratch: Vec<u8>,
    pub request_started_at: Option<Instant>,
    pub active_version: Version,
    pub active_method: Method,
    pub active_keep_alive: bool,
    pub active_echo_keep_alive: bool,

    pub out_buf: Vec<u8>,
    pub out_sent: usize,
    /// Staged wire bytes queued while an `io_uring` `SEND` holds a raw pointer into `out_buf`.
    pub pending_out: Vec<u8>,
    /// Reusable plaintext serialization buffer for TLS responses and WebSocket outbound frames.
    pub plain_out: Vec<u8>,
    pub payload: ResponsePayload,
    /// Cached `LiveStream` reactor waker for this connection (avoids per-poll `Arc` allocation).
    pub live_stream_waker: Option<Waker>,
    /// Active same-worker `io_uring` reverse proxy exchange (`None` on regular connections).
    #[cfg(target_os = "linux")]
    pub(crate) proxy: Option<Box<ActiveProxy>>,

    pub keep_alive: bool,
    pub peer_closed: bool,
    pub saw_input: bool,
    pub corked: bool,
    pub ws_closing: bool,
    pub h2_closing: bool,
    pub requests_served: u64,
    pub pipelined_batch: u16,

    // io_uring in-flight operation flags (used only by the io_uring worker loop).
    pub fixed_file_idx: Option<u32>,
    pub recv_armed: bool,
    pub send_in_flight: bool,
    pub send_zc_notif_pending: bool,
    pub pollout_armed: bool,
    pub shutdown_issued: bool,
    pub close_issued: bool,
}

impl Connection {
    pub fn new(
        fd: RawFd,
        remote_addr: Option<SocketAddr>,
        codec: Box<dyn ProtocolCodec>,
        tls: Option<TlsSession>,
    ) -> Self {
        let initial_state = if tls.is_some() {
            ConnState::TlsHandshake
        } else {
            ConnState::ReadingHead
        };
        Self {
            fd,
            remote_addr,
            socket_ip: remote_addr.map(|a| a.ip()),
            state: initial_state,
            codec,
            tls,
            ws: None,
            h2: None,
            in_buf: Vec::new(),
            in_pos: 0,
            plain_scratch: Vec::new(),
            pending_head: None,
            body_buf: Vec::new(),
            stream_sink: None,
            stream_scratch: Vec::new(),
            request_started_at: None,
            active_version: Version::Http11,
            active_method: Method::Get,
            active_keep_alive: true,
            active_echo_keep_alive: false,
            out_buf: Vec::new(),
            out_sent: 0,
            pending_out: Vec::new(),
            plain_out: Vec::new(),
            payload: ResponsePayload::None,
            live_stream_waker: None,
            #[cfg(target_os = "linux")]
            proxy: None,
            keep_alive: true,
            peer_closed: false,
            saw_input: false,
            corked: false,
            ws_closing: false,
            h2_closing: false,
            requests_served: 0,
            pipelined_batch: 0,
            fixed_file_idx: None,
            recv_armed: false,
            send_in_flight: false,
            send_zc_notif_pending: false,
            pollout_armed: false,
            shutdown_issued: false,
            close_issued: false,
        }
    }

    #[inline]
    pub fn is_tls(&self) -> bool {
        self.tls.is_some()
    }

    #[inline]
    pub fn is_ktls_tx(&self) -> bool {
        self.tls.as_ref().is_some_and(TlsSession::is_ktls_tx_active)
    }

    #[inline]
    pub fn is_ktls_rx(&self) -> bool {
        self.tls.as_ref().is_some_and(TlsSession::is_ktls_rx_active)
    }

    #[inline]
    pub fn is_fast_tls_tx(&self) -> bool {
        self.tls.as_ref().is_some_and(TlsSession::is_fast_tls_tx)
    }

    #[inline]
    pub fn try_enable_lazy_ktls_tx(&mut self) -> bool {
        if self.send_in_flight || self.has_any_unsent() {
            return false;
        }
        let fd = self.fd;
        self.tls
            .as_mut()
            .is_some_and(|tls| tls.try_enable_lazy_ktls_tx(fd))
    }

    #[inline]
    pub fn try_enable_lazy_ktls_full(&mut self) -> bool {
        if self.send_in_flight || self.has_any_unsent() {
            return false;
        }
        let fd = self.fd;
        self.tls
            .as_mut()
            .is_some_and(|tls| tls.try_enable_lazy_ktls_full(fd))
    }

    /// True when kernel `sendfile(2)` can transmit file bodies directly onto `self.fd`
    /// (plaintext TCP on Linux/macOS, or Linux TLS 1.3 with kernel TLS TX offload active).
    #[inline]
    pub fn can_use_sendfile(&self) -> bool {
        !self.is_tls() || self.is_ktls_tx()
    }

    #[inline]
    pub(crate) fn alpn_value(&self) -> Option<crate::http::request::AlpnValue> {
        self.tls.as_ref().and_then(TlsSession::alpn_value)
    }

    #[inline]
    pub fn alpn_str(&self) -> Option<&str> {
        self.tls.as_ref().and_then(TlsSession::alpn_str)
    }

    #[inline]
    pub fn peer_cert_subject(&self) -> Option<Arc<str>> {
        self.tls.as_ref().and_then(TlsSession::peer_cert_subject)
    }

    #[inline]
    pub fn unread_in(&self) -> &[u8] {
        &self.in_buf[self.in_pos..]
    }

    #[inline]
    pub fn has_unread_in(&self) -> bool {
        self.in_pos < self.in_buf.len()
    }

    pub fn consume_in(&mut self, n: usize) {
        self.in_pos = (self.in_pos + n).min(self.in_buf.len());
        if self.in_pos == self.in_buf.len() {
            self.in_buf.clear();
            self.in_pos = 0;
        } else if self.in_pos >= 4096 && self.in_pos * 2 >= self.in_buf.len() {
            let rem = self.in_buf.len() - self.in_pos;
            self.in_buf.copy_within(self.in_pos.., 0);
            self.in_buf.truncate(rem);
            self.in_pos = 0;
        }
    }

    pub fn append_in(&mut self, data: &[u8]) {
        if self.in_pos > 0 && self.in_pos == self.in_buf.len() {
            self.in_buf.clear();
            self.in_pos = 0;
        }
        self.in_buf.extend_from_slice(data);
    }

    #[inline]
    pub fn unsent_out(&self) -> &[u8] {
        &self.out_buf[self.out_sent..]
    }

    #[inline]
    pub fn has_unsent_out(&self) -> bool {
        self.out_sent < self.out_buf.len()
    }

    #[inline]
    pub fn has_any_unsent(&self) -> bool {
        self.has_unsent_out() || !self.pending_out.is_empty()
    }

    /// Returns the outbound wire buffer safe to mutate right now (`pending_out` whenever an
    /// `io_uring` `SEND` holds a raw pointer into `out_buf`; `out_buf` otherwise).
    #[inline]
    pub fn wire_out_mut(&mut self) -> &mut Vec<u8> {
        if self.send_in_flight {
            &mut self.pending_out
        } else {
            if self.out_sent == self.out_buf.len() {
                self.out_buf.clear();
                self.out_sent = 0;
            }
            &mut self.out_buf
        }
    }

    /// Encrypts (if TLS) and appends application plaintext bytes to the safe outbound wire buffer.
    pub fn emit_app_bytes(&mut self, plaintext: &[u8]) -> Result<(), String> {
        if plaintext.is_empty() {
            return Ok(());
        }
        let in_flight = self.send_in_flight;
        if let Some(ref mut tls) = self.tls {
            let dst = if in_flight {
                &mut self.pending_out
            } else {
                if self.out_sent == self.out_buf.len() {
                    self.out_buf.clear();
                    self.out_sent = 0;
                }
                &mut self.out_buf
            };
            tls.encrypt(plaintext, dst)
        } else {
            self.wire_out_mut().extend_from_slice(plaintext);
            Ok(())
        }
    }

    /// Zero-copy scattered variant of `emit_app_bytes` that encrypts caller slices straight
    /// into the outbound wire buffer without coalescing them into an intermediate buffer.
    pub fn emit_app_slices(&mut self, slices: &[&[u8]]) -> Result<(), String> {
        let in_flight = self.send_in_flight;
        if let Some(ref mut tls) = self.tls {
            let dst = if in_flight {
                &mut self.pending_out
            } else {
                if self.out_sent == self.out_buf.len() {
                    self.out_buf.clear();
                    self.out_sent = 0;
                }
                &mut self.out_buf
            };
            tls.encrypt_slices(slices, dst)
        } else {
            let dst = self.wire_out_mut();
            for &s in slices {
                dst.extend_from_slice(s);
            }
            Ok(())
        }
    }

    /// Emits TLS `close_notify` into the safe outbound wire buffer if TLS is active.
    pub fn emit_tls_shutdown(&mut self) {
        if self.is_ktls_tx() && (self.send_in_flight || self.has_any_unsent()) {
            // Defer kTLS `sendmsg` ALERT until queued application bytes (e.g. HTTP/2 GOAWAY)
            // have flushed onto the socket; `on_out_buf_drained` re-invokes `emit_tls_shutdown`.
            return;
        }
        let in_flight = self.send_in_flight;
        if let Some(ref mut tls) = self.tls {
            let dst = if in_flight {
                &mut self.pending_out
            } else {
                if self.out_sent == self.out_buf.len() {
                    self.out_buf.clear();
                    self.out_sent = 0;
                }
                &mut self.out_buf
            };
            tls.shutdown_notify(dst);
        }
    }

    pub fn notify_ws_close(&mut self, code: Option<u16>, reason: &str) {
        if let Some(ref mut ws) = self.ws {
            ws.out_queue.mark_closed();
            if !ws.close_notified {
                ws.close_notified = true;
                ws.handler.on_close(code, reason);
            }
        }
    }

    pub fn reset_for_next_request(&mut self) {
        self.codec.reset_request();
        self.pending_head = None;
        self.body_buf.clear();
        self.body_buf.shrink_to(4096);
        self.stream_sink = None;
        self.stream_scratch.clear();
        self.stream_scratch.shrink_to(64 * 1024);
        self.plain_out.clear();
        self.plain_out.shrink_to(256 * 1024);
        self.plain_scratch.clear();
        self.plain_scratch.shrink_to(64 * 1024);
        self.request_started_at = None;
        if !self.send_in_flight {
            self.out_buf.clear();
            self.out_sent = 0;
        }
        self.payload = ResponsePayload::None;
        self.saw_input = false;
        self.requests_served += 1;
        self.pipelined_batch = 0;
        self.state = ConnState::ReadingHead;
    }

    /// Resets per-request parser state while preserving `out_buf`/`out_sent` so multiple
    /// pipelined HTTP/1.1 responses coalesce into a single outbound write syscall.
    #[inline]
    pub fn reset_for_pipelined_request(&mut self) {
        self.codec.reset_request();
        self.pending_head = None;
        self.body_buf.clear();
        self.stream_sink = None;
        self.request_started_at = None;
        self.payload = ResponsePayload::None;
        self.saw_input = false;
        self.requests_served += 1;
        self.pipelined_batch = self.pipelined_batch.saturating_add(1);
        self.state = ConnState::ReadingHead;
    }

    pub fn has_io_uring_inflight(&self) -> bool {
        #[cfg(target_os = "linux")]
        let proxy_busy = self.proxy.as_ref().is_some_and(|p| p.has_inflight());
        #[cfg(not(target_os = "linux"))]
        let proxy_busy = false;
        self.recv_armed
            || self.send_in_flight
            || self.send_zc_notif_pending
            || self.pollout_armed
            || proxy_busy
    }
}
