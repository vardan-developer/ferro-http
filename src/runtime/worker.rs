use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::os::fd::IntoRawFd;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::fs::FileExt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Instant;

use crate::async_rt::BoxFuture;
use crate::config::ServerConfig;
use crate::http::{DateCache, HeaderMap, Request, Response, StatusCode, StreamPoll, StreamRefPoll};
#[cfg(target_os = "linux")]
use crate::platform::epoll::Epoll;
#[cfg(target_os = "linux")]
use crate::platform::io_uring::buf_ring::ProvidedBufRing;
#[cfg(target_os = "linux")]
use crate::platform::io_uring::sys::{
    IORING_CQE_BUFFER_SHIFT, IORING_CQE_F_BUFFER, IORING_CQE_F_MORE, IORING_CQE_F_NOTIF,
};
#[cfg(target_os = "linux")]
use crate::platform::io_uring::{
    sqe_accept_multishot, sqe_cancel_fd, sqe_cancel_fd_opt, sqe_close, sqe_poll_add,
    sqe_recv_multishot, sqe_recv_oneshot, sqe_send, sqe_send_zc, sqe_with_fixed, IoUring,
};
#[cfg(target_os = "macos")]
use crate::platform::kqueue::{
    kevent, Kqueue, EVFILT_READ, EVFILT_WRITE, EV_ADD, EV_CLEAR, EV_ENABLE, EV_EOF, EV_ERROR,
    EV_ONESHOT,
};
#[cfg(target_os = "macos")]
use crate::platform::sys::sendfile_darwin;
use crate::platform::sys::{
    accept_nonblocking, close, last_os_error, peer_addr, read, send, send_best_effort,
    set_tcp_cork, set_tcp_nodelay, shutdown, EAGAIN, EINTR, MSG_NOSIGNAL, SHUT_WR,
};
#[cfg(target_os = "linux")]
use crate::platform::sys::{
    connect_tcp_nonblocking, epoll_event, get_so_error, sendfile, ECANCELED, EIO, ENOBUFS,
    EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP, MSG_MORE, POLLIN, POLLOUT,
    SHUT_RDWR,
};
use crate::platform::ActiveBackend;
use crate::protocol::h2::frame::CLIENT_PREFACE;
use crate::protocol::h2::{matches_h2_preface_prefix, H2Connection};
#[cfg(target_os = "linux")]
use crate::protocol::http1::chunked::ChunkedDecoder;
use crate::protocol::http1::Http1Codec;
use crate::protocol::proxy_protocol::{parse_proxy_header, ProxyHeaderDecode};
use crate::protocol::ws::frame::{
    encode_close_frame, encode_frame, WsDecodeResult, WsDecoder, WsEvent, OP_PONG,
};
use crate::protocol::ws::handshake::write_upgrade_response;
use crate::protocol::ws::{WsAccept, WsConn, WsMessage, WsOutQueue};
use crate::protocol::{
    BodyDecode, EncodeContext, Framing, HeadDecode, ProtocolCodec, RequestHead, ResponsePayload,
};
use crate::routing::{ResolvedRouteRef, Router, StreamPrecheck, WsPrecheck};
use crate::runtime::connection::{ActiveWs, ConnState, Connection};
#[cfg(target_os = "linux")]
use crate::runtime::fast_proxy::{
    scan_upstream_head, write_proxy_response_head, ActiveProxy, ProxyStreamMode, UpHeadScan,
    FAST_PROXY_BACKPRESSURE_LIMIT, FAST_PROXY_BUFFER_LIMIT, FAST_PROXY_IDLE_TTL_SECS,
    FAST_PROXY_MAX_IDLE_PER_ADDR,
};
use crate::runtime::offload::{OffloadDone, OffloadPool};
use crate::runtime::pool::{Pool, WakeKey, WorkerSlot, WORKER_DRAINING, WORKER_STOPPED};
#[cfg(target_os = "linux")]
use crate::runtime::pool::{
    MSG_TAG_HANDOFF_FD, MSG_TAG_WAKE_ASYNC, MSG_TAG_WAKE_CONTROL, MSG_TAG_WAKE_OFFLOAD,
};
use crate::runtime::slab::{ConnToken, Slab};
use crate::runtime::timer::{TimerKind, TimerWheels};
use crate::tls::{TlsAcceptor, TlsReadResult};

const WAKE_TOKEN: u64 = u64::MAX;
const LISTEN_TOKEN: u64 = u64::MAX - 1;

// 4-bit operation tags packed into the top nibble of `io_uring` `user_data`.
#[cfg(target_os = "linux")]
const TAG_RECV: u8 = 1;
#[cfg(target_os = "linux")]
const TAG_SEND: u8 = 2;
#[cfg(target_os = "linux")]
const TAG_POLLOUT: u8 = 3;
#[cfg(target_os = "linux")]
const TAG_CLOSE: u8 = 4;
#[cfg(target_os = "linux")]
const TAG_CANCEL: u8 = 5;
#[cfg(target_os = "linux")]
const TAG_EVENTFD_POLL: u8 = 6;
#[cfg(target_os = "linux")]
const TAG_SEND_ZC: u8 = 7;
#[cfg(target_os = "linux")]
const TAG_ACCEPT: u8 = 8;
#[cfg(target_os = "linux")]
const TAG_PROXY_POLLOUT: u8 = 9;
#[cfg(target_os = "linux")]
const TAG_PROXY_SEND: u8 = 10;
#[cfg(target_os = "linux")]
const TAG_PROXY_RECV: u8 = 11;
#[cfg(target_os = "linux")]
const TAG_PROXY_CLOSE: u8 = 12;

const SERVICE_UNAVAILABLE_503: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 19\r\nConnection: close\r\n\r\nService Unavailable";
const TOO_MANY_REQUESTS_429: &[u8] =
    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 17\r\nConnection: close\r\n\r\nToo Many Requests";

#[cfg(target_os = "linux")]
const LINUX_EINVAL: i32 = 22;
#[cfg(target_os = "linux")]
const LINUX_EOPNOTSUPP: i32 = 95;

const FILE_CHUNK_BYTES: usize = 128 * 1024;

fn log_handler_panic(payload: &(dyn std::any::Any + Send)) {
    if let Some(s) = payload.downcast_ref::<&str>() {
        eprintln!("ferro-http: caught handler panic: {s}");
    } else if let Some(s) = payload.downcast_ref::<String>() {
        eprintln!("ferro-http: caught handler panic: {s}");
    } else {
        eprintln!("ferro-http: caught handler panic");
    }
}

fn run_catching_panic<F: FnOnce() -> Response>(f: F) -> Response {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(resp) => resp,
        Err(payload) => {
            log_handler_panic(payload.as_ref());
            Response::internal_error()
        }
    }
}
const STREAM_COALESCE_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DriveAction {
    Wait,
    WriteOut,
    WriteFile,
    #[cfg(target_os = "linux")]
    StartProxy,
    #[cfg(target_os = "linux")]
    ProxyResumeRecv,
    #[cfg(target_os = "linux")]
    ProxyTimeout,
    LingeringClose,
    CloseNow,
}

pub struct WorkerContext {
    pub pool: Arc<Pool>,
    pub config: Arc<ServerConfig>,
    pub router: Arc<Router>,
    pub offload: Arc<OffloadPool>,
    pub tls: Option<Arc<TlsAcceptor>>,
    pub reuseport_listen_fd: Option<OwnedFd>,
}

pub fn run_worker(
    backend: ActiveBackend,
    slot: Arc<WorkerSlot>,
    ctx: WorkerContext,
    ready: Arc<(Mutex<bool>, Condvar)>,
) {
    #[cfg(target_os = "linux")]
    {
        crate::platform::sys::pin_current_thread_to_slot(slot.index);
        match backend {
            ActiveBackend::IoUring => run_io_uring(slot, ctx, ready),
            ActiveBackend::Epoll => run_epoll(slot, ctx, ready),
            ActiveBackend::Kqueue => unreachable!("kqueue is not available on Linux"),
        }
    }
    #[cfg(target_os = "macos")]
    match backend {
        ActiveBackend::Kqueue => run_kqueue(slot, ctx, ready),
        ActiveBackend::IoUring | ActiveBackend::Epoll => {
            unreachable!("io_uring/epoll are not available on macOS")
        }
    }
}

fn signal_ready(ready: &(Mutex<bool>, Condvar)) {
    let (lock, cvar) = ready;
    let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
    *g = true;
    cvar.notify_all();
}

struct WorkerWaker {
    slot: Arc<WorkerSlot>,
    key: WakeKey,
}

impl Wake for WorkerWaker {
    fn wake(self: Arc<Self>) {
        self.slot.push_wake(self.key);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.slot.push_wake(self.key);
    }
}

#[inline]
fn make_worker_waker(slot: &Arc<WorkerSlot>, key: WakeKey) -> Waker {
    Waker::from(Arc::new(WorkerWaker {
        slot: Arc::clone(slot),
        key,
    }))
}

#[inline]
fn format_chunk_hex_hdr(mut n: usize, out: &mut [u8; 20]) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut tmp = [0u8; 16];
    let mut i = tmp.len();
    if n == 0 {
        i -= 1;
        tmp[i] = b'0';
    } else {
        while n > 0 {
            i -= 1;
            tmp[i] = HEX[n & 0xf];
            n >>= 4;
        }
    }
    let digits = tmp.len() - i;
    out[..digits].copy_from_slice(&tmp[i..]);
    out[digits] = b'\r';
    out[digits + 1] = b'\n';
    digits + 2
}

#[inline]
fn drain_stream_into_buf(
    stream: &mut dyn crate::http::BodyStream,
    waker: &Waker,
    codec: &dyn ProtocolCodec,
    chunked: bool,
    dst: &mut Vec<u8>,
    max_bytes: usize,
) -> bool {
    drain_stream_into_buf_status(stream, waker, codec, chunked, dst, max_bytes).0
}

fn drain_stream_into_buf_status(
    stream: &mut dyn crate::http::BodyStream,
    waker: &Waker,
    codec: &dyn ProtocolCodec,
    chunked: bool,
    dst: &mut Vec<u8>,
    max_bytes: usize,
) -> (bool, bool) {
    while dst.len() < max_bytes {
        if let Some(ref_poll) = stream.poll_chunk_ref(waker) {
            match ref_poll {
                StreamRefPoll::Ready(chunk) => {
                    if !chunk.is_empty() {
                        codec.encode_stream_chunk(chunk, chunked, dst);
                    }
                    continue;
                }
                StreamRefPoll::Pending => return (false, true),
                StreamRefPoll::Done => {
                    let trailers = stream.trailers();
                    codec.encode_stream_end(chunked, trailers.as_ref(), dst);
                    return (true, false);
                }
            }
        }
        match stream.poll_chunk(waker) {
            StreamPoll::Ready(chunk) => {
                if !chunk.is_empty() {
                    codec.encode_stream_chunk(&chunk, chunked, dst);
                }
            }
            StreamPoll::Pending => return (false, true),
            StreamPoll::Done => {
                let trailers = stream.trailers();
                codec.encode_stream_end(chunked, trailers.as_ref(), dst);
                return (true, false);
            }
        }
    }
    (false, false)
}

struct WorkerCore {
    slot: Arc<WorkerSlot>,
    pool: Arc<Pool>,
    config: Arc<ServerConfig>,
    router: Arc<Router>,
    offload: Arc<OffloadPool>,
    tls: Option<Arc<TlsAcceptor>>,
    slab: Slab<Connection>,
    timers: TimerWheels,
    date_cache: DateCache,
    expired_scratch: Vec<ConnToken>,
    offload_scratch: Vec<OffloadDone>,
    wake_scratch: Vec<WakeKey>,
    async_tasks: HashMap<(ConnToken, Option<u32>), BoxFuture<'static, Response>>,
    tls_file_buf: Vec<u8>,
    last_rebalance_shed: Option<Instant>,
    tick_now: Instant,
    #[cfg(target_os = "linux")]
    use_uring_fast_proxy: bool,
    #[cfg(target_os = "linux")]
    proxy_idle: HashMap<SocketAddr, Vec<(RawFd, Instant)>>,
    // Preserves pre-allocated `Box<ActiveProxy>` instances so `Connection::proxy` stays
    // pointer-sized without re-boxing on every proxied request.
    #[cfg(target_os = "linux")]
    #[allow(clippy::vec_box)]
    proxy_freelist: Vec<Box<ActiveProxy>>,
}

impl WorkerCore {
    fn new(slot: Arc<WorkerSlot>, ctx: WorkerContext) -> Self {
        let tls_file_buf = if ctx.tls.is_some() || cfg!(target_os = "macos") {
            vec![0u8; FILE_CHUNK_BYTES]
        } else {
            Vec::new()
        };
        let now = Instant::now();
        let mut date_cache = DateCache::new();
        let _ = date_cache.refresh(now);
        Self {
            slot,
            pool: ctx.pool,
            config: ctx.config,
            router: ctx.router,
            offload: ctx.offload,
            tls: ctx.tls,
            slab: Slab::with_capacity(1024),
            timers: TimerWheels::with_capacity(1024),
            date_cache,
            expired_scratch: Vec::with_capacity(64),
            offload_scratch: Vec::with_capacity(64),
            wake_scratch: Vec::with_capacity(64),
            async_tasks: HashMap::new(),
            tls_file_buf,
            last_rebalance_shed: None,
            tick_now: now,
            #[cfg(target_os = "linux")]
            use_uring_fast_proxy: false,
            #[cfg(target_os = "linux")]
            proxy_idle: HashMap::new(),
            #[cfg(target_os = "linux")]
            proxy_freelist: Vec::with_capacity(32),
        }
    }

    #[cfg(target_os = "linux")]
    #[inline]
    fn recycle_proxy(&mut self, mut proxy: Box<ActiveProxy>) {
        proxy.reset_for_recycle();
        if self.proxy_freelist.len() < 256 {
            self.proxy_freelist.push(proxy);
        }
    }

    #[cfg(target_os = "linux")]
    fn take_idle_proxy_fd(&mut self, addr: SocketAddr) -> Option<RawFd> {
        let now = self.tick_now;
        let list = self.proxy_idle.get_mut(&addr)?;
        while let Some((fd, idle_since)) = list.pop() {
            if now.saturating_duration_since(idle_since).as_secs() <= FAST_PROXY_IDLE_TTL_SECS {
                return Some(fd);
            }
            unsafe { close(fd) };
        }
        None
    }

    #[cfg(target_os = "linux")]
    fn put_idle_proxy_fd(&mut self, addr: SocketAddr, fd: RawFd) {
        let now = self.tick_now;
        let list = self.proxy_idle.entry(addr).or_default();
        if list.len() < FAST_PROXY_MAX_IDLE_PER_ADDR {
            list.push((fd, now));
        } else {
            unsafe { close(fd) };
        }
    }

    #[cfg(target_os = "linux")]
    fn close_all_idle_proxy_fds(&mut self) {
        for (_, list) in self.proxy_idle.drain() {
            for (fd, _) in list {
                unsafe { close(fd) };
            }
        }
    }

    #[inline]
    fn refresh_tick(&mut self, now: Instant) {
        self.tick_now = now;
        let _ = self.date_cache.refresh(now);
    }

    /// Accepts a socket directly from this worker's `SO_REUSEPORT` listener, enforcing global
    /// `max_connections` and `max_connections_per_ip` identically to the acceptor thread.
    fn accept_direct_fd(&mut self, fd: RawFd) -> Option<ConnToken> {
        if self.pool.total_connections() >= self.config.limits.max_connections {
            if self.tls.is_none() && !self.config.h2c_only {
                send_best_effort(fd, SERVICE_UNAVAILABLE_503);
            }
            unsafe { close(fd) };
            return None;
        }
        if self.config.limits.max_connections_per_ip.is_some() {
            if let Some(remote) = peer_addr(fd) {
                if !self.pool.try_acquire_ip(remote.ip()) {
                    if self.tls.is_none() && !self.config.h2c_only {
                        send_best_effort(fd, TOO_MANY_REQUESTS_429);
                    }
                    unsafe { close(fd) };
                    return None;
                }
            }
        }
        self.accept_fd(fd)
    }

    fn accept_fd(&mut self, fd: RawFd) -> Option<ConnToken> {
        set_tcp_nodelay(fd, true);
        let remote = peer_addr(fd);
        let tls_session = match self.tls {
            Some(ref acceptor) => match acceptor.new_session() {
                Ok(sess) => Some(sess),
                Err(_) => {
                    if let Some(addr) = remote {
                        self.pool.release_ip(addr.ip());
                    }
                    unsafe { close(fd) };
                    return None;
                }
            },
            None => None,
        };

        let is_tls = tls_session.is_some();
        let codec: Box<dyn ProtocolCodec> = Box::new(Http1Codec::new(self.config.limits.clone()));
        let mut conn = Connection::new(fd, remote, codec, tls_session);
        if self.config.proxy_protocol {
            conn.state = ConnState::ProxyHeader;
        } else if !is_tls && self.config.h2c_only {
            conn.h2 = Some(H2Connection::new(
                self.config.limits.clone(),
                self.config.server_name.clone(),
                remote,
                false,
                None,
            ));
            conn.state = ConnState::Http2;
        }
        let token = self.slab.insert(conn);
        if is_tls || self.config.proxy_protocol {
            let deadline = Instant::now() + self.config.timeouts.read_headers;
            self.timers.schedule(token, TimerKind::Headers, deadline);
        } else {
            let deadline = Instant::now() + self.config.timeouts.keep_alive_idle;
            self.timers.schedule(token, TimerKind::Idle, deadline);
        }
        self.slot.active.fetch_add(1, Ordering::Relaxed);
        Some(token)
    }

    #[inline]
    fn clamped_request_deadline(
        &self,
        started: Instant,
        phase_timeout: std::time::Duration,
    ) -> Instant {
        let now = Instant::now();
        (now + phase_timeout).min(started + self.config.timeouts.request_total)
    }

    fn on_timer_expired(&mut self, token: ConnToken) -> DriveAction {
        let Some(conn) = self.slab.get(token) else {
            return DriveAction::Wait;
        };
        #[cfg(target_os = "linux")]
        if conn.state == ConnState::Proxying {
            return DriveAction::ProxyTimeout;
        }
        let send_408 = (conn.state == ConnState::ReadingHead && conn.saw_input)
            || conn.state == ConnState::ReadingBody;
        if send_408 {
            self.queue_protocol_error(token, StatusCode::REQUEST_TIMEOUT, true)
        } else {
            DriveAction::CloseNow
        }
    }

    fn take_offload_completions(&mut self) -> Vec<OffloadDone> {
        self.slot
            .offload_wake_pending
            .store(false, Ordering::SeqCst);
        let mut guard = self
            .slot
            .completed_offloads
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::swap(&mut *guard, &mut self.offload_scratch);
        std::mem::take(&mut self.offload_scratch)
    }

    fn take_wakes(&mut self) -> Vec<WakeKey> {
        self.slot.async_wake_pending.store(false, Ordering::SeqCst);
        let mut guard = self
            .slot
            .ready_wakes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::swap(&mut *guard, &mut self.wake_scratch);
        std::mem::take(&mut self.wake_scratch)
    }

    fn schedule_h2_timer(&mut self, token: ConnToken, active_streams: usize, has_live: bool) {
        if has_live {
            if let Some(dur) = self.config.timeouts.websocket_idle {
                self.timers
                    .schedule(token, TimerKind::WebSocket, Instant::now() + dur);
            } else {
                self.timers.cancel(token.index());
            }
        } else if active_streams > 0 {
            let dl = Instant::now() + self.config.timeouts.read_body_or_write;
            self.timers.schedule(token, TimerKind::BodyOrWrite, dl);
        } else {
            let dl = Instant::now() + self.config.timeouts.keep_alive_idle;
            self.timers.schedule(token, TimerKind::Idle, dl);
        }
    }

    fn on_tcp_eof(&mut self, token: ConnToken) -> DriveAction {
        let Some(conn) = self.slab.get_mut(token) else {
            return DriveAction::Wait;
        };
        conn.peer_closed = true;
        conn.keep_alive = false;
        match conn.state {
            ConnState::WebSocket => {
                conn.notify_ws_close(None, "");
                if conn.has_any_unsent() || conn.send_in_flight {
                    conn.ws_closing = true;
                    if !conn.send_in_flight && conn.has_unsent_out() {
                        DriveAction::WriteOut
                    } else {
                        DriveAction::Wait
                    }
                } else {
                    DriveAction::CloseNow
                }
            }
            ConnState::Http2 => {
                if conn.has_any_unsent() || conn.send_in_flight {
                    conn.h2_closing = true;
                    if !conn.send_in_flight && conn.has_unsent_out() {
                        DriveAction::WriteOut
                    } else {
                        DriveAction::Wait
                    }
                } else {
                    DriveAction::CloseNow
                }
            }
            ConnState::Writing => {
                // Close immediately if parked waiting for the next push-based SSE event.
                if !conn.send_in_flight
                    && !conn.has_unsent_out()
                    && matches!(conn.payload, ResponsePayload::Stream { .. })
                {
                    DriveAction::CloseNow
                } else {
                    DriveAction::Wait
                }
            }
            ConnState::ProxyHeader
            | ConnState::TlsHandshake
            | ConnState::ReadingHead
            | ConnState::ReadingBody
            | ConnState::AsyncPending
            | ConnState::LingeringClose
            | ConnState::Closing => DriveAction::CloseNow,
            #[cfg(target_os = "linux")]
            ConnState::Proxying => DriveAction::CloseNow,
            ConnState::Offloaded | ConnState::TlsClosing => DriveAction::Wait,
        }
    }

    fn on_tls_close_notify(&mut self, token: ConnToken) -> DriveAction {
        let Some(conn) = self.slab.get_mut(token) else {
            return DriveAction::Wait;
        };
        conn.peer_closed = true;
        conn.keep_alive = false;
        match conn.state {
            ConnState::Writing => {
                if !conn.send_in_flight
                    && !conn.has_unsent_out()
                    && matches!(conn.payload, ResponsePayload::Stream { .. })
                {
                    conn.emit_tls_shutdown();
                    if conn.has_any_unsent() {
                        conn.state = ConnState::TlsClosing;
                        let dl = Instant::now() + self.config.timeouts.lingering_close;
                        self.timers.schedule(token, TimerKind::LingeringClose, dl);
                        DriveAction::WriteOut
                    } else {
                        DriveAction::CloseNow
                    }
                } else if !conn.send_in_flight && conn.has_unsent_out() {
                    DriveAction::WriteOut
                } else {
                    DriveAction::Wait
                }
            }
            ConnState::Offloaded | ConnState::TlsClosing => {
                if !conn.send_in_flight && conn.has_unsent_out() {
                    DriveAction::WriteOut
                } else {
                    DriveAction::Wait
                }
            }
            ConnState::WebSocket => {
                conn.notify_ws_close(None, "");
                conn.emit_tls_shutdown();
                if conn.has_any_unsent() || conn.send_in_flight {
                    conn.state = ConnState::TlsClosing;
                    let dl = Instant::now() + self.config.timeouts.lingering_close;
                    self.timers.schedule(token, TimerKind::LingeringClose, dl);
                    if !conn.send_in_flight && conn.has_unsent_out() {
                        DriveAction::WriteOut
                    } else {
                        DriveAction::Wait
                    }
                } else {
                    DriveAction::CloseNow
                }
            }
            ConnState::Closing => DriveAction::CloseNow,
            #[cfg(target_os = "linux")]
            ConnState::Proxying => DriveAction::CloseNow,
            _ => {
                conn.emit_tls_shutdown();
                if conn.has_any_unsent() || conn.send_in_flight {
                    conn.state = ConnState::TlsClosing;
                    let dl = Instant::now() + self.config.timeouts.lingering_close;
                    self.timers.schedule(token, TimerKind::LingeringClose, dl);
                    if !conn.send_in_flight && conn.has_unsent_out() {
                        DriveAction::WriteOut
                    } else {
                        DriveAction::Wait
                    }
                } else {
                    DriveAction::CloseNow
                }
            }
        }
    }

    /// Processes newly arrived socket bytes (parsing HAProxy PROXY v1/v2 if enabled, decrypting
    /// via OpenSSL memory BIOs when TLS is enabled) and advances the protocol state machine.
    fn feed_bytes(&mut self, token: ConnToken, incoming: &[u8]) -> DriveAction {
        let (is_proxy, is_tls_bio) = {
            let Some(conn) = self.slab.get(token) else {
                return DriveAction::Wait;
            };
            if matches!(
                conn.state,
                ConnState::Closing | ConnState::LingeringClose | ConnState::TlsClosing
            ) {
                return DriveAction::Wait;
            }
            (
                conn.state == ConnState::ProxyHeader,
                conn.is_tls() && !conn.is_ktls_rx(),
            )
        };

        if is_proxy {
            let trailing = {
                let Some(conn) = self.slab.get_mut(token) else {
                    return DriveAction::Wait;
                };
                if !incoming.is_empty() {
                    conn.append_in(incoming);
                }
                match parse_proxy_header(conn.unread_in()) {
                    ProxyHeaderDecode::NeedMore => return DriveAction::Wait,
                    ProxyHeaderDecode::Invalid => return DriveAction::CloseNow,
                    ProxyHeaderDecode::Complete {
                        client_addr,
                        consumed,
                    } => {
                        if let Some(real_addr) = client_addr {
                            conn.remote_addr = Some(real_addr);
                        }
                        conn.consume_in(consumed);
                        if conn.is_tls() {
                            conn.state = ConnState::TlsHandshake;
                        } else if self.config.h2c_only {
                            conn.h2 = Some(H2Connection::new(
                                self.config.limits.clone(),
                                self.config.server_name.clone(),
                                conn.remote_addr,
                                false,
                                None,
                            ));
                            conn.state = ConnState::Http2;
                        } else {
                            conn.state = ConnState::ReadingHead;
                        }
                        let rest = conn.unread_in().to_vec();
                        let rest_len = rest.len();
                        conn.consume_in(rest_len);
                        rest
                    }
                }
            };
            if !trailing.is_empty() {
                return self.feed_bytes(token, &trailing);
            }
            return DriveAction::Wait;
        }

        if !is_tls_bio {
            return self.feed_plaintext(token, incoming);
        }

        let tls_res = {
            let Some(conn) = self.slab.get_mut(token) else {
                return DriveAction::Wait;
            };
            conn.plain_scratch.clear();
            let in_flight = conn.send_in_flight;
            let tls = conn.tls.as_mut().unwrap();
            let wire_dst = if in_flight {
                &mut conn.pending_out
            } else {
                if conn.out_sent == conn.out_buf.len() {
                    conn.out_buf.clear();
                    conn.out_sent = 0;
                }
                &mut conn.out_buf
            };
            tls.feed_encrypted(incoming, &mut conn.plain_scratch, wire_dst)
        };

        match tls_res {
            Err(_) => {
                let Some(conn) = self.slab.get_mut(token) else {
                    return DriveAction::CloseNow;
                };
                conn.notify_ws_close(None, "");
                conn.keep_alive = false;
                conn.peer_closed = true;
                // Flush any TLS alert record OpenSSL wrote before tearing down the socket.
                if conn.has_any_unsent() || conn.send_in_flight {
                    conn.state = ConnState::TlsClosing;
                    let dl = Instant::now() + self.config.timeouts.lingering_close;
                    self.timers.schedule(token, TimerKind::LingeringClose, dl);
                    if !conn.send_in_flight && conn.has_unsent_out() {
                        DriveAction::WriteOut
                    } else {
                        DriveAction::Wait
                    }
                } else {
                    DriveAction::CloseNow
                }
            }
            Ok(TlsReadResult::HandshakeInProgress) => {
                let dl = Instant::now() + self.config.timeouts.read_headers;
                self.timers.schedule(token, TimerKind::Headers, dl);
                let has_out = self
                    .slab
                    .get(token)
                    .is_some_and(|c| !c.send_in_flight && c.has_unsent_out());
                if has_out {
                    DriveAction::WriteOut
                } else {
                    DriveAction::Wait
                }
            }
            Ok(TlsReadResult::Ok) => {
                let plain = {
                    let Some(conn) = self.slab.get_mut(token) else {
                        return DriveAction::Wait;
                    };
                    if conn.state == ConnState::TlsHandshake {
                        // Activate Linux kernel TLS TX offload right after TLS 1.3 handshake
                        // completion when no outbound handshake bytes remain pending.
                        if !conn.has_any_unsent() && !conn.send_in_flight {
                            if let Some(ref mut tls) = conn.tls {
                                let _ = tls.try_enable_ktls_tx(conn.fd);
                            }
                        }
                        if conn.alpn_str() == Some("h2") {
                            #[cfg(target_os = "linux")]
                            if conn.is_fast_tls_tx() && !conn.has_any_unsent() {
                                let _ = conn.try_enable_lazy_ktls_full();
                            }
                            let mut h2 = H2Connection::new_with_alpn(
                                self.config.limits.clone(),
                                self.config.server_name.clone(),
                                conn.remote_addr,
                                true,
                                conn.alpn_value(),
                            )
                            .with_peer_cert_subject(conn.peer_cert_subject());
                            let mut init_settings = Vec::with_capacity(32);
                            h2.write_initial_settings(&mut init_settings);
                            if conn.emit_app_bytes(&init_settings).is_err() {
                                return DriveAction::CloseNow;
                            }
                            conn.h2 = Some(h2);
                            conn.state = ConnState::Http2;
                        } else {
                            conn.state = ConnState::ReadingHead;
                        }
                        let dl = self.tick_now + self.config.timeouts.keep_alive_idle;
                        self.timers.schedule(token, TimerKind::Idle, dl);
                    }
                    std::mem::take(&mut conn.plain_scratch)
                };

                let action = if !plain.is_empty() {
                    self.feed_plaintext(token, &plain)
                } else {
                    DriveAction::Wait
                };

                let mut plain = plain;
                plain.clear();
                if let Some(conn) = self.slab.get_mut(token) {
                    conn.plain_scratch = plain;
                }

                if action == DriveAction::Wait
                    && self
                        .slab
                        .get(token)
                        .is_some_and(|c| !c.send_in_flight && c.has_unsent_out())
                {
                    DriveAction::WriteOut
                } else {
                    action
                }
            }
            Ok(TlsReadResult::PeerCloseNotify) => {
                let plain = {
                    let Some(conn) = self.slab.get_mut(token) else {
                        return DriveAction::Wait;
                    };
                    conn.peer_closed = true;
                    conn.keep_alive = false;
                    if conn.state == ConnState::TlsHandshake {
                        conn.state = ConnState::ReadingHead;
                    }
                    std::mem::take(&mut conn.plain_scratch)
                };

                let action = if !plain.is_empty() {
                    self.feed_plaintext(token, &plain)
                } else {
                    DriveAction::Wait
                };

                let mut plain = plain;
                plain.clear();
                if let Some(conn) = self.slab.get_mut(token) {
                    conn.plain_scratch = plain;
                }

                if action == DriveAction::Wait {
                    self.on_tls_close_notify(token)
                } else {
                    action
                }
            }
        }
    }

    fn feed_plaintext(&mut self, token: ConnToken, incoming: &[u8]) -> DriveAction {
        let Some(conn) = self.slab.get_mut(token) else {
            return DriveAction::Wait;
        };
        if matches!(
            conn.state,
            ConnState::Closing | ConnState::LingeringClose | ConnState::TlsClosing
        ) {
            return DriveAction::Wait;
        }

        if conn.state == ConnState::WebSocket {
            if !conn.has_unread_in() && !incoming.is_empty() {
                return self.pump_websocket_direct(token, incoming);
            }
            if !incoming.is_empty() {
                conn.append_in(incoming);
            }
            return self.pump_websocket(token);
        }

        if conn.state == ConnState::Http2 {
            if !incoming.is_empty() {
                conn.append_in(incoming);
            }
            return self.pump_h2(token);
        }

        // Cleartext HTTP/2 prior knowledge (h2c, RFC 9113 §3.4) on fresh TCP connections.
        if !conn.is_tls() && conn.state == ConnState::ReadingHead && conn.requests_served == 0 {
            let maybe_h2c = if conn.has_unread_in() {
                matches_h2_preface_prefix(conn.unread_in())
            } else {
                matches_h2_preface_prefix(incoming)
            };
            if maybe_h2c {
                if !incoming.is_empty() {
                    conn.append_in(incoming);
                }
                if !conn.saw_input {
                    conn.saw_input = true;
                    let dl = Instant::now() + self.config.timeouts.read_headers;
                    self.timers.schedule(token, TimerKind::Headers, dl);
                }
                let unread = conn.unread_in();
                if unread.len() >= CLIENT_PREFACE.len() && unread.starts_with(CLIENT_PREFACE) {
                    let h2 = H2Connection::new(
                        self.config.limits.clone(),
                        self.config.server_name.clone(),
                        conn.remote_addr,
                        false,
                        None,
                    );
                    conn.h2 = Some(h2);
                    conn.state = ConnState::Http2;
                    return self.pump_h2(token);
                }
                if matches_h2_preface_prefix(unread) {
                    return DriveAction::Wait;
                }
                return self.pump_input(token);
            }
        }

        // Fast path: parse request head directly from the provided buffer slice without copying
        // or inserting an intermediate `TimerKind::Headers` node when the full head is present.
        if conn.state == ConnState::ReadingHead && !conn.has_unread_in() && !incoming.is_empty() {
            let now = self.tick_now;
            conn.saw_input = true;
            conn.request_started_at = Some(now);
            match conn.codec.decode_head(incoming) {
                HeadDecode::NeedMore => {
                    conn.append_in(incoming);
                    let deadline = (now + self.config.timeouts.read_headers)
                        .min(now + self.config.timeouts.request_total);
                    self.timers.schedule(token, TimerKind::Headers, deadline);
                    return DriveAction::Wait;
                }
                HeadDecode::Complete { head, consumed } => {
                    if consumed < incoming.len() {
                        conn.append_in(&incoming[consumed..]);
                    }
                    return self.on_head_complete(token, head);
                }
                HeadDecode::Error { status, close } => {
                    return self.queue_protocol_error(token, status, close);
                }
            }
        }

        // Fast zero-copy path for streaming request bodies (`BodySink`): feed `incoming`
        // directly into the codec -> `sink.on_chunk` without copying through `in_buf` or `stream_scratch`.
        if conn.state == ConnState::ReadingBody && !conn.has_unread_in() && !incoming.is_empty() {
            if let Some(sink) = conn.stream_sink.as_mut() {
                let started = conn.request_started_at.unwrap_or(self.tick_now);
                if self.tick_now.saturating_duration_since(started)
                    >= self.config.timeouts.request_total
                {
                    return self.queue_protocol_error(token, StatusCode::REQUEST_TIMEOUT, true);
                }
                let res = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    conn.codec.decode_body_streaming(incoming, sink.as_mut())
                })) {
                    Ok(Ok(r)) => r,
                    Ok(Err(resp)) => {
                        conn.stream_sink = None;
                        return self.encode_and_start_write(token, resp, true);
                    }
                    Err(payload) => {
                        log_handler_panic(payload.as_ref());
                        conn.stream_sink = None;
                        return self.encode_and_start_write(
                            token,
                            Response::internal_error(),
                            true,
                        );
                    }
                };
                match res {
                    BodyDecode::NeedMore { consumed } => {
                        if consumed < incoming.len() {
                            conn.append_in(&incoming[consumed..]);
                        }
                        if consumed > 0 {
                            let dl = self.clamped_request_deadline(
                                started,
                                self.config.timeouts.read_body_or_write,
                            );
                            self.timers.schedule(token, TimerKind::BodyOrWrite, dl);
                        }
                        let peer_closed = self.slab.get(token).is_some_and(|c| c.peer_closed);
                        if peer_closed {
                            return DriveAction::CloseNow;
                        }
                        return DriveAction::Wait;
                    }
                    BodyDecode::Complete { consumed, trailers } => {
                        if consumed < incoming.len() {
                            conn.append_in(&incoming[consumed..]);
                        }
                        let sink = conn.stream_sink.take().unwrap();
                        conn.pending_head = None;
                        let outcome =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                                sink.finish(trailers)
                            }))
                            .unwrap_or_else(|payload| {
                                log_handler_panic(payload.as_ref());
                                crate::routing::BodySinkFinish::Ready(Response::internal_error())
                            });
                        return match outcome {
                            crate::routing::BodySinkFinish::Ready(resp) => {
                                self.encode_and_start_write(token, resp, false)
                            }
                            crate::routing::BodySinkFinish::Async(fut) => {
                                match self.poll_new_async_task(token, None, fut) {
                                    Some(resp) => self.encode_and_start_write(token, resp, false),
                                    None => {
                                        if let Some(conn) = self.slab.get_mut(token) {
                                            conn.state = ConnState::AsyncPending;
                                            self.timers.cancel(token.index());
                                        }
                                        DriveAction::Wait
                                    }
                                }
                            }
                        };
                    }
                    BodyDecode::Error { status, close } => {
                        conn.stream_sink = None;
                        return self.queue_protocol_error(token, status, close);
                    }
                }
            }
        }

        if !conn.saw_input && !incoming.is_empty() && conn.state == ConnState::ReadingHead {
            let now = self.tick_now;
            conn.saw_input = true;
            conn.request_started_at = Some(now);
            let deadline = (now + self.config.timeouts.read_headers)
                .min(now + self.config.timeouts.request_total);
            self.timers.schedule(token, TimerKind::Headers, deadline);
        }

        if !incoming.is_empty() {
            conn.append_in(incoming);
        }
        self.pump_input(token)
    }

    fn pump_input(&mut self, token: ConnToken) -> DriveAction {
        loop {
            let state = match self.slab.get(token) {
                Some(c) => c.state,
                None => return DriveAction::Wait,
            };

            match state {
                ConnState::ReadingHead => {
                    let conn = self.slab.get_mut(token).unwrap();
                    if !conn.has_unread_in() {
                        if conn.peer_closed {
                            return DriveAction::CloseNow;
                        }
                        return DriveAction::Wait;
                    }
                    if !conn.saw_input {
                        let now = self.tick_now;
                        conn.saw_input = true;
                        conn.request_started_at = Some(now);
                    }
                    let slice = &conn.in_buf[conn.in_pos..];
                    match conn.codec.decode_head(slice) {
                        HeadDecode::NeedMore => {
                            if conn.peer_closed {
                                return DriveAction::CloseNow;
                            }
                            let now = conn.request_started_at.unwrap_or(self.tick_now);
                            let dl = (now + self.config.timeouts.read_headers)
                                .min(now + self.config.timeouts.request_total);
                            self.timers.schedule(token, TimerKind::Headers, dl);
                            return DriveAction::Wait;
                        }
                        HeadDecode::Complete { head, consumed } => {
                            conn.consume_in(consumed);
                            let action = self.on_head_complete(token, head);
                            if action != DriveAction::Wait {
                                return action;
                            }
                            let has_more = self.slab.get(token).is_some_and(|c| {
                                c.state == ConnState::ReadingBody && c.has_unread_in()
                            });
                            if !has_more {
                                return DriveAction::Wait;
                            }
                        }
                        HeadDecode::Error { status, close } => {
                            return self.queue_protocol_error(token, status, close);
                        }
                    }
                }
                ConnState::ReadingBody => {
                    let conn = self.slab.get_mut(token).unwrap();
                    let started = conn.request_started_at.unwrap_or(self.tick_now);
                    if self.tick_now.saturating_duration_since(started)
                        >= self.config.timeouts.request_total
                    {
                        return self.queue_protocol_error(token, StatusCode::REQUEST_TIMEOUT, true);
                    }
                    let slice = &conn.in_buf[conn.in_pos..];
                    let is_streaming = conn.stream_sink.is_some();
                    let res = if is_streaming {
                        let sink = conn.stream_sink.as_mut().unwrap();
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            conn.codec.decode_body_streaming(slice, sink.as_mut())
                        })) {
                            Ok(Ok(r)) => r,
                            Ok(Err(resp)) => {
                                conn.stream_sink = None;
                                return self.encode_and_start_write(token, resp, true);
                            }
                            Err(payload) => {
                                log_handler_panic(payload.as_ref());
                                conn.stream_sink = None;
                                return self.encode_and_start_write(
                                    token,
                                    Response::internal_error(),
                                    true,
                                );
                            }
                        }
                    } else {
                        conn.codec.decode_body(slice, &mut conn.body_buf)
                    };
                    match res {
                        BodyDecode::NeedMore { consumed } => {
                            if consumed > 0 {
                                conn.consume_in(consumed);
                                let dl = self.clamped_request_deadline(
                                    started,
                                    self.config.timeouts.read_body_or_write,
                                );
                                self.timers.schedule(token, TimerKind::BodyOrWrite, dl);
                            }
                            let peer_closed = self.slab.get(token).is_some_and(|c| c.peer_closed);
                            if peer_closed {
                                return DriveAction::CloseNow;
                            }
                            return DriveAction::Wait;
                        }
                        BodyDecode::Complete { consumed, trailers } => {
                            conn.consume_in(consumed);
                            if is_streaming {
                                let sink = conn.stream_sink.take().unwrap();
                                conn.pending_head = None;
                                let outcome =
                                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                                        move || sink.finish(trailers),
                                    ))
                                    .unwrap_or_else(
                                        |payload| {
                                            log_handler_panic(payload.as_ref());
                                            crate::routing::BodySinkFinish::Ready(
                                                Response::internal_error(),
                                            )
                                        },
                                    );
                                match outcome {
                                    crate::routing::BodySinkFinish::Ready(resp) => {
                                        return self.encode_and_start_write(token, resp, false);
                                    }
                                    crate::routing::BodySinkFinish::Async(fut) => {
                                        return match self.poll_new_async_task(token, None, fut) {
                                            Some(resp) => {
                                                self.encode_and_start_write(token, resp, false)
                                            }
                                            None => {
                                                if let Some(conn) = self.slab.get_mut(token) {
                                                    conn.state = ConnState::AsyncPending;
                                                    self.timers.cancel(token.index());
                                                }
                                                DriveAction::Wait
                                            }
                                        };
                                    }
                                }
                            }
                            return self.on_body_complete(token, trailers);
                        }
                        BodyDecode::Error { status, close } => {
                            conn.stream_sink = None;
                            return self.queue_protocol_error(token, status, close);
                        }
                    }
                }
                ConnState::WebSocket => return self.pump_websocket(token),
                ConnState::Http2 => return self.pump_h2(token),
                ConnState::Writing => {
                    let conn = self.slab.get(token).unwrap();
                    if !conn.send_in_flight && conn.has_unsent_out() {
                        return DriveAction::WriteOut;
                    }
                    if conn.can_use_sendfile() && matches!(conn.payload, ResponsePayload::File(_)) {
                        return DriveAction::WriteFile;
                    }
                    return DriveAction::Wait;
                }
                ConnState::ProxyHeader
                | ConnState::TlsHandshake
                | ConnState::Offloaded
                | ConnState::AsyncPending
                | ConnState::TlsClosing
                | ConnState::LingeringClose
                | ConnState::Closing => {
                    return DriveAction::Wait;
                }
                #[cfg(target_os = "linux")]
                ConnState::Proxying => {
                    return DriveAction::Wait;
                }
            }
        }
    }

    fn on_head_complete(&mut self, token: ConnToken, head: RequestHead) -> DriveAction {
        let (remote_addr, is_tls) = {
            let Some(conn) = self.slab.get_mut(token) else {
                return DriveAction::Wait;
            };
            conn.active_version = head.version;
            conn.active_method = head.method.clone();
            conn.active_keep_alive = head.keep_alive;
            conn.active_echo_keep_alive = head.echo_keep_alive;
            (conn.remote_addr, conn.is_tls())
        };

        // Only inspect WebSocket upgrade headers when the request actually carries `Upgrade`
        // AND a WebSocket route matches, avoiding extra radix-tree lookups on regular HTTP traffic.
        if head.has_upgrade && self.router.is_ws_route(&head.method, head.uri.raw()) {
            let (alpn, peer_cert) = match self.slab.get(token) {
                Some(c) => (c.alpn_value(), c.peer_cert_subject()),
                None => return DriveAction::Wait,
            };
            let mut ws_req = Request::new(
                head.method.clone(),
                head.uri.clone(),
                head.version,
                head.headers.clone(),
            );
            ws_req.set_remote_addr(remote_addr);
            ws_req.set_tls_info_alpn(is_tls, alpn);
            ws_req.set_peer_cert_subject(peer_cert);

            match self.router.prepare_ws(&mut ws_req) {
                WsPrecheck::Upgrade {
                    accept_key,
                    accept,
                    deflate,
                } => {
                    if head.framing != Framing::None {
                        return self.queue_protocol_error(token, StatusCode::BAD_REQUEST, true);
                    }
                    return self.complete_ws_upgrade(token, &accept_key, accept, deflate);
                }
                WsPrecheck::Reject(resp) => {
                    return self.encode_and_start_write(token, resp, true);
                }
                WsPrecheck::NotWebSocket => {}
            }
        }

        if head.framing == Framing::None {
            if let Some(conn) = self.slab.get_mut(token) {
                conn.pending_head = Some(head);
            }
            return self.on_body_complete(token, HeaderMap::new());
        }

        let (stream_sink, max_body_override) = if self.router.needs_body_precheck_for(
            &head.method,
            head.uri.path(),
            head.expect_continue,
        ) {
            let (alpn, peer_cert) = match self.slab.get(token) {
                Some(c) => (c.alpn_value(), c.peer_cert_subject()),
                None => return DriveAction::Wait,
            };
            let mut head_req = Request::new(
                head.method.clone(),
                head.uri.clone(),
                head.version,
                head.headers.clone(),
            );
            head_req.set_remote_addr(remote_addr);
            head_req.set_tls_info_alpn(is_tls, alpn);
            head_req.set_peer_cert_subject(peer_cert);

            match self
                .router
                .prepare_body(&mut head_req, head.expect_continue)
            {
                StreamPrecheck::Reject(resp) => {
                    return self.encode_and_start_write(token, resp, true);
                }
                StreamPrecheck::Stream { sink, max_body } => (Some(sink), Some(max_body)),
                StreamPrecheck::Buffered { max_body } => (None, max_body),
            }
        } else {
            (None, None)
        };

        let effective_max = max_body_override.unwrap_or(self.config.limits.max_body_bytes) as u64;
        if let Framing::ContentLength(cl) = head.framing {
            if cl > effective_max {
                return self.queue_protocol_error(token, StatusCode::PAYLOAD_TOO_LARGE, true);
            }
        }

        let (started, emitted_continue) = {
            let Some(conn) = self.slab.get_mut(token) else {
                return DriveAction::Wait;
            };
            let mut emitted_continue = false;
            if head.expect_continue && !conn.has_unread_in() {
                let mut cont = Vec::with_capacity(28);
                conn.codec.write_continue(&mut cont);
                if conn.emit_app_bytes(&cont).is_err() {
                    return DriveAction::CloseNow;
                }
                emitted_continue = true;
            }

            if stream_sink.is_none() {
                if let Framing::ContentLength(cl) = head.framing {
                    conn.body_buf.reserve((cl as usize).min(64 * 1024));
                }
            }
            conn.stream_sink = stream_sink;
            conn.codec.begin_body(head.framing, max_body_override);
            conn.pending_head = Some(head);
            conn.state = ConnState::ReadingBody;
            (
                conn.request_started_at.unwrap_or(self.tick_now),
                emitted_continue,
            )
        };

        let dl = self.clamped_request_deadline(started, self.config.timeouts.read_body_or_write);
        self.timers.schedule(token, TimerKind::BodyOrWrite, dl);

        if emitted_continue {
            let can_write = self
                .slab
                .get(token)
                .is_some_and(|c| !c.send_in_flight && c.has_unsent_out());
            if can_write {
                return DriveAction::WriteOut;
            }
        }

        let has_more = self.slab.get(token).is_some_and(|c| c.has_unread_in());
        if has_more {
            self.pump_input(token)
        } else {
            DriveAction::Wait
        }
    }

    fn complete_ws_upgrade(
        &mut self,
        token: ConnToken,
        accept_key: &str,
        accept: WsAccept,
        deflate: bool,
    ) -> DriveAction {
        let date = self.date_cache.current().to_owned();
        let server_name = self.config.server_name.clone();
        let max_msg = accept
            .max_message_bytes
            .unwrap_or(self.config.limits.max_ws_message_bytes);

        let has_unread = {
            let Some(conn) = self.slab.get_mut(token) else {
                return DriveAction::Wait;
            };
            conn.plain_out.clear();
            write_upgrade_response(
                accept_key,
                accept.subprotocol.as_deref(),
                deflate,
                &date,
                &server_name,
                &mut conn.plain_out,
            );
            let mut plain = std::mem::take(&mut conn.plain_out);
            let emit_res = conn.emit_app_bytes(&plain);
            plain.clear();
            conn.plain_out = plain;
            if emit_res.is_err() {
                return DriveAction::CloseNow;
            }

            let remote = conn.remote_addr;
            let (out_queue, sender) = WsOutQueue::new_pair(deflate);
            out_queue.set_waker(make_worker_waker(&self.slot, WakeKey::WsSend { token }));
            let mut active = ActiveWs {
                handler: accept.handler,
                decoder: WsDecoder::with_deflate(max_msg, deflate),
                subprotocol: accept.subprotocol,
                out_queue,
                sender,
                close_sent: false,
                close_received: false,
                close_notified: false,
            };

            let mut open_frames = Vec::new();
            {
                let mut ws_conn = WsConn::new(
                    remote,
                    active.subprotocol.as_deref(),
                    &active.sender,
                    &mut open_frames,
                    &mut active.close_sent,
                );
                active.handler.on_open(&mut ws_conn);
            }
            if active.close_sent {
                active.out_queue.mark_closed();
            } else if active.out_queue.has_pending() {
                let (drained_close, _) = active
                    .out_queue
                    .drain_into(&mut open_frames, active.close_sent);
                if drained_close {
                    active.close_sent = true;
                }
            }
            if !open_frames.is_empty() && conn.emit_app_bytes(&open_frames).is_err() {
                return DriveAction::CloseNow;
            }

            conn.ws = Some(active);
            conn.state = ConnState::WebSocket;
            conn.keep_alive = true;
            conn.ws_closing = false;
            conn.pending_head = None;
            conn.request_started_at = None;
            conn.has_unread_in()
        };

        if let Some(dur) = self.config.timeouts.websocket_idle {
            self.timers
                .schedule(token, TimerKind::WebSocket, self.tick_now + dur);
        } else {
            self.timers.cancel(token.index());
        }

        if has_unread {
            let action = self.pump_websocket(token);
            if action != DriveAction::Wait {
                return action;
            }
        }

        let can_write = self
            .slab
            .get(token)
            .is_some_and(|c| !c.send_in_flight && c.has_unsent_out());
        if can_write {
            DriveAction::WriteOut
        } else {
            DriveAction::Wait
        }
    }

    /// Zero-copy WebSocket frame decode fast path directly over an incoming socket/pbuf slice.
    fn pump_websocket_direct(&mut self, token: ConnToken, incoming: &[u8]) -> DriveAction {
        let (done_closing, peer_closed) = {
            let Some(conn) = self.slab.get_mut(token) else {
                return DriveAction::Wait;
            };
            let remote = conn.remote_addr;
            let Some(mut ws) = conn.ws.take() else {
                return DriveAction::CloseNow;
            };

            let direct_out = !conn.send_in_flight && (!conn.is_tls() || conn.is_ktls_tx());
            let mut frame_out = if direct_out {
                if conn.out_sent == conn.out_buf.len() {
                    conn.out_buf.clear();
                    conn.out_sent = 0;
                }
                std::mem::take(&mut conn.out_buf)
            } else {
                let mut s = std::mem::take(&mut conn.plain_out);
                s.clear();
                s
            };

            let mut pos = 0usize;
            while pos < incoming.len() && !ws.close_received {
                match ws.decoder.decode(&incoming[pos..]) {
                    WsDecodeResult::NeedMore => break,
                    WsDecodeResult::FragmentConsumed(n) => {
                        pos += n;
                    }
                    WsDecodeResult::ProtocolError { close_code, reason } => {
                        if !ws.close_sent {
                            ws.close_sent = true;
                            encode_close_frame(Some(close_code), reason, &mut frame_out);
                        }
                        ws.close_received = true;
                        if !ws.close_notified {
                            ws.close_notified = true;
                            ws.handler.on_close(Some(close_code), reason);
                        }
                        pos = incoming.len();
                        break;
                    }
                    WsDecodeResult::Event { event, consumed } => {
                        pos += consumed;
                        match event {
                            WsEvent::Text(text) => {
                                let mut ws_conn = WsConn::new(
                                    remote,
                                    ws.subprotocol.as_deref(),
                                    &ws.sender,
                                    &mut frame_out,
                                    &mut ws.close_sent,
                                );
                                ws.handler.on_message(&mut ws_conn, WsMessage::Text(text));
                            }
                            WsEvent::Binary(data) => {
                                let mut ws_conn = WsConn::new(
                                    remote,
                                    ws.subprotocol.as_deref(),
                                    &ws.sender,
                                    &mut frame_out,
                                    &mut ws.close_sent,
                                );
                                ws.handler.on_message(&mut ws_conn, WsMessage::Binary(data));
                            }
                            WsEvent::Ping(payload) => {
                                if !ws.close_sent {
                                    encode_frame(OP_PONG, &payload, &mut frame_out);
                                }
                            }
                            WsEvent::Pong(payload) => {
                                let mut ws_conn = WsConn::new(
                                    remote,
                                    ws.subprotocol.as_deref(),
                                    &ws.sender,
                                    &mut frame_out,
                                    &mut ws.close_sent,
                                );
                                ws.handler.on_pong(&mut ws_conn, &payload);
                            }
                            WsEvent::Close { code, reason } => {
                                ws.close_received = true;
                                if !ws.close_sent {
                                    ws.close_sent = true;
                                    encode_close_frame(code, "", &mut frame_out);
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

            if pos < incoming.len() && !ws.close_received {
                conn.append_in(&incoming[pos..]);
            }

            if ws.close_sent {
                ws.out_queue.mark_closed();
            } else if ws.out_queue.has_pending() {
                let (drained_close, _) = ws.out_queue.drain_into(&mut frame_out, ws.close_sent);
                if drained_close {
                    ws.close_sent = true;
                }
            }
            let done_closing = ws.close_sent && (ws.close_received || conn.peer_closed);
            let peer_closed = conn.peer_closed;
            conn.ws = Some(ws);

            if direct_out {
                conn.out_buf = frame_out;
            } else {
                let res = if !frame_out.is_empty() {
                    conn.emit_app_bytes(&frame_out)
                } else {
                    Ok(())
                };
                frame_out.clear();
                conn.plain_out = frame_out;
                if res.is_err() {
                    conn.notify_ws_close(None, "");
                    return DriveAction::CloseNow;
                }
            }
            (done_closing, peer_closed)
        };

        self.finish_ws_pump(token, done_closing, peer_closed)
    }

    fn pump_websocket(&mut self, token: ConnToken) -> DriveAction {
        let (done_closing, peer_closed) = {
            let Some(conn) = self.slab.get_mut(token) else {
                return DriveAction::Wait;
            };
            let remote = conn.remote_addr;
            let Some(mut ws) = conn.ws.take() else {
                return DriveAction::CloseNow;
            };

            let direct_out = !conn.send_in_flight && (!conn.is_tls() || conn.is_ktls_tx());
            let mut frame_out = if direct_out {
                if conn.out_sent == conn.out_buf.len() {
                    conn.out_buf.clear();
                    conn.out_sent = 0;
                }
                std::mem::take(&mut conn.out_buf)
            } else {
                let mut s = std::mem::take(&mut conn.plain_out);
                s.clear();
                s
            };

            while conn.has_unread_in() && !ws.close_received {
                match ws.decoder.decode(&conn.in_buf[conn.in_pos..]) {
                    WsDecodeResult::NeedMore => break,
                    WsDecodeResult::FragmentConsumed(n) => {
                        conn.consume_in(n);
                    }
                    WsDecodeResult::ProtocolError { close_code, reason } => {
                        if !ws.close_sent {
                            ws.close_sent = true;
                            encode_close_frame(Some(close_code), reason, &mut frame_out);
                        }
                        ws.close_received = true;
                        if !ws.close_notified {
                            ws.close_notified = true;
                            ws.handler.on_close(Some(close_code), reason);
                        }
                        conn.in_buf.clear();
                        conn.in_pos = 0;
                        break;
                    }
                    WsDecodeResult::Event { event, consumed } => {
                        conn.consume_in(consumed);
                        match event {
                            WsEvent::Text(text) => {
                                let mut ws_conn = WsConn::new(
                                    remote,
                                    ws.subprotocol.as_deref(),
                                    &ws.sender,
                                    &mut frame_out,
                                    &mut ws.close_sent,
                                );
                                ws.handler.on_message(&mut ws_conn, WsMessage::Text(text));
                            }
                            WsEvent::Binary(data) => {
                                let mut ws_conn = WsConn::new(
                                    remote,
                                    ws.subprotocol.as_deref(),
                                    &ws.sender,
                                    &mut frame_out,
                                    &mut ws.close_sent,
                                );
                                ws.handler.on_message(&mut ws_conn, WsMessage::Binary(data));
                            }
                            WsEvent::Ping(payload) => {
                                if !ws.close_sent {
                                    encode_frame(OP_PONG, &payload, &mut frame_out);
                                }
                            }
                            WsEvent::Pong(payload) => {
                                let mut ws_conn = WsConn::new(
                                    remote,
                                    ws.subprotocol.as_deref(),
                                    &ws.sender,
                                    &mut frame_out,
                                    &mut ws.close_sent,
                                );
                                ws.handler.on_pong(&mut ws_conn, &payload);
                            }
                            WsEvent::Close { code, reason } => {
                                ws.close_received = true;
                                if !ws.close_sent {
                                    ws.close_sent = true;
                                    encode_close_frame(code, "", &mut frame_out);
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

            if ws.close_sent {
                ws.out_queue.mark_closed();
            } else if ws.out_queue.has_pending() {
                let (drained_close, _) = ws.out_queue.drain_into(&mut frame_out, ws.close_sent);
                if drained_close {
                    ws.close_sent = true;
                }
            }
            let done_closing = ws.close_sent && (ws.close_received || conn.peer_closed);
            let peer_closed = conn.peer_closed;
            conn.ws = Some(ws);

            if direct_out {
                conn.out_buf = frame_out;
            } else {
                let res = if !frame_out.is_empty() {
                    conn.emit_app_bytes(&frame_out)
                } else {
                    Ok(())
                };
                frame_out.clear();
                conn.plain_out = frame_out;
                if res.is_err() {
                    conn.notify_ws_close(None, "");
                    return DriveAction::CloseNow;
                }
            }
            (done_closing, peer_closed)
        };

        self.finish_ws_pump(token, done_closing, peer_closed)
    }

    fn finish_ws_pump(
        &mut self,
        token: ConnToken,
        done_closing: bool,
        peer_closed: bool,
    ) -> DriveAction {
        let Some(conn) = self.slab.get_mut(token) else {
            return DriveAction::Wait;
        };

        if done_closing {
            conn.ws_closing = true;
            conn.keep_alive = false;
            if conn.is_tls() {
                conn.emit_tls_shutdown();
                conn.state = ConnState::TlsClosing;
            }
            let dl = Instant::now() + self.config.timeouts.lingering_close;
            self.timers.schedule(token, TimerKind::LingeringClose, dl);
            if !conn.send_in_flight && conn.has_unsent_out() {
                return DriveAction::WriteOut;
            }
            if !conn.send_in_flight && !conn.has_any_unsent() {
                return self.enter_close_after_flush(token);
            }
            return DriveAction::Wait;
        }

        if let Some(dur) = self.config.timeouts.websocket_idle {
            self.timers
                .schedule(token, TimerKind::WebSocket, self.tick_now + dur);
        }

        let can_write = !conn.send_in_flight && conn.has_unsent_out();
        if can_write {
            return DriveAction::WriteOut;
        }
        if peer_closed {
            conn.notify_ws_close(None, "");
            return DriveAction::CloseNow;
        }
        DriveAction::Wait
    }

    fn drain_ws_out_queue(&mut self, token: ConnToken) -> DriveAction {
        let mut wire = Vec::new();
        let done_closing = {
            let Some(conn) = self.slab.get_mut(token) else {
                return DriveAction::Wait;
            };
            if conn.state != ConnState::WebSocket || conn.ws_closing {
                return DriveAction::Wait;
            }
            let Some(ref mut ws) = conn.ws else {
                return DriveAction::Wait;
            };
            let (drained_close, _) = ws.out_queue.drain_into(&mut wire, ws.close_sent);
            if drained_close {
                ws.close_sent = true;
            }
            let done_closing = ws.close_sent && (ws.close_received || conn.peer_closed);
            if !wire.is_empty() && conn.emit_app_bytes(&wire).is_err() {
                conn.notify_ws_close(None, "");
                return DriveAction::CloseNow;
            }
            done_closing
        };

        let Some(conn) = self.slab.get_mut(token) else {
            return DriveAction::Wait;
        };
        if done_closing {
            conn.ws_closing = true;
            conn.keep_alive = false;
            if conn.is_tls() {
                conn.emit_tls_shutdown();
                conn.state = ConnState::TlsClosing;
            }
            let dl = Instant::now() + self.config.timeouts.lingering_close;
            self.timers.schedule(token, TimerKind::LingeringClose, dl);
            if !conn.send_in_flight && conn.has_unsent_out() {
                return DriveAction::WriteOut;
            }
            if !conn.send_in_flight && !conn.has_any_unsent() {
                return self.enter_close_after_flush(token);
            }
            return DriveAction::Wait;
        }

        if !wire.is_empty() {
            if let Some(dur) = self.config.timeouts.websocket_idle {
                self.timers
                    .schedule(token, TimerKind::WebSocket, Instant::now() + dur);
            }
        }
        if !conn.send_in_flight && conn.has_unsent_out() {
            DriveAction::WriteOut
        } else {
            DriveAction::Wait
        }
    }

    fn pump_h2(&mut self, token: ConnToken) -> DriveAction {
        let mut h2_wire = Vec::new();
        let slot = Arc::clone(&self.slot);
        let feed_date = self.date_cache.current().to_owned();
        let feed_res = {
            let Some(conn) = self.slab.get_mut(token) else {
                return DriveAction::Wait;
            };
            let Some(mut h2) = conn.h2.take() else {
                return DriveAction::CloseNow;
            };
            let mut mk = |sid| {
                make_worker_waker(
                    &slot,
                    WakeKey::LiveStream {
                        token,
                        stream_id: Some(sid),
                    },
                )
            };
            let router = Arc::clone(&self.router);
            let router_ws = Arc::clone(&self.router);
            let mut prep = |req: &mut Request| router.prepare_body(req, false);
            let mut prep_ws = |req: &mut Request| router_ws.prepare_h2_ws(req);
            let res = h2.feed_with_all_hooks(
                conn.unread_in(),
                &mut h2_wire,
                &mut mk,
                &mut prep,
                &mut prep_ws,
                &feed_date,
            );
            conn.consume_in(res.consumed);
            conn.h2 = Some(h2);
            if !h2_wire.is_empty() && conn.emit_app_bytes(&h2_wire).is_err() {
                return DriveAction::CloseNow;
            }
            res
        };

        for reset_sid in feed_res.reset_streams {
            self.async_tasks.remove(&(token, Some(reset_sid)));
        }

        if !feed_res.ready_responses.is_empty() {
            let date = self.date_cache.current().to_owned();
            for imm in feed_res.ready_responses {
                let still_active = self
                    .slab
                    .get(token)
                    .and_then(|c| c.h2.as_ref())
                    .is_some_and(|h2| h2.is_stream_active(imm.stream_id));
                if !still_active {
                    continue;
                }
                let immediate_resp = match imm.outcome {
                    crate::routing::BodySinkFinish::Ready(r) => Some(r),
                    crate::routing::BodySinkFinish::Async(fut) => {
                        self.poll_new_async_task(token, Some(imm.stream_id), fut)
                    }
                };
                let Some(resp) = immediate_resp else {
                    continue;
                };
                h2_wire.clear();
                let Some(conn) = self.slab.get_mut(token) else {
                    return DriveAction::Wait;
                };
                if let Some(ref mut h2) = conn.h2 {
                    let mut mk = |s| {
                        make_worker_waker(
                            &slot,
                            WakeKey::LiveStream {
                                token,
                                stream_id: Some(s),
                            },
                        )
                    };
                    h2.enqueue_response_with_waker(
                        imm.stream_id,
                        resp,
                        &date,
                        &mut h2_wire,
                        &mut mk,
                    );
                }
                if !h2_wire.is_empty() && conn.emit_app_bytes(&h2_wire).is_err() {
                    return DriveAction::CloseNow;
                }
            }
        }

        if !feed_res.close_after_flush && !feed_res.ready_requests.is_empty() {
            let date = self.date_cache.current().to_owned();
            for ready in feed_res.ready_requests {
                let sid = ready.stream_id;
                // MadeYouReset: never run a handler for a stream that was reset in this same read.
                let still_active = self
                    .slab
                    .get(token)
                    .and_then(|c| c.h2.as_ref())
                    .is_some_and(|h2| h2.is_stream_active(sid));
                if !still_active {
                    continue;
                }
                let req = ready.request;
                let immediate_resp = match self.router.resolve_ref(&req) {
                    ResolvedRouteRef::Inline { handler, params } => {
                        Some(run_catching_panic(|| {
                            self.router.execute_handler(req, handler, params)
                        }))
                    }
                    ResolvedRouteRef::BuiltIn(resp) => Some(run_catching_panic(|| {
                        self.router.execute_builtin(req, resp)
                    })),
                    ResolvedRouteRef::Blocking { handler, params } => {
                        if self.offload.submit(
                            token,
                            Some(sid),
                            req,
                            params,
                            handler,
                            Arc::clone(&self.router),
                            Arc::clone(&self.slot),
                        ) {
                            None
                        } else {
                            Some(Response::error_text(StatusCode::SERVICE_UNAVAILABLE))
                        }
                    }
                    ResolvedRouteRef::Async { handler, params } => {
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            self.router.execute_async(req, handler, params)
                        })) {
                            Ok(fut) => self.poll_new_async_task(token, Some(sid), fut),
                            Err(payload) => {
                                log_handler_panic(payload.as_ref());
                                Some(Response::internal_error())
                            }
                        }
                    }
                    ResolvedRouteRef::FastProxy {
                        handler, params, ..
                    } => {
                        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            self.router.execute_async(req, Arc::clone(handler), params)
                        })) {
                            Ok(fut) => self.poll_new_async_task(token, Some(sid), fut),
                            Err(payload) => {
                                log_handler_panic(payload.as_ref());
                                Some(Response::internal_error())
                            }
                        }
                    }
                };
                if let Some(resp) = immediate_resp {
                    h2_wire.clear();
                    let Some(conn) = self.slab.get_mut(token) else {
                        return DriveAction::Wait;
                    };
                    if let Some(ref mut h2) = conn.h2 {
                        let mut mk = |s| {
                            make_worker_waker(
                                &slot,
                                WakeKey::LiveStream {
                                    token,
                                    stream_id: Some(s),
                                },
                            )
                        };
                        h2.enqueue_response_with_waker(sid, resp, &date, &mut h2_wire, &mut mk);
                    }
                    if !h2_wire.is_empty() && conn.emit_app_bytes(&h2_wire).is_err() {
                        return DriveAction::CloseNow;
                    }
                }
            }
        }

        let Some(conn) = self.slab.get_mut(token) else {
            return DriveAction::Wait;
        };
        let (is_closing, active_streams, has_live) = match conn.h2.as_ref() {
            Some(h2) => (
                feed_res.close_after_flush || h2.is_closing(),
                h2.active_stream_count(),
                h2.has_live_streams(),
            ),
            None => return DriveAction::CloseNow,
        };

        if is_closing {
            conn.h2_closing = true;
            conn.keep_alive = false;
            if conn.is_tls() {
                conn.emit_tls_shutdown();
                conn.state = ConnState::TlsClosing;
            }
            let dl = Instant::now() + self.config.timeouts.lingering_close;
            self.timers.schedule(token, TimerKind::LingeringClose, dl);
            if !conn.send_in_flight && conn.has_unsent_out() {
                return DriveAction::WriteOut;
            }
            if !conn.send_in_flight && !conn.has_any_unsent() {
                return self.enter_close_after_flush(token);
            }
            return DriveAction::Wait;
        }

        let can_write = !conn.send_in_flight && conn.has_unsent_out();
        self.schedule_h2_timer(token, active_streams, has_live);

        if can_write {
            DriveAction::WriteOut
        } else {
            DriveAction::Wait
        }
    }

    /// Polls a freshly created async handler once immediately; returns `Some(Response)` on the
    /// synchronous fast path or parks it in `self.async_tasks` if it yields `Poll::Pending`.
    fn poll_new_async_task(
        &mut self,
        token: ConnToken,
        stream_id: Option<u32>,
        mut fut: BoxFuture<'static, Response>,
    ) -> Option<Response> {
        let waker = make_worker_waker(&self.slot, WakeKey::AsyncTask { token, stream_id });
        let mut cx = Context::from_waker(&waker);
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fut.as_mut().poll(&mut cx)))
        {
            Ok(Poll::Ready(resp)) => Some(resp),
            Ok(Poll::Pending) => {
                self.async_tasks.insert((token, stream_id), fut);
                None
            }
            Err(payload) => {
                log_handler_panic(payload.as_ref());
                Some(Response::internal_error())
            }
        }
    }

    fn on_wake(&mut self, key: WakeKey) -> (ConnToken, DriveAction) {
        match key {
            WakeKey::AsyncTask { token, stream_id } => {
                let Some(mut fut) = self.async_tasks.remove(&(token, stream_id)) else {
                    return (token, DriveAction::Wait);
                };
                let valid = match self.slab.get(token) {
                    Some(c) if stream_id.is_none() => c.state == ConnState::AsyncPending,
                    Some(c) => c.state == ConnState::Http2,
                    None => false,
                };
                if !valid {
                    return (token, DriveAction::Wait);
                }
                let waker = make_worker_waker(&self.slot, key);
                let mut cx = Context::from_waker(&waker);
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    fut.as_mut().poll(&mut cx)
                })) {
                    Ok(Poll::Pending) => {
                        self.async_tasks.insert((token, stream_id), fut);
                        (token, DriveAction::Wait)
                    }
                    Ok(Poll::Ready(resp)) => (
                        token,
                        self.complete_deferred_response(token, stream_id, resp),
                    ),
                    Err(payload) => {
                        log_handler_panic(payload.as_ref());
                        (
                            token,
                            self.complete_deferred_response(
                                token,
                                stream_id,
                                Response::internal_error(),
                            ),
                        )
                    }
                }
            }
            WakeKey::LiveStream {
                token,
                stream_id: None,
            } => {
                let ready = self.slab.get(token).is_some_and(|c| {
                    c.state == ConnState::Writing
                        && !c.send_in_flight
                        && !c.has_unsent_out()
                        && matches!(c.payload, ResponsePayload::Stream { .. })
                });
                if !ready {
                    return (token, DriveAction::Wait);
                }
                (token, self.pump_http1_stream(token))
            }
            WakeKey::LiveStream {
                token,
                stream_id: Some(sid),
            } => {
                let slot = Arc::clone(&self.slot);
                let (can_write, active, has_live) = {
                    let Some(conn) = self.slab.get_mut(token) else {
                        return (token, DriveAction::Wait);
                    };
                    if conn.state != ConnState::Http2 {
                        return (token, DriveAction::Wait);
                    }
                    let can_flush_now = !conn.send_in_flight && !conn.has_unsent_out();
                    let mut h2_wire = Vec::new();
                    let (active, has_live) = {
                        let Some(ref mut h2) = conn.h2 else {
                            return (token, DriveAction::Wait);
                        };
                        h2.wake_stream(sid);
                        if can_flush_now {
                            let mut mk = |s| {
                                make_worker_waker(
                                    &slot,
                                    WakeKey::LiveStream {
                                        token,
                                        stream_id: Some(s),
                                    },
                                )
                            };
                            h2.flush_outbound_with_waker(&mut h2_wire, &mut mk);
                        }
                        (h2.active_stream_count(), h2.has_live_streams())
                    };
                    if !h2_wire.is_empty() && conn.emit_app_bytes(&h2_wire).is_err() {
                        return (token, DriveAction::CloseNow);
                    }
                    (
                        !conn.send_in_flight && conn.has_unsent_out(),
                        active,
                        has_live,
                    )
                };
                self.schedule_h2_timer(token, active, has_live);
                let action = if can_write {
                    DriveAction::WriteOut
                } else {
                    DriveAction::Wait
                };
                (token, action)
            }
            WakeKey::WsSend { token } => (token, self.drain_ws_out_queue(token)),
        }
    }

    fn complete_deferred_response(
        &mut self,
        token: ConnToken,
        stream_id: Option<u32>,
        response: Response,
    ) -> DriveAction {
        if let Some(sid) = stream_id {
            let date = self.date_cache.current().to_owned();
            let slot = Arc::clone(&self.slot);
            let (can_write, active, has_live) = {
                let Some(conn) = self.slab.get_mut(token) else {
                    return DriveAction::Wait;
                };
                if conn.state != ConnState::Http2 {
                    return DriveAction::Wait;
                }
                let mut h2_wire = Vec::new();
                let (active, has_live) = if let Some(ref mut h2) = conn.h2 {
                    let mut mk = |s| {
                        make_worker_waker(
                            &slot,
                            WakeKey::LiveStream {
                                token,
                                stream_id: Some(s),
                            },
                        )
                    };
                    h2.enqueue_response_with_waker(sid, response, &date, &mut h2_wire, &mut mk);
                    (h2.active_stream_count(), h2.has_live_streams())
                } else {
                    return DriveAction::Wait;
                };
                if !h2_wire.is_empty() && conn.emit_app_bytes(&h2_wire).is_err() {
                    return DriveAction::CloseNow;
                }
                (
                    !conn.send_in_flight && conn.has_unsent_out(),
                    active,
                    has_live,
                )
            };
            self.schedule_h2_timer(token, active, has_live);
            return if can_write {
                DriveAction::WriteOut
            } else {
                DriveAction::Wait
            };
        }

        let Some(conn) = self.slab.get(token) else {
            return DriveAction::Wait;
        };
        if !matches!(conn.state, ConnState::Offloaded | ConnState::AsyncPending) {
            return DriveAction::Wait;
        }
        self.encode_and_start_write(token, response, false)
    }

    fn on_body_complete(&mut self, token: ConnToken, trailers: HeaderMap) -> DriveAction {
        let built = {
            let Some(conn) = self.slab.get_mut(token) else {
                return DriveAction::Wait;
            };
            let Some(head) = conn.pending_head.take() else {
                return self.queue_protocol_error(token, StatusCode::BAD_REQUEST, true);
            };
            let body = std::mem::take(&mut conn.body_buf);
            let is_tls = conn.is_tls();
            let alpn = conn.alpn_value();
            let peer_cert = conn.peer_cert_subject();
            let mut req = conn.codec.build_request(head, body, trailers);
            if let Some(ref mut r) = req {
                r.set_remote_addr(conn.remote_addr);
                r.set_tls_info_alpn(is_tls, alpn);
                r.set_peer_cert_subject(peer_cert);
            }
            req
        };

        let Some(req) = built else {
            return self.queue_protocol_error(token, StatusCode::BAD_REQUEST, true);
        };

        match self.router.resolve_ref(&req) {
            ResolvedRouteRef::Inline { handler, params } => {
                let response =
                    run_catching_panic(|| self.router.execute_handler(req, handler, params));
                self.encode_and_start_write(token, response, false)
            }
            ResolvedRouteRef::BuiltIn(resp) => {
                let response = run_catching_panic(|| self.router.execute_builtin(req, resp));
                self.encode_and_start_write(token, response, false)
            }
            ResolvedRouteRef::Blocking { handler, params } => {
                if self.offload.submit(
                    token,
                    None,
                    req,
                    params,
                    handler,
                    Arc::clone(&self.router),
                    Arc::clone(&self.slot),
                ) {
                    if let Some(conn) = self.slab.get_mut(token) {
                        conn.state = ConnState::Offloaded;
                        self.timers.cancel(token.index());
                    }
                    DriveAction::Wait
                } else {
                    let resp =
                        Response::error_text(StatusCode::SERVICE_UNAVAILABLE).close_connection();
                    self.encode_and_start_write(token, resp, true)
                }
            }
            ResolvedRouteRef::Async { handler, params } => {
                let fut = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.router.execute_async(req, handler, params)
                })) {
                    Ok(f) => f,
                    Err(payload) => {
                        log_handler_panic(payload.as_ref());
                        return self.encode_and_start_write(
                            token,
                            Response::internal_error(),
                            false,
                        );
                    }
                };
                match self.poll_new_async_task(token, None, fut) {
                    Some(resp) => self.encode_and_start_write(token, resp, false),
                    None => {
                        if let Some(conn) = self.slab.get_mut(token) {
                            conn.state = ConnState::AsyncPending;
                            self.timers.cancel(token.index());
                        }
                        DriveAction::Wait
                    }
                }
            }
            ResolvedRouteRef::FastProxy {
                proxy,
                handler,
                params,
            } => {
                #[cfg(target_os = "linux")]
                {
                    let can_fast = self.use_uring_fast_proxy
                        && self.slab.get(token).is_some_and(|c| {
                            c.active_version == crate::http::Version::Http11 && !c.has_unsent_out()
                        });
                    if can_fast {
                        let mut active = self
                            .proxy_freelist
                            .pop()
                            .unwrap_or_else(|| Box::new(ActiveProxy::new_empty()));
                        if let Some(plan) = proxy.prepare_fast_http1(&req, &mut active.req_wire) {
                            let timeout = plan.timeout;
                            active.configure(plan);
                            if let Some(conn) = self.slab.get_mut(token) {
                                conn.proxy = Some(active);
                                conn.state = ConnState::Proxying;
                                let dl = self.tick_now + timeout;
                                self.timers.schedule(token, TimerKind::BodyOrWrite, dl);
                                return DriveAction::StartProxy;
                            }
                            self.recycle_proxy(active);
                            return DriveAction::Wait;
                        }
                        if self.proxy_freelist.len() < 128 {
                            active.reset_for_recycle();
                            self.proxy_freelist.push(active);
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                let _ = proxy;

                let fut = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.router.execute_async(req, Arc::clone(handler), params)
                })) {
                    Ok(f) => f,
                    Err(payload) => {
                        log_handler_panic(payload.as_ref());
                        return self.encode_and_start_write(
                            token,
                            Response::internal_error(),
                            false,
                        );
                    }
                };
                match self.poll_new_async_task(token, None, fut) {
                    Some(resp) => self.encode_and_start_write(token, resp, false),
                    None => {
                        if let Some(conn) = self.slab.get_mut(token) {
                            conn.state = ConnState::AsyncPending;
                            self.timers.cancel(token.index());
                        }
                        DriveAction::Wait
                    }
                }
            }
        }
    }

    fn on_offload_done(&mut self, done: OffloadDone) -> DriveAction {
        self.complete_deferred_response(done.token, done.stream_id, done.response)
    }

    fn queue_protocol_error(
        &mut self,
        token: ConnToken,
        status: StatusCode,
        force_close: bool,
    ) -> DriveAction {
        let resp = if force_close {
            Response::error_text(status).close_connection()
        } else {
            Response::error_text(status)
        };
        self.encode_and_start_write(token, resp, force_close)
    }

    fn encode_and_start_write(
        &mut self,
        token: ConnToken,
        response: Response,
        force_close: bool,
    ) -> DriveAction {
        let draining = self.slot.state.load(Ordering::Acquire) == WORKER_DRAINING;
        let wants_rebalance = {
            let Some(conn) = self.slab.get(token) else {
                return DriveAction::Wait;
            };
            // Only shed keep-alive when no pipelined request sits buffered behind this one,
            // and rate-limit shedding to at most one connection per 200ms per worker so
            // transient accept bursts never trigger mass TLS re-handshakes.
            !conn.has_unread_in()
                && self
                    .last_rebalance_shed
                    .is_none_or(|t| t.elapsed() >= std::time::Duration::from_millis(200))
                && self.pool.wants_close(&self.slot)
        };
        if wants_rebalance {
            self.last_rebalance_shed = Some(Instant::now());
        }

        let date = self.date_cache.cached_str();
        let server_name = self.config.server_name.as_str();

        let Some(conn) = self.slab.get_mut(token) else {
            return DriveAction::Wait;
        };
        if conn.state == ConnState::Closing {
            return DriveAction::Wait;
        }

        let keep_alive = !force_close
            && !draining
            && !conn.peer_closed
            && !wants_rebalance
            && conn.active_keep_alive;

        // On Linux, lazily upgrade a `FastTls13` TX stream to kernel TLS (`SOL_TLS` `TLS_TX`)
        // right before sending a `Body::File` so `sendfile(2)` streams straight from pagecache
        // while keeping `FastTls13` OpenSSL `EVP_CIPHER_CTX` hardware-accelerated AEAD for all
        // non-file traffic.
        #[cfg(target_os = "linux")]
        if matches!(response.body(), crate::http::Body::File(_)) && conn.is_fast_tls_tx() {
            let _ = conn.try_enable_lazy_ktls_tx();
        }

        let ctx = EncodeContext {
            req_version: conn.active_version,
            req_method: &conn.active_method,
            keep_alive,
            echo_keep_alive: conn.active_echo_keep_alive && keep_alive,
            date,
            server_name,
        };

        let slot = &self.slot;
        let encoded = if conn.is_tls() && !conn.is_ktls_tx() {
            conn.plain_out.clear();
            let mut encoded = conn
                .codec
                .encode_response(&ctx, response, &mut conn.plain_out);
            if let ResponsePayload::Stream {
                ref mut stream,
                chunked,
            } = encoded.payload
            {
                let waker = conn.live_stream_waker.take().unwrap_or_else(|| {
                    make_worker_waker(
                        slot,
                        WakeKey::LiveStream {
                            token,
                            stream_id: None,
                        },
                    )
                });
                let mut plain = std::mem::take(&mut conn.plain_out);
                let mut total_emitted = 0usize;
                let mut done = false;
                if conn.is_fast_tls_tx() {
                    // Direct zero-copy TLS 1.3 scattered encryption packing FULL 16 KiB TLS 1.3
                    // records: small chunks coalesce in `plain`, and whenever adding a `poll_chunk_ref`
                    // slice crosses 16,384 bytes we emit an exact 16 KiB record directly from
                    // `&plain` + `chunk` via `emit_app_slices` (zero copy of the crossing slice!).
                    const REC_MAX: usize = 16 * 1024;
                    let mut hex_hdr = [0u8; 20];
                    while total_emitted < STREAM_COALESCE_BYTES {
                        if let Some(ref_poll) = stream.poll_chunk_ref(&waker) {
                            match ref_poll {
                                StreamRefPoll::Ready(chunk) => {
                                    if chunk.is_empty() {
                                        continue;
                                    }
                                    if chunked {
                                        let hlen = format_chunk_hex_hdr(chunk.len(), &mut hex_hdr);
                                        let wire_len = hlen + chunk.len() + 2;
                                        if plain.len() + wire_len < REC_MAX {
                                            plain.extend_from_slice(&hex_hdr[..hlen]);
                                            plain.extend_from_slice(chunk);
                                            plain.extend_from_slice(b"\r\n");
                                        } else {
                                            // Emit exact 16 KiB record(s) directly from `&plain` + `chunk`
                                            // and carry only the small tail (< 16 KiB) in `plain`.
                                            let rem_space = REC_MAX - plain.len();
                                            if rem_space > hlen {
                                                let head_take = (rem_space - hlen).min(chunk.len());
                                                let slices: [&[u8]; 3] =
                                                    [&plain, &hex_hdr[..hlen], &chunk[..head_take]];
                                                let res = conn.emit_app_slices(&slices);
                                                total_emitted += plain.len() + hlen + head_take;
                                                plain.clear();
                                                if res.is_err() {
                                                    conn.plain_out = plain;
                                                    conn.live_stream_waker = Some(waker);
                                                    return DriveAction::CloseNow;
                                                }
                                                let mut tail = &chunk[head_take..];
                                                while tail.len() >= REC_MAX {
                                                    let res =
                                                        conn.emit_app_slices(&[&tail[..REC_MAX]]);
                                                    total_emitted += REC_MAX;
                                                    if res.is_err() {
                                                        conn.plain_out = plain;
                                                        conn.live_stream_waker = Some(waker);
                                                        return DriveAction::CloseNow;
                                                    }
                                                    tail = &tail[REC_MAX..];
                                                }
                                                plain.extend_from_slice(tail);
                                                plain.extend_from_slice(b"\r\n");
                                            } else {
                                                let res = conn.emit_app_slices(&[
                                                    &plain,
                                                    &hex_hdr[..hlen],
                                                    chunk,
                                                    b"\r\n",
                                                ]);
                                                total_emitted += plain.len() + wire_len;
                                                plain.clear();
                                                if res.is_err() {
                                                    conn.plain_out = plain;
                                                    conn.live_stream_waker = Some(waker);
                                                    return DriveAction::CloseNow;
                                                }
                                            }
                                        }
                                    } else if plain.len() + chunk.len() < REC_MAX {
                                        plain.extend_from_slice(chunk);
                                    } else {
                                        let head_take = (REC_MAX - plain.len()).min(chunk.len());
                                        let res =
                                            conn.emit_app_slices(&[&plain, &chunk[..head_take]]);
                                        total_emitted += plain.len() + head_take;
                                        plain.clear();
                                        if res.is_err() {
                                            conn.plain_out = plain;
                                            conn.live_stream_waker = Some(waker);
                                            return DriveAction::CloseNow;
                                        }
                                        let mut tail = &chunk[head_take..];
                                        while tail.len() >= REC_MAX {
                                            let res = conn.emit_app_slices(&[&tail[..REC_MAX]]);
                                            total_emitted += REC_MAX;
                                            if res.is_err() {
                                                conn.plain_out = plain;
                                                conn.live_stream_waker = Some(waker);
                                                return DriveAction::CloseNow;
                                            }
                                            tail = &tail[REC_MAX..];
                                        }
                                        plain.extend_from_slice(tail);
                                    }
                                    continue;
                                }
                                StreamRefPoll::Pending => break,
                                StreamRefPoll::Done => {
                                    let trailers = stream.trailers();
                                    conn.codec.encode_stream_end(
                                        chunked,
                                        trailers.as_ref(),
                                        &mut plain,
                                    );
                                    done = true;
                                    break;
                                }
                            }
                        }
                        match stream.poll_chunk(&waker) {
                            StreamPoll::Ready(chunk) => {
                                if !chunk.is_empty() {
                                    conn.codec.encode_stream_chunk(&chunk, chunked, &mut plain);
                                    if plain.len() >= REC_MAX {
                                        total_emitted += plain.len();
                                        let res = conn.emit_app_bytes(&plain);
                                        plain.clear();
                                        if res.is_err() {
                                            conn.plain_out = plain;
                                            conn.live_stream_waker = Some(waker);
                                            return DriveAction::CloseNow;
                                        }
                                    }
                                }
                            }
                            StreamPoll::Pending => break,
                            StreamPoll::Done => {
                                let trailers = stream.trailers();
                                conn.codec.encode_stream_end(
                                    chunked,
                                    trailers.as_ref(),
                                    &mut plain,
                                );
                                done = true;
                                break;
                            }
                        }
                    }
                    if !plain.is_empty() {
                        let res = conn.emit_app_bytes(&plain);
                        plain.clear();
                        if res.is_err() {
                            conn.plain_out = plain;
                            conn.live_stream_waker = Some(waker);
                            return DriveAction::CloseNow;
                        }
                    }
                } else {
                    while total_emitted < STREAM_COALESCE_BYTES {
                        let (fin, pend) = drain_stream_into_buf_status(
                            stream.as_mut(),
                            &waker,
                            conn.codec.as_ref(),
                            chunked,
                            &mut plain,
                            16 * 1024,
                        );
                        if !plain.is_empty() {
                            total_emitted += plain.len();
                            let res = conn.emit_app_bytes(&plain);
                            plain.clear();
                            if res.is_err() {
                                conn.plain_out = plain;
                                conn.live_stream_waker = Some(waker);
                                return DriveAction::CloseNow;
                            }
                        }
                        if fin {
                            done = true;
                            break;
                        }
                        if pend {
                            break;
                        }
                    }
                }
                conn.plain_out = plain;
                conn.live_stream_waker = Some(waker);
                if done {
                    encoded.payload = ResponsePayload::None;
                }
            } else if let ResponsePayload::File(ref mut fb) = encoded.payload {
                // Coalesce the first chunk (up to `FILE_CHUNK_BYTES`) with HTTP headers into one
                // TLS write + `io_uring SEND`, eliminating an extra round-trip on static files.
                let to_read = (fb.length as usize).min(FILE_CHUNK_BYTES);
                if to_read > 0 {
                    conn.plain_out.reserve(to_read);
                    let old_len = conn.plain_out.len();
                    conn.plain_out.resize(old_len + to_read, 0);
                    let read_n = loop {
                        match fb
                            .file
                            .read_at(&mut conn.plain_out[old_len..old_len + to_read], fb.offset)
                        {
                            Ok(n) => break n,
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(_) => return DriveAction::CloseNow,
                        }
                    };
                    conn.plain_out.truncate(old_len + read_n);
                    fb.offset += read_n as u64;
                    fb.length -= read_n as u64;
                    if fb.length == 0 {
                        encoded.payload = ResponsePayload::None;
                    }
                } else {
                    encoded.payload = ResponsePayload::None;
                }
            }
            let mut plain = std::mem::take(&mut conn.plain_out);
            let res = conn.emit_app_bytes(&plain);
            plain.clear();
            conn.plain_out = plain;
            if res.is_err() {
                return DriveAction::CloseNow;
            }
            encoded
        } else if conn.send_in_flight {
            conn.codec
                .encode_response(&ctx, response, &mut conn.pending_out)
        } else {
            if conn.out_sent == conn.out_buf.len() {
                conn.out_buf.clear();
                conn.out_sent = 0;
            }
            let mut encoded = conn
                .codec
                .encode_response(&ctx, response, &mut conn.out_buf);
            if let ResponsePayload::Stream {
                ref mut stream,
                chunked,
            } = encoded.payload
            {
                let waker = conn.live_stream_waker.get_or_insert_with(|| {
                    make_worker_waker(
                        slot,
                        WakeKey::LiveStream {
                            token,
                            stream_id: None,
                        },
                    )
                });
                let done = drain_stream_into_buf(
                    stream.as_mut(),
                    waker,
                    conn.codec.as_ref(),
                    chunked,
                    &mut conn.out_buf,
                    STREAM_COALESCE_BYTES,
                );
                if done {
                    encoded.payload = ResponsePayload::None;
                }
            }
            encoded
        };

        conn.keep_alive = encoded.keep_alive;
        conn.payload = encoded.payload;
        conn.state = ConnState::Writing;

        if conn.send_in_flight {
            let dl = self.tick_now + self.config.timeouts.read_body_or_write;
            self.timers.schedule(token, TimerKind::BodyOrWrite, dl);
            return DriveAction::Wait;
        }
        if conn.has_unsent_out() {
            // Batch consecutive pipelined HTTP/1.1 responses already buffered in `in_buf`
            // into `out_buf` so an entire pipeline (e.g. 16 requests) flushes in one send.
            if matches!(conn.payload, ResponsePayload::None)
                && conn.keep_alive
                && !conn.corked
                && !conn.peer_closed
                && conn.has_unread_in()
                && conn.out_buf.len() < 32 * 1024
                && conn.pipelined_batch < 64
            {
                conn.reset_for_pipelined_request();
                let next = self.pump_input(token);
                return match next {
                    DriveAction::Wait => {
                        if self.slab.get(token).is_some_and(|c| c.has_unsent_out()) {
                            let dl = self.tick_now + self.config.timeouts.read_body_or_write;
                            self.timers.schedule(token, TimerKind::BodyOrWrite, dl);
                            DriveAction::WriteOut
                        } else {
                            DriveAction::Wait
                        }
                    }
                    other => other,
                };
            }
            let dl = self.tick_now + self.config.timeouts.read_body_or_write;
            self.timers.schedule(token, TimerKind::BodyOrWrite, dl);
            DriveAction::WriteOut
        } else if matches!(conn.payload, ResponsePayload::File(_)) {
            let dl = self.tick_now + self.config.timeouts.read_body_or_write;
            self.timers.schedule(token, TimerKind::BodyOrWrite, dl);
            if conn.can_use_sendfile() {
                return DriveAction::WriteFile;
            }
            self.pump_buffered_file_chunk(token)
        } else {
            self.finish_response(token)
        }
    }

    /// Reads the next 64 KiB chunk of a `ResponsePayload::File` (used for TLS on Linux and all files on macOS).
    fn pump_buffered_file_chunk(&mut self, token: ConnToken) -> DriveAction {
        if self.tls_file_buf.is_empty() {
            self.tls_file_buf.resize(FILE_CHUNK_BYTES, 0);
        }
        let Some(conn) = self.slab.get_mut(token) else {
            return DriveAction::Wait;
        };
        let ResponsePayload::File(ref mut fb) = conn.payload else {
            return self.finish_response(token);
        };
        if fb.length == 0 {
            conn.payload = ResponsePayload::None;
            return self.finish_response(token);
        }

        let to_read = (fb.length as usize).min(self.tls_file_buf.len());
        let read_n = loop {
            match fb
                .file
                .read_at(&mut self.tls_file_buf[..to_read], fb.offset)
            {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return DriveAction::CloseNow,
            }
        };
        if read_n == 0 {
            return DriveAction::CloseNow;
        }
        fb.offset += read_n as u64;
        fb.length -= read_n as u64;
        if fb.length == 0 {
            conn.payload = ResponsePayload::None;
        }

        if conn.emit_app_bytes(&self.tls_file_buf[..read_n]).is_err() {
            return DriveAction::CloseNow;
        }

        let dl = self.tick_now + self.config.timeouts.read_body_or_write;
        self.timers.schedule(token, TimerKind::BodyOrWrite, dl);
        DriveAction::WriteOut
    }

    /// Called once `conn.out_buf` has been fully transmitted. Promotes staged `pending_out` first,
    /// then pulls next stream/file chunk or advances the connection state machine.
    fn on_out_buf_drained(&mut self, token: ConnToken) -> DriveAction {
        let Some(conn) = self.slab.get_mut(token) else {
            return DriveAction::Wait;
        };
        if conn.state == ConnState::Closing {
            return DriveAction::CloseNow;
        }
        conn.out_buf.clear();
        conn.out_sent = 0;
        conn.pipelined_batch = 0;

        if !conn.pending_out.is_empty() {
            std::mem::swap(&mut conn.out_buf, &mut conn.pending_out);
            let dl = Instant::now() + self.config.timeouts.read_body_or_write;
            self.timers.schedule(token, TimerKind::BodyOrWrite, dl);
            return DriveAction::WriteOut;
        }

        match conn.state {
            ConnState::ProxyHeader | ConnState::TlsHandshake => DriveAction::Wait,
            ConnState::ReadingHead | ConnState::ReadingBody => {
                if conn.has_unread_in() {
                    self.pump_input(token)
                } else {
                    DriveAction::Wait
                }
            }
            ConnState::WebSocket => {
                if conn.ws_closing {
                    self.enter_close_after_flush(token)
                } else if conn.peer_closed {
                    conn.notify_ws_close(None, "");
                    DriveAction::CloseNow
                } else if conn.ws.as_ref().is_some_and(|w| w.out_queue.has_pending()) {
                    self.drain_ws_out_queue(token)
                } else {
                    DriveAction::Wait
                }
            }
            ConnState::Http2 => {
                let slot = Arc::clone(&self.slot);
                let mut h2_wire = Vec::new();
                let (has_more_data, is_closing, active_streams, has_live) =
                    if let Some(ref mut h2) = conn.h2 {
                        if h2.has_pending_outbound() {
                            let mut mk = |s| {
                                make_worker_waker(
                                    &slot,
                                    WakeKey::LiveStream {
                                        token,
                                        stream_id: Some(s),
                                    },
                                )
                            };
                            h2.flush_outbound_with_waker(&mut h2_wire, &mut mk);
                        }
                        (
                            !h2_wire.is_empty(),
                            conn.h2_closing || h2.is_closing(),
                            h2.active_stream_count(),
                            h2.has_live_streams(),
                        )
                    } else {
                        return DriveAction::CloseNow;
                    };
                if has_more_data {
                    if conn.emit_app_bytes(&h2_wire).is_err() {
                        return DriveAction::CloseNow;
                    }
                    let dl = Instant::now() + self.config.timeouts.read_body_or_write;
                    self.timers.schedule(token, TimerKind::BodyOrWrite, dl);
                    return DriveAction::WriteOut;
                }
                if is_closing {
                    if conn.is_tls() {
                        conn.emit_tls_shutdown();
                        if conn.has_unsent_out() {
                            conn.state = ConnState::TlsClosing;
                            let dl = Instant::now() + self.config.timeouts.lingering_close;
                            self.timers.schedule(token, TimerKind::LingeringClose, dl);
                            return DriveAction::WriteOut;
                        }
                    }
                    return self.enter_close_after_flush(token);
                }
                if conn.peer_closed {
                    return DriveAction::CloseNow;
                }
                self.schedule_h2_timer(token, active_streams, has_live);
                DriveAction::Wait
            }
            ConnState::TlsClosing => {
                conn.emit_tls_shutdown();
                self.enter_close_after_flush(token)
            }
            ConnState::Writing => {
                let can_sendfile = conn.can_use_sendfile();
                match conn.payload {
                    ResponsePayload::None => self.finish_response(token),
                    ResponsePayload::File(_) => {
                        if can_sendfile {
                            return DriveAction::WriteFile;
                        }
                        self.pump_buffered_file_chunk(token)
                    }
                    ResponsePayload::Stream { .. } => self.pump_http1_stream(token),
                }
            }
            #[cfg(target_os = "linux")]
            ConnState::Proxying => {
                if let Some(ref mut p) = conn.proxy {
                    if p.recv_paused_backpressure {
                        p.recv_paused_backpressure = false;
                        return DriveAction::ProxyResumeRecv;
                    }
                }
                DriveAction::Wait
            }
            ConnState::Offloaded
            | ConnState::AsyncPending
            | ConnState::LingeringClose
            | ConnState::Closing => DriveAction::Wait,
        }
    }

    fn pump_http1_stream(&mut self, token: ConnToken) -> DriveAction {
        let slot = &self.slot;
        let (has_unsent, finished, pending) = {
            let Some(conn) = self.slab.get_mut(token) else {
                return DriveAction::Wait;
            };
            let is_tls = conn.is_tls() && !conn.is_ktls_tx();
            let waker = conn.live_stream_waker.get_or_insert_with(|| {
                make_worker_waker(
                    slot,
                    WakeKey::LiveStream {
                        token,
                        stream_id: None,
                    },
                )
            });
            let ResponsePayload::Stream {
                ref mut stream,
                chunked,
            } = conn.payload
            else {
                return self.finish_response(token);
            };
            let is_chunked = chunked;
            let (finished, pending) = if is_tls {
                conn.plain_out.clear();
                let (fin, pend) = drain_stream_into_buf_status(
                    stream.as_mut(),
                    waker,
                    conn.codec.as_ref(),
                    is_chunked,
                    &mut conn.plain_out,
                    STREAM_COALESCE_BYTES,
                );
                if fin {
                    conn.payload = ResponsePayload::None;
                }
                if !conn.plain_out.is_empty() {
                    let mut plain = std::mem::take(&mut conn.plain_out);
                    let res = conn.emit_app_bytes(&plain);
                    plain.clear();
                    conn.plain_out = plain;
                    if res.is_err() {
                        return DriveAction::CloseNow;
                    }
                }
                (fin, pend)
            } else {
                let (fin, pend) = drain_stream_into_buf_status(
                    stream.as_mut(),
                    waker,
                    conn.codec.as_ref(),
                    is_chunked,
                    &mut conn.out_buf,
                    STREAM_COALESCE_BYTES,
                );
                if fin {
                    conn.payload = ResponsePayload::None;
                }
                (fin, pend)
            };
            (conn.has_unsent_out(), finished, pending)
        };

        if has_unsent {
            let dl = self.tick_now + self.config.timeouts.read_body_or_write;
            self.timers.schedule(token, TimerKind::BodyOrWrite, dl);
            DriveAction::WriteOut
        } else if finished {
            self.finish_response(token)
        } else if pending {
            if let Some(dur) = self.config.timeouts.websocket_idle {
                self.timers
                    .schedule(token, TimerKind::WebSocket, Instant::now() + dur);
            } else {
                self.timers.cancel(token.index());
            }
            DriveAction::Wait
        } else {
            self.finish_response(token)
        }
    }

    fn enter_close_after_flush(&mut self, token: ConnToken) -> DriveAction {
        let peer_closed = match self.slab.get_mut(token) {
            Some(conn) => {
                if conn.peer_closed {
                    true
                } else {
                    conn.state = ConnState::LingeringClose;
                    let dl = Instant::now() + self.config.timeouts.lingering_close;
                    self.timers.schedule(token, TimerKind::LingeringClose, dl);
                    false
                }
            }
            None => return DriveAction::Wait,
        };
        if peer_closed {
            DriveAction::CloseNow
        } else {
            DriveAction::LingeringClose
        }
    }

    fn finish_response(&mut self, token: ConnToken) -> DriveAction {
        let (keep_alive, fd, corked, is_tls) = {
            let Some(conn) = self.slab.get_mut(token) else {
                return DriveAction::Wait;
            };
            let corked = conn.corked;
            conn.corked = false;
            (conn.keep_alive, conn.fd, corked, conn.is_tls())
        };
        if corked {
            set_tcp_cork(fd, false);
        }

        if !keep_alive {
            if is_tls {
                if let Some(conn) = self.slab.get_mut(token) {
                    conn.emit_tls_shutdown();
                    if conn.has_any_unsent() || conn.send_in_flight {
                        conn.state = ConnState::TlsClosing;
                        let dl = Instant::now() + self.config.timeouts.lingering_close;
                        self.timers.schedule(token, TimerKind::LingeringClose, dl);
                        return if !conn.send_in_flight && conn.has_unsent_out() {
                            DriveAction::WriteOut
                        } else {
                            DriveAction::Wait
                        };
                    }
                }
            }
            return self.enter_close_after_flush(token);
        }

        let has_pipelined = {
            let Some(conn) = self.slab.get_mut(token) else {
                return DriveAction::Wait;
            };
            conn.reset_for_next_request();
            let dl = self.tick_now + self.config.timeouts.keep_alive_idle;
            self.timers.schedule(token, TimerKind::Idle, dl);
            conn.has_unread_in()
        };

        if has_pipelined {
            self.pump_input(token)
        } else {
            DriveAction::Wait
        }
    }

    /// Drives non-blocking zero-copy `sendfile()` for plaintext `ResponsePayload::File`
    /// on both Linux and macOS (Darwin).
    /// Returns `Ok(true)` if file transfer finished, `Ok(false)` on `EAGAIN`, `Err(())` on fatal I/O error.
    fn pump_sendfile(&mut self, token: ConnToken) -> Result<bool, ()> {
        let Some(conn) = self.slab.get_mut(token) else {
            return Err(());
        };
        let sock_fd = conn.fd;
        let ResponsePayload::File(ref mut fb) = conn.payload else {
            return Ok(true);
        };
        let mut made_progress = false;
        while fb.length > 0 {
            #[cfg(target_os = "linux")]
            {
                let mut offset = fb.offset as i64;
                let count = (fb.length as usize).min(1024 * 1024);
                // SAFETY: both descriptors are open; `offset` is valid mutable storage.
                let n = unsafe { sendfile(sock_fd, fb.file.as_raw_fd(), &mut offset, count) };
                if n > 0 {
                    fb.offset += n as u64;
                    fb.length -= n as u64;
                    made_progress = true;
                    continue;
                }
                if n < 0 {
                    let err = last_os_error().raw_os_error();
                    if err == Some(EINTR) {
                        continue;
                    }
                    if err == Some(EAGAIN) {
                        if made_progress {
                            let dl = Instant::now() + self.config.timeouts.read_body_or_write;
                            self.timers.schedule(token, TimerKind::BodyOrWrite, dl);
                        }
                        return Ok(false);
                    }
                    return Err(());
                }
                // `sendfile` returned 0 (file truncated on disk).
                return Err(());
            }

            #[cfg(target_os = "macos")]
            {
                let mut len = (fb.length as i64).min(1024 * 1024);
                let rc = unsafe {
                    sendfile_darwin(
                        fb.file.as_raw_fd(),
                        sock_fd,
                        fb.offset as i64,
                        &mut len,
                        std::ptr::null_mut(),
                        0,
                    )
                };
                if len > 0 {
                    fb.offset += len as u64;
                    fb.length -= len as u64;
                    made_progress = true;
                }
                if rc == 0 {
                    if len == 0 {
                        // EOF / truncated on disk.
                        return Err(());
                    }
                    continue;
                }
                let err = last_os_error().raw_os_error();
                if err == Some(EINTR) {
                    continue;
                }
                if err == Some(EAGAIN) {
                    if made_progress {
                        let dl = Instant::now() + self.config.timeouts.read_body_or_write;
                        self.timers.schedule(token, TimerKind::BodyOrWrite, dl);
                    }
                    return Ok(false);
                }
                return Err(());
            }
        }
        conn.payload = ResponsePayload::None;
        Ok(true)
    }

    fn remove_connection(&mut self, token: ConnToken) -> Option<RawFd> {
        self.timers.cancel(token.index());
        if !self.async_tasks.is_empty() {
            self.async_tasks.retain(|&(t, _), _| t != token);
        }
        let mut conn = self.slab.remove(token)?;
        conn.notify_ws_close(None, "");
        if let Some(ip) = conn.socket_ip {
            self.pool.release_ip(ip);
        }
        self.slot.active.fetch_sub(1, Ordering::Relaxed);
        Some(conn.fd)
    }
}

// ---------------------------------------------------------------------------
// io_uring backend worker loop
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn run_io_uring(slot: Arc<WorkerSlot>, mut ctx: WorkerContext, ready: Arc<(Mutex<bool>, Condvar)>) {
    let mut ring = match IoUring::new(ctx.config.io_uring_entries, true) {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "ferro-http: worker {} io_uring init failed: {e}",
                slot.index
            );
            slot.state.store(WORKER_STOPPED, Ordering::Release);
            signal_ready(&ready);
            return;
        }
    };
    let mut pbuf = match ProvidedBufRing::new(
        ring.raw_fd(),
        0,
        ctx.config.pbuf_ring_entries,
        ctx.config.pbuf_size,
    ) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "ferro-http: worker {} provided buffer ring init failed: {e}",
                slot.index
            );
            slot.state.store(WORKER_STOPPED, Ordering::Release);
            signal_ready(&ready);
            return;
        }
    };

    // Register a sparse fixed-file table so hot-path SQEs skip per-op kernel fd table lookups.
    let fixed_files_cap: u32 = if ctx.config.io_uring_fixed_files {
        let cap = ctx.config.limits.max_connections.clamp(256, 8192) as u32;
        if ring.register_files_sparse(cap).is_ok() {
            cap
        } else {
            0
        }
    } else {
        0
    };

    let mut reuseport_listen_fd = ctx.reuseport_listen_fd.take();

    // Publish ring fd and register fallback eventfd poll before unblocking `start_slot`.
    slot.ring_fd.store(ring.raw_fd(), Ordering::Release);
    let efd = slot.wake_read_fd();
    let _ = ring.push_sqe(sqe_poll_add(
        efd,
        POLLIN,
        ConnToken::new(0, 0).with_tag(TAG_EVENTFD_POLL),
    ));
    if let Some(ref lfd) = reuseport_listen_fd {
        let _ = ring.push_sqe(sqe_accept_multishot(
            lfd.as_raw_fd(),
            ConnToken::new(0, 0).with_tag(TAG_ACCEPT),
        ));
    }
    let _ = ring.submit();
    signal_ready(&ready);

    let mut core = WorkerCore::new(slot.clone(), ctx);
    core.use_uring_fast_proxy = true;
    let mut cqes = Vec::with_capacity(256);
    let mut enobufs_tokens: Vec<ConnToken> = Vec::with_capacity(64);
    let mut proxy_enobufs_tokens: Vec<ConnToken> = Vec::with_capacity(32);
    let mut idle_tokens = Vec::with_capacity(64);
    let mut send_zc_enabled = true;

    while slot.state.load(Ordering::Acquire) != WORKER_STOPPED {
        if slot.state.load(Ordering::Acquire) == WORKER_DRAINING {
            if let Some(lfd) = reuseport_listen_fd.take() {
                let _ = ring.push_sqe(sqe_cancel_fd(
                    lfd.as_raw_fd(),
                    ConnToken::new(0, 0).with_tag(TAG_CANCEL),
                ));
                let _ = ring.submit();
                drop(lfd);
            }
            core.timers.drain_idle(&mut idle_tokens);
            for tok in idle_tokens.drain(..) {
                begin_uring_close(&mut core, &mut ring, tok);
            }
            if core.slab.is_empty() {
                slot.state.store(WORKER_STOPPED, Ordering::Release);
                break;
            }
        }

        let now = Instant::now();
        let mut expired = std::mem::take(&mut core.expired_scratch);
        core.timers.drain_expired(now, &mut expired);
        for tok in expired.drain(..) {
            let action = core.on_timer_expired(tok);
            execute_uring_action(
                &mut core,
                &mut ring,
                pbuf.bgid(),
                &mut send_zc_enabled,
                tok,
                action,
            );
        }
        core.expired_scratch = expired;

        if slot.state.load(Ordering::Acquire) == WORKER_DRAINING && core.slab.is_empty() {
            slot.state.store(WORKER_STOPPED, Ordering::Release);
            break;
        }

        if !enobufs_tokens.is_empty() {
            for tok in enobufs_tokens.drain(..) {
                arm_uring_recv(&mut core, &mut ring, pbuf.bgid(), tok);
            }
        }
        if !proxy_enobufs_tokens.is_empty() {
            for tok in proxy_enobufs_tokens.drain(..) {
                arm_uring_proxy_recv(&mut core, &mut ring, pbuf.bgid(), tok);
            }
        }

        let wait_ms = if core.slab.is_empty() {
            None
        } else {
            core.timers.next_wait_ms(now)
        };

        let min_complete = if wait_ms == Some(0) || ring.cq_ready() > 0 {
            0
        } else {
            1
        };
        let timeout = if min_complete == 0 { None } else { wait_ms };

        if let Err(e) = ring.submit_and_wait(min_complete, timeout) {
            eprintln!(
                "ferro-http: worker {} io_uring_enter error: {e}",
                slot.index
            );
            break;
        }

        let work_start = Instant::now();
        core.refresh_tick(work_start);
        // Bound per-tick CQE draining to 256 completions so all active connections in a wave
        // make fair forward progress without starving tail connections behind hot sockets.
        ring.drain_cqes_limit(&mut cqes, 256);

        let mut recycled_count = 0usize;
        let mut need_drain_offloads = false;
        let mut need_drain_wakes = false;
        let mut need_drain_fallback_fds = false;

        for cqe in cqes.drain(..) {
            match cqe.user_data {
                MSG_TAG_HANDOFF_FD => {
                    slot.dec_pending_handoffs(1);
                    let fd = cqe.res;
                    if fd >= 0 {
                        if slot.state.load(Ordering::Acquire) == WORKER_STOPPED {
                            unsafe { close(fd) };
                        } else if let Some(tok) = core.accept_fd(fd) {
                            register_uring_fixed(&mut core, &ring, fixed_files_cap, tok, fd);
                            arm_uring_recv(&mut core, &mut ring, pbuf.bgid(), tok);
                        }
                    }
                    continue;
                }
                MSG_TAG_WAKE_CONTROL => {
                    slot.control_wake_pending.store(false, Ordering::Release);
                    continue;
                }
                MSG_TAG_WAKE_OFFLOAD => {
                    need_drain_offloads = true;
                    continue;
                }
                MSG_TAG_WAKE_ASYNC => {
                    need_drain_wakes = true;
                    continue;
                }
                _ => {}
            }

            let (tag, token) = ConnToken::unpack(cqe.user_data);
            match tag {
                TAG_EVENTFD_POLL => {
                    slot.drain_wake();
                    need_drain_offloads = true;
                    need_drain_wakes = true;
                    need_drain_fallback_fds = true;
                    let _ = ring.push_sqe(sqe_poll_add(
                        efd,
                        POLLIN,
                        ConnToken::new(0, 0).with_tag(TAG_EVENTFD_POLL),
                    ));
                }
                TAG_ACCEPT => {
                    let has_more = (cqe.flags & IORING_CQE_F_MORE) != 0;
                    if cqe.res >= 0 {
                        let fd = cqe.res;
                        if slot.state.load(Ordering::Acquire)
                            != crate::runtime::pool::WORKER_RUNNING
                        {
                            unsafe { close(fd) };
                        } else if let Some(tok) = core.accept_direct_fd(fd) {
                            register_uring_fixed(&mut core, &ring, fixed_files_cap, tok, fd);
                            arm_uring_recv(&mut core, &mut ring, pbuf.bgid(), tok);
                        }
                    }
                    if !has_more {
                        if let Some(ref lfd) = reuseport_listen_fd {
                            if slot.state.load(Ordering::Acquire)
                                == crate::runtime::pool::WORKER_RUNNING
                            {
                                let _ = ring.push_sqe(sqe_accept_multishot(
                                    lfd.as_raw_fd(),
                                    ConnToken::new(0, 0).with_tag(TAG_ACCEPT),
                                ));
                            }
                        }
                    }
                }
                TAG_RECV => {
                    let has_more = (cqe.flags & IORING_CQE_F_MORE) != 0;
                    let has_buf = (cqe.flags & IORING_CQE_F_BUFFER) != 0;
                    let bid = (cqe.flags >> IORING_CQE_BUFFER_SHIFT) as u16;

                    if let Some(conn) = core.slab.get_mut(token) {
                        conn.recv_armed = has_more;
                    }

                    if cqe.res > 0 && has_buf {
                        let bytes = pbuf.slice(bid, cqe.res as usize);
                        let action = core.feed_bytes(token, bytes);
                        pbuf.recycle(bid);
                        recycled_count += 1;
                        execute_uring_action(
                            &mut core,
                            &mut ring,
                            pbuf.bgid(),
                            &mut send_zc_enabled,
                            token,
                            action,
                        );
                        if !has_more {
                            arm_uring_recv(&mut core, &mut ring, pbuf.bgid(), token);
                        }
                        if recycled_count >= 16 {
                            pbuf.publish();
                            recycled_count = 0;
                        }
                    } else {
                        if has_buf {
                            pbuf.recycle(bid);
                            recycled_count += 1;
                        }
                        if cqe.res == 0 {
                            let action = core.on_tcp_eof(token);
                            execute_uring_action(
                                &mut core,
                                &mut ring,
                                pbuf.bgid(),
                                &mut send_zc_enabled,
                                token,
                                action,
                            );
                        } else if cqe.res == -EIO
                            && core.slab.get(token).is_some_and(|c| c.is_ktls_rx())
                        {
                            // Linux kTLS RX surfaces non-application records (e.g. peer
                            // `close_notify` alert) as -EIO on raw `recv`.
                            let action = core.on_tls_close_notify(token);
                            execute_uring_action(
                                &mut core,
                                &mut ring,
                                pbuf.bgid(),
                                &mut send_zc_enabled,
                                token,
                                action,
                            );
                        } else if cqe.res == -ENOBUFS {
                            if core.slab.get(token).is_some() {
                                enobufs_tokens.push(token);
                            }
                        } else if cqe.res == -ECANCELED {
                            // Canceled during close/drain; ignore.
                        } else {
                            begin_uring_close(&mut core, &mut ring, token);
                        }
                    }
                }
                TAG_SEND => {
                    let closing = if let Some(conn) = core.slab.get_mut(token) {
                        conn.send_in_flight = false;
                        conn.state == ConnState::Closing
                    } else {
                        continue;
                    };
                    if closing {
                        try_finish_uring_close(&mut core, &mut ring, token);
                        continue;
                    }
                    if cqe.res <= 0 {
                        begin_uring_close(&mut core, &mut ring, token);
                        continue;
                    }
                    let done = {
                        let conn = core.slab.get_mut(token).unwrap();
                        conn.out_sent += cqe.res as usize;
                        conn.out_sent >= conn.out_buf.len()
                    };
                    if done {
                        let action = core.on_out_buf_drained(token);
                        execute_uring_action(
                            &mut core,
                            &mut ring,
                            pbuf.bgid(),
                            &mut send_zc_enabled,
                            token,
                            action,
                        );
                    } else {
                        let dl = core.tick_now + core.config.timeouts.read_body_or_write;
                        core.timers.schedule(token, TimerKind::BodyOrWrite, dl);
                        execute_uring_action(
                            &mut core,
                            &mut ring,
                            pbuf.bgid(),
                            &mut send_zc_enabled,
                            token,
                            DriveAction::WriteOut,
                        );
                    }
                }
                TAG_SEND_ZC => {
                    let is_notif = (cqe.flags & IORING_CQE_F_NOTIF) != 0;
                    let has_more = (cqe.flags & IORING_CQE_F_MORE) != 0;
                    if is_notif {
                        // Kernel has finished DMA/transmission from `out_buf`; buffer is now safe.
                        let (closing, done) = if let Some(conn) = core.slab.get_mut(token) {
                            conn.send_zc_notif_pending = false;
                            conn.send_in_flight = false;
                            (
                                conn.state == ConnState::Closing,
                                conn.out_sent >= conn.out_buf.len(),
                            )
                        } else {
                            continue;
                        };
                        if closing {
                            try_finish_uring_close(&mut core, &mut ring, token);
                            continue;
                        }
                        if done {
                            let action = core.on_out_buf_drained(token);
                            execute_uring_action(
                                &mut core,
                                &mut ring,
                                pbuf.bgid(),
                                &mut send_zc_enabled,
                                token,
                                action,
                            );
                        } else {
                            let dl = core.tick_now + core.config.timeouts.read_body_or_write;
                            core.timers.schedule(token, TimerKind::BodyOrWrite, dl);
                            execute_uring_action(
                                &mut core,
                                &mut ring,
                                pbuf.bgid(),
                                &mut send_zc_enabled,
                                token,
                                DriveAction::WriteOut,
                            );
                        }
                        continue;
                    }

                    // Primary SEND_ZC result CQE.
                    if (cqe.res == -LINUX_EINVAL || cqe.res == -LINUX_EOPNOTSUPP) && !has_more {
                        send_zc_enabled = false;
                        let closing = if let Some(conn) = core.slab.get_mut(token) {
                            conn.send_in_flight = false;
                            conn.send_zc_notif_pending = false;
                            conn.state == ConnState::Closing
                        } else {
                            continue;
                        };
                        if closing {
                            try_finish_uring_close(&mut core, &mut ring, token);
                        } else {
                            execute_uring_action(
                                &mut core,
                                &mut ring,
                                pbuf.bgid(),
                                &mut send_zc_enabled,
                                token,
                                DriveAction::WriteOut,
                            );
                        }
                        continue;
                    }

                    let (closing, done) = if let Some(conn) = core.slab.get_mut(token) {
                        if cqe.res > 0 {
                            conn.out_sent += cqe.res as usize;
                        }
                        if has_more {
                            // Keep `send_in_flight = true` so `out_buf` stays pinned until NOTIF.
                            conn.send_zc_notif_pending = true;
                        } else {
                            conn.send_in_flight = false;
                            conn.send_zc_notif_pending = false;
                        }
                        (
                            conn.state == ConnState::Closing,
                            conn.out_sent >= conn.out_buf.len(),
                        )
                    } else {
                        continue;
                    };

                    if cqe.res <= 0 {
                        if has_more {
                            // Error reported while NOTIF is still pending; defer close until NOTIF.
                            begin_uring_close(&mut core, &mut ring, token);
                        } else if closing {
                            try_finish_uring_close(&mut core, &mut ring, token);
                        } else {
                            begin_uring_close(&mut core, &mut ring, token);
                        }
                        continue;
                    }

                    if has_more {
                        // Wait for the matching IORING_CQE_F_NOTIF before mutating/freeing `out_buf`.
                        continue;
                    }

                    if closing {
                        try_finish_uring_close(&mut core, &mut ring, token);
                        continue;
                    }
                    if done {
                        let action = core.on_out_buf_drained(token);
                        execute_uring_action(
                            &mut core,
                            &mut ring,
                            pbuf.bgid(),
                            &mut send_zc_enabled,
                            token,
                            action,
                        );
                    } else {
                        let dl = core.tick_now + core.config.timeouts.read_body_or_write;
                        core.timers.schedule(token, TimerKind::BodyOrWrite, dl);
                        execute_uring_action(
                            &mut core,
                            &mut ring,
                            pbuf.bgid(),
                            &mut send_zc_enabled,
                            token,
                            DriveAction::WriteOut,
                        );
                    }
                }
                TAG_POLLOUT => {
                    if let Some(conn) = core.slab.get_mut(token) {
                        conn.pollout_armed = false;
                        if conn.state == ConnState::Closing {
                            try_finish_uring_close(&mut core, &mut ring, token);
                            continue;
                        }
                    } else {
                        continue;
                    }
                    if cqe.res < 0 {
                        begin_uring_close(&mut core, &mut ring, token);
                        continue;
                    }
                    execute_uring_action(
                        &mut core,
                        &mut ring,
                        pbuf.bgid(),
                        &mut send_zc_enabled,
                        token,
                        DriveAction::WriteFile,
                    );
                }
                TAG_PROXY_POLLOUT => {
                    on_uring_proxy_pollout(
                        &mut core,
                        &mut ring,
                        pbuf.bgid(),
                        &mut send_zc_enabled,
                        token,
                        cqe.res,
                    );
                }
                TAG_PROXY_SEND => {
                    on_uring_proxy_send(
                        &mut core,
                        &mut ring,
                        pbuf.bgid(),
                        &mut send_zc_enabled,
                        token,
                        cqe.res,
                    );
                }
                TAG_PROXY_RECV => {
                    on_uring_proxy_recv(
                        &mut core,
                        &mut ring,
                        &mut pbuf,
                        &mut send_zc_enabled,
                        token,
                        cqe,
                        &mut recycled_count,
                        &mut proxy_enobufs_tokens,
                    );
                }
                TAG_CLOSE | TAG_CANCEL | TAG_PROXY_CLOSE => {}
                _ => {}
            }
        }

        if recycled_count > 0 {
            pbuf.publish();
        }

        if need_drain_fallback_fds {
            let fds = slot.take_pending_fds();
            for fd in fds {
                if let Some(tok) = core.accept_fd(fd) {
                    register_uring_fixed(&mut core, &ring, fixed_files_cap, tok, fd);
                    arm_uring_recv(&mut core, &mut ring, pbuf.bgid(), tok);
                }
            }
        }

        if need_drain_offloads || slot.offload_wake_pending.load(Ordering::Acquire) {
            let completed = core.take_offload_completions();
            for done in completed {
                let tok = done.token;
                let action = core.on_offload_done(done);
                execute_uring_action(
                    &mut core,
                    &mut ring,
                    pbuf.bgid(),
                    &mut send_zc_enabled,
                    tok,
                    action,
                );
            }
        }

        if need_drain_wakes || slot.async_wake_pending.load(Ordering::Acquire) {
            let wakes = core.take_wakes();
            for key in wakes {
                let (tok, action) = core.on_wake(key);
                execute_uring_action(
                    &mut core,
                    &mut ring,
                    pbuf.bgid(),
                    &mut send_zc_enabled,
                    tok,
                    action,
                );
            }
        }

        let elapsed = work_start.elapsed().as_nanos() as u64;
        slot.busy_ns.fetch_add(elapsed, Ordering::Relaxed);
    }

    // Graceful teardown: mark stopped, flush pending SQEs, wait for in-flight MSG_RING senders.
    slot.state.store(WORKER_STOPPED, Ordering::Release);
    let _ = ring.submit();
    while slot.in_flight_msgs.load(Ordering::Acquire) > 0 {
        std::hint::spin_loop();
    }
    slot.ring_fd.store(-1, Ordering::Release);

    // Drain any last handoffs that landed before `in_flight_msgs` hit 0.
    ring.drain_cqes(&mut cqes);
    for cqe in cqes.drain(..) {
        if cqe.user_data == MSG_TAG_HANDOFF_FD {
            slot.dec_pending_handoffs(1);
            if cqe.res >= 0 {
                unsafe { close(cqe.res) };
            }
        }
    }
    // Cancel in-flight ring ops while we still own every fd, submit, unregister fixed files, then close.
    if let Some(lfd) = reuseport_listen_fd.take() {
        let _ = ring.push_sqe(sqe_cancel_fd(
            lfd.as_raw_fd(),
            ConnToken::new(0, 0).with_tag(TAG_CANCEL),
        ));
        let _ = ring.submit();
        drop(lfd);
    }
    let mut to_close = Vec::new();
    for tok in core.slab.active_tokens() {
        let (fixed, up_fd) = core
            .slab
            .get_mut(tok)
            .map(|c| {
                let ufd = c.proxy.as_mut().and_then(|p| p.up_fd.take());
                (c.fixed_file_idx, ufd)
            })
            .unwrap_or((None, None));
        if let Some(ufd) = up_fd {
            unsafe { shutdown(ufd, SHUT_RDWR) };
            let _ = ring.push_sqe(sqe_cancel_fd(ufd, tok.with_tag(TAG_CANCEL)));
            to_close.push(ufd);
        }
        if let Some(fd) = core.remove_connection(tok) {
            unsafe { shutdown(fd, SHUT_RDWR) };
            let _ = ring.push_sqe(sqe_cancel_fd_opt(fd, fixed, tok.with_tag(TAG_CANCEL)));
            to_close.push(fd);
        }
    }
    core.close_all_idle_proxy_fds();
    let _ = ring.submit();
    if fixed_files_cap > 0 {
        let _ = ring.unregister_files();
    }
    for fd in to_close {
        unsafe { close(fd) };
    }
    drop(pbuf);
    drop(ring);
}

#[cfg(target_os = "linux")]
#[inline]
fn register_uring_fixed(
    core: &mut WorkerCore,
    ring: &IoUring,
    fixed_files_cap: u32,
    token: ConnToken,
    fd: RawFd,
) {
    let slot_idx = token.index() as u32;
    if slot_idx < fixed_files_cap && ring.update_fixed_file(slot_idx, fd).is_ok() {
        if let Some(conn) = core.slab.get_mut(token) {
            conn.fixed_file_idx = Some(slot_idx);
        }
    }
}

#[cfg(target_os = "linux")]
fn arm_uring_recv(core: &mut WorkerCore, ring: &mut IoUring, bgid: u16, token: ConnToken) {
    let Some(conn) = core.slab.get_mut(token) else {
        return;
    };
    if conn.recv_armed || conn.state == ConnState::Closing || conn.peer_closed {
        return;
    }
    let fd = conn.fd;
    let fixed = conn.fixed_file_idx;
    // Use one-shot RECV during TLS handshakes so zero pre-read ciphertext CQEs can queue behind
    // handshake completion when installing kernel TLS RX offload (`SOL_TLS` `TLS_RX`).
    let oneshot =
        conn.is_tls() && matches!(conn.state, ConnState::ProxyHeader | ConnState::TlsHandshake);
    conn.recv_armed = true;
    let sqe = if oneshot {
        sqe_recv_oneshot(fd, bgid, token.with_tag(TAG_RECV))
    } else {
        sqe_recv_multishot(fd, bgid, token.with_tag(TAG_RECV))
    };
    let _ = ring.push_sqe(sqe_with_fixed(sqe, fixed));
}

#[cfg(target_os = "linux")]
fn execute_uring_action(
    core: &mut WorkerCore,
    ring: &mut IoUring,
    bgid: u16,
    send_zc_enabled: &mut bool,
    token: ConnToken,
    mut action: DriveAction,
) {
    loop {
        match action {
            DriveAction::Wait => return,
            DriveAction::WriteOut => {
                let Some(conn) = core.slab.get_mut(token) else {
                    return;
                };
                if conn.send_in_flight || conn.send_zc_notif_pending || !conn.has_unsent_out() {
                    return;
                }
                let has_sendfile_body =
                    conn.can_use_sendfile() && matches!(conn.payload, ResponsePayload::File(_));
                let is_ktls = conn.is_ktls_tx();
                let flags = if has_sendfile_body {
                    conn.corked = true;
                    MSG_NOSIGNAL | MSG_MORE
                } else {
                    MSG_NOSIGNAL
                };
                let ptr = unsafe { conn.out_buf.as_ptr().add(conn.out_sent) };
                let len = conn.out_buf.len() - conn.out_sent;
                let fd = conn.fd;
                let fixed = conn.fixed_file_idx;

                // For large non-file payloads (>= 32 KiB, e.g. coalesced streaming responses),
                // issue an immediate non-blocking `send(2)` so the peer can start reading right
                // away instead of waiting behind the rest of the current CQE batch — and skip
                // the `io_uring` `SEND` SQE + `TAG_SEND` CQE completely when the write completes.
                if !has_sendfile_body && !is_ktls && len >= 32 * 1024 {
                    let n = unsafe {
                        send(
                            fd,
                            ptr.cast(),
                            len,
                            flags | crate::platform::sys::MSG_DONTWAIT,
                        )
                    };
                    if n > 0 {
                        conn.out_sent += n as usize;
                        if conn.out_sent >= conn.out_buf.len() {
                            action = core.on_out_buf_drained(token);
                            continue;
                        }
                    } else if n < 0 {
                        let err = last_os_error().raw_os_error();
                        if err != Some(EAGAIN) && err != Some(EINTR) {
                            begin_uring_close(core, ring, token);
                            return;
                        }
                    }
                }

                let ptr = unsafe { conn.out_buf.as_ptr().add(conn.out_sent) };
                let len = conn.out_buf.len() - conn.out_sent;
                conn.send_in_flight = true;
                // Linux kTLS TX rejects MSG_ZEROCOPY (`SEND_ZC`), so route kTLS through `SEND`.
                let use_send_zc = *send_zc_enabled
                    && !has_sendfile_body
                    && !is_ktls
                    && core
                        .config
                        .io_uring_send_zc_min_bytes
                        .is_some_and(|min| len >= min);
                if use_send_zc {
                    let _ = ring.push_sqe(sqe_with_fixed(
                        sqe_send_zc(fd, ptr, len, flags, token.with_tag(TAG_SEND_ZC)),
                        fixed,
                    ));
                } else {
                    let _ = ring.push_sqe(sqe_with_fixed(
                        sqe_send(fd, ptr, len, flags, token.with_tag(TAG_SEND)),
                        fixed,
                    ));
                }
                return;
            }
            DriveAction::WriteFile => match core.pump_sendfile(token) {
                Ok(true) => {
                    action = core.finish_response(token);
                    continue;
                }
                Ok(false) => {
                    if let Some(conn) = core.slab.get_mut(token) {
                        if !conn.pollout_armed {
                            let fd = conn.fd;
                            let fixed = conn.fixed_file_idx;
                            conn.pollout_armed = true;
                            let _ = ring.push_sqe(sqe_with_fixed(
                                sqe_poll_add(fd, POLLOUT, token.with_tag(TAG_POLLOUT)),
                                fixed,
                            ));
                        }
                    }
                    return;
                }
                Err(()) => {
                    begin_uring_close(core, ring, token);
                    return;
                }
            },
            DriveAction::StartProxy => {
                start_uring_proxy(core, ring, bgid, send_zc_enabled, token, true);
                return;
            }
            DriveAction::ProxyResumeRecv => {
                arm_uring_proxy_recv(core, ring, bgid, token);
                return;
            }
            DriveAction::ProxyTimeout => {
                on_uring_proxy_timeout(core, ring, bgid, send_zc_enabled, token);
                return;
            }
            DriveAction::LingeringClose => {
                let Some(conn) = core.slab.get_mut(token) else {
                    return;
                };
                if !conn.shutdown_issued {
                    conn.shutdown_issued = true;
                    // Synchronous non-blocking shutdown prevents an async SQE from racing with fd reuse.
                    unsafe { shutdown(conn.fd, SHUT_WR) };
                }
                arm_uring_recv(core, ring, bgid, token);
                return;
            }
            DriveAction::CloseNow => {
                begin_uring_close(core, ring, token);
                return;
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn begin_uring_close(core: &mut WorkerCore, ring: &mut IoUring, token: ConnToken) {
    let (fd, fixed, send_busy, proxy_up) = match core.slab.get_mut(token) {
        Some(conn) => {
            if conn.state == ConnState::Closing {
                return;
            }
            conn.state = ConnState::Closing;
            core.timers.cancel(token.index());
            let proxy_up = conn.proxy.as_mut().map(|p| {
                let busy = p.has_inflight();
                let ufd = if busy { p.up_fd } else { p.up_fd.take() };
                (ufd, busy)
            });
            (
                conn.fd,
                conn.fixed_file_idx,
                conn.send_in_flight || conn.send_zc_notif_pending,
                proxy_up,
            )
        }
        None => return,
    };

    let mut proxy_busy = false;
    if let Some((Some(ufd), busy)) = proxy_up {
        if busy {
            proxy_busy = true;
            unsafe { shutdown(ufd, SHUT_RDWR) };
            let _ = ring.push_sqe(sqe_cancel_fd(ufd, token.with_tag(TAG_CANCEL)));
        } else {
            let _ = ring.push_sqe(sqe_close(ufd, token.with_tag(TAG_PROXY_CLOSE)));
        }
    }

    if send_busy || proxy_busy {
        // Keep `Connection` (and buffers) alive until all in-flight client/upstream SQEs finish.
        unsafe { shutdown(fd, SHUT_RDWR) };
        let _ = ring.push_sqe(sqe_cancel_fd_opt(fd, fixed, token.with_tag(TAG_CANCEL)));
    } else {
        try_finish_uring_close(core, ring, token);
    }
}

#[cfg(target_os = "linux")]
fn try_finish_uring_close(core: &mut WorkerCore, ring: &mut IoUring, token: ConnToken) {
    let (ready, proxy_opt) = match core.slab.get_mut(token) {
        Some(conn) => {
            if conn.state != ConnState::Closing {
                return;
            }
            let busy = conn.send_in_flight
                || conn.send_zc_notif_pending
                || conn.proxy.as_ref().is_some_and(|p| p.has_inflight());
            if busy {
                (false, None)
            } else {
                (true, conn.proxy.take())
            }
        }
        None => return,
    };
    if !ready {
        return;
    }
    if let Some(mut proxy) = proxy_opt {
        if let Some(ufd) = proxy.up_fd.take() {
            let _ = ring.push_sqe(sqe_close(ufd, token.with_tag(TAG_PROXY_CLOSE)));
        }
        core.recycle_proxy(proxy);
    }
    finish_uring_close(core, ring, token);
}

#[cfg(target_os = "linux")]
fn finish_uring_close(core: &mut WorkerCore, ring: &mut IoUring, token: ConnToken) {
    let fixed = core.slab.get(token).and_then(|c| c.fixed_file_idx);
    if let Some(fd) = core.remove_connection(token) {
        let _ = ring.push_sqe(sqe_cancel_fd_opt(fd, fixed, token.with_tag(TAG_CANCEL)));
        if let Some(slot_idx) = fixed {
            // Submit cancellation BEFORE clearing the fixed slot so slab reuse of `slot_idx`
            // on a subsequent CQE in the same batch cannot race with the pending cancel SQE.
            let _ = ring.submit();
            let _ = ring.update_fixed_file(slot_idx, -1);
        }
        let _ = ring.push_sqe(sqe_close(fd, token.with_tag(TAG_CLOSE)));
    }
}

// ---------------------------------------------------------------------------
// Same-worker io_uring fast ReverseProxy driver (zero locks, zero thread hops)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn start_uring_proxy(
    core: &mut WorkerCore,
    ring: &mut IoUring,
    bgid: u16,
    send_zc_enabled: &mut bool,
    token: ConnToken,
    allow_pool: bool,
) {
    let addr = match core.slab.get(token).and_then(|c| c.proxy.as_ref()) {
        Some(p) => p.addr,
        None => return,
    };

    if allow_pool {
        if let Some(ufd) = core.take_idle_proxy_fd(addr) {
            if let Some(p) = core.slab.get_mut(token).and_then(|c| c.proxy.as_mut()) {
                p.up_fd = Some(ufd);
                p.from_pool = true;
                p.req_sent = 0;
                p.send_failed = false;
                p.deferred_done = None;
                p.deferred_retry = false;
            }
            submit_proxy_send_and_recv(core, ring, bgid, token);
            return;
        }
    }

    match connect_tcp_nonblocking(addr) {
        Ok((owned_fd, connected)) => {
            let ufd = owned_fd.into_raw_fd();
            if let Some(p) = core.slab.get_mut(token).and_then(|c| c.proxy.as_mut()) {
                p.up_fd = Some(ufd);
                p.from_pool = false;
                p.req_sent = 0;
                p.send_failed = false;
                p.deferred_done = None;
                p.deferred_retry = false;
                if !connected {
                    p.up_pollout_in_flight = true;
                    let _ = ring.push_sqe(sqe_poll_add(
                        ufd,
                        POLLOUT,
                        token.with_tag(TAG_PROXY_POLLOUT),
                    ));
                    return;
                }
            } else {
                unsafe { close(ufd) };
                return;
            }
            submit_proxy_send_and_recv(core, ring, bgid, token);
        }
        Err(_) => {
            complete_proxy_error(
                core,
                ring,
                bgid,
                send_zc_enabled,
                token,
                StatusCode::BAD_GATEWAY,
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn submit_proxy_send_and_recv(
    core: &mut WorkerCore,
    ring: &mut IoUring,
    bgid: u16,
    token: ConnToken,
) {
    let Some(p) = core.slab.get_mut(token).and_then(|c| c.proxy.as_mut()) else {
        return;
    };
    let Some(ufd) = p.up_fd else {
        return;
    };
    let ptr = unsafe { p.req_wire.as_ptr().add(p.req_sent) };
    let len = p.req_wire.len() - p.req_sent;
    p.up_send_in_flight = true;
    p.up_recv_in_flight = true;
    let _ = ring.push_sqe(sqe_send(
        ufd,
        ptr,
        len,
        MSG_NOSIGNAL,
        token.with_tag(TAG_PROXY_SEND),
    ));
    let _ = ring.push_sqe(sqe_recv_oneshot(ufd, bgid, token.with_tag(TAG_PROXY_RECV)));
}

#[cfg(target_os = "linux")]
fn arm_uring_proxy_recv(core: &mut WorkerCore, ring: &mut IoUring, bgid: u16, token: ConnToken) {
    let Some(conn) = core.slab.get_mut(token) else {
        return;
    };
    if conn.state != ConnState::Proxying {
        return;
    }
    let Some(ref mut p) = conn.proxy else {
        return;
    };
    if p.up_recv_in_flight || p.timed_out {
        return;
    }
    let Some(ufd) = p.up_fd else {
        return;
    };
    p.up_recv_in_flight = true;
    let _ = ring.push_sqe(sqe_recv_oneshot(ufd, bgid, token.with_tag(TAG_PROXY_RECV)));
}

#[cfg(target_os = "linux")]
fn on_uring_proxy_timeout(
    core: &mut WorkerCore,
    ring: &mut IoUring,
    bgid: u16,
    send_zc_enabled: &mut bool,
    token: ConnToken,
) {
    let (has_inflight, is_streaming, up_fd) = match core.slab.get_mut(token) {
        Some(conn) if conn.state == ConnState::Proxying => match conn.proxy.as_mut() {
            Some(p) => {
                p.timed_out = true;
                (p.has_inflight(), p.is_streaming(), p.up_fd)
            }
            None => return,
        },
        _ => return,
    };

    if is_streaming {
        begin_uring_close(core, ring, token);
        return;
    }
    if has_inflight {
        if let Some(ufd) = up_fd {
            unsafe { shutdown(ufd, SHUT_RDWR) };
            let _ = ring.push_sqe(sqe_cancel_fd(ufd, token.with_tag(TAG_CANCEL)));
        }
        return;
    }
    if let Some(ufd) = core
        .slab
        .get_mut(token)
        .and_then(|c| c.proxy.as_mut())
        .and_then(|p| p.up_fd.take())
    {
        let _ = ring.push_sqe(sqe_close(ufd, token.with_tag(TAG_PROXY_CLOSE)));
    }
    complete_proxy_error(
        core,
        ring,
        bgid,
        send_zc_enabled,
        token,
        StatusCode::BAD_GATEWAY,
    );
}

#[cfg(target_os = "linux")]
fn complete_proxy_error(
    core: &mut WorkerCore,
    ring: &mut IoUring,
    bgid: u16,
    send_zc_enabled: &mut bool,
    token: ConnToken,
    status: StatusCode,
) {
    let proxy_opt = match core.slab.get_mut(token) {
        Some(conn) => {
            if conn.state == ConnState::Closing {
                return;
            }
            conn.proxy.take()
        }
        None => return,
    };
    if let Some(mut proxy) = proxy_opt {
        proxy.record_error();
        if let Some(ufd) = proxy.up_fd.take() {
            let _ = ring.push_sqe(sqe_close(ufd, token.with_tag(TAG_PROXY_CLOSE)));
        }
        let streaming = proxy.is_streaming();
        core.recycle_proxy(proxy);
        if streaming {
            begin_uring_close(core, ring, token);
            return;
        }
    }
    let resp = Response::error_text(status);
    let action = core.encode_and_start_write(token, resp, false);
    execute_uring_action(core, ring, bgid, send_zc_enabled, token, action);
}

#[cfg(target_os = "linux")]
fn finish_proxy_success(
    core: &mut WorkerCore,
    ring: &mut IoUring,
    bgid: u16,
    send_zc_enabled: &mut bool,
    token: ConnToken,
    can_pool: bool,
) {
    let Some(proxy) = core.slab.get_mut(token).and_then(|c| c.proxy.take()) else {
        return;
    };
    let mut proxy = proxy;
    let addr = proxy.addr;
    if let Some(ufd) = proxy.up_fd.take() {
        if can_pool {
            core.put_idle_proxy_fd(addr, ufd);
        } else {
            let _ = ring.push_sqe(sqe_close(ufd, token.with_tag(TAG_PROXY_CLOSE)));
        }
    }
    core.recycle_proxy(proxy);

    let action = {
        let Some(conn) = core.slab.get_mut(token) else {
            return;
        };
        conn.state = ConnState::Writing;
        conn.payload = ResponsePayload::None;
        let dl = core.tick_now + core.config.timeouts.read_body_or_write;
        core.timers.schedule(token, TimerKind::BodyOrWrite, dl);
        if conn.send_in_flight {
            DriveAction::Wait
        } else if conn.has_unsent_out() {
            DriveAction::WriteOut
        } else {
            core.finish_response(token)
        }
    };
    execute_uring_action(core, ring, bgid, send_zc_enabled, token, action);
}

#[cfg(target_os = "linux")]
fn on_uring_proxy_pollout(
    core: &mut WorkerCore,
    ring: &mut IoUring,
    bgid: u16,
    send_zc_enabled: &mut bool,
    token: ConnToken,
    cqe_res: i32,
) {
    let (closing, timed_out, ufd) = match core.slab.get_mut(token) {
        Some(conn) => {
            let (timed_out, ufd) = match conn.proxy.as_mut() {
                Some(p) => {
                    p.up_pollout_in_flight = false;
                    (p.timed_out, p.up_fd)
                }
                None => (false, None),
            };
            (conn.state == ConnState::Closing, timed_out, ufd)
        }
        None => return,
    };
    if closing {
        try_finish_uring_close(core, ring, token);
        return;
    }
    if timed_out {
        complete_proxy_error(
            core,
            ring,
            bgid,
            send_zc_enabled,
            token,
            StatusCode::BAD_GATEWAY,
        );
        return;
    }
    let Some(ufd) = ufd else {
        complete_proxy_error(
            core,
            ring,
            bgid,
            send_zc_enabled,
            token,
            StatusCode::BAD_GATEWAY,
        );
        return;
    };
    if cqe_res < 0 || get_so_error(ufd).is_err() {
        complete_proxy_error(
            core,
            ring,
            bgid,
            send_zc_enabled,
            token,
            StatusCode::BAD_GATEWAY,
        );
        return;
    }
    submit_proxy_send_and_recv(core, ring, bgid, token);
}

#[cfg(target_os = "linux")]
fn on_uring_proxy_send(
    core: &mut WorkerCore,
    ring: &mut IoUring,
    bgid: u16,
    send_zc_enabled: &mut bool,
    token: ConnToken,
    cqe_res: i32,
) {
    enum SendNext {
        None,
        Close,
        Finish(bool),
        Retry,
        Error,
        SendMore(RawFd, *const u8, usize),
        CancelRecv(RawFd),
    }

    let next = match core.slab.get_mut(token) {
        Some(conn) => {
            let closing = conn.state == ConnState::Closing;
            let Some(ref mut p) = conn.proxy else {
                if closing {
                    try_finish_uring_close(core, ring, token);
                }
                return;
            };
            p.up_send_in_flight = false;
            if closing {
                SendNext::Close
            } else if let Some(can_pool) = p.deferred_done.take() {
                if !p.has_inflight() {
                    SendNext::Finish(can_pool && cqe_res > 0)
                } else {
                    p.deferred_done = Some(can_pool && cqe_res > 0);
                    SendNext::None
                }
            } else if p.deferred_retry {
                if !p.has_inflight() {
                    p.deferred_retry = false;
                    if let Some(ufd) = p.up_fd.take() {
                        let _ = ring.push_sqe(sqe_close(ufd, token.with_tag(TAG_PROXY_CLOSE)));
                    }
                    SendNext::Retry
                } else {
                    SendNext::None
                }
            } else if p.timed_out {
                if !p.has_inflight() {
                    SendNext::Error
                } else {
                    SendNext::None
                }
            } else if cqe_res <= 0 {
                p.send_failed = true;
                if p.up_recv_in_flight {
                    match p.up_fd {
                        Some(ufd) => SendNext::CancelRecv(ufd),
                        None => SendNext::None,
                    }
                } else if p.from_pool && !p.is_streaming() && p.resp_buf.is_empty() {
                    if let Some(ufd) = p.up_fd.take() {
                        let _ = ring.push_sqe(sqe_close(ufd, token.with_tag(TAG_PROXY_CLOSE)));
                    }
                    SendNext::Retry
                } else {
                    SendNext::Error
                }
            } else {
                p.req_sent += cqe_res as usize;
                if p.req_sent < p.req_wire.len() {
                    if let Some(ufd) = p.up_fd {
                        let ptr = unsafe { p.req_wire.as_ptr().add(p.req_sent) };
                        let len = p.req_wire.len() - p.req_sent;
                        p.up_send_in_flight = true;
                        SendNext::SendMore(ufd, ptr, len)
                    } else {
                        SendNext::Error
                    }
                } else {
                    SendNext::None
                }
            }
        }
        None => return,
    };

    match next {
        SendNext::None => {}
        SendNext::Close => try_finish_uring_close(core, ring, token),
        SendNext::Finish(can_pool) => {
            finish_proxy_success(core, ring, bgid, send_zc_enabled, token, can_pool);
        }
        SendNext::Retry => {
            start_uring_proxy(core, ring, bgid, send_zc_enabled, token, false);
        }
        SendNext::Error => {
            complete_proxy_error(
                core,
                ring,
                bgid,
                send_zc_enabled,
                token,
                StatusCode::BAD_GATEWAY,
            );
        }
        SendNext::SendMore(ufd, ptr, len) => {
            let _ = ring.push_sqe(sqe_send(
                ufd,
                ptr,
                len,
                MSG_NOSIGNAL,
                token.with_tag(TAG_PROXY_SEND),
            ));
        }
        SendNext::CancelRecv(ufd) => {
            unsafe { shutdown(ufd, SHUT_RDWR) };
            let _ = ring.push_sqe(sqe_cancel_fd(ufd, token.with_tag(TAG_CANCEL)));
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn on_uring_proxy_recv(
    core: &mut WorkerCore,
    ring: &mut IoUring,
    pbuf: &mut ProvidedBufRing,
    send_zc_enabled: &mut bool,
    token: ConnToken,
    cqe: crate::platform::io_uring::sys::io_uring_cqe,
    recycled_count: &mut usize,
    proxy_enobufs: &mut Vec<ConnToken>,
) {
    let has_buf = (cqe.flags & IORING_CQE_F_BUFFER) != 0;
    let bid = (cqe.flags >> IORING_CQE_BUFFER_SHIFT) as u16;
    let bgid = pbuf.bgid();

    let (
        closing,
        timed_out,
        send_failed,
        send_in_flight,
        from_pool,
        is_streaming,
        resp_empty,
        close_delim,
    ) = match core.slab.get_mut(token) {
        Some(conn) => {
            let closing = conn.state == ConnState::Closing;
            let Some(ref mut p) = conn.proxy else {
                if has_buf {
                    pbuf.recycle(bid);
                    *recycled_count += 1;
                }
                if closing {
                    try_finish_uring_close(core, ring, token);
                }
                return;
            };
            p.up_recv_in_flight = false;
            (
                closing,
                p.timed_out,
                p.send_failed,
                p.up_send_in_flight,
                p.from_pool,
                p.is_streaming(),
                p.resp_buf.is_empty(),
                matches!(p.stream_mode, ProxyStreamMode::StreamingCloseDelimited),
            )
        }
        None => {
            if has_buf {
                pbuf.recycle(bid);
                *recycled_count += 1;
            }
            return;
        }
    };

    if closing {
        if has_buf {
            pbuf.recycle(bid);
            *recycled_count += 1;
        }
        try_finish_uring_close(core, ring, token);
        return;
    }

    if cqe.res == -ENOBUFS {
        if has_buf {
            pbuf.recycle(bid);
            *recycled_count += 1;
        }
        proxy_enobufs.push(token);
        return;
    }

    if timed_out {
        if has_buf {
            pbuf.recycle(bid);
            *recycled_count += 1;
        }
        if !send_in_flight {
            complete_proxy_error(
                core,
                ring,
                bgid,
                send_zc_enabled,
                token,
                StatusCode::BAD_GATEWAY,
            );
        }
        return;
    }

    if cqe.res <= 0 || !has_buf || send_failed {
        if has_buf {
            pbuf.recycle(bid);
            *recycled_count += 1;
        }
        if cqe.res == 0 && close_delim && !send_failed {
            // End of close-delimited streaming response: emit final HTTP/1.1 chunk.
            let emit_ok = if let Some(conn) = core.slab.get_mut(token) {
                conn.emit_app_bytes(b"0\r\n\r\n").is_ok()
            } else {
                false
            };
            if !emit_ok {
                begin_uring_close(core, ring, token);
                return;
            }
            if send_in_flight {
                if let Some(p) = core.slab.get_mut(token).and_then(|c| c.proxy.as_mut()) {
                    p.deferred_done = Some(false);
                }
            } else {
                finish_proxy_success(core, ring, bgid, send_zc_enabled, token, false);
            }
            return;
        }
        if from_pool && !is_streaming && resp_empty {
            // Stale pooled keep-alive socket closed before response: retry with a fresh socket.
            if send_in_flight {
                if let Some(p) = core.slab.get_mut(token).and_then(|c| c.proxy.as_mut()) {
                    p.deferred_retry = true;
                    if let Some(ufd) = p.up_fd {
                        unsafe { shutdown(ufd, SHUT_RDWR) };
                        let _ = ring.push_sqe(sqe_cancel_fd(ufd, token.with_tag(TAG_CANCEL)));
                    }
                }
            } else {
                if let Some(ufd) = core
                    .slab
                    .get_mut(token)
                    .and_then(|c| c.proxy.as_mut())
                    .and_then(|p| p.up_fd.take())
                {
                    let _ = ring.push_sqe(sqe_close(ufd, token.with_tag(TAG_PROXY_CLOSE)));
                }
                start_uring_proxy(core, ring, bgid, send_zc_enabled, token, false);
            }
            return;
        }
        if send_in_flight {
            if let Some(p) = core.slab.get_mut(token).and_then(|c| c.proxy.as_mut()) {
                p.send_failed = true;
                if let Some(ufd) = p.up_fd {
                    unsafe { shutdown(ufd, SHUT_RDWR) };
                    let _ = ring.push_sqe(sqe_cancel_fd(ufd, token.with_tag(TAG_CANCEL)));
                }
            }
        } else {
            complete_proxy_error(
                core,
                ring,
                bgid,
                send_zc_enabled,
                token,
                StatusCode::BAD_GATEWAY,
            );
        }
        return;
    }

    let bytes = pbuf.slice(bid, cqe.res as usize);
    if !is_streaming {
        if resp_empty {
            match scan_upstream_head(bytes) {
                UpHeadScan::NeedMore { discard_prefix } => {
                    if let Some(p) = core.slab.get_mut(token).and_then(|c| c.proxy.as_mut()) {
                        p.resp_buf.extend_from_slice(&bytes[discard_prefix..]);
                    }
                    pbuf.recycle(bid);
                    *recycled_count += 1;
                    arm_uring_proxy_recv(core, ring, bgid, token);
                }
                UpHeadScan::Invalid => {
                    pbuf.recycle(bid);
                    *recycled_count += 1;
                    abort_proxy_invalid(core, ring, bgid, send_zc_enabled, token);
                }
                UpHeadScan::Complete(parsed) => {
                    let outcome = process_proxy_parsed_head(core, token, bytes, parsed);
                    pbuf.recycle(bid);
                    *recycled_count += 1;
                    apply_proxy_recv_outcome(core, ring, bgid, send_zc_enabled, token, outcome);
                }
            }
        } else {
            let scan_res = {
                let Some(p) = core.slab.get_mut(token).and_then(|c| c.proxy.as_mut()) else {
                    pbuf.recycle(bid);
                    *recycled_count += 1;
                    return;
                };
                p.resp_buf.extend_from_slice(bytes);
                match scan_upstream_head(&p.resp_buf) {
                    UpHeadScan::NeedMore { discard_prefix } => {
                        if discard_prefix > 0 {
                            p.resp_buf.drain(..discard_prefix);
                        }
                        None
                    }
                    UpHeadScan::Invalid => Some(Err(())),
                    UpHeadScan::Complete(parsed) => {
                        let buf = std::mem::take(&mut p.resp_buf);
                        Some(Ok((buf, parsed)))
                    }
                }
            };
            pbuf.recycle(bid);
            *recycled_count += 1;
            match scan_res {
                None => arm_uring_proxy_recv(core, ring, bgid, token),
                Some(Err(())) => abort_proxy_invalid(core, ring, bgid, send_zc_enabled, token),
                Some(Ok((mut buf, parsed))) => {
                    let outcome = process_proxy_parsed_head(core, token, &buf, parsed);
                    buf.clear();
                    if let Some(p) = core.slab.get_mut(token).and_then(|c| c.proxy.as_mut()) {
                        p.resp_buf = buf;
                    }
                    apply_proxy_recv_outcome(core, ring, bgid, send_zc_enabled, token, outcome);
                }
            }
        }
    } else {
        let outcome = process_proxy_stream_chunk(core, token, bytes);
        pbuf.recycle(bid);
        *recycled_count += 1;
        apply_proxy_recv_outcome(core, ring, bgid, send_zc_enabled, token, outcome);
    }

    if *recycled_count >= 16 {
        pbuf.publish();
        *recycled_count = 0;
    }
}

#[cfg(target_os = "linux")]
enum ProxyRecvOutcome {
    Done { can_pool: bool },
    DeferredDone,
    Continue { flush_client: bool, arm_recv: bool },
    CloseClient,
    BadGateway,
}

#[cfg(target_os = "linux")]
fn abort_proxy_invalid(
    core: &mut WorkerCore,
    ring: &mut IoUring,
    bgid: u16,
    send_zc_enabled: &mut bool,
    token: ConnToken,
) {
    let send_busy = core
        .slab
        .get(token)
        .and_then(|c| c.proxy.as_ref())
        .is_some_and(|p| p.up_send_in_flight);
    if send_busy {
        if let Some(p) = core.slab.get_mut(token).and_then(|c| c.proxy.as_mut()) {
            p.send_failed = true;
            if let Some(ufd) = p.up_fd {
                unsafe { shutdown(ufd, SHUT_RDWR) };
                let _ = ring.push_sqe(sqe_cancel_fd(ufd, token.with_tag(TAG_CANCEL)));
            }
        }
    } else {
        complete_proxy_error(
            core,
            ring,
            bgid,
            send_zc_enabled,
            token,
            StatusCode::BAD_GATEWAY,
        );
    }
}

#[cfg(target_os = "linux")]
fn apply_proxy_recv_outcome(
    core: &mut WorkerCore,
    ring: &mut IoUring,
    bgid: u16,
    send_zc_enabled: &mut bool,
    token: ConnToken,
    outcome: ProxyRecvOutcome,
) {
    match outcome {
        ProxyRecvOutcome::Done { can_pool } => {
            finish_proxy_success(core, ring, bgid, send_zc_enabled, token, can_pool);
        }
        ProxyRecvOutcome::DeferredDone => {}
        ProxyRecvOutcome::Continue {
            flush_client,
            arm_recv,
        } => {
            if flush_client {
                execute_uring_action(
                    core,
                    ring,
                    bgid,
                    send_zc_enabled,
                    token,
                    DriveAction::WriteOut,
                );
            }
            if arm_recv {
                arm_uring_proxy_recv(core, ring, bgid, token);
            }
        }
        ProxyRecvOutcome::CloseClient => begin_uring_close(core, ring, token),
        ProxyRecvOutcome::BadGateway => {
            abort_proxy_invalid(core, ring, bgid, send_zc_enabled, token);
        }
    }
}

#[cfg(target_os = "linux")]
fn process_proxy_parsed_head(
    core: &mut WorkerCore,
    token: ConnToken,
    raw: &[u8],
    parsed: crate::runtime::fast_proxy::ParsedUpHead,
) -> ProxyRecvOutcome {
    let draining = core.slot.state.load(Ordering::Acquire) == WORKER_DRAINING;
    let date = core.date_cache.cached_str();
    let server_name = core.config.server_name.as_str();
    let dl = core.tick_now + core.config.timeouts.read_body_or_write;

    let Some(conn) = core.slab.get_mut(token) else {
        return ProxyRecvOutcome::CloseClient;
    };
    let Some(ref mut p) = conn.proxy else {
        return ProxyRecvOutcome::CloseClient;
    };
    p.record_health(parsed.status);

    let client_keep_alive =
        !draining && !conn.peer_closed && conn.active_keep_alive && !parsed.status.forces_close();
    let echo_ka = conn.active_echo_keep_alive && client_keep_alive;
    let no_body = p.is_head || parsed.status.forbids_body();
    let raw_head = &raw[parsed.head_start..parsed.head_end];
    let body_slice = &raw[parsed.body_start..];
    let is_tls_bio = conn.is_tls() && !conn.is_ktls_tx();

    // 1. Complete small known-length (or bodyless) response: single zero-alloc emit!
    if no_body
        || (!parsed.is_sse
            && !parsed.is_chunked
            && parsed
                .content_length
                .is_some_and(|cl| cl <= FAST_PROXY_BUFFER_LIMIT))
    {
        let cl = if no_body {
            0
        } else {
            parsed.content_length.unwrap_or(0)
        };
        if body_slice.len() >= cl {
            conn.keep_alive = client_keep_alive;
            let emit_ok = if is_tls_bio {
                conn.plain_out.clear();
                write_proxy_response_head(
                    raw_head,
                    &parsed,
                    client_keep_alive,
                    echo_ka,
                    date,
                    server_name,
                    parsed
                        .content_length
                        .or(if no_body { None } else { Some(0) }),
                    false,
                    &mut conn.plain_out,
                );
                if cl > 0 {
                    conn.plain_out.extend_from_slice(&body_slice[..cl]);
                }
                let mut plain = std::mem::take(&mut conn.plain_out);
                let r = conn.emit_app_bytes(&plain);
                plain.clear();
                conn.plain_out = plain;
                r.is_ok()
            } else {
                let dst = conn.wire_out_mut();
                write_proxy_response_head(
                    raw_head,
                    &parsed,
                    client_keep_alive,
                    echo_ka,
                    date,
                    server_name,
                    parsed
                        .content_length
                        .or(if no_body { None } else { Some(0) }),
                    false,
                    dst,
                );
                if cl > 0 {
                    dst.extend_from_slice(&body_slice[..cl]);
                }
                true
            };
            if !emit_ok {
                return ProxyRecvOutcome::CloseClient;
            }
            let can_pool = parsed.up_keep_alive && body_slice.len() == cl;
            let p = conn.proxy.as_mut().unwrap();
            if p.up_send_in_flight {
                p.deferred_done = Some(can_pool);
                return ProxyRecvOutcome::DeferredDone;
            }
            return ProxyRecvOutcome::Done { can_pool };
        }
    }

    // 2. Streaming / large / SSE / chunked / close-delimited pass-through on the same worker!
    conn.keep_alive = client_keep_alive;
    let (out_cl, out_chunked) = if !parsed.is_chunked && parsed.content_length.is_some() {
        (parsed.content_length, false)
    } else {
        (None, true)
    };

    let head_ok = if is_tls_bio {
        conn.plain_out.clear();
        write_proxy_response_head(
            raw_head,
            &parsed,
            client_keep_alive,
            echo_ka,
            date,
            server_name,
            out_cl,
            out_chunked,
            &mut conn.plain_out,
        );
        let mut plain = std::mem::take(&mut conn.plain_out);
        let r = conn.emit_app_bytes(&plain);
        plain.clear();
        conn.plain_out = plain;
        r.is_ok()
    } else {
        let dst = conn.wire_out_mut();
        write_proxy_response_head(
            raw_head,
            &parsed,
            client_keep_alive,
            echo_ka,
            date,
            server_name,
            out_cl,
            out_chunked,
            dst,
        );
        true
    };
    if !head_ok {
        return ProxyRecvOutcome::CloseClient;
    }

    let p = conn.proxy.as_mut().unwrap();
    p.stream_up_keep_alive = parsed.up_keep_alive;

    if parsed.is_chunked {
        p.stream_mode =
            ProxyStreamMode::StreamingChunked(Box::new(ChunkedDecoder::new(usize::MAX)));
        core.timers.schedule(token, TimerKind::BodyOrWrite, dl);
        if !body_slice.is_empty() {
            return process_proxy_stream_chunk(core, token, body_slice);
        }
    } else if let Some(cl) = parsed.content_length {
        p.stream_mode = ProxyStreamMode::StreamingFixed { remaining: cl };
        core.timers.schedule(token, TimerKind::BodyOrWrite, dl);
        if !body_slice.is_empty() {
            return process_proxy_stream_chunk(core, token, body_slice);
        }
    } else {
        p.stream_mode = ProxyStreamMode::StreamingCloseDelimited;
        p.stream_up_keep_alive = false;
        core.timers.schedule(token, TimerKind::BodyOrWrite, dl);
        if !body_slice.is_empty() {
            return process_proxy_stream_chunk(core, token, body_slice);
        }
    }

    let Some(conn) = core.slab.get_mut(token) else {
        return ProxyRecvOutcome::CloseClient;
    };
    let flush_client = !conn.send_in_flight && conn.has_unsent_out();
    let buffered = conn.out_buf.len().saturating_sub(conn.out_sent) + conn.pending_out.len();
    let arm_recv = buffered < FAST_PROXY_BACKPRESSURE_LIMIT;
    if !arm_recv {
        if let Some(ref mut p) = conn.proxy {
            p.recv_paused_backpressure = true;
        }
    }
    ProxyRecvOutcome::Continue {
        flush_client,
        arm_recv,
    }
}

#[cfg(target_os = "linux")]
fn process_proxy_stream_chunk(
    core: &mut WorkerCore,
    token: ConnToken,
    bytes: &[u8],
) -> ProxyRecvOutcome {
    let dl = core.tick_now + core.config.timeouts.read_body_or_write;
    let Some(conn) = core.slab.get_mut(token) else {
        return ProxyRecvOutcome::CloseClient;
    };
    let Some(mut proxy) = conn.proxy.take() else {
        return ProxyRecvOutcome::CloseClient;
    };

    let outcome = match proxy.stream_mode {
        ProxyStreamMode::StreamingFixed { ref mut remaining } => {
            let take = bytes.len().min(*remaining);
            if take > 0 && conn.emit_app_bytes(&bytes[..take]).is_err() {
                conn.proxy = Some(proxy);
                return ProxyRecvOutcome::CloseClient;
            }
            *remaining -= take;
            if *remaining == 0 {
                let can_pool = proxy.stream_up_keep_alive && take == bytes.len();
                if proxy.up_send_in_flight {
                    proxy.deferred_done = Some(can_pool);
                    ProxyRecvOutcome::DeferredDone
                } else {
                    ProxyRecvOutcome::Done { can_pool }
                }
            } else {
                let flush_client = !conn.send_in_flight && conn.has_unsent_out();
                let buffered =
                    conn.out_buf.len().saturating_sub(conn.out_sent) + conn.pending_out.len();
                let arm_recv = buffered < FAST_PROXY_BACKPRESSURE_LIMIT;
                if !arm_recv {
                    proxy.recv_paused_backpressure = true;
                }
                ProxyRecvOutcome::Continue {
                    flush_client,
                    arm_recv,
                }
            }
        }
        ProxyStreamMode::StreamingChunked(ref mut dec) => {
            let mut decoded = std::mem::take(&mut conn.stream_scratch);
            decoded.clear();
            let res = dec.decode(bytes, &mut decoded);
            let mut wire_chunk = std::mem::take(&mut conn.plain_out);
            wire_chunk.clear();
            let out_res = match res {
                BodyDecode::Complete { consumed, trailers } => {
                    if !decoded.is_empty() {
                        conn.codec
                            .encode_stream_chunk(&decoded, true, &mut wire_chunk);
                    }
                    let tr = if trailers.is_empty() {
                        None
                    } else {
                        Some(&trailers)
                    };
                    conn.codec.encode_stream_end(true, tr, &mut wire_chunk);
                    let ok = conn.emit_app_bytes(&wire_chunk).is_ok();
                    if !ok {
                        ProxyRecvOutcome::CloseClient
                    } else {
                        let can_pool = proxy.stream_up_keep_alive && consumed == bytes.len();
                        if proxy.up_send_in_flight {
                            proxy.deferred_done = Some(can_pool);
                            ProxyRecvOutcome::DeferredDone
                        } else {
                            ProxyRecvOutcome::Done { can_pool }
                        }
                    }
                }
                BodyDecode::NeedMore { .. } => {
                    if !decoded.is_empty() {
                        conn.codec
                            .encode_stream_chunk(&decoded, true, &mut wire_chunk);
                        if conn.emit_app_bytes(&wire_chunk).is_err() {
                            decoded.clear();
                            conn.stream_scratch = decoded;
                            wire_chunk.clear();
                            conn.plain_out = wire_chunk;
                            conn.proxy = Some(proxy);
                            return ProxyRecvOutcome::CloseClient;
                        }
                    }
                    let flush_client = !conn.send_in_flight && conn.has_unsent_out();
                    let buffered =
                        conn.out_buf.len().saturating_sub(conn.out_sent) + conn.pending_out.len();
                    let arm_recv = buffered < FAST_PROXY_BACKPRESSURE_LIMIT;
                    if !arm_recv {
                        proxy.recv_paused_backpressure = true;
                    }
                    ProxyRecvOutcome::Continue {
                        flush_client,
                        arm_recv,
                    }
                }
                BodyDecode::Error { .. } => ProxyRecvOutcome::CloseClient,
            };
            decoded.clear();
            conn.stream_scratch = decoded;
            wire_chunk.clear();
            conn.plain_out = wire_chunk;
            out_res
        }
        ProxyStreamMode::StreamingCloseDelimited => {
            if !bytes.is_empty() {
                let mut wire_chunk = std::mem::take(&mut conn.plain_out);
                wire_chunk.clear();
                conn.codec.encode_stream_chunk(bytes, true, &mut wire_chunk);
                let ok = conn.emit_app_bytes(&wire_chunk).is_ok();
                wire_chunk.clear();
                conn.plain_out = wire_chunk;
                if !ok {
                    conn.proxy = Some(proxy);
                    return ProxyRecvOutcome::CloseClient;
                }
            }
            let flush_client = !conn.send_in_flight && conn.has_unsent_out();
            let buffered =
                conn.out_buf.len().saturating_sub(conn.out_sent) + conn.pending_out.len();
            let arm_recv = buffered < FAST_PROXY_BACKPRESSURE_LIMIT;
            if !arm_recv {
                proxy.recv_paused_backpressure = true;
            }
            ProxyRecvOutcome::Continue {
                flush_client,
                arm_recv,
            }
        }
        ProxyStreamMode::BufferingHead => ProxyRecvOutcome::BadGateway,
    };

    conn.proxy = Some(proxy);
    core.timers.schedule(token, TimerKind::BodyOrWrite, dl);
    outcome
}

// ---------------------------------------------------------------------------
// epoll backend worker loop (edge-triggered, 1-time registration per fd)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn run_epoll(slot: Arc<WorkerSlot>, mut ctx: WorkerContext, ready: Arc<(Mutex<bool>, Condvar)>) {
    let ep = match Epoll::new() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("ferro-http: worker {} epoll init failed: {e}", slot.index);
            slot.state.store(WORKER_STOPPED, Ordering::Release);
            signal_ready(&ready);
            return;
        }
    };

    let efd = slot.wake_read_fd();
    if let Err(e) = ep.add(efd, EPOLLIN, WAKE_TOKEN) {
        eprintln!(
            "ferro-http: worker {} epoll add eventfd failed: {e}",
            slot.index
        );
        slot.state.store(WORKER_STOPPED, Ordering::Release);
        signal_ready(&ready);
        return;
    }

    let mut reuseport_listen_fd = ctx.reuseport_listen_fd.take();
    if let Some(ref lfd) = reuseport_listen_fd {
        if let Err(e) = ep.add(lfd.as_raw_fd(), EPOLLIN | EPOLLET, LISTEN_TOKEN) {
            eprintln!(
                "ferro-http: worker {} epoll add reuseport listener failed: {e}",
                slot.index
            );
            slot.state.store(WORKER_STOPPED, Ordering::Release);
            signal_ready(&ready);
            return;
        }
    }

    signal_ready(&ready);

    let mut core = WorkerCore::new(slot.clone(), ctx);
    let mut events = [epoll_event { events: 0, data: 0 }; 64];
    let mut read_buf = vec![0u8; 8192];
    let mut idle_tokens = Vec::with_capacity(64);

    while slot.state.load(Ordering::Acquire) != WORKER_STOPPED {
        if slot.state.load(Ordering::Acquire) == WORKER_DRAINING {
            if let Some(lfd) = reuseport_listen_fd.take() {
                let _ = ep.delete(lfd.as_raw_fd());
                drop(lfd);
            }
            core.timers.drain_idle(&mut idle_tokens);
            for tok in idle_tokens.drain(..) {
                close_epoll_conn(&mut core, tok);
            }
            if core.slab.is_empty() {
                slot.state.store(WORKER_STOPPED, Ordering::Release);
                break;
            }
        }

        let now = Instant::now();
        let mut expired = std::mem::take(&mut core.expired_scratch);
        core.timers.drain_expired(now, &mut expired);
        for tok in expired.drain(..) {
            let action = core.on_timer_expired(tok);
            execute_epoll_action(&mut core, tok, action, &mut read_buf);
        }
        core.expired_scratch = expired;

        if slot.state.load(Ordering::Acquire) == WORKER_DRAINING && core.slab.is_empty() {
            slot.state.store(WORKER_STOPPED, Ordering::Release);
            break;
        }

        let timeout_ms = if core.slab.is_empty() {
            -1
        } else {
            core.timers
                .next_wait_ms(Instant::now())
                .map(|m| m.min(i32::MAX as i64) as i32)
                .unwrap_or(-1)
        };

        let ready_count = match ep.wait(&mut events, timeout_ms) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("ferro-http: worker {} epoll_wait failed: {e}", slot.index);
                break;
            }
        };

        let work_start = Instant::now();
        core.refresh_tick(work_start);
        for ev in &events[..ready_count] {
            let data = ev.data;
            let mask = ev.events;

            if data == LISTEN_TOKEN {
                if let Some(ref lfd) = reuseport_listen_fd {
                    let raw_lfd = lfd.as_raw_fd();
                    loop {
                        let fd = accept_nonblocking(raw_lfd);
                        if fd < 0 {
                            let err = last_os_error().raw_os_error();
                            if err == Some(EINTR) {
                                continue;
                            }
                            break;
                        }
                        if slot.state.load(Ordering::Acquire)
                            != crate::runtime::pool::WORKER_RUNNING
                        {
                            unsafe { close(fd) };
                            break;
                        }
                        if let Some(tok) = core.accept_direct_fd(fd) {
                            let watch = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET;
                            if ep.add(fd, watch, tok.with_tag(0)).is_err() {
                                close_epoll_conn(&mut core, tok);
                            }
                        }
                    }
                }
                continue;
            }

            if data == WAKE_TOKEN {
                slot.drain_wake();
                slot.control_wake_pending.store(false, Ordering::Release);

                let fds = slot.take_pending_fds();
                for fd in fds {
                    if let Some(tok) = core.accept_fd(fd) {
                        let watch = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET;
                        if ep.add(fd, watch, tok.with_tag(0)).is_err() {
                            close_epoll_conn(&mut core, tok);
                        }
                    }
                }

                let completed = core.take_offload_completions();
                for done in completed {
                    let tok = done.token;
                    let action = core.on_offload_done(done);
                    execute_epoll_action(&mut core, tok, action, &mut read_buf);
                }

                let wakes = core.take_wakes();
                for key in wakes {
                    let (tok, action) = core.on_wake(key);
                    execute_epoll_action(&mut core, tok, action, &mut read_buf);
                }
                continue;
            }

            let (_, token) = ConnToken::unpack(data);
            if core.slab.get(token).is_none() {
                continue;
            }

            if (mask & (EPOLLERR | EPOLLHUP)) != 0 {
                close_epoll_conn(&mut core, token);
                continue;
            }

            if (mask & EPOLLRDHUP) != 0 {
                if let Some(conn) = core.slab.get_mut(token) {
                    conn.peer_closed = true;
                    conn.keep_alive = false;
                }
            }

            if (mask & (EPOLLIN | EPOLLRDHUP)) != 0 {
                drain_epoll_read(&mut core, token, &mut read_buf);
            }

            if (mask & EPOLLOUT) != 0 {
                let action = core.slab.get(token).and_then(|conn| {
                    if conn.state == ConnState::Closing {
                        None
                    } else if conn.has_unsent_out() {
                        Some(DriveAction::WriteOut)
                    } else if conn.state == ConnState::Writing
                        && conn.can_use_sendfile()
                        && matches!(conn.payload, ResponsePayload::File(_))
                    {
                        Some(DriveAction::WriteFile)
                    } else {
                        None
                    }
                });
                if let Some(action) = action {
                    execute_epoll_action(&mut core, token, action, &mut read_buf);
                }
            }
        }

        let elapsed = work_start.elapsed().as_nanos() as u64;
        slot.busy_ns.fetch_add(elapsed, Ordering::Relaxed);
    }

    slot.state.store(WORKER_STOPPED, Ordering::Release);
    for tok in core.slab.active_tokens() {
        close_epoll_conn(&mut core, tok);
    }
}

#[cfg(target_os = "linux")]
fn drain_epoll_read(core: &mut WorkerCore, token: ConnToken, scratch: &mut [u8]) {
    loop {
        let fd = match core.slab.get(token) {
            Some(c) if c.state != ConnState::Closing => c.fd,
            _ => return,
        };
        let n = unsafe { read(fd, scratch.as_mut_ptr().cast(), scratch.len()) };
        if n > 0 {
            let action = core.feed_bytes(token, &scratch[..n as usize]);
            execute_epoll_action(core, token, action, scratch);
            if core.slab.get(token).is_none() {
                return;
            }
            continue;
        }
        if n == 0 {
            let action = core.on_tcp_eof(token);
            execute_epoll_action(core, token, action, scratch);
            return;
        }
        let err = last_os_error().raw_os_error();
        if err == Some(EINTR) {
            continue;
        }
        if err == Some(EAGAIN) {
            return;
        }
        if err == Some(EIO) && core.slab.get(token).is_some_and(|c| c.is_ktls_rx()) {
            let action = core.on_tls_close_notify(token);
            execute_epoll_action(core, token, action, scratch);
            return;
        }
        close_epoll_conn(core, token);
        return;
    }
}

#[cfg(target_os = "linux")]
fn execute_epoll_action(
    core: &mut WorkerCore,
    token: ConnToken,
    mut action: DriveAction,
    scratch: &mut [u8],
) {
    loop {
        match action {
            DriveAction::Wait
            | DriveAction::StartProxy
            | DriveAction::ProxyResumeRecv
            | DriveAction::ProxyTimeout => return,
            DriveAction::WriteOut => {
                let mut blocked = false;
                loop {
                    let Some(conn) = core.slab.get_mut(token) else {
                        return;
                    };
                    if !conn.has_unsent_out() {
                        break;
                    }
                    let has_plain_file =
                        conn.can_use_sendfile() && matches!(conn.payload, ResponsePayload::File(_));
                    let flags = if has_plain_file {
                        conn.corked = true;
                        MSG_NOSIGNAL | MSG_MORE
                    } else {
                        MSG_NOSIGNAL
                    };
                    let slice = conn.unsent_out();
                    let n = unsafe { send(conn.fd, slice.as_ptr().cast(), slice.len(), flags) };
                    if n > 0 {
                        conn.out_sent += n as usize;
                        continue;
                    }
                    let err = last_os_error().raw_os_error();
                    if err == Some(EINTR) {
                        continue;
                    }
                    if err == Some(EAGAIN) {
                        blocked = true;
                        break;
                    }
                    close_epoll_conn(core, token);
                    return;
                }
                if blocked {
                    let dl = Instant::now() + core.config.timeouts.read_body_or_write;
                    core.timers.schedule(token, TimerKind::BodyOrWrite, dl);
                    return;
                }
                action = core.on_out_buf_drained(token);
            }
            DriveAction::WriteFile => match core.pump_sendfile(token) {
                Ok(true) => action = core.finish_response(token),
                Ok(false) => return,
                Err(()) => {
                    close_epoll_conn(core, token);
                    return;
                }
            },
            DriveAction::LingeringClose => {
                let Some(conn) = core.slab.get_mut(token) else {
                    return;
                };
                if !conn.shutdown_issued {
                    conn.shutdown_issued = true;
                    unsafe { shutdown(conn.fd, SHUT_WR) };
                }
                drain_epoll_read(core, token, scratch);
                return;
            }
            DriveAction::CloseNow => {
                close_epoll_conn(core, token);
                return;
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn close_epoll_conn(core: &mut WorkerCore, token: ConnToken) {
    if let Some(fd) = core.remove_connection(token) {
        // Closing an fd automatically removes it from the epoll interest list.
        unsafe { close(fd) };
    }
}

// ---------------------------------------------------------------------------
// macOS kqueue backend worker loop (edge-triggered reads + on-demand writes)
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
fn run_kqueue(slot: Arc<WorkerSlot>, mut ctx: WorkerContext, ready: Arc<(Mutex<bool>, Condvar)>) {
    let kq = match Kqueue::new() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("ferro-http: worker {} kqueue init failed: {e}", slot.index);
            slot.state.store(WORKER_STOPPED, Ordering::Release);
            signal_ready(&ready);
            return;
        }
    };

    if let Err(e) = kq.add_read(slot.wake_read_fd(), WAKE_TOKEN, false) {
        eprintln!(
            "ferro-http: worker {} kqueue add wake fd failed: {e}",
            slot.index
        );
        slot.state.store(WORKER_STOPPED, Ordering::Release);
        signal_ready(&ready);
        return;
    }

    let mut reuseport_listen_fd = ctx.reuseport_listen_fd.take();
    if let Some(ref lfd) = reuseport_listen_fd {
        if let Err(e) = kq.add_read(lfd.as_raw_fd(), LISTEN_TOKEN, true) {
            eprintln!(
                "ferro-http: worker {} kqueue add reuseport listener failed: {e}",
                slot.index
            );
            slot.state.store(WORKER_STOPPED, Ordering::Release);
            signal_ready(&ready);
            return;
        }
    }

    signal_ready(&ready);

    let mut core = WorkerCore::new(slot.clone(), ctx);
    let mut events = [kevent::zeroed(); 64];
    let mut changes: Vec<kevent> = Vec::with_capacity(64);
    let mut read_buf = vec![0u8; 8192];
    let mut idle_tokens = Vec::with_capacity(64);

    while slot.state.load(Ordering::Acquire) != WORKER_STOPPED {
        if slot.state.load(Ordering::Acquire) == WORKER_DRAINING {
            drop(reuseport_listen_fd.take());
            core.timers.drain_idle(&mut idle_tokens);
            for tok in idle_tokens.drain(..) {
                close_kqueue_conn(&mut core, &mut changes, tok);
            }
            if core.slab.is_empty() {
                slot.state.store(WORKER_STOPPED, Ordering::Release);
                break;
            }
        }

        let now = Instant::now();
        let mut expired = std::mem::take(&mut core.expired_scratch);
        core.timers.drain_expired(now, &mut expired);
        for tok in expired.drain(..) {
            let action = core.on_timer_expired(tok);
            execute_kqueue_action(&mut core, &mut changes, tok, action, &mut read_buf);
        }
        core.expired_scratch = expired;

        if slot.state.load(Ordering::Acquire) == WORKER_DRAINING && core.slab.is_empty() {
            slot.state.store(WORKER_STOPPED, Ordering::Release);
            break;
        }

        let timeout_ms = if core.slab.is_empty() {
            -1
        } else {
            core.timers
                .next_wait_ms(Instant::now())
                .map(|m| m.min(i32::MAX as i64) as i32)
                .unwrap_or(-1)
        };

        let ready_count = match kq.wait_with_changes(&changes, &mut events, timeout_ms) {
            Ok(n) => {
                changes.clear();
                n
            }
            Err(e) => {
                eprintln!("ferro-http: worker {} kevent wait failed: {e}", slot.index);
                break;
            }
        };

        let work_start = Instant::now();
        core.refresh_tick(work_start);
        for ev in &events[..ready_count] {
            let tok_raw = ev.token();

            if tok_raw == LISTEN_TOKEN {
                if let Some(ref lfd) = reuseport_listen_fd {
                    let raw_lfd = lfd.as_raw_fd();
                    loop {
                        let fd = accept_nonblocking(raw_lfd);
                        if fd < 0 {
                            let err = last_os_error().raw_os_error();
                            if err == Some(EINTR) {
                                continue;
                            }
                            break;
                        }
                        if slot.state.load(Ordering::Acquire)
                            != crate::runtime::pool::WORKER_RUNNING
                        {
                            unsafe { close(fd) };
                            break;
                        }
                        if let Some(tok) = core.accept_direct_fd(fd) {
                            changes.push(kevent::new(
                                fd as usize,
                                EVFILT_READ,
                                EV_ADD | EV_ENABLE | EV_CLEAR,
                                0,
                                0,
                                tok.with_tag(0),
                            ));
                            if changes.len() >= 128 {
                                let _ = kq.apply(&changes);
                                changes.clear();
                            }
                        }
                    }
                }
                continue;
            }

            if tok_raw == WAKE_TOKEN {
                slot.drain_wake();
                slot.control_wake_pending.store(false, Ordering::Release);

                let fds = slot.take_pending_fds();
                for fd in fds {
                    if let Some(tok) = core.accept_fd(fd) {
                        changes.push(kevent::new(
                            fd as usize,
                            EVFILT_READ,
                            EV_ADD | EV_ENABLE | EV_CLEAR,
                            0,
                            0,
                            tok.with_tag(0),
                        ));
                        if changes.len() >= 128 {
                            let _ = kq.apply(&changes);
                            changes.clear();
                        }
                    }
                }

                let completed = core.take_offload_completions();
                for done in completed {
                    let tok = done.token;
                    let action = core.on_offload_done(done);
                    execute_kqueue_action(&mut core, &mut changes, tok, action, &mut read_buf);
                }

                let wakes = core.take_wakes();
                for key in wakes {
                    let (tok, action) = core.on_wake(key);
                    execute_kqueue_action(&mut core, &mut changes, tok, action, &mut read_buf);
                }
                continue;
            }

            let (_, token) = ConnToken::unpack(tok_raw);
            if core.slab.get(token).is_none() {
                continue;
            }

            if (ev.flags & EV_ERROR) != 0 {
                close_kqueue_conn(&mut core, &mut changes, token);
                continue;
            }

            if ev.filter == EVFILT_READ {
                drain_kqueue_read(&mut core, &mut changes, token, &mut read_buf);
                if (ev.flags & EV_EOF) != 0 {
                    if let Some(conn) = core.slab.get(token) {
                        if !conn.peer_closed {
                            let action = core.on_tcp_eof(token);
                            execute_kqueue_action(
                                &mut core,
                                &mut changes,
                                token,
                                action,
                                &mut read_buf,
                            );
                        }
                    }
                }
            } else if ev.filter == EVFILT_WRITE {
                if let Some(conn) = core.slab.get_mut(token) {
                    conn.pollout_armed = false;
                }
                let action = core.slab.get(token).and_then(|conn| {
                    if conn.state == ConnState::Closing {
                        None
                    } else if conn.has_unsent_out() {
                        Some(DriveAction::WriteOut)
                    } else if conn.state == ConnState::Writing
                        && conn.can_use_sendfile()
                        && matches!(conn.payload, ResponsePayload::File(_))
                    {
                        Some(DriveAction::WriteFile)
                    } else {
                        None
                    }
                });
                if let Some(action) = action {
                    execute_kqueue_action(&mut core, &mut changes, token, action, &mut read_buf);
                } else if (ev.flags & EV_EOF) != 0 {
                    close_kqueue_conn(&mut core, &mut changes, token);
                }
            }
        }

        let elapsed = work_start.elapsed().as_nanos() as u64;
        slot.busy_ns.fetch_add(elapsed, Ordering::Relaxed);
    }

    slot.state.store(WORKER_STOPPED, Ordering::Release);
    for tok in core.slab.active_tokens() {
        close_kqueue_conn(&mut core, &mut changes, tok);
    }
}

#[cfg(target_os = "macos")]
fn drain_kqueue_read(
    core: &mut WorkerCore,
    changes: &mut Vec<kevent>,
    token: ConnToken,
    scratch: &mut [u8],
) {
    loop {
        let fd = match core.slab.get(token) {
            Some(c) if c.state != ConnState::Closing => c.fd,
            _ => return,
        };
        let n = unsafe { read(fd, scratch.as_mut_ptr().cast(), scratch.len()) };
        if n > 0 {
            let action = core.feed_bytes(token, &scratch[..n as usize]);
            execute_kqueue_action(core, changes, token, action, scratch);
            if core.slab.get(token).is_none() {
                return;
            }
            continue;
        }
        if n == 0 {
            let action = core.on_tcp_eof(token);
            execute_kqueue_action(core, changes, token, action, scratch);
            return;
        }
        let err = last_os_error().raw_os_error();
        if err == Some(EINTR) {
            continue;
        }
        if err == Some(EAGAIN) {
            return;
        }
        close_kqueue_conn(core, changes, token);
        return;
    }
}

#[cfg(target_os = "macos")]
fn execute_kqueue_action(
    core: &mut WorkerCore,
    changes: &mut Vec<kevent>,
    token: ConnToken,
    mut action: DriveAction,
    scratch: &mut [u8],
) {
    loop {
        match action {
            DriveAction::Wait => return,
            DriveAction::WriteOut => {
                let mut blocked = false;
                loop {
                    let Some(conn) = core.slab.get_mut(token) else {
                        return;
                    };
                    if !conn.has_unsent_out() {
                        break;
                    }
                    let slice = conn.unsent_out();
                    let n =
                        unsafe { send(conn.fd, slice.as_ptr().cast(), slice.len(), MSG_NOSIGNAL) };
                    if n > 0 {
                        conn.out_sent += n as usize;
                        continue;
                    }
                    let err = last_os_error().raw_os_error();
                    if err == Some(EINTR) {
                        continue;
                    }
                    if err == Some(EAGAIN) {
                        blocked = true;
                        break;
                    }
                    close_kqueue_conn(core, changes, token);
                    return;
                }
                if blocked {
                    let dl = Instant::now() + core.config.timeouts.read_body_or_write;
                    core.timers.schedule(token, TimerKind::BodyOrWrite, dl);
                    if let Some(conn) = core.slab.get_mut(token) {
                        if !conn.pollout_armed {
                            changes.push(kevent::new(
                                conn.fd as usize,
                                EVFILT_WRITE,
                                EV_ADD | EV_ENABLE | EV_ONESHOT,
                                0,
                                0,
                                token.with_tag(0),
                            ));
                            conn.pollout_armed = true;
                        }
                    }
                    return;
                }
                action = core.on_out_buf_drained(token);
            }
            DriveAction::WriteFile => match core.pump_sendfile(token) {
                Ok(true) => action = core.finish_response(token),
                Ok(false) => {
                    if let Some(conn) = core.slab.get_mut(token) {
                        if !conn.pollout_armed {
                            changes.push(kevent::new(
                                conn.fd as usize,
                                EVFILT_WRITE,
                                EV_ADD | EV_ENABLE | EV_ONESHOT,
                                0,
                                0,
                                token.with_tag(0),
                            ));
                            conn.pollout_armed = true;
                        }
                    }
                    return;
                }
                Err(()) => {
                    close_kqueue_conn(core, changes, token);
                    return;
                }
            },
            DriveAction::LingeringClose => {
                let Some(conn) = core.slab.get_mut(token) else {
                    return;
                };
                if !conn.shutdown_issued {
                    conn.shutdown_issued = true;
                    unsafe { shutdown(conn.fd, SHUT_WR) };
                }
                drain_kqueue_read(core, changes, token, scratch);
                return;
            }
            DriveAction::CloseNow => {
                close_kqueue_conn(core, changes, token);
                return;
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn close_kqueue_conn(core: &mut WorkerCore, changes: &mut Vec<kevent>, token: ConnToken) {
    if let Some(fd) = core.remove_connection(token) {
        let ident = fd as usize;
        changes.retain(|ev| ev.ident != ident);
        // Closing an fd automatically removes all kqueue filters attached to it.
        unsafe { close(fd) };
    }
}
