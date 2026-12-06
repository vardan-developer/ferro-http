pub(crate) mod frame;
pub(crate) mod handshake;

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::Waker;

use crate::http::{Request, Response, StatusCode};
use crate::protocol::ws::frame::{
    encode_close_frame, encode_data_frame, encode_frame, OP_BINARY, OP_PING, OP_PONG, OP_TEXT,
};
use crate::routing::Handler;

static NEXT_WS_ID: AtomicU64 = AtomicU64::new(1);
const DEFAULT_WS_OUT_CAPACITY: usize = 256;
const MAX_WS_DRAIN_FRAMES: usize = 64;
const MAX_WS_DRAIN_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsSendError {
    /// Outbound queue for this WebSocket connection is full (backpressure).
    Full,
    /// WebSocket connection has closed or initiated close.
    Closed,
}

impl fmt::Display for WsSendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full => f.write_str("websocket outbound queue is full"),
            Self::Closed => f.write_str("websocket connection is closed"),
        }
    }
}

impl std::error::Error for WsSendError {}

struct WsOutState {
    queue: VecDeque<Vec<u8>>,
    capacity: usize,
    closed: bool,
    close_requested: bool,
    waker: Option<Waker>,
}

/// Worker-side outbound frame queue backing one active WebSocket connection's [`WsSender`].
pub(crate) struct WsOutQueue {
    state: Arc<Mutex<WsOutState>>,
    pending_flag: Arc<AtomicBool>,
}

impl WsOutQueue {
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    pub(crate) fn new_pair(deflate: bool) -> (Self, WsSender) {
        let state = Arc::new(Mutex::new(WsOutState {
            queue: VecDeque::new(),
            capacity: DEFAULT_WS_OUT_CAPACITY,
            closed: false,
            close_requested: false,
            waker: None,
        }));
        let pending_flag = Arc::new(AtomicBool::new(false));
        let id = NEXT_WS_ID.fetch_add(1, Ordering::Relaxed);
        (
            Self {
                state: Arc::clone(&state),
                pending_flag: Arc::clone(&pending_flag),
            },
            WsSender {
                id,
                deflate,
                state,
                pending_flag,
            },
        )
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    pub(crate) fn set_waker(&self, waker: Waker) {
        let should_wake = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed {
                return;
            }
            st.waker = Some(waker.clone());
            !st.queue.is_empty()
        };
        if should_wake {
            waker.wake();
        }
    }

    #[inline]
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    pub(crate) fn has_pending(&self) -> bool {
        self.pending_flag.load(Ordering::Acquire)
    }

    /// Drains up to one batch of pre-encoded server frames into `dst`.
    /// Returns `(drained_close_frame, has_more_queued)`.
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    pub(crate) fn drain_into(&self, dst: &mut Vec<u8>, already_closing: bool) -> (bool, bool) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if already_closing {
            st.closed = true;
            st.queue.clear();
            st.waker = None;
            self.pending_flag.store(false, Ordering::Release);
            return (false, false);
        }
        let mut frames = 0usize;
        let start_len = dst.len();
        while frames < MAX_WS_DRAIN_FRAMES {
            let Some(frame) = st.queue.pop_front() else {
                break;
            };
            dst.extend_from_slice(&frame);
            frames += 1;
            if dst.len() - start_len >= MAX_WS_DRAIN_BYTES {
                break;
            }
        }
        let has_more = !st.queue.is_empty();
        self.pending_flag.store(has_more, Ordering::Release);
        let drained_close = !has_more && st.close_requested;
        if drained_close {
            st.closed = true;
            st.waker = None;
        }
        (drained_close, has_more)
    }

    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    pub(crate) fn mark_closed(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        st.queue.clear();
        st.waker = None;
        self.pending_flag.store(false, Ordering::Release);
    }
}

/// Thread-safe handle to push WebSocket frames to a live connection from any thread or async task.
#[derive(Clone)]
pub struct WsSender {
    id: u64,
    deflate: bool,
    state: Arc<Mutex<WsOutState>>,
    pending_flag: Arc<AtomicBool>,
}

impl fmt::Debug for WsSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsSender")
            .field("id", &self.id)
            .field("deflate", &self.deflate)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl WsSender {
    #[inline]
    pub fn id(&self) -> u64 {
        self.id
    }

    #[inline]
    pub fn is_compressed(&self) -> bool {
        self.deflate
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed || st.close_requested
    }

    pub fn send_text(&self, text: &str) -> Result<(), WsSendError> {
        let mut frame = Vec::with_capacity(text.len() + 10);
        encode_data_frame(OP_TEXT, text.as_bytes(), self.deflate, &mut frame);
        self.send_raw_frame(frame)
    }

    pub fn send_binary(&self, data: &[u8]) -> Result<(), WsSendError> {
        let mut frame = Vec::with_capacity(data.len() + 10);
        encode_data_frame(OP_BINARY, data, self.deflate, &mut frame);
        self.send_raw_frame(frame)
    }

    pub fn send_ping(&self, data: &[u8]) -> Result<(), WsSendError> {
        let capped = &data[..data.len().min(125)];
        let mut frame = Vec::with_capacity(capped.len() + 4);
        encode_frame(OP_PING, capped, &mut frame);
        self.send_raw_frame(frame)
    }

    pub fn close(&self, code: u16, reason: &str) -> Result<(), WsSendError> {
        let mut frame = Vec::with_capacity(reason.len().min(123) + 6);
        encode_close_frame(Some(code), reason, &mut frame);
        let waker = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed || st.close_requested {
                return Err(WsSendError::Closed);
            }
            st.close_requested = true;
            st.queue.push_back(frame);
            self.pending_flag.store(true, Ordering::Release);
            st.waker.clone()
        };
        if let Some(w) = waker {
            w.wake();
        }
        Ok(())
    }

    fn send_raw_frame(&self, frame: Vec<u8>) -> Result<(), WsSendError> {
        let waker = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.closed || st.close_requested {
                return Err(WsSendError::Closed);
            }
            if st.queue.len() >= st.capacity {
                return Err(WsSendError::Full);
            }
            st.queue.push_back(frame);
            self.pending_flag.store(true, Ordering::Release);
            st.waker.clone()
        };
        if let Some(w) = waker {
            w.wake();
        }
        Ok(())
    }
}

/// Thread-safe topic-based Pub/Sub hub for broadcasting messages across WebSocket connections.
#[derive(Clone, Default)]
pub struct WsHub {
    topics: Arc<RwLock<HashMap<String, HashMap<u64, WsSender>>>>,
}

impl fmt::Debug for WsHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.topics.read().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("WsHub")
            .field("topic_count", &guard.len())
            .finish()
    }
}

impl WsHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn subscribe(&self, topic: impl Into<String>, sender: &WsSender) {
        if sender.is_closed() {
            return;
        }
        let mut guard = self.topics.write().unwrap_or_else(|e| e.into_inner());
        guard
            .entry(topic.into())
            .or_default()
            .insert(sender.id(), sender.clone());
    }

    pub fn unsubscribe(&self, topic: &str, sender_id: u64) -> bool {
        let mut guard = self.topics.write().unwrap_or_else(|e| e.into_inner());
        let Some(subs) = guard.get_mut(topic) else {
            return false;
        };
        let removed = subs.remove(&sender_id).is_some();
        if subs.is_empty() {
            guard.remove(topic);
        }
        removed
    }

    pub fn unsubscribe_all(&self, sender_id: u64) {
        let mut guard = self.topics.write().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, subs| {
            subs.remove(&sender_id);
            !subs.is_empty()
        });
    }

    pub fn publish_text(&self, topic: &str, text: &str) -> usize {
        self.publish_frame(topic, None, OP_TEXT, text.as_bytes())
    }

    pub fn publish_text_except(&self, topic: &str, exclude_id: u64, text: &str) -> usize {
        self.publish_frame(topic, Some(exclude_id), OP_TEXT, text.as_bytes())
    }

    pub fn publish_binary(&self, topic: &str, data: &[u8]) -> usize {
        self.publish_frame(topic, None, OP_BINARY, data)
    }

    pub fn publish_binary_except(&self, topic: &str, exclude_id: u64, data: &[u8]) -> usize {
        self.publish_frame(topic, Some(exclude_id), OP_BINARY, data)
    }

    pub fn topic_count(&self, topic: &str) -> usize {
        let guard = self.topics.read().unwrap_or_else(|e| e.into_inner());
        guard
            .get(topic)
            .map(|subs| subs.values().filter(|s| !s.is_closed()).count())
            .unwrap_or(0)
    }

    pub fn topics(&self) -> Vec<String> {
        let guard = self.topics.read().unwrap_or_else(|e| e.into_inner());
        guard.keys().cloned().collect()
    }

    fn publish_frame(
        &self,
        topic: &str,
        exclude_id: Option<u64>,
        opcode: u8,
        payload: &[u8],
    ) -> usize {
        let targets: Vec<WsSender> = {
            let guard = self.topics.read().unwrap_or_else(|e| e.into_inner());
            match guard.get(topic) {
                Some(subs) => subs.values().cloned().collect(),
                None => return 0,
            }
        };
        if targets.is_empty() {
            return 0;
        }

        let mut encoded_plain = Vec::with_capacity(payload.len() + 10);
        encode_frame(opcode, payload, &mut encoded_plain);
        let mut encoded_deflate: Option<Vec<u8>> = None;

        let mut delivered = 0usize;
        let mut stale = Vec::new();
        for sender in targets {
            if Some(sender.id()) == exclude_id {
                if sender.is_closed() {
                    stale.push(sender.id());
                }
                continue;
            }
            let frame = if sender.deflate {
                encoded_deflate
                    .get_or_insert_with(|| {
                        let mut v = Vec::with_capacity(payload.len() + 10);
                        encode_data_frame(opcode, payload, true, &mut v);
                        v
                    })
                    .clone()
            } else {
                encoded_plain.clone()
            };
            match sender.send_raw_frame(frame) {
                Ok(()) => delivered += 1,
                Err(WsSendError::Closed) => stale.push(sender.id()),
                Err(WsSendError::Full) => {}
            }
        }

        if !stale.is_empty() {
            let mut guard = self.topics.write().unwrap_or_else(|e| e.into_inner());
            if let Some(subs) = guard.get_mut(topic) {
                for id in stale {
                    subs.remove(&id);
                }
                if subs.is_empty() {
                    guard.remove(topic);
                }
            }
        }

        delivered
    }
}

/// Per-connection handle passed into `WsHandler` callbacks to enqueue outbound frames.
pub struct WsConn<'a> {
    remote_addr: Option<SocketAddr>,
    subprotocol: Option<&'a str>,
    sender: &'a WsSender,
    out: &'a mut Vec<u8>,
    close_sent: &'a mut bool,
}

impl<'a> WsConn<'a> {
    #[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
    pub(crate) fn new(
        remote_addr: Option<SocketAddr>,
        subprotocol: Option<&'a str>,
        sender: &'a WsSender,
        out: &'a mut Vec<u8>,
        close_sent: &'a mut bool,
    ) -> Self {
        Self {
            remote_addr,
            subprotocol,
            sender,
            out,
            close_sent,
        }
    }

    #[inline]
    pub fn id(&self) -> u64 {
        self.sender.id()
    }

    /// Returns a cloneable, thread-safe [`WsSender`] for pushing frames outside callbacks.
    #[inline]
    pub fn sender(&self) -> WsSender {
        self.sender.clone()
    }

    #[inline]
    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.remote_addr
    }

    #[inline]
    pub fn subprotocol(&self) -> Option<&str> {
        self.subprotocol
    }

    #[inline]
    pub fn is_closing(&self) -> bool {
        *self.close_sent
    }

    #[inline]
    pub fn is_compressed(&self) -> bool {
        self.sender.is_compressed()
    }

    pub fn send_text(&mut self, text: &str) {
        if !*self.close_sent {
            encode_data_frame(OP_TEXT, text.as_bytes(), self.sender.deflate, self.out);
        }
    }

    pub fn send_binary(&mut self, data: &[u8]) {
        if !*self.close_sent {
            encode_data_frame(OP_BINARY, data, self.sender.deflate, self.out);
        }
    }

    pub fn send_ping(&mut self, data: &[u8]) {
        if !*self.close_sent {
            let capped = &data[..data.len().min(125)];
            encode_frame(OP_PING, capped, self.out);
        }
    }

    pub fn send_pong(&mut self, data: &[u8]) {
        if !*self.close_sent {
            let capped = &data[..data.len().min(125)];
            encode_frame(OP_PONG, capped, self.out);
        }
    }

    pub fn close(&mut self, code: u16, reason: &str) {
        if !*self.close_sent {
            *self.close_sent = true;
            encode_close_frame(Some(code), reason, self.out);
        }
    }
}

pub trait WsHandler: Send + 'static {
    fn on_open(&mut self, _conn: &mut WsConn<'_>) {}
    fn on_message(&mut self, conn: &mut WsConn<'_>, msg: WsMessage);
    fn on_pong(&mut self, _conn: &mut WsConn<'_>, _payload: &[u8]) {}
    fn on_close(&mut self, _code: Option<u16>, _reason: &str) {}
}

pub struct WsAccept {
    pub handler: Box<dyn WsHandler>,
    pub subprotocol: Option<String>,
    pub max_message_bytes: Option<usize>,
    /// Negotiate RFC 7692 `permessage-deflate` when offered by the client (default `true`).
    pub compress: bool,
}

impl WsAccept {
    pub fn new(handler: impl WsHandler) -> Self {
        Self {
            handler: Box::new(handler),
            subprotocol: None,
            max_message_bytes: None,
            compress: true,
        }
    }

    pub fn subprotocol(mut self, proto: impl Into<String>) -> Self {
        self.subprotocol = Some(proto.into());
        self
    }

    pub fn max_message_bytes(mut self, limit: usize) -> Self {
        self.max_message_bytes = Some(limit);
        self
    }

    pub fn compress(mut self, enabled: bool) -> Self {
        self.compress = enabled;
        self
    }
}

pub struct FnWsHandler<F>(pub Arc<F>);

impl<F> WsHandler for FnWsHandler<F>
where
    F: Fn(&mut WsConn<'_>, WsMessage) + Send + Sync + 'static,
{
    fn on_message(&mut self, conn: &mut WsConn<'_>, msg: WsMessage) {
        (self.0)(conn, msg);
    }
}

pub struct WsUpgradeHandler<F> {
    factory: F,
}

impl<F> WsUpgradeHandler<F>
where
    F: Fn(&Request, &[String]) -> std::result::Result<WsAccept, Response> + Send + Sync + 'static,
{
    pub fn new(factory: F) -> Self {
        Self { factory }
    }
}

impl<F> Handler for WsUpgradeHandler<F>
where
    F: Fn(&Request, &[String]) -> std::result::Result<WsAccept, Response> + Send + Sync + 'static,
{
    fn call(&self, _req: Request) -> Response {
        Response::error_text(StatusCode::UPGRADE_REQUIRED)
            .header("Upgrade", "websocket")
            .header("Connection", "Upgrade")
    }

    fn is_websocket(&self) -> bool {
        true
    }

    fn begin_websocket(
        &self,
        req: &Request,
        subprotocols: &[String],
    ) -> Option<std::result::Result<WsAccept, Response>> {
        Some((self.factory)(req, subprotocols))
    }
}
