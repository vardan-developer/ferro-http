use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use crate::http::{BodyStream, StreamPoll};

/// WHATWG Server-Sent Event (`text/event-stream`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub id: Option<String>,
    pub retry: Option<u64>,
    pub data: String,
    pub comment: Option<String>,
}

impl SseEvent {
    pub fn data(data: impl Into<String>) -> Self {
        Self {
            data: data.into(),
            ..Self::default()
        }
    }

    pub fn json_raw(json: impl Into<String>) -> Self {
        Self::data(json)
    }

    pub fn comment(text: impl Into<String>) -> Self {
        Self {
            comment: Some(text.into()),
            ..Self::default()
        }
    }

    pub fn event(mut self, name: impl Into<String>) -> Self {
        self.event = Some(name.into());
        self
    }

    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    pub fn retry(mut self, retry_ms: u64) -> Self {
        self.retry = Some(retry_ms);
        self
    }

    /// Formats the event according to the WHATWG Server-Sent Events wire grammar.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.data.len() + 32);
        if let Some(ref comment) = self.comment {
            for line in split_sse_lines(comment) {
                out.extend_from_slice(b": ");
                out.extend_from_slice(line.as_bytes());
                out.push(b'\n');
            }
            if self.data.is_empty()
                && self.event.is_none()
                && self.id.is_none()
                && self.retry.is_none()
            {
                out.push(b'\n');
                return out;
            }
        }
        if let Some(ref ev) = self.event {
            out.extend_from_slice(b"event: ");
            push_sanitized_single_line(ev, &mut out);
            out.push(b'\n');
        }
        if let Some(ref id) = self.id {
            out.extend_from_slice(b"id: ");
            for b in id.bytes() {
                if b != b'\r' && b != b'\n' && b != 0 {
                    out.push(b);
                }
            }
            out.push(b'\n');
        }
        if let Some(ms) = self.retry {
            out.extend_from_slice(b"retry: ");
            out.extend_from_slice(ms.to_string().as_bytes());
            out.push(b'\n');
        }
        if !self.data.is_empty() || self.comment.is_none() {
            for line in split_sse_lines(&self.data) {
                out.extend_from_slice(b"data: ");
                out.extend_from_slice(line.as_bytes());
                out.push(b'\n');
            }
        }
        out.push(b'\n');
        out
    }
}

fn push_sanitized_single_line(s: &str, out: &mut Vec<u8>) {
    for b in s.bytes() {
        if b != b'\r' && b != b'\n' {
            out.push(b);
        }
    }
}

fn split_sse_lines(s: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            lines.push(&s[start..i]);
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            start = i;
        } else if bytes[i] == b'\n' {
            lines.push(&s[start..i]);
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    lines.push(&s[start..]);
    lines
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseSendError {
    Full,
    Closed,
}

struct SseQueue {
    chunks: VecDeque<Vec<u8>>,
    capacity: usize,
    senders: usize,
    sender_closed: bool,
    receiver_dropped: bool,
    stream_waker: Option<Waker>,
    send_wakers: VecDeque<Waker>,
}

/// Thread-safe handle for pushing live Server-Sent Events onto an HTTP/1.1 or HTTP/2 connection.
pub struct SseSender {
    queue: Arc<Mutex<SseQueue>>,
}

impl Clone for SseSender {
    fn clone(&self) -> Self {
        {
            let mut g = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            g.senders += 1;
        }
        Self {
            queue: Arc::clone(&self.queue),
        }
    }
}

impl Drop for SseSender {
    fn drop(&mut self) {
        let wake = {
            let mut g = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            g.senders = g.senders.saturating_sub(1);
            if g.senders == 0 {
                g.sender_closed = true;
                g.stream_waker.take()
            } else {
                None
            }
        };
        if let Some(w) = wake {
            w.wake();
        }
    }
}

impl SseSender {
    /// Non-blocking send; wakes the owning `io_uring`/`epoll` worker immediately.
    pub fn send(&self, event: SseEvent) -> Result<(), SseSendError> {
        self.send_raw_bytes(event.encode())
    }

    pub fn send_text(&self, data: impl Into<String>) -> Result<(), SseSendError> {
        self.send(SseEvent::data(data))
    }

    pub fn comment(&self, text: impl Into<String>) -> Result<(), SseSendError> {
        self.send(SseEvent::comment(text))
    }

    pub fn send_raw_bytes(&self, bytes: Vec<u8>) -> Result<(), SseSendError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let wake = {
            let mut g = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            if g.receiver_dropped || g.sender_closed {
                return Err(SseSendError::Closed);
            }
            if g.chunks.len() >= g.capacity {
                return Err(SseSendError::Full);
            }
            g.chunks.push_back(bytes);
            g.stream_waker.take()
        };
        if let Some(w) = wake {
            w.wake();
        }
        Ok(())
    }

    /// Asynchronously waits for queue capacity if full, returning `Err(SseSendError::Closed)`
    /// as soon as the client disconnects.
    pub fn send_async(&self, event: SseEvent) -> SseSendFuture {
        SseSendFuture {
            queue: Arc::clone(&self.queue),
            bytes: Some(event.encode()),
        }
    }

    /// Returns true once the HTTP client disconnected or `close()` was called.
    pub fn is_closed(&self) -> bool {
        let g = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        g.receiver_dropped || g.sender_closed
    }

    /// Gracefully ends the SSE stream (flushes queued events then sends HTTP chunked/H2 EOF).
    pub fn close(&self) {
        let (stream_waker, send_wakers) = {
            let mut g = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            g.sender_closed = true;
            (g.stream_waker.take(), std::mem::take(&mut g.send_wakers))
        };
        if let Some(w) = stream_waker {
            w.wake();
        }
        for w in send_wakers {
            w.wake();
        }
    }
}

pub struct SseSendFuture {
    queue: Arc<Mutex<SseQueue>>,
    bytes: Option<Vec<u8>>,
}

impl Future for SseSendFuture {
    type Output = Result<(), SseSendError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let wake = {
            let mut g = this.queue.lock().unwrap_or_else(|e| e.into_inner());
            if g.receiver_dropped || g.sender_closed {
                return Poll::Ready(Err(SseSendError::Closed));
            }
            if g.chunks.len() < g.capacity {
                let bytes = this.bytes.take().expect("polled after completion");
                g.chunks.push_back(bytes);
                g.stream_waker.take()
            } else {
                g.send_wakers.push_back(cx.waker().clone());
                return Poll::Pending;
            }
        };
        if let Some(w) = wake {
            w.wake();
        }
        Poll::Ready(Ok(()))
    }
}

/// Push-based `BodyStream` fed by an `SseSender` and woken directly on the reactor.
pub struct SseStream {
    queue: Arc<Mutex<SseQueue>>,
}

impl Drop for SseStream {
    fn drop(&mut self) {
        let send_wakers = {
            let mut g = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            g.receiver_dropped = true;
            g.chunks.clear();
            g.stream_waker = None;
            std::mem::take(&mut g.send_wakers)
        };
        for w in send_wakers {
            w.wake();
        }
    }
}

impl BodyStream for SseStream {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        let (chunk, wake) = {
            let mut g = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            let c = g.chunks.pop_front();
            let w = if c.is_some() {
                g.send_wakers.pop_front()
            } else {
                None
            };
            (c, w)
        };
        if let Some(w) = wake {
            w.wake();
        }
        chunk
    }

    fn poll_chunk(&mut self, waker: &Waker) -> StreamPoll {
        let (poll, send_wake) = {
            let mut g = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(chunk) = g.chunks.pop_front() {
                (StreamPoll::Ready(chunk), g.send_wakers.pop_front())
            } else if g.sender_closed {
                (StreamPoll::Done, None)
            } else {
                g.stream_waker = Some(waker.clone());
                (StreamPoll::Pending, None)
            }
        };
        if let Some(w) = send_wake {
            w.wake();
        }
        poll
    }
}

pub fn sse_channel(capacity: usize) -> (SseSender, SseStream) {
    let cap = capacity.max(1);
    let queue = Arc::new(Mutex::new(SseQueue {
        chunks: VecDeque::with_capacity(cap.min(64)),
        capacity: cap,
        senders: 1,
        sender_closed: false,
        receiver_dropped: false,
        stream_waker: None,
        send_wakers: VecDeque::new(),
    }));
    (
        SseSender {
            queue: Arc::clone(&queue),
        },
        SseStream { queue },
    )
}
