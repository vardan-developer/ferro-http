use std::fs::File;
use std::task::Waker;

use crate::http::HeaderMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamPoll {
    Ready(Vec<u8>),
    /// No chunk available yet; the stream registered the reactor `Waker` and will wake it when ready.
    Pending,
    Done,
}

/// Zero-copy borrowed chunk poll result for [`BodyStream::poll_chunk_ref`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamRefPoll<'a> {
    Ready(&'a [u8]),
    /// No chunk available yet; the stream registered the reactor `Waker` and will wake it when ready.
    Pending,
    Done,
}

/// Streaming response body source. Protocol codecs pull chunks lazily:
/// HTTP/1.1 frames them as chunked transfer encoding, and HTTP/2 maps them to DATA frames.
pub trait BodyStream: Send {
    fn next_chunk(&mut self) -> Option<Vec<u8>>;

    /// Non-blocking reactor poll for push-based streams (e.g. SSE).
    /// Synchronous pull streams automatically delegate to `next_chunk()`.
    fn poll_chunk(&mut self, _waker: &Waker) -> StreamPoll {
        match self.next_chunk() {
            Some(c) => StreamPoll::Ready(c),
            None => StreamPoll::Done,
        }
    }

    /// Optional zero-copy fast path yielding a borrowed chunk slice directly into the encoder
    /// buffer without allocating an intermediate `Vec<u8>`. Returning `None` delegates to
    /// [`Self::poll_chunk`].
    fn poll_chunk_ref(&mut self, _waker: &Waker) -> Option<StreamRefPoll<'_>> {
        None
    }

    /// Optional trailing headers sent after the final chunk (RFC 9112 §7.1.2 / RFC 9113 §8.1).
    fn trailers(&mut self) -> Option<HeaderMap> {
        None
    }
}

impl<F> BodyStream for F
where
    F: FnMut() -> Option<Vec<u8>> + Send,
{
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        (self)()
    }
}

pub struct FileBody {
    pub file: File,
    pub offset: u64,
    pub length: u64,
}

#[derive(Default)]
pub enum Body {
    #[default]
    Empty,
    Static(&'static [u8]),
    Bytes(Vec<u8>),
    File(FileBody),
    Stream(Box<dyn BodyStream>),
}

impl Body {
    #[inline]
    pub fn known_len(&self) -> Option<u64> {
        match self {
            Self::Empty => Some(0),
            Self::Static(b) => Some(b.len() as u64),
            Self::Bytes(b) => Some(b.len() as u64),
            Self::File(f) => Some(f.length),
            Self::Stream(_) => None,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.known_len() == Some(0)
    }

    pub fn from_stream<S: BodyStream + 'static>(stream: S) -> Self {
        Self::Stream(Box::new(stream))
    }
}

impl From<Vec<u8>> for Body {
    fn from(v: Vec<u8>) -> Self {
        if v.is_empty() {
            Self::Empty
        } else {
            Self::Bytes(v)
        }
    }
}

impl From<String> for Body {
    fn from(s: String) -> Self {
        Self::from(s.into_bytes())
    }
}

impl From<&'static [u8]> for Body {
    fn from(s: &'static [u8]) -> Self {
        if s.is_empty() {
            Self::Empty
        } else {
            Self::Static(s)
        }
    }
}

impl From<&'static str> for Body {
    fn from(s: &'static str) -> Self {
        Self::from(s.as_bytes())
    }
}
