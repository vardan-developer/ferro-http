pub mod grpc;
pub(crate) mod h2;
pub(crate) mod h3;
pub(crate) mod http1;
pub(crate) mod proxy_protocol;
pub mod ws;

use crate::http::{
    BodyStream, FileBody, HeaderMap, Method, Request, Response, StatusCode, Uri, Version,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    None,
    ContentLength(u64),
    Chunked,
}

#[derive(Debug, Clone)]
pub struct RequestHead {
    pub method: Method,
    pub uri: Uri,
    pub version: Version,
    pub headers: HeaderMap,
    pub framing: Framing,
    pub keep_alive: bool,
    pub echo_keep_alive: bool,
    pub expect_continue: bool,
    pub has_upgrade: bool,
}

pub enum HeadDecode {
    NeedMore,
    Complete { head: RequestHead, consumed: usize },
    Error { status: StatusCode, close: bool },
}

pub enum BodyDecode {
    NeedMore {
        consumed: usize,
    },
    Complete {
        consumed: usize,
        trailers: HeaderMap,
    },
    Error {
        status: StatusCode,
        close: bool,
    },
}

pub enum ResponsePayload {
    None,
    File(FileBody),
    Stream {
        stream: Box<dyn BodyStream>,
        chunked: bool,
    },
}

pub struct EncodeContext<'a> {
    pub req_version: Version,
    pub req_method: &'a Method,
    pub keep_alive: bool,
    pub echo_keep_alive: bool,
    pub date: &'a str,
    pub server_name: &'a str,
}

pub struct EncodedResponse {
    pub payload: ResponsePayload,
    pub keep_alive: bool,
    pub suppress_body: bool,
}

/// Wire-protocol boundary.
///
/// The reactor and router interact with connections solely through `ProtocolCodec`,
/// keeping HTTP/1.1 framing isolated so HTTP/2, HTTP/3, or HTTP/1.1 revisions can be
/// swapped or added without changing application handlers or the I/O engine.
pub trait ProtocolCodec: Send {
    fn reset_request(&mut self);

    fn decode_head(&mut self, buf: &[u8]) -> HeadDecode;

    fn begin_body(&mut self, framing: Framing, max_body_override: Option<usize>);

    fn decode_body(&mut self, buf: &[u8], out: &mut Vec<u8>) -> BodyDecode;

    /// Zero-copy streaming body decode that invokes `sink.on_chunk` directly on slices of `buf`.
    fn decode_body_streaming(
        &mut self,
        buf: &[u8],
        sink: &mut dyn crate::routing::BodySink,
    ) -> std::result::Result<BodyDecode, Response> {
        let mut scratch = Vec::new();
        let res = self.decode_body(buf, &mut scratch);
        if !scratch.is_empty() {
            sink.on_chunk(&scratch)?;
        }
        Ok(res)
    }

    fn write_continue(&self, out: &mut Vec<u8>);

    fn encode_response(
        &self,
        ctx: &EncodeContext<'_>,
        response: Response,
        out: &mut Vec<u8>,
    ) -> EncodedResponse;

    fn encode_stream_chunk(&self, chunk: &[u8], chunked: bool, out: &mut Vec<u8>);

    fn encode_stream_end(&self, chunked: bool, trailers: Option<&HeaderMap>, out: &mut Vec<u8>);

    fn build_request(
        &self,
        head: RequestHead,
        body: Vec<u8>,
        trailers: HeaderMap,
    ) -> Option<Request>;
}
