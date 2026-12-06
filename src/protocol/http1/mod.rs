pub mod chunked;
pub mod parser;
pub mod serialize;

use crate::config::Limits;
use crate::http::{HeaderMap, Request, Response, StatusCode};
use crate::protocol::{
    BodyDecode, EncodeContext, EncodedResponse, Framing, HeadDecode, ProtocolCodec, RequestHead,
};

use self::chunked::ChunkedDecoder;
use self::parser::HeadParser;

pub struct Http1Codec {
    limits: Limits,
    head_parser: HeadParser,
    chunked_decoder: ChunkedDecoder,
    body_framing: Framing,
    body_remaining: usize,
    active_max_body: usize,
}

impl Http1Codec {
    pub fn new(limits: Limits) -> Self {
        let max_body = limits.max_body_bytes;
        Self {
            head_parser: HeadParser::new(limits.clone()),
            chunked_decoder: ChunkedDecoder::new(max_body),
            limits,
            body_framing: Framing::None,
            body_remaining: 0,
            active_max_body: max_body,
        }
    }
}

impl ProtocolCodec for Http1Codec {
    fn reset_request(&mut self) {
        self.head_parser.reset();
        self.chunked_decoder.reset();
        self.body_framing = Framing::None;
        self.body_remaining = 0;
        self.active_max_body = self.limits.max_body_bytes;
        self.chunked_decoder
            .set_max_body_bytes(self.active_max_body);
    }

    fn decode_head(&mut self, buf: &[u8]) -> HeadDecode {
        self.head_parser.parse(buf)
    }

    fn begin_body(&mut self, framing: Framing, max_body_override: Option<usize>) {
        self.body_framing = framing;
        self.active_max_body = max_body_override.unwrap_or(self.limits.max_body_bytes);
        self.chunked_decoder.reset();
        self.chunked_decoder
            .set_max_body_bytes(self.active_max_body);
        self.body_remaining = match framing {
            Framing::ContentLength(n) => n.min(usize::MAX as u64) as usize,
            _ => 0,
        };
    }

    fn decode_body(&mut self, buf: &[u8], out: &mut Vec<u8>) -> BodyDecode {
        match self.body_framing {
            Framing::None => BodyDecode::Complete {
                consumed: 0,
                trailers: HeaderMap::new(),
            },
            Framing::ContentLength(total) => {
                if total > self.active_max_body as u64 {
                    return BodyDecode::Error {
                        status: StatusCode::PAYLOAD_TOO_LARGE,
                        close: true,
                    };
                }
                let take = buf.len().min(self.body_remaining);
                if take > 0 {
                    out.extend_from_slice(&buf[..take]);
                    self.body_remaining -= take;
                }
                if self.body_remaining == 0 {
                    BodyDecode::Complete {
                        consumed: take,
                        trailers: HeaderMap::new(),
                    }
                } else {
                    BodyDecode::NeedMore { consumed: take }
                }
            }
            Framing::Chunked => self.chunked_decoder.decode(buf, out),
        }
    }

    fn decode_body_streaming(
        &mut self,
        buf: &[u8],
        sink: &mut dyn crate::routing::BodySink,
    ) -> std::result::Result<BodyDecode, Response> {
        match self.body_framing {
            Framing::None => Ok(BodyDecode::Complete {
                consumed: 0,
                trailers: HeaderMap::new(),
            }),
            Framing::ContentLength(total) => {
                if total > self.active_max_body as u64 {
                    return Ok(BodyDecode::Error {
                        status: StatusCode::PAYLOAD_TOO_LARGE,
                        close: true,
                    });
                }
                let take = buf.len().min(self.body_remaining);
                if take > 0 {
                    sink.on_chunk(&buf[..take])?;
                    self.body_remaining -= take;
                }
                if self.body_remaining == 0 {
                    Ok(BodyDecode::Complete {
                        consumed: take,
                        trailers: HeaderMap::new(),
                    })
                } else {
                    Ok(BodyDecode::NeedMore { consumed: take })
                }
            }
            Framing::Chunked => self
                .chunked_decoder
                .decode_with(buf, |chunk| sink.on_chunk(chunk)),
        }
    }

    fn write_continue(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
    }

    fn encode_response(
        &self,
        ctx: &EncodeContext<'_>,
        response: Response,
        out: &mut Vec<u8>,
    ) -> EncodedResponse {
        serialize::encode_response(ctx, response, out)
    }

    fn encode_stream_chunk(&self, chunk: &[u8], chunked: bool, out: &mut Vec<u8>) {
        if chunked {
            chunked::write_chunk(chunk, out);
        } else {
            out.extend_from_slice(chunk);
        }
    }

    fn encode_stream_end(&self, chunked: bool, trailers: Option<&HeaderMap>, out: &mut Vec<u8>) {
        if chunked {
            chunked::write_final_chunk(trailers, out);
        }
    }

    fn build_request(
        &self,
        head: RequestHead,
        body: Vec<u8>,
        trailers: HeaderMap,
    ) -> Option<Request> {
        let mut req = Request::new(head.method, head.uri, head.version, head.headers);
        if !body.is_empty() {
            req.set_body(body);
        }
        if !trailers.is_empty() {
            req.set_trailers(trailers);
        }
        Some(req)
    }
}
