use crate::http::{is_valid_token, HeaderMap, StatusCode};
use crate::protocol::http1::parser::trim_ows;
use crate::protocol::BodyDecode;

const MAX_CHUNK_LINE: usize = 256;
const MAX_TRAILER_BYTES: usize = 8 * 1024;
const MAX_TRAILER_FIELDS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    ChunkSize,
    ChunkData,
    ChunkCrlf,
    Trailers,
    Done,
}

pub struct ChunkedDecoder {
    max_body_bytes: usize,
    phase: Phase,
    chunk_remaining: usize,
    decoded_total: usize,
    trailer_bytes: usize,
    trailers: HeaderMap,
}

impl ChunkedDecoder {
    pub fn new(max_body_bytes: usize) -> Self {
        Self {
            max_body_bytes,
            phase: Phase::ChunkSize,
            chunk_remaining: 0,
            decoded_total: 0,
            trailer_bytes: 0,
            trailers: HeaderMap::new(),
        }
    }

    pub fn reset(&mut self) {
        self.phase = Phase::ChunkSize;
        self.chunk_remaining = 0;
        self.decoded_total = 0;
        self.trailer_bytes = 0;
        self.trailers.clear();
    }

    pub fn set_max_body_bytes(&mut self, limit: usize) {
        self.max_body_bytes = limit;
    }

    pub fn decode(&mut self, buf: &[u8], out: &mut Vec<u8>) -> BodyDecode {
        match self.decode_with(buf, |chunk| {
            out.extend_from_slice(chunk);
            Ok::<(), ()>(())
        }) {
            Ok(res) => res,
            Err(()) => unreachable!(),
        }
    }

    pub fn decode_with<E>(
        &mut self,
        buf: &[u8],
        mut on_chunk: impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<BodyDecode, E> {
        let mut pos = 0;
        loop {
            match self.phase {
                Phase::ChunkSize => {
                    let rem = &buf[pos..];
                    match find_crlf(rem) {
                        Scan::Bad => {
                            return Ok(BodyDecode::Error {
                                status: StatusCode::BAD_REQUEST,
                                close: true,
                            });
                        }
                        Scan::NeedMore => {
                            if rem.len() > MAX_CHUNK_LINE {
                                return Ok(BodyDecode::Error {
                                    status: StatusCode::BAD_REQUEST,
                                    close: true,
                                });
                            }
                            return Ok(BodyDecode::NeedMore { consumed: pos });
                        }
                        Scan::Found(line_len) => {
                            if line_len > MAX_CHUNK_LINE {
                                return Ok(BodyDecode::Error {
                                    status: StatusCode::BAD_REQUEST,
                                    close: true,
                                });
                            }
                            let line = &rem[..line_len];
                            let Some(size) = parse_chunk_size(line) else {
                                return Ok(BodyDecode::Error {
                                    status: StatusCode::BAD_REQUEST,
                                    close: true,
                                });
                            };
                            pos += line_len + 2;
                            if size == 0 {
                                self.phase = Phase::Trailers;
                            } else {
                                match self.decoded_total.checked_add(size) {
                                    Some(total) if total <= self.max_body_bytes => {
                                        self.decoded_total = total;
                                        self.chunk_remaining = size;
                                        self.phase = Phase::ChunkData;
                                    }
                                    _ => {
                                        return Ok(BodyDecode::Error {
                                            status: StatusCode::PAYLOAD_TOO_LARGE,
                                            close: true,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                Phase::ChunkData => {
                    let avail = buf.len() - pos;
                    if avail == 0 {
                        return Ok(BodyDecode::NeedMore { consumed: pos });
                    }
                    let take = avail.min(self.chunk_remaining);
                    on_chunk(&buf[pos..pos + take])?;
                    pos += take;
                    self.chunk_remaining -= take;
                    if self.chunk_remaining == 0 {
                        self.phase = Phase::ChunkCrlf;
                    }
                }
                Phase::ChunkCrlf => {
                    let rem = &buf[pos..];
                    if rem.len() < 2 {
                        return Ok(BodyDecode::NeedMore { consumed: pos });
                    }
                    if rem[0] != b'\r' || rem[1] != b'\n' {
                        return Ok(BodyDecode::Error {
                            status: StatusCode::BAD_REQUEST,
                            close: true,
                        });
                    }
                    pos += 2;
                    self.phase = Phase::ChunkSize;
                }
                Phase::Trailers => {
                    let rem = &buf[pos..];
                    match find_crlf(rem) {
                        Scan::Bad => {
                            return Ok(BodyDecode::Error {
                                status: StatusCode::BAD_REQUEST,
                                close: true,
                            });
                        }
                        Scan::NeedMore => {
                            if self.trailer_bytes + rem.len() > MAX_TRAILER_BYTES {
                                return Ok(BodyDecode::Error {
                                    status: StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                                    close: true,
                                });
                            }
                            return Ok(BodyDecode::NeedMore { consumed: pos });
                        }
                        Scan::Found(0) => {
                            pos += 2;
                            self.phase = Phase::Done;
                            let trailers = std::mem::take(&mut self.trailers);
                            return Ok(BodyDecode::Complete {
                                consumed: pos,
                                trailers,
                            });
                        }
                        Scan::Found(line_len) => {
                            self.trailer_bytes += line_len + 2;
                            if self.trailer_bytes > MAX_TRAILER_BYTES
                                || self.trailers.len() >= MAX_TRAILER_FIELDS
                            {
                                return Ok(BodyDecode::Error {
                                    status: StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                                    close: true,
                                });
                            }
                            let line = &rem[..line_len];
                            if let Err(status) = self.parse_trailer_line(line) {
                                return Ok(BodyDecode::Error {
                                    status,
                                    close: true,
                                });
                            }
                            pos += line_len + 2;
                        }
                    }
                }
                Phase::Done => {
                    let trailers = std::mem::take(&mut self.trailers);
                    return Ok(BodyDecode::Complete {
                        consumed: pos,
                        trailers,
                    });
                }
            }
        }
    }

    fn parse_trailer_line(&mut self, line: &[u8]) -> Result<(), StatusCode> {
        if line.is_empty() || line[0] == b' ' || line[0] == b'\t' {
            return Err(StatusCode::BAD_REQUEST);
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(StatusCode::BAD_REQUEST)?;
        let name = &line[..colon];
        if !is_valid_token(name) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let val = trim_ows(&line[colon + 1..]);
        if val.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let name_str = std::str::from_utf8(name).map_err(|_| StatusCode::BAD_REQUEST)?;
        let val_str = std::str::from_utf8(val).map_err(|_| StatusCode::BAD_REQUEST)?;
        self.trailers.append(name_str, val_str);
        Ok(())
    }
}

enum Scan {
    Found(usize),
    NeedMore,
    Bad,
}

fn find_crlf(buf: &[u8]) -> Scan {
    let mut i = 0;
    while i < buf.len() {
        match buf[i] {
            b'\r' => {
                if i + 1 >= buf.len() {
                    return Scan::NeedMore;
                }
                if buf[i + 1] == b'\n' {
                    return Scan::Found(i);
                }
                return Scan::Bad;
            }
            b'\n' => return Scan::Bad,
            _ => i += 1,
        }
    }
    Scan::NeedMore
}

fn parse_chunk_size(line: &[u8]) -> Option<usize> {
    let size_part = match line.iter().position(|&b| b == b';') {
        Some(semi) => trim_ows(&line[..semi]),
        None => line,
    };
    if size_part.is_empty() || size_part.len() > 16 {
        return None;
    }
    let mut acc = 0usize;
    for &b in size_part {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as usize,
            b'a'..=b'f' => (b - b'a' + 10) as usize,
            b'A'..=b'F' => (b - b'A' + 10) as usize,
            _ => return None,
        };
        acc = acc.checked_mul(16)?.checked_add(d)?;
    }
    Some(acc)
}

#[inline]
pub fn write_chunk(chunk: &[u8], out: &mut Vec<u8>) {
    if chunk.is_empty() {
        return;
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut n = chunk.len();
    let mut hdr = [0u8; 18];
    let mut i = 16;
    while n > 0 {
        i -= 1;
        hdr[i] = HEX[n & 0xF];
        n >>= 4;
    }
    hdr[16] = b'\r';
    hdr[17] = b'\n';
    out.reserve((18 - i) + chunk.len() + 2);
    out.extend_from_slice(&hdr[i..]);
    out.extend_from_slice(chunk);
    out.extend_from_slice(b"\r\n");
}

pub fn write_final_chunk(trailers: Option<&HeaderMap>, out: &mut Vec<u8>) {
    out.extend_from_slice(b"0\r\n");
    if let Some(map) = trailers {
        for (k, v) in map.iter() {
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_multi_chunk_with_extensions_and_trailers() {
        let wire = b"5;ext=1\r\nHello\r\n7\r\n, world\r\n0\r\nX-Checksum: abc123\r\n\r\n";
        let mut dec = ChunkedDecoder::new(1024);
        let mut out = Vec::new();
        match dec.decode(wire, &mut out) {
            BodyDecode::Complete { consumed, trailers } => {
                assert_eq!(consumed, wire.len());
                assert_eq!(out, b"Hello, world");
                assert_eq!(trailers.get("x-checksum"), Some("abc123"));
            }
            _ => panic!("expected complete chunked body"),
        }
    }

    #[test]
    fn decodes_byte_by_byte() {
        let wire = b"4\r\nRust\r\n0\r\n\r\n";
        let mut dec = ChunkedDecoder::new(1024);
        let mut out = Vec::new();
        let mut buf = Vec::new();
        let mut done = false;
        for &b in wire {
            buf.push(b);
            match dec.decode(&buf, &mut out) {
                BodyDecode::NeedMore { consumed } => {
                    buf.drain(..consumed);
                }
                BodyDecode::Complete { consumed, .. } => {
                    buf.drain(..consumed);
                    done = true;
                    break;
                }
                BodyDecode::Error { status, .. } => panic!("unexpected error: {status}"),
            }
        }
        assert!(done);
        assert_eq!(out, b"Rust");
        assert!(buf.is_empty());
    }

    #[test]
    fn rejects_chunk_size_overflow() {
        let wire = b"10000000000000000\r\nabc\r\n";
        let mut dec = ChunkedDecoder::new(1024);
        let mut out = Vec::new();
        assert!(matches!(
            dec.decode(wire, &mut out),
            BodyDecode::Error {
                status: StatusCode::BAD_REQUEST,
                ..
            }
        ));
    }

    #[test]
    fn enforces_max_body_limit() {
        let wire = b"a\r\n0123456789\r\n0\r\n\r\n";
        let mut dec = ChunkedDecoder::new(5);
        let mut out = Vec::new();
        assert!(matches!(
            dec.decode(wire, &mut out),
            BodyDecode::Error {
                status: StatusCode::PAYLOAD_TOO_LARGE,
                ..
            }
        ));
    }

    #[test]
    fn rejects_bare_lf_in_chunk_framing() {
        let wire = b"4\nRust\n0\n\n";
        let mut dec = ChunkedDecoder::new(1024);
        let mut out = Vec::new();
        assert!(matches!(
            dec.decode(wire, &mut out),
            BodyDecode::Error {
                status: StatusCode::BAD_REQUEST,
                ..
            }
        ));
    }
}
