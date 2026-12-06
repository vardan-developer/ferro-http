//! Zero-dependency gRPC wire framing helpers (gRPC over HTTP/2 length-prefixed messages + status codes).

use std::fmt;

use crate::http::{BodyStream, HeaderMap};

/// Canonical gRPC status codes (<https://grpc.io/docs/guides/status-codes/>).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GrpcStatus {
    Ok = 0,
    Cancelled = 1,
    Unknown = 2,
    InvalidArgument = 3,
    DeadlineExceeded = 4,
    NotFound = 5,
    AlreadyExists = 6,
    PermissionDenied = 7,
    ResourceExhausted = 8,
    FailedPrecondition = 9,
    Aborted = 10,
    OutOfRange = 11,
    Unimplemented = 12,
    Internal = 13,
    Unavailable = 14,
    DataLoss = 15,
    Unauthenticated = 16,
}

impl GrpcStatus {
    #[inline]
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Ok),
            1 => Some(Self::Cancelled),
            2 => Some(Self::Unknown),
            3 => Some(Self::InvalidArgument),
            4 => Some(Self::DeadlineExceeded),
            5 => Some(Self::NotFound),
            6 => Some(Self::AlreadyExists),
            7 => Some(Self::PermissionDenied),
            8 => Some(Self::ResourceExhausted),
            9 => Some(Self::FailedPrecondition),
            10 => Some(Self::Aborted),
            11 => Some(Self::OutOfRange),
            12 => Some(Self::Unimplemented),
            13 => Some(Self::Internal),
            14 => Some(Self::Unavailable),
            15 => Some(Self::DataLoss),
            16 => Some(Self::Unauthenticated),
            _ => None,
        }
    }
}

impl fmt::Display for GrpcStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}

/// Encodes one gRPC Length-Prefixed-Message frame (`1-byte compressed flag || 4-byte BE length || payload`).
pub fn encode_grpc_frame(payload: &[u8], compressed: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(u8::from(compressed));
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decodes one gRPC Length-Prefixed-Message frame from the start of `buf`, returning
/// `(compressed, payload_slice, total_bytes_consumed)`.
pub fn decode_grpc_frame(buf: &[u8]) -> Result<(bool, &[u8], usize), &'static str> {
    if buf.len() < 5 {
        return Err("truncated gRPC frame header");
    }
    let compressed = match buf[0] {
        0 => false,
        1 => true,
        _ => return Err("invalid gRPC compression flag (must be 0 or 1)"),
    };
    let len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    let total = 5usize
        .checked_add(len)
        .ok_or("gRPC frame length overflow")?;
    if buf.len() < total {
        return Err("truncated gRPC frame payload");
    }
    Ok((compressed, &buf[5..total], total))
}

/// Decodes all consecutive gRPC frames from a buffered request or response body.
pub fn decode_all_grpc_frames(mut buf: &[u8]) -> Result<Vec<(bool, &[u8])>, &'static str> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let (compressed, payload, consumed) = decode_grpc_frame(buf)?;
        out.push((compressed, payload));
        buf = &buf[consumed..];
    }
    Ok(out)
}

/// Percent-encodes a `grpc-message` trailer value per the gRPC over HTTP/2 specification.
pub fn percent_encode_grpc_message(msg: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(msg.len());
    for &b in msg.as_bytes() {
        if (0x20..=0x7E).contains(&b) && b != b'%' {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

pub(crate) struct GrpcTrailerBody {
    frame: Option<Vec<u8>>,
    trailers: Option<HeaderMap>,
}

impl GrpcTrailerBody {
    pub(crate) fn new(frame: Option<Vec<u8>>, status: GrpcStatus, message: Option<&str>) -> Self {
        let mut trailers = HeaderMap::new();
        trailers.set("grpc-status", status.code().to_string());
        if let Some(m) = message {
            if !m.is_empty() {
                trailers.set("grpc-message", percent_encode_grpc_message(m));
            }
        }
        Self {
            frame,
            trailers: Some(trailers),
        }
    }
}

impl BodyStream for GrpcTrailerBody {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        self.frame.take()
    }

    fn trailers(&mut self) -> Option<HeaderMap> {
        self.trailers.take()
    }
}
