pub const OP_CONT: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xA;

pub const CLOSE_NORMAL: u16 = 1000;
pub const CLOSE_GOING_AWAY: u16 = 1001;
pub const CLOSE_PROTOCOL_ERROR: u16 = 1002;
pub const CLOSE_INVALID_PAYLOAD: u16 = 1007;
pub const CLOSE_MESSAGE_TOO_BIG: u16 = 1009;

/// Minimum payload size (bytes) before RFC 7692 `permessage-deflate` compression is applied.
/// Small frames (<1 KiB) avoid per-message zlib setup overhead while larger payloads still compress.
pub const WS_DEFLATE_MIN_BYTES: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsEvent {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close { code: Option<u16>, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsDecodeResult {
    NeedMore,
    /// Non-final data fragment was buffered; advance input by `usize` and continue decoding.
    FragmentConsumed(usize),
    Event {
        event: WsEvent,
        consumed: usize,
    },
    ProtocolError {
        close_code: u16,
        reason: &'static str,
    },
}

/// Validates RFC 6455 §7.4.1 / §7.4.2 wire close codes.
pub fn is_valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// Incremental RFC 6455 (+ RFC 7692 permessage-deflate) WebSocket frame decoder.
pub struct WsDecoder {
    max_message_bytes: usize,
    expect_masked: bool,
    allow_deflate: bool,
    frag_opcode: Option<u8>,
    frag_compressed: bool,
    frag_buf: Vec<u8>,
}

impl WsDecoder {
    pub fn new(max_message_bytes: usize) -> Self {
        Self::with_options(max_message_bytes, true, false)
    }

    pub fn with_deflate(max_message_bytes: usize, allow_deflate: bool) -> Self {
        Self::with_options(max_message_bytes, true, allow_deflate)
    }

    pub fn new_client(max_message_bytes: usize, allow_deflate: bool) -> Self {
        Self::with_options(max_message_bytes, false, allow_deflate)
    }

    fn with_options(max_message_bytes: usize, expect_masked: bool, allow_deflate: bool) -> Self {
        Self {
            max_message_bytes,
            expect_masked,
            allow_deflate,
            frag_opcode: None,
            frag_compressed: false,
            frag_buf: Vec::new(),
        }
    }

    pub fn decode(&mut self, buf: &[u8]) -> WsDecodeResult {
        if buf.len() < 2 {
            return WsDecodeResult::NeedMore;
        }

        let b0 = buf[0];
        let b1 = buf[1];
        let fin = (b0 & 0x80) != 0;
        let rsv1 = (b0 & 0x40) != 0;
        let rsv23 = b0 & 0x30;
        let opcode = b0 & 0x0F;
        let masked = (b1 & 0x80) != 0;
        let len7 = b1 & 0x7F;

        if rsv23 != 0 {
            return WsDecodeResult::ProtocolError {
                close_code: CLOSE_PROTOCOL_ERROR,
                reason: "non-zero RSV bits",
            };
        }
        let is_control = opcode >= 0x8;
        if rsv1 && (!self.allow_deflate || is_control || opcode == OP_CONT) {
            return WsDecodeResult::ProtocolError {
                close_code: CLOSE_PROTOCOL_ERROR,
                reason: "non-zero RSV1 bit",
            };
        }
        // RFC 6455 §5.1: client-to-server frames MUST be masked; server-to-client MUST NOT.
        if masked != self.expect_masked {
            return WsDecodeResult::ProtocolError {
                close_code: CLOSE_PROTOCOL_ERROR,
                reason: if self.expect_masked {
                    "unmasked client frame"
                } else {
                    "masked server frame"
                },
            };
        }

        match opcode {
            OP_CONT | OP_TEXT | OP_BINARY | OP_CLOSE | OP_PING | OP_PONG => {}
            _ => {
                return WsDecodeResult::ProtocolError {
                    close_code: CLOSE_PROTOCOL_ERROR,
                    reason: "reserved opcode",
                };
            }
        }

        if is_control {
            if !fin {
                return WsDecodeResult::ProtocolError {
                    close_code: CLOSE_PROTOCOL_ERROR,
                    reason: "fragmented control frame",
                };
            }
            if len7 > 125 {
                return WsDecodeResult::ProtocolError {
                    close_code: CLOSE_PROTOCOL_ERROR,
                    reason: "control frame exceeds 125 bytes",
                };
            }
        }

        let (payload_len, len_end): (u64, usize) = match len7 {
            0..=125 => (u64::from(len7), 2),
            126 => {
                if buf.len() < 4 {
                    return WsDecodeResult::NeedMore;
                }
                (u64::from(u16::from_be_bytes([buf[2], buf[3]])), 4)
            }
            _ => {
                if buf.len() < 10 {
                    return WsDecodeResult::NeedMore;
                }
                let n = u64::from_be_bytes([
                    buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
                ]);
                if (n & (1u64 << 63)) != 0 {
                    return WsDecodeResult::ProtocolError {
                        close_code: CLOSE_PROTOCOL_ERROR,
                        reason: "64-bit length MSB must be zero",
                    };
                }
                (n, 10)
            }
        };

        if !is_control {
            let max = self.max_message_bytes as u64;
            let current = if opcode == OP_CONT {
                self.frag_buf.len() as u64
            } else {
                0
            };
            if payload_len > max || current.saturating_add(payload_len) > max {
                return WsDecodeResult::ProtocolError {
                    close_code: CLOSE_MESSAGE_TOO_BIG,
                    reason: "message too big",
                };
            }
        }

        let mask_len = if masked { 4 } else { 0 };
        let header_len = len_end + mask_len;
        let payload_len_usize = match usize::try_from(payload_len) {
            Ok(n) => n,
            Err(_) => {
                return WsDecodeResult::ProtocolError {
                    close_code: CLOSE_MESSAGE_TOO_BIG,
                    reason: "message too big",
                };
            }
        };
        let total = match header_len.checked_add(payload_len_usize) {
            Some(n) => n,
            None => {
                return WsDecodeResult::ProtocolError {
                    close_code: CLOSE_MESSAGE_TOO_BIG,
                    reason: "message too big",
                };
            }
        };

        if buf.len() < total {
            return WsDecodeResult::NeedMore;
        }

        let mask = if masked {
            Some([
                buf[len_end],
                buf[len_end + 1],
                buf[len_end + 2],
                buf[len_end + 3],
            ])
        } else {
            None
        };
        let raw_payload = &buf[header_len..total];

        if is_control {
            let mut payload = Vec::with_capacity(payload_len_usize);
            append_payload(raw_payload, mask, &mut payload);
            return match opcode {
                OP_PING => WsDecodeResult::Event {
                    event: WsEvent::Ping(payload),
                    consumed: total,
                },
                OP_PONG => WsDecodeResult::Event {
                    event: WsEvent::Pong(payload),
                    consumed: total,
                },
                OP_CLOSE => decode_close_payload(payload, total),
                _ => unreachable!(),
            };
        }

        match opcode {
            OP_TEXT | OP_BINARY => {
                if self.frag_opcode.is_some() {
                    return WsDecodeResult::ProtocolError {
                        close_code: CLOSE_PROTOCOL_ERROR,
                        reason: "expected continuation frame",
                    };
                }
                if fin {
                    let mut payload = Vec::with_capacity(payload_len_usize);
                    append_payload(raw_payload, mask, &mut payload);
                    finish_data_message(opcode, payload, rsv1, self.max_message_bytes, total)
                } else {
                    self.frag_opcode = Some(opcode);
                    self.frag_compressed = rsv1;
                    self.frag_buf.clear();
                    self.frag_buf.reserve(payload_len_usize);
                    append_payload(raw_payload, mask, &mut self.frag_buf);
                    WsDecodeResult::FragmentConsumed(total)
                }
            }
            OP_CONT => {
                let Some(orig_op) = self.frag_opcode else {
                    return WsDecodeResult::ProtocolError {
                        close_code: CLOSE_PROTOCOL_ERROR,
                        reason: "unexpected continuation frame",
                    };
                };
                append_payload(raw_payload, mask, &mut self.frag_buf);
                if fin {
                    self.frag_opcode = None;
                    let compressed = self.frag_compressed;
                    self.frag_compressed = false;
                    let data = std::mem::take(&mut self.frag_buf);
                    finish_data_message(orig_op, data, compressed, self.max_message_bytes, total)
                } else {
                    WsDecodeResult::FragmentConsumed(total)
                }
            }
            _ => unreachable!(),
        }
    }
}

fn finish_data_message(
    opcode: u8,
    mut payload: Vec<u8>,
    compressed: bool,
    max_message_bytes: usize,
    consumed: usize,
) -> WsDecodeResult {
    if compressed {
        let Some(inflated) = crate::handlers::inflate_ws_payload(&payload, max_message_bytes)
        else {
            return WsDecodeResult::ProtocolError {
                close_code: CLOSE_INVALID_PAYLOAD,
                reason: "invalid permessage-deflate payload",
            };
        };
        payload = inflated;
    }
    if opcode == OP_TEXT {
        match String::from_utf8(payload) {
            Ok(text) => WsDecodeResult::Event {
                event: WsEvent::Text(text),
                consumed,
            },
            Err(_) => WsDecodeResult::ProtocolError {
                close_code: CLOSE_INVALID_PAYLOAD,
                reason: "invalid UTF-8 in text frame",
            },
        }
    } else {
        WsDecodeResult::Event {
            event: WsEvent::Binary(payload),
            consumed,
        }
    }
}

fn decode_close_payload(payload: Vec<u8>, consumed: usize) -> WsDecodeResult {
    if payload.is_empty() {
        return WsDecodeResult::Event {
            event: WsEvent::Close {
                code: None,
                reason: String::new(),
            },
            consumed,
        };
    }
    if payload.len() == 1 {
        return WsDecodeResult::ProtocolError {
            close_code: CLOSE_PROTOCOL_ERROR,
            reason: "1-byte close frame payload",
        };
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    if !is_valid_close_code(code) {
        return WsDecodeResult::ProtocolError {
            close_code: CLOSE_PROTOCOL_ERROR,
            reason: "invalid close status code",
        };
    }
    match std::str::from_utf8(&payload[2..]) {
        Ok(reason) => WsDecodeResult::Event {
            event: WsEvent::Close {
                code: Some(code),
                reason: reason.to_owned(),
            },
            consumed,
        },
        Err(_) => WsDecodeResult::ProtocolError {
            close_code: CLOSE_INVALID_PAYLOAD,
            reason: "invalid UTF-8 in close reason",
        },
    }
}

#[inline]
pub fn apply_mask_in_place(bytes: &mut [u8], mask: [u8; 4]) {
    let mask8 = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let mut chunks8 = bytes.chunks_exact_mut(8);
    for c in &mut chunks8 {
        let word = u64::from_ne_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]) ^ mask8;
        c.copy_from_slice(&word.to_ne_bytes());
    }
    let rem = chunks8.into_remainder();
    let mut chunks4 = rem.chunks_exact_mut(4);
    for c in &mut chunks4 {
        c[0] ^= mask[0];
        c[1] ^= mask[1];
        c[2] ^= mask[2];
        c[3] ^= mask[3];
    }
    for (i, b) in chunks4.into_remainder().iter_mut().enumerate() {
        *b ^= mask[i];
    }
}

#[inline]
fn append_payload(src: &[u8], mask: Option<[u8; 4]>, dst: &mut Vec<u8>) {
    let start = dst.len();
    dst.extend_from_slice(src);
    if let Some(m) = mask {
        apply_mask_in_place(&mut dst[start..], m);
    }
}

/// Encodes an unmasked server-to-client WebSocket frame (RFC 6455 §5.2).
pub fn encode_frame(opcode: u8, payload: &[u8], out: &mut Vec<u8>) {
    encode_frame_with_rsv1(opcode, false, payload, out);
}

/// Encodes an unmasked server-to-client WebSocket frame, optionally setting RSV1 (RFC 7692).
pub fn encode_frame_with_rsv1(opcode: u8, rsv1: bool, payload: &[u8], out: &mut Vec<u8>) {
    let len = payload.len();
    out.reserve(len + 10);
    let rsv = if rsv1 { 0x40 } else { 0 };
    out.push(0x80 | rsv | (opcode & 0x0F));
    if len <= 125 {
        out.push(len as u8);
    } else if len <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
}

/// Encodes a server data frame, compressing with RFC 7692 `permessage-deflate` when enabled and beneficial.
pub fn encode_data_frame(opcode: u8, payload: &[u8], deflate: bool, out: &mut Vec<u8>) {
    if deflate && payload.len() >= WS_DEFLATE_MIN_BYTES {
        if let Some(comp) = crate::handlers::deflate_ws_payload(payload) {
            if comp.len() < payload.len() {
                encode_frame_with_rsv1(opcode, true, &comp, out);
                return;
            }
        }
    }
    encode_frame_with_rsv1(opcode, false, payload, out);
}

/// Encodes a masked client-to-server WebSocket frame (RFC 6455 §5.1).
pub fn encode_client_frame(
    opcode: u8,
    rsv1: bool,
    payload: &[u8],
    mask: [u8; 4],
    out: &mut Vec<u8>,
) {
    let len = payload.len();
    out.reserve(len + 14);
    let rsv = if rsv1 { 0x40 } else { 0 };
    out.push(0x80 | rsv | (opcode & 0x0F));
    if len <= 125 {
        out.push(0x80 | (len as u8));
    } else if len <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    let start = out.len();
    out.extend_from_slice(payload);
    apply_mask_in_place(&mut out[start..], mask);
}

pub fn encode_close_frame(code: Option<u16>, reason: &str, out: &mut Vec<u8>) {
    let Some(c) = code else {
        encode_frame(OP_CLOSE, &[], out);
        return;
    };
    let mut payload = Vec::with_capacity((2 + reason.len()).min(125));
    payload.extend_from_slice(&c.to_be_bytes());
    // Truncate reason at a UTF-8 char boundary so total control frame payload <= 125 bytes.
    let mut end = reason.len().min(123);
    while end > 0 && !reason.is_char_boundary(end) {
        end -= 1;
    }
    payload.extend_from_slice(&reason.as_bytes()[..end]);
    encode_frame(OP_CLOSE, &payload, out);
}
