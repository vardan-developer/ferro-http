/// RFC 9113 §3.4 client connection preface (24 octets).
pub const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub const FRAME_HEADER_LEN: usize = 9;
pub const DEFAULT_MAX_FRAME_SIZE: usize = 16_384;
pub const MAX_ALLOWED_FRAME_SIZE: usize = 16_777_215;
pub const DEFAULT_INITIAL_WINDOW_SIZE: i64 = 65_535;
pub const MAX_WINDOW_SIZE: i64 = 0x7FFF_FFFF;

// Frame types (RFC 9113 §6).
pub const FRAME_DATA: u8 = 0x0;
pub const FRAME_HEADERS: u8 = 0x1;
pub const FRAME_PRIORITY: u8 = 0x2;
pub const FRAME_RST_STREAM: u8 = 0x3;
pub const FRAME_SETTINGS: u8 = 0x4;
pub const FRAME_PUSH_PROMISE: u8 = 0x5;
pub const FRAME_PING: u8 = 0x6;
pub const FRAME_GOAWAY: u8 = 0x7;
pub const FRAME_WINDOW_UPDATE: u8 = 0x8;
pub const FRAME_CONTINUATION: u8 = 0x9;

// Frame flags.
pub const FLAG_END_STREAM: u8 = 0x01;
pub const FLAG_ACK: u8 = 0x01;
pub const FLAG_END_HEADERS: u8 = 0x04;
pub const FLAG_PADDED: u8 = 0x08;
pub const FLAG_PRIORITY: u8 = 0x20;

// Error codes (RFC 9113 §7).
pub const ERR_NO_ERROR: u32 = 0x0;
pub const ERR_PROTOCOL_ERROR: u32 = 0x1;
pub const ERR_INTERNAL_ERROR: u32 = 0x2;
pub const ERR_FLOW_CONTROL_ERROR: u32 = 0x3;
pub const ERR_FRAME_SIZE_ERROR: u32 = 0x6;
pub const ERR_REFUSED_STREAM: u32 = 0x7;
pub const ERR_STREAM_CLOSED: u32 = 0x5;
pub const ERR_COMPRESSION_ERROR: u32 = 0x9;
pub const ERR_ENHANCE_YOUR_CALM: u32 = 0xB;

// Settings identifiers (RFC 9113 §6.5.2).
pub const SETTINGS_HEADER_TABLE_SIZE: u16 = 0x1;
pub const SETTINGS_ENABLE_PUSH: u16 = 0x2;
pub const SETTINGS_MAX_CONCURRENT_STREAMS: u16 = 0x3;
pub const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x4;
pub const SETTINGS_MAX_FRAME_SIZE: u16 = 0x5;
pub const SETTINGS_MAX_HEADER_LIST_SIZE: u16 = 0x6;
/// RFC 8441 §3: Bootstrapping WebSockets with HTTP/2 (`SETTINGS_ENABLE_CONNECT_PROTOCOL`).
pub const SETTINGS_ENABLE_CONNECT_PROTOCOL: u16 = 0x8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub length: usize,
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
}

impl FrameHeader {
    #[inline]
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < FRAME_HEADER_LEN {
            return None;
        }
        let length = ((buf[0] as usize) << 16) | ((buf[1] as usize) << 8) | (buf[2] as usize);
        let frame_type = buf[3];
        let flags = buf[4];
        let stream_id =
            u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]) & 0x7FFF_FFFF;
        Some(Self {
            length,
            frame_type,
            flags,
            stream_id,
        })
    }

    #[inline]
    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(((self.length >> 16) & 0xFF) as u8);
        out.push(((self.length >> 8) & 0xFF) as u8);
        out.push((self.length & 0xFF) as u8);
        out.push(self.frame_type);
        out.push(self.flags);
        out.extend_from_slice(&(self.stream_id & 0x7FFF_FFFF).to_be_bytes());
    }
}

pub fn write_settings(pairs: &[(u16, u32)], out: &mut Vec<u8>) {
    let hdr = FrameHeader {
        length: pairs.len() * 6,
        frame_type: FRAME_SETTINGS,
        flags: 0,
        stream_id: 0,
    };
    hdr.write(out);
    for &(id, val) in pairs {
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&val.to_be_bytes());
    }
}

pub fn write_settings_ack(out: &mut Vec<u8>) {
    FrameHeader {
        length: 0,
        frame_type: FRAME_SETTINGS,
        flags: FLAG_ACK,
        stream_id: 0,
    }
    .write(out);
}

pub fn write_window_update(stream_id: u32, increment: u32, out: &mut Vec<u8>) {
    FrameHeader {
        length: 4,
        frame_type: FRAME_WINDOW_UPDATE,
        flags: 0,
        stream_id,
    }
    .write(out);
    out.extend_from_slice(&(increment & 0x7FFF_FFFF).to_be_bytes());
}

pub fn write_ping_ack(opaque: &[u8; 8], out: &mut Vec<u8>) {
    FrameHeader {
        length: 8,
        frame_type: FRAME_PING,
        flags: FLAG_ACK,
        stream_id: 0,
    }
    .write(out);
    out.extend_from_slice(opaque);
}

pub fn write_rst_stream(stream_id: u32, error_code: u32, out: &mut Vec<u8>) {
    FrameHeader {
        length: 4,
        frame_type: FRAME_RST_STREAM,
        flags: 0,
        stream_id,
    }
    .write(out);
    out.extend_from_slice(&error_code.to_be_bytes());
}

pub fn write_goaway(last_stream_id: u32, error_code: u32, out: &mut Vec<u8>) {
    FrameHeader {
        length: 8,
        frame_type: FRAME_GOAWAY,
        flags: 0,
        stream_id: 0,
    }
    .write(out);
    out.extend_from_slice(&(last_stream_id & 0x7FFF_FFFF).to_be_bytes());
    out.extend_from_slice(&error_code.to_be_bytes());
}

/// Emits a `HEADERS` frame (followed by `CONTINUATION` frames if `block.len() > max_frame_size`).
pub fn write_headers_block(
    stream_id: u32,
    block: &[u8],
    end_stream: bool,
    max_frame_size: usize,
    out: &mut Vec<u8>,
) {
    let chunk_limit = max_frame_size.max(DEFAULT_MAX_FRAME_SIZE);
    let first_len = block.len().min(chunk_limit);
    let is_single = first_len == block.len();
    let mut flags = if end_stream { FLAG_END_STREAM } else { 0 };
    if is_single {
        flags |= FLAG_END_HEADERS;
    }
    FrameHeader {
        length: first_len,
        frame_type: FRAME_HEADERS,
        flags,
        stream_id,
    }
    .write(out);
    out.extend_from_slice(&block[..first_len]);

    let mut pos = first_len;
    while pos < block.len() {
        let end = (pos + chunk_limit).min(block.len());
        let cont_flags = if end == block.len() {
            FLAG_END_HEADERS
        } else {
            0
        };
        FrameHeader {
            length: end - pos,
            frame_type: FRAME_CONTINUATION,
            flags: cont_flags,
            stream_id,
        }
        .write(out);
        out.extend_from_slice(&block[pos..end]);
        pos = end;
    }
}

pub fn write_data_frame(stream_id: u32, data: &[u8], end_stream: bool, out: &mut Vec<u8>) {
    FrameHeader {
        length: data.len(),
        frame_type: FRAME_DATA,
        flags: if end_stream { FLAG_END_STREAM } else { 0 },
        stream_id,
    }
    .write(out);
    out.extend_from_slice(data);
}
