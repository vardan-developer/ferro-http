//! RFC 9114 HTTP/3 frame and unidirectional stream framing codec.

use crate::protocol::h3::varint::{decode_varint, encode_varint};

// RFC 9114 §7.2 Frame Types
pub const H3_FRAME_DATA: u64 = 0x00;
pub const H3_FRAME_HEADERS: u64 = 0x01;
pub const H3_FRAME_CANCEL_PUSH: u64 = 0x03;
pub const H3_FRAME_SETTINGS: u64 = 0x04;
pub const H3_FRAME_PUSH_PROMISE: u64 = 0x05;
pub const H3_FRAME_GOAWAY: u64 = 0x07;
pub const H3_FRAME_MAX_PUSH_ID: u64 = 0x0D;

// RFC 9114 §6.2 & RFC 9204 §4.2 Unidirectional Stream Types
pub const H3_STREAM_CONTROL: u64 = 0x00;
pub const H3_STREAM_PUSH: u64 = 0x01;
pub const H3_STREAM_QPACK_ENCODER: u64 = 0x02;
pub const H3_STREAM_QPACK_DECODER: u64 = 0x03;

// RFC 9114 §7.2.4.1, RFC 9204 §5 & RFC 9220 §3 Settings Identifiers
pub const H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
pub const H3_SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
pub const H3_SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;
pub const H3_SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;

// RFC 9114 §8.1 & RFC 9204 §6 HTTP/3 Error Codes
pub const H3_NO_ERROR: u64 = 0x0100;
pub const H3_GENERAL_PROTOCOL_ERROR: u64 = 0x0101;
pub const H3_INTERNAL_ERROR: u64 = 0x0102;
pub const H3_STREAM_CREATION_ERROR: u64 = 0x0103;
pub const H3_CLOSED_CRITICAL_STREAM: u64 = 0x0104;
pub const H3_FRAME_UNEXPECTED: u64 = 0x0105;
pub const H3_FRAME_ERROR: u64 = 0x0106;
pub const H3_EXCESSIVE_LOAD: u64 = 0x0107;
pub const H3_ID_ERROR: u64 = 0x0108;
pub const H3_SETTINGS_ERROR: u64 = 0x0109;
pub const H3_MISSING_SETTINGS: u64 = 0x010A;
pub const H3_REQUEST_REJECTED: u64 = 0x010B;
pub const H3_MESSAGE_ERROR: u64 = 0x010E;
pub const H3_QPACK_DECOMPRESSION_FAILED: u64 = 0x0200;

/// RFC 9114 §7.2.4.1: HTTP/2 setting identifiers `0x02..=0x05` are reserved and MUST cause `H3_SETTINGS_ERROR`.
#[inline]
pub const fn is_reserved_h2_setting(id: u64) -> bool {
    matches!(id, 0x02..=0x05)
}

/// RFC 9114 §7.2.8: HTTP/2 frame types `0x02`, `0x06`, `0x08`, `0x09` are forbidden in HTTP/3.
#[inline]
pub const fn is_reserved_h2_frame(frame_type: u64) -> bool {
    matches!(frame_type, 0x02 | 0x06 | 0x08 | 0x09)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H3FrameParse<'a> {
    NeedMore,
    Frame {
        frame_type: u64,
        payload: &'a [u8],
        consumed: usize,
    },
    TooLarge,
}

/// Parses one complete HTTP/3 frame from `buf`, rejecting declared lengths exceeding `max_frame_payload`.
pub fn parse_h3_frame(buf: &[u8], max_frame_payload: usize) -> H3FrameParse<'_> {
    let Some((frame_type, t_len)) = decode_varint(buf) else {
        return H3FrameParse::NeedMore;
    };
    let Some((payload_len_u64, l_len)) = decode_varint(&buf[t_len..]) else {
        return H3FrameParse::NeedMore;
    };
    if payload_len_u64 > max_frame_payload as u64 {
        return H3FrameParse::TooLarge;
    }
    let payload_len = payload_len_u64 as usize;
    let header_len = t_len + l_len;
    let total = match header_len.checked_add(payload_len) {
        Some(t) => t,
        None => return H3FrameParse::TooLarge,
    };
    if buf.len() < total {
        return H3FrameParse::NeedMore;
    }
    H3FrameParse::Frame {
        frame_type,
        payload: &buf[header_len..total],
        consumed: total,
    }
}

pub fn write_h3_frame(frame_type: u64, payload: &[u8], out: &mut Vec<u8>) {
    encode_varint(frame_type, out);
    encode_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

pub fn write_h3_settings(settings: &[(u64, u64)], out: &mut Vec<u8>) {
    let mut payload = Vec::with_capacity(settings.len() * 4);
    for &(id, val) in settings {
        encode_varint(id, &mut payload);
        encode_varint(val, &mut payload);
    }
    write_h3_frame(H3_FRAME_SETTINGS, &payload, out);
}

/// Encodes the initial unidirectional Control Stream header (`0x00`) + `SETTINGS` frame
/// with zero dynamic QPACK table capacity.
pub fn write_h3_control_stream_init(max_field_section_size: u64, out: &mut Vec<u8>) {
    write_h3_control_stream_init_with_qpack(max_field_section_size, 0, 0, out);
}

/// Encodes the initial unidirectional Control Stream header (`0x00`) + `SETTINGS` frame
/// advertising the specified RFC 9204 QPACK dynamic table capacity, blocked-stream limit,
/// and RFC 9220 Extended `CONNECT` protocol support.
pub fn write_h3_control_stream_init_with_qpack(
    max_field_section_size: u64,
    qpack_max_table_capacity: u64,
    qpack_blocked_streams: u64,
    out: &mut Vec<u8>,
) {
    encode_varint(H3_STREAM_CONTROL, out);
    write_h3_settings(
        &[
            (
                H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY,
                qpack_max_table_capacity,
            ),
            (H3_SETTINGS_MAX_FIELD_SECTION_SIZE, max_field_section_size),
            (H3_SETTINGS_QPACK_BLOCKED_STREAMS, qpack_blocked_streams),
            (H3_SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
        ],
        out,
    );
}

pub fn write_h3_goaway(stream_id: u64, out: &mut Vec<u8>) {
    let mut payload = Vec::with_capacity(8);
    encode_varint(stream_id, &mut payload);
    write_h3_frame(H3_FRAME_GOAWAY, &payload, out);
}

/// Validates an incoming HTTP/3 `SETTINGS` payload (rejects duplicate IDs and reserved H2 IDs).
pub fn parse_h3_settings(payload: &[u8]) -> Result<Vec<(u64, u64)>, u64> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < payload.len() {
        let Some((id, n1)) = decode_varint(&payload[pos..]) else {
            return Err(H3_FRAME_ERROR);
        };
        pos += n1;
        let Some((val, n2)) = decode_varint(&payload[pos..]) else {
            return Err(H3_FRAME_ERROR);
        };
        pos += n2;
        if is_reserved_h2_setting(id) {
            return Err(H3_SETTINGS_ERROR);
        }
        if out.iter().any(|&(seen, _)| seen == id) {
            return Err(H3_SETTINGS_ERROR);
        }
        out.push((id, val));
    }
    Ok(out)
}
