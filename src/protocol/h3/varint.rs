/// RFC 9000 §16 QUIC variable-length integer codec (62-bit unsigned).
pub const MAX_VARINT: u64 = (1u64 << 62) - 1;

#[inline]
pub const fn varint_len(val: u64) -> usize {
    if val < (1 << 6) {
        1
    } else if val < (1 << 14) {
        2
    } else if val < (1 << 30) {
        4
    } else {
        8
    }
}

pub fn encode_varint(val: u64, out: &mut Vec<u8>) {
    debug_assert!(val <= MAX_VARINT, "QUIC varint overflow");
    let v = val.min(MAX_VARINT);
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        let bytes = ((v as u16) | 0x4000).to_be_bytes();
        out.extend_from_slice(&bytes);
    } else if v < (1 << 30) {
        let bytes = ((v as u32) | 0x8000_0000).to_be_bytes();
        out.extend_from_slice(&bytes);
    } else {
        let bytes = (v | 0xC000_0000_0000_0000).to_be_bytes();
        out.extend_from_slice(&bytes);
    }
}

/// Decodes one RFC 9000 §16 variable-length integer. Returns `None` if `buf` needs more bytes.
#[inline]
pub fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return None;
    }
    let val = match len {
        1 => u64::from(first & 0x3F),
        2 => u64::from(u16::from_be_bytes([first & 0x3F, buf[1]])),
        4 => u64::from(u32::from_be_bytes([
            first & 0x3F,
            buf[1],
            buf[2],
            buf[3],
        ])),
        8 => u64::from_be_bytes([
            first & 0x3F,
            buf[1],
            buf[2],
            buf[3],
            buf[4],
            buf[5],
            buf[6],
            buf[7],
        ]),
        _ => unreachable!(),
    };
    Some((val, len))
}
