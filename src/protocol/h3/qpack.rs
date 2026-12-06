//! Pure-Rust RFC 9204 QPACK header compression codec (static table + full dynamic table + Huffman).

use std::collections::VecDeque;

use crate::protocol::h2::hpack::huffman;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QpackError {
    DecompressionFailed,
    HeaderListTooLarge,
    /// Required Insert Count exceeds the dynamic table's current insert count; wait for encoder stream.
    Blocked(usize),
}

/// RFC 9204 Appendix A — all 99 static table entries (indices `0..=98`).
pub const QPACK_STATIC_TABLE: [(&[u8], &[u8]); 99] = [
    (b":authority", b""),
    (b":path", b"/"),
    (b"age", b"0"),
    (b"content-disposition", b""),
    (b"content-length", b"0"),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"referer", b""),
    (b"set-cookie", b""),
    (b":method", b"CONNECT"),
    (b":method", b"DELETE"),
    (b":method", b"GET"),
    (b":method", b"HEAD"),
    (b":method", b"OPTIONS"),
    (b":method", b"POST"),
    (b":method", b"PUT"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"103"),
    (b":status", b"200"),
    (b":status", b"304"),
    (b":status", b"404"),
    (b":status", b"503"),
    (b"accept", b"*/*"),
    (b"accept", b"application/dns-message"),
    (b"accept-encoding", b"gzip, deflate, br"),
    (b"accept-ranges", b"bytes"),
    (b"access-control-allow-headers", b"cache-control"),
    (b"access-control-allow-headers", b"content-type"),
    (b"access-control-allow-origin", b"*"),
    (b"cache-control", b"max-age=0"),
    (b"cache-control", b"max-age=2592000"),
    (b"cache-control", b"max-age=604800"),
    (b"cache-control", b"no-cache"),
    (b"cache-control", b"no-store"),
    (b"cache-control", b"public, max-age=31536000"),
    (b"content-encoding", b"br"),
    (b"content-encoding", b"gzip"),
    (b"content-type", b"application/dns-message"),
    (b"content-type", b"application/javascript"),
    (b"content-type", b"application/json"),
    (b"content-type", b"application/x-www-form-urlencoded"),
    (b"content-type", b"image/gif"),
    (b"content-type", b"image/jpeg"),
    (b"content-type", b"image/png"),
    (b"content-type", b"text/css"),
    (b"content-type", b"text/html; charset=utf-8"),
    (b"content-type", b"text/plain"),
    (b"content-type", b"text/plain;charset=utf-8"),
    (b"range", b"bytes=0-"),
    (b"strict-transport-security", b"max-age=31536000"),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains",
    ),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains; preload",
    ),
    (b"vary", b"accept-encoding"),
    (b"vary", b"origin"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-xss-protection", b"1; mode=block"),
    (b":status", b"100"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"302"),
    (b":status", b"400"),
    (b":status", b"403"),
    (b":status", b"421"),
    (b":status", b"425"),
    (b":status", b"500"),
    (b"accept-language", b""),
    (b"access-control-allow-credentials", b"FALSE"),
    (b"access-control-allow-credentials", b"TRUE"),
    (b"access-control-allow-headers", b"*"),
    (b"access-control-allow-methods", b"get"),
    (b"access-control-allow-methods", b"get, post, options"),
    (b"access-control-allow-methods", b"options"),
    (b"access-control-expose-headers", b"content-length"),
    (b"access-control-request-headers", b"content-type"),
    (b"access-control-request-method", b"get"),
    (b"access-control-request-method", b"post"),
    (b"alt-svc", b"clear"),
    (b"authorization", b""),
    (
        b"content-security-policy",
        b"script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    (b"early-data", b"1"),
    (b"expect-ct", b""),
    (b"forwarded", b""),
    (b"if-range", b""),
    (b"origin", b""),
    (b"purpose", b"prefetch"),
    (b"server", b""),
    (b"timing-allow-origin", b"*"),
    (b"upgrade-insecure-requests", b"1"),
    (b"user-agent", b""),
    (b"x-forwarded-for", b""),
    (b"x-frame-options", b"deny"),
    (b"x-frame-options", b"sameorigin"),
];

fn decode_prefixed_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize, QpackError> {
    if *pos >= buf.len() {
        return Err(QpackError::DecompressionFailed);
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = usize::from(buf[*pos] & mask);
    *pos += 1;
    if val < usize::from(mask) {
        return Ok(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() || shift >= 28 {
            return Err(QpackError::DecompressionFailed);
        }
        let b = buf[*pos];
        *pos += 1;
        let part = usize::from(b & 0x7F)
            .checked_shl(shift)
            .ok_or(QpackError::DecompressionFailed)?;
        val = val
            .checked_add(part)
            .ok_or(QpackError::DecompressionFailed)?;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

fn encode_prefixed_int(val: usize, prefix_bits: u8, first_byte_mask: u8, out: &mut Vec<u8>) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_byte_mask | (val as u8));
        return;
    }
    out.push(first_byte_mask | (max_prefix as u8));
    let mut rem = val - max_prefix;
    while rem >= 128 {
        out.push(((rem & 0x7F) as u8) | 0x80);
        rem >>= 7;
    }
    out.push(rem as u8);
}

fn decode_string(
    buf: &[u8],
    pos: &mut usize,
    prefix_bits: u8,
    huff_bit_mask: u8,
    max_len: usize,
) -> Result<Vec<u8>, QpackError> {
    if *pos >= buf.len() {
        return Err(QpackError::DecompressionFailed);
    }
    let is_huffman = (buf[*pos] & huff_bit_mask) != 0;
    let raw_len = decode_prefixed_int(buf, pos, prefix_bits)?;
    if raw_len > max_len || buf.len().saturating_sub(*pos) < raw_len {
        return Err(QpackError::DecompressionFailed);
    }
    let raw = &buf[*pos..*pos + raw_len];
    *pos += raw_len;
    if !is_huffman {
        return Ok(raw.to_vec());
    }
    let mut out = Vec::with_capacity(raw.len() + (raw.len() >> 1));
    huffman::decode(raw, &mut out).map_err(|_| QpackError::DecompressionFailed)?;
    if out.len() > max_len {
        return Err(QpackError::HeaderListTooLarge);
    }
    Ok(out)
}

fn encode_string(bytes: &[u8], prefix_bits: u8, base_mask: u8, huff_mask: u8, out: &mut Vec<u8>) {
    let hlen = huffman::encoded_len(bytes);
    if hlen < bytes.len() {
        encode_prefixed_int(hlen, prefix_bits, base_mask | huff_mask, out);
        huffman::encode(bytes, out);
    } else {
        encode_prefixed_int(bytes.len(), prefix_bits, base_mask, out);
        out.extend_from_slice(bytes);
    }
}

fn encode_prefixed_int_u64(val: u64, prefix_bits: u8, first_byte_mask: u8, out: &mut Vec<u8>) {
    let max_prefix = (1u64 << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_byte_mask | (val as u8));
        return;
    }
    out.push(first_byte_mask | (max_prefix as u8));
    let mut rem = val - max_prefix;
    while rem >= 128 {
        out.push(((rem & 0x7F) as u8) | 0x80);
        rem >>= 7;
    }
    out.push(rem as u8);
}

enum PartialDecode<T> {
    Complete(T),
    Incomplete,
    Error(QpackError),
}

fn decode_prefixed_int_streaming(
    buf: &[u8],
    pos: &mut usize,
    prefix_bits: u8,
) -> PartialDecode<usize> {
    if *pos >= buf.len() {
        return PartialDecode::Incomplete;
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = usize::from(buf[*pos] & mask);
    *pos += 1;
    if val < usize::from(mask) {
        return PartialDecode::Complete(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return PartialDecode::Incomplete;
        }
        if shift >= 28 {
            return PartialDecode::Error(QpackError::DecompressionFailed);
        }
        let b = buf[*pos];
        *pos += 1;
        let Some(part) = usize::from(b & 0x7F).checked_shl(shift) else {
            return PartialDecode::Error(QpackError::DecompressionFailed);
        };
        let Some(next) = val.checked_add(part) else {
            return PartialDecode::Error(QpackError::DecompressionFailed);
        };
        val = next;
        if (b & 0x80) == 0 {
            return PartialDecode::Complete(val);
        }
        shift += 7;
    }
}

fn decode_string_streaming(
    buf: &[u8],
    pos: &mut usize,
    prefix_bits: u8,
    huff_bit_mask: u8,
    max_len: usize,
) -> PartialDecode<Vec<u8>> {
    if *pos >= buf.len() {
        return PartialDecode::Incomplete;
    }
    let is_huffman = (buf[*pos] & huff_bit_mask) != 0;
    let raw_len = match decode_prefixed_int_streaming(buf, pos, prefix_bits) {
        PartialDecode::Complete(v) => v,
        PartialDecode::Incomplete => return PartialDecode::Incomplete,
        PartialDecode::Error(e) => return PartialDecode::Error(e),
    };
    if raw_len > max_len {
        return PartialDecode::Error(QpackError::DecompressionFailed);
    }
    if buf.len().saturating_sub(*pos) < raw_len {
        return PartialDecode::Incomplete;
    }
    let raw = &buf[*pos..*pos + raw_len];
    *pos += raw_len;
    if !is_huffman {
        return PartialDecode::Complete(raw.to_vec());
    }
    let mut out = Vec::with_capacity(raw.len() + (raw.len() >> 1));
    if huffman::decode(raw, &mut out).is_err() {
        return PartialDecode::Error(QpackError::DecompressionFailed);
    }
    if out.len() > max_len {
        return PartialDecode::Error(QpackError::HeaderListTooLarge);
    }
    PartialDecode::Complete(out)
}

pub type QpackHeaderList = Vec<(Vec<u8>, Vec<u8>)>;

/// RFC 9204 §3.2 QPACK Dynamic Table supporting encoder-stream ingestion, FIFO eviction,
/// relative/post-base indexing, and Required Insert Count tracking.
#[derive(Debug, Clone)]
pub struct QpackDynamicTable {
    entries: VecDeque<(Vec<u8>, Vec<u8>)>,
    max_capacity: usize,
    capacity: usize,
    size: usize,
    dropped_count: usize,
}

impl QpackDynamicTable {
    /// Creates a new dynamic table bounded by `max_capacity` (matching `SETTINGS_QPACK_MAX_TABLE_CAPACITY`).
    pub fn new(max_capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            max_capacity,
            capacity: 0,
            size: 0,
            dropped_count: 0,
        }
    }

    #[inline]
    pub fn max_capacity(&self) -> usize {
        self.max_capacity
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    #[inline]
    pub fn size(&self) -> usize {
        self.size
    }

    #[inline]
    pub fn insert_count(&self) -> usize {
        self.dropped_count + self.entries.len()
    }

    #[inline]
    pub fn max_entries(&self) -> usize {
        self.max_capacity / 32
    }

    fn evict_to(&mut self, target_size: usize) {
        while self.size > target_size {
            let Some((n, v)) = self.entries.pop_front() else {
                self.size = 0;
                break;
            };
            let entry_size = n.len() + v.len() + 32;
            self.size = self.size.saturating_sub(entry_size);
            self.dropped_count = self.dropped_count.saturating_add(1);
        }
    }

    /// RFC 9204 §4.3.1: Updates dynamic table capacity (`<= max_capacity`), evicting oldest entries.
    pub fn set_capacity(&mut self, cap: usize) -> Result<(), QpackError> {
        if cap > self.max_capacity {
            return Err(QpackError::DecompressionFailed);
        }
        self.capacity = cap;
        self.evict_to(cap);
        Ok(())
    }

    /// Inserts a new `(name, value)` entry into the dynamic table (RFC 9204 §3.2.2).
    pub fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) -> Result<usize, QpackError> {
        let entry_size = name.len().saturating_add(value.len()).saturating_add(32);
        if entry_size > self.capacity {
            return Err(QpackError::DecompressionFailed);
        }
        self.evict_to(self.capacity - entry_size);
        let abs_idx = self.insert_count();
        self.entries.push_back((name, value));
        self.size += entry_size;
        Ok(abs_idx)
    }

    #[inline]
    pub fn get_absolute(&self, abs_idx: usize) -> Option<(&[u8], &[u8])> {
        let rel = abs_idx.checked_sub(self.dropped_count)?;
        self.entries
            .get(rel)
            .map(|(n, v)| (n.as_slice(), v.as_slice()))
    }

    /// RFC 9204 §3.2.4: Encoder-stream relative index (`0` = most recently inserted).
    #[inline]
    pub fn get_encoder_relative(&self, rel_idx: usize) -> Option<(&[u8], &[u8])> {
        let abs = self.insert_count().checked_sub(1)?.checked_sub(rel_idx)?;
        self.get_absolute(abs)
    }

    /// RFC 9204 §3.2.5: Field-section relative index (`0` = `base - 1`).
    #[inline]
    pub fn get_field_relative(
        &self,
        base: usize,
        rel_idx: usize,
        ric: usize,
    ) -> Option<(&[u8], &[u8])> {
        let abs = base.checked_sub(1)?.checked_sub(rel_idx)?;
        if abs >= ric {
            return None;
        }
        self.get_absolute(abs)
    }

    /// RFC 9204 §3.2.6: Field-section post-base index (`0` = `base`).
    #[inline]
    pub fn get_post_base(
        &self,
        base: usize,
        post_idx: usize,
        ric: usize,
    ) -> Option<(&[u8], &[u8])> {
        let abs = base.checked_add(post_idx)?;
        if abs >= ric {
            return None;
        }
        self.get_absolute(abs)
    }

    /// Parses and applies all complete RFC 9204 §4.3 QPACK Encoder Stream instructions from `buf`.
    /// Returns the number of bytes consumed; any incomplete trailing instruction is left for the caller.
    pub fn decode_encoder_stream(&mut self, buf: &[u8]) -> Result<usize, QpackError> {
        let mut pos = 0usize;
        let max_str = self.max_capacity.max(4096);
        while pos < buf.len() {
            let start = pos;
            let b = buf[pos];
            if (b & 0x80) != 0 {
                // RFC 9204 §4.3.2: Insert With Name Reference: 1 T NameIndex(6+) + H ValueLen(7+)
                let is_static = (b & 0x40) != 0;
                let idx = match decode_prefixed_int_streaming(buf, &mut pos, 6) {
                    PartialDecode::Complete(v) => v,
                    PartialDecode::Incomplete => return Ok(start),
                    PartialDecode::Error(e) => return Err(e),
                };
                let value = match decode_string_streaming(buf, &mut pos, 7, 0x80, max_str) {
                    PartialDecode::Complete(v) => v,
                    PartialDecode::Incomplete => return Ok(start),
                    PartialDecode::Error(e) => return Err(e),
                };
                let name = if is_static {
                    QPACK_STATIC_TABLE
                        .get(idx)
                        .ok_or(QpackError::DecompressionFailed)?
                        .0
                        .to_vec()
                } else {
                    self.get_encoder_relative(idx)
                        .ok_or(QpackError::DecompressionFailed)?
                        .0
                        .to_vec()
                };
                self.insert(name, value)?;
            } else if (b & 0x40) != 0 {
                // RFC 9204 §4.3.3: Insert With Literal Name: 0 1 H NameLen(5+) + H ValueLen(7+)
                let name = match decode_string_streaming(buf, &mut pos, 5, 0x20, max_str) {
                    PartialDecode::Complete(v) => v,
                    PartialDecode::Incomplete => return Ok(start),
                    PartialDecode::Error(e) => return Err(e),
                };
                let value = match decode_string_streaming(buf, &mut pos, 7, 0x80, max_str) {
                    PartialDecode::Complete(v) => v,
                    PartialDecode::Incomplete => return Ok(start),
                    PartialDecode::Error(e) => return Err(e),
                };
                self.insert(name, value)?;
            } else if (b & 0x20) != 0 {
                // RFC 9204 §4.3.1: Set Dynamic Table Capacity: 0 0 1 Capacity(5+)
                let cap = match decode_prefixed_int_streaming(buf, &mut pos, 5) {
                    PartialDecode::Complete(v) => v,
                    PartialDecode::Incomplete => return Ok(start),
                    PartialDecode::Error(e) => return Err(e),
                };
                self.set_capacity(cap)?;
            } else {
                // RFC 9204 §4.3.4: Duplicate: 0 0 0 Index(5+)
                let idx = match decode_prefixed_int_streaming(buf, &mut pos, 5) {
                    PartialDecode::Complete(v) => v,
                    PartialDecode::Incomplete => return Ok(start),
                    PartialDecode::Error(e) => return Err(e),
                };
                let (n, v) = self
                    .get_encoder_relative(idx)
                    .ok_or(QpackError::DecompressionFailed)?;
                let (n_owned, v_owned) = (n.to_vec(), v.to_vec());
                self.insert(n_owned, v_owned)?;
            }
        }
        Ok(pos)
    }
}

/// Decodes an RFC 9204 §4.5 QPACK encoded field section using `table` (supporting both static
/// and dynamic entries, relative and post-base indices).
/// Returns `(fields, used_dynamic)` where `used_dynamic == true` when `Required Insert Count > 0`
/// (indicating the decoder MUST send a Section Acknowledgment on the QPACK Decoder stream).
pub fn decode_qpack_block_with_table(
    block: &[u8],
    table: &QpackDynamicTable,
    max_header_bytes: usize,
    max_header_count: usize,
) -> Result<(QpackHeaderList, bool), QpackError> {
    let mut pos = 0usize;
    let encoded_ric = decode_prefixed_int(block, &mut pos, 8)?;
    let ric = if encoded_ric == 0 {
        0usize
    } else {
        let max_entries = table.max_entries();
        if max_entries == 0 {
            return Err(QpackError::DecompressionFailed);
        }
        let full_range = max_entries
            .checked_mul(2)
            .ok_or(QpackError::DecompressionFailed)?;
        if encoded_ric > full_range {
            return Err(QpackError::DecompressionFailed);
        }
        let max_value = table
            .insert_count()
            .checked_add(max_entries)
            .ok_or(QpackError::DecompressionFailed)?;
        let max_wrapped = (max_value / full_range) * full_range;
        let mut decoded_ric = max_wrapped
            .checked_add(encoded_ric)
            .and_then(|v| v.checked_sub(1))
            .ok_or(QpackError::DecompressionFailed)?;
        if decoded_ric > max_value {
            if decoded_ric <= full_range {
                return Err(QpackError::DecompressionFailed);
            }
            decoded_ric -= full_range;
        }
        if decoded_ric == 0 {
            return Err(QpackError::DecompressionFailed);
        }
        if decoded_ric > table.insert_count() {
            return Err(QpackError::Blocked(decoded_ric));
        }
        decoded_ric
    };

    if pos >= block.len() {
        return Err(QpackError::DecompressionFailed);
    }
    let sign = (block[pos] & 0x80) != 0;
    let delta_base = decode_prefixed_int(block, &mut pos, 7)?;
    let base = if !sign {
        ric.checked_add(delta_base)
            .ok_or(QpackError::DecompressionFailed)?
    } else {
        ric.checked_sub(delta_base)
            .and_then(|v| v.checked_sub(1))
            .ok_or(QpackError::DecompressionFailed)?
    };

    let mut fields = Vec::with_capacity(16);
    let mut total_size = 0usize;

    while pos < block.len() {
        if fields.len() >= max_header_count {
            return Err(QpackError::HeaderListTooLarge);
        }
        let b = block[pos];
        let (name, value) = if (b & 0x80) != 0 {
            // Indexed Field Line: 1 T Index(6+)
            let is_static = (b & 0x40) != 0;
            let idx = decode_prefixed_int(block, &mut pos, 6)?;
            if is_static {
                let &(n, v) = QPACK_STATIC_TABLE
                    .get(idx)
                    .ok_or(QpackError::DecompressionFailed)?;
                (n.to_vec(), v.to_vec())
            } else {
                let (n, v) = table
                    .get_field_relative(base, idx, ric)
                    .ok_or(QpackError::DecompressionFailed)?;
                (n.to_vec(), v.to_vec())
            }
        } else if (b & 0x40) != 0 {
            // Literal Field Line With Name Reference: 0 1 N T NameIndex(4+) + H ValueLen(7+)
            let is_static = (b & 0x10) != 0;
            let idx = decode_prefixed_int(block, &mut pos, 4)?;
            let n = if is_static {
                QPACK_STATIC_TABLE
                    .get(idx)
                    .ok_or(QpackError::DecompressionFailed)?
                    .0
                    .to_vec()
            } else {
                table
                    .get_field_relative(base, idx, ric)
                    .ok_or(QpackError::DecompressionFailed)?
                    .0
                    .to_vec()
            };
            let v = decode_string(block, &mut pos, 7, 0x80, max_header_bytes)?;
            (n, v)
        } else if (b & 0x20) != 0 {
            // Literal Field Line With Literal Name: 0 0 1 N H NameLen(3+) + H ValueLen(7+)
            let n = decode_string(block, &mut pos, 3, 0x08, max_header_bytes)?;
            let v = decode_string(block, &mut pos, 7, 0x80, max_header_bytes)?;
            (n, v)
        } else if (b & 0x10) != 0 {
            // Indexed Field Line With Post-Base Index: 0 0 0 1 Index(4+)
            let idx = decode_prefixed_int(block, &mut pos, 4)?;
            let (n, v) = table
                .get_post_base(base, idx, ric)
                .ok_or(QpackError::DecompressionFailed)?;
            (n.to_vec(), v.to_vec())
        } else {
            // Literal Field Line With Post-Base Name Reference: 0 0 0 0 N NameIndex(3+) + H ValueLen(7+)
            let idx = decode_prefixed_int(block, &mut pos, 3)?;
            let n = table
                .get_post_base(base, idx, ric)
                .ok_or(QpackError::DecompressionFailed)?
                .0
                .to_vec();
            let v = decode_string(block, &mut pos, 7, 0x80, max_header_bytes)?;
            (n, v)
        };

        // RFC 9114 §4.2.2 field section size calculation: name + value + 32 bytes overhead.
        total_size = total_size
            .saturating_add(name.len())
            .saturating_add(value.len())
            .saturating_add(32);
        if total_size > max_header_bytes {
            return Err(QpackError::HeaderListTooLarge);
        }
        fields.push((name, value));
    }

    Ok((fields, ric > 0))
}

/// Decodes an RFC 9204 §4.5 QPACK encoded field section (with dynamic table capacity = 0).
pub fn decode_qpack_block(
    block: &[u8],
    max_header_bytes: usize,
    max_header_count: usize,
) -> Result<QpackHeaderList, QpackError> {
    let empty = QpackDynamicTable::new(0);
    decode_qpack_block_with_table(block, &empty, max_header_bytes, max_header_count)
        .map(|(fields, _)| fields)
}

/// RFC 9204 §4.4.1: Encodes a QPACK Decoder Stream `Section Acknowledgment` (`1 StreamID(7+)`).
pub fn encode_qpack_section_ack(stream_id: u64, out: &mut Vec<u8>) {
    encode_prefixed_int_u64(stream_id, 7, 0x80, out);
}

/// RFC 9204 §4.4.3: Encodes a QPACK Decoder Stream `Insert Count Increment` (`0 0 Increment(6+)`).
pub fn encode_qpack_insert_count_increment(increment: usize, out: &mut Vec<u8>) {
    encode_prefixed_int(increment, 6, 0x00, out);
}

/// RFC 9204 §4.3.1: Encodes an Encoder Stream `Set Dynamic Table Capacity` instruction.
pub fn encode_qpack_set_capacity(capacity: usize, out: &mut Vec<u8>) {
    encode_prefixed_int(capacity, 5, 0x20, out);
}

/// RFC 9204 §4.3.2: Encodes an Encoder Stream `Insert With Name Reference` instruction.
pub fn encode_qpack_insert_name_ref(
    is_static: bool,
    index: usize,
    value: &[u8],
    out: &mut Vec<u8>,
) {
    let mask = if is_static { 0xC0 } else { 0x80 };
    encode_prefixed_int(index, 6, mask, out);
    encode_string(value, 7, 0x00, 0x80, out);
}

/// RFC 9204 §4.3.3: Encodes an Encoder Stream `Insert With Literal Name` instruction.
pub fn encode_qpack_insert_literal(name: &[u8], value: &[u8], out: &mut Vec<u8>) {
    encode_string(name, 5, 0x40, 0x20, out);
    encode_string(value, 7, 0x00, 0x80, out);
}

/// RFC 9204 §4.3.4: Encodes an Encoder Stream `Duplicate` instruction.
pub fn encode_qpack_duplicate(rel_index: usize, out: &mut Vec<u8>) {
    encode_prefixed_int(rel_index, 5, 0x00, out);
}

/// RFC 9204 §4.5.1: Encodes the Required Insert Count + Base prefix for a dynamic QPACK field block.
pub fn encode_qpack_prefix(ric: usize, base: usize, max_entries: usize, out: &mut Vec<u8>) {
    let encoded_ric = if ric == 0 {
        0
    } else {
        (ric % (2 * max_entries)) + 1
    };
    encode_prefixed_int(encoded_ric, 8, 0x00, out);
    if base >= ric {
        encode_prefixed_int(base - ric, 7, 0x00, out);
    } else {
        encode_prefixed_int(ric - base - 1, 7, 0x80, out);
    }
}

/// RFC 9204 §4.5.2: Encodes an Indexed Dynamic Field Line (relative to Base).
pub fn encode_qpack_indexed_dynamic(rel_index: usize, out: &mut Vec<u8>) {
    encode_prefixed_int(rel_index, 6, 0x80, out);
}

/// RFC 9204 §4.5.3: Encodes an Indexed Dynamic Field Line (Post-Base).
pub fn encode_qpack_indexed_post_base(post_index: usize, out: &mut Vec<u8>) {
    encode_prefixed_int(post_index, 4, 0x10, out);
}

/// Encodes headers into an RFC 9204 §4.5 QPACK field section (static table + Huffman, RIC = 0).
pub fn encode_qpack_headers(headers: &[(&[u8], &[u8])], out: &mut Vec<u8>) {
    // Encoded Field Section Prefix: Required Insert Count = 0, S = 0, Delta Base = 0.
    out.push(0x00);
    out.push(0x00);

    for &(name, value) in headers {
        encode_qpack_field(name, value, out);
    }
}

pub fn encode_qpack_field(name: &[u8], value: &[u8], out: &mut Vec<u8>) {
    let mut name_match: Option<usize> = None;
    for (idx, &(sn, sv)) in QPACK_STATIC_TABLE.iter().enumerate() {
        if sn == name {
            if sv == value {
                // Indexed Field Line (Static): 1 1 Index(6+)
                encode_prefixed_int(idx, 6, 0xC0, out);
                return;
            }
            if name_match.is_none() {
                name_match = Some(idx);
            }
        }
    }

    if let Some(idx) = name_match {
        // Literal Field Line With Static Name Reference: 0 1 0 1 NameIndex(4+)
        encode_prefixed_int(idx, 4, 0x50, out);
        encode_string(value, 7, 0x00, 0x80, out);
    } else {
        // Literal Field Line With Literal Name: 0 0 1 0 H NameLen(3+)
        encode_string(name, 3, 0x20, 0x08, out);
        encode_string(value, 7, 0x00, 0x80, out);
    }
}

pub fn encode_qpack_status(status: u16, out: &mut Vec<u8>) {
    let static_idx = match status {
        103 => Some(24),
        200 => Some(25),
        304 => Some(26),
        404 => Some(27),
        503 => Some(28),
        100 => Some(63),
        204 => Some(64),
        206 => Some(65),
        302 => Some(66),
        400 => Some(67),
        403 => Some(68),
        421 => Some(69),
        425 => Some(70),
        500 => Some(71),
        _ => None,
    };
    if let Some(idx) = static_idx {
        encode_prefixed_int(idx, 6, 0xC0, out);
    } else {
        let mut buf = [0u8; 3];
        buf[0] = b'0' + ((status / 100) % 10) as u8;
        buf[1] = b'0' + ((status / 10) % 10) as u8;
        buf[2] = b'0' + (status % 10) as u8;
        // Static index 25 is (":status", "200") -> name reference ":status".
        encode_prefixed_int(25, 4, 0x50, out);
        encode_string(&buf, 7, 0x00, 0x80, out);
    }
}

/// RFC 9204 QPACK dynamic-table encoder supporting peer capacity negotiation, encoder-stream
/// insertions, decoder-stream acknowledgments (`Section Acknowledgment` / `Insert Count Increment`),
/// and safe non-evicting dynamic referencing so in-flight streams can never hit invalid evictions.
#[derive(Debug, Clone)]
pub struct QpackDynamicEncoder {
    peer_max_capacity: usize,
    active_capacity: usize,
    peer_blocked_streams: usize,
    capacity_sent: bool,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    used_size: usize,
    known_received_count: usize,
    blocked_stream_count: usize,
    in_flight_rics: Vec<(u64, usize)>,
}

impl Default for QpackDynamicEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl QpackDynamicEncoder {
    pub fn new() -> Self {
        Self {
            peer_max_capacity: 0,
            active_capacity: 0,
            peer_blocked_streams: 0,
            capacity_sent: false,
            entries: Vec::new(),
            used_size: 0,
            known_received_count: 0,
            blocked_stream_count: 0,
            in_flight_rics: Vec::new(),
        }
    }

    /// Configures peer-advertised QPACK settings from the remote HTTP/3 `SETTINGS` frame and
    /// emits `Set Dynamic Table Capacity` on `enc_out` when dynamic compression is enabled.
    pub fn configure_peer(
        &mut self,
        max_table_capacity: usize,
        blocked_streams: usize,
        enc_out: &mut Vec<u8>,
    ) {
        self.peer_max_capacity = max_table_capacity;
        self.peer_blocked_streams = blocked_streams;
        let target_cap = max_table_capacity.min(4096);
        if target_cap >= 64 && !self.capacity_sent {
            self.active_capacity = target_cap;
            self.capacity_sent = true;
            encode_qpack_set_capacity(target_cap, enc_out);
        }
    }

    #[inline]
    pub fn insert_count(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn active_capacity(&self) -> usize {
        self.active_capacity
    }

    /// Records the Required Insert Count referenced by `stream_id` so subsequent
    /// `Section Acknowledgment` / `Stream Cancellation` instructions advance `known_received_count`
    /// accurately even when streams complete out of order.
    pub fn register_stream_ric(&mut self, stream_id: u64, ric: usize) {
        if ric > 0 && self.in_flight_rics.len() < 1024 {
            self.in_flight_rics.push((stream_id, ric));
        }
    }

    /// Parses RFC 9204 §4.4 QPACK Decoder Stream instructions (`Section Acknowledgment`,
    /// `Stream Cancellation`, `Insert Count Increment`) and advances `known_received_count`.
    pub fn feed_decoder_stream(&mut self, buf: &[u8]) -> Result<usize, QpackError> {
        let mut pos = 0usize;
        while pos < buf.len() {
            let start = pos;
            let b = buf[pos];
            if (b & 0x80) != 0 {
                // RFC 9204 §4.4.1: Section Acknowledgment: 1 StreamID(7+)
                match decode_prefixed_int_streaming(buf, &mut pos, 7) {
                    PartialDecode::Complete(sid) => {
                        if let Some(idx) = self
                            .in_flight_rics
                            .iter()
                            .position(|&(s, _)| s == sid as u64)
                        {
                            let (_, ric) = self.in_flight_rics.remove(idx);
                            self.known_received_count =
                                self.known_received_count.max(ric.min(self.entries.len()));
                        } else if self.in_flight_rics.is_empty() {
                            self.known_received_count = self.entries.len();
                        }
                        self.blocked_stream_count = self.blocked_stream_count.saturating_sub(1);
                    }
                    PartialDecode::Incomplete => return Ok(start),
                    PartialDecode::Error(e) => return Err(e),
                }
            } else if (b & 0x40) != 0 {
                // RFC 9204 §4.4.2: Stream Cancellation: 0 1 StreamID(6+)
                match decode_prefixed_int_streaming(buf, &mut pos, 6) {
                    PartialDecode::Complete(sid) => {
                        self.in_flight_rics.retain(|&(s, _)| s != sid as u64);
                        self.blocked_stream_count = self.blocked_stream_count.saturating_sub(1);
                    }
                    PartialDecode::Incomplete => return Ok(start),
                    PartialDecode::Error(e) => return Err(e),
                }
            } else {
                // RFC 9204 §4.4.3: Insert Count Increment: 0 0 Increment(6+)
                match decode_prefixed_int_streaming(buf, &mut pos, 6) {
                    PartialDecode::Complete(inc) => {
                        if inc == 0 {
                            return Err(QpackError::DecompressionFailed);
                        }
                        self.known_received_count = self
                            .known_received_count
                            .saturating_add(inc)
                            .min(self.entries.len());
                    }
                    PartialDecode::Incomplete => return Ok(start),
                    PartialDecode::Error(e) => return Err(e),
                }
            }
        }
        Ok(pos)
    }

    /// Encodes a response `:status` + `headers` block, dynamically inserting cacheable non-static
    /// headers into `enc_out` (QPACK Encoder Stream) and writing the RFC 9204 §4.5 field section
    /// into `block_out`. Returns the section's Required Insert Count (`0` if static-only).
    pub fn encode_response_block(
        &mut self,
        status: u16,
        headers: &[(&[u8], &[u8])],
        enc_out: &mut Vec<u8>,
        block_out: &mut Vec<u8>,
    ) -> usize {
        let max_entries = self.peer_max_capacity / 32;
        if self.active_capacity == 0 || max_entries == 0 {
            block_out.push(0x00);
            block_out.push(0x00);
            encode_qpack_status(status, block_out);
            for &(name, value) in headers {
                encode_qpack_field(name, value, block_out);
            }
            return 0;
        }

        enum FieldPlan {
            StaticOrLiteral(usize),
            Dynamic(usize),
        }

        let can_block =
            self.peer_blocked_streams > 0 && self.blocked_stream_count < self.peer_blocked_streams;
        let mut plan = Vec::with_capacity(headers.len());
        let mut ric = 0usize;

        for (i, &(name, value)) in headers.iter().enumerate() {
            // Static exact matches stay zero-cost in the static table.
            let mut static_name_idx = None;
            let mut static_exact = false;
            for (sidx, &(sn, sv)) in QPACK_STATIC_TABLE.iter().enumerate() {
                if sn == name {
                    if sv == value {
                        static_exact = true;
                        break;
                    }
                    if static_name_idx.is_none() {
                        static_name_idx = Some(sidx);
                    }
                }
            }
            if static_exact {
                plan.push(FieldPlan::StaticOrLiteral(i));
                continue;
            }

            // Look up existing dynamic entry.
            if let Some(abs_idx) = self
                .entries
                .iter()
                .position(|(n, v)| n.as_slice() == name && v.as_slice() == value)
            {
                if abs_idx < self.known_received_count || can_block {
                    ric = ric.max(abs_idx + 1);
                    plan.push(FieldPlan::Dynamic(abs_idx));
                } else {
                    plan.push(FieldPlan::StaticOrLiteral(i));
                }
                continue;
            }

            // Insert repeatable, non-sensitive headers into the dynamic table (never evicting).
            let cacheable = !matches!(
                name,
                b"content-length" | b"date" | b"set-cookie" | b"authorization" | b"etag"
            ) && name.len() + value.len() <= 256;
            let entry_size = name.len() + value.len() + 32;
            if cacheable && self.used_size + entry_size <= self.active_capacity {
                let abs_idx = self.entries.len();
                self.entries.push((name.to_vec(), value.to_vec()));
                self.used_size += entry_size;
                if let Some(sidx) = static_name_idx {
                    encode_qpack_insert_name_ref(true, sidx, value, enc_out);
                } else {
                    encode_qpack_insert_literal(name, value, enc_out);
                }
                if can_block {
                    ric = ric.max(abs_idx + 1);
                    plan.push(FieldPlan::Dynamic(abs_idx));
                } else {
                    plan.push(FieldPlan::StaticOrLiteral(i));
                }
            } else {
                plan.push(FieldPlan::StaticOrLiteral(i));
            }
        }

        if ric > self.known_received_count {
            self.blocked_stream_count = self.blocked_stream_count.saturating_add(1);
        }

        // Prefix: Base = RIC (Delta Base = 0, S = 0), so all dynamic entries use relative index `ric - 1 - abs_idx`.
        encode_qpack_prefix(ric, ric, max_entries, block_out);
        encode_qpack_status(status, block_out);
        for item in plan {
            match item {
                FieldPlan::StaticOrLiteral(i) => {
                    let (n, v) = headers[i];
                    encode_qpack_field(n, v, block_out);
                }
                FieldPlan::Dynamic(abs_idx) => {
                    let rel_idx = ric - 1 - abs_idx;
                    encode_qpack_indexed_dynamic(rel_idx, block_out);
                }
            }
        }
        ric
    }
}
