pub mod huffman;
pub mod table;

use table::{static_name_index, static_status_index, DynamicTable};

pub type HeaderField = (Vec<u8>, Vec<u8>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HpackError {
    CompressionError,
    HeaderListTooLarge,
}

/// Decodes an RFC 7541 §5.1 variable-length integer with `prefix_bits` (1..=8).
pub fn decode_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), HpackError> {
    if buf.is_empty() {
        return Err(HpackError::CompressionError);
    }
    let max_prefix = (1usize << prefix_bits) - 1;
    let first = (buf[0] as usize) & max_prefix;
    if first < max_prefix {
        return Ok((first, 1));
    }

    let mut value = first as u64;
    let mut shift = 0u32;
    let mut idx = 1usize;
    loop {
        if idx >= buf.len() {
            return Err(HpackError::CompressionError);
        }
        let b = buf[idx];
        idx += 1;
        if shift >= 28 {
            return Err(HpackError::CompressionError);
        }
        let chunk = u64::from(b & 0x7F) << shift;
        value = value
            .checked_add(chunk)
            .ok_or(HpackError::CompressionError)?;
        if value > u32::MAX as u64 {
            return Err(HpackError::CompressionError);
        }
        shift += 7;
        if (b & 0x80) == 0 {
            return Ok((value as usize, idx));
        }
    }
}

pub fn encode_int(mut value: usize, prefix_bits: u8, prefix_mask: u8, out: &mut Vec<u8>) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.push(prefix_mask | (value as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    value -= max_prefix;
    while value >= 128 {
        out.push(((value & 0x7F) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn decode_string(buf: &[u8]) -> Result<(Vec<u8>, usize), HpackError> {
    if buf.is_empty() {
        return Err(HpackError::CompressionError);
    }
    let is_huffman = (buf[0] & 0x80) != 0;
    let (len, consumed) = decode_int(buf, 7)?;
    let end = consumed
        .checked_add(len)
        .ok_or(HpackError::CompressionError)?;
    if end > buf.len() {
        return Err(HpackError::CompressionError);
    }
    let raw = &buf[consumed..end];
    if is_huffman {
        let mut out = Vec::with_capacity(len * 2);
        huffman::decode(raw, &mut out).map_err(|_| HpackError::CompressionError)?;
        Ok((out, end))
    } else {
        Ok((raw.to_vec(), end))
    }
}

pub fn encode_string(bytes: &[u8], out: &mut Vec<u8>) {
    let hlen = huffman::encoded_len(bytes);
    if hlen < bytes.len() {
        encode_int(hlen, 7, 0x80, out);
        huffman::encode(bytes, out);
    } else {
        encode_int(bytes.len(), 7, 0x00, out);
        out.extend_from_slice(bytes);
    }
}

pub struct HpackDecoder {
    table: DynamicTable,
    max_allowed_table_size: usize,
}

impl HpackDecoder {
    pub fn new(max_table_size: usize) -> Self {
        Self {
            table: DynamicTable::new(max_table_size),
            max_allowed_table_size: max_table_size,
        }
    }

    pub fn set_max_allowed_table_size(&mut self, size: usize) {
        self.max_allowed_table_size = size;
        if self.table.max_size() > size {
            self.table.set_max_size(size);
        }
    }

    pub fn decode(
        &mut self,
        block: &[u8],
        max_header_list_size: usize,
        max_header_count: usize,
    ) -> Result<Vec<HeaderField>, HpackError> {
        let mut out = Vec::with_capacity(16);
        let mut pos = 0usize;
        let mut list_size = 0usize;
        let mut saw_header = false;
        let mut too_large = false;

        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                // Indexed Header Field (RFC 7541 §6.1).
                saw_header = true;
                let (index, used) = decode_int(&block[pos..], 7)?;
                pos += used;
                let (n, v) = self
                    .table
                    .get(index)
                    .ok_or(HpackError::CompressionError)?;
                list_size = list_size.saturating_add(n.len() + v.len() + 32);
                if list_size > max_header_list_size || out.len() >= max_header_count {
                    too_large = true;
                } else {
                    out.push((n.to_vec(), v.to_vec()));
                }
            } else if (b & 0xC0) == 0x40 {
                // Literal Header Field with Incremental Indexing (RFC 7541 §6.2.1).
                saw_header = true;
                let (index, used) = decode_int(&block[pos..], 6)?;
                pos += used;
                let name = if index == 0 {
                    let (s, u) = decode_string(&block[pos..])?;
                    pos += u;
                    s
                } else {
                    self.table
                        .get(index)
                        .ok_or(HpackError::CompressionError)?
                        .0
                        .to_vec()
                };
                let (value, u) = decode_string(&block[pos..])?;
                pos += u;
                list_size = list_size.saturating_add(name.len() + value.len() + 32);
                // Always update dynamic table so connection HPACK state stays synchronized even on 431.
                self.table.insert(name.clone(), value.clone());
                if list_size > max_header_list_size || out.len() >= max_header_count {
                    too_large = true;
                } else {
                    out.push((name, value));
                }
            } else if (b & 0xE0) == 0x20 {
                // Dynamic Table Size Update (RFC 7541 §6.3): MUST precede any header field (§4.2).
                if saw_header {
                    return Err(HpackError::CompressionError);
                }
                let (new_size, used) = decode_int(&block[pos..], 5)?;
                pos += used;
                if new_size > self.max_allowed_table_size {
                    return Err(HpackError::CompressionError);
                }
                self.table.set_max_size(new_size);
            } else {
                // Literal Without Indexing (0000xxxx) or Never Indexed (0001xxxx).
                saw_header = true;
                let (index, used) = decode_int(&block[pos..], 4)?;
                pos += used;
                let name = if index == 0 {
                    let (s, u) = decode_string(&block[pos..])?;
                    pos += u;
                    s
                } else {
                    self.table
                        .get(index)
                        .ok_or(HpackError::CompressionError)?
                        .0
                        .to_vec()
                };
                let (value, u) = decode_string(&block[pos..])?;
                pos += u;
                list_size = list_size.saturating_add(name.len() + value.len() + 32);
                if list_size > max_header_list_size || out.len() >= max_header_count {
                    too_large = true;
                } else {
                    out.push((name, value));
                }
            }
        }

        if too_large {
            return Err(HpackError::HeaderListTooLarge);
        }
        Ok(out)
    }
}

/// Fast stateless-table-backed HPACK encoder (uses static exact/name indices + Huffman).
/// Emits dynamic table size update if peer reduces `SETTINGS_HEADER_TABLE_SIZE`.
pub struct HpackEncoder {
    peer_max_table_size: usize,
    pending_size_update: Option<usize>,
}

impl HpackEncoder {
    pub fn new(peer_max_table_size: usize) -> Self {
        Self {
            peer_max_table_size,
            pending_size_update: None,
        }
    }

    pub fn set_peer_max_table_size(&mut self, new_max: usize) {
        if new_max < self.peer_max_table_size {
            self.pending_size_update = Some(match self.pending_size_update {
                Some(prev) => prev.min(new_max),
                None => new_max,
            });
        }
        self.peer_max_table_size = new_max;
    }

    #[inline]
    pub fn begin_block(&mut self, out: &mut Vec<u8>) {
        if let Some(sz) = self.pending_size_update.take() {
            encode_int(sz, 5, 0x20, out);
        }
    }

    #[inline]
    pub fn encode_status(&self, status: u16, out: &mut Vec<u8>) {
        if let Some(idx) = static_status_index(status) {
            encode_int(idx, 7, 0x80, out);
        } else {
            // Static index 8 has name `:status`.
            encode_int(8, 4, 0x00, out);
            let mut buf = [0u8; 3];
            buf[0] = b'0' + ((status / 100) % 10) as u8;
            buf[1] = b'0' + ((status / 10) % 10) as u8;
            buf[2] = b'0' + (status % 10) as u8;
            encode_string(&buf, out);
        }
    }

    /// Encodes a header field, lowercasing the name as required by RFC 9113 §8.2.
    pub fn encode_header(&self, name: &str, value: &str, out: &mut Vec<u8>) {
        let mut lower_buf = [0u8; 64];
        let lower_slice: &[u8] = if name.len() <= lower_buf.len() {
            for (dst, src) in lower_buf.iter_mut().zip(name.bytes()) {
                *dst = src.to_ascii_lowercase();
            }
            &lower_buf[..name.len()]
        } else {
            let owned = name.to_ascii_lowercase();
            self.encode_lower_header(owned.as_bytes(), value.as_bytes(), out);
            return;
        };
        self.encode_lower_header(lower_slice, value.as_bytes(), out);
    }

    #[inline]
    pub fn encode_lower_header(&self, lower_name: &[u8], value: &[u8], out: &mut Vec<u8>) {
        // Never-index sensitive headers (`set-cookie`, `authorization`) per RFC 7541 §7.1.3.
        let prefix_mask = if lower_name == b"set-cookie" || lower_name == b"authorization" {
            0x10
        } else {
            0x00
        };
        if let Some(idx) = static_name_index(lower_name) {
            encode_int(idx, 4, prefix_mask, out);
        } else {
            out.push(prefix_mask);
            encode_string(lower_name, out);
        }
        encode_string(value, out);
    }
}
