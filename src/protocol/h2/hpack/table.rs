use std::collections::VecDeque;

/// RFC 7541 Appendix A Static Table (1-indexed; entry 0 is unused).
pub const STATIC_TABLE: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

pub const STATIC_TABLE_LEN: usize = STATIC_TABLE.len();
const ENTRY_OVERHEAD: usize = 32;

/// RFC 7541 §4 dynamic table with exact `name.len() + value.len() + 32` size accounting.
pub struct DynamicTable {
    entries: VecDeque<(Vec<u8>, Vec<u8>)>,
    size: usize,
    max_size: usize,
}

impl DynamicTable {
    pub fn new(max_size: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            max_size,
        }
    }

    #[inline]
    pub fn max_size(&self) -> usize {
        self.max_size
    }

    pub fn set_max_size(&mut self, new_max: usize) {
        self.max_size = new_max;
        self.evict_to_fit();
    }

    pub fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let entry_size = name.len() + value.len() + ENTRY_OVERHEAD;
        if entry_size > self.max_size {
            self.entries.clear();
            self.size = 0;
            return;
        }
        while self.size + entry_size > self.max_size {
            if let Some((old_n, old_v)) = self.entries.pop_back() {
                self.size -= old_n.len() + old_v.len() + ENTRY_OVERHEAD;
            } else {
                break;
            }
        }
        self.entries.push_front((name, value));
        self.size += entry_size;
    }

    /// 1-based lookup across static table (`1..=61`) and dynamic table (`62..`).
    pub fn get(&self, index: usize) -> Option<(&[u8], &[u8])> {
        if index == 0 {
            return None;
        }
        if index <= STATIC_TABLE_LEN {
            return Some(STATIC_TABLE[index - 1]);
        }
        let dyn_idx = index - STATIC_TABLE_LEN - 1;
        self.entries
            .get(dyn_idx)
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
    }

    fn evict_to_fit(&mut self) {
        while self.size > self.max_size {
            if let Some((old_n, old_v)) = self.entries.pop_back() {
                self.size -= old_n.len() + old_v.len() + ENTRY_OVERHEAD;
            } else {
                break;
            }
        }
    }
}

/// Fast static-table lookup for response `:status` pseudo-headers.
#[inline]
pub fn static_status_index(status: u16) -> Option<usize> {
    match status {
        200 => Some(8),
        204 => Some(9),
        206 => Some(10),
        304 => Some(11),
        400 => Some(12),
        404 => Some(13),
        500 => Some(14),
        _ => None,
    }
}

/// Fast static-table name index lookup for common lowercase response headers.
#[inline]
pub fn static_name_index(lower_name: &[u8]) -> Option<usize> {
    match lower_name {
        b"accept-ranges" => Some(18),
        b"access-control-allow-origin" => Some(20),
        b"age" => Some(21),
        b"allow" => Some(22),
        b"cache-control" => Some(24),
        b"content-disposition" => Some(25),
        b"content-encoding" => Some(26),
        b"content-language" => Some(27),
        b"content-length" => Some(28),
        b"content-location" => Some(29),
        b"content-range" => Some(30),
        b"content-type" => Some(31),
        b"date" => Some(33),
        b"etag" => Some(34),
        b"expires" => Some(36),
        b"last-modified" => Some(44),
        b"link" => Some(45),
        b"location" => Some(46),
        b"refresh" => Some(52),
        b"retry-after" => Some(53),
        b"server" => Some(54),
        b"set-cookie" => Some(55),
        b"strict-transport-security" => Some(56),
        b"vary" => Some(59),
        b"via" => Some(60),
        b"www-authenticate" => Some(61),
        _ => None,
    }
}
