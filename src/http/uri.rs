#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetForm {
    Origin,
    Absolute,
    Asterisk,
    Authority,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uri {
    raw: String,
    form: TargetForm,
    path_start: usize,
    path_end: usize,
    query_start: Option<usize>,
}

impl Uri {
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return None;
        }
        if raw == "*" {
            return Some(Self {
                raw: raw.to_owned(),
                form: TargetForm::Asterisk,
                path_start: 0,
                path_end: 1,
                query_start: None,
            });
        }
        if raw.starts_with('/') {
            let (path_end, query_start) = split_path_query(raw, 0);
            return Some(Self {
                raw: raw.to_owned(),
                form: TargetForm::Origin,
                path_start: 0,
                path_end,
                query_start,
            });
        }
        if let Some(scheme_pos) = raw.find("://") {
            let scheme = &raw[..scheme_pos];
            if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
                return None;
            }
            let after_scheme = scheme_pos + 3;
            let rest = &raw[after_scheme..];
            let authority_end = rest
                .find(['/', '?', '#'])
                .map(|i| after_scheme + i)
                .unwrap_or(raw.len());
            if authority_end == after_scheme {
                return None;
            }
            let (path_start, path_end, query_start) =
                if authority_end < raw.len() && raw.as_bytes()[authority_end] == b'/' {
                    let (pe, qs) = split_path_query(raw, authority_end);
                    (authority_end, pe, qs)
                } else {
                    let qs = raw[authority_end..]
                        .find('?')
                        .map(|i| authority_end + i + 1);
                    (authority_end, authority_end, qs)
                };
            return Some(Self {
                raw: raw.to_owned(),
                form: TargetForm::Absolute,
                path_start,
                path_end,
                query_start,
            });
        }
        // authority-form (e.g. `example.com:443` for CONNECT)
        if let Some(colon) = raw.rfind(':') {
            let host = &raw[..colon];
            let port = &raw[colon + 1..];
            if !host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                return Some(Self {
                    raw: raw.to_owned(),
                    form: TargetForm::Authority,
                    path_start: 0,
                    path_end: raw.len(),
                    query_start: None,
                });
            }
        }
        None
    }

    #[inline]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    #[inline]
    pub fn form(&self) -> &TargetForm {
        &self.form
    }

    #[inline]
    pub fn path(&self) -> &str {
        if self.path_start == self.path_end {
            "/"
        } else {
            &self.raw[self.path_start..self.path_end]
        }
    }

    #[inline]
    pub fn query(&self) -> Option<&str> {
        let start = self.query_start?;
        let rest = &self.raw[start..];
        let end = rest.find('#').unwrap_or(rest.len());
        Some(&rest[..end])
    }

    pub fn query_param(&self, key: &str) -> Option<String> {
        let q = self.query()?;
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.find('=') {
                Some(eq) => (&pair[..eq], &pair[eq + 1..]),
                None => (pair, ""),
            };
            if percent_decode(k, true).as_deref() == Some(key) {
                return percent_decode(v, true);
            }
        }
        None
    }

    pub fn query_pairs(&self) -> Vec<(String, String)> {
        let Some(q) = self.query() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for pair in q.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.find('=') {
                Some(eq) => (&pair[..eq], &pair[eq + 1..]),
                None => (pair, ""),
            };
            if let (Some(dk), Some(dv)) = (percent_decode(k, true), percent_decode(v, true)) {
                out.push((dk, dv));
            }
        }
        out
    }
}

fn split_path_query(raw: &str, start: usize) -> (usize, Option<usize>) {
    let slice = &raw[start..];
    let frag = slice.find('#').map(|i| start + i).unwrap_or(raw.len());
    let before_frag = &raw[start..frag];
    match before_frag.find('?') {
        Some(q) => (start + q, Some(start + q + 1)),
        None => (frag, None),
    }
}

/// Decodes `%XX` escapes; rejects malformed escapes and embedded NUL bytes (`%00`).
pub fn percent_decode(input: &str, plus_as_space: bool) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = hex_val(bytes[i + 1])?;
                let lo = hex_val(bytes[i + 2])?;
                let byte = (hi << 4) | lo;
                if byte == 0 {
                    return None;
                }
                out.push(byte);
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
