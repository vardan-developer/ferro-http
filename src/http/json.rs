use std::borrow::Cow;
use std::fmt;

const MAX_JSON_DEPTH: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    pub message: &'static str,
    pub offset: usize,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JSON error at byte {}: {}", self.offset, self.message)
    }
}

impl std::error::Error for JsonError {}

/// Pure-Rust RFC 8259 JSON value.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

/// Ergonomic builder for [`JsonValue::Object`].
#[derive(Debug, Clone, Default)]
pub struct JsonObject {
    entries: Vec<(String, JsonValue)>,
}

impl JsonObject {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn field(mut self, key: impl Into<String>, value: impl Into<JsonValue>) -> Self {
        self.entries.push((key.into(), value.into()));
        self
    }

    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<JsonValue>) -> &mut Self {
        self.entries.push((key.into(), value.into()));
        self
    }

    pub fn build(self) -> JsonValue {
        JsonValue::Object(self.entries)
    }
}

impl From<JsonObject> for JsonValue {
    fn from(obj: JsonObject) -> Self {
        obj.build()
    }
}

impl From<bool> for JsonValue {
    fn from(v: bool) -> Self {
        Self::Bool(v)
    }
}

impl From<i32> for JsonValue {
    fn from(v: i32) -> Self {
        Self::Number(f64::from(v))
    }
}

impl From<i64> for JsonValue {
    fn from(v: i64) -> Self {
        Self::Number(v as f64)
    }
}

impl From<u32> for JsonValue {
    fn from(v: u32) -> Self {
        Self::Number(f64::from(v))
    }
}

impl From<u64> for JsonValue {
    fn from(v: u64) -> Self {
        Self::Number(v as f64)
    }
}

impl From<usize> for JsonValue {
    fn from(v: usize) -> Self {
        Self::Number(v as f64)
    }
}

impl From<f64> for JsonValue {
    fn from(v: f64) -> Self {
        Self::Number(v)
    }
}

impl From<&str> for JsonValue {
    fn from(v: &str) -> Self {
        Self::String(v.to_owned())
    }
}

impl From<String> for JsonValue {
    fn from(v: String) -> Self {
        Self::String(v)
    }
}

impl From<Vec<JsonValue>> for JsonValue {
    fn from(v: Vec<JsonValue>) -> Self {
        Self::Array(v)
    }
}

impl<T: Into<JsonValue>> From<Option<T>> for JsonValue {
    fn from(v: Option<T>) -> Self {
        match v {
            Some(inner) => inner.into(),
            None => Self::Null,
        }
    }
}

impl JsonValue {
    pub fn object() -> JsonObject {
        JsonObject::new()
    }

    pub fn parse(input: &str) -> Result<Self, JsonError> {
        let mut parser = Parser {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        };
        parser.skip_ws();
        let val = parser.parse_value()?;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(parser.err("trailing characters after JSON value"));
        }
        Ok(val)
    }

    pub fn parse_bytes(input: &[u8]) -> Result<Self, JsonError> {
        let s = std::str::from_utf8(input).map_err(|e| JsonError {
            message: "invalid UTF-8 in JSON input",
            offset: e.valid_up_to(),
        })?;
        Self::parse(s)
    }

    #[inline]
    pub fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    #[inline]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    #[inline]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }

    #[inline]
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(n)
                if n.is_finite()
                    && n.fract() == 0.0
                    && *n >= i64::MIN as f64
                    && *n <= i64::MAX as f64 =>
            {
                Some(*n as i64)
            }
            _ => None,
        }
    }

    #[inline]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n)
                if n.is_finite() && n.fract() == 0.0 && *n >= 0.0 && *n <= u64::MAX as f64 =>
            {
                Some(*n as u64)
            }
            _ => None,
        }
    }

    #[inline]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    #[inline]
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    #[inline]
    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(o) => Some(o.as_slice()),
            _ => None,
        }
    }

    /// Returns the last entry matching `key` (RFC 8259 duplicate-key precedence).
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        let Self::Object(entries) = self else {
            return None;
        };
        entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn get_index(&self, index: usize) -> Option<&JsonValue> {
        let Self::Array(items) = self else {
            return None;
        };
        items.get(index)
    }

    pub fn to_json_string(&self) -> String {
        let mut out = String::with_capacity(64);
        self.write_json(&mut out);
        out
    }

    pub fn write_json(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Number(n) => write_json_number(*n, out),
            Self::String(s) => write_json_string(s, out),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            Self::Object(entries) => {
                out.push('{');
                for (i, (k, v)) in entries.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(k, out);
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

impl fmt::Display for JsonValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_json_string())
    }
}

fn write_json_number(n: f64, out: &mut String) {
    if !n.is_finite() {
        out.push_str("null");
        return;
    }
    if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 && !(n == 0.0 && n.is_sign_negative())
    {
        use std::fmt::Write;
        let _ = write!(out, "{}", n as i64);
    } else {
        use std::fmt::Write;
        let _ = write!(out, "{n}");
    }
}

fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let esc = match b {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            0x08 => Some("\\b"),
            0x0C => Some("\\f"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            0x00..=0x1F => None,
            _ => continue,
        };
        if start < i {
            out.push_str(&s[start..i]);
        }
        if let Some(seq) = esc {
            out.push_str(seq);
        } else {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.push_str("\\u00");
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
        start = i + 1;
    }
    if start < s.len() {
        out.push_str(&s[start..]);
    }
    out.push('"');
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    #[inline]
    fn err(&self, message: &'static str) -> JsonError {
        JsonError {
            message,
            offset: self.pos,
        }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, JsonError> {
        let Some(b) = self.peek() else {
            return Err(self.err("unexpected end of JSON input"));
        };
        match b {
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(self.err("unexpected token")),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, JsonError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, JsonError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, JsonError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            if self.peek() != Some(b'"') {
                return Err(self.err("expected string key in object"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':' after object key"));
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        let mut span_start = self.pos;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    if span_start < self.pos {
                        // Input was already validated as UTF-8 in `JsonValue::parse`.
                        let s = std::str::from_utf8(&self.bytes[span_start..self.pos])
                            .map_err(|_| self.err("invalid UTF-8 in string"))?;
                        out.push_str(s);
                    }
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    if span_start < self.pos {
                        let s = std::str::from_utf8(&self.bytes[span_start..self.pos])
                            .map_err(|_| self.err("invalid UTF-8 in string"))?;
                        out.push_str(s);
                    }
                    self.pos += 1;
                    let Some(esc) = self.peek() else {
                        return Err(self.err("unterminated escape sequence"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // RFC 8259 §7: high surrogate MUST be paired with \uXXXX low surrogate.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(self.err("unpaired UTF-16 high surrogate"));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err("invalid UTF-16 low surrogate"));
                                }
                                let cp = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| self.err("invalid Unicode scalar value"))?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(self.err("unpaired UTF-16 low surrogate"));
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| self.err("invalid Unicode scalar value"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(self.err("invalid escape character")),
                    }
                    span_start = self.pos;
                }
                0x00..=0x1F => {
                    return Err(self.err("unescaped control character in JSON string"));
                }
                _ => {
                    self.pos += 1;
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated \\uXXXX escape"));
        }
        let mut val = 0u16;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(self.err("invalid hex digit in \\uXXXX escape")),
            };
            val = (val << 4) | d;
            self.pos += 1;
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err("leading zero in JSON number"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid JSON number")),
        }

        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit after decimal point"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit in exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid JSON number"))?;
        let n = s
            .parse::<f64>()
            .map_err(|_| self.err("invalid JSON number"))?;
        if !n.is_finite() {
            return Err(self.err("JSON number out of f64 range"));
        }
        Ok(JsonValue::Number(n))
    }
}

// ---------------------------------------------------------------------------
// Zero-allocation typed JSON scanner & writer
// ---------------------------------------------------------------------------

/// Streaming, zero-allocation RFC 8259 JSON scanner operating directly over a validated UTF-8 slice.
///
/// Unescaped strings (including object field names) are returned as `Cow::Borrowed(&'a str)` with
/// zero heap allocations. Numbers are parsed directly into native integer/float registers without
/// building an intermediate [`JsonValue`] DOM tree.
pub struct JsonScanner<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonScanner<'a> {
    /// Creates a scanner over raw JSON bytes, validating UTF-8 once up-front.
    pub fn new(bytes: &'a [u8]) -> Result<Self, JsonError> {
        let src = std::str::from_utf8(bytes).map_err(|e| JsonError {
            message: "invalid UTF-8 in JSON input",
            offset: e.valid_up_to(),
        })?;
        let mut s = Self {
            src,
            bytes,
            pos: 0,
            depth: 0,
        };
        s.skip_ws();
        Ok(s)
    }

    /// Creates a scanner over an already-validated UTF-8 string slice.
    #[inline]
    pub fn new_str(src: &'a str) -> Self {
        let mut s = Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            depth: 0,
        };
        s.skip_ws();
        s
    }

    #[inline]
    pub fn position(&self) -> usize {
        self.pos
    }

    #[inline]
    pub fn err(&self, message: &'static str) -> JsonError {
        JsonError {
            message,
            offset: self.pos,
        }
    }

    #[inline]
    pub fn peek_byte(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    pub fn skip_ws(&mut self) {
        let b = self.bytes;
        let len = b.len();
        let mut i = self.pos;
        while i < len && matches!(b[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        self.pos = i;
    }

    /// Verifies that no trailing non-whitespace tokens remain after the root JSON value.
    #[inline]
    pub fn finish(&mut self) -> Result<(), JsonError> {
        self.skip_ws();
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(self.err("trailing characters after JSON value"))
        }
    }

    /// Returns `true` if the next token starts with `null` (without consuming it).
    #[inline]
    pub fn is_null(&self) -> bool {
        self.peek_byte() == Some(b'n')
    }

    #[inline]
    pub fn read_null(&mut self) -> Result<(), JsonError> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(())
        } else {
            Err(self.err("expected null"))
        }
    }

    #[inline]
    pub fn read_bool(&mut self) -> Result<bool, JsonError> {
        self.skip_ws();
        let rest = &self.bytes[self.pos..];
        if rest.starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if rest.starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(self.err("expected boolean"))
        }
    }

    /// Reads a JSON string, borrowing directly from the input slice when no escapes are present.
    #[inline]
    pub fn read_str_cow(&mut self) -> Result<Cow<'a, str>, JsonError> {
        self.skip_ws();
        if self.peek_byte() != Some(b'"') {
            return Err(self.err("expected JSON string"));
        }
        self.pos += 1;
        let start = self.pos;
        let b = self.bytes;
        let len = b.len();

        // Fast zero-allocation scan for the overwhelmingly common unescaped string case.
        while self.pos < len {
            let c = b[self.pos];
            if c == b'"' {
                let s = &self.src[start..self.pos];
                self.pos += 1;
                return Ok(Cow::Borrowed(s));
            }
            if c == b'\\' {
                return self.read_escaped_string(start).map(Cow::Owned);
            }
            if c < 0x20 {
                return Err(self.err("unescaped control character in JSON string"));
            }
            self.pos += 1;
        }
        Err(self.err("unterminated JSON string"))
    }

    #[inline]
    pub fn read_string(&mut self) -> Result<String, JsonError> {
        self.read_str_cow().map(Cow::into_owned)
    }

    fn read_escaped_string(&mut self, first_start: usize) -> Result<String, JsonError> {
        let mut out = String::with_capacity(self.pos.saturating_sub(first_start) + 16);
        let mut span_start = first_start;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    if span_start < self.pos {
                        out.push_str(&self.src[span_start..self.pos]);
                    }
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    if span_start < self.pos {
                        out.push_str(&self.src[span_start..self.pos]);
                    }
                    self.pos += 1;
                    let Some(esc) = self.peek_byte() else {
                        return Err(self.err("unterminated escape sequence"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(self.err("unpaired UTF-16 high surrogate"));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err("invalid UTF-16 low surrogate"));
                                }
                                let cp = 0x10000
                                    + ((u32::from(code) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| self.err("invalid Unicode scalar value"))?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(self.err("unpaired UTF-16 low surrogate"));
                            } else {
                                let ch = char::from_u32(u32::from(code))
                                    .ok_or_else(|| self.err("invalid Unicode scalar value"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(self.err("invalid escape character")),
                    }
                    span_start = self.pos;
                }
                0x00..=0x1F => {
                    return Err(self.err("unescaped control character in JSON string"));
                }
                _ => self.pos += 1,
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated \\uXXXX escape"));
        }
        let mut val = 0u16;
        for _ in 0..4 {
            let b = self.bytes[self.pos];
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return Err(self.err("invalid hex digit in \\uXXXX escape")),
            };
            val = (val << 4) | d;
            self.pos += 1;
        }
        Ok(val)
    }

    /// Parses an unsigned 64-bit integer directly from JSON digits without float conversion.
    #[inline]
    pub fn read_u64(&mut self) -> Result<u64, JsonError> {
        self.skip_ws();
        self.read_u64_no_ws()
    }

    #[inline]
    fn read_u64_no_ws(&mut self) -> Result<u64, JsonError> {
        let b = self.bytes;
        let len = b.len();
        let Some(&first) = b.get(self.pos) else {
            return Err(self.err("expected unsigned integer"));
        };
        let val: u64 = match first {
            b'0' => {
                self.pos += 1;
                if matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                    return Err(self.err("leading zero in JSON number"));
                }
                0
            }
            b'1'..=b'9' => {
                self.pos += 1;
                let mut acc = u64::from(first - b'0');
                while self.pos < len {
                    let d = b[self.pos];
                    if !d.is_ascii_digit() {
                        break;
                    }
                    acc = acc
                        .checked_mul(10)
                        .and_then(|v| v.checked_add(u64::from(d - b'0')))
                        .ok_or_else(|| self.err("u64 overflow in JSON number"))?;
                    self.pos += 1;
                }
                acc
            }
            _ => return Err(self.err("expected unsigned integer")),
        };
        if matches!(self.peek_byte(), Some(b'.' | b'e' | b'E')) {
            return Err(self.err("expected integer, found fractional/exponent number"));
        }
        Ok(val)
    }

    /// Parses a signed 64-bit integer directly from JSON digits (including `i64::MIN`).
    #[inline]
    pub fn read_i64(&mut self) -> Result<i64, JsonError> {
        self.skip_ws();
        let neg = if self.peek_byte() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mag = self.read_u64_no_ws()?;
        if neg {
            const MIN_MAG: u64 = (i64::MAX as u64) + 1;
            if mag > MIN_MAG {
                return Err(self.err("i64 underflow in JSON number"));
            }
            if mag == MIN_MAG {
                Ok(i64::MIN)
            } else {
                Ok(-(mag as i64))
            }
        } else if mag > i64::MAX as u64 {
            Err(self.err("i64 overflow in JSON number"))
        } else {
            Ok(mag as i64)
        }
    }

    /// Parses an IEEE 754 `f64` validating strict RFC 8259 number grammar.
    pub fn read_f64(&mut self) -> Result<f64, JsonError> {
        self.skip_ws();
        let start = self.pos;
        self.scan_number_token()?;
        let n = self.src[start..self.pos]
            .parse::<f64>()
            .map_err(|_| self.err("invalid JSON number"))?;
        if !n.is_finite() {
            return Err(self.err("JSON number out of f64 range"));
        }
        Ok(n)
    }

    fn scan_number_token(&mut self) -> Result<(), JsonError> {
        if self.peek_byte() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek_byte() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                    return Err(self.err("leading zero in JSON number"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.err("invalid JSON number")),
        }
        if self.peek_byte() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit after decimal point"));
            }
            while matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek_byte(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek_byte(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                return Err(self.err("expected digit in exponent"));
            }
            while matches!(self.peek_byte(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }

    /// Iterates every `(key, scanner)` entry of a JSON object without allocating keys when unescaped.
    #[inline]
    pub fn for_each_object_field<F>(&mut self, mut f: F) -> Result<(), JsonError>
    where
        F: FnMut(&str, &mut Self) -> Result<(), JsonError>,
    {
        self.skip_ws();
        if self.peek_byte() != Some(b'{') {
            return Err(self.err("expected '{' to start JSON object"));
        }
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.pos += 1;
        self.skip_ws();
        if self.peek_byte() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }
        loop {
            let key = self.read_str_cow()?;
            self.skip_ws();
            if self.peek_byte() != Some(b':') {
                return Err(self.err("expected ':' after object key"));
            }
            self.pos += 1;
            self.skip_ws();
            f(key.as_ref(), self)?;
            self.skip_ws();
            match self.peek_byte() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(());
                }
                _ => return Err(self.err("expected ',' or '}' in object")),
            }
        }
    }

    /// Iterates every element of a JSON array, passing the scanner positioned at each element.
    #[inline]
    pub fn for_each_array_elem<F>(&mut self, mut f: F) -> Result<(), JsonError>
    where
        F: FnMut(&mut Self) -> Result<(), JsonError>,
    {
        self.skip_ws();
        if self.peek_byte() != Some(b'[') {
            return Err(self.err("expected '[' to start JSON array"));
        }
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.err("JSON nesting depth exceeded"));
        }
        self.pos += 1;
        self.skip_ws();
        if self.peek_byte() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(());
        }
        loop {
            f(self)?;
            self.skip_ws();
            match self.peek_byte() {
                Some(b',') => {
                    self.pos += 1;
                    self.skip_ws();
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(());
                }
                _ => return Err(self.err("expected ',' or ']' in array")),
            }
        }
    }

    /// Skips any valid RFC 8259 JSON value with zero heap allocations while still strictly
    /// validating syntax, string escapes, and nesting depth.
    pub fn skip_value(&mut self) -> Result<(), JsonError> {
        self.skip_ws();
        let Some(b) = self.peek_byte() else {
            return Err(self.err("unexpected end of JSON input"));
        };
        match b {
            b'n' => self.read_null(),
            b't' | b'f' => self.read_bool().map(|_| ()),
            b'"' => self.skip_string(),
            b'-' | b'0'..=b'9' => self.scan_number_token(),
            b'[' => self.for_each_array_elem(|s| s.skip_value()),
            b'{' => self.for_each_object_field(|_, s| s.skip_value()),
            _ => Err(self.err("unexpected token")),
        }
    }

    fn skip_string(&mut self) -> Result<(), JsonError> {
        self.pos += 1; // opening '"'
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'"' => {
                    self.pos += 1;
                    return Ok(());
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(esc) = self.peek_byte() else {
                        return Err(self.err("unterminated escape sequence"));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(self.err("unpaired UTF-16 high surrogate"));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err("invalid UTF-16 low surrogate"));
                                }
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(self.err("unpaired UTF-16 low surrogate"));
                            }
                        }
                        _ => return Err(self.err("invalid escape character")),
                    }
                }
                0x00..=0x1F => return Err(self.err("unescaped control character in JSON string")),
                _ => self.pos += 1,
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    /// Reads an arbitrary dynamic [`JsonValue`] from the current scanner position.
    pub fn read_value(&mut self) -> Result<JsonValue, JsonError> {
        self.skip_ws();
        let Some(b) = self.peek_byte() else {
            return Err(self.err("unexpected end of JSON input"));
        };
        match b {
            b'n' => {
                self.read_null()?;
                Ok(JsonValue::Null)
            }
            b't' | b'f' => self.read_bool().map(JsonValue::Bool),
            b'"' => self.read_string().map(JsonValue::String),
            b'-' | b'0'..=b'9' => self.read_f64().map(JsonValue::Number),
            b'[' => {
                let mut items = Vec::new();
                self.for_each_array_elem(|s| {
                    items.push(s.read_value()?);
                    Ok(())
                })?;
                Ok(JsonValue::Array(items))
            }
            b'{' => {
                let mut entries = Vec::new();
                self.for_each_object_field(|k, s| {
                    let v = s.read_value()?;
                    entries.push((k.to_owned(), v));
                    Ok(())
                })?;
                Ok(JsonValue::Object(entries))
            }
            _ => Err(self.err("unexpected token")),
        }
    }
}

const DEC_DIGITS_LUT: &[u8; 200] = b"\
0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";

/// Direct `Vec<u8>` JSON serializer with fast integer formatting and single-pass string escaping.
pub struct JsonWriter {
    buf: Vec<u8>,
}

impl Default for JsonWriter {
    fn default() -> Self {
        Self::with_capacity(128)
    }
}

impl JsonWriter {
    #[inline]
    pub fn new() -> Self {
        Self::with_capacity(128)
    }

    #[inline]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    #[inline]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    #[inline]
    pub fn write_null(&mut self) {
        self.buf.extend_from_slice(b"null");
    }

    #[inline]
    pub fn write_bool(&mut self, v: bool) {
        self.buf
            .extend_from_slice(if v { b"true" } else { b"false" });
    }

    /// Writes an unsigned 64-bit integer directly into the output buffer without `std::fmt`.
    #[inline]
    pub fn write_u64(&mut self, mut n: u64) {
        if n < 10 {
            self.buf.push(b'0' + (n as u8));
            return;
        }
        let mut tmp = [0u8; 20];
        let mut idx = 20;
        while n >= 100 {
            let rem = ((n % 100) as usize) * 2;
            n /= 100;
            idx -= 2;
            tmp[idx] = DEC_DIGITS_LUT[rem];
            tmp[idx + 1] = DEC_DIGITS_LUT[rem + 1];
        }
        if n < 10 {
            idx -= 1;
            tmp[idx] = b'0' + (n as u8);
        } else {
            let rem = (n as usize) * 2;
            idx -= 2;
            tmp[idx] = DEC_DIGITS_LUT[rem];
            tmp[idx + 1] = DEC_DIGITS_LUT[rem + 1];
        }
        self.buf.extend_from_slice(&tmp[idx..]);
    }

    #[inline]
    pub fn write_i64(&mut self, n: i64) {
        if n < 0 {
            self.buf.push(b'-');
            self.write_u64(n.unsigned_abs());
        } else {
            self.write_u64(n as u64);
        }
    }

    #[inline]
    pub fn write_f64(&mut self, n: f64) {
        if !n.is_finite() {
            self.write_null();
        } else if n.fract() == 0.0
            && (-9_007_199_254_740_992.0..=9_007_199_254_740_992.0).contains(&n)
        {
            self.write_i64(n as i64);
        } else {
            use std::io::Write;
            let _ = write!(&mut self.buf, "{n}");
        }
    }

    /// Writes a JSON-escaped string with a fast single-`memcpy` path for clean UTF-8 strings.
    #[inline]
    pub fn write_str(&mut self, s: &str) {
        self.buf.push(b'"');
        let bytes = s.as_bytes();
        let mut start = 0usize;
        for (i, &b) in bytes.iter().enumerate() {
            if b >= 0x20 && b != b'"' && b != b'\\' {
                continue;
            }
            if start < i {
                self.buf.extend_from_slice(&bytes[start..i]);
            }
            match b {
                b'"' => self.buf.extend_from_slice(b"\\\""),
                b'\\' => self.buf.extend_from_slice(b"\\\\"),
                0x08 => self.buf.extend_from_slice(b"\\b"),
                0x0C => self.buf.extend_from_slice(b"\\f"),
                b'\n' => self.buf.extend_from_slice(b"\\n"),
                b'\r' => self.buf.extend_from_slice(b"\\r"),
                b'\t' => self.buf.extend_from_slice(b"\\t"),
                _ => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    self.buf.extend_from_slice(&[
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        HEX[(b >> 4) as usize],
                        HEX[(b & 0x0F) as usize],
                    ]);
                }
            }
            start = i + 1;
        }
        if start < bytes.len() {
            self.buf.extend_from_slice(&bytes[start..]);
        }
        self.buf.push(b'"');
    }

    /// Writes a JSON object using an ergonomic comma-managing [`JsonObjectWriter`].
    #[inline]
    pub fn object<F: FnOnce(&mut JsonObjectWriter<'_>)>(&mut self, f: F) {
        self.buf.push(b'{');
        let mut obj = JsonObjectWriter {
            w: self,
            first: true,
        };
        f(&mut obj);
        self.buf.push(b'}');
    }

    /// Writes a JSON array using an ergonomic comma-managing [`JsonArrayWriter`].
    #[inline]
    pub fn array<F: FnOnce(&mut JsonArrayWriter<'_>)>(&mut self, f: F) {
        self.buf.push(b'[');
        let mut arr = JsonArrayWriter {
            w: self,
            first: true,
        };
        f(&mut arr);
        self.buf.push(b']');
    }
}

/// Scoped helper for emitting JSON object fields with automatic comma separation.
pub struct JsonObjectWriter<'a> {
    w: &'a mut JsonWriter,
    first: bool,
}

impl JsonObjectWriter<'_> {
    #[inline]
    fn write_key(&mut self, key: &str) {
        if !self.first {
            self.w.buf.push(b',');
        }
        self.first = false;
        self.w.write_str(key);
        self.w.buf.push(b':');
    }

    #[inline]
    pub fn field<T: ToJson + ?Sized>(&mut self, key: &str, value: &T) -> &mut Self {
        self.write_key(key);
        value.write_json(self.w);
        self
    }

    #[inline]
    pub fn field_str(&mut self, key: &str, value: &str) -> &mut Self {
        self.write_key(key);
        self.w.write_str(value);
        self
    }

    #[inline]
    pub fn field_i64(&mut self, key: &str, value: i64) -> &mut Self {
        self.write_key(key);
        self.w.write_i64(value);
        self
    }

    #[inline]
    pub fn field_u64(&mut self, key: &str, value: u64) -> &mut Self {
        self.write_key(key);
        self.w.write_u64(value);
        self
    }

    #[inline]
    pub fn field_f64(&mut self, key: &str, value: f64) -> &mut Self {
        self.write_key(key);
        self.w.write_f64(value);
        self
    }

    #[inline]
    pub fn field_bool(&mut self, key: &str, value: bool) -> &mut Self {
        self.write_key(key);
        self.w.write_bool(value);
        self
    }

    #[inline]
    pub fn field_null(&mut self, key: &str) -> &mut Self {
        self.write_key(key);
        self.w.write_null();
        self
    }
}

/// Scoped helper for emitting JSON array elements with automatic comma separation.
pub struct JsonArrayWriter<'a> {
    w: &'a mut JsonWriter,
    first: bool,
}

impl JsonArrayWriter<'_> {
    #[inline]
    pub fn elem<T: ToJson + ?Sized>(&mut self, value: &T) -> &mut Self {
        if !self.first {
            self.w.buf.push(b',');
        }
        self.first = false;
        value.write_json(self.w);
        self
    }
}

/// Typed zero-allocation JSON deserialization trait (zero external dependencies).
pub trait FromJson: Sized {
    fn from_json(scanner: &mut JsonScanner<'_>) -> Result<Self, JsonError>;

    #[inline]
    fn from_json_bytes(bytes: &[u8]) -> Result<Self, JsonError> {
        let mut s = JsonScanner::new(bytes)?;
        let val = Self::from_json(&mut s)?;
        s.finish()?;
        Ok(val)
    }

    #[inline]
    fn from_json_str(input: &str) -> Result<Self, JsonError> {
        let mut s = JsonScanner::new_str(input);
        let val = Self::from_json(&mut s)?;
        s.finish()?;
        Ok(val)
    }
}

/// Typed direct-to-bytes JSON serialization trait (zero intermediate DOM allocations).
pub trait ToJson {
    fn write_json(&self, w: &mut JsonWriter);

    #[inline]
    fn to_json_bytes(&self) -> Vec<u8> {
        let mut w = JsonWriter::with_capacity(128);
        self.write_json(&mut w);
        w.into_bytes()
    }

    #[inline]
    fn to_json_string(&self) -> String {
        String::from_utf8(self.to_json_bytes()).expect("JsonWriter always emits valid UTF-8")
    }
}

impl FromJson for bool {
    #[inline]
    fn from_json(s: &mut JsonScanner<'_>) -> Result<Self, JsonError> {
        s.read_bool()
    }
}

impl ToJson for bool {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        w.write_bool(*self);
    }
}

impl FromJson for i64 {
    #[inline]
    fn from_json(s: &mut JsonScanner<'_>) -> Result<Self, JsonError> {
        s.read_i64()
    }
}

impl ToJson for i64 {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        w.write_i64(*self);
    }
}

impl FromJson for i32 {
    #[inline]
    fn from_json(s: &mut JsonScanner<'_>) -> Result<Self, JsonError> {
        let v = s.read_i64()?;
        i32::try_from(v).map_err(|_| s.err("i32 out of range"))
    }
}

impl ToJson for i32 {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        w.write_i64(i64::from(*self));
    }
}

impl FromJson for u64 {
    #[inline]
    fn from_json(s: &mut JsonScanner<'_>) -> Result<Self, JsonError> {
        s.read_u64()
    }
}

impl ToJson for u64 {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        w.write_u64(*self);
    }
}

impl FromJson for u32 {
    #[inline]
    fn from_json(s: &mut JsonScanner<'_>) -> Result<Self, JsonError> {
        let v = s.read_u64()?;
        u32::try_from(v).map_err(|_| s.err("u32 out of range"))
    }
}

impl ToJson for u32 {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        w.write_u64(u64::from(*self));
    }
}

impl FromJson for usize {
    #[inline]
    fn from_json(s: &mut JsonScanner<'_>) -> Result<Self, JsonError> {
        let v = s.read_u64()?;
        usize::try_from(v).map_err(|_| s.err("usize out of range"))
    }
}

impl ToJson for usize {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        w.write_u64(*self as u64);
    }
}

impl FromJson for f64 {
    #[inline]
    fn from_json(s: &mut JsonScanner<'_>) -> Result<Self, JsonError> {
        s.read_f64()
    }
}

impl ToJson for f64 {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        w.write_f64(*self);
    }
}

impl FromJson for String {
    #[inline]
    fn from_json(s: &mut JsonScanner<'_>) -> Result<Self, JsonError> {
        s.read_string()
    }
}

impl ToJson for String {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        w.write_str(self);
    }
}

impl ToJson for str {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        w.write_str(self);
    }
}

impl ToJson for Cow<'_, str> {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        w.write_str(self.as_ref());
    }
}

impl<T: FromJson> FromJson for Option<T> {
    #[inline]
    fn from_json(s: &mut JsonScanner<'_>) -> Result<Self, JsonError> {
        s.skip_ws();
        if s.is_null() {
            s.read_null()?;
            Ok(None)
        } else {
            T::from_json(s).map(Some)
        }
    }
}

impl<T: ToJson> ToJson for Option<T> {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        match self {
            Some(v) => v.write_json(w),
            None => w.write_null(),
        }
    }
}

impl<T: FromJson> FromJson for Vec<T> {
    #[inline]
    fn from_json(s: &mut JsonScanner<'_>) -> Result<Self, JsonError> {
        let mut out = Vec::new();
        s.for_each_array_elem(|elem| {
            out.push(T::from_json(elem)?);
            Ok(())
        })?;
        Ok(out)
    }
}

impl<T: ToJson> ToJson for [T] {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        w.array(|a| {
            for item in self {
                a.elem(item);
            }
        });
    }
}

impl<T: ToJson> ToJson for Vec<T> {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        self.as_slice().write_json(w);
    }
}

impl<T: ToJson + ?Sized> ToJson for &T {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        (**self).write_json(w);
    }
}

impl FromJson for JsonValue {
    fn from_json(s: &mut JsonScanner<'_>) -> Result<Self, JsonError> {
        s.read_value()
    }
}

impl ToJson for JsonValue {
    fn write_json(&self, w: &mut JsonWriter) {
        match self {
            JsonValue::Null => w.write_null(),
            JsonValue::Bool(b) => w.write_bool(*b),
            JsonValue::Number(n) => w.write_f64(*n),
            JsonValue::String(s) => w.write_str(s),
            JsonValue::Array(items) => w.array(|a| {
                for item in items {
                    a.elem(item);
                }
            }),
            JsonValue::Object(entries) => w.object(|o| {
                for (k, v) in entries {
                    o.field(k, v);
                }
            }),
        }
    }
}

/// Internal helper trait powering [`crate::ferro_json!`] so `Option<T>` fields default to `None`
/// when omitted in JSON input while non-`Option` fields fail cleanly with a missing-field error.
#[doc(hidden)]
pub trait JsonMissingDefault: Sized {
    fn missing_json_field(pos: usize) -> Result<Self, JsonError>;
}

impl<T> JsonMissingDefault for Option<T> {
    #[inline]
    fn missing_json_field(_pos: usize) -> Result<Self, JsonError> {
        Ok(None)
    }
}

macro_rules! impl_json_required {
    ($($ty:ty),* $(,)?) => {
        $(
            impl JsonMissingDefault for $ty {
                #[inline]
                fn missing_json_field(pos: usize) -> Result<Self, JsonError> {
                    Err(JsonError {
                        message: "missing required JSON field",
                        offset: pos,
                    })
                }
            }
        )*
    };
}

impl_json_required!(bool, i32, i64, u32, u64, usize, f64, String, JsonValue);

impl<T> JsonMissingDefault for Vec<T> {
    #[inline]
    fn missing_json_field(pos: usize) -> Result<Self, JsonError> {
        Err(JsonError {
            message: "missing required JSON field",
            offset: pos,
        })
    }
}

/// Zero-dependency declarative macro generating a struct along with zero-allocation
/// [`FromJson`] and [`ToJson`] implementations (unknown fields are strictly validated and skipped;
/// `Option<T>` fields default to `None` when omitted).
///
/// ```
/// ferro_http::ferro_json! {
///     #[derive(Debug, Clone, PartialEq)]
///     pub struct UserDto {
///         pub name: String,
///         pub age: u32,
///         pub email: Option<String>,
///     }
/// }
/// ```
#[macro_export]
macro_rules! ferro_json {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident {
            $(
                $(#[$fmeta:meta])*
                $fvis:vis $field:ident : $fty:ty
            ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        $vis struct $name {
            $(
                $(#[$fmeta])*
                $fvis $field : $fty,
            )*
        }

        impl $crate::http::json::JsonMissingDefault for $name {
            #[inline]
            fn missing_json_field(pos: usize) -> ::std::result::Result<Self, $crate::JsonError> {
                ::std::result::Result::Err($crate::JsonError {
                    message: "missing required JSON field",
                    offset: pos,
                })
            }
        }

        impl $crate::FromJson for $name {
            fn from_json(
                scanner: &mut $crate::JsonScanner<'_>,
            ) -> ::std::result::Result<Self, $crate::JsonError> {
                $(let mut $field: ::std::option::Option<$fty> = ::std::option::Option::None;)*
                scanner.for_each_object_field(|key, sc| match key {
                    $(
                        stringify!($field) => {
                            $field = ::std::option::Option::Some(
                                <$fty as $crate::FromJson>::from_json(sc)?,
                            );
                            ::std::result::Result::Ok(())
                        }
                    )*
                    _ => sc.skip_value(),
                })?;
                let end_pos = scanner.position();
                ::std::result::Result::Ok(Self {
                    $(
                        $field: match $field {
                            ::std::option::Option::Some(v) => v,
                            ::std::option::Option::None => {
                                <$fty as $crate::http::json::JsonMissingDefault>::missing_json_field(
                                    end_pos,
                                )?
                            }
                        },
                    )*
                })
            }
        }

        impl $crate::ToJson for $name {
            fn write_json(&self, w: &mut $crate::JsonWriter) {
                w.object(|o| {
                    $(
                        o.field(stringify!($field), &self.$field);
                    )*
                });
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    crate::ferro_json! {
        #[derive(Debug, PartialEq)]
        struct Tag {
            key: String,
        }
    }

    crate::ferro_json! {
        #[derive(Debug, PartialEq)]
        struct Item {
            id: u64,
            name: String,
            done: bool,
            note: Option<String>,
            tags: Vec<Tag>,
        }
    }

    #[test]
    fn ferro_json_roundtrip_and_injection_safe_escaping() {
        let item = Item {
            id: 42,
            name: "a\"b\\c\n\t\u{0007}".to_owned(),
            done: true,
            note: None,
            tags: vec![Tag {
                key: "café".to_owned(),
            }],
        };
        let encoded = item.to_json_bytes();
        // Verify raw output is valid JSON and round-trips through both typed and DOM parsers.
        let dom = JsonValue::parse_bytes(&encoded).expect("valid JSON");
        assert_eq!(
            dom.get("name").and_then(JsonValue::as_str),
            Some(item.name.as_str())
        );
        let decoded = Item::from_json_bytes(&encoded).expect("round-trip decode");
        assert_eq!(decoded, item);
    }

    #[test]
    fn ferro_json_rejects_missing_required_field() {
        let res = Item::from_json_bytes(br#"{"id":1,"done":false,"tags":[]}"#);
        assert!(res.is_err());
    }

    #[test]
    fn parser_rejects_excessive_nesting_depth() {
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 10),
            "]".repeat(MAX_JSON_DEPTH + 10)
        );
        assert!(JsonValue::parse_bytes(deep.as_bytes()).is_err());
    }

    #[test]
    fn parser_rejects_trailing_garbage_and_invalid_escapes() {
        assert!(JsonValue::parse_bytes(br#"{"a":1} trailing"#).is_err());
        assert!(JsonValue::parse_bytes(br#""\x41""#).is_err());
        assert!(JsonValue::parse_bytes(&[0xFF, 0xFE]).is_err());
    }

    #[test]
    fn json_object_builder_and_scanner_parity() {
        let val = JsonObject::new()
            .field("ok", true)
            .field("count", 3i64)
            .field("msg", "hi")
            .build();
        let s = val.to_json_string();
        let parsed = JsonValue::parse_bytes(s.as_bytes()).unwrap();
        assert_eq!(parsed.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(parsed.get("count").and_then(JsonValue::as_i64), Some(3));
        assert_eq!(parsed.get("msg").and_then(JsonValue::as_str), Some("hi"));
    }
}
