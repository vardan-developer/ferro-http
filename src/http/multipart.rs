use std::fmt;

use crate::http::{percent_decode, HeaderMap, Request, Response};
use crate::routing::BodySink;

const MAX_MULTIPART_PARTS: usize = 1024;
const MAX_PART_HEADERS: usize = 64;
const DEFAULT_MAX_PART_HEADER_BYTES: usize = 16 * 1024;
const MAX_PREAMBLE_BYTES: usize = 64 * 1024;
const MAX_BOUNDARY_OWS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultipartError {
    MissingContentType,
    NotMultipart,
    MissingBoundary,
    InvalidBoundary,
    MalformedPart,
    TooManyParts,
}

impl fmt::Display for MultipartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingContentType => f.write_str("missing Content-Type header"),
            Self::NotMultipart => f.write_str("Content-Type is not multipart/form-data"),
            Self::MissingBoundary => f.write_str("missing multipart boundary parameter"),
            Self::InvalidBoundary => f.write_str("invalid multipart boundary"),
            Self::MalformedPart => f.write_str("malformed multipart/form-data payload"),
            Self::TooManyParts => f.write_str("too many multipart parts"),
        }
    }
}

impl std::error::Error for MultipartError {}

/// One decoded part from an RFC 7578 `multipart/form-data` request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartField {
    pub name: String,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub headers: HeaderMap,
    pub data: Vec<u8>,
}

impl MultipartField {
    #[inline]
    pub fn as_str(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.data)
    }

    #[inline]
    pub fn is_file(&self) -> bool {
        self.filename.is_some()
    }
}

/// Extracts and validates the `boundary` parameter from a `multipart/form-data` Content-Type header.
pub fn extract_boundary(content_type: &str) -> Result<String, MultipartError> {
    let mut parts = content_type.split(';');
    let media_type = parts.next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("multipart/form-data") {
        return Err(MultipartError::NotMultipart);
    }
    for param in parts {
        let Some((k, v)) = param.split_once('=') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("boundary") {
            continue;
        }
        let raw = v.trim();
        let boundary = if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
            &raw[1..raw.len() - 1]
        } else {
            raw
        };
        // RFC 2046 §5.1.1: boundary is 1..=70 characters, no CR/LF/NUL.
        if boundary.is_empty()
            || boundary.len() > 70
            || boundary.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(MultipartError::InvalidBoundary);
        }
        return Ok(boundary.to_owned());
    }
    Err(MultipartError::MissingBoundary)
}

/// Parses an RFC 7578 `multipart/form-data` payload.
pub fn parse_multipart(
    content_type: &str,
    body: &[u8],
) -> Result<Vec<MultipartField>, MultipartError> {
    let boundary = extract_boundary(content_type)?;
    let mut dash_boundary = Vec::with_capacity(boundary.len() + 2);
    dash_boundary.extend_from_slice(b"--");
    dash_boundary.extend_from_slice(boundary.as_bytes());

    // Locate the first `--<boundary>` at start of body or following a line break (preamble).
    let mut pos = find_first_boundary(body, &dash_boundary).ok_or(MultipartError::MalformedPart)?;
    let mut fields = Vec::new();

    loop {
        // `pos` points right after `--<boundary>`.
        if body[pos..].starts_with(b"--") {
            return Ok(fields);
        }
        // Skip optional linear whitespace before CRLF/LF.
        while pos < body.len() && matches!(body[pos], b' ' | b'\t') {
            pos += 1;
        }
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if body[pos..].starts_with(b"\n") {
            pos += 1;
        } else {
            return Err(MultipartError::MalformedPart);
        }

        if fields.len() >= MAX_MULTIPART_PARTS {
            return Err(MultipartError::TooManyParts);
        }

        // Split part headers from part body.
        let (header_bytes, data_start) =
            split_part_headers(body, pos).ok_or(MultipartError::MalformedPart)?;
        let (headers, name, filename, part_ct) = parse_part_headers(header_bytes)?;

        // Find the next `\r\n--<boundary>` or `\n--<boundary>`.
        let (data_end, next_pos) = find_next_boundary(body, data_start, &dash_boundary)
            .ok_or(MultipartError::MalformedPart)?;

        fields.push(MultipartField {
            name,
            filename,
            content_type: part_ct,
            headers,
            data: body[data_start..data_end].to_vec(),
        });
        pos = next_pos;
    }
}

fn find_first_boundary(body: &[u8], dash_boundary: &[u8]) -> Option<usize> {
    if body.starts_with(dash_boundary) && is_boundary_terminator(&body[dash_boundary.len()..]) {
        return Some(dash_boundary.len());
    }
    let mut i = 0;
    while i < body.len() {
        if body[i] == b'\n' {
            let candidate = i + 1;
            if body[candidate..].starts_with(dash_boundary)
                && is_boundary_terminator(&body[candidate + dash_boundary.len()..])
            {
                return Some(candidate + dash_boundary.len());
            }
        }
        i += 1;
    }
    None
}

fn find_next_boundary(body: &[u8], start: usize, dash_boundary: &[u8]) -> Option<(usize, usize)> {
    let mut i = start;
    while i < body.len() {
        if body[i] == b'\n' {
            let candidate = i + 1;
            if body[candidate..].starts_with(dash_boundary)
                && is_boundary_terminator(&body[candidate + dash_boundary.len()..])
            {
                let data_end = if i > start && body[i - 1] == b'\r' {
                    i - 1
                } else {
                    i
                };
                return Some((data_end, candidate + dash_boundary.len()));
            }
        }
        i += 1;
    }
    None
}

fn is_boundary_terminator(after: &[u8]) -> bool {
    if after.starts_with(b"--") {
        return true;
    }
    let mut i = 0;
    while i < after.len() && matches!(after[i], b' ' | b'\t') {
        i += 1;
    }
    after[i..].starts_with(b"\r\n") || after[i..].starts_with(b"\n")
}

fn split_part_headers(body: &[u8], start: usize) -> Option<(&[u8], usize)> {
    let slice = &body[start..];
    if slice.starts_with(b"\r\n") {
        return Some((&[], start + 2));
    }
    if slice.starts_with(b"\n") {
        return Some((&[], start + 1));
    }
    let mut i = start;
    while i < body.len() {
        if body[i..].starts_with(b"\r\n\r\n") {
            return Some((&body[start..i], i + 4));
        }
        if body[i..].starts_with(b"\n\n") {
            return Some((&body[start..i], i + 2));
        }
        i += 1;
    }
    None
}

type ParsedPartHeaders = (HeaderMap, String, Option<String>, Option<String>);

fn parse_part_headers(raw: &[u8]) -> Result<ParsedPartHeaders, MultipartError> {
    let text = std::str::from_utf8(raw).map_err(|_| MultipartError::MalformedPart)?;
    let mut headers = HeaderMap::new();
    let mut count = 0usize;

    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        count += 1;
        if count > MAX_PART_HEADERS {
            return Err(MultipartError::MalformedPart);
        }
        let (name, value) = line.split_once(':').ok_or(MultipartError::MalformedPart)?;
        let name = name.trim();
        if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
            return Err(MultipartError::MalformedPart);
        }
        let value = value.trim();
        if value.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(MultipartError::MalformedPart);
        }
        headers.append(name, value);
    }

    let cd = headers
        .get("content-disposition")
        .ok_or(MultipartError::MalformedPart)?;
    let (name, filename) = parse_content_disposition(cd)?;
    let content_type = headers.get("content-type").map(str::to_owned);

    Ok((headers, name, filename, content_type))
}

fn parse_content_disposition(cd: &str) -> Result<(String, Option<String>), MultipartError> {
    let mut name: Option<String> = None;
    let mut filename: Option<String> = None;
    let mut filename_star: Option<String> = None;

    let bytes = cd.as_bytes();

    // Parse disposition type (`form-data`).
    let semi = bytes.iter().position(|&b| b == b';').unwrap_or(bytes.len());
    let disp_type = cd[..semi].trim();
    if !disp_type.eq_ignore_ascii_case("form-data") {
        return Err(MultipartError::MalformedPart);
    }
    let mut i = semi;

    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b';' | b' ' | b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && !matches!(bytes[i], b'=' | b';') {
            i += 1;
        }
        let key = cd[key_start..i].trim();
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // '='
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }

        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut decoded = String::new();
            let mut closed = false;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let ch = cd[i + 1..]
                        .chars()
                        .next()
                        .ok_or(MultipartError::MalformedPart)?;
                    decoded.push(ch);
                    i += 1 + ch.len_utf8();
                } else if bytes[i] == b'"' {
                    i += 1;
                    closed = true;
                    break;
                } else {
                    let ch = cd[i..]
                        .chars()
                        .next()
                        .ok_or(MultipartError::MalformedPart)?;
                    decoded.push(ch);
                    i += ch.len_utf8();
                }
            }
            if !closed {
                return Err(MultipartError::MalformedPart);
            }
            decoded
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b';' {
                i += 1;
            }
            cd[val_start..i].trim().to_owned()
        };

        if key.eq_ignore_ascii_case("name") {
            name = Some(val);
        } else if key.eq_ignore_ascii_case("filename") {
            filename = Some(val);
        } else if key.eq_ignore_ascii_case("filename*") {
            // RFC 5987 / 8187: `UTF-8''percent-encoded`
            if let Some((_, rest)) = val.split_once("''") {
                if let Some(decoded) = percent_decode(rest, false) {
                    filename_star = Some(decoded);
                }
            }
        }
    }

    let field_name = name.ok_or(MultipartError::MalformedPart)?;
    Ok((field_name, filename_star.or(filename)))
}

// ---------------------------------------------------------------------------
// Incremental O(1)-RAM Streaming RFC 7578 Multipart Parser & `BodySink`
// ---------------------------------------------------------------------------

/// Metadata parsed from a multipart part's headers before streaming its body bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartPartHeader {
    pub name: String,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub headers: HeaderMap,
}

/// Low-level events emitted incrementally by [`StreamingMultipartParser`].
pub enum MultipartEvent<'a> {
    PartStart(MultipartPartHeader),
    PartData(&'a [u8]),
    PartEnd,
}

/// Streaming consumer for O(1)-RAM `multipart/form-data` uploads (plug into [`MultipartBodySink`]).
pub trait MultipartSink: Send {
    fn on_part_start(&mut self, part: MultipartPartHeader) -> std::result::Result<(), Response>;
    fn on_part_data(&mut self, chunk: &[u8]) -> std::result::Result<(), Response>;
    fn on_part_end(&mut self) -> std::result::Result<(), Response>;
    fn on_finish(self: Box<Self>) -> Response;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamState {
    Preamble,
    AfterBoundary,
    PartHeaders,
    PartBody,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundaryMatch {
    /// Confirmed `--<boundary>` followed by `--` or `[ \t]* (\r\n | \n)`.
    Matched,
    /// Prefix could still become a valid boundary once more bytes arrive.
    NeedMore,
    /// Definitely not a valid boundary at this position.
    NoMatch,
}

/// Incremental, constant-memory (`O(1)` RAM) RFC 7578 `multipart/form-data` parser.
///
/// Handles arbitrary chunk boundaries (including 1-byte chunks) without ever buffering full
/// file uploads in memory: only a tiny sliding tail (at most `boundary.len() + 4` bytes during
/// body streaming) is retained across `feed` calls.
pub struct StreamingMultipartParser {
    dash_boundary: Vec<u8>,
    state: StreamState,
    at_stream_start: bool,
    preamble_discarded: usize,
    parts_count: usize,
    max_header_bytes: usize,
    buf: Vec<u8>,
}

impl StreamingMultipartParser {
    pub fn new(content_type: &str) -> Result<Self, MultipartError> {
        let boundary = extract_boundary(content_type)?;
        let mut dash_boundary = Vec::with_capacity(boundary.len() + 2);
        dash_boundary.extend_from_slice(b"--");
        dash_boundary.extend_from_slice(boundary.as_bytes());
        Ok(Self {
            dash_boundary,
            state: StreamState::Preamble,
            at_stream_start: true,
            preamble_discarded: 0,
            parts_count: 0,
            max_header_bytes: DEFAULT_MAX_PART_HEADER_BYTES,
            buf: Vec::with_capacity(256),
        })
    }

    pub fn with_max_header_bytes(mut self, max_bytes: usize) -> Self {
        self.max_header_bytes = max_bytes.max(128);
        self
    }

    /// Returns `true` once the closing `--<boundary>--` delimiter has been parsed.
    #[inline]
    pub fn is_done(&self) -> bool {
        self.state == StreamState::Done
    }

    /// Feeds an arbitrary chunk of request body bytes, invoking `on_event` synchronously for each
    /// part start, body slice, and part end.
    pub fn feed<E, F>(&mut self, chunk: &[u8], mut on_event: F) -> Result<(), E>
    where
        E: From<MultipartError>,
        F: FnMut(MultipartEvent<'_>) -> Result<(), E>,
    {
        if self.state == StreamState::Done || chunk.is_empty() {
            return Ok(());
        }
        self.buf.extend_from_slice(chunk);

        loop {
            match self.state {
                StreamState::Done => {
                    self.buf.clear();
                    return Ok(());
                }
                StreamState::Preamble => {
                    if self.at_stream_start {
                        match classify_boundary(&self.buf, &self.dash_boundary) {
                            BoundaryMatch::Matched => {
                                self.buf.drain(..self.dash_boundary.len());
                                self.at_stream_start = false;
                                self.state = StreamState::AfterBoundary;
                                continue;
                            }
                            BoundaryMatch::NeedMore => return Ok(()),
                            BoundaryMatch::NoMatch => {
                                self.at_stream_start = false;
                            }
                        }
                    }

                    // Scan for `\n--<boundary>` after preamble bytes.
                    let mut scan = 0usize;
                    let mut need_more_at: Option<usize> = None;
                    let mut matched_end: Option<usize> = None;
                    while scan < self.buf.len() {
                        if self.buf[scan] == b'\n' {
                            let cand = scan + 1;
                            match classify_boundary(&self.buf[cand..], &self.dash_boundary) {
                                BoundaryMatch::Matched => {
                                    matched_end = Some(cand + self.dash_boundary.len());
                                    break;
                                }
                                BoundaryMatch::NeedMore => {
                                    need_more_at = Some(scan);
                                    break;
                                }
                                BoundaryMatch::NoMatch => {}
                            }
                        }
                        scan += 1;
                    }

                    if let Some(end) = matched_end {
                        self.buf.drain(..end);
                        self.state = StreamState::AfterBoundary;
                        continue;
                    }
                    let discard = need_more_at.unwrap_or(self.buf.len());
                    if discard > 0 {
                        self.preamble_discarded = self.preamble_discarded.saturating_add(discard);
                        self.buf.drain(..discard);
                        if self.preamble_discarded > MAX_PREAMBLE_BYTES {
                            return Err(MultipartError::MalformedPart.into());
                        }
                    }
                    return Ok(());
                }
                StreamState::AfterBoundary => {
                    if self.buf.is_empty() {
                        return Ok(());
                    }
                    if self.buf.starts_with(b"--") {
                        self.buf.clear();
                        self.state = StreamState::Done;
                        return Ok(());
                    }
                    if self.buf == b"-" {
                        return Ok(());
                    }
                    let mut i = 0usize;
                    while i < self.buf.len() && matches!(self.buf[i], b' ' | b'\t') {
                        i += 1;
                        if i > MAX_BOUNDARY_OWS {
                            return Err(MultipartError::MalformedPart.into());
                        }
                    }
                    let tail = &self.buf[i..];
                    if tail.is_empty() || tail == b"\r" {
                        return Ok(());
                    }
                    let sep = if tail.starts_with(b"\r\n") {
                        2
                    } else if tail.starts_with(b"\n") {
                        1
                    } else {
                        return Err(MultipartError::MalformedPart.into());
                    };
                    self.parts_count += 1;
                    if self.parts_count > MAX_MULTIPART_PARTS {
                        return Err(MultipartError::TooManyParts.into());
                    }
                    self.buf.drain(..i + sep);
                    self.state = StreamState::PartHeaders;
                }
                StreamState::PartHeaders => {
                    if self.buf.starts_with(b"\r\n") || self.buf.starts_with(b"\n") {
                        return Err(MultipartError::MalformedPart.into());
                    }
                    let mut found: Option<(usize, usize)> = None;
                    let mut i = 0usize;
                    while i < self.buf.len() {
                        if self.buf[i..].starts_with(b"\r\n\r\n") {
                            found = Some((i, 4));
                            break;
                        }
                        if self.buf[i..].starts_with(b"\n\n") {
                            found = Some((i, 2));
                            break;
                        }
                        i += 1;
                    }
                    let Some((hdr_end, sep_len)) = found else {
                        if self.buf.len() > self.max_header_bytes {
                            return Err(MultipartError::MalformedPart.into());
                        }
                        return Ok(());
                    };
                    if hdr_end > self.max_header_bytes {
                        return Err(MultipartError::MalformedPart.into());
                    }
                    let (headers, name, filename, content_type) =
                        parse_part_headers(&self.buf[..hdr_end])?;
                    self.buf.drain(..hdr_end + sep_len);
                    on_event(MultipartEvent::PartStart(MultipartPartHeader {
                        name,
                        filename,
                        content_type,
                        headers,
                    }))?;
                    self.state = StreamState::PartBody;
                }
                StreamState::PartBody => {
                    let mut scan = 0usize;
                    let mut matched: Option<(usize, usize)> = None;
                    let mut need_more_safe_end: Option<usize> = None;

                    while scan < self.buf.len() {
                        if self.buf[scan] == b'\n' {
                            let cand = scan + 1;
                            match classify_boundary(&self.buf[cand..], &self.dash_boundary) {
                                BoundaryMatch::Matched => {
                                    let data_end = if scan > 0 && self.buf[scan - 1] == b'\r' {
                                        scan - 1
                                    } else {
                                        scan
                                    };
                                    matched = Some((data_end, cand + self.dash_boundary.len()));
                                    break;
                                }
                                BoundaryMatch::NeedMore => {
                                    let safe_end = if scan > 0 && self.buf[scan - 1] == b'\r' {
                                        scan - 1
                                    } else {
                                        scan
                                    };
                                    need_more_safe_end = Some(safe_end);
                                    break;
                                }
                                BoundaryMatch::NoMatch => {}
                            }
                        }
                        scan += 1;
                    }

                    if let Some((data_end, after_boundary)) = matched {
                        if data_end > 0 {
                            on_event(MultipartEvent::PartData(&self.buf[..data_end]))?;
                        }
                        on_event(MultipartEvent::PartEnd)?;
                        self.buf.drain(..after_boundary);
                        self.state = StreamState::AfterBoundary;
                        continue;
                    }

                    let flush_len = match need_more_safe_end {
                        Some(safe_end) => safe_end,
                        None => {
                            if self.buf.ends_with(b"\r") {
                                self.buf.len() - 1
                            } else {
                                self.buf.len()
                            }
                        }
                    };
                    if flush_len > 0 {
                        on_event(MultipartEvent::PartData(&self.buf[..flush_len]))?;
                        self.buf.drain(..flush_len);
                    }
                    return Ok(());
                }
            }
        }
    }

    /// Validates that the closing `--<boundary>--` delimiter was reached cleanly.
    pub fn finish(&mut self) -> Result<(), MultipartError> {
        if self.state == StreamState::Done {
            Ok(())
        } else {
            Err(MultipartError::MalformedPart)
        }
    }
}

fn classify_boundary(rem: &[u8], dash_boundary: &[u8]) -> BoundaryMatch {
    if rem.len() < dash_boundary.len() {
        return if dash_boundary.starts_with(rem) {
            BoundaryMatch::NeedMore
        } else {
            BoundaryMatch::NoMatch
        };
    }
    if !rem.starts_with(dash_boundary) {
        return BoundaryMatch::NoMatch;
    }
    let after = &rem[dash_boundary.len()..];
    if after.is_empty() {
        return BoundaryMatch::NeedMore;
    }
    if after.starts_with(b"--") {
        return BoundaryMatch::Matched;
    }
    if after == b"-" {
        return BoundaryMatch::NeedMore;
    }
    let mut ows = 0usize;
    while ows < after.len() && matches!(after[ows], b' ' | b'\t') {
        ows += 1;
        if ows > MAX_BOUNDARY_OWS {
            return BoundaryMatch::NoMatch;
        }
    }
    let tail = &after[ows..];
    if tail.is_empty() || tail == b"\r" {
        BoundaryMatch::NeedMore
    } else if tail.starts_with(b"\r\n") || tail.starts_with(b"\n") {
        BoundaryMatch::Matched
    } else {
        BoundaryMatch::NoMatch
    }
}

enum MultipartSinkErr {
    Parse(MultipartError),
    Reject(Response),
}

impl From<MultipartError> for MultipartSinkErr {
    fn from(e: MultipartError) -> Self {
        Self::Parse(e)
    }
}

/// [`BodySink`] adapter wiring [`StreamingMultipartParser`] directly into `app.post_stream(...)`
/// for constant-memory (`O(1)` RAM) multi-gigabyte `multipart/form-data` uploads.
pub struct MultipartBodySink {
    parser: StreamingMultipartParser,
    sink: Box<dyn MultipartSink>,
}

impl MultipartBodySink {
    /// Builds a streaming multipart sink from `req`'s `Content-Type` header, returning
    /// `400 Bad Request` if the header is missing or not valid `multipart/form-data`.
    pub fn new(req: &Request, sink: Box<dyn MultipartSink>) -> std::result::Result<Self, Response> {
        let ct = req
            .header("content-type")
            .ok_or_else(|| Response::bad_request("missing Content-Type header"))?;
        let parser =
            StreamingMultipartParser::new(ct).map_err(|e| Response::bad_request(e.to_string()))?;
        Ok(Self { parser, sink })
    }

    pub fn with_max_header_bytes(mut self, max_bytes: usize) -> Self {
        self.parser = self.parser.with_max_header_bytes(max_bytes);
        self
    }
}

impl BodySink for MultipartBodySink {
    fn on_chunk(&mut self, chunk: &[u8]) -> std::result::Result<(), Response> {
        let sink = &mut self.sink;
        self.parser
            .feed(chunk, |ev| match ev {
                MultipartEvent::PartStart(hdr) => {
                    sink.on_part_start(hdr).map_err(MultipartSinkErr::Reject)
                }
                MultipartEvent::PartData(bytes) => {
                    sink.on_part_data(bytes).map_err(MultipartSinkErr::Reject)
                }
                MultipartEvent::PartEnd => sink.on_part_end().map_err(MultipartSinkErr::Reject),
            })
            .map_err(|e| match e {
                MultipartSinkErr::Parse(pe) => Response::bad_request(pe.to_string()),
                MultipartSinkErr::Reject(resp) => resp,
            })
    }

    fn on_finish(mut self: Box<Self>, _trailers: HeaderMap) -> Response {
        if let Err(e) = self.parser.finish() {
            return Response::bad_request(e.to_string());
        }
        self.sink.on_finish()
    }
}
