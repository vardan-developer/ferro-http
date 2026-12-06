use std::borrow::Cow;

use crate::config::Limits;
use crate::http::{is_valid_token, HeaderMap, Method, StatusCode, TargetForm, Uri, Version};
use crate::protocol::{Framing, HeadDecode, RequestHead};

pub struct HeadParser {
    limits: Limits,
    scanned: usize,
    phase: Phase,
    method: Option<Method>,
    uri: Option<Uri>,
    version: Version,
    headers: HeaderMap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    RequestLine,
    Headers,
}

impl HeadParser {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            scanned: 0,
            phase: Phase::RequestLine,
            method: None,
            uri: None,
            version: Version::Http11,
            headers: HeaderMap::new(),
        }
    }

    pub fn reset(&mut self) {
        self.scanned = 0;
        self.phase = Phase::RequestLine;
        self.method = None;
        self.uri = None;
        self.version = Version::Http11;
        self.headers.clear();
    }

    pub fn parse(&mut self, buf: &[u8]) -> HeadDecode {
        loop {
            match self.phase {
                Phase::RequestLine => {
                    let search = &buf[self.scanned..];
                    match find_crlf_strict(search) {
                        LineScan::BareCrOrLf => {
                            return HeadDecode::Error {
                                status: StatusCode::BAD_REQUEST,
                                close: true,
                            };
                        }
                        LineScan::Incomplete => {
                            if buf.len() > self.limits.max_request_line {
                                return HeadDecode::Error {
                                    status: StatusCode::URI_TOO_LONG,
                                    close: true,
                                };
                            }
                            return HeadDecode::NeedMore;
                        }
                        LineScan::Found(rel_end) => {
                            let line_end = self.scanned + rel_end;
                            if line_end > self.limits.max_request_line {
                                return HeadDecode::Error {
                                    status: StatusCode::URI_TOO_LONG,
                                    close: true,
                                };
                            }
                            let line = &buf[..line_end];
                            if let Err(status) = self.parse_request_line(line) {
                                return HeadDecode::Error {
                                    status,
                                    close: true,
                                };
                            }
                            self.scanned = line_end + 2;
                            self.phase = Phase::Headers;
                        }
                    }
                }
                Phase::Headers => {
                    let search = &buf[self.scanned..];
                    match find_crlf_strict(search) {
                        LineScan::BareCrOrLf => {
                            return HeadDecode::Error {
                                status: StatusCode::BAD_REQUEST,
                                close: true,
                            };
                        }
                        LineScan::Incomplete => {
                            if buf.len() > self.limits.max_header_bytes {
                                return HeadDecode::Error {
                                    status: StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                                    close: true,
                                };
                            }
                            return HeadDecode::NeedMore;
                        }
                        LineScan::Found(0) => {
                            let consumed = self.scanned + 2;
                            if consumed > self.limits.max_header_bytes {
                                return HeadDecode::Error {
                                    status: StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                                    close: true,
                                };
                            }
                            return match self.finish_head() {
                                Ok(head) => HeadDecode::Complete { head, consumed },
                                Err(status) => HeadDecode::Error {
                                    status,
                                    close: true,
                                },
                            };
                        }
                        LineScan::Found(rel_end) => {
                            let line_end = self.scanned + rel_end;
                            if line_end + 2 > self.limits.max_header_bytes {
                                return HeadDecode::Error {
                                    status: StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                                    close: true,
                                };
                            }
                            if self.headers.len() >= self.limits.max_header_count {
                                return HeadDecode::Error {
                                    status: StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                                    close: true,
                                };
                            }
                            let line = &buf[self.scanned..line_end];
                            if let Err(status) = self.parse_header_line(line) {
                                return HeadDecode::Error {
                                    status,
                                    close: true,
                                };
                            }
                            self.scanned = line_end + 2;
                        }
                    }
                }
            }
        }
    }

    fn parse_request_line(&mut self, line: &[u8]) -> Result<(), StatusCode> {
        let s = std::str::from_utf8(line).map_err(|_| StatusCode::BAD_REQUEST)?;
        let sp1 = s.find(' ').ok_or(StatusCode::BAD_REQUEST)?;
        let rest = &s[sp1 + 1..];
        let sp2 = rest.find(' ').ok_or(StatusCode::BAD_REQUEST)?;

        let method_str = &s[..sp1];
        let target_str = &rest[..sp2];
        let version_str = &rest[sp2 + 1..];

        // Reject extra spaces in request-line (strict RFC 9112 §3).
        if target_str.is_empty() || version_str.contains(' ') {
            return Err(StatusCode::BAD_REQUEST);
        }

        let method = Method::parse(method_str).ok_or(StatusCode::BAD_REQUEST)?;
        let version = parse_version(version_str)?;
        let uri = Uri::parse(target_str).ok_or(StatusCode::BAD_REQUEST)?;

        match uri.form() {
            TargetForm::Asterisk if method != Method::Options => {
                return Err(StatusCode::BAD_REQUEST);
            }
            TargetForm::Authority if method != Method::Connect => {
                return Err(StatusCode::BAD_REQUEST);
            }
            _ => {}
        }

        self.method = Some(method);
        self.uri = Some(uri);
        self.version = version;
        Ok(())
    }

    fn parse_header_line(&mut self, line: &[u8]) -> Result<(), StatusCode> {
        // Reject obs-fold (leading SP or HTAB) per RFC 9112 §5.2.
        if line.is_empty() || line[0] == b' ' || line[0] == b'\t' {
            return Err(StatusCode::BAD_REQUEST);
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(StatusCode::BAD_REQUEST)?;
        let name_bytes = &line[..colon];
        if !is_valid_token(name_bytes) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let raw_val = trim_ows(&line[colon + 1..]);
        if raw_val
            .iter()
            .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(StatusCode::BAD_REQUEST);
        }

        // RFC 9110 allows obs-text (0x80..0xFF); decode valid UTF-8 or reject invalid header names.
        let name_str = std::str::from_utf8(name_bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
        let name = intern_common_header_name(name_str);
        let value = match std::str::from_utf8(raw_val) {
            Ok(v) => Cow::Owned(v.to_owned()),
            Err(_) => Cow::Owned(raw_val.iter().map(|&b| b as char).collect()),
        };
        self.headers.append_cow(name, value);
        Ok(())
    }

    fn finish_head(&mut self) -> Result<RequestHead, StatusCode> {
        let mut host_count = 0usize;
        let mut content_length: Option<u64> = None;
        let mut te_codings: Vec<String> = Vec::new();
        let mut has_te = false;
        let mut conn_close = false;
        let mut conn_keep_alive = false;
        let mut expect_continue = false;
        let mut has_upgrade = false;

        for (name, value) in self.headers.iter() {
            if name.eq_ignore_ascii_case("host") {
                host_count += 1;
                if !is_valid_host_port(value) {
                    return Err(StatusCode::BAD_REQUEST);
                }
            } else if name.eq_ignore_ascii_case("content-length") {
                for part in value.split(',') {
                    let trimmed = part.trim();
                    let parsed = parse_content_length(trimmed).ok_or(StatusCode::BAD_REQUEST)?;
                    match content_length {
                        Some(prev) if prev != parsed => return Err(StatusCode::BAD_REQUEST),
                        _ => content_length = Some(parsed),
                    }
                }
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                has_te = true;
                for part in value.split(',') {
                    let coding = part.trim().to_ascii_lowercase();
                    if coding.is_empty() {
                        return Err(StatusCode::BAD_REQUEST);
                    }
                    te_codings.push(coding);
                }
            } else if name.eq_ignore_ascii_case("connection") {
                for tok in value.split(',') {
                    let t = tok.trim();
                    if t.eq_ignore_ascii_case("close") {
                        conn_close = true;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        conn_keep_alive = true;
                    } else if t.eq_ignore_ascii_case("upgrade") {
                        has_upgrade = true;
                    }
                }
            } else if name.eq_ignore_ascii_case("upgrade") {
                has_upgrade = true;
            } else if name.eq_ignore_ascii_case("expect") {
                if value.eq_ignore_ascii_case("100-continue") {
                    expect_continue = true;
                } else {
                    return Err(StatusCode::EXPECTATION_FAILED);
                }
            }
        }

        if self.version == Version::Http11 && host_count != 1 {
            return Err(StatusCode::BAD_REQUEST);
        }
        if self.version == Version::Http10 && host_count > 1 {
            return Err(StatusCode::BAD_REQUEST);
        }

        let framing = if has_te {
            if self.version == Version::Http10 || content_length.is_some() {
                return Err(StatusCode::BAD_REQUEST);
            }
            if te_codings.last().map(String::as_str) != Some("chunked") {
                return Err(StatusCode::BAD_REQUEST);
            }
            if te_codings.len() > 1 {
                // Duplicate `chunked` is malformed (400); combining another coding like gzip is 501.
                if te_codings
                    .iter()
                    .filter(|c| c.as_str() == "chunked")
                    .count()
                    > 1
                {
                    return Err(StatusCode::BAD_REQUEST);
                }
                return Err(StatusCode::NOT_IMPLEMENTED);
            }
            Framing::Chunked
        } else if let Some(cl) = content_length {
            if cl == 0 {
                Framing::None
            } else {
                Framing::ContentLength(cl)
            }
        } else {
            Framing::None
        };

        let (keep_alive, echo_keep_alive) = match self.version {
            Version::Http11 => (!conn_close, false),
            Version::Http10 => {
                if !conn_close && conn_keep_alive {
                    (true, true)
                } else {
                    (false, false)
                }
            }
            _ => (true, false),
        };

        let method = self.method.take().ok_or(StatusCode::BAD_REQUEST)?;
        let uri = self.uri.take().ok_or(StatusCode::BAD_REQUEST)?;
        let headers = std::mem::take(&mut self.headers);

        Ok(RequestHead {
            method,
            uri,
            version: self.version,
            headers,
            framing,
            keep_alive,
            echo_keep_alive,
            expect_continue,
            has_upgrade,
        })
    }
}

#[inline]
fn intern_common_header_name(name: &str) -> Cow<'static, str> {
    match name {
        "Host" | "host" => Cow::Borrowed("Host"),
        "User-Agent" | "user-agent" => Cow::Borrowed("User-Agent"),
        "Accept" | "accept" => Cow::Borrowed("Accept"),
        "Accept-Encoding" | "accept-encoding" => Cow::Borrowed("Accept-Encoding"),
        "Connection" | "connection" => Cow::Borrowed("Connection"),
        "Content-Type" | "content-type" => Cow::Borrowed("Content-Type"),
        "Content-Length" | "content-length" => Cow::Borrowed("Content-Length"),
        "Transfer-Encoding" | "transfer-encoding" => Cow::Borrowed("Transfer-Encoding"),
        "Authorization" | "authorization" => Cow::Borrowed("Authorization"),
        "Cookie" | "cookie" => Cow::Borrowed("Cookie"),
        "Cache-Control" | "cache-control" => Cow::Borrowed("Cache-Control"),
        "Origin" | "origin" => Cow::Borrowed("Origin"),
        "Referer" | "referer" => Cow::Borrowed("Referer"),
        "Upgrade" | "upgrade" => Cow::Borrowed("Upgrade"),
        "Expect" | "expect" => Cow::Borrowed("Expect"),
        "X-Forwarded-For" | "x-forwarded-for" => Cow::Borrowed("X-Forwarded-For"),
        "X-Forwarded-Proto" | "x-forwarded-proto" => Cow::Borrowed("X-Forwarded-Proto"),
        _ => Cow::Owned(name.to_owned()),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum LineScan {
    Found(usize),
    Incomplete,
    BareCrOrLf,
}

fn find_crlf_strict(buf: &[u8]) -> LineScan {
    let mut i = 0;
    while i < buf.len() {
        match buf[i] {
            b'\r' => {
                if i + 1 >= buf.len() {
                    return LineScan::Incomplete;
                }
                if buf[i + 1] == b'\n' {
                    return LineScan::Found(i);
                }
                return LineScan::BareCrOrLf;
            }
            b'\n' => return LineScan::BareCrOrLf,
            _ => i += 1,
        }
    }
    LineScan::Incomplete
}

fn parse_version(s: &str) -> Result<Version, StatusCode> {
    if s == "HTTP/1.1" {
        return Ok(Version::Http11);
    }
    if s == "HTTP/1.0" {
        return Ok(Version::Http10);
    }
    let b = s.as_bytes();
    if b.len() == 8
        && &b[..5] == b"HTTP/"
        && b[5].is_ascii_digit()
        && b[6] == b'.'
        && b[7].is_ascii_digit()
    {
        return Err(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
    }
    Err(StatusCode::BAD_REQUEST)
}

pub fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first == b' ' || first == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last == b' ' || last == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn parse_content_length(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

fn is_valid_host_port(value: &str) -> bool {
    let b = value.as_bytes();
    if b.is_empty() {
        return false;
    }
    let mut i = 0;
    if b[0] == b'[' {
        let Some(end) = b.iter().position(|&c| c == b']') else {
            return false;
        };
        if end <= 1 {
            return false;
        }
        if !b[1..end]
            .iter()
            .all(|&c| c.is_ascii_hexdigit() || c == b':' || c == b'.')
        {
            return false;
        }
        i = end + 1;
    } else {
        while i < b.len() && b[i] != b':' {
            let c = b[i];
            if !(c.is_ascii_alphanumeric() || c == b'-' || c == b'.' || c == b'_') {
                return false;
            }
            i += 1;
        }
        if i == 0 {
            return false;
        }
    }
    if i == b.len() {
        return true;
    }
    if b[i] != b':' {
        return false;
    }
    let port = &b[i + 1..];
    !port.is_empty()
        && port.len() <= 5
        && port.iter().all(|&c| c.is_ascii_digit())
        && std::str::from_utf8(port)
            .ok()
            .and_then(|p| p.parse::<u32>().ok())
            .is_some_and(|p| p <= 65535)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &[u8]) -> HeadDecode {
        let mut p = HeadParser::new(Limits::default());
        p.parse(raw)
    }

    #[test]
    fn rejects_cl_plus_te_request_smuggling() {
        let req = b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(matches!(
            parse(req),
            HeadDecode::Error {
                status: StatusCode::BAD_REQUEST,
                close: true
            }
        ));
    }

    #[test]
    fn rejects_differing_duplicate_content_length_and_accepts_identical() {
        let bad = b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 7\r\n\r\n";
        assert!(matches!(
            parse(bad),
            HeadDecode::Error {
                status: StatusCode::BAD_REQUEST,
                ..
            }
        ));

        let ok = b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n";
        match parse(ok) {
            HeadDecode::Complete { head, .. } => {
                assert_eq!(head.framing, Framing::ContentLength(5));
            }
            _ => panic!("identical duplicate Content-Length should be accepted"),
        }
    }

    #[test]
    fn rejects_obs_fold_and_bare_lf() {
        let obs_fold = b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: one\r\n continued\r\n\r\n";
        assert!(matches!(
            parse(obs_fold),
            HeadDecode::Error {
                status: StatusCode::BAD_REQUEST,
                ..
            }
        ));

        let bare_lf = b"GET / HTTP/1.1\nHost: example.com\n\n";
        assert!(matches!(
            parse(bare_lf),
            HeadDecode::Error {
                status: StatusCode::BAD_REQUEST,
                ..
            }
        ));
    }

    #[test]
    fn enforces_http11_host_header_and_validates_ipv6() {
        let no_host = b"GET / HTTP/1.1\r\n\r\n";
        assert!(matches!(
            parse(no_host),
            HeadDecode::Error {
                status: StatusCode::BAD_REQUEST,
                ..
            }
        ));

        let bad_host = b"GET / HTTP/1.1\r\nHost: bad host/evil\r\n\r\n";
        assert!(matches!(
            parse(bad_host),
            HeadDecode::Error {
                status: StatusCode::BAD_REQUEST,
                ..
            }
        ));

        let ipv6_host = b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n";
        assert!(matches!(parse(ipv6_host), HeadDecode::Complete { .. }));
    }

    #[test]
    fn rejects_unknown_final_transfer_encoding() {
        let bad_te = b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip\r\n\r\n";
        assert!(matches!(
            parse(bad_te),
            HeadDecode::Error {
                status: StatusCode::NOT_IMPLEMENTED | StatusCode::BAD_REQUEST,
                ..
            }
        ));
    }

    #[test]
    fn incremental_head_parse_handles_partial_buffer() {
        let raw = b"GET /hello?x=1 HTTP/1.1\r\nHost: localhost\r\n\r\n";
        let mut p = HeadParser::new(Limits::default());
        assert!(matches!(p.parse(&raw[..12]), HeadDecode::NeedMore));
        match p.parse(raw) {
            HeadDecode::Complete { head, consumed } => {
                assert_eq!(consumed, raw.len());
                assert_eq!(head.uri.path(), "/hello");
                assert_eq!(head.uri.query(), Some("x=1"));
            }
            _ => panic!("expected complete head"),
        }
    }
}
