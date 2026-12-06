use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::handlers::compression::{negotiate_encoding, Encoding};
use crate::http::{
    format_imf_fixdate, parse_http_date, percent_decode, FileBody, Method, Request, Response,
    StatusCode,
};
use crate::routing::Handler;

const MULTIPART_BOUNDARY: &str = "ferro-byterange-boundary";
const MAX_MULTIPART_RANGES: usize = 16;

struct CachedFile {
    bytes: Vec<u8>,
    etag: String,
    last_modified: String,
    mtime: i64,
    mime: &'static str,
    content_encoding: Option<&'static str>,
    vary_accept_encoding: bool,
    cached_at: Instant,
}

struct FileCache {
    entries: RwLock<HashMap<String, Arc<CachedFile>>>,
    max_entries: usize,
    max_file_bytes: usize,
    ttl: Duration,
}

impl FileCache {
    fn new(max_entries: usize, max_file_bytes: usize, ttl: Duration) -> Self {
        Self {
            entries: RwLock::new(HashMap::with_capacity(max_entries.min(256))),
            max_entries,
            max_file_bytes,
            ttl,
        }
    }

    fn get(&self, key: &str) -> Option<Arc<CachedFile>> {
        let guard = self.entries.read().ok()?;
        let entry = guard.get(key)?;
        if entry.cached_at.elapsed() <= self.ttl {
            Some(Arc::clone(entry))
        } else {
            None
        }
    }

    fn insert(&self, key: String, entry: CachedFile) {
        if let Ok(mut guard) = self.entries.write() {
            if guard.len() >= self.max_entries && !guard.contains_key(&key) {
                guard.retain(|_, v| v.cached_at.elapsed() <= self.ttl);
                if guard.len() >= self.max_entries {
                    if let Some(evict_key) = guard.keys().next().cloned() {
                        guard.remove(&evict_key);
                    }
                }
            }
            guard.insert(key, Arc::new(entry));
        }
    }
}

/// Reusable static-file handler with Linux `openat2(RESOLVE_BENEATH)` sandboxing,
/// optional bounded hot-file caching, RFC 9110 §13 conditionals, and single + multipart byte ranges.
#[derive(Clone)]
pub struct StaticFiles {
    docroot: PathBuf,
    #[cfg(target_os = "linux")]
    root_dir: Arc<File>,
    strip_prefix: String,
    index_file: String,
    cache: Option<Arc<FileCache>>,
    precompressed: bool,
}

impl StaticFiles {
    pub fn new(docroot: impl AsRef<Path>) -> Result<Self> {
        let canonical = fs::canonicalize(docroot.as_ref()).map_err(|e| {
            Error::Config(format!(
                "invalid docroot '{}': {e}",
                docroot.as_ref().display()
            ))
        })?;
        if !canonical.is_dir() {
            return Err(Error::Config(format!(
                "docroot '{}' is not a directory",
                canonical.display()
            )));
        }
        #[cfg(target_os = "linux")]
        let root_dir = Arc::new(File::open(&canonical)?);
        Ok(Self {
            docroot: canonical,
            #[cfg(target_os = "linux")]
            root_dir,
            strip_prefix: String::new(),
            index_file: "index.html".to_owned(),
            cache: None,
            precompressed: false,
        })
    }

    pub fn strip_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.strip_prefix = prefix.into().trim_end_matches('/').to_owned();
        self
    }

    pub fn index_file(mut self, name: impl Into<String>) -> Self {
        self.index_file = name.into();
        self
    }

    /// Enables an in-memory cache for hot small files (up to `max_file_bytes` each) with `ttl`.
    pub fn with_cache(mut self, max_entries: usize, max_file_bytes: usize, ttl: Duration) -> Self {
        if max_entries > 0 && max_file_bytes > 0 {
            self.cache = Some(Arc::new(FileCache::new(max_entries, max_file_bytes, ttl)));
        }
        self
    }

    /// Enables pre-compressed sibling lookup (`.zst`, `.br`, `.gz`) matched against `Accept-Encoding`
    /// and streamed via zero-copy `sendfile(2)` with `Content-Encoding` + `Vary: Accept-Encoding`.
    pub fn precompressed(mut self, enabled: bool) -> Self {
        self.precompressed = enabled;
        self
    }

    fn try_open_precompressed(
        &self,
        req: &Request,
        base_rel: &str,
    ) -> Option<(File, &'static str, &'static str)> {
        if !self.precompressed || req.header("range").is_some() {
            return None;
        }
        let ae = req.header("accept-encoding")?;
        const CANDIDATES: &[(Encoding, &str)] = &[
            (Encoding::Zstd, "zst"),
            (Encoding::Brotli, "br"),
            (Encoding::Gzip, "gz"),
        ];
        // Check which encodings the client actually accepts before touching the filesystem.
        let mut accepted = Vec::with_capacity(3);
        let mut remaining: Vec<Encoding> = vec![Encoding::Zstd, Encoding::Brotli, Encoding::Gzip];
        while let Some(best) = negotiate_encoding(ae, &remaining) {
            accepted.push(best);
            remaining.retain(|&e| e != best);
        }
        let target_base = if base_rel.is_empty() {
            self.index_file.as_str()
        } else {
            base_rel
        };
        for enc in accepted {
            let ext = CANDIDATES
                .iter()
                .find(|(e, _)| *e == enc)
                .map(|(_, ext)| *ext)?;
            let candidate = format!("{target_base}.{ext}");
            if let Ok((f, _)) = self.open_confined(&candidate) {
                if f.metadata().is_ok_and(|m| m.is_file()) {
                    return Some((f, enc.header_value(), ext));
                }
            }
        }
        None
    }

    pub fn serve(&self, req: &Request) -> Response {
        let raw_path = req.path();
        let rel_encoded = if !self.strip_prefix.is_empty() {
            raw_path
                .strip_prefix(&self.strip_prefix)
                .unwrap_or(raw_path)
        } else {
            raw_path
        };

        let Some(decoded) = percent_decode(rel_encoded, false) else {
            return Response::error_text(StatusCode::BAD_REQUEST);
        };

        let rel = decoded.trim_start_matches('/');
        let is_head = *req.method() == Method::Head;

        let precomp = self.try_open_precompressed(req, rel);
        let cache_key = match &precomp {
            Some((_, _, ext)) => format!("{rel}.{ext}"),
            None => rel.to_owned(),
        };

        if let Some(ref cache) = self.cache {
            if let Some(hit) = cache.get(&cache_key) {
                return serve_cached(req, &hit, is_head);
            }
        }

        let (file, mime, content_encoding, etag_suffix) = match precomp {
            Some((pre_file, enc_name, ext)) => {
                let orig_name = if rel.is_empty() {
                    self.index_file.as_str()
                } else {
                    rel
                };
                let mime = mime_for_path(Path::new(orig_name));
                (pre_file, mime, Some(enc_name), Some(ext))
            }
            None => {
                let (file, resolved_name) = match self.open_confined(rel) {
                    Ok(v) => v,
                    Err(status) => return Response::error_text(status),
                };
                let mime = mime_for_path(Path::new(&resolved_name));
                (file, mime, None, None)
            }
        };

        let meta = match file.metadata() {
            Ok(m) if m.is_file() => m,
            _ => return Response::error_text(StatusCode::NOT_FOUND),
        };

        let size = meta.size();
        let mtime = meta.mtime();
        let etag = match etag_suffix {
            Some(ext) => format!("\"{:x}-{:x}-{:x}-{ext}\"", meta.ino(), size, mtime),
            None => format!("\"{:x}-{:x}-{:x}\"", meta.ino(), size, mtime),
        };
        let last_modified = format_imf_fixdate(mtime);

        if let Some(ref cache) = self.cache {
            if size as usize <= cache.max_file_bytes {
                let mut f = file;
                let mut buf = Vec::with_capacity(size as usize);
                if f.read_to_end(&mut buf).is_ok() {
                    let entry = CachedFile {
                        bytes: buf,
                        etag,
                        last_modified,
                        mtime,
                        mime,
                        content_encoding,
                        vary_accept_encoding: self.precompressed,
                        cached_at: Instant::now(),
                    };
                    let resp = serve_cached(req, &entry, is_head);
                    cache.insert(cache_key, entry);
                    return resp;
                }
                return Response::error_text(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }

        if let Some(mut resp) = check_preconditions(req, &etag, &last_modified, mtime) {
            if self.precompressed {
                resp = resp.set_header("Vary", "Accept-Encoding");
            }
            return resp;
        }

        if !is_head && content_encoding.is_none() {
            if let Some(range_hdr) = req.header("range") {
                if if_range_allows(req, &etag, mtime) {
                    match parse_ranges(range_hdr, size) {
                        ParsedRanges::Single(start, end) => {
                            let len = end - start + 1;
                            let mut resp = Response::new(StatusCode::PARTIAL_CONTENT)
                                .header("ETag", etag)
                                .header("Last-Modified", last_modified)
                                .header("Accept-Ranges", "bytes")
                                .header("Content-Range", format!("bytes {start}-{end}/{size}"))
                                .file(
                                    FileBody {
                                        file,
                                        offset: start,
                                        length: len,
                                    },
                                    mime,
                                );
                            if self.precompressed {
                                resp = resp.set_header("Vary", "Accept-Encoding");
                            }
                            return resp;
                        }
                        ParsedRanges::Multiple(ranges) => {
                            let mut f = file;
                            return build_multipart_from_file(
                                &mut f,
                                &ranges,
                                size,
                                mime,
                                etag,
                                last_modified,
                            );
                        }
                        ParsedRanges::Unsatisfiable => {
                            return Response::error_text(StatusCode::RANGE_NOT_SATISFIABLE)
                                .header("Content-Range", format!("bytes */{size}"));
                        }
                        ParsedRanges::Ignore => {}
                    }
                }
            }
        }

        let mut resp = Response::ok()
            .header("ETag", etag)
            .header("Last-Modified", last_modified)
            .header("Accept-Ranges", "bytes")
            .file(
                FileBody {
                    file,
                    offset: 0,
                    length: size,
                },
                mime,
            );
        if let Some(enc) = content_encoding {
            resp = resp.set_header("Content-Encoding", enc);
        }
        if self.precompressed {
            resp = resp.set_header("Vary", "Accept-Encoding");
        }
        resp
    }

    #[cfg(target_os = "linux")]
    fn open_confined(&self, rel: &str) -> std::result::Result<(File, String), StatusCode> {
        use crate::platform::sys::openat2_beneath;
        use std::os::fd::AsRawFd;

        let target = if rel.is_empty() {
            self.index_file.as_str()
        } else {
            rel
        };

        match openat2_beneath(self.root_dir.as_raw_fd(), target) {
            Ok(owned) => {
                let file = File::from(owned);
                if let Ok(meta) = file.metadata() {
                    if meta.is_dir() {
                        let sub = if target.ends_with('/') {
                            format!("{target}{}", self.index_file)
                        } else {
                            format!("{target}/{}", self.index_file)
                        };
                        return match openat2_beneath(self.root_dir.as_raw_fd(), &sub) {
                            Ok(idx_fd) => Ok((File::from(idx_fd), sub)),
                            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                                Err(StatusCode::FORBIDDEN)
                            }
                            Err(_) => Err(StatusCode::NOT_FOUND),
                        };
                    }
                }
                Ok((file, target.to_owned()))
            }
            Err(e) if e.raw_os_error() == Some(38) => self.open_confined_fallback(rel),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => Err(StatusCode::FORBIDDEN),
            Err(_) => Err(StatusCode::NOT_FOUND),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn open_confined(&self, rel: &str) -> std::result::Result<(File, String), StatusCode> {
        self.open_confined_fallback(rel)
    }

    fn open_confined_fallback(&self, rel: &str) -> std::result::Result<(File, String), StatusCode> {
        let mut candidate = self.docroot.join(rel);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_dir() {
                candidate.push(&self.index_file);
            }
        }
        let resolved = match fs::canonicalize(&candidate) {
            Ok(p) => p,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => return Err(StatusCode::FORBIDDEN),
            Err(_) => return Err(StatusCode::NOT_FOUND),
        };
        if !resolved.starts_with(&self.docroot) {
            return Err(StatusCode::NOT_FOUND);
        }
        let file = match File::open(&resolved) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => return Err(StatusCode::FORBIDDEN),
            Err(_) => return Err(StatusCode::NOT_FOUND),
        };
        let name = resolved.to_string_lossy().into_owned();
        Ok((file, name))
    }
}

impl Handler for StaticFiles {
    fn call(&self, req: Request) -> Response {
        self.serve(&req)
    }
}

fn serve_cached(req: &Request, entry: &CachedFile, is_head: bool) -> Response {
    if let Some(resp) = check_preconditions(req, &entry.etag, &entry.last_modified, entry.mtime) {
        return resp;
    }
    let size = entry.bytes.len() as u64;
    if !is_head {
        if let Some(range_hdr) = req.header("range") {
            if if_range_allows(req, &entry.etag, entry.mtime) {
                match parse_ranges(range_hdr, size) {
                    ParsedRanges::Single(start, end) => {
                        let slice = entry.bytes[start as usize..=end as usize].to_vec();
                        return Response::new(StatusCode::PARTIAL_CONTENT)
                            .header("Content-Type", entry.mime)
                            .header("ETag", entry.etag.clone())
                            .header("Last-Modified", entry.last_modified.clone())
                            .header("Accept-Ranges", "bytes")
                            .header("Content-Range", format!("bytes {start}-{end}/{size}"))
                            .bytes(slice);
                    }
                    ParsedRanges::Multiple(ranges) => {
                        let body = build_multipart_body(&entry.bytes, &ranges, size, entry.mime);
                        return Response::new(StatusCode::PARTIAL_CONTENT)
                            .header(
                                "Content-Type",
                                format!("multipart/byteranges; boundary={MULTIPART_BOUNDARY}"),
                            )
                            .header("ETag", entry.etag.clone())
                            .header("Last-Modified", entry.last_modified.clone())
                            .header("Accept-Ranges", "bytes")
                            .bytes(body);
                    }
                    ParsedRanges::Unsatisfiable => {
                        return Response::error_text(StatusCode::RANGE_NOT_SATISFIABLE)
                            .header("Content-Range", format!("bytes */{size}"));
                    }
                    ParsedRanges::Ignore => {}
                }
            }
        }
    }

    let mut resp = Response::ok()
        .header("Content-Type", entry.mime)
        .header("ETag", entry.etag.clone())
        .header("Last-Modified", entry.last_modified.clone())
        .header("Accept-Ranges", "bytes")
        .bytes(entry.bytes.clone());
    if let Some(enc) = entry.content_encoding {
        resp = resp.set_header("Content-Encoding", enc);
    }
    if entry.vary_accept_encoding {
        resp = resp.set_header("Vary", "Accept-Encoding");
    }
    resp
}

fn check_preconditions(
    req: &Request,
    etag: &str,
    last_modified: &str,
    mtime: i64,
) -> Option<Response> {
    if let Some(if_match) = req.header("if-match") {
        if !etag_list_matches(if_match, etag, false) {
            return Some(Response::error_text(StatusCode::PRECONDITION_FAILED));
        }
    } else if let Some(ius) = req.header("if-unmodified-since") {
        if let Some(since) = parse_http_date(ius) {
            if mtime > since {
                return Some(Response::error_text(StatusCode::PRECONDITION_FAILED));
            }
        }
    }

    if let Some(inm) = req.header("if-none-match") {
        if etag_list_matches(inm, etag, true) {
            return Some(
                Response::new(StatusCode::NOT_MODIFIED)
                    .header("ETag", etag)
                    .header("Last-Modified", last_modified),
            );
        }
    } else if let Some(ims) = req.header("if-modified-since") {
        if let Some(since) = parse_http_date(ims) {
            if mtime <= since {
                return Some(
                    Response::new(StatusCode::NOT_MODIFIED)
                        .header("ETag", etag)
                        .header("Last-Modified", last_modified),
                );
            }
        }
    }
    None
}

fn if_range_allows(req: &Request, etag: &str, mtime: i64) -> bool {
    match req.header("if-range") {
        Some(ir) => {
            let t = ir.trim();
            if t.starts_with('"') || t.starts_with("W/") {
                !t.starts_with("W/") && t == etag
            } else {
                parse_http_date(t).is_some_and(|ts| ts == mtime)
            }
        }
        None => true,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum ParsedRanges {
    Single(u64, u64),
    Multiple(Vec<(u64, u64)>),
    Unsatisfiable,
    Ignore,
}

fn parse_ranges(header: &str, size: u64) -> ParsedRanges {
    let h = header.trim();
    let spec = if h.len() >= 6 && h[..6].eq_ignore_ascii_case("bytes=") {
        &h[6..]
    } else {
        return ParsedRanges::Ignore;
    };

    let mut out = Vec::new();
    let mut saw_unsatisfiable = false;

    for part in spec.split(',') {
        let Some((start_s, end_s)) = part.split_once('-') else {
            return ParsedRanges::Ignore;
        };
        let start_s = start_s.trim();
        let end_s = end_s.trim();
        if start_s.is_empty() && end_s.is_empty() {
            return ParsedRanges::Ignore;
        }
        if start_s.is_empty() {
            let Ok(suffix) = end_s.parse::<u64>() else {
                return ParsedRanges::Ignore;
            };
            if suffix == 0 || size == 0 {
                saw_unsatisfiable = true;
                continue;
            }
            out.push((size.saturating_sub(suffix), size - 1));
        } else {
            let Ok(start) = start_s.parse::<u64>() else {
                return ParsedRanges::Ignore;
            };
            if size == 0 || start >= size {
                saw_unsatisfiable = true;
                continue;
            }
            let end = if end_s.is_empty() {
                size - 1
            } else {
                let Ok(e) = end_s.parse::<u64>() else {
                    return ParsedRanges::Ignore;
                };
                if e < start {
                    return ParsedRanges::Ignore;
                }
                e.min(size - 1)
            };
            out.push((start, end));
        }
        if out.len() > MAX_MULTIPART_RANGES {
            return ParsedRanges::Ignore;
        }
    }

    match out.len() {
        0 => {
            if saw_unsatisfiable {
                ParsedRanges::Unsatisfiable
            } else {
                ParsedRanges::Ignore
            }
        }
        1 => ParsedRanges::Single(out[0].0, out[0].1),
        _ => {
            // Guard against multi-range memory amplification (RFC 9110 §14.2 allows ignoring
            // overlapping or abusive Range headers and serving the full 200 OK representation).
            // Also bound total buffered multipart bytes so multi-range on huge files falls back
            // to zero-copy `sendfile` instead of allocating heap RAM proportional to file size.
            const MAX_MULTIPART_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
            let mut total_len: u64 = 0;
            for &(start, end) in &out {
                let len = (end - start).saturating_add(1);
                total_len = match total_len.checked_add(len) {
                    Some(v) if v <= size && v <= MAX_MULTIPART_TOTAL_BYTES => v,
                    _ => return ParsedRanges::Ignore,
                };
            }
            let mut sorted = out.clone();
            sorted.sort_unstable_by_key(|&(s, e)| (s, e));
            for w in sorted.windows(2) {
                if w[1].0 <= w[0].1 {
                    return ParsedRanges::Ignore;
                }
            }
            ParsedRanges::Multiple(out)
        }
    }
}

fn build_multipart_body(all: &[u8], ranges: &[(u64, u64)], total_size: u64, mime: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for &(start, end) in ranges {
        let hdr = format!(
            "--{MULTIPART_BOUNDARY}\r\nContent-Type: {mime}\r\nContent-Range: bytes {start}-{end}/{total_size}\r\n\r\n"
        );
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(&all[start as usize..=end as usize]);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{MULTIPART_BOUNDARY}--\r\n").as_bytes());
    out
}

fn build_multipart_from_file(
    file: &mut File,
    ranges: &[(u64, u64)],
    total_size: u64,
    mime: &str,
    etag: String,
    last_modified: String,
) -> Response {
    let mut out = Vec::new();
    for &(start, end) in ranges {
        let len = (end - start + 1) as usize;
        let hdr = format!(
            "--{MULTIPART_BOUNDARY}\r\nContent-Type: {mime}\r\nContent-Range: bytes {start}-{end}/{total_size}\r\n\r\n"
        );
        out.extend_from_slice(hdr.as_bytes());
        if file.seek(SeekFrom::Start(start)).is_err() {
            return Response::error_text(StatusCode::INTERNAL_SERVER_ERROR);
        }
        let mut chunk = vec![0u8; len];
        if file.read_exact(&mut chunk).is_err() {
            return Response::error_text(StatusCode::INTERNAL_SERVER_ERROR);
        }
        out.extend_from_slice(&chunk);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{MULTIPART_BOUNDARY}--\r\n").as_bytes());

    Response::new(StatusCode::PARTIAL_CONTENT)
        .header(
            "Content-Type",
            format!("multipart/byteranges; boundary={MULTIPART_BOUNDARY}"),
        )
        .header("ETag", etag)
        .header("Last-Modified", last_modified)
        .header("Accept-Ranges", "bytes")
        .bytes(out)
}

fn etag_list_matches(header: &str, etag: &str, allow_weak: bool) -> bool {
    let trimmed = header.trim();
    if trimmed == "*" {
        return true;
    }
    for part in trimmed.split(',') {
        let candidate = part.trim();
        if let Some(stripped) = candidate.strip_prefix("W/") {
            if allow_weak && stripped == etag {
                return true;
            }
        } else if candidate == etag {
            return true;
        }
    }
    false
}

pub fn mime_for_path(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("txt") => "text/plain; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("ico") => "image/x-icon",
        Some("webp") => "image/webp",
        Some("wasm") => "application/wasm",
        Some("pdf") => "application/pdf",
        Some("xml") => "application/xml",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ranges_rejects_16x_overlapping_amplification() {
        let header = format!("bytes={}", vec!["0-"; 16].join(","));
        assert_eq!(parse_ranges(&header, 1024 * 1024), ParsedRanges::Ignore);
    }

    #[test]
    fn parse_ranges_rejects_partial_overlap_and_excess_sum() {
        assert_eq!(parse_ranges("bytes=0-10,5-15", 100), ParsedRanges::Ignore);
        assert_eq!(parse_ranges("bytes=10-20,0-10", 100), ParsedRanges::Ignore);
        assert_eq!(parse_ranges("bytes=0-9,0-9", 100), ParsedRanges::Ignore);
    }

    #[test]
    fn parse_ranges_accepts_disjoint_multi_and_single_ranges() {
        assert_eq!(parse_ranges("bytes=0-3", 10), ParsedRanges::Single(0, 3));
        assert_eq!(
            parse_ranges("bytes=0-3,5-9", 10),
            ParsedRanges::Multiple(vec![(0, 3), (5, 9)])
        );
        assert_eq!(parse_ranges("bytes=50-60", 10), ParsedRanges::Unsatisfiable);
    }
}
