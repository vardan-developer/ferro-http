use std::task::Waker;

use crate::async_rt::BoxFuture;
use crate::http::{Body, BodyStream, HeaderMap, Request, Response, StatusCode, StreamPoll};
use crate::routing::{AsyncNext, Middleware, Next};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Zstd,
    Brotli,
    Gzip,
}

impl Encoding {
    pub const fn header_value(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Brotli => "br",
            Self::Gzip => "gzip",
        }
    }
}

/// Parses RFC 9110 §12.5.3 `Accept-Encoding` quality values and picks the highest-ranked
/// supported encoding (`zstd > br > gzip` on ties). Respects `q=0` exclusions and `*`.
pub fn negotiate_encoding(header: &str, available: &[Encoding]) -> Option<Encoding> {
    let mut zstd_q: Option<u16> = None;
    let mut br_q: Option<u16> = None;
    let mut gzip_q: Option<u16> = None;
    let mut star_q: Option<u16> = None;

    for item in header.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let mut parts = item.split(';');
        let coding = parts.next()?.trim().to_ascii_lowercase();
        let mut q: u16 = 1000;
        for param in parts {
            let p = param.trim();
            if let Some((k, v)) = p.split_once('=') {
                if k.trim().eq_ignore_ascii_case("q") {
                    if let Some(parsed) = parse_qvalue(v.trim()) {
                        q = parsed;
                    } else {
                        q = 0;
                    }
                }
            }
        }
        match coding.as_str() {
            "zstd" => zstd_q = Some(q),
            "br" => br_q = Some(q),
            "gzip" | "x-gzip" => gzip_q = Some(q),
            "*" => star_q = Some(q),
            _ => {}
        }
    }

    let score = |enc: Encoding| -> u16 {
        let explicit = match enc {
            Encoding::Zstd => zstd_q,
            Encoding::Brotli => br_q,
            Encoding::Gzip => gzip_q,
        };
        explicit.or(star_q).unwrap_or(0)
    };

    let mut best: Option<(Encoding, u16)> = None;
    for &enc in available {
        let q = score(enc);
        if q == 0 {
            continue;
        }
        match best {
            None => best = Some((enc, q)),
            Some((_, best_q)) if q > best_q => best = Some((enc, q)),
            _ => {}
        }
    }
    best.map(|(e, _)| e)
}

fn parse_qvalue(s: &str) -> Option<u16> {
    if s == "1" || s == "1.0" || s == "1.00" || s == "1.000" {
        return Some(1000);
    }
    if s == "0" {
        return Some(0);
    }
    let frac = s.strip_prefix("0.")?;
    if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut val = 0u16;
    let mut mult = 100u16;
    for b in frac.bytes() {
        val += u16::from(b - b'0') * mult;
        mult /= 10;
    }
    Some(val)
}

#[derive(Clone)]
pub struct Compression {
    min_bytes: usize,
    zstd_level: i32,
    brotli_quality: i32,
    gzip_level: i32,
    compress_streams: bool,
}

impl Default for Compression {
    fn default() -> Self {
        Self::new()
    }
}

impl Compression {
    pub fn new() -> Self {
        Self {
            min_bytes: 256,
            zstd_level: 3,
            brotli_quality: 4,
            gzip_level: 6,
            compress_streams: true,
        }
    }

    pub fn min_bytes(mut self, bytes: usize) -> Self {
        self.min_bytes = bytes;
        self
    }

    /// Enables or disables live O(1)-RAM streaming `gzip` compression (`Z_SYNC_FLUSH`) on
    /// `Body::Stream` responses (excluding `text/event-stream`). Default: `true`.
    pub fn compress_streams(mut self, enabled: bool) -> Self {
        self.compress_streams = enabled;
        self
    }

    pub fn compress_bytes(&self, enc: Encoding, input: &[u8]) -> Option<Vec<u8>> {
        backend::compress(
            enc,
            input,
            self.zstd_level,
            self.brotli_quality,
            self.gzip_level,
        )
    }

    pub fn available_encodings(&self) -> Vec<Encoding> {
        backend::available()
    }
}

impl Compression {
    fn apply_compression(&self, accept: Option<String>, resp: Response) -> Response {
        let Some(accept_hdr) = accept else {
            return resp;
        };
        let status = resp.status_code();
        if status.forbids_body()
            || status == StatusCode::PARTIAL_CONTENT
            || resp.headers().contains("content-encoding")
        {
            return resp;
        }
        let is_sse = resp
            .headers()
            .get("content-type")
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"));
        if let Some(ct) = resp.headers().get("content-type") {
            if !is_compressible_type(ct) {
                return resp;
            }
        }

        let available = backend::available();
        if available.is_empty() {
            return resp;
        }

        let (status, mut headers, early_hints, body, force_close) = resp.into_parts();

        // Streaming O(1)-RAM gzip compression for `Body::Stream` responses (skipping SSE).
        if let Body::Stream(stream) = body {
            if self.compress_streams
                && !is_sse
                && available.contains(&Encoding::Gzip)
                && negotiate_encoding(&accept_hdr, &[Encoding::Gzip]) == Some(Encoding::Gzip)
            {
                if let Some(encoder) = backend::GzipStreamEncoder::new(self.gzip_level) {
                    headers.set("Content-Encoding", Encoding::Gzip.header_value());
                    headers.remove("Content-Length");
                    append_vary(&mut headers, "Accept-Encoding");
                    if let Some(etag) = headers.get("etag").map(str::to_owned) {
                        if etag.starts_with('"') {
                            headers.set("ETag", format!("W/{etag}"));
                        }
                    }
                    let wrapped = GzipBodyStream {
                        inner: stream,
                        encoder,
                        finished: false,
                    };
                    return rebuild(
                        status,
                        headers,
                        early_hints,
                        Body::Stream(Box::new(wrapped)),
                        force_close,
                    );
                }
            }
            return rebuild(
                status,
                headers,
                early_hints,
                Body::Stream(stream),
                force_close,
            );
        }

        let Some(chosen) = negotiate_encoding(&accept_hdr, &available) else {
            return rebuild(status, headers, early_hints, body, force_close);
        };

        let raw_slice: Option<Vec<u8>> = match &body {
            Body::Static(s) if s.len() >= self.min_bytes => Some(s.to_vec()),
            Body::Bytes(b) if b.len() >= self.min_bytes => Some(b.clone()),
            _ => None,
        };

        let Some(raw) = raw_slice else {
            return rebuild(status, headers, early_hints, body, force_close);
        };

        let Some(compressed) = self.compress_bytes(chosen, &raw) else {
            return rebuild(status, headers, early_hints, body, force_close);
        };
        if compressed.len() >= raw.len() {
            return rebuild(status, headers, early_hints, body, force_close);
        }

        headers.set("Content-Encoding", chosen.header_value());
        headers.remove("Content-Length");
        append_vary(&mut headers, "Accept-Encoding");

        // RFC 9110 §8.8.3.3: representation-changing coding weakens strong ETags.
        if let Some(etag) = headers.get("etag").map(str::to_owned) {
            if etag.starts_with('"') {
                headers.set("ETag", format!("W/{etag}"));
            }
        }

        rebuild(
            status,
            headers,
            early_hints,
            Body::Bytes(compressed),
            force_close,
        )
    }
}

struct GzipBodyStream {
    inner: Box<dyn BodyStream>,
    encoder: backend::GzipStreamEncoder,
    finished: bool,
}

impl BodyStream for GzipBodyStream {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        if self.finished {
            return None;
        }
        loop {
            match self.inner.next_chunk() {
                Some(chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let out = self.encoder.compress_chunk(&chunk);
                    if !out.is_empty() {
                        return Some(out);
                    }
                }
                None => {
                    self.finished = true;
                    let tail = self.encoder.finish();
                    return if tail.is_empty() { None } else { Some(tail) };
                }
            }
        }
    }

    fn poll_chunk(&mut self, waker: &Waker) -> StreamPoll {
        if self.finished {
            return StreamPoll::Done;
        }
        loop {
            match self.inner.poll_chunk(waker) {
                StreamPoll::Ready(chunk) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let out = self.encoder.compress_chunk(&chunk);
                    if !out.is_empty() {
                        return StreamPoll::Ready(out);
                    }
                }
                StreamPoll::Pending => return StreamPoll::Pending,
                StreamPoll::Done => {
                    self.finished = true;
                    let tail = self.encoder.finish();
                    return if tail.is_empty() {
                        StreamPoll::Done
                    } else {
                        StreamPoll::Ready(tail)
                    };
                }
            }
        }
    }

    fn trailers(&mut self) -> Option<HeaderMap> {
        self.inner.trailers()
    }
}

impl Middleware for Compression {
    fn handle(&self, req: Request, next: Next<'_>) -> Response {
        let accept = req.header("accept-encoding").map(str::to_owned);
        let resp = next.run(req);
        self.apply_compression(accept, resp)
    }

    fn handle_async(&self, req: Request, next: AsyncNext) -> BoxFuture<'static, Response> {
        let accept = req.header("accept-encoding").map(str::to_owned);
        let cfg = self.clone();
        Box::pin(async move {
            let resp = next.run(req).await;
            cfg.apply_compression(accept, resp)
        })
    }
}

fn rebuild(
    status: StatusCode,
    headers: crate::http::HeaderMap,
    early_hints: crate::http::HeaderMap,
    body: Body,
    force_close: bool,
) -> Response {
    let mut r = Response::new(status).bytes(body);
    for (k, v) in headers.iter() {
        r = r.header(k, v);
    }
    for (k, v) in early_hints.iter() {
        r = r.early_hint(k, v);
    }
    if force_close {
        r = r.close_connection();
    }
    r
}

fn append_vary(headers: &mut crate::http::HeaderMap, token: &str) {
    if let Some(existing) = headers.get("vary").map(str::to_owned) {
        if existing
            .split(',')
            .any(|p| p.trim().eq_ignore_ascii_case(token) || p.trim() == "*")
        {
            return;
        }
        headers.set("Vary", format!("{existing}, {token}"));
    } else {
        headers.set("Vary", token);
    }
}

fn is_compressible_type(ct: &str) -> bool {
    let mime = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    mime.starts_with("text/")
        || matches!(
            mime.as_str(),
            "application/json"
                | "application/x-ndjson"
                | "application/ndjson"
                | "application/jsonl"
                | "application/javascript"
                | "application/xml"
                | "application/xhtml+xml"
                | "application/wasm"
                | "image/svg+xml"
        )
}

/// Returns the compression codecs currently available via runtime shared libraries.
pub fn available_encodings() -> Vec<Encoding> {
    backend::available()
}

/// Decompresses a response body encoded with `enc`, capping decoded size to `max_output_bytes`.
pub fn decompress_body(enc: Encoding, input: &[u8], max_output_bytes: usize) -> Option<Vec<u8>> {
    backend::decompress(enc, input, max_output_bytes)
}

/// RFC 7692 `permessage-deflate` payload compression (raw DEFLATE, `Z_SYNC_FLUSH`, strip trailing `00 00 ff ff`).
pub fn deflate_ws_payload(input: &[u8]) -> Option<Vec<u8>> {
    backend::deflate_ws_payload(input)
}

/// RFC 7692 `permessage-deflate` payload decompression (append `00 00 ff ff`, raw INFLATE capped at `max_output_bytes`).
pub fn inflate_ws_payload(input: &[u8], max_output_bytes: usize) -> Option<Vec<u8>> {
    backend::inflate_ws_payload(input, max_output_bytes)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod backend {
    use std::ffi::{c_char, c_int, c_uint, c_ulong, c_void};
    use std::mem::{size_of, transmute, zeroed};
    use std::ptr;
    use std::sync::OnceLock;

    use super::Encoding;

    #[cfg(target_os = "linux")]
    const RTLD_FLAGS: c_int = 1;
    #[cfg(target_os = "macos")]
    const RTLD_FLAGS: c_int = 1 | 4;

    extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    }

    type ZstdBoundFn = unsafe extern "C" fn(usize) -> usize;
    type ZstdCompressFn =
        unsafe extern "C" fn(*mut c_void, usize, *const c_void, usize, c_int) -> usize;
    type ZstdIsErrorFn = unsafe extern "C" fn(usize) -> c_uint;
    type ZstdCreateDStreamFn = unsafe extern "C" fn() -> *mut c_void;
    type ZstdFreeDStreamFn = unsafe extern "C" fn(*mut c_void) -> usize;
    type ZstdDecompressStreamFn =
        unsafe extern "C" fn(*mut c_void, *mut ZstdOutBuffer, *mut ZstdInBuffer) -> usize;

    #[repr(C)]
    struct ZstdInBuffer {
        src: *const c_void,
        size: usize,
        pos: usize,
    }

    #[repr(C)]
    struct ZstdOutBuffer {
        dst: *mut c_void,
        size: usize,
        pos: usize,
    }

    type BrotliBoundFn = unsafe extern "C" fn(usize) -> usize;
    type BrotliCompressFn =
        unsafe extern "C" fn(c_int, c_int, c_int, usize, *const u8, *mut usize, *mut u8) -> c_int;
    type BrotliDecCreateFn =
        unsafe extern "C" fn(*const c_void, *const c_void, *mut c_void) -> *mut c_void;
    type BrotliDecDestroyFn = unsafe extern "C" fn(*mut c_void);
    type BrotliDecStreamFn = unsafe extern "C" fn(
        *mut c_void,
        *mut usize,
        *mut *const u8,
        *mut usize,
        *mut *mut u8,
        *mut usize,
    ) -> c_int;

    #[repr(C)]
    struct ZStream {
        next_in: *const u8,
        avail_in: c_uint,
        total_in: c_ulong,
        next_out: *mut u8,
        avail_out: c_uint,
        total_out: c_ulong,
        msg: *const c_char,
        state: *mut c_void,
        zalloc: *mut c_void,
        zfree: *mut c_void,
        opaque: *mut c_void,
        data_type: c_int,
        adler: c_ulong,
        reserved: c_ulong,
    }

    const _: () = assert!(size_of::<ZStream>() == 112);

    type ZlibVersionFn = unsafe extern "C" fn() -> *const c_char;
    type DeflateInit2Fn = unsafe extern "C" fn(
        *mut ZStream,
        c_int,
        c_int,
        c_int,
        c_int,
        c_int,
        *const c_char,
        c_int,
    ) -> c_int;
    type DeflateBoundFn = unsafe extern "C" fn(*mut ZStream, c_ulong) -> c_ulong;
    type DeflateFn = unsafe extern "C" fn(*mut ZStream, c_int) -> c_int;
    type DeflateEndFn = unsafe extern "C" fn(*mut ZStream) -> c_int;
    type InflateInit2Fn = unsafe extern "C" fn(*mut ZStream, c_int, *const c_char, c_int) -> c_int;
    type InflateFn = unsafe extern "C" fn(*mut ZStream, c_int) -> c_int;
    type InflateEndFn = unsafe extern "C" fn(*mut ZStream) -> c_int;

    struct ZstdApi {
        bound: ZstdBoundFn,
        compress: ZstdCompressFn,
        is_error: ZstdIsErrorFn,
        create_dstream: ZstdCreateDStreamFn,
        free_dstream: ZstdFreeDStreamFn,
        decompress_stream: ZstdDecompressStreamFn,
    }

    struct BrotliApi {
        bound: BrotliBoundFn,
        compress: BrotliCompressFn,
    }

    struct BrotliDecApi {
        create: BrotliDecCreateFn,
        destroy: BrotliDecDestroyFn,
        decompress_stream: BrotliDecStreamFn,
    }

    struct GzipApi {
        version: ZlibVersionFn,
        init2: DeflateInit2Fn,
        bound: DeflateBoundFn,
        deflate: DeflateFn,
        end: DeflateEndFn,
        inflate_init2: InflateInit2Fn,
        inflate: InflateFn,
        inflate_end: InflateEndFn,
    }

    struct LoadedLibs {
        zstd: Option<ZstdApi>,
        brotli: Option<BrotliApi>,
        brotli_dec: Option<BrotliDecApi>,
        gzip: Option<GzipApi>,
    }

    unsafe impl Send for LoadedLibs {}
    unsafe impl Sync for LoadedLibs {}

    static LIBS: OnceLock<LoadedLibs> = OnceLock::new();

    fn libs() -> &'static LoadedLibs {
        LIBS.get_or_init(|| unsafe {
            let zstd = load_zstd();
            let brotli = load_brotli();
            let brotli_dec = load_brotli_dec();
            let gzip = load_gzip();
            LoadedLibs {
                zstd,
                brotli,
                brotli_dec,
                gzip,
            }
        })
    }

    unsafe fn open_lib(names: &[&[u8]]) -> *mut c_void {
        for name in names {
            let h = dlopen(name.as_ptr().cast(), RTLD_FLAGS);
            if !h.is_null() {
                return h;
            }
        }
        ptr::null_mut()
    }

    unsafe fn load_sym(handle: *mut c_void, sym: &[u8]) -> Option<*mut c_void> {
        let p = dlsym(handle, sym.as_ptr().cast());
        if p.is_null() {
            None
        } else {
            Some(p)
        }
    }

    unsafe fn load_zstd() -> Option<ZstdApi> {
        #[cfg(target_os = "linux")]
        let names: &[&[u8]] = &[b"libzstd.so.1\0", b"libzstd.so\0"];
        #[cfg(target_os = "macos")]
        let names: &[&[u8]] = &[
            b"/opt/homebrew/lib/libzstd.1.dylib\0",
            b"/usr/local/lib/libzstd.1.dylib\0",
            b"libzstd.1.dylib\0",
        ];
        let h = open_lib(names);
        if h.is_null() {
            return None;
        }
        Some(ZstdApi {
            bound: transmute::<*mut c_void, ZstdBoundFn>(load_sym(h, b"ZSTD_compressBound\0")?),
            compress: transmute::<*mut c_void, ZstdCompressFn>(load_sym(h, b"ZSTD_compress\0")?),
            is_error: transmute::<*mut c_void, ZstdIsErrorFn>(load_sym(h, b"ZSTD_isError\0")?),
            create_dstream: transmute::<*mut c_void, ZstdCreateDStreamFn>(load_sym(
                h,
                b"ZSTD_createDStream\0",
            )?),
            free_dstream: transmute::<*mut c_void, ZstdFreeDStreamFn>(load_sym(
                h,
                b"ZSTD_freeDStream\0",
            )?),
            decompress_stream: transmute::<*mut c_void, ZstdDecompressStreamFn>(load_sym(
                h,
                b"ZSTD_decompressStream\0",
            )?),
        })
    }

    unsafe fn load_brotli() -> Option<BrotliApi> {
        #[cfg(target_os = "linux")]
        let names: &[&[u8]] = &[b"libbrotlienc.so.1\0", b"libbrotlienc.so\0"];
        #[cfg(target_os = "macos")]
        let names: &[&[u8]] = &[
            b"/opt/homebrew/lib/libbrotlienc.1.dylib\0",
            b"/usr/local/lib/libbrotlienc.1.dylib\0",
            b"libbrotlienc.1.dylib\0",
        ];
        let h = open_lib(names);
        if h.is_null() {
            return None;
        }
        Some(BrotliApi {
            bound: transmute::<*mut c_void, BrotliBoundFn>(load_sym(
                h,
                b"BrotliEncoderMaxCompressedSize\0",
            )?),
            compress: transmute::<*mut c_void, BrotliCompressFn>(load_sym(
                h,
                b"BrotliEncoderCompress\0",
            )?),
        })
    }

    unsafe fn load_brotli_dec() -> Option<BrotliDecApi> {
        #[cfg(target_os = "linux")]
        let names: &[&[u8]] = &[b"libbrotlidec.so.1\0", b"libbrotlidec.so\0"];
        #[cfg(target_os = "macos")]
        let names: &[&[u8]] = &[
            b"/opt/homebrew/lib/libbrotlidec.1.dylib\0",
            b"/usr/local/lib/libbrotlidec.1.dylib\0",
            b"libbrotlidec.1.dylib\0",
        ];
        let h = open_lib(names);
        if h.is_null() {
            return None;
        }
        Some(BrotliDecApi {
            create: transmute::<*mut c_void, BrotliDecCreateFn>(load_sym(
                h,
                b"BrotliDecoderCreateInstance\0",
            )?),
            destroy: transmute::<*mut c_void, BrotliDecDestroyFn>(load_sym(
                h,
                b"BrotliDecoderDestroyInstance\0",
            )?),
            decompress_stream: transmute::<*mut c_void, BrotliDecStreamFn>(load_sym(
                h,
                b"BrotliDecoderDecompressStream\0",
            )?),
        })
    }

    unsafe fn load_gzip() -> Option<GzipApi> {
        #[cfg(target_os = "linux")]
        let names: &[&[u8]] = &[b"libz.so.1\0", b"libz.so\0"];
        #[cfg(target_os = "macos")]
        let names: &[&[u8]] = &[b"/usr/lib/libz.1.dylib\0", b"libz.1.dylib\0"];
        let h = open_lib(names);
        if h.is_null() {
            return None;
        }
        Some(GzipApi {
            version: transmute::<*mut c_void, ZlibVersionFn>(load_sym(h, b"zlibVersion\0")?),
            init2: transmute::<*mut c_void, DeflateInit2Fn>(load_sym(h, b"deflateInit2_\0")?),
            bound: transmute::<*mut c_void, DeflateBoundFn>(load_sym(h, b"deflateBound\0")?),
            deflate: transmute::<*mut c_void, DeflateFn>(load_sym(h, b"deflate\0")?),
            end: transmute::<*mut c_void, DeflateEndFn>(load_sym(h, b"deflateEnd\0")?),
            inflate_init2: transmute::<*mut c_void, InflateInit2Fn>(load_sym(
                h,
                b"inflateInit2_\0",
            )?),
            inflate: transmute::<*mut c_void, InflateFn>(load_sym(h, b"inflate\0")?),
            inflate_end: transmute::<*mut c_void, InflateEndFn>(load_sym(h, b"inflateEnd\0")?),
        })
    }

    pub fn available() -> Vec<Encoding> {
        let l = libs();
        let mut out = Vec::with_capacity(3);
        if l.zstd.is_some() {
            out.push(Encoding::Zstd);
        }
        if l.brotli.is_some() {
            out.push(Encoding::Brotli);
        }
        if l.gzip.is_some() {
            out.push(Encoding::Gzip);
        }
        out
    }

    pub fn compress(
        enc: Encoding,
        input: &[u8],
        zstd_level: i32,
        brotli_quality: i32,
        gzip_level: i32,
    ) -> Option<Vec<u8>> {
        let l = libs();
        match enc {
            Encoding::Zstd => {
                let api = l.zstd.as_ref()?;
                unsafe {
                    let cap = (api.bound)(input.len());
                    let mut out = vec![0u8; cap];
                    let n = (api.compress)(
                        out.as_mut_ptr().cast(),
                        cap,
                        input.as_ptr().cast(),
                        input.len(),
                        zstd_level,
                    );
                    if (api.is_error)(n) != 0 {
                        return None;
                    }
                    out.truncate(n);
                    Some(out)
                }
            }
            Encoding::Brotli => {
                let api = l.brotli.as_ref()?;
                unsafe {
                    let cap = (api.bound)(input.len()).max(64) + 64;
                    let mut out = vec![0u8; cap];
                    let mut out_len = cap;
                    // lgwin = 22, mode = 0 (generic).
                    let ok = (api.compress)(
                        brotli_quality,
                        22,
                        0,
                        input.len(),
                        input.as_ptr(),
                        &mut out_len,
                        out.as_mut_ptr(),
                    );
                    if ok == 0 {
                        return None;
                    }
                    out.truncate(out_len);
                    Some(out)
                }
            }
            Encoding::Gzip => {
                let api = l.gzip.as_ref()?;
                unsafe {
                    let mut strm: ZStream = zeroed();
                    let ver = (api.version)();
                    // Z_DEFLATED = 8, windowBits = 15 + 16 (gzip header), memLevel = 8, Z_DEFAULT_STRATEGY = 0.
                    if (api.init2)(
                        &mut strm,
                        gzip_level,
                        8,
                        31,
                        8,
                        0,
                        ver,
                        size_of::<ZStream>() as c_int,
                    ) != 0
                    {
                        return None;
                    }
                    let cap = (api.bound)(&mut strm, input.len() as c_ulong) as usize + 32;
                    let mut out = vec![0u8; cap];
                    strm.next_in = input.as_ptr();
                    strm.avail_in = input.len().min(u32::MAX as usize) as c_uint;
                    strm.next_out = out.as_mut_ptr();
                    strm.avail_out = cap.min(u32::MAX as usize) as c_uint;
                    // Z_FINISH = 4, Z_STREAM_END = 1.
                    let rc = (api.deflate)(&mut strm, 4);
                    let written = strm.total_out as usize;
                    (api.end)(&mut strm);
                    if rc != 1 {
                        return None;
                    }
                    out.truncate(written);
                    Some(out)
                }
            }
        }
    }

    pub fn decompress(enc: Encoding, input: &[u8], max_output_bytes: usize) -> Option<Vec<u8>> {
        let l = libs();
        match enc {
            Encoding::Gzip => {
                let api = l.gzip.as_ref()?;
                // windowBits = 15 + 32 = 47 accepts both gzip and zlib headers.
                inflate_zlib_stream(api, input, 47, max_output_bytes)
            }
            Encoding::Zstd => {
                let api = l.zstd.as_ref()?;
                unsafe {
                    let dstream = (api.create_dstream)();
                    if dstream.is_null() {
                        return None;
                    }
                    let mut in_buf = ZstdInBuffer {
                        src: input.as_ptr().cast(),
                        size: input.len(),
                        pos: 0,
                    };
                    let mut out = Vec::with_capacity(input.len().saturating_mul(2).min(64 * 1024));
                    let mut chunk = [0u8; 16 * 1024];
                    loop {
                        let mut out_buf = ZstdOutBuffer {
                            dst: chunk.as_mut_ptr().cast(),
                            size: chunk.len(),
                            pos: 0,
                        };
                        let rc = (api.decompress_stream)(dstream, &mut out_buf, &mut in_buf);
                        if (api.is_error)(rc) != 0 {
                            (api.free_dstream)(dstream);
                            return None;
                        }
                        if out_buf.pos > 0 {
                            if out.len() + out_buf.pos > max_output_bytes {
                                (api.free_dstream)(dstream);
                                return None;
                            }
                            out.extend_from_slice(&chunk[..out_buf.pos]);
                        }
                        if rc == 0 && in_buf.pos == in_buf.size {
                            (api.free_dstream)(dstream);
                            return Some(out);
                        }
                        if in_buf.pos == in_buf.size && out_buf.pos == 0 {
                            (api.free_dstream)(dstream);
                            return None;
                        }
                    }
                }
            }
            Encoding::Brotli => {
                let api = l.brotli_dec.as_ref()?;
                unsafe {
                    let state = (api.create)(ptr::null(), ptr::null(), ptr::null_mut());
                    if state.is_null() {
                        return None;
                    }
                    let mut avail_in = input.len();
                    let mut next_in = input.as_ptr();
                    let mut out = Vec::with_capacity(input.len().saturating_mul(2).min(64 * 1024));
                    let mut chunk = [0u8; 16 * 1024];
                    let mut total_out = 0usize;
                    loop {
                        let mut avail_out = chunk.len();
                        let mut next_out = chunk.as_mut_ptr();
                        // 0=ERROR, 1=SUCCESS, 2=NEEDS_MORE_INPUT, 3=NEEDS_MORE_OUTPUT
                        let rc = (api.decompress_stream)(
                            state,
                            &mut avail_in,
                            &mut next_in,
                            &mut avail_out,
                            &mut next_out,
                            &mut total_out,
                        );
                        let produced = chunk.len() - avail_out;
                        if produced > 0 {
                            if out.len() + produced > max_output_bytes {
                                (api.destroy)(state);
                                return None;
                            }
                            out.extend_from_slice(&chunk[..produced]);
                        }
                        match rc {
                            1 => {
                                (api.destroy)(state);
                                return Some(out);
                            }
                            3 => continue,
                            _ => {
                                (api.destroy)(state);
                                return None;
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn deflate_ws_payload(input: &[u8]) -> Option<Vec<u8>> {
        let api = libs().gzip.as_ref()?;
        unsafe {
            let mut strm: ZStream = zeroed();
            let ver = (api.version)();
            // Raw DEFLATE (windowBits = -15) for RFC 7692 permessage-deflate.
            if (api.init2)(
                &mut strm,
                6,
                8,
                -15,
                8,
                0,
                ver,
                size_of::<ZStream>() as c_int,
            ) != 0
            {
                return None;
            }
            let cap = (api.bound)(&mut strm, input.len() as c_ulong) as usize + 64;
            let mut out = vec![0u8; cap];
            strm.next_in = input.as_ptr();
            strm.avail_in = input.len().min(u32::MAX as usize) as c_uint;
            strm.next_out = out.as_mut_ptr();
            strm.avail_out = cap.min(u32::MAX as usize) as c_uint;
            // Z_SYNC_FLUSH = 2, Z_OK = 0.
            let rc = (api.deflate)(&mut strm, 2);
            let written = strm.total_out as usize;
            (api.end)(&mut strm);
            if rc != 0 || written < 4 {
                return None;
            }
            out.truncate(written);
            if out.ends_with(&[0x00, 0x00, 0xFF, 0xFF]) {
                out.truncate(out.len() - 4);
            }
            Some(out)
        }
    }

    pub fn inflate_ws_payload(input: &[u8], max_output_bytes: usize) -> Option<Vec<u8>> {
        let api = libs().gzip.as_ref()?;
        let mut with_tail = Vec::with_capacity(input.len() + 4);
        with_tail.extend_from_slice(input);
        with_tail.extend_from_slice(&[0x00, 0x00, 0xFF, 0xFF]);
        inflate_zlib_stream(api, &with_tail, -15, max_output_bytes)
    }

    fn inflate_zlib_stream(
        api: &GzipApi,
        input: &[u8],
        window_bits: c_int,
        max_output_bytes: usize,
    ) -> Option<Vec<u8>> {
        unsafe {
            let mut strm: ZStream = zeroed();
            let ver = (api.version)();
            if (api.inflate_init2)(&mut strm, window_bits, ver, size_of::<ZStream>() as c_int) != 0
            {
                return None;
            }
            strm.next_in = input.as_ptr();
            strm.avail_in = input.len().min(u32::MAX as usize) as c_uint;

            let mut out = Vec::with_capacity(input.len().saturating_mul(2).min(64 * 1024));
            let mut chunk = [0u8; 16 * 1024];
            loop {
                strm.next_out = chunk.as_mut_ptr();
                strm.avail_out = chunk.len() as c_uint;
                // Z_SYNC_FLUSH = 2; return codes: Z_OK = 0, Z_STREAM_END = 1, Z_BUF_ERROR = -5
                let rc = (api.inflate)(&mut strm, 2);
                let produced = chunk.len() - strm.avail_out as usize;
                if produced > 0 {
                    if out.len() + produced > max_output_bytes {
                        (api.inflate_end)(&mut strm);
                        return None;
                    }
                    out.extend_from_slice(&chunk[..produced]);
                }
                match rc {
                    1 => {
                        (api.inflate_end)(&mut strm);
                        return Some(out);
                    }
                    0 => {
                        if strm.avail_in == 0 && produced == 0 {
                            (api.inflate_end)(&mut strm);
                            return if window_bits < 0 { Some(out) } else { None };
                        }
                        if strm.avail_in == 0 && window_bits < 0 && strm.avail_out > 0 {
                            (api.inflate_end)(&mut strm);
                            return Some(out);
                        }
                    }
                    -5 if window_bits < 0 && strm.avail_in == 0 => {
                        (api.inflate_end)(&mut strm);
                        return Some(out);
                    }
                    _ => {
                        (api.inflate_end)(&mut strm);
                        return None;
                    }
                }
            }
        }
    }

    pub struct GzipStreamEncoder {
        strm: Box<ZStream>,
        api: &'static GzipApi,
        finished: bool,
    }

    // SAFETY: `strm` is heap-allocated and owned exclusively by this encoder instance.
    unsafe impl Send for GzipStreamEncoder {}

    impl GzipStreamEncoder {
        pub fn new(level: i32) -> Option<Self> {
            let api = libs().gzip.as_ref()?;
            let mut strm = Box::new(unsafe { zeroed::<ZStream>() });
            let ver = unsafe { (api.version)() };
            // Z_DEFLATED = 8, windowBits = 15 + 16 (gzip header/trailer), memLevel = 8, default strategy = 0.
            let rc = unsafe {
                (api.init2)(
                    &mut *strm,
                    level,
                    8,
                    31,
                    8,
                    0,
                    ver,
                    size_of::<ZStream>() as c_int,
                )
            };
            if rc != 0 {
                return None;
            }
            Some(Self {
                strm,
                api,
                finished: false,
            })
        }

        pub fn compress_chunk(&mut self, input: &[u8]) -> Vec<u8> {
            if self.finished || input.is_empty() {
                return Vec::new();
            }
            let mut out = Vec::with_capacity(input.len().min(32 * 1024) + 64);
            let mut scratch = [0u8; 8192];
            let mut offset = 0usize;
            while offset < input.len() {
                let take = (input.len() - offset).min(u32::MAX as usize);
                self.strm.next_in = input[offset..].as_ptr();
                self.strm.avail_in = take as c_uint;
                let flush = if offset + take == input.len() { 2 } else { 0 }; // Z_SYNC_FLUSH on final slice
                loop {
                    self.strm.next_out = scratch.as_mut_ptr();
                    self.strm.avail_out = scratch.len() as c_uint;
                    let rc = unsafe { (self.api.deflate)(&mut *self.strm, flush) };
                    let produced = scratch.len() - self.strm.avail_out as usize;
                    if produced > 0 {
                        out.extend_from_slice(&scratch[..produced]);
                    }
                    if rc < 0 {
                        self.finished = true;
                        return out;
                    }
                    if self.strm.avail_in == 0 && self.strm.avail_out > 0 {
                        break;
                    }
                }
                offset += take;
            }
            out
        }

        pub fn finish(&mut self) -> Vec<u8> {
            if self.finished {
                return Vec::new();
            }
            self.finished = true;
            let mut out = Vec::with_capacity(64);
            let mut scratch = [0u8; 4096];
            self.strm.next_in = ptr::null();
            self.strm.avail_in = 0;
            loop {
                self.strm.next_out = scratch.as_mut_ptr();
                self.strm.avail_out = scratch.len() as c_uint;
                // Z_FINISH = 4, Z_STREAM_END = 1.
                let rc = unsafe { (self.api.deflate)(&mut *self.strm, 4) };
                let produced = scratch.len() - self.strm.avail_out as usize;
                if produced > 0 {
                    out.extend_from_slice(&scratch[..produced]);
                }
                if rc == 1 || rc < 0 || (produced == 0 && self.strm.avail_out > 0) {
                    break;
                }
            }
            out
        }
    }

    impl Drop for GzipStreamEncoder {
        fn drop(&mut self) {
            unsafe {
                (self.api.end)(&mut *self.strm);
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod backend {
    use super::Encoding;

    pub struct GzipStreamEncoder;

    impl GzipStreamEncoder {
        pub fn new(_level: i32) -> Option<Self> {
            None
        }
        pub fn compress_chunk(&mut self, _input: &[u8]) -> Vec<u8> {
            Vec::new()
        }
        pub fn finish(&mut self) -> Vec<u8> {
            Vec::new()
        }
    }

    pub fn available() -> Vec<Encoding> {
        Vec::new()
    }

    pub fn compress(_enc: Encoding, _input: &[u8], _z: i32, _b: i32, _g: i32) -> Option<Vec<u8>> {
        None
    }

    pub fn decompress(_enc: Encoding, _input: &[u8], _max: usize) -> Option<Vec<u8>> {
        None
    }

    pub fn deflate_ws_payload(_input: &[u8]) -> Option<Vec<u8>> {
        None
    }

    pub fn inflate_ws_payload(_input: &[u8], _max: usize) -> Option<Vec<u8>> {
        None
    }
}
