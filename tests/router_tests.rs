use ferro_http::__internal::protocol::http1::Http1Codec;
use ferro_http::__internal::protocol::{BodyDecode, Framing, HeadDecode, ProtocolCodec};
use ferro_http::config::Limits;
use ferro_http::http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use ferro_http::{Cors, Next, PanicRecovery, Router};

fn make_req(method: Method, target: &str) -> Request {
    Request::new(
        method,
        Uri::parse(target).unwrap(),
        Version::Http11,
        HeaderMap::new(),
    )
}

#[test]
fn radix_static_param_wildcard_priority_and_backtracking() {
    let mut r = Router::new();
    r.get("/", |_| Response::ok().text("root")).unwrap();
    r.get("/users/me", |_| Response::ok().text("static-me"))
        .unwrap();
    r.get("/users/metrics", |_| Response::ok().text("static-metrics"))
        .unwrap();
    r.get("/users/:id", |req| {
        Response::ok().text(format!("user:{}", req.param("id").unwrap()))
    })
    .unwrap();
    r.get("/users/:id/posts/:post_id", |req| {
        Response::ok().text(format!(
            "u={},p={}",
            req.param("id").unwrap(),
            req.param("post_id").unwrap()
        ))
    })
    .unwrap();
    r.get("/users/*rest", |req| {
        Response::ok().text(format!("wild:{}", req.param("rest").unwrap()))
    })
    .unwrap();

    let body_of = |res: Response| match res.into_parts().3 {
        ferro_http::Body::Bytes(b) => String::from_utf8(b).unwrap(),
        ferro_http::Body::Static(b) => String::from_utf8(b.to_vec()).unwrap(),
        _ => String::new(),
    };

    assert_eq!(
        body_of(r.handle_in_memory(make_req(Method::Get, "/"))),
        "root"
    );
    assert_eq!(
        body_of(r.handle_in_memory(make_req(Method::Get, "/users/me"))),
        "static-me"
    );
    assert_eq!(
        body_of(r.handle_in_memory(make_req(Method::Get, "/users/metrics"))),
        "static-metrics"
    );
    assert_eq!(
        body_of(r.handle_in_memory(make_req(Method::Get, "/users/42"))),
        "user:42"
    );
    assert_eq!(
        body_of(r.handle_in_memory(make_req(Method::Get, "/users/42/posts/99"))),
        "u=42,p=99"
    );
    // Backtracks past `/users/me` static prefix & `/users/:id` param to `/users/*rest`.
    assert_eq!(
        body_of(r.handle_in_memory(make_req(Method::Get, "/users/me/unknown/deep"))),
        "wild:me/unknown/deep"
    );
}

#[test]
fn radix_detects_conflicts() {
    let mut r = Router::new();
    r.get("/items/:id", |_| Response::ok()).unwrap();
    assert!(r.get("/items/:id", |_| Response::ok()).is_err());
    assert!(r.get("/items/:other/details", |_| Response::ok()).is_err());
    assert!(r.get("/bad/*mid/tail", |_| Response::ok()).is_err());
}

#[test]
fn methods_nest_middleware_and_recovery() {
    let mut sub = Router::new();
    sub.post("/echo", |req| {
        let trace = req
            .extensions()
            .get::<String>()
            .cloned()
            .unwrap_or_default();
        Response::created()
            .header("X-Trace", trace)
            .text(String::from_utf8_lossy(req.body_bytes()).into_owned())
    })
    .unwrap();
    sub.get("/panic", |_req| -> Response { panic!("boom") })
        .unwrap();
    sub.route(Method::Custom("PURGE".into()), "/cache", |_| {
        Response::no_content()
    })
    .unwrap();

    let mut r = Router::new();
    r.use_middleware(PanicRecovery);
    r.use_middleware(Cors::permissive());
    r.use_middleware(|mut req: Request, next: Next<'_>| {
        req.extensions_mut().insert("trace-123".to_owned());
        next.run(req).header("X-MW", "ok")
    });
    r.nest("/api/v1", sub).unwrap();

    let mut post_req = make_req(Method::Post, "/api/v1/echo");
    post_req.set_body(b"hello".to_vec());
    let res = r.handle_in_memory(post_req);
    assert_eq!(res.status_code(), StatusCode::CREATED);
    assert_eq!(res.headers().get("x-trace"), Some("trace-123"));
    assert_eq!(res.headers().get("x-mw"), Some("ok"));
    assert_eq!(res.headers().get("access-control-allow-origin"), Some("*"));

    // Panic in route returns 500 instead of crashing.
    let panic_res = r.handle_in_memory(make_req(Method::Get, "/api/v1/panic"));
    assert_eq!(panic_res.status_code(), StatusCode::INTERNAL_SERVER_ERROR);

    // Custom HTTP method works.
    let purge_res = r.handle_in_memory(make_req(Method::Custom("PURGE".into()), "/api/v1/cache"));
    assert_eq!(purge_res.status_code(), StatusCode::NO_CONTENT);

    // Wrong method returns 405 + Allow.
    let wrong = r.handle_in_memory(make_req(Method::Delete, "/api/v1/echo"));
    assert_eq!(wrong.status_code(), StatusCode::METHOD_NOT_ALLOWED);
    let allow = wrong.headers().get("allow").unwrap();
    assert!(allow.contains("POST") && allow.contains("OPTIONS"));

    // OPTIONS * lists methods across entire router.
    let opt = r.handle_in_memory(make_req(Method::Options, "*"));
    assert_eq!(opt.status_code(), StatusCode::NO_CONTENT);
    assert!(opt.headers().get("allow").unwrap().contains("PURGE"));
}

#[test]
fn http1_parser_and_chunked_decoder() {
    let mut codec = Http1Codec::new(Limits::default());
    let raw = b"POST /upload?x=1&y=two%20words HTTP/1.1\r\nHost: example.com:8080\r\nTransfer-Encoding: chunked\r\n\r\n";
    let head = match codec.decode_head(raw) {
        HeadDecode::Complete { head, consumed } => {
            assert_eq!(consumed, raw.len());
            head
        }
        _ => panic!("expected complete head"),
    };
    assert_eq!(head.method, Method::Post);
    assert_eq!(head.framing, Framing::Chunked);

    codec.begin_body(head.framing, None);
    let mut body = Vec::new();
    let wire_body = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Checksum: abc123\r\n\r\n";
    // Feed byte-by-byte to stress incremental state machine.
    let mut pos = 0;
    let mut final_trailers = None;
    for end in 1..=wire_body.len() {
        match codec.decode_body(&wire_body[pos..end], &mut body) {
            BodyDecode::NeedMore { consumed } => pos += consumed,
            BodyDecode::Complete { consumed, trailers } => {
                pos += consumed;
                final_trailers = Some(trailers);
                break;
            }
            BodyDecode::Error { status, .. } => panic!("unexpected chunk error: {status}"),
        }
    }
    assert_eq!(pos, wire_body.len());
    assert_eq!(body, b"hello world");
    let trailers = final_trailers.expect("expected completion");
    assert_eq!(trailers.get("x-checksum"), Some("abc123"));

    let req = codec.build_request(head, body, trailers).unwrap();
    assert_eq!(req.query_param("y").as_deref(), Some("two words"));
    assert_eq!(req.trailers().get("x-checksum"), Some("abc123"));
}

#[test]
fn cookies_forwarded_ip_and_accept_encoding_qvalues() {
    use ferro_http::{negotiate_encoding, Encoding, SameSite, SetCookie};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    let mut headers = HeaderMap::new();
    headers.append("Cookie", "sid=abc123; theme=\"dark\"");
    headers.append("Forwarded", "for=\"[2001:db8::1]:4711\";proto=https");
    headers.append("X-Forwarded-For", "198.51.100.5, 10.0.0.1");

    let mut req = Request::new(
        Method::Get,
        Uri::parse("/").unwrap(),
        Version::Http11,
        headers,
    );
    req.set_remote_addr(Some(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        5555,
    )));

    assert_eq!(req.cookie("sid"), Some("abc123"));
    assert_eq!(req.cookie("theme"), Some("dark"));
    assert_eq!(
        req.client_ip(false),
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
    );
    assert_eq!(
        req.client_ip(true),
        Some(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()))
    );

    let sc = SetCookie::new("sid", "xyz")
        .path("/")
        .max_age(3600)
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax);
    assert_eq!(
        sc.to_header_value(),
        "sid=xyz; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Lax"
    );

    let avail = [Encoding::Zstd, Encoding::Brotli, Encoding::Gzip];
    assert_eq!(
        negotiate_encoding("gzip, deflate, br, zstd", &avail),
        Some(Encoding::Zstd)
    );
    assert_eq!(
        negotiate_encoding("zstd;q=0, br;q=0.5, gzip;q=0.9", &avail),
        Some(Encoding::Gzip)
    );
    assert_eq!(
        negotiate_encoding("zstd;q=0, br;q=0, *;q=0.2", &avail),
        Some(Encoding::Gzip)
    );
    assert_eq!(negotiate_encoding("identity, *;q=0", &avail), None);
}

#[test]
fn websocket_rfc6455_sha1_handshake_and_frame_codec() {
    use ferro_http::__internal::protocol::ws::frame::{
        apply_mask_in_place, encode_frame, WsDecodeResult, WsDecoder, WsEvent, OP_CONT, OP_PING,
        OP_TEXT,
    };
    use ferro_http::__internal::protocol::ws::handshake::{
        compute_accept_key, is_valid_websocket_key, sha1, validate_upgrade,
    };
    use ferro_http::tls::encode_alpn_wire;

    // FIPS 180-4 SHA-1 vector ("abc") and RFC 6455 §1.3 canonical handshake vector.
    assert_eq!(
        sha1(b"abc"),
        [
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
            0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d,
        ]
    );
    assert_eq!(
        compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    assert!(is_valid_websocket_key("dGhlIHNhbXBsZSBub25jZQ=="));
    assert!(!is_valid_websocket_key("short=="));
    assert!(!is_valid_websocket_key("dGhlIHNhbXBsZSBub25jZR==")); // low 4 padding bits non-zero

    // ALPN wire encoding (RFC 7301).
    let alpn = encode_alpn_wire(&["h2".into(), "http/1.1".into()]).unwrap();
    assert_eq!(alpn, b"\x02h2\x08http/1.1");
    assert!(encode_alpn_wire(&["".into()]).is_none());

    // RFC 6455 upgrade validation.
    let mut headers = HeaderMap::new();
    headers.append("Host", "example.com");
    headers.append("Upgrade", "websocket");
    headers.append("Connection", "keep-alive, Upgrade");
    headers.append("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==");
    headers.append("Sec-WebSocket-Version", "13");
    headers.append("Sec-WebSocket-Protocol", "chat, superchat");
    let req = Request::new(
        Method::Get,
        Uri::parse("/ws").unwrap(),
        Version::Http11,
        headers,
    );
    let info = validate_upgrade(&req).ok().expect("valid RFC 6455 upgrade");
    assert_eq!(info.accept_key, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert_eq!(info.protocols, vec!["chat", "superchat"]);

    // Fragmented UTF-8 text frame with interleaved Ping control frame.
    let make_client_frame = |fin: bool, opcode: u8, payload: &[u8], mask: [u8; 4]| -> Vec<u8> {
        let mut out = Vec::new();
        out.push((if fin { 0x80 } else { 0 }) | opcode);
        out.push(0x80 | (payload.len() as u8));
        out.extend_from_slice(&mask);
        let mut masked = payload.to_vec();
        apply_mask_in_place(&mut masked, mask);
        out.extend_from_slice(&masked);
        out
    };

    let mut wire = Vec::new();
    wire.extend_from_slice(&make_client_frame(false, OP_TEXT, b"Hel", [1, 2, 3, 4]));
    wire.extend_from_slice(&make_client_frame(true, OP_PING, b"hb", [5, 6, 7, 8]));
    wire.extend_from_slice(&make_client_frame(
        true,
        OP_CONT,
        "lo 🌍".as_bytes(),
        [9, 10, 11, 12],
    ));

    let mut dec = WsDecoder::new(1024);
    let mut pos = 0;
    let c1 = match dec.decode(&wire[pos..]) {
        WsDecodeResult::FragmentConsumed(n) => n,
        other => panic!("expected FragmentConsumed, got {other:?}"),
    };
    pos += c1;
    let c2 = match dec.decode(&wire[pos..]) {
        WsDecodeResult::Event {
            event: WsEvent::Ping(p),
            consumed,
        } => {
            assert_eq!(p, b"hb");
            consumed
        }
        other => panic!("expected interleaved Ping, got {other:?}"),
    };
    pos += c2;
    let c3 = match dec.decode(&wire[pos..]) {
        WsDecodeResult::Event {
            event: WsEvent::Text(t),
            consumed,
        } => {
            assert_eq!(t, "Hello 🌍");
            consumed
        }
        other => panic!("expected completed fragmented Text, got {other:?}"),
    };
    assert_eq!(pos + c3, wire.len());

    // Server frame encoding must be unmasked.
    let mut enc = Vec::new();
    encode_frame(OP_TEXT, b"ok", &mut enc);
    assert_eq!(enc, vec![0x81, 0x02, b'o', b'k']);
}

#[test]
fn hpack_rfc7541_vectors_and_huffman_strictness() {
    use ferro_http::__internal::protocol::h2::hpack::{
        huffman, HpackDecoder, HpackEncoder, HpackError,
    };

    // Every byte 0x00..=0xFF round-trips through canonical Huffman codec.
    let all_bytes: Vec<u8> = (0u8..=255).collect();
    let mut encoded = Vec::new();
    huffman::encode(&all_bytes, &mut encoded);
    assert_eq!(encoded.len(), huffman::encoded_len(&all_bytes));
    let mut decoded = Vec::new();
    huffman::decode(&encoded, &mut decoded).expect("valid huffman");
    assert_eq!(decoded, all_bytes);

    // RFC 7541 §5.2: padding > 7 bits (extra 0xFF) or non-1 padding or EOS must fail.
    let mut over_padded = Vec::new();
    huffman::encode(b"a", &mut over_padded); // 5 bits -> 1 byte (0x1f with 3 pad bits)
    over_padded.push(0xFF); // 11 pad bits -> MUST reject!
    assert!(huffman::decode(&over_padded, &mut Vec::new()).is_err());
    assert!(huffman::decode(&[0x18], &mut Vec::new()).is_err()); // 'a' (00011) + 000 non-1 pad
    assert!(huffman::decode(&[0xFF, 0xFF, 0xFF, 0xFF], &mut Vec::new()).is_err()); // EOS

    // RFC 7541 Appendix C.4.1 official wire vector (Huffman-encoded GET / http www.example.com).
    let c41: &[u8] = &[
        0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90,
        0xf4, 0xff,
    ];
    let mut dec = HpackDecoder::new(4096);
    let hdrs = dec.decode(c41, 16_384, 100).unwrap();
    assert_eq!(
        hdrs,
        vec![
            (b":method".to_vec(), b"GET".to_vec()),
            (b":scheme".to_vec(), b"http".to_vec()),
            (b":path".to_vec(), b"/".to_vec()),
            (b":authority".to_vec(), b"www.example.com".to_vec()),
        ]
    );

    // RFC 7541 Appendix C.4.2 uses dynamic table index 62 for `:authority: www.example.com`.
    let c42: &[u8] = &[
        0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf,
    ];
    let hdrs2 = dec.decode(c42, 16_384, 100).unwrap();
    assert_eq!(
        hdrs2[3],
        (b":authority".to_vec(), b"www.example.com".to_vec())
    );
    assert_eq!(hdrs2[4], (b"cache-control".to_vec(), b"no-cache".to_vec()));

    // Dynamic table size update after a header field MUST be rejected (RFC 7541 §4.2).
    assert_eq!(
        dec.decode(&[0x82, 0x20], 16_384, 100),
        Err(HpackError::CompressionError)
    );

    // Encoder round-trip with status + lowercase headers.
    let mut enc = HpackEncoder::new(4096);
    let mut block = Vec::new();
    enc.begin_block(&mut block);
    enc.encode_status(200, &mut block);
    enc.encode_header("Content-Type", "application/json", &mut block);
    enc.encode_header("X-Custom", "hello-h2", &mut block);
    let mut dec2 = HpackDecoder::new(4096);
    let out = dec2.decode(&block, 16_384, 100).unwrap();
    assert_eq!(
        out,
        vec![
            (b":status".to_vec(), b"200".to_vec()),
            (b"content-type".to_vec(), b"application/json".to_vec()),
            (b"x-custom".to_vec(), b"hello-h2".to_vec()),
        ]
    );
}

#[test]
fn async_handlers_middlewares_channels_and_sse_encoding() {
    use ferro_http::{async_channel, sleep, spawn_blocking, yield_now, SseEvent};
    use std::time::Duration;

    // WHATWG SSE formatting: multi-line data, CRLF normalization, header injection stripping, comments.
    let ev = SseEvent::data("line1\r\nline2\nline3")
        .event("update\r\ninjected")
        .id("42\0\n")
        .retry(1500);
    assert_eq!(
        String::from_utf8(ev.encode()).unwrap(),
        "event: updateinjected\nid: 42\nretry: 1500\ndata: line1\ndata: line2\ndata: line3\n\n"
    );
    assert_eq!(
        String::from_utf8(SseEvent::comment("keep-alive").encode()).unwrap(),
        ": keep-alive\n\n"
    );

    // Async router + native async Cors (outer so 500s still carry CORS headers), PanicRecovery, and custom async middleware.
    let mut r = Router::new();
    r.use_middleware(Cors::permissive());
    r.use_middleware(PanicRecovery);
    r.use_async_middleware(|mut req, next| async move {
        req.extensions_mut().insert("async-mw".to_owned());
        yield_now().await;
        next.run(req).await.header("X-Async-Mw", "yes")
    });

    r.get_async("/work/:id", |req| async move {
        let id = req.param("id").unwrap().to_owned();
        let tag = req
            .extensions()
            .get::<String>()
            .cloned()
            .unwrap_or_default();
        let (tx, rx) = async_channel::<String>(2);
        let prod = spawn_blocking(move || {
            let _ = tx.try_send(format!("job-{id}"));
            7 * 6
        });
        sleep(Duration::from_millis(5)).await;
        let msg = rx.recv().await.unwrap();
        let ans = prod.await.unwrap();
        Response::ok().text(format!("{tag}:{msg}:{ans}"))
    })
    .unwrap();

    r.get_async::<_, _, Response>("/async-panic", |_req| async move {
        yield_now().await;
        panic!("boom after await");
    })
    .unwrap();

    let res = r.handle_in_memory(make_req(Method::Get, "/work/9"));
    assert_eq!(res.status_code(), StatusCode::OK);
    assert_eq!(res.headers().get("access-control-allow-origin"), Some("*"));
    assert_eq!(res.headers().get("x-async-mw"), Some("yes"));
    let body = match res.into_parts().3 {
        ferro_http::Body::Bytes(b) => String::from_utf8(b).unwrap(),
        _ => panic!("expected bytes body"),
    };
    assert_eq!(body, "async-mw:job-9:42");

    // Panic after an `.await` boundary is still caught by PanicRecovery -> 500!
    let panic_res = r.handle_in_memory(make_req(Method::Get, "/async-panic"));
    assert_eq!(panic_res.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        panic_res.headers().get("access-control-allow-origin"),
        Some("*")
    );
}

#[test]
fn json_rfc8259_form_and_multipart_parsers() {
    use ferro_http::http::JsonValue;

    // RFC 8259 JSON parsing: nested objects, arrays, escapes, UTF-16 surrogate pairs (emoji).
    let raw = r#"{"ok":true,"count":42,"pi":3.14159,"empty":null,"emoji":"\uD83D\uDE80","esc":"a\"b\\c\nd\u0001","arr":[1,"two",false]}"#;
    let parsed = JsonValue::parse(raw).expect("valid JSON");
    assert_eq!(parsed.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(parsed.get("count").and_then(JsonValue::as_i64), Some(42));
    assert_eq!(parsed.get("emoji").and_then(JsonValue::as_str), Some("🚀"));
    assert_eq!(
        parsed.get("esc").and_then(JsonValue::as_str),
        Some("a\"b\\c\nd\x01")
    );
    assert_eq!(
        parsed
            .get("arr")
            .and_then(|a| a.get_index(1))
            .and_then(JsonValue::as_str),
        Some("two")
    );
    assert!(parsed.get("empty").is_some_and(JsonValue::is_null));

    // Roundtrip serialization via builder.
    let built = JsonValue::object()
        .field("service", "ferro")
        .field("port", 8080)
        .field("tls", true)
        .field("note", None::<String>)
        .build();
    let roundtrip = JsonValue::parse(&built.to_json_string()).unwrap();
    assert_eq!(built, roundtrip);
    assert_eq!(
        built.to_json_string(),
        r#"{"service":"ferro","port":8080,"tls":true,"note":null}"#
    );

    // Strict rejections: leading zero, trailing comma, lone surrogate, raw control char, deep nesting.
    assert!(JsonValue::parse("01").is_err());
    assert!(JsonValue::parse("[1,2,]").is_err());
    assert!(JsonValue::parse(r#""\uD83D""#).is_err());
    assert!(JsonValue::parse("\"a\nb\"").is_err());
    assert!(JsonValue::parse("true trailing").is_err());
    let deep = format!("{}{}", "[".repeat(140), "]".repeat(140));
    assert!(JsonValue::parse(&deep).is_err());

    // Form URL-encoded body parsing on Request.
    let mut form_req = make_req(Method::Post, "/submit");
    form_req.set_body(b"name=Ada+Lovelace&lang=Rust%202026&flag".to_vec());
    assert_eq!(form_req.form_param("name").as_deref(), Some("Ada Lovelace"));
    assert_eq!(form_req.form_param("lang").as_deref(), Some("Rust 2026"));
    assert_eq!(form_req.form_param("flag").as_deref(), Some(""));
    assert_eq!(form_req.form().len(), 3);

    // Multipart/form-data (RFC 7578) with text field, binary file, and UTF-8 filename*.
    let mut mp_headers = HeaderMap::new();
    mp_headers.append(
        "Content-Type",
        "multipart/form-data; boundary=\"----FerroBoundary123\"",
    );
    let mut mp_body = Vec::new();
    mp_body.extend_from_slice(
        b"preamble ignored\r\n------FerroBoundary123\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello world\r\n",
    );
    mp_body.extend_from_slice(
        b"------FerroBoundary123\r\nContent-Disposition: form-data; name=\"file\"; filename=\"fallback.bin\"; filename*=UTF-8''report%20%F0%9F%93%84.bin\r\nContent-Type: application/octet-stream\r\n\r\n",
    );
    mp_body.extend_from_slice(&[0x00, 0x01, 0xFE, 0xFF, b'\r', b'\n', b'-', b'-']);
    mp_body.extend_from_slice(b"\r\n------FerroBoundary123--\r\nepilogue");
    let mut mp_req = Request::new(
        Method::Post,
        Uri::parse("/upload").unwrap(),
        Version::Http11,
        mp_headers,
    );
    mp_req.set_body(mp_body);
    let parts = mp_req.multipart().expect("valid multipart");
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0].name, "title");
    assert!(!parts[0].is_file());
    assert_eq!(parts[0].as_str().unwrap(), "hello world");
    assert_eq!(parts[1].name, "file");
    assert!(parts[1].is_file());
    assert_eq!(parts[1].filename.as_deref(), Some("report 📄.bin"));
    assert_eq!(
        parts[1].content_type.as_deref(),
        Some("application/octet-stream")
    );
    assert_eq!(
        parts[1].data,
        &[0x00, 0x01, 0xFE, 0xFF, b'\r', b'\n', b'-', b'-']
    );
}
