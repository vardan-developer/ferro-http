use ferro_http::__internal::protocol::http1::chunked::ChunkedDecoder;
use ferro_http::__internal::protocol::http1::parser::HeadParser;
use ferro_http::__internal::protocol::BodyDecode;
use ferro_http::config::Limits;
use ferro_http::handlers::negotiate_encoding;
use ferro_http::http::{parse_http_date, percent_decode, Method, Response, Uri};
use ferro_http::{Encoding, Router};

/// Deterministic xorshift64* PRNG for fast, reproducible adversarial fuzzing with zero deps.
struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next_u64() & 0xFF) as u8;
        }
    }
}

fn mutate_http_bytes(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut out = seed.to_vec();
    let ops = 1 + rng.gen_range(8);
    let interesting: &[u8] = &[
        b'\r', b'\n', b' ', b'\t', b':', b';', b',', b'%', b'/', b'?', b'#', b'*', b'0', b'9',
        b'f', b'F', b'-', b'.', b'[', b']', 0x00, 0x0b, 0x7f, 0xff,
    ];
    for _ in 0..ops {
        match rng.gen_range(4) {
            0 if !out.is_empty() => {
                let idx = rng.gen_range(out.len());
                out[idx] = interesting[rng.gen_range(interesting.len())];
            }
            1 if out.len() < 4096 => {
                let idx = rng.gen_range(out.len() + 1);
                let byte = interesting[rng.gen_range(interesting.len())];
                out.insert(idx, byte);
            }
            2 if !out.is_empty() => {
                let start = rng.gen_range(out.len());
                let end = (start + 1 + rng.gen_range(16)).min(out.len());
                out.drain(start..end);
            }
            _ if out.len() < 4096 => {
                let extra_len = 1 + rng.gen_range(32);
                let mut extra = vec![0u8; extra_len];
                rng.fill_bytes(&mut extra);
                out.extend_from_slice(&extra);
            }
            _ => {}
        }
    }
    out
}

#[test]
fn fuzz_http1_head_parser_30k_cases() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_BABE);
    let seeds: &[&[u8]] = &[
        b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
        b"POST /api/v1/items?a=1&b=%20 HTTP/1.1\r\nHost: [::1]:8080\r\nContent-Length: 10\r\nExpect: 100-continue\r\n\r\n",
        b"PUT http://example.com/a/b HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive, close\r\n\r\n",
        b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n",
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
    ];
    let limits = Limits {
        max_request_line: 256,
        max_header_bytes: 1024,
        max_header_count: 16,
        ..Default::default()
    };

    let mut parser = HeadParser::new(limits);
    for i in 0..30_000 {
        parser.reset();
        let data = if i % 3 == 0 {
            let len = rng.gen_range(512);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            let idx = rng.gen_range(seeds.len());
            mutate_http_bytes(&mut rng, seeds[idx])
        };

        // Also stress incremental split-chunk feeding.
        if i % 5 == 0 && data.len() > 2 {
            let cut = 1 + rng.gen_range(data.len() - 1);
            let _ = parser.parse(&data[..cut]);
            let _ = parser.parse(&data);
        } else {
            let _ = parser.parse(&data);
        }
    }
}

#[test]
fn fuzz_chunked_decoder_30k_cases() {
    let mut rng = Rng(0x1234_5678_9ABC_DEF0);
    let seeds: &[&[u8]] = &[
        b"5\r\nhello\r\n0\r\n\r\n",
        b"4;ext=val\r\nrust\r\n0\r\nX-Trailer: ok\r\n\r\n",
        b"ffffffffffffffff\r\nabc\r\n",
        b"0\r\n\r\n",
    ];

    let mut dec = ChunkedDecoder::new(4096);
    let mut out = Vec::new();
    for i in 0..30_000 {
        dec.reset();
        out.clear();
        let data = if i % 3 == 0 {
            let len = rng.gen_range(256);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            let idx = rng.gen_range(seeds.len());
            mutate_http_bytes(&mut rng, seeds[idx])
        };

        let mut pos = 0;
        let mut steps = 0;
        while pos <= data.len() && steps < 64 {
            steps += 1;
            let end = (pos + 1 + rng.gen_range(16)).min(data.len());
            match dec.decode(&data[pos..end], &mut out) {
                BodyDecode::NeedMore { consumed } => {
                    pos += consumed;
                    if end == data.len() {
                        break;
                    }
                }
                BodyDecode::Complete { .. } | BodyDecode::Error { .. } => break,
            }
        }
        assert!(out.len() <= 4096, "decoded body exceeded max_body_bytes!");
    }
}

#[test]
fn fuzz_uri_date_encoding_and_radix_40k_cases() {
    let mut rng = Rng(0xFEED_FACE_0123_4567);
    let mut router = Router::new();
    router.get("/", |_| Response::ok()).unwrap();
    router.get("/api/v1/users/:id", |_| Response::ok()).unwrap();
    router
        .get("/api/v1/users/:id/posts/:pid", |_| Response::ok())
        .unwrap();
    router.get("/static/*path", |_| Response::ok()).unwrap();
    let avail = [Encoding::Zstd, Encoding::Brotli, Encoding::Gzip];

    let mut buf = [0u8; 96];
    for _ in 0..40_000 {
        let len = rng.gen_range(buf.len());
        rng.fill_bytes(&mut buf[..len]);
        let s = String::from_utf8_lossy(&buf[..len]);
        let _ = Uri::parse(&s);
        let _ = percent_decode(&s, true);
        let _ = percent_decode(&s, false);
        let _ = parse_http_date(&s);
        let _ = negotiate_encoding(&s, &avail);
        if s.starts_with('/') {
            let req = ferro_http::Request::new(
                Method::Get,
                Uri::parse("/").unwrap(),
                ferro_http::Version::Http11,
                ferro_http::HeaderMap::new(),
            );
            let _ = router.resolve(&req);
        }
    }
}

#[test]
fn fuzz_websocket_frame_decoder_30k_cases() {
    use ferro_http::__internal::protocol::ws::frame::{WsDecodeResult, WsDecoder};

    let mut rng = Rng(0xA5A5_5A5A_1357_2468);
    let seeds: &[&[u8]] = &[
        &[
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ],
        &[0x88, 0x82, 0x01, 0x02, 0x03, 0x04, 0x02, 0xea],
        &[
            0x01, 0x82, 0x11, 0x22, 0x33, 0x44, 0x70, 0x43, 0x80, 0x82, 0x11, 0x22, 0x33, 0x44,
            0x72, 0x45,
        ],
        &[0x82, 0xfe, 0x00, 0x80, 0xaa, 0xbb, 0xcc, 0xdd],
        &[
            0x82, 0xff, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0, 0, 0, 0,
        ],
    ];

    for i in 0..30_000 {
        let mut dec = WsDecoder::new(2048);
        let data = if i % 3 == 0 {
            let len = rng.gen_range(256);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            let mut v = seeds[rng.gen_range(seeds.len())].to_vec();
            let ops = 1 + rng.gen_range(6);
            for _ in 0..ops {
                match rng.gen_range(3) {
                    0 if !v.is_empty() => {
                        let idx = rng.gen_range(v.len());
                        v[idx] = (rng.next_u64() & 0xFF) as u8;
                    }
                    1 if v.len() < 512 => {
                        let extra = 1 + rng.gen_range(32);
                        let start = v.len();
                        v.resize(start + extra, 0);
                        rng.fill_bytes(&mut v[start..]);
                    }
                    _ if !v.is_empty() => {
                        let cut = rng.gen_range(v.len());
                        v.truncate(cut);
                    }
                    _ => {}
                }
            }
            v
        };

        let mut pos = 0;
        let mut steps = 0;
        while pos < data.len() && steps < 64 {
            steps += 1;
            let end = (pos + 1 + rng.gen_range(24)).min(data.len());
            match dec.decode(&data[pos..end]) {
                WsDecodeResult::NeedMore => {
                    if end == data.len() {
                        break;
                    }
                }
                WsDecodeResult::FragmentConsumed(n) | WsDecodeResult::Event { consumed: n, .. } => {
                    assert!(n > 0);
                    pos += n;
                }
                WsDecodeResult::ProtocolError { .. } => break,
            }
        }
    }
}

#[test]
fn fuzz_hpack_and_h2_connection_30k_cases() {
    use ferro_http::__internal::protocol::h2::frame::CLIENT_PREFACE;
    use ferro_http::__internal::protocol::h2::hpack::HpackDecoder;
    use ferro_http::__internal::protocol::h2::H2Connection;

    let mut rng = Rng(0x2026_1205_CAFE_F00D);

    // 15k adversarial HPACK blocks.
    for _ in 0..15_000 {
        let mut dec = HpackDecoder::new(256);
        let len = rng.gen_range(128);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        let _ = dec.decode(&buf, 2048, 32);
    }

    // 15k adversarial HTTP/2 frame streams after client preface + valid empty SETTINGS.
    let valid_prefix: Vec<u8> = {
        let mut v = CLIENT_PREFACE.to_vec();
        // Empty SETTINGS frame (len=0, type=4, flags=0, stream=0).
        v.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
        v
    };

    for i in 0..15_000 {
        let mut h2 = H2Connection::new(Limits::default(), "fuzz".into(), None, false, None);
        let mut out = Vec::new();
        let mut wire = if i % 4 == 0 {
            let len = rng.gen_range(128);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            let mut v = valid_prefix.clone();
            let extra_len = rng.gen_range(192);
            let start = v.len();
            v.resize(start + extra_len, 0);
            rng.fill_bytes(&mut v[start..]);
            v
        };

        // Feed in random splits to exercise partial-frame buffering.
        let mut pos = 0;
        let mut steps = 0;
        while pos < wire.len() && steps < 32 {
            steps += 1;
            let end = (pos + 1 + rng.gen_range(32)).min(wire.len());
            let res = h2.feed(&wire[pos..end], &mut out);
            if res.close_after_flush {
                break;
            }
            if res.consumed == 0 && end == wire.len() {
                break;
            }
            pos += res.consumed;
            if res.consumed == 0 {
                // Keep accumulating tail slices cleanly.
                let tail = wire[pos..].to_vec();
                let res2 = h2.feed(&tail, &mut out);
                let _ = res2;
                break;
            }
        }
        wire.clear();
    }
}

#[test]
fn fuzz_json_and_multipart_30k_cases() {
    use ferro_http::http::multipart::parse_multipart;
    use ferro_http::http::JsonValue;

    let mut rng = Rng(0x55AA_33CC_9911_77EE);
    let json_seeds: &[&[u8]] = &[
        br#"{"a":[1,2,3],"b":"hello\n\uD83D\uDE00","c":null,"d":true}"#,
        br#"[-0.0, 1e-10, 9999999999999999999999999999999999999999999999]"#,
        br#"[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]"#,
        br#""\\\"\u0000\uD800\uDC00""#,
    ];

    for i in 0..15_000 {
        let data = if i % 3 == 0 {
            let len = rng.gen_range(256);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            let idx = rng.gen_range(json_seeds.len());
            mutate_http_bytes(&mut rng, json_seeds[idx])
        };
        if let Ok(val) = JsonValue::parse_bytes(&data) {
            let encoded = val.to_json_string();
            // Any value that parsed cleanly MUST re-parse cleanly.
            let _ = JsonValue::parse(&encoded).expect("serialized JSON must be valid");
        }
    }

    let mp_seed = b"--bnd\r\nContent-Disposition: form-data; name=\"k\"; filename=\"f\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--bnd--\r\n";
    for i in 0..15_000 {
        let body = if i % 3 == 0 {
            let len = rng.gen_range(256);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            mutate_http_bytes(&mut rng, mp_seed)
        };
        let ct = if i % 7 == 0 {
            "multipart/form-data; boundary=\"bnd\""
        } else {
            "multipart/form-data; boundary=bnd"
        };
        let _ = parse_multipart(ct, &body);
    }
}

#[test]
fn fuzz_ws_permessage_deflate_15k_cases() {
    use ferro_http::__internal::protocol::ws::frame::{
        encode_client_frame, WsDecoder, OP_BINARY, OP_TEXT,
    };
    use ferro_http::handlers::deflate_ws_payload;

    let mut rng = Rng(0x7692_DEAD_C0DE_BEEF);
    let valid_comp = deflate_ws_payload(
        b"hello permessage-deflate fuzzing world! "
            .repeat(8)
            .as_slice(),
    )
    .unwrap_or_default();
    let mut seed_frame = Vec::new();
    encode_client_frame(
        OP_TEXT,
        true,
        &valid_comp,
        [0xA1, 0xB2, 0xC3, 0xD4],
        &mut seed_frame,
    );

    for i in 0..15_000 {
        let mut dec = if i % 2 == 0 {
            WsDecoder::with_deflate(4096, true)
        } else {
            WsDecoder::new_client(4096, true)
        };
        let wire = if i % 4 == 0 {
            let len = rng.gen_range(256);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else if i % 4 == 1 {
            // Valid frame header with RSV1=1 and adversarial random compressed payload (zip-bomb/corrupt deflate defense).
            let plen = rng.gen_range(128);
            let mut payload = vec![0u8; plen];
            rng.fill_bytes(&mut payload);
            let mut out = Vec::new();
            let op = if i % 8 == 1 { OP_TEXT } else { OP_BINARY };
            encode_client_frame(op, true, &payload, [1, 2, 3, 4], &mut out);
            out
        } else {
            mutate_http_bytes(&mut rng, &seed_frame)
        };

        let mut pos = 0;
        let mut steps = 0;
        while pos < wire.len() && steps < 16 {
            steps += 1;
            let end = (pos + 1 + rng.gen_range(32)).min(wire.len());
            match dec.decode(&wire[pos..end]) {
                ferro_http::__internal::protocol::ws::frame::WsDecodeResult::FragmentConsumed(
                    n,
                )
                | ferro_http::__internal::protocol::ws::frame::WsDecodeResult::Event {
                    consumed: n,
                    ..
                } => {
                    pos += n.max(1);
                }
                _ => break,
            }
        }
    }
}

#[test]
fn fuzz_h3_qpack_and_frame_decoders_30k_cases() {
    use ferro_http::__internal::protocol::h3::frame::{parse_h3_frame, parse_h3_settings};
    use ferro_http::__internal::protocol::h3::qpack::{decode_qpack_block, encode_qpack_headers};
    use ferro_http::__internal::protocol::h3::{
        decode_h3_request_stream, decode_h3_response, encode_h3_request,
    };
    use ferro_http::http::HeaderMap;

    let mut rng = Rng(0x9114_9204_CAFE_1234);
    let mut seed_req = Vec::new();
    encode_h3_request(
        &Method::Post,
        "localhost:443",
        "/api/v3/test?x=1",
        &HeaderMap::new(),
        b"payload",
        &mut seed_req,
    );
    let mut seed_qpack = Vec::new();
    encode_qpack_headers(
        &[
            (b":method", b"GET"),
            (b":scheme", b"https"),
            (b":path", b"/index.html"),
            (b":authority", b"example.com"),
            (b"x-custom", b"value"),
        ],
        &mut seed_qpack,
    );

    for i in 0..15_000 {
        let block = if i % 3 == 0 {
            let len = rng.gen_range(192);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            mutate_http_bytes(&mut rng, &seed_qpack)
        };
        let _ = decode_qpack_block(&block, 4096, 64);
    }

    for i in 0..15_000 {
        let wire = if i % 3 == 0 {
            let len = rng.gen_range(256);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            mutate_http_bytes(&mut rng, &seed_req)
        };
        let _ = parse_h3_frame(&wire, 4096);
        let _ = parse_h3_settings(&wire);
        let _ = decode_h3_request_stream(&wire, None, None, 4096, 64, 8192);
        let _ = decode_h3_response(&wire, 4096, 64, 8192);
    }
}

#[test]
fn fuzz_qpack_dynamic_table_15k_cases() {
    use ferro_http::__internal::protocol::h3::qpack::{
        decode_qpack_block_with_table, encode_qpack_duplicate, encode_qpack_indexed_dynamic,
        encode_qpack_indexed_post_base, encode_qpack_insert_literal, encode_qpack_insert_name_ref,
        encode_qpack_prefix, encode_qpack_set_capacity, QpackDynamicTable,
    };

    let mut rng = Rng(0x9204_D7A4_F00D_8441);
    let mut seed_enc = Vec::new();
    encode_qpack_set_capacity(4096, &mut seed_enc);
    encode_qpack_insert_literal(b"x-dyn-key", b"hello-world", &mut seed_enc);
    encode_qpack_insert_name_ref(true, 1, b"/dynamic/path", &mut seed_enc);
    encode_qpack_duplicate(1, &mut seed_enc);

    let mut seed_blk = Vec::new();
    encode_qpack_prefix(3, 2, 4096 / 32, &mut seed_blk);
    encode_qpack_indexed_dynamic(0, &mut seed_blk);
    encode_qpack_indexed_post_base(0, &mut seed_blk);

    for i in 0..15_000 {
        let mut table = QpackDynamicTable::new(4096);
        let enc_wire = if i % 3 == 0 {
            let len = rng.gen_range(192);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            mutate_http_bytes(&mut rng, &seed_enc)
        };
        let _ = table.decode_encoder_stream(&enc_wire);

        let blk_wire = if i % 3 == 0 {
            let len = rng.gen_range(192);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            mutate_http_bytes(&mut rng, &seed_blk)
        };
        let _ = decode_qpack_block_with_table(&blk_wire, &table, 4096, 64);
    }
}

#[test]
fn fuzz_proxy_protocol_v1_v2_20k_cases() {
    use ferro_http::__internal::protocol::proxy_protocol::{
        encode_proxy_v1, encode_proxy_v2, parse_proxy_header, ProxyHeaderDecode,
    };
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    let mut rng = Rng(0x9001_AABB_CCDD_EEFF);
    let seed_v1_v4 = encode_proxy_v1(
        SocketAddr::from((Ipv4Addr::new(203, 0, 113, 42), 54321)),
        SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 443)),
    );
    let seed_v1_v6 = encode_proxy_v1(
        SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 12345)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 8443)),
    );
    let seed_v2_v4 = encode_proxy_v2(
        SocketAddr::from((Ipv4Addr::new(192, 0, 2, 7), 44444)),
        SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), 8080)),
    );
    let seed_v2_v6 = encode_proxy_v2(
        SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 2, 3, 4, 5), 60000)),
        SocketAddr::from((Ipv6Addr::LOCALHOST, 443)),
    );
    let seed_v2_local: &[u8] = &[
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x20, 0x00, 0x00,
        0x00,
    ];
    let seeds: &[&[u8]] = &[
        &seed_v1_v4,
        &seed_v1_v6,
        &seed_v2_v4,
        &seed_v2_v6,
        seed_v2_local,
        b"PROXY UNKNOWN\r\n",
    ];

    // Exact round-trip sanity check on all valid seeds first.
    for &seed in seeds {
        let mut with_tail = seed.to_vec();
        with_tail.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        match parse_proxy_header(&with_tail) {
            ProxyHeaderDecode::Complete { consumed, .. } => assert_eq!(consumed, seed.len()),
            other => panic!("valid PROXY seed failed: {other:?}"),
        }
    }

    for i in 0..20_000 {
        let data = if i % 4 == 0 {
            let len = rng.gen_range(256);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            let seed = seeds[rng.gen_range(seeds.len())];
            let mut v = mutate_http_bytes(&mut rng, seed);
            if i % 3 == 0 {
                // Prefix truncation check
                let cut = rng.gen_range(v.len().max(1));
                v.truncate(cut);
            }
            v
        };
        if let ProxyHeaderDecode::Complete { consumed, .. } = parse_proxy_header(&data) {
            assert!(consumed > 0 && consumed <= data.len());
        }
    }
}

#[test]
fn fuzz_traceparent_and_hs256_jwt_15k_cases() {
    use ferro_http::{parse_traceparent, sign_hs256_jwt, JsonValue, JwtAuth};

    let mut rng = Rng(0x7EAC_E000_1234_5678);
    let secret = b"fuzz-hs256-secret-key-0123456789";
    let verifier = JwtAuth::hs256(secret.to_vec())
        .issuer("ferro")
        .audience("api");

    let mut claims = JsonValue::object();
    claims.insert("sub", "user-42");
    claims.insert("iss", "ferro");
    claims.insert("aud", "api");
    claims.insert("exp", 4_102_444_800i64); // year 2100
    let valid_jwt = sign_hs256_jwt(&JsonValue::from(claims), secret);
    assert!(verifier.verify_token(&valid_jwt).is_ok());

    let tp_seed = b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let jwt_seed = valid_jwt.as_bytes();

    for i in 0..15_000 {
        let tp_bytes = if i % 3 == 0 {
            let len = rng.gen_range(96);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            mutate_http_bytes(&mut rng, tp_seed)
        };
        if let Ok(s) = std::str::from_utf8(&tp_bytes) {
            if let Some((trace_id, parent_id, _flags)) = parse_traceparent(s) {
                assert_eq!(trace_id.len(), 32);
                assert_eq!(parent_id.len(), 16);
                assert_ne!(trace_id, "00000000000000000000000000000000");
                assert_ne!(parent_id, "0000000000000000");
            }
        }

        let jwt_bytes = if i % 3 == 0 {
            let len = rng.gen_range(384);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            mutate_http_bytes(&mut rng, jwt_seed)
        };
        if let Ok(tok) = std::str::from_utf8(&jwt_bytes) {
            let res = verifier.verify_token(tok);
            // Any mutated token that differs from `valid_jwt` MUST NOT verify under HMAC-SHA256!
            if tok != valid_jwt {
                assert!(res.is_err(), "tampered JWT unexpectedly verified!");
            }
        }
    }
}

#[test]
fn fuzz_qpack_dynamic_encoder_roundtrip_15k_cases() {
    use ferro_http::__internal::protocol::h3::qpack::{
        decode_qpack_block_with_table, encode_qpack_insert_count_increment,
        encode_qpack_section_ack, QpackDynamicEncoder, QpackDynamicTable,
    };

    let mut rng = Rng(0x9204_E4C0_DE00_CAFE);
    let mut seed_dec = Vec::new();
    encode_qpack_section_ack(4, &mut seed_dec);
    encode_qpack_insert_count_increment(2, &mut seed_dec);

    let header_pool: &[(&[u8], &[u8])] = &[
        (b"content-type", b"application/json"),
        (b"server", b"ferro-http/0.1"),
        (b"x-custom-region", b"us-west-2"),
        (b"x-cache-policy", b"public, max-age=3600"),
        (b"x-service-name", b"billing-edge"),
        (b"cache-control", b"no-store"),
        (b"x-trace-mode", b"sampled"),
        (b"date", b"Sat, 06 Dec 2026 10:00:00 GMT"),
        (b"content-length", b"42"),
    ];
    let statuses = [200u16, 201, 204, 302, 400, 404, 500, 503];

    for i in 0..15_000 {
        let mut enc = QpackDynamicEncoder::new();
        let mut enc_stream = Vec::new();
        let max_cap = if i % 5 == 0 { 512 } else { 4096 };
        let blocked = if i % 4 == 0 { 0 } else { 16 };
        enc.configure_peer(max_cap, blocked, &mut enc_stream);
        let mut dec = QpackDynamicTable::new(max_cap);

        // Run 2..=4 sequential encoded response blocks and verify 100% lossless round-trip!
        let rounds = 2 + rng.gen_range(3);
        for r in 0..rounds {
            let status = statuses[rng.gen_range(statuses.len())];
            let hcount = 1 + rng.gen_range(5);
            let mut hdrs = Vec::with_capacity(hcount);
            for _ in 0..hcount {
                hdrs.push(header_pool[rng.gen_range(header_pool.len())]);
            }
            let mut block = Vec::new();
            let ric = enc.encode_response_block(status, &hdrs, &mut enc_stream, &mut block);
            let sid = (r as u64) * 4;
            enc.register_stream_ric(sid, ric);

            // Feed encoder stream bytes to decoder table in full.
            let consumed = dec
                .decode_encoder_stream(&enc_stream)
                .expect("encoder stream emitted by QpackDynamicEncoder must be valid");
            assert_eq!(consumed, enc_stream.len());
            enc_stream.clear();

            // Decode field section and verify exact status + headers!
            let (fields, used_dyn) = decode_qpack_block_with_table(&block, &dec, 16 * 1024, 64)
                .expect("QpackDynamicEncoder block must decode cleanly");
            assert_eq!(used_dyn, ric > 0);
            assert_eq!(fields[0].0, b":status");
            assert_eq!(fields[0].1, status.to_string().as_bytes());
            assert_eq!(fields.len(), hdrs.len() + 1);
            for (idx, &(k, v)) in hdrs.iter().enumerate() {
                assert_eq!(fields[idx + 1].0.as_slice(), k);
                assert_eq!(fields[idx + 1].1.as_slice(), v);
            }

            if used_dyn {
                let mut ack = Vec::new();
                encode_qpack_section_ack(sid, &mut ack);
                let _ = enc.feed_decoder_stream(&ack);
            }
        }

        // Also fuzz feed_decoder_stream with adversarial / mutated bytes!
        let bad_dec = if i % 3 == 0 {
            let len = rng.gen_range(64);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            mutate_http_bytes(&mut rng, &seed_dec)
        };
        let _ = enc.feed_decoder_stream(&bad_dec);
    }
}

#[test]
fn fuzz_phase10_typed_json_grpc_and_jwt_50k_cases() {
    use ferro_http::{
        decode_all_grpc_frames, decode_grpc_frame, encode_grpc_frame, FromJson, JsonScanner,
        JsonValue, JwtAuth, ToJson,
    };

    let mut rng = Rng(0x1010_A5A5_5A5A_C0DE);

    // 1. 25,000 cases fuzzing `JsonScanner`, `FromJson` (`JsonValue` + `skip_value` + typed numbers),
    //    and `ToJson` round-trip consistency!
    let json_seeds: &[&[u8]] = &[
        br#"{"user":"alice","delta":-9223372036854775808,"id":18446744073709551615,"ok":true,"tags":["a","b\n\uD83D\uDE80"]}"#,
        br#"[0, -0, 1e308, -1e-308, null, false, {"nested":[[[[[]]]]]}]"#,
        br#"{"k":"\"\\\/\b\f\n\r\t\u001f"}"#,
    ];
    for i in 0..25_000 {
        let data = if i % 3 == 0 {
            let len = rng.gen_range(256);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            let idx = rng.gen_range(json_seeds.len());
            mutate_http_bytes(&mut rng, json_seeds[idx])
        };

        // Zero-alloc `skip_value` must never panic and must agree with `JsonValue::from_json_bytes`.
        let skip_ok = JsonScanner::new(&data)
            .and_then(|mut s| {
                s.skip_value()?;
                s.finish()
            })
            .is_ok();
        let val_res = JsonValue::from_json_bytes(&data);
        if let Ok(val) = val_res {
            assert!(
                skip_ok,
                "JsonScanner::skip_value rejected valid JSON that JsonValue parsed"
            );
            let serialized = val.to_json_bytes();
            let _ = JsonValue::from_json_bytes(&serialized)
                .expect("ToJson output must always re-parse cleanly");
        }
        // Also exercise typed integer scanners on arbitrary inputs.
        let _ = i64::from_json_bytes(&data);
        let _ = u64::from_json_bytes(&data);
    }

    // 2. 15,000 cases fuzzing gRPC length-prefixed frame decoding (`decode_grpc_frame` & `decode_all_grpc_frames`).
    let mut grpc_seed = encode_grpc_frame(b"hello-grpc-world", false);
    grpc_seed.extend_from_slice(&encode_grpc_frame(b"second", true));
    for i in 0..15_000 {
        let data = if i % 3 == 0 {
            let len = rng.gen_range(128);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            mutate_http_bytes(&mut rng, &grpc_seed)
        };
        if let Ok((comp, payload, consumed)) = decode_grpc_frame(&data) {
            assert_eq!(consumed, 5 + payload.len());
            let re = encode_grpc_frame(payload, comp);
            assert_eq!(re.as_slice(), &data[..consumed]);
        }
        let _ = decode_all_grpc_frames(&data);
    }

    // 3. 10,000 cases fuzzing JWT parser & JWKS JSON loader (must never panic on malformed tokens/JWKS).
    let hs = JwtAuth::hs256(b"fuzz-secret".to_vec());
    let jwt_seed = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.c2ln";
    let jwks_seed = br#"{"keys":[{"kty":"RSA","kid":"1","n":"AQAB","e":"AQAB"},{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}"#;
    for i in 0..10_000 {
        let raw_tok = if i % 2 == 0 {
            mutate_http_bytes(&mut rng, jwt_seed)
        } else {
            let len = rng.gen_range(160);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        };
        let tok_str = String::from_utf8_lossy(&raw_tok);
        let _ = hs.verify_token(&tok_str);

        let raw_jwks = if i % 2 == 0 {
            mutate_http_bytes(&mut rng, jwks_seed)
        } else {
            let len = rng.gen_range(160);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        };
        let jwks_str = String::from_utf8_lossy(&raw_jwks);
        let _ = JwtAuth::jwks_json(&jwks_str);
    }
}

ferro_http::ferro_json! {
    #[derive(Debug, PartialEq)]
    struct FuzzRecord {
        id: u64,
        label: String,
        score: Option<i64>,
        tags: Vec<String>,
    }
}

#[test]
fn fuzz_phase11_streaming_multipart_x509_and_ferro_json_50k_cases() {
    use ferro_http::http::parse_multipart;
    #[cfg(feature = "acme")]
    use ferro_http::parse_x509_not_after_unix;
    use ferro_http::{FromJson, MultipartError, MultipartEvent, StreamingMultipartParser, ToJson};

    let mut rng = Rng(0x1111_CAFE_BEEF_4242);

    // 1. 20,000 cases fuzzing `StreamingMultipartParser` with random chunk splits (1..17 bytes)
    //    and verifying exact equivalence with buffered `parse_multipart` on valid inputs!
    let boundary = "FuzzBound77";
    let ct = format!("multipart/form-data; boundary={boundary}");
    let mp_seed = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhello\r\n\
         --{boundary}\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n\x00\x01\r\n--{boundary}NOPE\r\n\
         --{boundary}--\r\n"
    )
    .into_bytes();

    for i in 0..20_000 {
        let data = if i % 4 == 0 {
            let len = rng.gen_range(256);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            mutate_http_bytes(&mut rng, &mp_seed)
        };

        let mut parser = StreamingMultipartParser::new(&ct).unwrap();
        let mut streamed: Vec<(String, Option<String>, Vec<u8>)> = Vec::new();
        let mut cur: Option<(String, Option<String>, Vec<u8>)> = None;
        let mut pos = 0usize;
        let mut stream_ok = true;
        while pos < data.len() {
            let step = 1 + rng.gen_range(16);
            let end = (pos + step).min(data.len());
            let res = parser.feed::<MultipartError, _>(&data[pos..end], |ev| {
                match ev {
                    MultipartEvent::PartStart(h) => cur = Some((h.name, h.filename, Vec::new())),
                    MultipartEvent::PartData(b) => {
                        if let Some(ref mut c) = cur {
                            c.2.extend_from_slice(b);
                        }
                    }
                    MultipartEvent::PartEnd => {
                        if let Some(c) = cur.take() {
                            streamed.push(c);
                        }
                    }
                }
                Ok(())
            });
            if res.is_err() {
                stream_ok = false;
                break;
            }
            pos = end;
        }
        if stream_ok {
            stream_ok = parser.finish().is_ok();
        }
        if let Ok(buffered) = parse_multipart(&ct, &data) {
            if stream_ok {
                assert_eq!(streamed.len(), buffered.len());
                for (s, b) in streamed.iter().zip(buffered.iter()) {
                    assert_eq!(s.0, b.name);
                    assert_eq!(s.1, b.filename);
                    assert_eq!(s.2, b.data);
                }
            }
        }
    }

    // 2. 15,000 cases fuzzing `parse_x509_not_after_unix` with mutated ASN.1 DER wrapped in PEM.
    //    Synthetic minimal DER seed: SEQUENCE { SEQUENCE { [0] v3, serial 1, sig SEQ, issuer SEQ,
    //    validity SEQ { UTCTime 250101000000Z, GeneralizedTime 20500101000000Z } } }
    #[cfg(feature = "acme")]
    {
        let der_seed: &[u8] = &[
            0x30, 0x30, 0x30, 0x2E, 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01, 0x30, 0x00,
            0x30, 0x00, 0x30, 0x20, 0x17, 0x0D, b'2', b'5', b'0', b'1', b'0', b'1', b'0', b'0',
            b'0', b'0', b'0', b'0', b'Z', 0x18, 0x0F, b'2', b'0', b'5', b'0', b'0', b'1', b'0',
            b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z',
        ];
        let encode_std_b64 = |bytes: &[u8]| -> String {
            const T: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut s = String::with_capacity((bytes.len() * 4).div_ceil(3) + 4);
            for c in bytes.chunks(3) {
                let b0 = c[0] as u32;
                let b1 = if c.len() > 1 { c[1] as u32 } else { 0 };
                let b2 = if c.len() > 2 { c[2] as u32 } else { 0 };
                let n = (b0 << 16) | (b1 << 8) | b2;
                s.push(T[((n >> 18) & 63) as usize] as char);
                s.push(T[((n >> 12) & 63) as usize] as char);
                s.push(if c.len() > 1 {
                    T[((n >> 6) & 63) as usize] as char
                } else {
                    '='
                });
                s.push(if c.len() > 2 {
                    T[(n & 63) as usize] as char
                } else {
                    '='
                });
            }
            s
        };
        let valid_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            encode_std_b64(der_seed)
        );
        assert_eq!(
            parse_x509_not_after_unix(&valid_pem).unwrap(),
            2_524_608_000
        );

        for i in 0..15_000 {
            let mutated = if i % 4 == 0 {
                let len = rng.gen_range(128);
                let mut v = vec![0u8; len];
                rng.fill_bytes(&mut v);
                v
            } else {
                mutate_http_bytes(&mut rng, der_seed)
            };
            let pem = format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                encode_std_b64(&mutated)
            );
            let _ = parse_x509_not_after_unix(&pem);
        }
    }

    // 3. 15,000 cases fuzzing `ferro_json!`-generated `FuzzRecord::from_json_bytes` & round-trip.
    let dto_seed = br#"{"id":12345,"label":"hello\nworld","score":-42,"tags":["a","b"],"extra":[1,{"x":true}]}"#;
    for i in 0..15_000 {
        let data = if i % 3 == 0 {
            let len = rng.gen_range(200);
            let mut v = vec![0u8; len];
            rng.fill_bytes(&mut v);
            v
        } else {
            mutate_http_bytes(&mut rng, dto_seed)
        };
        if let Ok(rec) = FuzzRecord::from_json_bytes(&data) {
            let re = rec.to_json_bytes();
            let rec2 = FuzzRecord::from_json_bytes(&re)
                .expect("ferro_json! ToJson output must always round-trip cleanly");
            assert_eq!(rec, rec2);
        }
    }
}
