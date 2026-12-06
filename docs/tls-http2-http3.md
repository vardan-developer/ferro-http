# TLS 1.3, HTTP/2, gRPC & HTTP/3 (QUIC)

`ferro-http` provides native TLS 1.2/1.3, HTTP/2 (147/147 `h2spec --strict`), gRPC wire helpers, and HTTP/3 (QUIC) with zero external Rust crates by loading the system's OpenSSL 3 (`libssl.so.3` / `libssl.3.dylib`) via `dlopen`.

## HTTPS TLS 1.3 (`FastTls13` + Automatic Lazy Linux kTLS)

```rust
use ferro_http::{App, Response, ServerConfig, TlsConfig};

let mut cfg = ServerConfig::default();
cfg.tls = Some(TlsConfig::new("/etc/certs/fullchain.pem", "/etc/certs/privkey.pem"));

let mut app = App::with_config(cfg);
app.get("/hello", |_| Response::ok().text("secure hello"))?;
app.listen("0.0.0.0:443".parse().unwrap())?;
```

### How `TlsConfig::new()` Works Under the Hood (Default Hybrid Mode)
1. **TLS 1.3 Handshake:** Handled via a custom zero-copy OpenSSL `BIO_METHOD` (`DirectBioState`), bypassing `BIO_s_mem` copy/zeroization overhead.
2. **Post-Handshake `FastTls13`:** Once the TLS 1.3 handshake completes, `ferro-http` extracts the traffic secrets into its direct RFC 8446 AEAD record engine (`libcrypto` `EVP_CIPHER_CTX`, using AVX-512 VAES / AES-NI / ARMv8 Crypto) and **immediately frees OpenSSL's `SSL*`** (~60 KiB saved per connection).
3. **Automatic Lazy Linux kTLS Upgrade:**
   - **HTTP/2 (`h2` ALPN):** Automatically upgrades RX+TX to Linux kernel TLS (`SOL_TLS`) for peak multiplexed throughput (`1.91M RPS` on 12-vCPU Ice Lake).
   - **Static Files (`Body::File`):** Automatically upgrades TX to Linux kTLS (`TLS_TX_ZEROCOPY_RO`) so `sendfile(2)` streams straight from pagecache (`8.60 GB/s`).
4. **Explicit Immediate kTLS:** Pass `.ktls(true)` on `TlsConfig` to activate immediate bidirectional Linux kTLS RX+TX on every connection (requires `modprobe tls`). Inspect activation counters via `ktls_tx_activations()` and `ktls_rx_activations()`.

## SNI, Mutual TLS (mTLS), OCSP Stapling & Hot Reload

```rust
use ferro_http::TlsConfig;

let tls = TlsConfig::new("default.crt", "default.key")
    // Exact & single-label wildcard SNI certificates
    .sni_cert("api.example.com", "api.crt", "api.key")
    .sni_cert("*.cdn.example.com", "cdn.crt", "cdn.key")
    // Mutual TLS client certificate verification
    .client_ca("client-ca.pem")
    // RFC 6066 OCSP stapling (DER bytes)
    .ocsp_stapling(ocsp_der_bytes)
    // Optional 48-byte session ticket key for multi-node resumption
    .session_ticket_key([0x42; 48]);
```

Read verified client identity inside any HTTP/1.1, HTTP/2, HTTP/3, or WebSocket handler:

```rust
app.get("/whoami", |req| {
    let subj = req.peer_cert_subject().unwrap_or("anonymous");
    Response::ok().text(subj.to_owned())
})?;
```

Rotate certificates or OCSP responses with **zero downtime** across both TCP and HTTP/3 QUIC listeners:

```rust
let handle = app.start_background()?;
handle.reload_tls(TlsConfig::new("new-fullchain.pem", "new-privkey.pem"))?;
handle.reload_ocsp(fresh_ocsp_der_bytes)?;
```

## Automatic Let's Encrypt Certificates (ACME v2)

`ferro-http` includes a built-in RFC 8555 ACME v2 client supporting:
- Persistent `0600` EC P-256 account keys (`account_key_path`)
- Automatic §6.5 `badNonce` retry
- Pure-Rust ASN.1 DER X.509 `NotAfter` expiry parsing (`parse_x509_not_after_unix`)
- **HTTP-01** via `AcmeChallengeMiddleware` + `AcmeChallengeStore`
- **DNS-01** for wildcard `*.example.com` certificates via the `Dns01Provider` trait
- Background auto-renewal wired directly into `ServerHandle::reload_tls(...)`

See `AcmeConfig`, `AcmeClient::spawn_auto_renew`, and `LETS_ENCRYPT_PRODUCTION` / `LETS_ENCRYPT_STAGING` in `ferro_http::tls`.

## HTTP/2 (`h2` & `h2c`) and gRPC Framing

HTTP/2 is enabled automatically over TLS via ALPN (`h2`, `http/1.1`) and over cleartext prior knowledge (`h2c`), passing **147/147 `h2spec --strict`** tests across `io_uring`, `epoll`, and `kqueue`.

Built-in protections (configured via `ServerConfig::limits`):
- `h2_max_rst_per_sec` (default `500`): CVE-2023-44487 Rapid Reset defense (`GOAWAY(ENHANCE_YOUR_CALM)`)
- `h2_max_empty_data_frames` (default `64`): empty `DATA` frame flood protection

Built-in **gRPC wire framing & trailers**:

```rust
use ferro_http::{decode_grpc_frame, encode_grpc_frame, GrpcStatus, Response};

app.post("/mypkg.Greeter/SayHello", |req| {
    match decode_grpc_frame(req.body_bytes()) {
        Ok((_compressed, payload, _rest)) => Response::grpc_ok(encode_grpc_frame(payload, false)),
        Err(_) => Response::grpc_error(GrpcStatus::InvalidArgument, "malformed gRPC frame"),
    }
})?;
```

## HTTP/3 (QUIC over UDP TLS 1.3)

Requires OpenSSL 3.5+ on Linux or macOS (`quic_is_available()` checks runtime support). Enable with a single call:

```rust
let mut app = App::with_config(cfg);
app.with_http3()               // enables multi-worker SO_REUSEPORT QUIC + Alt-Svc header
   .with_http3_workers(4);     // optional: tune UDP worker count
```

Every route, middleware, mTLS peer check, `BodySink` streaming upload, and `reload_tls` call works seamlessly across HTTP/1.1, HTTP/2, and HTTP/3 simultaneously.
