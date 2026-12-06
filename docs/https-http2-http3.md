# HTTPS, HTTP/2 and HTTP/3

`ferro-http` serves TLS 1.2/1.3, HTTP/2 (`h2` and `h2c`), gRPC framing, and HTTP/3 (QUIC) by dynamically loading the operating system's OpenSSL 3 library at runtime via `dlopen`.

## Runtime Library Requirements (`dlopen`)

No C headers or `pkg-config` are needed at build time. At runtime, install the system packages for the features you enable:

| Feature | Required shared library | Ubuntu / Debian | Fedora / RHEL | macOS (Homebrew) |
|---|---|---|---|---|
| TLS 1.2 / 1.3 & HTTP/2 (`h2`) | OpenSSL 3 (`libssl.so.3` / `libssl.3.dylib`) | `apt install libssl3` | `dnf install openssl-libs` | `brew install openssl@3` |
| HTTP/3 (QUIC) | OpenSSL **>= 3.5** | Not in 22.04/24.04 stock repos (requires OpenSSL 3.5+ build/PPA or newer distro) | Fedora 42+ (`dnf install openssl-libs`) | `brew install openssl@3` (3.5+) |
| Compression (`gzip`, `zstd`, `br`) | `libz`, `libzstd`, `libbrotli*` | `apt install zlib1g libzstd1 libbrotli1` | `dnf install zlib-ng-compat libzstd brotli` | `brew install zstd brotli` (`zlib` is built in) |

Plain HTTP/1.1, `h2c`, WebSockets, SSE, JSON, and routing do not call `dlopen` and need none of these packages.

## Basic HTTPS Setup

Pass PEM certificate chain and private key paths to `TlsConfig::new(cert_pem, key_pem)` and attach it to `ServerConfig::tls` (or `app.with_tls(...)`):

```rust,no_run
use std::net::SocketAddr;

use ferro_http::prelude::*;
use ferro_http::{TlsConfig, TlsVersion};

fn main() -> Result<()> {
    let tls = TlsConfig::new("/etc/certs/fullchain.pem", "/etc/certs/privkey.pem")
        .min_version(TlsVersion::Tls12)
        .alpn(["h2", "http/1.1"]);

    let mut app = App::new();
    app.with_tls(tls);
    app.get("/hello", |req| {
        let alpn = req.alpn().unwrap_or("none");
        format!("tls={} alpn={alpn}\n", req.is_tls())
    })?;

    let addr: SocketAddr = "0.0.0.0:443".parse().unwrap();
    app.listen(addr)
}
```

For quick local development, generate a self-signed certificate and test both HTTP/1.1 and HTTP/2:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -keyout key.pem -out cert.pem -days 7 -nodes -subj '/CN=localhost'

cargo run --example tls_and_ws -- 127.0.0.1:8443 cert.pem key.pem
curl -k --http2 https://127.0.0.1:8443/health
```

## SNI, Mutual TLS (mTLS), OCSP Stapling, and Hot Reload

- **SNI:** Call `.sni_cert(host, cert_pem, key_pem)` for exact hostnames or single-label wildcards (`*.cdn.example.com`).
- **mTLS:** Call `.client_ca(ca_pem, required)` where `required: bool` controls whether clients without a valid certificate are rejected (`true`) or allowed as anonymous (`false`). Inside handlers, read `req.peer_cert_subject()`.
- **OCSP stapling:** Call `.ocsp_stapling(der_bytes)` or refresh at runtime with `handle.reload_ocsp(Some(der_bytes))`.
- **Zero-downtime reload:** Rotate certificates across both TCP and HTTP/3 listeners via `handle.reload_tls(&TlsConfig::new(...))` without dropping existing connections.

```rust,no_run
use ferro_http::prelude::*;
use ferro_http::TlsConfig;

fn main() -> Result<()> {
    let ocsp_der: Vec<u8> = std::fs::read("/etc/certs/ocsp.der").unwrap_or_default();

    let tls = TlsConfig::new("/etc/certs/default.pem", "/etc/certs/default.key")
        .sni_cert("api.example.com", "/etc/certs/api.pem", "/etc/certs/api.key")
        .sni_cert("*.cdn.example.com", "/etc/certs/cdn.pem", "/etc/certs/cdn.key")
        .client_ca("/etc/certs/client-ca.pem", true)
        .ocsp_stapling(ocsp_der)
        .session_ticket_key([0x42; 48]);

    let mut cfg = ServerConfig::default();
    cfg.tls = Some(tls);

    let mut app = App::with_config(cfg);
    app.get("/whoami", |req| {
        let subject = req.peer_cert_subject().unwrap_or("anonymous");
        Response::ok().text(format!("{subject}\n"))
    })?;

    let handle = app.start_background()?;

    // Later, rotate certificates and OCSP response with zero downtime:
    let next_tls = TlsConfig::new("/etc/certs/new-fullchain.pem", "/etc/certs/new-privkey.pem");
    handle.reload_tls(&next_tls)?;
    handle.reload_ocsp(None)?; // clear or pass `Some(fresh_der)`

    handle.wait()
}
```

For Linux kernel TLS (`kTLS`) immediate offload on every connection, add `.ktls(true)` to `TlsConfig` (requires the `tls` kernel module via `modprobe tls`; transparently falls back to userspace TLS when unavailable). See [Internals and FAQ](internals-and-faq.md) for how `FastTls13` and lazy kTLS work under the hood.

## HTTP/2 (`h2` and `h2c`) and gRPC Framing Helpers

HTTP/2 is negotiated automatically over TLS via ALPN (`["h2", "http/1.1"]`). On plaintext listeners, HTTP/2 prior knowledge (`h2c`) works automatically alongside HTTP/1.1, or you can set `cfg.h2c_only = true` for strict `h2c`-only internal RPC ports.

`ferro-http` provides gRPC wire framing helpers (`decode_grpc_frame`, `encode_grpc_frame`, `Response::grpc_ok`, `Response::grpc_error`, `GrpcStatus`). Note that `Response::grpc_ok(payload)` **already wraps `payload` in a 5-byte gRPC frame** and appends the `grpc-status: 0` HTTP/2 trailer — pass raw protobuf bytes directly, not an already-framed buffer:

```rust,no_run
use ferro_http::prelude::*;
use ferro_http::{decode_grpc_frame, GrpcStatus};

fn main() -> Result<()> {
    let mut app = App::new();
    app.post("/mypkg.Greeter/SayHello", |req| {
        match decode_grpc_frame(req.body_bytes()) {
            Ok((_compressed, payload, _rest)) => {
                // `grpc_ok` encodes the 5-byte gRPC prefix and trailing `grpc-status: 0`.
                Response::grpc_ok(payload)
            }
            Err(_) => Response::grpc_error(GrpcStatus::InvalidArgument, "malformed gRPC frame"),
        }
    })?;
    app.listen(([127, 0, 0, 1], 50051))
}
```

(These are wire-framing helpers, not a code generator; pair them with `prost` if you want generated `.proto` types.)

## HTTP/3 (QUIC over UDP)

`ferro-http` implements RFC 9114 HTTP/3 and RFC 9204 QPACK in Rust on top of OpenSSL 3.5's QUIC transport and TLS 1.3 stack.

**Distro availability:** HTTP/3 requires **OpenSSL >= 3.5** at runtime. Ubuntu 22.04, Ubuntu 24.04, and Debian 12 ship OpenSSL 3.0.x, where `quic_is_available()` returns `false`. Fedora 42+ and current Homebrew `openssl@3` on macOS ship OpenSSL 3.5+.

Always configure `cfg.tls` before calling `app.with_http3()` (`ServerConfig::validate()` rejects `http3` without TLS), and check `quic_is_available()` if you want graceful fallback on older hosts:

```rust,no_run
use std::net::SocketAddr;

use ferro_http::prelude::*;
use ferro_http::{quic_is_available, TlsConfig};

fn main() -> Result<()> {
    let mut cfg = ServerConfig::default();
    cfg.tls = Some(TlsConfig::new("cert.pem", "key.pem"));

    let mut app = App::with_config(cfg);
    if quic_is_available() {
        app.with_http3() // binds UDP on the same port and adds `Alt-Svc: h3`
            .with_http3_workers(2);
    } else {
        eprintln!("OpenSSL < 3.5 detected; serving HTTPS over TCP (HTTP/1.1 + HTTP/2) only");
    }

    app.get("/health", |req| format!("proto={}\n", req.version()))?;

    let addr: SocketAddr = "0.0.0.0:8443".parse().unwrap();
    app.listen(addr)
}
```

Test HTTP/3 with a QUIC-enabled `curl`:

```bash
curl -k --http3-only https://127.0.0.1:8443/health
# proto=HTTP/3.0
```
