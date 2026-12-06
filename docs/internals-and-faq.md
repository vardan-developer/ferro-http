# Internals and FAQ

This page summarizes how `ferro-http` works under the hood and answers common design questions. For a full module-by-module contributor map, see [`ARCHITECTURE.md`](https://github.com/vardan-developer/ferro-http/blob/main/ARCHITECTURE.md).

## Under the Hood

### 1. Native Event Reactors (`io_uring`, `epoll`, `kqueue`)

`ferro-http` uses a shared-nothing thread-per-core worker model managed by a supervisor pool (`ServerConfig::scaling`):

- **Linux (`io_uring`):** On Linux 6.0+, each worker owns an `io_uring` ring with registered provided buffer rings (`PBUF_RING`), multishot accept/recv, optional fixed file tables (`IORING_REGISTER_FILES`), and `IORING_OP_SEND_ZC` for large payloads. When `io_uring` is unavailable (older kernels or restrictive container seccomp profiles), `Backend::Auto` falls back transparently to edge-triggered `epoll`.
- **macOS (`kqueue`):** Each worker drives an event loop over `kqueue` with batched changelist updates and Darwin `sendfile(2)`.
- **Dynamic scaling:** Workers track active utilization and can scale between `scaling.min_workers` and `scaling.max_workers`. Blocking routes (`*_blocking`) and `spawn_blocking` run on a separate bounded offload thread pool (`ServerConfig::offload`) so synchronous work never stalls network I/O.

### 2. Radix Router

Routes are compiled into one radix tree per HTTP method (`src/routing/radix.rs`). Static paths match without allocating, `:param` segments are percent-decoded on extraction while keeping raw wire bytes available via `param_raw`, and unmatched methods automatically compute the `405 Method Not Allowed` `Allow` header.

### 3. Hybrid TLS 1.3 (`FastTls13` and Lazy Linux kTLS)

When TLS is enabled (`TlsConfig::new(...)`):

1. **Handshake:** Runs through OpenSSL 3 using a custom in-memory `BIO_METHOD` (`DirectBioState`) so ciphertext moves directly between worker buffers and OpenSSL without extra copies.
2. **Post-handshake `FastTls13`:** For TLS 1.3 connections, once the handshake completes, `ferro-http` extracts the traffic keys and drives RFC 8446 AEAD framing via OpenSSL `libcrypto`'s `EVP_CIPHER_CTX` directly — freeing OpenSSL's `SSL*` struct (~60 KiB per connection). All AEAD cryptography is executed by OpenSSL's `libcrypto` (which selects AES-NI / ARMv8 Crypto / ChaCha20 SIMD automatically).
3. **Lazy Linux kTLS:** On Linux hosts with the `tls` kernel module loaded, HTTP/2 connections (`h2` ALPN) automatically attempt bidirectional kTLS (`SOL_TLS`) and static file responses (`Body::File`) attempt TX kTLS so `sendfile(2)` streams straight from the kernel page cache. If the kernel module is absent, `ferro-http` stays on `FastTls13` without failing.

### 4. Protocol State Machines

- **HTTP/1.1 (`src/protocol/http1/`):** Pure-Rust parser with strict RFC 9112 framing checks (rejects `CL`+`TE`, duplicate `CL`, `obs-fold`, bare `LF`, and chunk-size overflows).
- **HTTP/2 (`src/protocol/h2/`):** Pure-Rust RFC 9113 state machine and HPACK codec with flow control, `CONTINUATION` caps, empty-`DATA` caps, and Rapid Reset / MadeYouReset reset budgets. Verified against `h2spec --strict` (147/147) in Linux CI.
- **HTTP/3 (`src/protocol/h3/`, `src/tls/quic.rs`):** Pure-Rust RFC 9114 HTTP/3 framing and RFC 9204 QPACK running over OpenSSL 3.5's QUIC transport and TLS 1.3 implementation.

---

## Frequently Asked Questions

### Why not use Tokio, Hyper, or Axum?

Tokio, Hyper, and Axum are mature, battle-tested, and have a large ecosystem (Tower middleware, `sqlx`, `tonic`, `reqwest`, Windows IOCP support). If you want that ecosystem, you should use them.

`ferro-http` explores a different trade-off: one self-contained Rust crate with zero Cargo dependencies, fast clean builds, native `io_uring` / `kqueue` loops, built-in HTTP/2, HTTP/3, WebSockets, SSE, static files, and reverse proxying out of the box.

### Is `ferro-http` really zero-dependency?

It has **zero Cargo crate dependencies** (`[dependencies]` in `Cargo.toml` is empty — nothing pulled from crates.io).

It is **not** zero system-library dependencies when you enable TLS, HTTP/3, or HTTP compression: those features dynamically load the system's OpenSSL 3 (`libssl`/`libcrypto`), `libz`, `libzstd`, and `libbrotli*` at runtime via `dlopen`. Plain HTTP/1.1, `h2c`, WebSockets, SSE, JSON, routing, forms, and multipart require only `libc`.

### Why use `dlopen` instead of Cargo `-sys` crates?

1. **Zero build-time C toolchain requirement:** `cargo build` needs no C compiler, `cmake`, `perl`, `pkg-config`, or `-dev` header packages.
2. **Pay only for what you use:** If you only serve plain HTTP behind a reverse proxy, OpenSSL is never loaded into your process.
3. **OS security updates:** TLS and compression use the distro's patched shared libraries without recompiling Rust binaries.

The trade-off is that hosts running TLS, HTTP/3, or compression must have the corresponding shared libraries installed at runtime (see the package table in [HTTPS, HTTP/2 and HTTP/3](https-http2-http3.md)).

### Will Windows be supported?

Windows is not supported in `v0.1.0`. The reactor and socket layers target Linux (`io_uring` / `epoll`) and macOS (`kqueue`).

### What is the MSRV and SemVer policy?

- **MSRV:** Rust `1.82` (2021 edition), checked in CI.
- **SemVer:** While on `0.1.x` (pre-1.0), breaking API changes may happen between minor releases (`0.1` -> `0.2`), documented in [`CHANGELOG.md`](https://github.com/vardan-developer/ferro-http/blob/main/CHANGELOG.md).

### Has `ferro-http` had a security audit?

No. `v0.1.0` has not undergone an independent third-party security audit, and it contains ~609 `unsafe` occurrences across OS FFI (`src/platform/`, `src/runtime/`) and OpenSSL/compression `dlopen` bindings (`src/tls/`, `src/handlers/`). For untrusted public internet traffic, place `ferro-http` behind a hardened reverse proxy until `1.0`. See [`SECURITY.md`](https://github.com/vardan-developer/ferro-http/blob/main/SECURITY.md) for details and vulnerability reporting.
