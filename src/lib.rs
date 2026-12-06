//! # ferro-http
//!
//! A zero-Cargo-dependency Rust web server and HTTP client library with HTTP/1.1, HTTP/2,
//! HTTP/3 (QUIC), TLS 1.3, WebSocket, Server-Sent Events (SSE), typed JSON (`ferro_json!`),
//! static file serving, middleware, plugins, and reverse proxying built in.
//!
//! ## Status & Runtime Library Disclosure
//!
//! - **Pre-1.0 (`0.1.x`)**: APIs may evolve before `1.0`, and the codebase has not undergone an
//!   independent third-party security audit. For directly internet-exposed workloads, fronting
//!   with a hardened reverse proxy is recommended until `1.0`.
//! - **Zero Cargo dependencies, optional runtime `dlopen`**: `[dependencies]` in `Cargo.toml` is
//!   completely empty — there are no third-party Rust crates in the dependency tree. Features that
//!   delegate to system C libraries load them dynamically at runtime via `dlopen`:
//!   - **TLS 1.2 / 1.3**: system OpenSSL 3 (`libssl` / `libcrypto`).
//!   - **HTTP/3 (QUIC)**: system OpenSSL `>= 3.5` (QUIC transport + TLS handled by OpenSSL;
//!     HTTP/3 and QPACK framing implemented in Rust).
//!   - **Compression (`gzip`, `zstd`, `br`)**: system `libz`, `libzstd`, `libbrotlienc` /
//!     `libbrotlidec`.
//!   - Plain HTTP/1.1, cleartext HTTP/2 (`h2c`), WebSockets, SSE, routing, JSON, and multipart run
//!     with no runtime shared libraries beyond `libc`.
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use ferro_http::prelude::*;
//!
//! ferro_json! {
//!     struct UserReply {
//!         id: String,
//!     }
//! }
//!
//! fn main() -> ferro_http::Result<()> {
//!     let mut app = App::new();
//!     app.get("/health", |_| "ok\n")?;
//!     app.get("/users/:id", |req| {
//!         let id = req.param("id").unwrap_or("unknown").to_owned();
//!         Response::ok().json_typed(&UserReply { id })
//!     })?;
//!     app.listen(([127, 0, 0, 1], 8080))
//! }
//! ```
//!
//! Route handlers can return any type implementing [`IntoResponse`] — including [`Response`],
//! `&'static str`, `String`, `(StatusCode, ...)`, `()`, and `Result<T, E>` (so `?` works naturally):
//!
//! ```rust
//! use ferro_http::prelude::*;
//! use ferro_http::{HeaderMap, Uri, Version};
//!
//! ferro_json! {
//!     struct Greeting {
//!         name: String,
//!     }
//! }
//!
//! let mut app = App::new();
//! app.get("/hello/:name", |req| -> std::result::Result<Response, Response> {
//!     let name = req
//!         .param("name")
//!         .ok_or_else(|| Response::bad_request("missing name"))?
//!         .to_owned();
//!     Ok(Response::ok().json_typed(&Greeting { name }))
//! })
//! .unwrap();
//!
//! let req = Request::new(
//!     Method::Get,
//!     Uri::parse("/hello/ada%20lovelace").unwrap(),
//!     Version::Http11,
//!     HeaderMap::new(),
//! );
//! let resp = app.handle_in_memory(req);
//! assert_eq!(resp.status_code(), StatusCode::OK);
//! ```
//!
//! ## Cargo Feature Flags
//!
//! All experimental extras are **disabled by default**:
//!
//! - `acme`: RFC 8555 ACME v2 (Let's Encrypt) automatic certificate provisioning (`AcmeClient`,
//!   `AcmeConfig`, `AcmeChallengeStore`, `AcmeChallengeMiddleware`, `Dns01Provider`).
//! - `otlp`: Async OpenTelemetry OTLP/HTTP JSON trace exporter (`OtlpExporter` and
//!   `TraceContext::with_otlp_exporter`). Core `Metrics` and W3C `TraceContext` stay enabled by default.
//! - `cache`: In-memory LRU HTTP response cache middleware (`ResponseCache`).
//! - `experimental`: Convenience bundle enabling `acme`, `otlp`, and `cache`.
//!
//! ## Platform Support
//!
//! - **Linux**: native `io_uring` (with automatic fallback to `epoll`) and optional kernel TLS
//!   (`kTLS`) TX/RX offload.
//! - **macOS**: native `kqueue` reactor.
//! - **Windows**: not currently supported.

#![deny(clippy::all)]

pub mod async_rt;
pub mod client;
pub mod config;
pub mod error;
pub mod handlers;
pub mod http;
pub(crate) mod platform;
pub mod plugin;
pub mod protocol;
pub mod routing;
pub mod runtime;
pub mod tls;

/// Commonly used types for building `ferro-http` applications.
pub mod prelude {
    pub use crate::config::ServerConfig;
    pub use crate::error::{Error, Result};
    pub use crate::ferro_json;
    pub use crate::handlers::{Cors, PanicRecovery, StaticFiles};
    pub use crate::http::{
        FromJson, IntoResponse, JsonObject, JsonValue, Method, Request, Response, StatusCode,
        ToJson,
    };
    pub use crate::routing::{Middleware, Next, Router};
    pub use crate::runtime::App;
}

pub use async_rt::{
    async_channel, block_on, sleep, sleep_until, spawn, spawn_blocking, yield_now, AsyncReceiver,
    AsyncSender, BlockingJoinFuture, BoxFuture, SleepFuture, TrySendError,
};
pub use client::{
    fetch, AsyncSocket, AsyncStream, AsyncTlsStream, Client, ClientConfig, ClientRequest,
    ClientResponse, CookieJar, H2ClientConn, H2MuxClient, H2StreamHandle, RetryPolicy,
    StreamingClientResponse, WsClient, WsClientConfig,
};
pub use config::{Backend, Limits, OffloadConfig, ScalingConfig, ServerConfig, Timeouts};
pub use error::{Error, Result};
#[cfg(feature = "otlp")]
pub use handlers::OtlpExporter;
#[cfg(feature = "cache")]
pub use handlers::ResponseCache;
pub use handlers::{
    available_encodings, base64url_decode, base64url_encode, constant_time_eq, decompress_body,
    deflate_ws_payload, hmac_sha256, inflate_ws_payload, negotiate_encoding, parse_traceparent,
    sha256, sign_es256_jwt, sign_hs256_jwt, sign_rs256_jwt, BasicAuth, BasicUser, BearerAuth,
    BearerToken, Compression, Cors, CsrfProtection, CsrfToken, Encoding, ExportedSpan, JwtAuth,
    JwtClaims, LoadBalance, Metrics, MetricsHandler, MetricsSnapshot, PanicRecovery, RateLimiter,
    RequestId, RequestIdValue, RequestLogger, ReverseProxy, StaticFiles, StructuredLogger,
    TraceContext, TraceSpan,
};
pub use http::{
    sse_channel, Body, BodyStream, Extensions, FileBody, FromJson, HeaderMap, IntoResponse,
    JsonArrayWriter, JsonError, JsonObject, JsonObjectWriter, JsonScanner, JsonValue, JsonWriter,
    Method, MultipartBodySink, MultipartError, MultipartEvent, MultipartField, MultipartPartHeader,
    MultipartSink, PathParams, Request, Response, SameSite, SetCookie, SseEvent, SseSendError,
    SseSendFuture, SseSender, SseStream, StatusCode, StreamPoll, StreamRefPoll,
    StreamingMultipartParser, ToJson, Uri, Version,
};
pub use platform::ActiveBackend;
pub use plugin::{
    HealthPlugin, HealthRegistry, LifecycleContext, Plugin, PluginContext, ServiceRegistry,
    ShutdownFuture, ShutdownSignal,
};
pub use protocol::grpc::{
    decode_all_grpc_frames, decode_grpc_frame, encode_grpc_frame, percent_encode_grpc_message,
    GrpcStatus,
};
pub use protocol::ws::{
    WsAccept, WsConn, WsHandler, WsHub, WsMessage, WsSendError, WsSender, WsUpgradeHandler,
};
pub use routing::{
    AsyncHandler, AsyncMiddlewareFn, AsyncNext, BlockingHandler, BodySink, BodySinkFinish, Handler,
    Middleware, Next, Router, StreamHandler,
};
pub use runtime::{App, ServerHandle};
#[cfg(feature = "acme")]
pub use tls::{
    build_ec_p256_csr_der, parse_x509_not_after_unix, AcmeChallengeMiddleware, AcmeChallengeStore,
    AcmeClient, AcmeConfig, Dns01Provider, LETS_ENCRYPT_PRODUCTION, LETS_ENCRYPT_STAGING,
};
pub use tls::{
    ktls_rx_activations, ktls_tx_activations, quic_is_available, H3Client, TlsConfig, TlsVersion,
};

/// Unstable internal protocol codec entrypoints exposed solely for integration & fuzz tests.
#[doc(hidden)]
pub mod __internal {
    pub mod protocol {
        pub use crate::protocol::{BodyDecode, Framing, HeadDecode, ProtocolCodec};

        pub mod http1 {
            pub use crate::protocol::http1::Http1Codec;

            pub mod chunked {
                pub use crate::protocol::http1::chunked::ChunkedDecoder;
            }

            pub mod parser {
                pub use crate::protocol::http1::parser::HeadParser;
            }
        }

        pub mod h2 {
            pub use crate::protocol::h2::H2Connection;

            pub mod frame {
                pub use crate::protocol::h2::frame::*;
            }

            pub mod hpack {
                pub use crate::protocol::h2::hpack::*;
            }
        }

        pub mod h3 {
            pub use crate::protocol::h3::{
                decode_h3_request_headers, decode_h3_request_stream, decode_h3_response,
                decode_h3_response_with_table, decode_h3_trailers, encode_h3_data,
                encode_h3_request, encode_h3_response_head, encode_h3_response_head_dynamic,
                DecodedH3Response, H3HeadError, H3RespDecodeError,
            };

            pub mod frame {
                pub use crate::protocol::h3::frame::*;
            }

            pub mod qpack {
                pub use crate::protocol::h3::qpack::*;
            }

            pub mod varint {
                pub use crate::protocol::h3::varint::*;
            }
        }

        pub mod proxy_protocol {
            pub use crate::protocol::proxy_protocol::*;
        }

        pub mod ws {
            pub mod frame {
                pub use crate::protocol::ws::frame::*;
            }

            pub mod handshake {
                pub use crate::protocol::ws::handshake::*;
            }
        }
    }
}

#[cfg(doctest)]
mod doc_tests {
    macro_rules! doc_check {
        ($mod_name:ident, $path:expr) => {
            #[doc = include_str!($path)]
            mod $mod_name {}
        };
    }

    doc_check!(readme, "../README.md");
    doc_check!(introduction, "../docs/introduction.md");
    doc_check!(getting_started, "../docs/getting-started.md");
    doc_check!(routing, "../docs/routing.md");
    doc_check!(requests_responses, "../docs/requests-responses.md");
    doc_check!(json, "../docs/json.md");
    doc_check!(middleware, "../docs/middleware.md");
    doc_check!(state_and_plugins, "../docs/state-and-plugins.md");
    doc_check!(handlers_and_async, "../docs/handlers-and-async.md");
    doc_check!(databases, "../docs/databases.md");
    doc_check!(static_and_html, "../docs/static-and-html.md");
    doc_check!(auth_and_security, "../docs/auth-and-security.md");
    doc_check!(websockets_and_sse, "../docs/websockets-and-sse.md");
    doc_check!(proxy_and_client, "../docs/proxy-and-client.md");
    doc_check!(https_http2_http3, "../docs/https-http2-http3.md");
    doc_check!(testing, "../docs/testing.md");
    doc_check!(deployment, "../docs/deployment.md");
    #[cfg(all(feature = "acme", feature = "otlp", feature = "cache"))]
    doc_check!(experimental_features, "../docs/experimental-features.md");
    doc_check!(internals_and_faq, "../docs/internals-and-faq.md");
}
