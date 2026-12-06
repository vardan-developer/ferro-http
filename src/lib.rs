#![deny(clippy::all)]

pub mod async_rt;
pub mod client;
pub mod config;
pub mod error;
pub mod handlers;
pub mod http;
pub mod platform;
pub mod plugin;
pub mod protocol;
pub mod routing;
pub mod runtime;
pub mod tls;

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
pub use handlers::{
    available_encodings, base64url_decode, base64url_encode, constant_time_eq, decompress_body,
    deflate_ws_payload, hmac_sha256, inflate_ws_payload, negotiate_encoding, parse_traceparent,
    sha256, sign_es256_jwt, sign_hs256_jwt, sign_rs256_jwt, BasicAuth, BasicUser, BearerAuth,
    BearerToken, Compression, Cors, CsrfProtection, CsrfToken, Encoding, ExportedSpan, JwtAuth,
    JwtClaims, LoadBalance,
    Metrics, MetricsHandler, MetricsSnapshot, OtlpExporter, PanicRecovery, RateLimiter, RequestId,
    RequestIdValue, RequestLogger, ResponseCache, ReverseProxy, StaticFiles, StructuredLogger,
    TraceContext, TraceSpan,
};
pub use http::{
    sse_channel, Body, BodyStream, Extensions, FileBody, FromJson, HeaderMap, JsonArrayWriter,
    JsonError, JsonObject, JsonObjectWriter, JsonScanner, JsonValue, JsonWriter, Method,
    MultipartBodySink, MultipartError, MultipartEvent, MultipartField, MultipartPartHeader,
    MultipartSink, PathParams, Request, Response, SameSite, SetCookie, SseEvent, SseSendError,
    SseSendFuture, SseSender, SseStream, StatusCode, StreamPoll, StreamRefPoll,
    StreamingMultipartParser, ToJson,
    Uri, Version,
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
pub use protocol::ProtocolCodec;
pub use routing::{
    AsyncHandler, AsyncMiddlewareFn, AsyncNext, BlockingHandler, BodySink, BodySinkFinish, Handler,
    Middleware, Next, Router, StreamHandler,
};
pub use runtime::{App, ServerHandle};
pub use tls::{
    build_ec_p256_csr_der, ktls_rx_activations, ktls_tx_activations, parse_x509_not_after_unix,
    quic_is_available, AcmeChallengeMiddleware, AcmeChallengeStore, AcmeClient, AcmeConfig,
    Dns01Provider, H3Client, TlsConfig, TlsVersion, LETS_ENCRYPT_PRODUCTION, LETS_ENCRYPT_STAGING,
};
