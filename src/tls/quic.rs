//! Zero-dependency HTTP/3 (RFC 9114) + QUIC (RFC 9000) server and client
//! powered by runtime `dlopen` of OpenSSL 3.5+ native QUIC APIs.

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod imp {
    use std::collections::HashMap;
    use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CStr, CString};
    use std::io;
    use std::net::{IpAddr, SocketAddr, UdpSocket};
    use std::os::fd::{AsRawFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock, RwLock};
    use std::task::{Wake, Waker};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use crate::async_rt::{spawn, spawn_blocking};
    use crate::config::ServerConfig;
    use crate::error::{Error, Result};
    use crate::http::date::DateCache;
    use crate::http::{
        Body, BodyStream, FileBody, HeaderMap, Method, Request, Response, StatusCode, StreamPoll,
    };
    use crate::platform::sys::{bind_reuseport_udp, WakeFd};
    use crate::protocol::h3::frame::{
        is_reserved_h2_frame, parse_h3_frame, parse_h3_settings,
        write_h3_control_stream_init_with_qpack, write_h3_frame, H3FrameParse, H3_FRAME_DATA,
        H3_FRAME_ERROR, H3_FRAME_HEADERS, H3_FRAME_SETTINGS, H3_FRAME_UNEXPECTED, H3_MESSAGE_ERROR,
        H3_NO_ERROR, H3_SETTINGS_QPACK_BLOCKED_STREAMS, H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY,
        H3_STREAM_CONTROL, H3_STREAM_QPACK_DECODER, H3_STREAM_QPACK_ENCODER,
    };
    use crate::protocol::h3::qpack::{
        encode_qpack_field, encode_qpack_section_ack, QpackDynamicEncoder, QpackDynamicTable,
    };
    use crate::protocol::h3::varint::{decode_varint, encode_varint};
    use crate::protocol::h3::{
        decode_h3_request_headers, decode_h3_response_with_table, decode_h3_trailers,
        encode_h3_data, encode_h3_request, encode_h3_response_head_dynamic, DecodedH3Response,
        H3HeadError, H3RespDecodeError,
    };
    use crate::routing::router::ResolvedRoute;
    use crate::routing::{BodySink, Router, StreamPrecheck};
    use crate::tls::{TlsClientConfig, TlsConfig};

    #[cfg(target_os = "linux")]
    const RTLD_FLAGS: c_int = 1;
    #[cfg(target_os = "macos")]
    const RTLD_FLAGS: c_int = 1 | 4;

    #[cfg(target_os = "linux")]
    const SSL_LIBS: &[&[u8]] = &[b"libssl.so.3\0", b"libssl.so\0"];
    #[cfg(target_os = "linux")]
    const CRYPTO_LIBS: &[&[u8]] = &[b"libcrypto.so.3\0", b"libcrypto.so\0"];

    #[cfg(target_os = "macos")]
    const SSL_LIBS: &[&[u8]] = &[
        b"/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib\0",
        b"/usr/local/opt/openssl@3/lib/libssl.3.dylib\0",
        b"libssl.3.dylib\0",
        b"libssl.dylib\0",
    ];
    #[cfg(target_os = "macos")]
    const CRYPTO_LIBS: &[&[u8]] = &[
        b"/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib\0",
        b"/usr/local/opt/openssl@3/lib/libcrypto.3.dylib\0",
        b"libcrypto.3.dylib\0",
        b"libcrypto.dylib\0",
    ];

    const SSL_FILETYPE_PEM: c_int = 1;
    const SSL_CTRL_SET_TLSEXT_SERVERNAME_CB: c_int = 53;
    const SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG: c_int = 54;
    const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
    const SSL_CTRL_CHAIN: c_int = 88;
    const SSL_CTRL_GET_CHAIN_CERTS: c_int = 115;
    const TLSEXT_NAMETYPE_HOST_NAME: c_int = 0;

    const SSL_VERIFY_NONE: c_int = 0x00;
    const SSL_VERIFY_PEER: c_int = 0x01;
    const SSL_VERIFY_FAIL_IF_NO_PEER_CERT: c_int = 0x02;

    const SSL_ERROR_WANT_READ: c_int = 2;
    const SSL_ERROR_WANT_WRITE: c_int = 3;

    const SSL_TLSEXT_ERR_OK: c_int = 0;
    const SSL_TLSEXT_ERR_ALERT_FATAL: c_int = 2;
    const SSL_TLSEXT_ERR_NOACK: c_int = 3;
    const OPENSSL_NPN_NEGOTIATED: c_int = 1;

    // OpenSSL 3.5+ QUIC constants (verified via C headers on macOS 3.6.1 & Linux 3.5.9).
    const SSL_INCOMING_STREAM_POLICY_ACCEPT: c_int = 1;
    const SSL_DEFAULT_STREAM_MODE_NONE: u32 = 0;
    const SSL_STREAM_FLAG_UNI: u64 = 1;
    const SSL_STREAM_FLAG_NO_BLOCK: u64 = 2;
    const SSL_STREAM_FLAG_ADVANCE: u64 = 4;
    const SSL_ACCEPT_STREAM_NO_BLOCK: u64 = 1;
    const SSL_ACCEPT_CONNECTION_NO_BLOCK: u64 = 1;
    const SSL_STREAM_TYPE_READ: c_int = 1;
    const SSL_STREAM_TYPE_BIDI: c_int = 3;
    const SSL_STREAM_STATE_FINISHED: c_int = 3;
    const SSL_STREAM_STATE_RESET_LOCAL: c_int = 4;
    const SSL_STREAM_STATE_RESET_REMOTE: c_int = 5;
    const SSL_STREAM_STATE_CONN_CLOSED: c_int = 6;
    const SSL_SHUTDOWN_FLAG_RAPID: u64 = 1;
    const SSL_SHUTDOWN_FLAG_NO_BLOCK: u64 = 4;
    const BIO_NOCLOSE: c_int = 0;

    #[cfg(target_os = "linux")]
    const AF_INET: c_int = 2;
    #[cfg(target_os = "linux")]
    const AF_INET6: c_int = 10;
    #[cfg(target_os = "macos")]
    const AF_INET: c_int = 2;
    #[cfg(target_os = "macos")]
    const AF_INET6: c_int = 30;

    const POLLIN: i16 = 0x0001;
    const H3_ALPN_WIRE: &[u8] = b"\x02h3";

    #[cfg(target_os = "linux")]
    type NfdsT = c_ulong;
    #[cfg(target_os = "macos")]
    type NfdsT = c_uint;

    #[repr(C)]
    struct PollFd {
        fd: c_int,
        events: i16,
        revents: i16,
    }

    #[cfg(target_os = "linux")]
    #[repr(C)]
    #[derive(Default)]
    struct TimeVal {
        tv_sec: c_long,
        tv_usec: c_long,
    }

    #[cfg(target_os = "macos")]
    #[repr(C)]
    #[derive(Default)]
    struct TimeVal {
        tv_sec: c_long,
        tv_usec: c_int,
    }

    #[repr(C)]
    struct SslShutdownExArgs {
        quic_error_code: u64,
        quic_reason: *const c_char,
    }

    #[repr(C)]
    struct SslStreamResetArgs {
        quic_error_code: u64,
    }

    extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn poll(fds: *mut PollFd, nfds: NfdsT, timeout: c_int) -> c_int;
    }

    type AlpnSelectCb = unsafe extern "C" fn(
        *mut c_void,
        *mut *const u8,
        *mut u8,
        *const u8,
        c_uint,
        *mut c_void,
    ) -> c_int;
    type GenericCallback = unsafe extern "C" fn();

    type MethodFn = unsafe extern "C" fn() -> *const c_void;
    type SslCtxNewFn = unsafe extern "C" fn(*const c_void) -> *mut c_void;
    type SslCtxFreeFn = unsafe extern "C" fn(*mut c_void);
    type SslCtxUseCertChainFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
    type SslCtxUsePrivateKeyFn = unsafe extern "C" fn(*mut c_void, *const c_char, c_int) -> c_int;
    type SslCtxCheckPrivateKeyFn = unsafe extern "C" fn(*const c_void) -> c_int;
    type SslCtxCtrlFn = unsafe extern "C" fn(*mut c_void, c_int, c_long, *mut c_void) -> c_long;
    type SslCtxCallbackCtrlFn =
        unsafe extern "C" fn(*mut c_void, c_int, Option<GenericCallback>) -> c_long;
    type SslCtxSetAlpnCbFn = unsafe extern "C" fn(*mut c_void, AlpnSelectCb, *mut c_void);
    type SslCtxSetAlpnProtosFn = unsafe extern "C" fn(*mut c_void, *const u8, c_uint) -> c_int;
    type SslSelectNextProtoFn =
        unsafe extern "C" fn(*mut *mut u8, *mut u8, *const u8, c_uint, *const u8, c_uint) -> c_int;
    type SslCtxSetVerifyFn = unsafe extern "C" fn(*mut c_void, c_int, *const c_void);
    type SslCtxLoadVerifyLocationsFn =
        unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int;
    type SslCtxSetDefaultVerifyPathsFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type SslLoadClientCaFileFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
    type SslCtxSetClientCaListFn = unsafe extern "C" fn(*mut c_void, *mut c_void);

    type SslNewFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    type SslNewListenerFn = unsafe extern "C" fn(*mut c_void, u64) -> *mut c_void;
    type SslListenFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type SslFreeFn = unsafe extern "C" fn(*mut c_void);
    type SslSetFdFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
    type SslSetBioFn = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
    type SslSetBlockingModeFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
    type SslAcceptConnectionFn = unsafe extern "C" fn(*mut c_void, u64) -> *mut c_void;
    type SslAcceptStreamFn = unsafe extern "C" fn(*mut c_void, u64) -> *mut c_void;
    type SslNewStreamFn = unsafe extern "C" fn(*mut c_void, u64) -> *mut c_void;
    type SslSetDefaultStreamModeFn = unsafe extern "C" fn(*mut c_void, u32) -> c_int;
    type SslSetIncomingStreamPolicyFn = unsafe extern "C" fn(*mut c_void, c_int, u64) -> c_int;
    type SslHandleEventsFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type SslGetEventTimeoutFn =
        unsafe extern "C" fn(*mut c_void, *mut TimeVal, *mut c_int) -> c_int;
    type SslStreamConcludeFn = unsafe extern "C" fn(*mut c_void, u64) -> c_int;
    type SslStreamResetFn =
        unsafe extern "C" fn(*mut c_void, *const SslStreamResetArgs, usize) -> c_int;
    type SslGetStreamIdFn = unsafe extern "C" fn(*mut c_void) -> u64;
    type SslGetStreamTypeFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type SslGetStreamStateFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type SslSet1InitialPeerAddrFn = unsafe extern "C" fn(*mut c_void, *const c_void) -> c_int;
    type SslShutdownExFn =
        unsafe extern "C" fn(*mut c_void, u64, *const SslShutdownExArgs, usize) -> c_int;
    type SslConnectFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type SslReadExFn = unsafe extern "C" fn(*mut c_void, *mut c_void, usize, *mut usize) -> c_int;
    type SslWriteExFn =
        unsafe extern "C" fn(*mut c_void, *const c_void, usize, *mut usize) -> c_int;
    type SslGetErrorFn = unsafe extern "C" fn(*const c_void, c_int) -> c_int;
    type SslCtrlFn = unsafe extern "C" fn(*mut c_void, c_int, c_long, *mut c_void) -> c_long;
    type SslSet1HostFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
    type SslSet1IpAscFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
    type SslGet0ParamFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    type X509VerifyParamSet1IpAscFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
    type SslGetServernameFn = unsafe extern "C" fn(*const c_void, c_int) -> *const c_char;
    type SslSetSslCtxFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    type SslCtxGet0CertFn = unsafe extern "C" fn(*const c_void) -> *mut c_void;
    type SslCtxGet0PkeyFn = unsafe extern "C" fn(*const c_void) -> *mut c_void;
    type SslUseCertFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;
    type SslUsePkeyFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;
    type SslGet1PeerCertFn = unsafe extern "C" fn(*const c_void) -> *mut c_void;

    type BioNewDgramFn = unsafe extern "C" fn(c_int, c_int) -> *mut c_void;
    type BioAddrNewFn = unsafe extern "C" fn() -> *mut c_void;
    type BioAddrFreeFn = unsafe extern "C" fn(*mut c_void);
    type BioAddrRawmakeFn =
        unsafe extern "C" fn(*mut c_void, c_int, *const c_void, usize, u16) -> c_int;
    type X509FreeFn = unsafe extern "C" fn(*mut c_void);
    type X509GetSubjectNameFn = unsafe extern "C" fn(*const c_void) -> *mut c_void;
    type X509NameOnelineFn = unsafe extern "C" fn(*const c_void, *mut c_char, c_int) -> *mut c_char;
    type ErrGetErrorFn = unsafe extern "C" fn() -> c_ulong;
    type ErrErrorStringNFn = unsafe extern "C" fn(c_ulong, *mut c_char, usize);

    struct QuicApi {
        quic_server_method: MethodFn,
        quic_client_method: MethodFn,
        ssl_ctx_new: SslCtxNewFn,
        ssl_ctx_free: SslCtxFreeFn,
        ssl_ctx_use_cert_chain: SslCtxUseCertChainFn,
        ssl_ctx_use_private_key: SslCtxUsePrivateKeyFn,
        ssl_ctx_check_private_key: SslCtxCheckPrivateKeyFn,
        ssl_ctx_ctrl: SslCtxCtrlFn,
        ssl_ctx_callback_ctrl: SslCtxCallbackCtrlFn,
        ssl_ctx_set_alpn_cb: SslCtxSetAlpnCbFn,
        ssl_ctx_set_alpn_protos: SslCtxSetAlpnProtosFn,
        ssl_select_next_proto: SslSelectNextProtoFn,
        ssl_ctx_set_verify: SslCtxSetVerifyFn,
        ssl_ctx_load_verify_locations: SslCtxLoadVerifyLocationsFn,
        ssl_ctx_set_default_verify_paths: SslCtxSetDefaultVerifyPathsFn,
        ssl_load_client_ca_file: SslLoadClientCaFileFn,
        ssl_ctx_set_client_ca_list: SslCtxSetClientCaListFn,
        ssl_new: SslNewFn,
        ssl_new_listener: SslNewListenerFn,
        ssl_listen: SslListenFn,
        ssl_free: SslFreeFn,
        ssl_set_fd: SslSetFdFn,
        ssl_set_bio: SslSetBioFn,
        ssl_set_blocking_mode: SslSetBlockingModeFn,
        ssl_accept_connection: SslAcceptConnectionFn,
        ssl_accept_stream: SslAcceptStreamFn,
        ssl_new_stream: SslNewStreamFn,
        ssl_set_default_stream_mode: SslSetDefaultStreamModeFn,
        ssl_set_incoming_stream_policy: SslSetIncomingStreamPolicyFn,
        ssl_handle_events: SslHandleEventsFn,
        ssl_get_event_timeout: SslGetEventTimeoutFn,
        ssl_stream_conclude: SslStreamConcludeFn,
        ssl_stream_reset: SslStreamResetFn,
        ssl_get_stream_id: SslGetStreamIdFn,
        ssl_get_stream_type: SslGetStreamTypeFn,
        ssl_get_stream_read_state: SslGetStreamStateFn,
        ssl_set1_initial_peer_addr: SslSet1InitialPeerAddrFn,
        ssl_shutdown_ex: SslShutdownExFn,
        ssl_connect: SslConnectFn,
        ssl_read_ex: SslReadExFn,
        ssl_write_ex: SslWriteExFn,
        ssl_get_error: SslGetErrorFn,
        ssl_ctrl: SslCtrlFn,
        ssl_set1_host: SslSet1HostFn,
        ssl_set1_ip_asc: Option<SslSet1IpAscFn>,
        ssl_get0_param: Option<SslGet0ParamFn>,
        x509_verify_param_set1_ip_asc: Option<X509VerifyParamSet1IpAscFn>,
        ssl_get_servername: SslGetServernameFn,
        ssl_set_ssl_ctx: SslSetSslCtxFn,
        ssl_ctx_get0_certificate: SslCtxGet0CertFn,
        ssl_ctx_get0_privatekey: SslCtxGet0PkeyFn,
        ssl_use_certificate: SslUseCertFn,
        ssl_use_privatekey: SslUsePkeyFn,
        ssl_get1_peer_cert: SslGet1PeerCertFn,
        bio_new_dgram: BioNewDgramFn,
        bio_addr_new: BioAddrNewFn,
        bio_addr_free: BioAddrFreeFn,
        bio_addr_rawmake: BioAddrRawmakeFn,
        x509_free: X509FreeFn,
        x509_get_subject_name: X509GetSubjectNameFn,
        x509_name_oneline: X509NameOnelineFn,
        err_get_error: ErrGetErrorFn,
        err_error_string_n: ErrErrorStringNFn,
    }

    unsafe impl Send for QuicApi {}
    unsafe impl Sync for QuicApi {}

    unsafe fn open_first(names: &[&[u8]]) -> *mut c_void {
        for name in names {
            let h = dlopen(name.as_ptr().cast(), RTLD_FLAGS);
            if !h.is_null() {
                return h;
            }
        }
        ptr::null_mut()
    }

    unsafe fn load_sym<T: Copy>(
        handle: *mut c_void,
        name: &[u8],
    ) -> std::result::Result<T, String> {
        let p = dlsym(handle, name.as_ptr().cast());
        if p.is_null() {
            let s = String::from_utf8_lossy(&name[..name.len().saturating_sub(1)]);
            return Err(format!("missing OpenSSL 3.5+ QUIC symbol `{s}`"));
        }
        Ok(std::mem::transmute_copy(&p))
    }

    unsafe fn load_opt_sym<T: Copy>(handle: *mut c_void, name: &[u8]) -> Option<T> {
        let p = dlsym(handle, name.as_ptr().cast());
        if p.is_null() {
            None
        } else {
            Some(std::mem::transmute_copy(&p))
        }
    }

    fn quic_api() -> Result<&'static QuicApi> {
        static API: OnceLock<std::result::Result<QuicApi, String>> = OnceLock::new();
        match API.get_or_init(|| unsafe {
            let ssl_h = open_first(SSL_LIBS);
            if ssl_h.is_null() {
                return Err("failed to load OpenSSL 3.5+ libssl".into());
            }
            let crypto_h = open_first(CRYPTO_LIBS);
            let ch = if crypto_h.is_null() { ssl_h } else { crypto_h };

            Ok(QuicApi {
                quic_server_method: load_sym(ssl_h, b"OSSL_QUIC_server_method\0")?,
                quic_client_method: load_sym(ssl_h, b"OSSL_QUIC_client_method\0")?,
                ssl_ctx_new: load_sym(ssl_h, b"SSL_CTX_new\0")?,
                ssl_ctx_free: load_sym(ssl_h, b"SSL_CTX_free\0")?,
                ssl_ctx_use_cert_chain: load_sym(ssl_h, b"SSL_CTX_use_certificate_chain_file\0")?,
                ssl_ctx_use_private_key: load_sym(ssl_h, b"SSL_CTX_use_PrivateKey_file\0")?,
                ssl_ctx_check_private_key: load_sym(ssl_h, b"SSL_CTX_check_private_key\0")?,
                ssl_ctx_ctrl: load_sym(ssl_h, b"SSL_CTX_ctrl\0")?,
                ssl_ctx_callback_ctrl: load_sym(ssl_h, b"SSL_CTX_callback_ctrl\0")?,
                ssl_ctx_set_alpn_cb: load_sym(ssl_h, b"SSL_CTX_set_alpn_select_cb\0")?,
                ssl_ctx_set_alpn_protos: load_sym(ssl_h, b"SSL_CTX_set_alpn_protos\0")?,
                ssl_select_next_proto: load_sym(ssl_h, b"SSL_select_next_proto\0")?,
                ssl_ctx_set_verify: load_sym(ssl_h, b"SSL_CTX_set_verify\0")?,
                ssl_ctx_load_verify_locations: load_sym(ssl_h, b"SSL_CTX_load_verify_locations\0")?,
                ssl_ctx_set_default_verify_paths: load_sym(
                    ssl_h,
                    b"SSL_CTX_set_default_verify_paths\0",
                )?,
                ssl_load_client_ca_file: load_sym(ssl_h, b"SSL_load_client_CA_file\0")?,
                ssl_ctx_set_client_ca_list: load_sym(ssl_h, b"SSL_CTX_set_client_CA_list\0")?,
                ssl_new: load_sym(ssl_h, b"SSL_new\0")?,
                ssl_new_listener: load_sym(ssl_h, b"SSL_new_listener\0")?,
                ssl_listen: load_sym(ssl_h, b"SSL_listen\0")?,
                ssl_free: load_sym(ssl_h, b"SSL_free\0")?,
                ssl_set_fd: load_sym(ssl_h, b"SSL_set_fd\0")?,
                ssl_set_bio: load_sym(ssl_h, b"SSL_set_bio\0")?,
                ssl_set_blocking_mode: load_sym(ssl_h, b"SSL_set_blocking_mode\0")?,
                ssl_accept_connection: load_sym(ssl_h, b"SSL_accept_connection\0")?,
                ssl_accept_stream: load_sym(ssl_h, b"SSL_accept_stream\0")?,
                ssl_new_stream: load_sym(ssl_h, b"SSL_new_stream\0")?,
                ssl_set_default_stream_mode: load_sym(ssl_h, b"SSL_set_default_stream_mode\0")?,
                ssl_set_incoming_stream_policy: load_sym(
                    ssl_h,
                    b"SSL_set_incoming_stream_policy\0",
                )?,
                ssl_handle_events: load_sym(ssl_h, b"SSL_handle_events\0")?,
                ssl_get_event_timeout: load_sym(ssl_h, b"SSL_get_event_timeout\0")?,
                ssl_stream_conclude: load_sym(ssl_h, b"SSL_stream_conclude\0")?,
                ssl_stream_reset: load_sym(ssl_h, b"SSL_stream_reset\0")?,
                ssl_get_stream_id: load_sym(ssl_h, b"SSL_get_stream_id\0")?,
                ssl_get_stream_type: load_sym(ssl_h, b"SSL_get_stream_type\0")?,
                ssl_get_stream_read_state: load_sym(ssl_h, b"SSL_get_stream_read_state\0")?,
                ssl_set1_initial_peer_addr: load_sym(ssl_h, b"SSL_set1_initial_peer_addr\0")?,
                ssl_shutdown_ex: load_sym(ssl_h, b"SSL_shutdown_ex\0")?,
                ssl_connect: load_sym(ssl_h, b"SSL_connect\0")?,
                ssl_read_ex: load_sym(ssl_h, b"SSL_read_ex\0")?,
                ssl_write_ex: load_sym(ssl_h, b"SSL_write_ex\0")?,
                ssl_get_error: load_sym(ssl_h, b"SSL_get_error\0")?,
                ssl_ctrl: load_sym(ssl_h, b"SSL_ctrl\0")?,
                ssl_set1_host: load_sym(ssl_h, b"SSL_set1_host\0")?,
                ssl_set1_ip_asc: load_opt_sym(ssl_h, b"SSL_set1_ip_asc\0"),
                ssl_get0_param: load_opt_sym(ssl_h, b"SSL_get0_param\0"),
                x509_verify_param_set1_ip_asc: load_opt_sym(ch, b"X509_VERIFY_PARAM_set1_ip_asc\0"),
                ssl_get_servername: load_sym(ssl_h, b"SSL_get_servername\0")?,
                ssl_set_ssl_ctx: load_sym(ssl_h, b"SSL_set_SSL_CTX\0")?,
                ssl_ctx_get0_certificate: load_sym(ssl_h, b"SSL_CTX_get0_certificate\0")?,
                ssl_ctx_get0_privatekey: load_sym(ssl_h, b"SSL_CTX_get0_privatekey\0")?,
                ssl_use_certificate: load_sym(ssl_h, b"SSL_use_certificate\0")?,
                ssl_use_privatekey: load_sym(ssl_h, b"SSL_use_PrivateKey\0")?,
                ssl_get1_peer_cert: load_sym(ssl_h, b"SSL_get1_peer_certificate\0")?,
                bio_new_dgram: load_sym(ch, b"BIO_new_dgram\0")?,
                bio_addr_new: load_sym(ch, b"BIO_ADDR_new\0")?,
                bio_addr_free: load_sym(ch, b"BIO_ADDR_free\0")?,
                bio_addr_rawmake: load_sym(ch, b"BIO_ADDR_rawmake\0")?,
                x509_free: load_sym(ch, b"X509_free\0")?,
                x509_get_subject_name: load_sym(ch, b"X509_get_subject_name\0")?,
                x509_name_oneline: load_sym(ch, b"X509_NAME_oneline\0")?,
                err_get_error: load_sym(ch, b"ERR_get_error\0")?,
                err_error_string_n: load_sym(ch, b"ERR_error_string_n\0")?,
            })
        }) {
            Ok(api) => Ok(api),
            Err(e) => Err(Error::Tls(e.clone())),
        }
    }

    pub fn quic_is_available() -> bool {
        quic_api().is_ok()
    }

    fn drain_openssl_errors(api: &QuicApi) -> String {
        let mut msgs = Vec::new();
        loop {
            let code = unsafe { (api.err_get_error)() };
            if code == 0 {
                break;
            }
            let mut buf = [0u8; 256];
            unsafe { (api.err_error_string_n)(code, buf.as_mut_ptr().cast(), buf.len()) };
            let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            msgs.push(String::from_utf8_lossy(&buf[..nul]).into_owned());
        }
        if msgs.is_empty() {
            "OpenSSL QUIC operation failed".to_owned()
        } else {
            msgs.join("; ")
        }
    }

    fn path_to_cstr(path: &Path) -> Result<CString> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| Error::Config(format!("invalid path: {}", path.display())))
    }

    unsafe extern "C" fn h3_alpn_select_cb(
        _ssl: *mut c_void,
        out: *mut *const u8,
        outlen: *mut u8,
        in_protos: *const u8,
        inlen: c_uint,
        _arg: *mut c_void,
    ) -> c_int {
        let Ok(api) = quic_api() else {
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        };
        let mut selected: *mut u8 = ptr::null_mut();
        let mut selected_len: u8 = 0;
        let rc = (api.ssl_select_next_proto)(
            &mut selected,
            &mut selected_len,
            H3_ALPN_WIRE.as_ptr(),
            H3_ALPN_WIRE.len() as c_uint,
            in_protos,
            inlen,
        );
        if rc == OPENSSL_NPN_NEGOTIATED {
            *out = selected;
            *outlen = selected_len;
            SSL_TLSEXT_ERR_OK
        } else {
            SSL_TLSEXT_ERR_ALERT_FATAL
        }
    }

    struct QuicCertBundle {
        api: &'static QuicApi,
        primary: *mut c_void,
        sni_exact: HashMap<String, *mut c_void>,
        sni_wildcards: Vec<(String, *mut c_void)>,
    }

    unsafe impl Send for QuicCertBundle {}
    unsafe impl Sync for QuicCertBundle {}

    impl QuicCertBundle {
        fn build(api: &'static QuicApi, tls: &TlsConfig) -> Result<Self> {
            let primary = build_single_quic_server_ctx(
                api,
                &tls.cert_pem,
                &tls.key_pem,
                tls.client_ca_pem.as_deref(),
                tls.require_client_cert,
            )?;
            let mut sni_exact = HashMap::new();
            let mut sni_wildcards = Vec::new();
            for (host, cert, key) in &tls.sni_certs {
                let sni_ctx = match build_single_quic_server_ctx(
                    api,
                    cert,
                    key,
                    tls.client_ca_pem.as_deref(),
                    tls.require_client_cert,
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        unsafe {
                            for &c in sni_exact.values() {
                                (api.ssl_ctx_free)(c);
                            }
                            for &(_, c) in &sni_wildcards {
                                (api.ssl_ctx_free)(c);
                            }
                            (api.ssl_ctx_free)(primary);
                        }
                        return Err(e);
                    }
                };
                let lower = host.to_ascii_lowercase();
                if let Some(suffix) = lower.strip_prefix('*') {
                    sni_wildcards.push((suffix.to_owned(), sni_ctx));
                } else {
                    sni_exact.insert(lower, sni_ctx);
                }
            }
            Ok(Self {
                api,
                primary,
                sni_exact,
                sni_wildcards,
            })
        }

        fn select_ctx(&self, host: Option<&str>) -> *mut c_void {
            if let Some(h) = host {
                let lower = h.to_ascii_lowercase();
                if let Some(&ctx) = self.sni_exact.get(&lower) {
                    return ctx;
                }
                if let Some(dot) = lower.find('.') {
                    let suffix = &lower[dot..];
                    for (pat, ctx) in &self.sni_wildcards {
                        if pat == suffix {
                            return *ctx;
                        }
                    }
                }
            }
            self.primary
        }
    }

    impl Drop for QuicCertBundle {
        fn drop(&mut self) {
            unsafe {
                (self.api.ssl_ctx_free)(self.primary);
                for &c in self.sni_exact.values() {
                    (self.api.ssl_ctx_free)(c);
                }
                for &(_, c) in &self.sni_wildcards {
                    (self.api.ssl_ctx_free)(c);
                }
            }
        }
    }

    struct QuicCertState {
        current: QuicCertBundle,
        retired: Vec<QuicCertBundle>,
    }

    struct QuicCertStore {
        api: &'static QuicApi,
        state: RwLock<QuicCertState>,
    }

    impl QuicCertStore {
        fn new(tls: &TlsConfig) -> Result<Arc<Self>> {
            let api = quic_api()?;
            let current = QuicCertBundle::build(api, tls)?;
            Ok(Arc::new(Self {
                api,
                state: RwLock::new(QuicCertState {
                    current,
                    retired: Vec::new(),
                }),
            }))
        }

        fn reload(&self, tls: &TlsConfig) -> Result<()> {
            let next = QuicCertBundle::build(self.api, tls)?;
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            let prev = std::mem::replace(&mut guard.current, next);
            guard.retired.push(prev);
            Ok(())
        }
    }

    unsafe extern "C" fn quic_sni_cb(ssl: *mut c_void, _ad: *mut c_int, arg: *mut c_void) -> c_int {
        let Ok(api) = quic_api() else {
            return SSL_TLSEXT_ERR_NOACK;
        };
        if arg.is_null() {
            return SSL_TLSEXT_ERR_NOACK;
        }
        let store = &*(arg as *const QuicCertStore);
        let name_ptr = (api.ssl_get_servername)(ssl, TLSEXT_NAMETYPE_HOST_NAME);
        let host = if name_ptr.is_null() {
            None
        } else {
            CStr::from_ptr(name_ptr).to_str().ok()
        };
        let target_ctx = {
            let guard = store.state.read().unwrap_or_else(|e| e.into_inner());
            guard.current.select_ctx(host)
        };
        if (api.ssl_set_ssl_ctx)(ssl, target_ctx).is_null() {
            // OpenSSL 3.5/3.6 QUIC disallows `SSL_set_SSL_CTX` on QUIC SSL objects; drain any
            // error pushed by that attempt and apply leaf cert, private key, and chain in-memory.
            while (api.err_get_error)() != 0 {}
            let cert = (api.ssl_ctx_get0_certificate)(target_ctx);
            if !cert.is_null() {
                let _ = (api.ssl_use_certificate)(ssl, cert);
            }
            let pkey = (api.ssl_ctx_get0_privatekey)(target_ctx);
            if !pkey.is_null() {
                let _ = (api.ssl_use_privatekey)(ssl, pkey);
            }
            let mut chain: *mut c_void = ptr::null_mut();
            let _ = (api.ssl_ctx_ctrl)(
                target_ctx,
                SSL_CTRL_GET_CHAIN_CERTS,
                0,
                (&mut chain as *mut *mut c_void).cast(),
            );
            if !chain.is_null() {
                let _ = (api.ssl_ctrl)(ssl, SSL_CTRL_CHAIN, 1, chain);
            }
        }
        if host.is_some() {
            SSL_TLSEXT_ERR_OK
        } else {
            SSL_TLSEXT_ERR_NOACK
        }
    }

    fn build_single_quic_server_ctx(
        api: &QuicApi,
        cert_pem: &Path,
        key_pem: &Path,
        client_ca_pem: Option<&Path>,
        require_client_cert: bool,
    ) -> Result<*mut c_void> {
        let cert_c = path_to_cstr(cert_pem)?;
        let key_c = path_to_cstr(key_pem)?;
        let ca_c = client_ca_pem.map(path_to_cstr).transpose()?;
        let method = unsafe { (api.quic_server_method)() };
        if method.is_null() {
            return Err(Error::Tls(drain_openssl_errors(api)));
        }
        let ctx = unsafe { (api.ssl_ctx_new)(method) };
        if ctx.is_null() {
            return Err(Error::Tls(drain_openssl_errors(api)));
        }

        unsafe {
            if (api.ssl_ctx_use_cert_chain)(ctx, cert_c.as_ptr()) != 1 {
                let err = drain_openssl_errors(api);
                (api.ssl_ctx_free)(ctx);
                return Err(Error::Tls(format!(
                    "failed to load QUIC certificate {}: {err}",
                    cert_pem.display()
                )));
            }
            if (api.ssl_ctx_use_private_key)(ctx, key_c.as_ptr(), SSL_FILETYPE_PEM) != 1 {
                let err = drain_openssl_errors(api);
                (api.ssl_ctx_free)(ctx);
                return Err(Error::Tls(format!(
                    "failed to load QUIC private key {}: {err}",
                    key_pem.display()
                )));
            }
            if (api.ssl_ctx_check_private_key)(ctx) != 1 {
                let err = drain_openssl_errors(api);
                (api.ssl_ctx_free)(ctx);
                return Err(Error::Tls(format!("QUIC cert/key mismatch: {err}")));
            }
            (api.ssl_ctx_set_alpn_cb)(ctx, h3_alpn_select_cb, ptr::null_mut());

            if let (Some(ca_path), Some(ca_c)) = (client_ca_pem, ca_c.as_ref()) {
                if (api.ssl_ctx_load_verify_locations)(ctx, ca_c.as_ptr(), ptr::null()) != 1 {
                    let err = drain_openssl_errors(api);
                    (api.ssl_ctx_free)(ctx);
                    return Err(Error::Tls(format!(
                        "failed to load QUIC client CA {}: {err}",
                        ca_path.display()
                    )));
                }
                let ca_list = (api.ssl_load_client_ca_file)(ca_c.as_ptr());
                if !ca_list.is_null() {
                    (api.ssl_ctx_set_client_ca_list)(ctx, ca_list);
                }
                let mode = if require_client_cert {
                    SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT
                } else {
                    SSL_VERIFY_PEER
                };
                (api.ssl_ctx_set_verify)(ctx, mode, ptr::null());
            }
        }
        Ok(ctx)
    }

    const H3_QPACK_DYNAMIC_CAPACITY: u64 = 4096;
    const H3_QPACK_BLOCKED_STREAMS: u64 = 16;

    struct QuicListenerCtx {
        api: &'static QuicApi,
        base_ctx: *mut c_void,
        cert_store: Arc<QuicCertStore>,
    }

    unsafe impl Send for QuicListenerCtx {}

    impl QuicListenerCtx {
        fn new(tls: &TlsConfig, cert_store: Arc<QuicCertStore>) -> Result<Self> {
            let api = cert_store.api;
            let base_ctx = build_single_quic_server_ctx(
                api,
                &tls.cert_pem,
                &tls.key_pem,
                tls.client_ca_pem.as_deref(),
                tls.require_client_cert,
            )?;
            let store_ptr = Arc::as_ptr(&cert_store) as *mut c_void;
            unsafe {
                let cb: GenericCallback = std::mem::transmute::<
                    unsafe extern "C" fn(*mut c_void, *mut c_int, *mut c_void) -> c_int,
                    GenericCallback,
                >(quic_sni_cb);
                (api.ssl_ctx_callback_ctrl)(base_ctx, SSL_CTRL_SET_TLSEXT_SERVERNAME_CB, Some(cb));
                (api.ssl_ctx_ctrl)(base_ctx, SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG, 0, store_ptr);
            }
            Ok(Self {
                api,
                base_ctx,
                cert_store,
            })
        }
    }

    impl Drop for QuicListenerCtx {
        fn drop(&mut self) {
            unsafe {
                (self.api.ssl_ctx_free)(self.base_ctx);
            }
        }
    }

    struct PipeWaker {
        wake_fd: Arc<WakeFd>,
    }

    impl Wake for PipeWaker {
        fn wake(self: Arc<Self>) {
            self.wake_fd.signal();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.wake_fd.signal();
        }
    }

    struct DeferredH3Response {
        conn_id: u64,
        stream_id: u64,
        response: Response,
    }

    struct UniInStream {
        ssl: *mut c_void,
        buf: Vec<u8>,
        stream_type: Option<u64>,
        got_settings: bool,
        closed: bool,
    }

    struct H3ReadingBody {
        head_req: Option<Request>,
        body_buf: Vec<u8>,
        sink: Option<Box<dyn BodySink>>,
        declared_cl: Option<u64>,
        received_bytes: u64,
        max_body_bytes: usize,
        data_frame_remaining: u64,
        skip_frame_remaining: u64,
        trailers: HeaderMap,
        saw_trailers: bool,
    }

    enum H3ReqPhase {
        ReadingHeaders,
        ReadingBody(Box<H3ReadingBody>),
        Dispatched,
    }

    struct BidiReqStream {
        ssl: *mut c_void,
        in_buf: Vec<u8>,
        read_done: bool,
        phase: H3ReqPhase,
        suppress_body: bool,
        out_buf: Vec<u8>,
        out_pos: usize,
        out_done: bool,
        file_body: Option<FileBody>,
        stream_body: Option<Box<dyn BodyStream>>,
        concluded: bool,
    }

    struct H3Conn {
        id: u64,
        api: &'static QuicApi,
        ssl: *mut c_void,
        peer_cert_subject: Option<Arc<str>>,
        ctrl_out: Option<*mut c_void>,
        ctrl_out_buf: Vec<u8>,
        ctrl_out_pos: usize,
        qpack_enc_out: Option<*mut c_void>,
        qpack_enc_buf: Vec<u8>,
        qpack_enc_pos: usize,
        qpack_encoder: QpackDynamicEncoder,
        qpack_dec_out: Option<*mut c_void>,
        qpack_dec_buf: Vec<u8>,
        qpack_dec_pos: usize,
        qpack_table: QpackDynamicTable,
        uni_in: Vec<UniInStream>,
        req_streams: HashMap<u64, BidiReqStream>,
        last_activity: Instant,
        dead: bool,
    }

    impl Drop for H3Conn {
        fn drop(&mut self) {
            unsafe {
                // CRITICAL: free all child stream SSL* objects BEFORE freeing parent connection SSL*.
                for (_, st) in self.req_streams.drain() {
                    (self.api.ssl_free)(st.ssl);
                }
                for st in self.uni_in.drain(..) {
                    (self.api.ssl_free)(st.ssl);
                }
                if let Some(s) = self.ctrl_out.take() {
                    (self.api.ssl_free)(s);
                }
                if let Some(s) = self.qpack_enc_out.take() {
                    (self.api.ssl_free)(s);
                }
                if let Some(s) = self.qpack_dec_out.take() {
                    (self.api.ssl_free)(s);
                }
                let args = SslShutdownExArgs {
                    quic_error_code: H3_NO_ERROR,
                    quic_reason: ptr::null(),
                };
                (self.api.ssl_shutdown_ex)(
                    self.ssl,
                    SSL_SHUTDOWN_FLAG_RAPID | SSL_SHUTDOWN_FLAG_NO_BLOCK,
                    &args,
                    std::mem::size_of::<SslShutdownExArgs>(),
                );
                (self.api.ssl_free)(self.ssl);
            }
        }
    }

    struct H3WorkerHandle {
        wake_fd: Arc<WakeFd>,
        thread: Option<JoinHandle<()>>,
    }

    /// Running multi-worker HTTP/3 (QUIC/UDP) server handle managed alongside the TCP server.
    pub struct H3ServerHandle {
        addr: SocketAddr,
        stop_flag: Arc<AtomicBool>,
        cert_store: Arc<QuicCertStore>,
        workers: Vec<H3WorkerHandle>,
    }

    impl H3ServerHandle {
        pub fn addr(&self) -> SocketAddr {
            self.addr
        }

        /// Returns the number of active QUIC / HTTP/3 worker threads.
        pub fn worker_count(&self) -> usize {
            self.workers.len()
        }

        /// Zero-downtime hot reload of TLS certificates, SNI hosts, and mTLS CA bundles for QUIC.
        /// Existing QUIC connections stay uninterrupted; new handshakes immediately serve `tls`.
        pub fn reload_tls(&self, tls: &TlsConfig) -> Result<()> {
            self.cert_store.reload(tls)
        }

        pub fn shutdown(&mut self) {
            self.stop_flag.store(true, Ordering::SeqCst);
            for w in &self.workers {
                w.wake_fd.signal();
            }
            for w in &mut self.workers {
                if let Some(t) = w.thread.take() {
                    let _ = t.join();
                }
            }
        }
    }

    impl Drop for H3ServerHandle {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    /// Starts one or more `SO_REUSEPORT` zero-dependency OpenSSL 3.5+ QUIC / HTTP/3 worker loops.
    pub fn start_h3_server(
        udp_bind_addr: SocketAddr,
        allow_ephemeral_fallback: bool,
        tls: &TlsConfig,
        router: Arc<Router>,
        config: Arc<ServerConfig>,
    ) -> Result<H3ServerHandle> {
        let cert_store = QuicCertStore::new(tls)?;
        let desired_workers = config.http3_workers.max(1);

        let udp0 = match bind_reuseport_udp(udp_bind_addr) {
            Ok(s) => s,
            Err(_) if allow_ephemeral_fallback => {
                bind_reuseport_udp(SocketAddr::new(udp_bind_addr.ip(), 0))?
            }
            Err(e) => return Err(Error::Io(e)),
        };
        let bound_addr = udp0.local_addr()?;

        let mut udp_sockets = Vec::with_capacity(desired_workers);
        udp_sockets.push(udp0);
        for _ in 1..desired_workers {
            match bind_reuseport_udp(bound_addr) {
                Ok(s) => udp_sockets.push(s),
                Err(_) => break,
            }
        }

        let stop_flag = Arc::new(AtomicBool::new(false));
        let mut workers: Vec<H3WorkerHandle> = Vec::with_capacity(udp_sockets.len());

        struct SendListener(*mut c_void);
        unsafe impl Send for SendListener {}

        for (idx, udp) in udp_sockets.into_iter().enumerate() {
            let lctx = QuicListenerCtx::new(tls, Arc::clone(&cert_store))?;
            let listener = unsafe { (lctx.api.ssl_new_listener)(lctx.base_ctx, 0) };
            if listener.is_null() {
                let err = drain_openssl_errors(lctx.api);
                stop_flag.store(true, Ordering::SeqCst);
                for w in &mut workers {
                    w.wake_fd.signal();
                    if let Some(t) = w.thread.take() {
                        let _ = t.join();
                    }
                }
                return Err(Error::Tls(err));
            }
            unsafe {
                if (lctx.api.ssl_set_fd)(listener, udp.as_raw_fd()) != 1
                    || (lctx.api.ssl_set_blocking_mode)(listener, 0) != 1
                    || (lctx.api.ssl_listen)(listener) != 1
                {
                    let err = drain_openssl_errors(lctx.api);
                    (lctx.api.ssl_free)(listener);
                    stop_flag.store(true, Ordering::SeqCst);
                    for w in &mut workers {
                        w.wake_fd.signal();
                        if let Some(t) = w.thread.take() {
                            let _ = t.join();
                        }
                    }
                    return Err(Error::Tls(format!("failed to start QUIC listener: {err}")));
                }
            }

            let wake_fd = match WakeFd::new() {
                Ok(w) => Arc::new(w),
                Err(e) => {
                    unsafe {
                        (lctx.api.ssl_free)(listener);
                    }
                    stop_flag.store(true, Ordering::SeqCst);
                    for w in &mut workers {
                        w.wake_fd.signal();
                        if let Some(t) = w.thread.take() {
                            let _ = t.join();
                        }
                    }
                    return Err(e.into());
                }
            };
            let api = lctx.api;
            let send_listener = SendListener(listener);
            let bg_stop = Arc::clone(&stop_flag);
            let bg_wake = Arc::clone(&wake_fd);
            let bg_router = Arc::clone(&router);
            let bg_config = Arc::clone(&config);
            let thread = match thread::Builder::new()
                .name(format!("ferro-h3-{idx}"))
                .spawn(move || {
                    let send_listener = send_listener;
                    let listener_ptr = send_listener.0;
                    run_h3_loop(
                        lctx,
                        udp,
                        listener_ptr,
                        bg_router,
                        bg_config,
                        bg_stop,
                        bg_wake,
                    );
                }) {
                Ok(t) => t,
                Err(e) => {
                    unsafe {
                        (api.ssl_free)(listener);
                    }
                    stop_flag.store(true, Ordering::SeqCst);
                    for w in &mut workers {
                        w.wake_fd.signal();
                        if let Some(t) = w.thread.take() {
                            let _ = t.join();
                        }
                    }
                    return Err(e.into());
                }
            };

            workers.push(H3WorkerHandle {
                wake_fd,
                thread: Some(thread),
            });
        }

        Ok(H3ServerHandle {
            addr: bound_addr,
            stop_flag,
            cert_store,
            workers,
        })
    }

    fn run_h3_loop(
        ctx: QuicListenerCtx,
        udp: UdpSocket,
        listener: *mut c_void,
        router: Arc<Router>,
        config: Arc<ServerConfig>,
        stop_flag: Arc<AtomicBool>,
        wake_fd: Arc<WakeFd>,
    ) {
        let api = ctx.api;
        let _cert_store_guard = Arc::clone(&ctx.cert_store);
        let udp_fd = udp.as_raw_fd();
        let wake_raw = wake_fd.read_raw_fd();
        let mut conns: Vec<H3Conn> = Vec::new();
        let mut next_conn_id: u64 = 1;
        let deferred_queue: Arc<Mutex<Vec<DeferredH3Response>>> = Arc::new(Mutex::new(Vec::new()));
        let mut date_cache = DateCache::new();
        let pipe_waker = Waker::from(Arc::new(PipeWaker {
            wake_fd: Arc::clone(&wake_fd),
        }));
        let mut read_scratch = vec![0u8; 16 * 1024];
        let mut file_scratch = vec![0u8; 64 * 1024];

        let max_head_buf = config.limits.max_header_bytes.saturating_add(64 * 1024);
        let idle_timeout = config.timeouts.keep_alive_idle.max(Duration::from_secs(30));

        while !stop_flag.load(Ordering::Relaxed) {
            unsafe {
                (api.ssl_handle_events)(listener);
            }

            // 1. Accept any newly established QUIC connections.
            loop {
                let conn_ssl = unsafe {
                    (api.ssl_accept_connection)(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK)
                };
                if conn_ssl.is_null() {
                    break;
                }
                unsafe {
                    (api.ssl_set_blocking_mode)(conn_ssl, 0);
                    (api.ssl_set_default_stream_mode)(conn_ssl, SSL_DEFAULT_STREAM_MODE_NONE);
                    (api.ssl_set_incoming_stream_policy)(
                        conn_ssl,
                        SSL_INCOMING_STREAM_POLICY_ACCEPT,
                        0,
                    );
                }

                let peer_cert_subject = extract_peer_cert_subject(api, conn_ssl);
                let mut ctrl_out_buf = Vec::with_capacity(32);
                write_h3_control_stream_init_with_qpack(
                    config.limits.max_header_bytes as u64,
                    H3_QPACK_DYNAMIC_CAPACITY,
                    H3_QPACK_BLOCKED_STREAMS,
                    &mut ctrl_out_buf,
                );
                let mut qpack_enc_buf = Vec::with_capacity(64);
                encode_varint(H3_STREAM_QPACK_ENCODER, &mut qpack_enc_buf);
                let mut qpack_dec_buf = Vec::with_capacity(32);
                encode_varint(H3_STREAM_QPACK_DECODER, &mut qpack_dec_buf);

                let cid = next_conn_id;
                next_conn_id += 1;
                conns.push(H3Conn {
                    id: cid,
                    api,
                    ssl: conn_ssl,
                    peer_cert_subject,
                    ctrl_out: None,
                    ctrl_out_buf,
                    ctrl_out_pos: 0,
                    qpack_enc_out: None,
                    qpack_enc_buf,
                    qpack_enc_pos: 0,
                    qpack_encoder: QpackDynamicEncoder::new(),
                    qpack_dec_out: None,
                    qpack_dec_buf,
                    qpack_dec_pos: 0,
                    qpack_table: QpackDynamicTable::new(H3_QPACK_DYNAMIC_CAPACITY as usize),
                    uni_in: Vec::new(),
                    req_streams: HashMap::new(),
                    last_activity: Instant::now(),
                    dead: false,
                });
            }

            // 2. Deliver any async / blocking responses completed on background tasks.
            let ready_deferred: Vec<DeferredH3Response> = {
                let mut q = deferred_queue.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *q)
            };
            if !ready_deferred.is_empty() {
                let date = date_cache.current().to_owned();
                for item in ready_deferred {
                    if let Some(conn) = conns.iter_mut().find(|c| c.id == item.conn_id) {
                        if let Some(st) = conn.req_streams.get_mut(&item.stream_id) {
                            attach_h3_response(
                                item.stream_id,
                                st,
                                item.response,
                                &date,
                                &config.server_name,
                                &mut conn.qpack_encoder,
                                &mut conn.qpack_enc_buf,
                            );
                            flush_uni_buf(
                                api,
                                conn.qpack_enc_out,
                                &mut conn.qpack_enc_buf,
                                &mut conn.qpack_enc_pos,
                            );
                            conn.last_activity = Instant::now();
                        }
                    }
                }
            }

            // 3. Drive every active QUIC connection.
            let now = Instant::now();
            for conn in &mut conns {
                unsafe {
                    (api.ssl_handle_events)(conn.ssl);
                }

                // Lazily open server critical unidirectional streams once peer transport parameters
                // (initial_max_streams_uni / initial_max_stream_data_uni) are negotiated.
                // Avoiding SSL_STREAM_FLAG_ADVANCE prevents OpenSSL 3.5/3.6 from leaving pre-handshake
                // uni streams stuck with zero TX stream flow-control credit.
                if conn.ctrl_out.is_none() {
                    conn.ctrl_out = try_open_uni_stream(api, conn.ssl);
                }
                if conn.ctrl_out.is_some() && conn.qpack_enc_out.is_none() {
                    conn.qpack_enc_out = try_open_uni_stream(api, conn.ssl);
                }
                if conn.qpack_enc_out.is_some() && conn.qpack_dec_out.is_none() {
                    conn.qpack_dec_out = try_open_uni_stream(api, conn.ssl);
                }

                // Flush server's critical unidirectional streams (Control + QPACK enc/dec).
                flush_uni_buf(
                    api,
                    conn.ctrl_out,
                    &mut conn.ctrl_out_buf,
                    &mut conn.ctrl_out_pos,
                );
                flush_uni_buf(
                    api,
                    conn.qpack_enc_out,
                    &mut conn.qpack_enc_buf,
                    &mut conn.qpack_enc_pos,
                );
                flush_uni_buf(
                    api,
                    conn.qpack_dec_out,
                    &mut conn.qpack_dec_buf,
                    &mut conn.qpack_dec_pos,
                );

                // Accept newly opened peer streams (bidi request streams + uni control/QPACK).
                loop {
                    let st =
                        unsafe { (api.ssl_accept_stream)(conn.ssl, SSL_ACCEPT_STREAM_NO_BLOCK) };
                    if st.is_null() {
                        break;
                    }
                    conn.last_activity = now;
                    let stype = unsafe { (api.ssl_get_stream_type)(st) };
                    if stype == SSL_STREAM_TYPE_BIDI {
                        let sid = unsafe { (api.ssl_get_stream_id)(st) };
                        conn.req_streams.insert(
                            sid,
                            BidiReqStream {
                                ssl: st,
                                in_buf: Vec::with_capacity(1024),
                                read_done: false,
                                phase: H3ReqPhase::ReadingHeaders,
                                suppress_body: false,
                                out_buf: Vec::new(),
                                out_pos: 0,
                                out_done: false,
                                file_body: None,
                                stream_body: None,
                                concluded: false,
                            },
                        );
                    } else if stype == SSL_STREAM_TYPE_READ {
                        conn.uni_in.push(UniInStream {
                            ssl: st,
                            buf: Vec::with_capacity(64),
                            stream_type: None,
                            got_settings: false,
                            closed: false,
                        });
                    } else {
                        unsafe { (api.ssl_free)(st) };
                    }
                }

                // Drain client unidirectional streams (Control SETTINGS, QPACK encoder/decoder).
                for u in &mut conn.uni_in {
                    if u.closed {
                        continue;
                    }
                    loop {
                        let mut n = 0usize;
                        let ok = unsafe {
                            (api.ssl_read_ex)(
                                u.ssl,
                                read_scratch.as_mut_ptr().cast(),
                                read_scratch.len(),
                                &mut n,
                            )
                        };
                        if ok == 1 && n > 0 {
                            conn.last_activity = now;
                            if u.buf.len() < 32 * 1024 {
                                u.buf.extend_from_slice(&read_scratch[..n]);
                            }
                        } else {
                            let state = unsafe { (api.ssl_get_stream_read_state)(u.ssl) };
                            if matches!(
                                state,
                                SSL_STREAM_STATE_FINISHED
                                    | SSL_STREAM_STATE_RESET_REMOTE
                                    | SSL_STREAM_STATE_CONN_CLOSED
                            ) {
                                u.closed = true;
                                if state == SSL_STREAM_STATE_CONN_CLOSED {
                                    conn.dead = true;
                                }
                            }
                            break;
                        }
                    }
                    if u.stream_type.is_none() {
                        if let Some((stype, consumed)) = decode_varint(&u.buf) {
                            u.stream_type = Some(stype);
                            u.buf.drain(..consumed);
                        }
                    }
                    match u.stream_type {
                        Some(H3_STREAM_CONTROL) if !u.got_settings => {
                            if let H3FrameParse::Frame {
                                frame_type,
                                payload,
                                consumed,
                            } = parse_h3_frame(&u.buf, 16 * 1024)
                            {
                                if frame_type == H3_FRAME_SETTINGS {
                                    match parse_h3_settings(payload) {
                                        Ok(settings) => {
                                            let mut qpack_cap = 0u64;
                                            let mut qpack_blocked = 0u64;
                                            for (id, val) in settings {
                                                if id == H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY {
                                                    qpack_cap = val;
                                                } else if id == H3_SETTINGS_QPACK_BLOCKED_STREAMS {
                                                    qpack_blocked = val;
                                                }
                                            }
                                            if conn.qpack_enc_out.is_none() {
                                                conn.qpack_enc_out =
                                                    try_open_uni_stream(api, conn.ssl);
                                            }
                                            if conn.qpack_enc_out.is_some() {
                                                conn.qpack_encoder.configure_peer(
                                                    qpack_cap.min(usize::MAX as u64) as usize,
                                                    qpack_blocked.min(usize::MAX as u64) as usize,
                                                    &mut conn.qpack_enc_buf,
                                                );
                                            }
                                        }
                                        Err(_) => {
                                            conn.dead = true;
                                        }
                                    }
                                    u.got_settings = true;
                                    u.buf.drain(..consumed);
                                } else {
                                    conn.dead = true;
                                }
                            }
                        }
                        Some(H3_STREAM_QPACK_ENCODER) => {
                            if !u.buf.is_empty() {
                                match conn.qpack_table.decode_encoder_stream(&u.buf) {
                                    Ok(consumed) => {
                                        if consumed > 0 {
                                            u.buf.drain(..consumed);
                                        }
                                    }
                                    Err(_) => {
                                        conn.dead = true;
                                    }
                                }
                            }
                        }
                        Some(H3_STREAM_QPACK_DECODER) => {
                            if !u.buf.is_empty() {
                                match conn.qpack_encoder.feed_decoder_stream(&u.buf) {
                                    Ok(consumed) => {
                                        if consumed > 0 {
                                            u.buf.drain(..consumed);
                                        }
                                    }
                                    Err(_) => {
                                        conn.dead = true;
                                    }
                                }
                            }
                        }
                        Some(other) if other != H3_STREAM_CONTROL && !u.buf.is_empty() => {
                            u.buf.clear();
                        }
                        _ => {}
                    }
                }

                // Drive all bidirectional HTTP/3 request streams incrementally (supporting O(1)-RAM BodySink).
                let mut finished_sids = Vec::new();
                let date = date_cache.current().to_owned();
                let conn_id = conn.id;
                let peer_cert_subject = conn.peer_cert_subject.clone();

                for (&sid, st) in conn.req_streams.iter_mut() {
                    // A. Read incoming request bytes and process frames incrementally.
                    if !st.read_done && !matches!(st.phase, H3ReqPhase::Dispatched) {
                        loop {
                            let mut n = 0usize;
                            let ok = unsafe {
                                (api.ssl_read_ex)(
                                    st.ssl,
                                    read_scratch.as_mut_ptr().cast(),
                                    read_scratch.len(),
                                    &mut n,
                                )
                            };
                            if ok == 1 && n > 0 {
                                conn.last_activity = now;
                                if matches!(st.phase, H3ReqPhase::ReadingHeaders)
                                    && st.in_buf.len().saturating_add(n) > max_head_buf
                                {
                                    reset_quic_stream(api, st.ssl, H3_MESSAGE_ERROR);
                                    finished_sids.push(sid);
                                    break;
                                }
                                st.in_buf.extend_from_slice(&read_scratch[..n]);
                                if let Err(h3_err) = drive_h3_request_frames(
                                    sid,
                                    conn_id,
                                    st,
                                    &conn.qpack_table,
                                    &mut conn.qpack_dec_buf,
                                    &mut conn.qpack_encoder,
                                    &mut conn.qpack_enc_buf,
                                    &peer_cert_subject,
                                    &router,
                                    &config,
                                    &deferred_queue,
                                    &wake_fd,
                                    &date,
                                ) {
                                    reset_quic_stream(api, st.ssl, h3_err);
                                    finished_sids.push(sid);
                                    break;
                                }
                                if matches!(st.phase, H3ReqPhase::Dispatched) {
                                    break;
                                }
                            } else {
                                let state = unsafe { (api.ssl_get_stream_read_state)(st.ssl) };
                                match state {
                                    SSL_STREAM_STATE_FINISHED => {
                                        st.read_done = true;
                                    }
                                    SSL_STREAM_STATE_RESET_REMOTE
                                    | SSL_STREAM_STATE_RESET_LOCAL => {
                                        finished_sids.push(sid);
                                    }
                                    SSL_STREAM_STATE_CONN_CLOSED => {
                                        conn.dead = true;
                                        finished_sids.push(sid);
                                    }
                                    _ => {}
                                }
                                break;
                            }
                        }
                    }

                    if finished_sids.last() == Some(&sid) {
                        continue;
                    }

                    // B. Re-drive frames (e.g. if QPACK dynamic table advanced or stream hit FIN).
                    if !matches!(st.phase, H3ReqPhase::Dispatched) {
                        if let Err(h3_err) = drive_h3_request_frames(
                            sid,
                            conn_id,
                            st,
                            &conn.qpack_table,
                            &mut conn.qpack_dec_buf,
                            &mut conn.qpack_encoder,
                            &mut conn.qpack_enc_buf,
                            &peer_cert_subject,
                            &router,
                            &config,
                            &deferred_queue,
                            &wake_fd,
                            &date,
                        ) {
                            reset_quic_stream(api, st.ssl, h3_err);
                            finished_sids.push(sid);
                            continue;
                        }
                    }

                    // Flush any newly emitted QPACK encoder stream inserts BEFORE sending response HEADERS.
                    if conn.qpack_enc_pos < conn.qpack_enc_buf.len() {
                        flush_uni_buf(
                            api,
                            conn.qpack_enc_out,
                            &mut conn.qpack_enc_buf,
                            &mut conn.qpack_enc_pos,
                        );
                    }

                    // C. Pump streaming file or BodyStream chunks into out_buf.
                    if matches!(st.phase, H3ReqPhase::Dispatched) && !st.concluded {
                        if st.out_pos == st.out_buf.len() {
                            st.out_buf.clear();
                            st.out_pos = 0;

                            if let Some(ref mut fb) = st.file_body {
                                let want = (fb.length as usize).min(file_scratch.len());
                                if want == 0 {
                                    st.file_body = None;
                                    st.out_done = true;
                                } else {
                                    match read_file_at(
                                        &fb.file,
                                        fb.offset,
                                        &mut file_scratch[..want],
                                    ) {
                                        Ok(n) if n > 0 => {
                                            fb.offset += n as u64;
                                            fb.length -= n as u64;
                                            encode_h3_data(&file_scratch[..n], &mut st.out_buf);
                                            if fb.length == 0 {
                                                st.file_body = None;
                                                st.out_done = true;
                                            }
                                        }
                                        _ => {
                                            st.file_body = None;
                                            st.out_done = true;
                                        }
                                    }
                                }
                            } else if let Some(ref mut body_stream) = st.stream_body {
                                match body_stream.poll_chunk(&pipe_waker) {
                                    StreamPoll::Ready(chunk) => {
                                        if !chunk.is_empty() {
                                            encode_h3_data(&chunk, &mut st.out_buf);
                                        }
                                    }
                                    StreamPoll::Pending => {}
                                    StreamPoll::Done => {
                                        if let Some(trailers) =
                                            body_stream.trailers().filter(|t| !t.is_empty())
                                        {
                                            let mut tb = Vec::with_capacity(64);
                                            tb.push(0x00);
                                            tb.push(0x00);
                                            for (k, v) in trailers.iter() {
                                                let lower = k.to_ascii_lowercase();
                                                encode_qpack_field(
                                                    lower.as_bytes(),
                                                    v.as_bytes(),
                                                    &mut tb,
                                                );
                                            }
                                            write_h3_frame(H3_FRAME_HEADERS, &tb, &mut st.out_buf);
                                        }
                                        st.stream_body = None;
                                        st.out_done = true;
                                    }
                                }
                            }
                        }

                        // Flush out_buf to QUIC stream.
                        while st.out_pos < st.out_buf.len() {
                            let mut written = 0usize;
                            let ok = unsafe {
                                (api.ssl_write_ex)(
                                    st.ssl,
                                    st.out_buf[st.out_pos..].as_ptr().cast(),
                                    st.out_buf.len() - st.out_pos,
                                    &mut written,
                                )
                            };
                            if ok == 1 && written > 0 {
                                st.out_pos += written;
                                conn.last_activity = now;
                            } else {
                                break;
                            }
                        }

                        if st.out_pos == st.out_buf.len()
                            && st.out_done
                            && unsafe { (api.ssl_stream_conclude)(st.ssl, 0) } == 1
                        {
                            st.concluded = true;
                            finished_sids.push(sid);
                        }
                    }
                }

                // Flush any newly queued QPACK Encoder instructions & Section Acknowledgments promptly.
                flush_uni_buf(
                    api,
                    conn.qpack_enc_out,
                    &mut conn.qpack_enc_buf,
                    &mut conn.qpack_enc_pos,
                );
                flush_uni_buf(
                    api,
                    conn.qpack_dec_out,
                    &mut conn.qpack_dec_buf,
                    &mut conn.qpack_dec_pos,
                );

                for sid in finished_sids {
                    if let Some(st) = conn.req_streams.remove(&sid) {
                        unsafe { (api.ssl_free)(st.ssl) };
                    }
                }

                // Push newly queued response frames out onto UDP immediately.
                unsafe {
                    (api.ssl_handle_events)(conn.ssl);
                }

                if conn.req_streams.is_empty()
                    && now.duration_since(conn.last_activity) > idle_timeout
                {
                    conn.dead = true;
                }
            }

            conns.retain(|c| !c.dead);

            unsafe {
                (api.ssl_handle_events)(listener);
            }

            if stop_flag.load(Ordering::Relaxed) {
                break;
            }

            // Compute next QUIC timer deadline across listener and active connections.
            let mut wait_ms: c_int = 25;
            if let Some(ms) = next_timeout_ms(api, listener) {
                wait_ms = wait_ms.min(ms);
            }
            for conn in &conns {
                if let Some(ms) = next_timeout_ms(api, conn.ssl) {
                    wait_ms = wait_ms.min(ms);
                }
                // If any stream still has buffered bytes ready to flush, wake promptly.
                if conn
                    .req_streams
                    .values()
                    .any(|s| s.out_pos < s.out_buf.len() || (s.out_done && !s.concluded))
                {
                    wait_ms = wait_ms.min(1);
                }
            }

            let mut fds = [
                PollFd {
                    fd: udp_fd,
                    events: POLLIN,
                    revents: 0,
                },
                PollFd {
                    fd: wake_raw,
                    events: POLLIN,
                    revents: 0,
                },
            ];
            let _ = unsafe { poll(fds.as_mut_ptr(), 2 as NfdsT, wait_ms) };
            if (fds[1].revents & POLLIN) != 0 {
                wake_fd.drain();
            }
        }

        // Drop all connections first, then free listener before QuicListenerCtx & cert_store drop!
        conns.clear();
        unsafe {
            (api.ssl_free)(listener);
        }
        drop(ctx);
        drop(_cert_store_guard);
        drop(udp);
    }

    fn try_open_uni_stream(api: &QuicApi, conn_ssl: *mut c_void) -> Option<*mut c_void> {
        let s = unsafe {
            (api.ssl_new_stream)(conn_ssl, SSL_STREAM_FLAG_UNI | SSL_STREAM_FLAG_NO_BLOCK)
        };
        if s.is_null() {
            // Drain SSL_R_STREAM_COUNT_LIMITED or pre-handshake error so OpenSSL error stack stays clean.
            while unsafe { (api.err_get_error)() } != 0 {}
            None
        } else {
            Some(s)
        }
    }

    fn flush_uni_buf(
        api: &QuicApi,
        stream: Option<*mut c_void>,
        buf: &mut Vec<u8>,
        pos: &mut usize,
    ) {
        let Some(s) = stream else {
            return;
        };
        while *pos < buf.len() {
            let mut written = 0usize;
            let ok = unsafe {
                (api.ssl_write_ex)(
                    s,
                    buf[*pos..].as_ptr().cast(),
                    buf.len() - *pos,
                    &mut written,
                )
            };
            if ok == 1 && written > 0 {
                *pos += written;
            } else {
                break;
            }
        }
        if *pos == buf.len() && !buf.is_empty() {
            buf.clear();
            *pos = 0;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn drive_h3_request_frames(
        sid: u64,
        conn_id: u64,
        st: &mut BidiReqStream,
        qpack_table: &QpackDynamicTable,
        qpack_dec_buf: &mut Vec<u8>,
        qpack_encoder: &mut QpackDynamicEncoder,
        qpack_enc_buf: &mut Vec<u8>,
        peer_cert_subject: &Option<Arc<str>>,
        router: &Arc<Router>,
        config: &Arc<ServerConfig>,
        deferred_queue: &Arc<Mutex<Vec<DeferredH3Response>>>,
        wake_fd: &Arc<WakeFd>,
        date: &str,
    ) -> std::result::Result<(), u64> {
        loop {
            match st.phase {
                H3ReqPhase::Dispatched => return Ok(()),
                H3ReqPhase::ReadingHeaders => {
                    let max_frame = config.limits.max_header_bytes.saturating_add(4096);
                    match parse_h3_frame(&st.in_buf, max_frame) {
                        H3FrameParse::NeedMore => {
                            if st.read_done {
                                return Err(H3_MESSAGE_ERROR);
                            }
                            return Ok(());
                        }
                        H3FrameParse::TooLarge => return Err(H3_MESSAGE_ERROR),
                        H3FrameParse::Frame {
                            frame_type,
                            payload,
                            consumed,
                        } => {
                            if is_reserved_h2_frame(frame_type)
                                || matches!(frame_type, 0x03 | 0x04 | 0x05 | 0x07 | 0x0D)
                                || frame_type == H3_FRAME_DATA
                            {
                                return Err(H3_FRAME_UNEXPECTED);
                            }
                            if frame_type != H3_FRAME_HEADERS {
                                // RFC 9114 §7.2.8: ignore unknown/GREASE frames.
                                st.in_buf.drain(..consumed);
                                continue;
                            }
                            let (mut head_req, declared_cl, used_dynamic) =
                                match decode_h3_request_headers(
                                    payload,
                                    qpack_table,
                                    None,
                                    peer_cert_subject.clone(),
                                    config.limits.max_header_bytes,
                                    config.limits.max_header_count,
                                ) {
                                    Ok(v) => v,
                                    Err(H3HeadError::QpackBlocked) => return Ok(()),
                                    Err(H3HeadError::Error(code)) => return Err(code),
                                };
                            st.in_buf.drain(..consumed);
                            if used_dynamic {
                                encode_qpack_section_ack(sid, qpack_dec_buf);
                            }
                            st.suppress_body = *head_req.method() == Method::Head;

                            match router.prepare_body(&mut head_req, false) {
                                StreamPrecheck::Reject(resp) => {
                                    attach_h3_response(
                                        sid,
                                        st,
                                        resp,
                                        date,
                                        &config.server_name,
                                        qpack_encoder,
                                        qpack_enc_buf,
                                    );
                                    st.phase = H3ReqPhase::Dispatched;
                                    return Ok(());
                                }
                                StreamPrecheck::Stream { sink, max_body } => {
                                    if declared_cl.is_some_and(|cl| cl > max_body as u64) {
                                        let resp =
                                            Response::error_text(StatusCode::PAYLOAD_TOO_LARGE);
                                        attach_h3_response(
                                            sid,
                                            st,
                                            resp,
                                            date,
                                            &config.server_name,
                                            qpack_encoder,
                                            qpack_enc_buf,
                                        );
                                        st.phase = H3ReqPhase::Dispatched;
                                        return Ok(());
                                    }
                                    st.phase = H3ReqPhase::ReadingBody(Box::new(H3ReadingBody {
                                        head_req: None,
                                        body_buf: Vec::new(),
                                        sink: Some(sink),
                                        declared_cl,
                                        received_bytes: 0,
                                        max_body_bytes: max_body,
                                        data_frame_remaining: 0,
                                        skip_frame_remaining: 0,
                                        trailers: HeaderMap::new(),
                                        saw_trailers: false,
                                    }));
                                }
                                StreamPrecheck::Buffered { max_body } => {
                                    let effective_max =
                                        max_body.unwrap_or(config.limits.max_body_bytes);
                                    if declared_cl.is_some_and(|cl| cl > effective_max as u64) {
                                        let resp =
                                            Response::error_text(StatusCode::PAYLOAD_TOO_LARGE);
                                        attach_h3_response(
                                            sid,
                                            st,
                                            resp,
                                            date,
                                            &config.server_name,
                                            qpack_encoder,
                                            qpack_enc_buf,
                                        );
                                        st.phase = H3ReqPhase::Dispatched;
                                        return Ok(());
                                    }
                                    st.phase = H3ReqPhase::ReadingBody(Box::new(H3ReadingBody {
                                        head_req: Some(head_req),
                                        body_buf: Vec::new(),
                                        sink: None,
                                        declared_cl,
                                        received_bytes: 0,
                                        max_body_bytes: effective_max,
                                        data_frame_remaining: 0,
                                        skip_frame_remaining: 0,
                                        trailers: HeaderMap::new(),
                                        saw_trailers: false,
                                    }));
                                }
                            }
                        }
                    }
                }
                H3ReqPhase::ReadingBody(ref mut rb) => {
                    // 1. Stream active DATA frame payload bytes incrementally (O(1) RAM for BodySink).
                    if rb.data_frame_remaining > 0 {
                        if st.in_buf.is_empty() {
                            if st.read_done {
                                return Err(H3_FRAME_ERROR);
                            }
                            return Ok(());
                        }
                        let take = st.in_buf.len().min(rb.data_frame_remaining as usize);
                        let next_total = rb.received_bytes.saturating_add(take as u64);
                        if next_total > rb.max_body_bytes as u64 {
                            let resp = Response::error_text(StatusCode::PAYLOAD_TOO_LARGE);
                            attach_h3_response(
                                sid,
                                st,
                                resp,
                                date,
                                &config.server_name,
                                qpack_encoder,
                                qpack_enc_buf,
                            );
                            st.phase = H3ReqPhase::Dispatched;
                            return Ok(());
                        }
                        rb.received_bytes = next_total;
                        rb.data_frame_remaining -= take as u64;
                        if let Some(ref mut active_sink) = rb.sink {
                            let chunk_res =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    active_sink.on_chunk(&st.in_buf[..take])
                                }))
                                .unwrap_or_else(|_| {
                                    eprintln!(
                                        "ferro-http: handler panicked in HTTP/3 BodySink::on_chunk"
                                    );
                                    Err(Response::internal_error())
                                });
                            st.in_buf.drain(..take);
                            if let Err(early_resp) = chunk_res {
                                attach_h3_response(
                                    sid,
                                    st,
                                    early_resp,
                                    date,
                                    &config.server_name,
                                    qpack_encoder,
                                    qpack_enc_buf,
                                );
                                st.phase = H3ReqPhase::Dispatched;
                                return Ok(());
                            }
                        } else {
                            rb.body_buf.extend_from_slice(&st.in_buf[..take]);
                            st.in_buf.drain(..take);
                        }
                        continue;
                    }

                    // 2. Skip payload of any unknown/GREASE frame.
                    if rb.skip_frame_remaining > 0 {
                        if st.in_buf.is_empty() {
                            if st.read_done {
                                return Err(H3_FRAME_ERROR);
                            }
                            return Ok(());
                        }
                        let take = st.in_buf.len().min(rb.skip_frame_remaining as usize);
                        st.in_buf.drain(..take);
                        rb.skip_frame_remaining -= take as u64;
                        continue;
                    }

                    // 3. Parse next frame header if bytes exist.
                    if !st.in_buf.is_empty() {
                        let Some((frame_type, t_len)) = decode_varint(&st.in_buf) else {
                            if st.read_done {
                                return Err(H3_FRAME_ERROR);
                            }
                            return Ok(());
                        };
                        let Some((frame_len, l_len)) = decode_varint(&st.in_buf[t_len..]) else {
                            if st.read_done {
                                return Err(H3_FRAME_ERROR);
                            }
                            return Ok(());
                        };
                        let hdr_len = t_len + l_len;
                        if is_reserved_h2_frame(frame_type)
                            || matches!(frame_type, 0x03 | 0x04 | 0x05 | 0x07 | 0x0D)
                        {
                            return Err(H3_FRAME_UNEXPECTED);
                        }
                        match frame_type {
                            H3_FRAME_DATA => {
                                if rb.saw_trailers {
                                    return Err(H3_FRAME_UNEXPECTED);
                                }
                                if rb.received_bytes.saturating_add(frame_len)
                                    > rb.max_body_bytes as u64
                                {
                                    let resp = Response::error_text(StatusCode::PAYLOAD_TOO_LARGE);
                                    attach_h3_response(
                                        sid,
                                        st,
                                        resp,
                                        date,
                                        &config.server_name,
                                        qpack_encoder,
                                        qpack_enc_buf,
                                    );
                                    st.phase = H3ReqPhase::Dispatched;
                                    return Ok(());
                                }
                                st.in_buf.drain(..hdr_len);
                                rb.data_frame_remaining = frame_len;
                                continue;
                            }
                            H3_FRAME_HEADERS => {
                                if rb.saw_trailers {
                                    return Err(H3_FRAME_UNEXPECTED);
                                }
                                let max_hdr = config.limits.max_header_bytes.saturating_add(4096);
                                if frame_len > max_hdr as u64 {
                                    return Err(H3_MESSAGE_ERROR);
                                }
                                let total = hdr_len + frame_len as usize;
                                if st.in_buf.len() < total {
                                    if st.read_done {
                                        return Err(H3_FRAME_ERROR);
                                    }
                                    return Ok(());
                                }
                                let (decoded_trailers, used_dynamic) = match decode_h3_trailers(
                                    &st.in_buf[hdr_len..total],
                                    qpack_table,
                                    config.limits.max_header_bytes,
                                    config.limits.max_header_count,
                                ) {
                                    Ok(v) => v,
                                    Err(H3HeadError::QpackBlocked) => return Ok(()),
                                    Err(H3HeadError::Error(code)) => return Err(code),
                                };
                                st.in_buf.drain(..total);
                                if used_dynamic {
                                    encode_qpack_section_ack(sid, qpack_dec_buf);
                                }
                                rb.trailers = decoded_trailers;
                                rb.saw_trailers = true;
                                continue;
                            }
                            _ => {
                                st.in_buf.drain(..hdr_len);
                                rb.skip_frame_remaining = frame_len;
                                continue;
                            }
                        }
                    }

                    // 4. Buffer empty: if FIN arrived, finalize sink or dispatch buffered request!
                    if !st.read_done {
                        return Ok(());
                    }
                    if rb.declared_cl.is_some_and(|cl| cl != rb.received_bytes) {
                        return Err(H3_MESSAGE_ERROR);
                    }

                    let phase = std::mem::replace(&mut st.phase, H3ReqPhase::Dispatched);
                    let H3ReqPhase::ReadingBody(rb) = phase else {
                        unreachable!()
                    };
                    let H3ReadingBody {
                        head_req,
                        body_buf,
                        sink,
                        trailers,
                        ..
                    } = *rb;

                    if let Some(active_sink) = sink {
                        let outcome =
                            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                                active_sink.finish(trailers)
                            }))
                            .unwrap_or_else(|payload| {
                                log_h3_handler_panic(payload.as_ref());
                                crate::routing::BodySinkFinish::Ready(Response::internal_error())
                            });
                        match outcome {
                            crate::routing::BodySinkFinish::Ready(resp) => {
                                attach_h3_response(
                                    sid,
                                    st,
                                    resp,
                                    date,
                                    &config.server_name,
                                    qpack_encoder,
                                    qpack_enc_buf,
                                );
                            }
                            crate::routing::BodySinkFinish::Async(fut) => {
                                let q = Arc::clone(deferred_queue);
                                let w = Arc::clone(wake_fd);
                                spawn(async move {
                                    let resp = CatchUnwindH3Future(fut).await;
                                    q.lock().unwrap_or_else(|e| e.into_inner()).push(
                                        DeferredH3Response {
                                            conn_id,
                                            stream_id: sid,
                                            response: resp,
                                        },
                                    );
                                    w.signal();
                                });
                            }
                        }
                        return Ok(());
                    }

                    let mut req = head_req.ok_or(H3_MESSAGE_ERROR)?;
                    req.set_body(body_buf);
                    req.set_trailers(trailers);

                    match router.resolve(&req) {
                        ResolvedRoute::Inline { handler, params } => {
                            let resp = run_h3_catching_panic(|| {
                                router.execute_handler(req, handler.as_ref(), params)
                            });
                            attach_h3_response(
                                sid,
                                st,
                                resp,
                                date,
                                &config.server_name,
                                qpack_encoder,
                                qpack_enc_buf,
                            );
                        }
                        ResolvedRoute::BuiltIn(resp) => {
                            let resp = run_h3_catching_panic(|| router.execute_builtin(req, resp));
                            attach_h3_response(
                                sid,
                                st,
                                resp,
                                date,
                                &config.server_name,
                                qpack_encoder,
                                qpack_enc_buf,
                            );
                        }
                        ResolvedRoute::Blocking { handler, params } => {
                            let r = Arc::clone(router);
                            let q = Arc::clone(deferred_queue);
                            let w = Arc::clone(wake_fd);
                            spawn(async move {
                                let resp = spawn_blocking(move || {
                                    r.execute_handler(req, handler.as_ref(), params)
                                })
                                .await
                                .unwrap_or_else(|_| Response::internal_error());
                                q.lock().unwrap_or_else(|e| e.into_inner()).push(
                                    DeferredH3Response {
                                        conn_id,
                                        stream_id: sid,
                                        response: resp,
                                    },
                                );
                                w.signal();
                            });
                        }
                        ResolvedRoute::Async { handler, params } => {
                            let fut =
                                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    router.execute_async(req, handler, params)
                                })) {
                                    Ok(f) => f,
                                    Err(_) => {
                                        eprintln!(
                                            "ferro-http: HTTP/3 async handler setup panicked"
                                        );
                                        attach_h3_response(
                                            sid,
                                            st,
                                            Response::internal_error(),
                                            date,
                                            &config.server_name,
                                            qpack_encoder,
                                            qpack_enc_buf,
                                        );
                                        return Ok(());
                                    }
                                };
                            let q = Arc::clone(deferred_queue);
                            let w = Arc::clone(wake_fd);
                            spawn(async move {
                                let resp = CatchUnwindH3Future(fut).await;
                                q.lock().unwrap_or_else(|e| e.into_inner()).push(
                                    DeferredH3Response {
                                        conn_id,
                                        stream_id: sid,
                                        response: resp,
                                    },
                                );
                                w.signal();
                            });
                        }
                    }
                    return Ok(());
                }
            }
        }
    }

    fn log_h3_handler_panic(payload: &(dyn std::any::Any + Send)) {
        if let Some(s) = payload.downcast_ref::<&str>() {
            eprintln!("ferro-http: caught HTTP/3 handler panic: {s}");
        } else if let Some(s) = payload.downcast_ref::<String>() {
            eprintln!("ferro-http: caught HTTP/3 handler panic: {s}");
        } else {
            eprintln!("ferro-http: caught HTTP/3 handler panic");
        }
    }

    fn run_h3_catching_panic<F: FnOnce() -> Response>(f: F) -> Response {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
            Ok(resp) => resp,
            Err(payload) => {
                log_h3_handler_panic(payload.as_ref());
                Response::internal_error()
            }
        }
    }

    struct CatchUnwindH3Future(crate::async_rt::BoxFuture<'static, Response>);

    impl std::future::Future for CatchUnwindH3Future {
        type Output = Response;

        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.0.as_mut().poll(cx)
            })) {
                Ok(p) => p,
                Err(payload) => {
                    log_h3_handler_panic(payload.as_ref());
                    std::task::Poll::Ready(Response::internal_error())
                }
            }
        }
    }

    fn attach_h3_response(
        sid: u64,
        st: &mut BidiReqStream,
        resp: Response,
        date: &str,
        server_name: &str,
        qpack_encoder: &mut QpackDynamicEncoder,
        qpack_enc_buf: &mut Vec<u8>,
    ) {
        let (status, headers, _early_hints, body, _force_close) = resp.into_parts();
        let forbids = status.forbids_body();
        let no_body = st.suppress_body || forbids;

        match body {
            Body::Empty => {
                let cl = if forbids { None } else { Some(0) };
                encode_h3_response_head_dynamic(
                    sid,
                    status,
                    &headers,
                    cl,
                    date,
                    server_name,
                    qpack_encoder,
                    qpack_enc_buf,
                    &mut st.out_buf,
                );
                st.out_done = true;
            }
            Body::Static(b) => {
                let cl = if forbids { None } else { Some(b.len() as u64) };
                encode_h3_response_head_dynamic(
                    sid,
                    status,
                    &headers,
                    cl,
                    date,
                    server_name,
                    qpack_encoder,
                    qpack_enc_buf,
                    &mut st.out_buf,
                );
                if !no_body && !b.is_empty() {
                    encode_h3_data(b, &mut st.out_buf);
                }
                st.out_done = true;
            }
            Body::Bytes(b) => {
                let cl = if forbids { None } else { Some(b.len() as u64) };
                encode_h3_response_head_dynamic(
                    sid,
                    status,
                    &headers,
                    cl,
                    date,
                    server_name,
                    qpack_encoder,
                    qpack_enc_buf,
                    &mut st.out_buf,
                );
                if !no_body && !b.is_empty() {
                    encode_h3_data(&b, &mut st.out_buf);
                }
                st.out_done = true;
            }
            Body::File(fb) => {
                let cl = if forbids { None } else { Some(fb.length) };
                encode_h3_response_head_dynamic(
                    sid,
                    status,
                    &headers,
                    cl,
                    date,
                    server_name,
                    qpack_encoder,
                    qpack_enc_buf,
                    &mut st.out_buf,
                );
                if no_body || fb.length == 0 {
                    st.out_done = true;
                } else {
                    st.file_body = Some(fb);
                    st.out_done = false;
                }
            }
            Body::Stream(stream) => {
                encode_h3_response_head_dynamic(
                    sid,
                    status,
                    &headers,
                    None,
                    date,
                    server_name,
                    qpack_encoder,
                    qpack_enc_buf,
                    &mut st.out_buf,
                );
                if no_body {
                    st.out_done = true;
                } else {
                    st.stream_body = Some(stream);
                    st.out_done = false;
                }
            }
        }
    }

    fn reset_quic_stream(api: &QuicApi, ssl: *mut c_void, err_code: u64) {
        let args = SslStreamResetArgs {
            quic_error_code: err_code,
        };
        unsafe {
            (api.ssl_stream_reset)(ssl, &args, std::mem::size_of::<SslStreamResetArgs>());
        }
    }

    fn next_timeout_ms(api: &QuicApi, ssl: *mut c_void) -> Option<c_int> {
        let mut tv = TimeVal::default();
        let mut is_inf: c_int = 1;
        if unsafe { (api.ssl_get_event_timeout)(ssl, &mut tv, &mut is_inf) } != 1 || is_inf != 0 {
            return None;
        }
        #[allow(clippy::unnecessary_cast)]
        let sec = tv.tv_sec as i64;
        #[allow(clippy::unnecessary_cast)]
        let usec = tv.tv_usec as i64;
        let ms = sec.saturating_mul(1000).saturating_add(usec / 1000);
        Some(ms.clamp(0, 25) as c_int)
    }

    fn extract_peer_cert_subject(api: &QuicApi, ssl: *mut c_void) -> Option<Arc<str>> {
        let cert = unsafe { (api.ssl_get1_peer_cert)(ssl) };
        if cert.is_null() {
            return None;
        }
        let name = unsafe { (api.x509_get_subject_name)(cert) };
        let res = if !name.is_null() {
            let mut buf = [0u8; 512];
            let p = unsafe {
                (api.x509_name_oneline)(name, buf.as_mut_ptr().cast(), buf.len() as c_int)
            };
            if !p.is_null() {
                let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                std::str::from_utf8(&buf[..nul]).ok().map(Arc::from)
            } else {
                None
            }
        } else {
            None
        };
        unsafe { (api.x509_free)(cert) };
        res
    }

    fn read_file_at(file: &std::fs::File, offset: u64, dst: &mut [u8]) -> io::Result<usize> {
        use std::os::unix::fs::FileExt;
        file.read_at(dst, offset)
    }

    // -----------------------------------------------------------------------
    // Outbound HTTP/3 (QUIC) Client (`H3Client`)
    // -----------------------------------------------------------------------

    struct ClientUniIn {
        ssl: *mut c_void,
        buf: Vec<u8>,
        stream_type: Option<u64>,
        closed: bool,
    }

    /// Multiplexed, zero-dependency HTTP/3 (RFC 9114) client over OpenSSL 3.5+ QUIC.
    pub struct H3Client {
        api: &'static QuicApi,
        udp: UdpSocket,
        ctx: *mut c_void,
        ssl: *mut c_void,
        ctrl_out: *mut c_void,
        qpack_enc_out: Option<*mut c_void>,
        qpack_dec_out: Option<*mut c_void>,
        qpack_dec_buf: Vec<u8>,
        qpack_dec_pos: usize,
        qpack_table: QpackDynamicTable,
        uni_in: Vec<ClientUniIn>,
        default_authority: String,
        timeout: Duration,
        max_response_bytes: usize,
    }

    unsafe impl Send for H3Client {}

    impl Drop for H3Client {
        fn drop(&mut self) {
            unsafe {
                for u in self.uni_in.drain(..) {
                    (self.api.ssl_free)(u.ssl);
                }
                if let Some(s) = self.qpack_enc_out.take() {
                    (self.api.ssl_free)(s);
                }
                if let Some(s) = self.qpack_dec_out.take() {
                    (self.api.ssl_free)(s);
                }
                (self.api.ssl_free)(self.ctrl_out);
                let args = SslShutdownExArgs {
                    quic_error_code: H3_NO_ERROR,
                    quic_reason: ptr::null(),
                };
                (self.api.ssl_shutdown_ex)(
                    self.ssl,
                    SSL_SHUTDOWN_FLAG_RAPID | SSL_SHUTDOWN_FLAG_NO_BLOCK,
                    &args,
                    std::mem::size_of::<SslShutdownExArgs>(),
                );
                (self.api.ssl_free)(self.ssl);
                (self.api.ssl_ctx_free)(self.ctx);
            }
        }
    }

    type H3ResponseWithTrailers = (StatusCode, HeaderMap, Vec<u8>, HeaderMap);

    struct ClientReqStream {
        ssl: *mut c_void,
        req_wire: Vec<u8>,
        req_pos: usize,
        concluded: bool,
        resp_buf: Vec<u8>,
        read_done: bool,
    }

    impl H3Client {
        /// Connects a multiplexed HTTP/3 (QUIC) client session to `addr`.
        pub fn connect(
            addr: SocketAddr,
            server_name: impl Into<String>,
            ca_pem: Option<std::path::PathBuf>,
            insecure_skip_verify: bool,
            timeout: Duration,
        ) -> Result<Self> {
            let sni = server_name.into();
            let authority = if sni.contains(':') && !sni.starts_with('[') {
                format!("[{sni}]:{}", addr.port())
            } else {
                format!("{sni}:{}", addr.port())
            };
            let tls_cfg = TlsClientConfig {
                server_name: sni,
                insecure_skip_verify,
                ca_pem,
                alpn_protocols: vec!["h3".to_owned()],
            };
            Self::connect_sync(addr, authority, &tls_cfg, timeout, 16 * 1024 * 1024)
        }

        /// Connects a new QUIC / HTTP/3 session to `addr` using SNI/verification from `tls_cfg`.
        pub(crate) fn connect_sync(
            addr: SocketAddr,
            default_authority: String,
            tls_cfg: &TlsClientConfig,
            timeout: Duration,
            max_response_bytes: usize,
        ) -> Result<Self> {
            let api = quic_api()?;
            let bind_ip: IpAddr = match addr {
                SocketAddr::V4(_) => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                SocketAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            };
            let udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0))?;
            udp.connect(addr)?;
            udp.set_nonblocking(true)?;

            let method = unsafe { (api.quic_client_method)() };
            if method.is_null() {
                return Err(Error::Tls(drain_openssl_errors(api)));
            }
            let ctx = unsafe { (api.ssl_ctx_new)(method) };
            if ctx.is_null() {
                return Err(Error::Tls(drain_openssl_errors(api)));
            }

            unsafe {
                if (api.ssl_ctx_set_alpn_protos)(
                    ctx,
                    H3_ALPN_WIRE.as_ptr(),
                    H3_ALPN_WIRE.len() as c_uint,
                ) != 0
                {
                    let err = drain_openssl_errors(api);
                    (api.ssl_ctx_free)(ctx);
                    return Err(Error::Tls(err));
                }

                if tls_cfg.insecure_skip_verify {
                    (api.ssl_ctx_set_verify)(ctx, SSL_VERIFY_NONE, ptr::null());
                } else {
                    (api.ssl_ctx_set_verify)(ctx, SSL_VERIFY_PEER, ptr::null());
                    if let Some(ref ca) = tls_cfg.ca_pem {
                        let ca_c = match path_to_cstr(ca) {
                            Ok(c) => c,
                            Err(e) => {
                                (api.ssl_ctx_free)(ctx);
                                return Err(e);
                            }
                        };
                        if (api.ssl_ctx_load_verify_locations)(ctx, ca_c.as_ptr(), ptr::null()) != 1
                        {
                            let err = drain_openssl_errors(api);
                            (api.ssl_ctx_free)(ctx);
                            return Err(Error::Tls(format!(
                                "failed to load CA {}: {err}",
                                ca.display()
                            )));
                        }
                    } else {
                        let _ = (api.ssl_ctx_set_default_verify_paths)(ctx);
                    }
                }
            }

            let ssl = unsafe { (api.ssl_new)(ctx) };
            if ssl.is_null() {
                let err = drain_openssl_errors(api);
                unsafe { (api.ssl_ctx_free)(ctx) };
                return Err(Error::Tls(err));
            }

            let bio = unsafe { (api.bio_new_dgram)(udp.as_raw_fd(), BIO_NOCLOSE) };
            if bio.is_null() {
                let err = drain_openssl_errors(api);
                unsafe {
                    (api.ssl_free)(ssl);
                    (api.ssl_ctx_free)(ctx);
                }
                return Err(Error::Tls(err));
            }
            unsafe {
                (api.ssl_set_bio)(ssl, bio, bio);
            }

            // Set initial peer address for QUIC datagram transmission.
            let peer_bio_addr = unsafe { (api.bio_addr_new)() };
            if peer_bio_addr.is_null() {
                unsafe {
                    (api.ssl_free)(ssl);
                    (api.ssl_ctx_free)(ctx);
                }
                return Err(Error::Tls("BIO_ADDR_new failed".into()));
            }
            let make_ok = match addr {
                SocketAddr::V4(v4) => {
                    let oct = v4.ip().octets();
                    unsafe {
                        (api.bio_addr_rawmake)(
                            peer_bio_addr,
                            AF_INET,
                            oct.as_ptr().cast(),
                            oct.len(),
                            v4.port().to_be(),
                        )
                    }
                }
                SocketAddr::V6(v6) => {
                    let oct = v6.ip().octets();
                    unsafe {
                        (api.bio_addr_rawmake)(
                            peer_bio_addr,
                            AF_INET6,
                            oct.as_ptr().cast(),
                            oct.len(),
                            v6.port().to_be(),
                        )
                    }
                }
            };
            let peer_ok = if make_ok == 1 {
                unsafe { (api.ssl_set1_initial_peer_addr)(ssl, peer_bio_addr) == 1 }
            } else {
                false
            };
            unsafe { (api.bio_addr_free)(peer_bio_addr) };
            if !peer_ok {
                let err = drain_openssl_errors(api);
                unsafe {
                    (api.ssl_free)(ssl);
                    (api.ssl_ctx_free)(ctx);
                }
                return Err(Error::Tls(format!(
                    "SSL_set1_initial_peer_addr failed: {err}"
                )));
            }

            let raw_name = tls_cfg.server_name.trim();
            let unbracketed = raw_name
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(raw_name);
            let is_ip = !unbracketed.is_empty() && unbracketed.parse::<IpAddr>().is_ok();

            if raw_name.is_empty() {
                if !tls_cfg.insecure_skip_verify {
                    unsafe {
                        (api.ssl_free)(ssl);
                        (api.ssl_ctx_free)(ctx);
                    }
                    return Err(Error::Tls(
                        "TLS certificate verification requires a non-empty server_name".into(),
                    ));
                }
            } else if is_ip {
                // RFC 6066 §3: do not send IP literals in SNI host_name; verify against IP SANs.
                if !tls_cfg.insecure_skip_verify {
                    let ip_c = match CString::new(unbracketed) {
                        Ok(c) => c,
                        Err(_) => {
                            unsafe {
                                (api.ssl_free)(ssl);
                                (api.ssl_ctx_free)(ctx);
                            }
                            return Err(Error::Tls(
                                "server IP address contains interior NUL".into(),
                            ));
                        }
                    };
                    let ok = unsafe {
                        if let Some(set1_ip) = api.ssl_set1_ip_asc {
                            set1_ip(ssl, ip_c.as_ptr()) == 1
                        } else if let (Some(get0_param), Some(set1_ip)) =
                            (api.ssl_get0_param, api.x509_verify_param_set1_ip_asc)
                        {
                            let param = get0_param(ssl);
                            !param.is_null() && set1_ip(param, ip_c.as_ptr()) == 1
                        } else {
                            (api.ssl_free)(ssl);
                            (api.ssl_ctx_free)(ctx);
                            return Err(Error::Tls(
                                "OpenSSL IP identity verification symbols unavailable".into(),
                            ));
                        }
                    };
                    if !ok {
                        let err = drain_openssl_errors(api);
                        unsafe {
                            (api.ssl_free)(ssl);
                            (api.ssl_ctx_free)(ctx);
                        }
                        return Err(Error::Tls(format!(
                            "QUIC IP identity verification setup failed for '{unbracketed}': {err}"
                        )));
                    }
                }
            } else {
                let host_c = match CString::new(raw_name) {
                    Ok(c) => c,
                    Err(_) => {
                        unsafe {
                            (api.ssl_free)(ssl);
                            (api.ssl_ctx_free)(ctx);
                        }
                        return Err(Error::Config("invalid SNI hostname".into()));
                    }
                };
                let host_ok = unsafe {
                    (api.ssl_ctrl)(
                        ssl,
                        SSL_CTRL_SET_TLSEXT_HOSTNAME,
                        c_long::from(TLSEXT_NAMETYPE_HOST_NAME),
                        host_c.as_ptr() as *mut c_void,
                    );
                    if !tls_cfg.insecure_skip_verify {
                        (api.ssl_set1_host)(ssl, host_c.as_ptr()) == 1
                    } else {
                        true
                    }
                };
                if !host_ok {
                    let err = drain_openssl_errors(api);
                    unsafe {
                        (api.ssl_free)(ssl);
                        (api.ssl_ctx_free)(ctx);
                    }
                    return Err(Error::Tls(format!(
                        "SSL_set1_host failed for '{raw_name}': {err}"
                    )));
                }
            }
            unsafe {
                (api.ssl_set_blocking_mode)(ssl, 0);
                (api.ssl_set_default_stream_mode)(ssl, SSL_DEFAULT_STREAM_MODE_NONE);
                (api.ssl_set_incoming_stream_policy)(ssl, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0);
            }

            let deadline = Instant::now() + timeout;
            loop {
                let rc = unsafe { (api.ssl_connect)(ssl) };
                if rc == 1 {
                    break;
                }
                let err_code = unsafe { (api.ssl_get_error)(ssl, rc) };
                if err_code != SSL_ERROR_WANT_READ && err_code != SSL_ERROR_WANT_WRITE {
                    let err = drain_openssl_errors(api);
                    unsafe {
                        (api.ssl_free)(ssl);
                        (api.ssl_ctx_free)(ctx);
                    }
                    return Err(Error::Tls(format!("QUIC handshake failed: {err}")));
                }
                if Instant::now() >= deadline {
                    unsafe {
                        (api.ssl_free)(ssl);
                        (api.ssl_ctx_free)(ctx);
                    }
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "QUIC handshake timed out",
                    )));
                }
                poll_udp_once(api, ssl, udp.as_raw_fd(), deadline);
            }

            // Open client HTTP/3 Control stream + QPACK streams.
            let ctrl_out =
                unsafe { (api.ssl_new_stream)(ssl, SSL_STREAM_FLAG_UNI | SSL_STREAM_FLAG_ADVANCE) };
            if ctrl_out.is_null() {
                let err = drain_openssl_errors(api);
                unsafe {
                    (api.ssl_free)(ssl);
                    (api.ssl_ctx_free)(ctx);
                }
                return Err(Error::Tls(format!(
                    "failed to create HTTP/3 control stream: {err}"
                )));
            }
            let mut ctrl_init = Vec::with_capacity(32);
            write_h3_control_stream_init_with_qpack(
                64 * 1024,
                H3_QPACK_DYNAMIC_CAPACITY,
                H3_QPACK_BLOCKED_STREAMS,
                &mut ctrl_init,
            );
            if let Err(e) =
                write_all_quic(api, ssl, ctrl_out, udp.as_raw_fd(), &ctrl_init, deadline)
            {
                unsafe {
                    (api.ssl_free)(ctrl_out);
                    (api.ssl_free)(ssl);
                    (api.ssl_ctx_free)(ctx);
                }
                return Err(e);
            }

            let qpack_enc_out = unsafe {
                let s = (api.ssl_new_stream)(ssl, SSL_STREAM_FLAG_UNI | SSL_STREAM_FLAG_ADVANCE);
                if s.is_null() {
                    None
                } else {
                    let mut b = Vec::with_capacity(2);
                    encode_varint(H3_STREAM_QPACK_ENCODER, &mut b);
                    let _ = write_all_quic(api, ssl, s, udp.as_raw_fd(), &b, deadline);
                    Some(s)
                }
            };
            let qpack_dec_out = unsafe {
                let s = (api.ssl_new_stream)(ssl, SSL_STREAM_FLAG_UNI | SSL_STREAM_FLAG_ADVANCE);
                if s.is_null() {
                    None
                } else {
                    let mut b = Vec::with_capacity(2);
                    encode_varint(H3_STREAM_QPACK_DECODER, &mut b);
                    let _ = write_all_quic(api, ssl, s, udp.as_raw_fd(), &b, deadline);
                    Some(s)
                }
            };

            Ok(Self {
                api,
                udp,
                ctx,
                ssl,
                ctrl_out,
                qpack_enc_out,
                qpack_dec_out,
                qpack_dec_buf: Vec::new(),
                qpack_dec_pos: 0,
                qpack_table: QpackDynamicTable::new(H3_QPACK_DYNAMIC_CAPACITY as usize),
                uni_in: Vec::new(),
                default_authority,
                timeout,
                max_response_bytes,
            })
        }

        /// Returns the subject string of the peer server certificate (e.g. `"/CN=localhost"`).
        pub fn peer_cert_subject(&self) -> Option<String> {
            extract_peer_cert_subject(self.api, self.ssl).map(|s| s.to_string())
        }

        /// Returns the number of entries dynamically inserted into the client's QPACK decoder
        /// table by the server on this HTTP/3 connection.
        pub fn qpack_dynamic_insert_count(&self) -> usize {
            self.qpack_table.insert_count()
        }

        /// Writes raw RFC 9204 QPACK Encoder Stream instructions onto the client's QPACK encoder stream.
        pub fn write_qpack_encoder_bytes(&mut self, bytes: &[u8]) -> Result<()> {
            let Some(enc) = self.qpack_enc_out else {
                return Err(Error::Tls("QPACK encoder stream unavailable".into()));
            };
            let deadline = Instant::now() + self.timeout;
            write_all_quic(
                self.api,
                self.ssl,
                enc,
                self.udp.as_raw_fd(),
                bytes,
                deadline,
            )
        }

        fn drain_uni_in(&mut self, tmp: &mut [u8]) -> Result<bool> {
            let mut progress = false;
            loop {
                let u =
                    unsafe { (self.api.ssl_accept_stream)(self.ssl, SSL_ACCEPT_STREAM_NO_BLOCK) };
                if u.is_null() {
                    break;
                }
                self.uni_in.push(ClientUniIn {
                    ssl: u,
                    buf: Vec::with_capacity(64),
                    stream_type: None,
                    closed: false,
                });
                progress = true;
            }
            for u in &mut self.uni_in {
                if u.closed {
                    continue;
                }
                loop {
                    let mut n = 0usize;
                    let ok = unsafe {
                        (self.api.ssl_read_ex)(u.ssl, tmp.as_mut_ptr().cast(), tmp.len(), &mut n)
                    };
                    if ok == 1 && n > 0 {
                        progress = true;
                        if u.buf.len() < 32 * 1024 {
                            u.buf.extend_from_slice(&tmp[..n]);
                        }
                    } else {
                        let state = unsafe { (self.api.ssl_get_stream_read_state)(u.ssl) };
                        if matches!(
                            state,
                            SSL_STREAM_STATE_FINISHED
                                | SSL_STREAM_STATE_RESET_REMOTE
                                | SSL_STREAM_STATE_CONN_CLOSED
                        ) {
                            u.closed = true;
                        }
                        break;
                    }
                }
                if u.stream_type.is_none() {
                    if let Some((stype, consumed)) = decode_varint(&u.buf) {
                        u.stream_type = Some(stype);
                        u.buf.drain(..consumed);
                    }
                }
                match u.stream_type {
                    Some(H3_STREAM_QPACK_ENCODER) => {
                        if !u.buf.is_empty() {
                            match self.qpack_table.decode_encoder_stream(&u.buf) {
                                Ok(consumed) => {
                                    if consumed > 0 {
                                        u.buf.drain(..consumed);
                                        progress = true;
                                    }
                                }
                                Err(_) => {
                                    return Err(Error::Tls(
                                        "server QPACK encoder stream error".into(),
                                    ));
                                }
                            }
                        }
                    }
                    Some(_) if !u.buf.is_empty() => {
                        u.buf.clear();
                    }
                    _ => {}
                }
            }
            flush_uni_buf(
                self.api,
                self.qpack_dec_out,
                &mut self.qpack_dec_buf,
                &mut self.qpack_dec_pos,
            );
            Ok(progress)
        }

        fn decode_stream_response(
            &mut self,
            sid: u64,
            resp_buf: &[u8],
            deadline: Instant,
        ) -> Result<DecodedH3Response> {
            let mut tmp = [0u8; 4096];
            loop {
                match decode_h3_response_with_table(
                    resp_buf,
                    &self.qpack_table,
                    64 * 1024,
                    256,
                    self.max_response_bytes,
                ) {
                    Ok(decoded) => {
                        if decoded.used_dynamic {
                            encode_qpack_section_ack(sid, &mut self.qpack_dec_buf);
                            flush_uni_buf(
                                self.api,
                                self.qpack_dec_out,
                                &mut self.qpack_dec_buf,
                                &mut self.qpack_dec_pos,
                            );
                            unsafe { (self.api.ssl_handle_events)(self.ssl) };
                        }
                        return Ok(decoded);
                    }
                    Err(H3RespDecodeError::QpackBlocked) => {
                        unsafe { (self.api.ssl_handle_events)(self.ssl) };
                        if self.drain_uni_in(&mut tmp)? {
                            continue;
                        }
                        if Instant::now() >= deadline {
                            return Err(Error::Io(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "HTTP/3 response blocked on QPACK dynamic table",
                            )));
                        }
                        poll_udp_once(self.api, self.ssl, self.udp.as_raw_fd(), deadline);
                        self.drain_uni_in(&mut tmp)?;
                    }
                    Err(H3RespDecodeError::Fatal(msg)) => return Err(Error::Tls(msg)),
                }
            }
        }

        /// Sends a pre-encoded HTTP/3 request stream payload (e.g. with dynamic QPACK blocks)
        /// on a fresh bidirectional QUIC stream and returns the decoded response.
        pub fn send_raw_stream_sync(
            &mut self,
            raw_stream: &[u8],
        ) -> Result<(StatusCode, HeaderMap, Vec<u8>)> {
            let deadline = Instant::now() + self.timeout;
            let s = unsafe { (self.api.ssl_new_stream)(self.ssl, 0) };
            if s.is_null() {
                return Err(Error::Tls(drain_openssl_errors(self.api)));
            }
            let sid = unsafe { (self.api.ssl_get_stream_id)(s) };
            let mut st = ClientReqStream {
                ssl: s,
                req_wire: raw_stream.to_vec(),
                req_pos: 0,
                concluded: false,
                resp_buf: Vec::new(),
                read_done: false,
            };
            let mut tmp = [0u8; 16 * 1024];
            let res: Result<()> = loop {
                unsafe { (self.api.ssl_handle_events)(self.ssl) };
                let mut made_progress = self.drain_uni_in(&mut tmp)?;
                while st.req_pos < st.req_wire.len() {
                    let mut w = 0usize;
                    let ok = unsafe {
                        (self.api.ssl_write_ex)(
                            st.ssl,
                            st.req_wire[st.req_pos..].as_ptr().cast(),
                            st.req_wire.len() - st.req_pos,
                            &mut w,
                        )
                    };
                    if ok == 1 && w > 0 {
                        st.req_pos += w;
                        made_progress = true;
                    } else {
                        break;
                    }
                }
                if st.req_pos == st.req_wire.len()
                    && !st.concluded
                    && unsafe { (self.api.ssl_stream_conclude)(st.ssl, 0) } == 1
                {
                    st.concluded = true;
                    made_progress = true;
                }
                if !st.read_done {
                    loop {
                        let mut n = 0usize;
                        let ok = unsafe {
                            (self.api.ssl_read_ex)(
                                st.ssl,
                                tmp.as_mut_ptr().cast(),
                                tmp.len(),
                                &mut n,
                            )
                        };
                        if ok == 1 && n > 0 {
                            st.resp_buf.extend_from_slice(&tmp[..n]);
                            made_progress = true;
                        } else {
                            let state = unsafe { (self.api.ssl_get_stream_read_state)(st.ssl) };
                            if state == SSL_STREAM_STATE_FINISHED {
                                st.read_done = true;
                                made_progress = true;
                            }
                            break;
                        }
                    }
                }
                if st.concluded && st.read_done {
                    break Ok(());
                }
                if Instant::now() >= deadline {
                    break Err(Error::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP/3 raw stream request timed out",
                    )));
                }
                if !made_progress {
                    poll_udp_once(self.api, self.ssl, self.udp.as_raw_fd(), deadline);
                }
            };
            unsafe { (self.api.ssl_free)(st.ssl) };
            res?;
            let decoded = self.decode_stream_response(sid, &st.resp_buf, deadline)?;
            Ok((decoded.status, decoded.headers, decoded.body))
        }

        /// Executes one HTTP/3 request over a fresh bidirectional QUIC stream on this connection.
        pub fn request_sync(
            &mut self,
            method: &Method,
            path_and_query: &str,
            headers: &HeaderMap,
            body: &[u8],
        ) -> Result<(StatusCode, HeaderMap, Vec<u8>)> {
            let (status, hdrs, body, _trailers) =
                self.request_with_trailers_sync(method, path_and_query, headers, body)?;
            Ok((status, hdrs, body))
        }

        /// Executes one HTTP/3 request over a fresh bidirectional QUIC stream, also returning
        /// any trailing response headers (`HEADERS` frame after `DATA`).
        pub fn request_with_trailers_sync(
            &mut self,
            method: &Method,
            path_and_query: &str,
            headers: &HeaderMap,
            body: &[u8],
        ) -> Result<H3ResponseWithTrailers> {
            let mut results =
                self.request_batch_with_trailers_sync(&[(method, path_and_query, headers, body)])?;
            Ok(results.remove(0))
        }

        /// Multiplexes multiple concurrent HTTP/3 requests simultaneously over one QUIC connection.
        pub fn request_batch_sync(
            &mut self,
            requests: &[(&Method, &str, &HeaderMap, &[u8])],
        ) -> Result<Vec<(StatusCode, HeaderMap, Vec<u8>)>> {
            let res = self.request_batch_with_trailers_sync(requests)?;
            Ok(res.into_iter().map(|(s, h, b, _)| (s, h, b)).collect())
        }

        fn request_batch_with_trailers_sync(
            &mut self,
            requests: &[(&Method, &str, &HeaderMap, &[u8])],
        ) -> Result<Vec<H3ResponseWithTrailers>> {
            let deadline = Instant::now() + self.timeout;
            let mut streams: Vec<ClientReqStream> = Vec::with_capacity(requests.len());

            for &(method, path, headers, body) in requests {
                let s = unsafe { (self.api.ssl_new_stream)(self.ssl, 0) };
                if s.is_null() {
                    for prev in streams {
                        unsafe { (self.api.ssl_free)(prev.ssl) };
                    }
                    return Err(Error::Tls(drain_openssl_errors(self.api)));
                }
                let mut req_wire = Vec::with_capacity(256 + body.len());
                let authority = headers.get("host").unwrap_or(&self.default_authority);
                encode_h3_request(method, authority, path, headers, body, &mut req_wire);
                streams.push(ClientReqStream {
                    ssl: s,
                    req_wire,
                    req_pos: 0,
                    concluded: false,
                    resp_buf: Vec::new(),
                    read_done: false,
                });
            }

            let mut tmp = [0u8; 16 * 1024];
            let res: Result<()> = loop {
                unsafe {
                    (self.api.ssl_handle_events)(self.ssl);
                }

                // Accept and drain server unidirectional streams (Control SETTINGS, QPACK encoder).
                let mut made_progress = self.drain_uni_in(&mut tmp)?;
                let mut all_done = true;

                for st in &mut streams {
                    while st.req_pos < st.req_wire.len() {
                        let mut w = 0usize;
                        let ok = unsafe {
                            (self.api.ssl_write_ex)(
                                st.ssl,
                                st.req_wire[st.req_pos..].as_ptr().cast(),
                                st.req_wire.len() - st.req_pos,
                                &mut w,
                            )
                        };
                        if ok == 1 && w > 0 {
                            st.req_pos += w;
                            made_progress = true;
                        } else {
                            break;
                        }
                    }
                    if st.req_pos == st.req_wire.len()
                        && !st.concluded
                        && unsafe { (self.api.ssl_stream_conclude)(st.ssl, 0) } == 1
                    {
                        st.concluded = true;
                        made_progress = true;
                    }

                    if !st.read_done {
                        loop {
                            let mut n = 0usize;
                            let ok = unsafe {
                                (self.api.ssl_read_ex)(
                                    st.ssl,
                                    tmp.as_mut_ptr().cast(),
                                    tmp.len(),
                                    &mut n,
                                )
                            };
                            if ok == 1 && n > 0 {
                                st.resp_buf.extend_from_slice(&tmp[..n]);
                                made_progress = true;
                            } else {
                                let state = unsafe { (self.api.ssl_get_stream_read_state)(st.ssl) };
                                if state == SSL_STREAM_STATE_FINISHED {
                                    st.read_done = true;
                                    made_progress = true;
                                } else if matches!(
                                    state,
                                    SSL_STREAM_STATE_RESET_REMOTE | SSL_STREAM_STATE_CONN_CLOSED
                                ) {
                                    break;
                                }
                                break;
                            }
                        }
                    }

                    if !st.concluded || !st.read_done {
                        all_done = false;
                    }
                }

                if all_done {
                    break Ok(());
                }
                if Instant::now() >= deadline {
                    break Err(Error::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "HTTP/3 request timed out",
                    )));
                }
                if !made_progress {
                    poll_udp_once(self.api, self.ssl, self.udp.as_raw_fd(), deadline);
                }
            };

            let mut finished = Vec::with_capacity(streams.len());
            for st in streams {
                let sid = unsafe { (self.api.ssl_get_stream_id)(st.ssl) };
                unsafe { (self.api.ssl_free)(st.ssl) };
                finished.push((sid, st.resp_buf));
            }
            res?;

            let mut out = Vec::with_capacity(finished.len());
            for (sid, resp_buf) in finished {
                let decoded = self.decode_stream_response(sid, &resp_buf, deadline)?;
                out.push((
                    decoded.status,
                    decoded.headers,
                    decoded.body,
                    decoded.trailers,
                ));
            }
            Ok(out)
        }
    }

    fn write_all_quic(
        api: &QuicApi,
        conn_ssl: *mut c_void,
        stream_ssl: *mut c_void,
        udp_fd: RawFd,
        data: &[u8],
        deadline: Instant,
    ) -> Result<()> {
        let mut pos = 0usize;
        while pos < data.len() {
            unsafe { (api.ssl_handle_events)(conn_ssl) };
            let mut w = 0usize;
            let ok = unsafe {
                (api.ssl_write_ex)(
                    stream_ssl,
                    data[pos..].as_ptr().cast(),
                    data.len() - pos,
                    &mut w,
                )
            };
            if ok == 1 && w > 0 {
                pos += w;
            } else {
                if Instant::now() >= deadline {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "QUIC stream write timed out",
                    )));
                }
                poll_udp_once(api, conn_ssl, udp_fd, deadline);
            }
        }
        Ok(())
    }

    fn poll_udp_once(api: &QuicApi, ssl: *mut c_void, udp_fd: RawFd, deadline: Instant) {
        unsafe { (api.ssl_handle_events)(ssl) };
        let rem_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(25) as c_int;
        let wait_ms = next_timeout_ms(api, ssl)
            .map(|t| t.min(rem_ms))
            .unwrap_or(rem_ms)
            .max(1);
        let mut pfd = PollFd {
            fd: udp_fd,
            events: POLLIN,
            revents: 0,
        };
        let _ = unsafe { poll(&mut pfd, 1 as NfdsT, wait_ms) };
        unsafe { (api.ssl_handle_events)(ssl) };
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod imp {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::config::ServerConfig;
    use crate::error::{Error, Result};
    use crate::http::{HeaderMap, Method, StatusCode};
    use crate::routing::Router;
    use crate::tls::{TlsClientConfig, TlsConfig};

    pub struct H3ServerHandle;
    impl H3ServerHandle {
        pub fn addr(&self) -> SocketAddr {
            unreachable!()
        }
        pub fn worker_count(&self) -> usize {
            0
        }
        pub fn reload_tls(&self, _tls: &TlsConfig) -> Result<()> {
            Err(Error::Tls(
                "HTTP/3 requires Linux or macOS with OpenSSL 3.5+".into(),
            ))
        }
        pub fn shutdown(&mut self) {}
    }

    pub struct H3Client;

    impl H3Client {
        pub fn qpack_dynamic_insert_count(&self) -> usize {
            0
        }
    }

    pub fn quic_is_available() -> bool {
        false
    }

    pub fn start_h3_server(
        _udp_bind_addr: SocketAddr,
        _allow_ephemeral_fallback: bool,
        _tls: &TlsConfig,
        _router: Arc<Router>,
        _config: Arc<ServerConfig>,
    ) -> Result<H3ServerHandle> {
        Err(Error::Tls(
            "HTTP/3 requires Linux or macOS with OpenSSL 3.5+".into(),
        ))
    }
}

pub use imp::{quic_is_available, start_h3_server, H3Client, H3ServerHandle};
