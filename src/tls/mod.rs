#[cfg(feature = "acme")]
pub mod acme;
pub(crate) mod quic;

use std::path::PathBuf;
use std::sync::Arc;

use crate::error::Result;
#[cfg(feature = "acme")]
pub use acme::{
    build_ec_p256_csr_der, parse_x509_not_after_unix, AcmeChallengeMiddleware, AcmeChallengeStore,
    AcmeClient, AcmeConfig, Dns01Provider, LETS_ENCRYPT_PRODUCTION, LETS_ENCRYPT_STAGING,
};
pub use quic::{quic_is_available, H3Client};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    Tls12,
    Tls13,
}

#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub cert_pem: PathBuf,
    pub key_pem: PathBuf,
    /// Additional `(hostname_or_wildcard, cert_pem, key_pem)` entries selected via TLS SNI.
    /// Supports exact hostnames (`"api.example.com"`) and single-label wildcards (`"*.example.com"`).
    pub sni_certs: Vec<(String, PathBuf, PathBuf)>,
    /// Optional CA certificate bundle PEM used to verify client certificates (mTLS).
    pub client_ca_pem: Option<PathBuf>,
    /// When `client_ca_pem` is set and this is `true`, handshakes without a valid client
    /// certificate are rejected; when `false`, client certificates are optional but verified if sent.
    pub require_client_cert: bool,
    /// ALPN protocol identifiers in server preference order (RFC 7301), e.g. `["h2", "http/1.1"]`.
    pub alpn_protocols: Vec<String>,
    pub min_version: TlsVersion,
    /// Enables Linux kernel TLS TX offload (`TCP_ULP` `"tls"` + `SOL_TLS` `TLS_TX`) for TLS 1.3
    /// connections so outbound records encrypt in the kernel and static files use zero-copy
    /// `sendfile(2)` over HTTPS. Transparently falls back to userspace OpenSSL on macOS, TLS 1.2,
    /// or Linux hosts without the `tls` kernel module. Default: `false`.
    pub ktls: bool,
    /// Optional DER-encoded OCSP response stapled to TLS handshakes (RFC 6066 `status_request`).
    /// Can also be refreshed at runtime via `ServerHandle::reload_ocsp(...)`.
    pub ocsp_response: Option<Vec<u8>>,
    /// Optional 48-byte TLS session ticket encryption key (`name[16] || hmac[16] || aes[16]`)
    /// for stateless ticket resumption across worker restarts and clusters; rotate via `reload_tls`.
    pub session_ticket_key: Option<[u8; 48]>,
}

impl TlsConfig {
    pub fn new(cert_pem: impl Into<PathBuf>, key_pem: impl Into<PathBuf>) -> Self {
        Self {
            cert_pem: cert_pem.into(),
            key_pem: key_pem.into(),
            sni_certs: Vec::new(),
            client_ca_pem: None,
            require_client_cert: false,
            alpn_protocols: vec!["h2".to_owned(), "http/1.1".to_owned()],
            min_version: TlsVersion::Tls12,
            ktls: false,
            ocsp_response: None,
            session_ticket_key: None,
        }
    }

    /// Registers an additional certificate/key pair selected by TLS SNI (exact or `*.domain`).
    pub fn sni_cert(
        mut self,
        host: impl Into<String>,
        cert_pem: impl Into<PathBuf>,
        key_pem: impl Into<PathBuf>,
    ) -> Self {
        self.sni_certs
            .push((host.into(), cert_pem.into(), key_pem.into()));
        self
    }

    /// Enables mutual TLS (mTLS) client certificate verification against `ca_pem`.
    pub fn client_ca(mut self, ca_pem: impl Into<PathBuf>, required: bool) -> Self {
        self.client_ca_pem = Some(ca_pem.into());
        self.require_client_cert = required;
        self
    }

    pub fn alpn<I, S>(mut self, protocols: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.alpn_protocols = protocols.into_iter().map(Into::into).collect();
        self
    }

    pub fn min_version(mut self, version: TlsVersion) -> Self {
        self.min_version = version;
        self
    }

    /// Enables Linux kernel TLS (kTLS) TX offload + zero-copy HTTPS `sendfile(2)` with automatic
    /// userspace fallback when unavailable.
    pub fn ktls(mut self, enabled: bool) -> Self {
        self.ktls = enabled;
        self
    }

    /// Sets an initial DER-encoded OCSP stapling response.
    pub fn ocsp_stapling(mut self, der_response: impl Into<Vec<u8>>) -> Self {
        self.ocsp_response = Some(der_response.into());
        self
    }

    /// Sets a 48-byte TLS session ticket key (`name[16] || hmac_key[16] || aes_key[16]`).
    pub fn session_ticket_key(mut self, key: [u8; 48]) -> Self {
        self.session_ticket_key = Some(key);
        self
    }
}

/// Returns the cumulative count of TLS 1.3 connections where Linux kTLS TX offload succeeded.
pub fn ktls_tx_activations() -> u64 {
    imp::ktls_tx_activations()
}

/// Returns the cumulative count of TLS 1.3 connections where Linux kTLS RX offload succeeded
/// (also freeing the userspace OpenSSL `SSL*` session once both TX and RX are kernel-offloaded).
pub fn ktls_rx_activations() -> u64 {
    imp::ktls_rx_activations()
}

#[derive(Debug, Clone)]
pub(crate) struct TlsClientConfig {
    pub server_name: String,
    pub insecure_skip_verify: bool,
    pub ca_pem: Option<PathBuf>,
    pub alpn_protocols: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsReadResult {
    HandshakeInProgress,
    Ok,
    PeerCloseNotify,
}

/// Encodes ALPN protocol names into the RFC 7301 length-prefixed wire format.
pub fn encode_alpn_wire(protocols: &[String]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for proto in protocols {
        let bytes = proto.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return None;
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    Some(out)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod imp {
    use std::collections::HashMap;
    use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CStr, CString};
    use std::net::IpAddr;
    use std::os::fd::RawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, OnceLock, RwLock};

    use super::{encode_alpn_wire, TlsClientConfig, TlsConfig, TlsReadResult, TlsVersion};
    use crate::error::{Error, Result};

    static KTLS_TX_ACTIVATIONS: AtomicU64 = AtomicU64::new(0);
    static KTLS_RX_ACTIVATIONS: AtomicU64 = AtomicU64::new(0);

    pub fn ktls_tx_activations() -> u64 {
        KTLS_TX_ACTIVATIONS.load(Ordering::Relaxed)
    }

    pub fn ktls_rx_activations() -> u64 {
        KTLS_RX_ACTIVATIONS.load(Ordering::Relaxed)
    }

    #[cfg(target_os = "linux")]
    const RTLD_FLAGS: c_int = 1; // RTLD_LAZY (1) | RTLD_LOCAL (0)
    #[cfg(target_os = "macos")]
    const RTLD_FLAGS: c_int = 1 | 4; // RTLD_LAZY (1) | RTLD_LOCAL (4)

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
    const SSL_CTRL_MODE: c_int = 33;
    const SSL_CTRL_SET_TLSEXT_SERVERNAME_CB: c_int = 53;
    const SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG: c_int = 54;
    const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
    const SSL_CTRL_SET_TLSEXT_TICKET_KEYS: c_int = 59;
    const SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB: c_int = 63;
    const SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG: c_int = 64;
    const SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE: c_int = 65;
    const SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP: c_int = 70;
    const SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP: c_int = 71;
    const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
    const TLSEXT_NAMETYPE_HOST_NAME: c_int = 0;
    const TLSEXT_STATUSTYPE_OCSP: c_long = 1;
    const CRYPTO_EX_INDEX_SSL: c_int = 0;

    const EVP_CTRL_AEAD_SET_IVLEN: c_int = 0x9;
    const EVP_CTRL_AEAD_GET_TAG: c_int = 0x10;
    const EVP_CTRL_AEAD_SET_TAG: c_int = 0x11;
    const MAX_TLS13_PLAINTEXT: usize = 16 * 1024;
    const MAX_FAST_TLS13_RECORDS: u64 = 1 << 24;

    const SSL_MODE_ENABLE_PARTIAL_WRITE: c_long = 0x1;
    const SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER: c_long = 0x2;
    const TLS1_2_VERSION: c_long = 0x0303;
    const TLS1_3_VERSION: c_long = 0x0304;

    const SSL_VERIFY_NONE: c_int = 0x00;
    const SSL_VERIFY_PEER: c_int = 0x01;
    const SSL_VERIFY_FAIL_IF_NO_PEER_CERT: c_int = 0x02;

    const BIO_CTRL_RESET: c_int = 1;
    const BIO_CTRL_INFO: c_int = 3;
    const BIO_CTRL_PENDING: c_int = 10;
    const BIO_CTRL_FLUSH: c_int = 11;
    const BIO_TYPE_FERRO: c_int = 0x0400 | 0x0042;
    const BIO_FLAGS_READ: c_int = 0x01;
    const BIO_FLAGS_RWS: c_int = 0x07;
    const BIO_FLAGS_SHOULD_RETRY: c_int = 0x08;

    const SSL_ERROR_WANT_READ: c_int = 2;
    const SSL_ERROR_WANT_WRITE: c_int = 3;
    const SSL_ERROR_ZERO_RETURN: c_int = 6;

    const SSL_TLSEXT_ERR_OK: c_int = 0;
    const SSL_TLSEXT_ERR_NOACK: c_int = 3;
    const OPENSSL_NPN_NEGOTIATED: c_int = 1;

    extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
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

    type TlsMethodFn = unsafe extern "C" fn() -> *const c_void;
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
    type SslFreeFn = unsafe extern "C" fn(*mut c_void);
    type SslSetBioFn = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
    type SslSetStateFn = unsafe extern "C" fn(*mut c_void);
    type SslHandshakeFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type SslReadFn = unsafe extern "C" fn(*mut c_void, *mut c_void, c_int) -> c_int;
    type SslWriteFn = unsafe extern "C" fn(*mut c_void, *const c_void, c_int) -> c_int;
    type SslShutdownFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type SslGetErrorFn = unsafe extern "C" fn(*const c_void, c_int) -> c_int;
    type SslGet0AlpnFn = unsafe extern "C" fn(*const c_void, *mut *const u8, *mut c_uint);
    type SslGetVersionFn = unsafe extern "C" fn(*const c_void) -> *const c_char;
    type SslGetServernameFn = unsafe extern "C" fn(*const c_void, c_int) -> *const c_char;
    type SslSetSslCtxFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    type SslGet1PeerCertFn = unsafe extern "C" fn(*const c_void) -> *mut c_void;
    type SslCtrlFn = unsafe extern "C" fn(*mut c_void, c_int, c_long, *mut c_void) -> c_long;
    type SslSet1HostFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
    type SslSet1IpAscFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
    type SslGet0ParamFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    type X509VerifyParamSet1IpAscFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;

    type BioSMemFn = unsafe extern "C" fn() -> *const c_void;
    type BioNewFn = unsafe extern "C" fn(*const c_void) -> *mut c_void;
    type BioFreeFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type BioReadFn = unsafe extern "C" fn(*mut c_void, *mut c_void, c_int) -> c_int;
    type BioWriteFn = unsafe extern "C" fn(*mut c_void, *const c_void, c_int) -> c_int;
    type BioCtrlFn = unsafe extern "C" fn(*mut c_void, c_int, c_long, *mut c_void) -> c_long;
    type ErrGetErrorFn = unsafe extern "C" fn() -> c_ulong;
    type ErrErrorStringNFn = unsafe extern "C" fn(c_ulong, *mut c_char, usize);
    type X509FreeFn = unsafe extern "C" fn(*mut c_void);
    type X509GetSubjectNameFn = unsafe extern "C" fn(*const c_void) -> *mut c_void;
    type X509NameOnelineFn = unsafe extern "C" fn(*const c_void, *mut c_char, c_int) -> *mut c_char;
    type KeylogCb = unsafe extern "C" fn(*const c_void, *const c_char);
    type SslCtxSetKeylogCbFn = unsafe extern "C" fn(*mut c_void, Option<KeylogCb>);
    type SslCtxSetNumTicketsFn = unsafe extern "C" fn(*mut c_void, usize) -> c_int;
    type SslGetCurrentCipherFn = unsafe extern "C" fn(*const c_void) -> *const c_void;
    type SslCipherGetNameFn = unsafe extern "C" fn(*const c_void) -> *const c_char;
    type SslSetExDataFn = unsafe extern "C" fn(*mut c_void, c_int, *mut c_void) -> c_int;
    type SslGetExDataFn = unsafe extern "C" fn(*const c_void, c_int) -> *mut c_void;
    type CryptoGetExNewIndexFn = unsafe extern "C" fn(
        c_int,
        c_long,
        *mut c_void,
        *const c_void,
        *const c_void,
        *const c_void,
    ) -> c_int;
    type CryptoMallocFn = unsafe extern "C" fn(usize, *const c_char, c_int) -> *mut c_void;
    type HmacFn = unsafe extern "C" fn(
        *const c_void,
        *const c_void,
        c_int,
        *const u8,
        usize,
        *mut u8,
        *mut c_uint,
    ) -> *mut u8;
    type EvpMdFn = unsafe extern "C" fn() -> *const c_void;
    type EvpCipherFn = unsafe extern "C" fn() -> *const c_void;
    type EvpCipherCtxNewFn = unsafe extern "C" fn() -> *mut c_void;
    type EvpCipherCtxFreeFn = unsafe extern "C" fn(*mut c_void);
    type EvpCipherInitExFn = unsafe extern "C" fn(
        *mut c_void,
        *const c_void,
        *mut c_void,
        *const u8,
        *const u8,
    ) -> c_int;
    type EvpCipherUpdateFn =
        unsafe extern "C" fn(*mut c_void, *mut u8, *mut c_int, *const u8, c_int) -> c_int;
    type EvpCipherFinalExFn = unsafe extern "C" fn(*mut c_void, *mut u8, *mut c_int) -> c_int;
    type EvpCipherCtxCtrlFn = unsafe extern "C" fn(*mut c_void, c_int, c_int, *mut c_void) -> c_int;
    type BioMethNewFn = unsafe extern "C" fn(c_int, *const c_char) -> *mut c_void;
    type BioWriteCb = unsafe extern "C" fn(*mut c_void, *const c_char, c_int) -> c_int;
    type BioReadCb = unsafe extern "C" fn(*mut c_void, *mut c_char, c_int) -> c_int;
    type BioCtrlCb = unsafe extern "C" fn(*mut c_void, c_int, c_long, *mut c_void) -> c_long;
    type BioCreateCb = unsafe extern "C" fn(*mut c_void) -> c_int;
    type BioMethSetWriteFn = unsafe extern "C" fn(*mut c_void, BioWriteCb) -> c_int;
    type BioMethSetReadFn = unsafe extern "C" fn(*mut c_void, BioReadCb) -> c_int;
    type BioMethSetCtrlFn = unsafe extern "C" fn(*mut c_void, BioCtrlCb) -> c_int;
    type BioMethSetCreateFn = unsafe extern "C" fn(*mut c_void, BioCreateCb) -> c_int;
    type BioSetDataFn = unsafe extern "C" fn(*mut c_void, *mut c_void);
    type BioGetDataFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    type BioSetInitFn = unsafe extern "C" fn(*mut c_void, c_int);
    type BioSetFlagsFn = unsafe extern "C" fn(*mut c_void, c_int);
    type BioClearFlagsFn = unsafe extern "C" fn(*mut c_void, c_int);

    struct DirectBioState {
        rx_ptr: *const u8,
        rx_len: usize,
        rx_pos: usize,
        rx_leftover: Vec<u8>,
        rx_leftover_pos: usize,
        tx_out: *mut Vec<u8>,
    }

    impl DirectBioState {
        fn new() -> Self {
            Self {
                rx_ptr: ptr::null(),
                rx_len: 0,
                rx_pos: 0,
                rx_leftover: Vec::new(),
                rx_leftover_pos: 0,
                tx_out: ptr::null_mut(),
            }
        }

        #[inline]
        fn rx_pending(&self) -> usize {
            (self.rx_leftover.len() - self.rx_leftover_pos) + (self.rx_len - self.rx_pos)
        }

        fn count_coalesced_tls13_app_records(&self) -> Option<u64> {
            let left_rem = self.rx_leftover.len() - self.rx_leftover_pos;
            let slice_rem = self.rx_len - self.rx_pos;
            if left_rem == 0 && slice_rem == 0 {
                return Some(0);
            }
            if left_rem > 0 && slice_rem > 0 {
                return None;
            }
            let rem: &[u8] = if left_rem > 0 {
                &self.rx_leftover[self.rx_leftover_pos..]
            } else {
                unsafe { std::slice::from_raw_parts(self.rx_ptr.add(self.rx_pos), slice_rem) }
            };
            let mut off = 0usize;
            let mut recs = 0u64;
            while off < rem.len() {
                if off + 5 > rem.len() {
                    return None;
                }
                let rtype = rem[off];
                let rlen = u16::from_be_bytes([rem[off + 3], rem[off + 4]]) as usize;
                if rtype != 0x17 || off + 5 + rlen > rem.len() {
                    return None;
                }
                recs += 1;
                off += 5 + rlen;
            }
            Some(recs)
        }
    }

    struct DirectBioGuard {
        state: *mut DirectBioState,
        save_rx_leftover: bool,
    }

    impl Drop for DirectBioGuard {
        fn drop(&mut self) {
            unsafe {
                let s = &mut *self.state;
                if self.save_rx_leftover && !s.rx_ptr.is_null() && s.rx_pos < s.rx_len {
                    if s.rx_leftover_pos == s.rx_leftover.len() {
                        s.rx_leftover.clear();
                        s.rx_leftover_pos = 0;
                    }
                    let tail =
                        std::slice::from_raw_parts(s.rx_ptr.add(s.rx_pos), s.rx_len - s.rx_pos);
                    s.rx_leftover.extend_from_slice(tail);
                }
                s.rx_ptr = ptr::null();
                s.rx_len = 0;
                s.rx_pos = 0;
                s.tx_out = ptr::null_mut();
            }
        }
    }

    unsafe extern "C" fn ferro_bio_create(bio: *mut c_void) -> c_int {
        if let Some(api) = ssl_api() {
            if let Some(set_init) = api.bio_set_init {
                set_init(bio, 1);
            }
        }
        1
    }

    unsafe extern "C" fn ferro_bio_write(
        bio: *mut c_void,
        buf: *const c_char,
        len: c_int,
    ) -> c_int {
        if len <= 0 || buf.is_null() {
            return 0;
        }
        let Some(api) = ssl_api() else {
            return -1;
        };
        let Some(get_data) = api.bio_get_data else {
            return -1;
        };
        let ptr = get_data(bio) as *mut DirectBioState;
        if ptr.is_null() {
            return -1;
        }
        let state = &mut *ptr;
        if state.tx_out.is_null() {
            return 0;
        }
        let out = &mut *state.tx_out;
        let slice = std::slice::from_raw_parts(buf.cast::<u8>(), len as usize);
        out.extend_from_slice(slice);
        len
    }

    unsafe extern "C" fn ferro_bio_read(bio: *mut c_void, buf: *mut c_char, len: c_int) -> c_int {
        let Some(api) = ssl_api() else {
            return -1;
        };
        if let Some(clear_flags) = api.bio_clear_flags {
            clear_flags(bio, BIO_FLAGS_RWS | BIO_FLAGS_SHOULD_RETRY);
        }
        if len <= 0 || buf.is_null() {
            return 0;
        }
        let Some(get_data) = api.bio_get_data else {
            return -1;
        };
        let ptr = get_data(bio) as *mut DirectBioState;
        if ptr.is_null() {
            return -1;
        }
        let state = &mut *ptr;
        let want = len as usize;
        let dst = buf.cast::<u8>();
        let mut copied = 0usize;

        let left_avail = state.rx_leftover.len() - state.rx_leftover_pos;
        if left_avail > 0 {
            let n = left_avail.min(want);
            ptr::copy_nonoverlapping(
                state.rx_leftover.as_ptr().add(state.rx_leftover_pos),
                dst,
                n,
            );
            state.rx_leftover_pos += n;
            copied += n;
            if state.rx_leftover_pos == state.rx_leftover.len() {
                state.rx_leftover.clear();
                state.rx_leftover_pos = 0;
            }
        }

        if copied < want && !state.rx_ptr.is_null() && state.rx_pos < state.rx_len {
            let avail = state.rx_len - state.rx_pos;
            let n = avail.min(want - copied);
            ptr::copy_nonoverlapping(state.rx_ptr.add(state.rx_pos), dst.add(copied), n);
            state.rx_pos += n;
            copied += n;
        }

        if copied > 0 {
            copied as c_int
        } else {
            if let Some(set_flags) = api.bio_set_flags {
                set_flags(bio, BIO_FLAGS_READ | BIO_FLAGS_SHOULD_RETRY);
            }
            -1
        }
    }

    unsafe extern "C" fn ferro_bio_ctrl(
        bio: *mut c_void,
        cmd: c_int,
        _num: c_long,
        _ptr: *mut c_void,
    ) -> c_long {
        match cmd {
            BIO_CTRL_FLUSH => 1,
            BIO_CTRL_PENDING => {
                let Some(api) = ssl_api() else { return 0 };
                let Some(get_data) = api.bio_get_data else {
                    return 0;
                };
                let p = get_data(bio) as *mut DirectBioState;
                if p.is_null() {
                    0
                } else {
                    (*p).rx_pending() as c_long
                }
            }
            _ => 0,
        }
    }

    struct SslApi {
        tls_server_method: TlsMethodFn,
        tls_client_method: TlsMethodFn,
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
        ssl_free: SslFreeFn,
        ssl_set_bio: SslSetBioFn,
        ssl_set_accept_state: SslSetStateFn,
        ssl_set_connect_state: SslSetStateFn,
        ssl_accept: SslHandshakeFn,
        ssl_connect: SslHandshakeFn,
        ssl_read: SslReadFn,
        ssl_write: SslWriteFn,
        ssl_shutdown: SslShutdownFn,
        ssl_get_error: SslGetErrorFn,
        ssl_get0_alpn: SslGet0AlpnFn,
        ssl_get_version: SslGetVersionFn,
        ssl_get_servername: SslGetServernameFn,
        ssl_set_ssl_ctx: SslSetSslCtxFn,
        ssl_get1_peer_certificate: SslGet1PeerCertFn,
        ssl_ctrl: SslCtrlFn,
        ssl_set1_host: SslSet1HostFn,
        ssl_set1_ip_asc: Option<SslSet1IpAscFn>,
        ssl_get0_param: Option<SslGet0ParamFn>,
        x509_verify_param_set1_ip_asc: Option<X509VerifyParamSet1IpAscFn>,
        bio_s_mem: BioSMemFn,
        bio_new: BioNewFn,
        bio_free: BioFreeFn,
        #[allow(dead_code)]
        bio_read: BioReadFn,
        bio_write: BioWriteFn,
        bio_ctrl: BioCtrlFn,
        err_get_error: ErrGetErrorFn,
        err_error_string_n: ErrErrorStringNFn,
        x509_free: X509FreeFn,
        x509_get_subject_name: X509GetSubjectNameFn,
        x509_name_oneline: X509NameOnelineFn,
        #[allow(dead_code)]
        ssl_ctx_set_keylog_cb: Option<SslCtxSetKeylogCbFn>,
        #[allow(dead_code)]
        ssl_ctx_set_num_tickets: Option<SslCtxSetNumTicketsFn>,
        #[allow(dead_code)]
        ssl_get_current_cipher: Option<SslGetCurrentCipherFn>,
        #[allow(dead_code)]
        ssl_cipher_get_name: Option<SslCipherGetNameFn>,
        #[allow(dead_code)]
        ssl_set_ex_data: Option<SslSetExDataFn>,
        #[allow(dead_code)]
        ssl_get_ex_data: Option<SslGetExDataFn>,
        #[allow(dead_code)]
        crypto_get_ex_new_index: Option<CryptoGetExNewIndexFn>,
        crypto_malloc: Option<CryptoMallocFn>,
        #[allow(dead_code)]
        hmac: Option<HmacFn>,
        #[allow(dead_code)]
        evp_sha256: Option<EvpMdFn>,
        #[allow(dead_code)]
        evp_sha384: Option<EvpMdFn>,
        #[allow(dead_code)]
        ktls_ex_idx: c_int,
        bio_set_data: Option<BioSetDataFn>,
        bio_get_data: Option<BioGetDataFn>,
        bio_set_init: Option<BioSetInitFn>,
        bio_set_flags: Option<BioSetFlagsFn>,
        bio_clear_flags: Option<BioClearFlagsFn>,
        direct_bio_meth: *mut c_void,
        evp_cipher_ctx_new: Option<EvpCipherCtxNewFn>,
        evp_cipher_ctx_free: Option<EvpCipherCtxFreeFn>,
        evp_aes_128_gcm: Option<EvpCipherFn>,
        evp_aes_256_gcm: Option<EvpCipherFn>,
        evp_chacha20_poly1305: Option<EvpCipherFn>,
        evp_encrypt_init_ex: Option<EvpCipherInitExFn>,
        evp_encrypt_update: Option<EvpCipherUpdateFn>,
        evp_encrypt_final_ex: Option<EvpCipherFinalExFn>,
        evp_decrypt_init_ex: Option<EvpCipherInitExFn>,
        evp_decrypt_update: Option<EvpCipherUpdateFn>,
        evp_decrypt_final_ex: Option<EvpCipherFinalExFn>,
        evp_cipher_ctx_ctrl: Option<EvpCipherCtxCtrlFn>,
    }

    unsafe impl Send for SslApi {}
    unsafe impl Sync for SslApi {}

    static OPENSSL: OnceLock<Option<SslApi>> = OnceLock::new();

    unsafe fn open_lib(names: &[&[u8]]) -> *mut c_void {
        for name in names {
            let h = dlopen(name.as_ptr().cast(), RTLD_FLAGS);
            if !h.is_null() {
                return h;
            }
        }
        ptr::null_mut()
    }

    unsafe fn sym<T>(handle: *mut c_void, name: &[u8]) -> Option<T> {
        debug_assert_eq!(std::mem::size_of::<T>(), std::mem::size_of::<*mut c_void>());
        let p = dlsym(handle, name.as_ptr().cast());
        if p.is_null() {
            None
        } else {
            Some(std::mem::transmute_copy::<*mut c_void, T>(&p))
        }
    }

    fn ssl_api() -> Option<&'static SslApi> {
        OPENSSL
            .get_or_init(|| unsafe {
                let ssl = open_lib(SSL_LIBS);
                let crypto = open_lib(CRYPTO_LIBS);
                if ssl.is_null() || crypto.is_null() {
                    return None;
                }
                Some(SslApi {
                    tls_server_method: sym(ssl, b"TLS_server_method\0")?,
                    tls_client_method: sym(ssl, b"TLS_client_method\0")?,
                    ssl_ctx_new: sym(ssl, b"SSL_CTX_new\0")?,
                    ssl_ctx_free: sym(ssl, b"SSL_CTX_free\0")?,
                    ssl_ctx_use_cert_chain: sym(ssl, b"SSL_CTX_use_certificate_chain_file\0")?,
                    ssl_ctx_use_private_key: sym(ssl, b"SSL_CTX_use_PrivateKey_file\0")?,
                    ssl_ctx_check_private_key: sym(ssl, b"SSL_CTX_check_private_key\0")?,
                    ssl_ctx_ctrl: sym(ssl, b"SSL_CTX_ctrl\0")?,
                    ssl_ctx_callback_ctrl: sym(ssl, b"SSL_CTX_callback_ctrl\0")?,
                    ssl_ctx_set_alpn_cb: sym(ssl, b"SSL_CTX_set_alpn_select_cb\0")?,
                    ssl_ctx_set_alpn_protos: sym(ssl, b"SSL_CTX_set_alpn_protos\0")?,
                    ssl_select_next_proto: sym(ssl, b"SSL_select_next_proto\0")?,
                    ssl_ctx_set_verify: sym(ssl, b"SSL_CTX_set_verify\0")?,
                    ssl_ctx_load_verify_locations: sym(ssl, b"SSL_CTX_load_verify_locations\0")?,
                    ssl_ctx_set_default_verify_paths: sym(
                        ssl,
                        b"SSL_CTX_set_default_verify_paths\0",
                    )?,
                    ssl_load_client_ca_file: sym(ssl, b"SSL_load_client_CA_file\0")?,
                    ssl_ctx_set_client_ca_list: sym(ssl, b"SSL_CTX_set_client_CA_list\0")?,
                    ssl_new: sym(ssl, b"SSL_new\0")?,
                    ssl_free: sym(ssl, b"SSL_free\0")?,
                    ssl_set_bio: sym(ssl, b"SSL_set_bio\0")?,
                    ssl_set_accept_state: sym(ssl, b"SSL_set_accept_state\0")?,
                    ssl_set_connect_state: sym(ssl, b"SSL_set_connect_state\0")?,
                    ssl_accept: sym(ssl, b"SSL_accept\0")?,
                    ssl_connect: sym(ssl, b"SSL_connect\0")?,
                    ssl_read: sym(ssl, b"SSL_read\0")?,
                    ssl_write: sym(ssl, b"SSL_write\0")?,
                    ssl_shutdown: sym(ssl, b"SSL_shutdown\0")?,
                    ssl_get_error: sym(ssl, b"SSL_get_error\0")?,
                    ssl_get0_alpn: sym(ssl, b"SSL_get0_alpn_selected\0")?,
                    ssl_get_version: sym(ssl, b"SSL_get_version\0")?,
                    ssl_get_servername: sym(ssl, b"SSL_get_servername\0")?,
                    ssl_set_ssl_ctx: sym(ssl, b"SSL_set_SSL_CTX\0")?,
                    ssl_get1_peer_certificate: sym(ssl, b"SSL_get1_peer_certificate\0")?,
                    ssl_ctrl: sym(ssl, b"SSL_ctrl\0")?,
                    ssl_set1_host: sym(ssl, b"SSL_set1_host\0")?,
                    ssl_set1_ip_asc: sym(ssl, b"SSL_set1_ip_asc\0"),
                    ssl_get0_param: sym(ssl, b"SSL_get0_param\0"),
                    x509_verify_param_set1_ip_asc: sym(crypto, b"X509_VERIFY_PARAM_set1_ip_asc\0"),
                    bio_s_mem: sym(crypto, b"BIO_s_mem\0")?,
                    bio_new: sym(crypto, b"BIO_new\0")?,
                    bio_free: sym(crypto, b"BIO_free\0")?,
                    bio_read: sym(crypto, b"BIO_read\0")?,
                    bio_write: sym(crypto, b"BIO_write\0")?,
                    bio_ctrl: sym(crypto, b"BIO_ctrl\0")?,
                    err_get_error: sym(crypto, b"ERR_get_error\0")?,
                    err_error_string_n: sym(crypto, b"ERR_error_string_n\0")?,
                    x509_free: sym(crypto, b"X509_free\0")?,
                    x509_get_subject_name: sym(crypto, b"X509_get_subject_name\0")?,
                    x509_name_oneline: sym(crypto, b"X509_NAME_oneline\0")?,
                    ssl_ctx_set_keylog_cb: sym(ssl, b"SSL_CTX_set_keylog_callback\0"),
                    ssl_ctx_set_num_tickets: sym(ssl, b"SSL_CTX_set_num_tickets\0"),
                    ssl_get_current_cipher: sym(ssl, b"SSL_get_current_cipher\0"),
                    ssl_cipher_get_name: sym(ssl, b"SSL_CIPHER_get_name\0"),
                    ssl_set_ex_data: sym(ssl, b"SSL_set_ex_data\0"),
                    ssl_get_ex_data: sym(ssl, b"SSL_get_ex_data\0"),
                    crypto_get_ex_new_index: sym(crypto, b"CRYPTO_get_ex_new_index\0"),
                    crypto_malloc: sym(crypto, b"CRYPTO_malloc\0"),
                    hmac: sym(crypto, b"HMAC\0"),
                    evp_sha256: sym(crypto, b"EVP_sha256\0"),
                    evp_sha384: sym(crypto, b"EVP_sha384\0"),
                    ktls_ex_idx: {
                        if let Some(f) =
                            sym::<CryptoGetExNewIndexFn>(crypto, b"CRYPTO_get_ex_new_index\0")
                        {
                            f(
                                CRYPTO_EX_INDEX_SSL,
                                0,
                                ptr::null_mut(),
                                ptr::null(),
                                ptr::null(),
                                ptr::null(),
                            )
                        } else {
                            -1
                        }
                    },
                    bio_set_data: sym(crypto, b"BIO_set_data\0"),
                    bio_get_data: sym(crypto, b"BIO_get_data\0"),
                    bio_set_init: sym(crypto, b"BIO_set_init\0"),
                    bio_set_flags: sym(crypto, b"BIO_set_flags\0"),
                    bio_clear_flags: sym(crypto, b"BIO_clear_flags\0"),
                    direct_bio_meth: {
                        let m_new: Option<BioMethNewFn> = sym(crypto, b"BIO_meth_new\0");
                        let m_w: Option<BioMethSetWriteFn> = sym(crypto, b"BIO_meth_set_write\0");
                        let m_r: Option<BioMethSetReadFn> = sym(crypto, b"BIO_meth_set_read\0");
                        let m_c: Option<BioMethSetCtrlFn> = sym(crypto, b"BIO_meth_set_ctrl\0");
                        let m_cr: Option<BioMethSetCreateFn> =
                            sym(crypto, b"BIO_meth_set_create\0");
                        if let (Some(f_new), Some(f_w), Some(f_r), Some(f_c), Some(f_cr)) =
                            (m_new, m_w, m_r, m_c, m_cr)
                        {
                            let m = f_new(BIO_TYPE_FERRO, c"ferro-direct".as_ptr());
                            if !m.is_null() {
                                let _ = f_w(m, ferro_bio_write);
                                let _ = f_r(m, ferro_bio_read);
                                let _ = f_c(m, ferro_bio_ctrl);
                                let _ = f_cr(m, ferro_bio_create);
                            }
                            m
                        } else {
                            ptr::null_mut()
                        }
                    },
                    evp_cipher_ctx_new: sym(crypto, b"EVP_CIPHER_CTX_new\0"),
                    evp_cipher_ctx_free: sym(crypto, b"EVP_CIPHER_CTX_free\0"),
                    evp_aes_128_gcm: sym(crypto, b"EVP_aes_128_gcm\0"),
                    evp_aes_256_gcm: sym(crypto, b"EVP_aes_256_gcm\0"),
                    evp_chacha20_poly1305: sym(crypto, b"EVP_chacha20_poly1305\0"),
                    evp_encrypt_init_ex: sym(crypto, b"EVP_EncryptInit_ex\0"),
                    evp_encrypt_update: sym(crypto, b"EVP_EncryptUpdate\0"),
                    evp_encrypt_final_ex: sym(crypto, b"EVP_EncryptFinal_ex\0"),
                    evp_decrypt_init_ex: sym(crypto, b"EVP_DecryptInit_ex\0"),
                    evp_decrypt_update: sym(crypto, b"EVP_DecryptUpdate\0"),
                    evp_decrypt_final_ex: sym(crypto, b"EVP_DecryptFinal_ex\0"),
                    evp_cipher_ctx_ctrl: sym(crypto, b"EVP_CIPHER_CTX_ctrl\0"),
                })
            })
            .as_ref()
    }

    #[inline]
    fn clear_err_queue(api: &SslApi) {
        // SAFETY: drains OpenSSL's thread-local error stack so stale errors cannot poison `SSL_get_error`.
        while unsafe { (api.err_get_error)() } != 0 {}
    }

    fn drain_error_string(api: &SslApi) -> String {
        let mut msgs = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            let code = unsafe { (api.err_get_error)() };
            if code == 0 {
                break;
            }
            unsafe {
                (api.err_error_string_n)(code, buf.as_mut_ptr().cast(), buf.len());
                let cstr = CStr::from_ptr(buf.as_ptr().cast());
                msgs.push(cstr.to_string_lossy().into_owned());
            }
        }
        if msgs.is_empty() {
            "unknown OpenSSL error".to_owned()
        } else {
            msgs.join("; ")
        }
    }

    struct SslCtxOwned(*mut c_void);

    // SAFETY: OpenSSL 3.x `SSL_CTX` is thread-safe for concurrent `SSL_new` calls once immutable.
    unsafe impl Send for SslCtxOwned {}
    unsafe impl Sync for SslCtxOwned {}

    impl Drop for SslCtxOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                if let Some(api) = ssl_api() {
                    unsafe { (api.ssl_ctx_free)(self.0) };
                }
            }
        }
    }

    struct AlpnWire(Box<[u8]>);

    struct SniTable {
        exact: HashMap<String, SslCtxOwned>,
        wildcards: Vec<(String, SslCtxOwned)>,
    }

    unsafe impl Send for SniTable {}
    unsafe impl Sync for SniTable {}

    unsafe extern "C" fn alpn_select_cb(
        _ssl: *mut c_void,
        out: *mut *const u8,
        outlen: *mut u8,
        in_ptr: *const u8,
        in_len: c_uint,
        arg: *mut c_void,
    ) -> c_int {
        let Some(api) = ssl_api() else {
            return SSL_TLSEXT_ERR_NOACK;
        };
        if arg.is_null() {
            return SSL_TLSEXT_ERR_NOACK;
        }
        // SAFETY: `arg` points to `TlsState._alpn_wire`, kept alive by `TlsSession._state`.
        let wire = &(*(arg as *const AlpnWire)).0;
        let mut selected: *mut u8 = ptr::null_mut();
        let mut selected_len: u8 = 0;
        let rc = (api.ssl_select_next_proto)(
            &mut selected,
            &mut selected_len,
            wire.as_ptr(),
            wire.len() as c_uint,
            in_ptr,
            in_len,
        );
        if rc == OPENSSL_NPN_NEGOTIATED {
            *out = selected.cast_const();
            *outlen = selected_len;
            SSL_TLSEXT_ERR_OK
        } else {
            SSL_TLSEXT_ERR_NOACK
        }
    }

    unsafe extern "C" fn sni_select_cb(
        ssl: *mut c_void,
        _al: *mut c_int,
        arg: *mut c_void,
    ) -> c_int {
        let Some(api) = ssl_api() else {
            return SSL_TLSEXT_ERR_NOACK;
        };
        if arg.is_null() {
            return SSL_TLSEXT_ERR_NOACK;
        }
        let name_ptr = (api.ssl_get_servername)(ssl, TLSEXT_NAMETYPE_HOST_NAME);
        if name_ptr.is_null() {
            return SSL_TLSEXT_ERR_NOACK;
        }
        let Ok(raw_name) = CStr::from_ptr(name_ptr).to_str() else {
            return SSL_TLSEXT_ERR_NOACK;
        };
        let host = raw_name.trim_end_matches('.').to_ascii_lowercase();
        // SAFETY: `arg` points to `TlsState._sni_table`, kept alive by `TlsSession._state`.
        let table = &*(arg as *const SniTable);

        if let Some(ctx) = table.exact.get(&host) {
            (api.ssl_set_ssl_ctx)(ssl, ctx.0);
            return SSL_TLSEXT_ERR_OK;
        }
        for (suffix, ctx) in &table.wildcards {
            if let Some(prefix) = host.strip_suffix(suffix.as_str()) {
                // RFC 6125 single-label wildcard: `a.example.com` matches `*.example.com`,
                // `a.b.example.com` does not.
                if !prefix.is_empty() && !prefix.contains('.') {
                    (api.ssl_set_ssl_ctx)(ssl, ctx.0);
                    return SSL_TLSEXT_ERR_OK;
                }
            }
        }
        SSL_TLSEXT_ERR_NOACK
    }

    struct OcspStore(RwLock<Option<Arc<[u8]>>>);

    unsafe impl Send for OcspStore {}
    unsafe impl Sync for OcspStore {}

    #[inline]
    fn zeroize_bytes(buf: &mut [u8]) {
        for b in buf.iter_mut() {
            // SAFETY: volatile write prevents dead-store elimination of cryptographic key material.
            unsafe { ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }

    struct KtlsKeySlot {
        server_traffic_secret_0: Option<Vec<u8>>,
        client_traffic_secret_0: Option<Vec<u8>>,
    }

    impl Drop for KtlsKeySlot {
        fn drop(&mut self) {
            if let Some(ref mut sec) = self.server_traffic_secret_0 {
                zeroize_bytes(sec);
            }
            if let Some(ref mut sec) = self.client_traffic_secret_0 {
                zeroize_bytes(sec);
            }
        }
    }

    fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
        let b = hex.as_bytes();
        if b.is_empty() || b.len() % 2 != 0 {
            return None;
        }
        let mut out = Vec::with_capacity(b.len() / 2);
        for chunk in b.chunks_exact(2) {
            let hi = (chunk[0] as char).to_digit(16)? as u8;
            let lo = (chunk[1] as char).to_digit(16)? as u8;
            out.push((hi << 4) | lo);
        }
        Some(out)
    }

    unsafe extern "C" fn ktls_keylog_cb(ssl: *const c_void, line: *const c_char) {
        let Some(api) = ssl_api() else {
            return;
        };
        if api.ktls_ex_idx < 0 || ssl.is_null() || line.is_null() {
            return;
        }
        let Some(get_ex) = api.ssl_get_ex_data else {
            return;
        };
        let slot_ptr = get_ex(ssl, api.ktls_ex_idx) as *mut KtlsKeySlot;
        if slot_ptr.is_null() {
            return;
        }
        let Ok(s) = CStr::from_ptr(line).to_str() else {
            return;
        };
        let (is_server, rest) = if let Some(r) = s.strip_prefix("SERVER_TRAFFIC_SECRET_0 ") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("CLIENT_TRAFFIC_SECRET_0 ") {
            (false, r)
        } else {
            return;
        };
        let mut parts = rest.split_ascii_whitespace();
        let _client_random = parts.next();
        let Some(secret_hex) = parts.next() else {
            return;
        };
        if let Some(secret) = decode_hex_bytes(secret_hex) {
            if is_server {
                (*slot_ptr).server_traffic_secret_0 = Some(secret);
            } else {
                (*slot_ptr).client_traffic_secret_0 = Some(secret);
            }
        }
    }

    fn hkdf_expand_label(
        api: &SslApi,
        md: *const c_void,
        secret: &[u8],
        label: &[u8],
        out_len: usize,
    ) -> Option<Vec<u8>> {
        let hmac_fn = api.hmac?;
        if secret.len() > c_int::MAX as usize || out_len > 64 {
            return None;
        }
        // RFC 8446 §7.1: HkdfLabel { uint16 length; opaque label = "tls13 " + label; opaque context = ""; } || 0x01
        let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + 1);
        info.extend_from_slice(&(out_len as u16).to_be_bytes());
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(0); // empty context
        info.push(1); // HKDF counter byte = 0x01 (out_len <= hash_len)

        let mut md_buf = [0u8; 64];
        let mut md_len: c_uint = 0;
        let res = unsafe {
            hmac_fn(
                md,
                secret.as_ptr().cast(),
                secret.len() as c_int,
                info.as_ptr(),
                info.len(),
                md_buf.as_mut_ptr(),
                &mut md_len,
            )
        };
        if res.is_null() || (md_len as usize) < out_len {
            zeroize_bytes(&mut md_buf);
            return None;
        }
        let out = md_buf[..out_len].to_vec();
        zeroize_bytes(&mut md_buf);
        Some(out)
    }

    unsafe extern "C" fn ocsp_status_cb(ssl: *mut c_void, arg: *mut c_void) -> c_int {
        let Some(api) = ssl_api() else {
            return SSL_TLSEXT_ERR_NOACK;
        };
        let Some(crypto_malloc) = api.crypto_malloc else {
            return SSL_TLSEXT_ERR_NOACK;
        };
        if arg.is_null() {
            return SSL_TLSEXT_ERR_NOACK;
        }
        // SAFETY: `arg` points to `TlsState._ocsp`, kept alive by `TlsSession._state`.
        let store = &*(arg as *const OcspStore);
        let bytes = {
            let guard = store.0.read().unwrap_or_else(|e| e.into_inner());
            guard.clone()
        };
        let Some(der) = bytes else {
            return SSL_TLSEXT_ERR_NOACK;
        };
        if der.is_empty() {
            return SSL_TLSEXT_ERR_NOACK;
        }
        let buf = crypto_malloc(der.len(), c"ferro-http".as_ptr(), 0);
        if buf.is_null() {
            return SSL_TLSEXT_ERR_NOACK;
        }
        ptr::copy_nonoverlapping(der.as_ptr(), buf.cast::<u8>(), der.len());
        // Ownership of `buf` transfers to `ssl` (OpenSSL frees it with `OPENSSL_free`).
        (api.ssl_ctrl)(
            ssl,
            SSL_CTRL_SET_TLSEXT_STATUS_REQ_OCSP_RESP,
            der.len() as c_long,
            buf,
        );
        SSL_TLSEXT_ERR_OK
    }

    #[allow(clippy::too_many_arguments)]
    fn build_server_ctx(
        api: &SslApi,
        cert_pem: &Path,
        key_pem: &Path,
        min_version: TlsVersion,
        client_ca_pem: Option<&Path>,
        require_client_cert: bool,
        alpn_wire: Option<&AlpnWire>,
        ocsp_store: &OcspStore,
        session_ticket_key: Option<&[u8; 48]>,
        enable_ktls: bool,
    ) -> Result<SslCtxOwned> {
        let cert_c = CString::new(cert_pem.as_os_str().as_bytes())
            .map_err(|_| Error::Tls("certificate path contains interior NUL".into()))?;
        let key_c = CString::new(key_pem.as_os_str().as_bytes())
            .map_err(|_| Error::Tls("private key path contains interior NUL".into()))?;
        let ca_c = match client_ca_pem {
            Some(p) => Some(
                CString::new(p.as_os_str().as_bytes())
                    .map_err(|_| Error::Tls("client CA path contains interior NUL".into()))?,
            ),
            None => None,
        };

        unsafe {
            let method = (api.tls_server_method)();
            let ctx = (api.ssl_ctx_new)(method);
            if ctx.is_null() {
                return Err(Error::Tls(format!(
                    "SSL_CTX_new failed: {}",
                    drain_error_string(api)
                )));
            }
            let owned = SslCtxOwned(ctx);

            let min_ver = match min_version {
                TlsVersion::Tls12 => TLS1_2_VERSION,
                TlsVersion::Tls13 => TLS1_3_VERSION,
            };
            if (api.ssl_ctx_ctrl)(
                ctx,
                SSL_CTRL_SET_MIN_PROTO_VERSION,
                min_ver,
                ptr::null_mut(),
            ) != 1
            {
                return Err(Error::Tls(format!(
                    "failed to set min TLS version: {}",
                    drain_error_string(api)
                )));
            }

            let mode = SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER;
            (api.ssl_ctx_ctrl)(ctx, SSL_CTRL_MODE, mode, ptr::null_mut());

            if (api.ssl_ctx_use_cert_chain)(ctx, cert_c.as_ptr()) != 1 {
                return Err(Error::Tls(format!(
                    "failed to load certificate chain '{}': {}",
                    cert_pem.display(),
                    drain_error_string(api)
                )));
            }

            if (api.ssl_ctx_use_private_key)(ctx, key_c.as_ptr(), SSL_FILETYPE_PEM) != 1 {
                return Err(Error::Tls(format!(
                    "failed to load private key '{}': {}",
                    key_pem.display(),
                    drain_error_string(api)
                )));
            }

            if (api.ssl_ctx_check_private_key)(ctx) != 1 {
                return Err(Error::Tls(format!(
                    "certificate and private key mismatch: {}",
                    drain_error_string(api)
                )));
            }

            if let Some(ref ca) = ca_c {
                if (api.ssl_ctx_load_verify_locations)(ctx, ca.as_ptr(), ptr::null()) != 1 {
                    return Err(Error::Tls(format!(
                        "failed to load client CA bundle '{}': {}",
                        client_ca_pem.unwrap().display(),
                        drain_error_string(api)
                    )));
                }
                let ca_list = (api.ssl_load_client_ca_file)(ca.as_ptr());
                if !ca_list.is_null() {
                    // Ownership of `ca_list` transfers to `ctx`.
                    (api.ssl_ctx_set_client_ca_list)(ctx, ca_list);
                }
                let verify_mode = if require_client_cert {
                    SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT
                } else {
                    SSL_VERIFY_PEER
                };
                (api.ssl_ctx_set_verify)(ctx, verify_mode, ptr::null());
            }

            if let Some(wire) = alpn_wire {
                let wire_ptr: *const AlpnWire = wire;
                (api.ssl_ctx_set_alpn_cb)(ctx, alpn_select_cb, wire_ptr as *mut c_void);
            }

            // Always register the OCSP stapling callback so `reload_ocsp` works with zero downtime.
            {
                let ocsp_cb: GenericCallback = std::mem::transmute::<
                    unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int,
                    GenericCallback,
                >(ocsp_status_cb);
                (api.ssl_ctx_callback_ctrl)(ctx, SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB, Some(ocsp_cb));
                let store_ptr: *const OcspStore = ocsp_store;
                (api.ssl_ctx_ctrl)(
                    ctx,
                    SSL_CTRL_SET_TLSEXT_STATUS_REQ_CB_ARG,
                    0,
                    store_ptr as *mut c_void,
                );
            }

            if let Some(ticket_key) = session_ticket_key {
                // OpenSSL 3.x uses 80-byte ticket keys (16B name + 32B AES-256 + 32B HMAC-SHA256),
                // whereas OpenSSL 1.1 used 48-byte keys. Derive a deterministic 80-byte key block
                // via SHA-256 and fall back to raw 48 bytes on legacy OpenSSL builds.
                let mut key80 = [0u8; 80];
                key80[..16].copy_from_slice(&ticket_key[..16]);
                let mut enc_in = [0u8; 51];
                enc_in[..48].copy_from_slice(ticket_key);
                enc_in[48..].copy_from_slice(b"enc");
                key80[16..48].copy_from_slice(&crate::handlers::auth::sha256(&enc_in));
                let mut mac_in = [0u8; 51];
                mac_in[..48].copy_from_slice(ticket_key);
                mac_in[48..].copy_from_slice(b"mac");
                key80[48..80].copy_from_slice(&crate::handlers::auth::sha256(&mac_in));

                let ok80 = (api.ssl_ctx_ctrl)(
                    ctx,
                    SSL_CTRL_SET_TLSEXT_TICKET_KEYS,
                    key80.len() as c_long,
                    key80.as_ptr() as *mut c_void,
                ) == 1;
                if !ok80 {
                    clear_err_queue(api);
                    if (api.ssl_ctx_ctrl)(
                        ctx,
                        SSL_CTRL_SET_TLSEXT_TICKET_KEYS,
                        ticket_key.len() as c_long,
                        ticket_key.as_ptr() as *mut c_void,
                    ) != 1
                    {
                        return Err(Error::Tls(format!(
                            "failed to configure TLS session ticket key: {}",
                            drain_error_string(api)
                        )));
                    }
                }
            }

            if enable_ktls || session_ticket_key.is_none() {
                if let (Some(set_keylog), Some(set_tickets)) =
                    (api.ssl_ctx_set_keylog_cb, api.ssl_ctx_set_num_tickets)
                {
                    if api.ktls_ex_idx >= 0 {
                        set_keylog(ctx, Some(ktls_keylog_cb));
                        // Emit 0 post-handshake NewSessionTicket records so TLS 1.3 TX rec_seq == 0.
                        let _ = set_tickets(ctx, 0);
                    }
                }
            }

            Ok(owned)
        }
    }

    /// Immutable snapshot of OpenSSL server contexts (default + SNI hosts + ALPN wire bytes).
    /// Declaration order guarantees `default_ctx` and `_sni_table` drop BEFORE `_alpn_wire` / `ocsp`.
    struct TlsState {
        default_ctx: SslCtxOwned,
        _sni_table: Option<Box<SniTable>>,
        _alpn_wire: Option<Box<AlpnWire>>,
        _ocsp: Arc<OcspStore>,
        #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
        ktls_enabled: bool,
        fast_tls_enabled: bool,
    }

    impl TlsState {
        fn build(config: &TlsConfig, ocsp: Arc<OcspStore>) -> Result<Self> {
            let api = ssl_api().ok_or_else(|| {
                Error::Tls("failed to load OpenSSL 3 shared libraries (libssl / libcrypto)".into())
            })?;
            clear_err_queue(api);

            let alpn_wire = if config.alpn_protocols.is_empty() {
                None
            } else {
                let wire = encode_alpn_wire(&config.alpn_protocols).ok_or_else(|| {
                    Error::Tls("invalid ALPN protocol name (must be 1..=255 bytes)".into())
                })?;
                Some(Box::new(AlpnWire(wire.into_boxed_slice())))
            };

            let default_ctx = build_server_ctx(
                api,
                &config.cert_pem,
                &config.key_pem,
                config.min_version,
                config.client_ca_pem.as_deref(),
                config.require_client_cert,
                alpn_wire.as_deref(),
                &ocsp,
                config.session_ticket_key.as_ref(),
                config.ktls,
            )?;

            let sni_table = if config.sni_certs.is_empty() {
                None
            } else {
                let mut exact = HashMap::new();
                let mut wildcards = Vec::new();
                for (host, cert_path, key_path) in &config.sni_certs {
                    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
                    if norm.is_empty() {
                        return Err(Error::Tls("SNI hostname cannot be empty".into()));
                    }
                    let sni_ctx = build_server_ctx(
                        api,
                        cert_path,
                        key_path,
                        config.min_version,
                        config.client_ca_pem.as_deref(),
                        config.require_client_cert,
                        alpn_wire.as_deref(),
                        &ocsp,
                        config.session_ticket_key.as_ref(),
                        config.ktls,
                    )?;
                    if let Some(rest) = norm.strip_prefix("*.") {
                        if rest.is_empty() {
                            return Err(Error::Tls("invalid wildcard SNI pattern '*.'".into()));
                        }
                        wildcards.push((format!(".{rest}"), sni_ctx));
                    } else {
                        exact.insert(norm, sni_ctx);
                    }
                }
                let boxed = Box::new(SniTable { exact, wildcards });
                let table_ptr: *const SniTable = &*boxed;
                // SAFETY: `sni_select_cb` matches OpenSSL's `int (*)(SSL*, int*, void*)` signature;
                // `boxed` stays pinned inside `TlsState._sni_table` until after `default_ctx` drops.
                unsafe {
                    let cb: GenericCallback = std::mem::transmute::<
                        unsafe extern "C" fn(*mut c_void, *mut c_int, *mut c_void) -> c_int,
                        GenericCallback,
                    >(sni_select_cb);
                    (api.ssl_ctx_callback_ctrl)(
                        default_ctx.0,
                        SSL_CTRL_SET_TLSEXT_SERVERNAME_CB,
                        Some(cb),
                    );
                    (api.ssl_ctx_ctrl)(
                        default_ctx.0,
                        SSL_CTRL_SET_TLSEXT_SERVERNAME_ARG,
                        0,
                        table_ptr as *mut c_void,
                    );
                }
                Some(boxed)
            };

            Ok(Self {
                default_ctx,
                _sni_table: sni_table,
                _alpn_wire: alpn_wire,
                _ocsp: ocsp,
                ktls_enabled: config.ktls,
                fast_tls_enabled: !config.ktls && config.session_ticket_key.is_none(),
            })
        }
    }

    pub struct TlsAcceptor {
        state: RwLock<Arc<TlsState>>,
        ocsp: Arc<OcspStore>,
    }

    impl TlsAcceptor {
        pub fn new(config: &TlsConfig) -> Result<Self> {
            let initial_ocsp = config
                .ocsp_response
                .as_ref()
                .map(|b| Arc::<[u8]>::from(b.as_slice()));
            let ocsp = Arc::new(OcspStore(RwLock::new(initial_ocsp)));
            let state = Arc::new(TlsState::build(config, Arc::clone(&ocsp))?);
            Ok(Self {
                state: RwLock::new(state),
                ocsp,
            })
        }

        /// Atomically validates and swaps certificates, SNI hosts, and mTLS CAs with zero downtime.
        /// Existing connections continue uninterrupted on their previous `Arc<TlsState>`.
        pub fn reload(&self, config: &TlsConfig) -> Result<()> {
            if let Some(ref der) = config.ocsp_response {
                let mut g = self.ocsp.0.write().unwrap_or_else(|e| e.into_inner());
                *g = Some(Arc::<[u8]>::from(der.as_slice()));
            }
            let next = Arc::new(TlsState::build(config, Arc::clone(&self.ocsp))?);
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            *guard = next;
            Ok(())
        }

        /// Atomically updates (or clears with `None`) the stapled DER-encoded OCSP response
        /// for all future TLS handshakes without rebuilding `SSL_CTX`.
        pub fn reload_ocsp(&self, der_response: Option<Vec<u8>>) {
            let mut guard = self.ocsp.0.write().unwrap_or_else(|e| e.into_inner());
            *guard = der_response.map(|b| Arc::<[u8]>::from(b.into_boxed_slice()));
        }

        pub fn new_session(self: &Arc<Self>) -> Result<TlsSession> {
            let api = ssl_api().ok_or_else(|| Error::Tls("OpenSSL not loaded".into()))?;
            let state = Arc::clone(&self.state.read().unwrap_or_else(|e| e.into_inner()));
            clear_err_queue(api);
            unsafe {
                let ssl = (api.ssl_new)(state.default_ctx.0);
                if ssl.is_null() {
                    return Err(Error::Tls(format!(
                        "SSL_new failed: {}",
                        drain_error_string(api)
                    )));
                }
                let use_direct = !api.direct_bio_meth.is_null()
                    && api.bio_set_data.is_some()
                    && api.bio_get_data.is_some()
                    && api.bio_set_flags.is_some()
                    && api.bio_clear_flags.is_some();
                let (rbio, wbio, direct_bio) = if use_direct {
                    let rbio = (api.bio_new)(api.direct_bio_meth);
                    let wbio = (api.bio_new)(api.direct_bio_meth);
                    if rbio.is_null() || wbio.is_null() {
                        if !rbio.is_null() {
                            (api.bio_free)(rbio);
                        }
                        if !wbio.is_null() {
                            (api.bio_free)(wbio);
                        }
                        (api.ssl_free)(ssl);
                        return Err(Error::Tls("BIO_new(direct) failed".into()));
                    }
                    let mut st = Box::new(DirectBioState::new());
                    let st_ptr: *mut DirectBioState = &mut *st;
                    let set_data = api.bio_set_data.unwrap();
                    set_data(rbio, st_ptr.cast());
                    set_data(wbio, st_ptr.cast());
                    (rbio, wbio, Some(st))
                } else {
                    let bio_meth = (api.bio_s_mem)();
                    let rbio = (api.bio_new)(bio_meth);
                    let wbio = (api.bio_new)(bio_meth);
                    if rbio.is_null() || wbio.is_null() {
                        if !rbio.is_null() {
                            (api.bio_free)(rbio);
                        }
                        if !wbio.is_null() {
                            (api.bio_free)(wbio);
                        }
                        (api.ssl_free)(ssl);
                        return Err(Error::Tls("BIO_new(BIO_s_mem) failed".into()));
                    }
                    (rbio, wbio, None)
                };
                // Ownership of `rbio` and `wbio` transfers to `ssl`; `SSL_free` frees both.
                (api.ssl_set_bio)(ssl, rbio, wbio);
                (api.ssl_set_accept_state)(ssl);

                let need_keys =
                    (state.ktls_enabled || state.fast_tls_enabled) && api.ktls_ex_idx >= 0;
                let ktls_slot = if need_keys {
                    if let Some(set_ex) = api.ssl_set_ex_data {
                        let mut slot = Box::new(KtlsKeySlot {
                            server_traffic_secret_0: None,
                            client_traffic_secret_0: None,
                        });
                        let ptr: *mut KtlsKeySlot = &mut *slot;
                        let _ = set_ex(ssl, api.ktls_ex_idx, ptr.cast());
                        Some(slot)
                    } else {
                        None
                    }
                } else {
                    None
                };

                Ok(TlsSession {
                    ssl,
                    rbio,
                    wbio,
                    direct_bio,
                    fast_tls: None,
                    handshake_done: false,
                    shutdown_sent: false,
                    alpn: None,
                    version: None,
                    peer_cert_subject: None,
                    ktls_tx_active: false,
                    ktls_rx_active: false,
                    #[cfg(target_os = "linux")]
                    ktls_fd: None,
                    ktls_slot,
                    ktls_rx_ready_seq: None,
                    _state: state,
                })
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn install_ktls_direction(
        fd: RawFd,
        optname: c_int,
        cipher_type: u16,
        key: &[u8],
        iv: &[u8],
        rec_seq: u64,
    ) -> c_int {
        use crate::platform::sys::{
            setsockopt, tls12_crypto_info_aes_gcm_128, tls12_crypto_info_aes_gcm_256,
            tls12_crypto_info_chacha20_poly1305, tls_crypto_info, SOL_TLS, TLS_1_3_VERSION,
            TLS_CIPHER_AES_GCM_128, TLS_CIPHER_AES_GCM_256, TLS_CIPHER_CHACHA20_POLY1305,
        };
        let seq_be = rec_seq.to_be_bytes();
        match cipher_type {
            TLS_CIPHER_AES_GCM_128 => {
                let mut info = tls12_crypto_info_aes_gcm_128 {
                    info: tls_crypto_info {
                        version: TLS_1_3_VERSION,
                        cipher_type: TLS_CIPHER_AES_GCM_128,
                    },
                    iv: [0; 8],
                    key: [0; 16],
                    salt: [0; 4],
                    rec_seq: seq_be,
                };
                info.salt.copy_from_slice(&iv[0..4]);
                info.iv.copy_from_slice(&iv[4..12]);
                info.key.copy_from_slice(&key[0..16]);
                unsafe {
                    setsockopt(
                        fd,
                        SOL_TLS,
                        optname,
                        (&info as *const tls12_crypto_info_aes_gcm_128).cast(),
                        std::mem::size_of::<tls12_crypto_info_aes_gcm_128>() as u32,
                    )
                }
            }
            TLS_CIPHER_AES_GCM_256 => {
                let mut info = tls12_crypto_info_aes_gcm_256 {
                    info: tls_crypto_info {
                        version: TLS_1_3_VERSION,
                        cipher_type: TLS_CIPHER_AES_GCM_256,
                    },
                    iv: [0; 8],
                    key: [0; 32],
                    salt: [0; 4],
                    rec_seq: seq_be,
                };
                info.salt.copy_from_slice(&iv[0..4]);
                info.iv.copy_from_slice(&iv[4..12]);
                info.key.copy_from_slice(&key[0..32]);
                unsafe {
                    setsockopt(
                        fd,
                        SOL_TLS,
                        optname,
                        (&info as *const tls12_crypto_info_aes_gcm_256).cast(),
                        std::mem::size_of::<tls12_crypto_info_aes_gcm_256>() as u32,
                    )
                }
            }
            TLS_CIPHER_CHACHA20_POLY1305 => {
                let mut info = tls12_crypto_info_chacha20_poly1305 {
                    info: tls_crypto_info {
                        version: TLS_1_3_VERSION,
                        cipher_type: TLS_CIPHER_CHACHA20_POLY1305,
                    },
                    iv: [0; 12],
                    key: [0; 32],
                    rec_seq: seq_be,
                };
                info.iv.copy_from_slice(&iv[0..12]);
                info.key.copy_from_slice(&key[0..32]);
                unsafe {
                    setsockopt(
                        fd,
                        SOL_TLS,
                        optname,
                        (&info as *const tls12_crypto_info_chacha20_poly1305).cast(),
                        std::mem::size_of::<tls12_crypto_info_chacha20_poly1305>() as u32,
                    )
                }
            }
            _ => -1,
        }
    }

    /// Direct RFC 8446 TLS 1.3 AEAD record engine backed by OpenSSL `libcrypto` (`EVP_CIPHER_CTX`).
    ///
    /// Bypasses `libssl`'s per-record `WPACKET` / `BIO` framing and double copies so steady-state
    /// AES-GCM / ChaCha20-Poly1305 encryption writes ciphertext straight into `conn.out_buf`
    /// directly from caller slices (`&[&[u8]]`) and decrypts straight from `io_uring` provided
    /// buffers into `plaintext_out`.
    struct FastTls13 {
        tx_ctx: *mut c_void,
        rx_ctx: *mut c_void,
        tx_iv: [u8; 12],
        tx_seq: u64,
        rx_iv: [u8; 12],
        rx_seq: u64,
        rx_buf: Vec<u8>,
        #[cfg(target_os = "linux")]
        cipher_ktls: u16,
        #[cfg(target_os = "linux")]
        tx_key: Vec<u8>,
        #[cfg(target_os = "linux")]
        rx_key: Vec<u8>,
    }

    unsafe impl Send for FastTls13 {}

    impl Drop for FastTls13 {
        fn drop(&mut self) {
            if let Some(api) = ssl_api() {
                if let Some(free_ctx) = api.evp_cipher_ctx_free {
                    if !self.tx_ctx.is_null() {
                        unsafe { free_ctx(self.tx_ctx) };
                    }
                    if !self.rx_ctx.is_null() {
                        unsafe { free_ctx(self.rx_ctx) };
                    }
                }
            }
            zeroize_bytes(&mut self.tx_iv);
            zeroize_bytes(&mut self.rx_iv);
            #[cfg(target_os = "linux")]
            {
                zeroize_bytes(&mut self.tx_key);
                zeroize_bytes(&mut self.rx_key);
            }
        }
    }

    impl FastTls13 {
        #[inline]
        fn build_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
            let mut nonce = *iv;
            let seq_be = seq.to_be_bytes();
            for i in 0..8 {
                nonce[4 + i] ^= seq_be[i];
            }
            nonce
        }

        fn new(
            api: &SslApi,
            cipher_name: &str,
            tx_key: Vec<u8>,
            tx_iv: &[u8],
            rx_key: &[u8],
            rx_iv: &[u8],
            rx_seq: u64,
        ) -> Option<Self> {
            let ctx_new = api.evp_cipher_ctx_new?;
            let ctx_free = api.evp_cipher_ctx_free?;
            let enc_init = api.evp_encrypt_init_ex?;
            let dec_init = api.evp_decrypt_init_ex?;
            let ctrl = api.evp_cipher_ctx_ctrl?;
            let _ = (
                api.evp_encrypt_update?,
                api.evp_encrypt_final_ex?,
                api.evp_decrypt_update?,
                api.evp_decrypt_final_ex?,
            );

            let (cipher, cipher_ktls): (*const c_void, u16) = match cipher_name {
                "TLS_AES_128_GCM_SHA256" => ((unsafe { (api.evp_aes_128_gcm?)() }), 51),
                "TLS_AES_256_GCM_SHA384" => ((unsafe { (api.evp_aes_256_gcm?)() }), 52),
                "TLS_CHACHA20_POLY1305_SHA256" => ((unsafe { (api.evp_chacha20_poly1305?)() }), 53),
                _ => return None,
            };
            if cipher.is_null() || tx_iv.len() != 12 || rx_iv.len() != 12 {
                return None;
            }
            #[cfg(not(target_os = "linux"))]
            let _ = cipher_ktls;

            unsafe {
                let tx_ctx = ctx_new();
                if tx_ctx.is_null() {
                    return None;
                }
                let ok_tx = enc_init(tx_ctx, cipher, ptr::null_mut(), ptr::null(), ptr::null())
                    == 1
                    && ctrl(tx_ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, ptr::null_mut()) == 1
                    && enc_init(
                        tx_ctx,
                        ptr::null(),
                        ptr::null_mut(),
                        tx_key.as_ptr(),
                        ptr::null(),
                    ) == 1;
                if !ok_tx {
                    ctx_free(tx_ctx);
                    return None;
                }

                let rx_ctx = ctx_new();
                if rx_ctx.is_null() {
                    ctx_free(tx_ctx);
                    return None;
                }
                let ok_rx = dec_init(rx_ctx, cipher, ptr::null_mut(), ptr::null(), ptr::null())
                    == 1
                    && ctrl(rx_ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, ptr::null_mut()) == 1
                    && dec_init(
                        rx_ctx,
                        ptr::null(),
                        ptr::null_mut(),
                        rx_key.as_ptr(),
                        ptr::null(),
                    ) == 1;
                if !ok_rx {
                    ctx_free(tx_ctx);
                    ctx_free(rx_ctx);
                    return None;
                }

                let mut tiv = [0u8; 12];
                tiv.copy_from_slice(tx_iv);
                let mut riv = [0u8; 12];
                riv.copy_from_slice(rx_iv);

                #[cfg(not(target_os = "linux"))]
                {
                    let mut tk = tx_key;
                    zeroize_bytes(&mut tk);
                }

                Some(Self {
                    tx_ctx,
                    rx_ctx,
                    tx_iv: tiv,
                    tx_seq: 0,
                    rx_iv: riv,
                    rx_seq,
                    rx_buf: Vec::new(),
                    #[cfg(target_os = "linux")]
                    cipher_ktls,
                    #[cfg(target_os = "linux")]
                    tx_key,
                    #[cfg(target_os = "linux")]
                    rx_key: rx_key.to_vec(),
                })
            }
        }

        #[inline]
        fn encrypt_one_record(
            &mut self,
            api: &SslApi,
            slices: &[&[u8]],
            plain_len: usize,
            inner_type: u8,
            wire_out: &mut Vec<u8>,
        ) -> std::result::Result<(), String> {
            debug_assert!(plain_len <= MAX_TLS13_PLAINTEXT);
            if self.tx_seq >= MAX_FAST_TLS13_RECORDS || self.tx_ctx.is_null() {
                return Err("TLS 1.3 TX record limit reached".to_owned());
            }
            let enc_init = api.evp_encrypt_init_ex.unwrap();
            let enc_upd = api.evp_encrypt_update.unwrap();
            let enc_fin = api.evp_encrypt_final_ex.unwrap();
            let ctrl = api.evp_cipher_ctx_ctrl.unwrap();

            let cipher_len = plain_len + 1 + 16;
            let aad = [
                0x17u8,
                0x03,
                0x03,
                (cipher_len >> 8) as u8,
                (cipher_len & 0xff) as u8,
            ];
            let nonce = Self::build_nonce(&self.tx_iv, self.tx_seq);

            wire_out.reserve(5 + cipher_len);
            let start = wire_out.len();
            unsafe {
                let base = wire_out.as_mut_ptr().add(start);
                ptr::copy_nonoverlapping(aad.as_ptr(), base, 5);
                let mut out_ptr = base.add(5);
                let mut outl: c_int = 0;

                if enc_init(
                    self.tx_ctx,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null(),
                    nonce.as_ptr(),
                ) != 1
                {
                    return Err("EVP_EncryptInit_ex nonce failed".to_owned());
                }
                if enc_upd(self.tx_ctx, ptr::null_mut(), &mut outl, aad.as_ptr(), 5) != 1 {
                    return Err("EVP_EncryptUpdate AAD failed".to_owned());
                }
                if plain_len <= 1024 {
                    // Combine small plaintext + 1-byte inner content type into a single
                    // stack buffer so small records (H1, JSON, SSE, WS) make 1 `EVP_EncryptUpdate`
                    // call instead of 2+.
                    let mut small = [std::mem::MaybeUninit::<u8>::uninit(); 1025];
                    let small_ptr = small.as_mut_ptr().cast::<u8>();
                    let mut pos = 0usize;
                    for &s in slices {
                        if !s.is_empty() {
                            ptr::copy_nonoverlapping(s.as_ptr(), small_ptr.add(pos), s.len());
                            pos += s.len();
                        }
                    }
                    *small_ptr.add(pos) = inner_type;
                    if enc_upd(
                        self.tx_ctx,
                        out_ptr,
                        &mut outl,
                        small_ptr,
                        (pos + 1) as c_int,
                    ) != 1
                    {
                        return Err("EVP_EncryptUpdate small payload failed".to_owned());
                    }
                    out_ptr = out_ptr.add(outl as usize);
                } else {
                    for &s in slices {
                        if s.is_empty() {
                            continue;
                        }
                        if enc_upd(
                            self.tx_ctx,
                            out_ptr,
                            &mut outl,
                            s.as_ptr(),
                            s.len() as c_int,
                        ) != 1
                        {
                            return Err("EVP_EncryptUpdate payload failed".to_owned());
                        }
                        out_ptr = out_ptr.add(outl as usize);
                    }
                    if enc_upd(self.tx_ctx, out_ptr, &mut outl, &inner_type, 1) != 1 {
                        return Err("EVP_EncryptUpdate content type failed".to_owned());
                    }
                    out_ptr = out_ptr.add(outl as usize);
                }
                if enc_fin(self.tx_ctx, out_ptr, &mut outl) != 1 {
                    return Err("EVP_EncryptFinal_ex failed".to_owned());
                }
                out_ptr = out_ptr.add(outl as usize);
                if ctrl(self.tx_ctx, EVP_CTRL_AEAD_GET_TAG, 16, out_ptr.cast()) != 1 {
                    return Err("EVP_CTRL_AEAD_GET_TAG failed".to_owned());
                }
                wire_out.set_len(start + 5 + cipher_len);
            }
            self.tx_seq += 1;
            Ok(())
        }

        fn encrypt_slices(
            &mut self,
            api: &SslApi,
            slices: &[&[u8]],
            inner_type: u8,
            wire_out: &mut Vec<u8>,
        ) -> std::result::Result<(), String> {
            let total: usize = slices.iter().map(|s| s.len()).sum();
            if total == 0 {
                return Ok(());
            }
            if total <= MAX_TLS13_PLAINTEXT {
                return self.encrypt_one_record(api, slices, total, inner_type, wire_out);
            }
            // Pre-reserve entire multi-record wire footprint in one shot.
            let num_recs = total.div_ceil(MAX_TLS13_PLAINTEXT);
            wire_out.reserve(total + num_recs * 22);

            let mut idx = 0usize;
            let mut off = 0usize;
            let mut rec_slices: [&[u8]; 16] = [&[]; 16];
            while idx < slices.len() {
                let mut rec_len = 0usize;
                let mut count = 0usize;
                while idx < slices.len()
                    && rec_len < MAX_TLS13_PLAINTEXT
                    && count < rec_slices.len()
                {
                    let cur = &slices[idx][off..];
                    if cur.is_empty() {
                        idx += 1;
                        off = 0;
                        continue;
                    }
                    let take = cur.len().min(MAX_TLS13_PLAINTEXT - rec_len);
                    rec_slices[count] = &cur[..take];
                    count += 1;
                    rec_len += take;
                    off += take;
                    if off == slices[idx].len() {
                        idx += 1;
                        off = 0;
                    }
                }
                if rec_len > 0 {
                    self.encrypt_one_record(
                        api,
                        &rec_slices[..count],
                        rec_len,
                        inner_type,
                        wire_out,
                    )?;
                }
            }
            Ok(())
        }

        fn decrypt_slice(
            &mut self,
            api: &SslApi,
            buf: &[u8],
            plaintext_out: &mut Vec<u8>,
        ) -> std::result::Result<(usize, TlsReadResult), String> {
            let dec_init = api.evp_decrypt_init_ex.unwrap();
            let dec_upd = api.evp_decrypt_update.unwrap();
            let dec_fin = api.evp_decrypt_final_ex.unwrap();
            let ctrl = api.evp_cipher_ctx_ctrl.unwrap();

            let mut pos = 0usize;
            while buf.len() - pos >= 5 {
                let hdr = &buf[pos..pos + 5];
                let rtype = hdr[0];
                let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                if rlen > MAX_TLS13_PLAINTEXT + 256 {
                    return Err("TLS 1.3 record overflow".to_owned());
                }
                if buf.len() - pos < 5 + rlen {
                    break;
                }
                pos += 5;
                let rec = &buf[pos..pos + rlen];
                pos += rlen;

                if rtype == 0x14 {
                    // RFC 8446 §D.4 middlebox compatibility ChangeCipherSpec.
                    if rlen == 1 && rec[0] == 0x01 {
                        continue;
                    }
                    return Err("invalid TLS 1.3 ChangeCipherSpec record".to_owned());
                }
                if rtype == 0x15 {
                    // Plaintext alert.
                    if rlen == 2 && rec[1] == 0 {
                        return Ok((pos, TlsReadResult::PeerCloseNotify));
                    }
                    return Err("TLS plaintext alert received".to_owned());
                }
                if rtype != 0x17 || rlen < 17 {
                    return Err("invalid TLS 1.3 record".to_owned());
                }
                if self.rx_seq >= MAX_FAST_TLS13_RECORDS {
                    return Err("TLS 1.3 RX record limit reached".to_owned());
                }

                let pt_len = rlen - 16;
                let tag = &rec[pt_len..];
                let nonce = Self::build_nonce(&self.rx_iv, self.rx_seq);
                plaintext_out.reserve(pt_len);
                let old_len = plaintext_out.len();

                let auth_ok = unsafe {
                    let dst = plaintext_out.as_mut_ptr().add(old_len);
                    let mut outl: c_int = 0;
                    let mut finl: c_int = 0;
                    dec_init(
                        self.rx_ctx,
                        ptr::null(),
                        ptr::null_mut(),
                        ptr::null(),
                        nonce.as_ptr(),
                    ) == 1
                        && dec_upd(self.rx_ctx, ptr::null_mut(), &mut outl, hdr.as_ptr(), 5) == 1
                        && dec_upd(self.rx_ctx, dst, &mut outl, rec.as_ptr(), pt_len as c_int) == 1
                        && ctrl(
                            self.rx_ctx,
                            EVP_CTRL_AEAD_SET_TAG,
                            16,
                            tag.as_ptr() as *mut c_void,
                        ) == 1
                        && dec_fin(self.rx_ctx, dst.add(outl as usize), &mut finl) == 1
                        && (outl as usize + finl as usize) == pt_len
                };
                if !auth_ok {
                    return Err("TLS 1.3 AEAD authentication failed".to_owned());
                }
                self.rx_seq += 1;

                // RFC 8446 §5.4: strip trailing zero padding to locate the inner ContentType byte.
                let dec_slice = unsafe {
                    std::slice::from_raw_parts(plaintext_out.as_ptr().add(old_len), pt_len)
                };
                let mut end = pt_len;
                while end > 0 && dec_slice[end - 1] == 0 {
                    end -= 1;
                }
                if end == 0 {
                    return Err("TLS 1.3 record missing inner content type".to_owned());
                }
                let inner_type = dec_slice[end - 1];
                let app_len = end - 1;
                match inner_type {
                    0x17 => unsafe {
                        plaintext_out.set_len(old_len + app_len);
                    },
                    0x15 => {
                        if app_len >= 2 && dec_slice[1] == 0 {
                            return Ok((pos, TlsReadResult::PeerCloseNotify));
                        }
                        return Err("TLS 1.3 encrypted alert received".to_owned());
                    }
                    0x16 => {
                        return Err(
                            "TLS 1.3 post-handshake message unsupported in fast path".to_owned()
                        );
                    }
                    _ => return Err("unknown TLS 1.3 inner content type".to_owned()),
                }
            }
            Ok((pos, TlsReadResult::Ok))
        }

        fn decrypt_feed(
            &mut self,
            api: &SslApi,
            encrypted: &[u8],
            plaintext_out: &mut Vec<u8>,
        ) -> std::result::Result<TlsReadResult, String> {
            if self.rx_buf.is_empty() {
                let (consumed, res) = self.decrypt_slice(api, encrypted, plaintext_out)?;
                if consumed < encrypted.len() {
                    self.rx_buf.extend_from_slice(&encrypted[consumed..]);
                }
                return Ok(res);
            }
            self.rx_buf.extend_from_slice(encrypted);
            let mut buf = std::mem::take(&mut self.rx_buf);
            let res = self.decrypt_slice(api, &buf, plaintext_out);
            match res {
                Ok((consumed, status)) => {
                    if consumed == buf.len() {
                        buf.clear();
                    } else if consumed > 0 {
                        buf.drain(..consumed);
                    }
                    self.rx_buf = buf;
                    Ok(status)
                }
                Err(e) => {
                    buf.clear();
                    self.rx_buf = buf;
                    Err(e)
                }
            }
        }
    }

    pub struct TlsSession {
        ssl: *mut c_void,
        rbio: *mut c_void,
        wbio: *mut c_void,
        direct_bio: Option<Box<DirectBioState>>,
        fast_tls: Option<Box<FastTls13>>,
        handshake_done: bool,
        shutdown_sent: bool,
        alpn: Option<crate::http::request::AlpnValue>,
        version: Option<String>,
        peer_cert_subject: Option<Arc<str>>,
        ktls_tx_active: bool,
        ktls_rx_active: bool,
        #[cfg(target_os = "linux")]
        ktls_fd: Option<RawFd>,
        ktls_slot: Option<Box<KtlsKeySlot>>,
        ktls_rx_ready_seq: Option<u64>,
        _state: Arc<TlsState>,
    }

    // SAFETY: Each `TlsSession` is owned exclusively by one connection on one worker thread.
    unsafe impl Send for TlsSession {}

    impl TlsSession {
        #[inline]
        pub fn is_handshake_done(&self) -> bool {
            self.handshake_done
        }

        #[inline]
        pub fn is_ktls_tx_active(&self) -> bool {
            self.ktls_tx_active
        }

        #[inline]
        pub fn is_ktls_rx_active(&self) -> bool {
            self.ktls_rx_active
        }

        #[inline]
        pub fn is_fast_tls_tx(&self) -> bool {
            !self.ktls_tx_active && self.fast_tls.is_some()
        }

        fn try_activate_fast_tls13(&mut self, rx_seq: u64) -> bool {
            if !self.handshake_done
                || !self._state.fast_tls_enabled
                || self.fast_tls.is_some()
                || self.ktls_tx_active
                || self.ssl.is_null()
                || self.version.as_deref() != Some("TLSv1.3")
            {
                return false;
            }
            let Some(api) = ssl_api() else {
                return false;
            };
            let (Some(get_cipher), Some(cipher_name_fn), Some(sha256_fn), Some(sha384_fn)) = (
                api.ssl_get_current_cipher,
                api.ssl_cipher_get_name,
                api.evp_sha256,
                api.evp_sha384,
            ) else {
                return false;
            };
            let cipher_ptr = unsafe { get_cipher(self.ssl) };
            if cipher_ptr.is_null() {
                return false;
            }
            let name_ptr = unsafe { cipher_name_fn(cipher_ptr) };
            if name_ptr.is_null() {
                return false;
            }
            let cname_res = unsafe { CStr::from_ptr(name_ptr).to_str() };
            let Ok(cname) = cname_res else {
                return false;
            };
            let (md_ptr, key_len) = match cname {
                "TLS_AES_128_GCM_SHA256" => (unsafe { sha256_fn() }, 16usize),
                "TLS_AES_256_GCM_SHA384" => (unsafe { sha384_fn() }, 32usize),
                "TLS_CHACHA20_POLY1305_SHA256" => (unsafe { sha256_fn() }, 32usize),
                _ => return false,
            };
            if md_ptr.is_null() {
                return false;
            }
            let (tx_sec, rx_sec) = match self.ktls_slot.as_mut() {
                Some(slot) => match (
                    slot.server_traffic_secret_0.take(),
                    slot.client_traffic_secret_0.take(),
                ) {
                    (Some(t), Some(r)) => (t, r),
                    (t, r) => {
                        slot.server_traffic_secret_0 = t;
                        slot.client_traffic_secret_0 = r;
                        return false;
                    }
                },
                None => return false,
            };
            let tx_key = hkdf_expand_label(api, md_ptr, &tx_sec, b"key", key_len);
            let tx_iv = hkdf_expand_label(api, md_ptr, &tx_sec, b"iv", 12);
            let rx_key = hkdf_expand_label(api, md_ptr, &rx_sec, b"key", key_len);
            let rx_iv = hkdf_expand_label(api, md_ptr, &rx_sec, b"iv", 12);
            let mut tx_sec = tx_sec;
            let mut rx_sec = rx_sec;
            zeroize_bytes(&mut tx_sec);
            zeroize_bytes(&mut rx_sec);

            let (Some(tx_key), Some(mut tx_iv), Some(mut rx_key), Some(mut rx_iv)) =
                (tx_key, tx_iv, rx_key, rx_iv)
            else {
                return false;
            };
            let fast = FastTls13::new(api, cname, tx_key, &tx_iv, &rx_key, &rx_iv, rx_seq);
            zeroize_bytes(&mut tx_iv);
            zeroize_bytes(&mut rx_key);
            zeroize_bytes(&mut rx_iv);

            let Some(fast) = fast else {
                return false;
            };

            // Release the ~60 KiB OpenSSL `SSL*` + BIOs immediately now that steady-state
            // TLS 1.3 record framing runs directly via `libcrypto` `EVP_CIPHER_CTX`.
            if api.ktls_ex_idx >= 0 {
                if let Some(set_ex) = api.ssl_set_ex_data {
                    unsafe {
                        let _ = set_ex(self.ssl, api.ktls_ex_idx, ptr::null_mut());
                    }
                }
            }
            unsafe { (api.ssl_free)(self.ssl) };
            self.ssl = ptr::null_mut();
            self.rbio = ptr::null_mut();
            self.wbio = ptr::null_mut();
            self.direct_bio = None;
            self.ktls_slot = None;
            self.fast_tls = Some(Box::new(fast));
            true
        }

        /// Lazily upgrades an active `FastTls13` TX stream to Linux kernel TLS (`SOL_TLS` `TLS_TX`
        /// with `TLS_TX_ZEROCOPY_RO`) at the exact current `tx_seq` when serving a static file via
        /// `sendfile(2)`, keeping `FastTls13` OpenSSL `EVP_CIPHER_CTX` hardware-accelerated AEAD RX
        /// decryption intact.
        pub fn try_enable_lazy_ktls_tx(&mut self, fd: RawFd) -> bool {
            #[cfg(not(target_os = "linux"))]
            {
                let _ = fd;
                false
            }
            #[cfg(target_os = "linux")]
            {
                use crate::platform::sys::{
                    setsockopt, IPPROTO_TCP, SOL_TLS, TCP_ULP, TLS_TX, TLS_TX_ZEROCOPY_RO,
                };
                if self.ktls_tx_active {
                    return true;
                }
                let Some(ref mut fast) = self.fast_tls else {
                    return false;
                };
                if fast.tx_key.is_empty() {
                    return false;
                }
                let ulp = b"tls\0";
                let ulp_rc = unsafe {
                    setsockopt(
                        fd,
                        IPPROTO_TCP,
                        TCP_ULP,
                        ulp.as_ptr().cast(),
                        (ulp.len() - 1) as u32,
                    )
                };
                if ulp_rc != 0 {
                    zeroize_bytes(&mut fast.tx_key);
                    fast.tx_key.clear();
                    return false;
                }
                let rc = install_ktls_direction(
                    fd,
                    TLS_TX,
                    fast.cipher_ktls,
                    &fast.tx_key,
                    &fast.tx_iv,
                    fast.tx_seq,
                );
                zeroize_bytes(&mut fast.tx_key);
                fast.tx_key.clear();
                if rc != 0 {
                    return false;
                }
                let one: c_int = 1;
                unsafe {
                    let _ = setsockopt(
                        fd,
                        SOL_TLS,
                        TLS_TX_ZEROCOPY_RO,
                        (&one as *const c_int).cast(),
                        std::mem::size_of::<c_int>() as u32,
                    );
                }
                if !fast.tx_ctx.is_null() {
                    if let Some(api) = ssl_api() {
                        if let Some(free_ctx) = api.evp_cipher_ctx_free {
                            unsafe { free_ctx(fast.tx_ctx) };
                        }
                    }
                    fast.tx_ctx = ptr::null_mut();
                }
                self.ktls_tx_active = true;
                self.ktls_fd = Some(fd);
                KTLS_TX_ACTIVATIONS.fetch_add(1, Ordering::Relaxed);
                true
            }
        }

        /// Lazily upgrades an active `FastTls13` connection (e.g. HTTP/2 multiplexed stream)
        /// to full Linux kernel TLS (`TLS_TX` + `TLS_RX`), freeing both userspace AEAD contexts.
        pub fn try_enable_lazy_ktls_full(&mut self, fd: RawFd) -> bool {
            #[cfg(not(target_os = "linux"))]
            {
                let _ = fd;
                false
            }
            #[cfg(target_os = "linux")]
            {
                use crate::platform::sys::{setsockopt, SOL_TLS, TLS_RX, TLS_RX_EXPECT_NO_PAD};
                let can_rx = self
                    .fast_tls
                    .as_ref()
                    .is_some_and(|f| f.rx_buf.is_empty() && !f.rx_key.is_empty());
                if !self.try_enable_lazy_ktls_tx(fd) {
                    return false;
                }
                if !can_rx {
                    return true;
                }
                let Some(ref mut fast) = self.fast_tls else {
                    return true;
                };
                let rc = install_ktls_direction(
                    fd,
                    TLS_RX,
                    fast.cipher_ktls,
                    &fast.rx_key,
                    &fast.rx_iv,
                    fast.rx_seq,
                );
                zeroize_bytes(&mut fast.rx_key);
                fast.rx_key.clear();
                if rc == 0 {
                    let one: c_int = 1;
                    unsafe {
                        let _ = setsockopt(
                            fd,
                            SOL_TLS,
                            TLS_RX_EXPECT_NO_PAD,
                            (&one as *const c_int).cast(),
                            std::mem::size_of::<c_int>() as u32,
                        );
                    }
                    self.ktls_rx_active = true;
                    KTLS_RX_ACTIVATIONS.fetch_add(1, Ordering::Relaxed);
                    self.fast_tls = None;
                }
                true
            }
        }

        /// Attempts to install Linux kernel TLS (`TCP_ULP` `"tls"` + `SOL_TLS` `TLS_TX` + `TLS_RX`)
        /// on `fd` right after TLS 1.3 handshake completion when no outbound wire bytes are pending.
        /// When both TX and RX succeed, frees the userspace OpenSSL `SSL*` + BIOs immediately to
        /// cut steady-state per-connection memory. Returns `true` if kTLS TX offload is now active.
        pub fn try_enable_ktls_tx(&mut self, fd: RawFd) -> bool {
            #[cfg(not(target_os = "linux"))]
            {
                let _ = fd;
                false
            }
            #[cfg(target_os = "linux")]
            {
                use crate::platform::sys::{
                    setsockopt, IPPROTO_TCP, SOL_TLS, TCP_ULP, TLS_CIPHER_AES_GCM_128,
                    TLS_CIPHER_AES_GCM_256, TLS_CIPHER_CHACHA20_POLY1305, TLS_RX,
                    TLS_RX_EXPECT_NO_PAD, TLS_TX, TLS_TX_ZEROCOPY_RO,
                };
                if !self.handshake_done
                    || self.ktls_tx_active
                    || !self._state.ktls_enabled
                    || self.ssl.is_null()
                {
                    return false;
                }
                if self.version.as_deref() != Some("TLSv1.3") {
                    return false;
                }
                let Some(api) = ssl_api() else {
                    return false;
                };
                let (Some(get_cipher), Some(cipher_name_fn), Some(sha256_fn), Some(sha384_fn)) = (
                    api.ssl_get_current_cipher,
                    api.ssl_cipher_get_name,
                    api.evp_sha256,
                    api.evp_sha384,
                ) else {
                    return false;
                };
                let mut tx_secret = match self
                    .ktls_slot
                    .as_ref()
                    .and_then(|s| s.server_traffic_secret_0.as_ref())
                {
                    Some(s) if !s.is_empty() => s.clone(),
                    _ => return false,
                };

                let cipher_name = unsafe {
                    let c = get_cipher(self.ssl);
                    if c.is_null() {
                        return false;
                    }
                    let name = cipher_name_fn(c);
                    if name.is_null() {
                        return false;
                    }
                    CStr::from_ptr(name).to_str().unwrap_or("")
                };

                let (cipher_type, key_len, md) = match cipher_name {
                    "TLS_AES_128_GCM_SHA256" => {
                        (TLS_CIPHER_AES_GCM_128, 16usize, unsafe { sha256_fn() })
                    }
                    "TLS_AES_256_GCM_SHA384" => {
                        (TLS_CIPHER_AES_GCM_256, 32usize, unsafe { sha384_fn() })
                    }
                    "TLS_CHACHA20_POLY1305_SHA256" => {
                        (TLS_CIPHER_CHACHA20_POLY1305, 32usize, unsafe {
                            sha256_fn()
                        })
                    }
                    _ => return false,
                };
                if md.is_null() {
                    return false;
                }

                let Some(mut key) = hkdf_expand_label(api, md, &tx_secret, b"key", key_len) else {
                    return false;
                };
                let Some(mut iv) = hkdf_expand_label(api, md, &tx_secret, b"iv", 12) else {
                    return false;
                };

                // 1. Attach kernel TLS ULP to the connected TCP socket.
                let ulp = b"tls\0";
                let ulp_rc = unsafe {
                    setsockopt(
                        fd,
                        IPPROTO_TCP,
                        TCP_ULP,
                        ulp.as_ptr().cast(),
                        (ulp.len() - 1) as u32,
                    )
                };
                if ulp_rc != 0 {
                    return false;
                }

                // 2. Install TLS 1.3 TX crypto parameters (rec_seq starts at 0 because num_tickets == 0).
                let tx_rc = install_ktls_direction(fd, TLS_TX, cipher_type, &key, &iv, 0);
                zeroize_bytes(&mut tx_secret);
                zeroize_bytes(&mut key);
                zeroize_bytes(&mut iv);
                if tx_rc != 0 {
                    return false;
                }

                // Best-effort zero-copy read-only sendfile hint (Linux 5.19+).
                let one: c_int = 1;
                unsafe {
                    let _ = setsockopt(
                        fd,
                        SOL_TLS,
                        TLS_TX_ZEROCOPY_RO,
                        (&one as *const c_int).cast(),
                        std::mem::size_of::<c_int>() as u32,
                    );
                }

                self.ktls_tx_active = true;
                self.ktls_fd = Some(fd);
                if let Some(ref mut slot) = self.ktls_slot {
                    if let Some(ref mut sec) = slot.server_traffic_secret_0 {
                        zeroize_bytes(sec);
                    }
                    slot.server_traffic_secret_0 = None;
                }
                KTLS_TX_ACTIVATIONS.fetch_add(1, Ordering::Relaxed);

                // 3. Install TLS 1.3 RX crypto parameters if the client traffic secret and exact
                //    record boundary sequence number are available.
                if let Some(rx_seq) = self.ktls_rx_ready_seq {
                    let rx_secret_opt = self
                        .ktls_slot
                        .as_ref()
                        .and_then(|s| s.client_traffic_secret_0.clone());
                    if let Some(mut rx_secret) = rx_secret_opt {
                        if let (Some(mut rx_key), Some(mut rx_iv)) = (
                            hkdf_expand_label(api, md, &rx_secret, b"key", key_len),
                            hkdf_expand_label(api, md, &rx_secret, b"iv", 12),
                        ) {
                            let rx_rc = install_ktls_direction(
                                fd,
                                TLS_RX,
                                cipher_type,
                                &rx_key,
                                &rx_iv,
                                rx_seq,
                            );
                            zeroize_bytes(&mut rx_key);
                            zeroize_bytes(&mut rx_iv);
                            if rx_rc == 0 {
                                unsafe {
                                    let _ = setsockopt(
                                        fd,
                                        SOL_TLS,
                                        TLS_RX_EXPECT_NO_PAD,
                                        (&one as *const c_int).cast(),
                                        std::mem::size_of::<c_int>() as u32,
                                    );
                                }
                                self.ktls_rx_active = true;
                                KTLS_RX_ACTIVATIONS.fetch_add(1, Ordering::Relaxed);

                                // Both TX and RX are offloaded to the kernel: release the
                                // userspace OpenSSL `SSL*` + `rbio` + `wbio` immediately.
                                if api.ktls_ex_idx >= 0 {
                                    if let Some(set_ex) = api.ssl_set_ex_data {
                                        unsafe {
                                            let _ =
                                                set_ex(self.ssl, api.ktls_ex_idx, ptr::null_mut());
                                        }
                                    }
                                }
                                unsafe { (api.ssl_free)(self.ssl) };
                                self.ssl = ptr::null_mut();
                                self.rbio = ptr::null_mut();
                                self.wbio = ptr::null_mut();
                                self.direct_bio = None;
                                // Drop for `KtlsKeySlot` volatile-zeroizes all remaining secrets.
                                self.ktls_slot = None;
                            }
                        }
                        zeroize_bytes(&mut rx_secret);
                    }
                }
                true
            }
        }

        #[inline]
        pub(crate) fn alpn_value(&self) -> Option<crate::http::request::AlpnValue> {
            self.alpn.clone()
        }

        #[inline]
        pub fn alpn_str(&self) -> Option<&str> {
            self.alpn
                .as_ref()
                .map(crate::http::request::AlpnValue::as_str)
        }

        #[inline]
        pub fn protocol_version(&self) -> Option<&str> {
            self.version.as_deref()
        }

        #[inline]
        pub fn peer_cert_subject(&self) -> Option<Arc<str>> {
            self.peer_cert_subject.clone()
        }

        pub fn feed_encrypted(
            &mut self,
            encrypted: &[u8],
            plaintext_out: &mut Vec<u8>,
            wire_out: &mut Vec<u8>,
        ) -> std::result::Result<TlsReadResult, String> {
            if self.ktls_rx_active {
                plaintext_out.extend_from_slice(encrypted);
                return Ok(TlsReadResult::Ok);
            }
            let api = ssl_api().ok_or_else(|| "OpenSSL not loaded".to_owned())?;
            if let Some(ref mut fast) = self.fast_tls {
                return fast.decrypt_feed(api, encrypted, plaintext_out);
            }
            clear_err_queue(api);

            if let Some(st_ptr) = self
                .direct_bio
                .as_mut()
                .map(|direct| (&mut **direct) as *mut DirectBioState)
            {
                let mut discard_wbio = Vec::new();
                let mut activate_fast_seq: Option<u64> = None;
                let res = {
                    unsafe {
                        (*st_ptr).rx_ptr = encrypted.as_ptr();
                        (*st_ptr).rx_len = encrypted.len();
                        (*st_ptr).rx_pos = 0;
                        (*st_ptr).tx_out = if self.ktls_tx_active {
                            &mut discard_wbio as *mut Vec<u8>
                        } else {
                            wire_out as *mut Vec<u8>
                        };
                    }
                    let _guard = DirectBioGuard {
                        state: st_ptr,
                        save_rx_leftover: true,
                    };

                    let mut coalesced_rx_records: Option<u64> = None;
                    let mut just_completed = false;

                    if !self.handshake_done {
                        let rc = unsafe { (api.ssl_accept)(self.ssl) };
                        if rc == 1 {
                            self.handshake_done = true;
                            self.cache_negotiated_info(api);
                            just_completed = true;
                            if (self._state.ktls_enabled || self._state.fast_tls_enabled)
                                && self.version.as_deref() == Some("TLSv1.3")
                            {
                                coalesced_rx_records =
                                    unsafe { (*st_ptr).count_coalesced_tls13_app_records() };
                            }
                        } else {
                            let err = unsafe { (api.ssl_get_error)(self.ssl, rc) };
                            if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
                                return Ok(TlsReadResult::HandshakeInProgress);
                            }
                            return Err(drain_error_string(api));
                        }
                    }

                    if self.ktls_tx_active {
                        let res = read_decrypted_direct(api, self.ssl, plaintext_out)?;
                        if !discard_wbio.is_empty() {
                            return Err(
                                "kTLS TX received post-handshake write (e.g. KeyUpdate)".to_owned()
                            );
                        }
                        return Ok(res);
                    }

                    let wire_before = wire_out.len();
                    let res = read_decrypted_direct(api, self.ssl, plaintext_out)?;
                    if just_completed
                        && res == TlsReadResult::Ok
                        && wire_out.len() == wire_before
                        && coalesced_rx_records.is_some()
                        && unsafe { (*st_ptr).rx_pending() } == 0
                    {
                        self.ktls_rx_ready_seq = coalesced_rx_records;
                        if self._state.fast_tls_enabled {
                            activate_fast_seq = coalesced_rx_records;
                        }
                    }
                    res
                };
                if let Some(rx_seq) = activate_fast_seq {
                    let _ = self.try_activate_fast_tls13(rx_seq);
                }
                return Ok(res);
            }

            write_rbio(api, self.rbio, encrypted)?;

            #[cfg(target_os = "linux")]
            let mut coalesced_rx_records: Option<u64> = None;
            #[cfg(target_os = "linux")]
            let mut just_completed = false;

            if !self.handshake_done {
                let rc = unsafe { (api.ssl_accept)(self.ssl) };
                drain_wbio(api, self.wbio, wire_out);
                if rc == 1 {
                    self.handshake_done = true;
                    self.cache_negotiated_info(api);
                    #[cfg(target_os = "linux")]
                    {
                        just_completed = true;
                        if self._state.ktls_enabled && self.version.as_deref() == Some("TLSv1.3") {
                            let mut data_ptr: *const u8 = ptr::null();
                            let pending = unsafe {
                                (api.bio_ctrl)(
                                    self.rbio,
                                    BIO_CTRL_INFO,
                                    0,
                                    (&mut data_ptr as *mut *const u8).cast(),
                                )
                            };
                            if pending == 0 {
                                coalesced_rx_records = Some(0);
                            } else if pending > 0 && !data_ptr.is_null() {
                                // SAFETY: `BIO_CTRL_INFO` on `BIO_s_mem` yields a valid slice of
                                // `pending` unread bytes inside the memory BIO.
                                let rem = unsafe {
                                    std::slice::from_raw_parts(data_ptr, pending as usize)
                                };
                                let mut off = 0usize;
                                let mut recs = 0u64;
                                let mut exact = true;
                                while off < rem.len() {
                                    if off + 5 > rem.len() {
                                        exact = false;
                                        break;
                                    }
                                    let rtype = rem[off];
                                    let rlen =
                                        u16::from_be_bytes([rem[off + 3], rem[off + 4]]) as usize;
                                    if rtype != 0x17 || off + 5 + rlen > rem.len() {
                                        exact = false;
                                        break;
                                    }
                                    recs += 1;
                                    off += 5 + rlen;
                                }
                                if exact {
                                    coalesced_rx_records = Some(recs);
                                }
                            }
                        }
                    }
                } else {
                    let err = unsafe { (api.ssl_get_error)(self.ssl, rc) };
                    if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
                        return Ok(TlsReadResult::HandshakeInProgress);
                    }
                    return Err(drain_error_string(api));
                }
            }

            if self.ktls_tx_active {
                // Never forward OpenSSL's encrypted `wbio` output onto a `TLS_TX` socket
                // (the kernel would double-encrypt it). Close cleanly if RX triggers a write.
                let mut discard_wbio = Vec::new();
                let res = read_decrypted_loop(
                    api,
                    self.ssl,
                    self.wbio,
                    plaintext_out,
                    &mut discard_wbio,
                )?;
                if !discard_wbio.is_empty() {
                    return Err("kTLS TX received post-handshake write (e.g. KeyUpdate)".to_owned());
                }
                Ok(res)
            } else {
                #[cfg(target_os = "linux")]
                let wire_before = wire_out.len();
                let res = read_decrypted_loop(api, self.ssl, self.wbio, plaintext_out, wire_out)?;
                #[cfg(target_os = "linux")]
                if just_completed
                    && res == TlsReadResult::Ok
                    && wire_out.len() == wire_before
                    && coalesced_rx_records.is_some()
                {
                    let rem_pending =
                        unsafe { (api.bio_ctrl)(self.rbio, BIO_CTRL_PENDING, 0, ptr::null_mut()) };
                    if rem_pending == 0 {
                        self.ktls_rx_ready_seq = coalesced_rx_records;
                    }
                }
                Ok(res)
            }
        }

        pub fn encrypt(
            &mut self,
            plaintext: &[u8],
            wire_out: &mut Vec<u8>,
        ) -> std::result::Result<(), String> {
            if self.ktls_tx_active {
                wire_out.extend_from_slice(plaintext);
                return Ok(());
            }
            if plaintext.is_empty() {
                return Ok(());
            }
            if let Some(ref mut fast) = self.fast_tls {
                let api = ssl_api().ok_or_else(|| "OpenSSL not loaded".to_owned())?;
                return fast.encrypt_slices(api, &[plaintext], 0x17, wire_out);
            }
            if let Some(ref mut direct) = self.direct_bio {
                let api = ssl_api().ok_or_else(|| "OpenSSL not loaded".to_owned())?;
                // Pre-reserve encrypted length (plaintext + ~32B TLS record overhead per 16 KiB)
                // so `ferro_bio_write` writes directly into `wire_out` without reallocating.
                wire_out.reserve(plaintext.len() + (plaintext.len() / 16384 + 1) * 40);
                let st_ptr: *mut DirectBioState = &mut **direct;
                unsafe {
                    (*st_ptr).tx_out = wire_out as *mut Vec<u8>;
                }
                let _guard = DirectBioGuard {
                    state: st_ptr,
                    save_rx_leftover: false,
                };
                let mut written = 0usize;
                while written < plaintext.len() {
                    clear_err_queue(api);
                    let chunk = (plaintext.len() - written).min(i32::MAX as usize) as c_int;
                    let n = unsafe {
                        (api.ssl_write)(self.ssl, plaintext.as_ptr().add(written).cast(), chunk)
                    };
                    if n > 0 {
                        written += n as usize;
                        continue;
                    }
                    let err = unsafe { (api.ssl_get_error)(self.ssl, n) };
                    if err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ {
                        return Err("TLS direct BIO stalled during SSL_write".to_owned());
                    }
                    return Err(drain_error_string(api));
                }
                return Ok(());
            }
            ssl_write_all(self.ssl, self.wbio, plaintext, wire_out)
        }

        /// Zero-copy scattered TLS 1.3 encryption directly from caller slices into `wire_out`.
        pub fn encrypt_slices(
            &mut self,
            slices: &[&[u8]],
            wire_out: &mut Vec<u8>,
        ) -> std::result::Result<(), String> {
            if self.ktls_tx_active {
                for &s in slices {
                    wire_out.extend_from_slice(s);
                }
                return Ok(());
            }
            if let Some(ref mut fast) = self.fast_tls {
                let api = ssl_api().ok_or_else(|| "OpenSSL not loaded".to_owned())?;
                return fast.encrypt_slices(api, slices, 0x17, wire_out);
            }
            for &s in slices {
                if !s.is_empty() {
                    self.encrypt(s, wire_out)?;
                }
            }
            Ok(())
        }

        pub fn shutdown_notify(&mut self, wire_out: &mut Vec<u8>) {
            if !self.handshake_done || self.shutdown_sent {
                return;
            }
            self.shutdown_sent = true;
            if self.ktls_tx_active {
                #[cfg(target_os = "linux")]
                if let Some(fd) = self.ktls_fd {
                    crate::platform::sys::ktls_send_close_notify(fd);
                }
                return;
            }
            if let Some(ref mut fast) = self.fast_tls {
                if let Some(api) = ssl_api() {
                    // RFC 8446 §6.1: Alert { level = warning(1), description = close_notify(0) }.
                    let _ = fast.encrypt_slices(api, &[&[1u8, 0u8]], 0x15, wire_out);
                }
                return;
            }
            if let Some(api) = ssl_api() {
                clear_err_queue(api);
                if let Some(ref mut direct) = self.direct_bio {
                    let st_ptr: *mut DirectBioState = &mut **direct;
                    unsafe {
                        (*st_ptr).tx_out = wire_out as *mut Vec<u8>;
                    }
                    let _guard = DirectBioGuard {
                        state: st_ptr,
                        save_rx_leftover: false,
                    };
                    let _ = unsafe { (api.ssl_shutdown)(self.ssl) };
                } else {
                    let _ = unsafe { (api.ssl_shutdown)(self.ssl) };
                    drain_wbio(api, self.wbio, wire_out);
                }
            }
        }

        fn cache_negotiated_info(&mut self, api: &SslApi) {
            unsafe {
                let mut data: *const u8 = ptr::null();
                let mut len: c_uint = 0;
                (api.ssl_get0_alpn)(self.ssl, &mut data, &mut len);
                if !data.is_null() && len > 0 {
                    let slice = std::slice::from_raw_parts(data, len as usize);
                    if let Ok(s) = std::str::from_utf8(slice) {
                        self.alpn = Some(crate::http::request::AlpnValue::from_str_interned(s));
                    }
                }
                let ver = (api.ssl_get_version)(self.ssl);
                if !ver.is_null() {
                    self.version = Some(CStr::from_ptr(ver).to_string_lossy().into_owned());
                }
                let peer_cert = (api.ssl_get1_peer_certificate)(self.ssl);
                if !peer_cert.is_null() {
                    let subj = (api.x509_get_subject_name)(peer_cert);
                    if !subj.is_null() {
                        let mut buf = [0u8; 512];
                        let out = (api.x509_name_oneline)(
                            subj,
                            buf.as_mut_ptr().cast(),
                            buf.len() as c_int,
                        );
                        if !out.is_null() {
                            let s = CStr::from_ptr(out).to_string_lossy();
                            self.peer_cert_subject = Some(Arc::from(s.as_ref()));
                        }
                    }
                    (api.x509_free)(peer_cert);
                }
            }
        }
    }

    impl Drop for TlsSession {
        fn drop(&mut self) {
            if self.ssl.is_null() {
                return;
            }
            if let Some(api) = ssl_api() {
                #[cfg(target_os = "linux")]
                if api.ktls_ex_idx >= 0 {
                    if let Some(set_ex) = api.ssl_set_ex_data {
                        unsafe {
                            let _ = set_ex(self.ssl, api.ktls_ex_idx, ptr::null_mut());
                        }
                    }
                }
                // SAFETY: `SSL_free` frees `ssl` plus both `rbio` and `wbio`; `_state` drops afterwards.
                unsafe { (api.ssl_free)(self.ssl) };
            }
        }
    }

    /// Non-blocking client-side OpenSSL 3 TLS session backed by memory BIOs (for async `fetch()`).
    pub(crate) struct TlsClientSession {
        ssl: *mut c_void,
        rbio: *mut c_void,
        wbio: *mut c_void,
        handshake_done: bool,
        shutdown_sent: bool,
        alpn: Option<Arc<str>>,
        _ctx: SslCtxOwned,
    }

    unsafe impl Send for TlsClientSession {}

    impl TlsClientSession {
        pub(crate) fn new(config: &TlsClientConfig) -> Result<Self> {
            let api = ssl_api().ok_or_else(|| {
                Error::Tls("failed to load OpenSSL 3 shared libraries (libssl / libcrypto)".into())
            })?;
            clear_err_queue(api);

            unsafe {
                let ctx = (api.ssl_ctx_new)((api.tls_client_method)());
                if ctx.is_null() {
                    return Err(Error::Tls(format!(
                        "client SSL_CTX_new failed: {}",
                        drain_error_string(api)
                    )));
                }
                let owned_ctx = SslCtxOwned(ctx);

                (api.ssl_ctx_ctrl)(
                    ctx,
                    SSL_CTRL_SET_MIN_PROTO_VERSION,
                    TLS1_2_VERSION,
                    ptr::null_mut(),
                );
                let mode = SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER;
                (api.ssl_ctx_ctrl)(ctx, SSL_CTRL_MODE, mode, ptr::null_mut());

                if config.insecure_skip_verify {
                    (api.ssl_ctx_set_verify)(ctx, SSL_VERIFY_NONE, ptr::null());
                } else {
                    if let Some(ref ca) = config.ca_pem {
                        let ca_c = CString::new(ca.as_os_str().as_bytes())
                            .map_err(|_| Error::Tls("CA path contains interior NUL".into()))?;
                        if (api.ssl_ctx_load_verify_locations)(ctx, ca_c.as_ptr(), ptr::null()) != 1
                        {
                            return Err(Error::Tls(format!(
                                "failed to load CA bundle '{}': {}",
                                ca.display(),
                                drain_error_string(api)
                            )));
                        }
                    } else {
                        let _ = (api.ssl_ctx_set_default_verify_paths)(ctx);
                    }
                    (api.ssl_ctx_set_verify)(ctx, SSL_VERIFY_PEER, ptr::null());
                }

                if !config.alpn_protocols.is_empty() {
                    if let Some(wire) = encode_alpn_wire(&config.alpn_protocols) {
                        let _ =
                            (api.ssl_ctx_set_alpn_protos)(ctx, wire.as_ptr(), wire.len() as c_uint);
                    }
                }

                let ssl = (api.ssl_new)(ctx);
                if ssl.is_null() {
                    return Err(Error::Tls(format!(
                        "client SSL_new failed: {}",
                        drain_error_string(api)
                    )));
                }
                let bio_meth = (api.bio_s_mem)();
                let rbio = (api.bio_new)(bio_meth);
                let wbio = (api.bio_new)(bio_meth);
                if rbio.is_null() || wbio.is_null() {
                    if !rbio.is_null() {
                        (api.bio_free)(rbio);
                    }
                    if !wbio.is_null() {
                        (api.bio_free)(wbio);
                    }
                    (api.ssl_free)(ssl);
                    return Err(Error::Tls("BIO_new(BIO_s_mem) failed".into()));
                }
                (api.ssl_set_bio)(ssl, rbio, wbio);
                (api.ssl_set_connect_state)(ssl);
                // Request RFC 6066 OCSP stapling status_request on client handshakes.
                let _ = (api.ssl_ctrl)(
                    ssl,
                    SSL_CTRL_SET_TLSEXT_STATUS_REQ_TYPE,
                    TLSEXT_STATUSTYPE_OCSP,
                    ptr::null_mut(),
                );

                let raw_name = config.server_name.trim();
                let unbracketed = raw_name
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(raw_name);
                let is_ip = !unbracketed.is_empty() && unbracketed.parse::<IpAddr>().is_ok();

                if raw_name.is_empty() {
                    if !config.insecure_skip_verify {
                        (api.ssl_free)(ssl);
                        return Err(Error::Tls(
                            "TLS certificate verification requires a non-empty server_name".into(),
                        ));
                    }
                } else if is_ip {
                    // RFC 6066 §3: literal IPv4/IPv6 addresses are NOT permitted in the SNI
                    // host_name extension; bind IP SAN verification on the SSL object instead.
                    if !config.insecure_skip_verify {
                        let ip_c = match CString::new(unbracketed) {
                            Ok(c) => c,
                            Err(_) => {
                                (api.ssl_free)(ssl);
                                return Err(Error::Tls(
                                    "server IP address contains interior NUL".into(),
                                ));
                            }
                        };
                        let ok = if let Some(set1_ip) = api.ssl_set1_ip_asc {
                            set1_ip(ssl, ip_c.as_ptr()) == 1
                        } else if let (Some(get0_param), Some(set1_ip)) =
                            (api.ssl_get0_param, api.x509_verify_param_set1_ip_asc)
                        {
                            let param = get0_param(ssl);
                            !param.is_null() && set1_ip(param, ip_c.as_ptr()) == 1
                        } else {
                            (api.ssl_free)(ssl);
                            return Err(Error::Tls(
                                "OpenSSL IP identity verification symbols unavailable".into(),
                            ));
                        };
                        if !ok {
                            let err = drain_error_string(api);
                            (api.ssl_free)(ssl);
                            return Err(Error::Tls(format!(
                                "TLS IP identity verification setup failed for '{unbracketed}': {err}"
                            )));
                        }
                    }
                } else {
                    let host_c = match CString::new(raw_name) {
                        Ok(c) => c,
                        Err(_) => {
                            (api.ssl_free)(ssl);
                            return Err(Error::Tls("TLS server_name contains interior NUL".into()));
                        }
                    };
                    (api.ssl_ctrl)(
                        ssl,
                        SSL_CTRL_SET_TLSEXT_HOSTNAME,
                        TLSEXT_NAMETYPE_HOST_NAME as c_long,
                        host_c.as_ptr() as *mut c_void,
                    );
                    if !config.insecure_skip_verify
                        && (api.ssl_set1_host)(ssl, host_c.as_ptr()) != 1
                    {
                        let err = drain_error_string(api);
                        (api.ssl_free)(ssl);
                        return Err(Error::Tls(format!(
                            "SSL_set1_host failed for '{raw_name}': {err}"
                        )));
                    }
                }

                Ok(Self {
                    ssl,
                    rbio,
                    wbio,
                    handshake_done: false,
                    shutdown_sent: false,
                    alpn: None,
                    _ctx: owned_ctx,
                })
            }
        }

        pub(crate) fn step_handshake(
            &mut self,
            incoming: &[u8],
            wire_out: &mut Vec<u8>,
        ) -> std::result::Result<bool, String> {
            let api = ssl_api().ok_or_else(|| "OpenSSL not loaded".to_owned())?;
            clear_err_queue(api);
            write_rbio(api, self.rbio, incoming)?;
            if self.handshake_done {
                return Ok(true);
            }
            let rc = unsafe { (api.ssl_connect)(self.ssl) };
            drain_wbio(api, self.wbio, wire_out);
            if rc == 1 {
                self.handshake_done = true;
                unsafe {
                    let mut data: *const u8 = ptr::null();
                    let mut len: c_uint = 0;
                    (api.ssl_get0_alpn)(self.ssl, &mut data, &mut len);
                    if !data.is_null() && len > 0 {
                        let slice = std::slice::from_raw_parts(data, len as usize);
                        if let Ok(s) = std::str::from_utf8(slice) {
                            self.alpn = Some(Arc::from(s));
                        }
                    }
                }
                Ok(true)
            } else {
                let err = unsafe { (api.ssl_get_error)(self.ssl, rc) };
                if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
                    Ok(false)
                } else {
                    Err(drain_error_string(api))
                }
            }
        }

        pub(crate) fn feed_encrypted(
            &mut self,
            encrypted: &[u8],
            plaintext_out: &mut Vec<u8>,
            wire_out: &mut Vec<u8>,
        ) -> std::result::Result<TlsReadResult, String> {
            let api = ssl_api().ok_or_else(|| "OpenSSL not loaded".to_owned())?;
            clear_err_queue(api);
            write_rbio(api, self.rbio, encrypted)?;
            read_decrypted_loop(api, self.ssl, self.wbio, plaintext_out, wire_out)
        }

        pub(crate) fn encrypt(
            &mut self,
            plaintext: &[u8],
            wire_out: &mut Vec<u8>,
        ) -> std::result::Result<(), String> {
            ssl_write_all(self.ssl, self.wbio, plaintext, wire_out)
        }

        pub(crate) fn shutdown_notify(&mut self, wire_out: &mut Vec<u8>) {
            if !self.handshake_done || self.shutdown_sent {
                return;
            }
            self.shutdown_sent = true;
            if let Some(api) = ssl_api() {
                clear_err_queue(api);
                let _ = unsafe { (api.ssl_shutdown)(self.ssl) };
                drain_wbio(api, self.wbio, wire_out);
            }
        }

        #[allow(dead_code)]
        pub(crate) fn alpn(&self) -> Option<Arc<str>> {
            self.alpn.clone()
        }

        /// Returns the DER-encoded OCSP response stapled by the server during handshake, if any.
        #[allow(dead_code)]
        pub(crate) fn stapled_ocsp_response(&self) -> Option<Vec<u8>> {
            let api = ssl_api()?;
            let mut ptr_out: *const u8 = ptr::null();
            let len = unsafe {
                (api.ssl_ctrl)(
                    self.ssl,
                    SSL_CTRL_GET_TLSEXT_STATUS_REQ_OCSP_RESP,
                    0,
                    (&mut ptr_out as *mut *const u8).cast(),
                )
            };
            if len > 0 && !ptr_out.is_null() {
                let slice = unsafe { std::slice::from_raw_parts(ptr_out, len as usize) };
                Some(slice.to_vec())
            } else {
                None
            }
        }
    }

    impl Drop for TlsClientSession {
        fn drop(&mut self) {
            if let Some(api) = ssl_api() {
                unsafe { (api.ssl_free)(self.ssl) };
            }
        }
    }

    fn write_rbio(api: &SslApi, rbio: *mut c_void, data: &[u8]) -> std::result::Result<(), String> {
        let mut off = 0usize;
        while off < data.len() {
            let chunk = (data.len() - off).min(i32::MAX as usize) as c_int;
            let n = unsafe { (api.bio_write)(rbio, data.as_ptr().add(off).cast(), chunk) };
            if n <= 0 {
                return Err("BIO_write to memory rbio failed".to_owned());
            }
            off += n as usize;
        }
        Ok(())
    }

    #[inline]
    fn drain_wbio(api: &SslApi, wbio: *mut c_void, out: &mut Vec<u8>) {
        // Fast zero-copy drain directly from OpenSSL's `BIO_s_mem` backing buffer, then
        // reset length to 0 while keeping `BUF_MEM` capacity allocated for the next record.
        let mut data_ptr: *const u8 = ptr::null();
        let pending = unsafe {
            (api.bio_ctrl)(
                wbio,
                BIO_CTRL_INFO,
                0,
                (&mut data_ptr as *mut *const u8).cast(),
            )
        };
        if pending > 0 && !data_ptr.is_null() {
            let slice = unsafe { std::slice::from_raw_parts(data_ptr, pending as usize) };
            out.extend_from_slice(slice);
            unsafe {
                let _ = (api.bio_ctrl)(wbio, BIO_CTRL_RESET, 0, ptr::null_mut());
            }
        }
    }

    fn read_decrypted_direct(
        api: &SslApi,
        ssl: *mut c_void,
        plaintext_out: &mut Vec<u8>,
    ) -> std::result::Result<TlsReadResult, String> {
        loop {
            clear_err_queue(api);
            plaintext_out.reserve(16 * 1024);
            let old_len = plaintext_out.len();
            let cap = (plaintext_out.capacity() - old_len).min(64 * 1024);
            let n = unsafe {
                let dst = plaintext_out.as_mut_ptr().add(old_len);
                (api.ssl_read)(ssl, dst.cast(), cap as c_int)
            };
            if n > 0 {
                unsafe {
                    plaintext_out.set_len(old_len + n as usize);
                }
                continue;
            }
            let err = unsafe { (api.ssl_get_error)(ssl, n) };
            match err {
                SSL_ERROR_WANT_READ | SSL_ERROR_WANT_WRITE => return Ok(TlsReadResult::Ok),
                SSL_ERROR_ZERO_RETURN => return Ok(TlsReadResult::PeerCloseNotify),
                _ => return Err(drain_error_string(api)),
            }
        }
    }

    fn read_decrypted_loop(
        api: &SslApi,
        ssl: *mut c_void,
        wbio: *mut c_void,
        plaintext_out: &mut Vec<u8>,
        wire_out: &mut Vec<u8>,
    ) -> std::result::Result<TlsReadResult, String> {
        loop {
            clear_err_queue(api);
            plaintext_out.reserve(16 * 1024);
            let old_len = plaintext_out.len();
            let cap = (plaintext_out.capacity() - old_len).min(64 * 1024);
            // SAFETY: `ssl_read` writes at most `cap` initialized bytes into the spare region
            // `[old_len..old_len + cap]`; we advance `len` strictly by the returned `n > 0`.
            let n = unsafe {
                let dst = plaintext_out.as_mut_ptr().add(old_len);
                (api.ssl_read)(ssl, dst.cast(), cap as c_int)
            };
            drain_wbio(api, wbio, wire_out);
            if n > 0 {
                unsafe {
                    plaintext_out.set_len(old_len + n as usize);
                }
                continue;
            }
            let err = unsafe { (api.ssl_get_error)(ssl, n) };
            match err {
                SSL_ERROR_WANT_READ | SSL_ERROR_WANT_WRITE => return Ok(TlsReadResult::Ok),
                SSL_ERROR_ZERO_RETURN => return Ok(TlsReadResult::PeerCloseNotify),
                _ => return Err(drain_error_string(api)),
            }
        }
    }

    fn ssl_write_all(
        ssl: *mut c_void,
        wbio: *mut c_void,
        plaintext: &[u8],
        wire_out: &mut Vec<u8>,
    ) -> std::result::Result<(), String> {
        if plaintext.is_empty() {
            return Ok(());
        }
        let api = ssl_api().ok_or_else(|| "OpenSSL not loaded".to_owned())?;
        let mut written = 0usize;
        while written < plaintext.len() {
            clear_err_queue(api);
            let chunk = (plaintext.len() - written).min(i32::MAX as usize) as c_int;
            let n = unsafe { (api.ssl_write)(ssl, plaintext.as_ptr().add(written).cast(), chunk) };
            drain_wbio(api, wbio, wire_out);
            if n > 0 {
                written += n as usize;
                continue;
            }
            let err = unsafe { (api.ssl_get_error)(ssl, n) };
            if err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ {
                return Err("unexpected WANT_READ/WRITE on unbounded memory BIO".to_owned());
            }
            return Err(drain_error_string(api));
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod imp {
    use std::sync::Arc;

    use super::{TlsClientConfig, TlsConfig, TlsReadResult};
    use crate::error::{Error, Result};

    pub struct TlsAcceptor;
    pub struct TlsSession;
    pub(crate) struct TlsClientSession;

    pub fn ktls_tx_activations() -> u64 {
        0
    }

    pub fn ktls_rx_activations() -> u64 {
        0
    }

    impl TlsAcceptor {
        pub fn new(_config: &TlsConfig) -> Result<Self> {
            Err(Error::UnsupportedPlatform(
                "TLS runtime requires Linux or macOS with OpenSSL 3",
            ))
        }

        pub fn reload(&self, _config: &TlsConfig) -> Result<()> {
            Err(Error::UnsupportedPlatform(
                "TLS runtime requires Linux or macOS with OpenSSL 3",
            ))
        }

        pub fn reload_ocsp(&self, _der_response: Option<Vec<u8>>) {}

        pub fn new_session(self: &Arc<Self>) -> Result<TlsSession> {
            Err(Error::UnsupportedPlatform(
                "TLS sessions require Linux or macOS with OpenSSL 3",
            ))
        }
    }

    impl TlsSession {
        pub fn is_handshake_done(&self) -> bool {
            false
        }

        pub fn is_ktls_tx_active(&self) -> bool {
            false
        }

        pub fn is_ktls_rx_active(&self) -> bool {
            false
        }

        pub fn is_fast_tls_tx(&self) -> bool {
            false
        }

        pub fn try_enable_lazy_ktls_tx(&mut self, _fd: i32) -> bool {
            false
        }

        pub fn try_enable_lazy_ktls_full(&mut self, _fd: i32) -> bool {
            false
        }

        pub fn encrypt_slices(
            &mut self,
            _slices: &[&[u8]],
            _wire_out: &mut Vec<u8>,
        ) -> std::result::Result<(), String> {
            Err("unsupported platform".into())
        }

        pub fn try_enable_ktls_tx(&mut self, _fd: i32) -> bool {
            false
        }

        pub(crate) fn alpn_value(&self) -> Option<crate::http::request::AlpnValue> {
            None
        }

        pub fn alpn_str(&self) -> Option<&str> {
            None
        }

        pub fn protocol_version(&self) -> Option<&str> {
            None
        }

        pub fn peer_cert_subject(&self) -> Option<Arc<str>> {
            None
        }

        pub fn feed_encrypted(
            &mut self,
            _encrypted: &[u8],
            _plaintext_out: &mut Vec<u8>,
            _wire_out: &mut Vec<u8>,
        ) -> std::result::Result<TlsReadResult, String> {
            Err("unsupported platform".into())
        }

        pub fn encrypt(
            &mut self,
            _plaintext: &[u8],
            _wire_out: &mut Vec<u8>,
        ) -> std::result::Result<(), String> {
            Err("unsupported platform".into())
        }

        pub fn shutdown_notify(&mut self, _wire_out: &mut Vec<u8>) {}
    }

    impl TlsClientSession {
        pub(crate) fn new(_config: &TlsClientConfig) -> Result<Self> {
            Err(Error::UnsupportedPlatform(
                "TLS client requires Linux or macOS with OpenSSL 3",
            ))
        }

        pub(crate) fn step_handshake(
            &mut self,
            _incoming: &[u8],
            _wire_out: &mut Vec<u8>,
        ) -> std::result::Result<bool, String> {
            Err("unsupported platform".into())
        }

        pub(crate) fn feed_encrypted(
            &mut self,
            _encrypted: &[u8],
            _plaintext_out: &mut Vec<u8>,
            _wire_out: &mut Vec<u8>,
        ) -> std::result::Result<TlsReadResult, String> {
            Err("unsupported platform".into())
        }

        pub(crate) fn encrypt(
            &mut self,
            _plaintext: &[u8],
            _wire_out: &mut Vec<u8>,
        ) -> std::result::Result<(), String> {
            Err("unsupported platform".into())
        }

        pub(crate) fn shutdown_notify(&mut self, _wire_out: &mut Vec<u8>) {}

        #[allow(dead_code)]
        pub(crate) fn alpn(&self) -> Option<Arc<str>> {
            None
        }
    }
}

pub(crate) use imp::TlsClientSession;
pub use imp::{TlsAcceptor, TlsSession};

pub fn build_acceptor(config: &TlsConfig) -> Result<Arc<TlsAcceptor>> {
    Ok(Arc::new(TlsAcceptor::new(config)?))
}
