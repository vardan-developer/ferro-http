use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::async_rt::{spawn_blocking, AsyncReceiver};
use crate::client::h2::H2ClientConn;
use crate::client::reactor::AsyncSocket;
use crate::client::stream::{AsyncStream, AsyncTlsStream};
use crate::error::{Error, Result};
use crate::handlers::{available_encodings, deflate_ws_payload, Encoding};
use crate::http::HeaderMap;
use crate::protocol::ws::frame::{
    encode_client_frame, WsDecodeResult, WsDecoder, WsEvent, CLOSE_NORMAL, OP_BINARY, OP_CLOSE,
    OP_PING, OP_PONG, OP_TEXT, WS_DEFLATE_MIN_BYTES,
};
use crate::protocol::ws::handshake::{base64_encode, compute_accept_key};
use crate::protocol::ws::{WsMessage, WsSender};
use crate::tls::TlsClientConfig;

const MAX_WS_HANDSHAKE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone)]
pub struct WsClientConfig {
    pub timeout: Duration,
    pub insecure_skip_verify: bool,
    pub ca_pem: Option<PathBuf>,
    pub max_message_bytes: usize,
    /// Offer RFC 7692 `permessage-deflate` compression during the upgrade handshake (default `true`).
    pub compress: bool,
    pub protocols: Vec<String>,
    pub headers: HeaderMap,
    pub user_agent: String,
}

impl Default for WsClientConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            insecure_skip_verify: false,
            ca_pem: None,
            max_message_bytes: 16 * 1024 * 1024,
            compress: true,
            protocols: Vec::new(),
            headers: HeaderMap::new(),
            user_agent: "ferro-http/0.1".to_owned(),
        }
    }
}

impl WsClientConfig {
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn insecure_skip_verify(mut self, insecure: bool) -> Self {
        self.insecure_skip_verify = insecure;
        self
    }

    pub fn ca_pem(mut self, ca_pem: impl Into<PathBuf>) -> Self {
        self.ca_pem = Some(ca_pem.into());
        self
    }

    pub fn max_message_bytes(mut self, max: usize) -> Self {
        self.max_message_bytes = max;
        self
    }

    pub fn compress(mut self, enabled: bool) -> Self {
        self.compress = enabled;
        self
    }

    pub fn protocol(mut self, proto: impl Into<String>) -> Self {
        self.protocols.push(proto.into());
        self
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.append(name, value);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WsScheme {
    Ws,
    Wss,
}

struct ParsedWsUrl {
    scheme: WsScheme,
    host: String,
    port: u16,
    path_and_query: String,
}

impl ParsedWsUrl {
    fn parse(raw: &str) -> Result<Self> {
        let (scheme, rest) = if let Some(r) = raw.strip_prefix("ws://") {
            (WsScheme::Ws, r)
        } else if let Some(r) = raw.strip_prefix("wss://") {
            (WsScheme::Wss, r)
        } else {
            return Err(Error::Config(format!(
                "unsupported WebSocket URL scheme (expected ws:// or wss://): '{raw}'"
            )));
        };

        let rest_no_frag = match rest.find('#') {
            Some(i) => &rest[..i],
            None => rest,
        };
        let auth_end = rest_no_frag.find(['/', '?']).unwrap_or(rest_no_frag.len());
        let authority = &rest_no_frag[..auth_end];
        if authority.is_empty() {
            return Err(Error::Config(format!("missing host in URL: '{raw}'")));
        }

        let tail = &rest_no_frag[auth_end..];
        let path_and_query = if tail.is_empty() {
            "/".to_owned()
        } else if tail.starts_with('?') {
            format!("/{tail}")
        } else {
            tail.to_owned()
        };

        let default_port = match scheme {
            WsScheme::Ws => 80,
            WsScheme::Wss => 443,
        };

        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let close = stripped
                .find(']')
                .ok_or_else(|| Error::Config(format!("invalid IPv6 host in URL: '{raw}'")))?;
            let h = &stripped[..close];
            let after = &stripped[close + 1..];
            let p = if after.is_empty() {
                default_port
            } else if let Some(ps) = after.strip_prefix(':') {
                ps.parse::<u16>()
                    .map_err(|_| Error::Config(format!("invalid port in URL: '{raw}'")))?
            } else {
                return Err(Error::Config(format!("invalid authority in URL: '{raw}'")));
            };
            (h.to_owned(), p)
        } else if let Some((h, ps)) = authority.rsplit_once(':') {
            if h.is_empty() {
                return Err(Error::Config(format!("empty host in URL: '{raw}'")));
            }
            let p = ps
                .parse::<u16>()
                .map_err(|_| Error::Config(format!("invalid port in URL: '{raw}'")))?;
            (h.to_owned(), p)
        } else {
            (authority.to_owned(), default_port)
        };

        Ok(Self {
            scheme,
            host,
            port,
            path_and_query,
        })
    }

    fn host_header(&self) -> String {
        let is_default = (self.scheme == WsScheme::Ws && self.port == 80)
            || (self.scheme == WsScheme::Wss && self.port == 443);
        let is_v6 = self.host.contains(':');
        match (is_v6, is_default) {
            (true, true) => format!("[{}]", self.host),
            (true, false) => format!("[{}]:{}", self.host, self.port),
            (false, true) => self.host.clone(),
            (false, false) => format!("{}:{}", self.host, self.port),
        }
    }
}

enum WsTransport {
    Raw(AsyncStream),
    Http2 {
        conn: Box<H2ClientConn>,
        stream_id: u32,
    },
}

impl WsTransport {
    async fn write_all(&mut self, data: &[u8], deadline: Instant) -> Result<()> {
        match self {
            Self::Raw(s) => s.write_all(data, deadline).await,
            Self::Http2 { conn, stream_id } => {
                conn.send_stream_data(*stream_id, data, false, deadline)
                    .await
            }
        }
    }

    async fn read_into(&mut self, dst: &mut Vec<u8>, deadline: Instant) -> Result<usize> {
        match self {
            Self::Raw(s) => {
                let mut tmp = [0u8; 8192];
                let n = s.read(&mut tmp, deadline).await?;
                if n > 0 {
                    dst.extend_from_slice(&tmp[..n]);
                }
                Ok(n)
            }
            Self::Http2 { conn, stream_id } => {
                match conn.read_stream_data(*stream_id, deadline).await? {
                    Some(chunk) => {
                        let len = chunk.len();
                        dst.extend_from_slice(&chunk);
                        Ok(len)
                    }
                    None => Ok(0),
                }
            }
        }
    }
}

/// Outbound, non-blocking RFC 6455 (+ RFC 7692 `permessage-deflate` + RFC 8441 HTTP/2) WebSocket client.
pub struct WsClient {
    transport: WsTransport,
    decoder: WsDecoder,
    in_buf: Vec<u8>,
    in_pos: usize,
    subprotocol: Option<String>,
    deflate: bool,
    response_headers: HeaderMap,
    io_timeout: Duration,
    close_sent: bool,
    closed: bool,
}

impl WsClient {
    pub async fn connect(url: &str) -> Result<Self> {
        Self::connect_with_config(url, WsClientConfig::default()).await
    }

    pub async fn connect_with_config(url: &str, config: WsClientConfig) -> Result<Self> {
        let parsed = ParsedWsUrl::parse(url)?;
        let deadline = Instant::now() + config.timeout;

        let sock = connect_tcp_host(&parsed.host, parsed.port, deadline).await?;
        let stream = match parsed.scheme {
            WsScheme::Ws => AsyncStream::Plain(sock),
            WsScheme::Wss => {
                let tls_cfg = TlsClientConfig {
                    server_name: parsed.host.clone(),
                    insecure_skip_verify: config.insecure_skip_verify,
                    ca_pem: config.ca_pem.clone(),
                    alpn_protocols: vec!["http/1.1".to_owned()],
                };
                AsyncStream::Tls(Box::new(
                    AsyncTlsStream::connect(sock, &tls_cfg, deadline).await?,
                ))
            }
        };

        Self::handshake(
            stream,
            &parsed.host_header(),
            &parsed.path_and_query,
            config,
            deadline,
        )
        .await
    }

    pub async fn connect_unix(
        socket_path: impl Into<PathBuf>,
        path_and_query: &str,
        config: WsClientConfig,
    ) -> Result<Self> {
        let path = socket_path.into();
        let deadline = Instant::now() + config.timeout;
        let sock = AsyncSocket::connect_unix(&path, deadline).await?;
        let req_path = if path_and_query.starts_with('/') {
            path_and_query.to_owned()
        } else {
            format!("/{path_and_query}")
        };
        Self::handshake(
            AsyncStream::Plain(sock),
            "localhost",
            &req_path,
            config,
            deadline,
        )
        .await
    }

    /// Connects a WebSocket over HTTP/2 using RFC 8441 Extended `CONNECT` (`:protocol = websocket`).
    /// Accepts `wss://` (TLS ALPN `h2`) or `ws://` (`h2c` prior knowledge).
    pub async fn connect_h2(url: &str, config: WsClientConfig) -> Result<Self> {
        let parsed = ParsedWsUrl::parse(url)?;
        let deadline = Instant::now() + config.timeout;

        let sock = connect_tcp_host(&parsed.host, parsed.port, deadline).await?;
        let (stream, scheme_str) = match parsed.scheme {
            WsScheme::Ws => (AsyncStream::Plain(sock), "http"),
            WsScheme::Wss => {
                let tls_cfg = TlsClientConfig {
                    server_name: parsed.host.clone(),
                    insecure_skip_verify: config.insecure_skip_verify,
                    ca_pem: config.ca_pem.clone(),
                    alpn_protocols: vec!["h2".to_owned()],
                };
                (
                    AsyncStream::Tls(Box::new(
                        AsyncTlsStream::connect(sock, &tls_cfg, deadline).await?,
                    )),
                    "https",
                )
            }
        };

        let mut h2 = H2ClientConn::connect(stream, deadline).await?;
        if !h2.peer_enable_connect_protocol() {
            return Err(Error::Config(
                "HTTP/2 peer did not advertise RFC 8441 SETTINGS_ENABLE_CONNECT_PROTOCOL".into(),
            ));
        }

        let mut req_headers = config.headers.clone();
        req_headers.set("sec-websocket-version", "13");
        if !config.protocols.is_empty() {
            req_headers.set("sec-websocket-protocol", config.protocols.join(", "));
        }
        let can_deflate = config.compress && available_encodings().contains(&Encoding::Gzip);
        if can_deflate {
            req_headers.set(
                "sec-websocket-extensions",
                "permessage-deflate; client_no_context_takeover",
            );
        }

        let (stream_id, status, resp_headers) = h2
            .open_extended_connect(
                scheme_str,
                &parsed.host_header(),
                &parsed.path_and_query,
                "websocket",
                &req_headers,
                deadline,
            )
            .await?;
        if status.as_u16() != 200 {
            return Err(Error::Config(format!(
                "RFC 8441 HTTP/2 WebSocket CONNECT rejected with HTTP {}",
                status.as_u16()
            )));
        }

        let subprotocol = resp_headers
            .get("sec-websocket-protocol")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let server_deflate = resp_headers.get_all("sec-websocket-extensions").any(|hdr| {
            hdr.split(',').any(|ext| {
                ext.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("permessage-deflate")
            })
        });
        let deflate = can_deflate && server_deflate;

        Ok(Self {
            transport: WsTransport::Http2 {
                conn: Box::new(h2),
                stream_id,
            },
            decoder: WsDecoder::new_client(config.max_message_bytes, deflate),
            in_buf: Vec::new(),
            in_pos: 0,
            subprotocol,
            deflate,
            response_headers: resp_headers,
            io_timeout: config.timeout,
            close_sent: false,
            closed: false,
        })
    }

    async fn handshake(
        mut stream: AsyncStream,
        default_host: &str,
        path_and_query: &str,
        config: WsClientConfig,
        deadline: Instant,
    ) -> Result<Self> {
        let nonce = random_bytes_16();
        let ws_key = base64_encode(&nonce);
        let expected_accept = compute_accept_key(&ws_key);
        let can_deflate = config.compress && available_encodings().contains(&Encoding::Gzip);

        let mut req_wire = Vec::with_capacity(512);
        req_wire.extend_from_slice(b"GET ");
        req_wire.extend_from_slice(path_and_query.as_bytes());
        req_wire.extend_from_slice(b" HTTP/1.1\r\n");

        if !config.headers.contains("host") {
            req_wire.extend_from_slice(b"Host: ");
            req_wire.extend_from_slice(default_host.as_bytes());
            req_wire.extend_from_slice(b"\r\n");
        }
        if !config.headers.contains("user-agent") && !config.user_agent.is_empty() {
            req_wire.extend_from_slice(b"User-Agent: ");
            req_wire.extend_from_slice(config.user_agent.as_bytes());
            req_wire.extend_from_slice(b"\r\n");
        }
        req_wire.extend_from_slice(b"Upgrade: websocket\r\n");
        req_wire.extend_from_slice(b"Connection: Upgrade\r\n");
        req_wire.extend_from_slice(b"Sec-WebSocket-Version: 13\r\n");
        req_wire.extend_from_slice(b"Sec-WebSocket-Key: ");
        req_wire.extend_from_slice(ws_key.as_bytes());
        req_wire.extend_from_slice(b"\r\n");
        if !config.protocols.is_empty() {
            req_wire.extend_from_slice(b"Sec-WebSocket-Protocol: ");
            req_wire.extend_from_slice(config.protocols.join(", ").as_bytes());
            req_wire.extend_from_slice(b"\r\n");
        }
        if can_deflate {
            req_wire.extend_from_slice(
                b"Sec-WebSocket-Extensions: permessage-deflate; client_no_context_takeover\r\n",
            );
        }
        for (k, v) in config.headers.iter() {
            let lower = k.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "upgrade"
                    | "connection"
                    | "sec-websocket-version"
                    | "sec-websocket-key"
                    | "sec-websocket-protocol"
                    | "sec-websocket-extensions"
            ) {
                continue;
            }
            req_wire.extend_from_slice(k.as_bytes());
            req_wire.extend_from_slice(b": ");
            req_wire.extend_from_slice(v.as_bytes());
            req_wire.extend_from_slice(b"\r\n");
        }
        req_wire.extend_from_slice(b"\r\n");

        stream.write_all(&req_wire, deadline).await?;

        // Read HTTP 101 Switching Protocols response headers.
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let head_end = loop {
            if let Some(pos) = find_crlf_crlf(&buf) {
                break pos;
            }
            if buf.len() >= MAX_WS_HANDSHAKE_BYTES {
                return Err(Error::Config(
                    "WebSocket handshake response too large".into(),
                ));
            }
            let n = stream.read(&mut tmp, deadline).await?;
            if n == 0 {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed connection during WebSocket handshake",
                )));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let head_str = std::str::from_utf8(&buf[..head_end])
            .map_err(|_| Error::Config("invalid UTF-8 in WebSocket handshake response".into()))?;
        let mut lines = head_str.split("\r\n");
        let status_line = lines
            .next()
            .ok_or_else(|| Error::Config("empty WebSocket handshake response".into()))?;
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| Error::Config(format!("malformed status line: '{status_line}'")))?;
        if status_code != 101 {
            return Err(Error::Config(format!(
                "WebSocket upgrade rejected with HTTP {status_code}"
            )));
        }

        let mut headers = HeaderMap::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            headers.append(name.trim(), value.trim());
        }

        let upgrade_ok = headers.get_all("upgrade").any(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("websocket"))
        });
        let conn_ok = headers.get_all("connection").any(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        });
        let accept_ok = headers
            .get("sec-websocket-accept")
            .is_some_and(|v| v.trim() == expected_accept);

        if !upgrade_ok || !conn_ok || !accept_ok {
            return Err(Error::Config(
                "invalid RFC 6455 WebSocket upgrade response headers".into(),
            ));
        }

        let subprotocol = headers
            .get("sec-websocket-protocol")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let server_deflate = headers.get_all("sec-websocket-extensions").any(|hdr| {
            hdr.split(',').any(|ext| {
                ext.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("permessage-deflate")
            })
        });
        let deflate = can_deflate && server_deflate;

        let body_start = head_end + 4;
        let in_buf = if body_start < buf.len() {
            buf[body_start..].to_vec()
        } else {
            Vec::new()
        };

        Ok(Self {
            transport: WsTransport::Raw(stream),
            decoder: WsDecoder::new_client(config.max_message_bytes, deflate),
            in_buf,
            in_pos: 0,
            subprotocol,
            deflate,
            response_headers: headers,
            io_timeout: config.timeout,
            close_sent: false,
            closed: false,
        })
    }

    #[inline]
    pub fn subprotocol(&self) -> Option<&str> {
        self.subprotocol.as_deref()
    }

    #[inline]
    pub fn is_compressed(&self) -> bool {
        self.deflate
    }

    #[inline]
    pub fn response_headers(&self) -> &HeaderMap {
        &self.response_headers
    }

    pub async fn send_text(&mut self, text: &str) -> Result<()> {
        self.send_data(OP_TEXT, text.as_bytes()).await
    }

    pub async fn send_binary(&mut self, data: &[u8]) -> Result<()> {
        self.send_data(OP_BINARY, data).await
    }

    pub async fn send_ping(&mut self, data: &[u8]) -> Result<()> {
        let capped = &data[..data.len().min(125)];
        self.send_raw_control(OP_PING, capped).await
    }

    pub async fn send_pong(&mut self, data: &[u8]) -> Result<()> {
        let capped = &data[..data.len().min(125)];
        self.send_raw_control(OP_PONG, capped).await
    }

    pub async fn close(&mut self, code: u16, reason: &str) -> Result<()> {
        if self.close_sent {
            return Ok(());
        }
        self.close_sent = true;
        let mut payload = Vec::with_capacity((2 + reason.len()).min(125));
        payload.extend_from_slice(&code.to_be_bytes());
        let mut end = reason.len().min(123);
        while end > 0 && !reason.is_char_boundary(end) {
            end -= 1;
        }
        payload.extend_from_slice(&reason.as_bytes()[..end]);
        self.send_raw_control(OP_CLOSE, &payload).await
    }

    async fn send_data(&mut self, opcode: u8, payload: &[u8]) -> Result<()> {
        if self.closed || self.close_sent {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "WebSocket client is closed",
            )));
        }
        let mask = random_mask();
        let mut wire = Vec::with_capacity(payload.len() + 14);
        if self.deflate && payload.len() >= WS_DEFLATE_MIN_BYTES {
            if let Some(comp) = deflate_ws_payload(payload) {
                if comp.len() < payload.len() {
                    encode_client_frame(opcode, true, &comp, mask, &mut wire);
                    let deadline = Instant::now() + self.io_timeout;
                    return self.transport.write_all(&wire, deadline).await;
                }
            }
        }
        encode_client_frame(opcode, false, payload, mask, &mut wire);
        let deadline = Instant::now() + self.io_timeout;
        self.transport.write_all(&wire, deadline).await
    }

    async fn send_raw_control(&mut self, opcode: u8, payload: &[u8]) -> Result<()> {
        let mask = random_mask();
        let mut wire = Vec::with_capacity(payload.len() + 8);
        encode_client_frame(opcode, false, payload, mask, &mut wire);
        let deadline = Instant::now() + self.io_timeout;
        self.transport.write_all(&wire, deadline).await
    }

    /// Reads the next application message (`Text` or `Binary`). Automatically answers `Ping`
    /// frames with `Pong` and returns `Ok(None)` on clean peer close.
    pub async fn recv(&mut self) -> Result<Option<WsMessage>> {
        if self.closed {
            return Ok(None);
        }
        loop {
            while self.in_pos < self.in_buf.len() {
                match self.decoder.decode(&self.in_buf[self.in_pos..]) {
                    WsDecodeResult::NeedMore => break,
                    WsDecodeResult::FragmentConsumed(n) => {
                        self.consume_in(n);
                    }
                    WsDecodeResult::ProtocolError { close_code, reason } => {
                        let _ = self.close(close_code, reason).await;
                        self.closed = true;
                        return Err(Error::Config(format!(
                            "WebSocket protocol error ({close_code}): {reason}"
                        )));
                    }
                    WsDecodeResult::Event { event, consumed } => {
                        self.consume_in(consumed);
                        match event {
                            WsEvent::Text(s) => return Ok(Some(WsMessage::Text(s))),
                            WsEvent::Binary(b) => return Ok(Some(WsMessage::Binary(b))),
                            WsEvent::Ping(p) => {
                                let _ = self.send_pong(&p).await;
                            }
                            WsEvent::Pong(_) => {}
                            WsEvent::Close { code, .. } => {
                                if !self.close_sent {
                                    let _ = self.close(code.unwrap_or(CLOSE_NORMAL), "").await;
                                }
                                self.closed = true;
                                return Ok(None);
                            }
                        }
                    }
                }
            }

            let deadline = Instant::now() + self.io_timeout;
            let n = self.transport.read_into(&mut self.in_buf, deadline).await?;
            if n == 0 {
                self.closed = true;
                return Ok(None);
            }
        }
    }

    fn consume_in(&mut self, n: usize) {
        self.in_pos += n;
        if self.in_pos >= self.in_buf.len() {
            self.in_buf.clear();
            self.in_pos = 0;
        } else if self.in_pos >= 8192 {
            self.in_buf.drain(..self.in_pos);
            self.in_pos = 0;
        }
    }

    /// Full-duplex bidirectional WebSocket proxy bridge (single non-blocking async task, zero extra threads).
    pub(crate) async fn bridge_with_server(
        mut self,
        downstream_tx: WsSender,
        downstream_rx: AsyncReceiver<WsBridgeMsg>,
    ) {
        let mut read_buf = [0u8; 8192];
        loop {
            // Drain any already-buffered upstream frames before waiting on I/O.
            if !self.drain_buffered_for_bridge(&downstream_tx).await {
                break;
            }
            if downstream_tx.is_closed() || self.closed {
                break;
            }

            let deadline = Instant::now() + self.io_timeout.max(Duration::from_secs(300));
            enum BridgeStep {
                Downstream(Option<WsBridgeMsg>),
                Upstream(Result<usize>),
            }

            let step = poll_fn(|cx| {
                if let Poll::Ready(msg) = downstream_rx.poll_recv(cx) {
                    return Poll::Ready(BridgeStep::Downstream(msg));
                }
                if let WsTransport::Raw(ref mut s) = self.transport {
                    if let Poll::Ready(res) = s.poll_read(cx, &mut read_buf, deadline) {
                        return Poll::Ready(BridgeStep::Upstream(res));
                    }
                }
                Poll::Pending
            })
            .await;

            match step {
                BridgeStep::Downstream(Some(WsBridgeMsg::Text(s))) => {
                    if self.send_text(&s).await.is_err() {
                        let _ = downstream_tx.close(1011, "upstream write failed");
                        break;
                    }
                }
                BridgeStep::Downstream(Some(WsBridgeMsg::Binary(b))) => {
                    if self.send_binary(&b).await.is_err() {
                        let _ = downstream_tx.close(1011, "upstream write failed");
                        break;
                    }
                }
                BridgeStep::Downstream(Some(WsBridgeMsg::Close { code, reason })) => {
                    let _ = self.close(code.unwrap_or(CLOSE_NORMAL), &reason).await;
                    break;
                }
                BridgeStep::Downstream(None) => {
                    let _ = self.close(CLOSE_NORMAL, "").await;
                    break;
                }
                BridgeStep::Upstream(Ok(0)) => {
                    let _ = downstream_tx.close(CLOSE_NORMAL, "");
                    break;
                }
                BridgeStep::Upstream(Ok(n)) => {
                    self.in_buf.extend_from_slice(&read_buf[..n]);
                }
                BridgeStep::Upstream(Err(_)) => {
                    let _ = downstream_tx.close(1011, "upstream error");
                    break;
                }
            }
        }
    }

    async fn drain_buffered_for_bridge(&mut self, downstream_tx: &WsSender) -> bool {
        while self.in_pos < self.in_buf.len() {
            match self.decoder.decode(&self.in_buf[self.in_pos..]) {
                WsDecodeResult::NeedMore => break,
                WsDecodeResult::FragmentConsumed(n) => {
                    self.consume_in(n);
                }
                WsDecodeResult::ProtocolError { close_code, reason } => {
                    let _ = self.close(close_code, reason).await;
                    let _ = downstream_tx.close(close_code, reason);
                    self.closed = true;
                    return false;
                }
                WsDecodeResult::Event { event, consumed } => {
                    self.consume_in(consumed);
                    match event {
                        WsEvent::Text(s) => {
                            if downstream_tx.send_text(&s).is_err() {
                                let _ = self.close(CLOSE_NORMAL, "").await;
                                return false;
                            }
                        }
                        WsEvent::Binary(b) => {
                            if downstream_tx.send_binary(&b).is_err() {
                                let _ = self.close(CLOSE_NORMAL, "").await;
                                return false;
                            }
                        }
                        WsEvent::Ping(p) => {
                            let _ = self.send_pong(&p).await;
                        }
                        WsEvent::Pong(_) => {}
                        WsEvent::Close { code, reason } => {
                            if !self.close_sent {
                                let _ = self.close(code.unwrap_or(CLOSE_NORMAL), &reason).await;
                            }
                            let _ = downstream_tx.close(code.unwrap_or(CLOSE_NORMAL), &reason);
                            self.closed = true;
                            return false;
                        }
                    }
                }
            }
        }
        true
    }
}

pub(crate) enum WsBridgeMsg {
    Text(String),
    Binary(Vec<u8>),
    Close { code: Option<u16>, reason: String },
}

async fn connect_tcp_host(host: &str, port: u16, deadline: Instant) -> Result<AsyncSocket> {
    let addrs = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        let host_owned = host.to_owned();
        let res = spawn_blocking(move || {
            (host_owned.as_str(), port)
                .to_socket_addrs()
                .map(|iter| iter.collect::<Vec<_>>())
        })
        .await
        .map_err(|_| Error::Io(io::Error::other("DNS resolution task panicked")))?;
        res?
    };
    if addrs.is_empty() {
        return Err(Error::Config(format!(
            "failed to resolve WebSocket host '{host}'"
        )));
    }
    let mut last_err = None;
    for addr in addrs {
        match AsyncSocket::connect_tcp(addr, deadline).await {
            Ok(sock) => return Ok(sock),
            Err(e) => last_err = Some(Error::Io(e)),
        }
    }
    Err(last_err.unwrap_or_else(|| Error::Config(format!("failed to connect '{host}'"))))
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn random_bytes_16() -> [u8; 16] {
    let mut out = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut out).is_ok() {
            return out;
        }
    }
    let seed = fallback_seed();
    out[..8].copy_from_slice(&seed.to_le_bytes());
    out[8..].copy_from_slice(&splitmix64(seed).to_le_bytes());
    out
}

fn random_mask() -> [u8; 4] {
    static STATE: AtomicU64 = AtomicU64::new(0);
    let prev = STATE.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    let mixed = splitmix64(prev ^ fallback_seed());
    (mixed as u32).to_le_bytes()
}

fn fallback_seed() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0xCAFE_BABE_DEAD_BEEF);
    let c = COUNTER.fetch_add(1, Ordering::Relaxed);
    splitmix64(nanos ^ c.wrapping_mul(0xBF58_476D_1CE4_E5B9))
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}
