use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use crate::async_rt::{async_channel, sleep_until, spawn, AsyncReceiver, AsyncSender};
use crate::client::http::ClientResponse;
use crate::client::stream::AsyncStream;
use crate::error::{Error, Result};
use crate::handlers::available_encodings;
use crate::http::{BodyStream, HeaderMap, Method, StatusCode, StreamPoll};
use crate::protocol::h2::frame::{
    write_data_frame, write_headers_block, write_ping_ack, write_rst_stream, write_settings,
    write_settings_ack, write_window_update, FrameHeader, CLIENT_PREFACE,
    DEFAULT_INITIAL_WINDOW_SIZE, DEFAULT_MAX_FRAME_SIZE, FLAG_ACK, FLAG_END_HEADERS,
    FLAG_END_STREAM, FLAG_PADDED, FLAG_PRIORITY, FRAME_CONTINUATION, FRAME_DATA, FRAME_GOAWAY,
    FRAME_HEADERS, FRAME_HEADER_LEN, FRAME_PING, FRAME_RST_STREAM, FRAME_SETTINGS,
    FRAME_WINDOW_UPDATE, MAX_ALLOWED_FRAME_SIZE, SETTINGS_ENABLE_PUSH, SETTINGS_HEADER_TABLE_SIZE,
    SETTINGS_INITIAL_WINDOW_SIZE, SETTINGS_MAX_CONCURRENT_STREAMS, SETTINGS_MAX_FRAME_SIZE,
};
use crate::protocol::h2::hpack::{HpackDecoder, HpackEncoder};

const CLIENT_H2_WINDOW: u32 = 1024 * 1024;
const CLIENT_H2_MAX_FRAME: usize = 65_536;
const SETTINGS_ENABLE_CONNECT_PROTOCOL: u16 = 0x08;
const ERR_CANCEL: u32 = 0x8;

/// Non-blocking RFC 9113 HTTP/2 client connection over TLS (`h2`) or cleartext (`h2c`).
pub struct H2ClientConn {
    stream: AsyncStream,
    buf: Vec<u8>,
    pos: usize,
    encoder: HpackEncoder,
    decoder: HpackDecoder,
    next_stream_id: u32,
    peer_max_frame_size: usize,
    peer_initial_window: i64,
    peer_max_concurrent_streams: u32,
    conn_send_window: i64,
    conn_recv_unacked: u32,
    peer_enable_connect_protocol: bool,
    goaway_received: bool,
}

impl H2ClientConn {
    /// Performs the RFC 9113 client connection preface + initial `SETTINGS` exchange.
    pub async fn connect(mut stream: AsyncStream, deadline: Instant) -> Result<Self> {
        let mut init = Vec::with_capacity(96);
        init.extend_from_slice(CLIENT_PREFACE);
        write_settings(
            &[
                (SETTINGS_ENABLE_PUSH, 0),
                (SETTINGS_INITIAL_WINDOW_SIZE, CLIENT_H2_WINDOW),
                (SETTINGS_MAX_FRAME_SIZE, CLIENT_H2_MAX_FRAME as u32),
            ],
            &mut init,
        );
        let conn_inc = CLIENT_H2_WINDOW.saturating_sub(DEFAULT_INITIAL_WINDOW_SIZE as u32);
        if conn_inc > 0 {
            write_window_update(0, conn_inc, &mut init);
        }
        stream.write_all(&init, deadline).await?;

        let mut conn = Self {
            stream,
            buf: Vec::with_capacity(8192),
            pos: 0,
            encoder: HpackEncoder::new(4096),
            decoder: HpackDecoder::new(4096),
            next_stream_id: 1,
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            peer_initial_window: DEFAULT_INITIAL_WINDOW_SIZE,
            peer_max_concurrent_streams: 100,
            conn_send_window: DEFAULT_INITIAL_WINDOW_SIZE,
            conn_recv_unacked: 0,
            peer_enable_connect_protocol: false,
            goaway_received: false,
        };

        // Read until the server's initial SETTINGS frame arrives and ACK it.
        loop {
            let (hdr, payload) = conn.read_frame(deadline).await?;
            match hdr.frame_type {
                FRAME_SETTINGS => {
                    if (hdr.flags & FLAG_ACK) == 0 {
                        conn.apply_peer_settings(&payload)?;
                        let mut ack = Vec::with_capacity(FRAME_HEADER_LEN);
                        write_settings_ack(&mut ack);
                        conn.stream.write_all(&ack, deadline).await?;
                        break;
                    }
                }
                FRAME_WINDOW_UPDATE => {
                    if hdr.stream_id == 0 && payload.len() == 4 {
                        let inc =
                            u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                                & 0x7FFF_FFFF;
                        conn.conn_send_window = conn.conn_send_window.saturating_add(inc as i64);
                    }
                }
                FRAME_PING => {
                    if (hdr.flags & FLAG_ACK) == 0 && payload.len() == 8 {
                        let mut opaque = [0u8; 8];
                        opaque.copy_from_slice(&payload);
                        let mut ack = Vec::with_capacity(17);
                        write_ping_ack(&opaque, &mut ack);
                        conn.stream.write_all(&ack, deadline).await?;
                    }
                }
                FRAME_GOAWAY => {
                    conn.goaway_received = true;
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "HTTP/2 server sent GOAWAY during handshake",
                    )));
                }
                _ => {}
            }
        }

        Ok(conn)
    }

    #[inline]
    pub fn is_reusable(&self) -> bool {
        !self.goaway_received
            && self.next_stream_id < 0x7FFF_0000
            && self.stream.is_probably_alive()
    }

    /// Returns `true` if the server advertised RFC 8441 `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`.
    #[inline]
    pub fn peer_enable_connect_protocol(&self) -> bool {
        self.peer_enable_connect_protocol
    }

    fn apply_peer_settings(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() % 6 != 0 {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP/2 SETTINGS payload length",
            )));
        }
        for chunk in payload.chunks_exact(6) {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            match id {
                SETTINGS_HEADER_TABLE_SIZE => {
                    self.encoder.set_peer_max_table_size(val as usize);
                }
                SETTINGS_MAX_CONCURRENT_STREAMS => {
                    self.peer_max_concurrent_streams = val.max(1);
                }
                SETTINGS_INITIAL_WINDOW_SIZE => {
                    self.peer_initial_window = val as i64;
                }
                SETTINGS_MAX_FRAME_SIZE => {
                    let sz = val as usize;
                    if (DEFAULT_MAX_FRAME_SIZE..=MAX_ALLOWED_FRAME_SIZE).contains(&sz) {
                        self.peer_max_frame_size = sz;
                    }
                }
                SETTINGS_ENABLE_CONNECT_PROTOCOL => {
                    self.peer_enable_connect_protocol = val == 1;
                }
                _ => {}
            }
        }
        Ok(())
    }

    async fn ensure_bytes(&mut self, need: usize, deadline: Instant) -> Result<()> {
        while self.buf.len().saturating_sub(self.pos) < need {
            if self.pos > 0 && self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            } else if self.pos >= 16 * 1024 {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
            let mut tmp = [0u8; 16 * 1024];
            let n = self.stream.read(&mut tmp, deadline).await?;
            if n == 0 {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "HTTP/2 peer closed connection unexpectedly",
                )));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }

    pub(crate) async fn read_frame(&mut self, deadline: Instant) -> Result<(FrameHeader, Vec<u8>)> {
        self.ensure_bytes(FRAME_HEADER_LEN, deadline).await?;
        let hdr = FrameHeader::parse(&self.buf[self.pos..self.pos + FRAME_HEADER_LEN]).ok_or_else(
            || {
                Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short H2 frame header",
                ))
            },
        )?;
        self.pos += FRAME_HEADER_LEN;
        if hdr.length > CLIENT_H2_MAX_FRAME.max(DEFAULT_MAX_FRAME_SIZE) * 4 {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/2 frame exceeded client max_frame_size",
            )));
        }
        self.ensure_bytes(hdr.length, deadline).await?;
        let payload = self.buf[self.pos..self.pos + hdr.length].to_vec();
        self.pos += hdr.length;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        Ok((hdr, payload))
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_request_headers(
        &mut self,
        method: &Method,
        scheme: &str,
        authority: &str,
        path_and_query: &str,
        headers: &HeaderMap,
        content_len: Option<usize>,
        user_agent: &str,
        auto_decompress: bool,
        protocol: Option<&str>,
    ) -> Vec<u8> {
        let mut block = Vec::with_capacity(256);
        self.encoder.begin_block(&mut block);
        self.encoder
            .encode_lower_header(b":method", method.as_str().as_bytes(), &mut block);
        if let Some(proto) = protocol {
            self.encoder
                .encode_lower_header(b":protocol", proto.as_bytes(), &mut block);
        }
        self.encoder
            .encode_lower_header(b":scheme", scheme.as_bytes(), &mut block);
        self.encoder
            .encode_lower_header(b":authority", authority.as_bytes(), &mut block);
        self.encoder
            .encode_lower_header(b":path", path_and_query.as_bytes(), &mut block);

        let mut has_ua = false;
        let mut has_ae = false;
        let mut has_cl = false;
        for (name, val) in headers.iter() {
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "host"
                    | "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "transfer-encoding"
                    | "upgrade"
            ) {
                continue;
            }
            if lower == "user-agent" {
                has_ua = true;
            } else if lower == "accept-encoding" {
                has_ae = true;
            } else if lower == "content-length" {
                has_cl = true;
            }
            self.encoder
                .encode_lower_header(lower.as_bytes(), val.as_bytes(), &mut block);
        }
        if !has_ua && !user_agent.is_empty() {
            self.encoder
                .encode_lower_header(b"user-agent", user_agent.as_bytes(), &mut block);
        }
        if auto_decompress && !has_ae {
            let encs: Vec<&str> = available_encodings()
                .iter()
                .map(|e| e.header_value())
                .collect();
            if !encs.is_empty() {
                let joined = encs.join(", ");
                self.encoder
                    .encode_lower_header(b"accept-encoding", joined.as_bytes(), &mut block);
            }
        }
        if !has_cl {
            if let Some(cl) = content_len {
                let s = cl.to_string();
                self.encoder
                    .encode_lower_header(b"content-length", s.as_bytes(), &mut block);
            }
        }
        block
    }

    async fn send_data_chunk(
        &mut self,
        sid: u32,
        mut data: &[u8],
        end_stream: bool,
        stream_send_window: &mut i64,
        deadline: Instant,
    ) -> Result<()> {
        if data.is_empty() {
            if end_stream {
                let mut frame = Vec::with_capacity(FRAME_HEADER_LEN);
                write_data_frame(sid, &[], true, &mut frame);
                self.stream.write_all(&frame, deadline).await?;
            }
            return Ok(());
        }

        let max_frame = self.peer_max_frame_size.max(DEFAULT_MAX_FRAME_SIZE);
        while !data.is_empty() {
            while *stream_send_window <= 0 || self.conn_send_window <= 0 {
                self.pump_control_frame(sid, stream_send_window, deadline)
                    .await?;
            }
            let avail = (*stream_send_window)
                .min(self.conn_send_window)
                .min(max_frame as i64) as usize;
            let take = data.len().min(avail);
            let is_last = end_stream && take == data.len();
            let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + take);
            write_data_frame(sid, &data[..take], is_last, &mut frame);
            self.stream.write_all(&frame, deadline).await?;
            *stream_send_window -= take as i64;
            self.conn_send_window -= take as i64;
            data = &data[take..];
        }
        Ok(())
    }

    async fn pump_control_frame(
        &mut self,
        target_sid: u32,
        stream_send_window: &mut i64,
        deadline: Instant,
    ) -> Result<()> {
        let (hdr, payload) = self.read_frame(deadline).await?;
        match hdr.frame_type {
            FRAME_WINDOW_UPDATE if payload.len() == 4 => {
                let inc = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                    & 0x7FFF_FFFF;
                if hdr.stream_id == 0 {
                    self.conn_send_window = self.conn_send_window.saturating_add(inc as i64);
                } else if hdr.stream_id == target_sid {
                    *stream_send_window = stream_send_window.saturating_add(inc as i64);
                }
            }
            FRAME_SETTINGS => {
                if (hdr.flags & FLAG_ACK) == 0 {
                    self.apply_peer_settings(&payload)?;
                    let mut ack = Vec::with_capacity(FRAME_HEADER_LEN);
                    write_settings_ack(&mut ack);
                    self.stream.write_all(&ack, deadline).await?;
                }
            }
            FRAME_PING if (hdr.flags & FLAG_ACK) == 0 && payload.len() == 8 => {
                let mut opaque = [0u8; 8];
                opaque.copy_from_slice(&payload);
                let mut ack = Vec::with_capacity(17);
                write_ping_ack(&opaque, &mut ack);
                self.stream.write_all(&ack, deadline).await?;
            }
            FRAME_RST_STREAM if hdr.stream_id == target_sid => {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "HTTP/2 server reset request stream",
                )));
            }
            FRAME_GOAWAY => {
                self.goaway_received = true;
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "HTTP/2 server sent GOAWAY",
                )));
            }
            _ => {}
        }
        Ok(())
    }

    /// Sends one HTTP/2 request (with optional buffered body or streaming `BodyStream`) and reads
    /// the complete HTTP/2 response.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_request(
        &mut self,
        method: &Method,
        scheme: &str,
        authority: &str,
        path_and_query: &str,
        headers: &HeaderMap,
        body: &[u8],
        body_stream: Option<Box<dyn BodyStream>>,
        user_agent: &str,
        auto_decompress: bool,
        max_response_bytes: usize,
        deadline: Instant,
    ) -> Result<ClientResponse> {
        let sid = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.saturating_add(2);

        let has_stream = body_stream.is_some();
        let end_headers_stream = !has_stream && body.is_empty();
        let cl = if has_stream || body.is_empty() {
            None
        } else {
            Some(body.len())
        };

        let hblock = self.encode_request_headers(
            method,
            scheme,
            authority,
            path_and_query,
            headers,
            cl,
            user_agent,
            auto_decompress,
            None,
        );
        let mut wire = Vec::with_capacity(hblock.len() + 32);
        write_headers_block(
            sid,
            &hblock,
            end_headers_stream,
            self.peer_max_frame_size,
            &mut wire,
        );
        self.stream.write_all(&wire, deadline).await?;

        let mut stream_send_window = self.peer_initial_window;
        if let Some(mut bs) = body_stream {
            loop {
                let next = std::future::poll_fn(|cx| match bs.poll_chunk(cx.waker()) {
                    StreamPoll::Ready(chunk) => Poll::Ready(Some(chunk)),
                    StreamPoll::Pending => Poll::Pending,
                    StreamPoll::Done => Poll::Ready(None),
                })
                .await;
                match next {
                    Some(chunk) => {
                        if !chunk.is_empty() {
                            self.send_data_chunk(
                                sid,
                                &chunk,
                                false,
                                &mut stream_send_window,
                                deadline,
                            )
                            .await?;
                        }
                    }
                    None => {
                        self.send_data_chunk(sid, &[], true, &mut stream_send_window, deadline)
                            .await?;
                        break;
                    }
                }
            }
        } else if !body.is_empty() {
            self.send_data_chunk(sid, body, true, &mut stream_send_window, deadline)
                .await?;
        }

        // Read response HEADERS + DATA + trailing HEADERS frames for `sid` until END_STREAM.
        let mut status: Option<StatusCode> = None;
        let mut resp_headers = HeaderMap::new();
        let mut resp_trailers = HeaderMap::new();
        let mut resp_body = Vec::new();
        let mut got_final_headers = false;
        let mut stream_recv_unacked = 0u32;

        loop {
            let (hdr, payload) = self.read_frame(deadline).await?;
            match hdr.frame_type {
                FRAME_SETTINGS => {
                    if (hdr.flags & FLAG_ACK) == 0 {
                        self.apply_peer_settings(&payload)?;
                        let mut ack = Vec::with_capacity(FRAME_HEADER_LEN);
                        write_settings_ack(&mut ack);
                        self.stream.write_all(&ack, deadline).await?;
                    }
                }
                FRAME_PING => {
                    if (hdr.flags & FLAG_ACK) == 0 && payload.len() == 8 {
                        let mut opaque = [0u8; 8];
                        opaque.copy_from_slice(&payload);
                        let mut ack = Vec::with_capacity(17);
                        write_ping_ack(&opaque, &mut ack);
                        self.stream.write_all(&ack, deadline).await?;
                    }
                }
                FRAME_WINDOW_UPDATE if payload.len() == 4 => {
                    let inc = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        & 0x7FFF_FFFF;
                    if hdr.stream_id == 0 {
                        self.conn_send_window = self.conn_send_window.saturating_add(inc as i64);
                    }
                }
                FRAME_GOAWAY => {
                    self.goaway_received = true;
                    if status.is_none() {
                        return Err(Error::Io(io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            "HTTP/2 server sent GOAWAY before response completed",
                        )));
                    }
                }
                FRAME_RST_STREAM if hdr.stream_id == sid => {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "HTTP/2 server reset response stream",
                    )));
                }
                FRAME_HEADERS if hdr.stream_id == sid => {
                    let end_stream = (hdr.flags & FLAG_END_STREAM) != 0;
                    let mut hbuf = strip_headers_padding_and_priority(hdr.flags, &payload)?;
                    let mut end_headers = (hdr.flags & FLAG_END_HEADERS) != 0;
                    while !end_headers {
                        let (ch, cp) = self.read_frame(deadline).await?;
                        if ch.frame_type != FRAME_CONTINUATION || ch.stream_id != sid {
                            return Err(Error::Io(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "expected HTTP/2 CONTINUATION frame",
                            )));
                        }
                        hbuf.extend_from_slice(&cp);
                        end_headers = (ch.flags & FLAG_END_HEADERS) != 0;
                    }
                    let decoded = self.decoder.decode(&hbuf, 64 * 1024, 256).map_err(|_| {
                        Error::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "HTTP/2 HPACK response decode failed",
                        ))
                    })?;
                    if !got_final_headers {
                        let mut st = None;
                        let mut hdrs = HeaderMap::with_capacity(decoded.len());
                        for (k, v) in decoded {
                            let ks = String::from_utf8(k).map_err(|_| {
                                Error::Io(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "non-UTF8 H2 header name",
                                ))
                            })?;
                            let vs = String::from_utf8(v).map_err(|_| {
                                Error::Io(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "non-UTF8 H2 header value",
                                ))
                            })?;
                            if ks == ":status" {
                                st = vs.parse::<u16>().ok().and_then(StatusCode::from_u16);
                            } else if !ks.starts_with(':') {
                                hdrs.append(ks, vs);
                            }
                        }
                        let code = st.ok_or_else(|| {
                            Error::Io(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "missing :status in HTTP/2 response",
                            ))
                        })?;
                        if !code.is_informational() {
                            status = Some(code);
                            resp_headers = hdrs;
                            got_final_headers = true;
                        }
                    } else {
                        for (k, v) in decoded {
                            if let (Ok(ks), Ok(vs)) = (String::from_utf8(k), String::from_utf8(v)) {
                                if !ks.starts_with(':') {
                                    resp_trailers.append(ks, vs);
                                }
                            }
                        }
                    }
                    if end_stream {
                        break;
                    }
                }
                FRAME_DATA if hdr.stream_id == sid => {
                    let end_stream = (hdr.flags & FLAG_END_STREAM) != 0;
                    let data = strip_data_padding(hdr.flags, &payload)?;
                    if resp_body.len().saturating_add(data.len()) > max_response_bytes {
                        return Err(Error::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "HTTP/2 response exceeded max_response_bytes",
                        )));
                    }
                    resp_body.extend_from_slice(data);

                    // Replenish connection + stream flow-control windows promptly.
                    let raw_len = payload.len() as u32;
                    self.conn_recv_unacked = self.conn_recv_unacked.saturating_add(raw_len);
                    stream_recv_unacked = stream_recv_unacked.saturating_add(raw_len);
                    let mut wbuf = Vec::new();
                    if self.conn_recv_unacked >= 32 * 1024 {
                        write_window_update(0, self.conn_recv_unacked, &mut wbuf);
                        self.conn_recv_unacked = 0;
                    }
                    if !end_stream && stream_recv_unacked >= 32 * 1024 {
                        write_window_update(sid, stream_recv_unacked, &mut wbuf);
                        stream_recv_unacked = 0;
                    }
                    if !wbuf.is_empty() {
                        self.stream.write_all(&wbuf, deadline).await?;
                    }
                    if end_stream {
                        break;
                    }
                }
                _ => {}
            }
        }

        let status = status.ok_or_else(|| {
            Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/2 response ended without headers",
            ))
        })?;
        Ok(ClientResponse::from_parts_with_trailers(
            status,
            resp_headers,
            resp_body,
            resp_trailers,
        ))
    }

    /// Converts this connected HTTP/2 session into a concurrently multiplexed [`H2MuxClient`]
    /// backed by a background non-blocking driver task.
    pub fn into_mux(self) -> H2MuxClient {
        H2MuxClient::from_conn(self)
    }

    /// Opens an RFC 8441 Extended `CONNECT` (`:protocol = websocket`) stream over this HTTP/2
    /// connection, returning `(stream_id, response_headers)` on `200 OK`.
    pub async fn open_extended_connect(
        &mut self,
        scheme: &str,
        authority: &str,
        path_and_query: &str,
        protocol: &str,
        headers: &HeaderMap,
        deadline: Instant,
    ) -> Result<(u32, StatusCode, HeaderMap)> {
        let sid = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.saturating_add(2);

        let hblock = self.encode_request_headers(
            &Method::Connect,
            scheme,
            authority,
            path_and_query,
            headers,
            None,
            "ferro-http/0.1",
            false,
            Some(protocol),
        );
        let mut wire = Vec::with_capacity(hblock.len() + 32);
        write_headers_block(sid, &hblock, false, self.peer_max_frame_size, &mut wire);
        self.stream.write_all(&wire, deadline).await?;

        loop {
            let (hdr, payload) = self.read_frame(deadline).await?;
            match hdr.frame_type {
                FRAME_SETTINGS if (hdr.flags & FLAG_ACK) == 0 => {
                    self.apply_peer_settings(&payload)?;
                    let mut ack = Vec::with_capacity(FRAME_HEADER_LEN);
                    write_settings_ack(&mut ack);
                    self.stream.write_all(&ack, deadline).await?;
                }
                FRAME_PING if (hdr.flags & FLAG_ACK) == 0 && payload.len() == 8 => {
                    let mut opaque = [0u8; 8];
                    opaque.copy_from_slice(&payload);
                    let mut ack = Vec::with_capacity(17);
                    write_ping_ack(&opaque, &mut ack);
                    self.stream.write_all(&ack, deadline).await?;
                }
                FRAME_HEADERS if hdr.stream_id == sid => {
                    let mut hbuf = strip_headers_padding_and_priority(hdr.flags, &payload)?;
                    let mut end_headers = (hdr.flags & FLAG_END_HEADERS) != 0;
                    while !end_headers {
                        let (ch, cp) = self.read_frame(deadline).await?;
                        if ch.frame_type != FRAME_CONTINUATION || ch.stream_id != sid {
                            return Err(Error::Io(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "expected HTTP/2 CONTINUATION frame",
                            )));
                        }
                        hbuf.extend_from_slice(&cp);
                        end_headers = (ch.flags & FLAG_END_HEADERS) != 0;
                    }
                    let decoded = self.decoder.decode(&hbuf, 64 * 1024, 256).map_err(|_| {
                        Error::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "HPACK decode failed",
                        ))
                    })?;
                    let mut st = None;
                    let mut hdrs = HeaderMap::new();
                    for (k, v) in decoded {
                        let ks = String::from_utf8(k).unwrap_or_default();
                        let vs = String::from_utf8(v).unwrap_or_default();
                        if ks == ":status" {
                            st = vs.parse::<u16>().ok().and_then(StatusCode::from_u16);
                        } else if !ks.starts_with(':') {
                            hdrs.append(ks, vs);
                        }
                    }
                    let code = st.ok_or_else(|| {
                        Error::Io(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "missing :status in Extended CONNECT response",
                        ))
                    })?;
                    return Ok((sid, code, hdrs));
                }
                FRAME_RST_STREAM if hdr.stream_id == sid => {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        "server reset Extended CONNECT stream",
                    )));
                }
                _ => {}
            }
        }
    }

    /// Writes raw payload bytes on an open HTTP/2 stream (used for RFC 8441 WebSocket tunnels).
    pub async fn send_stream_data(
        &mut self,
        sid: u32,
        data: &[u8],
        end_stream: bool,
        deadline: Instant,
    ) -> Result<()> {
        let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + data.len());
        write_data_frame(sid, data, end_stream, &mut frame);
        self.stream.write_all(&frame, deadline).await
    }

    /// Reads the next `DATA` payload chunk on an open HTTP/2 stream (`Ok(None)` on `END_STREAM`).
    pub async fn read_stream_data(
        &mut self,
        sid: u32,
        deadline: Instant,
    ) -> Result<Option<Vec<u8>>> {
        loop {
            let (hdr, payload) = self.read_frame(deadline).await?;
            match hdr.frame_type {
                FRAME_DATA if hdr.stream_id == sid => {
                    let end_stream = (hdr.flags & FLAG_END_STREAM) != 0;
                    let data = strip_data_padding(hdr.flags, &payload)?.to_vec();
                    let raw_len = payload.len() as u32;
                    if raw_len > 0 {
                        let mut wbuf = Vec::new();
                        write_window_update(0, raw_len, &mut wbuf);
                        if !end_stream {
                            write_window_update(sid, raw_len, &mut wbuf);
                        }
                        self.stream.write_all(&wbuf, deadline).await?;
                    }
                    if data.is_empty() && end_stream {
                        return Ok(None);
                    }
                    return Ok(Some(data));
                }
                FRAME_SETTINGS if (hdr.flags & FLAG_ACK) == 0 => {
                    self.apply_peer_settings(&payload)?;
                    let mut ack = Vec::with_capacity(FRAME_HEADER_LEN);
                    write_settings_ack(&mut ack);
                    self.stream.write_all(&ack, deadline).await?;
                }
                FRAME_PING if (hdr.flags & FLAG_ACK) == 0 && payload.len() == 8 => {
                    let mut opaque = [0u8; 8];
                    opaque.copy_from_slice(&payload);
                    let mut ack = Vec::with_capacity(17);
                    write_ping_ack(&opaque, &mut ack);
                    self.stream.write_all(&ack, deadline).await?;
                }
                FRAME_RST_STREAM if hdr.stream_id == sid => return Ok(None),
                _ => {}
            }
        }
    }
}

fn strip_headers_padding_and_priority(flags: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let mut start = 0usize;
    let mut pad_len = 0usize;
    if (flags & FLAG_PADDED) != 0 {
        if payload.is_empty() {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated padded HEADERS frame",
            )));
        }
        pad_len = payload[0] as usize;
        start += 1;
    }
    if (flags & FLAG_PRIORITY) != 0 {
        start += 5;
    }
    if start + pad_len > payload.len() {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid HEADERS padding length",
        )));
    }
    Ok(payload[start..payload.len() - pad_len].to_vec())
}

fn strip_data_padding(flags: u8, payload: &[u8]) -> Result<&[u8]> {
    if (flags & FLAG_PADDED) == 0 {
        return Ok(payload);
    }
    if payload.is_empty() {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated padded DATA frame",
        )));
    }
    let pad = payload[0] as usize;
    if 1 + pad > payload.len() {
        return Err(Error::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DATA padding length",
        )));
    }
    Ok(&payload[1..payload.len() - pad])
}

// ---------------------------------------------------------------------------
// Concurrently multiplexed HTTP/2 client (`H2MuxClient` + `H2StreamHandle`)
// ---------------------------------------------------------------------------

enum H2StreamEvent {
    Opened(u32),
    Headers {
        status: StatusCode,
        headers: HeaderMap,
        end_stream: bool,
    },
    Data(Vec<u8>),
    Trailers(HeaderMap),
    End,
    Error(String),
}

struct H2StreamInbox {
    events: VecDeque<H2StreamEvent>,
    waker: Option<Waker>,
    closed: bool,
}

impl H2StreamInbox {
    fn new() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            events: VecDeque::with_capacity(8),
            waker: None,
            closed: false,
        }))
    }

    fn push(&mut self, ev: H2StreamEvent) {
        self.events.push_back(ev);
        if let Some(w) = self.waker.take() {
            w.wake();
        }
    }

    fn close_with_error(&mut self, msg: &str) {
        if !self.closed {
            self.closed = true;
            self.events.push_back(H2StreamEvent::Error(msg.to_owned()));
            if let Some(w) = self.waker.take() {
                w.wake();
            }
        }
    }
}

struct H2OpenRequest {
    method: Method,
    scheme: String,
    authority: String,
    path_and_query: String,
    headers: HeaderMap,
    body: Vec<u8>,
    body_stream: Option<Box<dyn BodyStream>>,
    user_agent: String,
    auto_decompress: bool,
    inbox: Arc<Mutex<H2StreamInbox>>,
}

enum H2MuxCmd {
    OpenRequest(Box<H2OpenRequest>),
    WindowAck { sid: u32, bytes: u32 },
    CancelStream { sid: u32 },
}

struct H2MuxShared {
    cmd_tx: AsyncSender<H2MuxCmd>,
    alive: AtomicBool,
    goaway: AtomicBool,
    in_flight: AtomicUsize,
    max_concurrent_streams: AtomicU32,
    peer_enable_connect: AtomicBool,
}

/// Concurrently multiplexed RFC 9113 HTTP/2 client sharing a single TCP/TLS connection across
/// many simultaneous requests and streaming responses.
#[derive(Clone)]
pub struct H2MuxClient {
    shared: Arc<H2MuxShared>,
}

impl H2MuxClient {
    /// Performs the HTTP/2 connection handshake on `stream` and spawns its background multiplexer.
    pub async fn connect(stream: AsyncStream, deadline: Instant) -> Result<Self> {
        let conn = H2ClientConn::connect(stream, deadline).await?;
        Ok(Self::from_conn(conn))
    }

    pub(crate) fn from_conn(conn: H2ClientConn) -> Self {
        let (cmd_tx, cmd_rx) = async_channel::<H2MuxCmd>(256);
        let shared = Arc::new(H2MuxShared {
            cmd_tx,
            alive: AtomicBool::new(true),
            goaway: AtomicBool::new(conn.goaway_received),
            in_flight: AtomicUsize::new(0),
            max_concurrent_streams: AtomicU32::new(conn.peer_max_concurrent_streams.max(1)),
            peer_enable_connect: AtomicBool::new(conn.peer_enable_connect_protocol),
        });
        let driver = H2MuxDriver::new(conn, cmd_rx, Arc::clone(&shared));
        spawn(driver.run());
        Self { shared }
    }

    #[inline]
    pub fn is_reusable(&self) -> bool {
        self.shared.alive.load(Ordering::Acquire) && !self.shared.goaway.load(Ordering::Acquire)
    }

    #[inline]
    pub fn in_flight(&self) -> usize {
        self.shared.in_flight.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn has_capacity(&self) -> bool {
        self.is_reusable()
            && self.shared.in_flight.load(Ordering::Relaxed)
                < self.shared.max_concurrent_streams.load(Ordering::Relaxed) as usize
    }

    #[inline]
    pub fn peer_enable_connect_protocol(&self) -> bool {
        self.shared.peer_enable_connect.load(Ordering::Relaxed)
    }

    /// Opens a concurrent HTTP/2 request stream, returning once response headers arrive so body
    /// chunks and trailers can be streamed incrementally.
    #[allow(clippy::too_many_arguments)]
    pub async fn open_request(
        &self,
        method: Method,
        scheme: String,
        authority: String,
        path_and_query: String,
        headers: HeaderMap,
        body: Vec<u8>,
        body_stream: Option<Box<dyn BodyStream>>,
        user_agent: String,
        auto_decompress: bool,
        deadline: Instant,
    ) -> Result<H2StreamHandle> {
        if !self.is_reusable() {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 multiplexed connection is closed or draining",
            )));
        }
        let inbox = H2StreamInbox::new();
        let cmd = H2MuxCmd::OpenRequest(Box::new(H2OpenRequest {
            method,
            scheme,
            authority,
            path_and_query,
            headers,
            body,
            body_stream,
            user_agent,
            auto_decompress,
            inbox: Arc::clone(&inbox),
        }));
        self.shared.cmd_tx.send(cmd).await.map_err(|_| {
            Error::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 multiplexer driver stopped",
            ))
        })?;

        let mut sid = 0u32;
        loop {
            match recv_inbox_event(&inbox, deadline).await? {
                H2StreamEvent::Opened(id) => sid = id,
                H2StreamEvent::Headers {
                    status,
                    headers,
                    end_stream,
                } => {
                    return Ok(H2StreamHandle {
                        sid,
                        status,
                        headers,
                        trailers: HeaderMap::new(),
                        inbox,
                        shared: Arc::clone(&self.shared),
                        deadline,
                        unacked_bytes: 0,
                        finished: end_stream,
                    });
                }
                H2StreamEvent::Error(msg) => {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        msg,
                    )));
                }
                H2StreamEvent::End => {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "HTTP/2 stream ended before headers arrived",
                    )));
                }
                H2StreamEvent::Data(_) | H2StreamEvent::Trailers(_) => {}
            }
        }
    }

    /// Sends one multiplexed HTTP/2 request and collects the complete response body + trailers.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_request(
        &self,
        method: Method,
        scheme: String,
        authority: String,
        path_and_query: String,
        headers: HeaderMap,
        body: Vec<u8>,
        body_stream: Option<Box<dyn BodyStream>>,
        user_agent: String,
        auto_decompress: bool,
        max_response_bytes: usize,
        deadline: Instant,
    ) -> Result<ClientResponse> {
        let mut handle = self
            .open_request(
                method,
                scheme,
                authority,
                path_and_query,
                headers,
                body,
                body_stream,
                user_agent,
                auto_decompress,
                deadline,
            )
            .await?;
        let mut resp_body = Vec::new();
        while let Some(chunk) = handle.next_chunk().await? {
            if resp_body.len().saturating_add(chunk.len()) > max_response_bytes {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP/2 response exceeded max_response_bytes",
                )));
            }
            resp_body.extend_from_slice(&chunk);
        }
        let status = handle.status();
        let resp_headers = handle.headers().clone();
        let resp_trailers = handle.take_trailers();
        Ok(ClientResponse::from_parts_with_trailers(
            status,
            resp_headers,
            resp_body,
            resp_trailers,
        ))
    }
}

async fn recv_inbox_event(
    inbox: &Arc<Mutex<H2StreamInbox>>,
    deadline: Instant,
) -> Result<H2StreamEvent> {
    let mut timer = std::pin::pin!(sleep_until(deadline));
    std::future::poll_fn(|cx| {
        {
            let mut st = inbox.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ev) = st.events.pop_front() {
                return Poll::Ready(Ok(ev));
            }
            if st.closed {
                return Poll::Ready(Ok(H2StreamEvent::End));
            }
            st.waker = Some(cx.waker().clone());
        }
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(Error::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP/2 stream timed out",
            ))));
        }
        Poll::Pending
    })
    .await
}

/// Streaming handle for an individual multiplexed HTTP/2 response stream.
pub struct H2StreamHandle {
    sid: u32,
    status: StatusCode,
    headers: HeaderMap,
    trailers: HeaderMap,
    inbox: Arc<Mutex<H2StreamInbox>>,
    shared: Arc<H2MuxShared>,
    deadline: Instant,
    unacked_bytes: u32,
    finished: bool,
}

impl H2StreamHandle {
    #[inline]
    pub fn stream_id(&self) -> u32 {
        self.sid
    }

    #[inline]
    pub fn status(&self) -> StatusCode {
        self.status
    }

    #[inline]
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    #[inline]
    pub fn trailers(&self) -> &HeaderMap {
        &self.trailers
    }

    pub fn take_trailers(&mut self) -> HeaderMap {
        std::mem::take(&mut self.trailers)
    }

    /// Reads the next HTTP/2 `DATA` chunk (`Ok(None)` at `END_STREAM`, after capturing trailers).
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        if self.finished {
            return Ok(None);
        }
        loop {
            match recv_inbox_event(&self.inbox, self.deadline).await? {
                H2StreamEvent::Data(chunk) => {
                    self.unacked_bytes = self.unacked_bytes.saturating_add(chunk.len() as u32);
                    if self.unacked_bytes >= 32 * 1024 && self.sid != 0 {
                        let ack = self.unacked_bytes;
                        if self
                            .shared
                            .cmd_tx
                            .try_send(H2MuxCmd::WindowAck {
                                sid: self.sid,
                                bytes: ack,
                            })
                            .is_ok()
                        {
                            self.unacked_bytes = 0;
                        }
                    }
                    if !chunk.is_empty() {
                        return Ok(Some(chunk));
                    }
                }
                H2StreamEvent::Trailers(tr) => {
                    for (k, v) in tr.iter() {
                        self.trailers.append(k, v);
                    }
                }
                H2StreamEvent::End => {
                    self.finished = true;
                    return Ok(None);
                }
                H2StreamEvent::Error(msg) => {
                    self.finished = true;
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::ConnectionReset,
                        msg,
                    )));
                }
                H2StreamEvent::Opened(_) | H2StreamEvent::Headers { .. } => {}
            }
        }
    }
}

impl Drop for H2StreamHandle {
    fn drop(&mut self) {
        if !self.finished && self.sid != 0 {
            let _ = self
                .shared
                .cmd_tx
                .try_send(H2MuxCmd::CancelStream { sid: self.sid });
        }
    }
}

struct ActiveMuxStream {
    send_buf: Vec<u8>,
    send_pos: usize,
    body_stream: Option<Box<dyn BodyStream>>,
    send_window: i64,
    send_done: bool,
    got_final_headers: bool,
    inbox: Arc<Mutex<H2StreamInbox>>,
}

struct PendingHeaderBlock {
    sid: u32,
    end_stream: bool,
    buf: Vec<u8>,
}

struct H2MuxDriver {
    stream: AsyncStream,
    in_buf: Vec<u8>,
    in_pos: usize,
    out_buf: Vec<u8>,
    out_pos: usize,
    encoder: HpackEncoder,
    decoder: HpackDecoder,
    next_stream_id: u32,
    peer_max_frame_size: usize,
    peer_initial_window: i64,
    conn_send_window: i64,
    conn_recv_unacked: u32,
    goaway_received: bool,
    cmd_rx: AsyncReceiver<H2MuxCmd>,
    cmd_closed: bool,
    shared: Arc<H2MuxShared>,
    streams: HashMap<u32, ActiveMuxStream>,
    pending_headers: Option<PendingHeaderBlock>,
}

impl H2MuxDriver {
    fn new(conn: H2ClientConn, cmd_rx: AsyncReceiver<H2MuxCmd>, shared: Arc<H2MuxShared>) -> Self {
        Self {
            stream: conn.stream,
            in_buf: conn.buf,
            in_pos: conn.pos,
            out_buf: Vec::with_capacity(8192),
            out_pos: 0,
            encoder: conn.encoder,
            decoder: conn.decoder,
            next_stream_id: conn.next_stream_id,
            peer_max_frame_size: conn.peer_max_frame_size,
            peer_initial_window: conn.peer_initial_window,
            conn_send_window: conn.conn_send_window,
            conn_recv_unacked: conn.conn_recv_unacked,
            goaway_received: conn.goaway_received,
            cmd_rx,
            cmd_closed: false,
            shared,
            streams: HashMap::with_capacity(32),
            pending_headers: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn encode_req_headers(
        &mut self,
        method: &Method,
        scheme: &str,
        authority: &str,
        path_and_query: &str,
        headers: &HeaderMap,
        content_len: Option<usize>,
        user_agent: &str,
        auto_decompress: bool,
    ) -> Vec<u8> {
        let mut block = Vec::with_capacity(256);
        self.encoder.begin_block(&mut block);
        self.encoder
            .encode_lower_header(b":method", method.as_str().as_bytes(), &mut block);
        self.encoder
            .encode_lower_header(b":scheme", scheme.as_bytes(), &mut block);
        self.encoder
            .encode_lower_header(b":authority", authority.as_bytes(), &mut block);
        self.encoder
            .encode_lower_header(b":path", path_and_query.as_bytes(), &mut block);

        let mut has_ua = false;
        let mut has_ae = false;
        let mut has_cl = false;
        for (name, val) in headers.iter() {
            let lower = name.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "host"
                    | "connection"
                    | "keep-alive"
                    | "proxy-connection"
                    | "transfer-encoding"
                    | "upgrade"
            ) {
                continue;
            }
            if lower == "user-agent" {
                has_ua = true;
            } else if lower == "accept-encoding" {
                has_ae = true;
            } else if lower == "content-length" {
                has_cl = true;
            }
            self.encoder
                .encode_lower_header(lower.as_bytes(), val.as_bytes(), &mut block);
        }
        if !has_ua && !user_agent.is_empty() {
            self.encoder
                .encode_lower_header(b"user-agent", user_agent.as_bytes(), &mut block);
        }
        if auto_decompress && !has_ae {
            let encs: Vec<&str> = available_encodings()
                .iter()
                .map(|e| e.header_value())
                .collect();
            if !encs.is_empty() {
                let joined = encs.join(", ");
                self.encoder
                    .encode_lower_header(b"accept-encoding", joined.as_bytes(), &mut block);
            }
        }
        if !has_cl {
            if let Some(cl) = content_len {
                let s = cl.to_string();
                self.encoder
                    .encode_lower_header(b"content-length", s.as_bytes(), &mut block);
            }
        }
        block
    }

    fn apply_settings(&mut self, payload: &[u8]) -> Result<()> {
        if payload.len() % 6 != 0 {
            return Err(Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP/2 SETTINGS payload length",
            )));
        }
        for chunk in payload.chunks_exact(6) {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            match id {
                SETTINGS_HEADER_TABLE_SIZE => {
                    self.encoder.set_peer_max_table_size(val as usize);
                }
                SETTINGS_MAX_CONCURRENT_STREAMS => {
                    self.shared
                        .max_concurrent_streams
                        .store(val.max(1), Ordering::Relaxed);
                }
                SETTINGS_INITIAL_WINDOW_SIZE => {
                    let delta = (val as i64) - self.peer_initial_window;
                    self.peer_initial_window = val as i64;
                    for st in self.streams.values_mut() {
                        st.send_window = st.send_window.saturating_add(delta);
                    }
                }
                SETTINGS_MAX_FRAME_SIZE => {
                    let sz = val as usize;
                    if (DEFAULT_MAX_FRAME_SIZE..=MAX_ALLOWED_FRAME_SIZE).contains(&sz) {
                        self.peer_max_frame_size = sz;
                    }
                }
                SETTINGS_ENABLE_CONNECT_PROTOCOL => {
                    self.shared
                        .peer_enable_connect
                        .store(val == 1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn remove_stream(&mut self, sid: u32) -> Option<ActiveMuxStream> {
        let removed = self.streams.remove(&sid);
        if removed.is_some() {
            self.shared.in_flight.fetch_sub(1, Ordering::Relaxed);
        }
        removed
    }

    fn fail_all(&mut self, msg: &str) {
        self.shared.alive.store(false, Ordering::Release);
        for (_, st) in self.streams.drain() {
            self.shared.in_flight.fetch_sub(1, Ordering::Relaxed);
            st.inbox
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .close_with_error(msg);
        }
    }

    fn dispatch_header_block(&mut self, sid: u32, end_stream: bool, hbuf: &[u8]) -> Result<()> {
        let decoded = self.decoder.decode(hbuf, 64 * 1024, 256).map_err(|_| {
            Error::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/2 HPACK response decode failed",
            ))
        })?;

        let Some(st) = self.streams.get_mut(&sid) else {
            return Ok(());
        };
        if !st.got_final_headers {
            let mut status = None;
            let mut hdrs = HeaderMap::with_capacity(decoded.len());
            for (k, v) in decoded {
                let ks = String::from_utf8(k).map_err(|_| {
                    Error::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "non-UTF8 H2 header name",
                    ))
                })?;
                let vs = String::from_utf8(v).map_err(|_| {
                    Error::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "non-UTF8 H2 header value",
                    ))
                })?;
                if ks == ":status" {
                    status = vs.parse::<u16>().ok().and_then(StatusCode::from_u16);
                } else if !ks.starts_with(':') {
                    hdrs.append(ks, vs);
                }
            }
            let code = status.ok_or_else(|| {
                Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing :status in HTTP/2 response",
                ))
            })?;
            if !code.is_informational() {
                st.got_final_headers = true;
                let mut inbox = st.inbox.lock().unwrap_or_else(|e| e.into_inner());
                inbox.push(H2StreamEvent::Headers {
                    status: code,
                    headers: hdrs,
                    end_stream,
                });
                if end_stream {
                    inbox.closed = true;
                }
            }
        } else {
            let mut trailers = HeaderMap::with_capacity(decoded.len());
            for (k, v) in decoded {
                if let (Ok(ks), Ok(vs)) = (String::from_utf8(k), String::from_utf8(v)) {
                    if !ks.starts_with(':') {
                        trailers.append(ks, vs);
                    }
                }
            }
            let mut inbox = st.inbox.lock().unwrap_or_else(|e| e.into_inner());
            if !trailers.is_empty() {
                inbox.push(H2StreamEvent::Trailers(trailers));
            }
            if end_stream {
                inbox.closed = true;
                inbox.push(H2StreamEvent::End);
            }
        }
        if end_stream {
            self.remove_stream(sid);
        }
        Ok(())
    }

    fn process_in_frames(&mut self) -> Result<bool> {
        let mut progressed = false;
        loop {
            let avail = self.in_buf.len().saturating_sub(self.in_pos);
            if avail < FRAME_HEADER_LEN {
                break;
            }
            let hdr = FrameHeader::parse(&self.in_buf[self.in_pos..self.in_pos + FRAME_HEADER_LEN])
                .ok_or_else(|| {
                    Error::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "short H2 header",
                    ))
                })?;
            if hdr.length > CLIENT_H2_MAX_FRAME.max(DEFAULT_MAX_FRAME_SIZE) * 4 {
                return Err(Error::Io(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP/2 frame exceeded client max_frame_size",
                )));
            }
            if avail < FRAME_HEADER_LEN + hdr.length {
                break;
            }
            let payload_start = self.in_pos + FRAME_HEADER_LEN;
            let payload_end = payload_start + hdr.length;
            let payload = self.in_buf[payload_start..payload_end].to_vec();
            self.in_pos = payload_end;
            progressed = true;

            if let Some(mut pending) = self.pending_headers.take() {
                if hdr.frame_type != FRAME_CONTINUATION || hdr.stream_id != pending.sid {
                    return Err(Error::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected HTTP/2 CONTINUATION frame",
                    )));
                }
                pending.buf.extend_from_slice(&payload);
                if (hdr.flags & FLAG_END_HEADERS) != 0 {
                    self.dispatch_header_block(pending.sid, pending.end_stream, &pending.buf)?;
                } else {
                    self.pending_headers = Some(pending);
                }
                continue;
            }

            match hdr.frame_type {
                FRAME_SETTINGS => {
                    if (hdr.flags & FLAG_ACK) == 0 {
                        self.apply_settings(&payload)?;
                        write_settings_ack(&mut self.out_buf);
                    }
                }
                FRAME_PING => {
                    if (hdr.flags & FLAG_ACK) == 0 && payload.len() == 8 {
                        let mut opaque = [0u8; 8];
                        opaque.copy_from_slice(&payload);
                        write_ping_ack(&opaque, &mut self.out_buf);
                    }
                }
                FRAME_WINDOW_UPDATE if payload.len() == 4 => {
                    let inc = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                        & 0x7FFF_FFFF;
                    if hdr.stream_id == 0 {
                        self.conn_send_window = self.conn_send_window.saturating_add(inc as i64);
                    } else if let Some(st) = self.streams.get_mut(&hdr.stream_id) {
                        st.send_window = st.send_window.saturating_add(inc as i64);
                    }
                }
                FRAME_GOAWAY => {
                    self.goaway_received = true;
                    self.shared.goaway.store(true, Ordering::Release);
                    let last_sid = if payload.len() >= 4 {
                        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])
                            & 0x7FFF_FFFF
                    } else {
                        0
                    };
                    let dead: Vec<u32> = self
                        .streams
                        .keys()
                        .copied()
                        .filter(|&id| id > last_sid)
                        .collect();
                    for id in dead {
                        if let Some(st) = self.remove_stream(id) {
                            st.inbox
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .close_with_error("HTTP/2 server sent GOAWAY");
                        }
                    }
                }
                FRAME_RST_STREAM => {
                    if let Some(st) = self.remove_stream(hdr.stream_id) {
                        st.inbox
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .close_with_error("HTTP/2 server reset response stream");
                    }
                }
                FRAME_HEADERS => {
                    let end_stream = (hdr.flags & FLAG_END_STREAM) != 0;
                    let hbuf = strip_headers_padding_and_priority(hdr.flags, &payload)?;
                    if (hdr.flags & FLAG_END_HEADERS) != 0 {
                        self.dispatch_header_block(hdr.stream_id, end_stream, &hbuf)?;
                    } else {
                        self.pending_headers = Some(PendingHeaderBlock {
                            sid: hdr.stream_id,
                            end_stream,
                            buf: hbuf,
                        });
                    }
                }
                FRAME_DATA => {
                    let end_stream = (hdr.flags & FLAG_END_STREAM) != 0;
                    let data = strip_data_padding(hdr.flags, &payload)?.to_vec();
                    let raw_len = payload.len() as u32;
                    if raw_len > 0 {
                        self.conn_recv_unacked = self.conn_recv_unacked.saturating_add(raw_len);
                        if self.conn_recv_unacked >= 32 * 1024 {
                            write_window_update(0, self.conn_recv_unacked, &mut self.out_buf);
                            self.conn_recv_unacked = 0;
                        }
                    }
                    if let Some(st) = self.streams.get_mut(&hdr.stream_id) {
                        let mut inbox = st.inbox.lock().unwrap_or_else(|e| e.into_inner());
                        if !data.is_empty() {
                            inbox.push(H2StreamEvent::Data(data));
                        }
                        if end_stream {
                            inbox.closed = true;
                            inbox.push(H2StreamEvent::End);
                        }
                    }
                    if end_stream {
                        self.remove_stream(hdr.stream_id);
                    }
                }
                _ => {}
            }
        }

        if self.in_pos == self.in_buf.len() {
            self.in_buf.clear();
            self.in_pos = 0;
        } else if self.in_pos >= 16 * 1024 {
            self.in_buf.drain(..self.in_pos);
            self.in_pos = 0;
        }
        Ok(progressed)
    }

    async fn run(mut self) {
        let mut tmp = [0u8; 32 * 1024];
        std::future::poll_fn(|cx| {
            let far_deadline = Instant::now() + Duration::from_secs(3600);
            loop {
                let mut progressed = false;

                // 1. Drain commands from concurrent callers.
                if !self.cmd_closed {
                    loop {
                        match self.cmd_rx.poll_recv(cx) {
                            Poll::Ready(Some(cmd)) => {
                                progressed = true;
                                match cmd {
                                    H2MuxCmd::OpenRequest(req) => {
                                        let H2OpenRequest {
                                            method,
                                            scheme,
                                            authority,
                                            path_and_query,
                                            headers,
                                            body,
                                            body_stream,
                                            user_agent,
                                            auto_decompress,
                                            inbox,
                                        } = *req;
                                        if self.goaway_received
                                            || self.next_stream_id >= 0x7FFF_0000
                                        {
                                            inbox
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .close_with_error("HTTP/2 connection draining");
                                            continue;
                                        }
                                        let sid = self.next_stream_id;
                                        self.next_stream_id = sid.saturating_add(2);
                                        let has_stream = body_stream.is_some();
                                        let end_headers_stream = !has_stream && body.is_empty();
                                        let cl = if has_stream || body.is_empty() {
                                            None
                                        } else {
                                            Some(body.len())
                                        };
                                        let hblock = self.encode_req_headers(
                                            &method,
                                            &scheme,
                                            &authority,
                                            &path_and_query,
                                            &headers,
                                            cl,
                                            &user_agent,
                                            auto_decompress,
                                        );
                                        write_headers_block(
                                            sid,
                                            &hblock,
                                            end_headers_stream,
                                            self.peer_max_frame_size,
                                            &mut self.out_buf,
                                        );
                                        inbox
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .push(H2StreamEvent::Opened(sid));
                                        self.shared.in_flight.fetch_add(1, Ordering::Relaxed);
                                        self.streams.insert(
                                            sid,
                                            ActiveMuxStream {
                                                send_buf: body,
                                                send_pos: 0,
                                                body_stream,
                                                send_window: self.peer_initial_window,
                                                send_done: end_headers_stream,
                                                got_final_headers: false,
                                                inbox,
                                            },
                                        );
                                    }
                                    H2MuxCmd::WindowAck { sid, bytes } => {
                                        if bytes > 0 && self.streams.contains_key(&sid) {
                                            write_window_update(sid, bytes, &mut self.out_buf);
                                        }
                                    }
                                    H2MuxCmd::CancelStream { sid } => {
                                        if self.remove_stream(sid).is_some() {
                                            write_rst_stream(sid, ERR_CANCEL, &mut self.out_buf);
                                        }
                                    }
                                }
                            }
                            Poll::Ready(None) => {
                                self.cmd_closed = true;
                                break;
                            }
                            Poll::Pending => break,
                        }
                    }
                }

                // 2. Pump outbound request DATA frames across all active streams.
                if self.out_buf.len().saturating_sub(self.out_pos) < 256 * 1024 {
                    let sids: Vec<u32> = self
                        .streams
                        .iter()
                        .filter(|(_, s)| !s.send_done)
                        .map(|(&id, _)| id)
                        .collect();
                    let max_frame = self.peer_max_frame_size.max(DEFAULT_MAX_FRAME_SIZE);
                    for sid in sids {
                        let Some(st) = self.streams.get_mut(&sid) else {
                            continue;
                        };
                        loop {
                            if st.send_pos < st.send_buf.len() {
                                if self.conn_send_window <= 0 || st.send_window <= 0 {
                                    break;
                                }
                                let rem = st.send_buf.len() - st.send_pos;
                                let avail = self
                                    .conn_send_window
                                    .min(st.send_window)
                                    .min(max_frame as i64)
                                    as usize;
                                let take = rem.min(avail);
                                let is_last = st.body_stream.is_none()
                                    && st.send_pos + take == st.send_buf.len();
                                write_data_frame(
                                    sid,
                                    &st.send_buf[st.send_pos..st.send_pos + take],
                                    is_last,
                                    &mut self.out_buf,
                                );
                                st.send_pos += take;
                                self.conn_send_window -= take as i64;
                                st.send_window -= take as i64;
                                progressed = true;
                                if st.send_pos == st.send_buf.len() {
                                    st.send_buf.clear();
                                    st.send_pos = 0;
                                    if is_last {
                                        st.send_done = true;
                                        break;
                                    }
                                }
                                if self.out_buf.len().saturating_sub(self.out_pos) >= 256 * 1024 {
                                    break;
                                }
                                continue;
                            }
                            if let Some(ref mut bs) = st.body_stream {
                                match bs.poll_chunk(cx.waker()) {
                                    StreamPoll::Ready(chunk) => {
                                        if !chunk.is_empty() {
                                            st.send_buf = chunk;
                                            st.send_pos = 0;
                                            progressed = true;
                                            continue;
                                        }
                                    }
                                    StreamPoll::Done => {
                                        let trailers = bs.trailers();
                                        st.body_stream = None;
                                        if let Some(tr) = trailers.filter(|t| !t.is_empty()) {
                                            let mut tb = Vec::with_capacity(64);
                                            self.encoder.begin_block(&mut tb);
                                            for (k, v) in tr.iter() {
                                                let lower = k.to_ascii_lowercase();
                                                self.encoder.encode_lower_header(
                                                    lower.as_bytes(),
                                                    v.as_bytes(),
                                                    &mut tb,
                                                );
                                            }
                                            write_headers_block(
                                                sid,
                                                &tb,
                                                true,
                                                self.peer_max_frame_size,
                                                &mut self.out_buf,
                                            );
                                        } else {
                                            write_data_frame(sid, &[], true, &mut self.out_buf);
                                        }
                                        st.send_done = true;
                                        progressed = true;
                                        break;
                                    }
                                    StreamPoll::Pending => break,
                                }
                            } else {
                                write_data_frame(sid, &[], true, &mut self.out_buf);
                                st.send_done = true;
                                progressed = true;
                                break;
                            }
                        }
                    }
                }

                // 3. Flush queued outbound frames to the non-blocking socket/TLS stream.
                while self.out_pos < self.out_buf.len() {
                    match self
                        .stream
                        .poll_write(cx, &self.out_buf[self.out_pos..], far_deadline)
                    {
                        Poll::Ready(Ok(0)) => {
                            self.fail_all("HTTP/2 socket write returned 0");
                            return Poll::Ready(());
                        }
                        Poll::Ready(Ok(n)) => {
                            self.out_pos += n;
                            progressed = true;
                        }
                        Poll::Ready(Err(e)) => {
                            self.fail_all(&format!("HTTP/2 write failed: {e}"));
                            return Poll::Ready(());
                        }
                        Poll::Pending => break,
                    }
                }
                if self.out_pos == self.out_buf.len() {
                    self.out_buf.clear();
                    self.out_pos = 0;
                    if let Poll::Ready(Err(e)) = self.stream.poll_flush(cx, far_deadline) {
                        self.fail_all(&format!("HTTP/2 flush failed: {e}"));
                        return Poll::Ready(());
                    }
                } else if self.out_pos >= 32 * 1024 {
                    self.out_buf.drain(..self.out_pos);
                    self.out_pos = 0;
                }

                // 4. Read and dispatch inbound HTTP/2 frames.
                loop {
                    match self.stream.poll_read(cx, &mut tmp, far_deadline) {
                        Poll::Ready(Ok(0)) => {
                            self.fail_all("HTTP/2 peer closed connection");
                            return Poll::Ready(());
                        }
                        Poll::Ready(Ok(n)) => {
                            self.in_buf.extend_from_slice(&tmp[..n]);
                            progressed = true;
                            if let Err(e) = self.process_in_frames() {
                                self.fail_all(&format!("HTTP/2 protocol error: {e}"));
                                return Poll::Ready(());
                            }
                        }
                        Poll::Ready(Err(e)) => {
                            self.fail_all(&format!("HTTP/2 read failed: {e}"));
                            return Poll::Ready(());
                        }
                        Poll::Pending => break,
                    }
                }

                // Exit cleanly once callers drop all handles and active streams finish (or GOAWAY drained).
                if (self.cmd_closed || self.goaway_received)
                    && self.streams.is_empty()
                    && self.out_pos == self.out_buf.len()
                {
                    self.shared.alive.store(false, Ordering::Release);
                    return Poll::Ready(());
                }

                if !progressed {
                    return Poll::Pending;
                }
            }
        })
        .await;
    }
}
