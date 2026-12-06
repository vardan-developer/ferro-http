use std::task::{Context, Poll};
use std::time::Instant;

use crate::client::reactor::AsyncSocket;
use crate::error::{Error, Result};
use crate::tls::{TlsClientConfig, TlsClientSession, TlsReadResult};

/// Non-blocking TLS client stream driven over [`AsyncSocket`] using OpenSSL 3 memory BIOs.
pub struct AsyncTlsStream {
    sock: AsyncSocket,
    tls: TlsClientSession,
    plain_buf: Vec<u8>,
    plain_pos: usize,
    wire_out: Vec<u8>,
    wire_pos: usize,
    eof: bool,
}

impl AsyncTlsStream {
    pub(crate) async fn connect(
        sock: AsyncSocket,
        config: &TlsClientConfig,
        deadline: Instant,
    ) -> Result<Self> {
        let mut tls = TlsClientSession::new(config)?;
        let mut wire_out = Vec::with_capacity(4096);
        let mut read_buf = [0u8; 8192];

        // Kick off TLS ClientHello before waiting for server flight.
        let mut done = tls.step_handshake(&[], &mut wire_out).map_err(Error::Tls)?;
        if !wire_out.is_empty() {
            sock.write_all(&wire_out, deadline).await?;
            wire_out.clear();
        }

        while !done {
            let n = sock.read(&mut read_buf, deadline).await?;
            if n == 0 {
                return Err(Error::Tls(
                    "peer closed connection during TLS handshake".into(),
                ));
            }
            done = tls
                .step_handshake(&read_buf[..n], &mut wire_out)
                .map_err(Error::Tls)?;
            if !wire_out.is_empty() {
                sock.write_all(&wire_out, deadline).await?;
                wire_out.clear();
            }
        }

        Ok(Self {
            sock,
            tls,
            plain_buf: Vec::new(),
            plain_pos: 0,
            wire_out,
            wire_pos: 0,
            eof: false,
        })
    }

    fn flush_pending_wire(&mut self, cx: &mut Context<'_>, deadline: Instant) -> Poll<Result<()>> {
        while self.wire_pos < self.wire_out.len() {
            match self
                .sock
                .poll_write(cx, &self.wire_out[self.wire_pos..], deadline)
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "write returned 0 bytes",
                    ))));
                }
                Poll::Ready(Ok(n)) => self.wire_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(Error::Io(e))),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.wire_out.clear();
        self.wire_pos = 0;
        Poll::Ready(Ok(()))
    }

    pub fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut [u8],
        deadline: Instant,
    ) -> Poll<Result<usize>> {
        match self.flush_pending_wire(cx, deadline) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if self.plain_pos < self.plain_buf.len() {
            let avail = &self.plain_buf[self.plain_pos..];
            let n = avail.len().min(dst.len());
            dst[..n].copy_from_slice(&avail[..n]);
            self.plain_pos += n;
            if self.plain_pos == self.plain_buf.len() {
                self.plain_buf.clear();
                self.plain_pos = 0;
            }
            return Poll::Ready(Ok(n));
        }
        if self.eof {
            return Poll::Ready(Ok(0));
        }

        let mut cipher = [0u8; 8192];
        loop {
            let n = match self.sock.poll_read(cx, &mut cipher, deadline) {
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(Error::Io(e))),
                Poll::Pending => return Poll::Pending,
            };
            if n == 0 {
                self.eof = true;
                return Poll::Ready(Ok(0));
            }
            let status =
                match self
                    .tls
                    .feed_encrypted(&cipher[..n], &mut self.plain_buf, &mut self.wire_out)
                {
                    Ok(s) => s,
                    Err(e) => return Poll::Ready(Err(Error::Tls(e))),
                };
            if status == TlsReadResult::PeerCloseNotify {
                self.eof = true;
            }
            if !self.wire_out.is_empty() {
                match self.flush_pending_wire(cx, deadline) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            if self.plain_pos < self.plain_buf.len() {
                let avail = &self.plain_buf[self.plain_pos..];
                let copy_n = avail.len().min(dst.len());
                dst[..copy_n].copy_from_slice(&avail[..copy_n]);
                self.plain_pos += copy_n;
                if self.plain_pos == self.plain_buf.len() {
                    self.plain_buf.clear();
                    self.plain_pos = 0;
                }
                return Poll::Ready(Ok(copy_n));
            }
            if self.eof {
                return Poll::Ready(Ok(0));
            }
        }
    }

    pub fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
        deadline: Instant,
    ) -> Poll<Result<usize>> {
        match self.flush_pending_wire(cx, deadline) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = data.len().min(16 * 1024);
        self.wire_out.clear();
        self.wire_pos = 0;
        if let Err(e) = self.tls.encrypt(&data[..take], &mut self.wire_out) {
            return Poll::Ready(Err(Error::Tls(e)));
        }
        // Best-effort flush immediately; bytes are already accepted into `wire_out`.
        if let Poll::Ready(Err(e)) = self.flush_pending_wire(cx, deadline) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
    }

    pub fn poll_flush(&mut self, cx: &mut Context<'_>, deadline: Instant) -> Poll<Result<()>> {
        self.flush_pending_wire(cx, deadline)
    }

    pub fn stapled_ocsp_response(&self) -> Option<Vec<u8>> {
        self.tls.stapled_ocsp_response()
    }

    pub async fn read(&mut self, dst: &mut [u8], deadline: Instant) -> Result<usize> {
        if self.wire_pos < self.wire_out.len() {
            let rem = self.wire_out[self.wire_pos..].to_vec();
            self.sock.write_all(&rem, deadline).await?;
            self.wire_out.clear();
            self.wire_pos = 0;
        }
        if self.plain_pos < self.plain_buf.len() {
            let avail = &self.plain_buf[self.plain_pos..];
            let n = avail.len().min(dst.len());
            dst[..n].copy_from_slice(&avail[..n]);
            self.plain_pos += n;
            if self.plain_pos == self.plain_buf.len() {
                self.plain_buf.clear();
                self.plain_pos = 0;
            }
            return Ok(n);
        }
        if self.eof {
            return Ok(0);
        }

        let mut cipher = [0u8; 8192];
        loop {
            let n = self.sock.read(&mut cipher, deadline).await?;
            if n == 0 {
                self.eof = true;
                return Ok(0);
            }
            self.wire_out.clear();
            self.wire_pos = 0;
            let status = self
                .tls
                .feed_encrypted(&cipher[..n], &mut self.plain_buf, &mut self.wire_out)
                .map_err(Error::Tls)?;
            if !self.wire_out.is_empty() {
                self.sock.write_all(&self.wire_out, deadline).await?;
                self.wire_out.clear();
            }
            if status == TlsReadResult::PeerCloseNotify {
                self.eof = true;
            }
            if self.plain_pos < self.plain_buf.len() {
                let avail = &self.plain_buf[self.plain_pos..];
                let copy_n = avail.len().min(dst.len());
                dst[..copy_n].copy_from_slice(&avail[..copy_n]);
                self.plain_pos += copy_n;
                if self.plain_pos == self.plain_buf.len() {
                    self.plain_buf.clear();
                    self.plain_pos = 0;
                }
                return Ok(copy_n);
            }
            if self.eof {
                return Ok(0);
            }
        }
    }

    pub async fn write_all(&mut self, data: &[u8], deadline: Instant) -> Result<()> {
        if self.wire_pos < self.wire_out.len() {
            let rem = self.wire_out[self.wire_pos..].to_vec();
            self.sock.write_all(&rem, deadline).await?;
            self.wire_out.clear();
            self.wire_pos = 0;
        }
        if data.is_empty() {
            return Ok(());
        }
        self.wire_out.clear();
        self.tls
            .encrypt(data, &mut self.wire_out)
            .map_err(Error::Tls)?;
        self.sock.write_all(&self.wire_out, deadline).await?;
        self.wire_out.clear();
        Ok(())
    }

    #[allow(dead_code)]
    pub async fn shutdown(&mut self, deadline: Instant) {
        self.wire_out.clear();
        self.wire_pos = 0;
        self.tls.shutdown_notify(&mut self.wire_out);
        if !self.wire_out.is_empty() {
            let _ = self.sock.write_all(&self.wire_out, deadline).await;
            self.wire_out.clear();
        }
    }

    pub fn is_probably_alive(&self) -> bool {
        // TLS 1.3 servers may send post-handshake NewSessionTicket records on idle sockets.
        !self.eof && self.plain_pos == self.plain_buf.len() && self.sock.is_probably_alive(true)
    }
}

pub enum AsyncStream {
    Plain(AsyncSocket),
    Tls(Box<AsyncTlsStream>),
}

impl AsyncStream {
    pub fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        dst: &mut [u8],
        deadline: Instant,
    ) -> Poll<Result<usize>> {
        match self {
            Self::Plain(s) => s.poll_read(cx, dst, deadline).map_err(Error::Io),
            Self::Tls(s) => s.poll_read(cx, dst, deadline),
        }
    }

    pub fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
        deadline: Instant,
    ) -> Poll<Result<usize>> {
        match self {
            Self::Plain(s) => s.poll_write(cx, data, deadline).map_err(Error::Io),
            Self::Tls(s) => s.poll_write(cx, data, deadline),
        }
    }

    pub fn poll_flush(&mut self, cx: &mut Context<'_>, deadline: Instant) -> Poll<Result<()>> {
        match self {
            Self::Plain(_) => Poll::Ready(Ok(())),
            Self::Tls(s) => s.poll_flush(cx, deadline),
        }
    }

    pub fn stapled_ocsp_response(&self) -> Option<Vec<u8>> {
        match self {
            Self::Plain(_) => None,
            Self::Tls(s) => s.stapled_ocsp_response(),
        }
    }

    pub async fn read(&mut self, dst: &mut [u8], deadline: Instant) -> Result<usize> {
        match self {
            Self::Plain(s) => Ok(s.read(dst, deadline).await?),
            Self::Tls(s) => s.read(dst, deadline).await,
        }
    }

    pub async fn write_all(&mut self, data: &[u8], deadline: Instant) -> Result<()> {
        match self {
            Self::Plain(s) => Ok(s.write_all(data, deadline).await?),
            Self::Tls(s) => s.write_all(data, deadline).await,
        }
    }

    pub fn is_probably_alive(&self) -> bool {
        match self {
            Self::Plain(s) => s.is_probably_alive(false),
            Self::Tls(s) => s.is_probably_alive(),
        }
    }
}
