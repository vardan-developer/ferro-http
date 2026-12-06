#[cfg(any(target_os = "linux", target_os = "macos"))]
mod imp {
    use std::collections::HashMap;
    use std::future::Future;
    use std::io;
    use std::net::SocketAddr;
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};
    use std::path::Path;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::task::{Context, Poll, Waker};
    use std::thread;
    use std::time::{Duration, Instant};

    #[cfg(target_os = "linux")]
    use crate::platform::epoll::Epoll;
    #[cfg(target_os = "macos")]
    use crate::platform::kqueue::{kevent, Kqueue, EVFILT_READ, EVFILT_WRITE};
    #[cfg(target_os = "linux")]
    use crate::platform::sys::{
        epoll_event, EPOLLERR, EPOLLET, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP,
    };
    use crate::platform::sys::{
        connect_tcp_nonblocking, connect_unix_nonblocking, get_so_error, last_os_error, read, recv,
        send, EAGAIN, EINTR, MSG_DONTWAIT, MSG_NOSIGNAL, MSG_PEEK,
    };

    const DEADLINE_SWEEP_INTERVAL: Duration = Duration::from_millis(50);

    struct SlotWaiters {
        read: Option<(Waker, Instant)>,
        write: Option<(Waker, Instant)>,
    }

    struct SocketSlot {
        read_ready: AtomicBool,
        write_ready: AtomicBool,
        waiters: Mutex<SlotWaiters>,
    }

    impl SocketSlot {
        fn new() -> Self {
            Self {
                read_ready: AtomicBool::new(false),
                write_ready: AtomicBool::new(false),
                waiters: Mutex::new(SlotWaiters {
                    read: None,
                    write: None,
                }),
            }
        }

        fn wake_read(&self) {
            self.read_ready.store(true, Ordering::SeqCst);
            let waker = self
                .waiters
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .read
                .take()
                .map(|(w, _)| w);
            if let Some(w) = waker {
                w.wake();
            }
        }

        fn wake_write(&self) {
            self.write_ready.store(true, Ordering::SeqCst);
            let waker = self
                .waiters
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .write
                .take()
                .map(|(w, _)| w);
            if let Some(w) = waker {
                w.wake();
            }
        }

        fn wake_if_expired(&self, now: Instant) {
            let (rw, ww) = {
                let mut g = self.waiters.lock().unwrap_or_else(|e| e.into_inner());
                let rw = if g.read.as_ref().is_some_and(|(_, dl)| now >= *dl) {
                    g.read.take().map(|(w, _)| w)
                } else {
                    None
                };
                let ww = if g.write.as_ref().is_some_and(|(_, dl)| now >= *dl) {
                    g.write.take().map(|(w, _)| w)
                } else {
                    None
                };
                (rw, ww)
            };
            if let Some(w) = rw {
                w.wake();
            }
            if let Some(w) = ww {
                w.wake();
            }
        }
    }

    struct ClientReactor {
        #[cfg(target_os = "linux")]
        poller: Epoll,
        #[cfg(target_os = "macos")]
        poller: Kqueue,
        slots: Mutex<HashMap<u64, Arc<SocketSlot>>>,
        next_token: AtomicU64,
    }

    impl ClientReactor {
        fn global() -> io::Result<&'static Arc<Self>> {
            static POOL: OnceLock<io::Result<Vec<Arc<ClientReactor>>>> = OnceLock::new();
            static NEXT_SHARD: AtomicU64 = AtomicU64::new(0);
            match POOL.get_or_init(Self::spawn_pool) {
                Ok(shards) => {
                    let idx = (NEXT_SHARD.fetch_add(1, Ordering::Relaxed) as usize) % shards.len();
                    Ok(&shards[idx])
                }
                Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
            }
        }

        fn spawn_pool() -> io::Result<Vec<Arc<Self>>> {
            let count = thread::available_parallelism()
                .map(|n| n.get() / 2)
                .unwrap_or(1)
                .clamp(1, 8);
            let mut shards = Vec::with_capacity(count);
            for idx in 0..count {
                shards.push(Self::spawn(idx)?);
            }
            Ok(shards)
        }

        fn spawn(shard_idx: usize) -> io::Result<Arc<Self>> {
            #[cfg(target_os = "linux")]
            let poller = Epoll::new()?;
            #[cfg(target_os = "macos")]
            let poller = Kqueue::new()?;

            let reactor = Arc::new(Self {
                poller,
                slots: Mutex::new(HashMap::with_capacity(256)),
                next_token: AtomicU64::new(1),
            });

            let bg = Arc::clone(&reactor);
            thread::Builder::new()
                .name(format!("ferro-client-io-{shard_idx}"))
                .spawn(move || bg.run_loop())?;

            Ok(reactor)
        }

        fn register(&self, fd: RawFd) -> io::Result<(u64, Arc<SocketSlot>)> {
            let token = self.next_token.fetch_add(1, Ordering::Relaxed);
            let slot = Arc::new(SocketSlot::new());
            {
                let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
                map.insert(token, Arc::clone(&slot));
            }
            #[cfg(target_os = "linux")]
            let res = self
                .poller
                .add(fd, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET, token);
            #[cfg(target_os = "macos")]
            let res = self.poller.add_rw(fd, token, true);

            if let Err(e) = res {
                let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(&token);
                return Err(e);
            }
            Ok((token, slot))
        }

        fn unregister(&self, fd: RawFd, token: u64) {
            {
                let mut map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
                map.remove(&token);
            }
            #[cfg(target_os = "linux")]
            {
                let _ = self.poller.delete(fd);
            }
            #[cfg(target_os = "macos")]
            {
                self.poller.delete_fd(fd);
            }
        }

        fn sweep_expired(&self, now: Instant) {
            let active: Vec<Arc<SocketSlot>> = {
                let map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
                map.values().cloned().collect()
            };
            for slot in active {
                slot.wake_if_expired(now);
            }
        }

        #[cfg(target_os = "linux")]
        fn run_loop(&self) {
            let mut events = [epoll_event { events: 0, data: 0 }; 256];
            let mut batch: Vec<(Arc<SocketSlot>, u32)> = Vec::with_capacity(256);
            let mut last_sweep = Instant::now();
            while let Ok(n) = self.poller.wait(&mut events, 50) {
                if n > 0 {
                    batch.clear();
                    {
                        let map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
                        for ev in &events[..n] {
                            let token = ev.data;
                            if let Some(slot) = map.get(&token) {
                                batch.push((Arc::clone(slot), ev.events));
                            }
                        }
                    }
                    for (slot, mask) in batch.drain(..) {
                        if (mask & (EPOLLIN | EPOLLRDHUP | EPOLLERR | EPOLLHUP)) != 0 {
                            slot.wake_read();
                        }
                        if (mask & (EPOLLOUT | EPOLLERR | EPOLLHUP)) != 0 {
                            slot.wake_write();
                        }
                    }
                }
                let now = Instant::now();
                if now.duration_since(last_sweep) >= DEADLINE_SWEEP_INTERVAL {
                    last_sweep = now;
                    self.sweep_expired(now);
                }
            }
        }

        #[cfg(target_os = "macos")]
        fn run_loop(&self) {
            let mut events = [kevent::zeroed(); 256];
            let mut batch: Vec<(Arc<SocketSlot>, i16)> = Vec::with_capacity(256);
            let mut last_sweep = Instant::now();
            while let Ok(n) = self.poller.wait(&mut events, 50) {
                if n > 0 {
                    batch.clear();
                    {
                        let map = self.slots.lock().unwrap_or_else(|e| e.into_inner());
                        for ev in &events[..n] {
                            let tok = ev.token();
                            if let Some(slot) = map.get(&tok) {
                                batch.push((Arc::clone(slot), ev.filter));
                            }
                        }
                    }
                    for (slot, filter) in batch.drain(..) {
                        if filter == EVFILT_READ {
                            slot.wake_read();
                        } else if filter == EVFILT_WRITE {
                            slot.wake_write();
                        } else {
                            slot.wake_read();
                            slot.wake_write();
                        }
                    }
                }
                let now = Instant::now();
                if now.duration_since(last_sweep) >= DEADLINE_SWEEP_INTERVAL {
                    last_sweep = now;
                    self.sweep_expired(now);
                }
            }
        }
    }

    /// Reactor-driven non-blocking TCP or Unix domain socket for outbound async I/O.
    pub struct AsyncSocket {
        fd: OwnedFd,
        token: u64,
        slot: Arc<SocketSlot>,
        reactor: Arc<ClientReactor>,
    }

    impl AsyncSocket {
        pub async fn connect_tcp(addr: SocketAddr, deadline: Instant) -> io::Result<Self> {
            let (fd, connected) = connect_tcp_nonblocking(addr)?;
            Self::finish_connect(fd, connected, deadline).await
        }

        pub async fn connect_unix(path: &Path, deadline: Instant) -> io::Result<Self> {
            let (fd, connected) = connect_unix_nonblocking(path)?;
            Self::finish_connect(fd, connected, deadline).await
        }

        async fn finish_connect(
            fd: OwnedFd,
            connected: bool,
            deadline: Instant,
        ) -> io::Result<Self> {
            let reactor = Arc::clone(ClientReactor::global()?);
            let (token, slot) = reactor.register(fd.as_raw_fd())?;
            let sock = Self {
                fd,
                token,
                slot,
                reactor,
            };
            if !connected {
                WaitWritable {
                    slot: &sock.slot,
                    deadline,
                }
                .await?;
                get_so_error(sock.fd.as_raw_fd())?;
            }
            Ok(sock)
        }

        pub fn poll_read(
            &self,
            cx: &mut Context<'_>,
            buf: &mut [u8],
            deadline: Instant,
        ) -> Poll<io::Result<usize>> {
            let mut fut = ReadFuture {
                fd: self.fd.as_raw_fd(),
                slot: &self.slot,
                buf,
                deadline,
            };
            Pin::new(&mut fut).poll(cx)
        }

        pub fn poll_write(
            &self,
            cx: &mut Context<'_>,
            buf: &[u8],
            deadline: Instant,
        ) -> Poll<io::Result<usize>> {
            let mut fut = WriteFuture {
                fd: self.fd.as_raw_fd(),
                slot: &self.slot,
                buf,
                deadline,
            };
            Pin::new(&mut fut).poll(cx)
        }

        pub async fn read(&self, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
            ReadFuture {
                fd: self.fd.as_raw_fd(),
                slot: &self.slot,
                buf,
                deadline,
            }
            .await
        }

        pub async fn write(&self, buf: &[u8], deadline: Instant) -> io::Result<usize> {
            WriteFuture {
                fd: self.fd.as_raw_fd(),
                slot: &self.slot,
                buf,
                deadline,
            }
            .await
        }

        pub async fn write_all(&self, mut buf: &[u8], deadline: Instant) -> io::Result<()> {
            while !buf.is_empty() {
                let n = self.write(buf, deadline).await?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write returned 0 bytes",
                    ));
                }
                buf = &buf[n..];
            }
            Ok(())
        }

        /// Non-blocking liveness probe before reusing a pooled keep-alive socket.
        pub fn is_probably_alive(&self, allow_unread: bool) -> bool {
            let mut b = [0u8; 1];
            let n = unsafe {
                recv(
                    self.fd.as_raw_fd(),
                    b.as_mut_ptr().cast(),
                    1,
                    MSG_PEEK | MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let err = last_os_error().raw_os_error();
                err == Some(EAGAIN) || err == Some(EINTR)
            } else if n == 0 {
                false
            } else {
                allow_unread
            }
        }
    }

    impl Drop for AsyncSocket {
        fn drop(&mut self) {
            self.reactor.unregister(self.fd.as_raw_fd(), self.token);
        }
    }

    struct WaitWritable<'a> {
        slot: &'a SocketSlot,
        deadline: Instant,
    }

    impl Future for WaitWritable<'_> {
        type Output = io::Result<()>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            if this.slot.write_ready.swap(false, Ordering::SeqCst) {
                return Poll::Ready(Ok(()));
            }
            if Instant::now() >= this.deadline {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "connect timed out",
                )));
            }
            {
                let mut g = this.slot.waiters.lock().unwrap_or_else(|e| e.into_inner());
                g.write = Some((cx.waker().clone(), this.deadline));
            }
            if this.slot.write_ready.swap(false, Ordering::SeqCst) {
                return Poll::Ready(Ok(()));
            }
            Poll::Pending
        }
    }

    struct ReadFuture<'a> {
        fd: RawFd,
        slot: &'a SocketSlot,
        buf: &'a mut [u8],
        deadline: Instant,
    }

    impl Future for ReadFuture<'_> {
        type Output = io::Result<usize>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            loop {
                this.slot.read_ready.store(false, Ordering::SeqCst);
                let n = unsafe { read(this.fd, this.buf.as_mut_ptr().cast(), this.buf.len()) };
                if n >= 0 {
                    return Poll::Ready(Ok(n as usize));
                }
                let err = last_os_error();
                match err.raw_os_error() {
                    Some(e) if e == EINTR => continue,
                    Some(e) if e == EAGAIN => {
                        if Instant::now() >= this.deadline {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "socket read timed out",
                            )));
                        }
                        {
                            let mut g = this.slot.waiters.lock().unwrap_or_else(|e| e.into_inner());
                            g.read = Some((cx.waker().clone(), this.deadline));
                        }
                        if this.slot.read_ready.swap(false, Ordering::SeqCst) {
                            continue;
                        }
                        return Poll::Pending;
                    }
                    _ => return Poll::Ready(Err(err)),
                }
            }
        }
    }

    struct WriteFuture<'a> {
        fd: RawFd,
        slot: &'a SocketSlot,
        buf: &'a [u8],
        deadline: Instant,
    }

    impl Future for WriteFuture<'_> {
        type Output = io::Result<usize>;

        fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
            let this = self.get_mut();
            loop {
                this.slot.write_ready.store(false, Ordering::SeqCst);
                let n = unsafe {
                    send(
                        this.fd,
                        this.buf.as_ptr().cast(),
                        this.buf.len(),
                        MSG_NOSIGNAL | MSG_DONTWAIT,
                    )
                };
                if n >= 0 {
                    return Poll::Ready(Ok(n as usize));
                }
                let err = last_os_error();
                match err.raw_os_error() {
                    Some(e) if e == EINTR => continue,
                    Some(e) if e == EAGAIN => {
                        if Instant::now() >= this.deadline {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "socket write timed out",
                            )));
                        }
                        {
                            let mut g = this.slot.waiters.lock().unwrap_or_else(|e| e.into_inner());
                            g.write = Some((cx.waker().clone(), this.deadline));
                        }
                        if this.slot.write_ready.swap(false, Ordering::SeqCst) {
                            continue;
                        }
                        return Poll::Pending;
                    }
                    _ => return Poll::Ready(Err(err)),
                }
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod imp {
    use std::io;
    use std::net::SocketAddr;
    use std::path::Path;
    use std::time::Instant;

    pub struct AsyncSocket;

    impl AsyncSocket {
        pub async fn connect_tcp(_addr: SocketAddr, _deadline: Instant) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "async socket client requires Linux or macOS",
            ))
        }

        pub async fn connect_unix(_path: &Path, _deadline: Instant) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "async Unix socket client requires Linux or macOS",
            ))
        }

        pub fn poll_read(
            &self,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut [u8],
            _deadline: Instant,
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported",
            )))
        }

        pub fn poll_write(
            &self,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
            _deadline: Instant,
        ) -> std::task::Poll<io::Result<usize>> {
            std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported",
            )))
        }

        pub async fn read(&self, _buf: &mut [u8], _deadline: Instant) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported"))
        }

        pub async fn write_all(&self, _buf: &[u8], _deadline: Instant) -> io::Result<()> {
            Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported"))
        }

        pub fn is_probably_alive(&self, _allow_unread: bool) -> bool {
            false
        }
    }
}

pub use imp::AsyncSocket;
