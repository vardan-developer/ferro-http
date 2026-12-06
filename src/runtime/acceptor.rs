use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::config::ServerConfig;
#[cfg(target_os = "linux")]
use crate::platform::epoll::Epoll;
#[cfg(target_os = "linux")]
use crate::platform::io_uring::sys::IORING_CQE_F_MORE;
#[cfg(target_os = "linux")]
use crate::platform::io_uring::{
    sqe_accept_multishot, sqe_cancel_fd, sqe_msg_ring, sqe_poll_add, IoUring,
};
#[cfg(target_os = "macos")]
use crate::platform::kqueue::{kevent, Kqueue};
#[cfg(target_os = "linux")]
use crate::platform::sys::{epoll_event, ECANCELED, EPOLLET, EPOLLIN, POLLIN};
use crate::platform::sys::{
    accept_nonblocking, close, last_os_error, peer_addr, send_best_effort, WakeFd, EAGAIN, EINTR,
    EMFILE, ENFILE,
};
use crate::platform::ActiveBackend;
#[cfg(target_os = "linux")]
use crate::runtime::pool::MSG_TAG_HANDOFF_FD;
use crate::runtime::pool::Pool;

const REFUSAL_503: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\n\
Content-Type: text/plain\r\n\
Content-Length: 20\r\n\
Connection: close\r\n\
\r\n\
Service Unavailable\n";

const REFUSAL_429: &[u8] = b"HTTP/1.1 429 Too Many Requests\r\n\
Content-Type: text/plain\r\n\
Content-Length: 18\r\n\
Connection: close\r\n\
\r\n\
Too Many Requests\n";

const BACKOFF_MS: u64 = 100;

const ACC_TAG_ACCEPT: u64 = 1;
const ACC_TAG_STOP_POLL: u64 = 2;
#[cfg(target_os = "linux")]
const ACC_TAG_MSG_MASK: u64 = 1 << 63;

#[cfg(target_os = "linux")]
fn encode_msg_user_data(slot_idx: usize, client_fd: RawFd) -> u64 {
    ACC_TAG_MSG_MASK | ((slot_idx as u64 & 0x7FFF_FFFF) << 32) | (client_fd as u32 as u64)
}

#[cfg(target_os = "linux")]
fn decode_msg_user_data(ud: u64) -> (usize, RawFd) {
    let slot_idx = ((ud >> 32) & 0x7FFF_FFFF) as usize;
    let client_fd = (ud & 0xFFFF_FFFF) as u32 as RawFd;
    (slot_idx, client_fd)
}

pub fn run_acceptor(
    backend: ActiveBackend,
    listen_fd: OwnedFd,
    stop_fd: Arc<WakeFd>,
    stopping: Arc<AtomicBool>,
    pool: Arc<Pool>,
    config: Arc<ServerConfig>,
) {
    #[cfg(target_os = "linux")]
    match backend {
        ActiveBackend::IoUring => run_io_uring_acceptor(listen_fd, stop_fd, stopping, pool, config),
        ActiveBackend::Epoll => run_epoll_acceptor(listen_fd, stop_fd, stopping, pool, config),
        ActiveBackend::Kqueue => unreachable!("kqueue is not available on Linux"),
    }
    #[cfg(target_os = "macos")]
    match backend {
        ActiveBackend::Kqueue => run_kqueue_acceptor(listen_fd, stop_fd, stopping, pool, config),
        ActiveBackend::IoUring | ActiveBackend::Epoll => {
            unreachable!("io_uring/epoll are not available on macOS")
        }
    }
}

fn dispatch_accepted_fd(pool: &Pool, config: &ServerConfig, client_fd: RawFd) {
    if pool.total_connections() >= config.limits.max_connections {
        send_best_effort(client_fd, REFUSAL_503);
        unsafe { close(client_fd) };
        return;
    }
    if config.limits.max_connections_per_ip.is_some() {
        if let Some(ip) = peer_addr(client_fd).map(|a| a.ip()) {
            if !pool.try_acquire_ip(ip) {
                send_best_effort(client_fd, REFUSAL_429);
                unsafe { close(client_fd) };
                return;
            }
        }
    }
    if !handoff_fallback(pool, client_fd) {
        if config.limits.max_connections_per_ip.is_some() {
            if let Some(ip) = peer_addr(client_fd).map(|a| a.ip()) {
                pool.release_ip(ip);
            }
        }
        unsafe { close(client_fd) };
    }
}

fn handoff_fallback(pool: &Pool, client_fd: RawFd) -> bool {
    if let Some(idx) = pool.least_loaded() {
        pool.slot(idx).enqueue_fd(client_fd);
        true
    } else {
        false
    }
}

#[cfg(target_os = "linux")]
fn run_io_uring_acceptor(
    listen_fd: OwnedFd,
    stop_fd: Arc<WakeFd>,
    stopping: Arc<AtomicBool>,
    pool: Arc<Pool>,
    config: Arc<ServerConfig>,
) {
    let mut ring = match IoUring::new(config.io_uring_entries.max(256), true) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ferro-http: acceptor io_uring init failed ({e}), falling back to epoll");
            run_epoll_acceptor(listen_fd, stop_fd, stopping, pool, config);
            return;
        }
    };

    let lfd = listen_fd.as_raw_fd();
    let sfd = stop_fd.read_raw_fd();
    let _ = ring.push_sqe(sqe_poll_add(sfd, POLLIN, ACC_TAG_STOP_POLL));
    let _ = ring.push_sqe(sqe_accept_multishot(lfd, ACC_TAG_ACCEPT));
    let mut accept_armed = true;
    let mut cqes = Vec::with_capacity(256);
    let mut exhausted_logged = false;
    let mut pending_msgs = 0usize;

    while !stopping.load(Ordering::Acquire) {
        if !accept_armed {
            let _ = ring.push_sqe(sqe_accept_multishot(lfd, ACC_TAG_ACCEPT));
            accept_armed = true;
        }

        if let Err(e) = ring.submit_and_wait(1, None) {
            eprintln!("ferro-http: acceptor io_uring_enter error: {e}");
            break;
        }

        ring.drain_cqes(&mut cqes);
        for cqe in cqes.drain(..) {
            if (cqe.user_data & ACC_TAG_MSG_MASK) != 0 {
                let (slot_idx, client_fd) = decode_msg_user_data(cqe.user_data);
                pending_msgs = pending_msgs.saturating_sub(1);
                pool.slot(slot_idx).release_msg_guard();
                if cqe.res < 0 {
                    pool.slot(slot_idx).dec_pending_handoffs(1);
                    if !handoff_fallback(&pool, client_fd) {
                        unsafe { close(client_fd) };
                    }
                }
                continue;
            }

            match cqe.user_data {
                ACC_TAG_STOP_POLL => {
                    stop_fd.drain();
                }
                ACC_TAG_ACCEPT => {
                    if (cqe.flags & IORING_CQE_F_MORE) == 0 {
                        accept_armed = false;
                    }
                    if cqe.res >= 0 {
                        exhausted_logged = false;
                        let client_fd = cqe.res;
                        if pool.total_connections() >= config.limits.max_connections {
                            send_best_effort(client_fd, REFUSAL_503);
                            unsafe { close(client_fd) };
                            continue;
                        }
                        if config.limits.max_connections_per_ip.is_some() {
                            if let Some(ip) = peer_addr(client_fd).map(|a| a.ip()) {
                                if !pool.try_acquire_ip(ip) {
                                    send_best_effort(client_fd, REFUSAL_429);
                                    unsafe { close(client_fd) };
                                    continue;
                                }
                            }
                        }
                        if !handoff_via_msg_ring(&mut ring, &pool, client_fd, &mut pending_msgs)
                            && !handoff_fallback(&pool, client_fd)
                        {
                            if config.limits.max_connections_per_ip.is_some() {
                                if let Some(ip) = peer_addr(client_fd).map(|a| a.ip()) {
                                    pool.release_ip(ip);
                                }
                            }
                            unsafe { close(client_fd) };
                        }
                    } else if cqe.res == -EMFILE || cqe.res == -ENFILE {
                        if !exhausted_logged {
                            eprintln!(
                                "ferro-http: accept fd limit reached, backing off {BACKOFF_MS}ms"
                            );
                            exhausted_logged = true;
                        }
                        std::thread::sleep(Duration::from_millis(BACKOFF_MS));
                    } else if cqe.res == -ECANCELED || cqe.res == -EINTR || cqe.res == -EAGAIN {
                        // Normal stop or transient retry.
                    } else {
                        eprintln!("ferro-http: accept error errno={}", -cqe.res);
                    }
                }
                _ => {}
            }
        }
    }

    let _ = ring.push_sqe(sqe_cancel_fd(lfd, 0));
    let _ = ring.submit();
    while pending_msgs > 0 {
        if ring.submit_and_wait(1, Some(100)).is_err() {
            break;
        }
        ring.drain_cqes(&mut cqes);
        for cqe in cqes.drain(..) {
            if (cqe.user_data & ACC_TAG_MSG_MASK) != 0 {
                let (slot_idx, client_fd) = decode_msg_user_data(cqe.user_data);
                pending_msgs = pending_msgs.saturating_sub(1);
                pool.slot(slot_idx).release_msg_guard();
                if cqe.res < 0 {
                    pool.slot(slot_idx).dec_pending_handoffs(1);
                    unsafe { close(client_fd) };
                }
            }
        }
    }
    drop(listen_fd);
}

#[cfg(target_os = "linux")]
fn handoff_via_msg_ring(
    ring: &mut IoUring,
    pool: &Pool,
    client_fd: RawFd,
    pending_msgs: &mut usize,
) -> bool {
    let Some(idx) = pool.least_loaded() else {
        return false;
    };
    let slot = pool.slot(idx);
    let Some(target_ring_fd) = slot.try_acquire_ring_for_handoff() else {
        return false;
    };
    let sqe = sqe_msg_ring(
        target_ring_fd,
        client_fd as u32,
        MSG_TAG_HANDOFF_FD,
        encode_msg_user_data(idx, client_fd),
    );
    if ring.push_sqe(sqe).is_ok() {
        slot.inc_pending_handoff();
        *pending_msgs += 1;
        true
    } else {
        slot.release_msg_guard();
        false
    }
}

#[cfg(target_os = "linux")]
fn run_epoll_acceptor(
    listen_fd: OwnedFd,
    stop_fd: Arc<WakeFd>,
    stopping: Arc<AtomicBool>,
    pool: Arc<Pool>,
    config: Arc<ServerConfig>,
) {
    let ep = match Epoll::new() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("ferro-http: acceptor epoll_create1 failed: {e}");
            return;
        }
    };
    let lfd = listen_fd.as_raw_fd();
    let sfd = stop_fd.read_raw_fd();
    if ep.add(sfd, EPOLLIN, ACC_TAG_STOP_POLL).is_err()
        || ep.add(lfd, EPOLLIN | EPOLLET, ACC_TAG_ACCEPT).is_err()
    {
        return;
    }

    let mut events = [epoll_event { events: 0, data: 0 }; 64];
    let mut exhausted_logged = false;

    while !stopping.load(Ordering::Acquire) {
        let ready = match ep.wait(&mut events, -1) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("ferro-http: acceptor epoll_wait failed: {e}");
                break;
            }
        };
        for ev in &events[..ready] {
            if ev.data == ACC_TAG_STOP_POLL {
                stop_fd.drain();
                continue;
            }
            drain_accept_loop(lfd, &pool, &config, &mut exhausted_logged);
        }
    }
    drop(listen_fd);
}

#[cfg(target_os = "macos")]
fn run_kqueue_acceptor(
    listen_fd: OwnedFd,
    stop_fd: Arc<WakeFd>,
    stopping: Arc<AtomicBool>,
    pool: Arc<Pool>,
    config: Arc<ServerConfig>,
) {
    let kq = match Kqueue::new() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("ferro-http: acceptor kqueue init failed: {e}");
            return;
        }
    };
    let lfd = listen_fd.as_raw_fd();
    let sfd = stop_fd.read_raw_fd();
    if kq.add_read(sfd, ACC_TAG_STOP_POLL, false).is_err()
        || kq.add_read(lfd, ACC_TAG_ACCEPT, true).is_err()
    {
        return;
    }

    let mut events = [kevent::zeroed(); 64];
    let mut exhausted_logged = false;

    while !stopping.load(Ordering::Acquire) {
        let ready = match kq.wait(&mut events, -1) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("ferro-http: acceptor kevent wait failed: {e}");
                break;
            }
        };
        for ev in &events[..ready] {
            if ev.token() == ACC_TAG_STOP_POLL {
                stop_fd.drain();
                continue;
            }
            drain_accept_loop(lfd, &pool, &config, &mut exhausted_logged);
        }
    }
    drop(listen_fd);
}

fn drain_accept_loop(
    lfd: RawFd,
    pool: &Pool,
    config: &ServerConfig,
    exhausted_logged: &mut bool,
) {
    loop {
        let client_fd = accept_nonblocking(lfd);
        if client_fd >= 0 {
            *exhausted_logged = false;
            dispatch_accepted_fd(pool, config, client_fd);
            continue;
        }
        let err = last_os_error().raw_os_error();
        if err == Some(EINTR) {
            continue;
        }
        if err == Some(EAGAIN) {
            break;
        }
        if err == Some(EMFILE) || err == Some(ENFILE) {
            if !*exhausted_logged {
                eprintln!("ferro-http: accept fd limit reached, backing off {BACKOFF_MS}ms");
                *exhausted_logged = true;
            }
            std::thread::sleep(Duration::from_millis(BACKOFF_MS));
            continue;
        }
        break;
    }
}
