pub mod buf_ring;
pub mod sys;

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::platform::sys::{
    last_os_error, mmap, munmap, timespec, EINTR, ETIME, MAP_FAILED, MAP_POPULATE, MAP_SHARED,
    PROT_READ, PROT_WRITE, SOCK_CLOEXEC, SOCK_NONBLOCK,
};

use self::buf_ring::ProvidedBufRing;
use self::sys::*;

pub struct IoUring {
    fd: OwnedFd,
    sq_ring_ptr: *mut c_void,
    sq_ring_len: usize,
    cq_ring_ptr: *mut c_void,
    cq_ring_len: usize,
    single_mmap: bool,
    sqes_ptr: *mut io_uring_sqe,
    sqes_len: usize,

    sq_head: *const AtomicU32,
    sq_tail: *const AtomicU32,
    sq_mask: u32,
    sq_entries: u32,
    sq_array: *mut u32,
    sq_local_tail: u32,
    sq_pending: u32,

    cq_head: *const AtomicU32,
    cq_tail: *const AtomicU32,
    cq_mask: u32,
    cqes: *const io_uring_cqe,
}

// SAFETY: An `IoUring` instance is owned and driven by a single thread at a time.
unsafe impl Send for IoUring {}

impl IoUring {
    pub fn new(entries: u32, single_issuer: bool) -> io::Result<Self> {
        let base_flags = IORING_SETUP_CQSIZE
            | IORING_SETUP_CLAMP
            | IORING_SETUP_SUBMIT_ALL
            | IORING_SETUP_COOP_TASKRUN
            | if single_issuer {
                IORING_SETUP_SINGLE_ISSUER
            } else {
                0
            };

        let mut params = io_uring_params {
            cq_entries: entries.saturating_mul(4),
            flags: if single_issuer {
                base_flags | IORING_SETUP_DEFER_TASKRUN
            } else {
                base_flags
            },
            ..Default::default()
        };

        let raw_fd = match io_uring_setup(entries, &mut params) {
            Ok(fd) => fd,
            Err(_) => {
                // Retry without DEFER_TASKRUN (Linux < 6.1), then minimal flags if needed.
                params = io_uring_params {
                    cq_entries: entries.saturating_mul(4),
                    flags: base_flags,
                    ..Default::default()
                };
                match io_uring_setup(entries, &mut params) {
                    Ok(fd) => fd,
                    Err(_) => {
                        params = io_uring_params {
                            cq_entries: entries.saturating_mul(4),
                            flags: IORING_SETUP_CQSIZE | IORING_SETUP_CLAMP,
                            ..Default::default()
                        };
                        io_uring_setup(entries, &mut params)?
                    }
                }
            }
        };

        // SAFETY: `raw_fd` is a newly created valid io_uring descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let sq_ring_len =
            params.sq_off.array as usize + (params.sq_entries as usize) * size_of::<u32>();
        let cq_ring_len =
            params.cq_off.cqes as usize + (params.cq_entries as usize) * size_of::<io_uring_cqe>();
        let single_mmap = (params.features & IORING_FEAT_SINGLE_MMAP) != 0;
        let sq_map_len = if single_mmap {
            sq_ring_len.max(cq_ring_len)
        } else {
            sq_ring_len
        };

        let sq_ring_ptr = unsafe {
            mmap(
                ptr::null_mut(),
                sq_map_len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED | MAP_POPULATE,
                fd.as_raw_fd(),
                IORING_OFF_SQ_RING,
            )
        };
        if sq_ring_ptr == MAP_FAILED {
            return Err(last_os_error());
        }

        let cq_ring_ptr = if single_mmap {
            sq_ring_ptr
        } else {
            let p = unsafe {
                mmap(
                    ptr::null_mut(),
                    cq_ring_len,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_POPULATE,
                    fd.as_raw_fd(),
                    IORING_OFF_CQ_RING,
                )
            };
            if p == MAP_FAILED {
                unsafe { munmap(sq_ring_ptr, sq_map_len) };
                return Err(last_os_error());
            }
            p
        };

        let sqes_len = (params.sq_entries as usize) * size_of::<io_uring_sqe>();
        let sqes_ptr = unsafe {
            mmap(
                ptr::null_mut(),
                sqes_len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED | MAP_POPULATE,
                fd.as_raw_fd(),
                IORING_OFF_SQES,
            )
        };
        if sqes_ptr == MAP_FAILED {
            if !single_mmap {
                unsafe { munmap(cq_ring_ptr, cq_ring_len) };
            }
            unsafe { munmap(sq_ring_ptr, sq_map_len) };
            return Err(last_os_error());
        }

        // SAFETY: offsets are validated by the kernel in `params`.
        unsafe {
            let sq_base = sq_ring_ptr as *const u8;
            let cq_base = cq_ring_ptr as *const u8;
            let sq_head = sq_base.add(params.sq_off.head as usize) as *const AtomicU32;
            let sq_tail = sq_base.add(params.sq_off.tail as usize) as *const AtomicU32;
            let sq_mask = *(sq_base.add(params.sq_off.ring_mask as usize) as *const u32);
            let sq_entries = *(sq_base.add(params.sq_off.ring_entries as usize) as *const u32);
            let sq_array = sq_ring_ptr.cast::<u8>().add(params.sq_off.array as usize) as *mut u32;
            let sq_local_tail = (*sq_tail).load(Ordering::Relaxed);

            let cq_head = cq_base.add(params.cq_off.head as usize) as *const AtomicU32;
            let cq_tail = cq_base.add(params.cq_off.tail as usize) as *const AtomicU32;
            let cq_mask = *(cq_base.add(params.cq_off.ring_mask as usize) as *const u32);
            let cqes = cq_base.add(params.cq_off.cqes as usize) as *const io_uring_cqe;

            Ok(Self {
                fd,
                sq_ring_ptr,
                sq_ring_len: sq_map_len,
                cq_ring_ptr,
                cq_ring_len,
                single_mmap,
                sqes_ptr: sqes_ptr.cast::<io_uring_sqe>(),
                sqes_len,
                sq_head,
                sq_tail,
                sq_mask,
                sq_entries,
                sq_array,
                sq_local_tail,
                sq_pending: 0,
                cq_head,
                cq_tail,
                cq_mask,
                cqes,
            })
        }
    }

    #[inline]
    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Registers a sparse fixed-file table (`count` empty `-1` slots) on this ring so hot-path
    /// SQEs can address sockets via `IOSQE_FIXED_FILE` without per-SQE kernel `fget`/`fput`.
    pub fn register_files_sparse(&self, count: u32) -> io::Result<()> {
        if count == 0 {
            return Ok(());
        }
        let empty = vec![-1i32; count as usize];
        // SAFETY: `empty` points to `count` contiguous `i32` slots initialized to `-1`.
        unsafe {
            io_uring_register(
                self.fd.as_raw_fd(),
                IORING_REGISTER_FILES,
                empty.as_ptr().cast(),
                count,
            )
        }
    }

    /// Installs or clears (`fd = -1`) a single fixed-file slot on this ring.
    pub fn update_fixed_file(&self, slot: u32, fd: RawFd) -> io::Result<()> {
        let fds = [fd];
        let upd = io_uring_files_update {
            offset: slot,
            resv: 0,
            fds: fds.as_ptr() as u64,
        };
        // SAFETY: `upd` and `fds` stay live across the `IORING_REGISTER_FILES_UPDATE` syscall.
        unsafe {
            io_uring_register(
                self.fd.as_raw_fd(),
                IORING_REGISTER_FILES_UPDATE,
                (&upd as *const io_uring_files_update).cast(),
                1,
            )
        }
    }

    /// Unregisters the fixed-file table if registered.
    pub fn unregister_files(&self) -> io::Result<()> {
        // SAFETY: `IORING_UNREGISTER_FILES` takes null arg and 0 nr_args.
        unsafe { io_uring_register(self.fd.as_raw_fd(), IORING_UNREGISTER_FILES, ptr::null(), 0) }
    }

    #[inline]
    pub fn push_sqe(&mut self, sqe: io_uring_sqe) -> io::Result<()> {
        let head = unsafe { (*self.sq_head).load(Ordering::Acquire) };
        if self.sq_local_tail.wrapping_sub(head) >= self.sq_entries {
            self.submit()?;
            let head_after = unsafe { (*self.sq_head).load(Ordering::Acquire) };
            if self.sq_local_tail.wrapping_sub(head_after) >= self.sq_entries {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "SQ ring full"));
            }
        }
        let idx = (self.sq_local_tail & self.sq_mask) as usize;
        // SAFETY: `idx < self.sq_entries` and slot is free relative to `sq_head`.
        unsafe {
            *self.sqes_ptr.add(idx) = sqe;
            *self.sq_array.add(idx) = idx as u32;
        }
        self.sq_local_tail = self.sq_local_tail.wrapping_add(1);
        self.sq_pending += 1;
        Ok(())
    }

    pub fn submit(&mut self) -> io::Result<u32> {
        if self.sq_pending == 0 {
            return Ok(0);
        }
        // SAFETY: Release store publishes all staged SQEs to the kernel.
        unsafe { (*self.sq_tail).store(self.sq_local_tail, Ordering::Release) };
        let to_submit = self.sq_pending;
        self.sq_pending = 0;
        loop {
            match io_uring_enter_ext(self.fd.as_raw_fd(), to_submit, 0, 0, None) {
                Ok(n) => return Ok(n),
                Err(e) if e.raw_os_error() == Some(EINTR) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    pub fn submit_and_wait(&mut self, min_complete: u32, timeout_ms: Option<i64>) -> io::Result<()> {
        if self.sq_pending > 0 {
            unsafe { (*self.sq_tail).store(self.sq_local_tail, Ordering::Release) };
        }
        let to_submit = self.sq_pending;
        self.sq_pending = 0;

        // If CQEs are already buffered and we have nothing new to submit, skip the syscall.
        if to_submit == 0 && self.cq_ready() > 0 {
            return Ok(());
        }

        let ts = timeout_ms.map(|ms| {
            let clamped = ms.max(0);
            timespec {
                tv_sec: clamped / 1000,
                tv_nsec: (clamped % 1000) * 1_000_000,
            }
        });

        let flags = if min_complete > 0 {
            IORING_ENTER_GETEVENTS
        } else {
            0
        };

        loop {
            match io_uring_enter_ext(
                self.fd.as_raw_fd(),
                to_submit,
                min_complete,
                flags,
                ts.as_ref(),
            ) {
                Ok(_) => return Ok(()),
                Err(e) if e.raw_os_error() == Some(ETIME) => return Ok(()),
                Err(e) if e.raw_os_error() == Some(EINTR) => {
                    // Already submitted on first call; retry waiting only if needed.
                    if to_submit > 0 {
                        return Ok(());
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
    }

    #[inline]
    pub fn sq_pending(&self) -> u32 {
        self.sq_pending
    }

    #[inline]
    pub fn cq_ready(&self) -> u32 {
        unsafe {
            let tail = (*self.cq_tail).load(Ordering::Acquire);
            let head = (*self.cq_head).load(Ordering::Relaxed);
            tail.wrapping_sub(head)
        }
    }

    pub fn drain_cqes(&mut self, out: &mut Vec<io_uring_cqe>) -> usize {
        self.drain_cqes_limit(out, usize::MAX)
    }

    /// Drains at most `max_cqes` ready completions from the CQ ring to bound per-tick tail latency.
    pub fn drain_cqes_limit(&mut self, out: &mut Vec<io_uring_cqe>, max_cqes: usize) -> usize {
        out.clear();
        unsafe {
            let mut head = (*self.cq_head).load(Ordering::Relaxed);
            let tail = (*self.cq_tail).load(Ordering::Acquire);
            while head != tail && out.len() < max_cqes {
                let idx = (head & self.cq_mask) as usize;
                out.push(*self.cqes.add(idx));
                head = head.wrapping_add(1);
            }
            if !out.is_empty() {
                (*self.cq_head).store(head, Ordering::Release);
            }
        }
        out.len()
    }
}

impl Drop for IoUring {
    fn drop(&mut self) {
        unsafe {
            munmap(self.sqes_ptr.cast(), self.sqes_len);
            if !self.single_mmap {
                munmap(self.cq_ring_ptr, self.cq_ring_len);
            }
            munmap(self.sq_ring_ptr, self.sq_ring_len);
        }
    }
}

#[inline]
pub fn sqe_accept_multishot(listen_fd: RawFd, user_data: u64) -> io_uring_sqe {
    io_uring_sqe {
        opcode: IORING_OP_ACCEPT,
        ioprio: IORING_ACCEPT_MULTISHOT,
        fd: listen_fd,
        op_flags: (SOCK_NONBLOCK | SOCK_CLOEXEC) as u32,
        user_data,
        ..Default::default()
    }
}

#[inline]
pub fn sqe_recv_oneshot(fd: RawFd, bgid: u16, user_data: u64) -> io_uring_sqe {
    io_uring_sqe {
        opcode: IORING_OP_RECV,
        flags: IOSQE_BUFFER_SELECT,
        fd,
        buf_group: bgid,
        user_data,
        ..Default::default()
    }
}

#[inline]
pub fn sqe_recv_multishot(fd: RawFd, bgid: u16, user_data: u64) -> io_uring_sqe {
    io_uring_sqe {
        opcode: IORING_OP_RECV,
        flags: IOSQE_BUFFER_SELECT,
        ioprio: IORING_RECV_MULTISHOT,
        fd,
        buf_group: bgid,
        user_data,
        ..Default::default()
    }
}

#[inline]
pub fn sqe_send(
    fd: RawFd,
    ptr: *const u8,
    len: usize,
    msg_flags: i32,
    user_data: u64,
) -> io_uring_sqe {
    io_uring_sqe {
        opcode: IORING_OP_SEND,
        fd,
        addr: ptr as u64,
        len: len.min(u32::MAX as usize) as u32,
        op_flags: msg_flags as u32,
        user_data,
        ..Default::default()
    }
}

#[inline]
pub fn sqe_poll_add(fd: RawFd, poll_events: u32, user_data: u64) -> io_uring_sqe {
    io_uring_sqe {
        opcode: IORING_OP_POLL_ADD,
        fd,
        op_flags: poll_events,
        user_data,
        ..Default::default()
    }
}

#[inline]
pub fn sqe_send_zc(
    fd: RawFd,
    ptr: *const u8,
    len: usize,
    flags: i32,
    user_data: u64,
) -> io_uring_sqe {
    io_uring_sqe {
        opcode: IORING_OP_SEND_ZC,
        fd,
        addr: ptr as u64,
        len: len.min(u32::MAX as usize) as u32,
        op_flags: flags as u32,
        user_data,
        ..Default::default()
    }
}

#[inline]
pub fn sqe_shutdown(fd: RawFd, how: i32, user_data: u64) -> io_uring_sqe {
    io_uring_sqe {
        opcode: IORING_OP_SHUTDOWN,
        fd,
        len: how as u32,
        user_data,
        ..Default::default()
    }
}

#[inline]
pub fn sqe_close(fd: RawFd, user_data: u64) -> io_uring_sqe {
    io_uring_sqe {
        opcode: IORING_OP_CLOSE,
        fd,
        user_data,
        ..Default::default()
    }
}

#[inline]
pub fn sqe_cancel_fd(fd: RawFd, user_data: u64) -> io_uring_sqe {
    io_uring_sqe {
        opcode: IORING_OP_ASYNC_CANCEL,
        fd,
        op_flags: IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_ALL,
        user_data,
        ..Default::default()
    }
}

/// Applies `IOSQE_FIXED_FILE` (and replaces `sqe.fd` with the fixed-file table index) when `fixed`
/// is `Some(slot)`. For `IORING_OP_ASYNC_CANCEL`, use [`sqe_cancel_fd_opt`] instead.
#[inline]
pub fn sqe_with_fixed(mut sqe: io_uring_sqe, fixed: Option<u32>) -> io_uring_sqe {
    if let Some(slot) = fixed {
        sqe.flags |= IOSQE_FIXED_FILE;
        sqe.fd = slot as i32;
    }
    sqe
}

/// Cancels all in-flight operations targeting either a fixed-file slot or a regular fd.
#[inline]
pub fn sqe_cancel_fd_opt(fd: RawFd, fixed: Option<u32>, user_data: u64) -> io_uring_sqe {
    if let Some(slot) = fixed {
        io_uring_sqe {
            opcode: IORING_OP_ASYNC_CANCEL,
            fd: slot as i32,
            op_flags: IORING_ASYNC_CANCEL_FD | IORING_ASYNC_CANCEL_FD_FIXED | IORING_ASYNC_CANCEL_ALL,
            user_data,
            ..Default::default()
        }
    } else {
        sqe_cancel_fd(fd, user_data)
    }
}

/// Posts a CQE directly into `target_ring_fd`'s completion queue with `cqe.res = data_u32`
/// and `cqe.user_data = target_user_data`, waking the target ring with zero userspace locks.
#[inline]
pub fn sqe_msg_ring(
    target_ring_fd: RawFd,
    data_u32: u32,
    target_user_data: u64,
    sender_user_data: u64,
) -> io_uring_sqe {
    io_uring_sqe {
        opcode: IORING_OP_MSG_RING,
        fd: target_ring_fd,
        addr: IORING_MSG_DATA,
        len: data_u32,
        off: target_user_data,
        user_data: sender_user_data,
        ..Default::default()
    }
}

/// Probes whether this Linux kernel & sandbox permit `io_uring`, `PBUF_RING`, and `MSG_RING`.
pub fn probe_support() -> io::Result<()> {
    let mut target = IoUring::new(32, false)?;
    let _pbuf = ProvidedBufRing::new(target.raw_fd(), 0, 32, 1024)?;

    let mut sender = IoUring::new(32, false)?;
    sender.push_sqe(sqe_msg_ring(target.raw_fd(), 42, 0xCAFE, 1))?;
    sender.submit_and_wait(1, Some(100))?;

    let mut scqes = Vec::with_capacity(4);
    sender.drain_cqes(&mut scqes);
    if scqes.first().is_none_or(|c| c.res < 0) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "IORING_OP_MSG_RING unsupported",
        ));
    }

    target.submit_and_wait(1, Some(100))?;
    let mut tcqes = Vec::with_capacity(4);
    target.drain_cqes(&mut tcqes);
    if tcqes
        .first()
        .is_none_or(|c| c.user_data != 0xCAFE || c.res != 42)
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "IORING_OP_MSG_RING payload mismatch",
        ));
    }

    Ok(())
}
