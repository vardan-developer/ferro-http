use std::io;
use std::mem::size_of;
use std::os::fd::RawFd;
use std::ptr;
use std::sync::atomic::{AtomicU16, Ordering};

use crate::platform::io_uring::sys::{
    io_uring_buf, io_uring_buf_reg, io_uring_register, IORING_REGISTER_PBUF_RING,
    IORING_UNREGISTER_PBUF_RING,
};
use crate::platform::sys::{
    last_os_error, mmap, munmap, MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE, PROT_READ, PROT_WRITE,
};

/// Kernel-shared provided buffer ring (`IORING_REGISTER_PBUF_RING`) for zero per-connection
/// idle recv buffer allocation with multishot `IORING_OP_RECV`.
pub struct ProvidedBufRing {
    ring_fd: RawFd,
    bgid: u16,
    ring_ptr: *mut io_uring_buf,
    ring_mmap_len: usize,
    entries: u32,
    mask: u16,
    tail: u16,
    buf_size: usize,
    storage: Vec<u8>,
}

impl ProvidedBufRing {
    pub fn new(ring_fd: RawFd, bgid: u16, entries: u32, buf_size: usize) -> io::Result<Self> {
        debug_assert!(entries.is_power_of_two() && entries <= 32_768);
        let ring_bytes = (entries as usize) * size_of::<io_uring_buf>();
        // `mmap` guarantees OS page alignment (required by `IORING_REGISTER_PBUF_RING` even on 64K-page aarch64).
        let raw_ptr = unsafe {
            mmap(
                ptr::null_mut(),
                ring_bytes,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw_ptr == MAP_FAILED {
            return Err(last_os_error());
        }

        let reg = io_uring_buf_reg {
            ring_addr: raw_ptr as u64,
            ring_entries: entries,
            bgid,
            flags: 0,
            resv: [0; 3],
        };

        if let Err(e) = unsafe {
            io_uring_register(
                ring_fd,
                IORING_REGISTER_PBUF_RING,
                (&reg as *const io_uring_buf_reg).cast(),
                1,
            )
        } {
            unsafe {
                munmap(raw_ptr, ring_bytes);
            }
            return Err(e);
        }

        let storage = vec![0u8; (entries as usize) * buf_size];
        let mut ring = Self {
            ring_fd,
            bgid,
            ring_ptr: raw_ptr.cast::<io_uring_buf>(),
            ring_mmap_len: ring_bytes,
            entries,
            mask: (entries - 1) as u16,
            tail: 0,
            buf_size,
            storage,
        };

        for bid in 0..(entries as u16) {
            ring.stage_buffer(bid);
        }
        ring.publish();
        Ok(ring)
    }

    #[inline]
    pub fn bgid(&self) -> u16 {
        self.bgid
    }

    #[inline]
    pub fn slice(&self, bid: u16, len: usize) -> &[u8] {
        let start = (bid as usize) * self.buf_size;
        let clamped = len.min(self.buf_size);
        &self.storage[start..start + clamped]
    }

    /// Stages a buffer ID back into the ring without updating the visible kernel tail yet.
    /// Call `publish()` once after recycling a batch of CQEs.
    #[inline]
    pub fn recycle(&mut self, bid: u16) {
        self.stage_buffer(bid);
    }

    #[inline]
    fn stage_buffer(&mut self, bid: u16) {
        debug_assert!((bid as u32) < self.entries);
        let idx = (self.tail & self.mask) as usize;
        let addr = unsafe { self.storage.as_ptr().add((bid as usize) * self.buf_size) } as u64;
        // SAFETY: `idx < self.entries` and `ring_ptr` covers `entries` elements.
        unsafe {
            let slot = self.ring_ptr.add(idx);
            (*slot).addr = addr;
            (*slot).len = self.buf_size as u32;
            (*slot).bid = bid;
        }
        self.tail = self.tail.wrapping_add(1);
    }

    /// Publishes staged buffers to the kernel via a Release store on the overlaid ring tail.
    #[inline]
    pub fn publish(&self) {
        // SAFETY: Linux `struct io_uring_buf_ring` overlays `u16 tail` at offset 14 of `bufs[0]`.
        let tail_ptr = unsafe { (self.ring_ptr as *const u8).add(14) as *const AtomicU16 };
        unsafe { (*tail_ptr).store(self.tail, Ordering::Release) };
    }
}

impl Drop for ProvidedBufRing {
    fn drop(&mut self) {
        let reg = io_uring_buf_reg {
            ring_addr: 0,
            ring_entries: 0,
            bgid: self.bgid,
            flags: 0,
            resv: [0; 3],
        };
        let _ = unsafe {
            io_uring_register(
                self.ring_fd,
                IORING_UNREGISTER_PBUF_RING,
                (&reg as *const io_uring_buf_reg).cast(),
                1,
            )
        };
        unsafe {
            munmap(self.ring_ptr.cast(), self.ring_mmap_len);
        }
    }
}
