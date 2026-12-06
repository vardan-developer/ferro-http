use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use crate::platform::sys::{
    epoll_create1, epoll_ctl, epoll_event, epoll_wait, last_os_error, EINTR, EPOLL_CLOEXEC,
    EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD,
};

pub struct Epoll {
    fd: OwnedFd,
}

impl Epoll {
    pub fn new() -> io::Result<Self> {
        // SAFETY: standard epoll_create1 syscall.
        let raw = unsafe { epoll_create1(EPOLL_CLOEXEC) };
        if raw < 0 {
            return Err(last_os_error());
        }
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(raw) },
        })
    }

    #[inline]
    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn add(&self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        let ev = epoll_event {
            events,
            data: token,
        };
        // SAFETY: `ev` is valid and `self.fd` is an open epoll fd.
        if unsafe { epoll_ctl(self.fd.as_raw_fd(), EPOLL_CTL_ADD, fd, &ev) } != 0 {
            return Err(last_os_error());
        }
        Ok(())
    }

    pub fn modify(&self, fd: RawFd, events: u32, token: u64) -> io::Result<()> {
        let ev = epoll_event {
            events,
            data: token,
        };
        if unsafe { epoll_ctl(self.fd.as_raw_fd(), EPOLL_CTL_MOD, fd, &ev) } != 0 {
            return Err(last_os_error());
        }
        Ok(())
    }

    pub fn delete(&self, fd: RawFd) -> io::Result<()> {
        if unsafe { epoll_ctl(self.fd.as_raw_fd(), EPOLL_CTL_DEL, fd, std::ptr::null()) } != 0 {
            return Err(last_os_error());
        }
        Ok(())
    }

    pub fn wait(&self, out: &mut [epoll_event], timeout_ms: i32) -> io::Result<usize> {
        loop {
            // SAFETY: `out` slice provides valid writable memory.
            let n = unsafe {
                epoll_wait(
                    self.fd.as_raw_fd(),
                    out.as_mut_ptr(),
                    out.len().min(i32::MAX as usize) as i32,
                    timeout_ms,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            if last_os_error().raw_os_error() == Some(EINTR) {
                continue;
            }
            return Err(last_os_error());
        }
    }
}
