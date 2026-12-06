use std::ffi::c_void;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

use crate::platform::sys::{fcntl, last_os_error, timespec, EINTR, FD_CLOEXEC, F_SETFD};

pub const EVFILT_READ: i16 = -1;
pub const EVFILT_WRITE: i16 = -2;
pub const EVFILT_SIGNAL: i16 = -6;
pub const EVFILT_TIMER: i16 = -7;
#[allow(dead_code)]
pub const EVFILT_USER: i16 = -10;

pub const EV_ADD: u16 = 0x0001;
pub const EV_DELETE: u16 = 0x0002;
pub const EV_ENABLE: u16 = 0x0004;
#[allow(dead_code)]
pub const EV_DISABLE: u16 = 0x0008;
#[allow(dead_code)]
pub const EV_ONESHOT: u16 = 0x0010;
pub const EV_CLEAR: u16 = 0x0020;
pub const EV_ERROR: u16 = 0x4000;
pub const EV_EOF: u16 = 0x8000;

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct kevent {
    pub ident: usize,
    pub filter: i16,
    pub flags: u16,
    pub fflags: u32,
    pub data: isize,
    pub udata: *mut c_void,
}

const _: () = assert!(std::mem::size_of::<kevent>() == 32);

impl kevent {
    pub fn zeroed() -> Self {
        Self {
            ident: 0,
            filter: 0,
            flags: 0,
            fflags: 0,
            data: 0,
            udata: ptr::null_mut(),
        }
    }

    pub fn new(
        ident: usize,
        filter: i16,
        flags: u16,
        fflags: u32,
        data: isize,
        token: u64,
    ) -> Self {
        Self {
            ident,
            filter,
            flags,
            fflags,
            data,
            udata: token as usize as *mut c_void,
        }
    }

    #[inline]
    pub fn token(&self) -> u64 {
        self.udata as usize as u64
    }
}

extern "C" {
    fn kqueue() -> i32;
    #[link_name = "kevent"]
    fn kevent_sys(
        kq: i32,
        changelist: *const kevent,
        nchanges: i32,
        eventlist: *mut kevent,
        nevents: i32,
        timeout: *const timespec,
    ) -> i32;
}

pub struct Kqueue {
    fd: OwnedFd,
}

impl Kqueue {
    pub fn new() -> io::Result<Self> {
        let raw = unsafe { kqueue() };
        if raw < 0 {
            return Err(last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let _ = unsafe { fcntl(fd.as_raw_fd(), F_SETFD, FD_CLOEXEC) };
        Ok(Self { fd })
    }

    pub fn apply(&self, changes: &[kevent]) -> io::Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        let rc = unsafe {
            kevent_sys(
                self.fd.as_raw_fd(),
                changes.as_ptr(),
                changes.len() as i32,
                ptr::null_mut(),
                0,
                ptr::null(),
            )
        };
        if rc < 0 {
            Err(last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn add_read(&self, fd: RawFd, token: u64, edge_triggered: bool) -> io::Result<()> {
        let flags = EV_ADD | EV_ENABLE | if edge_triggered { EV_CLEAR } else { 0 };
        let ev = kevent::new(fd as usize, EVFILT_READ, flags, 0, 0, token);
        self.apply(&[ev])
    }

    pub fn add_rw(&self, fd: RawFd, token: u64, want_write: bool) -> io::Result<()> {
        let r = kevent::new(
            fd as usize,
            EVFILT_READ,
            EV_ADD | EV_ENABLE | EV_CLEAR,
            0,
            0,
            token,
        );
        if want_write {
            let w = kevent::new(
                fd as usize,
                EVFILT_WRITE,
                EV_ADD | EV_ENABLE | EV_CLEAR,
                0,
                0,
                token,
            );
            self.apply(&[r, w])
        } else {
            self.apply(&[r])
        }
    }

    #[allow(dead_code)]
    pub fn set_write(&self, fd: RawFd, token: u64, enable: bool) -> io::Result<()> {
        if enable {
            let ev = kevent::new(
                fd as usize,
                EVFILT_WRITE,
                EV_ADD | EV_ENABLE | EV_CLEAR,
                0,
                0,
                token,
            );
            self.apply(&[ev])
        } else {
            let ev = kevent::new(fd as usize, EVFILT_WRITE, EV_DELETE, 0, 0, 0);
            let _ = self.apply(&[ev]);
            Ok(())
        }
    }

    pub fn add_timer_ms(&self, ident: usize, period_ms: isize, token: u64) -> io::Result<()> {
        let ev = kevent::new(ident, EVFILT_TIMER, EV_ADD | EV_ENABLE, 0, period_ms, token);
        self.apply(&[ev])
    }

    pub fn add_signal(&self, sig: i32, token: u64) -> io::Result<()> {
        let ev = kevent::new(sig as usize, EVFILT_SIGNAL, EV_ADD | EV_ENABLE, 0, 0, token);
        self.apply(&[ev])
    }

    pub fn delete_fd(&self, fd: RawFd) {
        let changes = [
            kevent::new(fd as usize, EVFILT_READ, EV_DELETE, 0, 0, 0),
            kevent::new(fd as usize, EVFILT_WRITE, EV_DELETE, 0, 0, 0),
        ];
        // Ignore ENOENT when one of the filters wasn't registered.
        for c in &changes {
            let _ = self.apply(&[*c]);
        }
    }

    pub fn wait(&self, events: &mut [kevent], timeout_ms: i32) -> io::Result<usize> {
        self.wait_with_changes(&[], events, timeout_ms)
    }

    /// Atomically applies batched `changes` and waits for ready events in a single `kevent` syscall.
    pub fn wait_with_changes(
        &self,
        changes: &[kevent],
        events: &mut [kevent],
        timeout_ms: i32,
    ) -> io::Result<usize> {
        let ts = if timeout_ms >= 0 {
            Some(timespec {
                tv_sec: i64::from(timeout_ms / 1000),
                tv_nsec: i64::from(timeout_ms % 1000) * 1_000_000,
            })
        } else {
            None
        };
        let ts_ptr = match ts.as_ref() {
            Some(t) => t as *const timespec,
            None => ptr::null(),
        };
        let mut applied_changes = false;
        loop {
            let (ch_ptr, ch_len) = if !applied_changes && !changes.is_empty() {
                (changes.as_ptr(), changes.len() as i32)
            } else {
                (ptr::null(), 0)
            };
            let n = unsafe {
                kevent_sys(
                    self.fd.as_raw_fd(),
                    ch_ptr,
                    ch_len,
                    events.as_mut_ptr(),
                    events.len() as i32,
                    ts_ptr,
                )
            };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                applied_changes = true;
                continue;
            }
            return Err(err);
        }
    }
}
