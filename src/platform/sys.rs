#![allow(non_camel_case_types, dead_code)]

#[cfg(target_os = "linux")]
use std::ffi::c_char;
use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::time::Duration;

pub const AF_UNIX: i32 = 1;
pub const AF_INET: i32 = 2;
#[cfg(target_os = "linux")]
pub const AF_INET6: i32 = 10;
#[cfg(target_os = "macos")]
pub const AF_INET6: i32 = 30;

pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
#[cfg(target_os = "linux")]
pub const SOCK_NONBLOCK: i32 = 2048;
#[cfg(target_os = "linux")]
pub const SOCK_CLOEXEC: i32 = 524_288;

#[cfg(target_os = "linux")]
pub const SOL_SOCKET: i32 = 1;
#[cfg(target_os = "macos")]
pub const SOL_SOCKET: i32 = 0xffff;

#[cfg(target_os = "linux")]
pub const SO_REUSEADDR: i32 = 2;
#[cfg(target_os = "macos")]
pub const SO_REUSEADDR: i32 = 0x0004;

#[cfg(target_os = "linux")]
pub const SO_ERROR: i32 = 4;
#[cfg(target_os = "macos")]
pub const SO_ERROR: i32 = 0x1007;

#[cfg(target_os = "linux")]
pub const SO_REUSEPORT: i32 = 15;
#[cfg(target_os = "macos")]
pub const SO_REUSEPORT: i32 = 0x0200;
#[cfg(target_os = "linux")]
pub const SO_SNDBUF: i32 = 7;
#[cfg(target_os = "macos")]
pub const SO_SNDBUF: i32 = 0x1001;
#[cfg(target_os = "linux")]
pub const SO_RCVBUF: i32 = 8;
#[cfg(target_os = "macos")]
pub const SO_RCVBUF: i32 = 0x1002;
#[cfg(target_os = "macos")]
pub const SO_NOSIGPIPE: i32 = 0x1022;

pub const IPPROTO_TCP: i32 = 6;
pub const IPPROTO_IPV6: i32 = 41;
#[cfg(target_os = "linux")]
pub const IPV6_V6ONLY: i32 = 26;
#[cfg(target_os = "macos")]
pub const IPV6_V6ONLY: i32 = 27;

pub const TCP_NODELAY: i32 = 1;
#[cfg(target_os = "linux")]
pub const TCP_CORK: i32 = 3;
#[cfg(target_os = "linux")]
pub const TCP_ULP: i32 = 31;
#[cfg(target_os = "macos")]
pub const TCP_NOPUSH: i32 = 4;

#[cfg(target_os = "linux")]
pub const SOL_TLS: i32 = 282;
#[cfg(target_os = "linux")]
pub const TLS_TX: i32 = 1;
#[cfg(target_os = "linux")]
pub const TLS_RX: i32 = 2;
#[cfg(target_os = "linux")]
pub const TLS_TX_ZEROCOPY_RO: i32 = 3;
#[cfg(target_os = "linux")]
pub const TLS_RX_EXPECT_NO_PAD: i32 = 4;
#[cfg(target_os = "linux")]
pub const TLS_SET_RECORD_TYPE: i32 = 1;
#[cfg(target_os = "linux")]
pub const TLS_1_3_VERSION: u16 = 0x0304;
#[cfg(target_os = "linux")]
pub const TLS_CIPHER_AES_GCM_128: u16 = 51;
#[cfg(target_os = "linux")]
pub const TLS_CIPHER_AES_GCM_256: u16 = 52;
#[cfg(target_os = "linux")]
pub const TLS_CIPHER_CHACHA20_POLY1305: u16 = 54;

pub const F_GETFD: i32 = 1;
pub const F_SETFD: i32 = 2;
pub const F_GETFL: i32 = 3;
pub const F_SETFL: i32 = 4;
pub const FD_CLOEXEC: i32 = 1;
#[cfg(target_os = "linux")]
pub const O_NONBLOCK: i32 = 2048;
#[cfg(target_os = "macos")]
pub const O_NONBLOCK: i32 = 0x0004;

#[cfg(target_os = "linux")]
pub const O_RDONLY: u64 = 0;
#[cfg(target_os = "linux")]
pub const O_CLOEXEC: u64 = 524_288;
#[cfg(target_os = "linux")]
pub const SYS_OPENAT2: i64 = 437;
#[cfg(target_os = "linux")]
pub const RESOLVE_NO_MAGICLINKS: u64 = 2;
#[cfg(target_os = "linux")]
pub const RESOLVE_BENEATH: u64 = 8;

pub const MSG_PEEK: i32 = 2;
#[cfg(target_os = "linux")]
pub const MSG_DONTWAIT: i32 = 64;
#[cfg(target_os = "macos")]
pub const MSG_DONTWAIT: i32 = 0x80;
#[cfg(target_os = "linux")]
pub const MSG_NOSIGNAL: i32 = 16_384;
#[cfg(target_os = "macos")]
pub const MSG_NOSIGNAL: i32 = 0;
#[cfg(target_os = "linux")]
pub const MSG_MORE: i32 = 32_768;
#[cfg(target_os = "macos")]
pub const MSG_MORE: i32 = 0;

pub const SHUT_RD: i32 = 0;
pub const SHUT_WR: i32 = 1;
pub const SHUT_RDWR: i32 = 2;

#[cfg(target_os = "linux")]
pub const EPOLL_CLOEXEC: i32 = 524_288;
#[cfg(target_os = "linux")]
pub const EPOLL_CTL_ADD: i32 = 1;
#[cfg(target_os = "linux")]
pub const EPOLL_CTL_DEL: i32 = 2;
#[cfg(target_os = "linux")]
pub const EPOLL_CTL_MOD: i32 = 3;
#[cfg(target_os = "linux")]
pub const EPOLLIN: u32 = 0x001;
#[cfg(target_os = "linux")]
pub const EPOLLOUT: u32 = 0x004;
#[cfg(target_os = "linux")]
pub const EPOLLERR: u32 = 0x008;
#[cfg(target_os = "linux")]
pub const EPOLLHUP: u32 = 0x010;
#[cfg(target_os = "linux")]
pub const EPOLLRDHUP: u32 = 0x2000;
#[cfg(target_os = "linux")]
pub const EPOLLET: u32 = 1 << 31;

#[cfg(target_os = "linux")]
pub const POLLIN: u32 = 0x001;
#[cfg(target_os = "linux")]
pub const POLLOUT: u32 = 0x004;
#[cfg(target_os = "linux")]
pub const POLLERR: u32 = 0x008;
#[cfg(target_os = "linux")]
pub const POLLHUP: u32 = 0x010;
#[cfg(target_os = "linux")]
pub const POLLRDHUP: u32 = 0x2000;

#[cfg(target_os = "linux")]
pub const EFD_NONBLOCK: i32 = 2048;
#[cfg(target_os = "linux")]
pub const EFD_CLOEXEC: i32 = 524_288;
#[cfg(target_os = "linux")]
pub const SFD_NONBLOCK: i32 = 2048;
#[cfg(target_os = "linux")]
pub const SFD_CLOEXEC: i32 = 524_288;
#[cfg(target_os = "linux")]
pub const TFD_NONBLOCK: i32 = 2048;
#[cfg(target_os = "linux")]
pub const TFD_CLOEXEC: i32 = 524_288;
#[cfg(target_os = "linux")]
pub const CLOCK_MONOTONIC: i32 = 1;

#[cfg(target_os = "linux")]
pub const RLIMIT_NOFILE: i32 = 7;
#[cfg(target_os = "macos")]
pub const RLIMIT_NOFILE: i32 = 8;

pub const SIGINT: i32 = 2;
pub const SIGPIPE: i32 = 13;
pub const SIGTERM: i32 = 15;
#[cfg(target_os = "linux")]
pub const SIG_BLOCK: i32 = 0;
#[cfg(target_os = "macos")]
pub const SIG_BLOCK: i32 = 1;
pub const SIG_IGN: usize = 1;

#[cfg(target_os = "linux")]
pub const PROT_READ: i32 = 1;
#[cfg(target_os = "linux")]
pub const PROT_WRITE: i32 = 2;
#[cfg(target_os = "linux")]
pub const MAP_SHARED: i32 = 1;
#[cfg(target_os = "linux")]
pub const MAP_PRIVATE: i32 = 2;
#[cfg(target_os = "linux")]
pub const MAP_ANONYMOUS: i32 = 32;
#[cfg(target_os = "linux")]
pub const MAP_POPULATE: i32 = 32_768;
#[cfg(target_os = "linux")]
pub const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
#[cfg(target_os = "linux")]
pub const EAGAIN: i32 = 11;
#[cfg(target_os = "macos")]
pub const EAGAIN: i32 = 35;
pub const ENOMEM: i32 = 12;
pub const ENFILE: i32 = 23;
pub const EMFILE: i32 = 24;
pub const EPIPE: i32 = 32;
#[cfg(target_os = "linux")]
pub const ETIME: i32 = 62;
#[cfg(target_os = "linux")]
pub const ECONNRESET: i32 = 104;
#[cfg(target_os = "macos")]
pub const ECONNRESET: i32 = 54;
#[cfg(target_os = "linux")]
pub const ENOBUFS: i32 = 105;
#[cfg(target_os = "linux")]
pub const EINPROGRESS: i32 = 115;
#[cfg(target_os = "macos")]
pub const EINPROGRESS: i32 = 36;
#[cfg(target_os = "linux")]
pub const ECANCELED: i32 = 125;

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct sockaddr_in {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: u32,
    pub sin_zero: [u8; 8],
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct sockaddr_in {
    pub sin_len: u8,
    pub sin_family: u8,
    pub sin_port: u16,
    pub sin_addr: u32,
    pub sin_zero: [u8; 8],
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct sockaddr_in6 {
    pub sin6_family: u16,
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct sockaddr_in6 {
    pub sin6_len: u8,
    pub sin6_family: u8,
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct sockaddr_un {
    pub sun_family: u16,
    pub sun_path: [u8; 108],
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct sockaddr_un {
    pub sun_len: u8,
    pub sun_family: u8,
    pub sun_path: [u8; 104],
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct sockaddr_storage {
    pub ss_family: u16,
    pub _pad: [u8; 126],
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct sockaddr_storage {
    pub ss_len: u8,
    pub ss_family: u8,
    pub _pad: [u8; 126],
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct open_how {
    pub flags: u64,
    pub mode: u64,
    pub resolve: u64,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct epoll_event {
    pub events: u32,
    pub data: u64,
}

#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct epoll_event {
    pub events: u32,
    pub data: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct itimerspec {
    pub it_interval: timespec,
    pub it_value: timespec,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct rlimit {
    pub rlim_cur: u64,
    pub rlim_max: u64,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct sigset_t {
    pub bits: [u64; 16],
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct sigset_t {
    pub bits: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct signalfd_siginfo {
    pub ssi_signo: u32,
    pub _rest: [u8; 124],
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const _: () = assert!(size_of::<epoll_event>() == 12);
#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
const _: () = assert!(size_of::<epoll_event>() == 16);
const _: () = assert!(size_of::<sockaddr_in>() == 16);
const _: () = assert!(size_of::<sockaddr_in6>() == 28);
#[cfg(target_os = "linux")]
const _: () = assert!(size_of::<sockaddr_un>() == 110);
#[cfg(target_os = "macos")]
const _: () = assert!(size_of::<sockaddr_un>() == 106);
const _: () = assert!(size_of::<sockaddr_storage>() == 128);
#[cfg(target_os = "linux")]
const _: () = assert!(size_of::<open_how>() == 24);
#[cfg(target_os = "linux")]
const _: () = assert!(size_of::<itimerspec>() == 32);
const _: () = assert!(size_of::<rlimit>() == 16);
#[cfg(target_os = "linux")]
const _: () = assert!(size_of::<sigset_t>() == 128);
#[cfg(target_os = "macos")]
const _: () = assert!(size_of::<sigset_t>() == 4);
#[cfg(target_os = "linux")]
const _: () = assert!(size_of::<signalfd_siginfo>() == 128);

extern "C" {
    pub fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    pub fn setsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *const c_void,
        optlen: u32,
    ) -> i32;
    pub fn getsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> i32;
    pub fn bind(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
    pub fn connect(fd: i32, addr: *const c_void, addrlen: u32) -> i32;
    pub fn listen(fd: i32, backlog: i32) -> i32;
    pub fn accept(fd: i32, addr: *mut c_void, addrlen: *mut u32) -> i32;
    #[cfg(target_os = "linux")]
    pub fn accept4(fd: i32, addr: *mut c_void, addrlen: *mut u32, flags: i32) -> i32;
    pub fn getsockname(fd: i32, addr: *mut sockaddr_storage, addrlen: *mut u32) -> i32;
    pub fn getpeername(fd: i32, addr: *mut sockaddr_storage, addrlen: *mut u32) -> i32;
    pub fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    pub fn write(fd: i32, buf: *const c_void, count: usize) -> isize;
    pub fn recv(fd: i32, buf: *mut c_void, len: usize, flags: i32) -> isize;
    pub fn send(fd: i32, buf: *const c_void, len: usize, flags: i32) -> isize;
    #[cfg(target_os = "linux")]
    pub fn sendmsg(fd: i32, msg: *const msghdr, flags: i32) -> isize;
    #[cfg(target_os = "linux")]
    pub fn sendfile(out_fd: i32, in_fd: i32, offset: *mut i64, count: usize) -> isize;
    #[cfg(target_os = "macos")]
    #[link_name = "sendfile"]
    pub fn sendfile_darwin(
        in_fd: i32,
        out_fd: i32,
        offset: i64,
        len: *mut i64,
        hdtr: *mut c_void,
        flags: i32,
    ) -> i32;
    pub fn shutdown(fd: i32, how: i32) -> i32;
    pub fn close(fd: i32) -> i32;
    pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    pub fn pipe(fds: *mut i32) -> i32;

    #[cfg(target_os = "linux")]
    pub fn epoll_create1(flags: i32) -> i32;
    #[cfg(target_os = "linux")]
    pub fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *const epoll_event) -> i32;
    #[cfg(target_os = "linux")]
    pub fn epoll_wait(epfd: i32, events: *mut epoll_event, maxevents: i32, timeout: i32) -> i32;

    #[cfg(target_os = "linux")]
    pub fn eventfd(initval: u32, flags: i32) -> i32;
    #[cfg(target_os = "linux")]
    pub fn signalfd(fd: i32, mask: *const sigset_t, flags: i32) -> i32;
    #[cfg(target_os = "linux")]
    pub fn timerfd_create(clockid: i32, flags: i32) -> i32;
    #[cfg(target_os = "linux")]
    pub fn timerfd_settime(
        fd: i32,
        flags: i32,
        new_value: *const itimerspec,
        old_value: *mut itimerspec,
    ) -> i32;

    pub fn getrlimit(resource: i32, rlim: *mut rlimit) -> i32;
    pub fn setrlimit(resource: i32, rlim: *const rlimit) -> i32;
    pub fn signal(signum: i32, handler: usize) -> usize;
    pub fn pthread_sigmask(how: i32, set: *const sigset_t, oldset: *mut sigset_t) -> i32;

    #[cfg(target_os = "linux")]
    pub fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    #[cfg(target_os = "linux")]
    pub fn munmap(addr: *mut c_void, length: usize) -> i32;
    #[cfg(target_os = "linux")]
    pub fn syscall(number: i64, ...) -> i64;
}

pub fn last_os_error() -> io::Error {
    io::Error::last_os_error()
}

pub fn set_nonblocking_cloexec(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { fcntl(fd, F_GETFL) };
    if flags < 0 {
        return Err(last_os_error());
    }
    if unsafe { fcntl(fd, F_SETFL, flags | O_NONBLOCK) } < 0 {
        return Err(last_os_error());
    }
    let fdflags = unsafe { fcntl(fd, F_GETFD) };
    if fdflags >= 0 {
        let _ = unsafe { fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC) };
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn set_nosigpipe(fd: RawFd) {
    let one: i32 = 1;
    let _ = unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            (&one as *const i32).cast(),
            size_of::<i32>() as u32,
        )
    };
}

#[cfg(target_os = "linux")]
pub fn set_nosigpipe(_fd: RawFd) {}

pub fn raise_nofile_limit() -> io::Result<()> {
    let mut lim: rlimit = unsafe { zeroed() };
    if unsafe { getrlimit(RLIMIT_NOFILE, &mut lim) } != 0 {
        return Err(last_os_error());
    }
    #[cfg(target_os = "macos")]
    let target = lim.rlim_max.min(10_240);
    #[cfg(target_os = "linux")]
    let target = lim.rlim_max;
    if lim.rlim_cur < target {
        lim.rlim_cur = target;
        if unsafe { setrlimit(RLIMIT_NOFILE, &lim) } != 0 {
            return Err(last_os_error());
        }
    }
    Ok(())
}

pub fn ignore_sigpipe() -> io::Result<()> {
    let prev = unsafe { signal(SIGPIPE, SIG_IGN) };
    if prev == !0usize {
        return Err(last_os_error());
    }
    Ok(())
}

pub fn block_termination_signals() -> io::Result<sigset_t> {
    #[cfg(target_os = "linux")]
    let mut set = sigset_t { bits: [0; 16] };
    #[cfg(target_os = "macos")]
    let mut set = sigset_t { bits: 0 };
    set_sigbit(&mut set, SIGINT);
    set_sigbit(&mut set, SIGTERM);
    let rc = unsafe { pthread_sigmask(SIG_BLOCK, &set, std::ptr::null_mut()) };
    if rc != 0 {
        return Err(io::Error::from_raw_os_error(rc));
    }
    Ok(set)
}

fn set_sigbit(set: &mut sigset_t, sig: i32) {
    let bit = (sig - 1) as usize;
    #[cfg(target_os = "linux")]
    {
        set.bits[bit / 64] |= 1u64 << (bit % 64);
    }
    #[cfg(target_os = "macos")]
    {
        set.bits |= 1u32 << bit;
    }
}

/// Cross-platform reactor wakeup primitive: single `eventfd` on Linux, non-blocking self-pipe on macOS.
pub struct WakeFd {
    #[cfg(target_os = "linux")]
    fd: OwnedFd,
    #[cfg(target_os = "macos")]
    read_fd: OwnedFd,
    #[cfg(target_os = "macos")]
    write_fd: OwnedFd,
}

impl WakeFd {
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            Ok(Self {
                fd: create_eventfd()?,
            })
        }
        #[cfg(target_os = "macos")]
        {
            let mut fds = [0i32; 2];
            if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
                return Err(last_os_error());
            }
            let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            set_nonblocking_cloexec(r.as_raw_fd())?;
            set_nonblocking_cloexec(w.as_raw_fd())?;
            Ok(Self {
                read_fd: r,
                write_fd: w,
            })
        }
    }

    #[inline]
    pub fn read_raw_fd(&self) -> RawFd {
        #[cfg(target_os = "linux")]
        {
            self.fd.as_raw_fd()
        }
        #[cfg(target_os = "macos")]
        {
            self.read_fd.as_raw_fd()
        }
    }

    pub fn signal(&self) {
        #[cfg(target_os = "linux")]
        {
            signal_eventfd(self.fd.as_raw_fd());
        }
        #[cfg(target_os = "macos")]
        {
            let byte: u8 = 1;
            loop {
                let n = unsafe { write(self.write_fd.as_raw_fd(), (&byte as *const u8).cast(), 1) };
                if n == 1 {
                    return;
                }
                if last_os_error().raw_os_error() == Some(EINTR) {
                    continue;
                }
                // Pipe full (EAGAIN) already guarantees reader wakeup.
                return;
            }
        }
    }

    pub fn drain(&self) {
        #[cfg(target_os = "linux")]
        {
            drain_eventfd(self.fd.as_raw_fd());
        }
        #[cfg(target_os = "macos")]
        {
            let mut buf = [0u8; 64];
            loop {
                let n = unsafe {
                    read(
                        self.read_fd.as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                    )
                };
                if n > 0 {
                    continue;
                }
                if n < 0 && last_os_error().raw_os_error() == Some(EINTR) {
                    continue;
                }
                break;
            }
        }
    }
}

fn make_sockaddr_in(v4: SocketAddrV4) -> sockaddr_in {
    #[cfg(target_os = "linux")]
    {
        sockaddr_in {
            sin_family: AF_INET as u16,
            sin_port: v4.port().to_be(),
            sin_addr: u32::from_ne_bytes(v4.ip().octets()),
            sin_zero: [0; 8],
        }
    }
    #[cfg(target_os = "macos")]
    {
        sockaddr_in {
            sin_len: size_of::<sockaddr_in>() as u8,
            sin_family: AF_INET as u8,
            sin_port: v4.port().to_be(),
            sin_addr: u32::from_ne_bytes(v4.ip().octets()),
            sin_zero: [0; 8],
        }
    }
}

fn make_sockaddr_in6(v6: SocketAddrV6) -> sockaddr_in6 {
    #[cfg(target_os = "linux")]
    {
        sockaddr_in6 {
            sin6_family: AF_INET6 as u16,
            sin6_port: v6.port().to_be(),
            sin6_flowinfo: v6.flowinfo(),
            sin6_addr: v6.ip().octets(),
            sin6_scope_id: v6.scope_id(),
        }
    }
    #[cfg(target_os = "macos")]
    {
        sockaddr_in6 {
            sin6_len: size_of::<sockaddr_in6>() as u8,
            sin6_family: AF_INET6 as u8,
            sin6_port: v6.port().to_be(),
            sin6_flowinfo: v6.flowinfo(),
            sin6_addr: v6.ip().octets(),
            sin6_scope_id: v6.scope_id(),
        }
    }
}

fn make_sockaddr_un(path: &Path) -> io::Result<(sockaddr_un, u32)> {
    let bytes = path.as_os_str().as_bytes();
    let max_len = {
        let dummy: sockaddr_un = unsafe { zeroed() };
        dummy.sun_path.len() - 1
    };
    if bytes.is_empty() || bytes.len() > max_len || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Unix socket path length or interior NUL",
        ));
    }
    let mut sun: sockaddr_un = unsafe { zeroed() };
    #[cfg(target_os = "linux")]
    {
        sun.sun_family = AF_UNIX as u16;
    }
    #[cfg(target_os = "macos")]
    {
        sun.sun_family = AF_UNIX as u8;
    }
    sun.sun_path[..bytes.len()].copy_from_slice(bytes);
    let addr_len = (2 + bytes.len() + 1) as u32;
    #[cfg(target_os = "macos")]
    {
        sun.sun_len = addr_len as u8;
    }
    Ok((sun, addr_len))
}

fn new_nonblocking_socket(domain: i32) -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    {
        let raw = unsafe { socket(domain, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
    #[cfg(target_os = "macos")]
    {
        let raw = unsafe { socket(domain, SOCK_STREAM, 0) };
        if raw < 0 {
            return Err(last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        set_nonblocking_cloexec(fd.as_raw_fd())?;
        set_nosigpipe(fd.as_raw_fd());
        Ok(fd)
    }
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct tls_crypto_info {
    pub version: u16,
    pub cipher_type: u16,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct tls12_crypto_info_aes_gcm_128 {
    pub info: tls_crypto_info,
    pub iv: [u8; 8],
    pub key: [u8; 16],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct tls12_crypto_info_aes_gcm_256 {
    pub info: tls_crypto_info,
    pub iv: [u8; 8],
    pub key: [u8; 32],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct tls12_crypto_info_chacha20_poly1305 {
    pub info: tls_crypto_info,
    pub iv: [u8; 12],
    pub key: [u8; 32],
    pub rec_seq: [u8; 8],
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct iovec {
    pub iov_base: *mut c_void,
    pub iov_len: usize,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct msghdr {
    pub msg_name: *mut c_void,
    pub msg_namelen: u32,
    pub _pad1: u32,
    pub msg_iov: *mut iovec,
    pub msg_iovlen: usize,
    pub msg_control: *mut c_void,
    pub msg_controllen: usize,
    pub msg_flags: i32,
    pub _pad2: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct cmsghdr {
    pub cmsg_len: usize,
    pub cmsg_level: i32,
    pub cmsg_type: i32,
}

#[cfg(target_os = "linux")]
const _: () = assert!(size_of::<tls12_crypto_info_aes_gcm_128>() == 40);
#[cfg(target_os = "linux")]
const _: () = assert!(size_of::<tls12_crypto_info_aes_gcm_256>() == 56);
#[cfg(target_os = "linux")]
const _: () = assert!(size_of::<tls12_crypto_info_chacha20_poly1305>() == 56);
#[cfg(target_os = "linux")]
const _: () = assert!(size_of::<cmsghdr>() == 16);

#[cfg(target_os = "linux")]
/// Best-effort non-blocking TLS 1.3 `close_notify` alert sent over a Linux kTLS TX socket.
pub fn ktls_send_close_notify(fd: RawFd) {
    let mut alert: [u8; 2] = [1, 0]; // warning(1), close_notify(0)
    let mut iov = iovec {
        iov_base: alert.as_mut_ptr().cast(),
        iov_len: alert.len(),
    };
    #[repr(C, align(8))]
    struct CtrlBuf {
        hdr: cmsghdr,
        record_type: u8,
        _pad: [u8; 7],
    }
    let mut ctrl = CtrlBuf {
        hdr: cmsghdr {
            cmsg_len: size_of::<cmsghdr>() + 1,
            cmsg_level: SOL_TLS,
            cmsg_type: TLS_SET_RECORD_TYPE,
        },
        record_type: 21, // TLS alert record type
        _pad: [0; 7],
    };
    let msg = msghdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        _pad1: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: (&mut ctrl as *mut CtrlBuf).cast(),
        msg_controllen: size_of::<CtrlBuf>(),
        msg_flags: 0,
        _pad2: 0,
    };
    unsafe {
        let _ = sendmsg(fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
    }
}

pub fn create_listener(addr: SocketAddr, backlog: i32) -> io::Result<(OwnedFd, SocketAddr)> {
    create_listener_inner(addr, backlog, false)
}

pub fn create_listener_reuseport(
    addr: SocketAddr,
    backlog: i32,
) -> io::Result<(OwnedFd, SocketAddr)> {
    create_listener_inner(addr, backlog, true)
}

/// Adopts a pre-bound, already-listening socket file descriptor (e.g., from `systemd`
/// `LISTEN_FDS` socket activation or zero-downtime binary handoff), sets `O_NONBLOCK` +
/// `FD_CLOEXEC`, and reads its local bound address via `getsockname(2)`.
pub fn adopt_inherited_listener(raw_fd: RawFd) -> io::Result<(OwnedFd, SocketAddr)> {
    if raw_fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "inherited listener fd must be >= 0",
        ));
    }
    set_nonblocking_cloexec(raw_fd)?;
    let mut storage: sockaddr_storage = unsafe { zeroed() };
    let mut len = size_of::<sockaddr_storage>() as u32;
    if unsafe { getsockname(raw_fd, &mut storage, &mut len) } != 0 {
        return Err(last_os_error());
    }
    let bound_addr = decode_sockaddr(&storage).unwrap_or_else(|| {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    });
    // SAFETY: Caller transfers ownership of the valid open listening descriptor `raw_fd`.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    Ok((fd, bound_addr))
}

fn create_listener_inner(
    addr: SocketAddr,
    backlog: i32,
    reuseport: bool,
) -> io::Result<(OwnedFd, SocketAddr)> {
    let domain = match addr {
        SocketAddr::V4(_) => AF_INET,
        SocketAddr::V6(_) => AF_INET6,
    };
    let fd = new_nonblocking_socket(domain)?;

    let one: i32 = 1;
    if unsafe {
        setsockopt(
            fd.as_raw_fd(),
            SOL_SOCKET,
            SO_REUSEADDR,
            (&one as *const i32).cast(),
            size_of::<i32>() as u32,
        )
    } != 0
    {
        return Err(last_os_error());
    }
    if reuseport
        && unsafe {
            setsockopt(
                fd.as_raw_fd(),
                SOL_SOCKET,
                SO_REUSEPORT,
                (&one as *const i32).cast(),
                size_of::<i32>() as u32,
            )
        } != 0
    {
        return Err(last_os_error());
    }

    match addr {
        SocketAddr::V4(v4) => {
            let sin = make_sockaddr_in(v4);
            if unsafe {
                bind(
                    fd.as_raw_fd(),
                    (&sin as *const sockaddr_in).cast(),
                    size_of::<sockaddr_in>() as u32,
                )
            } != 0
            {
                return Err(last_os_error());
            }
        }
        SocketAddr::V6(v6) => {
            // When binding `[::]`, enable dual-stack so IPv4 clients connect seamlessly too.
            if v6.ip().is_unspecified() {
                let zero: i32 = 0;
                let _ = unsafe {
                    setsockopt(
                        fd.as_raw_fd(),
                        IPPROTO_IPV6,
                        IPV6_V6ONLY,
                        (&zero as *const i32).cast(),
                        size_of::<i32>() as u32,
                    )
                };
            }
            let sin6 = make_sockaddr_in6(v6);
            if unsafe {
                bind(
                    fd.as_raw_fd(),
                    (&sin6 as *const sockaddr_in6).cast(),
                    size_of::<sockaddr_in6>() as u32,
                )
            } != 0
            {
                return Err(last_os_error());
            }
        }
    }

    if unsafe { listen(fd.as_raw_fd(), backlog) } != 0 {
        return Err(last_os_error());
    }

    let mut storage: sockaddr_storage = unsafe { zeroed() };
    let mut len = size_of::<sockaddr_storage>() as u32;
    if unsafe { getsockname(fd.as_raw_fd(), &mut storage, &mut len) } != 0 {
        return Err(last_os_error());
    }
    let bound_addr = decode_sockaddr(&storage)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unknown bound address family"))?;

    Ok((fd, bound_addr))
}

/// Creates a non-blocking Unix Domain Socket (`AF_UNIX`) listener at `path`,
/// safely unlinking any stale socket file at that path first.
pub fn create_unix_listener(path: &Path, backlog: i32) -> io::Result<OwnedFd> {
    let (sun, addr_len) = make_sockaddr_un(path)?;
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() {
            let _ = std::fs::remove_file(path);
        } else {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "path exists and is not a Unix domain socket",
            ));
        }
    }
    let fd = new_nonblocking_socket(AF_UNIX)?;
    if unsafe { bind(fd.as_raw_fd(), (&sun as *const sockaddr_un).cast(), addr_len) } != 0 {
        return Err(last_os_error());
    }
    if unsafe { listen(fd.as_raw_fd(), backlog) } != 0 {
        let _ = std::fs::remove_file(path);
        return Err(last_os_error());
    }
    Ok(fd)
}

pub fn accept_nonblocking(listen_fd: RawFd) -> i32 {
    #[cfg(target_os = "linux")]
    {
        unsafe {
            accept4(
                listen_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                SOCK_NONBLOCK | SOCK_CLOEXEC,
            )
        }
    }
    #[cfg(target_os = "macos")]
    {
        let fd = unsafe { accept(listen_fd, std::ptr::null_mut(), std::ptr::null_mut()) };
        if fd >= 0 {
            if set_nonblocking_cloexec(fd).is_err() {
                unsafe { close(fd) };
                return -1;
            }
            set_nosigpipe(fd);
        }
        fd
    }
}

/// Initiates a non-blocking TCP connection. Returns `(fd, true)` if connected immediately,
/// or `(fd, false)` if `EINPROGRESS` (caller should await writability + `get_so_error`).
pub fn connect_tcp_nonblocking(addr: SocketAddr) -> io::Result<(OwnedFd, bool)> {
    let domain = match addr {
        SocketAddr::V4(_) => AF_INET,
        SocketAddr::V6(_) => AF_INET6,
    };
    let fd = new_nonblocking_socket(domain)?;
    set_tcp_nodelay(fd.as_raw_fd(), true);

    let rc = match addr {
        SocketAddr::V4(v4) => {
            let sin = make_sockaddr_in(v4);
            unsafe {
                connect(
                    fd.as_raw_fd(),
                    (&sin as *const sockaddr_in).cast(),
                    size_of::<sockaddr_in>() as u32,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sin6 = make_sockaddr_in6(v6);
            unsafe {
                connect(
                    fd.as_raw_fd(),
                    (&sin6 as *const sockaddr_in6).cast(),
                    size_of::<sockaddr_in6>() as u32,
                )
            }
        }
    };
    if rc == 0 {
        return Ok((fd, true));
    }
    let err = last_os_error();
    if err.raw_os_error() == Some(EINPROGRESS) {
        Ok((fd, false))
    } else {
        Err(err)
    }
}

/// Initiates a non-blocking `AF_UNIX` stream connection.
pub fn connect_unix_nonblocking(path: &Path) -> io::Result<(OwnedFd, bool)> {
    let (sun, addr_len) = make_sockaddr_un(path)?;
    let fd = new_nonblocking_socket(AF_UNIX)?;
    let rc = unsafe { connect(fd.as_raw_fd(), (&sun as *const sockaddr_un).cast(), addr_len) };
    if rc == 0 {
        return Ok((fd, true));
    }
    let err = last_os_error();
    if err.raw_os_error() == Some(EINPROGRESS) {
        Ok((fd, false))
    } else {
        Err(err)
    }
}

pub fn get_so_error(fd: RawFd) -> io::Result<()> {
    let mut err: i32 = 0;
    let mut len = size_of::<i32>() as u32;
    if unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_ERROR,
            (&mut err as *mut i32).cast(),
            &mut len,
        )
    } != 0
    {
        return Err(last_os_error());
    }
    if err == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(err))
    }
}

pub fn peer_addr(fd: RawFd) -> Option<SocketAddr> {
    let mut storage: sockaddr_storage = unsafe { zeroed() };
    let mut len = size_of::<sockaddr_storage>() as u32;
    if unsafe { getpeername(fd, &mut storage, &mut len) } != 0 {
        return None;
    }
    decode_sockaddr(&storage)
}

fn decode_sockaddr(storage: &sockaddr_storage) -> Option<SocketAddr> {
    let family = i32::from(storage.ss_family);
    if family == AF_INET {
        let sin = unsafe { *(storage as *const sockaddr_storage as *const sockaddr_in) };
        let ip = Ipv4Addr::from(sin.sin_addr.to_ne_bytes());
        Some(SocketAddr::V4(SocketAddrV4::new(
            ip,
            u16::from_be(sin.sin_port),
        )))
    } else if family == AF_INET6 {
        let sin6 = unsafe { *(storage as *const sockaddr_storage as *const sockaddr_in6) };
        let v6 = Ipv6Addr::from(sin6.sin6_addr);
        let port = u16::from_be(sin6.sin6_port);
        if let Some(v4) = v6.to_ipv4_mapped() {
            Some(SocketAddr::new(IpAddr::V4(v4), port))
        } else {
            Some(SocketAddr::V6(SocketAddrV6::new(
                v6,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
pub fn openat2_beneath(dir_fd: RawFd, rel_path: &str) -> io::Result<OwnedFd> {
    if rel_path.is_empty() || rel_path.as_bytes().contains(&0) {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    let mut cpath = Vec::with_capacity(rel_path.len() + 1);
    cpath.extend_from_slice(rel_path.as_bytes());
    cpath.push(0);

    let how = open_how {
        flags: O_RDONLY | O_CLOEXEC,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS,
    };
    let rc = unsafe {
        syscall(
            SYS_OPENAT2,
            dir_fd as isize,
            cpath.as_ptr() as *const c_char,
            &how as *const open_how,
            size_of::<open_how>(),
        )
    };
    if rc < 0 {
        Err(last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(rc as i32) })
    }
}

#[inline]
pub fn set_tcp_nodelay(fd: RawFd, enabled: bool) {
    let val: i32 = i32::from(enabled);
    unsafe {
        setsockopt(
            fd,
            IPPROTO_TCP,
            TCP_NODELAY,
            (&val as *const i32).cast(),
            size_of::<i32>() as u32,
        );
    }
}

#[inline]
pub fn set_tcp_cork(fd: RawFd, enabled: bool) {
    let val: i32 = i32::from(enabled);
    #[cfg(target_os = "linux")]
    let opt = TCP_CORK;
    #[cfg(target_os = "macos")]
    let opt = TCP_NOPUSH;
    unsafe {
        setsockopt(
            fd,
            IPPROTO_TCP,
            opt,
            (&val as *const i32).cast(),
            size_of::<i32>() as u32,
        );
    }
}

pub fn send_best_effort(fd: RawFd, data: &[u8]) {
    let mut sent = 0;
    while sent < data.len() {
        let n = unsafe {
            send(
                fd,
                data.as_ptr().add(sent).cast(),
                data.len() - sent,
                MSG_NOSIGNAL | MSG_DONTWAIT,
            )
        };
        if n > 0 {
            sent += n as usize;
        } else if n < 0 && last_os_error().raw_os_error() == Some(EINTR) {
            continue;
        } else {
            break;
        }
    }
}

/// Binds a non-blocking UDP socket with `SO_REUSEADDR` and `SO_REUSEPORT` enabled so multiple
/// HTTP/3 QUIC worker threads can share one UDP port with kernel 4-tuple RSS hashing.
pub fn bind_reuseport_udp(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let family = match addr {
        SocketAddr::V4(_) => AF_INET,
        SocketAddr::V6(_) => AF_INET6,
    };
    #[cfg(target_os = "linux")]
    let raw = unsafe { socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    #[cfg(target_os = "macos")]
    let raw = unsafe { socket(family, SOCK_DGRAM, 0) };
    if raw < 0 {
        return Err(last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    #[cfg(target_os = "macos")]
    {
        set_nonblocking_cloexec(owned.as_raw_fd())?;
        set_nosigpipe(owned.as_raw_fd());
    }
    let one: i32 = 1;
    unsafe {
        let _ = setsockopt(
            owned.as_raw_fd(),
            SOL_SOCKET,
            SO_REUSEADDR,
            (&one as *const i32).cast(),
            size_of::<i32>() as u32,
        );
        let _ = setsockopt(
            owned.as_raw_fd(),
            SOL_SOCKET,
            SO_REUSEPORT,
            (&one as *const i32).cast(),
            size_of::<i32>() as u32,
        );
        // Tune QUIC/HTTP3 UDP socket buffers up to 4 MiB (with graceful fallback on capped kernels).
        for &buf_sz in &[4 * 1024 * 1024i32, 2 * 1024 * 1024, 1024 * 1024] {
            if setsockopt(
                owned.as_raw_fd(),
                SOL_SOCKET,
                SO_RCVBUF,
                (&buf_sz as *const i32).cast(),
                size_of::<i32>() as u32,
            ) == 0
            {
                break;
            }
        }
        for &buf_sz in &[4 * 1024 * 1024i32, 2 * 1024 * 1024, 1024 * 1024] {
            if setsockopt(
                owned.as_raw_fd(),
                SOL_SOCKET,
                SO_SNDBUF,
                (&buf_sz as *const i32).cast(),
                size_of::<i32>() as u32,
            ) == 0
            {
                break;
            }
        }
    }
    let bind_rc = match addr {
        SocketAddr::V4(v4) => {
            let mut sin: sockaddr_in = unsafe { zeroed() };
            #[cfg(target_os = "macos")]
            {
                sin.sin_len = size_of::<sockaddr_in>() as u8;
                sin.sin_family = AF_INET as u8;
            }
            #[cfg(target_os = "linux")]
            {
                sin.sin_family = AF_INET as u16;
            }
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = u32::from_ne_bytes(v4.ip().octets());
            unsafe {
                bind(
                    owned.as_raw_fd(),
                    (&sin as *const sockaddr_in).cast(),
                    size_of::<sockaddr_in>() as u32,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let mut sin6: sockaddr_in6 = unsafe { zeroed() };
            #[cfg(target_os = "macos")]
            {
                sin6.sin6_len = size_of::<sockaddr_in6>() as u8;
                sin6.sin6_family = AF_INET6 as u8;
            }
            #[cfg(target_os = "linux")]
            {
                sin6.sin6_family = AF_INET6 as u16;
            }
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr = v6.ip().octets();
            sin6.sin6_scope_id = v6.scope_id();
            unsafe {
                bind(
                    owned.as_raw_fd(),
                    (&sin6 as *const sockaddr_in6).cast(),
                    size_of::<sockaddr_in6>() as u32,
                )
            }
        }
    };
    if bind_rc != 0 {
        return Err(last_os_error());
    }
    use std::os::fd::IntoRawFd;
    Ok(unsafe { std::net::UdpSocket::from_raw_fd(owned.into_raw_fd()) })
}

#[cfg(target_os = "linux")]
pub fn create_eventfd() -> io::Result<OwnedFd> {
    let raw = unsafe { eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
    if raw < 0 {
        return Err(last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[cfg(target_os = "linux")]
pub fn signal_eventfd(fd: RawFd) {
    let val: u64 = 1;
    loop {
        let n = unsafe { write(fd, (&val as *const u64).cast(), size_of::<u64>()) };
        if n == size_of::<u64>() as isize {
            return;
        }
        if last_os_error().raw_os_error() == Some(EINTR) {
            continue;
        }
        return;
    }
}

#[cfg(target_os = "linux")]
pub fn drain_eventfd(fd: RawFd) {
    let mut val: u64 = 0;
    let _ = unsafe { read(fd, (&mut val as *mut u64).cast(), size_of::<u64>()) };
}

#[cfg(target_os = "linux")]
pub fn create_signalfd(mask: &sigset_t) -> io::Result<OwnedFd> {
    let raw = unsafe { signalfd(-1, mask, SFD_CLOEXEC | SFD_NONBLOCK) };
    if raw < 0 {
        return Err(last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[cfg(target_os = "linux")]
pub fn create_periodic_timerfd(period: Duration) -> io::Result<OwnedFd> {
    let raw = unsafe { timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK) };
    if raw < 0 {
        return Err(last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let ts = timespec {
        tv_sec: period.as_secs() as i64,
        tv_nsec: period.subsec_nanos() as i64,
    };
    let spec = itimerspec {
        it_interval: ts,
        it_value: ts,
    };
    if unsafe { timerfd_settime(fd.as_raw_fd(), 0, &spec, std::ptr::null_mut()) } != 0 {
        return Err(last_os_error());
    }
    Ok(fd)
}

/// Pins the calling thread to `allowed[slot_index % allowed.len()]` using the current process
/// CPU affinity mask (`sched_getaffinity` / `sched_setaffinity`), strictly respecting `taskset`
/// and cgroup CPU sets while preventing two reactor workers from colliding on one vCPU.
#[cfg(target_os = "linux")]
pub fn pin_current_thread_to_slot(slot_index: usize) {
    extern "C" {
        fn sched_getaffinity(pid: i32, cpusetsize: usize, mask: *mut u64) -> i32;
        fn sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const u64) -> i32;
    }
    // 16 * 64 = up to 1024 logical CPUs (128 bytes, matching glibc `cpu_set_t`).
    let mut mask = [0u64; 16];
    let rc = unsafe { sched_getaffinity(0, size_of_val(&mask), mask.as_mut_ptr()) };
    if rc != 0 {
        return;
    }
    let mut allowed = Vec::with_capacity(32);
    for (word_idx, &word) in mask.iter().enumerate() {
        let mut w = word;
        while w != 0 {
            let bit = w.trailing_zeros() as usize;
            allowed.push(word_idx * 64 + bit);
            w &= w - 1;
        }
    }
    if allowed.len() <= 1 {
        return;
    }
    let cpu = allowed[slot_index % allowed.len()];
    let mut pin = [0u64; 16];
    pin[cpu / 64] = 1u64 << (cpu % 64);
    unsafe {
        let _ = sched_setaffinity(0, size_of_val(&pin), pin.as_ptr());
    }
}
