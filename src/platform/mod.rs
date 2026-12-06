#[cfg(target_os = "linux")]
pub(crate) mod epoll;
#[cfg(target_os = "linux")]
pub(crate) mod io_uring;
#[cfg(target_os = "macos")]
pub(crate) mod kqueue;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod sys;

use crate::config::Backend;
use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveBackend {
    IoUring,
    Epoll,
    Kqueue,
}

#[cfg(target_os = "linux")]
pub(crate) fn select_backend(requested: Backend) -> Result<ActiveBackend> {
    match requested {
        Backend::Epoll => Ok(ActiveBackend::Epoll),
        Backend::Kqueue => Err(Error::UnsupportedPlatform(
            "kqueue backend is only available on macOS",
        )),
        Backend::IoUring => {
            io_uring::probe_support().map_err(|e| {
                Error::UnsupportedPlatform(match e.kind() {
                    std::io::ErrorKind::PermissionDenied => "io_uring blocked by seccomp/sysctl",
                    _ => "io_uring with PBUF_RING + MSG_RING not supported on this kernel",
                })
            })?;
            Ok(ActiveBackend::IoUring)
        }
        Backend::Auto => {
            if io_uring::probe_support().is_ok() {
                Ok(ActiveBackend::IoUring)
            } else {
                Ok(ActiveBackend::Epoll)
            }
        }
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn select_backend(requested: Backend) -> Result<ActiveBackend> {
    match requested {
        Backend::Auto | Backend::Kqueue => Ok(ActiveBackend::Kqueue),
        Backend::IoUring => Err(Error::UnsupportedPlatform(
            "io_uring backend is only available on Linux",
        )),
        Backend::Epoll => Err(Error::UnsupportedPlatform(
            "epoll backend is only available on Linux",
        )),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn select_backend(_requested: Backend) -> Result<ActiveBackend> {
    Err(Error::UnsupportedPlatform(
        "Linux (io_uring/epoll) or macOS (kqueue) is required to run the network reactor",
    ))
}
