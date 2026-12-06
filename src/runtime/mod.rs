#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod acceptor;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod connection;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod fast_proxy;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod offload;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod pool;
pub(crate) mod server;
pub(crate) mod slab;
pub(crate) mod timer;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod worker;

pub use server::{App, ServerHandle};
