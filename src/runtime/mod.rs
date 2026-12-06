#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod acceptor;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod connection;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod fast_proxy;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod offload;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod pool;
pub mod server;
pub mod slab;
pub mod timer;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod worker;

pub use server::{App, ServerHandle};
