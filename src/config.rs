use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use crate::error::{Error, Result};
use crate::tls::{encode_alpn_wire, TlsConfig};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// Prefer `io_uring` on Linux 6.0+ (falling back to `epoll`), or `kqueue` on macOS.
    Auto,
    IoUring,
    Epoll,
    Kqueue,
}

#[derive(Debug, Clone)]
pub struct Limits {
    pub max_request_line: usize,
    pub max_header_bytes: usize,
    pub max_header_count: usize,
    pub max_body_bytes: usize,
    pub max_ws_message_bytes: usize,
    pub max_connections: usize,
    pub max_connections_per_ip: Option<usize>,
    pub listen_backlog: i32,
    /// Maximum HTTP/2 client `RST_STREAM` frames allowed per second per connection
    /// before closing with `GOAWAY(ENHANCE_YOUR_CALM)` (CVE-2023-44487 Rapid Reset defense).
    pub h2_max_rst_per_sec: u32,
    /// Maximum consecutive empty non-`END_STREAM` HTTP/2 `DATA` frames allowed per stream.
    pub h2_max_empty_data_frames: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_request_line: 8 * 1024,
            max_header_bytes: 16 * 1024,
            max_header_count: 100,
            max_body_bytes: 1024 * 1024,
            max_ws_message_bytes: 16 * 1024 * 1024,
            max_connections: 10_000,
            max_connections_per_ip: None,
            listen_backlog: 1024,
            h2_max_rst_per_sec: 500,
            h2_max_empty_data_frames: 64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Timeouts {
    pub keep_alive_idle: Duration,
    pub read_headers: Duration,
    pub read_body_or_write: Duration,
    /// Hard total cap from first request byte until the full request body completes (Slowloris defense).
    pub request_total: Duration,
    pub lingering_close: Duration,
    pub shutdown_drain: Duration,
    /// Optional idle timeout for open WebSocket connections (refreshed on every frame).
    pub websocket_idle: Option<Duration>,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            keep_alive_idle: Duration::from_secs(15),
            read_headers: Duration::from_secs(10),
            read_body_or_write: Duration::from_secs(10),
            request_total: Duration::from_secs(60),
            lingering_close: Duration::from_secs(2),
            shutdown_drain: Duration::from_secs(10),
            websocket_idle: Some(Duration::from_secs(300)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScalingConfig {
    pub min_workers: usize,
    /// Intentionally not capped to CPU core count; oversubscription reduces per-worker
    /// epoll/ring queueing latency under high concurrency and hides synchronous syscalls.
    pub max_workers: usize,
    pub scale_up_utilization: f64,
    pub scale_up_ticks: u32,
    pub scale_down_utilization: f64,
    pub scale_down_ticks: u32,
    /// When a worker holds more than `rebalance_ratio` times the mean active connections
    /// across running workers, idle response boundaries send `Connection: close`.
    pub rebalance_ratio: f64,
}

impl Default for ScalingConfig {
    fn default() -> Self {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        Self {
            min_workers: 1,
            max_workers: (cores * 2).max(2),
            scale_up_utilization: 0.70,
            scale_up_ticks: 3,
            scale_down_utilization: 0.20,
            scale_down_ticks: 10,
            rebalance_ratio: 1.25,
        }
    }
}

#[derive(Debug, Clone)]
pub struct OffloadConfig {
    /// Dedicated thread pool for blocking/compute handlers, scaled independently of I/O workers.
    pub threads: usize,
    pub max_queued_jobs: usize,
}

impl Default for OffloadConfig {
    fn default() -> Self {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        Self {
            threads: (cores * 4).clamp(4, 64),
            max_queued_jobs: 4096,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    /// When set, binds a Unix Domain Socket (`AF_UNIX`) at this path instead of TCP `bind_addr`.
    pub unix_socket: Option<PathBuf>,
    pub server_name: String,
    pub backend: Backend,
    pub tls: Option<TlsConfig>,
    /// Enables HTTP/3 (RFC 9114) over QUIC/UDP (OpenSSL 3.5+) alongside TCP HTTP/1.1+HTTP/2,
    /// and automatically advertises `Alt-Svc: h3=":<port>"; ma=86400` on HTTPS TCP responses.
    pub http3: bool,
    /// Optional explicit UDP port for HTTP/3. When `None`, binds the same port as the TCP listener.
    pub http3_port: Option<u16>,
    /// Number of parallel `SO_REUSEPORT` QUIC / HTTP/3 worker threads when `http3` is enabled.
    pub http3_workers: usize,
    /// When true on plaintext listeners, treat every connection as cleartext HTTP/2 (h2c) immediately.
    pub h2c_only: bool,
    pub limits: Limits,
    pub timeouts: Timeouts,
    pub scaling: ScalingConfig,
    pub offload: OffloadConfig,
    pub io_uring_entries: u32,
    pub pbuf_ring_entries: u32,
    pub pbuf_size: usize,
    /// Minimum outbound payload size (in bytes) to use Linux `io_uring` `IORING_OP_SEND_ZC`
    /// zero-copy transmission (`None` disables `SEND_ZC`). Default: `Some(256 * 1024)`.
    pub io_uring_send_zc_min_bytes: Option<usize>,
    /// Register a sparse Linux `io_uring` fixed-file table (`IORING_REGISTER_FILES`) per worker
    /// so hot-path `RECV`/`SEND`/`POLL`/`CANCEL` SQEs use `IOSQE_FIXED_FILE` (auto-falls back
    /// cleanly on kernels or sandboxes that disallow fixed-file registration). Default: `true`.
    pub io_uring_fixed_files: bool,
    /// When `true` on TCP listeners, each worker binds its own `SO_REUSEPORT` listener and
    /// accepts connections directly inside its reactor loop (eliminating the single-acceptor hop).
    /// Default: `false`.
    pub tcp_reuseport: bool,
    /// Expects an HAProxy PROXY protocol v1 or v2 header at the start of every TCP connection
    /// (before TLS handshake or HTTP parsing) and populates `Request::remote_addr()` with the
    /// real client address. Default: `false`.
    pub proxy_protocol: bool,
    /// Optional pre-bound listening socket file descriptor inherited from a supervisor or
    /// `systemd` socket activation (`LISTEN_FDS`, typically fd `3`). When set, the server adopts
    /// this listener directly instead of calling `bind()`/`listen()`.
    pub inherited_listen_fd: Option<i32>,
    pub log_scaling: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let h3_workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(2, 4);
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080),
            unix_socket: None,
            server_name: "ferro-http/0.1".to_owned(),
            backend: Backend::Auto,
            tls: None,
            http3: false,
            http3_port: None,
            http3_workers: h3_workers,
            h2c_only: false,
            limits: Limits::default(),
            timeouts: Timeouts::default(),
            scaling: ScalingConfig::default(),
            offload: OffloadConfig::default(),
            io_uring_entries: 1024,
            pbuf_ring_entries: 256,
            pbuf_size: 20480,
            io_uring_send_zc_min_bytes: Some(512 * 1024),
            io_uring_fixed_files: true,
            tcp_reuseport: false,
            proxy_protocol: false,
            inherited_listen_fd: None,
            log_scaling: false,
        }
    }
}

impl ServerConfig {
    /// Detects a systemd-activated listening socket (`LISTEN_PID` matching current PID and
    /// `LISTEN_FDS >= 1`, returning fd `3`) and returns `Some(fd)` if present.
    pub fn systemd_listen_fd() -> Option<i32> {
        let pid_str = std::env::var("LISTEN_PID").ok()?;
        let pid: u32 = pid_str.trim().parse().ok()?;
        if pid != std::process::id() {
            return None;
        }
        let fds_str = std::env::var("LISTEN_FDS").ok()?;
        let count: i32 = fds_str.trim().parse().ok()?;
        if count >= 1 {
            Some(3) // SD_LISTEN_FDS_START
        } else {
            None
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.scaling.min_workers == 0 {
            return Err(Error::Config("min_workers must be >= 1".into()));
        }
        if self.scaling.max_workers < self.scaling.min_workers {
            return Err(Error::Config("max_workers must be >= min_workers".into()));
        }
        if self.offload.threads == 0 {
            return Err(Error::Config("offload.threads must be >= 1".into()));
        }
        if !self.io_uring_entries.is_power_of_two() || self.io_uring_entries < 32 {
            return Err(Error::Config(
                "io_uring_entries must be a power of two >= 32".into(),
            ));
        }
        if !self.pbuf_ring_entries.is_power_of_two() || self.pbuf_ring_entries < 32 {
            return Err(Error::Config(
                "pbuf_ring_entries must be a power of two >= 32".into(),
            ));
        }
        if self.pbuf_size < 1024 {
            return Err(Error::Config("pbuf_size must be >= 1024".into()));
        }
        if self.http3 && self.tls.is_none() {
            return Err(Error::Config(
                "http3 requires tls to be configured".into(),
            ));
        }
        if self.http3 && self.http3_workers == 0 {
            return Err(Error::Config("http3_workers must be >= 1".into()));
        }
        if let Some(ref tls) = self.tls {
            if encode_alpn_wire(&tls.alpn_protocols).is_none() {
                return Err(Error::Config(
                    "TLS ALPN protocol names must each be 1..=255 bytes".into(),
                ));
            }
        }
        Ok(())
    }
}
