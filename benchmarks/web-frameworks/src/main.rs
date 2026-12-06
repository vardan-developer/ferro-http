use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use ferro_http::{App, Backend, Response, ServerConfig};

fn main() -> ferro_http::Result<()> {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 3000)),
        backend: Backend::Auto,
        server_name: String::new(),
        tcp_reuseport: true,
        io_uring_fixed_files: false,
        ..Default::default()
    };
    cfg.scaling.min_workers = cores;
    cfg.scaling.max_workers = cores;
    cfg.limits.max_connections = 65_536;
    cfg.limits.listen_backlog = 8192;
    cfg.pbuf_ring_entries = 1024;
    cfg.pbuf_size = 4096;
    cfg.io_uring_entries = 4096;

    let mut app = App::with_config(cfg);
    app.get("/", |_| Response::ok())?;
    app.get("/user/:id", |req| {
        Response::ok().text(req.param("id").unwrap_or("").to_owned())
    })?;
    app.post("/user", |_| Response::ok())?;
    app.listen(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 3000))
}
