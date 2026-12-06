use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use ferro_http::{App, Backend, JsonWriter, Response, ServerConfig, ToJson};

struct Message {
    message: &'static str,
}

impl ToJson for Message {
    #[inline]
    fn write_json(&self, w: &mut JsonWriter) {
        w.object(|o| {
            o.field_str("message", self.message);
        });
    }
}

fn main() -> ferro_http::Result<()> {
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let mut cfg = ServerConfig {
        bind_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8080)),
        backend: Backend::Auto,
        server_name: "ferro-http".to_owned(),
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
    app.get("/plaintext", |_| {
        Response::ok().text("Hello, World!")
    })?;
    app.get("/json", |_| {
        let msg = Message {
            message: "Hello, World!",
        };
        Response::ok().json_typed(&msg)
    })?;
    app.listen(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8080))
}
