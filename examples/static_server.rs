//! Static file server using `App::mount_static` / `App::mount_static_cached` with `sendfile(2)`,
//! `ETag` / `If-None-Match`, byte-range requests, and configurable worker scaling.
//!
//! Run:
//! ```bash
//! cargo run --example static_server -- -p 8080 -r .
//! cargo run --example static_server -- -p 8080 -r . --cache
//! ```
//!
//! Try it:
//! ```bash
//! curl -i http://127.0.0.1:8080/Cargo.toml
//! curl -i -H 'Range: bytes=0-63' http://127.0.0.1:8080/Cargo.toml
//! ```

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use ferro_http::{App, Backend, ServerConfig};

fn main() -> ferro_http::Result<()> {
    let mut port: u16 = 8080;
    let mut ipv6 = false;
    let mut cached = false;
    let mut docroot = PathBuf::from(".");
    let mut cfg = ServerConfig::default();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if flag == "--ipv6" {
            ipv6 = true;
            i += 1;
            continue;
        }
        if flag == "-c" || flag == "--cache" {
            cached = true;
            i += 1;
            continue;
        }
        if i + 1 >= args.len() {
            eprintln!("usage: static_server [-p port] [-r docroot] [-m min] [-M max] [-b auto|io_uring|epoll] [-c] [--ipv6]");
            std::process::exit(2);
        }
        let val = args[i + 1].as_str();
        match flag {
            "-p" => port = val.parse().expect("invalid port"),
            "-r" => docroot = PathBuf::from(val),
            "-m" => cfg.scaling.min_workers = val.parse().expect("invalid min workers"),
            "-M" => cfg.scaling.max_workers = val.parse().expect("invalid max workers"),
            "-b" => {
                cfg.backend = match val {
                    "auto" => Backend::Auto,
                    "io_uring" => Backend::IoUring,
                    "epoll" => Backend::Epoll,
                    other => panic!("unknown backend: {other}"),
                };
            }
            other => panic!("unknown flag: {other}"),
        }
        i += 2;
    }

    let ip = if ipv6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    cfg.bind_addr = SocketAddr::new(ip, port);
    cfg.log_scaling = true;

    let mut app = App::with_config(cfg);
    if cached {
        app.mount_static_cached("/", &docroot, 512, 64 * 1024, Duration::from_secs(5))?;
    } else {
        app.mount_static("/", &docroot)?;
    }

    eprintln!(
        "ferro-http static_server listening on {}, docroot {}, workers {}..={}, backend {:?}, cache={}",
        app.config().bind_addr,
        docroot.display(),
        app.config().scaling.min_workers,
        app.config().scaling.max_workers,
        app.config().backend,
        cached,
    );
    app.run()
}
