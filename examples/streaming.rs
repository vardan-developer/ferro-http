//! Streaming response bodies (`Response::stream`), echo with trailer inspection, and O(1)-RAM
//! streaming uploads (`App::post_stream` + `BodySink`).
//!
//! Run:
//! ```bash
//! cargo run --example streaming
//! ```
//!
//! Try it:
//! ```bash
//! curl -s http://127.0.0.1:8081/stream/5
//! curl -s -X POST http://127.0.0.1:8081/echo -d 'hello streaming'
//! curl -s -X POST http://127.0.0.1:8081/upload --data-binary @Cargo.toml
//! ```

use std::net::{Ipv4Addr, SocketAddrV4};

use ferro_http::{App, BodySink, HeaderMap, Response};

struct CountingSink {
    total: usize,
    checksum: u64,
}

impl BodySink for CountingSink {
    fn on_chunk(&mut self, chunk: &[u8]) -> Result<(), Response> {
        self.total += chunk.len();
        for &b in chunk {
            self.checksum = self.checksum.wrapping_add(u64::from(b));
        }
        Ok(())
    }

    fn on_finish(self: Box<Self>, _trailers: HeaderMap) -> Response {
        Response::ok().json_raw(format!(
            r#"{{"bytes":{},"checksum":{}}}"#,
            self.total, self.checksum
        ))
    }
}

fn main() -> ferro_http::Result<()> {
    let mut app = App::new();

    app.get("/stream/:count", |req| {
        let count: usize = req
            .param("count")
            .and_then(|s| s.parse().ok())
            .unwrap_or(5)
            .min(100);
        let mut idx = 0usize;
        Response::ok()
            .header("Content-Type", "text/plain; charset=utf-8")
            .stream(move || {
                if idx >= count {
                    return None;
                }
                idx += 1;
                Some(format!("chunk-{idx}\n").into_bytes())
            })
    })?;

    app.post("/echo", |req| {
        let ct = req
            .header("content-type")
            .unwrap_or("application/octet-stream")
            .to_owned();
        let trailer_count = req.trailers().len();
        Response::ok()
            .header("Content-Type", ct)
            .header("X-Trailer-Count", trailer_count.to_string())
            .bytes(req.body_bytes().to_vec())
    })?;

    // O(1)-RAM streaming upload accepting up to 64 MiB without buffering the body.
    app.post_stream("/upload", 64 * 1024 * 1024, |_req| {
        Ok(Box::new(CountingSink {
            total: 0,
            checksum: 0,
        }))
    })?;

    let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 8081);
    eprintln!("ferro-http streaming example listening on {addr}");
    app.listen(addr)
}
