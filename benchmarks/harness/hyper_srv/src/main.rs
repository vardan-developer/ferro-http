use std::convert::Infallible;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper::{header, Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[derive(Deserialize)]
struct JsonIn {
    user: String,
    id: u64,
    score: u64,
    tags: Vec<String>,
}

#[derive(Serialize)]
struct JsonOut {
    ok: bool,
    user: String,
    next_id: u64,
    tag_count: u64,
    doubled: u64,
}

struct Ctx {
    static_dir: PathBuf,
    chunk_8k: Bytes,
}

fn full_body(b: Bytes) -> BoxBody<Bytes, Infallible> {
    Full::new(b).boxed()
}

async fn handle(req: Request<Incoming>, ctx: Arc<Ctx>) -> Result<Response<BoxBody<Bytes, Infallible>>, Infallible> {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();

    if path == "/health" {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(full_body(Bytes::from_static(b"ok\n")))
            .unwrap());
    }

    if path == "/json" && method == Method::POST {
        let body = match req.into_body().collect().await {
            Ok(c) => c.to_bytes(),
            Err(_) => {
                return Ok(Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .body(full_body(Bytes::from_static(b"bad body")))
                    .unwrap());
            }
        };
        let Ok(input) = serde_json::from_slice::<JsonIn>(&body) else {
            return Ok(Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(full_body(Bytes::from_static(b"bad json")))
                .unwrap());
        };
        let out = JsonOut {
            ok: true,
            user: input.user,
            next_id: input.id + 1,
            tag_count: input.tags.len() as u64,
            doubled: input.score * 2,
        };
        let bytes = serde_json::to_vec(&out).unwrap();
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(full_body(Bytes::from(bytes)))
            .unwrap());
    }

    if let Some(name) = path.strip_prefix("/static/") {
        let fp = ctx.static_dir.join(PathBuf::from(name).file_name().unwrap_or_default());
        if let Ok(data) = tokio::fs::read(&fp).await {
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(full_body(Bytes::from(data)))
                .unwrap());
        }
    }

    if path == "/stream" {
        let chunk = ctx.chunk_8k.clone();
        let stream = futures_util::stream::iter((0..16).map(move |_| Ok::<_, Infallible>(Frame::data(chunk.clone()))));
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(BodyExt::boxed(StreamBody::new(stream)))
            .unwrap());
    }

    if path == "/sse" {
        let stream = futures_util::stream::iter((0..50).map(|i| {
            Ok::<_, Infallible>(Frame::data(Bytes::from(format!("data: event-{i:02}\n\n"))))
        }));
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-cache")
            .body(BodyExt::boxed(StreamBody::new(stream)))
            .unwrap());
    }

    if path == "/upload" && method == Method::POST {
        let mut body = req.into_body();
        let mut total: u64 = 0;
        let mut h: u64 = 0;
        while let Some(frame_res) = body.frame().await {
            if let Ok(frame) = frame_res {
                if let Some(data) = frame.data_ref() {
                    total += data.len() as u64;
                    for &b in data.iter() {
                        h = h.wrapping_mul(31).wrapping_add(u64::from(b));
                    }
                }
            }
        }
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(full_body(Bytes::from(format!(
                r#"{{"bytes":{total},"checksum":{h}}}"#
            ))))
            .unwrap());
    }

    Ok(Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(full_body(Bytes::from_static(b"Not Found")))
        .unwrap())
}

fn load_tls(cert: &PathBuf, key: &PathBuf) -> TlsAcceptor {
    let certs: Vec<_> = rustls_pemfile::certs(&mut BufReader::new(File::open(cert).unwrap()))
        .map(|r| r.unwrap())
        .collect();
    let priv_key = rustls_pemfile::private_key(&mut BufReader::new(File::open(key).unwrap()))
        .unwrap()
        .unwrap();
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, priv_key)
        .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    TlsAcceptor::from(Arc::new(cfg))
}

fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let args: Vec<String> = std::env::args().collect();
    let mut port: u16 = 8080;
    let mut workers: usize = 6;
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut static_dir = PathBuf::from("/tmp/bench-data");

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => { i += 1; port = args[i].parse().unwrap(); }
            "--workers" => { i += 1; workers = args[i].parse().unwrap(); }
            "--cert" => { i += 1; tls_cert = Some(PathBuf::from(&args[i])); }
            "--key" => { i += 1; tls_key = Some(PathBuf::from(&args[i])); }
            "--static-dir" => { i += 1; static_dir = PathBuf::from(&args[i]); }
            _ => {}
        }
        i += 1;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async move {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let listener = TcpListener::bind(addr).await.unwrap();
        let acceptor = match (tls_cert, tls_key) {
            (Some(c), Some(k)) => Some(load_tls(&c, &k)),
            _ => None,
        };
        let ctx = Arc::new(Ctx {
            static_dir,
            chunk_8k: Bytes::from(vec![b'A'; 8192]),
        });

        loop {
            let Ok((stream, _)) = listener.accept().await else { continue };
            let _ = stream.set_nodelay(true);
            let ctx = Arc::clone(&ctx);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req| handle(req, Arc::clone(&ctx)));
                if let Some(acc) = acceptor {
                    if let Ok(tls_stream) = acc.accept(stream).await {
                        let _ = auto::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls_stream), svc)
                            .await;
                    }
                } else {
                    let _ = auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                }
            });
        }
    });
}
