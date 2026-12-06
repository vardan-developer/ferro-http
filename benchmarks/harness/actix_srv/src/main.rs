use std::path::PathBuf;
use std::sync::Arc;

use actix_files::NamedFile;
use actix_web::{web, App, HttpRequest, HttpResponse, HttpServer, Responder};
use bytes::Bytes;
use futures_util::StreamExt;
use openssl::ssl::{SslAcceptor, SslFiletype, SslMethod};
use serde::{Deserialize, Serialize};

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

struct AppState {
    static_dir: PathBuf,
    chunk_8k: Bytes,
    upstream: Option<String>,
    client: reqwest::Client,
}

async fn health() -> impl Responder {
    HttpResponse::Ok()
        .content_type("text/plain; charset=utf-8")
        .body("ok\n")
}

async fn json_ep(body: web::Json<JsonIn>) -> impl Responder {
    let input = body.into_inner();
    HttpResponse::Ok().json(JsonOut {
        ok: true,
        user: input.user,
        next_id: input.id + 1,
        tag_count: input.tags.len() as u64,
        doubled: input.score * 2,
    })
}

async fn static_ep(state: web::Data<Arc<AppState>>, path: web::Path<String>) -> actix_web::Result<NamedFile> {
    let name = PathBuf::from(path.into_inner());
    let file_name = name.file_name().unwrap_or_default();
    Ok(NamedFile::open(state.static_dir.join(file_name))?)
}

async fn stream_ep(state: web::Data<Arc<AppState>>) -> impl Responder {
    let chunk = state.chunk_8k.clone();
    let stream = futures_util::stream::iter((0..16).map(move |_| Ok::<Bytes, actix_web::Error>(chunk.clone())));
    HttpResponse::Ok()
        .content_type("application/octet-stream")
        .streaming(stream)
}

async fn sse_ep() -> impl Responder {
    let stream = futures_util::stream::iter((0..50).map(|i| {
        Ok::<Bytes, actix_web::Error>(Bytes::from(format!("data: event-{i:02}\n\n")))
    }));
    HttpResponse::Ok()
        .content_type("text/event-stream; charset=utf-8")
        .insert_header(("Cache-Control", "no-cache"))
        .streaming(stream)
}

async fn upload_ep(mut payload: web::Payload) -> actix_web::Result<HttpResponse> {
    let mut total: u64 = 0;
    let mut h: u64 = 0;
    while let Some(chunk) = payload.next().await {
        let data = chunk?;
        total += data.len() as u64;
        for &b in data.iter() {
            h = h.wrapping_mul(31).wrapping_add(u64::from(b));
        }
    }
    Ok(HttpResponse::Ok()
        .content_type("application/json")
        .body(format!(r#"{{"bytes":{total},"checksum":{h}}}"#)))
}

async fn ws_ep(req: HttpRequest, stream: web::Payload) -> actix_web::Result<HttpResponse> {
    let (res, mut session, mut msg_stream) = actix_ws::handle(&req, stream)?;
    actix_web::rt::spawn(async move {
        while let Some(Ok(msg)) = msg_stream.next().await {
            match msg {
                actix_ws::Message::Text(t) => {
                    if session.text(t).await.is_err() {
                        break;
                    }
                }
                actix_ws::Message::Binary(b) => {
                    if session.binary(b).await.is_err() {
                        break;
                    }
                }
                actix_ws::Message::Ping(p) => {
                    if session.pong(&p).await.is_err() {
                        break;
                    }
                }
                actix_ws::Message::Close(_) => break,
                _ => {}
            }
        }
    });
    Ok(res)
}

async fn proxy_ep(state: web::Data<Arc<AppState>>, path: web::Path<String>) -> HttpResponse {
    let Some(ref up) = state.upstream else {
        return HttpResponse::NotFound().finish();
    };
    let url = format!("{up}/{}", path.into_inner());
    match state.client.get(&url).send().await {
        Ok(resp) => {
            let status = actix_web::http::StatusCode::from_u16(resp.status().as_u16())
                .unwrap_or(actix_web::http::StatusCode::BAD_GATEWAY);
            let body = resp.bytes().await.unwrap_or_default();
            HttpResponse::build(status)
                .content_type("text/plain; charset=utf-8")
                .body(body)
        }
        Err(_) => HttpResponse::BadGateway().finish(),
    }
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut port: u16 = 8080;
    let mut workers: usize = 6;
    let mut tls_cert: Option<PathBuf> = None;
    let mut tls_key: Option<PathBuf> = None;
    let mut static_dir = PathBuf::from("/tmp/bench-data");
    let mut upstream: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => { i += 1; port = args[i].parse().unwrap(); }
            "--workers" => { i += 1; workers = args[i].parse().unwrap(); }
            "--cert" => { i += 1; tls_cert = Some(PathBuf::from(&args[i])); }
            "--key" => { i += 1; tls_key = Some(PathBuf::from(&args[i])); }
            "--static-dir" => { i += 1; static_dir = PathBuf::from(&args[i]); }
            "--upstream" => { i += 1; upstream = Some(args[i].clone()); }
            _ => {}
        }
        i += 1;
    }

    let state = Arc::new(AppState {
        static_dir,
        chunk_8k: Bytes::from(vec![b'A'; 8192]),
        upstream,
        client: reqwest::Client::builder()
            .pool_max_idle_per_host(256)
            .build()
            .unwrap(),
    });

    let server = HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(Arc::clone(&state)))
            .route("/health", web::get().to(health))
            .route("/json", web::post().to(json_ep))
            .route("/static/{name}", web::get().to(static_ep))
            .route("/stream", web::get().to(stream_ep))
            .route("/sse", web::get().to(sse_ep))
            .route("/upload", web::post().to(upload_ep))
            .route("/ws", web::get().to(ws_ep))
            .route("/proxy/{tail:.*}", web::get().to(proxy_ep))
    })
    .workers(workers);

    if let (Some(cert), Some(key)) = (tls_cert, tls_key) {
        let mut builder = SslAcceptor::mozilla_modern_v5(SslMethod::tls()).unwrap();
        builder.set_private_key_file(key, SslFiletype::PEM).unwrap();
        builder.set_certificate_chain_file(cert).unwrap();
        server.bind_openssl(("127.0.0.1", port), builder)?.run().await
    } else {
        server.bind(("127.0.0.1", port))?.run().await
    }
}
