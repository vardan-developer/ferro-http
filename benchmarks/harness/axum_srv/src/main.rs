use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use axum_server::tls_rustls::RustlsConfig;
use bytes::Bytes;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tower_http::services::ServeDir;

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
    chunk_8k: Bytes,
    upstream: Option<String>,
    client: reqwest::Client,
}

async fn health() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], "ok\n")
}

async fn json_ep(Json(input): Json<JsonIn>) -> Json<JsonOut> {
    Json(JsonOut {
        ok: true,
        user: input.user,
        next_id: input.id + 1,
        tag_count: input.tags.len() as u64,
        doubled: input.score * 2,
    })
}

async fn stream_ep(State(state): State<Arc<AppState>>) -> Response {
    let chunk = state.chunk_8k.clone();
    let stream = futures_util::stream::iter((0..16).map(move |_| Ok::<Bytes, std::io::Error>(chunk.clone())));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(Body::from_stream(stream))
        .unwrap()
}

async fn sse_ep() -> Response {
    let stream = futures_util::stream::iter((0..50).map(|i| {
        Ok::<Bytes, std::io::Error>(Bytes::from(format!("data: event-{i:02}\n\n")))
    }));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(stream))
        .unwrap()
}

async fn upload_ep(body: Body) -> impl IntoResponse {
    let mut stream = body.into_data_stream();
    let mut total: u64 = 0;
    let mut h: u64 = 0;
    while let Some(Ok(data)) = stream.next().await {
        total += data.len() as u64;
        for &b in data.iter() {
            h = h.wrapping_mul(31).wrapping_add(u64::from(b));
        }
    }
    (
        [(header::CONTENT_TYPE, "application/json")],
        format!(r#"{{"bytes":{total},"checksum":{h}}}"#),
    )
}

async fn ws_ep(ws: WebSocketUpgrade) -> impl IntoResponse {
    ws.on_upgrade(handle_ws)
}

async fn handle_ws(mut socket: WebSocket) {
    while let Some(Ok(msg)) = socket.recv().await {
        match msg {
            Message::Text(t) => {
                if socket.send(Message::Text(t)).await.is_err() {
                    break;
                }
            }
            Message::Binary(b) => {
                if socket.send(Message::Binary(b)).await.is_err() {
                    break;
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
}

async fn proxy_ep(State(state): State<Arc<AppState>>, Path(tail): Path<String>) -> impl IntoResponse {
    let Some(ref up) = state.upstream else {
        return (StatusCode::NOT_FOUND, Bytes::new());
    };
    let url = format!("{up}/{tail}");
    match state.client.get(&url).send().await {
        Ok(resp) => {
            let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let body = resp.bytes().await.unwrap_or_default();
            (status, body)
        }
        Err(_) => (StatusCode::BAD_GATEWAY, Bytes::new()),
    }
}

fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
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

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async move {
        let state = Arc::new(AppState {
            chunk_8k: Bytes::from(vec![b'A'; 8192]),
            upstream,
            client: reqwest::Client::builder()
                .pool_max_idle_per_host(256)
                .build()
                .unwrap(),
        });

        let app = Router::new()
            .route("/health", get(health))
            .route("/json", post(json_ep))
            .nest_service("/static", ServeDir::new(static_dir))
            .route("/stream", get(stream_ep))
            .route("/sse", get(sse_ep))
            .route("/upload", post(upload_ep))
            .route("/ws", get(ws_ep))
            .route("/proxy/{*tail}", get(proxy_ep))
            .with_state(state);

        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        if let (Some(cert), Some(key)) = (tls_cert, tls_key) {
            let cfg = RustlsConfig::from_pem_file(cert, key).await.unwrap();
            axum_server::bind_rustls(addr, cfg)
                .serve(app.into_make_service())
                .await
                .unwrap();
        } else {
            axum_server::bind(addr)
                .serve(app.into_make_service())
                .await
                .unwrap();
        }
    });
}
