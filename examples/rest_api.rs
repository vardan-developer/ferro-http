use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ferro_http::{
    App, Compression, Cors, Next, PanicRecovery, Request, Response, Router, ServerConfig,
    StatusCode,
};

fn main() -> ferro_http::Result<()> {
    let store: Arc<RwLock<HashMap<u64, String>>> = Arc::new(RwLock::new(HashMap::new()));
    let next_id = Arc::new(AtomicU64::new(1));
    let req_counter = Arc::new(AtomicU64::new(1));

    let cfg = ServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080),
        log_scaling: true,
        ..Default::default()
    };

    let mut app = App::with_config(cfg);

    // Express-style global middleware stack.
    app.use_middleware(PanicRecovery);
    app.use_middleware(Compression::new());
    app.use_middleware(Cors::permissive());
    app.use_middleware(move |mut req: Request, next: Next<'_>| {
        let id = req_counter.fetch_add(1, Ordering::Relaxed);
        req.extensions_mut().insert(id);
        let res = next.run(req);
        res.set_header("X-Request-Id", id.to_string())
    });

    app.get("/health", |_req| Response::ok().json_raw(r#"{"status":"ok"}"#))?;

    // Nested `/api/v1` sub-router demonstrating GET/POST/PUT/PATCH/DELETE + path params.
    let mut api = Router::new();

    {
        let store = Arc::clone(&store);
        api.get("/items", move |_req| {
            let guard = store.read().unwrap();
            let mut entries: Vec<String> = guard
                .iter()
                .map(|(k, v)| format!(r#"{{"id":{k},"value":"{}"}}"#, escape_json(v)))
                .collect();
            entries.sort();
            Response::ok().json_raw(format!("[{}]", entries.join(",")))
        })?;
    }

    {
        let store = Arc::clone(&store);
        let next_id = Arc::clone(&next_id);
        api.post("/items", move |req| {
            let Ok(value) = req.body_str() else {
                return Response::bad_request("body must be valid UTF-8\n");
            };
            let id = next_id.fetch_add(1, Ordering::Relaxed);
            store.write().unwrap().insert(id, value.to_owned());
            Response::created().json_raw(format!(
                r#"{{"id":{id},"value":"{}"}}"#,
                escape_json(value)
            ))
        })?;
    }

    {
        let store = Arc::clone(&store);
        api.get("/items/:id", move |req| {
            let Some(id) = req.param("id").and_then(|s| s.parse::<u64>().ok()) else {
                return Response::bad_request("invalid id\n");
            };
            let guard = store.read().unwrap();
            match guard.get(&id) {
                Some(v) => Response::ok()
                    .json_raw(format!(r#"{{"id":{id},"value":"{}"}}"#, escape_json(v))),
                None => Response::not_found(),
            }
        })?;
    }

    {
        let store = Arc::clone(&store);
        api.put("/items/:id", move |req| {
            let Some(id) = req.param("id").and_then(|s| s.parse::<u64>().ok()) else {
                return Response::bad_request("invalid id\n");
            };
            let Ok(value) = req.body_str() else {
                return Response::bad_request("body must be valid UTF-8\n");
            };
            store.write().unwrap().insert(id, value.to_owned());
            Response::ok().json_raw(format!(
                r#"{{"id":{id},"value":"{}"}}"#,
                escape_json(value)
            ))
        })?;
    }

    {
        let store = Arc::clone(&store);
        api.patch("/items/:id", move |req| {
            let Some(id) = req.param("id").and_then(|s| s.parse::<u64>().ok()) else {
                return Response::bad_request("invalid id\n");
            };
            let Ok(suffix) = req.body_str() else {
                return Response::bad_request("body must be valid UTF-8\n");
            };
            let mut guard = store.write().unwrap();
            match guard.get_mut(&id) {
                Some(v) => {
                    v.push_str(suffix);
                    Response::ok()
                        .json_raw(format!(r#"{{"id":{id},"value":"{}"}}"#, escape_json(v)))
                }
                None => Response::not_found(),
            }
        })?;
    }

    {
        let store = Arc::clone(&store);
        api.delete("/items/:id", move |req| {
            let Some(id) = req.param("id").and_then(|s| s.parse::<u64>().ok()) else {
                return Response::bad_request("invalid id\n");
            };
            if store.write().unwrap().remove(&id).is_some() {
                Response::no_content()
            } else {
                Response::not_found()
            }
        })?;
    }

    // Blocking/heavy handler offloaded automatically to the dedicated offload pool.
    api.post_blocking("/compute", |req| {
        std::thread::sleep(Duration::from_millis(5));
        let sum: u64 = req.body_bytes().iter().map(|&b| u64::from(b)).sum();
        Response::new(StatusCode::OK).json_raw(format!(
            r#"{{"bytes":{},"checksum":{sum}}}"#,
            req.body_bytes().len()
        ))
    })?;

    app.nest("/api/v1", api)?;

    eprintln!("ferro-http rest_api listening on {}", app.config().bind_addr);
    app.run()
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}
