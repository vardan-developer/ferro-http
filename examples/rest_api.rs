//! REST API example showing nested sub-routers (`Router` + `App::nest`), typed JSON serialization
//! with `ferro_json!`, custom request-ID middleware, response compression, and CPU-offloaded
//! blocking routes (`post_blocking`).
//!
//! Run:
//! ```bash
//! cargo run --example rest_api
//! ```
//!
//! Try it:
//! ```bash
//! curl -s http://127.0.0.1:8080/health
//! curl -s -X POST http://127.0.0.1:8080/api/v1/items -d 'first item'
//! curl -s http://127.0.0.1:8080/api/v1/items
//! curl -s http://127.0.0.1:8080/api/v1/items/1
//! curl -s -X PATCH http://127.0.0.1:8080/api/v1/items/1 -d ' (updated)'
//! curl -i -X DELETE http://127.0.0.1:8080/api/v1/items/1
//! curl -s -X POST http://127.0.0.1:8080/api/v1/compute -d 'hello world'
//! ```

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use ferro_http::{
    ferro_json, App, Compression, Cors, Next, PanicRecovery, Request, Response, Router,
    ServerConfig, StatusCode,
};

ferro_json! {
    struct HealthResp {
        status: String,
    }
}

ferro_json! {
    struct Item {
        id: u64,
        value: String,
    }
}

ferro_json! {
    struct ComputeResp {
        bytes: usize,
        checksum: u64,
    }
}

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

    // Global middleware stack (first registered = outermost).
    app.use_middleware(Compression::new());
    app.use_middleware(Cors::permissive());
    app.use_middleware(PanicRecovery);
    app.use_middleware(move |mut req: Request, next: Next<'_>| {
        let id = req_counter.fetch_add(1, Ordering::Relaxed);
        req.extensions_mut().insert(id);
        let res = next.run(req);
        res.set_header("X-Request-Id", id.to_string())
    });

    app.get("/health", |_req| {
        Response::ok().json_typed(&HealthResp {
            status: "ok".to_owned(),
        })
    })?;

    // Nested `/api/v1` sub-router demonstrating GET/POST/PUT/PATCH/DELETE + path params.
    let mut api = Router::new();

    {
        let store = Arc::clone(&store);
        api.get("/items", move |_req| {
            let guard = store.read().unwrap();
            let mut entries: Vec<Item> = guard
                .iter()
                .map(|(&id, value)| Item {
                    id,
                    value: value.clone(),
                })
                .collect();
            entries.sort_by_key(|item| item.id);
            Response::ok().json_typed(&entries)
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
            Response::created().json_typed(&Item {
                id,
                value: value.to_owned(),
            })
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
                Some(v) => Response::ok().json_typed(&Item {
                    id,
                    value: v.clone(),
                }),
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
            Response::ok().json_typed(&Item {
                id,
                value: value.to_owned(),
            })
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
                    Response::ok().json_typed(&Item {
                        id,
                        value: v.clone(),
                    })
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
        Response::new(StatusCode::OK).json_typed(&ComputeResp {
            bytes: req.body_bytes().len(),
            checksum: sum,
        })
    })?;

    app.nest("/api/v1", api)?;

    eprintln!(
        "ferro-http rest_api listening on {}",
        app.config().bind_addr
    );
    app.run()
}
