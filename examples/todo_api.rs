//! Idiomatic JSON CRUD backend demonstrating shared state via `app.provide(...)` /
//! `req.service::<...>()`, typed `ferro_json!` DTOs, `Result<Response, Response>` handlers with
//! `?` via `IntoResponse`, and a custom request-logging middleware.
//!
//! Run:
//! ```bash
//! cargo run --example todo_api
//! ```
//!
//! Walkthrough:
//! ```bash
//! # Create a todo
//! curl -s -X POST http://127.0.0.1:8082/todos \
//!   -H 'Content-Type: application/json' \
//!   -d '{"title":"Ship ferro-http v0.1.0"}'
//!
//! # List todos
//! curl -s http://127.0.0.1:8082/todos
//!
//! # Fetch one todo
//! curl -s http://127.0.0.1:8082/todos/1
//!
//! # Mark it done
//! curl -s -X PATCH http://127.0.0.1:8082/todos/1 \
//!   -H 'Content-Type: application/json' \
//!   -d '{"done":true}'
//!
//! # Delete it
//! curl -i -X DELETE http://127.0.0.1:8082/todos/1
//! ```

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::Instant;

use ferro_http::prelude::*;

ferro_json! {
    #[derive(Clone)]
    struct Todo {
        id: u64,
        title: String,
        done: bool,
    }
}

ferro_json! {
    struct CreateTodo {
        title: String,
    }
}

ferro_json! {
    struct UpdateTodo {
        title: Option<String>,
        done: Option<bool>,
    }
}

ferro_json! {
    struct ErrorBody {
        error: String,
    }
}

struct TodoStore {
    next_id: AtomicU64,
    items: RwLock<BTreeMap<u64, Todo>>,
}

impl TodoStore {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            items: RwLock::new(BTreeMap::new()),
        }
    }

    fn list(&self) -> Vec<Todo> {
        self.items
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }

    fn get(&self, id: u64) -> Option<Todo> {
        self.items
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&id)
            .cloned()
    }

    fn create(&self, title: String) -> Todo {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let todo = Todo {
            id,
            title,
            done: false,
        };
        self.items
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, todo.clone());
        todo
    }

    fn update(&self, id: u64, patch: UpdateTodo) -> Option<Todo> {
        let mut g = self.items.write().unwrap_or_else(|e| e.into_inner());
        let todo = g.get_mut(&id)?;
        if let Some(title) = patch.title {
            todo.title = title;
        }
        if let Some(done) = patch.done {
            todo.done = done;
        }
        Some(todo.clone())
    }

    fn delete(&self, id: u64) -> bool {
        self.items
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id)
            .is_some()
    }
}

fn json_error(status: StatusCode, msg: impl Into<String>) -> Response {
    Response::new(status).json_typed(&ErrorBody { error: msg.into() })
}

fn parse_id(req: &Request) -> std::result::Result<u64, Response> {
    req.param("id")
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(|| json_error(StatusCode::BAD_REQUEST, "id must be a positive integer"))
}

fn main() -> Result<()> {
    let mut app = App::new();

    // Register shared application state accessible via `req.service::<TodoStore>()`.
    app.provide(TodoStore::new());

    // Custom request-logging middleware (first registered = outermost).
    app.use_middleware(|req: Request, next: Next<'_>| {
        let method = req.method().as_str().to_owned();
        let path = req.path().to_owned();
        let start = Instant::now();
        let resp = next.run(req);
        eprintln!(
            "{method} {path} -> {} ({:.2} ms)",
            resp.status_code().as_u16(),
            start.elapsed().as_secs_f64() * 1000.0
        );
        resp
    });

    app.get("/todos", |req| -> std::result::Result<Response, Response> {
        let store = req.require_service::<TodoStore>()?;
        Ok(Response::ok().json_typed(&store.list()))
    })?;

    app.post("/todos", |req| -> std::result::Result<Response, Response> {
        let store = req.require_service::<TodoStore>()?;
        let input: CreateTodo = req
            .json_as()
            .map_err(|e| json_error(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")))?;
        let title = input.title.trim().to_owned();
        if title.is_empty() {
            return Err(json_error(
                StatusCode::BAD_REQUEST,
                "title must not be empty",
            ));
        }
        let todo = store.create(title);
        Ok(Response::created().json_typed(&todo))
    })?;

    app.get(
        "/todos/:id",
        |req| -> std::result::Result<Response, Response> {
            let store = req.require_service::<TodoStore>()?;
            let id = parse_id(&req)?;
            let todo = store
                .get(id)
                .ok_or_else(|| json_error(StatusCode::NOT_FOUND, "todo not found"))?;
            Ok(Response::ok().json_typed(&todo))
        },
    )?;

    app.patch(
        "/todos/:id",
        |req| -> std::result::Result<Response, Response> {
            let store = req.require_service::<TodoStore>()?;
            let id = parse_id(&req)?;
            let patch: UpdateTodo = req
                .json_as()
                .map_err(|e| json_error(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")))?;
            let todo = store
                .update(id, patch)
                .ok_or_else(|| json_error(StatusCode::NOT_FOUND, "todo not found"))?;
            Ok(Response::ok().json_typed(&todo))
        },
    )?;

    app.delete(
        "/todos/:id",
        |req| -> std::result::Result<Response, Response> {
            let store = req.require_service::<TodoStore>()?;
            let id = parse_id(&req)?;
            if store.delete(id) {
                Ok(Response::no_content())
            } else {
                Err(json_error(StatusCode::NOT_FOUND, "todo not found"))
            }
        },
    )?;

    // Return JSON 404 for unknown routes instead of default text/plain.
    app.fallback(|_req| json_error(StatusCode::NOT_FOUND, "route not found"));

    eprintln!("todo_api listening on http://127.0.0.1:8082");
    app.listen(([127, 0, 0, 1], 8082))
}
