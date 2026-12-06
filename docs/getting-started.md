# Getting Started

This chapter walks from an empty directory to a running server, then builds a small JSON CRUD API step by step.

## Prerequisites

- Rust `1.82` or newer (`rustc --version`)
- Linux or macOS
- Plain HTTP needs no extra system libraries. For TLS later, install OpenSSL 3 (`libssl3` on Debian/Ubuntu, `openssl-libs` on Fedora, `brew install openssl@3` on macOS).

## Create a Project

```bash
cargo new my-api
cd my-api
cargo add ferro-http
```

Or add the dependency manually in `Cargo.toml`:

```toml
[dependencies]
ferro-http = "0.1"
```

## Your First Server

Replace `src/main.rs` with:

```rust,no_run
use ferro_http::prelude::*;

ferro_json! {
    struct UserReply {
        id: String,
    }
}

fn main() -> Result<()> {
    let mut app = App::new();

    app.get("/health", |_| "ok\n")?;
    app.get("/users/:id", |req| {
        let id = req.param("id").unwrap_or("unknown").to_owned();
        Response::ok().json_typed(&UserReply { id })
    })?;

    eprintln!("Listening on http://127.0.0.1:8080");
    app.listen(([127, 0, 0, 1], 8080))
}
```

Run it:

```bash
cargo run
```

In a second terminal, test both routes with `curl`:

```bash
curl -i http://127.0.0.1:8080/health
```

```text
HTTP/1.1 200 OK
content-type: text/plain; charset=utf-8
content-length: 3

ok
```

```bash
curl -i http://127.0.0.1:8080/users/ada%20lovelace
```

```text
HTTP/1.1 200 OK
content-type: application/json
content-length: 21

{"id":"ada lovelace"}
```

Notice two details:

1. Returning `"ok\n"` works because `&'static str` implements `IntoResponse` and produces a `200 OK` plain-text response.
2. `req.param("id")` decodes `%20` into a space, and `json_typed` escapes quotes and control characters safely — never build JSON by interpolating URL parameters into `format!`.

### Fast Development Rebuilds

The first `cargo build` compiles `ferro-http` once into `target/` (typically 4–5 seconds in debug mode). After that, Cargo caches `ferro-http` as a compiled dependency, so editing `src/main.rs` only recompiles your crate (~1 second). Pair it with `cargo-watch` for automatic restarts:

```bash
cargo install cargo-watch
cargo watch -x run
```

## Building a CRUD Todo API

Now let us build a realistic in-memory Todo API combining:

- Typed JSON request and response structs (`ferro_json!`)
- Shared application state (`app.provide` and `req.require_service`)
- Handlers returning `Result<Response, Response>` so `?` handles errors cleanly
- A custom timing middleware and a JSON `404` fallback

```rust,no_run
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

    fn create(&self, title: String) -> Todo {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let todo = Todo { id, title, done: false };
        self.items
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, todo.clone());
        todo
    }

    fn get(&self, id: u64) -> Option<Todo> {
        self.items.read().unwrap_or_else(|e| e.into_inner()).get(&id).cloned()
    }

    fn update(&self, id: u64, patch: UpdateTodo) -> Option<Todo> {
        let mut guard = self.items.write().unwrap_or_else(|e| e.into_inner());
        let todo = guard.get_mut(&id)?;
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
    app.provide(TodoStore::new());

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
            return Err(json_error(StatusCode::BAD_REQUEST, "title must not be empty"));
        }
        Ok(Response::created().json_typed(&store.create(title)))
    })?;

    app.get("/todos/:id", |req| -> std::result::Result<Response, Response> {
        let store = req.require_service::<TodoStore>()?;
        let id = parse_id(&req)?;
        let todo = store
            .get(id)
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, "todo not found"))?;
        Ok(Response::ok().json_typed(&todo))
    })?;

    app.patch("/todos/:id", |req| -> std::result::Result<Response, Response> {
        let store = req.require_service::<TodoStore>()?;
        let id = parse_id(&req)?;
        let patch: UpdateTodo = req
            .json_as()
            .map_err(|e| json_error(StatusCode::BAD_REQUEST, format!("invalid JSON: {e}")))?;
        let todo = store
            .update(id, patch)
            .ok_or_else(|| json_error(StatusCode::NOT_FOUND, "todo not found"))?;
        Ok(Response::ok().json_typed(&todo))
    })?;

    app.delete("/todos/:id", |req| -> std::result::Result<Response, Response> {
        let store = req.require_service::<TodoStore>()?;
        let id = parse_id(&req)?;
        if store.delete(id) {
            Ok(Response::no_content())
        } else {
            Err(json_error(StatusCode::NOT_FOUND, "todo not found"))
        }
    })?;

    app.fallback(|_| json_error(StatusCode::NOT_FOUND, "route not found"));
    app.listen(([127, 0, 0, 1], 8082))
}
```

You can run the full version directly from this repository with `cargo run --example todo_api` and exercise it with `curl`:

```bash
# Create a todo
curl -s -X POST http://127.0.0.1:8082/todos \
  -H 'Content-Type: application/json' \
  -d '{"title":"Write integration tests"}'
# {"id":1,"title":"Write integration tests","done":false}

# Mark it done
curl -s -X PATCH http://127.0.0.1:8082/todos/1 \
  -H 'Content-Type: application/json' \
  -d '{"done":true}'
# {"id":1,"title":"Write integration tests","done":true}

# Delete it
curl -i -X DELETE http://127.0.0.1:8082/todos/1
# HTTP/1.1 204 No Content
```

Next: [Routing](routing.md) explains path parameters, wildcards, route groups, and automatic `HEAD`/`OPTIONS`/`405` handling.
