# Databases

`ferro-http` does not ship a database driver, and it does **not** run a Tokio runtime internally. That design choice matters directly for how you connect to SQLite, PostgreSQL, MySQL, or Redis.

> **Important:** `ferro-http`'s `get_async` / `post_async` routes run on `ferro-http`'s own zero-dependency executor (`async_rt`), not Tokio. If you `.await` a Tokio-based database crate (`sqlx`, `sea-orm`, `tokio-postgres`, `deadpool-postgres`, `redis` async) directly inside `get_async`, it will **panic at runtime** with:
> `there is no reactor running, must be called from the context of a Tokio 1.x runtime`.

You have two clean, reliable ways to talk to databases from `ferro-http`:

1. **Synchronous drivers** (`rusqlite`, `postgres`, `diesel`, `r2d2`) on `*_blocking` routes or inside `spawn_blocking`.
2. **Async Tokio drivers** (`sqlx`, `sea-orm`, `tokio-postgres`) by providing a shared `tokio::runtime::Runtime` via `app.provide(...)` and spawning futures onto it with `rt.spawn(...)`.

## Option 1: Synchronous Drivers with `*_blocking` (Recommended for SQLite and `r2d2`)

Synchronous drivers pair naturally with `ferro-http`'s bounded offload thread pool (`get_blocking` / `post_blocking`). There is no second async runtime, no reactor mismatch, and backpressure is controlled by `ServerConfig::offload`.

### SQLite with `rusqlite`

```toml
[dependencies]
ferro-http = "0.1"
rusqlite = { version = "0.32", features = ["bundled"] }
```

```rust,ignore
use std::sync::Mutex;

use ferro_http::prelude::*;
use rusqlite::{params, Connection};

ferro_json! {
    struct Note {
        id: i64,
        body: String,
    }
}

ferro_json! {
    struct CreateNote {
        body: String,
    }
}

struct Db(Mutex<Connection>);

fn main() -> Result<()> {
    let conn = Connection::open("notes.db").expect("open sqlite db");
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE IF NOT EXISTS notes (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             body TEXT NOT NULL
         );",
    )
    .expect("init schema");

    let mut cfg = ServerConfig::default();
    cfg.offload.threads = 16;

    let mut app = App::with_config(cfg);
    app.provide(Db(Mutex::new(conn)));

    app.get_blocking("/notes", |req| -> std::result::Result<Response, Response> {
        let db = req.require_service::<Db>()?;
        let conn = db.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare("SELECT id, body FROM notes ORDER BY id")
            .map_err(|e| Response::internal_error().text(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(Note {
                    id: row.get(0)?,
                    body: row.get(1)?,
                })
            })
            .map_err(|e| Response::internal_error().text(e.to_string()))?;

        let mut notes = Vec::new();
        for row in rows {
            notes.push(row.map_err(|e| Response::internal_error().text(e.to_string()))?);
        }
        Ok(Response::ok().json_typed(&notes))
    })?;

    app.post_blocking("/notes", |req| -> std::result::Result<Response, Response> {
        let db = req.require_service::<Db>()?;
        let input: CreateNote = req.json_as()?;
        let conn = db.0.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("INSERT INTO notes (body) VALUES (?1)", params![input.body])
            .map_err(|e| Response::internal_error().text(e.to_string()))?;
        let id = conn.last_insert_rowid();
        Ok(Response::created().json_typed(&Note { id, body: input.body }))
    })?;

    app.listen(([127, 0, 0, 1], 8080))
}
```

For PostgreSQL with `postgres` + `r2d2_postgres` (or `r2d2_sqlite` for concurrent SQLite readers), wrap the `r2d2::Pool` in a struct, register it with `app.provide(DbPool(pool))`, and check out a connection (`pool.get()`) inside `get_blocking` / `post_blocking`. Size `cfg.offload.threads` to at least your pool size.

If you need to mix a synchronous DB call with an async `fetch()` in the same handler, run the DB call inside `spawn_blocking` inside a `get_async` handler.

## Option 2: Bridging Tokio Async Drivers (`sqlx`, `sea-orm`, `tokio-postgres`)

If you already use `sqlx` or another Tokio-native client, create one multi-threaded `tokio::runtime::Runtime` at startup, store it in `app.provide(...)`, and spawn your Tokio query with `rt.spawn(...)`.

`tokio::task::JoinHandle<T>` is a standard Rust `Future` whose waker works across executors, so awaiting `rt.spawn(async move { ... }).await` inside `get_async` runs the query on Tokio's reactor and wakes `ferro-http`'s worker when the result is ready — without blocking either runtime.

```toml
[dependencies]
ferro-http = "0.1"
tokio = { version = "1", features = ["rt-multi-thread", "macros"] }
sqlx = { version = "0.8", features = ["runtime-tokio", "postgres"] }
```

```rust,ignore
use ferro_http::prelude::*;
use sqlx::PgPool;
use tokio::runtime::Runtime;

ferro_json! {
    struct UserRow {
        id: i64,
        email: String,
    }
}

struct TokioBridge {
    rt: Runtime,
    pool: PgPool,
}

fn main() -> Result<()> {
    let rt = Runtime::new().expect("create tokio runtime");
    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let pool = rt
        .block_on(PgPool::connect(&database_url))
        .expect("connect to postgres");

    let mut app = App::new();
    app.provide(TokioBridge { rt, pool });

    app.get_async("/users/:id", |req| async move {
        let Some(bridge) = req.service_arc::<TokioBridge>() else {
            return Response::internal_error();
        };
        let Some(id) = req.param("id").and_then(|s| s.parse::<i64>().ok()) else {
            return Response::bad_request("invalid user id\n");
        };

        let pool = bridge.pool.clone();
        // Spawn on Tokio's runtime and await the JoinHandle from ferro-http's reactor.
        let query = bridge.rt.spawn(async move {
            sqlx::query_as::<_, (i64, String)>("SELECT id, email FROM users WHERE id = $1")
                .bind(id)
                .fetch_optional(&pool)
                .await
        });

        match query.await {
            Ok(Ok(Some((id, email)))) => Response::ok().json_typed(&UserRow { id, email }),
            Ok(Ok(None)) => Response::not_found(),
            Ok(Err(db_err)) => Response::internal_error().text(format!("db error: {db_err}\n")),
            Err(join_err) => Response::internal_error().text(format!("task failed: {join_err}\n")),
        }
    })?;

    app.listen(([127, 0, 0, 1], 8080))
}
```

Alternatively, if you prefer synchronous route syntax, call `bridge.rt.block_on(...)` inside a `get_blocking` / `post_blocking` handler. Never call `rt.block_on(...)` inside a plain `get` or `get_async` handler, as that would block an I/O reactor worker thread.
