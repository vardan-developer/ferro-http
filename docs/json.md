# JSON Handling

`ferro-http` gives you three built-in ways to work with JSON without adding any Cargo dependencies — plus full compatibility with `serde` and `serde_json` whenever you want them.

## 1. Typed Zero-DOM JSON with `ferro_json!`

The `ferro_json!` macro defines a normal Rust struct and generates `FromJson` and `ToJson` implementations that read directly from the request bytes (`req.json_as()`) and write directly to output bytes (`Response::ok().json_typed(...)`) without building an intermediate DOM tree.

```rust
use ferro_http::prelude::*;
use ferro_http::{Body, HeaderMap, Uri, Version};

ferro_json! {
    #[derive(Debug, PartialEq)]
    struct CreatePost {
        title: String,
        tags: Vec<String>,
        draft: Option<bool>,
    }
}

ferro_json! {
    struct PostReply {
        id: u64,
        title: String,
        is_draft: bool,
    }
}

let mut app = App::new();
app.post("/posts", |req| -> std::result::Result<Response, Response> {
    let input: CreatePost = req.json_as()?;
    let reply = PostReply {
        id: 1,
        title: input.title,
        is_draft: input.draft.unwrap_or(false),
    };
    Ok(Response::created().json_typed(&reply))
})
.unwrap();

let mut req = Request::new(
    Method::Post,
    Uri::parse("/posts").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
req.set_body(br#"{"title":"Hello","tags":["rust"],"extra":"ignored"}"#.to_vec());

let resp = app.handle_in_memory(req);
assert_eq!(resp.status_code(), StatusCode::CREATED);
assert!(matches!(
    resp.body(),
    Body::Bytes(b) if b == br#"{"id":1,"title":"Hello","is_draft":false}"#
));
```

Unknown fields in JSON input are validated as syntactically valid JSON and skipped. Missing `Option<T>` fields default to `None`; missing non-`Option` fields return a `JsonError` (`400 Bad Request` when propagated with `?`).

### Supported Types and Limitations of `ferro_json!`

`ferro_json!` is intentionally small. Know what it supports before choosing between it and `serde_json`:

| Field type | `FromJson` | `ToJson` | Notes |
|---|---|---|---|
| `bool` | Yes | Yes | |
| `i32`, `i64`, `u32`, `u64`, `usize`, `f64` | Yes | Yes | Range-checked on parse |
| `String` | Yes | Yes | Full RFC 8259 unescape/escape |
| `&str`, `Cow<'_, str>`, `[T]`, `&T` | No | Yes | Output-only types |
| `Option<T>` | Yes | Yes | Omitted key or `null` becomes `None` |
| `Vec<T>` | Yes | Yes | |
| `JsonValue` | Yes | Yes | Dynamic escape hatch for arbitrary sub-objects |
| Nested `ferro_json!` structs | Yes | Yes | |

**Current limitations:**

- Narrow or unusual numeric types (`u8`, `u16`, `i8`, `i16`, `u128`, `isize`, `f32`) do not implement `FromJson`/`ToJson`.
- `HashMap` / `BTreeMap`, Rust `enum`s, tuples, and fixed arrays are not supported by `ferro_json!`.
- There are no field-rename attributes (`camelCase` vs `snake_case` — JSON keys must match the Rust field names exactly).
- Parse errors report a byte offset (`missing required JSON field at byte 13`), not the missing field's name.

If your API needs enums, `HashMap`, `#[serde(rename_all = "camelCase")]`, or field-named validation errors, use `serde_json` as shown at the end of this chapter.

## 2. Dynamic JSON (`JsonValue` and `JsonObject`)

When the shape of a payload varies at runtime, parse into `JsonValue` with `req.json()` and build responses with `JsonValue::object()` (or `JsonObject::new()`):

```rust
use ferro_http::prelude::*;
use ferro_http::{Body, HeaderMap, Uri, Version};

let mut app = App::new();
app.post("/echo-meta", |req| {
    let body = match req.json() {
        Ok(v) => v,
        Err(e) => return Response::bad_request(e.to_string()),
    };
    let name = body.get("name").and_then(JsonValue::as_str).unwrap_or("anon");
    let count = body.get("count").and_then(JsonValue::as_u64).unwrap_or(0);

    let out = JsonValue::object()
        .field("greeting", format!("hello {name}"))
        .field("next", count + 1)
        .build();
    Response::ok().json(&out)
})
.unwrap();

let mut req = Request::new(
    Method::Post,
    Uri::parse("/echo-meta").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
req.set_body(br#"{"name":"ada","count":41}"#.to_vec());
let resp = app.handle_in_memory(req);
assert!(matches!(
    resp.body(),
    Body::Bytes(b) if b == br#"{"greeting":"hello ada","next":42}"#
));
```

## 3. Streaming Scanner and Writer (`JsonScanner` / `JsonWriter`)

For hot paths where you only want to extract one field or construct an object without allocating intermediate `JsonValue` nodes, use `req.scan_json()` and `JsonWriter`:

```rust
use ferro_http::prelude::*;
use ferro_http::{Body, HeaderMap, JsonWriter, Uri, Version};

let mut app = App::new();
app.post("/sum", |req| -> std::result::Result<Response, Response> {
    let mut scanner = req.scan_json()?;
    let mut total: i64 = 0;
    scanner.for_each_array_elem(|elem| {
        total += elem.read_i64()?;
        Ok(())
    })?;
    scanner.finish()?;

    let mut w = JsonWriter::with_capacity(32);
    w.object(|o| {
        o.field_i64("sum", total);
    });
    Ok(Response::ok().json_raw(w.into_bytes()))
})
.unwrap();

let mut req = Request::new(
    Method::Post,
    Uri::parse("/sum").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
req.set_body(b"[10, 20, 12]".to_vec());
let resp = app.handle_in_memory(req);
assert!(matches!(resp.body(), Body::Bytes(b) if b == br#"{"sum":42}"#));
```

## 4. Using `serde` and `serde_json`

`ferro-http` does not require `serde`, and it does not conflict with `serde` either. Add `serde` and `serde_json` to your own `Cargo.toml`, deserialize from `req.body_bytes()`, and respond with `Response::json_raw(...)`:

```toml
[dependencies]
ferro-http = "0.1"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
```

```rust,ignore
use std::collections::HashMap;

use ferro_http::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateOrder {
    customer_id: u16,
    items: HashMap<String, u32>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OrderCreated {
    order_id: String,
    item_count: u32,
}

fn json_ok<T: Serialize>(status: StatusCode, value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(bytes) => Response::new(status).json_raw(bytes),
        Err(_) => Response::internal_error(),
    }
}

fn main() -> Result<()> {
    let mut app = App::new();
    app.post("/orders", |req| {
        let input: CreateOrder = match serde_json::from_slice(req.body_bytes()) {
            Ok(v) => v,
            Err(e) => return Response::new(StatusCode::UNPROCESSABLE_ENTITY).text(e.to_string()),
        };
        let total: u32 = input.items.values().sum();
        json_ok(
            StatusCode::CREATED,
            &OrderCreated {
                order_id: format!("ord-{}", input.customer_id),
                item_count: total,
            },
        )
    })?;
    app.listen(([127, 0, 0, 1], 8080))
}
```

Use `Response::json_raw(...)` (not `Response::json(...)`, which takes a `ferro_http::JsonValue`) when passing bytes produced by `serde_json::to_vec`.
