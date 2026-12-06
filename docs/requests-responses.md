# Requests and Responses

Every route handler receives a `Request` by value and returns any type implementing `IntoResponse`.

## Reading a `Request`

### Query Parameters

`req.query_param("key")` returns `Option<String>` (percent-decoded, with `+` decoded as space). Because it returns an owned `String` rather than `&str`, use `.unwrap_or_else(...)` or `.as_deref()` when providing a fallback.

For repeated query keys like `?tag=rust&tag=http`, read all pairs with `req.uri().query_pairs()`.

```rust
use ferro_http::prelude::*;
use ferro_http::{Body, HeaderMap, Uri, Version};

let mut app = App::new();
app.get("/search", |req| {
    let page: u32 = req
        .query_param("page")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let q = req.query_param("q").unwrap_or_else(|| "all".to_owned());
    let tags: Vec<String> = req
        .uri()
        .query_pairs()
        .into_iter()
        .filter(|(k, _)| k == "tag")
        .map(|(_, v)| v)
        .collect();
    format!("q={q}&page={page}&tags={}", tags.join(","))
})
.unwrap();

let req = Request::new(
    Method::Get,
    Uri::parse("/search?q=ferro+http&page=2&tag=rust&tag=web").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
let resp = app.handle_in_memory(req);
assert!(matches!(
    resp.body(),
    Body::Bytes(b) if b == b"q=ferro http&page=2&tags=rust,web"
));
```

### Headers, Cookies, and Client Address

- `req.header("user-agent")` — case-insensitive lookup of the first matching header value (`Option<&str>`).
- `req.headers().get_all("x-custom")` — iterate over all values for a repeated header.
- `req.cookie("session_id")` — lookup a single cookie by name (`Option<&str>`).
- `req.cookies()` — all `(name, value)` pairs parsed from `Cookie` headers.
- `req.remote_addr()` — peer `Option<SocketAddr>` (populated from the socket, or from PROXY protocol when enabled).
- `req.client_ip(trust_proxy)` — resolves the peer IP, optionally honoring `Forwarded` and `X-Forwarded-For` when `trust_proxy` is `true` (only enable behind a proxy you control).

### Reading Forms and Bodies

- `req.body_bytes()` — `&[u8]` slice of the buffered body.
- `req.body_str()` — `Result<&str, std::str::Utf8Error>`.
- `req.take_body()` — moves the `Vec<u8>` out of `mut req` without copying.
- `req.form()` / `req.form_param("email")` — parses `application/x-www-form-urlencoded` bodies.
- `req.multipart()` — parses small buffered `multipart/form-data` uploads. For large uploads that must not be buffered in RAM, see [WebSockets, SSE and Streaming Uploads](websockets-and-sse.md).

## Building a `Response`

Common constructors:

| Constructor | Status | Default body |
|---|---|---|
| `Response::ok()` | `200 OK` | empty |
| `Response::created()` | `201 Created` | empty |
| `Response::no_content()` | `204 No Content` | empty |
| `Response::bad_request(msg)` | `400 Bad Request` | `msg` (`text/plain`) |
| `Response::not_found()` | `404 Not Found` | `"Not Found\n"` |
| `Response::internal_error()` | `500 Internal Server Error` | `"Internal Server Error\n"` |
| `Response::new(StatusCode::...)` | any status | empty |
| `Response::error_text(StatusCode::...)` | any status | canonical reason phrase |

Body builders set the matching `Content-Type` header automatically:

- `.text(...)` → `text/plain; charset=utf-8`
- `.html(...)` → `text/html; charset=utf-8`
- `.json(&value)` / `.json_typed(&dto)` / `.json_raw(...)` → `application/json`
- `.bytes(...)` → leaves `Content-Type` for you to set

### `set_header` vs `header`

- `Response::set_header(name, value)` **replaces** any existing header with the same name. Use this for singleton headers like `Content-Type`, `Cache-Control`, or `Location`.
- `Response::header(name, value)` **appends** a header line. Use this only for headers that may legitimately appear multiple times (such as `Vary` or `Link`). Calling `.text("hi").header("Content-Type", "application/json")` produces two `Content-Type` headers; use `.set_header(...)` instead.

### Setting Cookies

Use `Response::set_cookie(SetCookie)` to emit `Set-Cookie` headers:

```rust
use ferro_http::prelude::*;
use ferro_http::{HeaderMap, SameSite, SetCookie, Uri, Version};

let mut app = App::new();
app.post("/login", |req| {
    let user = req.form_param("user").unwrap_or_else(|| "guest".to_owned());
    let cookie = SetCookie::new("session", format!("sid-{user}"))
        .path("/")
        .max_age(3600)
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax);

    Response::ok()
        .set_cookie(cookie)
        .text(format!("signed in as {user}"))
})
.unwrap();

let mut req = Request::new(
    Method::Post,
    Uri::parse("/login").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
req.set_body(b"user=ada".to_vec());
let resp = app.handle_in_memory(req);
let set_cookie = resp.headers().get("set-cookie").unwrap();
assert!(set_cookie.contains("session=sid-ada"));
assert!(set_cookie.contains("HttpOnly"));
assert!(set_cookie.contains("SameSite=Lax"));
```

## `IntoResponse` and Returning `Result<T, E>` with `?`

All route registration helpers (`get`, `post`, `get_async`, `post_blocking`, and so on) accept handlers returning any type implementing `IntoResponse`:

| Return type | HTTP response |
|---|---|
| `Response` | Returned unchanged |
| `&'static str` / `String` | `200 OK`, `text/plain; charset=utf-8` |
| `(StatusCode, Response)` | Overrides status on the response |
| `(StatusCode, &'static str)` / `(StatusCode, String)` | Given status, `text/plain; charset=utf-8` |
| `()` | Empty `200 OK` |
| `JsonError` | `400 Bad Request` with error description |
| `Result<T, E>` where `T: IntoResponse, E: IntoResponse` | Converts `Ok(t)` or `Err(e)` |

Because `Result<T, E>` implements `IntoResponse`, you can define one application error type, implement `IntoResponse` for it once, and use `?` across all handlers:

```rust
use ferro_http::prelude::*;
use ferro_http::{HeaderMap, JsonError, Uri, Version};

ferro_json! {
    struct CreateUser {
        name: String,
    }
}

ferro_json! {
    struct ApiErrorBody {
        error: String,
    }
}

enum ApiError {
    BadRequest(String),
    NotFound(&'static str),
}

impl From<JsonError> for ApiError {
    fn from(err: JsonError) -> Self {
        Self::BadRequest(format!("invalid JSON: {err}"))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            Self::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            Self::NotFound(m) => (StatusCode::NOT_FOUND, m.to_owned()),
        };
        Response::new(status).json_typed(&ApiErrorBody { error: msg })
    }
}

let mut app = App::new();
app.post("/users", |req| -> std::result::Result<Response, ApiError> {
    let input: CreateUser = req.json_as()?;
    if input.name.trim().is_empty() {
        return Err(ApiError::BadRequest("name is required".to_owned()));
    }
    Ok(Response::created().json_typed(&input))
})
.unwrap();

app.get("/users/:id", |req| -> std::result::Result<&'static str, ApiError> {
    if req.param("id") == Some("1") {
        Ok("Ada")
    } else {
        Err(ApiError::NotFound("user not found"))
    }
})
.unwrap();

let mut bad = Request::new(
    Method::Post,
    Uri::parse("/users").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
bad.set_body(b"{not-json".to_vec());
assert_eq!(app.handle_in_memory(bad).status_code(), StatusCode::BAD_REQUEST);

let missing = Request::new(
    Method::Get,
    Uri::parse("/users/99").unwrap(),
    Version::Http11,
    HeaderMap::new(),
);
assert_eq!(app.handle_in_memory(missing).status_code(), StatusCode::NOT_FOUND);
```
