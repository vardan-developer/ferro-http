use std::borrow::Cow;

use crate::http::headers::EMPTY_HEADER_MAP;
use crate::http::json::JsonValue;
use crate::http::sse::{sse_channel, SseSender};
use crate::http::{Body, BodyStream, FileBody, HeaderMap, SetCookie, StatusCode};

pub struct Response {
    status: StatusCode,
    headers: HeaderMap,
    early_hints: Option<Box<HeaderMap>>,
    body: Body,
    force_close: bool,
}

impl Response {
    #[inline]
    pub fn new(status: StatusCode) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            early_hints: None,
            body: Body::Empty,
            force_close: false,
        }
    }

    #[inline]
    pub fn ok() -> Self {
        Self::new(StatusCode::OK)
    }

    pub fn created() -> Self {
        Self::new(StatusCode::CREATED)
    }

    pub fn no_content() -> Self {
        Self::new(StatusCode::NO_CONTENT)
    }

    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND).text("Not Found\n")
    }

    pub fn bad_request(msg: impl Into<Body>) -> Self {
        Self::new(StatusCode::BAD_REQUEST).text(msg)
    }

    pub fn internal_error() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR).text("Internal Server Error\n")
    }

    pub fn error_text(status: StatusCode) -> Self {
        let mut msg = String::from(status.canonical_reason());
        msg.push('\n');
        Self::new(status).text(msg)
    }

    pub fn status(mut self, status: impl Into<StatusCode>) -> Self {
        self.status = status.into();
        self
    }

    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.append(name, value);
        self
    }

    pub fn set_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.set(name, value);
        self
    }

    #[inline]
    pub fn set_header_static(mut self, name: &'static str, value: &'static str) -> Self {
        self.headers.set_static(name, value);
        self
    }

    pub fn set_cookie(mut self, cookie: SetCookie) -> Self {
        self.headers.append_cow(
            Cow::Borrowed("Set-Cookie"),
            Cow::Owned(cookie.to_header_value()),
        );
        self
    }

    /// Appends a header (typically `Link`) emitted as an interim `103 Early Hints` (RFC 8297)
    /// response immediately ahead of the final response headers on HTTP/1.1.
    pub fn early_hint(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.early_hints
            .get_or_insert_with(|| Box::new(HeaderMap::new()))
            .append(name, value);
        self
    }

    #[inline]
    pub fn text(mut self, body: impl Into<Body>) -> Self {
        self.headers
            .set_static("Content-Type", "text/plain; charset=utf-8");
        self.body = body.into();
        self
    }

    #[inline]
    pub fn html(mut self, body: impl Into<Body>) -> Self {
        self.headers
            .set_static("Content-Type", "text/html; charset=utf-8");
        self.body = body.into();
        self
    }

    pub fn json(mut self, value: &JsonValue) -> Self {
        self.headers.set_static("Content-Type", "application/json");
        self.body = Body::from(value.to_json_string());
        self
    }

    /// Serializes a typed `ToJson` value directly to `application/json` bytes with zero DOM allocations.
    #[inline]
    pub fn json_typed<T: crate::http::json::ToJson + ?Sized>(mut self, value: &T) -> Self {
        self.headers.set_static("Content-Type", "application/json");
        self.body = Body::from(value.to_json_bytes());
        self
    }

    #[inline]
    pub fn json_raw(mut self, body: impl Into<Body>) -> Self {
        self.headers.set_static("Content-Type", "application/json");
        self.body = body.into();
        self
    }

    #[inline]
    pub fn bytes(mut self, body: impl Into<Body>) -> Self {
        self.body = body.into();
        self
    }

    pub fn file(mut self, file: FileBody, content_type: &str) -> Self {
        self.headers.set_cow(
            Cow::Borrowed("Content-Type"),
            Cow::Owned(content_type.to_owned()),
        );
        self.body = Body::File(file);
        self
    }

    pub fn stream<S: BodyStream + 'static>(mut self, stream: S) -> Self {
        self.body = Body::from_stream(stream);
        self
    }

    /// Creates a push-based Server-Sent Events (`text/event-stream`) response paired with a
    /// thread-safe `SseSender` that wakes the reactor on every emitted event.
    pub fn sse(capacity: usize) -> (SseSender, Self) {
        let (tx, stream) = sse_channel(capacity);
        let resp = Self::ok()
            .set_header_static("Content-Type", "text/event-stream; charset=utf-8")
            .set_header_static("Cache-Control", "no-cache")
            .set_header_static("X-Accel-Buffering", "no")
            .stream(stream);
        (tx, resp)
    }

    /// Builds a `200 OK` gRPC response (`Content-Type: application/grpc`) emitting one
    /// length-prefixed gRPC message frame followed by the `grpc-status: 0` HTTP/2 trailer.
    pub fn grpc_ok(payload: &[u8]) -> Self {
        let frame = crate::protocol::grpc::encode_grpc_frame(payload, false);
        Self::ok()
            .set_header_static("Content-Type", "application/grpc")
            .stream(crate::protocol::grpc::GrpcTrailerBody::new(
                Some(frame),
                crate::protocol::grpc::GrpcStatus::Ok,
                None,
            ))
    }

    /// Builds a `200 OK` gRPC error response carrying `grpc-status` and percent-encoded
    /// `grpc-message` HTTP/2 trailers.
    pub fn grpc_error(status: crate::protocol::grpc::GrpcStatus, message: &str) -> Self {
        Self::ok()
            .set_header_static("Content-Type", "application/grpc")
            .stream(crate::protocol::grpc::GrpcTrailerBody::new(
                None,
                status,
                Some(message),
            ))
    }

    pub fn close_connection(mut self) -> Self {
        self.force_close = true;
        self
    }

    #[inline]
    pub fn status_code(&self) -> StatusCode {
        self.status
    }

    #[inline]
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    #[inline]
    pub fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    #[inline]
    pub fn early_hints(&self) -> &HeaderMap {
        self.early_hints.as_deref().unwrap_or(&EMPTY_HEADER_MAP)
    }

    #[inline]
    pub fn body(&self) -> &Body {
        &self.body
    }

    #[inline]
    pub fn force_close(&self) -> bool {
        self.force_close
    }

    #[inline]
    pub fn into_parts(self) -> (StatusCode, HeaderMap, HeaderMap, Body, bool) {
        (
            self.status,
            self.headers,
            self.early_hints.map(|b| *b).unwrap_or_default(),
            self.body,
            self.force_close,
        )
    }
}

/// Conversion into an HTTP [`Response`].
///
/// Route handlers registered on [`crate::Router`] or [`crate::App`] can return any type
/// implementing `IntoResponse`, including [`Response`], `String`, `&'static str`,
/// `(StatusCode, ...)`, `()`, and `Result<T, E>` (enabling `?` inside handlers).
pub trait IntoResponse {
    fn into_response(self) -> Response;
}

impl IntoResponse for Response {
    #[inline]
    fn into_response(self) -> Response {
        self
    }
}

impl IntoResponse for String {
    #[inline]
    fn into_response(self) -> Response {
        Response::ok().text(self)
    }
}

impl IntoResponse for &'static str {
    #[inline]
    fn into_response(self) -> Response {
        Response::ok().text(self)
    }
}

impl IntoResponse for (StatusCode, Response) {
    #[inline]
    fn into_response(self) -> Response {
        self.1.status(self.0)
    }
}

impl IntoResponse for (StatusCode, String) {
    #[inline]
    fn into_response(self) -> Response {
        Response::new(self.0).text(self.1)
    }
}

impl IntoResponse for (StatusCode, &'static str) {
    #[inline]
    fn into_response(self) -> Response {
        Response::new(self.0).text(self.1)
    }
}

/// Produces an empty `200 OK` response.
impl IntoResponse for () {
    #[inline]
    fn into_response(self) -> Response {
        Response::ok()
    }
}

impl<T: IntoResponse, E: IntoResponse> IntoResponse for std::result::Result<T, E> {
    #[inline]
    fn into_response(self) -> Response {
        match self {
            Ok(ok) => ok.into_response(),
            Err(err) => err.into_response(),
        }
    }
}

impl IntoResponse for crate::http::json::JsonError {
    #[inline]
    fn into_response(self) -> Response {
        Response::bad_request(self.to_string())
    }
}

impl From<crate::http::json::JsonError> for Response {
    #[inline]
    fn from(err: crate::http::json::JsonError) -> Self {
        Response::bad_request(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body_str(r: Response) -> String {
        match r.into_parts().3 {
            Body::Bytes(b) => String::from_utf8(b).unwrap(),
            Body::Static(b) => String::from_utf8(b.to_vec()).unwrap(),
            Body::Empty => String::new(),
            _ => panic!("unexpected body variant"),
        }
    }

    #[test]
    fn into_response_variants() {
        let r = "hello".into_response();
        assert_eq!(r.status_code(), StatusCode::OK);
        assert_eq!(body_str(r), "hello");

        let r = String::from("owned").into_response();
        assert_eq!(r.status_code(), StatusCode::OK);
        assert_eq!(body_str(r), "owned");

        let r = ().into_response();
        assert_eq!(r.status_code(), StatusCode::OK);
        assert_eq!(body_str(r), "");

        let r = (StatusCode::CREATED, "made").into_response();
        assert_eq!(r.status_code(), StatusCode::CREATED);
        assert_eq!(body_str(r), "made");

        let r = (StatusCode::ACCEPTED, String::from("queued")).into_response();
        assert_eq!(r.status_code(), StatusCode::ACCEPTED);
        assert_eq!(body_str(r), "queued");

        let r = (StatusCode::CREATED, Response::ok().text("override")).into_response();
        assert_eq!(r.status_code(), StatusCode::CREATED);
        assert_eq!(body_str(r), "override");

        let ok: std::result::Result<&'static str, (StatusCode, &'static str)> = Ok("fine");
        let r = ok.into_response();
        assert_eq!(r.status_code(), StatusCode::OK);
        assert_eq!(body_str(r), "fine");

        let err: std::result::Result<&'static str, (StatusCode, &'static str)> =
            Err((StatusCode::UNPROCESSABLE_ENTITY, "invalid"));
        let r = err.into_response();
        assert_eq!(r.status_code(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(body_str(r), "invalid");
    }
}
