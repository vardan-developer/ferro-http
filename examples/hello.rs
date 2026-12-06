//! Minimal `ferro-http` starter server.
//!
//! Run:
//! ```bash
//! cargo run --example hello
//! ```
//!
//! Try it:
//! ```bash
//! curl -i http://127.0.0.1:8080/health
//! curl -i http://127.0.0.1:8080/users/ada%20lovelace
//! ```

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
