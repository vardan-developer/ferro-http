# Contributing to `ferro-http`

Thank you for contributing to `ferro-http`. Read [`ARCHITECTURE.md`](ARCHITECTURE.md) for a module map and request-lifecycle overview, and follow the [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) in all interactions. For security issues, see [`SECURITY.md`](SECURITY.md) instead of opening a public issue.

## Core Invariants

1. **Zero Cargo dependencies:** `[dependencies]` in [`Cargo.toml`](Cargo.toml) must remain empty (enforced by CI). System C libraries (`libssl`, `libcrypto`, `libz`, `libzstd`, `libbrotli*`) are loaded dynamically at runtime via `dlopen`.
2. **Cross-platform FFI isolation:** Keep Linux (`io_uring`, `epoll`, `kTLS`) and macOS (`kqueue`, Darwin `sendfile`) FFI inside `src/platform/` and `src/tls/`. Every new `unsafe` block must include a `// SAFETY:` comment explaining the invariants upheld.
3. **MSRV `1.82`:** Do not use standard library APIs stabilized after Rust `1.82` (verified by the MSRV CI job).
4. **Docs must compile:** Every code snippet in `README.md` and `docs/*.md` is compiled via `cargo test --doc --all-features`. Update the relevant guide page whenever you change a public signature.
5. **Protocol & security changes require regression tests:** Changes to HTTP/1.1, HTTP/2, HTTP/3, WebSockets, JSON, multipart, auth, static files, or TLS must add focused unit or integration tests and pass `tests/fuzz_parsers.rs`.

## Local Test Prerequisites

Plain unit and HTTP/1.1 tests need only Rust `1.82+`. Running the full integration suite requires:

- **macOS:** `brew install openssl@3 zstd brotli` plus system `curl` and `python3`
- **Ubuntu / Debian:** `apt install openssl libssl3 zlib1g libzstd1 libbrotli1 curl python3`
- **Optional conformance tools:** `h2spec` (installed automatically in Linux CI for `tests/h2_conformance.rs`), `nghttp`, OpenSSL `>= 3.5` + HTTP/3-enabled `curl` for live HTTP/3 tests

## Pre-PR Check Checklist

Run all of these locally before opening a pull request (CI runs the exact same commands):

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo test --doc --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
```

## Coding Conventions and PR Expectations

- Keep changes focused and small; prefer separate PRs for refactors vs behavioral fixes.
- Write unit tests inline (`#[cfg(test)] mod tests`) for pure parsers, routers, and state machines; put live socket tests in the matching feature file under `tests/`.
- Avoid `eprintln!` in library hot paths unless explicitly gated by configuration (such as `ServerConfig::log_scaling`).
- Mention any API changes, platform caveats, or test skips in the PR description.

## Extending `ferro-http` with Plugins

Most integrations belong in a modular `Plugin` using `PluginContext`, `ServiceRegistry`, scoped route groups (`ctx.scope(...)`), lifecycle hooks (`on_start` / `on_ready` / `on_shutdown`), and `spawn_service(...)`. See [`examples/plugin_service.rs`](examples/plugin_service.rs) and [`docs/state-and-plugins.md`](docs/state-and-plugins.md).

## Reproducing Benchmarks

Raw benchmark outputs, submission files, and the 12-workload harness live under [`benchmarks/`](benchmarks/README.md). See [`BENCHMARKS.md`](BENCHMARKS.md) for methodology, caveats, and reproduction steps.
