# Contributing to `ferro-http`

Thank you for your interest in contributing to `ferro-http`!

## Core Invariants

1. **Zero external crate dependencies:** `[dependencies]` in `Cargo.toml` must remain empty. System libraries (`libssl`, `libcrypto`, `libz`, `libzstd`, `libbrotlienc`, `libbrotlidec`) are loaded dynamically via `dlopen` when needed.
2. **Strict warning-free builds & docs:** Every PR must pass:
   ```bash
   cargo clippy --all-targets -- -D warnings
   RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
   cargo test
   ```
3. **Cross-platform support:** Keep Linux (`io_uring` + `epoll` + kTLS) and macOS (`kqueue` + Darwin `sendfile`) FFI strictly isolated inside `src/platform/` and `src/tls/`.
4. **Protocol conformance & fuzzing:** Changes to HTTP/1.1, HTTP/2, HTTP/3, WebSockets, JSON, multipart, or TLS must include regression tests and pass `tests/fuzz_parsers.rs`.

## Extending `ferro-http` with Plugins

Most integrations belong in a modular `Plugin` using `PluginContext`, `ServiceRegistry`, scoped route groups (`ctx.scope(...)`), lifecycle hooks (`on_start` / `on_ready` / `on_shutdown`), and `spawn_service(...)`. See [`examples/plugin_service.rs`](examples/plugin_service.rs) for a complete reference.

## Reproducing Benchmarks

Raw benchmark outputs and exact submission harness files live under [`benchmarks/`](benchmarks/):
- [`benchmarks/techempower/`](benchmarks/techempower/) — Official `TechEmpower/FrameworkBenchmarks` (`./tfb`) submission
- [`benchmarks/web-frameworks/`](benchmarks/web-frameworks/) — Official `the-benchmarker/web-frameworks` submission
- [`BENCHMARKS.md`](BENCHMARKS.md) — Full methodology, hardware specs, and reproducible results
