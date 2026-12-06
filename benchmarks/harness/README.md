# 12-Workload Full-Stack Benchmark Harness

This directory contains the server implementations, load generator, and runner script (`run_bench.py`) used for Part 3 of [`BENCHMARKS.md`](../../BENCHMARKS.md).

## Contents

| Path | Role |
|---|---|
| `ferro_srv/` | `ferro-http` server (depends on `path = "../../.."`) |
| `hyper_srv/` | `hyper 1.x` + `tokio-rustls` server (W1–W9; no WS/proxy routes) |
| `axum_srv/` | `axum 0.8` + `tower-http` + `axum-server` (`rustls`) + `reqwest` server |
| `actix_srv/` | `actix-web 4` + `actix-files` + `actix-ws` + OpenSSL + `reqwest` server |
| `go_srv/` | Go `net/http` + `gorilla/websocket` server |
| `bun_srv.js` | Bun `Bun.serve` server (no build step) |
| `node_srv.mjs` | Node.js `cluster` + `http`/`https`/`http2` server (no build step) |
| `loadgen/` | Custom Rust load generator (`ferro_loadgen`) for SSE, 1 MiB streaming upload, WSS echo, and HTTP/3 |
| `post_json.lua` | `wrk` Lua script for `POST /json` |
| `run_bench.py` | Orchestrator that generates the TLS cert and static files, starts pinned servers, runs the 12 workloads, and writes JSON |

## Prerequisites (Linux)

`run_bench.py` targets Linux (`taskset`, `/proc/<pid>/status` `VmHWM`, `SO_REUSEPORT`). Install:

- **Load generators & utilities:** `wrk`, `h2load` (from `nghttp2`), `curl` (with `--http3-only` support for W12), `openssl`, `python3` (3.9+), `util-linux` (`taskset`, `lscpu`)
- **Runtimes & toolchains:** Rust (`cargo` / `rustc`), `go` (1.24+), `bun`, `node`, `nginx`
- **Optional kernel / TLS features for `ferro-http`:**
  - `modprobe tls` (Linux kTLS) for kernel-offloaded TLS on HTTP/2 and static file `sendfile`
  - OpenSSL >= 3.5 (`libssl.so.3` / `libcrypto.so.3`) for W12 HTTP/3 (QUIC)
- **File descriptor limit:** raise open-file limits before running (`ulimit -n 65536` or higher).

Check your CPU SMT topology before pinning so servers and load generators do not share physical cores:

```bash
lscpu -e=CPU,CORE,SOCKET,NODE
```

## Build All Servers & Load Generator

Each Rust crate under `benchmarks/harness/` defines its own `[workspace]` so it builds independently of the root crate:

```bash
cd benchmarks/harness

for dir in ferro_srv hyper_srv axum_srv actix_srv loadgen; do
  (cd "$dir" && cargo build --release)
done

(cd go_srv && go mod tidy && go build -o go_bench_srv .)
```

`bun_srv.js`, `node_srv.mjs`, and `nginx` (configured dynamically by `run_bench.py`) need no build step.

## Run (Single Command)

Run the full 12-workload suite across all 8 providers (default: 1 pass × 8 s steady-state + 2 s warmup per timed cell, matching the archived run in [`../gcp_12vcpu_12workloads_results.json`](../gcp_12vcpu_12workloads_results.json)):

```bash
python3 benchmarks/harness/run_bench.py --output benchmarks/harness/bench_results.json
```

For multi-run averages with per-cell standard deviation (`--runs 5` recommended for publication-grade comparisons) or custom CPU pinning / provider subsets:

```bash
python3 benchmarks/harness/run_bench.py \
  --runs 5 \
  --duration 8 \
  --providers ferro,hyper,axum,actix,go,bun,node,nginx \
  --server-cpus 0,1,2,6,7,8 \
  --loadgen-cpus 3,4,5,9,10,11 \
  --proxy-cpus 0,1,6,7 \
  --upstream-cpus 2,8 \
  --output benchmarks/harness/bench_results.json
```

Run `python3 benchmarks/harness/run_bench.py --help` to see all options.

## Measurement Notes

- **Temporary files:** `run_bench.py` generates a self-signed ECDSA P-256 certificate (`srv.crt` / `srv.key`), `512k.bin`, `4m.bin`, nginx configs, and server stderr logs under `--data-dir` (default: `/tmp/ferro-bench-data`). Nothing is written into the repository unless `--output` points inside it.
- **Process lifecycle and `rss_mb`:** W1 (plaintext HTTP/1.1), W9 (1 MiB upload), W11 (reverse proxy), and W12 (HTTP/3) each start a fresh server process per provider. W2–W8 and W10 share one TLS server process per provider, so `rss_mb` (`VmHWM` summed across the process tree) is a cumulative process high-water mark across those workloads rather than an isolated per-workload RSS measurement.
- **Workloads without every provider:**
  - `nginx` is tested on static/plain/TLS/H2/proxy workloads (W1, W2, W4, W5, W6, W11).
  - `hyper_srv` omits WebSockets (W10) and Reverse Proxy (W11).
  - `bun_srv.js` omits HTTP/2 (W4).
  - `https_h3_quic` (W12) runs `ferro-http` only (uncontested).
