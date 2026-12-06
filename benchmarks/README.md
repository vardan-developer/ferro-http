# `ferro-http` Benchmarks Directory

This directory contains the reproducible harness sources, upstream benchmark submission packages, and archived raw JSON result files summarized in [`BENCHMARKS.md`](../BENCHMARKS.md).

## Suites & Submissions

| Path | Suite | Purpose |
|---|---|---|
| [`harness/`](harness/) | 12-Workload Full-Stack Suite (Part 3) | Complete server implementations (`ferro_srv`, `hyper_srv`, `axum_srv`, `actix_srv`, `go_srv`, `bun_srv.js`, `node_srv.mjs`), custom load generator (`loadgen`), `post_json.lua`, runner (`run_bench.py`), and [build/run guide](harness/README.md). |
| [`techempower/`](techempower/) | TechEmpower Framework Benchmarks (Part 1) | Self-contained upstream submission (`Cargo.toml`, `src/main.rs`, `ferro-http.dockerfile`, `benchmark_config.json`) for `TechEmpower/FrameworkBenchmarks` (`./tfb`). |
| [`web-frameworks/`](web-frameworks/) | `the-benchmarker/web-frameworks` (Part 2) | Self-contained upstream submission (`Cargo.toml`, `src/main.rs`, `config.yaml`) for `the-benchmarker/web-frameworks` (`zrk 3.0.5`). |

## Archived Raw Results (JSON)

| File | Suite | Host / OS | Notes |
|---|---|---|---|
| [`techempower_tfb_results.json`](techempower_tfb_results.json) | Part 1: TechEmpower `./tfb` (`/json` & `/plaintext`) | GCP `n2-custom-12-24576`, Ubuntu 24.04, Linux `7.0.0-1021-gcp` | Self-run with unmodified `./tfb`; 9 of 10 selected frameworks completed (`ntex-neon-uring` failed upstream Rust 1.93 build). |
| [`web_frameworks_results.json`](web_frameworks_results.json) | Part 2: `the-benchmarker/web-frameworks` (`zrk 3.0.5`) | GCP `n2-custom-12-24576`, Ubuntu 24.04, Linux `7.0.0-1021-gcp` | Self-run with unmodified harness; 6 of 7 selected frameworks completed (`go/fasthttp` failed legacy Docker build lacking BuildKit `--mount=type=cache`). |
| [`gcp_12vcpu_12workloads_results.json`](gcp_12vcpu_12workloads_results.json) | Part 3: 12-Workload Full-Stack Suite | GCP `n2-custom-12-24576`, Fedora 44, Linux `7.3.3-200.fc44.x86_64`, OpenSSL `3.5.9` | Self-run via `benchmarks/harness/run_bench.py`; `n=1` × 8 s steady-state (+ 2 s warmup) per cell; 11 contested workloads + 1 uncontested HTTP/3 row. |

## Quick Reproduce Instructions

### Part 1: TechEmpower (`./tfb`)

```bash
git clone --depth 1 https://github.com/TechEmpower/FrameworkBenchmarks.git
cp -r benchmarks/techempower FrameworkBenchmarks/frameworks/Rust/ferro-http
cd FrameworkBenchmarks

# Verify compliance first, then benchmark /json and /plaintext:
./tfb --mode verify --test ferro-http
./tfb --mode benchmark --type plaintext json --test \
  ferro-http actix axum hyper may-minihttp fasthttp go bun nodejs
```

*(For unreleased local development before `ferro-http 0.1` is on crates.io, copy the repo into `FrameworkBenchmarks/frameworks/Rust/ferro-http/ferro-http` and uncomment the local `path = "./ferro-http"` line in `Cargo.toml`.)*

### Part 2: `the-benchmarker/web-frameworks`

```bash
git clone --depth 1 https://github.com/the-benchmarker/web-frameworks.git
cp -r benchmarks/web-frameworks web-frameworks/rust/ferro-http
cd web-frameworks

bundle exec rake config
bash run.sh rust/ferro-http
```

*(For unreleased local development before `ferro-http 0.1` is on crates.io, copy the repo into `web-frameworks/rust/ferro-http/ferro-http`, uncomment the `path = "./ferro-http"` line in `Cargo.toml`, and uncomment `files:` in `config.yaml`.)*

### Part 3: 12-Workload Full-Stack Suite

See [`harness/README.md`](harness/README.md) for prerequisites and build commands, then run:

```bash
python3 benchmarks/harness/run_bench.py --output benchmarks/harness/bench_results.json
```
