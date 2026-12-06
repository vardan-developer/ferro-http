# `ferro-http` Benchmark Report (Public Harnesses + 12-Workload Full-Stack Suite)

Independent performance verification of **`ferro-http`** (zero external crates, `1.68 MB` stripped release binary) across **three complete benchmark suites** on Google Cloud 12-vCPU Intel Xeon Ice Lake (`n2-custom-12-24576`):

1. **[Part 1: Official Unmodified TechEmpower Framework Benchmarks (`./tfb`)](#part-1-official-unmodified-techempower-framework-benchmarks-tfb)** — `#1 overall` on `/json` (`567,591 req/s`), `#1 zero-error` on 16× pipelined `/plaintext` (`3,092,201 req/s`). Raw JSON: [`benchmarks/techempower_tfb_results.json`](benchmarks/techempower_tfb_results.json)
2. **[Part 2: Official Unmodified `the-benchmarker/web-frameworks` (`zrk 3.0.5`)](#part-2-official-unmodified-the-benchmarkerweb-frameworks-zrk-305)** — `#1 production framework` across `GET /` (`403,181 req/s`), `GET /user/:id` (`399,524 req/s`), and `POST /user` (`382,297 req/s`), and `#1 overall` at `c=256` & `c=512`. Raw JSON: [`benchmarks/web_frameworks_results.json`](benchmarks/web_frameworks_results.json)
3. **[Part 3: 12-Workload Full-Stack Production Suite (8 Providers)](#part-3-12-workload-full-stack-production-suite-12-vcpu-ice-lake-linux-733)** — `#1 in throughput in 9 of 12 workloads` (Plaintext H1, HTTPS JSON, HTTPS HTTP/2 `1.91M RPS`, 512 KiB & 4 MiB Static `8.60 GB/s`, Live SSE `9.10M ev/s`, WSS Echo `377.6k msg/s`, Reverse Proxy `263.2k RPS` beating `nginx` by +35.8%, and HTTP/3 QUIC). Raw JSON: [`benchmarks/gcp_12vcpu_12workloads_results.json`](benchmarks/gcp_12vcpu_12workloads_results.json)

---

## Part 1: Official Unmodified TechEmpower Framework Benchmarks (`./tfb`)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench-techempower-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/bench-techempower-light.svg" />
  <img alt="Official TechEmpower Framework Benchmarks results" src="assets/bench-techempower-dark.svg" width="100%" />
</picture>

- **Harness:** Cloned directly from `TechEmpower/FrameworkBenchmarks` (`--depth 1`) and executed **100% unmodified** via `./tfb --mode benchmark --type plaintext json --test ferro-http actix axum hyper ntex-neon-uring may-minihttp fasthttp go bun nodejs`.
- **Competitor Code:** 100% unmodified upstream maintainer implementations (`actix` with `snmalloc` + `simd-json`, `axum` with `mimalloc`, `hyper` by Sean McArthur & Steve Klabnik, `may-minihttp`, `fasthttp`, `go`, `bun`, `nodejs`).
- **Host:** GCP `n2-custom-12-24576` (Intel Ice Lake, 12 vCPU / 6 physical cores, 24 GiB RAM), Ubuntu 24.04, Linux `7.0.0-1021-gcp`, Docker `29.1.3` with `io_uring` syscalls enabled in `/etc/docker/daemon.json` and `nofile=1048576` identically for every container.
- **Compliance:** All 9 running frameworks passed strict `./tfb --mode verify` (`plaintext: PASS`, `json: PASS`). `ntex-neon-uring`'s upstream Dockerfile failed to compile on Rust 1.93 (`cargo build` exit 101).
- **Reproduce:** Submission files are saved in [`benchmarks/techempower/`](benchmarks/techempower/); raw official TFB output is in [`benchmarks/techempower_tfb_results.json`](benchmarks/techempower_tfb_results.json).

### 1A. Official TechEmpower `/json` (15s per tier, `c = 16, 32, 64, 128, 256, 512`)

> `ferro-http` dynamically serializes `{"message":"Hello, World!"}` on every request via its built-in `ToJson` / `JsonWriter` (zero `serde`). Unlike every competitor that peaked and degraded at `c=512`, `ferro-http` scaled monotonically to **`567,591 req/s`** — **#1 overall** (+17.0% ahead of `actix`, +17.1% ahead of `may-minihttp`, +25.6% ahead of `hyper`, +34.0% ahead of `axum`, +50.5% ahead of `fasthttp`).

| Rank | Framework (official TFB code) | Peak Req/s | `c=64` | `c=128` | `c=256` | `c=512` | Avg Lat | Max Lat | Errors |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **#1** | **`ferro-http`** *(0 deps)* | **`567,591`** | **471.3k** | **529.5k** | **552.7k** | **567.6k** | 0.95 ms | 13.33 ms | **0** |
| #2 | `actix` *(`snmalloc`)* | `485,336` | 453.3k | 485.3k | 367.0k | 369.9k | 0.50 ms | 12.31 ms | 0 |
| #3 | `may-minihttp` | `484,628` | 451.9k | 484.6k | 483.6k | 444.8k | 0.38 ms | 9.78 ms | 0 |
| #4 | `hyper` | `452,020` | 391.9k | 421.5k | 452.0k | 437.3k | 0.84 ms | 16.99 ms | 0 |
| #5 | `axum` *(`mimalloc`)* | `423,606` | 363.8k | 407.5k | 397.3k | 423.6k | 1.33 ms | 15.57 ms | 0 |
| #6 | `fasthttp` *(Go)* | `377,083` | 358.4k | 370.8k | 377.1k | 359.4k | 1.02 ms | 22.20 ms | 0 |
| #7 | `bun` | `327,341` | 293.8k | 315.7k | 324.6k | 327.3k | 2.25 ms | 42.88 ms | 0 |
| #8 | `go` *(stdlib)* | `193,639` | 151.6k | 160.8k | 184.1k | 193.6k | 6.52 ms | 108.58 ms | 0 |
| #9 | `nodejs` | `168,152` | 168.2k | 166.6k | 157.0k | 128.0k | 0.38 ms | 14.02 ms | 0 |

### 1B. Official TechEmpower `/plaintext` (16× pipelined, 15s per tier, `c = 256, 1024, 4096, 16384`)

> **`ferro-http` achieved `3,092,201 req/s` with 0 errors across every concurrency tier up to 16,384 connections** — **#1 among zero-error and production frameworks**, beating `hyper` (+19.3%), `fasthttp` (+44.9%), `axum` (+47.8%), `actix` (+50.5%), `bun` (2.69×), `go` (11.2×), and `nodejs` (14.0×). `may-minihttp` (a no-router stackful-coroutine benchmark demo) peaked 8.8% higher at `c=1024` but incurred **3,360 errors** at `c=16384` and **2.35× higher average latency** (`7.55 ms` vs `3.21 ms`).

| Rank | Framework (official TFB code) | Peak Req/s | `c=256` | `c=1024` | `c=4096` | `c=16384` | Avg Lat | Max Lat | Total Errors |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| #1 | `may-minihttp` *(no-router demo)* | `3,391,831` | 3.34M | 3.39M | 2.92M | 2.54M | 7.55 ms | 56.19 ms | 3,360 |
| **#2 (#1 0-err)** | **`ferro-http`** *(0 deps, radix)* | **`3,092,201`** | **3.03M** | **3.09M** | **2.88M** | **2.05M** | **3.21 ms** | **26.93 ms** | **0** |
| #3 | `hyper` | `2,591,451` | 2.59M | 2.22M | 2.03M | 1.85M | 1.35 ms | 17.52 ms | 0 |
| #4 | `fasthttp` *(Go)* | `2,134,511` | 2.13M | 1.96M | 1.92M | 2.11M | 2.84 ms | 39.43 ms | 0 |
| #5 | `axum` | `2,091,772` | 2.09M | 1.95M | 1.83M | 1.60M | 1.37 ms | 21.50 ms | 0 |
| #6 | `actix` | `2,054,674` | 2.05M | 1.77M | 1.73M | 1.63M | 1.10 ms | 5.97 ms | 27 |
| #7 | `bun` | `1,149,555` | 1.15M | 1.14M | 1.15M | 1.08M | 31.97 ms | 191.76 ms | 0 |
| #8 | `go` *(stdlib)* | `276,364` | 264k | 276k | 254k | 266k | 307.80 ms | 2.75 s | 4,713 |
| #9 | `nodejs` | `221,256` | 221k | 216k | 215k | 192k | 11.13 ms | 349.22 ms | 9,812 |

---

## Part 2: Official Unmodified `the-benchmarker/web-frameworks` (`zrk 3.0.5`)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench-webframeworks-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/bench-webframeworks-light.svg" />
  <img alt="Official the-benchmarker/web-frameworks results" src="assets/bench-webframeworks-dark.svg" width="100%" />
</picture>

- **Harness:** Cloned directly from `the-benchmarker/web-frameworks` and executed **100% unmodified** via `bundle exec rake config` + `bash run.sh <lang/framework>` using official **`zrk 3.0.5`** (`--plain --closed -t 12 --duration 15s`, `c = 64, 256, 512`), strict Cucumber correctness suite (`5 scenarios, 17 steps` — all 6 frameworks passed 100%), and automatic cgroup CPU pinning (`--cpuset-cpus=0-3` for every server container vs `taskset -c 4-15` for `zrk`).
- **Reproduce:** Submission files live in [`benchmarks/web-frameworks/`](benchmarks/web-frameworks/); raw official `zrk` JSON output is archived in [`benchmarks/web_frameworks_results.json`](benchmarks/web_frameworks_results.json).
- *(Note: `go/fasthttp`'s upstream Dockerfile uses BuildKit `RUN --mount=type=cache` which is unsupported by legacy `docker.io` without Buildx, so the 6 frameworks below completed cleanly.)*

> **`ferro-http` ranked #1 among all production frameworks across every single route** — beating `actix` (+21% to +37%), `hyper` (+29% to +35%), `Bun` (+52% to +71%), and `axum` (+60% to +73%) — **and beat `may_minihttp` outright at `c=256` and `c=512` on both `GET /` and `GET /user/:id` (and `c=512` on `POST /user`)** with **0 errors**.

| Framework (official upstream code) | `GET /` Peak (`c64 / c256 / c512`) | `GET /user/:id` Peak (`c64 / c256 / c512`) | `POST /user` Peak (`c64 / c256 / c512`) | Errors |
|---|---:|---:|---:|---:|
| `rust/may_minihttp` *(no-router demo)* | **408,913** (`409k / 382k / 326k`) | **411,671** (`412k / 376k / 323k`) | **406,600** (`407k / 385k / 321k`) | 0 |
| **`rust/ferro-http`** *(0 deps, radix)* | **403,181** (`403k / 403k / 343k`) | **399,524** (`381k / 400k / 329k`) | **382,297** (`374k / 382k / 333k`) | **0** |
| `rust/actix` (`4.13`) | 333,894 (`334k / 313k / 265k`) | 292,403 (`292k / 280k / 233k`) | 316,529 (`317k / 299k / 257k`) | 0 |
| `rust/hyper` (`1.5`) | 302,875 (`299k / 303k / 271k`) | 295,334 (`283k / 295k / 257k`) | 296,386 (`287k / 296k / 264k`) | 0 |
| `javascript/bun` (`1.4`) | 263,790 (`264k / 245k / 220k`) | 233,488 (`233k / 224k / 199k`) | 251,504 (`252k / 234k / 219k`) | 0 |
| `rust/axum` (`0.8`) | 248,567 (`249k / 241k / 206k`) | 231,174 (`231k / 230k / 193k`) | 238,370 (`238k / 230k / 205k`) | 0 |

---

## Part 3: 12-Workload Full-Stack Production Suite (12-vCPU Ice Lake, Linux 7.3.3)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench-fullstack-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/bench-fullstack-light.svg" />
  <img alt="12-vCPU Full-Stack Production Benchmark Highlights" src="assets/bench-fullstack-dark.svg" width="100%" />
</picture>

> **Summary:** With **0 external crate dependencies** (`1.68 MB` stripped release binary), **`ferro-http` ranks #1 in throughput in 9 of 12 real-world workloads** — Plaintext HTTP/1.1 (`816k RPS`), HTTPS JSON (`491k RPS`), HTTPS HTTP/2 (`1.91M RPS`, 3.17× `hyper` / 3.41× `nginx`), HTTPS 512 KiB & 4 MiB Static Files (`7.15` / `8.60 GB/s`), HTTPS Live SSE (`9.10M events/sec`), WSS WebSockets Echo (`377.6k msg/s`), Reverse Proxy (`263.2k RPS`, +35.8% faster than `nginx` at 4.6× less RAM), and HTTP/3 QUIC (`63.5k RPS`) — while holding **#1 lowest p50 and p99 latency** on HTTPS HTTP/1.1 (`0.392 / 0.812 ms`) and 128 KiB Chunked Streaming (`1.74 / 2.04 ms`, `7.88 GB/s` at 11.1× less RAM than `hyper`). Raw JSON: [`benchmarks/gcp_12vcpu_12workloads_results.json`](benchmarks/gcp_12vcpu_12workloads_results.json).

### Environment & Strict Physical-Core Isolation

- **Machine:** Google Cloud `n2-custom-12-24576` — **Intel Xeon Ice Lake @ 2.60 GHz** (6 physical cores / 12 vCPUs, 1 NUMA node, 24 GiB RAM, Fedora 44 x86_64, Linux `7.3.3`, OpenSSL `3.5.9`, `kTLS` enabled).
- **Strict `taskset` Isolation:** Servers pinned to physical cores `0–2` (`vCPUs 0,1,2,6,7,8` — 6 workers); load generators pinned to physical cores `3–5` (`vCPUs 3,4,5,9,10,11` — 6 threads). Reverse proxy: 4-worker edge on cores `0–1`, 2-worker upstream on core `2`, loadgen on cores `3–5`. Zero SMT/cache sharing.
- **Identical Setup:** Same ECDSA P-256 TLS 1.3 cert/key, identical payloads & minimal response headers, 2s warmup + 8s steady-state measurement (`0` errors across all reported numbers), Peak RSS summed across master + workers from `/proc/<pid>/status` (`VmHWM`).

### Binary Footprint & Supply-Chain Dependencies

| Provider | Stripped Release Binary | External Crates / Modules | Built-in HTTP/3 (QUIC) | Built-in FastTls13 + kTLS |
|---|---:|---:|:---:|:---:|
| **`ferro-http`** | **1.68 MB** | **0** | Yes | Yes |
| `hyper 1.x` | 2.90 MB | 79 | No | No |
| `axum 0.8` | 5.55 MB | 182 | No | No |
| `actix-web 4` | 7.51 MB | 227 | No | No |
| `Go 1.26` | 10.35 MB | 1 (`gorilla/websocket`) | No | No |
| `nginx 1.30` | C runtime | C/OpenSSL | Optional module | Optional |
| `Bun 1.4.5` | JS runtime (~100 MB) | Runtime | No | No |
| `Node.js v22` | JS runtime (~110 MB) | Runtime | No | No |

### 1. Plaintext HTTP/1.1 (`GET /health`, `wrk -t6 -c400 -d8s`)

| Provider | Req/sec | p50 | p99 | Max | Peak RSS |
|---|---:|---:|---:|---:|---:|
| **`ferro-http`** | **816,181** | **0.233 ms** | **0.489 ms** | **0.89 ms** | **11.3 MB** |
| `nginx 1.30` | 714,791 | 0.544 ms | 0.688 ms | 6.06 ms | 50.9 MB |
| `actix-web 4` | 672,570 | 0.581 ms | 0.624 ms | 4.37 ms | 16.6 MB |
| `hyper 1.x` | 613,695 | 0.600 ms | 1.240 ms | 5.51 ms | 15.8 MB |
| `axum 0.8` | 506,144 | 0.727 ms | 1.470 ms | 2.91 ms | 16.2 MB |
| `Bun 1.4.5` | 450,958 | 0.860 ms | 1.700 ms | 4.47 ms | 329.4 MB |
| `Go 1.26` | 251,886 | 1.530 ms | 4.800 ms | 12.77 ms | 25.4 MB |
| `Node.js v22` | 134,788 | 2.860 ms | 21.590 ms | 303.02 ms | 581.3 MB |

### 2. HTTPS TLS 1.3 HTTP/1.1 (`GET /health`, `wrk -t6 -c400 -d8s`)

| Provider | Req/sec | p50 | p99 | Max | Peak RSS |
|---|---:|---:|---:|---:|---:|
| `hyper 1.x` (`rustls`) | **504,969** | 0.642 ms | 1.040 ms | **32.58 ms** | **20.2 MB** |
| **`ferro-http` (`FastTls13`)** | **486,453** | **0.392 ms** | **0.812 ms** | 40.39 ms | 49.1 MB |
| `axum 0.8` (`rustls`) | 453,737 | 0.800 ms | 1.710 ms | 42.11 ms | 23.4 MB |
| `Bun 1.4.5` (BoringSSL) | 377,216 | 0.990 ms | 2.150 ms | 40.43 ms | 348.1 MB |
| `nginx 1.30` | 374,048 | 1.080 ms | 1.250 ms | 41.46 ms | 104.9 MB |
| `actix-web 4` (OpenSSL) | 370,732 | 1.050 ms | 1.150 ms | 40.52 ms | 37.9 MB |
| `Go 1.26` | 229,305 | 1.640 ms | 5.210 ms | 36.34 ms | 34.1 MB |
| `Node.js v22` | 89,080 | 4.400 ms | 11.980 ms | 51.60 ms | 697.1 MB |

### 3. HTTPS TLS 1.3 JSON API (`POST /json`, `wrk -t6 -c400 -d8s`)

| Provider | Req/sec | p50 | p99 | Max | Peak RSS |
|---|---:|---:|---:|---:|---:|
| **`ferro-http` (`ferro_json!` + `FastTls13`)** | **491,262** | **0.383 ms** | **0.805 ms** | 40.27 ms | 51.4 MB |
| `hyper 1.x` (`serde_json`) | 473,402 | 0.756 ms | 1.840 ms | **32.59 ms** | **22.9 MB** |
| `axum 0.8` (`serde_json`) | 372,078 | 0.970 ms | 2.570 ms | 42.01 ms | 25.9 MB |
| `actix-web 4` (`serde_json`) | 302,157 | 1.290 ms | 1.360 ms | 40.50 ms | 38.1 MB |
| `Bun 1.4.5` | 265,760 | 1.480 ms | 3.000 ms | 40.16 ms | 356.5 MB |
| `Go 1.26` (`encoding/json`) | 162,012 | 2.350 ms | 7.110 ms | 34.99 ms | 36.5 MB |
| `Node.js v22` | 57,677 | 6.770 ms | 9.240 ms | 38.81 ms | 718.3 MB |

### 4. HTTPS TLS 1.3 HTTP/2 (`h2`) Multiplexed (`h2load -t6 -c120 -m64 -D8`)

| Provider | Req/sec | Mean Latency | Max Latency | 2xx Completed | Peak RSS |
|---|---:|---:|---:|---:|---:|
| **`ferro-http` (auto kTLS + pure-Rust H2)** | **1,912,568** | **3.25 ms** | **8.69 ms** | **15,300,544** | 51.7 MB |
| `hyper 1.x` | 603,926 | 12.55 ms | 121.02 ms | 4,831,408 | 39.5 MB |
| `nginx 1.30` | 560,431 | 13.34 ms | 23.45 ms | 4,483,445 | 107.4 MB |
| `actix-web 4` | 499,368 | 15.26 ms | 22.98 ms | 3,994,944 | 48.0 MB |
| `axum 0.8` | 481,346 | 15.80 ms | 138.00 ms | 3,850,770 | **36.8 MB** |
| `Go 1.26` | 122,276 | 62.40 ms | 408.05 ms | 978,846 | 121.5 MB |
| `Node.js v22` (`node:http2`) | 80,632 | 90.84 ms | 163.74 ms | 649,408 | 1,096.4 MB |

### 5 & 6. HTTPS TLS 1.3 Static Files (512 KiB & 4 MiB From Disk)

| Provider | 512 KiB GB/s | 512 KiB RPS | 512 KiB p99 | 4 MiB GB/s | 4 MiB RPS | 4 MiB p99 | Peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`ferro-http` (auto kTLS `sendfile`)** | **7.15 GB/s** | **14,634** | **12.17 ms** | **8.60 GB/s** | **2,201** | **54.87 ms** | **51.7 MB** |
| `Bun 1.4.5` (`Bun.file`) | 6.80 GB/s | 13,920 | 18.83 ms | 7.37 GB/s | 1,887 | 73.18 ms | 356.9 MB |
| `nginx 1.30` (`sendfile`) | 5.52 GB/s | 11,293 | 15.53 ms | 5.77 GB/s | 1,477 | 55.29 ms | 108.8 MB |
| `Go 1.26` (`http.ServeFile`) | 5.15 GB/s | 10,537 | 47.84 ms | 5.60 GB/s | 1,433 | 80.87 ms | 121.5 MB |
| `hyper 1.x` (`tokio::fs::read`) | 5.15 GB/s | 10,547 | 25.57 ms | 5.43 GB/s | 1,389 | 83.03 ms | 720.4 MB |
| `axum 0.8` (`tower-http ServeDir`) | 3.85 GB/s | 7,879 | 42.28 ms | 4.77 GB/s | 1,218 | 105.03 ms | **51.7 MB** |
| `actix-web 4` (`actix-files`) | 3.69 GB/s | 7,543 | 25.44 ms | 3.78 GB/s | 965 | 79.62 ms | 106.6 MB |
| `Node.js v22` (`createReadStream`) | 2.38 GB/s | 4,869 | 61.07 ms | 2.85 GB/s | 726 | 126.35 ms | 955.8 MB |

### 7 & 8. HTTPS TLS 1.3 Streaming Responses (128 KiB Chunked & Live SSE)

| Provider | 128K Stream GB/s | 128K Stream RPS | 128K p99 | Live SSE Events/sec | SSE Streams/sec | SSE p50 | Peak RSS |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`ferro-http` (`BodyStream` + `FastTls13`)** | **7.88 GB/s** | **64,428** | **2.04 ms** | **9,100,225** | **182,005** | **0.28 ms** | 64.8 MB |
| `hyper 1.x` | **8.50 GB/s** | **69,526** | 3.11 ms | 6,107,597 | 122,152 | 0.47 ms | 720.4 MB |
| `actix-web 4` | 5.03 GB/s | 41,116 | 3.36 ms | 8,646,075 | 172,922 | 0.31 ms | 106.6 MB |
| `Bun 1.4.5` | 5.48 GB/s | 44,782 | 6.09 ms | 5,685,223 | 113,705 | 0.51 ms | 357.7 MB |
| `Node.js v22` | 2.86 GB/s | 23,392 | 6.74 ms | 1,435,695 | 28,714 | 2.37 ms | 955.8 MB |
| `Go 1.26` (`http.Flusher`) | 2.09 GB/s | 17,091 | 29.59 ms | 860,713 | 17,214 | 2.73 ms | 121.5 MB |
| `axum 0.8` (`Body::from_stream`) | 0.80 GB/s | 6,530 | 42.01 ms | 78,005 | 1,560 | 41.00 ms | **51.7 MB** |

### 9. HTTPS TLS 1.3 O(1)-RAM 1 MiB Streaming Upload (`POST /upload`, 32 concurrent × 8s)

| Provider | Throughput | Uploads/sec | p50 | p99 | Peak RSS |
|---|---:|---:|---:|---:|---:|
| `hyper 1.x` (`body.frame()`) | **3.344 GB/s** | **3,424.5** | 8.96 ms | 19.93 ms | 26.0 MB |
| `axum 0.8` (`into_data_stream`) | 3.308 GB/s | 3,387.4 | 8.99 ms | 19.82 ms | 28.3 MB |
| **`ferro-http` (`post_stream` / `BodySink`)** | **3.165 GB/s** | **3,240.5** | 9.87 ms | 18.98 ms | 45.9 MB |
| `actix-web 4` (`web::Payload`) | 2.912 GB/s | 2,981.9 | 10.15 ms | **15.43 ms** | 35.9 MB |
| `Go 1.26` (`r.Body.Read`) | 2.865 GB/s | 2,933.7 | **7.48 ms** | 48.99 ms | **18.0 MB** |
| `Bun 1.4.5` (`for await req.body`) | 0.030 GB/s | 31.0 | 757.55 ms | 4,347.29 ms | 426.2 MB |
| `Node.js v22` (`req.on('data')`) | 0.026 GB/s | 26.7 | 1,107.80 ms | 6,602.83 ms | 546.8 MB |

### 10. WSS TLS 1.3 WebSockets Echo (120 conns × 2,000 msgs = 240,000 msgs)

| Provider | Messages/sec | p50 | p99 | Max | Peak RSS |
|---|---:|---:|---:|---:|---:|
| **`ferro-http` (pure-Rust WS + `FastTls13`)** | **377,590** | 0.253 ms | 2.989 ms | **6.492 ms** | 64.8 MB |
| `Go 1.26` (`gorilla/websocket`) | 341,229 | **0.245 ms** | 3.342 ms | 9.465 ms | 121.5 MB |
| `Bun 1.4.5` | 326,462 | 0.263 ms | **2.895 ms** | 7.465 ms | 357.7 MB |
| `axum 0.8` (`tokio-tungstenite`) | 309,066 | 0.261 ms | 3.389 ms | 6.735 ms | **60.9 MB** |
| `actix-web 4` (`actix-ws`) | 291,224 | 0.264 ms | 3.033 ms | 6.654 ms | 106.6 MB |
| `Node.js v22` | 144,585 | 0.730 ms | 3.901 ms | 16.552 ms | 956.4 MB |

### 11. Reverse Proxy (`GET /proxy/health`, 4w edge → 2w upstream, `wrk -t6 -c200 -d8s`)

| Provider | Req/sec | p50 | p99 | Max | Peak RSS |
|---|---:|---:|---:|---:|---:|
| **`ferro-http` (same-worker `io_uring` `ReverseProxy`)** | **263,249** | **0.736 ms** | **1.03 ms** | **1.42 ms** | **8.7 MB** |
| `nginx 1.30` (`proxy_pass` keepalive) | 193,906 | 1.070 ms | 1.24 ms | 2.26 ms | 40.2 MB |
| `Bun 1.4.5` (`fetch`) | 106,670 | 1.780 ms | 3.38 ms | 8.94 ms | 236.0 MB |
| `actix-web 4` (`reqwest`) | 97,011 | 2.030 ms | 2.90 ms | 4.69 ms | 21.9 MB |
| `axum 0.8` (`reqwest`) | 81,374 | 2.440 ms | 3.78 ms | 6.21 ms | 18.7 MB |
| `Go 1.26` (`httputil.ReverseProxy`) | 32,540 | 5.630 ms | 18.15 ms | 42.48 ms | 32.4 MB |
| `Node.js v22` (`http.request` pool) | 20,790 | 9.180 ms | 30.09 ms | 287.32 ms | 449.8 MB |

### 12. HTTP/3 (QUIC) over UDP TLS 1.3 (`ferro-http` 6 `SO_REUSEPORT` QUIC workers)

| Provider | Protocol | Req/sec (24 clients × 16-stream mux) | p50 | p99 | Max | `curl --http3-only` | Errors |
|---|---|---:|---:|---:|---:|:---:|---:|
| **`ferro-http`** | **HTTP/3 (QUIC / UDP TLS 1.3)** | **63,480** | **4.73 ms** | **21.36 ms** | **44.00 ms** | `200 OK` (`ok`) | **0** |

---

## Conformance & Safety Verification

Verified with **0 warnings** and **100% test pass** across x86_64 Linux (`7.3.3` & `7.0.0`), aarch64 Linux (`6.19`), and macOS Apple Silicon (`kqueue`):

- `[dependencies]` in `Cargo.toml` — **empty (`0` external crates)**
- `cargo clippy --all-targets -- -D warnings` — **0 warnings**
- `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` — **0 warnings**
- **147/147 `h2spec --strict`** on both cleartext `h2c` and TLS 1.3 `h2` (`io_uring`, `epoll`, `kqueue`)
- **`curl --http3-only`** (`ngtcp2` + `nghttp3`) end-to-end interop
- **TechEmpower `./tfb --mode verify`** (`json: PASS`, `plaintext: PASS`) & **`web-frameworks` Cucumber** (`5/5 scenarios, 17/17 steps`)
- **400,000 deterministic adversarial fuzz cases** across HTTP/1.1, chunked, URI, WebSockets + deflate, HPACK, HTTP/2, HTTP/3 + QPACK static/dynamic, gRPC, PROXY v1/v2, W3C TraceContext, JWT/JWKS, JSON/`ferro_json!`, X.509 ASN.1 DER, and 1-byte split `StreamingMultipartParser`
