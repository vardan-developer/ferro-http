# `ferro-http` Benchmark Report

Self-run benchmark results for `ferro-http` across three suites on temporary Google Cloud 12-vCPU Intel Xeon Ice Lake Spot VMs (`n2-custom-12-24576`), together with the reproducible harness sources and archived raw JSON artifacts in [`benchmarks/`](benchmarks/README.md).

- [Methodology, Caveats & Where `ferro-http` Loses](#methodology-caveats--where-ferro-http-loses)
- [Part 1: TechEmpower Framework Benchmarks (`./tfb`, Self-Run)](#part-1-techempower-framework-benchmarks-tfb-self-run)
- [Part 2: `the-benchmarker/web-frameworks` (`zrk 3.0.5`, Self-Run)](#part-2-the-benchmarkerweb-frameworks-zrk-305-self-run)
- [Part 3: 12-Workload Full-Stack Suite (`benchmarks/harness/`, Self-Run)](#part-3-12-workload-full-stack-suite-benchmarksharness-self-run)
- [Verification & Test Coverage Notes](#verification--test-coverage-notes)

---

## Methodology, Caveats & Where `ferro-http` Loses

### Scope and provenance

All three suites were **self-run by the author** on temporary 12-vCPU GCP Ice Lake Spot VMs (`n2-custom-12-24576`, 24 GiB RAM). They are **not** official upstream leaderboard publications and have not been independently audited by a third party.

- **Parts 1 and 2** ran unmodified upstream [`TechEmpower/FrameworkBenchmarks`](https://github.com/TechEmpower/FrameworkBenchmarks) (`./tfb`) and [`the-benchmarker/web-frameworks`](https://github.com/the-benchmarker/web-frameworks) (`zrk 3.0.5`) harnesses against unmodified upstream competitor code on Ubuntu 24.04 (`Linux 7.0.0-1021-gcp`, Docker `29.1.3`).
- **Part 3** ran the custom 12-workload harness in [`benchmarks/harness/`](benchmarks/harness/README.md) on Fedora 44 (`Linux 7.3.3-200.fc44.x86_64`, OpenSSL `3.5.9`, kTLS enabled).
- Raw results are archived unmodified in [`benchmarks/techempower_tfb_results.json`](benchmarks/techempower_tfb_results.json), [`benchmarks/web_frameworks_results.json`](benchmarks/web_frameworks_results.json), and [`benchmarks/gcp_12vcpu_12workloads_results.json`](benchmarks/gcp_12vcpu_12workloads_results.json).

### Where `ferro-http` loses

1. **TechEmpower `/plaintext` (Part 1B):** `may-minihttp` is **9.7% higher** in raw peak throughput (`3,391,831` vs `3,092,201` req/s at `c=1024`). `may-minihttp` incurred `3,360` read errors at `c=16384` and higher average latency at peak (`7.55 ms` vs `3.21 ms`), whereas `ferro-http` recorded `0` errors across all tiers.
2. **`the-benchmarker/web-frameworks` (Part 2):** `rust/may_minihttp` leads overall peak RPS on all three routes at `c=64` (`408,913` vs `403,181` on `GET /`, `411,671` vs `399,524` on `GET /user/:id`, and `406,600` vs `382,297` on `POST /user`). `ferro-http` overtakes `may_minihttp` at `c=256` on `GET /` (`402,643` vs `381,752`) and `GET /user/:id` (`399,524` vs `376,140`) — while `may_minihttp` still edges `POST /user` at `c=256` (`385,325` vs `382,297`) — and leads all 6 frameworks across all 3 routes at `c=512`.
3. **12-workload full-stack suite (Part 3):** `ferro-http` leads in throughput on **8 of 11 contested workloads** (plus 1 uncontested HTTP/3 workload where no competitor in the harness serves HTTP/3). **`hyper 1.x` wins 3 of 11 contested workloads:**
   - **HTTPS TLS 1.3 HTTP/1.1 (`GET /health`):** `hyper` `504,969` req/s vs `ferro-http` `486,453` req/s (`hyper` +3.8% throughput; `ferro-http` has lower p50/p99 latency at `0.392 / 0.812 ms` vs `0.642 / 1.040 ms`).
   - **HTTPS 128 KiB Chunked Streaming (`GET /stream`):** `hyper` `69,526` req/s (`8.50 GB/s`) vs `ferro-http` `64,428` req/s (`7.88 GB/s`) (`hyper` +7.9% throughput; `ferro-http` has lower p99 latency at `2.04 ms` vs `3.11 ms`).
   - **HTTPS 1 MiB Streaming Upload (`POST /upload`):** `hyper` `3,424.5` req/s (`3.344 GB/s`, +5.7%) and `axum` `3,387.4` req/s (`3.308 GB/s`, +4.5%) both exceed `ferro-http` `3,240.5` req/s (`3.165 GB/s`).

### Important caveats

- **Single-run measurements in Part 3 (`n=1 × 8 s`):** Every cell in [`gcp_12vcpu_12workloads_results.json`](benchmarks/gcp_12vcpu_12workloads_results.json) is a single 8-second steady-state sample after a 2-second warmup, with no multi-run standard deviation or confidence intervals. Narrow margins (such as `+3.8%` on HTTPS JSON or `+5.3%` on SSE) fall within typical single-run variance. `benchmarks/harness/run_bench.py` supports `--runs N` for repeated measurements.
- **Cumulative `VmHWM` RSS in Part 3 (W2–W8, W10):** In `run_bench.py`, workloads W2–W8 and W10 reused a single TLS server process per provider and read `/proc/<pid>/status` `VmHWM` (lifetime high-water mark). As a result, `hyper`'s `720.4 MB` peak RSS was established during the 4 MiB static file test (`tokio::fs::read` buffers entire files in memory) and carried forward unchanged into the subsequent 128 KiB stream and SSE rows; it is **not** an isolated per-workload RSS measurement. W1, W9, W11, and W12 each started fresh server processes.
- **Author-written competitor servers and transport differences in Part 3:** Unlike Parts 1–2 (upstream maintainer implementations), the Part 3 servers (`hyper_srv`, `axum_srv`, `actix_srv`, `go_srv`, `bun_srv.js`, `node_srv.mjs`, and dynamic `nginx` config) were written by the author and are published in [`benchmarks/harness/`](benchmarks/harness/) for inspection. Key asymmetries: `hyper_srv` uses `tokio::fs::read` rather than streaming file I/O; `ferro-http` uses Linux kTLS for HTTP/2 and static file `sendfile` while `hyper`/`axum` use userspace `rustls`; `ferro-http`'s `1.68 MB` binary and `0` Cargo dependencies do not include the system shared libraries (`libssl`, `libcrypto`, `libz`, `libzstd`, `libbrotli*`) loaded at runtime via `dlopen`, whereas `hyper`/`axum`/`actix` statically link `rustls`/`ring` or link OpenSSL.
- **Uncontested HTTP/3 row (W12):** `https_h3_quic` benchmarks `ferro-http` alone (no competitor HTTP/3 servers are included in the harness) and recorded `181.3 MB` peak RSS, the largest RSS of any `ferro-http` workload.
- **CPU pinning and host metadata:** Part 3 pinned servers to CPUs `0,1,2,6,7,8` and load generators to `3,4,5,9,10,11` assuming split-stride SMT siblings (`(0,6), (1,7), (2,8)`), without recording `/sys/devices/system/cpu/cpu*/topology/thread_siblings_list` in the archived JSON; verify `lscpu -e` when reproducing on your host. In Part 2, server containers used `--cpuset-cpus=0-3` and `zrk` used the remaining CPUs (`4-11`) on the 12-vCPU VM; `web_frameworks_results.json` stores no host metadata.
- **TFB test scope, latency tiers, and `/json` error fields:** Part 1 ran only 2 of 7 TechEmpower test types (`/json` and `/plaintext`) across 9 selected frameworks on a single co-located VM. TFB's `rawData.json` entries record `totalRequests` and latency statistics but no error counters (unlike `rawData.plaintext`); all 9 frameworks passed `./tfb --mode verify`. Average and max latency columns in Part 1 correspond to each framework's own peak concurrency tier and are not same-concurrency comparisons.
- **Upstream Docker build failures:**
  - Part 1 (`ntex-neon-uring`): included in `./tfb`, failed upstream Docker compilation on Rust 1.93 (`ERROR: Problem starting ntex-neon-uring`, `cargo build` exit 101).
  - Part 2 (`go/fasthttp`): included in the run (`{}` in `web_frameworks_results.json`), failed upstream Docker build because its Dockerfile uses BuildKit `RUN --mount=type=cache`, unsupported by the VM's legacy Docker builder without Buildx.

---

## Part 1: TechEmpower Framework Benchmarks (`./tfb`, Self-Run)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench-techempower-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/bench-techempower-light.svg" />
  <img alt="Self-run TechEmpower Framework Benchmarks results for /json and /plaintext" src="assets/bench-techempower-dark.svg" width="100%" />
</picture>

- **Harness:** Cloned from `TechEmpower/FrameworkBenchmarks` (`--depth 1`) and executed unmodified via `./tfb --mode benchmark --type plaintext json --test ferro-http actix axum hyper ntex-neon-uring may-minihttp fasthttp go bun nodejs`.
- **Competitor code:** Unmodified upstream maintainer implementations (`actix`, `axum`, `hyper`, `may-minihttp`, `fasthttp`, `go`, `bun`, `nodejs`).
- **Host:** GCP `n2-custom-12-24576` (Intel Xeon Ice Lake, 12 vCPUs, 24 GiB RAM), Ubuntu 24.04, Linux `7.0.0-1021-gcp`, Docker `29.1.3` with `io_uring` enabled in `/etc/docker/daemon.json` and `nofile=1048576` for every container. (`environmentDescription` in the raw JSON is `(unspecified, hostname = 324717d636bc)`.)
- **Verification:** All 9 running frameworks passed `./tfb --mode verify` (`json: pass`, `plaintext: pass`). `ntex-neon-uring` failed its upstream Dockerfile build on Rust 1.93 (`cargo build` exit 101).
- **Build note:** `ferro-http`'s TFB submission uses `RUSTFLAGS="-C target-cpu=native"`, `lto = true`, `panic = "abort"`, and explicit `ServerConfig` ring sizing (`io_uring_entries = 4096`, `pbuf_ring_entries = 1024`), consistent with upstream TFB Rust entries.
- **Reproduce:** [`benchmarks/techempower/`](benchmarks/techempower/) and [`benchmarks/README.md`](benchmarks/README.md). Raw JSON: [`benchmarks/techempower_tfb_results.json`](benchmarks/techempower_tfb_results.json).

### 1A. TechEmpower `/json` (15 s per tier, `c = 16, 32, 64, 128, 256, 512`)

`ferro-http` serializes `{"message":"Hello, World!"}` per request via `ToJson` / `JsonWriter` and scaled monotonically through `c=512` to `567,591 req/s` (`+17.0%` vs `actix`, `+17.1%` vs `may-minihttp`, `+25.6%` vs `hyper`, `+34.0%` vs `axum`, `+50.5%` vs `fasthttp`, `+73.4%` vs `bun`, `2.93×` `go`, `3.38×` `nodejs`). Three of eight competitors (`axum`, `bun`, `go`) also peaked at `c=512`; the other five (`actix`, `may-minihttp`, `hyper`, `fasthttp`, `nodejs`) peaked at `c=64`, `c=128`, or `c=256`.

Latency columns below are taken from each framework's own peak concurrency tier (`Peak Tier`). Because `rawData.json` in TFB does not emit per-tier socket error fields, the final column records `./tfb --mode verify` status.

| Rank | Framework | Peak Req/s | Peak Tier | `c=64` | `c=128` | `c=256` | `c=512` | Avg Lat (at peak) | Max Lat (at peak) | Verify |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| **1** | **`ferro-http`** | **567,591** | `c=512` | 471,336 | 529,474 | 552,699 | 567,591 | 0.95 ms | 13.33 ms | pass |
| 2 | `actix` | 485,335 | `c=128` | 453,283 | 485,335 | 366,987 | 369,939 | 0.50 ms | 12.31 ms | pass |
| 3 | `may-minihttp` | 484,628 | `c=128` | 451,945 | 484,628 | 483,642 | 444,846 | 0.38 ms | 9.78 ms | pass |
| 4 | `hyper` | 452,020 | `c=256` | 391,858 | 421,510 | 452,020 | 437,299 | 0.84 ms | 16.99 ms | pass |
| 5 | `axum` | 423,606 | `c=512` | 363,795 | 407,535 | 397,316 | 423,606 | 1.33 ms | 15.57 ms | pass |
| 6 | `fasthttp` (Go) | 377,083 | `c=256` | 358,414 | 370,826 | 377,083 | 359,394 | 1.02 ms | 22.20 ms | pass |
| 7 | `bun` | 327,341 | `c=512` | 293,779 | 315,707 | 324,552 | 327,341 | 2.25 ms | 42.88 ms | pass |
| 8 | `go` (stdlib) | 193,639 | `c=512` | 151,603 | 160,813 | 184,104 | 193,639 | 6.52 ms | 108.58 ms | pass |
| 9 | `nodejs` | 168,152 | `c=64` | 168,152 | 166,551 | 157,049 | 127,962 | 0.38 ms | 14.02 ms | pass |

### 1B. TechEmpower `/plaintext` (16× pipelined, 15 s per tier, `c = 256, 1024, 4096, 16384`)

`may-minihttp` led raw throughput at `3,391,831 req/s` (`c=1024`), **9.7% higher** than `ferro-http` (`3,092,201 req/s`), while recording `3,360` read errors at `c=16384` and `7.55 ms` average latency at peak. `ferro-http` ranked #2 overall and #1 among zero-error entries (`3.21 ms` average latency at peak, `0` errors across all four concurrency tiers), ahead of `hyper` (`+19.3%`), `fasthttp` (`+44.9%`), `axum` (`+47.8%`), `actix` (`+50.5%`), `bun` (`2.69×`), `go` (`11.2×`), and `nodejs` (`14.0×`).

| Rank | Framework | Peak Req/s | Peak Tier | `c=256` | `c=1024` | `c=4096` | `c=16384` | Avg Lat (at peak) | Max Lat (at peak) | Total Errors |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **1** | `may-minihttp` | **3,391,831** | `c=1024` | 3,340,880 | 3,391,831 | 2,915,330 | 2,541,342 | 7.55 ms | 56.19 ms | 3,360 (read) |
| 2 | **`ferro-http`** | 3,092,201 | `c=1024` | 3,034,000 | 3,092,201 | 2,882,141 | 2,049,669 | 3.21 ms | 26.93 ms | 0 |
| 3 | `hyper` | 2,591,451 | `c=256` | 2,591,451 | 2,219,460 | 2,027,226 | 1,851,307 | 1.35 ms | 17.52 ms | 0 |
| 4 | `fasthttp` (Go) | 2,134,511 | `c=256` | 2,134,511 | 1,959,263 | 1,924,557 | 2,111,860 | 2.84 ms | 39.43 ms | 0 |
| 5 | `axum` | 2,091,772 | `c=256` | 2,091,772 | 1,945,509 | 1,826,035 | 1,603,171 | 1.37 ms | 21.50 ms | 0 |
| 6 | `actix` | 2,054,674 | `c=256` | 2,054,674 | 1,770,575 | 1,729,634 | 1,626,027 | 1.10 ms | 5.97 ms | 27 (read) |
| 7 | `bun` | 1,149,555 | `c=4096` | 1,148,960 | 1,136,233 | 1,149,555 | 1,078,669 | 31.97 ms | 191.76 ms | 0 |
| 8 | `go` (stdlib) | 276,364 | `c=1024` | 264,464 | 276,364 | 253,596 | 265,988 | 307.80 ms | 2.75 s | 4,713 (timeout) |
| 9 | `nodejs` | 221,256 | `c=256` | 221,256 | 215,970 | 215,367 | 191,899 | 11.13 ms | 349.22 ms | 9,812 (read/timeout) |

---

## Part 2: `the-benchmarker/web-frameworks` (`zrk 3.0.5`, Self-Run)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench-webframeworks-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/bench-webframeworks-light.svg" />
  <img alt="Self-run the-benchmarker/web-frameworks results across GET /, GET /user/:id, and POST /user" src="assets/bench-webframeworks-dark.svg" width="100%" />
</picture>

- **Harness:** Cloned from `the-benchmarker/web-frameworks` and executed unmodified via `bundle exec rake config` and `bash run.sh <lang/framework>` using `zrk 3.0.5` (`--plain --closed`, 15 s per tier, `c = 64, 256, 512`), with the harness's Cucumber verification suite (5 scenarios, 17 steps — all 6 completed frameworks passed) and CPU pinning (`--cpuset-cpus=0-3` for each server container vs CPUs `4-11` for `zrk` on the 12-vCPU VM).
- **Excluded build:** `go/fasthttp` was included in the run (`{}` in `web_frameworks_results.json`) but failed its upstream Docker build because its Dockerfile uses BuildKit `RUN --mount=type=cache`, unsupported by the VM's legacy Docker builder without Buildx.
- **Reproduce:** [`benchmarks/web-frameworks/`](benchmarks/web-frameworks/) and [`benchmarks/README.md`](benchmarks/README.md). Raw JSON: [`benchmarks/web_frameworks_results.json`](benchmarks/web_frameworks_results.json).

`rust/may_minihttp` achieved the highest peak throughput on all three routes (each peaking at `c=64`). `ferro-http` ranked #2 in overall peak throughput across all three routes (`-1.4%` vs `may_minihttp` on `GET /`, `-3.0%` on `GET /user/:id`, and `-6.0%` on `POST /user`; ahead of `actix` by `+20.8%` to `+36.6%`, `hyper` by `+29.0%` to `+35.3%`, `bun` by `+52.0%` to `+71.1%`, and `axum` by `+60.4%` to `+72.8%`). At `c=256`, `ferro-http` overtook `may_minihttp` on `GET /` (`402,643` vs `381,752`) and `GET /user/:id` (`399,524` vs `376,140`), while `may_minihttp` remained slightly ahead on `POST /user` (`385,325` vs `382,297`). At `c=512`, `ferro-http` led all 6 frameworks across all 3 routes. Every completed run recorded `0` errors.

| Framework | `GET /` Peak (`c64 / c256 / c512`) | `GET /` p99 (at peak) | `GET /user/:id` Peak (`c64 / c256 / c512`) | `GET /user/:id` p99 (at peak) | `POST /user` Peak (`c64 / c256 / c512`) | `POST /user` p99 (at peak) | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|
| `rust/may_minihttp` | **408,913** (`409k / 382k / 326k`) | 0.23 ms (`c=64`) | **411,671** (`412k / 376k / 323k`) | 0.23 ms (`c=64`) | **406,600** (`407k / 385k / 321k`) | 0.24 ms (`c=64`) | 0 |
| **`rust/ferro-http`** | 403,181 (`403k / 403k / 343k`) | 0.28 ms (`c=64`) | 399,524 (`381k / 400k / 329k`) | 0.97 ms (`c=256`) | 382,297 (`374k / 382k / 333k`) | 0.99 ms (`c=256`) | 0 |
| `rust/actix` | 333,894 (`334k / 313k / 265k`) | 0.28 ms (`c=64`) | 292,403 (`292k / 280k / 233k`) | 0.32 ms (`c=64`) | 316,529 (`317k / 299k / 257k`) | 0.29 ms (`c=64`) | 0 |
| `rust/hyper` | 302,875 (`299k / 303k / 271k`) | 1.64 ms (`c=256`) | 295,334 (`282k / 295k / 257k`) | 1.68 ms (`c=256`) | 296,386 (`287k / 296k / 264k`) | 1.69 ms (`c=256`) | 0 |
| `javascript/bun` | 263,790 (`264k / 245k / 220k`) | 0.61 ms (`c=64`) | 233,488 (`233k / 224k / 199k`) | 0.67 ms (`c=64`) | 251,504 (`252k / 234k / 219k`) | 0.73 ms (`c=64`) | 0 |
| `rust/axum` | 248,567 (`249k / 241k / 206k`) | 0.48 ms (`c=64`) | 231,174 (`231k / 230k / 193k`) | 0.51 ms (`c=64`) | 238,370 (`238k / 230k / 205k`) | 0.49 ms (`c=64`) | 0 |

---

## Part 3: 12-Workload Full-Stack Suite (`benchmarks/harness/`, Self-Run)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/bench-fullstack-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/bench-fullstack-light.svg" />
  <img alt="Self-run 12-workload full-stack benchmark highlights" src="assets/bench-fullstack-dark.svg" width="100%" />
</picture>

Summary across all 12 workloads (`n=1 × 8 s` steady-state after 2 s warmup per cell, 0 errors recorded in every reported row):
- `ferro-http` led throughput in **8 of 11 contested workloads**: Plaintext HTTP/1.1 (`816,181 req/s`), HTTPS JSON (`491,262 req/s`), HTTPS HTTP/2 (`1,912,568 req/s`, `3.17×` `hyper` / `3.41×` `nginx`), HTTPS 512 KiB and 4 MiB Static Files (`7.15` and `8.60 GB/s`), HTTPS SSE (`9,100,225 events/s`), WSS WebSockets Echo (`377,590 msg/s`), and Reverse Proxy (`263,249 req/s`, `+35.8%` vs `nginx`).
- `hyper 1.x` led throughput in **3 of 11 contested workloads**: HTTPS TLS 1.3 HTTP/1.1 (`504,969` vs `486,453 req/s`), HTTPS 128 KiB Streaming (`69,526` vs `64,428 req/s`; `8.50` vs `7.88 GB/s`), and HTTPS 1 MiB Upload (`3,424.5` vs `3,240.5 req/s`, with `axum` second at `3,387.4 req/s`).
- **1 uncontested workload:** HTTP/3 over QUIC (`https_h3_quic`) tested `ferro-http` alone (`63,480 req/s`, `181.3 MB` peak RSS).

### Environment & harness configuration

- **Host:** GCP `n2-custom-12-24576` — Intel Xeon Ice Lake @ 2.60 GHz (12 vCPUs, 24 GiB RAM), Fedora 44 x86_64, Linux `7.3.3-200.fc44.x86_64`, OpenSSL `3.5.9`, kTLS enabled.
- **Toolchains:** `rustc 1.100.1`, `go 1.26.11`, `bun 1.4.5`, `node v22.23.1`, `nginx 1.30.8`.
- **CPU pinning:** Servers pinned via `taskset` to CPUs `0,1,2,6,7,8` (6 workers); load generators pinned to `3,4,5,9,10,11` (6 threads). Reverse proxy (W11): 4-worker edge on `0,1,6,7`, 2-worker `ferro-http` upstream on `2,8`, loadgen on `3,4,5,9,10,11`.
- **TLS & payloads:** Identical self-signed ECDSA P-256 TLS 1.3 certificate/key, identical payloads, 2 s warmup + 8 s steady-state measurement (`n=1`).
- **RSS measurement:** Summed `VmHWM` across master + worker PIDs from `/proc/<pid>/status`. W1, W9, W11, and W12 used fresh processes per provider (`Fresh Process VmHWM`). W2–W8 and W10 shared one TLS server process per provider (`Cumulative VmHWM`, carrying forward prior high-water marks).
- **Reproduce:** Full server sources, load generator, `run_bench.py`, and build/run instructions are in [`benchmarks/harness/`](benchmarks/harness/README.md). Raw JSON: [`benchmarks/gcp_12vcpu_12workloads_results.json`](benchmarks/gcp_12vcpu_12workloads_results.json).

### Binary Footprint & Cargo / Go Module Dependencies

*Note: `ferro-http` has 0 Cargo crate dependencies, but loads system shared libraries (`libssl`, `libcrypto`, `libz`, `libzstd`, `libbrotli*`) at runtime via `dlopen` when TLS, HTTP/3, or compression are enabled. Those system libraries are not included in the `1.68 MB` binary size below, whereas `hyper`, `axum`, and `actix` statically link `rustls`/`ring` or link OpenSSL.*

| Provider | Stripped Release Binary | Crate / Module Dependencies |
|---|---:|---:|
| `ferro-http` | 1.68 MB | 0 (Cargo; runtime `dlopen` for TLS/H3/compression) |
| `hyper 1.x` | 2.90 MB | 79 |
| `axum 0.8` | 5.55 MB | 182 |
| `actix-web 4` | 7.51 MB | 227 |
| `Go 1.26` | 10.35 MB | 1 (`gorilla/websocket`) |
| `nginx 1.30` | System C binary | C / OpenSSL |
| `Bun 1.4.5` | JS runtime | Runtime |
| `Node.js v22` | JS runtime | Runtime |

### 1. Plaintext HTTP/1.1 (`GET /health`, `wrk -t6 -c400 -d8s`)

| Provider | Req/sec | p50 | p99 | Max | Fresh Process VmHWM |
|---|---:|---:|---:|---:|---:|
| **`ferro-http`** | **816,181** | 0.233 ms | 0.489 ms | 0.89 ms | 11.3 MB |
| `nginx 1.30` | 714,791 | 0.544 ms | 0.688 ms | 6.06 ms | 50.9 MB |
| `actix-web 4` | 672,570 | 0.581 ms | 0.624 ms | 4.37 ms | 16.6 MB |
| `hyper 1.x` | 613,695 | 0.600 ms | 1.240 ms | 5.51 ms | 15.8 MB |
| `axum 0.8` | 506,144 | 0.727 ms | 1.470 ms | 2.91 ms | 16.2 MB |
| `Bun 1.4.5` | 450,958 | 0.860 ms | 1.700 ms | 4.47 ms | 329.4 MB |
| `Go 1.26` | 251,886 | 1.530 ms | 4.800 ms | 12.77 ms | 25.4 MB |
| `Node.js v22` | 134,788 | 2.860 ms | 21.590 ms | 303.02 ms | 581.3 MB |

### 2. HTTPS TLS 1.3 HTTP/1.1 (`GET /health`, `wrk -t6 -c400 -d8s`)

`hyper 1.x` (`rustls`) leads in throughput (`+3.8%` over `ferro-http`); `ferro-http` (`FastTls13`) has lower p50 and p99 latency.

| Provider | Req/sec | p50 | p99 | Max | Cumulative VmHWM |
|---|---:|---:|---:|---:|---:|
| **`hyper 1.x`** (`rustls`) | **504,969** | 0.642 ms | 1.040 ms | 32.58 ms | 20.2 MB |
| `ferro-http` (`FastTls13`) | 486,453 | 0.392 ms | 0.812 ms | 40.39 ms | 49.1 MB |
| `axum 0.8` (`rustls`) | 453,737 | 0.800 ms | 1.710 ms | 42.11 ms | 23.4 MB |
| `Bun 1.4.5` (BoringSSL) | 377,216 | 0.990 ms | 2.150 ms | 40.43 ms | 348.1 MB |
| `nginx 1.30` | 374,048 | 1.080 ms | 1.250 ms | 41.46 ms | 104.9 MB |
| `actix-web 4` (OpenSSL) | 370,732 | 1.050 ms | 1.150 ms | 40.52 ms | 37.9 MB |
| `Go 1.26` | 229,305 | 1.640 ms | 5.210 ms | 36.34 ms | 34.1 MB |
| `Node.js v22` | 89,080 | 4.400 ms | 11.980 ms | 51.60 ms | 697.1 MB |

### 3. HTTPS TLS 1.3 JSON API (`POST /json`, `wrk -t6 -c400 -d8s`)

| Provider | Req/sec | p50 | p99 | Max | Cumulative VmHWM |
|---|---:|---:|---:|---:|---:|
| **`ferro-http`** (`ferro_json!` + `FastTls13`) | **491,262** | 0.383 ms | 0.805 ms | 40.27 ms | 51.4 MB |
| `hyper 1.x` (`serde_json`) | 473,402 | 0.756 ms | 1.840 ms | 32.59 ms | 22.9 MB |
| `axum 0.8` (`serde_json`) | 372,078 | 0.970 ms | 2.570 ms | 42.01 ms | 25.9 MB |
| `actix-web 4` (`serde_json`) | 302,157 | 1.290 ms | 1.360 ms | 40.50 ms | 38.1 MB |
| `Bun 1.4.5` | 265,760 | 1.480 ms | 3.000 ms | 40.16 ms | 356.5 MB |
| `Go 1.26` (`encoding/json`) | 162,012 | 2.350 ms | 7.110 ms | 34.99 ms | 36.5 MB |
| `Node.js v22` | 57,677 | 6.770 ms | 9.240 ms | 38.81 ms | 718.3 MB |

### 4. HTTPS TLS 1.3 HTTP/2 (`h2`) Multiplexed (`h2load -t6 -c120 -m64 -D8`)

*Note: `ferro-http` enables Linux kTLS RX+TX for HTTP/2 on this kernel (`7.3.3` + OpenSSL `3.5.9`), whereas `hyper`/`axum` use userspace `rustls` and `actix-web` uses userspace OpenSSL. `Bun` had no HTTP/2 server in the harness; `Node.js` ran in a separate `--h2` process.*

| Provider | Req/sec | Mean Latency | Max Latency | 2xx Completed | Cumulative VmHWM |
|---|---:|---:|---:|---:|---:|
| **`ferro-http`** (auto kTLS + H2) | **1,912,568** | 3.25 ms | 8.69 ms | 15,300,544 | 51.7 MB |
| `hyper 1.x` | 603,926 | 12.55 ms | 121.02 ms | 4,831,408 | 39.5 MB |
| `nginx 1.30` | 560,431 | 13.34 ms | 23.45 ms | 4,483,445 | 107.4 MB |
| `actix-web 4` | 499,368 | 15.26 ms | 22.98 ms | 3,994,944 | 48.0 MB |
| `axum 0.8` | 481,346 | 15.80 ms | 138.00 ms | 3,850,770 | 36.8 MB |
| `Go 1.26` | 122,276 | 62.40 ms | 408.05 ms | 978,846 | 121.5 MB |
| `Node.js v22` (`node:http2`) | 80,632 | 90.84 ms | 163.74 ms | 649,408 | 1,096.4 MB |

### 5 & 6. HTTPS TLS 1.3 Static Files (512 KiB & 4 MiB From Disk)

`wrk -t6 -c128 -d8s` for 512 KiB; `wrk -t6 -c64 -d8s` for 4 MiB. `hyper_srv` uses `tokio::fs::read` (reading the full file into memory per request), which raises its process `VmHWM` from `121.2 MB` (512 KiB) to `720.4 MB` (4 MiB).

| Provider | 512 KiB GB/s | 512 KiB RPS | 512 KiB p99 | 4 MiB GB/s | 4 MiB RPS | 4 MiB p99 | Cumulative VmHWM (after 4 MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`ferro-http`** (auto kTLS `sendfile`) | **7.15 GB/s** | **14,634** | 12.17 ms | **8.60 GB/s** | **2,201** | 54.87 ms | 51.7 MB |
| `Bun 1.4.5` (`Bun.file`) | 6.80 GB/s | 13,920 | 18.83 ms | 7.37 GB/s | 1,887 | 73.18 ms | 356.9 MB |
| `nginx 1.30` (`sendfile`) | 5.52 GB/s | 11,293 | 15.53 ms | 5.77 GB/s | 1,477 | 55.29 ms | 108.8 MB |
| `Go 1.26` (`http.ServeFile`) | 5.15 GB/s | 10,537 | 47.84 ms | 5.60 GB/s | 1,433 | 80.87 ms | 121.5 MB |
| `hyper 1.x` (`tokio::fs::read`) | 5.15 GB/s | 10,547 | 25.57 ms | 5.43 GB/s | 1,389 | 83.03 ms | 720.4 MB |
| `axum 0.8` (`tower-http ServeDir`) | 3.85 GB/s | 7,879 | 42.28 ms | 4.77 GB/s | 1,218 | 105.03 ms | 51.7 MB |
| `actix-web 4` (`actix-files`) | 3.69 GB/s | 7,543 | 25.44 ms | 3.78 GB/s | 965 | 79.62 ms | 106.6 MB |
| `Node.js v22` (`createReadStream`) | 2.38 GB/s | 4,869 | 61.07 ms | 2.85 GB/s | 726 | 126.35 ms | 955.8 MB |

### 7 & 8. HTTPS TLS 1.3 Streaming Responses (128 KiB Chunked & Live SSE)

`wrk -t6 -c128 -d8s` for 128 KiB chunked streaming (16 × 8 KiB chunks); `ferro_loadgen sse` (`64` concurrent clients × 8 s, 50 events per stream) for SSE.

- **128 KiB Streaming:** `hyper 1.x` leads throughput (`69,526` vs `64,428 req/s`, `8.50` vs `7.88 GB/s`, `+7.9%`); `ferro-http` has lower p99 latency (`2.04 ms` vs `3.11 ms`).
- **Live SSE:** `ferro-http` leads throughput (`9,100,225` vs `actix-web` `8,646,075 events/s`, `+5.3%`).
- **RSS caveat:** Because these workloads ran in the same TLS server process immediately after the 4 MiB static file test, the `Cumulative VmHWM` column reflects lifetime high-water marks (for example, `hyper`'s `720.4 MB` and `Node.js`'s `955.8 MB` were carried over from W6 and are not isolated streaming RSS figures).

| Provider | 128K GB/s | 128K RPS | 128K p99 | SSE Events/sec | SSE Streams/sec | SSE p50 | Cumulative VmHWM (after SSE) |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`ferro-http`** (`BodyStream`) | 7.88 GB/s | 64,428 | 2.04 ms | **9,100,225** | **182,005** | 0.28 ms | 64.8 MB |
| **`hyper 1.x`** | **8.50 GB/s** | **69,526** | 3.11 ms | 6,107,597 | 122,152 | 0.47 ms | 720.4 MB |
| `actix-web 4` | 5.03 GB/s | 41,116 | 3.36 ms | 8,646,075 | 172,922 | 0.31 ms | 106.6 MB |
| `Bun 1.4.5` | 5.48 GB/s | 44,782 | 6.09 ms | 5,685,223 | 113,705 | 0.51 ms | 357.7 MB |
| `Node.js v22` | 2.86 GB/s | 23,392 | 6.74 ms | 1,435,695 | 28,714 | 2.37 ms | 955.8 MB |
| `Go 1.26` (`http.Flusher`) | 2.09 GB/s | 17,091 | 29.59 ms | 860,713 | 17,214 | 2.73 ms | 121.5 MB |
| `axum 0.8` (`Body::from_stream`) | 0.80 GB/s | 6,530 | 42.01 ms | 78,005 | 1,560 | 41.00 ms | 51.7 MB |

### 9. HTTPS TLS 1.3 1 MiB Streaming Upload (`POST /upload`, 32 concurrent × 8 s)

Fresh server process per provider. Both `hyper 1.x` (`+5.7%`) and `axum 0.8` (`+4.5%`) exceed `ferro-http` in upload throughput.

| Provider | Throughput | Uploads/sec | p50 | p99 | Fresh Process VmHWM |
|---|---:|---:|---:|---:|---:|
| **`hyper 1.x`** (`body.frame()`) | **3.344 GB/s** | **3,424.5** | 8.96 ms | 19.93 ms | 26.0 MB |
| `axum 0.8` (`into_data_stream`) | 3.308 GB/s | 3,387.4 | 8.99 ms | 19.82 ms | 28.3 MB |
| `ferro-http` (`post_stream` / `BodySink`) | 3.165 GB/s | 3,240.5 | 9.87 ms | 18.98 ms | 45.9 MB |
| `actix-web 4` (`web::Payload`) | 2.912 GB/s | 2,981.9 | 10.15 ms | 15.43 ms | 35.9 MB |
| `Go 1.26` (`r.Body.Read`) | 2.865 GB/s | 2,933.7 | 7.48 ms | 48.99 ms | 18.0 MB |
| `Bun 1.4.5` (`for await req.body`) | 0.030 GB/s | 31.0 | 757.55 ms | 4,347.29 ms | 426.2 MB |
| `Node.js v22` (`req.on('data')`) | 0.026 GB/s | 26.7 | 1,107.80 ms | 6,602.83 ms | 546.8 MB |

### 10. WSS TLS 1.3 WebSockets Echo (120 connections × 2,000 messages = 240,000 messages)

`ferro-http` leads in message throughput (`+10.7%` over `Go 1.26`), while `Go 1.26` has slightly lower p50 (`0.245 ms`) and `Bun 1.4.5` has slightly lower p99 (`2.895 ms`). `hyper_srv` and `nginx` did not participate in this workload.

| Provider | Messages/sec | p50 | p99 | Max | Cumulative VmHWM |
|---|---:|---:|---:|---:|---:|
| **`ferro-http`** | **377,590** | 0.253 ms | 2.989 ms | 6.492 ms | 64.8 MB |
| `Go 1.26` (`gorilla/websocket`) | 341,229 | 0.245 ms | 3.342 ms | 9.465 ms | 121.5 MB |
| `Bun 1.4.5` | 326,462 | 0.263 ms | 2.895 ms | 7.465 ms | 357.7 MB |
| `axum 0.8` (`tokio-tungstenite`) | 309,066 | 0.261 ms | 3.389 ms | 6.735 ms | 60.9 MB |
| `actix-web 4` (`actix-ws`) | 291,224 | 0.264 ms | 3.033 ms | 6.654 ms | 106.6 MB |
| `Node.js v22` | 144,585 | 0.730 ms | 3.901 ms | 16.552 ms | 956.4 MB |

### 11. Reverse Proxy (`GET /proxy/health`, 4-worker edge -> 2-worker upstream, `wrk -t6 -c200 -d8s`)

Fresh edge server process per provider proxying to a 2-worker `ferro-http` upstream. `ferro-http` leads `nginx 1.30` by `+35.8%` in throughput (`263,249` vs `193,906 req/s`) at `4.62×` lower RSS (`8.7 MB` vs `40.2 MB`). The exact `nginx` configuration generated for this test is in [`benchmarks/harness/run_bench.py`](benchmarks/harness/run_bench.py).

| Provider | Req/sec | p50 | p99 | Max | Fresh Process VmHWM |
|---|---:|---:|---:|---:|---:|
| **`ferro-http`** (`ReverseProxy`) | **263,249** | 0.736 ms | 1.03 ms | 1.42 ms | 8.7 MB |
| `nginx 1.30` (`proxy_pass` keepalive 512) | 193,906 | 1.070 ms | 1.24 ms | 2.26 ms | 40.2 MB |
| `Bun 1.4.5` (`fetch`) | 106,670 | 1.780 ms | 3.38 ms | 8.94 ms | 236.0 MB |
| `actix-web 4` (`reqwest`) | 97,011 | 2.030 ms | 2.90 ms | 4.69 ms | 21.9 MB |
| `axum 0.8` (`reqwest`) | 81,374 | 2.440 ms | 3.78 ms | 6.21 ms | 18.7 MB |
| `Go 1.26` (`httputil.ReverseProxy`) | 32,540 | 5.630 ms | 18.15 ms | 42.48 ms | 32.4 MB |
| `Node.js v22` (`http.request` pool) | 20,790 | 9.180 ms | 30.09 ms | 287.32 ms | 449.8 MB |

### 12. HTTP/3 (QUIC) over UDP TLS 1.3 (Uncontested — `ferro-http` Only)

Fresh 6-worker `SO_REUSEPORT` QUIC server using OpenSSL `3.5.9` QUIC transport + `ferro-http` HTTP/3 / QPACK framing. No competitor server in `benchmarks/harness/` implements HTTP/3, so this row is **uncontested** and reported as a baseline only.

| Provider | Protocol | Req/sec (24 clients × 16-stream mux) | p50 | p99 | Max | Fresh Process VmHWM | `curl --http3-only` | Errors |
|---|---|---:|---:|---:|---:|---:|:---:|---:|
| `ferro-http` | HTTP/3 (QUIC / UDP TLS 1.3) | 63,480 | 4.73 ms | 21.36 ms | 44.00 ms | 181.3 MB | `ok` | 0 |

---

## Verification & Test Coverage Notes

- **Zero Cargo dependencies:** `[dependencies]` in `Cargo.toml` is empty (verified in CI). TLS, HTTP/3, and compression load system shared libraries (`libssl`, `libcrypto`, `libz`, `libzstd`, `libbrotli*`) at runtime via `dlopen`.
- **Static checks:** `cargo clippy --all-targets -- -D warnings` and `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps` run in CI on Linux and macOS.
- **Protocol conformance (host-dependent):**
  - TechEmpower `./tfb --mode verify` (`json: pass`, `plaintext: pass`) and `web-frameworks` Cucumber (`5/5 scenarios, 17/17 steps`) were verified during the GCP runs.
  - `h2spec --strict` (147/147) and `curl --http3-only` (`ngtcp2` + `nghttp3`) require `h2spec` and OpenSSL >= 3.5 on the host; standard Ubuntu 24.04 runners ship OpenSSL 3.0.x and do not run live HTTP/3 or `h2spec` unless installed.
- **Randomized parser testing:** `tests/fuzz_parsers.rs` runs 400,000 deterministic (seeded PRNG) randomized cases across HTTP/1.1, chunked encoding, URI, WebSockets + deflate, HPACK, HTTP/2, HTTP/3 + QPACK, gRPC framing, PROXY protocol v1/v2, W3C TraceContext, JWT/JWKS, JSON/`ferro_json!`, X.509 ASN.1 DER, and byte-by-byte split multipart parsing. This is seeded property testing rather than coverage-guided `cargo-fuzz` fuzzing.
