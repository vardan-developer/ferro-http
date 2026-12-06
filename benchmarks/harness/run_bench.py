#!/usr/bin/env python3
"""ferro-http 12-workload full-stack benchmark harness.

Builds nothing: compile the servers and loadgen first (see README.md).
Linux only (taskset, /proc). Requires wrk, h2load, curl, nginx, openssl,
go, bun, node and a built set of servers under this directory.
"""
import argparse
import json
import os
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BASE = Path(__file__).resolve().parent
ALL_PROVIDERS = ["ferro", "actix", "axum", "hyper", "go", "bun", "node", "nginx"]
# Overridden from the CLI in main().
DATA_DIR = Path(tempfile.gettempdir()) / "ferro-bench-data"
LOG_DIR = DATA_DIR / "logs"
PROVIDERS = list(ALL_PROVIDERS)
DURATION = 8
BUN = shutil.which("bun") or str(Path.home() / ".bun/bin/bun")
SRV_CPUS = "0,1,2,6,7,8"       # Physical cores 0,1,2 (6 vCPUs)
LOAD_CPUS = "3,4,5,9,10,11"    # Physical cores 3,4,5 (6 vCPUs)
PROXY_CPUS = "0,1,6,7"         # Physical cores 0,1   (4 vCPUs)
UPSTREAM_CPUS = "2,8"          # Physical core  2     (2 vCPUs)

ENV = os.environ.copy()
ENV["PATH"] = f"{Path.home()}/.cargo/bin:{Path.home()}/.bun/bin:/usr/local/bin:{ENV.get('PATH', '')}"


def get_descendant_pids(root_pids):
    """Collect root_pids plus all descendant PIDs from /proc."""
    all_pids = set(root_pids)
    changed = True
    while changed:
        changed = False
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid in all_pids:
                continue
            try:
                with open(f"/proc/{pid}/stat", "r") as f:
                    s = f.read()
                rparen = s.rfind(")")
                fields = s[rparen + 2 :].split()
                ppid = int(fields[1])
                if ppid in all_pids:
                    all_pids.add(pid)
                    changed = True
            except Exception:
                pass
    return all_pids


def measure_peak_rss_mb(root_pids):
    total_kb = 0
    for pid in get_descendant_pids(root_pids):
        try:
            with open(f"/proc/{pid}/status", "r") as f:
                for line in f:
                    if line.startswith("VmHWM:"):
                        total_kb += int(line.split()[1])
                        break
        except Exception:
            pass
    return round(total_kb / 1024.0, 1)


def wait_port_ready(port, tls=False, path="/health", timeout=15.0):
    scheme = "https" if tls else "http"
    url = f"{scheme}://127.0.0.1:{port}{path}"
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = subprocess.run(
            ["curl", "-kfsS", "--max-time", "1", url],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if r.returncode == 0:
            return True
        time.sleep(0.1)
    return False


def wait_port_free(port, timeout=10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return
        time.sleep(0.05)


def stop_procs(procs, nginx_conf=None):
    if nginx_conf:
        subprocess.run(
            ["nginx", "-c", str(nginx_conf), "-s", "stop"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    for p in procs:
        try:
            os.killpg(os.getpgid(p.pid), signal.SIGTERM)
        except Exception:
            try:
                p.terminate()
            except Exception:
                pass
    deadline = time.time() + 3.0
    for p in procs:
        rem = max(0.05, deadline - time.time())
        try:
            p.wait(timeout=rem)
        except Exception:
            try:
                os.killpg(os.getpgid(p.pid), signal.SIGKILL)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
            try:
                p.wait(timeout=1.0)
            except Exception:
                pass


def write_nginx_conf(port, workers, tls=False, upstream=None):
    conf_path = LOG_DIR / f"nginx-{port}.conf"
    pid_path = LOG_DIR / f"nginx-{port}.pid"
    if pid_path.exists():
        pid_path.unlink()
    listen_line = (
        f"listen 127.0.0.1:{port} ssl reuseport;\n        http2 on;\n"
        f"        ssl_certificate {DATA_DIR}/srv.crt;\n"
        f"        ssl_certificate_key {DATA_DIR}/srv.key;\n"
        f"        ssl_protocols TLSv1.3;\n"
        f"        ssl_session_cache shared:SSL:32m;\n"
        if tls
        else f"listen 127.0.0.1:{port} reuseport;\n"
    )
    up_block = ""
    proxy_loc = ""
    if upstream:
        up_host = upstream.replace("http://", "")
        up_block = f"""
    upstream bench_up {{
        server {up_host};
        keepalive 512;
    }}"""
        proxy_loc = """
        location /proxy/ {
            proxy_pass http://bench_up/;
            proxy_http_version 1.1;
            proxy_set_header Connection "";
        }"""

    conf = f"""worker_processes {workers};
pid {pid_path};
error_log {LOG_DIR}/nginx-err.log crit;
events {{
    worker_connections 8192;
    multi_accept on;
}}
http {{
    access_log off;
    sendfile on;
    tcp_nopush on;
    tcp_nodelay on;
    keepalive_timeout 65;
    keepalive_requests 1000000;
    client_body_temp_path {LOG_DIR}/nginx_body;
    proxy_temp_path {LOG_DIR}/nginx_proxy;
    fastcgi_temp_path {LOG_DIR}/nginx_fastcgi;
    uwsgi_temp_path {LOG_DIR}/nginx_uwsgi;
    scgi_temp_path {LOG_DIR}/nginx_scgi;
    {up_block}
    server {{
        {listen_line}
        location = /health {{
            default_type text/plain;
            return 200 "ok\\n";
        }}
        location /static/ {{
            alias {DATA_DIR}/;
        }}
        {proxy_loc}
    }}
}}
"""
    conf_path.write_text(conf)
    return conf_path, pid_path


def start_server(provider, port, workers=6, cpus=SRV_CPUS, tls=False, h2_node=False, http3=False, upstream=None):
    wait_port_free(port)
    procs = []
    nginx_conf = None
    cert = str(DATA_DIR / "srv.crt")
    key = str(DATA_DIR / "srv.key")

    def spawn_pinned(cmd):
        full = ["taskset", "-c", cpus] + cmd
        p = subprocess.Popen(
            full,
            env=ENV,
            stdout=subprocess.DEVNULL,
            stderr=open(str(LOG_DIR / f"srv-{provider}-{port}.err"), "wb"),
            start_new_session=True,
        )
        procs.append(p)
        return p

    if provider == "ferro":
        cmd = [str(BASE / "ferro_srv/target/release/ferro_bench_srv"), "--port", str(port), "--workers", str(workers), "--static-dir", str(DATA_DIR)]
        if tls:
            cmd += ["--cert", cert, "--key", key]
        if http3:
            cmd += ["--http3"]
        if upstream:
            cmd += ["--upstream", upstream]
        spawn_pinned(cmd)
    elif provider == "actix":
        cmd = [str(BASE / "actix_srv/target/release/actix_bench_srv"), "--port", str(port), "--workers", str(workers), "--static-dir", str(DATA_DIR)]
        if tls:
            cmd += ["--cert", cert, "--key", key]
        if upstream:
            cmd += ["--upstream", upstream]
        spawn_pinned(cmd)
    elif provider == "axum":
        cmd = [str(BASE / "axum_srv/target/release/axum_bench_srv"), "--port", str(port), "--workers", str(workers), "--static-dir", str(DATA_DIR)]
        if tls:
            cmd += ["--cert", cert, "--key", key]
        if upstream:
            cmd += ["--upstream", upstream]
        spawn_pinned(cmd)
    elif provider == "hyper":
        cmd = [str(BASE / "hyper_srv/target/release/hyper_bench_srv"), "--port", str(port), "--workers", str(workers), "--static-dir", str(DATA_DIR)]
        if tls:
            cmd += ["--cert", cert, "--key", key]
        spawn_pinned(cmd)
    elif provider == "go":
        cmd = [str(BASE / "go_srv/go_bench_srv"), "-port", str(port), "-workers", str(workers), "-static-dir", str(DATA_DIR)]
        if tls:
            cmd += ["-cert", cert, "-key", key]
        if upstream:
            cmd += ["-upstream", upstream]
        spawn_pinned(cmd)
    elif provider == "bun":
        for _ in range(workers):
            cmd = [BUN, str(BASE / "bun_srv.js"), "--port", str(port), "--static-dir", str(DATA_DIR)]
            if tls:
                cmd += ["--cert", cert, "--key", key]
            if upstream:
                cmd += ["--upstream", upstream]
            spawn_pinned(cmd)
    elif provider == "node":
        cmd = ["node", str(BASE / "node_srv.mjs"), "--port", str(port), "--workers", str(workers), "--static-dir", str(DATA_DIR)]
        if tls:
            cmd += ["--cert", cert, "--key", key]
        if h2_node:
            cmd += ["--h2"]
        if upstream:
            cmd += ["--upstream", upstream]
        spawn_pinned(cmd)
    elif provider == "nginx":
        nginx_conf, pid_path = write_nginx_conf(port, workers, tls=tls, upstream=upstream)
        spawn_pinned(["nginx", "-c", str(nginx_conf), "-g", "daemon off;"])
    else:
        raise ValueError(provider)

    if not wait_port_ready(port, tls=tls):
        err_txt = (LOG_DIR / f"srv-{provider}-{port}.err").read_text(errors="replace")
        stop_procs(procs, nginx_conf)
        raise RuntimeError(f"Server {provider} failed to start on port {port}: {err_txt[:400]}")
    return procs, nginx_conf


def parse_lat_ms(tok):
    tok = tok.strip()
    if tok.endswith("us"):
        return round(float(tok[:-2]) / 1000.0, 3)
    if tok.endswith("ms"):
        return round(float(tok[:-2]), 3)
    if tok.endswith("s"):
        return round(float(tok[:-1]) * 1000.0, 3)
    return 0.0


def parse_transfer_gbs(tok):
    tok = tok.strip()
    if tok.endswith("GB"):
        return round(float(tok[:-2]), 3)
    if tok.endswith("MB"):
        return round(float(tok[:-2]) / 1024.0, 3)
    if tok.endswith("KB"):
        return round(float(tok[:-2]) / (1024.0 * 1024.0), 4)
    return 0.0


def run_wrk(url, conns, dur=8, threads=6, lua=None):
    # 2s warmup
    warm = ["taskset", "-c", LOAD_CPUS, "wrk", f"-t{threads}", f"-c{conns}", "-d2s"]
    if lua:
        warm += ["-s", str(lua)]
    warm.append(url)
    subprocess.run(warm, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV)

    # Steady-state run
    cmd = ["taskset", "-c", LOAD_CPUS, "wrk", f"-t{threads}", f"-c{conns}", f"-d{dur}s", "--latency"]
    if lua:
        cmd += ["-s", str(lua)]
    cmd.append(url)
    out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT, env=ENV)
    rps_m = re.search(r"Requests/sec:\s+([0-9.]+)", out)
    tr_m = re.search(r"Transfer/sec:\s+([0-9.]+[A-Za-z]+)", out)
    p50_m = re.search(r"50%\s+([0-9.]+[a-z]+)", out)
    p99_m = re.search(r"99%\s+([0-9.]+[a-z]+)", out)
    max_m = re.search(r"Latency\s+[0-9.]+[a-z]+\s+[0-9.]+[a-z]+\s+([0-9.]+[a-z]+)", out)
    err_m = re.search(r"Non-2xx or 3xx responses:\s+(\d+)", out)
    sock_m = re.search(r"Socket errors:.*", out)
    return {
        "rps": round(float(rps_m.group(1)), 1) if rps_m else 0.0,
        "gb_sec": parse_transfer_gbs(tr_m.group(1)) if tr_m else 0.0,
        "p50_ms": parse_lat_ms(p50_m.group(1)) if p50_m else 0.0,
        "p99_ms": parse_lat_ms(p99_m.group(1)) if p99_m else 0.0,
        "max_ms": parse_lat_ms(max_m.group(1)) if max_m else 0.0,
        "non_2xx": int(err_m.group(1)) if err_m else 0,
        "sock_err": sock_m.group(0).strip() if sock_m else "",
    }


def run_h2load(url, conns=120, max_streams=64, dur=8, threads=6):
    # 2s warmup
    subprocess.run(
        ["taskset", "-c", LOAD_CPUS, "h2load", f"-t{threads}", f"-c{conns}", f"-m{max_streams}", "-D2", url],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=ENV,
    )
    out = subprocess.check_output(
        ["taskset", "-c", LOAD_CPUS, "h2load", f"-t{threads}", f"-c{conns}", f"-m{max_streams}", f"-D{dur}", url],
        text=True,
        stderr=subprocess.STDOUT,
        env=ENV,
    )
    rps_m = re.search(r"finished in .*?,\s+([0-9.]+)\s+req/s", out)
    lat_m = re.search(r"time for request:\s+([0-9.]+[a-z]+)\s+([0-9.]+[a-z]+)\s+([0-9.]+[a-z]+)", out)
    st_m = re.search(r"status codes:\s+(\d+)\s+2xx,\s+(\d+)\s+3xx,\s+(\d+)\s+4xx,\s+(\d+)\s+5xx", out)
    return {
        "rps": round(float(rps_m.group(1)), 1) if rps_m else 0.0,
        "mean_ms": parse_lat_ms(lat_m.group(3)) if lat_m else 0.0,
        "max_ms": parse_lat_ms(lat_m.group(2)) if lat_m else 0.0,
        "ok_2xx": int(st_m.group(1)) if st_m else 0,
        "non_2xx": (int(st_m.group(2)) + int(st_m.group(3)) + int(st_m.group(4))) if st_m else 0,
    }


def run_loadgen(mode, url, conns, param):
    bin_path = str(BASE / "loadgen/target/release/ferro_loadgen")
    # 2s warmup for time-based modes
    if mode in ("sse", "upload", "h3"):
        subprocess.run(
            ["taskset", "-c", LOAD_CPUS, bin_path, mode, url, str(conns), "2"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=ENV,
        )
    out = subprocess.check_output(
        ["taskset", "-c", LOAD_CPUS, bin_path, mode, url, str(conns), str(param)],
        text=True,
        stderr=subprocess.STDOUT,
        env=ENV,
    ).strip()
    return json.loads(out.splitlines()[-1])


def prepare_data():
    """Create the TLS cert and static files once (EC P-256, 512 KiB, 4 MiB)."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    if not (DATA_DIR / "srv.crt").exists():
        subprocess.check_call([
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "2", "-subj", "/CN=localhost",
            "-keyout", str(DATA_DIR / "srv.key"),
            "-out", str(DATA_DIR / "srv.crt"),
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not (DATA_DIR / "512k.bin").exists():
        (DATA_DIR / "512k.bin").write_bytes(os.urandom(512 * 1024))
    if not (DATA_DIR / "4m.bin").exists():
        (DATA_DIR / "4m.bin").write_bytes(os.urandom(4 * 1024 * 1024))


def collect_meta():
    def out(cmd, **kw):
        try:
            return subprocess.check_output(cmd, text=True, env=ENV, **kw).strip()
        except (OSError, subprocess.CalledProcessError) as e:
            # e.g. `wrk --version` exits non-zero on some builds; keep what it printed.
            return (getattr(e, "output", None) or "unavailable").strip()

    return {
        "kernel": out(["uname", "-r"]),
        "cpu_model": next(
            (l.split(":", 1)[1].strip() for l in out(["lscpu"]).splitlines() if l.startswith("Model name:")),
            "unknown",
        ),
        "vcpus": os.cpu_count(),
        "server_cpus": SRV_CPUS,
        "loadgen_cpus": LOAD_CPUS,
        "openssl": out(["openssl", "version"]),
        "rustc": out(["rustc", "--version"]),
        "go": out(["go", "version"]),
        "bun": out([BUN, "--version"]),
        "node": out(["node", "--version"]),
        "nginx": out(["nginx", "-v"], stderr=subprocess.STDOUT),
        "wrk": (out(["wrk", "--version"], stderr=subprocess.STDOUT).splitlines() or ["unavailable"])[0],
        "h2load": out(["h2load", "--version"]),
    }


def collect_footprint():
    fp = {}
    for name, bin_rel, lock_rel in [
        ("ferro", "ferro_srv/target/release/ferro_bench_srv", "ferro_srv/Cargo.lock"),
        ("actix", "actix_srv/target/release/actix_bench_srv", "actix_srv/Cargo.lock"),
        ("axum", "axum_srv/target/release/axum_bench_srv", "axum_srv/Cargo.lock"),
        ("hyper", "hyper_srv/target/release/hyper_bench_srv", "hyper_srv/Cargo.lock"),
        ("go", "go_srv/go_bench_srv", None),
    ]:
        if name not in PROVIDERS:
            continue
        bp = BASE / bin_rel
        size_mb = round(bp.stat().st_size / (1024 * 1024), 2) if bp.exists() else 0.0
        deps = 0
        if lock_rel and (BASE / lock_rel).exists():
            # [[package]] entries minus the bench crate itself (and ferro-http for "ferro").
            txt = (BASE / lock_rel).read_text()
            deps = max(0, txt.count("[[package]]") - (2 if name == "ferro" else 1))
        elif name == "go":
            deps = 1  # gorilla/websocket
        fp[name] = {"binary_mb": size_mb, "crate_or_mod_deps": deps}
    return fp


def run_suite():
    """One pass over all 12 workloads. Returns {workload: {provider: metrics}}."""
    workloads = {}
    d = DURATION
    provs = [p for p in ALL_PROVIDERS if p in PROVIDERS]

    def record(wl, prov, data, pids):
        data["rss_mb"] = measure_peak_rss_mb(pids)
        workloads.setdefault(wl, {})[prov] = data
        print(f"  [{wl:18s}] {prov:8s} -> {json.dumps(data)}", flush=True)

    # W1: Plaintext HTTP/1.1 (fresh process per provider)
    print(f"\n=== W1: Plaintext HTTP/1.1 GET /health (-t6 -c400 -d{d}s) ===", flush=True)
    for prov in provs:
        procs, ng = start_server(prov, 8081, workers=6, cpus=SRV_CPUS, tls=False)
        try:
            r = run_wrk("http://127.0.0.1:8081/health", conns=400, dur=d)
            record("h1_plain", prov, r, [p.pid for p in procs])
        finally:
            stop_procs(procs, ng)

    # W2-W8, W10: one TLS server per provider is reused across these workloads, so
    # rss_mb here is that process's VmHWM since startup (a lifetime high-water mark
    # that can only grow from one workload to the next), not a per-workload figure.
    print("\n=== W2-W10: HTTPS TLS 1.3 suite (H1, JSON, H2, 512K, 4M, stream, SSE, WSS) ===", flush=True)
    lua_json = BASE / "post_json.lua"
    for prov in provs:
        procs, ng = start_server(prov, 8443, workers=6, cpus=SRV_CPUS, tls=True)
        pids = [p.pid for p in procs]
        try:
            r = run_wrk("https://127.0.0.1:8443/health", conns=400, dur=d)
            if prov == "ferro":
                ks = subprocess.check_output(["curl", "-kfsS", "https://127.0.0.1:8443/ktls-stats"], text=True)
                r["ktls"] = json.loads(ks)
            record("https_h1", prov, r, pids)

            if prov != "nginx":
                r = run_wrk("https://127.0.0.1:8443/json", conns=400, dur=d, lua=lua_json)
                record("https_json", prov, r, pids)

            # Bun has no H2 server here; Node's H2 server is run separately below.
            if prov not in ("bun", "node"):
                r = run_h2load("https://127.0.0.1:8443/health", conns=120, max_streams=64, dur=d)
                record("https_h2", prov, r, pids)

            r = run_wrk("https://127.0.0.1:8443/static/512k.bin", conns=128, dur=d)
            record("https_static_512k", prov, r, pids)

            r = run_wrk("https://127.0.0.1:8443/static/4m.bin", conns=64, dur=d)
            record("https_static_4m", prov, r, pids)

            if prov != "nginx":
                r = run_wrk("https://127.0.0.1:8443/stream", conns=128, dur=d)
                record("https_stream_128k", prov, r, pids)

                r = run_loadgen("sse", "https://127.0.0.1:8443/sse", 64, d)
                record("https_sse", prov, r, pids)

            if prov not in ("nginx", "hyper"):
                r = run_loadgen("wss", "wss://127.0.0.1:8443/ws", 120, 2000)
                record("wss_echo", prov, r, pids)
        finally:
            stop_procs(procs, ng)

    # W9: fresh process per provider, so its RSS is not inflated by earlier workloads.
    print("\n=== W9: HTTPS TLS 1.3 1 MiB streaming upload (fresh process) ===", flush=True)
    for prov in [p for p in provs if p != "nginx"]:
        procs, ng = start_server(prov, 8443, workers=6, cpus=SRV_CPUS, tls=True)
        try:
            r = run_loadgen("upload", "https://127.0.0.1:8443/upload", 32, d)
            record("https_upload_1m", prov, r, [p.pid for p in procs])
        finally:
            stop_procs(procs, ng)

    if "node" in provs:
        print("\n=== Node.js HTTP/2 server ===", flush=True)
        procs, ng = start_server("node", 8443, workers=6, cpus=SRV_CPUS, tls=True, h2_node=True)
        try:
            r = run_h2load("https://127.0.0.1:8443/health", conns=120, max_streams=64, dur=d)
            record("https_h2", "node", r, [p.pid for p in procs])
        finally:
            stop_procs(procs, ng)

    # W11: 4-worker edge on cores 0-1 -> 2-worker ferro-http upstream on core 2.
    # The upstream is always ferro_bench_srv, whichever providers are selected.
    print(f"\n=== W11: Reverse proxy (4w edge -> 2w upstream, -t6 -c200 -d{d}s) ===", flush=True)
    up_procs, _ = start_server("ferro", 9001, workers=2, cpus=UPSTREAM_CPUS, tls=False)
    try:
        for prov in [p for p in provs if p != "hyper"]:
            procs, ng = start_server(
                prov, 8082, workers=4, cpus=PROXY_CPUS, tls=False, upstream="http://127.0.0.1:9001"
            )
            try:
                r = run_wrk("http://127.0.0.1:8082/proxy/health", conns=200, dur=d)
                record("reverse_proxy", prov, r, [p.pid for p in procs])
            finally:
                stop_procs(procs, ng)
    finally:
        stop_procs(up_procs)

    # W12: HTTP/3 (only ferro-http ships an H3 server in this harness).
    if "ferro" in provs:
        print("\n=== W12: HTTP/3 (QUIC) over UDP TLS 1.3 (ferro-http, 6 workers) ===", flush=True)
        procs, ng = start_server("ferro", 8443, workers=6, cpus=SRV_CPUS, tls=True, http3=True)
        try:
            c3 = subprocess.check_output(["curl", "-kfsS", "--http3-only", "https://127.0.0.1:8443/health"], text=True)
            r = run_loadgen("h3", "https://127.0.0.1:8443/health", 24, d)
            r["curl_http3_only"] = c3.strip()
            record("https_h3_quic", "ferro", r, [p.pid for p in procs])
        finally:
            stop_procs(procs, ng)
    return workloads


def aggregate(runs):
    """Per-cell mean over runs. Error counters are summed, rss_mb is the max.

    Adds `<field>_stdev` for rps/p50/p99 when more than one run exists.
    """
    if len(runs) == 1:
        return runs[0]
    out = {}
    for wl, provs in runs[0].items():
        for prov in provs:
            cells = [r[wl][prov] for r in runs if wl in r and prov in r[wl]]
            agg = {}
            for k, v in cells[-1].items():
                vals = [c.get(k) for c in cells]
                if isinstance(v, (int, float)) and not isinstance(v, bool) and all(
                    isinstance(x, (int, float)) for x in vals
                ):
                    if k in ("non_2xx",):
                        agg[k] = sum(vals)
                    elif k == "rss_mb":
                        agg[k] = max(vals)
                    else:
                        agg[k] = round(statistics.mean(vals), 3)
                    if k in ("rps", "p50_ms", "p99_ms"):
                        agg[k + "_stdev"] = round(statistics.stdev(vals), 3)
                else:
                    agg[k] = v  # strings / nested dicts: value from the last run
            out.setdefault(wl, {})[prov] = agg
    return out


def parse_args():
    ap = argparse.ArgumentParser(
        description="ferro-http 12-workload benchmark harness (Linux only; see benchmarks/harness/README.md).",
    )
    ap.add_argument("--output", type=Path, default=BASE / "bench_results.json", help="result JSON path (default: %(default)s)")
    ap.add_argument("--duration", type=int, default=8, help="steady-state seconds per timed cell (default: %(default)s; each cell also gets a 2s warmup)")
    ap.add_argument("--runs", type=int, default=1, help="repeat the whole suite N times; output holds per-cell means plus raw runs (default: %(default)s)")
    ap.add_argument("--providers", default=",".join(ALL_PROVIDERS), help="comma-separated subset of: %(default)s")
    ap.add_argument("--data-dir", type=Path, default=DATA_DIR, help="scratch dir for the generated TLS cert, static files and logs (default: %(default)s)")
    ap.add_argument("--server-cpus", default=SRV_CPUS, help="taskset CPU list for servers (default: %(default)s)")
    ap.add_argument("--loadgen-cpus", default=LOAD_CPUS, help="taskset CPU list for load generators (default: %(default)s)")
    ap.add_argument("--proxy-cpus", default=PROXY_CPUS, help="taskset CPU list for W11 proxy edge (default: %(default)s)")
    ap.add_argument("--upstream-cpus", default=UPSTREAM_CPUS, help="taskset CPU list for W11 upstream (default: %(default)s)")
    a = ap.parse_args()
    a.providers = [p.strip() for p in a.providers.split(",") if p.strip()]
    bad = [p for p in a.providers if p not in ALL_PROVIDERS]
    if bad or not a.providers:
        ap.error(f"unknown provider(s) {bad or a.providers}; choose from {','.join(ALL_PROVIDERS)}")
    if a.runs < 1 or a.duration < 1:
        ap.error("--runs and --duration must be >= 1")
    return a


def main():
    global DATA_DIR, LOG_DIR, PROVIDERS, DURATION, SRV_CPUS, LOAD_CPUS, PROXY_CPUS, UPSTREAM_CPUS
    a = parse_args()
    DATA_DIR = a.data_dir.resolve()
    LOG_DIR = DATA_DIR / "logs"
    PROVIDERS = a.providers
    DURATION = a.duration
    SRV_CPUS = a.server_cpus
    LOAD_CPUS = a.loadgen_cpus
    PROXY_CPUS = a.proxy_cpus
    UPSTREAM_CPUS = a.upstream_cpus
    prepare_data()

    meta = collect_meta()
    meta.update({"runs": a.runs, "duration_s": a.duration, "warmup_s": 2, "providers": PROVIDERS})
    runs = []
    for i in range(a.runs):
        print(f"\n##### RUN {i + 1}/{a.runs} #####", flush=True)
        runs.append(run_suite())

    results = {"meta": meta, "footprint": collect_footprint(), "workloads": aggregate(runs)}
    if a.runs > 1:
        results["raw_runs"] = runs
    a.output.parent.mkdir(parents=True, exist_ok=True)
    a.output.write_text(json.dumps(results, indent=2))
    print(f"\n=== ALL BENCHMARKS COMPLETE -> {a.output} ===", flush=True)


if __name__ == "__main__":
    main()
