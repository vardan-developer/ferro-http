use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferro_http::{
    block_on, spawn, BodyStream, Client, ClientConfig, H3Client, HeaderMap, Method, StatusCode,
    WsClient, WsClientConfig, WsMessage,
};

struct RepeatUpload {
    chunk: Arc<Vec<u8>>,
    remaining: usize,
}

impl BodyStream for RepeatUpload {
    fn next_chunk(&mut self) -> Option<Vec<u8>> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        Some((*self.chunk).clone())
    }
}

fn percentile(sorted: &[u64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() as f64) * pct) as usize).min(sorted.len() - 1);
    sorted[idx] as f64 / 1000.0 // us -> ms
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: ferro_loadgen <sse|upload|wss|h3> <url> [conns] [secs_or_msgs]");
        std::process::exit(2);
    }
    let mode = args[1].as_str();
    let url = args[2].clone();
    let conns: usize = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(64);
    let param: u64 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(8);

    match mode {
        "sse" => run_sse(url, conns, param),
        "upload" => run_upload(url, conns, param),
        "wss" => run_wss(url, conns, param),
        "h3" => run_h3(url, conns, param),
        _ => {
            eprintln!("unknown mode: {mode}");
            std::process::exit(2);
        }
    }
}

fn run_sse(url: String, conns: usize, secs: u64) {
    let client = Client::with_config(ClientConfig {
        insecure_skip_verify: true,
        timeout: Duration::from_secs(15),
        max_idle_per_host: conns * 2,
        ..ClientConfig::default()
    });
    let stop = Arc::new(AtomicBool::new(false));
    let streams = Arc::new(AtomicU64::new(0));
    let events = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let lats = Arc::new(Mutex::new(Vec::<u64>::with_capacity(65_536)));

    block_on(async {
        let start = Instant::now();
        let stop_timer = Arc::clone(&stop);
        spawn(async move {
            ferro_http::sleep(Duration::from_secs(secs)).await;
            stop_timer.store(true, Ordering::Release);
        });

        let mut handles = Vec::with_capacity(conns);
        for _ in 0..conns {
            let c = client.clone();
            let u = url.clone();
            let st = Arc::clone(&stop);
            let sc = Arc::clone(&streams);
            let ec = Arc::clone(&events);
            let errc = Arc::clone(&errors);
            let l = Arc::clone(&lats);
            let (tx, rx) = ferro_http::async_channel::<()>(1);
            spawn(async move {
                let mut local_lats = Vec::with_capacity(1024);
                while !st.load(Ordering::Acquire) {
                    let t0 = Instant::now();
                    match c.get(&u).send_streaming().await {
                        Ok(mut resp) if resp.status() == StatusCode::OK => {
                            let mut ev_count = 0u64;
                            let mut ok = true;
                            loop {
                                match resp.next_chunk().await {
                                    Ok(Some(chunk)) => {
                                        for w in chunk.windows(6) {
                                            if w == b"data: " {
                                                ev_count += 1;
                                            }
                                        }
                                    }
                                    Ok(None) => break,
                                    Err(_) => {
                                        ok = false;
                                        break;
                                    }
                                }
                            }
                            if ok && ev_count >= 50 {
                                sc.fetch_add(1, Ordering::Relaxed);
                                ec.fetch_add(ev_count, Ordering::Relaxed);
                                local_lats.push(t0.elapsed().as_micros() as u64);
                            } else {
                                errc.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        _ => {
                            errc.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                l.lock().unwrap().extend(local_lats);
                let _ = tx.try_send(());
            });
            handles.push(rx);
        }
        for rx in handles {
            let _ = rx.recv().await;
        }
        let elapsed = start.elapsed().as_secs_f64();
        let mut all = lats.lock().unwrap().clone();
        all.sort_unstable();
        let tot_streams = streams.load(Ordering::Relaxed);
        let tot_events = events.load(Ordering::Relaxed);
        let tot_err = errors.load(Ordering::Relaxed);
        println!(
            r#"{{"mode":"sse","streams_sec":{:.1},"events_sec":{:.1},"p50_ms":{:.2},"p99_ms":{:.2},"max_ms":{:.2},"errors":{}}}"#,
            tot_streams as f64 / elapsed,
            tot_events as f64 / elapsed,
            percentile(&all, 0.50),
            percentile(&all, 0.99),
            percentile(&all, 1.0),
            tot_err
        );
    });
}

fn run_upload(url: String, conns: usize, secs: u64) {
    // 1 MiB streaming upload per request (32 chunks x 32 KiB)
    let chunk = Arc::new(vec![0x5Au8; 32 * 1024]);
    let client = Client::with_config(ClientConfig {
        insecure_skip_verify: true,
        timeout: Duration::from_secs(30),
        max_idle_per_host: conns * 2,
        ..ClientConfig::default()
    });
    let stop = Arc::new(AtomicBool::new(false));
    let reqs = Arc::new(AtomicU64::new(0));
    let bytes = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let lats = Arc::new(Mutex::new(Vec::<u64>::with_capacity(16_384)));

    block_on(async {
        let start = Instant::now();
        let stop_timer = Arc::clone(&stop);
        spawn(async move {
            ferro_http::sleep(Duration::from_secs(secs)).await;
            stop_timer.store(true, Ordering::Release);
        });

        let mut handles = Vec::with_capacity(conns);
        for _ in 0..conns {
            let c = client.clone();
            let u = url.clone();
            let ch = Arc::clone(&chunk);
            let st = Arc::clone(&stop);
            let rc = Arc::clone(&reqs);
            let bc = Arc::clone(&bytes);
            let errc = Arc::clone(&errors);
            let l = Arc::clone(&lats);
            let (tx, rx) = ferro_http::async_channel::<()>(1);
            spawn(async move {
                let mut local_lats = Vec::with_capacity(512);
                while !st.load(Ordering::Acquire) {
                    let t0 = Instant::now();
                    let resp = c
                        .post(&u)
                        .body_stream(RepeatUpload {
                            chunk: Arc::clone(&ch),
                            remaining: 32,
                        })
                        .send()
                        .await;
                    match resp {
                        Ok(r) if r.status() == StatusCode::OK
                            && r.text().is_ok_and(|t| t.contains("1048576")) =>
                        {
                            rc.fetch_add(1, Ordering::Relaxed);
                            bc.fetch_add(1_048_576, Ordering::Relaxed);
                            local_lats.push(t0.elapsed().as_micros() as u64);
                        }
                        _ => {
                            errc.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                l.lock().unwrap().extend(local_lats);
                let _ = tx.try_send(());
            });
            handles.push(rx);
        }
        for rx in handles {
            let _ = rx.recv().await;
        }
        let elapsed = start.elapsed().as_secs_f64();
        let mut all = lats.lock().unwrap().clone();
        all.sort_unstable();
        let tot_reqs = reqs.load(Ordering::Relaxed);
        let tot_bytes = bytes.load(Ordering::Relaxed);
        let tot_err = errors.load(Ordering::Relaxed);
        println!(
            r#"{{"mode":"upload_1m","rps":{:.1},"gb_sec":{:.3},"p50_ms":{:.2},"p99_ms":{:.2},"max_ms":{:.2},"errors":{}}}"#,
            tot_reqs as f64 / elapsed,
            (tot_bytes as f64 / elapsed) / (1024.0 * 1024.0 * 1024.0),
            percentile(&all, 0.50),
            percentile(&all, 0.99),
            percentile(&all, 1.0),
            tot_err
        );
    });
}

fn run_wss(url: String, conns: usize, msgs_per_conn: u64) {
    let payload = "ferro-http-wss-benchmark-payload-64-bytes-0123456789abcdef012345";
    let msgs = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let lats = Arc::new(Mutex::new(Vec::<u64>::with_capacity(conns * (msgs_per_conn as usize).min(2048))));

    block_on(async {
        let mut clients = Vec::with_capacity(conns);
        for _ in 0..conns {
            let cfg = WsClientConfig {
                insecure_skip_verify: true,
                timeout: Duration::from_secs(15),
                ..WsClientConfig::default()
            };
            match WsClient::connect_with_config(&url, cfg).await {
                Ok(ws) => clients.push(ws),
                Err(_) => {
                    errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        let start = Instant::now();
        let mut handles = Vec::with_capacity(clients.len());
        for mut ws in clients {
            let mc = Arc::clone(&msgs);
            let errc = Arc::clone(&errors);
            let l = Arc::clone(&lats);
            let (tx, rx) = ferro_http::async_channel::<()>(1);
            spawn(async move {
                let mut local_lats = Vec::with_capacity(msgs_per_conn as usize);
                for _ in 0..msgs_per_conn {
                    let t0 = Instant::now();
                    if ws.send_text(payload).await.is_err() {
                        errc.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    match ws.recv().await {
                        Ok(Some(WsMessage::Text(t))) if t == payload => {
                            mc.fetch_add(1, Ordering::Relaxed);
                            local_lats.push(t0.elapsed().as_micros() as u64);
                        }
                        _ => {
                            errc.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                    }
                }
                let _ = ws.close(1000, "done").await;
                l.lock().unwrap().extend(local_lats);
                let _ = tx.try_send(());
            });
            handles.push(rx);
        }
        for rx in handles {
            let _ = rx.recv().await;
        }
        let elapsed = start.elapsed().as_secs_f64();
        let mut all = lats.lock().unwrap().clone();
        all.sort_unstable();
        let tot = msgs.load(Ordering::Relaxed);
        let tot_err = errors.load(Ordering::Relaxed);
        println!(
            r#"{{"mode":"wss","msg_sec":{:.1},"total_msgs":{},"p50_ms":{:.3},"p99_ms":{:.3},"max_ms":{:.3},"errors":{}}}"#,
            tot as f64 / elapsed,
            tot,
            percentile(&all, 0.50),
            percentile(&all, 0.99),
            percentile(&all, 1.0),
            tot_err
        );
    });
}

fn run_h3(url: String, conns: usize, secs: u64) {
    // Parse https://host:port/path
    let rest = url.strip_prefix("https://").unwrap_or(&url);
    let (hostport, path) = rest.split_once('/').unwrap_or((rest, "health"));
    let path_str = format!("/{path}");
    let addr: std::net::SocketAddr = hostport.parse().expect("host:port socket addr");

    let stop = Arc::new(AtomicBool::new(false));
    let reqs = Arc::new(AtomicU64::new(0));
    let errors = Arc::new(AtomicU64::new(0));
    let lats = Arc::new(Mutex::new(Vec::<u64>::with_capacity(65_536)));

    let start = Instant::now();
    let stop_t = Arc::clone(&stop);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(secs));
        stop_t.store(true, Ordering::Release);
    });

    let mut threads = Vec::with_capacity(conns);
    for _ in 0..conns {
        let p = path_str.clone();
        let st = Arc::clone(&stop);
        let rc = Arc::clone(&reqs);
        let ec = Arc::clone(&errors);
        let l = Arc::clone(&lats);
        threads.push(std::thread::spawn(move || {
            let mut h3 = match H3Client::connect(addr, "localhost", None, true, Duration::from_secs(10)) {
                Ok(c) => c,
                Err(_) => {
                    ec.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            };
            let empty_hdrs = HeaderMap::new();
            let empty_body: &[u8] = &[];
            let batch = vec![(&Method::Get, p.as_str(), &empty_hdrs, empty_body); 16];
            let mut local_lats = Vec::with_capacity(4096);
            while !st.load(Ordering::Acquire) {
                let t0 = Instant::now();
                match h3.request_batch_sync(&batch) {
                    Ok(resps) => {
                        let dt = t0.elapsed().as_micros() as u64;
                        for (status, _, _) in resps {
                            if status == StatusCode::OK {
                                rc.fetch_add(1, Ordering::Relaxed);
                            } else {
                                ec.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        local_lats.push(dt);
                    }
                    Err(_) => {
                        ec.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                }
            }
            l.lock().unwrap().extend(local_lats);
        }));
    }
    for t in threads {
        let _ = t.join();
    }
    let elapsed = start.elapsed().as_secs_f64();
    let mut all = lats.lock().unwrap().clone();
    all.sort_unstable();
    let tot = reqs.load(Ordering::Relaxed);
    let tot_err = errors.load(Ordering::Relaxed);
    println!(
        r#"{{"mode":"h3","rps":{:.1},"p50_ms":{:.2},"p99_ms":{:.2},"max_ms":{:.2},"errors":{}}}"#,
        tot as f64 / elapsed,
        percentile(&all, 0.50),
        percentile(&all, 0.99),
        percentile(&all, 1.0),
        tot_err
    );
}
