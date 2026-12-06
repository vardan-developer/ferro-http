use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use crate::config::OffloadConfig;
use crate::http::{PathParams, Request, Response};
use crate::routing::{Handler, Router};
use crate::runtime::pool::WorkerSlot;
use crate::runtime::slab::ConnToken;

pub struct OffloadDone {
    pub token: ConnToken,
    pub stream_id: Option<u32>,
    pub response: Response,
}

struct OffloadJob {
    token: ConnToken,
    stream_id: Option<u32>,
    req: Request,
    params: PathParams,
    handler: Arc<dyn Handler>,
    router: Arc<Router>,
    target_slot: Arc<WorkerSlot>,
}

struct SharedQueue {
    jobs: VecDeque<OffloadJob>,
    idle_workers: usize,
    spawned_workers: usize,
    closed: bool,
}

/// Bounded thread pool for blocking/compute handlers, sized independently from I/O workers.
/// Threads spawn lazily on demand so apps without blocking routes pay zero idle thread/RSS cost.
pub struct OffloadPool {
    queue: Arc<(Mutex<SharedQueue>, Condvar)>,
    max_threads: usize,
    max_queued: usize,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl OffloadPool {
    pub fn new(cfg: &OffloadConfig) -> Arc<Self> {
        let queue = Arc::new((
            Mutex::new(SharedQueue {
                jobs: VecDeque::new(),
                idle_workers: 0,
                spawned_workers: 0,
                closed: false,
            }),
            Condvar::new(),
        ));

        Arc::new(Self {
            queue,
            max_threads: cfg.threads,
            max_queued: cfg.max_queued_jobs,
            threads: Mutex::new(Vec::new()),
        })
    }

    /// Returns `false` if the queue is saturated or shutting down so the caller can reply 503.
    #[allow(clippy::too_many_arguments)]
    pub fn submit(
        &self,
        token: ConnToken,
        stream_id: Option<u32>,
        req: Request,
        params: PathParams,
        handler: Arc<dyn Handler>,
        router: Arc<Router>,
        target_slot: Arc<WorkerSlot>,
    ) -> bool {
        let (lock, cvar) = &*self.queue;
        let spawn_id = {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            if guard.closed || guard.jobs.len() >= self.max_queued {
                return false;
            }
            guard.jobs.push_back(OffloadJob {
                token,
                stream_id,
                req,
                params,
                handler,
                router,
                target_slot,
            });
            let id = if guard.idle_workers == 0 && guard.spawned_workers < self.max_threads {
                let id = guard.spawned_workers;
                guard.spawned_workers += 1;
                Some(id)
            } else {
                None
            };
            cvar.notify_one();
            id
        };

        if let Some(id) = spawn_id {
            let q = Arc::clone(&self.queue);
            if let Ok(handle) = thread::Builder::new()
                .name(format!("ferro-offload-{id}"))
                .spawn(move || worker_loop(q))
            {
                self.threads
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(handle);
            }
        }
        true
    }

    pub fn shutdown(&self) {
        let (lock, cvar) = &*self.queue;
        {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.closed = true;
            cvar.notify_all();
        }
        let handles = {
            let mut guard = self.threads.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Drop for OffloadPool {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn worker_loop(queue: Arc<(Mutex<SharedQueue>, Condvar)>) {
    let (lock, cvar) = &*queue;
    loop {
        let job = {
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if let Some(job) = guard.jobs.pop_front() {
                    break job;
                }
                if guard.closed {
                    return;
                }
                guard.idle_workers += 1;
                guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                guard.idle_workers = guard.idle_workers.saturating_sub(1);
            }
        };

        let response = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            job.router
                .execute_handler(job.req, job.handler.as_ref(), job.params)
        }))
        .unwrap_or_else(|_| Response::internal_error());

        job.target_slot.push_offload_done(OffloadDone {
            token: job.token,
            stream_id: job.stream_id,
            response,
        });
    }
}
