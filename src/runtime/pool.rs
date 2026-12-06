#[cfg(target_os = "linux")]
use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{OwnedFd, RawFd};
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering,
};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::config::ServerConfig;
use crate::error::Result;
#[cfg(target_os = "linux")]
use crate::platform::io_uring::{sqe_msg_ring, IoUring};
use crate::platform::sys::{create_listener_reuseport, WakeFd};
use crate::platform::ActiveBackend;
use crate::routing::Router;
use crate::runtime::offload::{OffloadDone, OffloadPool};
use crate::runtime::slab::ConnToken;
use crate::runtime::worker;
use crate::tls::TlsAcceptor;

pub const WORKER_STOPPED: u8 = 0;
pub const WORKER_RUNNING: u8 = 1;
pub const WORKER_DRAINING: u8 = 2;

/// High-bit CQE tags reserved for cross-thread `IORING_OP_MSG_RING` notifications.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const MSG_TAG_HANDOFF_FD: u64 = 0xE000_0000_0000_0001;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const MSG_TAG_WAKE_CONTROL: u64 = 0xE000_0000_0000_0002;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const MSG_TAG_WAKE_OFFLOAD: u64 = 0xE000_0000_0000_0003;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const MSG_TAG_WAKE_ASYNC: u64 = 0xE000_0000_0000_0004;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WakeKey {
    AsyncTask {
        token: ConnToken,
        stream_id: Option<u32>,
    },
    LiveStream {
        token: ConnToken,
        stream_id: Option<u32>,
    },
    WsSend {
        token: ConnToken,
    },
}

#[cfg(target_os = "linux")]
thread_local! {
    static MSG_SENDER_RING: RefCell<Option<IoUring>> = const { RefCell::new(None) };
}

#[cfg(target_os = "linux")]
fn send_msg_ring_sync(target_ring_fd: RawFd, data: u32, target_user_data: u64) -> bool {
    MSG_SENDER_RING.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = IoUring::new(16, true).ok();
        }
        let Some(ring) = slot.as_mut() else {
            return false;
        };
        if ring
            .push_sqe(sqe_msg_ring(target_ring_fd, data, target_user_data, 1))
            .is_err()
        {
            return false;
        }
        if ring.submit_and_wait(1, Some(50)).is_err() {
            return false;
        }
        let mut cqes = Vec::with_capacity(4);
        ring.drain_cqes(&mut cqes);
        cqes.first().is_some_and(|c| c.res >= 0)
    })
}

pub struct WorkerSlot {
    pub index: usize,
    pub state: AtomicU8,
    pub active: AtomicUsize,
    /// Number of accepted fds currently in flight to this worker (via `MSG_RING` or `pending_fds`).
    /// Included in `least_loaded()` and `wants_close()` so connection bursts distribute evenly
    /// without false rebalance shedding.
    pub pending_handoffs: AtomicUsize,
    pub busy_ns: AtomicU64,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub ring_fd: AtomicI32,
    /// Guards `ring_fd` against being closed while Acceptor or an offload thread has a
    /// `MSG_RING` targeting it in flight.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub in_flight_msgs: AtomicU32,
    pub wake_fd: WakeFd,
    pub pending_fds: Mutex<Vec<RawFd>>,
    pub completed_offloads: Mutex<Vec<OffloadDone>>,
    pub ready_wakes: Mutex<Vec<WakeKey>>,
    pub offload_wake_pending: AtomicBool,
    pub async_wake_pending: AtomicBool,
    pub control_wake_pending: AtomicBool,
}

impl WorkerSlot {
    pub fn new(index: usize) -> std::io::Result<Self> {
        Ok(Self {
            index,
            state: AtomicU8::new(WORKER_STOPPED),
            active: AtomicUsize::new(0),
            pending_handoffs: AtomicUsize::new(0),
            busy_ns: AtomicU64::new(0),
            ring_fd: AtomicI32::new(-1),
            in_flight_msgs: AtomicU32::new(0),
            wake_fd: WakeFd::new()?,
            pending_fds: Mutex::new(Vec::with_capacity(64)),
            completed_offloads: Mutex::new(Vec::with_capacity(64)),
            ready_wakes: Mutex::new(Vec::with_capacity(64)),
            offload_wake_pending: AtomicBool::new(false),
            async_wake_pending: AtomicBool::new(false),
            control_wake_pending: AtomicBool::new(false),
        })
    }

    #[allow(dead_code)]
    #[inline]
    pub fn is_running(&self) -> bool {
        self.state.load(Ordering::Acquire) == WORKER_RUNNING
    }

    #[inline]
    pub fn wake_read_fd(&self) -> RawFd {
        self.wake_fd.read_raw_fd()
    }

    #[inline]
    pub fn drain_wake(&self) {
        self.wake_fd.drain();
    }

    #[inline]
    pub fn inc_pending_handoff(&self) {
        self.pending_handoffs.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn dec_pending_handoffs(&self, count: usize) {
        if count == 0 {
            return;
        }
        let mut cur = self.pending_handoffs.load(Ordering::Relaxed);
        while let Err(next) = self.pending_handoffs.compare_exchange_weak(
            cur,
            cur.saturating_sub(count),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            cur = next;
        }
    }

    #[inline]
    pub fn estimated_load(&self) -> usize {
        self.active
            .load(Ordering::Relaxed)
            .saturating_add(self.pending_handoffs.load(Ordering::Relaxed))
    }

    pub fn enqueue_fd(&self, fd: RawFd) {
        self.inc_pending_handoff();
        {
            let mut q = self.pending_fds.lock().unwrap_or_else(|e| e.into_inner());
            q.push(fd);
        }
        self.wake_fd.signal();
    }

    pub fn take_pending_fds(&self) -> Vec<RawFd> {
        let mut q = self.pending_fds.lock().unwrap_or_else(|e| e.into_inner());
        let drained = std::mem::take(&mut *q);
        drop(q);
        self.dec_pending_handoffs(drained.len());
        drained
    }

    pub fn push_offload_done(&self, done: OffloadDone) {
        {
            let mut q = self
                .completed_offloads
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            q.push(done);
        }
        if !self.offload_wake_pending.swap(true, Ordering::SeqCst) {
            self.wake_with_tag(MSG_TAG_WAKE_OFFLOAD);
        }
    }

    pub fn push_wake(&self, key: WakeKey) {
        {
            let mut q = self.ready_wakes.lock().unwrap_or_else(|e| e.into_inner());
            q.push(key);
        }
        if !self.async_wake_pending.swap(true, Ordering::SeqCst) {
            self.wake_with_tag(MSG_TAG_WAKE_ASYNC);
        }
    }

    pub fn wake_control(&self) {
        self.control_wake_pending.store(true, Ordering::Release);
        self.wake_with_tag(MSG_TAG_WAKE_CONTROL);
    }

    fn wake_with_tag(&self, tag: u64) {
        #[cfg(target_os = "linux")]
        {
            self.in_flight_msgs.fetch_add(1, Ordering::AcqRel);
            let rfd = self.ring_fd.load(Ordering::Acquire);
            let sent_via_ring = if rfd >= 0 {
                send_msg_ring_sync(rfd, 0, tag)
            } else {
                false
            };
            self.in_flight_msgs.fetch_sub(1, Ordering::Release);
            if !sent_via_ring {
                self.wake_fd.signal();
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = tag;
            self.wake_fd.signal();
        }
    }

    /// Acquires a guard to submit an async `IORING_OP_MSG_RING` into this worker's ring.
    /// Caller MUST call `release_msg_guard()` once the SQE completes (or fails).
    #[cfg(target_os = "linux")]
    #[inline]
    pub fn try_acquire_ring_for_handoff(&self) -> Option<RawFd> {
        self.in_flight_msgs.fetch_add(1, Ordering::AcqRel);
        if self.state.load(Ordering::Acquire) != WORKER_RUNNING {
            self.in_flight_msgs.fetch_sub(1, Ordering::Release);
            return None;
        }
        let rfd = self.ring_fd.load(Ordering::Acquire);
        if rfd < 0 {
            self.in_flight_msgs.fetch_sub(1, Ordering::Release);
            return None;
        }
        Some(rfd)
    }

    #[cfg(target_os = "linux")]
    #[inline]
    pub fn release_msg_guard(&self) {
        self.in_flight_msgs.fetch_sub(1, Ordering::Release);
    }
}

pub struct Pool {
    backend: ActiveBackend,
    config: Arc<ServerConfig>,
    router: Arc<Router>,
    offload: Arc<OffloadPool>,
    tls: Option<Arc<TlsAcceptor>>,
    reuseport_addr: Option<SocketAddr>,
    first_reuseport_fd: Mutex<Option<OwnedFd>>,
    slots: Vec<Arc<WorkerSlot>>,
    threads: Mutex<Vec<Option<JoinHandle<()>>>>,
    last_busy: Mutex<Vec<u64>>,
    round_robin: AtomicUsize,
    hot_ticks: Mutex<u32>,
    cold_ticks: Mutex<u32>,
    ip_counts: Mutex<HashMap<IpAddr, usize>>,
}

impl Pool {
    pub fn new(
        backend: ActiveBackend,
        config: Arc<ServerConfig>,
        router: Arc<Router>,
        offload: Arc<OffloadPool>,
        tls: Option<Arc<TlsAcceptor>>,
        reuseport_listener: Option<(OwnedFd, SocketAddr)>,
    ) -> Result<Arc<Self>> {
        let max = config.scaling.max_workers;
        let mut slots = Vec::with_capacity(max);
        let mut threads = Vec::with_capacity(max);
        for i in 0..max {
            slots.push(Arc::new(WorkerSlot::new(i)?));
            threads.push(None);
        }
        let (first_fd, reuseport_addr) = match reuseport_listener {
            Some((fd, addr)) => (Some(fd), Some(addr)),
            None => (None, None),
        };
        Ok(Arc::new(Self {
            backend,
            config,
            router,
            offload,
            tls,
            reuseport_addr,
            first_reuseport_fd: Mutex::new(first_fd),
            slots,
            threads: Mutex::new(threads),
            last_busy: Mutex::new(vec![0; max]),
            round_robin: AtomicUsize::new(0),
            hot_ticks: Mutex::new(0),
            cold_ticks: Mutex::new(0),
            ip_counts: Mutex::new(HashMap::new()),
        }))
    }

    pub fn try_acquire_ip(&self, ip: IpAddr) -> bool {
        let Some(limit) = self.config.limits.max_connections_per_ip else {
            return true;
        };
        let mut map = self.ip_counts.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(ip).or_insert(0);
        if *entry >= limit {
            return false;
        }
        *entry += 1;
        true
    }

    pub fn release_ip(&self, ip: IpAddr) {
        if self.config.limits.max_connections_per_ip.is_none() {
            return;
        }
        let mut map = self.ip_counts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&ip) {
            if *count <= 1 {
                map.remove(&ip);
            } else {
                *count -= 1;
            }
        }
    }

    pub fn start_initial(self: &Arc<Self>) -> Result<()> {
        for i in 0..self.config.scaling.min_workers {
            self.start_slot(i)?;
        }
        Ok(())
    }

    fn start_slot(self: &Arc<Self>, index: usize) -> Result<()> {
        let mut threads = self.threads.lock().unwrap_or_else(|e| e.into_inner());
        if threads[index].is_some() {
            return Ok(());
        }
        let slot = Arc::clone(&self.slots[index]);
        slot.state.store(WORKER_RUNNING, Ordering::Release);
        slot.busy_ns.store(0, Ordering::Relaxed);
        slot.active.store(0, Ordering::Relaxed);

        let reuseport_listen_fd = if let Some(addr) = self.reuseport_addr {
            let taken = self
                .first_reuseport_fd
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            match taken {
                Some(fd) => Some(fd),
                None => {
                    let (fd, _) =
                        create_listener_reuseport(addr, self.config.limits.listen_backlog)?;
                    Some(fd)
                }
            }
        } else {
            None
        };

        let ctx = worker::WorkerContext {
            pool: Arc::clone(self),
            config: Arc::clone(&self.config),
            router: Arc::clone(&self.router),
            offload: Arc::clone(&self.offload),
            tls: self.tls.clone(),
            reuseport_listen_fd,
        };
        let backend = self.backend;

        let ready = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        let ready_child = Arc::clone(&ready);

        let handle = thread::Builder::new()
            .name(format!("ferro-worker-{index}"))
            .spawn(move || {
                worker::run_worker(backend, slot, ctx, ready_child);
            })?;

        let (lock, cvar) = &*ready;
        let mut started = lock.lock().unwrap_or_else(|e| e.into_inner());
        while !*started {
            started = cvar.wait(started).unwrap_or_else(|e| e.into_inner());
        }

        threads[index] = Some(handle);
        Ok(())
    }

    #[inline]
    pub fn slot(&self, index: usize) -> &Arc<WorkerSlot> {
        &self.slots[index]
    }

    #[inline]
    pub fn total_connections(&self) -> usize {
        self.slots
            .iter()
            .map(|s| s.active.load(Ordering::Relaxed))
            .sum()
    }

    pub fn running_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.state.load(Ordering::Acquire) == WORKER_RUNNING)
            .count()
    }

    pub fn least_loaded(&self) -> Option<usize> {
        let n = self.slots.len();
        let start = self.round_robin.fetch_add(1, Ordering::Relaxed) % n;
        let mut best: Option<(usize, usize)> = None;
        for step in 0..n {
            let idx = (start + step) % n;
            let slot = &self.slots[idx];
            if slot.state.load(Ordering::Acquire) != WORKER_RUNNING {
                continue;
            }
            let load = slot.estimated_load();
            match best {
                None => best = Some((idx, load)),
                Some((_, best_load)) if load < best_load => best = Some((idx, load)),
                _ => {}
            }
        }
        best.map(|(idx, _)| idx)
    }

    pub fn wants_close(&self, slot: &WorkerSlot) -> bool {
        // Fixed-size worker pools distribute new connections evenly via `least_loaded()`;
        // shedding active keep-alive (especially TLS) connections causes unnecessary reconnect
        // storms and tail-latency spikes. Only rebalance when dynamic scaling is active.
        if self.config.scaling.min_workers >= self.config.scaling.max_workers {
            return false;
        }
        let mut total = 0usize;
        let mut running = 0usize;
        for s in &self.slots {
            if s.state.load(Ordering::Relaxed) == WORKER_RUNNING {
                total += s.estimated_load();
                running += 1;
            }
        }
        if running <= 1 {
            return false;
        }
        let mine = slot.active.load(Ordering::Relaxed);
        if mine < 8 {
            return false;
        }
        let mean = total as f64 / running as f64;
        (mine as f64) > (self.config.scaling.rebalance_ratio * mean).max(mean + 4.0)
    }

    pub fn tick(self: &Arc<Self>, wall_ns: u64) {
        self.join_finished();

        let mut last_busy = self.last_busy.lock().unwrap_or_else(|e| e.into_inner());
        let mut util_sum = 0.0;
        let mut running = 0usize;

        for (i, slot) in self.slots.iter().enumerate() {
            let busy = slot.busy_ns.load(Ordering::Relaxed);
            if slot.state.load(Ordering::Acquire) == WORKER_RUNNING {
                let delta = busy.saturating_sub(last_busy[i]);
                let util = if wall_ns > 0 {
                    delta as f64 / wall_ns as f64
                } else {
                    0.0
                };
                util_sum += util;
                running += 1;
            }
            last_busy[i] = busy;
        }
        drop(last_busy);

        let avg = if running > 0 {
            util_sum / running as f64
        } else {
            0.0
        };

        let mut hot = self.hot_ticks.lock().unwrap_or_else(|e| e.into_inner());
        let mut cold = self.cold_ticks.lock().unwrap_or_else(|e| e.into_inner());

        if avg > self.config.scaling.scale_up_utilization {
            *hot += 1;
            *cold = 0;
        } else if avg < self.config.scaling.scale_down_utilization {
            *cold += 1;
            *hot = 0;
        } else {
            *hot = 0;
            *cold = 0;
        }

        let should_scale_up =
            *hot >= self.config.scaling.scale_up_ticks && running < self.config.scaling.max_workers;
        let should_scale_down = *cold >= self.config.scaling.scale_down_ticks
            && running > self.config.scaling.min_workers
            && !self.any_draining();

        if should_scale_up {
            *hot = 0;
            drop(hot);
            drop(cold);
            if let Some(free_idx) = self.next_free_slot() {
                if self.start_slot(free_idx).is_ok() && self.config.log_scaling {
                    eprintln!(
                        "ferro-http: scale up -> {} workers (util {:.2})",
                        self.running_count(),
                        avg
                    );
                }
            }
        } else if should_scale_down {
            *cold = 0;
            drop(hot);
            drop(cold);
            self.drain_newest();
            if self.config.log_scaling {
                eprintln!(
                    "ferro-http: scale down -> {} workers (util {:.2})",
                    self.running_count(),
                    avg
                );
            }
        }
    }

    fn next_free_slot(&self) -> Option<usize> {
        let threads = self.threads.lock().unwrap_or_else(|e| e.into_inner());
        threads.iter().position(|h| h.is_none())
    }

    fn any_draining(&self) -> bool {
        self.slots
            .iter()
            .any(|s| s.state.load(Ordering::Acquire) == WORKER_DRAINING)
    }

    fn drain_newest(&self) {
        for slot in self.slots.iter().rev() {
            if slot.state.load(Ordering::Acquire) == WORKER_RUNNING {
                slot.state.store(WORKER_DRAINING, Ordering::Release);
                slot.wake_control();
                return;
            }
        }
    }

    pub fn drain_all(&self) {
        for slot in &self.slots {
            if slot.state.load(Ordering::Acquire) == WORKER_RUNNING {
                slot.state.store(WORKER_DRAINING, Ordering::Release);
                slot.wake_control();
            }
        }
    }

    pub fn stop_all(&self) {
        for slot in &self.slots {
            if slot.state.load(Ordering::Acquire) != WORKER_STOPPED {
                slot.state.store(WORKER_STOPPED, Ordering::Release);
                slot.wake_control();
            }
        }
    }

    pub fn join_finished(&self) {
        let mut threads = self.threads.lock().unwrap_or_else(|e| e.into_inner());
        for (i, slot) in self.slots.iter().enumerate() {
            if threads[i].is_some() && slot.state.load(Ordering::Acquire) == WORKER_STOPPED {
                if let Some(h) = threads[i].take() {
                    let _ = h.join();
                }
            }
        }
    }

    pub fn all_stopped(&self) -> bool {
        let threads = self.threads.lock().unwrap_or_else(|e| e.into_inner());
        self.slots
            .iter()
            .enumerate()
            .all(|(i, s)| threads[i].is_none() || s.state.load(Ordering::Acquire) == WORKER_STOPPED)
    }

    pub fn join_all(&self) {
        let mut threads = self.threads.lock().unwrap_or_else(|e| e.into_inner());
        for handle in threads.iter_mut() {
            if let Some(h) = handle.take() {
                let _ = h.join();
            }
        }
    }
}
