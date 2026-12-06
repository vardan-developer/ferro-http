use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ---------------------------------------------------------------------------
// Lazy shared timer driver (`sleep` / `sleep_until`)
// ---------------------------------------------------------------------------

struct TimerEntry {
    deadline: Instant,
    id: u64,
    waker: Waker,
}

impl PartialEq for TimerEntry {
    fn eq(&self, other: &Self) -> bool {
        self.deadline == other.deadline && self.id == other.id
    }
}
impl Eq for TimerEntry {}

impl PartialOrd for TimerEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for TimerEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.deadline
            .cmp(&other.deadline)
            .then_with(|| self.id.cmp(&other.id))
    }
}

struct TimerDriver {
    state: Mutex<BinaryHeap<Reverse<TimerEntry>>>,
    cvar: Condvar,
}

static TIMER_DRIVER: OnceLock<Arc<TimerDriver>> = OnceLock::new();
static NEXT_TIMER_ID: AtomicU64 = AtomicU64::new(1);

fn timer_driver() -> &'static Arc<TimerDriver> {
    TIMER_DRIVER.get_or_init(|| {
        let drv = Arc::new(TimerDriver {
            state: Mutex::new(BinaryHeap::new()),
            cvar: Condvar::new(),
        });
        let bg = Arc::clone(&drv);
        let _ = thread::Builder::new()
            .name("ferro-async-timer".to_owned())
            .spawn(move || timer_thread_loop(bg));
        drv
    })
}

fn timer_thread_loop(drv: Arc<TimerDriver>) {
    let mut heap = drv.state.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        let now = Instant::now();
        let mut to_wake = Vec::new();
        while let Some(Reverse(top)) = heap.peek() {
            if top.deadline <= now {
                if let Some(Reverse(entry)) = heap.pop() {
                    to_wake.push(entry.waker);
                }
            } else {
                break;
            }
        }
        if !to_wake.is_empty() {
            drop(heap);
            for w in to_wake {
                w.wake();
            }
            heap = drv.state.lock().unwrap_or_else(|e| e.into_inner());
            continue;
        }
        if let Some(Reverse(top)) = heap.peek() {
            let wait = top.deadline.saturating_duration_since(Instant::now());
            if wait.is_zero() {
                continue;
            }
            let (guard, _) = drv
                .cvar
                .wait_timeout(heap, wait)
                .unwrap_or_else(|e| e.into_inner());
            heap = guard;
        } else {
            heap = drv.cvar.wait(heap).unwrap_or_else(|e| e.into_inner());
        }
    }
}

pub struct SleepFuture {
    deadline: Instant,
    id: u64,
    registered: bool,
}

impl Future for SleepFuture {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if Instant::now() >= self.deadline {
            return Poll::Ready(());
        }
        let drv = timer_driver();
        let mut heap = drv.state.lock().unwrap_or_else(|e| e.into_inner());
        if Instant::now() >= self.deadline {
            return Poll::Ready(());
        }
        let earlier = heap
            .peek()
            .is_none_or(|Reverse(top)| self.deadline < top.deadline);
        if self.registered {
            // Refresh waker in case the task moved or waker changed.
            heap.retain(|Reverse(e)| e.id != self.id);
        }
        heap.push(Reverse(TimerEntry {
            deadline: self.deadline,
            id: self.id,
            waker: cx.waker().clone(),
        }));
        self.registered = true;
        if earlier {
            drv.cvar.notify_one();
        }
        Poll::Pending
    }
}

impl Drop for SleepFuture {
    fn drop(&mut self) {
        if self.registered {
            if let Some(drv) = TIMER_DRIVER.get() {
                let mut heap = drv.state.lock().unwrap_or_else(|e| e.into_inner());
                heap.retain(|Reverse(e)| e.id != self.id);
            }
        }
    }
}

/// Suspends the current async handler without blocking any worker thread.
pub fn sleep(duration: Duration) -> SleepFuture {
    sleep_until(Instant::now() + duration)
}

pub fn sleep_until(deadline: Instant) -> SleepFuture {
    SleepFuture {
        deadline,
        id: NEXT_TIMER_ID.fetch_add(1, Ordering::Relaxed),
        registered: false,
    }
}

/// Cooperatively yields once back to the worker reactor.
pub struct YieldNow(bool);

impl Future for YieldNow {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

pub fn yield_now() -> YieldNow {
    YieldNow(false)
}

// ---------------------------------------------------------------------------
// Bounded async channel (`async_channel`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrySendError<T> {
    Full(T),
    Closed(T),
}

struct ChanInner<T> {
    buf: VecDeque<T>,
    capacity: usize,
    senders: usize,
    closed: bool,
    recv_wakers: VecDeque<Waker>,
    send_wakers: VecDeque<Waker>,
}

pub struct AsyncSender<T> {
    inner: Arc<Mutex<ChanInner<T>>>,
}

impl<T> Clone for AsyncSender<T> {
    fn clone(&self) -> Self {
        {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.senders += 1;
        }
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> Drop for AsyncSender<T> {
    fn drop(&mut self) {
        let wakers = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.senders = g.senders.saturating_sub(1);
            if g.senders == 0 {
                g.closed = true;
                std::mem::take(&mut g.recv_wakers)
            } else {
                VecDeque::new()
            }
        };
        for w in wakers {
            w.wake();
        }
    }
}

pub struct AsyncReceiver<T> {
    inner: Arc<Mutex<ChanInner<T>>>,
}

impl<T> Drop for AsyncReceiver<T> {
    fn drop(&mut self) {
        let wakers = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.closed = true;
            g.buf.clear();
            std::mem::take(&mut g.send_wakers)
        };
        for w in wakers {
            w.wake();
        }
    }
}

pub fn async_channel<T>(capacity: usize) -> (AsyncSender<T>, AsyncReceiver<T>) {
    let cap = capacity.max(1);
    let inner = Arc::new(Mutex::new(ChanInner {
        buf: VecDeque::with_capacity(cap.min(256)),
        capacity: cap,
        senders: 1,
        closed: false,
        recv_wakers: VecDeque::new(),
        send_wakers: VecDeque::new(),
    }));
    (
        AsyncSender {
            inner: Arc::clone(&inner),
        },
        AsyncReceiver { inner },
    )
}

impl<T> AsyncSender<T> {
    pub fn try_send(&self, value: T) -> Result<(), TrySendError<T>> {
        let wake = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.closed {
                return Err(TrySendError::Closed(value));
            }
            if g.buf.len() >= g.capacity {
                return Err(TrySendError::Full(value));
            }
            g.buf.push_back(value);
            g.recv_wakers.pop_front()
        };
        if let Some(w) = wake {
            w.wake();
        }
        Ok(())
    }

    pub fn send(&self, value: T) -> SendFuture<T> {
        SendFuture {
            inner: Arc::clone(&self.inner),
            value: Some(value),
        }
    }

    pub fn is_closed(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).closed
    }
}

pub struct SendFuture<T> {
    inner: Arc<Mutex<ChanInner<T>>>,
    value: Option<T>,
}

impl<T: Unpin> Future for SendFuture<T> {
    type Output = Result<(), T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let wake = {
            let mut g = this.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.closed {
                return Poll::Ready(Err(this.value.take().expect("polled after completion")));
            }
            if g.buf.len() < g.capacity {
                let v = this.value.take().expect("polled after completion");
                g.buf.push_back(v);
                g.recv_wakers.pop_front()
            } else {
                g.send_wakers.push_back(cx.waker().clone());
                return Poll::Pending;
            }
        };
        if let Some(w) = wake {
            w.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl<T> AsyncReceiver<T> {
    pub fn try_recv(&self) -> Option<T> {
        let (item, wake) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let item = g.buf.pop_front();
            let wake = if item.is_some() {
                g.send_wakers.pop_front()
            } else {
                None
            };
            (item, wake)
        };
        if let Some(w) = wake {
            w.wake();
        }
        item
    }

    pub fn recv(&self) -> RecvFuture<'_, T> {
        RecvFuture {
            inner: &self.inner,
        }
    }

    pub fn poll_recv(&self, cx: &mut Context<'_>) -> Poll<Option<T>> {
        let (res, wake) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(item) = g.buf.pop_front() {
                (Poll::Ready(Some(item)), g.send_wakers.pop_front())
            } else if g.closed {
                (Poll::Ready(None), None)
            } else {
                g.recv_wakers.clear();
                g.recv_wakers.push_back(cx.waker().clone());
                (Poll::Pending, None)
            }
        };
        if let Some(w) = wake {
            w.wake();
        }
        res
    }
}

pub struct RecvFuture<'a, T> {
    inner: &'a Arc<Mutex<ChanInner<T>>>,
}

impl<T> Future for RecvFuture<'_, T> {
    type Output = Option<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let (res, wake) = {
            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(item) = g.buf.pop_front() {
                (Poll::Ready(Some(item)), g.send_wakers.pop_front())
            } else if g.closed {
                (Poll::Ready(None), None)
            } else {
                g.recv_wakers.clear();
                g.recv_wakers.push_back(cx.waker().clone());
                (Poll::Pending, None)
            }
        };
        if let Some(w) = wake {
            w.wake();
        }
        res
    }
}

// ---------------------------------------------------------------------------
// Blocking offload from inside `async` handlers (`spawn_blocking`)
// ---------------------------------------------------------------------------

struct BlockingState<T> {
    result: Option<std::thread::Result<T>>,
    waker: Option<Waker>,
}

pub struct BlockingJoinFuture<T> {
    state: Arc<Mutex<BlockingState<T>>>,
}

impl<T> Future for BlockingJoinFuture<T> {
    type Output = std::thread::Result<T>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(res) = g.result.take() {
            Poll::Ready(res)
        } else {
            g.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

type BlockingTask = Box<dyn FnOnce() + Send>;

struct BlockingPool {
    queue: Arc<(Mutex<VecDeque<BlockingTask>>, Condvar)>,
}

static BLOCKING_POOL: OnceLock<BlockingPool> = OnceLock::new();

fn blocking_pool() -> &'static BlockingPool {
    BLOCKING_POOL.get_or_init(|| {
        let queue = Arc::new((Mutex::new(VecDeque::<BlockingTask>::new()), Condvar::new()));
        let threads = std::thread::available_parallelism()
            .map(|n| (n.get() * 2).clamp(2, 16))
            .unwrap_or(4);
        for i in 0..threads {
            let q = Arc::clone(&queue);
            let _ = thread::Builder::new()
                .name(format!("ferro-async-blk-{i}"))
                .spawn(move || {
                    let (lock, cvar) = &*q;
                    loop {
                        let task = {
                            let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
                            while g.is_empty() {
                                g = cvar.wait(g).unwrap_or_else(|e| e.into_inner());
                            }
                            g.pop_front().unwrap()
                        };
                        task();
                    }
                });
        }
        BlockingPool { queue }
    })
}

/// Runs a blocking closure on a lazily-initialized pool and wakes the awaiting async handler.
pub fn spawn_blocking<F, T>(f: F) -> BlockingJoinFuture<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let state = Arc::new(Mutex::new(BlockingState {
        result: None,
        waker: None,
    }));
    let st = Arc::clone(&state);
    let job: Box<dyn FnOnce() + Send> = Box::new(move || {
        let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        let waker = {
            let mut g = st.lock().unwrap_or_else(|e| e.into_inner());
            g.result = Some(out);
            g.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    });
    let pool = blocking_pool();
    let (lock, cvar) = &*pool.queue;
    {
        let mut g = lock.lock().unwrap_or_else(|e| e.into_inner());
        g.push_back(job);
        cvar.notify_one();
    }
    BlockingJoinFuture { state }
}

// ---------------------------------------------------------------------------
// Background async task executor (`spawn`) & standalone `block_on`
// ---------------------------------------------------------------------------

struct BgQueue {
    new_tasks: Vec<(u64, BoxFuture<'static, ()>)>,
    ready_ids: VecDeque<u64>,
}

struct BgExecutor {
    shards: Vec<Arc<(Mutex<BgQueue>, Condvar)>>,
    next_id: AtomicU64,
}

struct BgWaker {
    id: u64,
    queued: AtomicBool,
    queue: Arc<(Mutex<BgQueue>, Condvar)>,
}

impl Wake for BgWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !self.queued.swap(true, Ordering::AcqRel) {
            let (lock, cvar) = &*self.queue;
            let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
            q.ready_ids.push_back(self.id);
            cvar.notify_one();
        }
    }
}

fn bg_executor() -> &'static BgExecutor {
    static EXEC: OnceLock<BgExecutor> = OnceLock::new();
    EXEC.get_or_init(|| {
        let shard_count = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2)
            .clamp(2, 8);
        let mut shards = Vec::with_capacity(shard_count);
        for i in 0..shard_count {
            let queue = Arc::new((
                Mutex::new(BgQueue {
                    new_tasks: Vec::new(),
                    ready_ids: VecDeque::new(),
                }),
                Condvar::new(),
            ));
            let q = Arc::clone(&queue);
            let _ = thread::Builder::new()
                .name(format!("ferro-async-bg-{i}"))
                .spawn(move || bg_executor_loop(q));
            shards.push(queue);
        }
        BgExecutor {
            shards,
            next_id: AtomicU64::new(1),
        }
    })
}

fn bg_executor_loop(queue: Arc<(Mutex<BgQueue>, Condvar)>) {
    let mut tasks: HashMap<u64, (BoxFuture<'static, ()>, Arc<BgWaker>)> = HashMap::new();
    let (lock, cvar) = &*queue;
    let mut ready_batch = Vec::with_capacity(64);
    let mut new_batch = Vec::with_capacity(32);

    loop {
        {
            let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
            while q.new_tasks.is_empty() && q.ready_ids.is_empty() {
                q = cvar.wait(q).unwrap_or_else(|e| e.into_inner());
            }
            new_batch.append(&mut q.new_tasks);
            while let Some(id) = q.ready_ids.pop_front() {
                ready_batch.push(id);
            }
        }

        for (id, fut) in new_batch.drain(..) {
            let waker_arc = Arc::new(BgWaker {
                id,
                queued: AtomicBool::new(true),
                queue: Arc::clone(&queue),
            });
            tasks.insert(id, (fut, waker_arc));
            ready_batch.push(id);
        }

        for id in ready_batch.drain(..) {
            let Some((mut fut, waker_arc)) = tasks.remove(&id) else {
                continue;
            };
            waker_arc.queued.store(false, Ordering::Release);
            let waker = Waker::from(Arc::clone(&waker_arc));
            let mut cx = Context::from_waker(&waker);
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                fut.as_mut().poll(&mut cx)
            }));
            if let Ok(Poll::Pending) = res {
                tasks.insert(id, (fut, waker_arc));
            }
        }
    }
}

/// Spawns a detached background future onto `ferro-http`'s lazily-started sharded non-blocking executor.
pub fn spawn<F>(future: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let exec = bg_executor();
    let id = exec.next_id.fetch_add(1, Ordering::Relaxed);
    let shard = &exec.shards[(id as usize) % exec.shards.len()];
    let (lock, cvar) = &**shard;
    let mut q = lock.lock().unwrap_or_else(|e| e.into_inner());
    q.new_tasks.push((id, Box::pin(future)));
    cvar.notify_one();
}

/// Drives a future to completion on the current thread (useful for standalone CLI/client code & tests).
pub fn block_on<F: Future>(future: F) -> F::Output {
    struct ThreadWaker {
        thread: thread::Thread,
    }
    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.thread.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.thread.unpark();
        }
    }

    let waker = Waker::from(Arc::new(ThreadWaker {
        thread: thread::current(),
    }));
    let mut cx = Context::from_waker(&waker);
    let mut fut = Box::pin(future);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => thread::park(),
        }
    }
}
