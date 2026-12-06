use std::time::Instant;

use crate::runtime::slab::ConnToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimerKind {
    Idle = 0,
    Headers = 1,
    BodyOrWrite = 2,
    LingeringClose = 3,
    WebSocket = 4,
}

const QUEUE_COUNT: usize = 5;

#[derive(Clone, Copy)]
struct TimerNode {
    token: ConnToken,
    deadline: Instant,
    queue: Option<TimerKind>,
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Default, Clone, Copy)]
struct Queue {
    head: Option<usize>,
    tail: Option<usize>,
}

/// Four monotonic O(1) FIFO timer queues indexed by slab slot index (zero heap nodes, zero raw pointers).
pub struct TimerWheels {
    queues: [Queue; QUEUE_COUNT],
    nodes: Vec<TimerNode>,
}

impl TimerWheels {
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            queues: [Queue::default(); QUEUE_COUNT],
            nodes: Vec::with_capacity(cap),
        }
    }

    pub fn schedule(&mut self, token: ConnToken, kind: TimerKind, deadline: Instant) {
        let idx = token.index();
        if idx >= self.nodes.len() {
            self.nodes.resize(
                idx + 1,
                TimerNode {
                    token: ConnToken::new(0, 0),
                    deadline,
                    queue: None,
                    prev: None,
                    next: None,
                },
            );
        } else {
            let cur = &self.nodes[idx];
            if cur.queue == Some(kind) && cur.token == token && cur.deadline == deadline {
                return;
            }
        }
        self.cancel(idx);

        let q = kind as usize;
        let old_tail = self.queues[q].tail;
        self.nodes[idx] = TimerNode {
            token,
            deadline,
            queue: Some(kind),
            prev: old_tail,
            next: None,
        };
        if let Some(t) = old_tail {
            self.nodes[t].next = Some(idx);
        } else {
            self.queues[q].head = Some(idx);
        }
        self.queues[q].tail = Some(idx);
    }

    pub fn cancel(&mut self, slot_idx: usize) {
        let Some(node) = self.nodes.get(slot_idx).copied() else {
            return;
        };
        let Some(kind) = node.queue else {
            return;
        };
        let q = kind as usize;
        if let Some(prev) = node.prev {
            self.nodes[prev].next = node.next;
        } else {
            self.queues[q].head = node.next;
        }
        if let Some(next) = node.next {
            self.nodes[next].prev = node.prev;
        } else {
            self.queues[q].tail = node.prev;
        }
        self.nodes[slot_idx].queue = None;
        self.nodes[slot_idx].prev = None;
        self.nodes[slot_idx].next = None;
    }

    pub fn next_wait_ms(&self, now: Instant) -> Option<i64> {
        let mut best: Option<i64> = None;
        for q in &self.queues {
            let Some(head) = q.head else {
                continue;
            };
            let dl = self.nodes[head].deadline;
            let ms = if dl <= now {
                0
            } else {
                // Round up to at least 1ms so we don't busy-spin on sub-millisecond remainders.
                let dur = dl.duration_since(now);
                (dur.as_millis() as i64).max(1)
            };
            best = Some(match best {
                Some(cur) => cur.min(ms),
                None => ms,
            });
        }
        best
    }

    pub fn drain_expired(&mut self, now: Instant, out: &mut Vec<ConnToken>) {
        out.clear();
        for q_idx in 0..QUEUE_COUNT {
            while let Some(head) = self.queues[q_idx].head {
                if self.nodes[head].deadline > now {
                    break;
                }
                let token = self.nodes[head].token;
                self.cancel(head);
                out.push(token);
            }
        }
    }

    pub fn drain_idle(&mut self, out: &mut Vec<ConnToken>) {
        out.clear();
        let q_idx = TimerKind::Idle as usize;
        while let Some(head) = self.queues[q_idx].head {
            let token = self.nodes[head].token;
            self.cancel(head);
            out.push(token);
        }
    }
}
