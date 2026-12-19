//! In-memory ring buffer for the query log.

use super::QueryLogEvent;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

// ── Event ring ───────────────────────────────────────────────────────────────

/// Fixed-capacity FIFO of recent query events.
/// Push drops the oldest entry when full.
pub struct EventRing {
    buf: Mutex<VecDeque<Arc<QueryLogEvent>>>,
    capacity: usize,
    // Coalesce bursts without queuing copies of events for slow readers.
    changed: tokio::sync::watch::Sender<()>,
}

impl EventRing {
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: Mutex::new(VecDeque::with_capacity(capacity.min(4096))),
            capacity,
            changed: tokio::sync::watch::Sender::new(()),
        }
    }

    /// Append a batch of events under **one** lock acquisition, evicting the
    /// oldest entries once at capacity. Returns the number evicted.
    pub fn push_batch(&self, events: &[Arc<QueryLogEvent>]) -> u64 {
        self.append(events.iter().cloned())
    }

    pub(super) fn append(&self, events: impl ExactSizeIterator<Item = Arc<QueryLogEvent>>) -> u64 {
        if self.capacity == 0 || events.len() == 0 {
            return 0;
        }
        let mut evicted = 0u64;
        if let Ok(mut buf) = self.buf.lock() {
            for ev in events {
                if buf.len() >= self.capacity {
                    buf.pop_front();
                    evicted += 1;
                }
                buf.push_back(ev);
            }
        }
        let _ = self.changed.send(());
        evicted
    }

    pub(super) fn subscribe(&self) -> tokio::sync::watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// Return new arrivals oldest first. Shards assign sequence IDs before
    /// enqueueing, so use equality to locate the cursor, never an ID range.
    /// A missing cursor means first connect, clear or eviction: replace the window.
    pub(super) fn changes(
        &self,
        cursor: &mut Option<u64>,
        limit: usize,
    ) -> (bool, usize, Vec<Arc<QueryLogEvent>>) {
        let Ok(buf) = self.buf.lock() else {
            *cursor = None;
            return (true, 0, Vec::new());
        };
        let size = buf.len().min(limit);
        let offset = cursor.and_then(|id| buf.iter().rev().take(size).position(|ev| ev.seq == id));
        let count = offset.unwrap_or(size);
        *cursor = buf.back().map(|ev| ev.seq);
        let rows = buf.range(buf.len() - count..).cloned().collect();
        (offset.is_none(), size, rows)
    }

    /// Return up to `limit` events, optionally bounded by `before_seq`/`after_seq`
    /// (newest-first), and optionally filtered by a qname substring.
    pub fn query(
        &self,
        before_seq: Option<u64>,
        after_seq: Option<u64>,
        limit: usize,
        filter: Option<&str>,
    ) -> Vec<Arc<QueryLogEvent>> {
        let Ok(buf) = self.buf.lock() else {
            return vec![];
        };
        let limit = limit.clamp(1, 1000);
        buf.iter()
            .rev()
            .filter(|ev| {
                if let Some(seq) = before_seq {
                    if ev.seq >= seq {
                        return false;
                    }
                }
                if let Some(seq) = after_seq {
                    if ev.seq <= seq {
                        return false;
                    }
                }
                if let Some(f) = filter {
                    if !f.is_empty() && !ev.qname.contains(f) {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .cloned()
            .collect()
    }

    /// Clear all events from the ring.
    pub fn clear(&self) {
        if let Ok(mut buf) = self.buf.lock() {
            buf.clear();
        }
        let _ = self.changed.send(());
    }

    pub fn len(&self) -> usize {
        self.buf.lock().map(|b| b.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn enabled(&self) -> bool {
        self.capacity > 0
    }
}
