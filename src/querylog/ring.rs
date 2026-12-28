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

    pub(super) fn append(&self, events: impl ExactSizeIterator<Item = Arc<QueryLogEvent>>) {
        if self.capacity == 0 || events.len() == 0 {
            return;
        }
        if let Ok(mut buf) = self.buf.lock() {
            for ev in events {
                if buf.len() >= self.capacity {
                    buf.pop_front();
                }
                buf.push_back(ev);
            }
        }
        let _ = self.changed.send(());
    }

    pub(super) fn subscribe(&self) -> tokio::sync::watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// Sequence numbers are contiguous in append order. Reset on a missing or expired cursor.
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
        let newest = buf.back().map(|ev| ev.seq);
        let offset = newest
            .zip(*cursor)
            .map(|(last, id)| last.wrapping_sub(id))
            .filter(|&distance| distance < size as u64)
            .map(|distance| distance as usize);
        let count = offset.unwrap_or(size);
        *cursor = newest;
        let rows = buf.range(buf.len() - count..).cloned().collect();
        (offset.is_none(), size, rows)
    }
}
