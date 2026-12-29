//! Bounded history. Readers retain immutable batches, never the ring lock.
use super::QueryLogEvent;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

type Chunk = Arc<[QueryLogEvent]>;

pub struct EventRing {
    chunks: Mutex<VecDeque<Chunk>>,
    pub(super) capacity: usize,
    changed: tokio::sync::watch::Sender<u64>,
}

impl EventRing {
    pub fn new(capacity: usize) -> Self {
        Self {
            chunks: Mutex::default(),
            capacity,
            changed: tokio::sync::watch::Sender::new(0),
        }
    }

    pub(super) fn append(&self, batch: &mut Vec<QueryLogEvent>) {
        let Some(last) = batch.last() else { return };
        let newest = last.seq;
        if self.capacity == 0 {
            batch.clear();
            return;
        }
        let chunk: Chunk = batch.drain(..).collect();
        if let Ok(mut chunks) = self.chunks.lock() {
            // Only the oldest chunk may straddle the visible window.
            while chunks
                .front()
                .is_some_and(|c| newest.wrapping_sub(c[c.len() - 1].seq) >= self.capacity as u64)
            {
                chunks.pop_front();
            }
            chunks.push_back(chunk);
        }
        let _ = self.changed.send(newest);
    }

    pub(super) fn subscribe(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// Retain only chunks overlapping the requested suffix, including a partial first chunk.
    pub(super) fn changes(
        &self,
        cursor: &mut Option<u64>,
        limit: usize,
    ) -> (bool, usize, Vec<Chunk>, usize) {
        let Ok(chunks) = self.chunks.lock() else {
            *cursor = None;
            return (true, 0, Vec::new(), 0);
        };
        let newest = chunks.back().and_then(|c| c.last()).map(|ev| ev.seq);
        let size = newest.zip(chunks.front()).map_or(0, |(last, first)| {
            (last.wrapping_sub(first[0].seq) as usize + 1)
                .min(limit)
                .min(self.capacity)
        });
        let offset = newest
            .zip(*cursor)
            .map(|(last, id)| last.wrapping_sub(id))
            .filter(|&distance| distance < size as u64)
            .map(|distance| distance as usize);
        let count = offset.unwrap_or(size);
        *cursor = newest;
        let mut start = chunks.len();
        let mut total = 0;
        while total < count {
            start -= 1;
            total += chunks[start].len();
        }
        (
            offset.is_none(),
            size,
            chunks.range(start..).cloned().collect(),
            total - count,
        )
    }
}
