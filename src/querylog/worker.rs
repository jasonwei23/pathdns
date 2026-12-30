//! Query log background worker.
//!
//! Merges producer shards using Tokio's native `poll_recv_many` batch receive,
//! assigns sequence IDs in ring order, and yields cooperatively under sustained
//! load so DNS tasks on the shared runtime are not starved.

use super::{QueryLogCounters, QueryLogEvent, QueryLogItem, ShardRx};
use crate::querylog::ring::EventRing;
use std::future::poll_fn;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::sync::watch;
use tokio::time::{interval, Duration, MissedTickBehavior};

const BATCH_SIZE: usize = 256;
/// Max channel items pulled in one `poll_recv_many` call. Caps how many
/// multi-event UDP `Batch` items can be pulled in a single wakeup while still
/// amortizing single-event (`One`) workloads.
const MAX_RECV_MANY_ITEMS: usize = 16;

// ── Stats sampler ─────────────────────────────────────────────────────────────

/// Publish the last completed second's QPS.
pub async fn run_stats_sampler(
    counters: Arc<QueryLogCounters>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ticker = interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    ticker.tick().await;
    let mut prev_queries = counters.queries_total.load(Ordering::Relaxed);

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let cur_queries = counters.queries_total.load(Ordering::Relaxed);
                counters
                    .qps_now
                    .store(cur_queries.saturating_sub(prev_queries), Ordering::Relaxed);
                prev_queries = cur_queries;
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() { return; }
            }
        }
    }
}

// ── Main worker loop ──────────────────────────────────────────────────────────

impl ShardRx {
    fn poll_batch(
        &mut self,
        cx: &mut Context<'_>,
        batch: &mut Vec<QueryLogEvent>,
        next: &mut u64,
    ) -> Poll<()> {
        if self.pending.is_empty() {
            let count = std::task::ready!(self.rx.poll_recv_many(
                cx,
                &mut self.pending,
                MAX_RECV_MANY_ITEMS
            ));
            if count == 0 {
                return Poll::Ready(());
            }
            self.pending.reverse();
        }
        let before = batch.len();
        let mut stamp = |mut event: QueryLogEvent| {
            event.seq = *next;
            *next = next.wrapping_add(1);
            event
        };
        while batch.len() < BATCH_SIZE {
            match self.pending.pop() {
                None => break,
                Some(QueryLogItem::One(ev)) => batch.push(stamp(ev)),
                Some(QueryLogItem::Batch(mut events)) => {
                    let n = events.len().min(BATCH_SIZE - batch.len());
                    batch.extend(events.drain(..n).map(&mut stamp));
                    if events.is_empty() {
                        self.backlog.recycle(events);
                    } else {
                        self.pending.push(QueryLogItem::Batch(events));
                    }
                }
            }
        }
        self.backlog
            .queued
            .fetch_sub(batch.len() - before, Ordering::Relaxed);
        Poll::Ready(())
    }
}

pub async fn run(mut rxs: Vec<ShardRx>, ring: Arc<EventRing>, mut shutdown: watch::Receiver<bool>) {
    let mut start = 0;
    let mut next = 0;
    let mut batch = Vec::with_capacity(BATCH_SIZE);
    // Each poll publishes at most one window. On a full window reschedule
    // immediately: buffered tails may have no further channel wakeup.
    let mut drain = |rxs: &mut [ShardRx], cx: &mut Context<'_>| loop {
        let before = batch.len();
        let mut pending = false;
        for _ in 0..rxs.len() {
            let idx = start;
            start = (start + 1) % rxs.len();
            pending |= rxs[idx].poll_batch(cx, &mut batch, &mut next).is_pending();
            if batch.len() == BATCH_SIZE {
                ring.append(&mut batch);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        if before == batch.len() {
            ring.append(&mut batch);
            return if pending {
                Poll::Pending
            } else {
                Poll::Ready(())
            };
        }
    };
    tokio::select! {
        _ = poll_fn(|cx| drain(&mut rxs,cx)) => return,
        _ = shutdown.wait_for(|stop| *stop) => {}
    }
    // Reject new submissions while draining already accepted records.
    for shard in &mut rxs {
        shard.rx.close();
    }
    poll_fn(|cx| drain(&mut rxs, cx)).await;
}
