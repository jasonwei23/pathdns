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
use std::task::{Context, Poll, Waker};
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
    let mut prev_queries = counters.queries_total();

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let cur_queries = counters.queries_total();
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

fn consume_raw(
    shard: &ShardRx,
    raw: &mut Vec<QueryLogItem>,
    batch: &mut Vec<Arc<QueryLogEvent>>,
    stamp: &mut impl FnMut(QueryLogEvent) -> Arc<QueryLogEvent>,
) {
    let mut events = 0usize;
    for item in raw.drain(..) {
        match item {
            QueryLogItem::One(ev) => {
                events += 1;
                batch.push(stamp(ev));
            }
            QueryLogItem::Batch(evs) => {
                events += evs.len();
                batch.extend(evs.into_iter().map(&mut *stamp));
            }
        }
    }
    if events > 0 {
        shard.queued.fetch_sub(events, Ordering::Relaxed);
    }
}

/// Wait for the first ready shard using native `poll_recv_many`, rotating the
/// starting shard on each wakeup for fairness. Returns the shard index whose
/// items were appended to `raw`.
async fn recv_first_many(
    shards: &mut [ShardRx],
    start: &mut usize,
    raw: &mut Vec<QueryLogItem>,
) -> Option<usize> {
    let n = shards.len();
    let limit = (BATCH_SIZE / n).clamp(1, MAX_RECV_MANY_ITEMS);
    poll_fn(|cx| {
        let mut any_open = false;
        for k in 0..n {
            let idx = (*start + k) % n;
            match shards[idx].rx.poll_recv_many(cx, raw, limit) {
                Poll::Ready(count) if count > 0 => {
                    *start = (idx + 1) % n;
                    return Poll::Ready(Some(idx));
                }
                Poll::Ready(_) => {}              // this shard is closed
                Poll::Pending => any_open = true, // still has live senders
            }
        }
        if any_open {
            Poll::Pending
        } else {
            Poll::Ready(None)
        }
    })
    .await
}

/// Non-blocking batch drain across all shards using `poll_recv_many`, rotating
/// across shards for fairness up to `BATCH_SIZE` events.
fn drain_available_many(
    shards: &mut [ShardRx],
    start: &mut usize,
    raw: &mut Vec<QueryLogItem>,
    batch: &mut Vec<Arc<QueryLogEvent>>,
    stamp: &mut impl FnMut(QueryLogEvent) -> Arc<QueryLogEvent>,
) {
    let n = shards.len();
    let mut noop_cx = Context::from_waker(Waker::noop());
    while batch.len() < BATCH_SIZE {
        let mut progressed = false;
        for k in 0..n {
            let remaining = BATCH_SIZE.saturating_sub(batch.len());
            if remaining == 0 {
                return;
            }
            let idx = (*start + k) % n;
            let limit = (remaining / n).clamp(1, MAX_RECV_MANY_ITEMS);
            if let Poll::Ready(count) = shards[idx].rx.poll_recv_many(&mut noop_cx, raw, limit) {
                if count > 0 {
                    consume_raw(&shards[idx], raw, batch, stamp);
                    progressed = true;
                }
            }
        }
        if !progressed {
            break;
        }
    }
}

pub async fn run(mut rxs: Vec<ShardRx>, ring: Arc<EventRing>, mut shutdown: watch::Receiver<bool>) {
    // Rotates which shard is polled first each wakeup so no shard is starved.
    let mut start_shard = 0usize;

    // The single consumer assigns IDs in ring order, after merging shards.
    let mut next = 0u64;
    let mut stamp = |mut event: QueryLogEvent| {
        event.seq = next;
        next = next.wrapping_add(1);
        Arc::new(event)
    };
    let mut raw = Vec::with_capacity(MAX_RECV_MANY_ITEMS);
    let mut batch = Vec::with_capacity(BATCH_SIZE);
    let mut stopping = false;
    loop {
        if !stopping {
            tokio::select! {
                first = recv_first_many(&mut rxs, &mut start_shard, &mut raw) => {
                    let Some(idx) = first else { return };
                    consume_raw(&rxs[idx], &mut raw, &mut batch, &mut stamp);
                }
                changed = shutdown.changed() => {
                    stopping = changed.is_err() || *shutdown.borrow();
                    continue;
                }
            }
        }
        drain_available_many(&mut rxs, &mut start_shard, &mut raw, &mut batch, &mut stamp);
        if batch.is_empty() {
            return;
        }
        let appended = batch.len();
        ring.append(batch.drain(..));
        // Under sustained overload `poll_recv_many` stays continuously ready;
        // yield after a full batch so DNS listener tasks keep getting scheduled.
        if !stopping && appended >= BATCH_SIZE {
            tokio::task::yield_now().await;
        }
    }
}
