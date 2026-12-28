//! Query log background worker.
//!
//! Drains the per-shard mpsc channels into the in-memory ring and updates
//! counters. A lightweight one-second task publishes current QPS and UDP peak
//! gauges; there is no on-disk query-log writer or historical stats ring.

use super::{QueryLogCounters, QueryLogEvent};
use crate::querylog::ring::EventRing;
use std::future::poll_fn;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::Poll;
use tokio::sync::{mpsc, watch};
use tokio::time::{interval, Duration, MissedTickBehavior};

const BATCH_SIZE: usize = 256;

// ── Stats sampler ─────────────────────────────────────────────────────────────

/// Publish the last completed second's QPS and reset the UDP peak gauges.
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

                // Publish the last second's peak receive-buffer occupancy and reset
                // the accumulator so the next window starts fresh (gauge, not counter).
                let rmem_peak = counters.udp_rmem_pct_acc.swap(0, Ordering::Relaxed);
                counters.udp_rmem_pct.store(rmem_peak, Ordering::Relaxed);
                // Same for the peak kernel→userspace receive latency.
                let lat_peak = counters.udp_recv_lat_us_acc.swap(0, Ordering::Relaxed);
                counters.udp_recv_lat_us.store(lat_peak, Ordering::Relaxed);
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() { return; }
            }
        }
    }
}

// ── Main worker loop ──────────────────────────────────────────────────────────

/// Start each batch at the next ready shard, rotating for fairness.
async fn recv_first(
    rxs: &mut [mpsc::Receiver<QueryLogEvent>],
    start: &mut usize,
) -> Option<QueryLogEvent> {
    let n = rxs.len();
    poll_fn(|cx| {
        let mut any_open = false;
        for k in 0..n {
            let idx = (*start + k) % n;
            match rxs[idx].poll_recv(cx) {
                Poll::Ready(Some(ev)) => {
                    *start = (idx + 1) % n;
                    return Poll::Ready(Some(ev));
                }
                Poll::Ready(None) => {}           // this shard is closed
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

/// Non-awaiting drain of whatever is currently buffered across all shards,
/// appending to `batch` up to `BATCH_SIZE`.
fn drain_available(
    rxs: &mut [mpsc::Receiver<QueryLogEvent>],
    start: &mut usize,
    batch: &mut Vec<Arc<QueryLogEvent>>,
) {
    let n = rxs.len();
    while batch.len() < BATCH_SIZE {
        let mut progressed = false;
        for k in 0..n {
            let idx = (*start + k) % n;
            if let Ok(ev) = rxs[idx].try_recv() {
                batch.push(Arc::new(ev));
                progressed = true;
                if batch.len() >= BATCH_SIZE {
                    return;
                }
            }
        }
        if !progressed {
            break;
        }
    }
}

pub async fn run(
    mut rxs: Vec<mpsc::Receiver<QueryLogEvent>>,
    ring: Arc<EventRing>,
    counters: Arc<QueryLogCounters>,
    mut shutdown: watch::Receiver<bool>,
) {
    // Rotates which shard is polled first each wakeup so no shard is starved.
    let mut start_shard = 0usize;

    let mut batch = Vec::with_capacity(BATCH_SIZE);
    let mut stopping = false;
    loop {
        if !stopping {
            tokio::select! {
                first = recv_first(&mut rxs, &mut start_shard) => {
                    let Some(event) = first else { return };
                    batch.push(Arc::new(event));
                }
                changed = shutdown.changed() => {
                    stopping = changed.is_err() || *shutdown.borrow();
                    continue;
                }
            }
        }
        drain_available(&mut rxs, &mut start_shard, &mut batch);
        if batch.is_empty() {
            return;
        }
        counters
            .events_processed
            .fetch_add(batch.len() as u64, Ordering::Relaxed);
        let evicted = ring.append(batch.drain(..));
        if evicted > 0 {
            counters
                .ring_evictions
                .fetch_add(evicted, Ordering::Relaxed);
        }
    }
}
