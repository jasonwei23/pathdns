//! Query log background worker.
//!
//! Drains the per-shard mpsc channels into the in-memory ring and updates
//! counters. QPS history is sampled once per second by a separate lightweight
//! task. There is no on-disk query-log writer.

use super::{QpsRing, QueryLogCounters, QueryLogEvent};
use crate::querylog::ring::{EventRing, StatsRing};
use std::future::poll_fn;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::Poll;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch};
use tokio::time::{interval, Duration, MissedTickBehavior};

const BATCH_SIZE: usize = 256;

// ── QPS sampler ───────────────────────────────────────────────────────────────

pub async fn run_qps_sampler(
    qps_ring: Arc<QpsRing>,
    stats_ring: Arc<StatsRing>,
    counters: Arc<QueryLogCounters>,
    mut shutdown: watch::Receiver<bool>,
) {
    use super::ring::{StatsSample, STATS_SAMPLE_SECS};
    let mut ticker = interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    ticker.tick().await;

    macro_rules! load {
        ($field:ident) => {
            counters.$field.load(Ordering::Relaxed)
        };
    }
    // Capture initial absolute values; deltas are computed each tick.
    let mut prev_queries = counters.queries_total();
    let mut prev_cache = load!(cache_hits);
    let mut prev_up_ok = load!(upstream_ok);
    let mut prev_up_err = load!(upstream_err);
    let mut prev_filtered = load!(filtered);

    // The QPS ring keeps per-second detail, but the stats ring stores one
    // sample per `STATS_SAMPLE_SECS` seconds — accumulate the per-second deltas
    // here and push a folded sample when the interval elapses.
    let mut stats_acc = StatsSample::default();
    let mut ticks_this_sample = 0usize;

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();

                let cur_queries  = counters.queries_total();
                let cur_cache    = load!(cache_hits);
                let cur_up_ok    = load!(upstream_ok);
                let cur_up_err   = load!(upstream_err);
                let cur_filtered = load!(filtered);

                let snap = StatsSample {
                    unix_secs:      now_secs,
                    queries:        cur_queries .saturating_sub(prev_queries),
                    cache_hits:     cur_cache   .saturating_sub(prev_cache),
                    upstream_ok:    cur_up_ok   .saturating_sub(prev_up_ok),
                    upstream_err:   cur_up_err  .saturating_sub(prev_up_err),
                    filtered:       cur_filtered.saturating_sub(prev_filtered),
                };
                qps_ring.push(snap.queries);

                // Fold this second's deltas into the current stats sample; push
                // it to the ring once STATS_SAMPLE_SECS seconds have elapsed.
                stats_acc.queries += snap.queries;
                stats_acc.cache_hits += snap.cache_hits;
                stats_acc.upstream_ok += snap.upstream_ok;
                stats_acc.upstream_err += snap.upstream_err;
                stats_acc.filtered += snap.filtered;
                ticks_this_sample += 1;
                if ticks_this_sample >= STATS_SAMPLE_SECS {
                    stats_acc.unix_secs = now_secs;
                    stats_ring.push(stats_acc);
                    stats_acc = StatsSample::default();
                    ticks_this_sample = 0;
                }

                // Publish the last second's peak receive-buffer occupancy and reset
                // the accumulator so the next window starts fresh (gauge, not counter).
                let rmem_peak = counters.udp_rmem_pct_acc.swap(0, Ordering::Relaxed);
                counters.udp_rmem_pct.store(rmem_peak, Ordering::Relaxed);
                // Same for the peak kernel→userspace receive latency.
                let lat_peak = counters.udp_recv_lat_us_acc.swap(0, Ordering::Relaxed);
                counters.udp_recv_lat_us.store(lat_peak, Ordering::Relaxed);

                prev_queries  = cur_queries;
                prev_cache    = cur_cache;
                prev_up_ok    = cur_up_ok;
                prev_up_err   = cur_up_err;
                prev_filtered = cur_filtered;
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() { return; }
            }
        }
    }
}

// ── Main worker loop ──────────────────────────────────────────────────────────

/// Await the next event from any shard, then opportunistically drain more (up to
/// `BATCH_SIZE`) from every shard without awaiting. `start` rotates which shard
/// is polled first so no shard is starved. Returns `None` only when every shard
/// is closed and empty (all senders dropped).
async fn recv_batch(
    rxs: &mut [mpsc::Receiver<QueryLogEvent>],
    start: &mut usize,
) -> Option<Vec<QueryLogEvent>> {
    let n = rxs.len();
    let first = poll_fn(|cx| {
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
    .await?;

    let mut batch = Vec::with_capacity(BATCH_SIZE);
    batch.push(first);
    drain_available(rxs, start, &mut batch);
    Some(batch)
}

/// Non-awaiting drain of whatever is currently buffered across all shards,
/// appending to `batch` up to `BATCH_SIZE`.
fn drain_available(
    rxs: &mut [mpsc::Receiver<QueryLogEvent>],
    start: &mut usize,
    batch: &mut Vec<QueryLogEvent>,
) {
    let n = rxs.len();
    while batch.len() < BATCH_SIZE {
        let mut progressed = false;
        for k in 0..n {
            let idx = (*start + k) % n;
            if let Ok(ev) = rxs[idx].try_recv() {
                batch.push(ev);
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

    loop {
        tokio::select! {
            batch = recv_batch(&mut rxs, &mut start_shard) => {
                match batch {
                    Some(batch) => process_batch(batch, &ring, &counters),
                    // Every shard closed (all senders dropped): nothing more can arrive.
                    None => return,
                }
            }
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    // Drain all remaining events across every shard before returning.
                    loop {
                        let mut batch = Vec::with_capacity(BATCH_SIZE);
                        drain_available(&mut rxs, &mut start_shard, &mut batch);
                        if batch.is_empty() {
                            break;
                        }
                        process_batch(batch, &ring, &counters);
                    }
                    return;
                }
            }
        }
    }
}

fn process_batch(batch: Vec<QueryLogEvent>, ring: &EventRing, counters: &QueryLogCounters) {
    counters
        .events_processed
        .fetch_add(batch.len() as u64, Ordering::Relaxed);

    // Wrap each event in Arc, then push the whole batch to the ring under a
    // single lock acquisition (see `EventRing::push_batch`).
    let arc_batch: Vec<Arc<QueryLogEvent>> = batch.into_iter().map(Arc::new).collect();
    if ring.enabled() {
        let evicted = ring.push_batch(&arc_batch);
        if evicted > 0 {
            counters
                .ring_evictions
                .fetch_add(evicted, Ordering::Relaxed);
        }
    }
}

// ── Timestamp formatting (also used by api.rs) ────────────────────────────────

/// Convert Unix microseconds to an RFC3339 timestamp string (UTC, µs precision).
pub fn micros_to_rfc3339(micros: u64) -> String {
    let secs = micros / 1_000_000;
    let frac = micros % 1_000_000;
    let days = secs / 86400;
    let time_of_day = secs % 86400;
    let h = time_of_day / 3600;
    let m = (time_of_day % 3600) / 60;
    let s = time_of_day % 60;
    let (year, month, day) = days_to_ymd(days);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}.{frac:06}Z")
}

fn days_to_ymd(mut days: u64) -> (u32, u32, u32) {
    days += 719468;
    let era = days / 146097;
    let doe = days % 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as u32, m as u32, d as u32)
}
