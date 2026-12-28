//! Native query log subsystem.
//!
//! Hot-path counters use relaxed atomics and detailed events are opt-in.
//! Detailed per-query events are opt-in: when the in-memory ring is disabled,
//! no event channel or worker is created.
//!
//! Architecture:
//!   Hot path → `try_emit()` → per-shard bounded mpsc channel (non-blocking `try_send`)
//!   Worker task ← channels → in-memory ring buffer
//!   HTTP API reads the ring buffer under a short RwLock
//!
//! The event channel is *sharded* — one bounded mpsc per shard, and each
//! producer thread sends only to its own shard (assigned once via a thread-local).
//! A single-shared `mpsc::Sender` serialises every logging worker thread on one
//! atomic permit counter; at high QPS that contention showed up as a measurable
//! throughput tax. Sharding gives each thread its own channel head, so producers
//! never contend. The consumer stays a single worker task that drains all shards
//! into the in-memory ring.

pub mod api;
pub mod ring;
pub mod worker;

use std::cell::Cell;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

/// Hands out a stable, process-wide-monotonic id to each thread the first time
/// it logs an event; `id % shards` is the thread's channel shard. With
/// `shards == worker-threads` the runtime's worker threads land on distinct
/// shards, so producers never share a channel head.
static SHARD_COUNTER: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static SHARD_ID: Cell<usize> = Cell::new(SHARD_COUNTER.fetch_add(1, Ordering::Relaxed));
}

#[inline]
pub(crate) fn thread_shard(shards: usize) -> usize {
    SHARD_ID.with(|s| s.get()) % shards
}

pub use ring::EventRing;

// ── Event ────────────────────────────────────────────────────────────────────

/// One completed DNS query, ready for the log worker.
/// All expensive formatting (timestamps, IP→string) is deferred to the worker.
#[derive(serde::Serialize)]
pub struct QueryLogEvent {
    pub seq: u64,
    /// Microseconds since Unix epoch.
    pub unix_micros: u64,
    pub client: IpAddr,
    pub client_port: u16,
    pub qname: Arc<str>,
    pub qtype: u16,
    pub rcode: u8,
    pub elapsed_us: u64,
    pub response_bytes: u32,
    pub source: &'static str, // "cache"|"upstream"|"singleflight"|"filtered"|"forwarded"
    /// Upstream configured on the matched rule.
    pub upstream: Option<Arc<str>>,
}

/// Return current Unix time as microseconds since epoch — cheap, no alloc.
#[inline]
pub fn unix_micros_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64
}

// ── Counters ─────────────────────────────────────────────────────────────────

/// One counter slot on its own cache line, so incrementing one shard never
/// invalidates another shard's line (128-byte alignment also covers aarch64's
/// larger prefetch stride).
#[repr(align(128))]
#[derive(Debug)]
struct PaddedU64(AtomicU64);

/// A per-thread-sharded `u64` counter for per-query stats.
///
/// The single-global-atomic counters below are fine for anything incremented
/// off the hot path, but per-query counters are `fetch_add`-ed by every
/// SO_REUSEPORT shard on every packet. As one shared, densely-packed cache line
/// that turns into cross-core ping-pong (and false sharing between adjacent
/// counters), which caps throughput on many-core boxes.
///
/// Each writer instead bumps its own line, keyed by the same per-thread
/// [`thread_shard`] id used for the event channels, so with
/// `shards == worker-threads` the runtime's workers land on distinct slots and
/// never contend. Reads (the 1 Hz sampler and on-demand API) sum the
/// slots — a cost paid far off the hot path.
///
/// The method signatures mirror [`AtomicU64`] (`fetch_add`/`load` taking an
/// `Ordering`) so existing call sites are unchanged; the ordering argument is
/// accepted and ignored — every access is `Relaxed`, matching the rest of these
/// counters.
#[derive(Debug)]
pub struct ShardedCounter {
    slots: Box<[PaddedU64]>,
}

impl ShardedCounter {
    pub(crate) fn new(shards: usize) -> Self {
        let n = shards.max(1);
        let slots = (0..n).map(|_| PaddedU64(AtomicU64::new(0))).collect();
        Self { slots }
    }

    /// Add to the calling thread's shard. Returns that shard's previous value
    /// (like [`AtomicU64::fetch_add`]); no caller relies on the global total
    /// here, and reads go through [`Self::load`].
    #[inline]
    pub fn fetch_add(&self, val: u64, _order: Ordering) -> u64 {
        self.slots[thread_shard(self.slots.len())]
            .0
            .fetch_add(val, Ordering::Relaxed)
    }

    /// Sum across all shards. The `Ordering` argument mirrors [`AtomicU64::load`]
    /// and is ignored (relaxed): the per-shard reads are not a single atomic
    /// snapshot, which is irrelevant for these monotonically-growing stats.
    #[inline]
    pub fn load(&self, _order: Ordering) -> u64 {
        self.slots.iter().map(|s| s.0.load(Ordering::Relaxed)).sum()
    }
}

/// Hot-path counters — always incremented, never blocked.
pub struct QueryLogCounters {
    /// Per-query counters, sharded per worker thread to avoid cross-core
    /// contention — see [`ShardedCounter`].
    pub queries_udp: ShardedCounter,
    pub queries_tcp: ShardedCounter,
    pub cache_fresh_hits: ShardedCounter,
    pub cache_stale_hits: ShardedCounter,
    pub prefetch_successes: AtomicU64,
    pub prefetch_failures: AtomicU64,
    pub upstream_ok: ShardedCounter,
    pub upstream_err: ShardedCounter,
    pub inflight_queued: AtomicU64,
    pub inflight_drops: ShardedCounter,
    /// Queries that SERVFAIL'd because a chosen upstream's per-upstream inflight
    /// cap (`runtime.upstream-max-inflight`) was saturated. A persistently rising
    /// value means the cap is the throughput bottleneck — raise it.
    pub upstream_inflight_drops: ShardedCounter,
    /// UDP datagrams silently dropped because they exceeded MAX_PKT (MSG_TRUNC).
    pub udp_truncated: AtomicU64,
    /// UDP responses dropped because of send backpressure or a permanent send error.
    pub udp_send_drops: AtomicU64,
    /// Non-transient errors returned by sendmmsg.
    pub udp_send_errors: AtomicU64,
    /// Datagrams the kernel dropped on the listen socket because the receive buffer
    /// overflowed before userspace read them (reported via SO_RXQ_OVFL).
    pub udp_rx_overflow: AtomicU64,
    /// Rolling peak UDP receive-buffer occupancy (percent of rcvbuf, via SO_MEMINFO),
    /// accumulated by the recv loops with fetch_max and reset each second.
    pub udp_rmem_pct_acc: AtomicU32,
    /// Last completed 1-second peak of `udp_rmem_pct_acc`; what the API reads.
    pub udp_rmem_pct: AtomicU32,
    /// Rolling peak kernel→userspace UDP receive latency in µs (SO_TIMESTAMPNS:
    /// kernel-stamp to drain time), accumulated with fetch_max and reset each second.
    pub udp_recv_lat_us_acc: AtomicU32,
    /// Last completed 1-second peak of `udp_recv_lat_us_acc`; surfaces scheduling jitter.
    pub udp_recv_lat_us: AtomicU32,
    /// Cumulative upstream RTT sum (µs) — for average latency computation.
    pub rtt_sum_us: ShardedCounter,
    pub rtt_count: ShardedCounter,
    /// Queries completed in the last full one-second sampling window.
    pub qps_now: AtomicU64,
    /// Number of queries that joined an existing in-flight singleflight request.
    pub singleflight_hits: ShardedCounter,
    /// Number of hedged (speculative second) upstream queries fired.
    pub hedged_queries: ShardedCounter,
    pub filtered: ShardedCounter,
    pub events_enqueued: AtomicU64,
    pub events_processed: AtomicU64,
    pub events_dropped_full: AtomicU64,
    pub events_dropped_closed: AtomicU64,
    pub queue_high_watermark: AtomicU64,
    pub ring_evictions: AtomicU64,
}

impl QueryLogCounters {
    /// Total received queries, derived from the per-protocol counters instead
    /// of a third hot-path atomic. Reads of the two counters are not a single
    /// snapshot, but a ±1 skew between two relaxed reads is irrelevant for a
    /// monotonically growing statistic.
    pub fn queries_total(&self) -> u64 {
        self.queries_udp.load(Ordering::Relaxed) + self.queries_tcp.load(Ordering::Relaxed)
    }

    /// `shards` is the per-thread fan-out for the hot [`ShardedCounter`] fields
    /// (pass `worker-threads` so runtime workers land on distinct slots).
    pub fn new(shards: usize) -> Self {
        Self {
            queries_udp: ShardedCounter::new(shards),
            queries_tcp: ShardedCounter::new(shards),
            cache_fresh_hits: ShardedCounter::new(shards),
            cache_stale_hits: ShardedCounter::new(shards),
            prefetch_successes: AtomicU64::new(0),
            prefetch_failures: AtomicU64::new(0),
            upstream_ok: ShardedCounter::new(shards),
            upstream_err: ShardedCounter::new(shards),
            inflight_queued: AtomicU64::new(0),
            inflight_drops: ShardedCounter::new(shards),
            upstream_inflight_drops: ShardedCounter::new(shards),
            udp_truncated: AtomicU64::new(0),
            udp_send_drops: AtomicU64::new(0),
            udp_send_errors: AtomicU64::new(0),
            udp_rx_overflow: AtomicU64::new(0),
            udp_rmem_pct_acc: AtomicU32::new(0),
            udp_rmem_pct: AtomicU32::new(0),
            udp_recv_lat_us_acc: AtomicU32::new(0),
            udp_recv_lat_us: AtomicU32::new(0),
            rtt_sum_us: ShardedCounter::new(shards),
            rtt_count: ShardedCounter::new(shards),
            qps_now: AtomicU64::new(0),
            singleflight_hits: ShardedCounter::new(shards),
            hedged_queries: ShardedCounter::new(shards),
            filtered: ShardedCounter::new(shards),
            events_enqueued: AtomicU64::new(0),
            events_processed: AtomicU64::new(0),
            events_dropped_full: AtomicU64::new(0),
            events_dropped_closed: AtomicU64::new(0),
            queue_high_watermark: AtomicU64::new(0),
            ring_evictions: AtomicU64::new(0),
        }
    }
}

// ── Handle ───────────────────────────────────────────────────────────────────

/// Cheap-clone handle held by the hot path.
#[derive(Clone)]
pub struct QueryLogHandle {
    pub counters: Arc<QueryLogCounters>,
    seq: Arc<AtomicU64>,
    /// One bounded channel per shard; `None` when collection is disabled. Each
    /// producer thread sends only to `txs[thread_shard(txs.len())]`.
    txs: Option<Arc<[mpsc::Sender<QueryLogEvent>]>>,
}

impl QueryLogHandle {
    /// Returns the next monotonically increasing sequence number.
    #[inline]
    pub fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Reserve channel capacity before constructing an event.
    #[inline]
    pub fn try_emit_with<F>(&self, build: F)
    where
        F: FnOnce(u64) -> QueryLogEvent,
    {
        if let Some(txs) = &self.txs {
            // Send to this thread's own shard so producers never contend on a
            // shared channel head.
            let tx = &txs[thread_shard(txs.len())];
            match tx.try_reserve() {
                Ok(permit) => {
                    let seq = self.next_seq();
                    permit.send(build(seq));
                    let depth = tx.max_capacity().saturating_sub(tx.capacity()) as u64;
                    self.counters
                        .queue_high_watermark
                        .fetch_max(depth, Ordering::Relaxed);
                    self.counters
                        .events_enqueued
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Full(())) => {
                    self.counters
                        .events_dropped_full
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Closed(())) => {
                    self.counters
                        .events_dropped_closed
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Whether event collection is active (channels exist).
    #[inline]
    pub fn collecting(&self) -> bool {
        self.txs.is_some()
    }

    /// Total events currently buffered across all shards (used for a stat).
    pub fn queue_depth(&self) -> usize {
        self.txs.as_ref().map_or(0, |txs| {
            txs.iter()
                .map(|tx| tx.max_capacity().saturating_sub(tx.capacity()))
                .sum()
        })
    }
}

// ── Config + constructor ──────────────────────────────────────────────────────

pub struct QueryLogConfig {
    pub enabled: bool,
    /// In-memory ring buffer capacity. 0 = no event collection (only counters).
    pub memory: usize,
    /// Total mpsc channel capacity, split across shards.
    pub channel: usize,
    /// Number of producer-side channel shards (typically the worker-thread
    /// count). Clamped to a sane range in `build`.
    pub shards: usize,
}

pub struct WorkerState {
    /// One receiver per shard; the worker drains all of them.
    pub rxs: Vec<mpsc::Receiver<QueryLogEvent>>,
    pub ring: Arc<EventRing>,
    pub counters: Arc<QueryLogCounters>,
    pub shutdown: tokio::sync::watch::Receiver<bool>,
}

/// Build a `QueryLogHandle` + optional worker state from config.
/// Returns `(handle, None)` when event collection is disabled (`memory=0`).
pub fn build(
    cfg: QueryLogConfig,
) -> (
    QueryLogHandle,
    Option<WorkerState>,
    tokio::sync::watch::Sender<bool>,
) {
    let counters = Arc::new(QueryLogCounters::new(cfg.shards));
    let seq = Arc::new(AtomicU64::new(0));

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let collect = cfg.enabled && cfg.memory > 0;
    if !collect {
        let handle = QueryLogHandle {
            counters,
            seq,
            txs: None,
        };
        return (handle, None, shutdown_tx);
    }

    // Split the configured channel capacity across shards; each shard keeps a
    // usable floor so a large shard count can't starve any single channel.
    let shards = cfg.shards.clamp(1, 32);
    let per_shard = (cfg.channel.max(64) / shards).max(16);
    let (txs, rxs): (Vec<_>, Vec<_>) = (0..shards).map(|_| mpsc::channel(per_shard)).unzip();
    let ring = Arc::new(EventRing::new(cfg.memory));

    let handle = QueryLogHandle {
        counters: counters.clone(),
        seq,
        txs: Some(txs.into()),
    };
    let worker = WorkerState {
        rxs,
        ring,
        counters,
        shutdown: shutdown_rx,
    };
    (handle, Some(worker), shutdown_tx)
}
