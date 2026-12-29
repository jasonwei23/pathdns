//! Native query log subsystem.
//!
//! Hot-path counters use relaxed atomics and detailed events are opt-in.
//! Detailed per-query events are opt-in: when the in-memory ring is disabled,
//! no event channel or worker is created.
//!
//! Architecture:
//!   Hot path → `try_emit_with()` → per-shard bounded mpsc channel (non-blocking `try_reserve`)
//!   Worker task ← channels → in-memory ring buffer
//!   HTTP API reads the ring buffer under a short Mutex
//!
//! The event channel is *sharded* — one bounded mpsc per shard, and each
//! producer thread sends only to its own shard (assigned once via a thread-local).
//! A single-shared `mpsc::Sender` serialises every logging worker thread on one
//! atomic permit counter; at high QPS that contention showed up as a measurable
//! throughput tax. Sharding gives each thread its own channel head, to reduce contention. The consumer stays a single worker task that drains all shards
//! into the in-memory ring.

pub mod api;
pub mod ring;
pub mod worker;

use std::cell::Cell;
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

/// Hands out a stable, process-wide-monotonic id to each thread the first time
/// it logs an event; `id % shards` is the thread's channel shard. With
/// `shards == worker-threads` the runtime's worker threads land on distinct
/// shards in the common case.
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
    /// Assigned by the worker before publication.
    pub seq: u64,
    /// Microseconds since Unix epoch.
    pub unix_micros: u64,
    pub client: IpAddr,
    pub client_port: u16,
    pub qname: Arc<str>,
    pub qtype: u16,
    pub rcode: u16,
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
        // No API listener means no hot-path counter storage or updates.
        let slots = (0..shards).map(|_| PaddedU64(AtomicU64::new(0))).collect();
        Self { slots }
    }

    /// Add to the calling thread's shard. Returns that shard's previous value
    /// (like [`AtomicU64::fetch_add`]); no caller relies on the global total
    /// here, and reads go through [`Self::load`].
    #[inline]
    pub fn fetch_add(&self, val: u64, _order: Ordering) -> u64 {
        if self.slots.is_empty() {
            return 0;
        }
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
    /// Cumulative upstream RTT sum (µs) — for average latency computation.
    pub rtt_sum_us: ShardedCounter,
    pub rtt_count: ShardedCounter,
    /// Queries completed in the last full one-second sampling window.
    pub qps_now: AtomicU64,
    pub filtered: ShardedCounter,
    pub events_dropped: AtomicU64,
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
            rtt_sum_us: ShardedCounter::new(shards),
            rtt_count: ShardedCounter::new(shards),
            qps_now: AtomicU64::new(0),
            filtered: ShardedCounter::new(shards),
            events_dropped: AtomicU64::new(0),
        }
    }
}

// ── Channel items & per-shard state ──────────────────────────────────────────

/// Unit transferred over the sharded querylog mpsc channels.
/// Single events (TCP, slow path, 1-packet UDP batches) avoid any Vec allocation;
/// multi-packet UDP batches amortize one channel send across the whole batch.
enum QueryLogItem {
    One(QueryLogEvent),
    Batch(VecDeque<QueryLogEvent>),
}

#[derive(Default)]
struct Backlog {
    queued: AtomicUsize,
    // A cache miss or contention only costs an allocation, never a DNS wait.
    spare: Mutex<Vec<VecDeque<QueryLogEvent>>>,
}

impl Backlog {
    fn recycle(&self, buf: VecDeque<QueryLogEvent>) {
        if buf.capacity() <= 256 {
            if let Ok(mut spare) = self.spare.try_lock() {
                if spare.len() < 8 {
                    spare.push(buf);
                }
            }
        }
    }
}

struct ShardTx {
    tx: mpsc::Sender<QueryLogItem>,
    backlog: Arc<Backlog>,
}

pub struct ShardRx {
    rx: mpsc::Receiver<QueryLogItem>,
    backlog: Arc<Backlog>,
    // Reverse each received group once so pop() retains FIFO order.
    pending: Vec<QueryLogItem>,
}

// ── UDP batch accumulator ────────────────────────────────────────────────────

/// Per-UDP-shard scratch accumulator that batches fast-path querylog events
/// across a single `recvmmsg` batch and submits them with one channel send.
/// Checks shard capacity once per batch so overload skips timing/qname work.
#[derive(Default)]
pub(crate) struct LogBatch {
    events: VecDeque<QueryLogEvent>,
    budget: usize,
    dropped: u64,
    shard: usize,
    enabled: bool,
}

impl LogBatch {
    /// Snapshot the current thread's shard capacity for an incoming UDP batch.
    #[inline]
    pub(crate) fn begin(&mut self, ql: &QueryLogHandle) {
        self.dropped = 0;
        let Some(shards) = &ql.txs else {
            self.enabled = false;
            self.budget = 0;
            return;
        };
        let shard = thread_shard(shards.len());
        let queued = shards[shard].backlog.queued.load(Ordering::Relaxed);
        if self.events.capacity() == 0 && queued < ql.per_shard {
            if let Some(buf) = shards[shard]
                .backlog
                .spare
                .try_lock()
                .ok()
                .and_then(|mut pool| pool.pop())
            {
                self.events = buf;
            }
        }
        self.shard = shard;
        self.budget = ql.per_shard.saturating_sub(queued);
        self.enabled = true;
    }

    #[inline]
    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }

    #[inline]
    pub(crate) fn can_collect(&self) -> bool {
        self.enabled && self.events.len() < self.budget
    }

    #[inline]
    pub(crate) fn push(&mut self, mut event: QueryLogEvent) {
        event.unix_micros = self
            .events
            .front()
            .map_or_else(unix_micros_now, |e| e.unix_micros);
        self.events.push_back(event);
    }

    #[inline]
    pub(crate) fn record_dropped(&mut self) {
        self.dropped += 1;
    }

    /// Submit all accumulated events immediately (no artificial delay) and
    /// commit any batch-local drop count in one atomic update.
    #[inline]
    pub(crate) fn flush(&mut self, ql: &QueryLogHandle) {
        let n = self.events.len();
        if n == 0 {
            ql.record_dropped(self.dropped);
            return;
        }
        ql.submit(self.shard, n, self.dropped, |accepted| {
            self.events.truncate(accepted);
            if accepted == 1 {
                if let Some(ev) = self.events.pop_front() {
                    return QueryLogItem::One(ev);
                }
            }
            QueryLogItem::Batch(std::mem::take(&mut self.events))
        });
        self.events.clear();
    }
}

// ── Handle ───────────────────────────────────────────────────────────────────

/// Shared through AppState.
pub struct QueryLogHandle {
    pub counters: Arc<QueryLogCounters>,
    /// One bounded channel per shard; `None` when collection is disabled. Each
    /// producer thread sends only to `txs[thread_shard(txs.len())]`.
    txs: Option<Box<[ShardTx]>>,
    /// Per-shard event backlog cap (sum across shards ≈ 4096 events).
    per_shard: usize,
}

impl QueryLogHandle {
    #[inline]
    fn submit(
        &self,
        idx: usize,
        count: usize,
        skipped: u64,
        build: impl FnOnce(usize) -> QueryLogItem,
    ) {
        let Some(txs) = &self.txs else { return };
        let shard = &txs[idx];
        let mut accepted = 0;
        if let Ok(permit) = shard.tx.try_reserve() {
            // The channel counts messages. Reserve individual records atomically
            // even when multiple producers share this shard.
            let queued = &shard.backlog.queued;
            if let Ok(old) = queued.try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                (old < self.per_shard).then_some((old + count).min(self.per_shard))
            }) {
                accepted = count.min(self.per_shard - old);
                permit.send(build(accepted));
            }
        }
        self.record_dropped(skipped + (count - accepted) as u64);
    }

    /// Fast relaxed check whether the current thread's shard has room for at
    /// least one more event. Lets callers skip timing/qname work when overloaded.
    #[inline]
    pub fn has_capacity(&self) -> bool {
        let Some(txs) = &self.txs else { return false };
        let shard = &txs[thread_shard(txs.len())];
        shard.backlog.queued.load(Ordering::Relaxed) < self.per_shard
    }

    #[inline]
    pub fn record_dropped(&self, count: u64) {
        if count == 0 {
            return;
        }
        self.counters
            .events_dropped
            .fetch_add(count, Ordering::Relaxed);
    }

    /// Reserve channel capacity before constructing an event.
    #[inline]
    pub fn try_emit_with<F>(&self, build: F)
    where
        F: FnOnce() -> QueryLogEvent,
    {
        if let Some(txs) = &self.txs {
            self.submit(
                thread_shard(txs.len()),
                1,
                0,
                |_| QueryLogItem::One(build()),
            );
        }
    }

    /// Whether event collection is active (channels exist).
    #[inline]
    pub fn collecting(&self) -> bool {
        self.txs.is_some()
    }
}

// ── Config + constructor ──────────────────────────────────────────────────────

pub struct WorkerState {
    /// One receiver per shard; the worker drains all of them.
    pub rxs: Vec<ShardRx>,
    pub ring: Arc<EventRing>,
    pub shutdown: tokio::sync::watch::Receiver<bool>,
}

/// Build a `QueryLogHandle` + optional worker state from config.
/// Only spawn a worker when there is a listener and a nonempty history window.
pub fn build(
    cfg: &crate::config::ApiConfig,
    workers: usize,
) -> (
    QueryLogHandle,
    Option<WorkerState>,
    tokio::sync::watch::Sender<bool>,
) {
    let enabled = !cfg.bind.is_empty();
    let counters = Arc::new(QueryLogCounters::new(if enabled {
        workers.max(1)
    } else {
        0
    }));

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let collect = enabled && cfg.memory > 0;
    if !collect {
        let handle = QueryLogHandle {
            counters,
            txs: None,
            per_shard: 0,
        };
        return (handle, None, shutdown_tx);
    }

    let shards = workers.clamp(1, 32);
    // Split a bounded backlog across workers, independently of history retention.
    let per_shard = (4096 / shards).max(1);
    let (txs, rxs): (Vec<_>, Vec<_>) = (0..shards)
        .map(|_| {
            let (tx, rx) = mpsc::channel(per_shard);
            let backlog = Arc::new(Backlog::default());
            (
                ShardTx {
                    tx,
                    backlog: backlog.clone(),
                },
                ShardRx {
                    rx,
                    backlog,
                    pending: Vec::new(),
                },
            )
        })
        .unzip();
    let ring = Arc::new(EventRing::new(cfg.memory));

    let handle = QueryLogHandle {
        counters,
        txs: Some(txs.into()),
        per_shard,
    };
    let worker = WorkerState {
        rxs,
        ring,
        shutdown: shutdown_rx,
    };
    (handle, Some(worker), shutdown_tx)
}
