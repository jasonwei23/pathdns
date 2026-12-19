//! ipset / nftset management via native Linux netlink (NETLINK_NETFILTER).
//!
//! Two kinds of operations are exposed:
//! - `add_filter_ips`: enqueue resolved IPs for background addition to a
//!   filter entry's ipset/nftset (identified by its `(rule_idx, filter_idx)`
//!   position — rules and filter entries have no name of their own).
//! - `matches_answer_ip`: test resolved IPs against one or more nftsets for
//!   `answer-ip` checks (`route.final`'s primary/secondary decision and
//!   `rule.filter`'s `answer-ip` criterion). This mirrors chinadns-ng's IP
//!   test: the set is queried through netlink at query time, so the operator
//!   can update chnroute-style sets without restarting pathdns.
//!
//! IP additions are batched: a background thread drains a bounded channel, sorts jobs by
//! (set, ip), deduplicates adjacent duplicates, and sends them in a single multi-element
//! netlink message per set.
//!
//! Membership tests are batched too: multiple IPs go in one GETSETELEM per set,
//! several sets share one netlink send, and concurrent lookups use a small pool
//! of netlink sockets instead of one global socket. Netlink errors/timeouts are
//! returned to callers instead of being treated as a confirmed non-match.

mod client;
mod codec;
mod config;
mod socket;
mod worker;

use crate::config::{AnswerIpMatcher, CompiledAnswerIpSets, IpSetConfig};
use anyhow::{anyhow, Result};
use client::{BatchTestSummary, NetfilterClient, RequestOutcome};
use config::SetName;
pub use config::{NftFamily, NftSetRef};
use rustc_hash::FxHashSet;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard};
use std::time::Instant;
use worker::{spawn_add_worker, AddJob};

type LookupJob = Box<dyn FnOnce(&mut NetfilterClient) + Send + 'static>;

struct LookupQueueState {
    jobs: VecDeque<LookupJob>,
    shutdown: bool,
}

struct LookupQueue {
    state: Mutex<LookupQueueState>,
    ready: Condvar,
}

impl std::fmt::Debug for LookupQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LookupQueue").finish_non_exhaustive()
    }
}

impl LookupQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(LookupQueueState {
                jobs: VecDeque::new(),
                shutdown: false,
            }),
            ready: Condvar::new(),
        }
    }

    fn submit(&self, job: LookupJob) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.shutdown {
            return;
        }
        state.jobs.push_back(job);
        self.ready.notify_one();
    }

    fn pop(&self) -> Option<LookupJob> {
        let mut state = self.state.lock().ok()?;
        loop {
            if let Some(job) = state.jobs.pop_front() {
                return Some(job);
            }
            if state.shutdown {
                return None;
            }
            state = self.ready.wait(state).ok()?;
        }
    }

    fn shutdown(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.shutdown = true;
        self.ready.notify_all();
    }
}

/// Fixed-index warning categories for `warn_once`.  Using an enum-indexed array
/// instead of a `HashSet<String>` prevents the warned-set from growing without bound.
#[derive(Clone, Copy)]
enum WarnKind {
    AddQueueFull = 0,
    AddWorkerExited = 1,
    TestFailed = 2,
}
const WARN_KIND_COUNT: usize = 3;

/// Snapshot of `answer-ip` nftset lookup counters, for `/api/stats`.
#[derive(Debug, Clone, Copy, Default)]
pub struct IpSetTestStats {
    pub calls: u64,
    pub hits: u64,
    pub errors: u64,
    pub timeouts: u64,
    pub total_us: u64,
}

/// Result of one nftset membership probe, including diagnostics that are more
/// specific than the bool used by routing decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NftSetProbe {
    Present,
    Absent,
    Timeout,
    /// The IP's family/key width cannot be held by the configured set.
    Skipped(String),
    Error(String),
}

#[derive(Debug)]
pub struct IpSetManager {
    /// Keyed by `(rule_idx, filter_idx)` — see `crate::config::IpSetConfig`.
    add_rules: Vec<(usize, usize, SetName)>,
    /// NftSet entries (with mask) that carry the `NFT_SET_INTERVAL` kernel flag.
    /// Looked up at startup; controls whether adds are written as prefix ranges.
    interval_nft_sets: HashSet<SetName>,
    /// Per-category once-flag; avoids log spam without unbounded string growth.
    warned: [std::sync::atomic::AtomicBool; WARN_KIND_COUNT],
    /// Count of IPs dropped: either the add queue was full at enqueue time, or the
    /// background worker's own retry backlog overflowed (see `worker::run_add_worker`).
    dropped_count: Arc<AtomicU64>,
    add_tx: Option<mpsc::SyncSender<AddJob>>,
    /// A small pool of independent netlink sockets. Immediate lookups try one
    /// without waiting; queued async lookups run on dedicated worker threads.
    lookup_clients: Arc<Vec<Mutex<NetfilterClient>>>,
    lookup_next: Arc<AtomicUsize>,
    lookup_queue: Arc<LookupQueue>,
    /// Test-set key lengths queried once at startup: 4 = IPv4 keys, 16 = IPv6
    /// keys, `None` = set missing or not queryable (the lookup then tries the
    /// IP's own key length, so a set created later still works).
    test_key_lens: Arc<HashMap<NftSetRef, Option<u32>>>,
    test_calls: AtomicU64,
    test_hits: AtomicU64,
    test_errors: AtomicU64,
    test_timeouts: AtomicU64,
    test_total_us: AtomicU64,
}

impl IpSetManager {
    pub fn new(cfg: &IpSetConfig) -> Result<Self> {
        let add_rules = cfg
            .add_rules
            .iter()
            .map(|(rule_idx, filter_idx, raw, is_v6)| {
                let max_prefix = if *is_v6 { 128 } else { 32 };
                SetName::parse(raw, max_prefix).map(|set| (*rule_idx, *filter_idx, set))
            })
            .collect::<Result<Vec<_>>>()?;
        let dropped_count = Arc::new(AtomicU64::new(0));
        let add_tx = if !add_rules.is_empty() {
            Some(spawn_add_worker(dropped_count.clone()))
        } else {
            None
        };

        // One client queries startup metadata below and becomes the first
        // member of the lookup pool.
        let mut netfilter_client = NetfilterClient::new()?;

        // At startup, query the NFT_SET_INTERVAL flag for every NftSet entry — both
        // masked (prefix ranges) and unmasked (single hosts). Interval sets require
        // the range representation (two interval endpoints) for *any* element: a
        // bare host written to an interval set is otherwise stored as an open-ended
        // interval start, matching far more addresses than intended. Querying once
        // here avoids a per-IP lookup at runtime.
        let mut interval_nft_sets: HashSet<SetName> = HashSet::new();
        for (_, _, set) in &add_rules {
            if let SetName::NftSet {
                family,
                table,
                set: set_name,
                ..
            } = set
            {
                match netfilter_client.query_nft_interval_flag(*family, table, set_name) {
                    Ok(true) => {
                        interval_nft_sets.insert(set.clone());
                    }
                    Ok(false) => {}
                    Err(e) => {
                        crate::log_error!(
                            "netlink op=query_interval status=failed \
                             set={table}@{set_name} error={e:#}"
                        );
                    }
                }
            }
        }

        // Learn each test set's key width so an IPv6 answer is not probed
        // against a v4-only set (and vice versa). Missing sets are tolerated:
        // the operator may create the set after pathdns starts.
        let mut test_key_lens = HashMap::new();
        for set in &cfg.test_sets {
            match netfilter_client.query_nft_key_len(set.family, &set.table, &set.set) {
                Ok(key_len) => {
                    test_key_lens.insert(set.clone(), key_len);
                }
                Err(e) => {
                    crate::log_error!(
                        "netlink op=query_test_set status=failed set={set} error={e:#}"
                    );
                    test_key_lens.insert(set.clone(), None);
                }
            }
        }

        // Concurrent answer-ip checks get independent netlink sockets. Each
        // socket still owns its own sequence numbers, so no cross-socket
        // response matching is needed.
        let desired = if cfg.test_sets.is_empty() {
            1
        } else {
            cfg.lookup_sockets.unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map_or(1, |n| n.get())
                    .clamp(1, 8)
            })
        };
        let mut lookup_clients_vec = vec![Mutex::new(netfilter_client)];
        for _ in 1..desired {
            match NetfilterClient::new() {
                Ok(client) => lookup_clients_vec.push(Mutex::new(client)),
                Err(e) => {
                    crate::log_debug!(
                        "netlink lookup pool limited={} requested={desired} error={e:#}",
                        lookup_clients_vec.len()
                    );
                    break;
                }
            }
        }
        let lookup_clients = Arc::new(lookup_clients_vec);
        let lookup_next = Arc::new(AtomicUsize::new(0));
        let lookup_queue = Arc::new(LookupQueue::new());
        if spawn_lookup_workers(
            Arc::clone(&lookup_clients),
            Arc::clone(&lookup_next),
            Arc::clone(&lookup_queue),
        ) == 0
        {
            return Err(anyhow!("failed to spawn nftset lookup worker"));
        }

        Ok(Self {
            add_rules,
            interval_nft_sets,
            warned: std::array::from_fn(|_| std::sync::atomic::AtomicBool::new(false)),
            dropped_count,
            add_tx,
            lookup_clients,
            lookup_next,
            lookup_queue,
            test_key_lens: Arc::new(test_key_lens),
            test_calls: AtomicU64::new(0),
            test_hits: AtomicU64::new(0),
            test_errors: AtomicU64::new(0),
            test_timeouts: AtomicU64::new(0),
            test_total_us: AtomicU64::new(0),
        })
    }

    /// Pre-filter a matcher's include/exclude sets by the key widths learned
    /// at startup. Called once for every configured matcher after the manager
    /// is created, so lookups can skip the compatibility checks per query.
    pub fn compile_matcher(&self, matcher: &mut AnswerIpMatcher) {
        let compile = |sets: &[NftSetRef], ipv4: bool| -> Arc<[NftSetRef]> {
            sets.iter()
                .filter(|set| set_accepts_family(set, ipv4, &self.test_key_lens))
                .cloned()
                .collect::<Vec<_>>()
                .into()
        };
        matcher.compiled = Some(Arc::new(CompiledAnswerIpSets {
            include_v4: compile(&matcher.include, true),
            include_v6: compile(&matcher.include, false),
            exclude_v4: compile(&matcher.exclude, true),
            exclude_v6: compile(&matcher.exclude, false),
        }));
    }

    pub fn compile_config_matchers(&self, cfg: &mut crate::config::Config) {
        if let crate::config::FallbackTarget::Dual { answer_ip, .. } = &mut cfg.fallback.target {
            self.compile_matcher(answer_ip);
        }
        for rule in &mut cfg.rules {
            for filter in &mut rule.filters {
                self.compile_matcher(&mut filter.answer_ip);
            }
        }
    }

    /// Snapshot of nftset lookup counters for the dashboard.
    pub fn test_stats(&self) -> IpSetTestStats {
        IpSetTestStats {
            calls: self.test_calls.load(AtomicOrdering::Relaxed),
            hits: self.test_hits.load(AtomicOrdering::Relaxed),
            errors: self.test_errors.load(AtomicOrdering::Relaxed),
            timeouts: self.test_timeouts.load(AtomicOrdering::Relaxed),
            total_us: self.test_total_us.load(AtomicOrdering::Relaxed),
        }
    }

    /// Probe one nftset for one IP. This is the blocking primitive behind both
    /// routing decisions and the `/api/nftset-test` diagnostic endpoint; call
    /// it from the blocking pool when on an async runtime.
    pub fn probe_nft_set(&self, set: &NftSetRef, ip: IpAddr) -> NftSetProbe {
        match set_compatibility(set, key_len_for(&self.test_key_lens, set), ip.is_ipv4()) {
            Err(SetCompatibility::Family) => {
                return NftSetProbe::Skipped(format!(
                    "set family {} cannot hold {}",
                    set.family, ip
                ));
            }
            Err(SetCompatibility::KeyLen(key_len)) => {
                return NftSetProbe::Skipped(format!(
                    "set key length {key_len} does not match {}",
                    ip
                ));
            }
            Ok(()) => {}
        }
        let mut client = match self.lock_lookup_client() {
            Some(client) => client,
            None => return NftSetProbe::Error("nftset lookup mutex poisoned".into()),
        };
        let started = Instant::now();
        let result = client.test_nft_set(set, ip, 0);
        drop(client);
        let elapsed = started.elapsed().as_micros().min(u64::MAX as u128) as u64;
        self.record_timing(elapsed);
        match result {
            Ok(RequestOutcome::Hit) => {
                self.test_hits.fetch_add(1, AtomicOrdering::Relaxed);
                NftSetProbe::Present
            }
            Ok(RequestOutcome::Absent) => NftSetProbe::Absent,
            Ok(RequestOutcome::Timeout) => {
                self.test_timeouts.fetch_add(1, AtomicOrdering::Relaxed);
                NftSetProbe::Timeout
            }
            Ok(RequestOutcome::Error(err)) => {
                self.test_errors.fetch_add(1, AtomicOrdering::Relaxed);
                NftSetProbe::Error(err)
            }
            Err(err) => {
                self.test_errors.fetch_add(1, AtomicOrdering::Relaxed);
                NftSetProbe::Error(format!("{err:#}"))
            }
        }
    }

    /// Evaluate an `answer-ip` matcher against a resolved response's IPs:
    /// matches when any IP is in an include set (or there are no include sets)
    /// AND no IP is in an exclude set.
    ///
    /// Returns `Err` when the netlink lookup could not be completed, so callers
    /// do not mistake a transient error or timeout for a confirmed non-match.
    pub fn matches_answer_ip(&self, matcher: &AnswerIpMatcher, ips: &[IpAddr]) -> Result<bool> {
        if ips.is_empty() {
            return Ok(empty_answer_match(matcher));
        }
        let Some(mut client) = self.lock_lookup_client() else {
            let err = anyhow!("netlink op=test status=failed error=lookup mutex poisoned");
            self.warn_once(WarnKind::TestFailed, anyhow!("{err:#}"));
            return Err(err);
        };
        let evaluation = evaluate_lookup_ips(&mut client, matcher, ips, 0, &self.test_key_lens);
        self.record_evaluation(&evaluation);
        evaluation.into_result()
    }

    /// Attempt a multi-IP / multi-set lookup without blocking a Tokio worker.
    /// Returns `None` when no lookup socket is idle or a reply was not
    /// immediately available, so the caller can fall back to the worker queue.
    pub(crate) fn try_matches_answer_ip(
        &self,
        matcher: &AnswerIpMatcher,
        ips: &[IpAddr],
    ) -> Option<Result<bool>> {
        if ips.is_empty() {
            return Some(Ok(empty_answer_match(matcher)));
        }
        let mut client = self.try_lock_lookup_client()?;
        let evaluation = evaluate_lookup_ips(
            &mut client,
            matcher,
            ips,
            libc::MSG_DONTWAIT,
            &self.test_key_lens,
        );
        if let LookupEvaluation::Completed {
            decision,
            summary: Some(summary),
            elapsed_us,
        } = evaluation
        {
            if let Some(matched) = decision.as_bool() {
                self.record_summary(&summary, elapsed_us);
                return Some(Ok(matched));
            }
        }
        None
    }

    /// Run a lookup on the dedicated netlink worker pool so an async caller
    /// never blocks a Tokio worker thread.
    pub(crate) async fn matches_answer_ip_async(
        &self,
        matcher: AnswerIpMatcher,
        ips: smallvec::SmallVec<[IpAddr; 4]>,
    ) -> Result<bool> {
        if ips.is_empty() {
            return Ok(empty_answer_match(&matcher));
        }
        let key_lens = Arc::clone(&self.test_key_lens);
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.lookup_queue.submit(Box::new(move |client| {
            let evaluation = evaluate_lookup_ips(client, &matcher, &ips, 0, &key_lens);
            let _ = tx.send(evaluation);
        }));
        let evaluation = rx
            .await
            .map_err(|_| anyhow!("nftset lookup worker unavailable"))?;
        self.record_evaluation(&evaluation);
        evaluation.into_result()
    }

    fn record_evaluation(&self, evaluation: &LookupEvaluation) {
        match evaluation {
            LookupEvaluation::Completed {
                summary: Some(summary),
                elapsed_us,
                ..
            } => self.record_summary(summary, *elapsed_us),
            LookupEvaluation::Completed { summary: None, .. } => {}
            LookupEvaluation::Failed { error, elapsed_us } => {
                self.record_error(error, *elapsed_us);
            }
        }
    }

    fn record_timing(&self, elapsed_us: u64) {
        self.test_total_us
            .fetch_add(elapsed_us, AtomicOrdering::Relaxed);
        self.test_calls.fetch_add(1, AtomicOrdering::Relaxed);
    }

    fn record_summary(&self, summary: &BatchTestSummary, elapsed_us: u64) {
        self.record_timing(elapsed_us);
        if summary.any_hit() {
            self.test_hits.fetch_add(1, AtomicOrdering::Relaxed);
        }
        if summary.errors > 0 {
            self.test_errors.fetch_add(1, AtomicOrdering::Relaxed);
            self.warn_once(
                WarnKind::TestFailed,
                anyhow!(
                    "netlink op=test status=failed error={}",
                    summary.first_error.as_deref().unwrap_or("batch error")
                ),
            );
        }
        if summary.timeouts > 0 {
            self.test_timeouts.fetch_add(1, AtomicOrdering::Relaxed);
            self.warn_once(
                WarnKind::TestFailed,
                anyhow!("netlink op=test status=timeout"),
            );
        }
    }

    fn record_error(&self, err: &anyhow::Error, elapsed_us: u64) {
        self.record_timing(elapsed_us);
        self.test_errors.fetch_add(1, AtomicOrdering::Relaxed);
        self.warn_once(
            WarnKind::TestFailed,
            anyhow!("netlink op=test status=failed error={err:#}"),
        );
    }

    fn lock_lookup_client(&self) -> Option<MutexGuard<'_, NetfilterClient>> {
        lock_pool_client(&self.lookup_clients, &self.lookup_next)
    }

    /// Try immediate (non-blocking) access to any free lookup socket. Used by
    /// resolver workers to avoid a blocking-pool hop for the common single-IP
    /// lookup; `None` means fall back to the worker queue.
    fn try_lock_lookup_client(&self) -> Option<MutexGuard<'_, NetfilterClient>> {
        try_lock_pool_client(&self.lookup_clients, &self.lookup_next)
    }

    pub fn add_filter_ips(&self, rule_idx: usize, filter_idx: usize, ips: &[IpAddr]) {
        if let Some(set) = self.filter_set(rule_idx, filter_idx) {
            self.add_ips(set, ips);
        }
    }

    /// Total IPs dropped: add queue was full at enqueue time, or the worker's
    /// retry backlog overflowed while netlink kept failing.
    pub fn dropped_ips(&self) -> u64 {
        self.dropped_count.load(AtomicOrdering::Relaxed)
    }

    fn filter_set(&self, rule_idx: usize, filter_idx: usize) -> Option<&SetName> {
        self.add_rules
            .iter()
            .find(|(r, f, _)| *r == rule_idx && *f == filter_idx)
            .map(|(_, _, set)| set)
    }

    fn add_ips(&self, set: &SetName, ips: &[IpAddr]) {
        for ip in ips {
            if is_special_use(*ip) {
                continue;
            }
            let interval = self.interval_nft_sets.contains(set);
            let Some(add_tx) = &self.add_tx else {
                continue;
            };
            match add_tx.try_send(AddJob {
                set: set.clone(),
                ip: *ip,
                interval,
            }) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(_)) => {
                    let dropped = self.dropped_count.fetch_add(1, AtomicOrdering::Relaxed) + 1;
                    self.warn_once(
                        WarnKind::AddQueueFull,
                        anyhow!("ipset/nftset add queue is full; {dropped} IPs dropped so far"),
                    );
                }
                Err(mpsc::TrySendError::Disconnected(_)) => {
                    self.warn_once(
                        WarnKind::AddWorkerExited,
                        anyhow!("ipset/nftset add worker exited; IPs will not be added"),
                    );
                }
            }
        }
    }

    fn warn_once(&self, kind: WarnKind, err: anyhow::Error) {
        let slot = &self.warned[kind as usize];
        if slot
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
            )
            .is_ok()
        {
            crate::log_error!("netlink status=failed error={err:#}");
        }
    }
}

impl Drop for IpSetManager {
    fn drop(&mut self) {
        self.lookup_queue.shutdown();
    }
}

fn spawn_lookup_workers(
    clients: Arc<Vec<Mutex<NetfilterClient>>>,
    next: Arc<AtomicUsize>,
    queue: Arc<LookupQueue>,
) -> usize {
    let mut spawned = 0usize;
    for index in 0..clients.len() {
        let clients = Arc::clone(&clients);
        let next = Arc::clone(&next);
        let queue = Arc::clone(&queue);
        let worker = std::thread::Builder::new()
            .name(format!("pathdns-nftset-{index}"))
            .spawn(move || {
                while let Some(job) = queue.pop() {
                    if let Some(mut client) = lock_pool_client(clients.as_slice(), &next) {
                        job(&mut client);
                    }
                }
            });
        match worker {
            Ok(_) => spawned += 1,
            Err(err) => {
                crate::log_error!("netlink op=lookup_worker status=spawn_failed error={err:#}");
            }
        }
    }
    spawned
}

fn try_lock_pool_client<'a>(
    clients: &'a [Mutex<NetfilterClient>],
    next: &AtomicUsize,
) -> Option<MutexGuard<'a, NetfilterClient>> {
    let n = clients.len();
    if n == 0 {
        return None;
    }
    let start = next.fetch_add(1, AtomicOrdering::Relaxed) % n;
    for offset in 0..n {
        let idx = (start + offset) % n;
        if let Ok(client) = clients[idx].try_lock() {
            return Some(client);
        }
    }
    None
}

fn lock_pool_client<'a>(
    clients: &'a [Mutex<NetfilterClient>],
    next: &AtomicUsize,
) -> Option<MutexGuard<'a, NetfilterClient>> {
    let n = clients.len();
    if n == 0 {
        return None;
    }
    let start = next.fetch_add(1, AtomicOrdering::Relaxed) % n;
    for offset in 0..n {
        let idx = (start + offset) % n;
        if let Ok(client) = clients[idx].try_lock() {
            return Some(client);
        }
    }
    clients[start].lock().ok()
}

enum SetCompatibility {
    Family,
    KeyLen(u32),
}

fn key_len_for(key_lens: &HashMap<NftSetRef, Option<u32>>, set: &NftSetRef) -> Option<u32> {
    key_lens.get(set).copied().flatten()
}

fn set_compatibility(
    set: &NftSetRef,
    key_len: Option<u32>,
    ipv4: bool,
) -> std::result::Result<(), SetCompatibility> {
    if !family_can_hold_ip(set.family, ipv4) {
        return Err(SetCompatibility::Family);
    }
    if let Some(key_len) = key_len {
        let expected = if ipv4 { 4 } else { 16 };
        if key_len != expected {
            return Err(SetCompatibility::KeyLen(key_len));
        }
    }
    Ok(())
}

fn set_accepts_family(
    set: &NftSetRef,
    ipv4: bool,
    key_lens: &HashMap<NftSetRef, Option<u32>>,
) -> bool {
    set_compatibility(set, key_len_for(key_lens, set), ipv4).is_ok()
}

fn empty_answer_match(matcher: &AnswerIpMatcher) -> bool {
    matcher.include.is_empty()
}

enum LookupEvaluation {
    Completed {
        decision: LookupDecision,
        summary: Option<BatchTestSummary>,
        elapsed_us: u64,
    },
    Failed {
        error: anyhow::Error,
        elapsed_us: u64,
    },
}

impl LookupEvaluation {
    fn into_result(self) -> Result<bool> {
        match self {
            LookupEvaluation::Completed {
                decision, summary, ..
            } => match decision {
                LookupDecision::Matched => Ok(true),
                LookupDecision::NotMatched => Ok(false),
                LookupDecision::Incomplete => match summary {
                    Some(summary) => Err(anyhow!(
                        "netlink op=test status=incomplete requests={} errors={} timeouts={} {}",
                        summary.requests,
                        summary.errors,
                        summary.timeouts,
                        summary
                            .first_error
                            .as_deref()
                            .unwrap_or("lookup incomplete")
                    )),
                    None => Err(anyhow!("netlink op=test status=incomplete")),
                },
            },
            LookupEvaluation::Failed { error, .. } => Err(error),
        }
    }
}

fn evaluate_lookup_ips(
    client: &mut NetfilterClient,
    matcher: &AnswerIpMatcher,
    ips: &[IpAddr],
    flags: i32,
    key_lens: &HashMap<NftSetRef, Option<u32>>,
) -> LookupEvaluation {
    let mut v4_buf: smallvec::SmallVec<[IpAddr; 4]> = smallvec::SmallVec::new();
    let mut v6_buf: smallvec::SmallVec<[IpAddr; 4]> = smallvec::SmallVec::new();
    let (v4, v6) = split_and_dedup_ips(ips, &mut v4_buf, &mut v6_buf);
    evaluate_lookup(client, matcher, v4, v6, flags, key_lens)
}

fn evaluate_lookup(
    client: &mut NetfilterClient,
    matcher: &AnswerIpMatcher,
    v4: &[IpAddr],
    v6: &[IpAddr],
    flags: i32,
    key_lens: &HashMap<NftSetRef, Option<u32>>,
) -> LookupEvaluation {
    let has_include = !matcher.include.is_empty();
    let mut groups: smallvec::SmallVec<[(&NftSetRef, &[IpAddr]); 8]> = smallvec::SmallVec::new();
    match matcher.compiled.as_deref() {
        Some(compiled) => extend_prefiltered_groups(
            &mut groups,
            &compiled.include_v4,
            &compiled.include_v6,
            v4,
            v6,
        ),
        None => extend_lookup_groups(&mut groups, &matcher.include, v4, v6, key_lens),
    }
    let include_count = groups.len();
    if has_include && include_count == 0 {
        return LookupEvaluation::Completed {
            decision: LookupDecision::NotMatched,
            summary: None,
            elapsed_us: 0,
        };
    }
    match matcher.compiled.as_deref() {
        Some(compiled) => extend_prefiltered_groups(
            &mut groups,
            &compiled.exclude_v4,
            &compiled.exclude_v6,
            v4,
            v6,
        ),
        None => extend_lookup_groups(&mut groups, &matcher.exclude, v4, v6, key_lens),
    }
    if groups.is_empty() {
        return LookupEvaluation::Completed {
            decision: if has_include {
                LookupDecision::NotMatched
            } else {
                LookupDecision::Matched
            },
            summary: None,
            elapsed_us: 0,
        };
    }

    let started = Instant::now();
    let result = client.test_groups(&groups, flags, |summary| {
        decide_summary(summary, has_include, include_count).is_some()
    });
    let elapsed_us = elapsed_micros(started);
    match result {
        Ok(summary) => {
            let decision = decide_summary(&summary, has_include, include_count)
                .unwrap_or(LookupDecision::Incomplete);
            if flags != 0 && decision.as_bool().is_none() {
                return LookupEvaluation::Completed {
                    decision,
                    summary: None,
                    elapsed_us: 0,
                };
            }
            LookupEvaluation::Completed {
                decision,
                summary: Some(summary),
                elapsed_us,
            }
        }
        Err(error) => LookupEvaluation::Failed { error, elapsed_us },
    }
}

fn extend_lookup_groups<'s, 'i>(
    groups: &mut smallvec::SmallVec<[(&'s NftSetRef, &'i [IpAddr]); 8]>,
    sets: &'s [NftSetRef],
    v4: &'i [IpAddr],
    v6: &'i [IpAddr],
    key_lens: &HashMap<NftSetRef, Option<u32>>,
) {
    for set in sets {
        // A single GETSETELEM has one key width. Keep IPv4 and IPv6 in
        // separate requests when the set's key length could not be learned
        // at startup, instead of sending a mixed-width element list.
        if !v4.is_empty() && set_accepts_family(set, true, key_lens) {
            groups.push((set, v4));
        }
        if !v6.is_empty() && set_accepts_family(set, false, key_lens) {
            groups.push((set, v6));
        }
    }
}

fn extend_prefiltered_groups<'s, 'i>(
    groups: &mut smallvec::SmallVec<[(&'s NftSetRef, &'i [IpAddr]); 8]>,
    v4_sets: &'s [NftSetRef],
    v6_sets: &'s [NftSetRef],
    v4: &'i [IpAddr],
    v6: &'i [IpAddr],
) {
    if !v4.is_empty() {
        for set in v4_sets {
            groups.push((set, v4));
        }
    }
    if !v6.is_empty() {
        for set in v6_sets {
            groups.push((set, v6));
        }
    }
}

fn elapsed_micros(started: Instant) -> u64 {
    started.elapsed().as_micros().min(u64::MAX as u128) as u64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LookupDecision {
    Matched,
    NotMatched,
    Incomplete,
}

impl LookupDecision {
    fn as_bool(self) -> Option<bool> {
        match self {
            LookupDecision::Matched => Some(true),
            LookupDecision::NotMatched => Some(false),
            LookupDecision::Incomplete => None,
        }
    }
}

fn decide_summary(
    summary: &BatchTestSummary,
    has_include: bool,
    include_count: usize,
) -> Option<LookupDecision> {
    let (include, exclude) = summary.groups.split_at(include_count);
    let include_hit = include.iter().any(|group| group.hit);
    let include_pending = include.iter().any(|group| !group.hit && group.pending > 0);
    let include_incomplete = include
        .iter()
        .any(|group| !group.hit && group.pending == 0 && group.incomplete);
    let exclude_hit = exclude.iter().any(|group| group.hit);
    let exclude_pending = exclude.iter().any(|group| !group.hit && group.pending > 0);
    let exclude_incomplete = exclude
        .iter()
        .any(|group| !group.hit && group.pending == 0 && group.incomplete);

    if has_include {
        if include_hit {
            if exclude_hit {
                Some(LookupDecision::NotMatched)
            } else if exclude_pending {
                None
            } else if exclude_incomplete {
                Some(LookupDecision::Incomplete)
            } else {
                Some(LookupDecision::Matched)
            }
        } else if include_pending {
            None
        } else if include_incomplete {
            Some(LookupDecision::Incomplete)
        } else {
            Some(LookupDecision::NotMatched)
        }
    } else if exclude_hit {
        Some(LookupDecision::NotMatched)
    } else if exclude_pending {
        None
    } else if exclude_incomplete {
        Some(LookupDecision::Incomplete)
    } else {
        Some(LookupDecision::Matched)
    }
}

const LINEAR_DEDUP_LIMIT: usize = 16;

pub(super) fn split_and_dedup_ips<'a>(
    ips: &'a [IpAddr],
    v4_buf: &'a mut smallvec::SmallVec<[IpAddr; 4]>,
    v6_buf: &'a mut smallvec::SmallVec<[IpAddr; 4]>,
) -> (&'a [IpAddr], &'a [IpAddr]) {
    let Some(&first) = ips.first() else {
        return (&[], &[]);
    };
    let first_is_v4 = first.is_ipv4();
    if ips.iter().all(|ip| ip.is_ipv4() == first_is_v4) {
        let buf = if first_is_v4 { v4_buf } else { v6_buf };
        let has_duplicates = if ips.len() <= LINEAR_DEDUP_LIMIT {
            ips.iter()
                .enumerate()
                .any(|(idx, ip)| ips[..idx].contains(ip))
        } else {
            let mut seen: FxHashSet<IpAddr> =
                FxHashSet::with_capacity_and_hasher(ips.len(), Default::default());
            !ips.iter().all(|ip| seen.insert(*ip))
        };
        if !has_duplicates {
            return if first_is_v4 { (ips, &[]) } else { (&[], ips) };
        }
        buf.clear();
        if ips.len() <= LINEAR_DEDUP_LIMIT {
            for &ip in ips {
                if !buf.contains(&ip) {
                    buf.push(ip);
                }
            }
        } else {
            let mut seen: FxHashSet<IpAddr> =
                FxHashSet::with_capacity_and_hasher(ips.len(), Default::default());
            for &ip in ips {
                if seen.insert(ip) {
                    buf.push(ip);
                }
            }
        }
        return if first_is_v4 {
            (buf.as_slice(), &[])
        } else {
            (&[], buf.as_slice())
        };
    }
    if ips.len() <= LINEAR_DEDUP_LIMIT {
        for &ip in ips {
            if ip.is_ipv4() {
                if !v4_buf.contains(&ip) {
                    v4_buf.push(ip);
                }
            } else if !v6_buf.contains(&ip) {
                v6_buf.push(ip);
            }
        }
    } else {
        let mut seen: FxHashSet<IpAddr> =
            FxHashSet::with_capacity_and_hasher(ips.len(), Default::default());
        for &ip in ips {
            if seen.insert(ip) {
                if ip.is_ipv4() {
                    v4_buf.push(ip);
                } else {
                    v6_buf.push(ip);
                }
            }
        }
    }
    (v4_buf.as_slice(), v6_buf.as_slice())
}

fn family_can_hold_ip(family: NftFamily, ipv4: bool) -> bool {
    match family {
        NftFamily::Ip => ipv4,
        NftFamily::Ip6 => !ipv4,
        _ => true,
    }
}

pub(super) fn is_io_error(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.is::<std::io::Error>())
}

/// Returns true for addresses that should never be added to a routing set:
/// loopback, unspecified, private (RFC 1918), link-local, multicast,
/// broadcast, CGNAT (RFC 6598), and documentation ranges (RFC 5737 / 3849).
fn is_special_use(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback()        // 127.0.0.0/8     RFC 1122
                || v4.is_private()     // 10/8, 172.16/12, 192.168/16  RFC 1918
                || v4.is_link_local()  // 169.254.0.0/16  RFC 3927
                || v4.is_broadcast()   // 255.255.255.255  RFC 919
                || v4.is_multicast()   // 224.0.0.0/4     RFC 3171
                || v4.is_documentation()
            // 192.0.2/24, 198.51.100/24, 203.0.113/24  RFC 5737
            {
                return true;
            }
            let o = v4.octets();
            o[0] == 0                              // 0.0.0.0/8  "This Network"  RFC 1122
                || (o[0] == 100 && o[1] & 0xc0 == 0x40) // 100.64.0.0/10  CGNAT  RFC 6598
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback()             // ::1             RFC 4291
                || v6.is_unspecified()      // ::              RFC 4291
                || v6.is_multicast()        // ff00::/8        RFC 4291
                || v6.is_unique_local()     // fc00::/7        RFC 4193
                || v6.is_unicast_link_local()
            // fe80::/10     RFC 4291
            {
                return true;
            }
            // 2001:db8::/32  documentation  RFC 3849
            let s = v6.segments();
            s[0] == 0x2001 && s[1] == 0x0db8
        }
    }
}
