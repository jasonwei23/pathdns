//! ipset / nftset management via native Linux netlink (NETLINK_NETFILTER).
//!
//! Two kinds of operations are exposed:
//! - `add_filter_ips`: enqueue resolved IPs for background addition to a
//!   filter entry's ipset/nftset (identified by its `(rule_idx, filter_idx)`
//!   position — rules and filter entries have no name of their own).
//! - `matches_answer_ip`: test resolved IPs against one or more nftsets for
//!   answer-ip checks. This mirrors chinadns-ng: the set is queried
//!   test: the set is queried through netlink at query time, so the operator
//!   can update chnroute-style sets without restarting pathdns.
//!
//! IP additions are batched: a background thread drains a bounded channel, sorts jobs by
//! (set, ip), deduplicates adjacent duplicates, and sends them in a single multi-element
//! netlink message per set.
//!
//! Membership tests are batched too: each key has a distinct GETSETELEM sequence,
//! several sets share one netlink send, and concurrent lookups use a small pool
//! of netlink sockets instead of one global socket. Netlink errors/timeouts are
//! returned to callers instead of being treated as a confirmed non-match.

mod client;
mod codec;
mod config;
mod socket;
mod worker;

use crate::config::{AnswerIpMatcher, CompiledAnswerIpSets, IpSetConfig};
use crate::querylog::{thread_shard, ShardedCounter};
use anyhow::{anyhow, Result};
pub(crate) use client::Progress;
use client::{BatchTestSummary, NetfilterClient, RequestOutcome};
use config::SetName;
pub use config::{NftFamily, NftSetRef};
use rustc_hash::FxHashSet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;
use tokio::sync::mpsc;
use worker::{spawn_add_worker, AddJob};

struct LookupJob {
    sets: Arc<CompiledAnswerIpSets>,
    ips: smallvec::SmallVec<[IpAddr; 4]>,
    has_include: bool,
    progress: Progress,
    reply: tokio::sync::oneshot::Sender<LookupEvaluation>,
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
    add_rules: rustc_hash::FxHashMap<(usize, usize), usize>,
    /// Per-category once-flag; avoids log spam without unbounded string growth.
    warned: [std::sync::atomic::AtomicBool; WARN_KIND_COUNT],
    dropped_count: AtomicU64,
    add_tx: Option<mpsc::Sender<AddJob>>,
    /// A small pool of independent netlink sockets. Immediate lookups try one
    /// without waiting; queued async lookups run on dedicated worker threads.
    lookup_clients: Arc<Vec<Mutex<NetfilterClient>>>,
    lookup_queue: Option<mpsc::Sender<LookupJob>>,
    /// Test-set key lengths queried once at startup: 4 = IPv4 keys, 16 = IPv6
    /// keys, `None` = set missing or not queryable (the lookup then tries the
    /// IP's own key length, so a set created later still works).
    test_key_lens: HashMap<NftSetRef, Option<u32>>,
    test_calls: ShardedCounter,
    test_hits: ShardedCounter,
    test_errors: AtomicU64,
    test_timeouts: AtomicU64,
    test_total_us: ShardedCounter,
}

impl IpSetManager {
    pub fn new(cfg: &IpSetConfig, workers: usize, max_inflight: usize) -> Result<Self> {
        let mut netfilter_client = NetfilterClient::new()?;
        let mut add_rules = rustc_hash::FxHashMap::default();
        let mut ids = HashMap::new();
        let mut sets = Vec::new();
        for &(rule, filter, ref raw, v6) in &cfg.add_rules {
            let set = SetName::parse(raw, if v6 { 128 } else { 32 })?;
            let id = *ids.entry(set).or_insert_with_key(|set| {
                let interval = match set {
                    SetName::NftSet { family, table, set, .. } => {
                        match netfilter_client.query_nft_interval_flag(*family, table, set) {
                            Ok(flag) => flag,
                            Err(e) => {
                                crate::log_error!("netlink op=query_interval status=failed set={table}@{set} error={e:#}");
                                false
                            }
                        }
                    }
                    _ => false,
                };
                sets.push((set.clone(), interval));
                sets.len() - 1
            });
            add_rules.insert((rule, filter), id);
        }
        let add_tx = if sets.is_empty() {
            None
        } else {
            Some(spawn_add_worker(sets)?)
        };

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
            0
        } else {
            workers.clamp(1, 8)
        };
        let mut lookup_clients_vec = Vec::with_capacity(desired);
        if desired > 0 {
            lookup_clients_vec.push(Mutex::new(netfilter_client));
        }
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
        let lookup_queue = if desired == 0 {
            None
        } else {
            let (queue, rx) =
                mpsc::channel(max_inflight.clamp(1, tokio::sync::Semaphore::MAX_PERMITS));
            if spawn_lookup_workers(lookup_clients.clone(), rx) == 0 {
                return Err(anyhow!("failed to spawn nftset lookup worker"));
            }
            Some(queue)
        };
        Ok(Self {
            add_rules,
            warned: std::array::from_fn(|_| std::sync::atomic::AtomicBool::new(false)),
            dropped_count: AtomicU64::new(0),
            add_tx,
            lookup_clients,
            lookup_queue,
            test_key_lens,
            test_calls: ShardedCounter::new(desired),
            test_hits: ShardedCounter::new(desired),
            test_errors: AtomicU64::new(0),
            test_timeouts: AtomicU64::new(0),
            test_total_us: ShardedCounter::new(desired),
        })
    }

    /// Pre-filter a matcher's include/exclude sets by the key widths learned
    /// at startup. Called once for every configured matcher after the manager
    /// is created, so lookups can skip the compatibility checks per query.
    pub fn compile_matcher(&self, matcher: &mut AnswerIpMatcher) {
        let compile = |sets: &[NftSetRef], ipv4: bool| -> Arc<[NftSetRef]> {
            let mut seen = FxHashSet::default();
            sets.iter()
                .filter(|set| seen.insert(*set))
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

    /// Blocking probe for the `/api/nftset-test` diagnostic endpoint.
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
        let started = Instant::now();
        let result = if self.lookup_clients.is_empty() {
            NetfilterClient::new().and_then(|mut c| c.test_nft_set(set, ip, 0))
        } else if let Some(mut c) = lock_pool_client(&self.lookup_clients, true) {
            c.test_nft_set(set, ip, 0)
        } else {
            return NftSetProbe::Error("nftset lookup mutex poisoned".into());
        };
        let elapsed = started.elapsed().as_micros().min(u64::MAX as u128) as u64;
        self.record_test(matches!(result, Ok(RequestOutcome::Hit)), elapsed);
        match result {
            Ok(RequestOutcome::Hit) => NftSetProbe::Present,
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

    /// Attempt a multi-IP / multi-set lookup without blocking a Tokio worker.
    /// Returns `None` when no lookup socket is idle or a reply was not
    /// immediately available, so the caller can fall back to the worker queue.
    pub(crate) fn try_matches_answer_ip(
        &self,
        matcher: &AnswerIpMatcher,
        ips: &[IpAddr],
        progress: &mut Progress,
    ) -> Option<bool> {
        let has_include = !matcher.include.is_empty();
        if ips.is_empty() {
            return Some(!has_include);
        }
        let sets = matcher.compiled.as_deref()?;
        // A single compatible set needs neither family splitting nor a batch summary.
        if let [ip] = ips {
            let (include, exclude) = if ip.is_ipv4() {
                (&*sets.include_v4, &*sets.exclude_v4)
            } else {
                (&*sets.include_v6, &*sets.exclude_v6)
            };
            match (include, exclude) {
                ([], _) if has_include => return Some(false),
                ([], []) => return Some(true),
                ([set], []) | ([], [set]) => {
                    let mut client = lock_pool_client(&self.lookup_clients, false)?;
                    let started = Instant::now();
                    let result = client.test_nft_set(set, *ip, libc::MSG_DONTWAIT);
                    drop(client);
                    let hit = match result {
                        Ok(RequestOutcome::Hit) => true,
                        Ok(RequestOutcome::Absent) => false,
                        _ => return None, // Retry on the blocking worker.
                    };
                    self.record_test(hit, elapsed_micros(started));
                    return Some(hit == has_include);
                }
                _ => {}
            }
        }
        if ips.len() > Progress::LIMIT {
            return None;
        }
        let mut client = lock_pool_client(&self.lookup_clients, false)?;
        let evaluation = evaluate_lookup_ips(
            &mut client,
            sets,
            has_include,
            ips,
            libc::MSG_DONTWAIT,
            *progress,
        );
        drop(client);
        if let LookupEvaluation::Completed {
            decision, summary, ..
        } = &evaluation
        {
            if let Some(s) = summary {
                *progress = s.progress;
            }
            let matched = decision.as_bool()?;
            self.record_evaluation(&evaluation);
            return Some(matched);
        }
        None
    }

    /// Retry on a dedicated worker when the immediate probe could not decide.
    pub(crate) async fn queue_answer_ip(
        &self,
        matcher: &AnswerIpMatcher,
        ips: &[IpAddr],
        progress: Progress,
    ) -> Result<bool> {
        let sets = matcher
            .compiled
            .as_ref()
            .ok_or_else(|| anyhow!("answer-ip matcher not compiled"))?;
        // Reserve before copying the response. Cancelled lookups can remain
        // queued after the corresponding DNS request releases its permit.
        let queue = self
            .lookup_queue
            .as_ref()
            .ok_or_else(|| anyhow!("nftset lookup disabled"))?;
        let permit = queue.try_reserve().map_err(|err| {
            let error = anyhow!("nftset lookup queue: {err}");
            self.record_error(&error, 0);
            error
        })?;
        let (reply, rx) = tokio::sync::oneshot::channel();
        permit.send(LookupJob {
            sets: Arc::clone(sets),
            ips: smallvec::SmallVec::from_slice(ips),
            has_include: !matcher.include.is_empty(),
            progress,
            reply,
        });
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

    fn record_test(&self, hit: bool, elapsed_us: u64) {
        self.record_timing(elapsed_us);
        if hit {
            self.test_hits.fetch_add(1, AtomicOrdering::Relaxed);
        }
    }

    fn record_summary(&self, summary: &BatchTestSummary, elapsed_us: u64) {
        self.record_test(summary.any_hit(), elapsed_us);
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

    /// Replay the recorded action, never re-evaluate mutable answer-ip rules.
    /// Multiple filters may target the same set. Deduplicate before the bounded
    /// queue so duplicate addresses cannot crowd out other restored entries.
    pub(crate) fn restore_add_ips(&self, cache: &crate::cache::DnsCache) {
        if self.add_tx.is_none() {
            return;
        }
        let mut targets = rustc_hash::FxHashMap::<usize, FxHashSet<IpAddr>>::default();
        cache.for_each_add_ip(|rule, filter, packet, end| {
            if let Some(&id) = self.add_rules.get(&(rule, filter)) {
                let ips = crate::dns::answer_ips(packet, end);
                targets
                    .entry(id)
                    .or_default()
                    .extend(ips.into_iter().filter(|ip| !is_special_use(*ip)));
            }
        });
        for (id, ips) in targets {
            crate::log_debug!(
                "add_ip persist=restore target={id} unique_ips={}",
                ips.len()
            );
            self.enqueue_ips(id, ips.into_iter());
        }
    }

    pub fn add_filter_ips(&self, rule_idx: usize, filter_idx: usize, ips: &[IpAddr]) {
        if let Some(&id) = self.add_rules.get(&(rule_idx, filter_idx)) {
            self.enqueue_ips(id, ips.iter().copied().filter(|ip| !is_special_use(*ip)));
        }
    }

    fn enqueue_ips(&self, set_id: usize, mut source: impl Iterator<Item = IpAddr>) {
        let Some(tx) = &self.add_tx else { return };
        loop {
            let ips: smallvec::SmallVec<[_; worker::JOB_SIZE]> =
                source.by_ref().take(worker::JOB_SIZE).collect();
            if ips.is_empty() {
                break;
            }
            match tx.try_send(AddJob { set_id, ips }) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(job)) => {
                    let n = job.ips.len() as u64;
                    let dropped = self.dropped_count.fetch_add(n, AtomicOrdering::Relaxed) + n;
                    self.warn_once(
                        WarnKind::AddQueueFull,
                        anyhow!("ipset/nftset add queue is full; {dropped} IPs dropped so far"),
                    );
                }
                Err(mpsc::error::TrySendError::Closed(job)) => {
                    self.dropped_count
                        .fetch_add(job.ips.len() as u64, AtomicOrdering::Relaxed);
                    self.warn_once(
                        WarnKind::AddWorkerExited,
                        anyhow!("ipset/nftset add worker exited; IPs will not be added"),
                    );
                }
            }
        }
    }

    pub fn dropped_ips(&self) -> u64 {
        self.dropped_count.load(AtomicOrdering::Relaxed)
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

fn spawn_lookup_workers(
    clients: Arc<Vec<Mutex<NetfilterClient>>>,
    rx: mpsc::Receiver<LookupJob>,
) -> usize {
    let queue = Arc::new(Mutex::new(rx));
    let mut spawned = 0usize;
    for index in 0..clients.len() {
        let clients = Arc::clone(&clients);
        let queue = Arc::clone(&queue);
        let worker = std::thread::Builder::new()
            .name(format!("pathdns-nftset-{index}"))
            .spawn(move || {
                loop {
                    // Only dequeue under the lock. Netlink calls run in parallel.
                    let job = queue.lock().ok().and_then(|mut rx| rx.blocking_recv());
                    let Some(job) = job else { break };
                    if job.reply.is_closed() {
                        continue;
                    }
                    if let Some(mut client) = lock_pool_client(&clients, true) {
                        if job.reply.is_closed() {
                            continue;
                        }
                        let result = evaluate_lookup_ips(
                            &mut client,
                            &job.sets,
                            job.has_include,
                            &job.ips,
                            0,
                            job.progress,
                        );
                        drop(client);
                        let _ = job.reply.send(result);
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

/// Runtime workers never wait for a busy socket. Dedicated workers can
/// block on their starting socket after checking the rest of the pool.
fn lock_pool_client<'a>(
    clients: &'a [Mutex<NetfilterClient>],
    wait: bool,
) -> Option<MutexGuard<'a, NetfilterClient>> {
    // Prefer the worker's own socket, then try other idle sockets.
    if clients.is_empty() {
        return None;
    }
    let start = thread_shard(clients.len());
    let (before, after) = clients.split_at(start);
    for client in after.iter().chain(before) {
        if let Ok(guard) = client.try_lock() {
            return Some(guard);
        }
    }
    if wait {
        clients[start].lock().ok()
    } else {
        None
    }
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
    sets: &CompiledAnswerIpSets,
    has_include: bool,
    ips: &[IpAddr],
    flags: i32,
    progress: Progress,
) -> LookupEvaluation {
    let mut v4_buf: smallvec::SmallVec<[IpAddr; 4]> = smallvec::SmallVec::new();
    let mut v6_buf: smallvec::SmallVec<[IpAddr; 4]> = smallvec::SmallVec::new();
    let (v4, v6) = split_and_dedup_ips(ips, &mut v4_buf, &mut v6_buf);
    let mut groups = smallvec::SmallVec::new();
    extend_prefiltered_groups(&mut groups, &sets.include_v4, &sets.include_v6, v4, v6);
    let include_count = groups.len();
    if has_include && include_count == 0 {
        return LookupEvaluation::Completed {
            decision: LookupDecision::NotMatched,
            summary: None,
            elapsed_us: 0,
        };
    }
    extend_prefiltered_groups(&mut groups, &sets.exclude_v4, &sets.exclude_v6, v4, v6);
    if groups.is_empty() {
        return LookupEvaluation::Completed {
            decision: LookupDecision::Matched,
            summary: None,
            elapsed_us: 0,
        };
    }

    // Defer large lookups before issuing any requests on the Tokio thread.
    if flags != 0 && !client.fits_inline(&groups) {
        return LookupEvaluation::Completed {
            decision: LookupDecision::Incomplete,
            summary: None,
            elapsed_us: 0,
        };
    }
    let started = Instant::now();
    let result = client.test_groups(&groups, flags, progress, |summary| {
        decide_summary(summary, has_include, include_count).is_some()
    });
    let elapsed_us = elapsed_micros(started);
    match result {
        Ok(summary) => {
            let decision = decide_summary(&summary, has_include, include_count)
                .unwrap_or(LookupDecision::Incomplete);
            LookupEvaluation::Completed {
                decision,
                summary: Some(summary),
                elapsed_us,
            }
        }
        Err(error) => LookupEvaluation::Failed { error, elapsed_us },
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
    if exclude.iter().any(|g| g.hit) {
        return Some(LookupDecision::NotMatched);
    }
    if has_include && !include.iter().any(|g| g.hit) {
        if include.iter().any(|g| g.pending > 0) {
            return None;
        }
        if !include.iter().any(|g| g.incomplete) {
            return Some(LookupDecision::NotMatched);
        }
        return Some(LookupDecision::Incomplete);
    }
    if exclude.iter().any(|g| g.pending > 0) {
        return None;
    }
    Some(if exclude.iter().any(|g| g.incomplete) {
        LookupDecision::Incomplete
    } else {
        LookupDecision::Matched
    })
}

const LINEAR_DEDUP_LIMIT: usize = 16;

pub(super) fn split_and_dedup_ips<'a>(
    ips: &'a [IpAddr],
    v4_buf: &'a mut smallvec::SmallVec<[IpAddr; 4]>,
    v6_buf: &'a mut smallvec::SmallVec<[IpAddr; 4]>,
) -> (&'a [IpAddr], &'a [IpAddr]) {
    let Some(first) = ips.first() else {
        return (&[], &[]);
    };
    // Borrow the original slice until a duplicate or second family forces a split.
    let ipv4 = first.is_ipv4();
    let mut seen = (ips.len() > LINEAR_DEDUP_LIMIT)
        .then(|| FxHashSet::with_capacity_and_hasher(ips.len(), Default::default()));
    let mut split = false;
    for (i, &ip) in ips.iter().enumerate() {
        let unique = match &mut seen {
            Some(set) => set.insert(ip),
            None => !ips[..i].contains(&ip),
        };
        if !split {
            if unique && ip.is_ipv4() == ipv4 {
                continue;
            }
            let prefix = if ipv4 { &mut *v4_buf } else { &mut *v6_buf };
            prefix.extend_from_slice(&ips[..i]);
            split = true;
        }
        if unique {
            if ip.is_ipv4() {
                v4_buf.push(ip);
            } else {
                v6_buf.push(ip);
            }
        }
    }
    if !split {
        return if ipv4 { (ips, &[]) } else { (&[], ips) };
    }
    (v4_buf, v6_buf)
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
