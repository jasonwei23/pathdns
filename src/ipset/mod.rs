//! ipset / nftset management via native Linux netlink (NETLINK_NETFILTER).
//!
//! Foreground add-ip requests await batch confirmation before cache publication.
//! Answer checks try a nonblocking lookup and resume unfinished work on a worker.
//!
//! IP additions are batched: a background thread drains a bounded channel, sorts jobs by
//! (set, network), deduplicates keys, and sends bounded chunks per set.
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
use crate::querylog::thread_shard;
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
use tokio::sync::{mpsc, oneshot};
use worker::{spawn_add_worker, AddIps, AddJob};

struct LookupJob {
    sets: Arc<CompiledAnswerIpSets>,
    ips: smallvec::SmallVec<IpAddr, 4>,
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
    AddTimeout = 3,
}
const WARN_KIND_COUNT: usize = 4;

#[derive(Debug)]
struct AddTarget {
    id: usize,
    v6: bool,
}

#[derive(Debug)]
pub struct IpSetManager {
    /// Keyed by `(rule_idx, filter_idx)` — see `crate::config::IpSetConfig`.
    add_rules: rustc_hash::FxHashMap<(usize, usize), AddTarget>,
    /// Per-category once-flag; avoids log spam without unbounded string growth.
    warned: [std::sync::atomic::AtomicBool; WARN_KIND_COUNT],
    dropped_count: AtomicU64,
    spill_budget: Arc<tokio::sync::Semaphore>,
    add_tx: Option<mpsc::Sender<AddJob>>,
    /// A small pool of independent netlink sockets. Immediate lookups try one
    /// without waiting; queued async lookups run on dedicated worker threads.
    lookup_clients: Arc<Vec<Mutex<NetfilterClient>>>,
    lookup_queue: Option<mpsc::Sender<LookupJob>>,
    /// Test-set key lengths queried once at startup: 4 = IPv4 keys, 16 = IPv6
    /// keys, `None` = set missing or not queryable (the lookup then tries the
    /// IP's own key length, so a set created later still works).
    test_key_lens: HashMap<NftSetRef, Option<u32>>,
}

impl IpSetManager {
    pub fn new(cfg: &IpSetConfig, workers: usize, max_inflight: usize) -> Result<Self> {
        let mut netfilter_client = NetfilterClient::new()?;
        let mut add_rules = rustc_hash::FxHashMap::default();
        let mut ids = HashMap::new();
        let mut sets = Vec::new();
        for &(rule, filter, ref raw, v6) in &cfg.add_rules {
            let set = SetName::parse(raw, if v6 { 128 } else { 32 })?;
            let id = match ids.entry((set, v6)) {
                std::collections::hash_map::Entry::Occupied(e) => *e.get(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let (target, _) = e.key();
                    if let SetName::NftSet { target: nft, .. } = target {
                        anyhow::ensure!(
                            family_can_hold_ip(nft.family, !v6),
                            "wrong add-ip family for {raw}"
                        );
                        if let Err(err) = netfilter_client.interval_for_add(target, v6) {
                            if !err.is::<std::io::Error>() {
                                return Err(err);
                            }
                            eprintln!("netlink op=add_metadata set={raw} error={err:#}");
                        }
                    }
                    sets.push(target.clone());
                    *e.insert(sets.len() - 1)
                }
            };
            add_rules.insert((rule, filter), AddTarget { id, v6 });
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
            match netfilter_client.set_info(set.family, &set.table, &set.set, 0) {
                Ok(info) => {
                    test_key_lens.insert(set.clone(), info.key_len);
                }
                Err(e) => {
                    eprintln!("netlink op=query_test_set status=failed set={set} error={e:#}");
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
                Err(_) => {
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
            spill_budget: Arc::new(tokio::sync::Semaphore::new(worker::SPILL_BUDGET)),
            add_tx,
            lookup_clients,
            lookup_queue,
            test_key_lens,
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
                    let result = client.test_nft_set(set, *ip, libc::MSG_DONTWAIT);
                    let hit = match result {
                        Ok(RequestOutcome::Hit) => true,
                        Ok(RequestOutcome::Absent) => false,
                        _ => return None, // Retry on the blocking worker.
                    };
                    if !hit && !has_include {
                        client
                            .confirm_exclusion(set, *ip, libc::MSG_DONTWAIT)
                            .ok()?;
                    }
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
            self.record_error(&error);
            error
        })?;
        let (reply, rx) = tokio::sync::oneshot::channel();
        permit.send(LookupJob {
            sets: Arc::clone(sets),
            ips: smallvec::SmallVec::from(ips),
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
                ..
            } => self.record_summary(summary),
            LookupEvaluation::Completed { summary: None, .. } => {}
            LookupEvaluation::Failed { error } => {
                self.record_error(error);
            }
        }
    }

    fn record_summary(&self, summary: &BatchTestSummary) {
        if summary.errors > 0 {
            self.warn_once(
                WarnKind::TestFailed,
                anyhow!(
                    "netlink op=test status=failed error={}",
                    summary.first_error.as_deref().unwrap_or("batch error")
                ),
            );
        }
        if summary.timeouts > 0 {
            self.warn_once(
                WarnKind::TestFailed,
                anyhow!("netlink op=test status=timeout"),
            );
        }
    }

    fn record_error(&self, err: &anyhow::Error) {
        self.warn_once(
            WarnKind::TestFailed,
            anyhow!("netlink op=test status=failed error={err:#}"),
        );
    }

    /// Replay the recorded action, never re-evaluate mutable answer-ip rules.
    /// Multiple filters may target the same set. Deduplicate before the bounded
    /// queue so duplicate addresses cannot crowd out other restored entries.
    pub(crate) async fn restore_add_ips(&self, cache: &crate::cache::DnsCache) {
        if self.add_tx.is_none() {
            return;
        }
        let mut targets = rustc_hash::FxHashMap::<usize, FxHashSet<IpAddr>>::default();
        cache.for_each_add_ip(|rule, filter, packet, end| {
            if let Some(&AddTarget { id, v6 }) = self.add_rules.get(&(rule, filter)) {
                let ips = crate::dns::answer_ips(packet, end);
                targets.entry(id).or_default().extend(
                    ips.into_iter()
                        .filter(|ip| ip.is_ipv6() == v6 && !is_special_use(*ip)),
                );
            }
        });
        let mut pending: FxHashSet<_> = targets.keys().copied().collect();
        // One deadline across all sets. Await each chunk to bound queue pressure.
        let replay = async {
            'target: for (id, ips) in targets {
                let mut source = ips.into_iter();
                while source.len() != 0 {
                    let chunk = source.by_ref().take(client::ADD_CHUNK).collect();
                    if !self.write_confirmed(id, chunk).await {
                        continue 'target;
                    }
                }
                pending.remove(&id);
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), replay).await;
        if !pending.is_empty() {
            cache.retain_add_ip(|rule, filter| {
                self.add_rules
                    .get(&(rule, filter))
                    .is_some_and(|target| !pending.contains(&target.id))
            });
        }
    }

    pub async fn add_filter_ips(
        &self,
        rule_idx: usize,
        filter_idx: usize,
        mut ips: AddIps,
    ) -> bool {
        let Some(&AddTarget { id, v6 }) = self.add_rules.get(&(rule_idx, filter_idx)) else {
            return false;
        };
        ips.retain(|ip| ip.is_ipv6() == v6 && !is_special_use(*ip));
        if ips.is_empty() {
            return true;
        }
        match tokio::time::timeout(
            std::time::Duration::from_millis(50),
            self.write_confirmed(id, ips),
        )
        .await
        {
            Ok(confirmed) => confirmed,
            Err(_) => {
                self.warn_once(
                    WarnKind::AddTimeout,
                    anyhow!("add-ip confirmation timed out; replying without caching"),
                );
                false
            }
        }
    }

    async fn write_confirmed(&self, set_id: usize, ips: AddIps) -> bool {
        let (done, receipt) = oneshot::channel();
        let Some(tx) = &self.add_tx else { return false };
        // The channel bounds inline storage. Charge heap capacity only for
        // spilled answers, releasing it automatically when the worker drains them.
        let n = ips.len() as u64;
        let budget = if ips.spilled() {
            match self
                .spill_budget
                .clone()
                .try_acquire_many_owned(ips.capacity() as u32)
            {
                Ok(permit) => Some(permit),
                Err(_) => return self.queue_full(n),
            }
        } else {
            None
        };
        match tx.try_send(AddJob {
            set_id,
            ips,
            done,
            _budget: budget,
        }) {
            Ok(()) => receipt.await.unwrap_or(false),
            Err(mpsc::error::TrySendError::Full(_)) => self.queue_full(n),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.dropped_count.fetch_add(n, AtomicOrdering::Relaxed);
                self.warn_once(
                    WarnKind::AddWorkerExited,
                    anyhow!("ipset/nftset add worker exited; IPs will not be added"),
                );
                false
            }
        }
    }

    fn queue_full(&self, n: u64) -> bool {
        let dropped = self.dropped_count.fetch_add(n, AtomicOrdering::Relaxed) + n;
        self.warn_once(
            WarnKind::AddQueueFull,
            anyhow!("ipset/nftset add queue is full; {dropped} IPs dropped so far"),
        );
        false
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
            eprintln!("netlink status=failed error={err:#}");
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
                eprintln!("netlink op=lookup_worker status=spawn_failed error={err:#}");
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

fn set_accepts_family(
    set: &NftSetRef,
    ipv4: bool,
    key_lens: &HashMap<NftSetRef, Option<u32>>,
) -> bool {
    family_can_hold_ip(set.family, ipv4)
        && key_lens
            .get(set)
            .copied()
            .flatten()
            .is_none_or(|len| len == if ipv4 { 4 } else { 16 })
}

enum LookupEvaluation {
    Completed {
        decision: LookupDecision,
        summary: Option<BatchTestSummary>,
    },
    Failed {
        error: anyhow::Error,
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
    let mut v4_buf: smallvec::SmallVec<IpAddr, 4> = smallvec::SmallVec::new();
    let mut v6_buf: smallvec::SmallVec<IpAddr, 4> = smallvec::SmallVec::new();
    let (v4, v6) = split_and_dedup_ips(ips, &mut v4_buf, &mut v6_buf);
    let mut groups = smallvec::SmallVec::new();
    extend_prefiltered_groups(&mut groups, &sets.include_v4, &sets.include_v6, v4, v6);
    let include_count = groups.len();
    if has_include && include_count == 0 {
        return LookupEvaluation::Completed {
            decision: LookupDecision::NotMatched,
            summary: None,
        };
    }
    extend_prefiltered_groups(&mut groups, &sets.exclude_v4, &sets.exclude_v6, v4, v6);
    if groups.is_empty() {
        return LookupEvaluation::Completed {
            decision: LookupDecision::Matched,
            summary: None,
        };
    }

    // Defer large lookups before issuing any requests on the Tokio thread.
    if flags != 0 && !client.fits_inline(&groups) {
        return LookupEvaluation::Completed {
            decision: LookupDecision::Incomplete,
            summary: None,
        };
    }
    let result = client.test_groups(&groups, flags, progress, |summary| {
        decide_summary(summary, has_include, include_count).is_some()
    });
    match result {
        Ok(summary) => {
            let decision = decide_summary(&summary, has_include, include_count)
                .unwrap_or(LookupDecision::Incomplete);
            if matches!(decision, LookupDecision::Matched) {
                for &(set, ips) in &groups[include_count..] {
                    if let Err(error) = client.confirm_exclusion(set, ips[0], flags) {
                        if flags != 0 {
                            return LookupEvaluation::Completed {
                                decision: LookupDecision::Incomplete,
                                summary: Some(summary),
                            };
                        }
                        return LookupEvaluation::Failed { error };
                    }
                }
            }
            LookupEvaluation::Completed {
                decision,
                summary: Some(summary),
            }
        }
        Err(error) => LookupEvaluation::Failed { error },
    }
}

fn extend_prefiltered_groups<'s, 'i>(
    groups: &mut smallvec::SmallVec<(&'s NftSetRef, &'i [IpAddr]), 8>,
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
    v4_buf: &'a mut smallvec::SmallVec<IpAddr, 4>,
    v6_buf: &'a mut smallvec::SmallVec<IpAddr, 4>,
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
            prefix.extend(ips[..i].iter().copied());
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
