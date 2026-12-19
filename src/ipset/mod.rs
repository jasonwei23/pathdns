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
//! of netlink sockets instead of one global socket.

mod client;
mod codec;
mod config;
mod socket;
mod worker;

use crate::config::IpSetConfig;
use anyhow::{anyhow, Result};
use client::{NetfilterClient, NftSetTestReply};
use config::SetName;
pub use config::{NftFamily, NftSetRef};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Instant;
use worker::{spawn_add_worker, AddJob};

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
    /// A small pool of independent netlink sockets. `answer-ip` lookups pick
    /// one per batch so concurrent DNS workers do not serialize behind a
    /// single socket. Netlink requests are synchronous kernel operations;
    /// callers on an async runtime run them on a blocking thread (see
    /// `resolver::answer_ip_matches`).
    lookup_clients: Vec<Mutex<NetfilterClient>>,
    lookup_next: AtomicUsize,
    /// Test-set key lengths queried once at startup: 4 = IPv4 keys, 16 = IPv6
    /// keys, `None` = set missing or not queryable (the lookup then tries the
    /// IP's own key length, so a set created later still works).
    test_key_lens: HashMap<NftSetRef, Option<u32>>,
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
            std::thread::available_parallelism()
                .map_or(1, |n| n.get())
                .clamp(1, 8)
        };
        let mut lookup_clients = vec![Mutex::new(netfilter_client)];
        for _ in 1..desired {
            match NetfilterClient::new() {
                Ok(client) => lookup_clients.push(Mutex::new(client)),
                Err(e) => {
                    crate::log_debug!(
                        "netlink lookup pool limited={} requested={desired} error={e:#}",
                        lookup_clients.len()
                    );
                    break;
                }
            }
        }

        Ok(Self {
            add_rules,
            interval_nft_sets,
            warned: std::array::from_fn(|_| std::sync::atomic::AtomicBool::new(false)),
            dropped_count,
            add_tx,
            lookup_clients,
            lookup_next: AtomicUsize::new(0),
            test_key_lens,
            test_calls: AtomicU64::new(0),
            test_hits: AtomicU64::new(0),
            test_errors: AtomicU64::new(0),
            test_timeouts: AtomicU64::new(0),
            test_total_us: AtomicU64::new(0),
        })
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
        self.probe(set, ip, false).unwrap_or(NftSetProbe::Timeout)
    }

    /// Avoid scheduling a blocking task for the common single lookup.
    /// A delayed reply is ignored by sequence number on the next lookup.
    pub(crate) fn try_match(
        &self,
        matcher: &crate::config::AnswerIpMatcher,
        ip: IpAddr,
    ) -> Option<bool> {
        let (set, invert) = match (&matcher.include[..], &matcher.exclude[..]) {
            ([set], []) => (set, false),
            ([], [set]) => (set, true),
            _ => return None,
        };
        match self.probe(set, ip, true)? {
            NftSetProbe::Present => Some(!invert),
            NftSetProbe::Absent | NftSetProbe::Skipped(_) => Some(invert),
            _ => None,
        }
    }

    fn probe(&self, set: &NftSetRef, ip: IpAddr, immediate: bool) -> Option<NftSetProbe> {
        if !set_family_can_hold_ip(set.family, ip) {
            return Some(NftSetProbe::Skipped(format!(
                "set family {} cannot hold {}",
                set.family, ip
            )));
        }
        if let Some(Some(key_len)) = self.test_key_lens.get(set) {
            let ip_len = if ip.is_ipv4() { 4 } else { 16 };
            if *key_len != ip_len {
                return Some(NftSetProbe::Skipped(format!(
                    "set key length {key_len} does not match {}",
                    ip
                )));
            }
        }
        let mut client = if immediate {
            self.try_lock_lookup_client()?
        } else {
            match self.lock_lookup_client() {
                Some(client) => client,
                None => return Some(NftSetProbe::Error("nftset lookup mutex poisoned".into())),
            }
        };
        let started = Instant::now();
        let result = client.test_nft_set(set, ip, if immediate { libc::MSG_DONTWAIT } else { 0 });
        drop(client);
        if immediate && matches!(result, Err(_) | Ok(NftSetTestReply::Timeout)) {
            return None;
        }
        let elapsed = started.elapsed().as_micros().min(u64::MAX as u128) as u64;
        self.test_total_us
            .fetch_add(elapsed, AtomicOrdering::Relaxed);
        self.test_calls.fetch_add(1, AtomicOrdering::Relaxed);
        Some(match result {
            Ok(NftSetTestReply::Present) => {
                self.test_hits.fetch_add(1, AtomicOrdering::Relaxed);
                NftSetProbe::Present
            }
            Ok(NftSetTestReply::Absent) => NftSetProbe::Absent,
            Ok(NftSetTestReply::Timeout) => {
                self.test_timeouts.fetch_add(1, AtomicOrdering::Relaxed);
                NftSetProbe::Timeout
            }
            Err(err) => {
                self.test_errors.fetch_add(1, AtomicOrdering::Relaxed);
                NftSetProbe::Error(format!("{err:#}"))
            }
        })
    }

    /// Evaluate an `answer-ip` matcher against a resolved response's IPs:
    /// matches when any IP is in an include set (or there are no include sets)
    /// AND no IP is in an exclude set.
    pub fn matches_answer_ip(
        &self,
        matcher: &crate::config::AnswerIpMatcher,
        ips: &[IpAddr],
    ) -> bool {
        if ips.is_empty() {
            return matcher.include.is_empty();
        }
        let Some(mut client) = self.lock_lookup_client() else {
            self.warn_once(
                WarnKind::TestFailed,
                anyhow!("netlink op=test status=failed error=lookup mutex poisoned"),
            );
            return matcher.include.is_empty();
        };
        if !matcher.include.is_empty()
            && !self.any_hit_with_client(&mut client, &matcher.include, ips)
        {
            return false;
        }
        if matcher.exclude.is_empty() {
            return true;
        }
        !self.any_hit_with_client(&mut client, &matcher.exclude, ips)
    }

    fn any_hit_with_client(
        &self,
        client: &mut NetfilterClient,
        sets: &[NftSetRef],
        ips: &[IpAddr],
    ) -> bool {
        let groups_owned = self.lookup_groups(sets, ips);
        if groups_owned.is_empty() {
            return false;
        }
        let groups: Vec<(&NftSetRef, &[IpAddr])> = groups_owned
            .iter()
            .map(|(set, ips)| (*set, ips.as_slice()))
            .collect();
        let started = Instant::now();
        let result = client.any_ip_in_sets(&groups);
        let elapsed = started.elapsed().as_micros().min(u64::MAX as u128) as u64;
        self.test_total_us
            .fetch_add(elapsed, AtomicOrdering::Relaxed);
        match result {
            Ok(summary) => {
                self.test_calls.fetch_add(1, AtomicOrdering::Relaxed);
                if summary.hit {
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
                summary.hit
            }
            Err(err) => {
                self.test_calls.fetch_add(1, AtomicOrdering::Relaxed);
                self.test_errors.fetch_add(1, AtomicOrdering::Relaxed);
                self.warn_once(
                    WarnKind::TestFailed,
                    anyhow!("netlink op=test status=failed error={err:#}"),
                );
                false
            }
        }
    }

    fn lookup_groups<'a>(
        &self,
        sets: &'a [NftSetRef],
        ips: &[IpAddr],
    ) -> Vec<(&'a NftSetRef, Vec<IpAddr>)> {
        let mut groups = Vec::new();
        for set in sets {
            // A single GETSETELEM has one key width. Keep IPv4 and IPv6 in
            // separate requests when the set's key length could not be learned
            // at startup, instead of sending a mixed-width element list.
            for ipv4 in [true, false] {
                let eligible: Vec<IpAddr> = ips
                    .iter()
                    .copied()
                    .filter(|&ip| ip.is_ipv4() == ipv4 && self.set_accepts_ip(set, ip))
                    .collect();
                if !eligible.is_empty() {
                    groups.push((set, eligible));
                }
            }
        }
        groups
    }

    fn set_accepts_ip(&self, set: &NftSetRef, ip: IpAddr) -> bool {
        if !set_family_can_hold_ip(set.family, ip) {
            return false;
        }
        match self.test_key_lens.get(set) {
            Some(Some(key_len)) => *key_len == if ip.is_ipv4() { 4 } else { 16 },
            _ => true,
        }
    }

    fn lock_lookup_client(&self) -> Option<std::sync::MutexGuard<'_, NetfilterClient>> {
        if self.lookup_clients.is_empty() {
            return None;
        }
        let idx =
            self.lookup_next.fetch_add(1, AtomicOrdering::Relaxed) % self.lookup_clients.len();
        self.lookup_clients[idx].lock().ok()
    }

    /// Try immediate (non-blocking) access to any free lookup socket. Used by
    /// resolver workers to avoid a blocking-pool hop for the common single-IP
    /// lookup; `None` means fall back to the blocking path.
    fn try_lock_lookup_client(&self) -> Option<std::sync::MutexGuard<'_, NetfilterClient>> {
        let n = self.lookup_clients.len();
        if n == 0 {
            return None;
        }
        let start = self.lookup_next.fetch_add(1, AtomicOrdering::Relaxed) % n;
        for offset in 0..n {
            let idx = (start + offset) % n;
            if let Ok(client) = self.lookup_clients[idx].try_lock() {
                return Some(client);
            }
        }
        None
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

fn set_family_can_hold_ip(family: NftFamily, ip: IpAddr) -> bool {
    match family {
        NftFamily::Ip => ip.is_ipv4(),
        NftFamily::Ip6 => ip.is_ipv6(),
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
