//! DNS response cache with RFC-compliant TTL management.
//!
//! Entries are keyed by the query semantics that are safe to share. QNAME label
//! bytes are normalised to ASCII lowercase; header flags, DNSSEC semantics and
//! ECS are isolated. Queries carrying any other EDNS option (COOKIE, NSID,
//! CHAIN, unknown extensions) bypass this cache entirely rather than hashing
//! only the option code and ignoring its response-affecting payload.
//!
//! On a cache hit, TTLs in the response packet are patched in-place to reflect remaining time.
//!
//! RFC semantics implemented:
//! - Normal responses: minimum TTL across all answer RRs (CNAME chains included).
//! - NODATA / NXDOMAIN: `min(SOA_TTL, SOA_MINIMUM)` from the authority section (RFC 2308).
//! - SERVFAIL (RCODE 2): never cached.
//! - Truncated responses (TC bit): never cached.
//! - OPT records (type 41): excluded from TTL patching (EDNS version field, not TTL).
//!
//! Eligible expired answers can be served during a bounded refresh window.

use crate::config::{CacheConfig, RefreshPolicy, RuleCachePolicy};
use crate::dns;
use crate::hasher::Fnv1a;
use crate::persist::{atomic_write, read_bytes, read_u16, read_u32, read_u64};
use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use quick_cache::sync::{Cache, DefaultLifecycle};
use quick_cache::UnitWeighter;
use rustc_hash::FxBuildHasher;
use std::io::{BufReader, Seek, Write};
use std::path::Path;
use std::sync::atomic::{AtomicI64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub type CacheKey = u64;

/// Hash a complete DNS query excluding its two-byte client ID, using a
/// pre-computed [`dns::QueryVariant`].
///
/// The hash covers:
/// - QNAME (ASCII-lowercased, self-delimiting label encoding)
/// - QTYPE + QCLASS (exact)
/// - EDNS semantics from the variant: RD/AD/CD flags, has_opt, DO bit, EDNS
///   version, and normalised ECS source subnet.
///
/// Non-ECS/non-PADDING EDNS options set `has_extra_opts` and bypass the cache
/// before a key is used. PADDING is omitted because it does not affect content.
///
/// Resume the hash from the validated QNAME. Both the hash and its end
/// offset must come from this exact question.
pub(crate) fn cache_key_with_variant_from_qname_hash(
    query: &[u8],
    question_end: usize,
    qname_hash: Fnv1a,
    qname_hash_end: usize,
    v: &dns::QueryVariant,
    strip_ecs: bool,
) -> CacheKey {
    if query.len() < 12 || question_end < 16 || question_end > query.len() {
        return invalid_shape_key(query, question_end);
    }
    let question = &query[12..question_end];
    finish_cache_key(qname_hash, question, qname_hash_end, v, strip_ecs)
}

/// Every validated caller (resolver.rs's query-parsing path) already
/// guarantees the checked shape; reaching here means some caller skipped that
/// validation. Hash the raw bytes we do have instead of falling back to a
/// constant — a fixed hash would silently collapse every such query onto one
/// shared cache slot, letting unrelated malformed queries share answers. This
/// keeps the property "different input -> different slot" even in this
/// should-never-happen path.
fn invalid_shape_key(query: &[u8], question_end: usize) -> CacheKey {
    debug_assert!(
        false,
        "cache_key_with_variant_from_qname_hash: invalid query/question_end shape (len={}, question_end={question_end})",
        query.len()
    );
    let mut h = Fnv1a::new();
    h.write(query);
    h.write_sep();
    h.write(&question_end.to_le_bytes());
    h.finish()
}

/// Shared tail: QTYPE/QCLASS + EDNS semantics, appended after the QNAME
/// portion (`pos_after_qname`, the offset in `question` just past it) has
/// already been hashed into `h` by either caller above.
fn finish_cache_key(
    mut h: Fnv1a,
    question: &[u8],
    pos_after_qname: usize,
    v: &dns::QueryVariant,
    strip_ecs: bool,
) -> CacheKey {
    // QTYPE + QCLASS — exact match required.
    h.write(question.get(pos_after_qname..).unwrap_or(&[]));

    // EDNS semantics from pre-computed variant.
    h.write_byte(v.has_opt as u8);
    h.write_byte(v.do_bit as u8);
    h.write_byte(v.edns_version);
    h.write_byte(v.rd as u8);
    h.write_byte(v.ad as u8);
    h.write_byte(v.cd as u8);
    if strip_ecs {
        // Always hash 0 for ECS so all clients share one entry regardless of subnet.
        h.write_byte(0);
    } else {
        match v.ecs_src {
            None => h.write_byte(0),
            Some(ecs) => {
                h.write_byte(1);
                h.write(&ecs.family.to_le_bytes());
                h.write(&ecs.addr);
                h.write_byte(ecs.prefix_len);
            }
        }
    }
    // Queries with any other EDNS option bypass the cache. Keep the bit in the
    // key as defence in depth if a future caller skips that eligibility check.
    h.write_byte(v.has_extra_opts as u8);

    h.finish()
}

// Signed nanoseconds preserve sub-second insertion times. After a restart,
// a persisted entry can predate this process's monotonic origin.
const SECOND: i64 = 1_000_000_000;
fn cache_now() -> i64 {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_nanos() as i64
}

fn variant_flags(v: &dns::QueryVariant) -> u16 {
    u16::from_be_bytes([
        v.edns_version,
        (v.has_opt as u8)
            | (v.do_bit as u8) << 1
            | (v.rd as u8) << 2
            | (v.ad as u8) << 3
            | (v.cd as u8) << 4
            | (v.has_extra_opts as u8) << 5,
    ])
}

#[derive(Debug)]
struct Entry {
    refresh_after: AtomicI64,
    failures: AtomicU8,
    stale_address: std::sync::OnceLock<bool>,
    // One allocation: complete response | TTL offsets | query header | query tail.
    // Keep hits and add-ip replay contiguous. Only persistence rebuilds the query.
    wire: Wire,
    packet_len: u16,
    question_end: u16,
    qname: Option<Arc<str>>,
    flags: u16,
    has_ecs: bool,
    inserted: i64,
    /// Effective TTL (clamped by per-rule or global min/max at write time).
    ttl: u32,
    ttl_count: u16,
    /// Index of the routing rule that cached this entry (u16::MAX = unknown).
    rule_id: u16,
    /// Actual add-ip action, or u32::MAX if none ran.
    add_ip_filter: u32,
}

// Keep common answers, offsets and the query header in one allocation.
// Larger responses spill to the heap without changing their wire format.
type Wire = smallvec::SmallVec<[u8; 96]>;

// One evicted allocation per worker. Reloads and concurrent hits may
// still reference an entry, so only overwrite it with exclusive access.
thread_local! {
    static SPARE: std::cell::Cell<Option<Arc<Entry>>> = const { std::cell::Cell::new(None) };
}

/// A successful cache write replaces the entry and its retry state.
/// Never let a late completion change the deadline of a newer answer.
#[derive(Debug)]
pub(crate) struct Refresh {
    entry: Arc<Entry>,
    pub prefetch: bool,
}

impl Refresh {
    pub fn claim(&self) -> bool {
        let next = self.entry.refresh_after.load(Ordering::Acquire);
        next <= cache_now()
            && self
                .entry
                .refresh_after
                .compare_exchange(next, i64::MAX, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
    }

    pub fn finish(self) {
        // Only a retained entry can observe this backoff. No timer or scan.
        let step = self.entry.failures.load(Ordering::Relaxed).min(5);
        let seconds = (1_i64 << step).min(30);
        self.entry.failures.store(step + 1, Ordering::Relaxed);
        self.entry.refresh_after.store(
            cache_now().saturating_add(seconds * SECOND),
            Ordering::Release,
        );
    }
}

impl Entry {
    fn pack(
        query: &[u8],
        packet: &[u8],
        end: usize,
        offsets: &[(u32, u32)],
    ) -> Option<(Wire, u16)> {
        if packet.len() > u16::MAX as usize || end > query.len() || end < 17 || end > packet.len() {
            return None;
        }
        let spare = 12 + query.len() - end + 2 * offsets.len();
        let mut wire = Wire::with_capacity(packet.len() + spare);
        wire.extend_from_slice(packet);
        let packet_len = wire.len() as u16;
        if wire.len() < end {
            return None;
        }

        wire[..2].fill(0);
        // Some upstreams normalize case. Store the original question for both messages.
        wire[12..end].copy_from_slice(&query[12..end]);
        // Keep the clamped TTL in its existing DNS field. Validate offsets
        // before narrowing them, including offsets from older cache files.
        for &(off, ttl) in offsets {
            let pos = off as usize;
            if pos < end || pos > packet_len as usize - 4 {
                return None;
            }
            wire[pos..pos + 4].copy_from_slice(&ttl.to_be_bytes());
            wire.extend_from_slice(&(off as u16).to_le_bytes());
        }
        wire.extend_from_slice(&query[..12]);
        wire.extend_from_slice(&query[end..]);
        Some((wire, packet_len))
    }

    fn age(&self, now: i64) -> u64 {
        (now.saturating_sub(self.inserted).max(0) / SECOND) as u64
    }

    fn query_start(&self) -> usize {
        self.packet_len as usize + 2 * self.ttl_count as usize
    }

    fn ttls(&self) -> impl Iterator<Item = (usize, u32)> + '_ {
        self.wire[self.packet_len as usize..self.query_start()]
            .chunks_exact(2)
            .map(|pair| {
                let pos = u16::from_le_bytes([pair[0], pair[1]]) as usize;
                let ttl = &self.wire[pos..pos + 4];
                (pos, u32::from_be_bytes([ttl[0], ttl[1], ttl[2], ttl[3]]))
            })
    }

    fn matches_variant(&self, live: &dns::QueryVariant, strip_ecs: bool) -> bool {
        if self.flags != variant_flags(live) {
            return false;
        }
        if strip_ecs {
            return true;
        }
        if !self.has_ecs {
            return live.ecs_src.is_none();
        }
        // The stored query omits the question, so OPT scanning starts directly
        // after its 12-byte header. Only ECS queries need a subnet comparison.
        live.ecs_src.is_some()
            && dns::extract_variant(&self.wire[self.query_start()..], 12).ecs_src == live.ecs_src
    }

    fn packet(&self) -> &[u8] {
        &self.wire[..self.packet_len as usize]
    }

    fn question(&self) -> &[u8] {
        &self.wire[12..self.question_end as usize]
    }

    fn qname(&self, query: &[u8]) -> Arc<str> {
        self.qname.clone().unwrap_or_else(|| {
            dns::qname_from_question(query, self.question_end as usize)
                .unwrap_or_else(|_| Arc::from(""))
        })
    }

    fn restore_query(&self, out: &mut Vec<u8>) {
        let (header, tail) = self.wire[self.query_start()..].split_at(12);
        out.clear();
        out.extend_from_slice(header);
        out.extend_from_slice(self.question());
        out.extend_from_slice(tail);
    }
}

/// Metadata returned from `get_into`; the packet bytes are written into the caller's buffer.
#[derive(Debug)]
pub struct CacheLookupMeta {
    pub refresh: Option<Refresh>,
    pub stale: bool,
    /// The entry's qname — populated only when the caller asked for it
    /// (`collect_qname`, i.e. the querylog is collecting detailed events).
    /// An `Arc` clone is a shared refcount RMW pair; on the warm-hit path
    /// with logging off it was pure waste.
    pub qname: Option<Arc<str>>,
    /// Index of the rule that originally cached this entry (u16::MAX = unknown).
    pub rule_id: u16,
}

struct KeyedLookup<'a> {
    key: CacheKey,
    query: &'a [u8],
    question_end: usize,
    client_id: u16,
    strip_ecs: bool,
    variant: &'a dns::QueryVariant,
    /// Clone the entry's qname into the result (see `CacheLookupMeta::qname`).
    collect_qname: bool,
}

/// Byproducts of a cache probe (`get_into_with_ecs_fallback`) that the slow
/// path reuses on a miss: the parsed EDNS variant and the cache key(s) already
/// computed here, so `exchange_with_dedupe` neither re-parses the additional
/// section nor recomputes the key-tail hash.
#[derive(Debug, Clone)]
pub struct CacheProbe {
    /// The query's EDNS variant, parsed once during the probe.
    pub variant: dns::QueryVariant,
    /// Cache key with ECS included (`strip_ecs = false`). Always computed.
    pub regular_key: CacheKey,
    /// Cache key with ECS stripped (`strip_ecs = true`). `Some` only when the
    /// query carried ECS *and* the regular key missed (so the probe computed
    /// it); `None` otherwise.
    pub stripped_key: Option<CacheKey>,
}

/// Per-rule cache policy with global defaults already merged in.
///
/// Computed once at startup via [`DnsCache::resolve_policy`]; the insert path reads
/// plain fields instead of walking six `Option` chains per cached response.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResolvedCachePolicy {
    /// Bypass the cache entirely for this rule.
    pub skip: bool,
    pub(crate) nodata_ttl: u32,
    pub(crate) min_ttl: u32,
    pub(crate) max_ttl: u32,
}

/// Context for a cache insert: the response packet plus the query it answers.
/// Detailed logging can retain a shared name. Other callers may omit it.
pub struct CacheInsert<'a, N = Arc<str>, Q = Bytes> {
    pub key: CacheKey,
    pub add_ip_filter: Option<usize>,
    pub qname: N,
    pub question_end: usize,
    pub query: Q,
    pub variant: dns::QueryVariant,
    pub packet: &'a [u8],
    pub parsed: &'a dns::ParsedResponse,
}

#[derive(Debug)]
pub struct DnsCache {
    // `CacheKey` is already a well-mixed FNV1a hash (see `cache_key_with_variant_from_qname_hash`), so
    // hashing it again through the cache's default hasher on every get/insert is pure
    // overhead. `FxBuildHasher` is the same fast, non-cryptographic hasher already used
    // for the singleflight/inflight sharded maps for the same reason.
    cache: Option<Cache<CacheKey, Arc<Entry>, UnitWeighter, FxBuildHasher>>,
    min_ttl: u32,
    max_ttl: u32,
    refresh: Box<[RefreshPolicy]>,
}

impl DnsCache {
    pub fn new(cfg: CacheConfig) -> Self {
        // Unweighted (each entry weighs 1), so `weight_capacity` is the entry-count
        // cap (a plain entry-count limit). TTL is enforced by
        // pathdns on read/insert, not by the map, so no expiry backend is needed.
        let cache = (cfg.capacity > 0).then(|| {
            Cache::with(
                cfg.capacity,
                cfg.capacity as u64,
                UnitWeighter,
                FxBuildHasher,
                DefaultLifecycle::default(),
            )
        });
        Self {
            cache,
            refresh: cfg.refresh,
            min_ttl: cfg.min_ttl,
            max_ttl: cfg.max_ttl,
        }
    }

    fn refresh_policy(&self, rule_id: u16) -> RefreshPolicy {
        if rule_id == u16::MAX {
            return RefreshPolicy::default();
        }
        self.refresh
            .get(usize::from(rule_id))
            .copied()
            .unwrap_or_default()
    }

    pub fn entry_count(&self) -> u64 {
        self.cache.as_ref().map(|c| c.len() as u64).unwrap_or(0)
    }

    /// Whether a response cache is configured at all (`cache.size > 0`). When
    /// false, `add` is a no-op and the resolver skips building a `CacheInsert`
    /// (and materializing the qname it would carry) entirely.
    pub fn is_enabled(&self) -> bool {
        self.cache.is_some()
    }

    pub fn capacity(&self) -> u64 {
        self.cache.as_ref().map(|c| c.capacity()).unwrap_or(0)
    }

    /// Try regular lookup first; if that misses and the query has an ECS option,
    /// retry with the ECS-stripped cache key and relaxed variant matching.
    /// This lets a strip-mode rule serve all clients from one shared cache entry.
    ///
    /// Parses the EDNS variant once and reuses it for both the key derivation and the
    /// ECS-fallback check, avoiding redundant additional-section scans. The variant is
    /// also handed back to the caller (alongside a hit, or on a miss) so the slow path
    /// can reuse it instead of re-parsing the same query a second time.
    ///
    /// Takes the whole [`dns::FastQueryInfo`] rather than individual fields:
    /// both cache keys resume from `fast.qname_wire_hash`, the QNAME hash
    /// `dns::parse_query_fast` produced during its validation walk, so the
    /// QNAME bytes are never scanned a second time here.
    ///
    /// Returns a [`CacheProbe`] carrying the parsed variant and the cache
    /// key(s) computed here, so a subsequent cache miss reuses them (for
    /// singleflight and the eventual cache write) instead of recomputing the
    /// key-tail hash in the slow path — see `CacheProbe::key_for`.
    pub fn get_into_with_ecs_fallback(
        &self,
        query: &[u8],
        fast: &dns::FastQueryInfo,
        out: &mut BytesMut,
        collect_qname: bool,
    ) -> (Option<CacheLookupMeta>, CacheProbe) {
        let question_end = fast.question_end;
        let live_v = dns::extract_variant(query, question_end);
        let regular_key = cache_key_with_variant_from_qname_hash(
            query,
            question_end,
            fast.qname_wire_hash,
            fast.qname_wire_hash_end,
            &live_v,
            false,
        );
        // Other EDNS options have response-affecting payloads that are not part
        // of the key. Return a miss without touching the cache; the slow path
        // checks the same flag and also skips singleflight and insertion.
        if live_v.has_extra_opts {
            return (
                None,
                CacheProbe {
                    variant: live_v,
                    regular_key,
                    stripped_key: None,
                },
            );
        }
        if let Some(hit) = self.lookup_into_keyed(
            KeyedLookup {
                key: regular_key,
                query,
                question_end,
                client_id: fast.id,
                strip_ecs: false,
                variant: &live_v,
                collect_qname,
            },
            out,
        ) {
            let probe = CacheProbe {
                variant: live_v,
                regular_key,
                // Not needed on a hit; the slow path isn't reached.
                stripped_key: None,
            };
            return (Some(hit), probe);
        }
        // Miss on the regular key. If the query carries ECS, also probe the
        // ECS-stripped key (and remember it for the slow path to reuse).
        let mut stripped_key = None;
        let hit = if live_v.ecs_src.is_some() {
            let sk = cache_key_with_variant_from_qname_hash(
                query,
                question_end,
                fast.qname_wire_hash,
                fast.qname_wire_hash_end,
                &live_v,
                true,
            );
            stripped_key = Some(sk);
            self.lookup_into_keyed(
                KeyedLookup {
                    key: sk,
                    query,
                    question_end,
                    client_id: fast.id,
                    strip_ecs: true,
                    variant: &live_v,
                    collect_qname,
                },
                out,
            )
        } else {
            None
        };
        let probe = CacheProbe {
            variant: live_v,
            regular_key,
            stripped_key,
        };
        (hit, probe)
    }

    /// Merge a rule's cache policy over the global defaults.
    /// Call once per rule at startup; pass the result to every `add`.
    ///
    /// `nodata_ttl` (the fallback TTL for a negative response that carries no SOA)
    /// is `0`, so such responses fall to `min_ttl` — there is no separate nodata
    /// knob here. A fixed `RCODE://` server's own `?ttl=` overrides it at the
    /// call site instead (see `resolver::exchange_with_dedupe`).
    pub fn resolve_policy(&self, policy: Option<&RuleCachePolicy>) -> ResolvedCachePolicy {
        ResolvedCachePolicy {
            skip: policy.is_some_and(|p| p.skip),
            nodata_ttl: 0,
            min_ttl: policy.and_then(|p| p.min_ttl).unwrap_or(self.min_ttl),
            max_ttl: policy.and_then(|p| p.max_ttl).unwrap_or(self.max_ttl),
        }
    }

    pub fn add(
        &self,
        ins: CacheInsert<'_, impl Into<Option<Arc<str>>>, impl AsRef<[u8]>>,
        policy: &ResolvedCachePolicy,
        rule_id: u16,
    ) -> bool {
        let Some(cache) = &self.cache else {
            return false;
        };
        if ins.variant.has_extra_opts {
            return false;
        }
        if dns::is_truncated(ins.packet) {
            return false;
        }

        let Some(qtype) = dns::question_qtype(ins.packet, ins.question_end) else {
            return false;
        };

        // Apply min/max at write time so the stored TTL governs entry lifetime.
        let Some((raw_ttl, ttl_offsets)) = ins.parsed.effective_ttl_and_offsets(
            qtype,
            policy.nodata_ttl,
            policy.min_ttl,
            policy.max_ttl,
        ) else {
            return false;
        };

        // An immediately expired entry can evict a live one.
        if raw_ttl == 0 {
            // A valid but uncacheable replacement (e.g. NXDOMAIN without
            // an SOA) must not leave the former positive answer in use.
            let refresh = self.refresh_policy(rule_id);
            if refresh.prefetch || refresh.serve_stale != 0 {
                cache.remove_if(&ins.key, |old| {
                    old.rule_id == rule_id
                        && old.matches_variant(&ins.variant, false)
                        && ins
                            .query
                            .as_ref()
                            .get(12..ins.question_end)
                            .is_some_and(|q| dns::questions_match(old.question(), q))
                });
            }
            return false;
        }

        let Some((wire, packet_len)) = Entry::pack(
            ins.query.as_ref(),
            ins.packet,
            ins.question_end,
            &ttl_offsets,
        ) else {
            return false;
        };
        let value = Entry {
            refresh_after: AtomicI64::new(0),
            failures: AtomicU8::new(0),
            stale_address: Default::default(),
            wire,
            packet_len,
            qname: ins.qname.into(),
            question_end: ins.question_end as u16,
            flags: variant_flags(&ins.variant),
            has_ecs: ins.variant.ecs_src.is_some(),
            inserted: cache_now(),
            ttl: raw_ttl,
            ttl_count: ttl_offsets.len() as u16,
            rule_id,
            add_ip_filter: ins
                .add_ip_filter
                .and_then(|i| u32::try_from(i).ok())
                .unwrap_or(u32::MAX),
        };
        let entry = match SPARE.take() {
            Some(mut old) => match Arc::get_mut(&mut old) {
                Some(slot) => {
                    *slot = value;
                    old
                }
                None => Arc::new(value),
            },
            None => Arc::new(value),
        };
        let mut evicted = Default::default();
        cache.insert_with_lifecycle(ins.key, entry, &mut evicted);
        if let Some((_, old)) = evicted
            .into_iter()
            .flatten()
            .find(|(_, e)| !e.wire.spilled())
        {
            SPARE.set(Some(old));
        }
        true
    }

    /// Core lookup implementation for the `_into` path: accepts a pre-computed cache key and
    /// the live query's pre-computed `QueryVariant` so neither needs to be re-derived here.
    fn lookup_into_keyed(
        &self,
        lookup: KeyedLookup<'_>,
        out: &mut BytesMut,
    ) -> Option<CacheLookupMeta> {
        let cache = self.cache.as_ref()?;
        let question = lookup.query.get(12..lookup.question_end)?;
        let entry = cache.get(&lookup.key)?;
        if !dns::questions_match(entry.question(), question)
            || !entry.matches_variant(lookup.variant, lookup.strip_ecs)
        {
            return None;
        }

        let now = cache_now();
        let age = entry.age(now);
        let packet = entry.packet();
        let refresh = self.refresh_policy(entry.rule_id);
        let stale = age >= u64::from(entry.ttl);
        let stale_ttl = if stale {
            let end = u64::from(entry.ttl) + u64::from(refresh.serve_stale);
            if age >= end {
                cache.remove_if(&lookup.key, |current| Arc::ptr_eq(current, &entry));
                return None;
            }
            let v = lookup.variant;
            if entry.rule_id == u16::MAX
                || v.do_bit
                || v.ad
                || v.cd
                || v.ecs_src.is_some()
                || v.has_extra_opts
                || v.edns_version != 0
                || !*entry.stale_address.get_or_init(|| {
                    let q = question.len() - 4;
                    let ty = u16::from_be_bytes([question[q], question[q + 1]]);
                    matches!(ty, 1 | 28)
                        && dns::header_rcode(packet) == 0
                        && packet[3] & 0x20 == 0
                        && dns::answer_ips(packet, lookup.question_end)
                            .iter()
                            .any(|ip| ip.is_ipv4() == (ty == 1))
                })
            {
                return None;
            }
            (end - age).min(5) as u32
        } else {
            0
        };

        out.clear();
        out.reserve(packet.len());
        out.extend_from_slice(&lookup.client_id.to_be_bytes());
        out.extend_from_slice(&packet[2..12]);
        out.extend_from_slice(question);
        out.extend_from_slice(&packet[lookup.question_end..]);
        if age != 0 {
            for (pos, ttl) in entry.ttls() {
                let ttl = if stale {
                    stale_ttl
                } else {
                    ttl.saturating_sub(age as u32)
                };
                out[pos..pos + 4].copy_from_slice(&ttl.to_be_bytes());
            }
        }
        let due = stale
            || (refresh.prefetch
                && entry.ttl >= 5
                && now.saturating_sub(entry.inserted) >= i64::from(entry.ttl) * (SECOND / 10 * 9)
                && dns::header_rcode(packet) == 0
                && packet[6..8] != [0, 0]);
        Some(CacheLookupMeta {
            stale,
            qname: lookup.collect_qname.then(|| entry.qname(lookup.query)),
            rule_id: entry.rule_id,
            refresh: (due && entry.refresh_after.load(Ordering::Relaxed) <= now).then_some(
                Refresh {
                    entry,
                    prefetch: !stale,
                },
            ),
        })
    }

    pub(crate) fn invalidate_refresh(&self, key: CacheKey, refresh: &Refresh) {
        if let Some(cache) = &self.cache {
            cache.remove_if(&key, |entry| Arc::ptr_eq(entry, &refresh.entry));
        }
    }

    /// Replay only live entries whose original filter chain executed add-ip.
    pub(crate) fn for_each_add_ip(&self, mut f: impl FnMut(usize, usize, &[u8], usize)) {
        let Some(cache) = &self.cache else {
            return;
        };
        let now = cache_now();
        for (_, entry) in cache.iter() {
            if entry.add_ip_filter == u32::MAX || entry.rule_id == u16::MAX {
                continue;
            }
            if entry.age(now) >= entry.ttl as u64 {
                continue;
            }
            f(
                entry.rule_id as usize,
                entry.add_ip_filter as usize,
                entry.packet(),
                entry.question_end as usize,
            );
        }
    }

    /// Copy live entries from `source` into `self` when `keep` says the entry is
    /// still valid under the new routing snapshot. The source cache is left
    /// untouched (an in-flight query from the old generation may still use it)
    /// and entries keep their original insertion time/TTL so remaining lifetime
    /// is preserved.
    pub fn copy_entries_from<F>(&self, source: &DnsCache, mut keep: F) -> usize
    where
        F: FnMut(u16, &str) -> bool,
    {
        let (Some(dest), Some(src)) = (&self.cache, &source.cache) else {
            return 0;
        };
        let now = cache_now();
        let mut copied = 0usize;
        let mut buf = [0; 253];

        for (key, entry) in src.iter() {
            if entry.age(now) >= entry.ttl as u64 {
                continue;
            }
            let name = if let Some(name) = entry.qname.as_deref() {
                std::borrow::Cow::Borrowed(name)
            } else {
                let Ok(name) = dns::decode_question_name(entry.question(), &mut buf) else {
                    continue;
                };
                name
            };
            if !keep(entry.rule_id, &name) {
                continue;
            }
            dest.insert(key, entry);
            copied += 1;
        }
        copied
    }

    /// Persist all live cache entries to `path` (atomic: writes to `.tmp` then renames).
    /// `fingerprint` is a hash of routing/cache config fields; written to the file so that
    /// a cache built under a different config is rejected on load rather than misapplied.
    pub fn save_to_file(&self, path: &Path, fingerprint: u64) -> Result<usize> {
        let Some(cache) = &self.cache else {
            return Ok(0);
        };

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // Stream entries without pinning the entire cache during disk I/O.
        // Patch the count in the temporary file before atomic publication.
        let mut count = 0usize;
        atomic_write(path, |w| {
            crate::persist::write_header(w, b"PDNSC014", fingerprint, 0)?;
            let mut query = Vec::new();
            let now = cache_now();
            for (key, entry) in cache.iter() {
                let remaining = (entry.ttl as u64).saturating_sub(entry.age(now));
                if remaining == 0 {
                    if entry.age(now)
                        >= u64::from(entry.ttl)
                            + u64::from(self.refresh_policy(entry.rule_id).serve_stale)
                    {
                        cache.remove_if(&key, |current| Arc::ptr_eq(current, &entry));
                    }
                    continue;
                }
                count += 1;
                let expire_unix = now_unix + remaining;

                w.write_all(&key.to_le_bytes())?;
                w.write_all(&expire_unix.to_le_bytes())?;
                w.write_all(&entry.ttl.to_le_bytes())?;

                let question = entry.question();
                w.write_all(&(question.len() as u32).to_le_bytes())?;
                w.write_all(question)?;

                let packet = entry.packet();
                w.write_all(&(packet.len() as u32).to_le_bytes())?;
                w.write_all(packet)?;

                entry.restore_query(&mut query);
                w.write_all(&(query.len() as u32).to_le_bytes())?;
                w.write_all(&query)?;

                let name = entry.qname(&query);
                let qname = name.as_bytes();
                w.write_all(&(qname.len() as u32).to_le_bytes())?;
                w.write_all(qname)?;

                w.write_all(&u32::from(entry.ttl_count).to_le_bytes())?;
                for (off, original_ttl) in entry.ttls() {
                    w.write_all(&(off as u32).to_le_bytes())?;
                    w.write_all(&original_ttl.to_le_bytes())?;
                }

                w.write_all(&entry.rule_id.to_le_bytes())?;
                w.write_all(&entry.add_ip_filter.to_le_bytes())?;
            }
            w.rewind()?;
            crate::persist::write_header(w, b"PDNSC014", fingerprint, u32::try_from(count)?)
        })?;
        Ok(count)
    }

    pub(crate) fn load_entries(
        &self,
        path: &Path,
        fingerprint: u64,
        keep_names: bool,
    ) -> Result<usize> {
        let Some(cache) = &self.cache else {
            return Ok(0);
        };
        let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
        let mut r = BufReader::new(file);

        let count =
            crate::persist::read_and_check_header(&mut r, b"PDNSC014", fingerprint, "cache")?
                as usize;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let now = cache_now();

        let mut loaded = 0usize;
        let mut question = Vec::new();
        let mut packet = Vec::new();
        let mut query = Vec::new();
        let mut qname_bytes = Vec::new();
        let mut offsets = dns::TtlOffsets::new();
        for _ in 0..count {
            let key = read_u64(&mut r)?;
            let expire_unix = read_u64(&mut r)?;
            let raw_ttl = read_u32(&mut r)?;

            read_bytes(&mut r, &mut question)?;
            read_bytes(&mut r, &mut packet)?;
            read_bytes(&mut r, &mut query)?;
            read_bytes(&mut r, &mut qname_bytes)?;
            let offsets_count = read_u32(&mut r)? as usize;
            // A DNS packet's RR counts are u16 fields in the wire format, so no
            // legitimate entry has more offsets than this; reject a corrupt file
            // instead of speculatively reserving up to 32 GiB from one bad u32.
            anyhow::ensure!(
                offsets_count <= u16::MAX as usize,
                "cache file: TTL-offset count too large ({offsets_count}); file is likely corrupt"
            );
            offsets.clear();
            offsets.reserve(offsets_count);
            for _ in 0..offsets_count {
                let off = read_u32(&mut r)?;
                let original_ttl = read_u32(&mut r)?;
                offsets.push((off, original_ttl));
            }

            let entry_rule_id = read_u16(&mut r)?;
            let add_ip_filter = read_u32(&mut r)?;

            // Skip expired entries.
            if expire_unix <= now_unix {
                continue;
            }

            let remaining = expire_unix.saturating_sub(now_unix);
            let age_secs = (raw_ttl as u64).saturating_sub(remaining);
            let inserted = now - age_secs as i64 * SECOND;

            let qname = match std::str::from_utf8(&qname_bytes) {
                Ok(s) => keep_names.then(|| Arc::from(s)),
                Err(_) => continue,
            };

            let question_end = 12 + question.len();
            if query.get(12..question_end) != Some(&question[..])
                || !dns::response_matches(&packet, &question)
            {
                continue;
            }
            let Some((wire, packet_len)) = Entry::pack(&query, &packet, question_end, &offsets)
            else {
                continue;
            };
            let variant = dns::extract_variant(&query, question_end);
            let entry = Arc::new(Entry {
                refresh_after: AtomicI64::new(0),
                failures: AtomicU8::new(0),
                stale_address: Default::default(),
                wire,
                packet_len,
                qname,
                question_end: question_end as u16,
                flags: variant_flags(&variant),
                has_ecs: variant.ecs_src.is_some(),
                inserted,
                ttl: raw_ttl,
                ttl_count: offsets.len() as u16,
                rule_id: entry_rule_id,
                add_ip_filter,
            });

            cache.insert(key, entry);
            loaded += 1;
        }

        Ok(loaded)
    }
}
