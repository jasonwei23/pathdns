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
use bytes::BytesMut;
use quick_cache::sync::{Cache, DefaultLifecycle};
use quick_cache::UnitWeighter;
use rustc_hash::FxBuildHasher;
use std::io::{BufRead, BufReader, Seek, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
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

// Signed milliseconds relative to process start (covers ±292 million years,
// including persisted entries restored with negative insertion timestamps) so
// short TTLs (e.g. TTL=1s) do not suffer sub-second truncation.
const NANOS_PER_SEC: u64 = 1_000_000_000;
const NANOS_PER_MS: u64 = 1_000_000;
const MS_PER_SEC: i64 = 1_000;
const STALE_TTL_SECS: u32 = 5;
const STALE_TTL_MS: i64 = STALE_TTL_SECS as i64 * MS_PER_SEC;

#[inline]
pub(crate) fn cache_now() -> i64 {
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    ORIGIN
        .get_or_init(Instant::now)
        .elapsed()
        .as_millis()
        .min(i64::MAX as u128) as i64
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

const ENTRY_POSITIVE: u8 = 1 << 0;
const ENTRY_STALE_ELIGIBLE: u8 = 1 << 1;
const ENTRY_HAS_ECS: u8 = 1 << 2;

#[derive(Debug)]
struct Entry {
    refresh_after: AtomicI64,
    stale_until: AtomicI64,
    inserted: i64,
    /// Effective TTL (clamped by per-rule or global min/max at write time).
    ttl: u32,
    // One allocation: complete response | TTL offsets | query header | query tail.
    // Header and tail are needed only for persistence or ECS comparisons.
    wire: Wire,
    qname: Option<Arc<str>>,
    packet_len: u16,
    question_end: u16,
    flags: u16,
    ttl_count: u16,
    answer_ttl_count: u16,
    /// Index of the rule that cached this entry (u16::MAX = unknown).
    rule_id: u16,
    /// Actual add-ip action, or u16::MAX if none ran.
    add_ip_filter: u16,
    meta_flags: u8,
}

// Keep common answers, offsets and the query header in one allocation.
// Larger responses spill to the heap without changing their wire format.
type Wire = smallvec::SmallVec<u8, 96>;

// One evicted allocation per worker. Reloads and concurrent hits may
// still reference an entry, so only overwrite it with exclusive access.
thread_local! {
    static SPARE: std::cell::Cell<Option<Arc<Entry>>> = const { std::cell::Cell::new(None) };
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum CacheWrite {
    Stored,
    Invalidated,
    NotStored,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefreshOutcome {
    Cancelled,
    Stored,
    Invalidated,
    TransientFailure,
    TerminalFailure,
}

/// A successful cache write replaces the entry and its retry state.
/// Never let a late completion change the deadline of a newer answer.
#[derive(Debug)]
pub(crate) struct Refresh {
    entry: Arc<Entry>,
    pub prefetch: bool,
    serve_stale: u32,
    stale_reset: bool,
}

/// Only a successful claim owns the right to release the entry.
pub(crate) struct RefreshGuard {
    pub job: Refresh,
    pub outcome: RefreshOutcome,
}

impl Refresh {
    pub fn claim(self) -> Option<RefreshGuard> {
        let slot = &self.entry.refresh_after;
        let next = slot.load(Ordering::Acquire);
        if next > cache_now()
            || slot
                .compare_exchange(next, i64::MAX, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
        {
            return None;
        }
        Some(RefreshGuard {
            job: self,
            outcome: RefreshOutcome::Cancelled,
        })
    }
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        let entry = &self.job.entry;
        let next = match self.outcome {
            RefreshOutcome::TransientFailure | RefreshOutcome::TerminalFailure => {
                let now = cache_now();
                if self.outcome == RefreshOutcome::TransientFailure
                    && !self.job.prefetch
                    && self.job.stale_reset
                    && self.job.serve_stale > 0
                    && entry.stale_eligible()
                {
                    let grace_ms = i64::from(self.job.serve_stale).saturating_mul(MS_PER_SEC);
                    let extended = now.saturating_add(grace_ms);
                    entry.stale_until.fetch_max(extended, Ordering::Release);
                }
                if self.job.prefetch {
                    // A failed speculative request must never delay a stale refresh.
                    now.saturating_add(10 * MS_PER_SEC).min(entry.deadline(0))
                } else {
                    now.saturating_add(STALE_TTL_MS)
                }
            }
            RefreshOutcome::Cancelled | RefreshOutcome::Stored | RefreshOutcome::Invalidated => {
                // Cancellation, coalescing and replacement release the claim without a penalty.
                0
            }
        };
        entry.refresh_after.store(next, Ordering::Release);
    }
}

impl Entry {
    // Live inserts and restores share the same wire layout and refresh rules.
    fn pack(
        ins: CacheInsert<'_>,
        qtype: u16,
        rule_id: u16,
        ttl: u32,
        inserted: i64,
        offsets: impl ExactSizeIterator<Item = (u32, u32)>,
        persist: bool,
    ) -> Option<Self> {
        let (query, packet, end) = (ins.query, ins.packet, ins.question_end);
        let keep_query = persist || ins.variant.ecs_src.is_some();
        if packet.len() > u16::MAX as usize || end > query.len() || end < 17 || end > packet.len() {
            return None;
        }
        let ttl_count = offsets.len();
        let spare = 2 * ttl_count
            + if keep_query {
                12 + query.len() - end
            } else {
                0
            };
        let mut wire = Wire::with_capacity(packet.len() + spare);
        wire.extend_from_slice_copy(packet);
        let packet_len = wire.len() as u16;

        wire[..2].fill(0);
        // Some upstreams normalize case. Store the original question for both messages.
        wire[12..end].copy_from_slice(&query[12..end]);
        // Keep the clamped TTL in its existing DNS field. Validate offsets
        // before narrowing them to two bytes.
        for (off, ttl) in offsets {
            let pos = off as usize;
            if pos < end || pos > packet_len as usize - 4 {
                return None;
            }
            wire[pos..pos + 4].copy_from_slice(&ttl.to_be_bytes());
            wire.extend_from_slice_copy(&(off as u16).to_le_bytes());
        }
        if keep_query {
            wire.extend_from_slice_copy(&query[..12]);
            wire.extend_from_slice_copy(&query[end..]);
        }
        let positive = ins.parsed.positive(qtype);
        let stale_eligible = ins.parsed.allows_stale(qtype)
            && packet[3] & 0x20 == 0
            && !ins.variant.do_bit
            && !ins.variant.ad
            && !ins.variant.cd
            && ins.variant.ecs_src.is_none()
            && !ins.variant.has_extra_opts
            && ins.variant.edns_version == 0;
        let has_ecs = ins.variant.ecs_src.is_some();
        let meta_flags = (if positive { ENTRY_POSITIVE } else { 0 })
            | (if stale_eligible {
                ENTRY_STALE_ELIGIBLE
            } else {
                0
            })
            | (if has_ecs { ENTRY_HAS_ECS } else { 0 });
        Some(Self {
            refresh_after: AtomicI64::new(0),
            stale_until: AtomicI64::new(i64::MIN),
            inserted,
            ttl,
            wire,
            qname: ins.qname,
            packet_len,
            question_end: ins.question_end as u16,
            flags: variant_flags(&ins.variant),
            ttl_count: ttl_count as u16,
            answer_ttl_count: ins.parsed.answer_ttl_count as u16,
            rule_id,
            add_ip_filter: ins
                .add_ip_filter
                .and_then(|i| u16::try_from(i).ok())
                .filter(|&i| i != u16::MAX)
                .unwrap_or(u16::MAX),
            meta_flags,
        })
    }

    #[inline]
    fn positive(&self) -> bool {
        self.meta_flags & ENTRY_POSITIVE != 0
    }

    #[inline]
    fn stale_eligible(&self) -> bool {
        self.meta_flags & ENTRY_STALE_ELIGIBLE != 0
    }

    #[inline]
    fn has_ecs(&self) -> bool {
        self.meta_flags & ENTRY_HAS_ECS != 0
    }

    #[inline]
    fn add_ip_filter_u32(&self) -> u32 {
        if self.add_ip_filter == u16::MAX {
            u32::MAX
        } else {
            u32::from(self.add_ip_filter)
        }
    }

    #[inline]
    fn ttl_ms(&self) -> u64 {
        u64::from(self.ttl) * MS_PER_SEC as u64
    }

    fn prefetch_due(&self, now: i64) -> bool {
        if self.ttl < 5 {
            return false;
        }
        let lifetime_ms = self.ttl_ms();
        let window_ms = (lifetime_ms * 3 / 10)
            .clamp(5_000, 300_000)
            .min(lifetime_ms / 2);
        self.age_ms(now) >= lifetime_ms - window_ms
    }

    fn lifetime_ms(&self, grace: u32) -> u64 {
        self.ttl_ms()
            + if self.stale_eligible() {
                u64::from(grace) * MS_PER_SEC as u64
            } else {
                0
            }
    }

    fn deadline(&self, grace: u32) -> i64 {
        let ms = self.lifetime_ms(grace).min(i64::MAX as u64) as i64;
        self.inserted.saturating_add(ms)
    }

    fn effective_deadline(&self, grace: u32) -> i64 {
        let base = self.deadline(grace);
        if !self.stale_eligible() || grace == 0 {
            return base;
        }
        base.max(self.stale_until.load(Ordering::Acquire))
    }

    #[inline]
    fn age_ms(&self, now: i64) -> u64 {
        now.saturating_sub(self.inserted).max(0) as u64
    }

    fn query_start(&self) -> usize {
        self.packet_len as usize + 2 * self.ttl_count as usize
    }

    fn ttls(&self) -> impl Iterator<Item = (usize, u32)> + '_ {
        self.wire[self.packet_len as usize..self.query_start()]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let pos = u16::from_le_bytes(*pair) as usize;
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
        if !self.has_ecs() {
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
    now: i64,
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
pub struct CacheInsert<'a> {
    pub key: CacheKey,
    pub add_ip_filter: Option<usize>,
    pub qname: Option<Arc<str>>,
    pub question_end: usize,
    pub query: &'a [u8],
    pub variant: dns::QueryVariant,
    pub packet: &'a [u8],
    pub parsed: &'a dns::ParsedResponse,
}

type ResponseCache = Cache<CacheKey, Arc<Entry>, UnitWeighter, FxBuildHasher>;

#[derive(Debug)]
pub struct DnsCache {
    // `CacheKey` is already a well-mixed FNV1a hash (see `cache_key_with_variant_from_qname_hash`), so
    // hashing it again through the cache's default hasher on every get/insert is pure
    // overhead. `FxBuildHasher` is the same fast, non-cryptographic hasher already used
    // for the singleflight/inflight sharded maps for the same reason.
    dirty: Option<AtomicBool>,
    cache: Option<ResponseCache>,
    pub(crate) has_stale: bool,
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
            has_stale: cfg.refresh.iter().any(|p| p.serve_stale != 0),
            cache,
            // A reloaded configuration snapshot must replace the old file even if empty.
            dirty: cfg.persist.then(|| AtomicBool::new(true)),
            refresh: cfg.refresh,
            min_ttl: cfg.min_ttl,
            max_ttl: cfg.max_ttl,
        }
    }

    fn deadline(&self, entry: &Entry) -> i64 {
        entry.effective_deadline(self.refresh_policy(entry.rule_id).serve_stale)
    }

    fn admit(&self, cache: &ResponseCache, key: CacheKey, entry: Arc<Entry>) {
        let mut evicted = Default::default();
        cache.insert_with_lifecycle(key, entry, &mut evicted);
        let spare = evicted
            .into_iter()
            .flatten()
            .find(|(_, e)| !e.wire.spilled());
        if let Some((_, old)) = spare {
            SPARE.set(Some(old));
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
        now: i64,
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
                now,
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
                    now,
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
        ins: CacheInsert<'_>,
        policy: &ResolvedCachePolicy,
        rule_id: u16,
        expected: Option<&Refresh>,
    ) -> CacheWrite {
        let Some(cache) = &self.cache else {
            return CacheWrite::NotStored;
        };
        if ins.variant.has_extra_opts || dns::is_truncated(ins.packet) {
            return CacheWrite::NotStored;
        }

        let Some(qtype) = dns::question_qtype(ins.packet, ins.question_end) else {
            return CacheWrite::NotStored;
        };

        // Apply min/max at write time so the stored TTL governs entry lifetime.
        let Some((raw_ttl, ttl_offsets)) = ins.parsed.effective_ttl_and_offsets(
            qtype,
            policy.nodata_ttl,
            policy.min_ttl,
            policy.max_ttl,
        ) else {
            return CacheWrite::NotStored;
        };

        // An immediately expired entry can evict a live one.
        if raw_ttl == 0 {
            // A valid but uncacheable replacement (e.g. NXDOMAIN without
            // an SOA) must not leave the former positive answer in use.
            let refresh = self.refresh_policy(rule_id);
            if (refresh.prefetch || refresh.serve_stale != 0)
                && cache
                    .remove_if(&ins.key, |old| {
                        expected.is_none_or(|r| Arc::ptr_eq(old, &r.entry))
                            && old.rule_id == rule_id
                            && old.matches_variant(&ins.variant, false)
                            && ins
                                .query
                                .get(12..ins.question_end)
                                .is_some_and(|q| dns::questions_match(old.question(), q))
                    })
                    .is_some()
            {
                self.mark_dirty();
            }
            return CacheWrite::Invalidated;
        }

        let key = ins.key;
        let now = cache_now();
        let Some(value) = Entry::pack(
            ins,
            qtype,
            rule_id,
            raw_ttl,
            now,
            ttl_offsets,
            self.dirty.is_some(),
        ) else {
            return CacheWrite::NotStored;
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
        // A refresh may finish after eviction, replacement or a snapshot swap.
        // Compare and replace under the shard lock. Never resurrect a missing key.
        if let Some(refresh) = expected {
            use quick_cache::sync::{EntryAction, EntryResult};
            let result = cache.entry(&key, None, |_, current| {
                let same = Arc::ptr_eq(current, &refresh.entry);
                if same {
                    *current = entry;
                }
                EntryAction::Retain(same)
            });
            if !matches!(result, EntryResult::Retained(true)) {
                return CacheWrite::NotStored;
            }
            self.mark_dirty();
            return CacheWrite::Stored;
        }
        self.admit(cache, key, entry);
        self.mark_dirty();
        CacheWrite::Stored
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

        let now = lookup.now;
        let age_ms = entry.age_ms(now);
        let age_secs = (age_ms / MS_PER_SEC as u64).min(u64::from(u32::MAX)) as u32;
        let packet = entry.packet();
        let refresh = self.refresh_policy(entry.rule_id);
        let stale = age_ms >= entry.ttl_ms();
        let stale_ttl = if stale {
            let remaining_ms = entry
                .effective_deadline(refresh.serve_stale)
                .saturating_sub(now);
            if remaining_ms <= 0 {
                // Re-check effective_deadline inside the shard lock so a concurrent
                // serve-stale-reset extension cannot be evicted by a racing reader.
                cache.remove_if(&lookup.key, |current| {
                    Arc::ptr_eq(current, &entry)
                        && current.effective_deadline(refresh.serve_stale) <= cache_now()
                });
                return None;
            }
            // matches_variant already checked all flags. A stripped probe can
            // still carry ECS, so decline this hit without evicting the entry.
            if lookup.variant.ecs_src.is_some() {
                return None;
            }
            ((remaining_ms as u64).div_ceil(MS_PER_SEC as u64) as u32).min(STALE_TTL_SECS)
        } else {
            0
        };

        out.clear();
        out.extend_from_slice(packet);
        out[..2].copy_from_slice(&lookup.client_id.to_be_bytes());
        if entry.question() != question {
            out[12..lookup.question_end].copy_from_slice(question);
        }
        if age_secs != 0 || stale {
            for (i, (pos, ttl)) in entry.ttls().enumerate() {
                let ttl = if stale && i < usize::from(entry.answer_ttl_count) {
                    stale_ttl
                } else {
                    ttl.saturating_sub(age_secs)
                };
                out[pos..pos + 4].copy_from_slice(&ttl.to_be_bytes());
            }
        }
        let due = stale || (refresh.prefetch && entry.positive() && entry.prefetch_due(now));
        Some(CacheLookupMeta {
            stale,
            qname: lookup.collect_qname.then(|| entry.qname(lookup.query)),
            rule_id: entry.rule_id,
            refresh: (due && entry.refresh_after.load(Ordering::Relaxed) <= now).then_some(
                Refresh {
                    entry,
                    prefetch: !stale,
                    serve_stale: refresh.serve_stale,
                    stale_reset: refresh.serve_stale_reset,
                },
            ),
        })
    }

    pub(crate) fn invalidate_refresh(&self, key: CacheKey, refresh: &Refresh) {
        if let Some(cache) = &self.cache {
            if cache
                .remove_if(&key, |entry| Arc::ptr_eq(entry, &refresh.entry))
                .is_some()
            {
                self.mark_dirty();
            }
        }
    }

    /// Replay only live entries whose original filter chain executed add-ip.
    pub(crate) fn for_each_add_ip(&self, mut f: impl FnMut(usize, usize, &[u8], usize)) {
        let Some(cache) = &self.cache else {
            return;
        };
        let now = cache_now();
        for (_, entry) in cache.iter() {
            if entry.add_ip_filter == u16::MAX || entry.rule_id == u16::MAX {
                continue;
            }
            if entry.age_ms(now) >= entry.ttl_ms() {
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
    /// still valid under the new configuration snapshot. The source cache is left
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
            if entry.age_ms(now) >= entry.ttl_ms() {
                let policy = source.refresh_policy(entry.rule_id);
                if policy != self.refresh_policy(entry.rule_id) || self.deadline(&entry) <= now {
                    continue;
                }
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
            self.admit(dest, key, entry);
            copied += 1;
        }
        copied
    }

    fn mark_dirty(&self) {
        if let Some(flag) = &self.dirty {
            flag.store(true, Ordering::Release);
        }
    }

    pub(crate) fn needs_save(&self) -> bool {
        self.dirty
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    }

    /// The caller serializes writers. Clear before the scan so concurrent changes
    /// request another save. Absolute expiry makes an unchanged file safe to reuse.
    pub fn save_to_file(&self, path: &Path, fingerprint: u64) -> Result<()> {
        let (Some(cache), Some(dirty)) = (&self.cache, &self.dirty) else {
            return Ok(());
        };
        if !dirty.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        let result = atomic_write(path, |w| {
            crate::persist::write_header(w, fingerprint, 0)?;
            let mut count = 0u32;
            let unix = unix_nanos();
            let now = cache_now();
            for (key, entry) in cache.iter() {
                let remaining_ms = entry.ttl_ms().saturating_sub(entry.age_ms(now));
                if remaining_ms == 0 {
                    let grace = self.refresh_policy(entry.rule_id).serve_stale;
                    if entry.effective_deadline(grace) <= now {
                        cache.remove_if(&key, |current| {
                            Arc::ptr_eq(current, &entry)
                                && current.effective_deadline(grace) <= cache_now()
                        });
                    }
                    continue;
                }
                let expires = unix + remaining_ms.saturating_mul(NANOS_PER_MS);
                let packet = entry.packet();
                let suffix = &entry.wire[entry.query_start()..];
                let add_ip_filter = entry.add_ip_filter_u32();
                let checksum = record_checksum(
                    expires,
                    entry.ttl,
                    entry.rule_id,
                    add_ip_filter,
                    packet,
                    suffix,
                );
                w.write_all(&expires.to_le_bytes())?;
                w.write_all(&entry.ttl.to_le_bytes())?;
                w.write_all(&entry.rule_id.to_le_bytes())?;
                w.write_all(&add_ip_filter.to_le_bytes())?;
                for bytes in [packet, suffix] {
                    w.write_all(&u16::try_from(bytes.len())?.to_le_bytes())?;
                    w.write_all(bytes)?;
                }
                w.write_all(&checksum.to_le_bytes())?;
                count = count.checked_add(1).context("too many cache entries")?;
            }
            w.rewind()?;
            crate::persist::write_header(w, fingerprint, count)
        });
        if result.is_err() {
            self.mark_dirty();
        }
        result
    }

    /// Called only at startup, before the cache is visible to the listener.
    pub(crate) fn load_entries(
        &self,
        path: &Path,
        fingerprint: u64,
        keep_names: bool,
    ) -> Result<usize> {
        let Some(cache) = &self.cache else {
            return Ok(0);
        };
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(flag) = &self.dirty {
                    flag.store(false, Ordering::Relaxed);
                }
                return Ok(0);
            }
            Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
        };
        let mut r = BufReader::new(file);
        let count = crate::persist::read_header(&mut r, fingerprint)?;
        let now = cache_now();
        let unix = unix_nanos();
        let mut packet = Vec::new();
        let mut query = Vec::new();
        let mut loaded = 0;
        let result = (|| -> Result<()> {
            for _ in 0..count {
                let expires = read_u64(&mut r)?;
                let ttl = read_u32(&mut r)?;
                let rule_id = read_u16(&mut r)?;
                let add_ip_filter = read_u32(&mut r)?;
                read_bytes(&mut r, &mut packet)?;
                read_bytes(&mut r, &mut query)?;
                anyhow::ensure!(
                    read_u64(&mut r)?
                        == record_checksum(expires, ttl, rule_id, add_ip_filter, &packet, &query),
                    "cache entry checksum mismatch"
                );
                if expires <= unix {
                    continue;
                }
                let lifetime = u64::from(ttl) * NANOS_PER_SEC;
                let remaining = expires - unix;
                // Unsynchronised RTC after reboot. Allow one second of clock skew.
                if remaining > lifetime + NANOS_PER_SEC {
                    continue;
                }
                let age_ms =
                    (lifetime.saturating_sub(remaining) / NANOS_PER_MS).min(i64::MAX as u64) as i64;
                let end = dns::question_end(&packet).context("missing cached question")?;
                let len = query.len();
                anyhow::ensure!(
                    len >= 12
                        && len + end - 12 <= u16::MAX as usize
                        && packet[4..6] == [0, 1]
                        && !dns::is_truncated(&packet),
                    "invalid cached packet"
                );
                // The response contains the original question. Only the request
                // header and additional section were stored separately.
                query.resize(len + end - 12, 0);
                query.copy_within(12..len, end);
                query[12..end].copy_from_slice(&packet[12..end]);
                let fast = dns::parse_query_fast(&query)?;
                let variant = dns::extract_variant(&query, end);
                anyhow::ensure!(
                    fast.question_end == end && !variant.has_extra_opts,
                    "invalid cached query"
                );
                let key = cache_key_with_variant_from_qname_hash(
                    &query,
                    end,
                    fast.qname_wire_hash,
                    fast.qname_wire_hash_end,
                    &variant,
                    false,
                );
                let parsed = dns::ParsedResponse::parse_with_needs(
                    &packet,
                    end,
                    dns::ResponseNeeds::default().with_ttl(true),
                );
                let offsets = parsed.stored_offsets().context("invalid cached response")?;
                let ins = CacheInsert {
                    key,
                    add_ip_filter: (add_ip_filter != u32::MAX).then_some(add_ip_filter as usize),
                    qname: keep_names
                        .then(|| dns::qname_from_question(&query, end))
                        .transpose()?,
                    question_end: end,
                    query: &query,
                    variant,
                    packet: &packet,
                    parsed: &parsed,
                };
                let entry = Entry::pack(
                    ins,
                    fast.qtype,
                    rule_id,
                    ttl,
                    now.saturating_sub(age_ms),
                    offsets.iter().copied(),
                    true,
                )
                .context("invalid cache entry")?;
                self.admit(cache, key, Arc::new(entry));
                loaded += 1;
            }
            anyhow::ensure!(
                r.fill_buf()?.is_empty(),
                "unexpected data after cache entries"
            );
            Ok(())
        })();
        if let Err(e) = result {
            cache.clear();
            return Err(e);
        }
        if let Some(dirty) = &self.dirty {
            dirty.store(false, Ordering::Relaxed);
        }
        Ok(loaded)
    }
}

fn unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

// Detect accidental damage before restoring DNS answers or replaying add-ip.
fn record_checksum(
    expires: u64,
    ttl: u32,
    rule: u16,
    filter: u32,
    packet: &[u8],
    suffix: &[u8],
) -> u64 {
    let mut h = Fnv1a::new();
    h.write(&expires.to_le_bytes());
    h.write(&ttl.to_le_bytes());
    h.write(&rule.to_le_bytes());
    h.write(&filter.to_le_bytes());
    h.write(packet);
    h.write_sep();
    h.write(suffix);
    h.finish()
}
