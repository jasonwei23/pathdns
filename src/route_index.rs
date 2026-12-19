//! Compiled routing index for fast rule selection at query time.
//!
//! `RouteIndex` is built once at config load time from the finalized rule
//! list. Each rule's `matcher` (see `crate::config::RuleMatcher`) is either
//! empty (catch-all) or a list of domain patterns and/or `tag:` ruleset-tag
//! expressions, ANY of which matching makes the rule match. The index stores
//! two things:
//!
//! - **Match entries**: rules with a non-empty `matcher`, checked in
//!   ascending rule-index order. Each entry's domain patterns are compiled
//!   into a `DomainMatcher` (O(1)/O(labels) lookup, no ruleset needed) and
//!   its `tag:` expressions use per-query tag memoization so each tag string
//!   is evaluated at most once per query.
//! - **Catch-all index**: the first rule with an empty `matcher`; matches
//!   every domain unconditionally.
//!
//! Compilation stops at the first catch-all, preserving declaration order.
//!
//! A `TagMemo` is scoped to one qname and shared across every match entry
//! checked for that qname within one `route` call, so a tag
//! string referenced by more than one rule is only evaluated against
//! `RuleSetDb::matches` once. A different qname always constructs its own memo.

use crate::config::RuleMatcher;
use crate::domain::DomainMatcher;
use crate::ruleset::RuleSetDb;
use crate::server::Rule;
use quick_cache::sync::{Cache, DefaultLifecycle};
use quick_cache::UnitWeighter;
use rustc_hash::FxBuildHasher;
use smallvec::SmallVec;
use std::collections::HashMap;
use std::sync::Arc;

/// Floor for the L1 route-decision cache's capacity, regardless of
/// `dns_cache_capacity` — see `RouteIndex::build`.
const ROUTE_CACHE_MIN_CAPACITY: u64 = 4_096;

// TagMemo.

/// Per-query memoization of `RuleSetDb::matches(tag_id, qname)`.
///
/// Uses two bits per tag, packed into 64-tag chunks. This avoids string
/// comparisons on the hot path while keeping cold-route initialization small.
/// Scoped to one qname: reusing an instance across two different qnames would
/// silently return stale results for the earlier qname's tag membership.
#[derive(Clone, Copy, Default)]
struct TagMemoChunk {
    seen: u64,
    matched: u64,
}

pub(crate) struct TagMemo {
    /// Inline capacity of 4 chunks = 256 tags before the memo itself needs a
    /// heap allocation; it is only constructed after an L1 route-cache miss,
    /// so even that allocation is off the cached hot path.
    chunks: SmallVec<[TagMemoChunk; 4]>,
}

impl TagMemo {
    pub(crate) fn new(num_tags: usize) -> Self {
        let mut chunks = SmallVec::new();
        chunks.resize(num_tags.div_ceil(64), TagMemoChunk::default());
        Self { chunks }
    }

    pub(crate) fn check(
        &mut self,
        rs: &RuleSetDb,
        tag_id: usize,
        tag_name: &str,
        qname: &str,
    ) -> bool {
        let idx = tag_id;
        let chunk_idx = idx / 64;
        let bit = 1u64 << (idx % 64);
        if let Some(chunk) = self.chunks.get(chunk_idx) {
            if chunk.seen & bit != 0 {
                return chunk.matched & bit != 0;
            }
        }
        let v = rs.matches(tag_name, qname);
        if let Some(chunk) = self.chunks.get_mut(chunk_idx) {
            chunk.seen |= bit;
            if v {
                chunk.matched |= bit;
            }
        }
        v
    }
}

// MatchEntry.

/// One `tag:` expression within a rule's `matcher` list.
struct TagGroup {
    /// Interned tag IDs for include tags. May be empty (exclude-only group).
    include_ids: SmallVec<[usize; 4]>,
    /// Interned tag IDs for exclude tags.
    exclude_ids: SmallVec<[usize; 4]>,
}

/// A rule with a non-empty `matcher`, compiled for routing-time lookup. The
/// rule matches if `qname` hits `domains` (no ruleset needed) OR satisfies
/// any `tags` group (ruleset-based, requires the DB to be loaded).
struct MatchEntry {
    /// Index into `AppState::rules`.
    rule_idx: usize,
    /// Compiled domain-pattern matchers from this rule's `matcher` list.
    domains: DomainMatcher<()>,
    /// Compiled `tag:` expressions from this rule's `matcher` list.
    tags: Vec<TagGroup>,
}

// RouteIndex.

/// Precompiled routing index.  Build once after rule construction; reuse for
/// every query. Immutable after `build`; thread-safe without locking.
pub struct RouteIndex {
    /// Rules with a non-empty `matcher`, in ascending rule-index order.
    match_entries: Vec<MatchEntry>,

    /// First true catch-all rule: empty `matcher`. Matches every domain
    /// unconditionally.
    catch_all_idx: Option<usize>,

    /// `Some(decision)` when every qname routes identically, so `route()` can
    /// answer without touching the route cache at all:
    /// - the first rule is a catch-all (everything after it is unreachable), or
    /// - there are no conditional match entries (the answer is the catch-all,
    ///   or `None` when there is no catch-all either).
    ///
    /// The inner `Option` is the constant answer (rule index or no-match).
    /// Pure-forwarding configs (one catch-all rule, or `route.final` only)
    /// otherwise pay a cache lookup *and* an insert per distinct qname — and
    /// high-cardinality traffic churns the route cache with entries that all
    /// decode to the same answer.
    constant_route: Option<Option<usize>>,

    /// Interned tag names: tag_id -> tag name string.
    tag_names: Vec<String>,

    /// L1 route cache: qname -> rule index (or usize::MAX for no match).
    /// `FxBuildHasher` instead of the cache's default hasher: qnames are not
    /// attacker-controlled in a way that matters here (worst case is a
    /// slightly uneven cache distribution, not a DoS), so the cheaper
    /// non-cryptographic hasher is a pure win, matching `DnsCache`'s cache
    /// in `cache.rs`.
    route_cache: Option<Cache<Arc<str>, usize, UnitWeighter, FxBuildHasher>>,
}

impl RouteIndex {
    /// Build the index from the finalized rule slice.
    ///
    /// Rules are partitioned into two non-overlapping streams:
    /// - **Match entries**: rules with a non-empty `matcher`; stored in
    ///   `match_entries`, each compiled into a `DomainMatcher` (for `Domain`
    ///   entries) plus a list of `TagGroup`s (for `tag:` entries).
    /// - **Catch-all**: empty `matcher`; first one stored as `catch_all_idx`.
    ///
    /// `dns_cache_capacity` sizes the L1 route-decision cache: it tracks
    /// roughly the same domain cardinality as the full-response `DnsCache`
    /// (`cfg.cache_size`) rather than a fixed constant, so a deployment sized
    /// for a large/small distinct-domain working set gets a route cache that
    /// scales with it instead of silently thrashing (too small) or wasting
    /// memory (too large) relative to whatever `DnsCache` was actually
    /// configured for. `ROUTE_CACHE_MIN_CAPACITY` is a floor for configs that
    /// run with `DnsCache` disabled or tiny (`cache_size` near 0) — routing
    /// decisions still benefit from memoization even when responses aren't
    /// cached at all.
    pub fn build(rules: &[Rule], dns_cache_capacity: usize) -> Self {
        // Borrow config strings while compiling. Only the index owns a copy.
        let mut tag_ids: HashMap<&str, usize> = HashMap::new();
        let mut tag_names = Vec::new();
        let mut intern = |name| {
            *tag_ids.entry(name).or_insert_with(|| {
                let id = tag_names.len();
                tag_names.push(String::from(name));
                id
            })
        };

        let mut match_entries: Vec<MatchEntry> = Vec::new();
        let mut catch_all_idx: Option<usize> = None;

        for (idx, rule) in rules.iter().enumerate() {
            if rule.matcher.is_empty() {
                // First match wins. Later rules can still serve as the final
                // fallback, but never participate in the index.
                catch_all_idx = Some(idx);
                break;
            }
            let mut domains = DomainMatcher::default();
            let mut tags = Vec::new();
            for m in &rule.matcher {
                match m {
                    RuleMatcher::Domain(pattern) => {
                        // Config parsing already validated every pattern, so
                        // classification here can't produce `Invalid`.
                        match crate::domain::classify_pattern(pattern) {
                            crate::domain::PatternKind::Suffix(n) => domains.insert_suffix(n, ()),
                            crate::domain::PatternKind::Full(n) => domains.insert_full(n, ()),
                            crate::domain::PatternKind::Keyword(k) => domains.insert_keyword(k, ()),
                            crate::domain::PatternKind::Regex(re) => domains.insert_regex(re, ()),
                            crate::domain::PatternKind::Invalid => {}
                        }
                    }
                    RuleMatcher::Tag { include, exclude } => {
                        tags.push(TagGroup {
                            include_ids: include.iter().map(|t| intern(t.as_str())).collect(),
                            exclude_ids: exclude.iter().map(|t| intern(t.as_str())).collect(),
                        });
                    }
                }
            }
            match_entries.push(MatchEntry {
                rule_idx: idx,
                domains,
                tags,
            });
        }

        let constant_route = match_entries.is_empty().then_some(catch_all_idx);
        let route_cache = constant_route.is_none().then(|| {
            let capacity = (dns_cache_capacity as u64).max(ROUTE_CACHE_MIN_CAPACITY);
            Cache::with(
                capacity as usize,
                capacity,
                UnitWeighter,
                FxBuildHasher,
                DefaultLifecycle::default(),
            )
        });
        Self {
            match_entries,
            catch_all_idx,
            constant_route,
            tag_names,
            route_cache,
        }
    }

    /// When every qname routes identically (a leading catch-all, or no
    /// conditional rules at all), returns `Some(rule_index_or_none)` — the
    /// constant decision, needing no qname. `None` means routing is
    /// name-dependent and the caller must supply a qname to [`route`].
    ///
    /// Lets the resolver skip materializing the qname *string* on a pure
    /// constant-route forward (see `QueryContext::ensure_qname`).
    pub fn constant_target(&self) -> Option<Option<usize>> {
        self.constant_route
    }

    /// Find the first matching rule for `qname` using the precompiled index.
    ///
    /// Only conditional rules before the first catch-all enter the index.
    ///
    /// When `ruleset = None`, a `tag:` group's domain-pattern siblings within
    /// the same rule still match normally; the tag groups themselves never
    /// match (can't confirm inclusion or exclusion without the DB).
    ///
    /// `qname` is taken as `&Arc<str>` (the resolver already interned it while
    /// parsing the query) so a route-cache insert is a refcount bump rather
    /// than a fresh string allocation, and the per-query `TagMemo` is only
    /// constructed after an L1 route-cache miss — a cache hit does no
    /// memo/rule-scan work at all.
    pub fn route<'a>(
        &self,
        rules: &'a [Rule],
        qname: &Arc<str>,
        ruleset: Option<&RuleSetDb>,
    ) -> Option<&'a Rule> {
        // Constant decision (catch-all first / no conditional rules): answer
        // immediately, skipping the route cache and the memo entirely.
        if let Some(constant) = self.constant_route {
            return constant.and_then(|idx| rules.get(idx));
        }
        // L1 route cache: only cache when ruleset is available (or no ruleset needed).
        // We don't cache when ruleset is None but some entry has a `tag:` group,
        // because the result might differ once the DB is loaded.
        let cache = self
            .route_cache
            .as_ref()
            .filter(|_| ruleset.is_some() || self.tag_names.is_empty());
        if let Some(idx) = cache.and_then(|c| c.get(qname.as_ref())) {
            return rules.get(idx);
        }
        let mut memo = TagMemo::new(self.tag_names.len());
        let idx = self.route_index_uncached(qname, ruleset, &mut memo);
        if let Some(cache) = cache {
            cache.insert(Arc::clone(qname), idx);
        }
        rules.get(idx)
    }

    /// Same first-match decision as [`Self::route`], but without reading or
    /// writing the route cache — used by the dashboard's request preview so a
    /// one-off lookup does not churn the hot-path cache.
    pub fn route_uncached<'a>(
        &self,
        rules: &'a [Rule],
        qname: &str,
        ruleset: Option<&RuleSetDb>,
    ) -> Option<&'a Rule> {
        if let Some(constant) = self.constant_route {
            return constant.and_then(|idx| rules.get(idx));
        }
        let mut memo = TagMemo::new(self.tag_names.len());
        let idx = self.route_index_uncached(qname, ruleset, &mut memo);
        rules.get(idx)
    }

    fn route_index_uncached(
        &self,
        qname: &str,
        ruleset: Option<&RuleSetDb>,
        tag_memo: &mut TagMemo,
    ) -> usize {
        for entry in &self.match_entries {
            if match_entry_matches(entry, qname, ruleset, tag_memo, &self.tag_names) {
                return entry.rule_idx;
            }
        }

        // All match entries exhausted; fall through to catch-all if present.
        self.catch_all_idx.unwrap_or(usize::MAX)
    }
}

/// Does `qname` match this rule's `matcher` list? True if it hits the
/// compiled domain patterns, or satisfies any `tag:` group (at least one
/// include tag matches, if any, and no exclude tag matches).
fn match_entry_matches(
    entry: &MatchEntry,
    qname: &str,
    ruleset: Option<&RuleSetDb>,
    memo: &mut TagMemo,
    tag_names: &[String],
) -> bool {
    if entry.domains.matches(qname) {
        return true;
    }
    let Some(rs) = ruleset else {
        return false;
    };
    entry
        .tags
        .iter()
        .any(|group| tag_group_matches(group, qname, rs, memo, tag_names))
}

fn tag_group_matches(
    group: &TagGroup,
    qname: &str,
    rs: &RuleSetDb,
    memo: &mut TagMemo,
    tag_names: &[String],
) -> bool {
    let mut matches = |&id: &usize| memo.check(rs, id, &tag_names[id], qname);
    (group.include_ids.is_empty() || group.include_ids.iter().any(&mut matches))
        && !group.exclude_ids.iter().any(matches)
}
