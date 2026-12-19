//! Compiled routing index for fast rule selection at query time.
//!
//! `RoutePlan` is compiled once at config load time from the finalized rule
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
//! the loaded matcher once. A different qname always constructs its own memo.

use crate::config::{RuleMatcher, RuleSpec};
use crate::domain::DomainMatcher;
use crate::ruleset::{LoadedTag, RuleSetDb};
use crate::server::Rule;
use quick_cache::sync::{Cache, DefaultLifecycle};
use quick_cache::UnitWeighter;
use rustc_hash::FxBuildHasher;
use smallvec::SmallVec;
use std::collections::HashMap;
use std::sync::Arc;

/// Floor for the L1 route-decision cache's capacity, regardless of
/// `dns_cache_capacity` — see `RouteIndex::bind`.
const ROUTE_CACHE_MIN_CAPACITY: u64 = 4_096;

// TagMemo.

/// Per-query memoization of tag membership by numeric ID.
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

struct TagMemo {
    /// Inline capacity of 4 chunks = 256 tags before the memo itself needs a
    /// heap allocation; it is only constructed after an L1 route-cache miss,
    /// so even that allocation is off the cached hot path.
    chunks: SmallVec<[TagMemoChunk; 4]>,
}

impl TagMemo {
    fn new(num_tags: usize) -> Self {
        let mut chunks = SmallVec::new();
        chunks.resize(num_tags.div_ceil(64), TagMemoChunk::default());
        Self { chunks }
    }

    fn check(&mut self, tags: &[Arc<LoadedTag>], id: usize, qname: &str) -> bool {
        let chunk = &mut self.chunks[id / 64];
        let bit = 1u64 << (id % 64);
        if chunk.seen & bit == 0 {
            chunk.seen |= bit;
            if tags[id].matchers.matches(qname) {
                chunk.matched |= bit;
            }
        }
        chunk.matched & bit != 0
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
/// every query. Immutable after compilation; thread-safe without locking.
pub(crate) struct RoutePlan {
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
}

impl RoutePlan {
    pub(crate) fn compile(rules: &[RuleSpec]) -> Self {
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
                        domains.insert_pattern(pattern, ());
                    }
                    RuleMatcher::Tag { include, exclude } => {
                        tags.push(TagGroup {
                            include_ids: include.iter().map(|t| intern(t.as_str())).collect(),
                            exclude_ids: exclude.iter().map(|t| intern(t.as_str())).collect(),
                        });
                    }
                }
            }
            domains.finish();
            match_entries.push(MatchEntry {
                rule_idx: idx,
                domains,
                tags,
            });
        }

        let constant_route = match_entries.is_empty().then_some(catch_all_idx);
        Self {
            match_entries,
            catch_all_idx,
            constant_route,
            tag_names,
        }
    }
}

/// Each ruleset generation binds tag IDs to its own matchers and starts
/// with a fresh decision cache. Inline regexes live in the shared plan.
pub struct RouteIndex {
    plan: Arc<RoutePlan>,
    tags: Vec<Arc<LoadedTag>>,
    route_cache: Option<Cache<Arc<str>, usize, UnitWeighter, FxBuildHasher>>,
}

impl RouteIndex {
    pub(crate) fn bind(
        plan: Arc<RoutePlan>,
        db: Option<&RuleSetDb>,
        dns_cache_capacity: usize,
    ) -> anyhow::Result<Self> {
        let tags = plan
            .tag_names
            .iter()
            .map(|name| {
                db.and_then(|db| db.loaded_tag(name))
                    .ok_or_else(|| anyhow::anyhow!("missing routing tag '{name}'"))
            })
            .collect::<anyhow::Result<_>>()?;
        let route_cache = plan.constant_route.is_none().then(|| {
            let capacity = (dns_cache_capacity as u64).max(ROUTE_CACHE_MIN_CAPACITY);
            Cache::with(
                capacity as usize,
                capacity,
                UnitWeighter,
                FxBuildHasher,
                DefaultLifecycle::default(),
            )
        });
        Ok(Self {
            plan,
            tags,
            route_cache,
        })
    }

    /// When every qname routes identically (a leading catch-all, or no
    /// conditional rules at all), returns `Some(rule_index_or_none)` — the
    /// constant decision, needing no qname. `None` means routing is
    /// name-dependent and the caller must supply a qname to [`Self::route`].
    ///
    /// Lets the resolver skip materializing the qname *string* on a pure
    /// constant-route forward (see `QueryContext::ensure_qname`).
    pub fn constant_target(&self) -> Option<Option<usize>> {
        self.plan.constant_route
    }

    /// Find the first matching rule for `qname` using the precompiled index.
    pub fn route<'a>(&self, rules: &'a [Rule], qname: &Arc<str>) -> Option<&'a Rule> {
        let Some(cache) = &self.route_cache else {
            return self.route_uncached(rules, qname);
        };
        let idx = cache.get(qname.as_ref()).unwrap_or_else(|| {
            let idx = self.route_index_uncached(qname);
            cache.insert(Arc::clone(qname), idx);
            idx
        });
        rules.get(idx)
    }

    /// Preview and reload checks must not populate the query cache.
    pub fn route_uncached<'a>(&self, rules: &'a [Rule], qname: &str) -> Option<&'a Rule> {
        rules.get(self.route_index_uncached(qname))
    }

    fn route_index_uncached(&self, qname: &str) -> usize {
        let mut memo = TagMemo::new(self.tags.len());
        let mut matches = |&id: &usize| memo.check(&self.tags, id, qname);
        for entry in &self.plan.match_entries {
            if entry.domains.matches(qname)
                || entry.tags.iter().any(|group| {
                    (group.include_ids.is_empty() || group.include_ids.iter().any(&mut matches))
                        && !group.exclude_ids.iter().any(&mut matches)
                })
            {
                return entry.rule_idx;
            }
        }
        self.plan.catch_all_idx.unwrap_or(usize::MAX)
    }
}
