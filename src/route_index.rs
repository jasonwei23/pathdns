//! Compiled routing index for fast rule selection at query time.
//!
//! `RoutePlan` is compiled once at config load time from the finalized rule
//! list. Each rule's `match` (see `crate::config::RuleMatcher`) is either
//! empty (catch-all) or a list of domain patterns and/or `list:` domain list
//! expressions, ANY of which matching makes the rule match. The index stores
//! two things:
//!
//! - **Match entries**: rules with a non-empty `match`, checked in
//!   ascending rule-index order. Each entry's domain patterns are compiled
//!   into a `DomainMatcher` (O(1)/O(labels) lookup, no ruleset needed) and
//!   its `list:` expressions use per-query tag memoization so each tag string
//!   is evaluated at most once per query.
//! - **Catch-all index**: the first rule with an empty `match`; matches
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

/// Bounds for the L1 route-decision cache's capacity — see `RouteIndex::bind`.
const ROUTE_CACHE_MIN_CAPACITY: u64 = 4_096;
const ROUTE_CACHE_MAX_CAPACITY: u64 = 32_768;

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
    chunks: SmallVec<TagMemoChunk, 4>,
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

/// One `list:` expression within a rule's `match` list.
struct TagGroup {
    /// Interned tag IDs for include tags. May be empty (exclude-only group).
    include_ids: SmallVec<usize, 4>,
    /// Interned tag IDs for exclude tags.
    exclude_ids: SmallVec<usize, 4>,
}

/// A rule with a non-empty `match`, compiled for routing-time lookup. The
/// rule matches if `qname` hits `domains` (no ruleset needed) OR satisfies
/// any `tags` group (ruleset-based, requires the DB to be loaded).
struct MatchEntry {
    /// Compiled domain-pattern matchers from this rule's `match` list.
    domains: Option<Box<DomainMatcher<()>>>,
    /// Compiled `list:` expressions from this rule's `match` list.
    tags: Vec<TagGroup>,
}

// RouteIndex.

/// Precompiled routing index.  Build once after rule construction; reuse for
/// every query. Immutable after compilation; thread-safe without locking.
pub(crate) struct RoutePlan {
    /// Rules with a non-empty `match`, in ascending rule-index order.
    match_entries: Vec<MatchEntry>,

    /// Interned tag names: tag_id -> tag name string.
    tag_names: Vec<String>,
    tag_refs: usize,
}

impl RoutePlan {
    pub(crate) fn compile(rules: &[RuleSpec]) -> Self {
        // Borrow config strings while compiling. Only the index owns a copy.
        let mut tag_ids: HashMap<&str, usize> = HashMap::new();
        let mut tag_names = Vec::new();
        let mut tag_refs = 0;
        let mut intern = |name| {
            tag_refs += 1;
            *tag_ids.entry(name).or_insert_with(|| {
                let id = tag_names.len();
                tag_names.push(String::from(name));
                id
            })
        };

        let mut match_entries: Vec<MatchEntry> = Vec::new();

        for rule in rules {
            if rule.matcher.is_empty() {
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
                domains: (!domains.is_empty()).then(|| Box::new(domains)),
                tags,
            });
        }

        Self {
            match_entries,
            tag_names,
            tag_refs,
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
                    .ok_or_else(|| anyhow::anyhow!("missing domain list '{name}'"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        // A handful of indexed lookups costs less than maintaining a second
        // cache on high-cardinality misses. Recheck fuzzy tags after reload.
        let cache_routes = plan.match_entries.len() + plan.tag_refs > 16
            || plan
                .match_entries
                .iter()
                .any(|e| e.domains.as_ref().is_some_and(|d| d.has_fuzzy()))
            || tags.iter().any(|t| t.matchers.has_fuzzy());
        let route_cache = cache_routes.then(|| {
            let capacity = (dns_cache_capacity as u64)
                .clamp(ROUTE_CACHE_MIN_CAPACITY, ROUTE_CACHE_MAX_CAPACITY);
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

    pub(crate) fn is_cached(&self) -> bool {
        self.route_cache.is_some()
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
        let mut memo =
            (self.plan.tag_refs > self.tags.len()).then(|| TagMemo::new(self.tags.len()));
        let mut matches = |&id: &usize| match &mut memo {
            Some(m) => m.check(&self.tags, id, qname),
            None => self.tags[id].matchers.matches(qname),
        };
        for (idx, entry) in self.plan.match_entries.iter().enumerate() {
            if entry.domains.as_ref().is_some_and(|d| d.matches(qname))
                || entry.tags.iter().any(|group| {
                    (group.include_ids.is_empty() || group.include_ids.iter().any(&mut matches))
                        && !group.exclude_ids.iter().any(&mut matches)
                })
            {
                return idx;
            }
        }
        // Validation guarantees one trailing catch-all.
        self.plan.match_entries.len()
    }
}
