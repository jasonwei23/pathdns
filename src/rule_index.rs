//! Compile rules in declaration order up to the first catch-all.
//! A rule matches any inline pattern or list expression. Bind list IDs to
//! each new generation of domain data and start with an empty decision cache.
//! Repeated list checks for the same query share a `TagMemo`.

use crate::config::{RuleMatcher, RuleSpec};
use crate::domain::{DomainLists, DomainMatcher, LoadedTag};
use crate::server::Rule;
use quick_cache::sync::{Cache, DefaultLifecycle};
use quick_cache::UnitWeighter;
use rustc_hash::FxBuildHasher;
use smallvec::SmallVec;
use std::collections::HashMap;
use std::sync::Arc;

/// Bounds for the L1 rule selection cache's capacity — see `RuleIndex::bind`.
const DECISION_CACHE_MIN_CAPACITY: u64 = 4_096;
const DECISION_CACHE_MAX_CAPACITY: u64 = 32_768;

// TagMemo.

/// Per-query memoization of tag membership by numeric ID.
///
/// Uses two bits per tag, packed into 64-tag chunks. This avoids string
/// comparisons on the hot path while keeping uncached lookup initialization small.
/// Scoped to one qname: reusing an instance across two different qnames would
/// silently return stale results for the earlier qname's tag membership.
#[derive(Clone, Copy, Default)]
struct TagMemoChunk {
    seen: u64,
    matched: u64,
}

struct TagMemo {
    /// Inline capacity of 4 chunks = 256 tags before the memo itself needs a
    /// heap allocation; it is only constructed after an L1 decision cache miss,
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

/// One `list:` expression within a rule's `match` list.
#[derive(Debug)]
struct TagGroup {
    /// Interned tag IDs for include tags. May be empty (exclude-only group).
    include_ids: SmallVec<usize, 4>,
    /// Interned tag IDs for exclude tags.
    exclude_ids: SmallVec<usize, 4>,
}

/// A rule with a non-empty `match`, compiled for query-time lookup. The
/// rule matches if `qname` hits `domains` (inline patterns) OR satisfies
/// any `tags` group (named lists).
#[derive(Debug)]
struct MatchEntry {
    /// Compiled domain-pattern matchers from this rule's `match` list.
    domains: Option<Box<DomainMatcher>>,
    /// Compiled `list:` expressions from this rule's `match` list.
    tags: Vec<TagGroup>,
}

/// Immutable rule selection plan built during configuration validation.
#[derive(Debug)]
pub(crate) struct RulePlan {
    /// Rules with a non-empty `match`, in ascending rule-index order.
    match_entries: Vec<MatchEntry>,

    /// Interned tag names: tag_id -> tag name string.
    tag_names: Vec<String>,
    tag_refs: usize,
}

impl RulePlan {
    pub(crate) fn compile(rules: &[RuleSpec]) -> anyhow::Result<Self> {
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

        for (idx, rule) in rules.iter().enumerate() {
            if rule.matcher.is_empty() {
                break;
            }
            let mut domains = DomainMatcher::default();
            let mut tags = Vec::new();
            for m in &rule.matcher {
                match m {
                    RuleMatcher::Domain(pattern) => {
                        anyhow::ensure!(
                            domains.insert_pattern(pattern),
                            "rule #{idx}: invalid match pattern '{pattern}'"
                        );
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

        Ok(Self {
            match_entries,
            tag_names,
            tag_refs,
        })
    }

    pub(crate) fn referenced_tags(&self) -> std::collections::HashSet<String> {
        self.tag_names.iter().cloned().collect()
    }
}

/// Each list generation binds tag IDs to its own matchers and starts
/// with a fresh decision cache. Inline regexes live in the shared plan.
pub(crate) struct RuleIndex {
    plan: Arc<RulePlan>,
    tags: Vec<Arc<LoadedTag>>,
    decision_cache: Option<Cache<Arc<str>, usize, UnitWeighter, FxBuildHasher>>,
}

impl RuleIndex {
    pub(crate) fn bind(
        plan: Arc<RulePlan>,
        db: Option<&DomainLists>,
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
        let cache_decisions = plan.match_entries.len() + plan.tag_refs > 16
            || plan
                .match_entries
                .iter()
                .any(|e| e.domains.as_ref().is_some_and(|d| d.has_fuzzy()))
            || tags.iter().any(|t| t.matchers.has_fuzzy());
        let decision_cache = cache_decisions.then(|| {
            let capacity = (dns_cache_capacity as u64)
                .clamp(DECISION_CACHE_MIN_CAPACITY, DECISION_CACHE_MAX_CAPACITY);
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
            decision_cache,
        })
    }

    pub(crate) fn is_cached(&self) -> bool {
        self.decision_cache.is_some()
    }

    /// Find the first matching rule for `qname` using the precompiled index.
    pub(crate) fn select<'a>(&self, rules: &'a [Rule], qname: &Arc<str>) -> Option<&'a Rule> {
        let Some(cache) = &self.decision_cache else {
            return self.select_uncached(rules, qname);
        };
        let idx = cache.get(qname.as_ref()).unwrap_or_else(|| {
            let idx = self.select_index(qname);
            cache.insert(Arc::clone(qname), idx);
            idx
        });
        rules.get(idx)
    }

    /// Preview and reload checks must not populate the query cache.
    pub(crate) fn select_uncached<'a>(&self, rules: &'a [Rule], qname: &str) -> Option<&'a Rule> {
        rules.get(self.select_index(qname))
    }

    fn select_index(&self, qname: &str) -> usize {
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
