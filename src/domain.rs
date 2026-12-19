//! Domain name utilities: normalization, subdomain/root-domain matching, and CSV tokenization.
//!
//! These helpers operate on domain *strings* rather than on DNS wire format.
//! They are shared by the ruleset matcher, verdict cache, and config parser.
//! Wire-format packet utilities live in `dns`.

use rustc_hash::FxHashMap;

// DomainMatcher.

/// Generic domain-pattern matcher carrying a value `V` per pattern, shared by
/// the ruleset tag matchers and `route_index`'s rule matcher compilation
/// (both `V = ()`).
///
/// Lookup priority:
/// 1. **full** — exact name (`HashMap`, O(1))
/// 2. **subdomain/root-domain** — the name and its dot-delimited subdomains, most specific wins
/// 3. **single-label wildcard** — hash the suffix after the first label
/// 4. **complex wildcard** — compare labels in insertion order
///
/// All stored names must be normalized (lowercase, no trailing dot).
#[derive(Debug, Clone)]
pub struct DomainMatcher<V> {
    full: FxHashMap<String, V>,
    suffix: FxHashMap<String, V>,
    wildcard: FxHashMap<String, V>,
    patterns: Vec<(String, V)>,
}

impl<V> Default for DomainMatcher<V> {
    fn default() -> Self {
        Self {
            full: FxHashMap::default(),
            suffix: FxHashMap::default(),
            wildcard: FxHashMap::default(),
            patterns: Vec::new(),
        }
    }
}

impl<V> DomainMatcher<V> {
    pub fn insert_full(&mut self, name: String, value: V) {
        self.full.insert(name, value);
    }
    pub fn insert_suffix(&mut self, name: String, value: V) {
        self.suffix.insert(name, value);
    }
    pub fn is_empty(&self) -> bool {
        self.full.is_empty()
            && self.suffix.is_empty()
            && self.wildcard.is_empty()
            && self.patterns.is_empty()
    }

    pub fn len(&self) -> usize {
        self.full.len() + self.suffix.len() + self.wildcard.len() + self.patterns.len()
    }

    pub(crate) fn insert_pattern(&mut self, pattern: &str, value: V) -> bool {
        match classify_pattern(pattern) {
            PatternKind::Full(n) => self.insert_full(n, value),
            PatternKind::Suffix(n) => self.insert_suffix(n, value),
            PatternKind::SingleLabel(n) => {
                self.wildcard.insert(n, value);
            }
            PatternKind::Wildcard(pattern) => self.patterns.push((pattern, value)),
            PatternKind::Invalid => return false,
        }
        true
    }

    pub(crate) fn matches(&self, qname: &str) -> bool {
        self.lookup_specific(qname).is_some() || self.lookup_fuzzy(qname).is_some()
    }

    /// Exact + subdomain/root-domain match (the "specific" tier); the most specific pattern wins.
    /// `qname` must already be normalized (lowercase, no trailing dot).
    pub fn lookup_specific(&self, qname: &str) -> Option<&V> {
        if let Some(v) = self.full.get(qname) {
            return Some(v);
        }
        if self.suffix.is_empty() {
            return None;
        }
        // Walk the query name's label-aligned right-hand segments and look each up by
        // equality: "a.b.example.com" → "b.example.com" → "example.com" → "com".
        // This scopes `+.local` to `local` and `*.local` (an interior label like
        // `local.a.b` is never compared). The first hit is the longest segment, i.e.
        // the most specific pattern. O(labels) hash probes, independent of map size.
        let mut idx = 0;
        loop {
            if let Some(v) = self.suffix.get(&qname[idx..]) {
                return Some(v);
            }
            let p = qname[idx..].find('.')?;
            idx += p + 1;
        }
    }

    /// Only the first label can be consumed by a leading single wildcard.
    pub fn lookup_fuzzy(&self, qname: &str) -> Option<&V> {
        if !self.wildcard.is_empty() {
            let hit = qname
                .split_once('.')
                .filter(|(label, _)| !label.is_empty())
                .and_then(|(_, suffix)| self.wildcard.get(suffix));
            if hit.is_some() {
                return hit;
            }
        }
        self.patterns
            .iter()
            .find_map(|(pattern, value)| wildcard_matches(pattern, qname).then_some(value))
    }
}

/// Compare from the suffix to reject unrelated domains early. Only a whole
/// `*` label consumes a non-empty label. Embedded stars are literal.
fn wildcard_matches(pattern: &str, qname: &str) -> bool {
    let mut labels = qname.rsplit('.');
    for part in pattern.rsplit('.') {
        let Some(label) = labels.next() else {
            return false;
        };
        if part != label && (part != "*" || label.is_empty()) {
            return false;
        }
    }
    labels.next().is_none()
}

/// The tier a domain pattern string belongs in, per the shared `route.ruleset`
/// (domain-behavior) / `rule.matcher` convention: `+.host`/`.host` (suffix),
/// `*.host` (single-label wildcard), bare `host` (exact). See [`classify_pattern`].
pub enum PatternKind {
    /// `+.host` or `.host` — insert via [`DomainMatcher::insert_suffix`].
    Suffix(String),
    /// Bare `host` — insert via [`DomainMatcher::insert_full`].
    Full(String),
    /// A single wildcard followed by a literal suffix.
    SingleLabel(String),
    Wildcard(String),
    /// Didn't parse as a valid domain (empty/over-long label, etc).
    Invalid,
}

/// Classify one domain pattern string into the tier it belongs in. Shared by
/// `ruleset.rs`'s and `route_index.rs`'s pattern parsing, which otherwise each
/// reimplemented this same `+.`/`.`/wildcard/bare branch structure. Callers own
/// their own error handling and the actual `DomainMatcher` insertion (which
/// needs a caller-specific value `V`) — this only classifies and normalizes
/// the pattern string itself.
pub fn classify_pattern(pattern: &str) -> PatternKind {
    if let Some(rest) = pattern.strip_prefix("+.") {
        // The domain itself and all subdomains.
        return normalize_domain(rest).map_or(PatternKind::Invalid, PatternKind::Suffix);
    }
    if let Some(rest) = pattern.strip_prefix('.') {
        // Subdomains only, no apex — approximated as a suffix match (same as `+.`).
        return normalize_domain(rest).map_or(PatternKind::Invalid, PatternKind::Suffix);
    }
    if let Some(suffix) = pattern.strip_prefix("*.").filter(|s| !s.contains('*')) {
        return PatternKind::SingleLabel(suffix.to_ascii_lowercase());
    }
    if pattern.contains('*') {
        return PatternKind::Wildcard(pattern.to_ascii_lowercase());
    }
    normalize_domain(pattern).map_or(PatternKind::Invalid, PatternKind::Full)
}

// String helpers.

/// Iterate the non-empty, whitespace-trimmed tokens in a comma-separated string.
pub(crate) fn split_csv(s: &str) -> impl Iterator<Item = &str> {
    s.split(',').map(str::trim).filter(|s| !s.is_empty())
}

/// Canonical domain name normalization.
/// Trims whitespace and trailing dots, lowercases, rejects empty/over-long names
/// and labels. Does NOT validate label character set.
pub fn normalize_domain(name: &str) -> Option<String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty()
        || name.len() > 253
        || name
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63)
    {
        return None;
    }
    Some(name)
}
