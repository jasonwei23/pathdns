//! Domain name utilities: normalization, subdomain/root-domain matching, and CSV tokenization.
//!
//! These helpers operate on domain *strings* rather than on DNS wire format.
//! They are shared by the ruleset matcher, and config parser.
//! Wire-format packet utilities live in `dns`.
//!
//! Domain patterns use the mosdns / v2ray rule syntax:
//!
//! | Pattern | Behaviour |
//! |---------|-----------|
//! | `domain:example.com` | the domain itself and all dot-delimited subdomains |
//! | `example.com` (bare) | same as `domain:example.com` |
//! | `full:example.com` | exact name only |
//! | `keyword:foo` | substring match |
//! | `regexp:^api[0-9]+\.example\.com$` | regular-expression match |

use regex::{Regex, RegexSet};
use rustc_hash::FxHashMap;

// DomainMatcher.

/// Generic domain-pattern matcher carrying a value `V` per pattern, shared by
/// the ruleset tag matchers and `route_index`'s rule matcher compilation
/// (both `V = ()`).
///
/// Patterns fall into four kinds, with this lookup priority:
/// 1. **full** — exact name (`HashMap`, O(1))
/// 2. **subdomain/root-domain** — the name and its dot-delimited subdomains, most specific wins
/// 3. **keyword** — substring match (insertion order)
/// 4. **regex** — regular-expression match (insertion order)
///
/// All stored names must be normalized (lowercase, no trailing dot).
#[derive(Debug, Clone)]
pub struct DomainMatcher<V> {
    full: FxHashMap<String, V>,
    suffix: FxHashMap<String, V>,
    keyword: Vec<(String, V)>,
    regex: Vec<(Regex, V)>,
    grouped: Option<Box<(RegexSet, Vec<V>)>>,
}

impl<V> Default for DomainMatcher<V> {
    fn default() -> Self {
        Self {
            full: FxHashMap::default(),
            suffix: FxHashMap::default(),
            keyword: Vec::new(),
            regex: Vec::new(),
            grouped: None,
        }
    }
}

impl<V> DomainMatcher<V> {
    pub(crate) fn insert_pattern(&mut self, pattern: &str, value: V) -> bool {
        match classify_pattern(pattern) {
            PatternKind::Suffix(n) => self.insert_suffix(n, value),
            PatternKind::Full(n) => self.insert_full(n, value),
            PatternKind::Keyword(k) => self.insert_keyword(k, value),
            PatternKind::Regex(re) => self.insert_regex(re, value),
            PatternKind::Invalid => return false,
        }
        true
    }

    pub fn insert_full(&mut self, name: String, value: V) {
        self.full.insert(name, value);
    }
    pub fn insert_suffix(&mut self, name: String, value: V) {
        self.suffix.insert(name, value);
    }
    pub fn insert_keyword(&mut self, keyword: String, value: V) {
        self.keyword.push((keyword, value));
    }
    pub fn insert_regex(&mut self, regex: Regex, value: V) {
        self.regex.push((regex, value));
    }

    /// Called once after all insertions. Keep the first expression hot and
    /// fall back to individual regexes if the combined program is too large.
    pub(crate) fn finish(&mut self) {
        if self.regex.len() >= 16 {
            if let Ok(set) = RegexSet::new(self.regex[1..].iter().map(|(re, _)| re.as_str())) {
                let values = self.regex.drain(1..).map(|(_, v)| v).collect();
                self.grouped = Some(Box::new((set, values)));
            }
        }
    }

    pub(crate) fn has_fuzzy(&self) -> bool {
        !self.keyword.is_empty() || !self.regex.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        self.full.is_empty() && self.suffix.is_empty() && !self.has_fuzzy()
    }

    pub fn len(&self) -> usize {
        self.full.len()
            + self.suffix.len()
            + self.keyword.len()
            + self.regex.len()
            + self.grouped.as_ref().map_or(0, |g| g.0.len())
    }

    pub(crate) fn matches(&self, qname: &str) -> bool {
        self.lookup_specific(qname).is_some()
            || self.lookup_linear(qname).is_some()
            || self.grouped.as_ref().is_some_and(|g| g.0.is_match(qname))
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
        // This scopes `domain:local` to `local` and its subdomains (an interior label
        // like `local.a.b` is never compared). The first hit is the longest segment,
        // i.e. the most specific pattern. O(labels) hash probes, independent of map size.
        let mut idx = 0;
        loop {
            if let Some(v) = self.suffix.get(&qname[idx..]) {
                return Some(v);
            }
            let p = qname[idx..].find('.')?;
            idx += p + 1;
        }
    }

    /// Keyword and regex matches (the "fuzzy" tier), checked in insertion order.
    pub fn lookup_fuzzy(&self, qname: &str) -> Option<&V> {
        self.lookup_linear(qname).or_else(|| {
            let grouped = self.grouped.as_ref()?;
            let idx = grouped.0.matches(qname).into_iter().next()?;
            grouped.1.get(idx)
        })
    }

    fn lookup_linear(&self, qname: &str) -> Option<&V> {
        for (keyword, v) in &self.keyword {
            if qname.contains(keyword) {
                return Some(v);
            }
        }
        for (re, v) in &self.regex {
            if re.is_match(qname) {
                return Some(v);
            }
        }
        None
    }
}

/// The tier a domain pattern string belongs in, per the shared
/// `route.ruleset` / `rule.matcher` convention. See [`classify_pattern`].
pub enum PatternKind {
    /// `domain:host` or bare `host` — insert via [`DomainMatcher::insert_suffix`].
    Suffix(String),
    /// `full:host` — insert via [`DomainMatcher::insert_full`].
    Full(String),
    /// `keyword:text` — insert via [`DomainMatcher::insert_keyword`].
    Keyword(String),
    /// `regexp:...` — insert via [`DomainMatcher::insert_regex`].
    Regex(Regex),
    /// Didn't parse as a valid domain (empty/over-long label, etc).
    Invalid,
}

/// Classify one domain pattern string into the tier it belongs in. Shared by
/// `ruleset.rs`'s and `route_index.rs`'s pattern parsing, which otherwise each
/// reimplemented this same prefix/bare branch structure. Callers own their own
/// error handling and the actual `DomainMatcher` insertion (which needs a
/// caller-specific value `V`) — this only classifies and normalizes the pattern
/// string itself.
///
/// Type prefixes are case-insensitive. A bare pattern has `domain:`
/// (subdomain-suffix) semantics, matching mosdns's default and v2ray's
/// `domain:` form. The old mihomo `+.`/`*.`/`.` forms are rejected.
pub fn classify_pattern(pattern: &str) -> PatternKind {
    match parse_pattern(pattern) {
        Pattern::Suffix(s) => PatternKind::Suffix(s.to_ascii_lowercase()),
        Pattern::Full(s) => PatternKind::Full(s.to_ascii_lowercase()),
        Pattern::Keyword(s) => PatternKind::Keyword(s.to_ascii_lowercase()),
        Pattern::Regex(s) => Regex::new(s).map_or(PatternKind::Invalid, PatternKind::Regex),
        Pattern::Invalid => PatternKind::Invalid,
    }
}

// Ruleset builders copy directly into a shared pool. Inline routing rules
// use the same parser but keep their own strings.
pub(crate) enum Pattern<'a> {
    Suffix(&'a str),
    Full(&'a str),
    Keyword(&'a str),
    Regex(&'a str),
    Invalid,
}

pub(crate) fn parse_pattern(pattern: &str) -> Pattern<'_> {
    let pattern = pattern.trim();
    let (kind, rest) = pattern.split_once(':').unwrap_or(("domain", pattern));
    let rest = rest.trim();
    if rest.is_empty() {
        Pattern::Invalid
    } else if kind.eq_ignore_ascii_case("domain") {
        validated_domain(rest).map_or(Pattern::Invalid, Pattern::Suffix)
    } else if kind.eq_ignore_ascii_case("full") {
        validated_domain(rest).map_or(Pattern::Invalid, Pattern::Full)
    } else if kind.eq_ignore_ascii_case("keyword") {
        Pattern::Keyword(rest)
    } else if kind.eq_ignore_ascii_case("regexp") {
        Pattern::Regex(rest)
    } else {
        Pattern::Invalid
    }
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
    validated_domain(name).map(str::to_ascii_lowercase)
}

fn validated_domain(name: &str) -> Option<&str> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty()
        || name.len() > 253
        || name.contains('*')
        || name.contains('+')
        || name
            .split('.')
            .any(|label| label.is_empty() || label.len() > 63)
    {
        return None;
    }
    Some(name)
}
