//! Domain name utilities: normalization, subdomain/root-domain matching, and CSV tokenization.
//!
//! These helpers operate on domain *strings* rather than on DNS wire format.
//! They are shared by the ruleset matcher, verdict cache, and config parser.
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

use regex::Regex;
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
}

impl<V> Default for DomainMatcher<V> {
    fn default() -> Self {
        Self {
            full: FxHashMap::default(),
            suffix: FxHashMap::default(),
            keyword: Vec::new(),
            regex: Vec::new(),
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
    pub fn insert_keyword(&mut self, keyword: String, value: V) {
        self.keyword.push((keyword, value));
    }
    pub fn insert_regex(&mut self, regex: Regex, value: V) {
        self.regex.push((regex, value));
    }

    pub fn is_empty(&self) -> bool {
        self.full.is_empty()
            && self.suffix.is_empty()
            && self.keyword.is_empty()
            && self.regex.is_empty()
    }

    pub fn len(&self) -> usize {
        self.full.len() + self.suffix.len() + self.keyword.len() + self.regex.len()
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

/// The tier a domain pattern string belongs in, per the shared `route.ruleset`
/// (domain-behavior) / `rule.matcher` convention. See [`classify_pattern`].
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
    let pattern = pattern.trim();
    let (kind, rest) = match pattern.split_once(':') {
        Some((kind, rest)) => (kind.to_ascii_lowercase(), rest),
        None => (String::new(), pattern),
    };
    match kind.as_str() {
        // `domain:` and bare hosts match the apex plus every subdomain.
        "domain" | "" => {
            if kind.is_empty() && pattern.starts_with('+') {
                // Reject the removed mihomo `+.example.com` form instead of
                // silently storing `+.example.com` as a literal suffix.
                return PatternKind::Invalid;
            }
            normalize_domain(rest).map_or(PatternKind::Invalid, PatternKind::Suffix)
        }
        "full" => normalize_domain(rest).map_or(PatternKind::Invalid, PatternKind::Full),
        "keyword" => {
            let keyword = rest.trim().to_ascii_lowercase();
            if keyword.is_empty() {
                PatternKind::Invalid
            } else {
                PatternKind::Keyword(keyword)
            }
        }
        "regexp" => {
            let expr = rest.trim();
            if expr.is_empty() {
                return PatternKind::Invalid;
            }
            Regex::new(expr).map_or(PatternKind::Invalid, PatternKind::Regex)
        }
        _ => PatternKind::Invalid,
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
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_accepts_mosdns_v2ray_patterns() {
        assert!(matches!(classify_pattern("example.com"),
            PatternKind::Suffix(n) if n == "example.com"));
        assert!(matches!(classify_pattern("domain:Example.COM."),
            PatternKind::Suffix(n) if n == "example.com"));
        assert!(matches!(classify_pattern("full:example.com"),
            PatternKind::Full(n) if n == "example.com"));
        assert!(matches!(classify_pattern("keyword:GooGle"),
            PatternKind::Keyword(n) if n == "google"));
        assert!(matches!(
            classify_pattern(r"regexp:^api[0-9]+\.example\.com$"),
            PatternKind::Regex(_)
        ));
    }

    #[test]
    fn classify_rejects_invalid_and_removed_patterns() {
        for p in [
            "",
            "domain:",
            "full:",
            "keyword:",
            "regexp:",
            "regexp:(",
            "unknown:example.com",
            "+.example.com",
            "*.example.com",
            ".example.com",
            "a..example.com",
        ] {
            assert!(
                matches!(classify_pattern(p), PatternKind::Invalid),
                "expected {p:?} to be invalid"
            );
        }
    }

    #[test]
    fn matcher_priority_and_fuzzy_tiers() {
        let mut m: DomainMatcher<u8> = DomainMatcher::default();
        m.insert_suffix("example.com".into(), 1);
        m.insert_full("api.example.com".into(), 2);
        m.insert_keyword("tracker".into(), 3);
        m.insert_regex(Regex::new(r"^api[0-9]+\.other\.com$").unwrap(), 4);

        assert_eq!(m.lookup_specific("example.com"), Some(&1));
        assert_eq!(m.lookup_specific("a.example.com"), Some(&1));
        assert_eq!(m.lookup_specific("api.example.com"), Some(&2));
        assert_eq!(m.lookup_specific("notexample.com"), None);
        assert_eq!(m.lookup_fuzzy("my-tracker.test"), Some(&3));
        assert_eq!(m.lookup_fuzzy("api12.other.com"), Some(&4));
        assert_eq!(m.lookup_fuzzy("api.other.com"), None);
        assert_eq!(m.len(), 4);
    }
}
