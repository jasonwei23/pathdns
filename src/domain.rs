//! Domain patterns and named lists shared by configuration and rule selection.
//! Only referenced lists are loaded, with one pattern per line.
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

use anyhow::{anyhow, Context, Result};
use hashbrown::{hash_table::Entry, HashTable};
use regex::{Regex, RegexSet};
use rustc_hash::{FxBuildHasher, FxHashMap, FxHashSet};
use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Matcher shared by inline patterns and named lists.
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
/// `domains` / `rules[].match` convention. See [`classify_pattern`].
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

/// Classify and normalize an inline pattern. Bare names match their subdomains too.
pub fn classify_pattern(pattern: &str) -> PatternKind {
    match parse_pattern(pattern) {
        Pattern::Suffix(s) => PatternKind::Suffix(s.to_ascii_lowercase()),
        Pattern::Full(s) => PatternKind::Full(s.to_ascii_lowercase()),
        Pattern::Keyword(s) => PatternKind::Keyword(s.to_ascii_lowercase()),
        Pattern::Regex(s) => Regex::new(s).map_or(PatternKind::Invalid, PatternKind::Regex),
        Pattern::Invalid => PatternKind::Invalid,
    }
}

// Domain list builders copy directly into a shared pool. Inline rules
// use the same parser but keep their own strings.
enum Pattern<'a> {
    Suffix(&'a str),
    Full(&'a str),
    Keyword(&'a str),
    Regex(&'a str),
    Invalid,
}

fn parse_pattern(pattern: &str) -> Pattern<'_> {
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

/// One `domains` entry binds a list name to one or more files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainListSpec {
    pub tag: String,
    pub paths: Vec<PathBuf>,
}

pub(crate) struct LoadedTag {
    pub(crate) matchers: DomainIndex,
    stamps: Vec<(u64, u64)>,
}

/// Nanosecond mtime and size, used to fingerprint the exact file generation loaded.
pub(crate) fn file_stamp(metadata: &std::fs::Metadata) -> (u64, u64) {
    let mtime = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |duration| duration.as_nanos() as u64);
    (mtime, metadata.len())
}

/// Compiled domain lists. Holds matchers for a selected subset of tags only.
///
/// Entries are `Arc`-wrapped so a partial reload (`load`'s `reuse` parameter)
/// can share an unchanged tag's already-parsed matcher with the previous
/// `DomainLists` instance instead of re-parsing its file.
pub struct DomainLists {
    tags: HashMap<String, Arc<LoadedTag>>,
}

impl DomainLists {
    /// Load `domain_tags` from `specs`.
    ///
    /// Selective loading: a spec's file is never opened unless its tag is in
    /// `domain_tags`. Returns an error if a requested tag is absent or its file
    /// fails to parse/validate.
    ///
    /// Reuse a loaded list when none of its normalized paths changed.
    /// Full paths distinguish files with identical names in different directories.
    pub fn load(
        specs: &[DomainListSpec],
        domain_tags: &HashSet<String>,
        reuse: Option<(&DomainLists, &HashSet<PathBuf>)>,
    ) -> Result<Self> {
        let mut db = Self {
            tags: HashMap::new(),
        };
        for spec in specs {
            if !domain_tags.contains(&spec.tag) {
                continue;
            }
            if let Some((prev, changed_paths)) = reuse {
                let file_changed = spec.paths.iter().any(|path| {
                    changed_paths.contains(&crate::server::normalized_watch_path(path))
                });
                if !file_changed {
                    if let Some(entry) = prev.tags.get(&spec.tag) {
                        db.tags.insert(spec.tag.clone(), Arc::clone(entry));
                        continue;
                    }
                }
            }
            let mut builder = DomainIndexBuilder::default();
            let mut stamps = Vec::with_capacity(spec.paths.len());
            for path in &spec.paths {
                stamps.push(load_file(&spec.tag, path, &mut builder)?);
            }
            let matchers = builder.finish()?;
            db.tags
                .insert(spec.tag.clone(), Arc::new(LoadedTag { matchers, stamps }));
        }

        for tag in domain_tags {
            if !db.tags.contains_key(tag.as_str()) {
                return Err(anyhow!("domain list '{tag}' not found in domains"));
            }
        }
        Ok(db)
    }

    pub(crate) fn loaded_file_stamp(&self, tag: &str, i: usize) -> Option<(u64, u64)> {
        self.tags.get(tag)?.stamps.get(i).copied()
    }

    pub(crate) fn loaded_tag(&self, tag: &str) -> Option<Arc<LoadedTag>> {
        self.tags.get(tag).cloned()
    }
}

// Validate each file independently so a valid sibling cannot mask a bad update.
fn load_file(tag: &str, path: &Path, builder: &mut DomainIndexBuilder) -> Result<(u64, u64)> {
    let file = std::fs::File::open(path)
        .with_context(|| format!("failed to read domain list '{}' ({})", tag, path.display()))?;
    let stamp = file_stamp(&file.metadata()?);
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut line = String::new();
    let mut i = 0;
    let mut valid = false;
    let mut skipped = 0;
    loop {
        line.clear();
        if reader
            .read_line(&mut line)
            .with_context(|| format!("domain list '{tag}' ({}) line {}", path.display(), i + 1))?
            == 0
        {
            break;
        }
        i += 1;
        let pattern = if i == 1 {
            line.trim_start_matches('\u{feff}')
        } else {
            &line
        }
        .trim();
        if pattern.is_empty() || pattern.starts_with('#') || pattern.starts_with("//") {
            continue;
        }
        if builder.insert(pattern) {
            valid = true;
        } else {
            skipped += 1;
        }
    }
    anyhow::ensure!(
        skipped == 0 || valid,
        "domain list '{}' ({}) has no valid patterns ({skipped} rejected)",
        tag,
        path.display()
    );
    if skipped > 0 {
        eprintln!(
            "domains list={tag} path={} skipped={skipped} reason=unparseable",
            path.display()
        );
    }
    anyhow::ensure!(
        file_stamp(&reader.get_ref().metadata()?) == stamp,
        "domain list '{}' ({}) changed during read",
        tag,
        path.display()
    );
    Ok(stamp)
}

/// Compact membership-only index. A suffix covers every more specific rule
/// within the same tag, regardless of file order.

#[derive(Default)]
struct DomainIndexBuilder {
    // Each record is one suffix flag followed by exactly the bucket's name length.
    buckets: Vec<Vec<u8>>,
    count: usize,
    keywords: FxHashSet<String>,
    regexes: FxHashSet<String>,
    fuzzy: DomainMatcher<()>,
}

impl DomainIndexBuilder {
    fn insert(&mut self, line: &str) -> bool {
        let pattern = parse_pattern(line);
        match pattern {
            Pattern::Full(name) | Pattern::Suffix(name) => {
                if self.buckets.len() <= name.len() {
                    self.buckets.resize_with(name.len() + 1, Vec::new);
                }
                let b = &mut self.buckets[name.len()];
                b.push(matches!(pattern, Pattern::Suffix(_)) as u8);
                let start = b.len();
                b.extend_from_slice(name.as_bytes());
                b[start..].make_ascii_lowercase();
                self.count += 1;
            }
            Pattern::Keyword(k) => {
                let k = k.to_ascii_lowercase();
                if self.keywords.insert(k.clone()) {
                    self.fuzzy.insert_keyword(k, ());
                }
            }
            Pattern::Regex(r) => {
                if !self.regexes.contains(r) {
                    let Ok(re) = regex::Regex::new(r) else {
                        return false;
                    };
                    self.regexes.insert(r.to_owned());
                    self.fuzzy.insert_regex(re, ());
                }
            }
            Pattern::Invalid => return false,
        }
        true
    }

    fn finish(mut self) -> Result<DomainIndex> {
        self.fuzzy.finish();
        let mut tag = DomainIndex {
            index: HashTable::with_capacity(self.count),
            pool: Vec::new(),
            min_suffix: usize::MAX,
            fuzzy: self.fuzzy,
        };
        for (len, bucket) in self.buckets.into_iter().enumerate() {
            for record in bucket.chunks_exact(len + 1) {
                let name = &record[1..];
                if tag.parent_matches(name) {
                    continue;
                }
                let suffix = record[0];
                if suffix != 0 {
                    tag.min_suffix = tag.min_suffix.min(len);
                }
                let pool = &mut tag.pool;
                match tag.index.entry(
                    hash(name),
                    |&p| key(pool, p) == name,
                    |&p| hash(key(pool, p)),
                ) {
                    Entry::Occupied(e) => pool[*e.get() as usize + 1] |= suffix,
                    Entry::Vacant(e) => {
                        let pos =
                            u32::try_from(pool.len()).context("domain name pool exceeds 4 GiB")?;
                        pool.push(len as u8);
                        pool.extend_from_slice(record);
                        e.insert(pos);
                    }
                }
            }
        }
        tag.index.shrink_to_fit(|&p| hash(key(&tag.pool, p)));
        tag.pool.shrink_to_fit();
        Ok(tag)
    }
}

pub(crate) struct DomainIndex {
    index: HashTable<u32>,
    // [name length, suffix flag, normalized name bytes] per unique domain.
    pool: Vec<u8>,
    min_suffix: usize,
    fuzzy: DomainMatcher<()>,
}

fn hash(name: &[u8]) -> u64 {
    FxBuildHasher.hash_one(name)
}
fn key(pool: &[u8], pos: u32) -> &[u8] {
    let p = pos as usize;
    &pool[p + 2..p + 2 + pool[p] as usize]
}

impl DomainIndex {
    fn contains(&self, name: &[u8], parent: bool) -> bool {
        self.index
            .find(hash(name), |&p| {
                key(&self.pool, p) == name && (!parent || self.pool[p as usize + 1] != 0)
            })
            .is_some()
    }
    fn parent_matches(&self, mut name: &[u8]) -> bool {
        while name.len() > self.min_suffix {
            let Some(dot) = name.iter().position(|&b| b == b'.') else {
                break;
            };
            name = &name[dot + 1..];
            if name.len() < self.min_suffix {
                break;
            }
            if self.contains(name, true) {
                return true;
            }
        }
        false
    }
    pub(crate) fn has_fuzzy(&self) -> bool {
        !self.fuzzy.is_empty()
    }

    pub(crate) fn matches(&self, name: &str) -> bool {
        self.contains(name.as_bytes(), false)
            || self.parent_matches(name.as_bytes())
            || self.fuzzy.matches(name)
    }
}
