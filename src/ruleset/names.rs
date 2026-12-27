//! Compact membership-only index. A suffix covers every more specific rule
//! within the same tag, regardless of file order.
use crate::domain::{parse_pattern, DomainMatcher, Pattern};
use anyhow::{Context, Result};
use hashbrown::{hash_table::Entry, HashTable};
use rustc_hash::{FxBuildHasher, FxHashSet};
use std::hash::BuildHasher;

#[derive(Default)]
pub(super) struct Builder {
    // Each record is one suffix flag followed by exactly the bucket's name length.
    buckets: Vec<Vec<u8>>,
    count: usize,
    keywords: FxHashSet<String>,
    regexes: FxHashSet<String>,
    fuzzy: DomainMatcher<()>,
}

impl Builder {
    pub(super) fn insert(&mut self, line: &str) -> bool {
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

    pub(super) fn finish(mut self) -> Result<TagMatchers> {
        self.fuzzy.finish();
        let mut tag = TagMatchers {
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
                            u32::try_from(pool.len()).context("ruleset name pool exceeds 4 GiB")?;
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

pub(crate) struct TagMatchers {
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

impl TagMatchers {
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
    pub(super) fn len(&self) -> usize {
        self.index.len() + self.fuzzy.len()
    }
}
