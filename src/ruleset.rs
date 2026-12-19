//! Ruleset domain database: plain-text `route.ruleset` loading.
//!
//! Every rule-set file is plain text: one domain pattern per line, blank lines
//! and `#`/`//` full-line comments skipped. The mihomo `.mrs` binary format and
//! the old `behavior: "ipcidr"` mode are not supported on this branch; IP
//! membership checks go through nftsets instead (see [`crate::ipset`]).
//!
//! Patterns use the mosdns/v2ray syntax (see [`crate::domain::classify_pattern`]):
//! - `example.com` / `domain:example.com` — apex and all subdomains
//! - `full:example.com` — exact match only
//! - `keyword:foo` — substring match
//! - `regexp:...` — regular-expression match
//!
//! ## Tags
//! Each `route.ruleset` entry carries its own explicit `tag` (config validation
//! rejects duplicates — [`RuleSetSpec`]s here are assumed already unique).
//! Unlike geosite `.dat`/`.json`, a rule-set file carries no tag of its own.
//! Selective loading: an entry's file is never opened unless its tag is
//! referenced by a rule's `matcher` tag expression.

use crate::domain::DomainMatcher;
use anyhow::{anyhow, Context, Result};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

// Per-tag matcher storage: a domain matcher whose values carry no payload — only
// set membership matters for tag matching.
type TagMatchers = DomainMatcher<()>;

/// One `route.ruleset` entry: an explicit tag bound to a plain-text domain list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSetSpec {
    pub tag: String,
    pub path: PathBuf,
}

struct LoadedTag {
    matchers: TagMatchers,
    stamp: (u64, u64),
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

/// Compiled ruleset database. Holds matchers for a selected subset of tags only.
///
/// Entries are `Arc`-wrapped so a partial reload (`load`'s `reuse` parameter)
/// can share an unchanged tag's already-parsed matcher with the previous
/// `RuleSetDb` instance instead of re-parsing its file.
pub struct RuleSetDb {
    tags: HashMap<String, Arc<LoadedTag>>,
}

impl RuleSetDb {
    /// Load `domain_tags` from `specs`.
    ///
    /// Selective loading: a spec's file is never opened unless its tag is in
    /// `domain_tags`. Returns an error if a requested tag is absent or its file
    /// fails to parse/validate.
    ///
    /// `reuse`, when set, is `(previous_db, changed_paths)`: a spec whose
    /// tag was already loaded in `previous_db` and whose normalized path
    /// (`crate::server::normalized_watch_path` — the same form the
    /// file-watcher derives from its inotify events) is *not* in
    /// `changed_paths` is copied from there (an `Arc` clone, no file I/O or
    /// re-parsing) instead of being read again. Used by a ruleset-only
    /// hot-reload triggered by a single file's change, so touching one
    /// category doesn't force every other referenced ruleset file to be
    /// re-parsed and re-indexed too. Full paths, not bare file names: two
    /// directories may each hold a same-named ruleset file, and name-only
    /// matching would needlessly re-parse both when either changes.
    pub fn load(
        specs: &[RuleSetSpec],
        domain_tags: &HashSet<String>,
        reuse: Option<(&RuleSetDb, &HashSet<PathBuf>)>,
    ) -> Result<Self> {
        let mut db = Self {
            tags: HashMap::new(),
        };
        for spec in specs {
            if !domain_tags.contains(&spec.tag) {
                continue;
            }
            if let Some((prev, changed_paths)) = reuse {
                let file_changed =
                    changed_paths.contains(&crate::server::normalized_watch_path(&spec.path));
                if !file_changed {
                    if let Some(entry) = prev.tags.get(&spec.tag) {
                        db.tags.insert(spec.tag.clone(), Arc::clone(entry));
                        continue;
                    }
                }
            }
            let (raw, stamp) = read_ruleset(spec).with_context(|| {
                format!(
                    "failed to read ruleset '{}' ({})",
                    spec.tag,
                    spec.path.display()
                )
            })?;
            let patterns = decode_domain_patterns(&raw).with_context(|| {
                format!(
                    "failed to load ruleset '{}' ({})",
                    spec.tag,
                    spec.path.display()
                )
            })?;
            let mut matchers = TagMatchers::default();
            for p in &patterns {
                if !apply_domain_pattern(&mut matchers, p) {
                    // Not fatal: printed rather than silenced so an operator's
                    // ruleset typo is visible instead of silently shrinking the
                    // rule count with zero diagnostic.
                    crate::log_error!(
                        "ruleset tag={} status=pattern_skipped reason=unparseable pattern={p}",
                        spec.tag
                    );
                }
            }
            db.tags
                .insert(spec.tag.clone(), Arc::new(LoadedTag { matchers, stamp }));
        }

        for tag in domain_tags {
            if !db.tags.contains_key(tag.as_str()) {
                return Err(anyhow!(
                    "ruleset tag '{tag}' not found in any configured route.ruleset entry"
                ));
            }
        }
        Ok(db)
    }

    pub(crate) fn loaded_file_stamp(&self, tag: &str) -> Option<(u64, u64)> {
        self.tags.get(tag).map(|loaded| loaded.stamp)
    }

    /// Returns `true` when `domain` matches any rule stored under `tag`.
    ///
    /// `domain` must already be normalized (lowercase, no trailing dot).
    /// `tag` must be lowercase.
    pub fn matches(&self, tag: &str, domain: &str) -> bool {
        self.tags.get(tag).is_some_and(|loaded| {
            loaded.matchers.lookup_specific(domain).is_some()
                || loaded.matchers.lookup_fuzzy(domain).is_some()
        })
    }

    /// Iterator over loaded (tag, entry_count) pairs, for startup logging.
    pub fn tag_counts(&self) -> impl Iterator<Item = (&str, usize)> {
        self.tags
            .iter()
            .map(|(k, v)| (k.as_str(), v.matchers.len()))
    }
}

/// Read from one open file so an atomic path replacement cannot attach the
/// replacement's metadata to the old bytes. In-place edits are retried by the watcher.
fn read_ruleset(spec: &RuleSetSpec) -> Result<(Vec<u8>, (u64, u64))> {
    let mut file = std::fs::File::open(&spec.path)?;
    let stamp = file_stamp(&file.metadata()?);
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)?;
    anyhow::ensure!(
        file_stamp(&file.metadata()?) == stamp,
        "file changed during read"
    );
    Ok((raw, stamp))
}

/// Decode a domain ruleset's plain-text patterns.
fn decode_domain_patterns(raw: &[u8]) -> Result<Vec<String>> {
    let text = std::str::from_utf8(raw).context("ruleset text file is not valid UTF-8")?;
    Ok(parse_text_lines(text))
}

/// Split a plain-text rule-set into its pattern lines: trimmed, blank lines and
/// `#`/`//` full-line comments skipped.
fn parse_text_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
        .map(str::to_string)
        .collect()
}

/// Apply one decoded/text domain pattern (see module docs for the pattern
/// conventions) to `matchers`. Malformed entries are skipped rather than
/// failing the whole file; returns `false` in that case so the caller can warn.
fn apply_domain_pattern(matchers: &mut TagMatchers, pattern: &str) -> bool {
    use crate::domain::PatternKind;
    match crate::domain::classify_pattern(pattern) {
        PatternKind::Suffix(n) => {
            matchers.insert_suffix(n, ());
            true
        }
        PatternKind::Full(n) => {
            matchers.insert_full(n, ());
            true
        }
        PatternKind::Keyword(n) => {
            matchers.insert_keyword(n, ());
            true
        }
        PatternKind::Regex(re) => {
            matchers.insert_regex(re, ());
            true
        }
        PatternKind::Invalid => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `load` with `reuse` set and a tag's file name absent from
    /// `changed_filenames` must not touch that file at all — proven here by
    /// deleting the file after the first load and reloading with `reuse`:
    /// if `load` tried to re-read it, this would error (or, if it silently
    /// tolerated the missing file some other way, lose the tag entirely)
    /// instead of matching against the original content.
    #[test]
    fn reuse_skips_unchanged_file_entirely() {
        let dir = std::env::temp_dir().join(format!(
            "pathdns-ruleset-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cn_path = dir.join("cn.list");
        let gfw_path = dir.join("gfw.list");
        std::fs::write(&cn_path, "domain:bilibili.com\n").unwrap();
        std::fs::write(&gfw_path, "domain:blocked.com\n").unwrap();

        let specs = vec![
            RuleSetSpec {
                tag: "cn".to_string(),
                path: cn_path.clone(),
            },
            RuleSetSpec {
                tag: "gfw".to_string(),
                path: gfw_path.clone(),
            },
        ];
        let tags: HashSet<String> = ["cn", "gfw"].iter().map(|s| s.to_string()).collect();

        let first = RuleSetDb::load(&specs, &tags, None).unwrap();
        assert!(first.matches("cn", "a.bilibili.com"));
        assert!(first.matches("gfw", "a.blocked.com"));

        // Change gfw.list's content on disk and delete cn.list entirely —
        // if `load` re-read cn.list despite it being absent from
        // `changed_filenames`, this would surface as an error (file gone).
        std::fs::write(&gfw_path, "domain:blocked.com\ndomain:newly-blocked.test\n").unwrap();
        std::fs::remove_file(&cn_path).unwrap();

        let mut changed = HashSet::new();
        changed.insert(crate::server::normalized_watch_path(&gfw_path));
        let second = RuleSetDb::load(&specs, &tags, Some((&first, &changed)))
            .expect("reused cn tag must not trigger a re-read of the now-missing file");

        // gfw.list actually changed and was reloaded: new pattern visible.
        assert!(second.matches("gfw", "a.blocked.com"));
        assert!(second.matches("gfw", "newly-blocked.test"));
        // cn.list was reused from `first` even though its file is now gone.
        assert!(second.matches("cn", "a.bilibili.com"));

        std::fs::remove_file(&gfw_path).ok();
        std::fs::remove_dir(&dir).ok();
    }

    /// Same setup, but `reuse` is `None` (as at startup / a full config
    /// reload): every referenced tag must be read fresh regardless.
    #[test]
    fn no_reuse_reads_every_file_fresh() {
        let dir = std::env::temp_dir().join(format!(
            "pathdns-ruleset-test-noreuse-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cn_path = dir.join("cn.list");
        std::fs::write(&cn_path, "domain:bilibili.com\n").unwrap();

        let specs = vec![RuleSetSpec {
            tag: "cn".to_string(),
            path: cn_path.clone(),
        }];
        let tags: HashSet<String> = ["cn"].iter().map(|s| s.to_string()).collect();

        let first = RuleSetDb::load(&specs, &tags, None).unwrap();
        assert!(first.matches("cn", "a.bilibili.com"));
        assert!(!first.matches("cn", "a.other.test"));

        std::fs::write(&cn_path, "domain:other.test\n").unwrap();
        let second = RuleSetDb::load(&specs, &tags, None).unwrap();
        assert!(second.matches("cn", "a.other.test"));
        assert!(!second.matches("cn", "a.bilibili.com"));

        std::fs::remove_file(&cn_path).ok();
        std::fs::remove_dir(&dir).ok();
    }
}
