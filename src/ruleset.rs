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
use std::path::{Path, PathBuf};
use std::sync::Arc;

// Per-tag matcher storage: a domain matcher whose values carry no payload — only
// set membership matters for tag matching.
type TagMatchers = DomainMatcher<()>;

/// One `route.ruleset` entry: an explicit tag bound to one or more domain lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSetSpec {
    pub tag: String,
    pub paths: Vec<PathBuf>,
}

pub(crate) struct LoadedTag {
    pub(crate) matchers: TagMatchers,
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
    /// tag was already loaded in `previous_db` and whose normalized paths
    /// (`crate::server::normalized_watch_path` — the same form the
    /// file-watcher derives from its inotify events) are *not* in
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
            let mut matchers = TagMatchers::default();
            let mut stamps = Vec::with_capacity(spec.paths.len());
            for path in &spec.paths {
                stamps.push(load_file(&spec.tag, path, &mut matchers)?);
            }
            matchers.finish();
            db.tags
                .insert(spec.tag.clone(), Arc::new(LoadedTag { matchers, stamps }));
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

    pub(crate) fn loaded_file_stamp(&self, tag: &str, i: usize) -> Option<(u64, u64)> {
        self.tags.get(tag)?.stamps.get(i).copied()
    }

    /// Returns `true` when `domain` matches any rule stored under `tag`.
    ///
    /// `domain` must already be normalized (lowercase, no trailing dot).
    /// `tag` must be lowercase.
    pub fn matches(&self, tag: &str, domain: &str) -> bool {
        self.tags
            .get(tag)
            .is_some_and(|loaded| loaded.matchers.matches(domain))
    }

    pub(crate) fn loaded_tag(&self, tag: &str) -> Option<Arc<LoadedTag>> {
        self.tags.get(tag).cloned()
    }

    /// Iterator over loaded (tag, entry_count) pairs, for startup logging.
    pub fn tag_counts(&self) -> impl Iterator<Item = (&str, usize)> {
        self.tags
            .iter()
            .map(|(k, v)| (k.as_str(), v.matchers.len()))
    }
}

// Validate each file independently so a valid sibling cannot mask a bad update.
fn load_file(tag: &str, path: &Path, matchers: &mut TagMatchers) -> Result<(u64, u64)> {
    let (raw, stamp) = read_ruleset(path)
        .with_context(|| format!("failed to read ruleset '{}' ({})", tag, path.display()))?;
    let text = std::str::from_utf8(&raw)
        .with_context(|| format!("ruleset '{}' ({}) is not valid UTF-8", tag, path.display()))?;
    let mut valid = false;
    let mut skipped = 0;
    for (i, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let pattern = line.trim();
        if pattern.is_empty() || pattern.starts_with('#') || pattern.starts_with("//") {
            continue;
        }
        if matchers.insert_pattern(pattern, ()) {
            valid = true;
        } else {
            skipped += 1;
            crate::log_error!(
                "ruleset tag={} path={} line={} status=pattern_skipped reason=unparseable pattern={pattern}",
                tag, path.display(), i + 1
            );
        }
    }
    anyhow::ensure!(
        skipped == 0 || valid,
        "ruleset '{}' ({}) has no valid patterns ({skipped} rejected)",
        tag,
        path.display()
    );
    Ok(stamp)
}

/// Read from one open file so an atomic path replacement cannot attach the
/// replacement's metadata to the old bytes. In-place edits are retried by the watcher.
fn read_ruleset(path: &Path) -> Result<(Vec<u8>, (u64, u64))> {
    let mut file = std::fs::File::open(path)?;
    let stamp = file_stamp(&file.metadata()?);
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)?;
    anyhow::ensure!(
        file_stamp(&file.metadata()?) == stamp,
        "file changed during read"
    );
    Ok((raw, stamp))
}
