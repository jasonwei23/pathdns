//! Event-driven configuration and domain-list watches.
use super::reload::{reload_config, reload_domains};
use super::AppState;
use anyhow::{Context, Result};
use inotify::{Inotify, WatchMask};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
const RELOAD_RETRIES: usize = 5;
const RELOAD_RETRY_DELAY: Duration = Duration::from_millis(100);

pub fn spawn_reload_watchers(state: &Arc<AppState>, tasks: &mut tokio::task::JoinSet<()>) {
    if let Some(path) = &state.config_path {
        tasks.spawn(ReloadWatcher::Config.run(state.clone(), vec![path.clone()], false));
    }
    if !state.hot.load().cfg.domain_lists.is_empty() {
        let state = state.clone();
        tasks.spawn(async move {
            let mut recover = false;
            loop {
                // Watch only loaded lists. A config change can activate or retire tags.
                let paths = {
                    let hot = state.hot.load();
                    let tags = hot.cfg.plan.referenced_tags();
                    hot.cfg.domain_lists.iter().filter(|s| tags.contains(&s.tag))
                        .flat_map(|s| s.paths.iter().cloned()).collect::<Vec<_>>()
                };
                let enabled = !paths.is_empty();
                tokio::select! {
                    _ = state.domain_refs_changed.notified() => recover = true,
                    _ = ReloadWatcher::Domains.run(state.clone(), paths, recover), if enabled => return,
                }
            }
        });
    }
}

#[derive(Clone, Copy)]
pub(super) enum ReloadWatcher {
    Config,
    Domains,
}

impl ReloadWatcher {
    pub(super) fn set_error(self, state: &AppState, error: Option<String>) {
        state
            .reload_errors
            .lock()
            .unwrap_or_else(|e| e.into_inner())[self as usize] = error;
    }

    fn name(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Domains => "domains",
        }
    }

    async fn run(self, state: Arc<AppState>, paths: Vec<PathBuf>, mut recover: bool) {
        let mut backoff = Duration::from_secs(1);
        loop {
            let start = std::time::Instant::now();
            let Err(err) = watch_files(&paths, self, recover, &state).await else {
                return;
            };
            recover = true;
            if start.elapsed() > Duration::from_secs(60) {
                backoff = Duration::from_secs(1);
            }
            eprintln!(
                "reload watcher={} status=restart backoff={}s error={err:#}",
                self.name(),
                backoff.as_secs()
            );
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(60));
        }
    }
}

const RELOAD_WATCH_MASK: WatchMask = WatchMask::MODIFY
    .union(WatchMask::CREATE)
    .union(WatchMask::CLOSE_WRITE)
    .union(WatchMask::MOVED_TO)
    .union(WatchMask::MOVE_SELF)
    .union(WatchMask::DELETE_SELF);

async fn watch_files(
    paths: &[PathBuf],
    watcher: ReloadWatcher,
    mut recover: bool,
    state: &AppState,
) -> Result<()> {
    let dir_watches: HashSet<_> = paths.iter().map(|path| watch_parent(path)).collect();
    // Full normalized paths (see `normalized_watch_path`) rather than bare
    // file names: two watched directories may each contain a file with the
    // same name (e.g. /a/cn.list and /b/cn.list), and name-only matching would
    // report both as changed when either one is touched.
    let targets: HashSet<PathBuf> = paths.iter().map(|p| normalized_watch_path(p)).collect();

    // Watching the parent directory (not the file itself) survives an editor
    // that saves via write-to-temp-then-rename: renaming over the original
    // changes its inode, which would silently drop a watch placed on the file
    // directly.
    let inotify = Inotify::init().context("failed to initialize inotify")?;
    let mut wd_dirs: HashMap<inotify::WatchDescriptor, PathBuf> = HashMap::new();
    for dir in &dir_watches {
        let wd = inotify
            .watches()
            .add(dir, RELOAD_WATCH_MASK)
            .with_context(|| format!("failed to watch {}", dir.display()))?;
        wd_dirs.insert(wd, dir.clone());
    }

    let mut inotify = crate::sys::WatchFd::new(inotify)?;
    // Minimum interval between successive reloads.  inotify emits multiple raw
    // events (MODIFY, CLOSE_WRITE, MOVED_TO …) for a single file save; without a
    // cooldown each save triggers 2-3 full domains parses.
    const DEBOUNCE: Duration = Duration::from_millis(500);
    let mut last_reload = std::time::Instant::now()
        .checked_sub(DEBOUNCE)
        .unwrap_or(std::time::Instant::now());

    // Normalized full paths of watched files that changed since the last
    // successful reload. Accumulated across the debounce window so a reload
    // always sees every file that changed since it last ran, even if several
    // changed within one window and only the last event's arrival actually
    // triggers the call.
    let mut changed_paths: HashSet<PathBuf> = HashSet::new();
    let mut buffer = [0u8; 4096];

    loop {
        if std::mem::take(&mut recover) {
            // Install all watches before closing the gap left by a lost watch.
            changed_paths.clone_from(&targets);
        } else {
            let Some(events) = inotify.read(&mut buffer).await? else {
                continue;
            };
            if !collect_changed_paths(events, &wd_dirs, &targets, &mut changed_paths)? {
                continue;
            }
        }
        // Preserve the last change even when no further events arrive.
        let since_last = last_reload.elapsed();
        if since_last < DEBOUNCE {
            tokio::time::sleep(DEBOUNCE - since_last).await;
            // Coalesce events that arrived during the sleep into this same
            // reload (the fd is non-blocking, so an empty queue is just
            // `WouldBlock`) instead of letting each schedule its own
            // debounce-delayed reload of the same file.
            if let Ok(events) = inotify.try_read(&mut buffer) {
                collect_changed_paths(events, &wd_dirs, &targets, &mut changed_paths)?;
            }
        }

        let mut retries = RELOAD_RETRIES;
        loop {
            let result = match watcher {
                ReloadWatcher::Domains => reload_domains(state, &changed_paths).await,
                ReloadWatcher::Config => reload_config(state).await,
            };
            match result {
                Ok(()) => {
                    last_reload = std::time::Instant::now();
                    changed_paths.clear();
                    break;
                }
                Err(err) => {
                    watcher.set_error(state, Some(format!("{err:#}")));
                    retries -= 1;
                    if retries == 0 {
                        eprintln!(
                            "reload event={} status=failed error={err:#}",
                            watcher.name()
                        );
                        break;
                    }
                    tokio::time::sleep(RELOAD_RETRY_DELAY).await;
                }
            }
        }
    }
}

/// Fold one batch of inotify events into `changed`, matching by full
/// normalized path via the event's watch descriptor. Returns `true` when this
/// batch was relevant. Rebuild all watches on overflow because a watch
/// invalidation may itself have been lost.
fn collect_changed_paths(
    events: inotify::Events<'_>,
    wd_dirs: &HashMap<inotify::WatchDescriptor, PathBuf>,
    targets: &HashSet<PathBuf>,
    changed: &mut HashSet<PathBuf>,
) -> Result<bool> {
    use inotify::EventMask;
    let mut relevant = false;
    for event in events {
        if event.mask.intersects(
            EventMask::MOVE_SELF
                | EventMask::DELETE_SELF
                | EventMask::IGNORED
                | EventMask::UNMOUNT
                | EventMask::Q_OVERFLOW,
        ) {
            anyhow::bail!("inotify watch invalidated: {:?}", event.mask);
        }
        let Some(name) = event.name else { continue };
        let Some(dir) = wd_dirs.get(&event.wd) else {
            continue;
        };
        let full = dir.join(name);
        if targets.contains(&full) {
            changed.insert(full);
            relevant = true;
        }
    }
    Ok(relevant)
}

/// Bare file names have an empty parent, which inotify cannot watch.
fn watch_parent(path: &std::path::Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// `path` in the exact form watcher events reproduce it: the watch directory
/// (see `watch_parent`) joined with the file name. Both sides of every
/// changed-path comparison — the watcher's event-derived paths and a
/// `DomainListSpec`'s configured path — go through this, so they always compare
/// equal regardless of how the configured path was spelled.
pub(crate) fn normalized_watch_path(path: &std::path::Path) -> PathBuf {
    watch_parent(path).join(path.file_name().unwrap_or_default())
}
