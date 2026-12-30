//! Validate reloads, migrate compatible cache entries and publish snapshots.
use super::build::{build_hot_state, load_ruleset, needed_ruleset_domain_tags};
use super::{AppState, HotState};
use crate::cache::DnsCache;
use crate::config::Config;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Reload outcomes exposed by /api/stats.
pub struct ReloadStats {
    /// Reloads (config or ruleset) that were fully applied.
    pub applied: AtomicU64,
    /// Failed reload *attempts* (the watcher retries each event up to
    /// `RELOAD_RETRIES` times, and each failing attempt counts).
    pub failed_attempts: AtomicU64,
    /// Config reloads rejected because a startup-only field changed.
    pub restart_required: AtomicU64,
    /// Most recent failure or restart-required description; cleared by the
    /// next applied reload.
    last_error: std::sync::Mutex<Option<String>>,
}

impl ReloadStats {
    pub(super) fn new() -> Self {
        Self {
            applied: AtomicU64::new(0),
            failed_attempts: AtomicU64::new(0),
            restart_required: AtomicU64::new(0),
            last_error: std::sync::Mutex::new(None),
        }
    }

    fn set_last_error(&self, msg: Option<String>) {
        *self
            .last_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = msg;
    }

    fn record_applied(&self) {
        self.applied.fetch_add(1, Ordering::Relaxed);
        self.set_last_error(None);
    }

    pub(super) fn record_failed_attempt(&self, err: &anyhow::Error) {
        self.failed_attempts.fetch_add(1, Ordering::Relaxed);
        self.set_last_error(Some(format!("{err:#}")));
    }

    fn record_restart_required(&self, fields: &[&'static str]) {
        self.restart_required.fetch_add(1, Ordering::Relaxed);
        self.set_last_error(Some(format!(
            "config change not applied; restart required for: {}",
            fields.join(",")
        )));
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

pub(super) async fn reload_ruleset(
    state: &AppState,
    changed_paths: &HashSet<PathBuf>,
) -> Result<()> {
    let _reload_guard = state.reload_lock.lock().await;
    // Resolve tags against the current config, including newly referenced lists.
    let old_hot = state.hot.load_full();
    let routing = old_hot.routing.clone();
    let domain_tags = needed_ruleset_domain_tags(&routing.cfg);
    if domain_tags.is_empty() {
        return Ok(());
    }
    let reuse = old_hot
        .ruleset
        .clone()
        .map(|db| (db, changed_paths.clone()));
    let db = load_ruleset(routing.cfg.ruleset_specs.clone(), domain_tags, reuse).await?;
    let cache = DnsCache::new(routing.cfg.cache_config());
    let hot = HotState::new(routing, db, cache)?;
    publish_reload(state, old_hot, Arc::new(hot)).await
}

pub(super) async fn reload_config(state: &AppState) -> Result<()> {
    let Some(path) = state.config_path.clone() else {
        return Ok(());
    };
    let cfg = tokio::task::spawn_blocking(move || Config::load(&path))
        .await
        .context("config reload parser task failed")??;

    // Serialized against `reload_ruleset` — see `AppState::reload_lock` docs.
    let _reload_guard = state.reload_lock.lock().await;

    // Detect listener-start-only fields that changed but cannot take effect
    // without a full restart.  Warn clearly rather than silently ignoring them.
    let restart_required = {
        let old = state.hot.load();
        let mut changed: Vec<&'static str> = Vec::new();
        if old.cfg.bind != cfg.bind || old.cfg.interface != cfg.interface {
            changed.push("bind");
        }
        if old.cfg.worker_threads != cfg.worker_threads {
            changed.push("runtime.worker-threads");
        }
        if old.cfg.udp_buf_size != cfg.udp_buf_size {
            changed.push("runtime.udp-buf-size");
        }
        if old.cfg.udp_recv_batch != cfg.udp_recv_batch {
            changed.push("runtime.udp-recv-batch");
        }
        if old.cfg.max_inflight != cfg.max_inflight {
            changed.push("runtime.max-inflight");
        }
        if old.cfg.tcp_max_connections != cfg.tcp_max_connections {
            changed.push("runtime.tcp-max-connections");
        }
        if old.cfg.cache_size != cfg.cache_size
            || old.cfg.cache_min_ttl != cfg.cache_min_ttl
            || old.cfg.cache_max_ttl != cfg.cache_max_ttl
            || old.cfg.cache_persist_path != cfg.cache_persist_path
            || old.cfg.cache_persist_interval != cfg.cache_persist_interval
        {
            changed.push("cache");
        }
        if old.cfg.ipset != cfg.ipset {
            changed.push("rules: add-ip / answer-ip");
        }
        if old.cfg.api != cfg.api {
            changed.push("api");
        }
        if old.cfg.ruleset_specs != cfg.ruleset_specs {
            changed.push("domains watcher");
        }
        if !changed.is_empty() {
            // Always printed: silently swallowing this leaves the operator
            // believing the edit took effect (the watcher reports success and
            // clears the pending events).
            eprintln!(
                "reload event=config fields=[{}] status=restart_required \
                 reason=startup_state_already_constructed",
                changed.join(",")
            );
            state.reload.record_restart_required(&changed);
        }
        !changed.is_empty()
    };
    // Reload is transactional: never apply only the hot half of a configuration
    // whose startup-owned resources no longer match. Keep the old snapshot intact.
    if restart_required {
        return Ok(());
    }

    let mut cfg = cfg;
    if let Some(ipset) = &state.ipset {
        ipset.compile_config_matchers(&mut cfg);
    }
    let old_hot = state.hot.load_full();
    let hot = build_hot_state(cfg, Some(old_hot.as_ref())).await?;
    publish_reload(state, old_hot, hot).await
}

async fn publish_reload(state: &AppState, old: Arc<HotState>, hot: Arc<HotState>) -> Result<()> {
    // Migration scans every entry. Only the watcher can publish the result,
    // so cancelling it during shutdown leaves the live snapshot intact.
    let hot = tokio::task::spawn_blocking(move || {
        reuse_cache_across_reload(&old, &hot);
        hot
    })
    .await
    .context("cache migration failed")?;
    state.hot.store(hot);
    state.reload.record_applied();
    Ok(())
}

/// Carry still-valid response-cache entries from the previous generation into
/// the new one. Use the cached attribution and recompute only the new route.
/// Keep an entry only if the new route selects the same unchanged rule and servers.
fn reuse_cache_across_reload(old: &HotState, new: &HotState) -> usize {
    if old.cfg.cache_min_ttl != new.cfg.cache_min_ttl
        || old.cfg.cache_max_ttl != new.cfg.cache_max_ttl
    {
        return 0;
    }
    // Ruleset-only reloads already share the same compiled routing config.
    let shared = Arc::ptr_eq(&old.routing, &new.routing);
    let rules: Vec<_> = old
        .cfg
        .rules
        .iter()
        .enumerate()
        .map(|(i, spec)| {
            shared || (new.cfg.rules.get(i) == Some(spec) && rule_servers_unchanged(old, new, spec))
        })
        .collect();
    new.cache.copy_entries_from(&old.cache, |rule_id, qname| {
        let i = usize::from(rule_id);
        rules.get(i) == Some(&true)
            && new
                .routing_index
                .route_uncached(&new.rules, qname)
                .is_some_and(|r| r.index == i)
    })
}

fn rule_servers_unchanged(old: &HotState, new: &HotState, spec: &crate::config::RuleSpec) -> bool {
    use crate::config::RuleFilterActionSpec::*;
    same_server_spec_by_name(old, new, &spec.server)
        && spec.filters.iter().all(|filter| match &filter.action {
            Forward(name) | Retry(name) => same_server_spec_by_name(old, new, name),
            Accept | AddIp(_) | Drop => true,
        })
}

fn same_server_spec_by_name(old: &HotState, new: &HotState, name: &str) -> bool {
    fn find<'a>(hot: &'a HotState, name: &str) -> Option<&'a crate::config::ServerSpec> {
        hot.cfg
            .servers
            .iter()
            .find(|(server, _)| server == name)
            .map(|(_, spec)| spec)
    }
    find(old, name) == find(new, name)
}
