//! Validate reloads, migrate compatible cache entries and publish snapshots.
use super::build::{build_hot_state, load_domains};
use super::{watcher::ReloadWatcher, AppState, HotState};
use crate::cache::DnsCache;
use crate::config::Config;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

impl AppState {
    pub(crate) fn reload_last_error(&self) -> Option<String> {
        let errors = self.reload_errors.lock().unwrap_or_else(|e| e.into_inner());
        match &*errors {
            [Some(config), Some(domains)] => Some(format!("{config} | {domains}")),
            [config, domains] => config.as_ref().or(domains.as_ref()).cloned(),
        }
    }
}

pub(super) async fn reload_domains(
    state: &AppState,
    changed_paths: &HashSet<PathBuf>,
) -> Result<()> {
    let _reload_guard = state.reload_lock.lock().await;
    // Resolve tags against the current config, including newly referenced lists.
    let old_hot = state.hot.load_full();
    let compiled = old_hot.compiled.clone();
    let domain_tags = compiled.cfg.plan.referenced_tags();
    if domain_tags.is_empty() {
        return Ok(());
    }
    let reuse = old_hot
        .domains
        .clone()
        .map(|db| (db, changed_paths.clone()));
    let db = load_domains(compiled.cfg.domain_lists.clone(), domain_tags, reuse).await?;
    let cache = DnsCache::new(compiled.cfg.cache_config());
    let hot = HotState::new(compiled, db, cache)?;
    publish_reload(state, old_hot, Arc::new(hot)).await?;
    ReloadWatcher::Domains.set_error(state, None);
    Ok(())
}

pub(super) async fn reload_config(state: &AppState) -> Result<()> {
    let Some(path) = state.config_path.clone() else {
        return Ok(());
    };
    let cfg = tokio::task::spawn_blocking(move || Config::load(&path))
        .await
        .context("config reload parser task failed")??;

    // Serialized against `reload_domains` — see `AppState::reload_lock` docs.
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
        if old.cfg.domain_lists != cfg.domain_lists {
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
            ReloadWatcher::Config.set_error(
                state,
                Some(format!(
                    "config change not applied; restart required for: {}",
                    changed.join(",")
                )),
            );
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
    let changed = old_hot.cfg.plan.referenced_tags() != hot.cfg.plan.referenced_tags();
    publish_reload(state, old_hot, hot).await?;
    ReloadWatcher::Config.set_error(state, None);
    if changed {
        ReloadWatcher::Domains.set_error(state, None);
        state.domain_refs_changed.notify_one();
    }
    Ok(())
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
    Ok(())
}

/// Carry still-valid response-cache entries from the previous generation into
/// the new one. Use the cached attribution and repeat selection only for the new index.
/// Keep an entry only if the new index selects the same unchanged rule and servers.
fn reuse_cache_across_reload(old: &HotState, new: &HotState) -> usize {
    if old.cfg.cache_min_ttl != new.cfg.cache_min_ttl
        || old.cfg.cache_max_ttl != new.cfg.cache_max_ttl
    {
        return 0;
    }
    // List-only reloads already share the same compiled configuration.
    let shared = Arc::ptr_eq(&old.compiled, &new.compiled);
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
                .rule_index
                .select_uncached(&new.rules, qname)
                .is_some_and(|r| r.index == i)
    })
}

fn rule_servers_unchanged(old: &HotState, new: &HotState, spec: &crate::config::RuleSpec) -> bool {
    use crate::config::FilterActionSpec::*;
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
