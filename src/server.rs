//! Application state and listener orchestration.
//!
//! Query lifecycle logic lives in `resolver`; listener sockets live in `listener`.

use crate::cache::DnsCache;
use crate::config::{Config, InterfaceFilter};
use crate::ipset::IpSetManager;
use crate::listener;
use crate::route_index::{RouteIndex, RoutePlan};
use crate::ruleset::RuleSetDb;
use crate::singleflight;
use crate::upstream::UpstreamPool;
use anyhow::{anyhow, Context, Result};
use arc_swap::ArcSwap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use tokio::sync::Semaphore;

mod build;
mod reload;
mod watcher;

use build::build_hot_state;
use reload::ReloadStats;
pub(crate) use watcher::{normalized_watch_path, spawn_reload_watchers};

/// Config + derived rule state. Shared unchanged (via `Arc`) between `HotState`
/// generations that only reload the ruleset. A config reload builds a fresh
/// routing snapshot, but unchanged server entries retain their existing
/// `UpstreamPool` `Arc`s so warmed connections and health state are not lost.
pub struct RoutingConfig {
    pub cfg: Config,
    /// Named upstream pools (`upstreams`), shared by every rule that
    /// references one via `RuleSpec::server`, and directly targetable from
    /// `rule.filter`'s `forward`.
    pub servers: Vec<Server>,
    pub rules: Vec<Rule>,
    plan: Arc<RoutePlan>,
}

/// Routing and cache snapshot. Background refreshes recheck entry identity
/// against the current snapshot before committing across a reload.
pub struct HotState {
    routing: Arc<RoutingConfig>,
    pub ruleset: Option<Arc<RuleSetDb>>,
    pub routing_index: RouteIndex,
    pub cache: DnsCache,
    pub(crate) remote_inflight: singleflight::InflightTable,
    /// Fingerprint of this snapshot's config and loaded rulesets, when persistence is enabled.
    pub(crate) cache_fingerprint: Option<u64>,
    pub(crate) local_only: bool,
}

impl HotState {
    fn new(
        routing: Arc<RoutingConfig>,
        ruleset: Option<Arc<RuleSetDb>>,
        cache: DnsCache,
    ) -> Result<Self> {
        let cfg = &routing.cfg;
        let routing_index = RouteIndex::bind(
            Arc::clone(&routing.plan),
            ruleset.as_deref(),
            cfg.cache_size,
        )?;
        let cache_fingerprint = cfg
            .cache_persist_path
            .as_ref()
            .map(|_| crate::config::cache_fingerprint_for_ruleset(cfg, ruleset.as_deref()));
        Ok(Self {
            local_only: routing
                .servers
                .iter()
                .all(|s| matches!(s.kind, ServerKind::Fixed(_))),
            routing,
            ruleset,
            routing_index,
            cache,
            remote_inflight: singleflight::InflightTable::new(),
            cache_fingerprint,
        })
    }
}

impl std::ops::Deref for HotState {
    type Target = RoutingConfig;
    fn deref(&self) -> &RoutingConfig {
        &self.routing
    }
}

pub struct AppState {
    /// Hot-reloadable routing + config + ruleset state.  Load with
    /// `state.hot.load()` (sync/fast) or `state.hot.load_full()` (returns Arc,
    /// safe to hold across .await).
    pub hot: ArcSwap<HotState>,
    /// Path to the config file, used to watch for changes.
    pub config_path: Option<PathBuf>,
    pub limit: Semaphore,
    refresh_limit: Arc<Semaphore>,
    refresh_slots: usize,
    /// Connection-level semaphore for TCP. `None` = unlimited.
    pub tcp_conn_limit: Option<Arc<Semaphore>>,
    pub ipset: Option<Arc<IpSetManager>>,
    pub querylog: crate::querylog::QueryLogHandle,
    /// Hot-reload outcome counters + last error, for `/api/stats`.
    pub reload: ReloadStats,
    /// Serialize snapshot swaps with each other and with background cache commits.
    pub(crate) reload_lock: tokio::sync::Mutex<()>,
}

/// What a `upstreams` entry (or a rule/forward target referencing
/// one) actually resolves to at query time.
#[derive(Clone)]
pub enum ServerKind {
    /// A real, shared upstream connection pool.
    Upstream(Arc<UpstreamPool>),
    /// Synthesised locally — no network I/O at all.
    Fixed(crate::config::FixedAnswerSet),
}

/// A `upstreams` entry. Every rule referencing this name via
/// `RuleSpec::server` clones `kind` (an `Arc<UpstreamPool>` clone is a
/// refcount bump; a `FixedAnswerSet` clone is a cheap small-data copy);
/// `rule.filter`'s `forward` can also target a server
/// directly, bypassing rule-level cache overrides/filters/add-ip.
pub struct Server {
    pub name: Arc<str>,
    /// Index of this server in `HotState::servers`.
    pub index: usize,
    pub kind: ServerKind,
    /// True when every upstream endpoint strips ECS,
    /// or this is a fixed answer (always ECS-independent).
    /// Used to share a single cache entry across all clients rather than one per subnet.
    pub strip_ecs: bool,
}

pub struct Rule {
    /// Index of this rule in `HotState::rules`.
    pub index: usize,
    /// Shared server name for query records.
    /// per query — shared with the `Server`'s own `name`.
    pub server_arc: Arc<str>,
    pub kind: ServerKind,
    /// Rule cache policy merged over global defaults at startup.
    pub cache_policy: crate::cache::ResolvedCachePolicy,
    /// Evaluated against the resolved response — see `crate::response_filter` docs.
    pub filters: Vec<crate::response_filter::ResponseFilter>,
    pub cache_response: bool,
    /// True when every upstream in this rule strips ECS.
    /// Used to share a single cache entry across all clients rather than one per subnet.
    pub strip_ecs: bool,
}

/// RAII permit for `AppState::limit` that piggybacks on the caller's existing
/// `Arc<AppState>`, avoiding a separate `Arc<Semaphore>` clone/drop per miss.
pub(crate) struct InflightPermit(Arc<AppState>);

impl InflightPermit {
    #[inline]
    pub(crate) fn try_acquire(state: &Arc<AppState>) -> Option<Self> {
        let Ok(permit) = state.limit.try_acquire() else {
            state
                .querylog
                .counters
                .inflight_drops
                .fetch_add(1, Ordering::Relaxed);
            return None;
        };
        permit.forget();
        Some(Self(Arc::clone(state)))
    }

    #[inline]
    pub(crate) fn state(&self) -> &Arc<AppState> {
        &self.0
    }
}

impl Drop for InflightPermit {
    fn drop(&mut self) {
        self.0.limit.add_permits(1);
    }
}

impl AppState {
    pub(crate) fn try_refresh(
        &self,
        reserve_last: bool,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        let pool = self.refresh_limit.clone();
        if reserve_last && self.refresh_slots > 1 {
            // Atomically require headroom, then immediately return the spare.
            let mut pair = pool.try_acquire_many_owned(2).ok()?;
            pair.split(1)
        } else {
            pool.try_acquire_owned().ok()
        }
    }

    pub async fn new(
        mut cfg: Config,
        config_path: Option<PathBuf>,
        querylog: crate::querylog::QueryLogHandle,
    ) -> Result<Self> {
        let ipset = cfg
            .ipset
            .as_ref()
            .map(|sets| IpSetManager::new(sets, cfg.worker_threads, cfg.max_inflight))
            .transpose()?
            .map(Arc::new);
        if let Some(ipset_mgr) = &ipset {
            ipset_mgr.compile_config_matchers(&mut cfg);
        }

        let hot = build_hot_state(cfg, None).await?;
        if let (Some(path), Some(fp)) = (&hot.cfg.cache_persist_path, hot.cache_fingerprint) {
            match hot.cache.load_entries(path, fp, querylog.collecting()) {
                Ok(_) => {}
                Err(e) => eprintln!("cache persist=load_failed error={e:#}"),
            }
        }

        if let Some(manager) = &ipset {
            manager.restore_add_ips(&hot.cache);
        }

        let max = hot.cfg.max_inflight;
        let refresh_slots = hot.cfg.worker_threads.min(max).clamp(1, 8);
        let tcp_conn_limit = (hot.cfg.tcp_max_connections > 0)
            .then(|| Arc::new(Semaphore::new(hot.cfg.tcp_max_connections)));

        Ok(Self {
            hot: ArcSwap::new(hot),
            config_path,
            limit: Semaphore::new(max),
            refresh_slots,
            refresh_limit: Arc::new(Semaphore::new(refresh_slots)),
            tcp_conn_limit,
            ipset,
            querylog,
            reload: ReloadStats::new(),
            reload_lock: tokio::sync::Mutex::new(()),
        })
    }
}

pub async fn serve(state: Arc<AppState>) -> Result<()> {
    let (bind, ifaces) = {
        let hot = state.hot.load();
        if !hot.cfg.bind.iter().any(|ep| ep.udp || ep.tcp) {
            return Err(anyhow!("at least one bind protocol is required"));
        }
        let ifaces: Vec<Option<String>> = match &hot.cfg.interface {
            InterfaceFilter::All => vec![None],
            InterfaceFilter::Only(names) => names.iter().map(|n| Some(n.clone())).collect(),
            InterfaceFilter::Except(excluded) => {
                let all = listener::list_interface_names()
                    .context("failed to enumerate network interfaces")?;
                let filtered: Vec<Option<String>> = all
                    .into_iter()
                    .filter(|n| !excluded.contains(n))
                    .map(Some)
                    .collect();
                if filtered.is_empty() {
                    return Err(anyhow!(
                        "interface filter excludes all available network interfaces; \
                         no sockets will be created"
                    ));
                }
                filtered
            }
        };
        (hot.cfg.bind.clone(), ifaces)
    };

    let mut set = tokio::task::JoinSet::new();
    for ep in &bind {
        let ep = *ep;
        for iface in &ifaces {
            if ep.udp {
                let s = state.clone();
                let iface = iface.clone();
                set.spawn(async move { listener::serve_udp(ep.addr, iface.as_deref(), s).await });
            }
            if ep.tcp {
                let s = state.clone();
                let iface = iface.clone();
                set.spawn(async move { listener::serve_tcp(ep.addr, iface.as_deref(), s).await });
            }
        }
    }
    // Return as soon as any listener exits (error or unexpected shutdown).
    match set.join_next().await {
        Some(Ok(r)) => r,
        Some(Err(e)) => Err(anyhow!("listener task panicked: {e}")),
        None => Ok(()),
    }
}
