//! Compile a complete routing snapshot before publishing it.
use super::{HotState, RoutingConfig, Rule, Server, ServerKind};
use crate::cache::DnsCache;
use crate::config::{Config, EcsMode};
use crate::route_index::RoutePlan;
use crate::ruleset::RuleSetDb;
use crate::upstream::UpstreamPool;
use anyhow::{anyhow, Context, Result};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

pub(super) async fn build_hot_state(
    cfg: Config,
    previous: Option<&HotState>,
) -> Result<Arc<HotState>> {
    let cache = DnsCache::new(cfg.cache_config());
    let upstream_cfg = cfg.upstream_config();
    let servers = build_servers(&cfg, &upstream_cfg, previous).await?;
    let rules = build_rules(&cfg, &servers, &cache)?;
    let domain_tags = needed_ruleset_domain_tags(&cfg);
    let plan = Arc::new(RoutePlan::compile(&cfg.rules));
    let ruleset = load_ruleset(cfg.ruleset_specs.clone(), domain_tags, None).await?;
    let routing = Arc::new(RoutingConfig {
        cfg,
        servers,
        rules,
        plan,
    });
    let hot = HotState::new(routing, ruleset, cache)?;
    Ok(Arc::new(hot))
}

/// Build one shared `Server` per `upstreams` entry: a real `Arc<UpstreamPool>`
/// for an upstream entry, or a `FixedAnswerSet` (no network I/O) for a
/// synthesised one. Every rule referencing the same server name (via
/// `RuleSpec::server`) clones the same pool `Arc`, so upstream servers share
/// one connection pool instead of opening independent sockets per rule.
async fn build_servers(
    cfg: &Config,
    upstream_cfg: &crate::config::UpstreamConfig,
    previous: Option<&HotState>,
) -> Result<Vec<Server>> {
    use crate::config::ServerSpec;

    let upstream_unchanged = previous.is_some_and(|old| old.cfg.upstream_config() == *upstream_cfg);
    let by_name: HashMap<_, _> = previous
        .into_iter()
        .flat_map(|old| &old.servers)
        .map(|server| (server.name.as_ref(), server))
        .collect();
    let mut servers = Vec::with_capacity(cfg.servers.len());
    for (idx, (name, spec)) in cfg.servers.iter().enumerate() {
        let reused = by_name.get(name.as_str()).filter(|server| {
            previous.is_some_and(|old| old.cfg.servers[server.index].1 == *spec)
                && (upstream_unchanged || matches!(spec, ServerSpec::Fixed(_)))
        });
        let (kind, strip_ecs) = if let Some(server) = reused {
            (server.kind.clone(), server.strip_ecs)
        } else {
            match spec {
                ServerSpec::Upstream(endpoints) => {
                    let pool = UpstreamPool::new(name, endpoints, upstream_cfg).await?;
                    (
                        ServerKind::Upstream(Arc::new(pool)),
                        endpoints
                            .iter()
                            .all(|ep| matches!(ep.ecs_mode, EcsMode::Strip)),
                    )
                }
                ServerSpec::Fixed(set) => (ServerKind::Fixed(set.clone()), true),
            }
        };
        servers.push(Server {
            name: Arc::from(name.as_str()),
            index: idx,
            kind,
            strip_ecs,
        });
    }
    Ok(servers)
}

/// Build the list of `Rule` from a parsed config.
fn build_rules(cfg: &Config, servers: &[Server], cache: &DnsCache) -> Result<Vec<Rule>> {
    // Config parsing already validated every rule's `server` (and every filter
    // `forward` target) names a real `upstreams` entry, so lookups below
    // can't miss.
    let server_by_name: HashMap<&str, &Server> =
        servers.iter().map(|s| (s.name.as_ref(), s)).collect();

    let mut rules = Vec::new();
    for (idx, spec) in cfg.rules.iter().enumerate() {
        let server = server_by_name[spec.server.as_str()];
        let kind = server.kind.clone();
        let mut filters = build_response_filters(&spec.filters, &server_by_name)?;
        use crate::response_filter::FilterAction::{AddIp, Forward, Retry};
        let mut strip_ecs = server.strip_ecs;
        let cache_policy = cache.resolve_policy(spec.cache_policy.as_ref());
        let cache_response = cache.is_enabled() && !cache_policy.skip;
        // A lazy parse only needs to serve the filters still reachable from here.
        let mut response_needs = crate::dns::ResponseNeeds::default().with_ttl(cache_response);
        for filter in filters.iter_mut().rev() {
            if !filter.response_type.is_empty() {
                response_needs.rr_types = true;
            }
            if !filter.answer_ip.is_empty() {
                response_needs.addresses = true;
                response_needs.hints = true;
                response_needs.additional |= filter.answer_ip.include_additional;
            }
            if matches!(filter.action, AddIp(_)) {
                response_needs.addresses = true;
            }
            filter.needs = response_needs;
            if let Retry(i) | Forward(i) = filter.action {
                strip_ecs &= servers[i].strip_ecs;
            }
        }
        // A rule overriding only one of min-ttl/max-ttl inherits the other from the
        // global cache config; config-parse-time validation only cross-checks a
        // pair set on the *same* scope, so an inconsistent effective pair (e.g. a
        // rule's min-ttl above the global max-ttl) would otherwise silently clamp
        // every cached entry to the smaller value instead of erroring.
        if cache_policy.min_ttl > 0
            && cache_policy.max_ttl > 0
            && cache_policy.min_ttl > cache_policy.max_ttl
        {
            return Err(anyhow!(
                "rule #{idx}: effective cache.min-ttl ({}) exceeds effective cache.max-ttl ({}) \
                 once inherited from the global cache config",
                cache_policy.min_ttl,
                cache_policy.max_ttl
            ));
        }
        rules.push(Rule {
            index: idx,
            server_arc: Arc::clone(&server.name),
            kind,
            cache_policy,
            filters,
            cache_response,
            strip_ecs,
        });
    }
    Ok(rules)
}

/// Compile config-level `RuleFilterSpec`s into runtime `ResponseFilter`s, resolving
/// each `forward` target's server name to an index via `server_by_name`.
fn build_response_filters(
    specs: &[crate::config::RuleFilterSpec],
    server_by_name: &HashMap<&str, &Server>,
) -> Result<Vec<crate::response_filter::ResponseFilter>> {
    use crate::config::RuleFilterActionSpec;
    use crate::response_filter::{FilterAction, ResponseFilter};

    specs
        .iter()
        .enumerate()
        .map(|(idx, spec)| {
            let target = |name: &str| {
                server_by_name
                    .get(name)
                    .map(|server| server.index)
                    .ok_or_else(|| anyhow!("unknown filter upstream '{name}'"))
            };
            let action = match &spec.action {
                RuleFilterActionSpec::Accept => FilterAction::Accept,
                RuleFilterActionSpec::AddIp(_) => FilterAction::AddIp(idx),
                RuleFilterActionSpec::Drop => FilterAction::Drop,
                RuleFilterActionSpec::Forward(name) => FilterAction::Forward(target(name)?),
                RuleFilterActionSpec::Retry(name) => FilterAction::Retry(target(name)?),
            };
            Ok(ResponseFilter {
                needs: Default::default(),
                upstream_error: spec.upstream_error,
                answer_ip: spec.answer_ip.clone(),
                response_type: spec.response_type.as_slice().into(),
                response_rcode: spec.response_rcode,
                response_qclass: spec.response_qclass.as_slice().into(),
                action,
            })
        })
        .collect()
}

/// Ruleset tags needed for domain-based tag matching (`rules[].match`'s `list:` entries).
pub(super) fn needed_ruleset_domain_tags(cfg: &Config) -> HashSet<String> {
    cfg.rules
        .iter()
        .flat_map(|spec| &spec.matcher)
        .filter_map(|m| match m {
            crate::config::RuleMatcher::Tag { include, exclude } => {
                Some(include.iter().chain(exclude))
            }
            crate::config::RuleMatcher::Domain(_) => None,
        })
        .flatten()
        .cloned()
        .collect()
}

/// Move file I/O and regex compilation off the runtime. Only incremental
/// reloads provide a previous database and the changed paths.
pub(super) async fn load_ruleset(
    ruleset_specs: Vec<crate::ruleset::RuleSetSpec>,
    domain_tags: HashSet<String>,
    reuse: Option<(Arc<RuleSetDb>, HashSet<PathBuf>)>,
) -> Result<Option<Arc<RuleSetDb>>> {
    if domain_tags.is_empty() {
        return Ok(None);
    }
    if ruleset_specs.is_empty() {
        return Err(anyhow!("list references require entries in domains"));
    }
    let db = tokio::task::spawn_blocking(move || {
        RuleSetDb::load(
            &ruleset_specs,
            &domain_tags,
            reuse.as_ref().map(|(db, changed)| (db.as_ref(), changed)),
        )
    })
    .await
    .map_err(|e| anyhow!("domain list load task failed: {e}"))?
    .context("failed to load domain lists")?;
    Ok(Some(Arc::new(db)))
}
