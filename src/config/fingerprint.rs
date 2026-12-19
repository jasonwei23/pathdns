//! Config fingerprinting for cache/verdict-cache persistence validation,
//! split out of `config/mod.rs`.

use super::*;

/// FNV-1a hash of the routing/cache-affecting config fields.
///
/// Written to the cache persistence file so that a stale cache from a previous config
/// is automatically rejected instead of bypassing the new routing or cache policy.
/// Covers: rules (matcher, upstream identity, filters, cache policy), fallback
/// routing, global cache TTL settings, and ruleset file paths.
pub fn cache_fingerprint(cfg: &Config) -> u64 {
    cache_fingerprint_with_stamps(cfg, |spec| {
        std::fs::metadata(&spec.path)
            .ok()
            .map(|metadata| crate::ruleset::file_stamp(&metadata))
    })
}

pub(crate) fn cache_fingerprint_for_ruleset(
    cfg: &Config,
    ruleset: Option<&crate::ruleset::RuleSetDb>,
) -> u64 {
    cache_fingerprint_with_stamps(cfg, |spec| ruleset?.loaded_file_stamp(&spec.tag))
}

fn cache_fingerprint_with_stamps(
    cfg: &Config,
    stamp_for: impl Fn(&crate::ruleset::RuleSetSpec) -> Option<(u64, u64)>,
) -> u64 {
    let mut h = crate::hasher::Fnv1a::new();
    macro_rules! feed {
        ($bytes:expr) => {
            h.write($bytes)
        };
    }
    macro_rules! sep {
        () => {
            h.write_sep()
        };
    }

    // Reject entries shared across ECS subnets by older filter chains.
    feed!(b"ecs-filter-v2");

    // Every `route.servers` entry, in declaration order (stable: parsed from a
    // BTreeMap): name plus the whole Debug-derived `ServerSpec`, so a newly
    // added field can't be silently forgotten here. Fed globally rather than
    // only for servers a rule directly references — `route.final`'s target(s)
    // and `rule.filter`'s `forward` targets also shape what a cached entry is
    // a cache *of*, but only their *names* appear in the sections below, so a
    // spec-content change to such a server (A://1.1.1.1 -> A://2.2.2.2 under
    // the same name) must invalidate the persisted cache through this pass.
    for (name, spec) in &cfg.servers {
        feed!(name.as_bytes());
        sep!();
        feed!(format!("{spec:?}").as_bytes());
        sep!();
    }
    sep!();

    for g in &cfg.rules {
        // The rule -> server binding; the server's own content is covered by
        // the global pass above.
        feed!(g.server.as_bytes());
        sep!();

        // Feeding the whole Debug-derived matcher list (rather than hand-picking
        // fields) means a newly added `RuleMatcher` variant/field can't be
        // silently forgotten here.
        feed!(format!("{:?}", g.matcher).as_bytes());
        sep!();

        // Filter order is significant (first-match), so entries are fed as-is.
        for f in &g.filters {
            // Order doesn't affect matching within each side (any-of), so sort
            // each independently for a canonical fingerprint; include/exclude
            // themselves are fed as distinct groups since they mean opposite things.
            let mut include = f.answer_ip.include.to_vec();
            include.sort_unstable();
            for tag in &include {
                feed!(tag.to_string().as_bytes());
                sep!();
            }
            sep!();
            let mut exclude = f.answer_ip.exclude.to_vec();
            exclude.sort_unstable();
            for tag in &exclude {
                feed!(tag.to_string().as_bytes());
                sep!();
            }
            feed!(&[f.answer_ip.include_additional as u8]);
            sep!();
            for rt in &f.response_type {
                feed!(&rt.to_le_bytes());
            }
            sep!();
            for rc in &f.response_rcode {
                feed!(&[*rc]);
            }
            sep!();
            for qc in &f.response_qclass {
                feed!(&qc.to_le_bytes());
            }
            sep!();
            match &f.action {
                RuleFilterActionSpec::Accept => feed!(b"accept"),
                RuleFilterActionSpec::Drop => feed!(b"drop"),
                RuleFilterActionSpec::Forward(name) => {
                    feed!(b"forward");
                    feed!(name.as_bytes());
                }
                RuleFilterActionSpec::Retry(name) => {
                    feed!(b"retry");
                    feed!(name.as_bytes());
                }
            }
            sep!();
        }
        sep!();

        if let Some(p) = &g.cache_policy {
            feed!(&[p.skip as u8]);
            feed!(&p.min_ttl.unwrap_or(0).to_le_bytes());
            feed!(&p.max_ttl.unwrap_or(0).to_le_bytes());
        }
        sep!();
    }

    match &cfg.fallback.target {
        FallbackTarget::LastRule => {
            feed!(b"last-rule");
        }
        FallbackTarget::Server(name) => {
            feed!(b"server");
            feed!(name.as_bytes());
        }
        FallbackTarget::Dual {
            primary,
            secondary,
            answer_ip,
        } => {
            feed!(b"none");
            feed!(primary.as_bytes());
            feed!(secondary.as_bytes());
            // Order doesn't affect matching within each side (any-of), so sort each
            // independently; include/exclude are fed as distinct groups.
            let mut include = answer_ip.include.to_vec();
            include.sort_unstable();
            for tag in &include {
                feed!(tag.to_string().as_bytes());
                sep!();
            }
            sep!();
            let mut exclude = answer_ip.exclude.to_vec();
            exclude.sort_unstable();
            for tag in &exclude {
                feed!(tag.to_string().as_bytes());
                sep!();
            }
            feed!(&[answer_ip.include_additional as u8]);
        }
    }
    sep!();
    // Affects which side of a Dual fallback answers a NODATA reply, i.e. what
    // a cached entry for such a query contains.
    feed!(&[cfg.fallback.noip_as_primary_ip as u8]);
    sep!();

    feed!(&cfg.cache_min_ttl.to_le_bytes());
    feed!(&cfg.cache_max_ttl.to_le_bytes());
    sep!();

    for spec in &cfg.ruleset_specs {
        feed!(spec.tag.as_bytes());
        feed!(spec.path.to_string_lossy().as_bytes());
        if let Some((mtime, len)) = stamp_for(spec) {
            feed!(&mtime.to_le_bytes());
            feed!(&len.to_le_bytes());
        }
        sep!();
    }

    h.finish()
}
