//! Config fingerprinting for cache persistence validation,
//! split out of `config/mod.rs`.

use super::*;

pub(crate) fn cache_fingerprint(cfg: &Config, domains: Option<&crate::domain::DomainLists>) -> u64 {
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

    // Describe the on-disk fields so an incompatible layout invalidates the snapshot.
    feed!(b"expiry-ns:ttl31:rule:add-ip:ecs-checked-packet:query-header-tail:checksum");

    // Include filter targets too, even if no rule uses them directly.
    for (name, spec) in &cfg.servers {
        feed!(name.as_bytes());
        sep!();
        feed!(server_fingerprint(spec).as_bytes());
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
            feed!(&f.response_rcode.to_le_bytes());
            sep!();
            for qc in &f.response_qclass {
                feed!(&qc.to_le_bytes());
            }
            sep!();
            feed!(&[f.upstream_error as u8]);
            sep!();
            match &f.action {
                FilterActionSpec::AddIp(target) => {
                    feed!(b"add-ip");
                    feed!(target.as_bytes());
                }
                FilterActionSpec::Accept => feed!(b"accept"),
                FilterActionSpec::Drop => feed!(b"drop"),
                FilterActionSpec::Forward(name) => {
                    feed!(b"forward");
                    feed!(name.as_bytes());
                }
                FilterActionSpec::Retry(name) => {
                    feed!(b"retry");
                    feed!(name.as_bytes());
                }
            }
            sep!();
        }
        sep!();

        if let Some(p) = &g.cache_policy {
            feed!(&[p.skip as u8]);
            feed!(&p.min_ttl.unwrap_or(cfg.cache_min_ttl).to_le_bytes());
            feed!(&p.max_ttl.unwrap_or(cfg.cache_max_ttl).to_le_bytes());
        }
        sep!();
    }

    feed!(b"rules-only");
    feed!(&cfg.cache_min_ttl.to_le_bytes());
    feed!(&cfg.cache_max_ttl.to_le_bytes());
    sep!();

    for spec in &cfg.domain_lists {
        for (i, path) in spec.paths.iter().enumerate() {
            feed!(spec.tag.as_bytes());
            feed!(path.to_string_lossy().as_bytes());
            if let Some((mtime, len)) = domains.and_then(|db| db.loaded_file_stamp(&spec.tag, i)) {
                feed!(&mtime.to_le_bytes());
                feed!(&len.to_le_bytes());
            }
            sep!();
        }
    }

    h.finish()
}

/// Preserve the original snapshot encoding independently of the runtime enum.
fn server_fingerprint(spec: &ServerSpec) -> String {
    let ServerSpec::Fixed(set) = spec else {
        return format!("{spec:?}");
    };
    let (code, ttl, answers) = match *set {
        FixedAnswerSet::Rcode { code, ttl } => (Some(code), ttl, String::new()),
        FixedAnswerSet::Addresses { v4, v6, v6_first } => {
            let answers = match (v4, v6) {
                (Some(a), Some(b)) if v6_first => format!("Aaaa{b:?}, A{a:?}"),
                (Some(a), Some(b)) => format!("A{a:?}, Aaaa{b:?}"),
                (Some(a), None) => format!("A{a:?}"),
                (None, Some(b)) => format!("Aaaa{b:?}"),
                (None, None) => String::new(),
            };
            (None, 0, answers)
        }
    };
    format!("Fixed(FixedAnswerSet {{ rcode: {code:?}, rcode_ttl: {ttl}, answers: [{answers}] }})")
}
