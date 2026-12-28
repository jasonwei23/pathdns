//! Strict JSON configuration schema. See README for complete examples.
use anyhow::{Context, Result};
use serde::{de, Deserialize, Deserializer};
use std::collections::BTreeMap;
use std::path::Path;

/// Keep deterministic server ordering and reject duplicate keys before a
/// later entry can silently replace a resolver or its cache policy.
#[derive(Debug)]
pub(super) struct NamedEntries<T>(pub(super) BTreeMap<String, T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for NamedEntries<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Entries<T>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Entries<T> {
            type Value = NamedEntries<T>;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("an object with unique server names")
            }

            fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut entries = BTreeMap::new();
                while let Some(name) = map.next_key::<String>()? {
                    let value = map
                        .next_value()
                        .map_err(|e| de::Error::custom(format_args!("server {name:?}: {e}")))?;
                    match entries.entry(name) {
                        std::collections::btree_map::Entry::Vacant(slot) => {
                            slot.insert(value);
                        }
                        std::collections::btree_map::Entry::Occupied(slot) => {
                            return Err(de::Error::custom(format_args!(
                                "duplicate server name {:?}",
                                slot.key()
                            )))
                        }
                    }
                }
                Ok(NamedEntries(entries))
            }
        }
        deserializer.deserialize_map(Entries(std::marker::PhantomData))
    }
}

/// Accept either a single value or an array of them; both normalize to a `Vec`
/// via [`OneOrMany::into_vec`]. Lets fields like `answer-ip`, `response-type`,
/// and `bind.addr` be written as a bare scalar instead of a one-element array.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    pub(crate) fn into_vec(self) -> Vec<T> {
        match self {
            OneOrMany::One(v) => vec![v],
            OneOrMany::Many(v) => v,
        }
    }
}

/// A DNS field value written as either a numeric code or a symbolic name —
/// e.g. `"A"` or `1`, `"NXDOMAIN"` or `3`. Used for `response-type`,
/// `response-rcode`, and `response-qclass`.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum NameOrNumber {
    Number(i64),
    Name(String),
}

/// Optional runtime / protocol tuning knobs.
/// All fields have sensible auto-derived defaults; omit the entire section
/// (or individual fields within it) if the defaults are acceptable.
#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct JsonRuntimeSection {
    // Concurrency
    pub(crate) worker_threads: Option<usize>,
    pub(crate) max_inflight: Option<usize>,
    pub(crate) inflight_queue_ms: Option<u64>,
    pub(crate) upstream_max_inflight: Option<usize>,
    pub(crate) upstream_udp_sockets: Option<usize>,
    // Timeouts
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) hedge_delay_ms: Option<u64>,
    pub(crate) tcp_max_connections: Option<usize>,
    pub(crate) tcp_read_timeout_ms: Option<u64>,
    pub(crate) tcp_idle_timeout_ms: Option<u64>,
    // UDP I/O
    pub(crate) udp_buf_size: Option<usize>,
    /// `recvmmsg` batch capacity per shard (receive burst headroom vs memory).
    pub(crate) udp_recv_batch: Option<usize>,
    // Upstream health / selection
    pub(crate) upstream_max_response_bytes: Option<usize>,
}

/// DNS listener configuration.
#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct JsonBindSection {
    /// IP address(es) to listen on.  String or array of IP strings (without port).
    /// Defaults to `"127.0.0.1"` when omitted.
    pub(crate) addr: Option<OneOrMany<String>>,
    /// UDP/TCP port to listen on.  Defaults to 65353 when omitted.
    pub(crate) port: Option<std::num::NonZeroU16>,
    /// Protocol: `"udp"`, `"tcp"`, or absent for both (default).
    pub(crate) proto: Option<String>,
    /// Network interface filter: `["eth0","br-lan"]` to allow only named
    /// interfaces, `["!wan"]` to accept from all except the listed ones, or
    /// absent/`[]` to bind all interfaces (default).  Applied via SO_BINDTODEVICE.
    pub(crate) interface: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct JsonConfig {
    // Listener
    pub(crate) bind: Option<JsonBindSection>,

    pub(crate) api: Option<JsonApiSection>,

    // Cache
    pub(crate) cache: Option<JsonCacheSection>,

    // Runtime / protocol tuning (all fields have auto-derived defaults)
    pub(crate) runtime: Option<JsonRuntimeSection>,

    pub(crate) route: Option<JsonRouteSection>,
}

/// Routing section — rules all routing-related config in one place.
#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct JsonRouteSection {
    /// Named upstream resolvers, referenced by name from `rules[].upstream`,
    /// and filter targets. Each value is a single upstream
    /// URL string, or an array of them (multiple nodes in one pool, hedged/
    /// raced the same way `rules[].upstream` used to support directly) —
    /// or a synthesised fixed answer: a single `A://`/`AAAA://`/`RCODE://`
    /// URL, or an array of them (e.g. one `A://` plus one `AAAA://`), never
    /// mixed with real upstream URLs in the same entry.
    pub(crate) servers: Option<NamedEntries<OneOrMany<String>>>,
    /// Rule-set data sources used by rule tag matching.
    pub(crate) ruleset: Option<Vec<JsonRuleSetEntry>>,
    /// Ordered list of routing rules (matched top-to-bottom).
    pub(crate) rules: Option<Vec<JsonRuleEntry>>,
}

/// One `route.ruleset` entry: plain-text domain rule-set files bound to an
/// explicit tag. There is no `format` or `behavior` field: every rule-set file
/// is plain text and matched against query names only.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct JsonRuleSetEntry {
    /// Tag name referenced by `rule.matcher`'s `tag:` expressions.
    pub(crate) tag: String,
    /// Comma-separated paths or an array of literal file names.
    pub(crate) path: OneOrMany<String>,
}

/// `size`, `min-ttl`, and `max-ttl` are global (the cache is one shared
/// resource). Per-server tweaks all live in one place — `overrides`, a map keyed
/// by `route.servers` name — instead of being spread across the ttl fields and a
/// separate `no-cache` list, e.g.:
///
/// ```json
/// "cache": {
///   "size": 10000, "min-ttl": 0, "max-ttl": 3600,
///   "overrides": {
///     "domestic-dns": { "min-ttl": 30 },
///     "ads-blocked":  { "no-cache": true }
///   }
/// }
/// ```
///
/// See `crate::config::parse::apply_cache_field_overrides`.
#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct JsonCacheSection {
    pub(crate) size: Option<usize>,
    pub(crate) min_ttl: Option<u32>,
    pub(crate) max_ttl: Option<u32>,
    pub(crate) serve_stale: Option<u32>,
    #[serde(default)]
    pub(crate) prefetch: bool,
    pub(crate) persist: Option<JsonPersistSection>,
    pub(crate) overrides: Option<NamedEntries<JsonCacheOverride>>,
}

#[derive(Debug, Deserialize)]
#[serde(try_from = "CacheFields")]
pub(super) enum JsonCacheOverride {
    Disabled,
    Enabled(super::RuleCachePolicy),
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct CacheFields {
    min_ttl: Option<u32>,
    max_ttl: Option<u32>,
    no_cache: Option<bool>,
    serve_stale: Option<u32>,
    prefetch: Option<bool>,
}

impl TryFrom<CacheFields> for JsonCacheOverride {
    type Error = &'static str;

    fn try_from(fields: CacheFields) -> Result<Self, Self::Error> {
        let CacheFields {
            min_ttl,
            max_ttl,
            no_cache,
            serve_stale,
            prefetch,
        } = fields;
        if no_cache == Some(true) {
            if min_ttl.is_some() || max_ttl.is_some() || serve_stale.is_some() || prefetch.is_some()
            {
                return Err("no-cache: true cannot be combined with min-ttl, max-ttl, serve-stale or prefetch");
            }
            return Ok(Self::Disabled);
        }
        if matches!((min_ttl, max_ttl), (Some(min), Some(max)) if min > max) {
            return Err("min-ttl must not exceed max-ttl");
        }
        Ok(Self::Enabled(super::RuleCachePolicy {
            min_ttl,
            max_ttl,
            serve_stale,
            prefetch,
            skip: false,
        }))
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct JsonPersistSection {
    pub(crate) path: String,
    pub(crate) interval: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct JsonRuleEntry {
    /// Each entry is either a domain pattern (`domain:`/`full:`/`keyword:`/
    /// `regexp:`, bare means `domain:`) or a `tag:cn,!gfw` ruleset-tag
    /// expression. The rule matches if ANY entry matches; omit for a
    /// catch-all rule.
    pub(crate) matcher: Option<Vec<String>>,
    /// Name of a `route.servers` entry this rule resolves through.
    pub(crate) upstream: Option<String>,
    /// Ordered match-criteria + action entries — see `crate::response_filter`.
    pub(crate) filter: Option<Vec<JsonRuleFilterEntry>>,
}

/// One `rule.filter` entry: AND-ed match criteria plus an action.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct JsonRuleFilterEntry {
    /// Nftset name(s) (`family@table@set`) — a single name or array of them,
    /// each optionally prefixed with `!` to exclude. Matches if any resolved
    /// answer IP is in an include set (or there are no include sets) and none
    /// is in an exclude set.
    pub(crate) answer_ip: Option<OneOrMany<String>>,
    /// Also include Additional-section A/AAAA records in the IP test
    /// (default: false).
    pub(crate) answer_ip_include_additional: Option<bool>,
    /// RR type name(s) (`"CNAME"`, `"A"`, …) or number(s) present in the answer section.
    pub(crate) response_type: Option<OneOrMany<NameOrNumber>>,
    /// RCODE name(s) (`"NXDOMAIN"`, …) or number(s).
    pub(crate) response_rcode: Option<OneOrMany<NameOrNumber>>,
    /// QCLASS name(s) (`"IN"`, …) or number(s).
    pub(crate) response_qclass: Option<OneOrMany<NameOrNumber>>,
    pub(crate) upstream_error: Option<bool>,
    // All remaining keys go to the action visitor, including unknown fields.
    #[serde(flatten)]
    pub(super) action: JsonAction,
}

#[derive(Debug)]
pub(super) enum JsonAction {
    Accept,
    Drop,
    Retry(String),
    Forward(String),
    AddIp(String),
}

impl<'de> Deserialize<'de> for JsonAction {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ActionVisitor;
        impl<'de> de::Visitor<'de> for ActionVisitor {
            type Value = JsonAction;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("exactly one filter action")
            }

            fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<JsonAction, M::Error> {
                const MESSAGE: &str =
                    "choose exactly one filter action: accept, drop, retry, forward or add-ip";
                let key = map
                    .next_key::<String>()?
                    .ok_or_else(|| de::Error::custom(MESSAGE))?;
                let target = |value: String| -> Result<String, M::Error> {
                    let trimmed = value.trim();
                    if trimmed.is_empty() {
                        return Err(de::Error::custom(format_args!(
                            "{key} target cannot be empty"
                        )));
                    }
                    Ok(if trimmed.len() == value.len() {
                        value
                    } else {
                        trimmed.to_owned()
                    })
                };
                let action = match key.as_str() {
                    "accept" | "drop" => {
                        if !map.next_value::<bool>()? {
                            return Err(de::Error::custom(format_args!("{key} requires true")));
                        }
                        if key == "accept" {
                            JsonAction::Accept
                        } else {
                            JsonAction::Drop
                        }
                    }
                    "retry" => JsonAction::Retry(target(map.next_value()?)?),
                    "forward" => JsonAction::Forward(target(map.next_value()?)?),
                    "add-ip" => JsonAction::AddIp(target(map.next_value()?)?),
                    _ => {
                        return Err(de::Error::custom(format_args!(
                            "unknown filter field {key:?}"
                        )))
                    }
                };
                if map.next_key::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::custom(MESSAGE));
                }
                Ok(action)
            }
        }
        deserializer.deserialize_map(ActionVisitor)
    }
}

/// Query log and HTTP API configuration.
#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct JsonApiSection {
    /// HTTP API listen port.  Derives IP addresses from `bind.addr` with the port
    /// substituted, respecting the `bind.interface` filter.
    /// Omit to disable the HTTP listener.
    pub(crate) port: Option<std::num::NonZeroU16>,
    pub(crate) token: Option<String>,
    /// In-memory ring capacity.  0 = disable event collection (counters still active).
    pub(crate) memory: Option<usize>,
}

/// Parse a JSON config file and return the `JsonConfig` struct.
pub(crate) fn load_json_config(path: &Path) -> Result<JsonConfig> {
    let content = std::fs::read(path)
        .with_context(|| format!("failed to read config file: {}", path.display()))?;
    serde_json::from_slice(&content)
        .with_context(|| format!("failed to parse config file: {}", path.display()))
}
