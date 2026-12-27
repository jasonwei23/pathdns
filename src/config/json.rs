//! Strict JSON configuration schema. See README for complete examples.
use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::Path;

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
    /// Netlink socket pool size for `answer-ip` nftset lookups (1-32).
    pub(crate) nftset_lookup_sockets: Option<usize>,
    // Timeouts
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) hedge_delay_ms: Option<u64>,
    pub(crate) tcp_max_connections: Option<usize>,
    pub(crate) tcp_read_timeout_ms: Option<u64>,
    pub(crate) tcp_idle_timeout_ms: Option<u64>,
    // UDP I/O
    pub(crate) udp_buf_size: Option<usize>,
    #[serde(default)]
    pub(crate) udp_spread: bool,
    /// `recvmmsg` batch capacity per shard (receive burst headroom vs memory).
    /// Default 64. Formerly `uring-recv-buffers` (kept as an alias).
    #[serde(alias = "uring-recv-buffers")]
    pub(crate) udp_recv_batch: Option<usize>,
    /// Per-datagram UDP socket diagnostics: "off", "basic" (SO_RXQ_OVFL drop
    /// accounting + SO_MEMINFO sampling) or "full" (adds SO_TIMESTAMPNS
    /// kernel→userspace latency; the default).
    pub(crate) udp_diagnostics: Option<String>,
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
    pub(crate) port: Option<u16>,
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

    #[serde(default)]
    pub(crate) log_level: crate::log::Level,

    #[serde(alias = "dashboard")]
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
    pub(crate) servers: Option<std::collections::BTreeMap<String, serde_json::Value>>,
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
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct JsonCacheSection {
    pub(crate) size: Option<usize>,
    pub(crate) min_ttl: Option<u32>,
    pub(crate) max_ttl: Option<u32>,
    pub(crate) persist: Option<JsonPersistSection>,
    pub(crate) overrides: Option<std::collections::BTreeMap<String, JsonCacheOverride>>,
}

/// Per-server cache policy under `cache.overrides.<server-name>`. Each field is
/// optional; `no-cache: true` disables caching for that server and cannot be
/// combined with a `min-ttl`/`max-ttl` override.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct JsonCacheOverride {
    pub(crate) min_ttl: Option<u32>,
    pub(crate) max_ttl: Option<u32>,
    pub(crate) no_cache: Option<bool>,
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
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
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
    pub(crate) accept: Option<bool>,
    pub(crate) drop: Option<bool>,
    pub(crate) retry: Option<String>,
    pub(crate) upstream_error: Option<bool>,
    pub(crate) forward: Option<String>,
    /// nftset/ipset target to populate with this entry's resolved IPs. Implies
    /// accept; write it instead of an action field (do not combine with
    /// accept/drop/forward/retry). Requires a `response-type` pinned to exactly
    /// one of `A`/`AAAA` (see `crate::response_filter`).
    pub(crate) add_ip: Option<String>,
}

/// Query log and HTTP API configuration.
#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct JsonApiSection {
    /// HTTP API listen port.  Derives IP addresses from `bind.addr` with the port
    /// substituted, respecting the `bind.interface` filter.
    /// Omit to disable the HTTP listener.
    pub(crate) port: Option<u16>,
    pub(crate) token: Option<String>,
    /// In-memory ring capacity.  0 = disable event collection (counters still active).
    pub(crate) memory: Option<usize>,
    /// mpsc channel depth.
    pub(crate) channel: Option<usize>,
}

/// Parse a JSON config file and return the `JsonConfig` struct.
pub(crate) fn load_json_config(path: &Path) -> Result<JsonConfig> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read config file: {}", path.display()))?;
    serde_json::from_str(&content)
        .with_context(|| format!("failed to parse config file: {}", path.display()))
}
