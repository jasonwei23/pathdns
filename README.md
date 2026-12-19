# PathDNS

A policy-based DNS forwarder for split-horizon deployments. Routes queries to different upstream resolvers based on ruleset domain classification and custom routing rules, with nftset IP checks (and optional ipset/nftset add-ip) for IP-based routing decisions.

**Linux only.** The project uses Linux-specific APIs throughout (`recvmmsg`/`sendmmsg`, `SO_REUSEPORT`, netlink for ipset/nftset, `SO_BINDTODEVICE`) and is not designed to run on other platforms.

The UDP receive path uses batched **`recvmmsg(2)`** on plain Tokio UDP sockets. Each shard drains a bounded number of batches, flushes ready replies, and yields when the last batch is still full. The receive buffers are ordinary pageable heap allocations. `recvmmsg` has been available since Linux 2.6.33.

---

## Requirements

| Requirement | Why |
|---|---|
| **Linux** | UDP datagrams are received in batches via `recvmmsg(2)`; sends are batched via `sendmmsg(2)`. Both have been available since Linux 2.6.33/3.0, so any current distribution or router kernel works. |

The API's drop diagnostics — `SO_RXQ_OVFL` (kernel receive-overflow drops)
and `SO_MEMINFO` (receive-buffer occupancy) — are carried as control messages on
the same `recvmmsg` calls.

---

## What makes it different

- **Ruleset routing** — plain-text domain rule-sets using the mosdns/v2ray pattern syntax (`domain:`, `full:`, `keyword:`, `regexp:`), matched by domain pattern and/or ruleset tag, each pointing at a named `route.servers` entry; top-to-bottom match order. Multiple rules sharing a server share one connection pool.
- **nftset IP test** — like chinadns-ng, `answer-ip` checks nftset membership through netlink instead of loading chnroute-style IP lists into memory. `pathdns` does not create or populate the test sets; updating them takes effect on subsequent queries without restarting pathdns (unless an enabled `verdict-cache` still has a decision for that question).
- **Encrypted upstreams** — DoT (`tls://`, `dot` feature, on by default), DoH (`https://`, `doh` feature, on by default), DoQ (`quic://`, `--features doq`), DoH3 (`h3://`, `--features h3`). Build `--no-default-features` for a UDP/TCP-only resolver that drops the entire TLS/HTTP stack (~22 fewer crates).
- **EDNS-aware cache isolation** — DO bit and ECS subnet are part of the cache key. Clients can share an entry across subnets only when the entire route, including every retry and forward target, strips ECS or serves fixed answers.
- **Batched UDP receive** — datagrams are drained in `recvmmsg` batches instead of one `recv` per packet; responses are batched with `sendmmsg`.
- **Hot-reload** — ruleset files and routing config are watched and reloaded without restart; response-cache entries whose route and target config are unchanged survive the reload.
- **Headless monitoring** — concise stderr logging (warnings/errors by default, optional debug) and a JSON API for [Home Assistant](#home-assistant).

---

## Build

```sh
# Standard build — DoT (tls://) and DoH (https://) are enabled by default
cargo build --release

# Minimal build — UDP/TCP DNS only, drops the rustls/tokio-rustls/h2/webpki-roots
# stack (~22 fewer crates). tls:// and https:// upstreams are rejected at startup.
cargo build --release --no-default-features

# Only one encrypted transport (e.g. DoT but not DoH)
cargo build --release --no-default-features --features dot

# With DNS-over-QUIC support (quic:// upstreams)
cargo build --release --features doq

# With DNS-over-HTTP/3 support (h3:// upstreams; also enables doq)
cargo build --release --features h3

# Static musl binary (OpenWrt / minimal environments)
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

**Cargo features:** `dot` (DoT), `doh` (DoH, implies `dot`), `doq` (DoQ), `h3` (DoH3, implies `doq`). `default = ["dot", "doh"]`.

## CLI

```
pathdns -c <config.json>
```

All configuration is done via the JSON file.

---

## Configuration

### Minimal example

```json
{
  "bind": { "addr": "0.0.0.0", "port": 53 },
  "route": {
    "servers": {
      "domestic-dns": "119.29.29.29",
      "overseas-dns": "tls://dns.google?bootstrap=domestic-dns"
    },
    "ruleset": [{ "tag": "cn", "path": "/etc/pathdns/cn.list" }],
    "rules": [
      { "matcher": ["tag:cn"],  "upstream": "domestic-dns" },
      { "matcher": ["tag:!cn"], "upstream": "overseas-dns" }
    ],
    "final": "overseas-dns"
  },
  "cache": { "size": 10000 }
}
```

### Dual-stack, specific interface

```json
{
  "bind": {
    "addr":      ["0.0.0.0", "::"],
    "port":      53,
    "interface": ["br-lan"]
  },
  "route": {
    "servers": {
      "domestic-dns": "119.29.29.29",
      "overseas-dns": "tls://dns.google?bootstrap=domestic-dns"
    },
    "ruleset": [{ "tag": "cn", "path": "/etc/pathdns/cn.list" }],
    "rules": [
      { "matcher": ["tag:cn"],  "upstream": "domestic-dns" },
      { "matcher": ["tag:!cn"], "upstream": "overseas-dns" }
    ],
    "final": "overseas-dns"
  },
  "cache": { "size": 10000 }
}
```

### answer-ip-based primary/secondary routing

```json
{
  "bind": { "addr": ["0.0.0.0", "::"], "port": 53 },
  "route": {
    "servers": {
      "domestic-dns": "119.29.29.29",
      "overseas-dns": "tls://dns.google?bootstrap=domestic-dns"
    },
    "ruleset": [
      { "tag": "cn", "path": "/etc/pathdns/cn.list" }
    ],
    "rules": [
      {
        "matcher":  ["tag:cn"],
        "upstream": "domestic-dns",
        "filter": [
          { "response-type": "A",    "action": "accept", "add-ip": "mainroute" },
          { "response-type": "AAAA", "action": "accept", "add-ip": "mainroute6" }
        ]
      },
      { "matcher": ["tag:!cn"], "upstream": "overseas-dns" }
    ],
    "final": {
      "primary":       "domestic-dns",
      "secondary":     "overseas-dns",
      "answer-ip":     ["inet@global@chnroute", "inet@global@chnroute6"],
      "verdict-cache": { "size": 4096, "ttl": 3600 }
    }
  },
  "cache": { "size": 10000 }
}
```

---

## All Config Keys

### Top-level keys

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `bind` | object | — | Listen address configuration (see [`bind`](#bind)). Defaults to `127.0.0.1:65353` UDP+TCP when omitted. |
| `route` | object | — | Routing configuration: ruleset files, rules, and final target (see [`route`](#route)). |
| `cache` | object | — | DNS cache settings (see [Cache](#cache)). |
| `log-level` | string | `warn` | Minimum severity for stderr. See [Logging and API](#logging-and-api). |
| `api` | object | — | Optional HTTP API and query log. Omit to disable both. |
| `runtime` | object | — | Runtime / protocol knobs (see [`runtime`](#runtime)). All fields have auto-derived defaults; omit the section entirely if the defaults are acceptable. |

### `bind`

Controls where PathDNS listens for DNS queries.

```json
"bind": {
  "addr":      ["0.0.0.0", "::"],
  "port":      53,
  "proto":     "both",
  "interface": ["br-lan"]
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `addr` | string or string array | `"127.0.0.1"` | IP address(es) to bind. Plain IPs without port: `"0.0.0.0"`, `"::1"`, `["0.0.0.0", "::"]`. |
| `port` | int | `65353` | UDP and TCP listen port. |
| `proto` | string | `"both"` | Protocol to listen on. `"udp"`, `"tcp"`, or `"both"`. |
| `interface` | string array | — | Network interface filter via `SO_BINDTODEVICE`. `["eth0", "br-lan"]` accepts traffic arriving on those interfaces only; `["!wan"]` accepts all except those listed. Mixing allow and deny entries is an error. |

IPv6 sockets are v6-only; for dual-stack bind both `"0.0.0.0"` and `"::"`.

### `route`

Groups all routing configuration: the ruleset data sources, the matching rules, and the target for unmatched queries.

```json
"route": {
  "servers": { "domestic-dns": "119.29.29.29" },
  "ruleset": [{ "tag": "cn", "path": "/etc/pathdns/cn.list" }],
  "rules":   [...],
  "final":   "domestic-dns"
}
```

| Field | Type | Description |
|-------|------|-------------|
| `servers` | object | Named upstreams (or fixed-answer pseudo-upstreams), referenced by name from `rules[].upstream` (see [Servers](#servers)). |
| `ruleset` | array | plain-text domain rule-set entries used by `matcher`'s `tag:` expressions (see [Ruleset Files](#ruleset-files)). Required when any rule uses `tag:`. Files are hot-reloaded on change. |
| `rules` | array | Routing rules matched top-to-bottom (see [Rules](#rules)). |
| `final` | string or object | Target for unmatched queries (see [Final](#final)). When omitted, the last entry in `rules` is used. |

#### Servers

`route.servers` is a name → value map. Each entry is either:

- a real upstream: a single [upstream URL](#upstream-urls) string, or an array of them (multiple nodes in one pool, hedged/raced together — see [Encrypted upstreams / hedging](#runtime)), or
- a fixed answer: a single `A://`/`AAAA://`/`RCODE://` URL, or an array of them (see [Fixed-answer servers](#fixed-answer-servers) below).

A single entry can't mix the two — every URL in one entry's array must be all-real or all-fixed. Rules reference a server by name instead of embedding upstream URLs directly, so multiple rules sharing the same resolver share one connection pool (sockets, TLS session cache, RTT stats) instead of opening independent ones.

```json
"servers": {
  "domestic-dns": "119.29.29.29",
  "domestic-dns-multi": ["119.29.29.29", "223.5.5.5"],
  "overseas-dns": "tls://dns.google?bootstrap=domestic-dns",
  "blocked": "RCODE://NXDOMAIN",
  "fixed-a": ["A://1.2.3.4", "AAAA://::1"]
}
```

##### Fixed-answer servers

A `route.servers` entry can be a locally synthesised answer instead of a real upstream — no network I/O at all. Route to one with an ordinary rule (or `route.final`/`rule.filter`'s `forward`), exactly like a real upstream:

```json
"servers": {
  "ads-blocked":     "RCODE://NXDOMAIN",
  "internal-target": ["A://10.0.0.1?ttl=300", "AAAA://fd00::1?ttl=300"]
},
"rules": [
  { "matcher": ["tag:ads"],         "upstream": "ads-blocked" },
  { "matcher": ["domain:internal.test"], "upstream": "internal-target" }
]
```

| URL form | Effect |
|----------|--------|
| `A://1.2.3.4` | Answer A queries with this address. |
| `AAAA://::1` | Answer AAAA queries with this address. |
| `RCODE://NOERROR\|NXDOMAIN\|SERVFAIL\|REFUSED` | Answer with a fixed RCODE and no records. |

One `A://` and one `AAAA://` may coexist in the same entry's array (covering both query types); a query type with no matching record in the set gets an empty `NOERROR`/NODATA reply. `RCODE://` is exclusive — it can't be combined with `A://`/`AAAA://` in the same entry. Append `?ttl=N` to set the record TTL (seconds, default `60`), e.g. `"A://1.2.3.4?ttl=300"`; for `RCODE://` (which carries no record) the TTL instead governs how long PathdNS caches the negative response.

Responses are cached like any other rule's, following that rule's own cache policy. Since no network I/O is involved, `strip_ecs` behaves as if the entry always strips ECS, so all clients share one cache entry.

#### Rules

Rules are matched top-to-bottom. The first rule whose `matcher` matches the query name wins.

```json
"rules": [
  {
    "matcher":  ["tag:cn"],
    "upstream": "domestic-dns-multi",
    "filter": [
      { "response-type": "A",    "action": "accept", "add-ip": "chnroute" },
      { "response-type": "AAAA", "action": "accept", "add-ip": "chnroute6" }
    ]
  },
  {
    "matcher":  ["tag:!cn"],
    "upstream": "overseas-dns",
    "filter":   [ { "response-rcode": "NXDOMAIN", "action": "drop" } ]
  }
]
```

| Field | Type | Description |
|-------|------|-------------|
| `matcher` | string array | Each entry is either a domain pattern or a `tag:` ruleset expression (see below). The rule matches if ANY entry matches. Omit (or leave empty) for a catch-all rule. |
| `upstream` | string | Name of a [`route.servers`](#servers) entry this rule resolves through. |
| `filter` | array | Ordered match-criteria + action entries (see [Rule filters](#rule-filters)). |

**`matcher` entries:**

| Entry | Behaviour |
|-------|-----------|
| `example.com` (bare) | Same as `domain:example.com`: the domain itself and all dot-delimited subdomains |
| `domain:example.com` | The domain itself and all dot-delimited subdomains |
| `full:example.com` | Exact match only |
| `keyword:tracker` | Substring match anywhere in the query name |
| `regexp:^api[0-9]+\.example\.com$` | Regular-expression match against the lowercase query name |
| `tag:cn,!gfw` | Ruleset tag expression: matches if tagged `cn` and not tagged `gfw`. `tag:!gfw` alone (no include) is a valid "everything except `gfw`" catch-all. |

Multiple `matcher` entries are ORed together — a rule with `["full:example.com", "tag:cn"]` matches a query that is *either* exactly `example.com` *or* tagged `cn`. Declaration order between rules always decides ties: a later rule's more-specific pattern does not "win" over an earlier rule's broader one — see [Rule matching order](#rule-matching-order) below if that matters for your config.

Rules have no name of their own — reporting (query log, API) and cache overrides identify a rule by the `route.servers` entry it resolves through instead. Per-rule cache overrides live in the global [`cache`](#per-server-cache-overrides) section, keyed by server name, not on the rule itself.

##### Rule matching order

Rules are tried strictly top-to-bottom; the first one whose `matcher` matches wins, regardless of how specific that match was. If rule 1 has `matcher: ["domain:example.com"]` and rule 2 has `matcher: ["full:a.example.com"]`, a query for `a.example.com` is answered by rule 1 — it comes first — even though rule 2's pattern is more specific. Put more specific rules earlier if they need to take precedence.

#### Rule filters

`rule.filter` is an ordered list of match-criteria + action entries, inspired by [RouteDNS](https://github.com/folbricht/routedns)'s router/response-blocklist groups: the first entry whose criteria all match decides the response (same first-match convention as the `rules` table). Criteria within one entry are ANDed; an entry with no criteria at all is a config error. Every dimension is evaluated against the *resolved response*, so a rule with any `filter` entries always queries its upstream first — there is no query-side (QTYPE) filtering. A `retry` action is the one exception to "decides": it forwards and continues evaluating later entries, forming a bounded retry chain.

```json
"filter": [
  { "answer-ip": "inet@global@cgnat", "action": "drop" },
  { "response-rcode": "NXDOMAIN", "action": "forward", "forward": "overseas-dns" },
  { "response-type": "A",    "action": "accept", "add-ip": "chnroute" },
  { "response-type": "AAAA", "action": "accept", "add-ip": "chnroute6" }
]
```

| Field | Type | Description |
|-------|------|-------------|
| `answer-ip` | string or string array | Nftset name(s) (`family@table@set`), each optionally prefixed with `!` to exclude. Matches if any resolved answer IP is in an include set (or there are no include sets) **and** none is in an exclude set — `!inet@global@chnroute` alone means "none of the answer IPs are in this set". Sets are queried live through netlink; see [nftset IP test](#nftset-ip-test). The same convention as [`route.final`'s `answer-ip` field](#final). |
| `answer-ip-include-additional` | bool | Also test Additional-section A/AAAA records (default `false`). HTTPS/SVCB `ipv4hint`/`ipv6hint` in the Answer section are always included. |
| `response-type` | string/int or array | RR type name(s) (`A`/`AAAA`/`CNAME`/`MX`/`TXT`/`NS`/`SOA`/`PTR`/`SRV`/`HTTPS`/`SVCB`/`CAA`/…) or number(s). Matches if any record in the answer section has one of these types. |
| `response-rcode` | string/int or array | RCODE name(s) (`NOERROR`/`FORMERR`/`SERVFAIL`/`NXDOMAIN`/`NOTIMP`/`REFUSED`) or number(s). |
| `response-qclass` | string/int or array | QCLASS name(s) (`IN`/`CH`/`HS`/`NONE`/`ANY`) or number(s). |
| `action` | string | `accept` / `drop` / `forward` / `retry` (see below). |
| `forward` | string | Target [`route.servers`](#servers) name. Required (and only valid) when `action` is `"forward"` or `"retry"`. |
| `add-ip` | string | nftset/ipset target to populate with this entry's resolved IPs (see [ipset / nftset](#ipset--nftset)). Only valid with `action: "accept"`, and only when `response-type` is pinned to exactly one of `"A"`/`"AAAA"` — a query only ever gets one record type back, so that's what makes a single set name unambiguous. |

**Actions:**

- `accept` — return the response as-is. The only action `add-ip` can be used with.
- `drop` — send no reply at all.
- `forward` — answer using a named server's upstream directly, bypassing that server's own routing/filters. The response is still cached and logged under the *matched* rule's own identity and cache policy (not the forward target's). There is no dedicated "empty reply" action — `forward` to an `RCODE://NOERROR` [fixed-answer server](#fixed-answer-servers) produces byte-identical output, and gets that server's own `?ttl=` for free.
- `retry` — like `forward`, query the named server, then continue evaluating the remaining filter entries (strictly after the matched one) against the new response. Each step advances the filter index, so a retry chain is bounded by the filter list and cannot loop; if no later entry matches, the last response is used. Typical use is rejecting a suspicious answer and retrying a trusted upstream, optionally chaining several targets.

```json
"filter": [
  { "answer-ip": "!inet@global@chnroute", "action": "retry", "forward": "trusted-dns" },
  { "response-rcode": "SERVFAIL", "action": "retry", "forward": "backup-dns" }
]
```

#### Final

Applied when no rule matches. **Omit `route.final` to fall back to the last rule.** Two explicit forms:

```json
"final": "overseas-dns"
```
Route unmatched queries straight to the named `route.servers` entry — this bypasses rule-level cache overrides/filters/add-ip entirely (global cache policy applies), since it isn't routed through any rule. (There is no empty-response fallback — to return NXDOMAIN/empty for specific names, route them to an `RCODE://` [fixed-answer server](#fixed-answer-servers) with an ordinary rule.) Omitting `route.final` altogether instead falls back to the *last configured rule*, which does keep that rule's own cache policy/filters/add-ip.

```json
"final": {
  "primary":       "domestic-dns",
  "secondary":     "overseas-dns",
  "answer-ip":     ["inet@global@chnroute", "inet@global@chnroute6"],
  "verdict-cache": { "size": 4096, "ttl": 3600 }
}
```
**Answer-ip test mode** — the winner is decided by nftset membership, not speed:

1. Both servers are queried concurrently.
2. The primary's answer IPs are tested against the nftset(s) named by `answer-ip` — the same criterion [`rule.filter`'s `answer-ip`](#rule-filters) uses. HTTPS/SVCB `ipv4hint`/`ipv6hint` records are included; Additional-section A/AAAA records are included only when `answer-ip-include-additional` is true. IPv4 IPs are tested against sets of the matching family and IPv6 against the other; list both set names for dual-stack operation.
3. IPs in an include set → return primary's answer. IPs not in an include set → return secondary's answer.
4. When `verdict-cache` is enabled, subsequent queries with the same question and DNS variant skip the race. A and AAAA have separate verdicts. Client ECS subnets are separated when the primary forwards client ECS.

Non-A/AAAA queries fall back to the first non-SERVFAIL answer.

| Field | Type | Description |
|-------|------|-------------|
| `primary` | string | `route.servers` name preferred when its answer IPs are in an `answer-ip` include set (required). |
| `secondary` | string | `route.servers` name used when the primary's IPs are not in an `answer-ip` include set (required). |
| `answer-ip` | string or string array | Nftset name(s) (`family@table@set`) the primary's answer IPs are tested against (required), each optionally prefixed with `!` to exclude — same convention as [`rule.filter`'s `answer-ip`](#rule-filters), including the "primary wins" polarity: primary wins when it *matches* (which for an exclude-only `!set` means none of its answer IPs are in `set`), secondary wins otherwise. See [nftset IP test](#nftset-ip-test). |
| `answer-ip-include-additional` | bool | Also test Additional-section A/AAAA records (default `false`). HTTPS/SVCB hints in the Answer section are always included. |
| `noip-as-primary-ip` | bool | Treat NODATA primary replies as if their IPs were in an include set (default: `false`). |
| `verdict-cache` | object | Cache routing decisions by DNS question and variant to skip repeated answer-IP lookups (see below). |

**`verdict-cache`** inside `route.final`:

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `size` | int | — | Capacity in entries. |
| `ttl` | int (s) | `0` | Per-entry TTL. `0` = no expiry. |

### `runtime`

Optional sub-object for runtime and protocol knobs. **The concurrency defaults
are derived from the host's CPU count**, so changing them is rarely necessary.
Tune these only for special network environments, debugging, or measured bottlenecks.

```json
"runtime": {
  "worker-threads": 4
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `worker-threads` | int | **auto** (CPU count, min 2) | Tokio worker thread count and number of `SO_REUSEPORT` sockets. |
| `max-inflight` | int | **auto** (`worker-threads × 1024`) | Max concurrent in-flight client queries. |
| `inflight-queue-ms` | int (ms) | `0` | When > 0, queries that exceed `max-inflight` wait up to N ms for a slot before being shed with SERVFAIL. `0` = hard-drop immediately. |
| `upstream-max-inflight` | int | **auto** (`max(worker-threads × 256, 1024)`) | Per-upstream concurrent in-flight query limit (also the ceiling of the per-upstream AIMD window). Queries that exceed it SERVFAIL immediately and are counted in the `upstream_inflight_drops` stat. By Little's law this caps a single upstream at ~`limit ÷ RTT` queries/s; raise it for very high QPS forwarded to few upstreams. |
| `timeout-ms` | int (ms) | `3000` | Upstream query timeout. |
| `hedge-delay-ms` | int (ms) | `0` | Fire a second upstream if the primary hasn't replied after `3 × its own EWMA RTT` (adapts per node — a fast upstream hedges sooner, a naturally slower-but-healthy one isn't hedged against prematurely). This value is only the fallback used until a node has an RTT sample, or right after it fails. `0` = disabled. |
| `upstream-max-response-bytes` | int | `0` | Reject TCP/TLS upstream responses larger than this. `0` = no limit. |
| `tcp-max-connections` | int | `1024` | Maximum concurrent inbound TCP connections. `0` = unlimited. |
| `tcp-read-timeout-ms` | int (ms) | `5000` | Timeout for reading the DNS message body. `0` = disabled. |
| `tcp-idle-timeout-ms` | int (ms) | `30000` | Idle TCP connection timeout. `0` = disabled. |
| `udp-buf-size` | int | `4194304` | `SO_RCVBUF`/`SO_SNDBUF` size per UDP socket (bytes). |
| `upstream-udp-sockets` | int | **auto** (`worker-threads`) | UDP socket pool size per upstream node. |
| `nftset-lookup-sockets` | int | **auto** (`available parallelism`, 1–8) | Netlink socket pool size for `answer-ip` nftset lookups (1–32). Startup-owned: changing it requires a restart. |

### Cache

```json
"cache": {
  "size":    10000,
  "min-ttl": 0,
  "max-ttl": 0,
  "overrides": {
    "domestic-dns": { "min-ttl": 30 },
    "overseas-dns": { "no-cache": true }
  },
  "persist": {
    "path":     "/etc/pathdns/cache.db",
    "interval": 300
  }
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `size` | int | `10000` | Cache capacity in entries (`0` disables). Global — the cache is one shared resource, not a per-rule one. |
| `min-ttl` | int (s) | `0` | Minimum TTL applied at cache insertion. Also the floor for NODATA/NXDOMAIN responses that carry no SOA. |
| `max-ttl` | int (s) | `0` | Maximum TTL applied at cache insertion. `0` = no cap. |
| `overrides` | object | — | Per-server cache policy, keyed by `route.servers` name (see [Per-server cache overrides](#per-server-cache-overrides)). |
| `persist.path` | string | — | File path for cache persistence. |
| `persist.interval` | int (s) | `0` | Save to disk every N seconds. `0` = save on shutdown only. |

Negative responses (NODATA/NXDOMAIN) are cached for their SOA TTL (capped at 10800 s per RFC 2308), clamped by `min-ttl`/`max-ttl`; with no SOA they fall to `min-ttl`. A fixed-answer `RCODE://` server's responses use their own `?ttl=` instead.

With `persist` configured, the cache survives restarts. On load, the file format and the fingerprint of the loaded routing configuration and rulesets must match. Upgrading from an older cache format starts with an empty cache.

On a hot reload (routing config or a ruleset file), still-valid response-cache
entries are carried into the new snapshot instead of flushing the whole cache.
For each entry, pathdns recomputes the route under both the old and new
snapshots and keeps the entry only when both select the same target and that
target's response-affecting config (rule, referenced servers, filters, cache
policy) is unchanged. Entries whose route or target changed are dropped.
Remaining TTLs are preserved. Changing the global `min-ttl`/`max-ttl` starts the
response cache cold, while `size` changes simply apply the new capacity.
The per-snapshot route-decision and verdict caches are rebuilt (not carried)
on reload; only the DNS response cache is reused.

### Per-server cache overrides

`cache.overrides` is a map keyed by `route.servers` name; each entry tweaks the cache policy for every rule resolving through that server. Fields (all optional): `min-ttl` / `max-ttl` clamp that server's TTLs, and `no-cache: true` disables caching for it entirely.

| Example | Meaning |
|---------|---------|
| `"overrides": { "overseas-dns": { "no-cache": true } }` | Responses from any rule using the `overseas-dns` server are never cached. |
| `"overrides": { "domestic-dns": { "min-ttl": 30 } }` | Global floor stays 0; responses from `domestic-dns` get at least a 30s TTL. |
| `"overrides": { "domestic-dns": { "max-ttl": 3600 } }` | Global cap stays unset; responses from `domestic-dns` are capped at 3600s. |

An entry may set any subset of the three fields — a `min-ttl` override doesn't require a matching `max-ttl`. `no-cache: true` can't be combined with a `min-ttl`/`max-ttl` override for the same server (caching is off entirely, so a TTL bound would be meaningless). Referencing a server that no rule's `upstream` uses, or setting `min-ttl` above `max-ttl`, is a config error. These overrides don't apply when a query is answered by an explicit single-target `route.final` — that bypasses rule matching entirely and uses the global cache policy. A `rule.filter`'s `forward` action still uses the *matched* rule's own override (if any), not the forward target's, since the response is credited to that rule (see [Rule filters](#rule-filters)).

### Logging and API

Add these fields at the top level of your existing configuration. Replace the placeholder with a long random secret.

```json
{
  "log-level": "warn",
  "api": {
    "port": 8080,
    "token": "replace-with-a-random-token",
    "memory": 0
  }
}
```

Choose `error`, `warn` (default), or `debug`. Each level includes more severe messages. Debug adds listener and transport details. The threshold changes on successful config reload. API changes require a restart.

With `memory: 0`, counters stay available without creating an event worker or retaining individual query records. This setting does not disable the DNS cache. To inspect recent queries, set `memory` to a positive count. These options are independent of stderr severity.

The API uses the IP addresses from `bind` with its own port. Allow access only from trusted clients. The listener speaks plain HTTP. Use a TLS reverse proxy or VPN across untrusted links. The legacy `dashboard` key is accepted as an alias for `api`. Use only one. Non-loopback listeners (including wildcard addresses) now require a token, even with the legacy key. There is no embedded web UI. Live clients use the authenticated snapshot stream.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `port` | int | — | API listen port. Omit to disable. |
| `token` | string | — | Bearer token required on all `/api/*` requests. Optional only for loopback listeners. |
| `memory` | int | `1000` | In-memory ring buffer capacity. `0` disables the ring. |
| `channel` | int | `4096` | Bounded channel between the DNS hot path and log worker. Full = events dropped (DNS unaffected). |

---

## Upstream URLs

| URL form | Protocol |
|----------|----------|
| `1.1.1.1` | UDP (equivalent to `udp://1.1.1.1`) |
| `udp://1.1.1.1:5353` | UDP on custom port |
| `tcp://1.1.1.1` | TCP (persistent mux connection) |
| `tls://1.1.1.1` | DNS-over-TLS |
| `tls://dns.google?bootstrap=domestic-dns` | DoT with hostname — resolved via the `domestic-dns` server at startup |
| `tls://1.1.1.1?sni=dns.example` | DoT with explicit SNI |
| `https://8.8.8.8/dns-query` | DNS-over-HTTPS (HTTP/2) |
| `quic://dns.adguard.com?bootstrap=domestic-dns` | DNS-over-QUIC (`--features doq`) |
| `h3://dns.cloudflare.com/dns-query?bootstrap=domestic-dns` | DoH over HTTP/3 (`--features h3`) |

Synthesised responses — `A://`, `AAAA://`, and `RCODE://NOERROR|NXDOMAIN|SERVFAIL|REFUSED` — are configured as [fixed-answer `route.servers` entries](#fixed-answer-servers), not as `rules.upstream` URLs directly.

**Per-upstream query parameters:**

| Parameter | Effect |
|-----------|--------|
| `?bootstrap=<server>` | Name of another `route.servers` entry used to look up this upstream's **hostname** at startup. The bootstrap query is sent to that server's address(es) and carries its `?mark=` fwmark, so a policy-routed resolver is defined once and reused by name. Required when the upstream is specified by hostname (e.g. `tls://dns.google`). The referenced server must be a real upstream (not a fixed answer) that resolves to IP-literal address(es); `/etc/resolv.conf` is never consulted. |
| `?ecs=strip` | Remove ECS before forwarding (default) |
| `?ecs=forward` | Forward ECS unchanged |
| `?ecs=1.2.3.0/24` | Replace ECS with a fixed subnet |
| `?sni=name` | Override the TLS SNI name (TLS-based upstreams only) |
| `?no-sni` | Disable TLS SNI extension (`tls://` only) |
| `?mark=0x1` | Apply a Linux `SO_MARK` (fwmark) to this upstream's egress socket(s) for policy routing. Hex (`0x1`) or decimal (`1`). Works on every transport (UDP/TCP/DoT/DoH/DoQ/DoH3). **Requires `CAP_NET_ADMIN`** — startup/connect fails with a clear error otherwise. |

**fwmark policy routing example** — send one upstream's traffic out a specific table/VPN:

```sh
# pathdns: "servers": { "vpn-dns": "udp://10.0.0.1?mark=0x1" }
ip rule add fwmark 0x1 table 100
ip route add default via 192.168.50.1 table 100   # e.g. a VPN/WAN gateway
```

Queries to that upstream are stamped with fwmark `0x1`, so the kernel routes them
via table 100 while everything else uses the main table.

A `udp://` upstream's sockets are `connect()`ed once and reused; if the underlying
policy-routed path later changes (VPN reconnect, new gateway), a long-lived socket
can end up routing packets nowhere with no error at all — UDP has no handshake to
fail. After 6 consecutive query timeouts on one upstream, PathdNS automatically
recreates its sockets (fresh bind + `SO_MARK` + connect) to pick up the current
route, rate-limited to once per 30s so a genuinely dead upstream doesn't churn
sockets pointlessly.

---

## Ruleset Files

`route.ruleset` is a list of plain-text domain rule-set entries, each with an
explicit tag. Binary `.mrs` files are not supported on this branch, and there
are no `format` or `behavior` fields — every file is read as plain text and
matched against query names only (configs that still include those fields are
rejected). IP membership tests use nftsets instead (see
[nftset IP test](#nftset-ip-test)).

```json
"ruleset": [
  { "tag": "cn",  "path": "/etc/pathdns/cn.list" },
  { "tag": "ads", "path": "/etc/pathdns/ads.list" }
]
```

| Field | Values | Meaning |
|-------|--------|---------|
| `tag` | any string | Referenced by `rule.matcher`'s `tag:` expressions. Must be unique across `route.ruleset`. |
| `path` | file path | The rule-set file. Hot-reloaded on change. |

A rule-set file carries no tag of its own — the tag comes entirely from the
`tag` field. This also makes selective loading exact: an entry's file is
never opened unless its tag is referenced by a rule's `matcher` expression.

Every file is one pattern per line, with blank lines and `#`/`//` full-line
comments skipped. Domain patterns use the same mosdns/v2ray syntax as
`rule.matcher`:

| Pattern | Behaviour |
|---------|-----------|
| `example.com` (bare) | Same as `domain:example.com` |
| `domain:example.com` | The domain itself and all dot-delimited subdomains |
| `full:example.com` | Exact match only |
| `keyword:tracker` | Substring match anywhere in the query name |
| `regexp:^api[0-9]+\.example\.com$` | Regular-expression match against the lowercase query name |

Type prefixes are case-insensitive. UTF-8 files may start with a BOM.
Invalid patterns (including mihomo `+.` and `*.`) are logged with the file path
and line number and skipped. If every pattern is invalid, startup fails or
a reload keeps the previous rules. An empty or comment-only file is still a
valid empty set.

---

## ipset / nftset

Uses native Linux netlink — no `ipset` or `nft` shell-out. Two independent
operations use sets:

- **Add sets** (populate with resolved IPs): a [`rule.filter`](#rule-filters) `accept` entry's `add-ip: "setname"`, gated on a `response-type` pinned to exactly one of `A`/`AAAA` so each entry targets one address family.
- **IP test** (`answer-ip`, see [nftset IP test](#nftset-ip-test)): checks whether resolved answer IPs are in existing nftsets. Like chinadns-ng, `pathdns` reads membership from the kernel at query time, so chnroute-style sets can be reloaded without restarting `pathdns`.

**Set name syntax**

| Kind | Format | Mask (optional) | Example |
|------|--------|-----------------|---------|
| ipset | `setname` | `/N` suffix | `chnroute` · `chnroute/24` |
| nftset | `family@table@set` | `@N` 4th segment | `inet@fw4@chnroute` · `inet@fw4@chnroute@24` |

The optional mask writes each resolved IP as its enclosing CIDR prefix instead of a host address — useful for `hash:net` ipsets or nftset interval sets. For nftset interval sets PathDNS automatically detects the `NFT_SET_INTERVAL` flag at startup and writes range elements accordingly.

IP additions are batched and deduplicated by a background worker, which writes them to the configured sets without blocking the DNS reply. Special-use addresses are always silently skipped: loopback (127/8, ::1), unspecified (0/8, ::), RFC 1918 private (10/8, 172.16/12, 192.168/16), link-local (169.254/16, fe80::/10), multicast (224/4, ff00::/8), broadcast, CGNAT (100.64/10, RFC 6598), and documentation ranges (RFC 5737 / RFC 3849).

> The kernel commits an nftables/ipset add within the `send()` syscall, so a resolved IP is typically in the set within tens of microseconds of the reply being sent — well before the client opens a connection.

### nftset IP test

`answer-ip` (in `route.final` and `rule.filter`) accepts nftset names in the
same `family@table@set` syntax, optionally prefixed with `!` for exclusion:

```json
"answer-ip": ["inet@global@chnroute", "inet@global@chnroute6"]
```

The sets must already exist — `pathdns` never creates or populates them for
the test. Use interval-capable sets (as with chinadns-ng, `flags interval`; for
example an nftables set created with `type ipv4_addr; flags interval;`) so a
CIDR entry covers every address in the range. Set keys are 4 or 16 bytes; sets
declared as `ip` are skipped for IPv6 and sets declared as `ip6` are skipped for
IPv4. List both a v4 and a v6 set if you serve both families.

For the test, `pathdns` extracts IPs from Answer-section A/AAAA records and
HTTPS/SVCB `ipv4hint`/`ipv6hint` records. Additional-section A/AAAA records
are considered only when the matcher sets `answer-ip-include-additional: true`
(default `false`), because glue in that section can be unrelated to the query.
The `add-ip` filter action keeps its separate A/AAAA-answer-only extraction.

Answer IPs for one set are sent as one multi-element GETSETELEM request. The
kernel stops at the first missing element, so when that happens before any hit
the untested tail is retried with individual requests. Include and exclude sets
share one netlink send, bounded by encoded size and the socket's actual
receive-queue capacity; batching stops as soon as the include/exclude decision
is final. Replies are drained in batches with `recvmmsg` and duplicate answer
IPs are tested once. Include/exclude set lists are pre-filtered by address
family and key width at startup (and on config reload). Concurrent queries use
a small pool of netlink sockets: every lookup first tries a non-blocking probe
on the resolver worker, and otherwise submits to a dedicated netlink worker
pool so no Tokio worker blocks on netlink I/O.

Sets are queried through netlink at query time, so updating or flushing the
nftset (for example reloading a chnroute-style set with `nft`) takes effect
on subsequent queries; if `verdict-cache` is enabled, a cached per-question
decision is retained until its TTL expires. A missing set/element counts as
"not a member". Netlink errors, timeouts and receive-queue overflows are logged
and treated as lookup failures rather than non-matches, so the query does not
silently take the miss path and no `verdict-cache` entry is written. There is
no in-memory chnroute list loaded by `pathdns`.

---

## Home Assistant

Use the built-in [RESTful integration](https://www.home-assistant.io/integrations/rest/) with PathDNS. The AdGuard Home integration expects a different API.

1. Enable the API as shown [above](#logging-and-api). Use a DNS bind address reachable from Home Assistant. Firewall the API port to the Home Assistant host.
2. Add these entries to Home Assistant’s `secrets.yaml`, replacing the IP, port and token. Include the word `Bearer` and a space.

   ```yaml
   pathdns_url: "http://192.168.1.2:8080/api/stats"
   pathdns_authorization: "Bearer replace-with-a-random-token"
   ```

3. Merge [examples/home-assistant.yaml](examples/home-assistant.yaml) into `configuration.yaml`. If you already use `rest:`, append the list item under it. Check the configuration and restart Home Assistant. Search for PathDNS in Developer Tools → States.

One request every 30 seconds updates seven sensors. The query, filter-drop, cache-hit and upstream-error counters reset when PathDNS restarts. The cache hit percentage is cumulative. QPS samples the last completed second. Average resolution time is in milliseconds and excludes fast cache hits. Only aggregate values are sent to Home Assistant.

### Recent queries in Home Assistant

Choose one recent-query sensor below. Both use the same [Markdown card](examples/home-assistant-recent-card.yaml) and show up to 50 rows by default. The live sensor counts all retained rows, while the REST sensor counts the rows in its response. Its `queries` attribute changes even when that count stays constant. Keep the seven aggregate REST sensors if needed.

#### Live updates

1. Upgrade PathDNS first to a build with `/api/querylog/changes`. Set `api.memory` to 1000 and restart PathDNS.
2. Copy the entire [pathdns component directory](examples/custom_components/pathdns) into `/config/custom_components/pathdns/` on Home Assistant, alongside your configuration. No pip install or MQTT broker is needed.
3. Add the following to `secrets.yaml` using your actual address and token. Reuse the authorization entry if already present.

   ```yaml
   pathdns_base_url: "http://192.168.1.2:8080"
   pathdns_authorization: "Bearer replace-with-a-random-token"
   ```

4. Replace the previous recent-query REST item with [the live sensor configuration](examples/home-assistant-live.yaml). Merge the `sensor`, `input_number` and `recorder` entries into any existing sections. When upgrading from the SSE component, replace its files and existing sensor settings, including the old `limit`. Check the configuration and restart Home Assistant.
5. Check Developer Tools → States for `sensor.pathdns_recent_queries`. If the previous REST entity reserved that ID, remove the obsolete entity and rename the live one, or update both the Recorder exclusion and card to match. Add a Manual dashboard card and paste [the card YAML](examples/home-assistant-recent-card.yaml).

6. Add [the navigation buttons](examples/home-assistant-page-card.yaml) as another Manual card above the table. To jump directly to a page, set `input_number.pathdns_page`. The selector is shared across dashboards. All pages move as new records arrive.

The live component stores a bounded window in RAM. It exposes just the selected page in the `queries` attribute. Page changes are local to Home Assistant. Set `limit` to 1–10,000 and `page_size` to 1–100. Set the helper maximum to the number of pages, rounding up. Only records still held by PathDNS can be displayed.

| PathDNS `api.memory` | Sensor `limit` | Sensor `page_size` | Helper `max` |
|---:|---:|---:|---:|
| 1000 | 1000 | 50 | 20 |
| 10000 | 10000 | 50 | 200 |

PathDNS sends an initial window. The first new record after an idle period triggers an immediate push. A short burst is coalesced over 100 ms, then sustained traffic uses a minimum interval of 250 ms between batches. The legacy SSE snapshot stream retains its one-second limit. A clear, a reconnect or loss of the previous cursor replaces the window. Busy periods can evict unseen records. Large windows cost more memory and initial transfer bandwidth, and high query rates can still produce large batches. Reconnect backoff is 1–30 seconds. Disable response buffering on reverse proxies.

**Connection health.** Both NDJSON and SSE streams stay silent while idle. When upgrading, remove `server_heartbeat` from the sensor YAML and update the Home Assistant component before restarting PathDNS. The component allows 40 seconds for the first complete window and uses TCP keepalive after the connection opens. On Linux, probes start after 15 idle seconds, with a 5-second interval and three missed probes before failure.

TCP probes check only the immediate peer. They cannot detect a stalled application on a responsive host. For reverse proxies, disable response buffering and configure a long HTTP idle timeout. Closing an idle stream triggers reconnection and another window transfer.

The live sensor exposes domains and client IPs to users with entity access. The Recorder exclusion prevents normal history writes, without limiting live access.

#### REST alternative without a custom component

The polling sensor refreshes every 15 seconds. Records between polls may be missed.

1. Set `api.memory` to 100 in PathDNS and restart it. Use a build supporting `format=object`.
2. Keep `pathdns_authorization` from the previous example and add this line to Home Assistant’s `secrets.yaml`, adjusting the address and port.

   ```yaml
   pathdns_recent_url: "http://192.168.1.2:8080/api/querylog?limit=50&format=object"
   ```

3. Merge [the recent query sensor and Recorder exclusion](examples/home-assistant-recent.yaml) into `configuration.yaml`. Append to existing lists under `rest` and `recorder.exclude.entities` to avoid duplicate keys. Check the configuration and restart Home Assistant.
4. In Developer Tools → States, check the `queries` attribute of `sensor.pathdns_recent_queries`. If the entity ID differs, update both the Recorder exclusion and the card. In the dashboard editor, add a Manual card and paste [the Markdown card YAML](examples/home-assistant-recent-card.yaml).

Anyone who can read this entity can see domains and client IPs. The Recorder exclusion keeps new snapshots out of the history database, but does not restrict live access. Use the aggregate sensors alone if these details should stay private.

## JSON API

| Method & path | Description |
|---------------|-------------|
| `GET /api/stats` | Counter snapshot: total queries, cache-hit rate, QPS, average RTT, upstream ok/err. |
| `GET /api/stats/history?n=<N>` | Last N seconds of per-second QPS samples (max 3600). |
| `GET /api/stats/aggregate?seconds=<N>` | Aggregated counters over the last N seconds. |
| `GET /api/rules` | Routing rules in match order with tags and rule counts. |
| `GET /api/route-preview?qname=<name>&qtype=<type>` | Preview the matched rule/fallback and filter/`answer-ip` config without writing the route cache. `qtype` may be a name or number. |
| `GET /api/nftset-test?set=<family@table@set>&ip=<addr>` | Query one nftset through netlink and report `present` / `absent` / `timeout` / `skipped` / `error`. Requires the nftset/netfilter manager (an `answer-ip` or `add-ip` target is configured). |
| `GET /api/querylog?limit=<L>&before_seq=<S>&q=<filter>` | Recent events from the in-memory ring. |
| `GET /api/querylog?limit=10&format=object` | Wrap the same array as `{"queries": [...]}` for clients that require a named attribute. An empty ring returns `{"queries":[]}`. |
| `GET /api/querylog/changes?limit=1000` | Incremental NDJSON, 1–10,000 rows. Both stream types share eight connection slots. |
| `GET /api/querylog/stream?limit=50` | Server-sent events with `{"queries":[...]}` snapshots. Limit 1–100, up to eight simultaneous streams. Use the Authorization header. |
| `DELETE /api/querylog` | Clear the in-memory ring. |
| `GET /api/upstreams` | Per-upstream-node stats: ok/err/timeout, inflight, RTT. |

```sh
curl -H "Authorization: Bearer your-secret-token" http://127.0.0.1:8080/api/stats
```

### Incremental stream format

Use the same Bearer header as for REST. Each line is a JSON object. For `reset: true`, discard the previous window. Append `queries` in arrival order, oldest first, and drop old rows from the front to keep `size` records. Each line carries at most 50 rows. Wait for `more: false` before publishing a batch. Reconnect for a fresh window after a broken connection. Sequence IDs can arrive out of numeric order across workers. This feed uses integer `unix_micros` in place of the formatted `time` field.

Example REST query event:

```json
{
  "seq": 12345,
  "time": "2026-06-10T08:21:33.123456Z",
  "client": "192.168.1.50",
  "client_port": 51234,
  "qname": "example.com",
  "qtype": 1,
  "rcode": 0,
  "elapsed_us": 1820,
  "response_bytes": 76,
  "source": "upstream",
  "upstream": "overseas-dns"
}
```

`source`: `cache`, `upstream`, `singleflight`, `filtered`, `forwarded`, or `overload`.

- `filtered` — a `rule.filter`'s `drop` action fired; no reply was sent to the client.
- `forwarded` — a `rule.filter`'s `forward` or `retry` action answered from a named server's upstream directly (see [Rule filters](#rule-filters)).

`/api/stats` also includes an `nftset_test` object with `calls`, `hits`,
`errors`, `timeouts`, `total_us`, and `avg_us` counters (or `null` when no
netfilter manager is configured).

`upstream` identifies the `route.servers` entry that answered the query — a rule match reports the server its `upstream` field names. A [fixed-answer `route.servers` entry](#fixed-answer-servers) (`A://`/`AAAA://`/`RCODE://`) reports `upstream` too, no differently from a real upstream — the response is still attributed to the named server that produced it. For queries resolved through `route.final` (either the single-target form, or the primary/secondary object form, [see Final](#final)), `upstream` is `final-><name>` once the winning server is known — e.g. `final->domestic-dns` — or the generic `final` when it isn't (e.g. both sides failed).

---

## License

MIT
