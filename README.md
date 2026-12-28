# PathDNS

A policy-based DNS forwarder for split-horizon deployments. Routes queries to different upstream resolvers based on ruleset domain classification and custom routing rules, with nftset IP checks (and optional ipset/nftset add-ip) for IP-based routing decisions.

**Linux only.** The project uses Linux-specific APIs throughout (`recvmmsg`/`sendmmsg`, `SO_REUSEPORT`, netlink for ipset/nftset, `SO_BINDTODEVICE`) and is not designed to run on other platforms.

The UDP receive path uses batched **`recvmmsg(2)`** on plain Tokio UDP sockets. Each shard drains a bounded number of batches, flushes ready replies, and yields when the last batch is still full. The receive buffers are ordinary pageable heap allocations. `recvmmsg` has been available since Linux 2.6.33.

---

## Requirements

| Requirement | Why |
|---|---|
| **Linux** | UDP datagrams are received in batches via `recvmmsg(2)`; ready local replies and cache hits are batched via `sendmmsg(2)`. Both have been available since Linux 2.6.33/3.0, so any current distribution or router kernel works. |

The API's drop diagnostics — `SO_RXQ_OVFL` (kernel receive-overflow drops)
and `SO_MEMINFO` (receive-buffer occupancy) — are carried as control messages on
the same `recvmmsg` calls.

---

## What makes it different

- **Ruleset routing** — plain-text domain rule-sets using the mosdns/v2ray pattern syntax (`domain:`, `full:`, `keyword:`, `regexp:`), matched by domain pattern and/or ruleset tag, each pointing at a named `route.servers` entry; top-to-bottom match order. Multiple rules sharing a server share one connection pool.
- **nftset IP test** — like chinadns-ng, `answer-ip` checks nftset membership through netlink instead of loading chnroute-style IP lists into memory. `pathdns` does not create or populate the test sets; updating them takes effect on subsequent queries without restarting pathdns on cache misses.
- **Encrypted upstreams** — DoT (`tls://`, `dot` feature, on by default), DoH (`https://`, `doh` feature, on by default), DoQ (`quic://`, `--features doq`), DoH3 (`h3://`, `--features h3`). Build `--no-default-features` for a UDP/TCP-only resolver that drops the entire TLS/HTTP stack (~22 fewer crates).
- **EDNS-aware cache isolation** — DO bit and ECS subnet are part of the cache key. Clients can share an entry across subnets only when the entire route, including every retry and forward target, strips ECS or serves fixed answers.
- **Batched UDP receive** — datagrams are drained in `recvmmsg` batches instead of one `recv` per packet; cache hits and immediately ready local replies are batched with `sendmmsg`. Upstream UDP queries and asynchronous replies are sent directly, waiting for writability only on backpressure.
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
      { "upstream": "overseas-dns" }
    ]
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
      { "upstream": "overseas-dns" }
    ]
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
          { "response-type": "A",    "add-ip": "mainroute" },
          { "response-type": "AAAA", "add-ip": "mainroute6" }
        ]
      },
      {
        "upstream": "domestic-dns",
        "filter": [
          { "upstream-error": true, "forward": "overseas-dns" },
          { "response-rcode": "SERVFAIL", "forward": "overseas-dns" },
          { "answer-ip": ["!inet@global@chnroute", "!inet@global@chnroute6"], "forward": "overseas-dns" }
        ]
      }
    ]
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
| `route` | object | — | Routing configuration: ruleset files, and rules (see [`route`](#route)). |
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
  "rules": [{ "upstream": "domestic-dns" }]
}
```

| Field | Type | Description |
|-------|------|-------------|
| `servers` | object | Named upstreams (or fixed-answer pseudo-upstreams), referenced by name from `rules[].upstream` (see [Servers](#servers)). |
| `ruleset` | array | plain-text domain rule-set entries used by `matcher`'s `tag:` expressions (see [Ruleset Files](#ruleset-files)). Required when any rule uses `tag:`. Files are hot-reloaded on change. |
| `rules` | array | Routing rules matched top-to-bottom (see [Rules](#rules)). |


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

A `route.servers` entry can be a locally synthesised answer instead of a real upstream — no network I/O at all. Route to one with an ordinary rule (or `rule.filter`'s `forward`), exactly like a real upstream:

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

Responses are cached like any other rule's, following that rule's own cache policy. Clients share entries across subnets only if all possible filter targets are also ECS-independent.

#### Rules

Rules are matched top-to-bottom. Exactly the last rule must be a catch-all. The first rule whose `matcher` matches the query name wins.

```json
"rules": [
  {
    "matcher":  ["tag:cn"],
    "upstream": "domestic-dns-multi",
    "filter": [
      { "response-type": "A",    "add-ip": "chnroute" },
      { "response-type": "AAAA", "add-ip": "chnroute6" }
    ]
  },
  {
    "upstream": "overseas-dns",
    "filter":   [ { "response-rcode": "NXDOMAIN", "drop": true } ]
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

Filters run after the initial exchange. Each entry needs at least one criterion and exactly one action; `add-ip` counts as the accept action (write `add-ip` instead of `accept`). All criteria must match. Only `retry` continues to the next entry. If none matches, PathDNS returns the latest response or reports the exchange failure.

```json
"filter": [
  { "answer-ip": "inet@global@cgnat", "drop": true },
  { "response-rcode": "NXDOMAIN", "forward": "overseas-dns" },
  { "response-type": "A",    "add-ip": "chnroute" },
  { "response-type": "AAAA", "add-ip": "chnroute6" }
]
```

| Field | Type | Description |
|-------|------|-------------|
| `answer-ip` | string or string array | Nftset name(s) (`family@table@set`), each optionally prefixed with `!` to exclude. Matches if any resolved answer IP is in an include set (or there are no include sets) **and** none is in an exclude set — `!inet@global@chnroute` alone means "none of the answer IPs are in this set". Sets are queried live through netlink; see [nftset IP test](#nftset-ip-test). |
| `answer-ip-include-additional` | bool | Also test Additional-section A/AAAA records (default `false`). HTTPS/SVCB `ipv4hint`/`ipv6hint` in the Answer section are always included. |
| `response-type` | string/int or array | RR type name(s) (`A`/`AAAA`/`CNAME`/`MX`/`TXT`/`NS`/`SOA`/`PTR`/`SRV`/`HTTPS`/`SVCB`/`CAA`/…) or number(s). Matches if any record in the answer section has one of these types. |
| `response-rcode` | string/int or array | RCODE name(s) (`NOERROR`/`FORMERR`/`SERVFAIL`/`NXDOMAIN`/`NOTIMP`/`REFUSED`) or number(s). |
| `response-qclass` | string/int or array | QCLASS name(s) (`IN`/`CH`/`HS`/`NONE`/`ANY`) or number(s). |
| `upstream-error` | true | Match a failed exchange. Cannot be combined with response criteria. Requires forward or retry. |
| `forward` / `retry` | string | Named server to query. Choose exactly one action. |
| `accept` / `drop` | true | Return or discard the response. Omit `accept` when using `add-ip`. |
| `add-ip` | string | nftset/ipset target to populate with this entry's resolved IPs (see [ipset / nftset](#ipset--nftset)). Implies accept; write it instead of `accept` and do not combine it with `accept`/`drop`/`forward`/`retry`. Requires `response-type` pinned to exactly one of `"A"`/`"AAAA"` — a query only ever gets one record type back, so that's what makes a single set name unambiguous. |

**Actions:**

- `accept` — return the response as-is. When `add-ip` is present, omit `accept`: `add-ip` implies it and is the only side effect an accept entry can carry.
- `drop` — send no reply at all.
- `forward` — answer using a named server's upstream directly, bypassing that server's own routing/filters. The response is still cached and logged under the *matched* rule's own identity and cache policy (not the forward target's). There is no dedicated "empty reply" action — `forward` to an `RCODE://NOERROR` [fixed-answer server](#fixed-answer-servers) produces byte-identical output, and gets that server's own `?ttl=` for free.
- `retry` — like `forward`, query the named server, then continue evaluating the remaining filter entries (strictly after the matched one) against the new response. Each step advances the filter index, so a retry chain is bounded by the filter list and cannot loop; if no later entry matches, the last response is used. Typical use is rejecting a suspicious answer and retrying a trusted upstream, optionally chaining several targets.

```json
"filter": [
  { "answer-ip": "!inet@global@chnroute", "retry": "trusted-dns" },
  { "response-rcode": "SERVFAIL", "retry": "backup-dns" }
]
```

#### Migration to rules-only routing

Remove `route.final` and `verdict-cache`. The last rule must omit `matcher`
(or use an empty list). All preceding rules must have a nonempty matcher.
For a single default server append `{"upstream":"overseas-dns"}`.
For two servers use the example above. The second query now runs only
when a filter selects it, so its latency adds to the first exchange.
An exclusion-only IP filter also matches responses without addresses.
Use `response-type` to restrict it to replies containing specific records.
Non-A/AAAA queries follow the same rules. DNS cache hits bypass filters.

Replace each legacy `action` with one action key. A retry continues with
the next filter, including after a failed exchange. A forward terminates
the chain. Use `upstream-error` for transport failures including timeouts,
and `response-rcode` for DNS replies such as SERVFAIL. Unhandled exchange
errors return SERVFAIL. Old configuration fields are rejected at startup.
Existing verdict files are ignored and can be removed manually.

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
| `max-inflight` | int | **auto** (`worker-threads × 1024`) | Max concurrent in-flight client queries. Also bounds queued `answer-ip` lookups. A full lookup queue returns an error. |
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

### Cache

```json
"cache": {
  "size":    10000,
  "min-ttl": 0,
  "max-ttl": 0,
  "prefetch": false,
  "serve-stale": 0,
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
| `prefetch` | bool | `false` | Refresh popular positive answers in the background on a hit in the last 10% of their effective TTL (minimum lifetime 5 seconds). |
| `serve-stale` | int (s) | `0` | Grace period after expiry for immediate stale A/AAAA replies with background refresh. Zero disables stale replies. |
| `overrides` | object | — | Per-server cache policy, keyed by `route.servers` name (see [Per-server cache overrides](#per-server-cache-overrides)). |
| `persist.path` | string | — | File path for cache persistence. |
| `persist.interval` | int (s) | `0` | Save to disk every N seconds. `0` = save on shutdown only. |

Negative responses (NODATA/NXDOMAIN) are cached for their SOA TTL (capped at 10800 s per RFC 2308), clamped by `min-ttl`/`max-ttl`; with no SOA they fall to `min-ttl`. A fixed-answer `RCODE://` server's responses use their own `?ttl=` instead.

With `"prefetch": true`, a hit in the last 10% of the effective TTL can refresh a positive answer in the background. A 60-second entry becomes eligible after 54 seconds. Fixed upstreams, NXDOMAIN and empty answers are skipped.

With `"serve-stale": 300`, eligible A/AAAA hits up to five minutes past expiry return immediately, even when the upstream is healthy. This works independently of `prefetch`. The client receives the old address with a TTL of at most five seconds, capped by the remaining grace period. These replies count as cache hits and use log source `stale`. Negative and authenticated (AD) answers are excluded, as are queries with DO, AD, CD, ECS, nonzero EDNS version or extra EDNS options other than padding.

Both modes refresh on demand. Only one refresh runs per entry. If the background pool is full, a later hit can try again. After unsuccessful refreshes the next hit can retry after 1, 2, 4, 8, 16, then 30 seconds. Failures never extend the grace period. Refreshes share in-flight lookups with ordinary misses and do not generate additional client query logs.

**Routing trade-off:** A stale reply uses the previously accepted answer before filters run again. Changes to live nftset membership may therefore take effect after a stale reply has already been sent. Refreshes run the full filter chain, including `answer-ip` and `add-ip`. A filter drop invalidates the old answer. Use `"serve-stale": 0` if stale addresses are unacceptable.

Stale entries occupy normal cache capacity and can be evicted. Only fresh entries are persisted or copied on reload. With `persist` configured, the cache survives restarts if the file format and routing fingerprint match.

Cache format `PDNSC013` records which `add-ip` action ran. On restart, only those actions are replayed for live entries, without rechecking nftset membership. Replay deduplicates addresses per target set. Ordinary cache hits do not repopulate flushed sets. Changing an `add-ip` target invalidates the persisted cache.

On a hot reload (routing config or a ruleset file), still-valid response-cache
entries are carried into the new snapshot instead of flushing the whole cache.
For each entry, PathDNS checks that the new route selects the same rule and that
target's response-affecting config (rule, referenced servers, filters, cache
policy) is unchanged. Entries whose route or target changed are dropped.
Remaining TTLs are preserved. Changing the global `min-ttl`/`max-ttl` starts the
response cache cold, while `size` changes simply apply the new capacity.
The route index starts with a fresh decision cache.

### Per-server cache overrides

`cache.overrides` uses names from `route.servers`. Each field inherits its global value when omitted. The original matched rule keeps its policy through both `forward` and `retry`.

| Example | Effect |
|---------|--------|
| `"domestic-dns": { "serve-stale": 0 }` | Use fresh responses only. Prefetch follows the global setting. |
| `"overseas-dns": { "serve-stale": 3600 }` | Allow one hour of stale replies even when globally disabled. |
| `"local": { "prefetch": false, "serve-stale": 0 }` | Cache fresh answers without background refresh. |
| `"dynamic": { "no-cache": true }` | Disable caching, including prefetch and stale replies. |
| `"other": { "min-ttl": 30, "max-ttl": 3600 }` | Clamp TTLs to 30–3600 seconds. |

`prefetch: false` disables **early** refresh only. If `serve-stale` is positive, expired hits still trigger background refresh. Set both fields as shown for `local` to disable both behaviors. `no-cache: true` takes precedence over these switches and remains incompatible with explicit TTL bounds. Each named server must be used as a rule's `upstream`.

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
  { "tag": "ads", "path": "./1.txt, ./2.txt" }
]
```

| Field | Values | Meaning |
|-------|--------|---------|
| `tag` | any string | Referenced by `rule.matcher`'s `tag:` expressions. Must be unique across `route.ruleset`. |
| `path` | string or string array | One or more files. A match in any file matches the tag. |

`"path": "./1.txt, ./2.txt"` and `"path": ["./1.txt", "./2.txt"]` are equivalent.
Relative paths resolve from the config directory. Use the array form for file
names containing commas. Editing any listed file reloads the entire tag.
If a file fails to load, the previous rules remain active. Restart PathDNS
after changing the list of watched paths.

PathDNS removes redundant patterns within each tag across all its files.
For example, `domain:example.com` covers both `domain:cdn.example.com` and
`full:www.example.com`. A `full:` pattern alone never covers subdomains.
Startup counts reflect retained patterns. File order does not affect tag
membership or change the order in which routing rules run.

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

- **Add sets** (populate with resolved IPs): a [`rule.filter`](#rule-filters) entry's `add-ip: "setname"` (write it instead of `accept`; it implies accept), gated on a `response-type` pinned to exactly one of `A`/`AAAA` so each entry targets one address family.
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

`answer-ip` (in `rule.filter`) accepts nftset names in the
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

Each address has its own GETSETELEM sequence number. PathDNS probes the
first address of each eligible set and address family together, then batches
the remaining keys for groups without a hit. Each send is bounded by the
encoded size and the socket's receive queue capacity. After each batch,
an exclusion hit stops the lookup even if some include sets are pending.
Replies are drained in batches with `recvmmsg` and duplicate answer
IPs are tested once. Include/exclude set lists are pre-filtered by address
family and key width at startup (and on config reload). Concurrent queries use
a small pool of netlink sockets: every lookup first tries a non-blocking probe
on the resolver worker, and otherwise submits to a dedicated netlink worker
pool so no Tokio worker blocks on netlink I/O.

Sets are queried through netlink at query time, so updating or flushing the
nftset (for example reloading a chnroute-style set with `nft`) takes effect
on the next uncached query. Missing elements count as absent. Netlink errors
and timeouts fail the lookup without triggering a negative match.

---

## Home Assistant

The custom component is the recommended setup: it provides both the live query table and the eleven aggregate sensors without the RESTful integration. The REST steps below are kept as an alternative for setups that prefer built-in integrations. The AdGuard Home integration expects a different API.

> **REST alternative only:** If you use the custom component described under [Live updates](#live-updates), skip the REST setup below. The component creates all eleven aggregate sensors itself; setting up both would compete for the same entity IDs.

1. Enable the API as shown [above](#logging-and-api). Use a DNS bind address reachable from Home Assistant. Firewall the API port to the Home Assistant host.
2. Add these entries to Home Assistant’s `secrets.yaml`, replacing the IP, port and token. Include the word `Bearer` and a space.

   ```yaml
   pathdns_url: "http://192.168.1.2:8080/api/stats"
   pathdns_authorization: "Bearer replace-with-a-random-token"
   ```

3. Merge [examples/home-assistant.yaml](examples/home-assistant.yaml) into `configuration.yaml`. If you already use `rest:`, append the list item under it. Check the configuration and restart Home Assistant. Search for PathDNS in Developer Tools → States.

One request every 30 seconds updates eleven sensors. The query, filter-drop, cache-hit, prefetch and upstream-error counters reset when PathDNS restarts. The cache hit percentage is cumulative. QPS samples the last completed second. Average resolution time is in milliseconds and excludes fast cache hits. Only aggregate values are sent to Home Assistant.

The existing `cache_hits` total and hit rate include both fresh and stale answers. The four additional counters come from the same `/api/stats` response.

| Home Assistant sensor | API field | Counts |
| --- | --- | --- |
| PathDNS Fresh Cache Hits | `cache_fresh_hits` | Answers served before expiry |
| PathDNS Stale Cache Hits | `cache_stale_hits` | Expired answers served during the stale window |
| PathDNS Prefetch Successes | `prefetch_successes` | Refreshes started before expiry that write a cache entry |
| PathDNS Prefetch Failures | `prefetch_failures` | Prefetch attempts that time out, are filtered out or yield no cacheable answer |

Refreshes triggered by stale hits and skipped or coalesced attempts do not count as prefetches.

### Recent queries in Home Assistant

Choose one recent-query sensor below. Both use the same [Markdown card](examples/home-assistant-recent-card.yaml) and show up to 50 rows by default. The live sensor counts all retained rows, while the REST sensor counts the rows in its response. Its `queries` attribute changes even when that count stays constant. The live component also creates the eleven aggregate sensors by default. Set `stats: false` to disable them, or `stats_interval` (5–300 seconds) to change their 30-second polling interval. The REST recent-query alternative only covers recent queries.

#### Live updates

1. Upgrade PathDNS first to a build with `/api/querylog/changes`. Set `api.memory` to 1000 and restart PathDNS.
2. Copy the entire [pathdns component directory](examples/custom_components/pathdns) into `/config/custom_components/pathdns/` on Home Assistant, alongside your configuration. No pip install or MQTT broker is needed.
3. Add the following to `secrets.yaml` using your actual address and token. Reuse the authorization entry if already present.

   ```yaml
   pathdns_base_url: "http://192.168.1.2:8080"
   pathdns_authorization: "Bearer replace-with-a-random-token"
   ```

4. Replace the previous recent-query REST item with [the live sensor configuration](examples/home-assistant-live.yaml). Merge the `sensor`, `input_number` and `recorder` entries into any existing sections. Check the configuration and restart Home Assistant.
5. Check Developer Tools → States for `sensor.pathdns_recent_queries` and the eleven `sensor.pathdns_*` aggregate sensors. If migrating from the REST sensors, remove the PathDNS `rest:` items and delete the obsolete REST entities before restarting so the component can reuse their entity IDs; recorder history stays attached to those entity IDs. If the previous REST recent-query entity reserved that ID, remove it or rename the live one, and update both the Recorder exclusion and card to match. Add a Manual dashboard card and paste [the card YAML](examples/home-assistant-recent-card.yaml).

6. Add [the navigation buttons](examples/home-assistant-page-card.yaml) as another Manual card above the table. To jump directly to a page, set `input_number.pathdns_page`. The selector is shared across dashboards. All pages move as new records arrive.

The live component stores a bounded window in RAM. It exposes just the selected page in the `queries` attribute. Page changes are local to Home Assistant. Set `limit` to 1–10,000 and `page_size` to 1–100. Set the helper maximum to the number of pages, rounding up. Only records still held by PathDNS can be displayed.

| PathDNS `api.memory` | Sensor `limit` | Sensor `page_size` | Helper `max` |
|---:|---:|---:|---:|
| 1000 | 1000 | 50 | 20 |
| 10000 | 10000 | 50 | 200 |

PathDNS sends an initial window. The first new record after an idle period triggers an immediate push. A short burst is coalesced over 100 ms, then sustained traffic uses a minimum interval of 250 ms between batches. A clear, a reconnect or loss of the previous cursor replaces the window. Busy periods can evict unseen records. Large windows cost more memory and initial transfer bandwidth, and high query rates can still produce large batches. Reconnect backoff is 1–30 seconds. Disable response buffering on reverse proxies.

**Connection health.** The NDJSON stream stays silent while idle. The component allows 40 seconds for the first complete window and uses TCP keepalive after the connection opens. On Linux, probes start after 15 idle seconds, with a 5-second interval and three missed probes before failure.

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
| `GET /api/rules` | Routing rules in match order with tags and rule counts. |
| `GET /api/route-preview?qname=<name>&qtype=<type>` | Preview the matched rule and filter/`answer-ip` config without writing the route cache. `qtype` may be a name or number. |
| `GET /api/nftset-test?set=<family@table@set>&ip=<addr>` | Query one nftset through netlink and report `present` / `absent` / `timeout` / `skipped` / `error`. Requires the nftset/netfilter manager (an `answer-ip` or `add-ip` target is configured). |
| `GET /api/querylog?limit=<L>&before_seq=<S>&q=<filter>` | Recent events from the in-memory ring. |
| `GET /api/querylog?limit=10&format=object` | Wrap the same array as `{"queries": [...]}` for clients that require a named attribute. An empty ring returns `{"queries":[]}`. |
| `GET /api/querylog/changes?limit=1000` | Incremental NDJSON, 1–10,000 rows, up to eight simultaneous streams. |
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

`upstream` reports the matched rule’s server, including after a retry or forward.

---

## License

MIT
