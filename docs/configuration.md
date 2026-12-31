# PathDNS configuration

### Top-level keys

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| `bind` | object | — | Listen address configuration (see [`bind`](#bind)). Defaults to `127.0.0.1:65353` UDP+TCP when omitted. |
| [`upstreams`](#upstreams) | object | required | Named resolvers and fixed answers. |
| [`domains`](#domains) | object | — | Named domain lists, each backed by one or more files. |
| [`rules`](#rules) | array | required | Ordered rules ending in one catch-all. |
| `cache` | object | — | DNS cache settings (see [Cache](#cache)). |
| `api` | object | — | Optional HTTP API and query log. Omit to disable both. |
| `runtime` | object | — | Runtime / protocol knobs (see [`runtime`](#runtime)). All fields have auto-derived defaults; omit the section entirely if the defaults are acceptable. |

### `bind`

When listening on `0.0.0.0` or `::`, PathDNS uses the local destination address of each UDP query as the source of its reply. This also applies to cache hits and queries that share an upstream request.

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
| `port` | int | `65353` | UDP and TCP listen port (1–65535). |
| `proto` | string | `"both"` | Protocol to listen on. `"udp"`, `"tcp"`, or `"both"`. |
| `interface` | string array | — | Network interface filter via `SO_BINDTODEVICE`. `["eth0", "br-lan"]` accepts traffic arriving on those interfaces only; `["!wan"]` accepts all except those listed. Mixing allow and deny entries is an error. |

IPv6 sockets are v6-only; for dual-stack bind both `"0.0.0.0"` and `"::"`.

### Choosing an upstream

This example sends names in either CN file to `local`, except those also in `proxy`. All other queries go to `remote`.

```json
{
  "upstreams": {
    "local": "223.5.5.5",
    "remote": "1.1.1.1"
  },
  "domains": {
    "cn": ["./cn.txt", "./cn-extra.txt"],
    "proxy": "./proxy.txt"
  },
  "rules": [
    { "match": ["list:cn,!proxy"], "upstream": "local" },
    { "upstream": "remote" }
  ]
}
```

### `upstreams`

Each server name must be unique in `upstreams` and in `cache.overrides`. Duplicate keys cause configuration loading to fail.

`upstreams` is a name → value map. Each entry is either:

- a real upstream: a single [upstream URL](#upstream-urls) string, or an array of them (multiple nodes in one pool, hedged/raced together — see [hedging](#runtime)), or
- a fixed answer: a single `A://`/`AAAA://`/`RCODE://` URL, or an array of them (see [Fixed-answer servers](#fixed-answer-servers) below).

A single entry can't mix the two — every URL in one entry's array must be all-real or all-fixed. Rules reference a server by name instead of embedding upstream URLs directly, so multiple rules sharing the same resolver share one connection pool (sockets, TLS session cache, RTT stats) instead of opening independent ones.

```json
"upstreams": {
  "domestic-dns": "119.29.29.29",
  "domestic-dns-multi": ["119.29.29.29", "223.5.5.5"],
  "overseas-dns": "tls://dns.google?bootstrap=domestic-dns",
  "blocked": "RCODE://NXDOMAIN",
  "fixed-a": ["A://1.2.3.4", "AAAA://::1"]
}
```

##### Fixed-answer servers

An `upstreams` entry can be a locally synthesised answer instead of a real upstream — no network I/O at all. Select one with an ordinary rule (or `rule.filter`'s `forward`), exactly like a real upstream:

```json
"upstreams": {
  "default": "1.1.1.1",
  "ads-blocked":     "RCODE://NXDOMAIN",
  "internal-target": ["A://10.0.0.1?ttl=300", "AAAA://fd00::1?ttl=300"]
},
"domains": { "ads": "./ads.txt" },
"rules": [
  { "match": ["list:ads"],         "upstream": "ads-blocked" },
  { "match": ["domain:internal.test"], "upstream": "internal-target" },
  { "upstream": "default" }
]
```

| URL form | Effect |
|----------|--------|
| `A://1.2.3.4` | Answer A queries with this address. |
| `AAAA://::1` | Answer AAAA queries with this address. |
| `RCODE://NOERROR\|NXDOMAIN\|SERVFAIL\|REFUSED` | Answer with a fixed RCODE and no records. |

One `A://` and one `AAAA://` may coexist in the same entry's array (covering both query types); a query type with no matching record in the set gets an empty `NOERROR`/NODATA reply. `RCODE://` is exclusive — it can't be combined with `A://`/`AAAA://` in the same entry. Append `?ttl=N` to set the record TTL (seconds, default `60`), e.g. `"A://1.2.3.4?ttl=300"`; for `RCODE://` (which carries no record) the TTL instead governs how long PathDNS caches the negative response.

Responses are cached like any other rule's, following that rule's own cache policy. Clients share entries across subnets only if all possible filter targets are also ECS-independent.

### `rules`

Rules are matched top-to-bottom. Exactly the last rule must be a catch-all. PathDNS uses the first matching rule.

```json
"rules": [
  {
    "match":  ["list:cn"],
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
| `match` | string array | Each entry is either a domain pattern or a `list:` reference (see below). The rule matches if ANY entry matches. Omit (or leave empty) for a catch-all rule. |
| `upstream` | string | Name of a [`upstreams`](#upstreams) entry this rule resolves through. |
| `filter` | array | Ordered match-criteria + action entries (see [Rule filters](#rule-filters)). |

**`match` entries:**

| Entry | Behaviour |
|-------|-----------|
| `example.com` (bare) | Same as `domain:example.com`: the domain itself and all dot-delimited subdomains |
| `domain:example.com` | The domain itself and all dot-delimited subdomains |
| `full:example.com` | Exact match only |
| `keyword:tracker` | Substring match anywhere in the query name |
| `regexp:^api[0-9]+\.example\.com$` | Regular-expression match against the lowercase query name |
| `list:cn,!gfw` | Matches names in `cn` except those in `gfw`. `list:!gfw` matches names outside `gfw`. The final catch-all rule must still omit `match` or use `[]`. |

A rule with `"match": ["full:example.com", "list:cn"]` accepts either an exact match for `example.com` or any name in the `cn` list. See [domain lists](#domains) for file formats.

Query logs and [cache overrides](#per-server-cache-overrides) use the upstream name from the matched rule.

##### Rule matching order

Rule order takes priority over pattern specificity. If rule 1 has `match: ["domain:example.com"]` and rule 2 has `match: ["full:a.example.com"]`, a query for `a.example.com` is answered by rule 1 — it comes first — even though rule 2's pattern is more specific. Put more specific rules earlier if they need to take precedence.

#### Rule filters

Filters run after the initial exchange. Each entry needs at least one criterion and exactly one action; `add-ip` counts as the accept action (write `add-ip` instead of `accept`). Use `true` for `accept` or `drop` and a nonempty string for `forward`, `retry` or `add-ip`. Omit all other action keys. All criteria must match. Only `retry` continues to the next entry. If none matches, PathDNS returns the latest response or reports the exchange failure.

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
- `forward` — answer using a named server's upstream directly, bypassing that server's own rules and filters. The response is still cached and logged under the *matched* rule's own identity and cache policy (not the forward target's). There is no dedicated "empty reply" action — `forward` to an `RCODE://NOERROR` [fixed-answer server](#fixed-answer-servers) produces byte-identical output, and gets that server's own `?ttl=` for free.
- `retry` — like `forward`, query the named server, then continue evaluating the remaining filter entries (strictly after the matched one) against the new response. Each step advances the filter index, so a retry chain is bounded by the filter list and cannot loop; if no later entry matches, the last response is used. Typical use is rejecting a suspicious answer and retrying a trusted upstream, optionally chaining several targets.

```json
"filter": [
  { "answer-ip": "!inet@global@chnroute", "retry": "trusted-dns" },
  { "response-rcode": "SERVFAIL", "retry": "backup-dns" }
]
```

DNS cache hits bypass filters. Use `upstream-error` for transport failures and `response-rcode` for DNS replies such as SERVFAIL. Unhandled exchange errors return SERVFAIL.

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
| `worker-threads` | int | **auto** (available CPUs, fallback 2) | Positive Tokio worker thread count and number of `SO_REUSEPORT` sockets. |
| `udp-recv-batch` | int | `64` | Maximum datagrams per receive batch, clamped to 8–1024. |
| `max-inflight` | int | **auto** (`worker-threads × 1024`) | Maximum concurrent slow-path client queries. When this global limit is reached, UDP and TCP immediately return SERVFAIL and increment `inflight_drops`. Cache hits bypass this limit. This limit also bounds queued `answer-ip` lookups. Each TCP connection admits up to one quarter of this limit (rounded down, minimum 1, maximum 32) in concurrent slow-path queries. Further reads wait for capacity. Slow-path UDP replies are dropped and counted in `udp_send_drops` if the socket cannot send immediately. A full lookup queue returns an error. |
| `upstream-max-inflight` | int | **auto** (`max(worker-threads × 256, 1024)`) | Per-upstream concurrent in-flight query limit (also the ceiling of the per-upstream AIMD window). A saturated node can fail over to another node in the pool. By Little's law this caps a single upstream at ~`limit ÷ RTT` queries/s; raise it for very high QPS forwarded to few upstreams. |
| `timeout-ms` | int (ms) | `3000` | One budget per pool exchange, including queueing, connection setup, UDP-to-TCP fallback and any second node. TCP and TLS connection failures, including setup timeouts, trigger shared reconnect backoff. Waiting for the connection lock does not count as a dial attempt. Explicit filter forwarding or retry starts a new budget. |
| `hedge-delay-ms` | int (ms) | `0` | Fire a second upstream if the primary hasn't replied after `3 × its own EWMA RTT` (adapts per node — a fast upstream hedges sooner, a naturally slower-but-healthy one isn't hedged against prematurely). This value is only the fallback used until a node has an RTT sample, or right after it fails. `0` disables parallel hedging. A transport error, SERVFAIL or REFUSED can still trigger one immediate alternate attempt within the remaining budget. For UDP, a Linux ICMP unreachable can trigger this early only when the quoted destination, socket, DNS ID and complete question match a pending query. Unmatched quotes leave requests on their normal timers. When all parallel slots are busy, PathDNS waits for the primary and still allows sequential failover within the same budget. An explicit `response-rcode` filter takes priority only if it is the first matching remaining filter and all its conditions match, including QCLASS, response type and `answer-ip`. If neither attempt succeeds, a DNS error reply takes precedence over a transport failure. When a parallel alternate wins, elapsed time sets a lower bound on the primary’s RTT estimate without counting a timeout. |
| `upstream-max-response-bytes` | int | `0` | Reject TCP/TLS upstream responses larger than this. `0` = no limit. |
| `tcp-max-connections` | int | `1024` | Maximum concurrent inbound TCP connections. `0` = unlimited. |
| `tcp-read-timeout-ms` | int (ms) | `5000` | Timeout for completing a DNS frame after its first byte and, separately, for sending a reply from the time it becomes ready. A write timeout closes the connection. `0` = disabled. |
| `tcp-idle-timeout-ms` | int (ms) | `30000` | TCP idle timeout before the first byte of a new frame, only when no requests are outstanding. `0` = disabled. |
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
  "serve-stale-reset": false,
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
| `prefetch` | bool | `false` | Refresh popular positive answers in the background on a hit near expiry (minimum lifetime 5 seconds). |
| `serve-stale` | int (s) | `0` | Grace period after expiry for immediate stale replies with background refresh. Zero disables stale replies. |
| `serve-stale-reset` | bool | `false` | Restart the grace period after a transient stale refresh failure. Has no effect when `serve-stale` is zero. |
| `overrides` | object | — | Per-server cache policy, keyed by `upstreams` name (see [Per-server cache overrides](#per-server-cache-overrides)). |
| `persist.path` | string | — | File path for cache persistence. |
| `persist.interval` | int (s) | `0` | Save changes every N seconds, skipping missed intervals. Shutdown waits for any ongoing save before writing remaining changes. `0` = save on shutdown only. |

For cache admission, ordinary TTLs with the high bit set count as zero before applying TTL limits (RFC 2181 §8). EDNS flags and extended response codes are preserved.

Negative responses (NODATA/NXDOMAIN) are cached for their SOA TTL (capped at 10800 s per RFC 2308), clamped by `min-ttl`/`max-ttl`; with no SOA they fall to `min-ttl`. A fixed-answer `RCODE://` server's responses use their own `?ttl=` instead.

With `"prefetch": true`, a hit near expiry can refresh a positive answer in the background. The window is 30% of the effective TTL, bounded to 5–300 seconds and capped at half the lifetime. A 60-second entry becomes eligible after 42 seconds. Fixed upstreams, NXDOMAIN and NODATA (including CNAME-only replies to address queries) are skipped.

With `"serve-stale": 300`, positive A, AAAA, HTTPS, SVCB and CNAME answers up to five minutes past expiry return immediately, even when the upstream is healthy. This works independently of `prefetch`. The client receives the cached answer with a TTL of at most five seconds, capped by the remaining grace period. Authority and Additional TTLs continue aging down to zero. These replies count as cache hits and use log source `stale`. An alias alone qualifies only for a CNAME query. Negative and authenticated (AD) answers are excluded, as are queries with DO, AD, CD, ECS, nonzero EDNS version or extra EDNS options other than padding.

Both modes refresh on demand. Only one refresh runs per entry. If the background pool is full, a later hit can try again. When stale serving is enabled and there are at least two background slots, prefetch leaves the last slot available for stale refreshes. A single slot is shared. After a failed stale refresh, the next hit can retry after five seconds. Failed prefetch waits up to ten seconds or until the original TTL expires, whichever comes first. A valid NXDOMAIN or NODATA response can invalidate an old answer even when its EDNS options prevent caching the replacement. Cancelled refreshes and requests that join an existing lookup release their slot without applying a cooldown. Refreshes share in-flight lookups with ordinary misses and do not generate additional client query logs.

By default the grace deadline stays fixed. With `"serve-stale-reset": true`, a stale refresh classified as a transient failure starts a full `serve-stale` window from the failure time. For example, a failure at 12:04 with a 300-second grace period moves the deadline to 12:09. The answer remains stale. Its original TTL and the five-second reply cap are unchanged.

**Repeated failures can keep an old address in use indefinitely.** Only a complete, non-truncated SERVFAIL from a real upstream or a recognized transient transport failure can renew the grace period. If both attempts in an upstream pool fail, both errors must qualify, including when requests run concurrently. A SERVFAIL paired with REFUSED never renews the grace period, regardless of reply order. Unconfirmed `add-ip` writes, local concurrency limits, TCP reconnect backoff, TCP/DoT frames shorter than the DNS header or above the configured size limit, ECS validation failures and fixed SERVFAIL replies do not qualify. A cache hit alone, a failed early prefetch, or a skipped refresh does not extend the deadline. Renewals are memory-only.

**Stale answers and filters:** A stale reply uses the previously accepted answer before filters run again. Changes to live nftset membership may therefore take effect after a stale reply has already been sent. Refreshes run the full filter chain, including `answer-ip` and `add-ip`. A filter drop invalidates the old answer. Use `"serve-stale": 0` if stale addresses are unacceptable.

Fresh and stale entries share the same capacity. PathDNS uses native quick_cache eviction and removes expired entries past their grace deadline on lookup or during snapshot writes. No background scan runs. Only fresh entries are written to disk. With `persist` configured, the cache survives restarts if the file format and cache fingerprint match.

Keep `cache.persist.path` separate from the configuration file and all domain lists. Conflicts are rejected when loading the configuration. Each save uses an exclusively created temporary file in the same directory.

Persistence uses a fixed `PATHDNS` identifier, a layout and configuration fingerprint, and a checksum per entry. Older snapshots are incompatible. On a mismatch or corruption the resolver starts with an empty cache. It rebuilds keys and TTL offsets from the stored DNS data. Unchanged snapshots skip periodic and shutdown writes. Expiry is absolute, so an idle cache needs no disk updates. On restart, entries whose remaining lifetime exceeds their original TTL by more than one second are skipped to guard against clock rollback. Failed saves are retried on the next save.

The snapshot records which `add-ip` action ran. On restart, only those actions are replayed for live entries, without rechecking nftset membership. Replay deduplicates addresses per target set. Before opening listeners, PathDNS waits up to one second in total for batched writes. If any batch fails or remains unconfirmed, all restored entries for that target are discarded. Other confirmed targets and ordinary cache entries remain available. Ordinary cache hits do not repopulate flushed sets. Changing an `add-ip` target invalidates the persisted cache.

On a configuration or domain list reload, PathDNS keeps an entry only if the
same rule still matches and the rule and its upstreams are unchanged. Stale
answers also require the same effective `serve-stale`, `serve-stale-reset` and `prefetch` settings.
Reloading preserves the original expiry, grace deadline and retry state. An earlier refresh can update the new cache only if it still holds the same entry.

Global and per-upstream `min-ttl` and `max-ttl` accept 0–2147483647 seconds.

Changes to global `size`, `min-ttl`, `max-ttl` or persistence settings require a restart.

### Per-server cache overrides

`cache.overrides` uses names from `upstreams`. Each field inherits its global value when omitted. The original matched rule keeps its policy through both `forward` and `retry`.

| Example | Effect |
|---------|--------|
| `"domestic-dns": { "serve-stale": 0 }` | Use fresh responses only. Prefetch follows the global setting. |
| `"overseas-dns": { "serve-stale": 3600 }` | Allow one hour of stale replies even when globally disabled. |
| `"backup": { "serve-stale": 300, "serve-stale-reset": true }` | Renew the five-minute window on transient stale refresh failures. |
| `"strict": { "serve-stale-reset": false }` | Keep a fixed grace deadline even when renewal is enabled globally. |
| `"local": { "prefetch": false, "serve-stale": 0 }` | Cache fresh answers without background refresh. |
| `"dynamic": { "no-cache": true }` | Disable caching, including prefetch and stale replies. |
| `"other": { "min-ttl": 30, "max-ttl": 3600 }` | Clamp TTLs to 30–3600 seconds. |

`prefetch: false` disables **early** refresh only. If `serve-stale` is positive, expired hits still trigger background refresh. Set both fields as shown for `local` to disable both behaviors. Use `no-cache: true` alone. Combining it with `min-ttl`, `max-ttl`, `prefetch`, `serve-stale` or `serve-stale-reset` fails validation, even for `false` or `0`. Each named server must be used as a rule's `upstream`.

### Logging and API

Add these fields at the top level of your existing configuration. Replace the placeholder with a long random secret.

```json
{
  "api": {
    "port": 8080,
    "token": "replace-with-a-random-token",
    "memory": 0
  }
}
```

PathDNS runs quietly. Startup failures, cache persistence failures, reload errors and critical network failures go to stderr. Unknown fields fail configuration validation. API changes require a restart.

Without an API listener, PathDNS skips query recording even if `api.memory` is set. With a listener and positive memory, up to 32 worker queues share a budget of 4,096 pending records. A full queue drops the log entry without blocking DNS.

With `memory: 0`, counters stay available without creating an event worker or retaining individual query records. This setting does not disable the DNS cache. To inspect recent queries, set `memory` to a positive count.

The API shares DNS listen addresses and `bind.interface` filters, using its own port. Both listeners resolve exclusions against the same interface list at startup. Excluding every device fails startup. Restart after changes to the device list to refresh exclusions. Allow access only from trusted clients. The listener speaks plain HTTP. Use a TLS reverse proxy or VPN across untrusted links. Non-loopback listeners (including wildcard addresses) require a token. There is no embedded web UI. Live clients use the authenticated snapshot stream.

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `port` | int | — | API listen port (1–65535). It may match the DNS port only with UDP-only DNS. Omit to disable. |
| `token` | string | — | Bearer token required on all `/api/*` requests. Optional only for loopback listeners. |
| `memory` | int | `1000` | Query records retained (0–10,000). Larger values fail validation, including in existing configurations. `0` disables the ring. |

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

Synthesised responses — `A://`, `AAAA://`, and `RCODE://NOERROR|NXDOMAIN|SERVFAIL|REFUSED` — are configured as [fixed-answer `upstreams` entries](#fixed-answer-servers), not as `rules.upstream` URLs directly.

**Per-upstream query parameters:**

| Parameter | Effect |
|-----------|--------|
| `?bootstrap=<server>` | Required for hostnames. Uses the named resolver’s address, port and fwmark for plain DNS (UDP with TCP fallback). Each resolver has one 3-second budget including TCP fallback. AAAA starts after 100 ms or immediately if A fails earlier. PathDNS checks the peer, ID and question, keeps only addresses for the queried name or its final CNAME target (up to 16 hops) from the first successful answer, and never uses `/etc/resolv.conf`. After three consecutive transport failures it re-resolves in the background at most once every 10 seconds and rotates to another address if available. |
| `?ecs=strip` | Remove ECS before forwarding (default) |
| `?ecs=forward` | Forward ECS unchanged |
| `?ecs=1.2.3.0/24` | Replace ECS with a fixed subnet |
| `?sni=name` | Override the TLS certificate name and SNI (TLS-based upstreams only) |
| `?no-sni` | Disable the TLS SNI extension while still verifying the configured hostname or IP (`tls://` only) |
| `?mark=0x1` | Apply a Linux `SO_MARK` (fwmark) to this upstream's egress socket(s) for policy routing. Hex (`0x1`) or decimal (`1`). Works on every transport (UDP/TCP/DoT/DoH/DoQ/DoH3). **Requires `CAP_NET_ADMIN`** — startup/connect fails with a clear error otherwise. |

If stripping or replacing ECS fails because the query layout or EDNS options are malformed, PathDNS fails that exchange without sending the original query to the endpoint. Explicit `ecs=forward` still passes the query through unchanged.

If an upstream returns ECS, the family, source prefix length and address must match the subnet sent to that endpoint. Unexpected ECS replies fail that upstream attempt. PathDNS replaces fixed-subnet echoes with zero padding before sharing or caching the response.

Each upstream URL parameter may appear only once. Explicit ports must be in the range 1–65535. Use brackets around IPv6 addresses in URLs.

**fwmark policy routing example** — send one upstream's traffic out a specific table/VPN:

```sh
# pathdns: "upstreams": { "vpn-dns": "udp://10.0.0.1?mark=0x1" }
ip rule add fwmark 0x1 table 100
ip route add default via 192.168.50.1 table 100   # e.g. a VPN/WAN gateway
```

Queries to that upstream are stamped with fwmark `0x1`, so the kernel routes them
via table 100 while everything else uses the main table.

A `udp://` upstream's sockets are `connect()`ed once and reused; if the underlying
policy-routed path later changes (VPN reconnect, new gateway), a long-lived socket
can end up routing packets nowhere with no error at all — UDP has no handshake to
fail. After 6 consecutive query timeouts on one upstream, PathDNS automatically
recreates its sockets (fresh bind + `SO_MARK` + connect) to pick up the current
route, rate-limited to once per 30s so a genuinely dead upstream doesn't churn
sockets pointlessly.

---

## `domains`

Each key names a domain list. Its value is one file path or a nonempty array of paths. Use an array for multiple files. A comma in a path is a literal character. Relative paths resolve from the configuration file’s directory.

```json
"domains": {
  "ads": "./ads.txt",
  "cn": ["./cn.txt", "./cn-extra.txt"]
}
```

Use `"match": ["list:cn"]` in a rule. List names ignore case and surrounding whitespace. Names must be unique and nonempty. They cannot start with `!` or contain commas, colons, slashes or backslashes.

PathDNS opens only the lists referenced by rules. It combines patterns from all files in a list and removes redundant entries. For example, `domain:example.com` covers both `domain:cdn.example.com` and `full:www.example.com`. File order does not change rule priority.

PathDNS watches referenced lists only. Changing a rule’s list references updates the watches automatically. Editing a watched file reloads its list. If a watched directory is moved or deleted, or the inotify queue overflows, PathDNS reattaches the affected watches with backoff and rereads the configuration or domain lists to catch changes made during the gap. A failed reload leaves the previous rules active. Restart PathDNS after changing the watched paths.

Write one pattern per line. Blank lines and lines beginning with `#` or `//` are ignored.

| Pattern | Behaviour |
|---------|-----------|
| `example.com` (bare) | Same as `domain:example.com` |
| `domain:example.com` | The domain itself and all dot-delimited subdomains |
| `full:example.com` | Exact match only |
| `keyword:tracker` | Substring match anywhere in the query name |
| `regexp:^api[0-9]+\.example\.com$` | Regular-expression match against the lowercase query name |

Type prefixes are case-insensitive. UTF-8 files may start with a BOM.
PathDNS skips invalid patterns and reports the count and file path. If every pattern is invalid, startup fails or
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

The optional mask writes each resolved IP as its enclosing CIDR prefix instead of a host address — useful for `hash:net` ipsets or nftset interval sets. For nftsets a prefix shorter than the address width requires `flags interval`. PathDNS checks key width and interval support at startup when available. For host writes to interval sets, the worker reuses confirmed metadata for up to one second per target, refreshing on demand and invalidating on failure. Plain sets and explicit subnet writes are checked for every group. Membership results are never cached. Only addresses of the configured response family are added, including during cache restoration.

A background worker batches and deduplicates IP additions. For every new `add-ip` answer, PathDNS asynchronously waits for all eligible addresses to be confirmed before caching the answer or sharing it with waiting clients. This includes CIDRs, busy queues and refreshes that can serve waiting clients. On startup, restored entries share a one-second confirmation budget across all targets. PathDNS discards entries for targets whose writes remain unconfirmed.

Each answer queues one job and waits for one completion notification with a 50 ms timeout. The worker splits large writes into transactions and confirms only after all of them succeed. On queue overflow, write failure or timeout, PathDNS returns the DNS answer without caching the new result, so a later lookup can try again. Pending writes can still finish. In these cases the first connection may miss the intended route.

Special-use addresses are always silently skipped: loopback (127/8, ::1), unspecified (0/8, ::), RFC 1918 private (10/8, 172.16/12, 192.168/16), link-local (169.254/16, fe80::/10), multicast (224/4, ff00::/8), broadcast, CGNAT (100.64/10, RFC 6598), and documentation ranges (RFC 5737 / RFC 3849).

For interval nftsets, the worker batches membership checks and skips hosts already covered by any range. Explicit subnets (shorter than /32 or /128) require a set dump per write group. The worker reads range boundaries and inserts only uncovered gaps, preserving existing entries and their timeouts. Plain nftsets and ipsets bypass this precheck.

The worker checks one kernel ACK per ipset batch or nftset transaction. It packs missing hosts across precheck batches and sizes nftset transactions by address family and interval encoding to keep error replies within 32 KiB. It retries once without a fixed delay on transient errors or possible set replacement. An nftset `EEXIST` can roll back the entire transaction. PathDNS returns the DNS answer without caching it and skips logging, rechecking and retrying the conflict.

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
are considered only when the filter sets `answer-ip-include-additional: true`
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
on the next uncached query. Before accepting an exclusion based on absent keys, PathDNS confirms that the set exists and has the expected key width. Netlink errors
and timeouts fail the lookup without triggering a negative match.

---

## HTTP API

| Method & path | Description |
|---------------|-------------|
| `GET /api/stats` | JSON snapshot of query, cache and operational statistics. |
| `GET /api/querylog?limit=1000` | NDJSON snapshot, then close. Default 1,000 records, clamped to 1–10,000. |
| `GET /api/querylog?limit=1000&follow=true` | Same snapshot followed by live NDJSON batches. Up to eight concurrent query log requests. |

```sh
curl -H "Authorization: Bearer your-secret-token" http://127.0.0.1:8080/api/stats
```

### Statistics

Home Assistant uses 11 fields. UDP and TCP contribute to `queries_total`. The remaining query metrics are `filtered`, `qps_now` (one-second samples), `avg_resolution_us` (mean foreground slow-path resolution time, excluding cache hits and background refreshes) and `upstream_err`. Cache metrics include `cache_hits`, `cache_fresh_hits`, `cache_stale_hits`, `cache_hit_rate_pct`, `prefetch_successes` and `prefetch_failures`.

The other fields are `cache_entries`, `cache_capacity`, `inflight_drops`, `upstream_inflight_drops`, `udp_truncated`, `udp_send_drops`, `events_dropped`, `add_ip_dropped` and `reload_last_error`. Configuration and domain list errors are tracked separately. A list reload leaves an outstanding configuration error visible.

### Incremental stream format

Use the same Bearer header as for `/api/stats`. Each line is a JSON object. For `reset: true`, discard the previous window. Append `queries` in arrival order, oldest first, and drop old rows from the front to keep `size` records. Each line carries at most 50 rows. Wait for `more: false` before publishing a batch. Reconnect for a fresh window after a broken connection. The worker assigns consecutive sequence IDs in ring insertion order after merging shards. This order can differ from DNS completion times. This feed uses integer `unix_micros` in place of the formatted `time` field.

The first live change is sent immediately. During bursts the server batches changes for 100–250 ms, sending earlier when new records fill half the smaller of `memory` and `limit`. Busy streams space writes by at least 20 ms. A slow reader can still fall behind and receive a reset. `events_dropped` counts records lost before entering history, not records overwritten in the window. UDP cache hits in the same receive batch share a timestamp. Use `seq` for ordering.

Both modes accept `after=<seq>` for incremental reads within the same server lifetime. Supply the last received sequence in arrival order and keep the same window size. A missing or evicted cursor triggers a full reset. Sequence IDs restart with the process, so omit the cursor after a restart. Home Assistant always requests a fresh window on reconnect.

```sh
curl -N -H "Authorization: Bearer your-secret-token" 'http://127.0.0.1:8080/api/querylog?limit=50&follow=true'
```

Example event inside the `queries` array:

```json
{
  "seq": 12345,
  "unix_micros": 1781079693123456,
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

`source` is one of `cache`, `stale`, `upstream`, `singleflight`, `filtered`, or `forwarded`.

- `stale` — an expired answer served within its grace period.
- `filtered` — a `rule.filter`'s `drop` action fired; no reply was sent to the client.
- `forwarded` — a `rule.filter`'s `forward` or `retry` action answered from a named server's upstream directly (see [Rule filters](#rule-filters)).

Global overload rejections increment `inflight_drops` without creating a query record.

`upstream` reports the matched rule’s server, including after a retry or forward.
