# PathDNS

PathDNS is a Linux DNS forwarder for split routing. Choose a resolver by domain or named list, then check the returned IP addresses against an nftset before accepting the answer or trying another resolver.

## Quick start

Save this as `config.json`. Queries for `router.home.arpa` return a local address. The last rule sends everything else to the public resolver.

```json
{
  "upstreams": {
    "router": "A://192.168.1.1",
    "public": "1.1.1.1"
  },
  "rules": [
    { "match": ["full:router.home.arpa"], "upstream": "router" },
    { "upstream": "public" }
  ]
}
```

```sh
cargo build --release --locked
./target/release/pathdns -c config.json
```

From another terminal, run `dig @127.0.0.1 -p 65353 router.home.arpa A +short`. The expected answer is `192.168.1.1`.

## Routing and cache

- Define [domain lists](docs/configuration.md#domains) with `"domains": {"cn": ["./cn.txt", "./extra.txt"]}` and reference them in a rule with `"match": ["list:cn"]`.
- [Response filters](docs/configuration.md#rule-filters) can retry a query, forward it to another resolver, or add accepted addresses to an ipset or nftset.
- [Cache settings](docs/configuration.md#cache) control prefetch, stale answers and persistence. Use [per-server overrides](docs/configuration.md#per-server-cache-overrides) to give resolvers different policies.

See the [configuration reference](docs/configuration.md) for all settings and examples.

## Home Assistant

Enable the [HTTP API](docs/configuration.md#logging-and-api) with `api.memory` set to `1000` for recent queries. Use a listener reachable from Home Assistant, set a private token and restrict the API port to the Home Assistant host.

1. Copy [the integration](examples/custom_components/pathdns) to `/config/custom_components/pathdns/`.
2. Follow [the example configuration](examples/home-assistant-live.yaml) to set the URL and token in `secrets.yaml`, merge the YAML sections and restart Home Assistant.
3. Add the [query table](examples/home-assistant-recent-card.yaml) and [page controls](examples/home-assistant-page-card.yaml) as manual dashboard cards.

The integration streams recent queries and polls eleven aggregate sensors. Other clients can use the [JSON statistics and NDJSON query stream](docs/configuration.md#http-api).

## License

MIT
