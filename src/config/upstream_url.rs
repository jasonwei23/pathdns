use super::bootstrap::Bootstrap;
use super::parse::BootstrapTarget;
use super::{EcsMode, EcsSubnet, UpstreamEndpoint, UpstreamProto};
use anyhow::{anyhow, Context, Result};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

/// Resolves a `?bootstrap=<name>` reference to the address(es) and fwmark of the
/// named `upstreams` entry. Provided by [`super::parse::parse_servers`],
/// which resolves servers in dependency order so a referenced server is always
/// resolved before the server that bootstraps from it.
type BootstrapLookup<'a> = &'a dyn Fn(&str) -> Result<Vec<BootstrapTarget>>;

pub(super) fn parse_upstreams(
    items: &[String],
    bootstrap: BootstrapLookup,
) -> Result<Vec<UpstreamEndpoint>> {
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(parse_upstream(item, bootstrap)?);
    }
    if out.is_empty() {
        return Err(anyhow!("at least one upstream DNS is required"));
    }
    Ok(out)
}

fn parse_upstream(raw: &str, bootstrap: BootstrapLookup) -> Result<UpstreamEndpoint> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(anyhow!("upstream cannot be empty"));
    }
    if raw.contains('#') {
        return Err(anyhow!(
            "invalid upstream '{raw}': '#' port syntax is not supported; use udp://host:port or tcp://host:port"
        ));
    }
    if let Some((host, addr)) = raw.rsplit_once('@') {
        return Err(anyhow!(
            "upstream host@addr syntax is not supported: {host}@{addr}"
        ));
    }

    let (proto, rest) = match raw.split_once("://") {
        Some((scheme, rest)) => (parse_upstream_scheme(scheme)?, rest),
        None => {
            let ip = raw
                .strip_prefix('[')
                .and_then(|v| v.strip_suffix(']'))
                .unwrap_or(raw);
            let addr = raw
                .parse::<SocketAddr>()
                .or_else(|_| ip.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
                .with_context(|| format!("invalid upstream address '{raw}'"))?;
            anyhow::ensure!(addr.port() != 0, "invalid upstream port in '{raw}'");
            return Ok(UpstreamEndpoint {
                proto: UpstreamProto::Udp,
                addr,
                bootstrap: None,
                server_name: None,
                path: None,
                no_sni: false,
                ecs_mode: EcsMode::Strip,
                mark: None,
            });
        }
    };
    let (rest_no_query, query) = rest.split_once('?').map_or((rest, ""), |(a, q)| (a, q));
    let params = parse_upstream_query(query, raw)?;

    let ecs_mode = match params.ecs {
        None | Some("strip") => EcsMode::Strip,
        Some("forward") => EcsMode::Forward,
        Some(val) => EcsMode::Fixed(
            parse_ecs_subnet(val)
                .with_context(|| format!("invalid upstream '{raw}': ?ecs={val}"))?,
        ),
    };
    // `?bootstrap=<name>` names another `upstreams` entry; the bootstrap
    // query goes to that server's address(es) and carries its fwmark, so a
    // policy-routed resolver is defined once and reused by name.
    let bootstrap_targets: Vec<BootstrapTarget> = match params.bootstrap {
        None => Vec::new(),
        Some(name) => bootstrap(name.trim())
            .with_context(|| format!("invalid upstream '{raw}': ?bootstrap={name}"))?,
    };

    let mark: Option<u32> = match params.mark {
        None => None,
        Some(val) => Some(
            parse_fwmark(val).with_context(|| format!("invalid upstream '{raw}': ?mark={val}"))?,
        ),
    };

    if params.no_sni && !matches!(proto, UpstreamProto::Tls) {
        return Err(anyhow!(
            "invalid upstream '{raw}': ?no-sni is only valid for tls:// upstreams"
        ));
    }
    if params.sni.is_some() && !proto.uses_tls_name() {
        return Err(anyhow!(
            "invalid upstream '{raw}': ?sni= is only valid for TLS-based upstreams"
        ));
    }

    let (authority, path) = split_upstream_path(rest_no_query)?;
    let (host, port) = parse_authority(authority, proto.default_port())?;
    let server_name = proto
        .uses_tls_name()
        .then(|| params.sni.unwrap_or(host).to_owned());
    let path = match proto {
        UpstreamProto::Https | UpstreamProto::H3 => {
            Some(path.unwrap_or(DEFAULT_DOH_PATH).to_string())
        }
        _ if path.is_some() => {
            return Err(anyhow!(
                "invalid upstream '{raw}': path is only valid for https://, h3://"
            ));
        }
        _ => None,
    };

    let (addr, bootstrap) = Bootstrap::resolve(host, port, bootstrap_targets)
        .with_context(|| format!("upstream '{raw}'"))?;
    Ok(UpstreamEndpoint {
        proto,
        addr,
        bootstrap,
        server_name,
        path,
        no_sni: params.no_sni,
        ecs_mode,
        mark,
    })
}

fn parse_authority(authority: &str, default: u16) -> Result<(&str, u16)> {
    let (host, suffix) = if let Some(v) = authority.strip_prefix('[') {
        let (host, tail) = v.split_once(']').context("missing closing IPv6 bracket")?;
        host.parse::<Ipv6Addr>()
            .context("invalid bracketed IPv6 address")?;
        (host, tail)
    } else {
        let end = authority.find(':').unwrap_or(authority.len());
        authority.split_at(end)
    };
    anyhow::ensure!(
        !host.is_empty() && !host.contains(['[', ']']),
        "invalid host in '{authority}'"
    );
    if suffix.is_empty() {
        return Ok((host, default));
    }
    let port = suffix
        .strip_prefix(':')
        .and_then(|v| v.parse::<std::num::NonZeroU16>().ok())
        .with_context(|| {
            format!("invalid port in '{authority}' (IPv6 addresses must be bracketed)")
        })?;
    Ok((host, port.get()))
}

const DEFAULT_DOH_PATH: &str = "/dns-query";

#[derive(Default)]
struct UpstreamQueryParams<'a> {
    no_sni: bool,
    sni: Option<&'a str>,
    ecs: Option<&'a str>,
    bootstrap: Option<&'a str>,
    mark: Option<&'a str>,
}

fn parse_upstream_query<'a>(query: &'a str, raw: &str) -> Result<UpstreamQueryParams<'a>> {
    let mut params = UpstreamQueryParams::default();
    for param in query.split('&').filter(|p| !p.is_empty()) {
        if param == "no-sni" && !params.no_sni {
            params.no_sni = true;
            continue;
        }
        let (key, value) = param.split_once('=').unwrap_or((param, ""));
        let slot = match key {
            "sni" => &mut params.sni,
            "ecs" => &mut params.ecs,
            "bootstrap" => &mut params.bootstrap,
            "mark" => &mut params.mark,
            _ => {
                return Err(anyhow!(
                    "invalid upstream '{raw}': unknown or duplicate parameter '{param}'"
                ))
            }
        };
        anyhow::ensure!(
            !value.trim().is_empty() && slot.replace(value).is_none(),
            "invalid upstream '{raw}': empty or duplicate '{key}'"
        );
    }
    Ok(params)
}

/// Parse a `?mark=` fwmark value: hex (`0x1`) or decimal (`1`), into a `u32`.
fn parse_fwmark(s: &str) -> Result<u32> {
    let s = s.trim();
    let parsed = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => s.parse::<u32>(),
    };
    parsed.map_err(|_| anyhow!("expected a u32 fwmark such as 0x1 or 100, got '{s}'"))
}

fn parse_ecs_subnet(s: &str) -> Result<EcsSubnet> {
    use std::net::IpAddr;
    if let Some((addr_str, prefix_str)) = s.split_once('/') {
        let addr: IpAddr = addr_str
            .parse()
            .with_context(|| format!("invalid address '{addr_str}'"))?;
        let prefix_len: u8 = prefix_str
            .parse()
            .with_context(|| format!("invalid prefix length '{prefix_str}'"))?;
        let max = if addr.is_ipv4() { 32u8 } else { 128u8 };
        if prefix_len > max {
            return Err(anyhow!("prefix length {prefix_len} exceeds maximum {max}"));
        }
        Ok(EcsSubnet::new(addr, prefix_len))
    } else {
        let addr: IpAddr = s
            .parse()
            .with_context(|| format!("expected IP address or CIDR prefix, got '{s}'"))?;
        let prefix_len = if addr.is_ipv4() { 32 } else { 128 };
        Ok(EcsSubnet::new(addr, prefix_len))
    }
}

pub(super) fn parse_rcode_name(name: &str) -> Result<u8> {
    let rcode = match name.to_ascii_uppercase().as_str() {
        "NOERROR" => Ok(0),
        "FORMERR" => Ok(1),
        "SERVFAIL" => Ok(2),
        "NXDOMAIN" => Ok(3),
        "NOTIMP" => Ok(4),
        "REFUSED" => Ok(5),
        other => other
            .parse::<u8>()
            .map_err(|_| anyhow!("unknown RCODE \"{other}\" — use NOERROR/NXDOMAIN/SERVFAIL/REFUSED or a number 0–15")),
    }?;
    if rcode > 15 {
        return Err(anyhow!("RCODE {rcode} is out of range (0–15)"));
    }
    Ok(rcode)
}

fn parse_upstream_scheme(scheme: &str) -> Result<UpstreamProto> {
    match scheme.to_ascii_lowercase().as_str() {
        "udp" => Ok(UpstreamProto::Udp),
        "tcp" => Ok(UpstreamProto::Tcp),
        "tls" => Ok(UpstreamProto::Tls),
        "https" => Ok(UpstreamProto::Https),
        "quic" => Ok(UpstreamProto::Quic),
        "h3" => Ok(UpstreamProto::H3),
        other => Err(anyhow!("unsupported upstream scheme '{other}'")),
    }
}

fn split_upstream_path(rest: &str) -> Result<(&str, Option<&str>)> {
    let (authority, path) = rest.split_once('/').map_or((rest, None), |(a, p)| {
        let path = if p.is_empty() { "/" } else { &rest[a.len()..] };
        (a, Some(path))
    });
    if authority.is_empty() {
        return Err(anyhow!("upstream URL is missing a host"));
    }
    Ok((authority, path))
}

impl UpstreamProto {
    pub fn default_port(self) -> u16 {
        match self {
            Self::Udp | Self::Tcp => 53,
            Self::Tls | Self::Quic => 853,
            Self::Https | Self::H3 => 443,
        }
    }

    fn uses_tls_name(self) -> bool {
        matches!(self, Self::Tls | Self::Https | Self::Quic | Self::H3)
    }
}
