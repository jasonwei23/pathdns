use super::parse::BootstrapTarget;
use crate::{dns, upstream};
use anyhow::{anyhow, ensure, Context, Result};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsRawFd;
use std::time::Duration;
use tokio::net::UdpSocket;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Bootstrap {
    host: String,
    targets: Vec<BootstrapTarget>,
    pub ips: Vec<IpAddr>,
}

impl Bootstrap {
    pub(super) fn resolve(
        host: &str,
        port: u16,
        targets: Vec<BootstrapTarget>,
    ) -> Result<(SocketAddr, Option<Box<Self>>)> {
        if let Ok(ip) = host.parse() {
            return Ok((SocketAddr::new(ip, port), None));
        }
        ensure!(
            !targets.is_empty(),
            "upstream hostname '{host}' requires ?bootstrap=<server>"
        );
        let mut source = Self {
            host: host.into(),
            targets,
            ips: Vec::new(),
        };
        // Config parsing is synchronous and may already be inside a Tokio runtime.
        source.ips = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .spawn_scoped(scope, || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?
                        .block_on(source.lookup())
                })?
                .join()
                .map_err(|_| anyhow!("bootstrap worker panicked"))?
        })?;
        Ok((SocketAddr::new(source.ips[0], port), Some(Box::new(source))))
    }

    pub(crate) async fn lookup(&self) -> Result<Vec<IpAddr>> {
        let mut last = anyhow!("no bootstrap servers");
        for target in &self.targets {
            match tokio::time::timeout(TIMEOUT, resolve_target(&self.host, target)).await {
                Ok(Ok(ips)) => return Ok(ips),
                Ok(Err(e)) => last = e,
                Err(e) => last = e.into(),
            }
        }
        Err(last).with_context(|| format!("bootstrap DNS: failed to resolve '{}'", self.host))
    }
}

const TIMEOUT: Duration = Duration::from_secs(3);

async fn resolve_target(host: &str, target: &BootstrapTarget) -> Result<Vec<IpAddr>> {
    let a = query(host, 1, target);
    tokio::pin!(a);
    tokio::select! {
        biased;
        result = &mut a => return match result {
            Ok(ips) => Ok(ips),
            Err(_) => query(host, 28, target).await,
        },
        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
    }
    let aaaa = query(host, 28, target);
    tokio::pin!(aaaa);
    tokio::select! {
        biased;
        result = &mut a => if result.is_ok() {result} else {aaaa.await},
        result = &mut aaaa => if result.is_ok() {result} else {a.await},
    }
}

async fn query(host: &str, ty: u16, target: &BootstrapTarget) -> Result<Vec<IpAddr>> {
    let (mut wire, end) = dns::synthetic_query(host, ty)?;
    let id = std::hash::BuildHasher::hash_one(&std::collections::hash_map::RandomState::new(), host)
        as u16;
    dns::set_id(&mut wire, id)?;
    let socket = UdpSocket::bind(if target.addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    })
    .await?;
    if let Some(mark) = target.mark {
        upstream::set_so_mark(socket.as_raw_fd(), mark)?;
    }
    socket.connect(target.addr).await?;
    socket.send(&wire).await?;
    let validate = |packet: &[u8]| upstream::validate_upstream_response(packet, id, &wire[12..end]);
    let mut response = vec![0; 65535];
    loop {
        let n = socket.recv(&mut response).await?;
        if validate(&response[..n]).is_ok() {
            response.truncate(n);
            break;
        }
    }
    if dns::is_truncated(&response) {
        response =
            upstream::tcp_exchange_packet(target.addr, &wire, TIMEOUT, "bootstrap", target.mark)
                .await?;
        validate(&response)?;
        ensure!(
            !dns::is_truncated(&response),
            "truncated bootstrap TCP reply"
        );
    }
    ensure!(
        dns::rcode(&response) == 0,
        "bootstrap RCODE={}",
        dns::rcode(&response)
    );
    dns::bootstrap_ips(&response, end, ty)
}
