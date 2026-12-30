use super::inflight::InflightRegistry;
use super::{prepare_query, tcp_exchange_packet, UpstreamRequest};
use crate::dns;
use crate::sys;
use anyhow::{anyhow, Context, Result};
use arc_swap::ArcSwap;
use bytes::Bytes;
use std::net::SocketAddr;
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::Interest;
use tokio::net::UdpSocket;

const CLOSED: u64 = u64::MAX;
const MAX_DNS_MESSAGE: usize = u16::MAX as usize;

/// Datagrams drained per `recvmmsg` syscall on each upstream socket. Larger batches
/// amortise the syscall over more responses under load; 16 keeps per-socket buffer
/// reservation modest (slots are lazily committed, so unused capacity costs nothing).
const RECV_BATCH: usize = 16;

/// Consecutive query timeouts (see `HealthStats::consecutive_failures` in
/// `upstream/mod.rs`) before a UDP upstream's socket pool is recreated.
pub(super) const STALE_SOCKET_REFRESH_THRESHOLD: u32 = 6;

/// Minimum time between socket-pool refresh attempts, so a genuinely-dead
/// upstream doesn't churn sockets on every single failing query.
const REFRESH_COOLDOWN_MS: u64 = 30_000;

pub(super) struct UdpUpstream {
    pub(super) name: String,
    remote: SocketAddr,
    /// Swappable so a stale/blackholed route can be recovered by recreating the
    /// socket (see `trigger_refresh`) without changing the upstream's identity.
    sockets: Vec<ArcSwap<UdpSocket>>,
    timeout: Duration,
    inflight: InflightRegistry,
    /// fwmark reused for the TC-bit TCP fallback so it routes like the UDP socket.
    mark: Option<u32>,
    buf_size: usize,
    /// Per-socket generation, bumped only once that specific socket's replacement
    /// has actually succeeded — so a failed refresh attempt for one socket never
    /// orphans another (still-good) socket's recv loop.
    generations: Vec<AtomicU64>,
    /// Fired after a refresh so a recv loop blocked on a since-replaced socket
    /// (which may otherwise never see an error — see `trigger_refresh`) wakes
    /// immediately instead of leaking its task and file descriptor.
    refreshed: tokio::sync::Notify,
    refresh_guard: super::RefreshGuard,
}

impl UdpUpstream {
    /// Create a pool of `pool_size` sockets, spawn one recv loop per socket.
    pub(super) async fn create(
        common: super::UpstreamCommonConfig,
        pool_size: usize,
        buf_size: usize,
    ) -> Result<Arc<Self>> {
        let super::UpstreamCommonConfig {
            name,
            remote,
            timeout,
            mark,
        } = common;
        let mut sockets = Vec::with_capacity(pool_size);
        for _ in 0..pool_size {
            let socket = open_socket(remote, buf_size, mark, &name).await?;
            sockets.push(ArcSwap::new(socket));
        }
        let generations = (0..pool_size).map(|_| AtomicU64::new(0)).collect();
        let upstream = Arc::new(Self {
            name,
            remote,
            sockets,
            timeout,
            inflight: InflightRegistry::new(),
            mark,
            buf_size,
            generations,
            refreshed: tokio::sync::Notify::new(),
            refresh_guard: super::RefreshGuard::default(),
        });
        for i in 0..pool_size {
            upstream.spawn_recv_supervisor(i, 0);
        }
        Ok(upstream)
    }

    pub(super) async fn exchange(&self, req: UpstreamRequest) -> Result<Bytes> {
        let end = 12 + req.question.len();
        let (upstream_id, rx, mut guard) =
            self.inflight
                .register(&self.name, req.client_id, req.question)?;
        let idx = guard.socket_index(self.sockets.len());
        let socket = &self.sockets[idx];
        if !self.try_send_query(&socket.load(), &req.packet, upstream_id)? {
            // Slow path for backpressure or a pending socket error.
            let wire = prepare_query(&req.packet, upstream_id)?;
            let socket = socket.load_full();
            if let Err(e) = socket.send(&wire).await {
                if !is_icmp_unreachable(&e) {
                    return Err(e.into());
                }

                socket.send(&wire).await?;
            }
        }

        let resp = rx.await.map_err(|_| {
            super::TransientUpstreamError(format!("upstream {} response channel closed", self.name))
        })?;
        guard.delivered();
        if !dns::is_truncated(&resp) {
            return Ok(resp);
        }

        // Rebuild only on TC instead of retaining a second packet for every query.
        let wire = prepare_query(&req.packet, upstream_id)?;
        let mut tcp_resp = Box::pin(tcp_exchange_packet(
            self.remote,
            &wire,
            self.timeout,
            &self.name,
            self.mark,
        ))
        .await?;
        super::validate_upstream_response(&tcp_resp, upstream_id, &req.packet[12..end])
            .map_err(|e| anyhow!("upstream {}: TCP fallback {e}", self.name))?;
        dns::set_id(&mut tcp_resp, req.client_id)?;
        Ok(Bytes::from(tcp_resp))
    }

    /// Keep scratch space out of the async frame. Unmodified queries up to
    /// 512 bytes only need their wire ID patched, with no heap allocation.
    fn try_send_query(&self, socket: &UdpSocket, query: &[u8], id: u16) -> Result<bool> {
        let mut scratch = [0u8; 512];
        let mut owned;
        let wire = if query.len() <= scratch.len() {
            let bytes = &mut scratch[..query.len()];
            bytes.copy_from_slice(query);
            bytes
        } else {
            owned = query.to_vec();
            &mut owned[..]
        };
        dns::set_id(wire, id)?;
        match socket.try_send(wire) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            // A pending error can belong to a previous datagram. Retry the unsent query.
            Err(e) if is_icmp_unreachable(&e) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Recreate every socket in the pool (fresh bind + `SO_MARK` + connect), so a
    /// route that changed underneath an already-`connect()`ed socket (e.g. a
    /// policy-routed/VPN path re-established with a new gateway) is picked up
    /// fresh. UDP gives no protocol-level signal for this — unlike TCP, a
    /// half-broken or blackholed path may never surface as a socket error, so the
    /// only available signal is sustained query timeouts (see caller in
    /// `upstream/mod.rs`). Rate-limited and reentrancy-guarded so a persistently
    /// dead upstream doesn't churn sockets on every failing query.
    pub(super) fn trigger_refresh(self: &Arc<Self>) {
        if self.generations[0].load(Ordering::Acquire) == CLOSED {
            return;
        }
        let this = self.clone();
        self.refresh_guard.spawn(REFRESH_COOLDOWN_MS, async move {
            this.do_refresh().await;
        });
    }

    async fn do_refresh(self: &Arc<Self>) {
        for i in 0..self.sockets.len() {
            match open_socket(self.remote, self.buf_size, self.mark, &self.name).await {
                Ok(socket) => {
                    let generation = &self.generations[i];
                    let old = generation.load(Ordering::Acquire);
                    if old == CLOSED
                        || generation
                            .compare_exchange(old, old + 1, Ordering::AcqRel, Ordering::Acquire)
                            .is_err()
                    {
                        return;
                    }
                    self.sockets[i].store(socket);
                    let new_gen = old + 1;
                    self.spawn_recv_supervisor(i, new_gen);
                }
                Err(e) => {
                    eprintln!(
                        "upstream name={} event=refresh_socket_failed idx={i} error={e:#}",
                        self.name
                    );
                }
            }
        }
        // Wake any old-generation recv loop still blocked on a replaced socket.
        self.refreshed.notify_waiters();
    }

    /// CLOSED cannot be incremented, even by a refresh already opening a socket.
    pub(super) fn shutdown(&self) {
        for gen in &self.generations {
            gen.store(CLOSED, Ordering::Release);
        }
        self.refreshed.notify_waiters();
    }

    /// Spawn the supervised recv loop for one socket slot at generation `my_gen`,
    /// restarting it with exponential backoff on a genuine (non-stale) error.
    fn spawn_recv_supervisor(self: &Arc<Self>, socket_idx: usize, my_gen: u64) {
        let u = self.clone();
        tokio::spawn(async move {
            let mut delay_ms = 50u64;
            while let Err(err) = u.recv_loop(socket_idx, my_gen).await {
                eprintln!(
                    "upstream name={} event=recv_loop_exit error={err:#} restarting_in={delay_ms}ms",
                    u.name
                );
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                delay_ms = (delay_ms * 2).min(5_000);
            }
        });
    }

    async fn recv_loop(&self, socket_idx: usize, my_gen: u64) -> Result<()> {
        let mut batch = sys::RecvMmsgBatch::new(RECV_BATCH, MAX_DNS_MESSAGE);
        // Subscribe once per generation. A partial refresh can wake a still-valid slot.
        loop {
            let refreshed = self.refreshed.notified();
            tokio::pin!(refreshed);
            refreshed.as_mut().enable();
            if self.generations[socket_idx].load(Ordering::Acquire) != my_gen {
                return Ok(());
            }
            let socket = self.sockets[socket_idx].load_full();
            tokio::select! {
                biased;
                _ = &mut refreshed => continue,
                // Linux may signal only EPOLLERR without readable data.
                result = self.receive_errors(&socket) => return result,
                result = self.drain_socket(&socket, &mut batch) => return result,
            }
        }
    }

    async fn receive_errors(&self, socket: &UdpSocket) -> Result<()> {
        loop {
            socket
                .async_io(Interest::ERROR, || {
                    let mut data = [0u8; 2048];
                    if let Some(n) =
                        sys::recv_error_queue(socket.as_raw_fd(), &mut data, self.remote)?
                    {
                        self.inflight.unreachable(
                            &data[..n],
                            |i| std::ptr::eq(socket, &**self.sockets[i].load()),
                            self.sockets.len(),
                        );
                    }
                    Ok(())
                })
                .await?;
        }
    }

    async fn drain_socket(&self, socket: &UdpSocket, batch: &mut sys::RecvMmsgBatch) -> Result<()> {
        let fd = socket.as_raw_fd();
        let mut replies = crate::udp_recv::DatagramArena::default();
        let mut ready = 0;
        loop {
            let received = socket.async_io(Interest::READABLE, || batch.recv(fd)).await;
            let received = match received {
                Ok(n) => n,
                Err(e) if is_icmp_unreachable(&e) => {
                    tokio::task::yield_now().await;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            for i in 0..received {
                if let Some(packet) = batch.message(i) {
                    self.inflight.complete(packet, |p| replies.copy(p));
                }
            }
            // Several short reads can also keep the socket continuously ready.
            ready += received;
            if ready >= 2 * RECV_BATCH {
                ready = 0;
                tokio::task::yield_now().await;
            }
        }
    }
}

/// Bind, mark, and connect one UDP socket to `remote`. Shared by initial pool
/// creation and `UdpUpstream::do_refresh`.
async fn open_socket(
    remote: SocketAddr,
    buf_size: usize,
    mark: Option<u32>,
    name: &str,
) -> Result<Arc<UdpSocket>> {
    let bind = if remote.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind)
        .await
        .with_context(|| format!("upstream {name} udp bind failed: {bind}"))?;
    // SO_MARK before connect so every datagram on this socket carries the fwmark.
    if let Some(m) = mark {
        super::set_so_mark(socket.as_raw_fd(), m).with_context(|| format!("upstream {name}"))?;
    }
    // IP_RECVERR: deliver ICMP errors (e.g. port/host unreachable for a dead
    // upstream) to the socket error queue with full classification, so the
    // recv loop can drain and survive them instead of being torn down.
    set_recverr(socket.as_raw_fd(), remote.is_ipv6());
    socket
        .connect(remote)
        .await
        .with_context(|| format!("upstream {name} udp connect failed: {remote}"))?;
    super::set_socket_buf_size(&socket, buf_size);
    Ok(Arc::new(socket))
}

/// Enable `IP_RECVERR` (or `IPV6_RECVERR`) so ICMP errors are queued with full
/// `sock_extended_err` classification rather than only surfacing as a bare errno.
/// Best-effort.
fn set_recverr(fd: libc::c_int, is_ipv6: bool) {
    let (level, opt) = if is_ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_RECVERR)
    } else {
        (libc::IPPROTO_IP, libc::IP_RECVERR)
    };
    let on: libc::c_int = 1;
    let _ = sys::set_socket_i32(fd, level, opt, on);
}

/// Errno values a connected UDP socket reports when the kernel received an ICMP
/// unreachable for the upstream — destination problems that must not kill the recv loop.
fn is_icmp_unreachable(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ECONNREFUSED) | Some(libc::EHOSTUNREACH) | Some(libc::ENETUNREACH)
    )
}
