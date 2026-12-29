//! Linux SO_REUSEPORT sharded UDP/TCP listener sockets.
//!
//! On Linux, `serve_udp` and `serve_tcp` each bind `worker_threads` SO_REUSEPORT sockets
//! and run them in a `JoinSet`. The kernel distributes incoming packets/connections across
//! the socket group with no central bottleneck.
//!
//! UDP receive uses batched recvmmsg (`udp_recv`); sends are batched with
//! sendmmsg (`udp_send`). Cache hits and filter hits are batched into one sendmmsg call.
//! Only cache misses spawn a task for full async upstream resolution.
//! TCP connections are handled per-connection in a spawned task that calls `handle_packet`.

use crate::dns;
use crate::resolver::{
    handle_packet_slow_preparsed, try_fast_path_into, FastPathOutcome, FastPathScratch,
    ResponseArena,
};
use crate::server::{AppState, InflightPermit};
use crate::sys;
use crate::upstream::{set_raw_socket_buf_size, ClientProto};
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::JoinSet;
use tokio::time::Instant;

/// Bind `worker_threads` SO_REUSEPORT UDP sockets and race them in a `JoinSet`.
///
/// `iface` — when `Some`, each socket is additionally bound to that network
/// interface via `SO_BINDTODEVICE` so the kernel discards packets from other
/// interfaces before they reach userspace.
pub async fn serve_udp(bind: SocketAddr, iface: Option<&str>, state: Arc<AppState>) -> Result<()> {
    let (buf_size, n) = {
        let hot = state.hot.load();
        (hot.cfg.udp_buf_size, hot.cfg.worker_threads.max(1))
    };
    let mut sockets = Vec::with_capacity(n);
    for _ in 0..n {
        sockets.push(Arc::new(
            bind_udp_socket_reuse_port(bind, buf_size, iface)
                .with_context(|| format!("failed to bind UDP on {bind}"))?,
        ));
    }
    if n == 1 {
        return crate::udp_recv::serve_udp_recvmmsg(sockets.remove(0), state).await;
    }
    let mut set = JoinSet::new();
    for socket in sockets {
        let s = state.clone();
        set.spawn(crate::udp_recv::serve_udp_recvmmsg(socket, s));
    }
    match set.join_next().await {
        Some(Ok(r)) => r,
        Some(Err(e)) => Err(anyhow!("udp shard panicked: {e}")),
        None => Ok(()),
    }
}

/// Bind `worker_threads` SO_REUSEPORT TCP listeners and race them in a `JoinSet`.
///
/// `iface` — when `Some`, each listener socket is additionally bound to that
/// network interface via `SO_BINDTODEVICE`.
pub async fn serve_tcp(bind: SocketAddr, iface: Option<&str>, state: Arc<AppState>) -> Result<()> {
    let n = state.hot.load().cfg.worker_threads.max(1);
    let mut listeners = Vec::with_capacity(n);
    for _ in 0..n {
        listeners.push(Arc::new(
            bind_tcp_listener(bind, iface)
                .with_context(|| format!("failed to bind TCP on {bind}"))?,
        ));
    }
    if n == 1 {
        return serve_tcp_listener(listeners.remove(0), state).await;
    }
    let mut set = JoinSet::new();
    for listener in listeners {
        let s = state.clone();
        set.spawn(serve_tcp_listener(listener, s));
    }
    match set.join_next().await {
        Some(Ok(r)) => r,
        Some(Err(e)) => Err(anyhow!("tcp shard panicked: {e}")),
        None => Ok(()),
    }
}

/// Keep transient per-connection and resource errors local to this shard.
#[derive(Default)]
pub(crate) struct ListenerErrors {
    last_report: Option<std::time::Instant>,
}

impl ListenerErrors {
    pub(crate) async fn retry(&mut self, op: &str, err: std::io::Error) -> Result<()> {
        match err.raw_os_error() {
            Some(libc::EINTR | libc::ECONNABORTED | libc::ECONNRESET) => return Ok(()),
            Some(libc::EBADF | libc::ENOTSOCK | libc::EINVAL | libc::EFAULT) => {
                return Err(err).with_context(|| format!("{op} failed"));
            }
            _ => {}
        }
        if self
            .last_report
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(30))
        {
            eprintln!("{op} failed: {err}, retrying");
            self.last_report = Some(std::time::Instant::now());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        Ok(())
    }

    pub(crate) async fn accept(
        &mut self,
        listener: &TcpListener,
        op: &str,
    ) -> Result<(TcpStream, SocketAddr)> {
        loop {
            match listener.accept().await {
                Ok(conn) => return Ok(conn),
                Err(err) => self.retry(op, err).await?,
            }
        }
    }
}

async fn serve_tcp_listener(listener: Arc<TcpListener>, state: Arc<AppState>) -> Result<()> {
    let mut errors = ListenerErrors::default();
    loop {
        let (stream, peer) = errors.accept(&listener, "DNS TCP accept").await?;
        // Acquire a connection slot before spawning. When the limit is reached, drop
        // the stream immediately (RST) rather than leaving clients waiting.
        let conn_permit: Option<OwnedSemaphorePermit> = if let Some(sem) = &state.tcp_conn_limit {
            match sem.clone().try_acquire_owned() {
                Ok(p) => Some(p),
                Err(_) => continue, // stream dropped here → client receives RST
            }
        } else {
            None
        };
        let state = state.clone();
        tokio::spawn(async move {
            let _ = handle_tcp_conn(stream, peer, state, conn_permit).await;
        });
    }
}

async fn handle_tcp_conn(
    stream: TcpStream,
    peer: std::net::SocketAddr,
    state: Arc<AppState>,
    // Held for the lifetime of this connection; drop releases the slot.
    _conn_permit: Option<OwnedSemaphorePermit>,
) -> Result<()> {
    // Disable Nagle so the 2-byte length prefix and response body are not
    // buffered waiting to fill a segment — critical for DNS response latency.
    let _ = stream.set_nodelay(true);

    let (idle_timeout, read_timeout, pipeline) = {
        let hot = state.hot.load();
        let idle = (hot.cfg.tcp_idle_timeout_ms > 0)
            .then(|| Duration::from_millis(hot.cfg.tcp_idle_timeout_ms));
        let read = (hot.cfg.tcp_read_timeout_ms > 0)
            .then(|| Duration::from_millis(hot.cfg.tcp_read_timeout_ms));
        // Backpressure one client before it can consume the whole resolver.
        (idle, read, (hot.cfg.max_inflight / 4).clamp(1, 32))
    };

    let (mut reader, mut writer) = stream.into_split();
    let mut jobs = JoinSet::<Option<(Bytes, Instant)>>::new();
    // Fast-path response arena (see `resolver::try_fast_path_into`) plus
    // reusable body/framing buffers. The arena chunk is deliberately smaller
    // than the UDP shards' — it is held per connection, and `tcp_max_connections`
    // of them can be alive at once.
    const TCP_ARENA_CHUNK: usize = 8 * 1024;
    let mut resp_buf = ResponseArena::new(TCP_ARENA_CHUNK);
    let mut packet_buf = vec![0u8; 512]; // grown on demand, never shrunk
    let mut framing_buf = Vec::<u8>::with_capacity(514); // 2-byte length prefix + response body

    loop {
        // Pin the read across completions: dropping a partial read_exact would
        // lose the frame boundary. Only this task writes to the client.
        let len = {
            let frame = read_frame(&mut reader, &mut packet_buf, idle_timeout, read_timeout);
            tokio::pin!(frame);
            loop {
                tokio::select! {
                    biased;
                    Some(result) = jobs.join_next(), if !jobs.is_empty() => {
                        if let Some((resp, ready)) = result? {
                            write_tcp_response(&mut writer, &resp, &mut framing_buf, read_timeout, ready).await?;
                        }
                    }
                    result = &mut frame, if jobs.len() < pipeline => break result?,
                }
            }
        };
        let Some(len) = len else {
            // A client may half-close its write side after pipelining queries.
            while let Some(result) = jobs.join_next().await {
                if let Some((resp, ready)) = result? {
                    write_tcp_response(&mut writer, &resp, &mut framing_buf, read_timeout, ready)
                        .await?;
                }
            }
            return Ok(());
        };
        if len == 0 {
            continue;
        }
        let pkt = &packet_buf[..len];

        // Try the synchronous fast path (cache hit) before the full async resolver.
        // On a warm cache this avoids any heap allocation or task spawn.
        let outcome = try_fast_path_into(
            pkt,
            peer,
            ClientProto::Tcp,
            &state,
            &state.hot.load(),
            FastPathScratch {
                arena: &mut resp_buf,
                now: crate::cache::cache_now(),
                log_batch: None,
            },
        );
        match outcome {
            FastPathOutcome::Response { resp } => {
                write_tcp_response(
                    &mut writer,
                    &resp,
                    &mut framing_buf,
                    read_timeout,
                    Instant::now(),
                )
                .await?;
            }
            FastPathOutcome::Drop => {}
            FastPathOutcome::Miss { info, probe, .. } => {
                // Acquire the inflight semaphore before spawning so a pipelining
                // client cannot spawn unbounded tasks when upstream is saturated.
                let permit = match InflightPermit::try_acquire(&state) {
                    Some(p) => Some(p),
                    None => {
                        let queue_ms = state.hot.load().cfg.inflight_queue_ms;
                        if queue_ms > 0 {
                            state
                                .querylog
                                .counters
                                .inflight_queued
                                .fetch_add(1, Ordering::Relaxed);
                            let wait = Duration::from_millis(queue_ms);
                            tokio::time::timeout(wait, InflightPermit::acquire(&state))
                                .await
                                .ok()
                                .flatten()
                        } else {
                            None
                        }
                    }
                };
                let Some(permit) = permit else {
                    state
                        .querylog
                        .counters
                        .inflight_drops
                        .fetch_add(1, Ordering::Relaxed);
                    if let Ok(servfail) = dns::servfail_reply(pkt, info.question_end) {
                        write_tcp_response(
                            &mut writer,
                            &servfail,
                            &mut framing_buf,
                            read_timeout,
                            Instant::now(),
                        )
                        .await?;
                    }
                    continue;
                };

                // Spawn a concurrent task so the read loop continues immediately
                // rather than blocking until upstream resolution completes.
                let packet = Bytes::copy_from_slice(pkt);
                jobs.spawn(async move {
                    let resp = handle_packet_slow_preparsed(
                        packet,
                        peer,
                        ClientProto::Tcp,
                        info,
                        probe,
                        &permit,
                    )
                    .await
                    .ok()??;
                    Some((resp, Instant::now()))
                });
            }
        }
    }
}

async fn read_frame(
    reader: &mut tokio::net::tcp::OwnedReadHalf,
    buf: &mut Vec<u8>,
    idle: Option<Duration>,
    body: Option<Duration>,
) -> std::io::Result<Option<usize>> {
    async fn read(
        reader: &mut tokio::net::tcp::OwnedReadHalf,
        buf: &mut [u8],
        limit: Option<Duration>,
    ) -> std::io::Result<usize> {
        let read = reader.read_exact(buf);
        match limit {
            Some(t) => tokio::time::timeout(t, read).await?,
            None => read.await,
        }
    }
    let mut header = [0; 2];
    match read(reader, &mut header, idle).await {
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        result => {
            result?;
        }
    }
    let len = u16::from_be_bytes(header) as usize;
    if buf.len() < len {
        buf.resize(len, 0);
    }
    read(reader, &mut buf[..len], body).await?;
    Ok(Some(len))
}

async fn write_tcp_response<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    resp: &[u8],
    framing_buf: &mut Vec<u8>,
    write_timeout: Option<Duration>,
    ready: Instant,
) -> Result<()> {
    let len = u16::try_from(resp.len()).map_err(|_| anyhow!("dns response too large for tcp"))?;
    // Combine the 2-byte length prefix and response body into one write_all so
    // the kernel sees a single writev — halves the syscall count per response.
    // No flush needed: TcpStream has no userspace write buffer, and TCP_NODELAY
    // ensures the kernel sends immediately without waiting to fill a segment.
    framing_buf.clear();
    framing_buf.extend_from_slice(&len.to_be_bytes());
    framing_buf.extend_from_slice(resp);
    match write_timeout {
        None => writer.write_all(framing_buf).await?,
        Some(t) => {
            let deadline = ready + t;
            if Instant::now() >= deadline {
                return Err(anyhow!("tcp response expired in queue"));
            }
            tokio::time::timeout_at(deadline, writer.write_all(framing_buf)).await??;
        }
    }
    Ok(())
}

fn bind_udp_socket_reuse_port(
    addr: SocketAddr,
    buf_size: usize,
    iface: Option<&str>,
) -> Result<UdpSocket> {
    let fd = create_reuse_port_socket(addr, libc::SOCK_DGRAM, iface)?;
    if addr.ip().is_unspecified() {
        let (level, option) = if addr.is_ipv4() {
            (libc::IPPROTO_IP, libc::IP_PKTINFO)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
        };
        sys::set_socket_i32(fd.as_raw_fd(), level, option, 1).context("enable UDP packet info")?;
    }
    sys::bind_inet(fd.as_raw_fd(), addr).context("failed to bind reuse-port socket")?;
    set_raw_socket_buf_size(fd.as_raw_fd(), buf_size);
    let socket = std::net::UdpSocket::from(fd);
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket).map_err(Into::into)
}

/// Bind a TCP listener with deterministic IPv6 behaviour (IPV6_V6ONLY set) and
/// `SO_REUSEPORT` set, so `serve_tcp`'s per-shard listeners (and the API
/// HTTP API's single listener) can all bind the same address concurrently.
/// `iface` is applied via SO_BINDTODEVICE when set.
pub fn bind_tcp_listener(addr: SocketAddr, iface: Option<&str>) -> Result<TcpListener> {
    let fd = create_reuse_port_socket(addr, libc::SOCK_STREAM, iface)?;
    sys::bind_inet(fd.as_raw_fd(), addr).context("failed to bind reuse-port socket")?;
    let backlog = 1024;
    sys::listen(fd.as_raw_fd(), backlog).context("failed to listen on reuse-port tcp socket")?;
    let listener = std::net::TcpListener::from(fd);
    listener.set_nonblocking(true)?;
    TcpListener::from_std(listener).map_err(Into::into)
}

fn create_reuse_port_socket(
    addr: SocketAddr,
    ty: libc::c_int,
    iface: Option<&str>,
) -> Result<OwnedFd> {
    let domain = if addr.is_ipv6() {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    let fd = sys::socket(domain, ty, 0).context("failed to create socket")?;
    let yes: libc::c_int = 1;
    for (name, opt) in [
        ("SO_REUSEADDR", libc::SO_REUSEADDR),
        ("SO_REUSEPORT", libc::SO_REUSEPORT),
    ] {
        sys::set_socket_i32(fd.as_raw_fd(), libc::SOL_SOCKET, opt, yes)
            .with_context(|| format!("failed to set {name}"))?;
    }
    // IP_FREEBIND: allow binding to an address not yet configured on any interface.
    // On a router, pathdns can start before the LAN/WAN address is up (DHCP, PPPoE,
    // boot ordering) and still bind its listen address. Best-effort — the kernel
    // option value is shared by v4 and v6 sockets.
    let _ = sys::set_socket_i32(fd.as_raw_fd(), libc::IPPROTO_IP, libc::IP_FREEBIND, yes);
    // Explicit IPV6_V6ONLY so behaviour does not depend on the system-wide
    // net.ipv6.bindv6only sysctl: a v6 bind serves v6 only, and dual-stack is
    // configured deliberately with `"bind": ["0.0.0.0:53", "[::]:53"]`.
    // This also avoids an unpredictable v4-traffic split between a 0.0.0.0
    // REUSEPORT group and a dual-stack [::] socket on the same port.
    if addr.is_ipv6() {
        sys::set_socket_i32(fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, yes)
            .context("failed to set IPV6_V6ONLY")?;
    }
    if let Some(name) = iface {
        set_bindtodevice(fd.as_raw_fd(), name).with_context(|| {
            format!("failed to bind socket to interface {name:?} (requires root or CAP_NET_RAW)")
        })?;
    }
    Ok(fd)
}

/// Apply `SO_BINDTODEVICE` to restrict the socket to a specific network interface.
/// Requires `CAP_NET_RAW` or root privileges.
fn set_bindtodevice(fd: libc::c_int, iface: &str) -> std::io::Result<()> {
    let name = sys::interface_cstring(iface)?;
    sys::set_socket_option_bytes(
        fd,
        libc::SOL_SOCKET,
        libc::SO_BINDTODEVICE,
        name.as_bytes_with_nul(),
    )
}

/// Enumerate all network interface names present on this host.
/// Used to resolve `InterfaceFilter::Except` at startup.
pub fn list_interface_names() -> std::io::Result<Vec<String>> {
    sys::interface_names()
}
