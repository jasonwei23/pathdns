//! Upstream DNS transport: UDP socket pool, TCP/TLS mux, and EWMA+inflight selection.
//!
//! # UDP
//! Each UDP upstream owns a pool of N bound sockets (`runtime.upstream-udp-sockets`,
//! default `max(worker-threads, 32)`).
//! Sends are distributed round-robin across the pool; each socket has its own recv loop.
//! All sockets share one in-flight registry and one ID counter so IDs are unique
//! per pool, preventing aliasing in the shared table.
//!
//! # TCP / DoT (TLS)
//! `TcpMux` maintains a single long-lived connection per upstream node and multiplexes all
//! concurrent queries over it by DNS ID. Each connection owns its pending requests and
//! runs both halves in one driver task. `TCP_NODELAY` is always enabled.
//! DoT (DNS-over-TLS, RFC 7858) reuses the same mux path with a `tokio-rustls` stream.
//!
//! # Node selection
//! `UpstreamPool::exchange` scores each node as EWMA RTT × (1 + active_inflight) and
//! picks pseudo-randomly among all nodes within a band of the best score
//! (Unbound-style RTT banding): near-equal nodes share load, keeping their RTT
//! estimates fresh and providing warm failover targets.  Failover is driven purely
//! by the RTT estimate: a failure doubles it (Unbound-style backoff) so banding
//! steers traffic away after the first error, while `probe_interval` periodically
//! re-routes one query to the least-recently-selected node so a recovered upstream
//! is re-measured and rejoins.  The first success after failures adopts the fresh
//! RTT sample directly for fast recovery.
//!
//! # Truncated UDP responses
//! A UDP response with TC=1 triggers an automatic one-shot TCP retry.

#[cfg(feature = "doh")]
mod doh;
mod inflight;
#[cfg(any(feature = "doq", feature = "h3"))]
mod quic;
mod tcp_mux;
mod udp;

use crate::config::{EcsMode, UpstreamConfig, UpstreamEndpoint, UpstreamProto};
use crate::dns;
use crate::sys;
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
#[cfg(feature = "doh")]
use doh::DoHUpstream;
#[cfg(feature = "doq")]
use quic::DoQUpstream;
#[cfg(feature = "h3")]
use quic::H3Upstream;
#[cfg(feature = "dot")]
use rustls::pki_types::ServerName;
use smallvec::SmallVec;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tcp_mux::{MuxConnector, TcpMux};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use udp::UdpUpstream;

/// Additive band floor in microseconds so sub-millisecond scores are treated as equal.
const SELECT_BAND_FLOOR_US: u64 = 2_000;
/// RTT estimate applied on failure when the node has no RTT data yet.
const FAILURE_RTT_FLOOR_US: u64 = 50_000;
/// Upper bound for the failure-inflated RTT estimate (10 s).
const FAILURE_RTT_CAP_US: u64 = 10_000_000;
/// Score multiplier applied to a node when active_inflight ≥ its AIMD concurrency window.
/// Deprioritises congestion-signalled nodes in banded selection without blocking them
/// outright (the hard semaphore cap enforced by InflightRegistry handles that).
const CONGESTION_SCORE_FACTOR: u64 = 4;
/// Force-probe the least-recently-selected eligible node every N upstream selections.
const PROBE_INTERVAL: u64 = 100;
/// Banded selection factor: nodes within this multiple of the best score share traffic.
const SELECT_BAND_FACTOR: u64 = 2;
/// Multiplier applied to a healthy primary's own EWMA RTT to derive its hedge-trigger
/// delay, so the hedge fires relative to how fast *this* upstream normally answers
/// instead of one fixed delay shared by every node — a fast node hides its tail
/// latency sooner, a naturally slower-but-healthy node isn't hedged against
/// prematurely. Picked so the hedge is a "safely late" event well past a healthy
/// node's typical RTT, not a coin-flip race against its own normal response time.
const HEDGE_RTT_MULTIPLIER: u64 = 3;
/// Floor on the RTT-derived hedge delay, so a very fast (or just-reset, near-zero)
/// RTT estimate can't make the hedge fire near-instantly and turn every query into
/// a de-facto broadcast to every upstream.
const HEDGE_MIN_DELAY: Duration = Duration::from_millis(2);

/// Upper score bound for banded selection.  Nodes scoring at or below this limit
/// are considered interchangeable with the best node: `best × factor`,
/// with an additive floor so microsecond-scale scores (LAN resolvers, untested
/// nodes) are all treated as equal rather than split by measurement noise.
fn band_limit(best: u64, factor: u64, floor: u64) -> u64 {
    best.saturating_mul(factor).max(best.saturating_add(floor))
}

pub(super) fn now_ms() -> u64 {
    // Use a process-start Instant as epoch so TCP reconnect backoff is immune to NTP jumps.
    // On OpenWrt (CLOCK_MONOTONIC resets on reboot), this is always monotonic within a
    // single process run, which is all we need.
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// The deadline doubles as an exclusive lease while a refresh is running.
#[derive(Debug, Default)]
struct RefreshGuard(Arc<AtomicU64>);

struct RefreshLease {
    deadline: Arc<AtomicU64>,
    next: u64,
}

impl Drop for RefreshLease {
    fn drop(&mut self) {
        self.deadline.store(self.next, Ordering::Release);
    }
}

impl RefreshGuard {
    fn spawn(
        &self,
        cooldown_ms: u64,
        work: impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        let now = now_ms();
        let previous = self.0.load(Ordering::Acquire);
        if now < previous
            || self
                .0
                .compare_exchange(previous, u64::MAX, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        // Capture the lease before spawning so cancellation before the first
        // poll also restores the cooldown measured from the start.
        let lease = RefreshLease {
            deadline: self.0.clone(),
            next: now.saturating_add(cooldown_ms),
        };
        tokio::spawn(async move {
            let _lease = lease;
            work.await;
        });
    }
}

/// Shared connection-cache mechanics for the persistent-connection upstream
/// transports (DoQ/H3's `quinn::Connection`, DoH's `h2::client::SendRequest`),
/// which each independently hand-rolled the same `Mutex<Option<C>>`
/// get-or-connect + evict-if-unhealthy shape around a different health check
/// (quinn's `close_reason()` is a synchronous predicate; h2's `ready()` is an
/// async probe that consumes its receiver, so its `is_healthy` closure clones
/// internally) — `is_healthy` abstracts over that difference.
///
/// Both [`Self::get_or_connect`] and [`Self::evict_if_unhealthy`] hold their
/// lock continuously across the health check, including through the `.await`.
/// That's deliberate, not incidental: dropping and re-acquiring the lock
/// between checking and clearing would open a window where a concurrent
/// `get_or_connect` installs a fresh, healthy connection that this stale
/// check then evicts anyway (the exact TOCTOU shape fixed elsewhere in this
/// module's siblings — see `tcp_mux.rs::disconnect`). Holding the lock across
/// the health check is what makes that race structurally impossible here:
/// every caller goes through this same choke point, so there's no way to
/// call it in a way that reopens the window.
#[cfg(any(feature = "doh", feature = "doq", feature = "h3"))]
pub(super) const STALE_CONN_REFRESH_COOLDOWN_MS: u64 = 30_000;

#[cfg(any(feature = "doh", feature = "doq", feature = "h3"))]
struct ConnSlotInner<C> {
    next_gen: u64,
    current: Option<(u64, C)>,
}

#[cfg(any(feature = "doh", feature = "doq", feature = "h3"))]
pub(super) struct ConnSlot<C> {
    current_gen: AtomicU64,
    inner: tokio::sync::Mutex<ConnSlotInner<C>>,
}

#[cfg(any(feature = "doh", feature = "doq", feature = "h3"))]
impl<C: Clone> ConnSlot<C> {
    pub(super) fn new() -> Self {
        Self {
            current_gen: AtomicU64::new(0),
            inner: tokio::sync::Mutex::new(ConnSlotInner {
                next_gen: 1,
                current: None,
            }),
        }
    }

    /// Generation of the currently installed connection, or 0 if empty.
    pub(super) fn current_gen(&self) -> u64 {
        self.current_gen.load(Ordering::Acquire)
    }

    /// Return the existing connection if `is_healthy` accepts it, otherwise
    /// await `connect` to establish a fresh one and store it.
    pub(super) async fn get_or_connect<H, HFut>(
        &self,
        is_healthy: H,
        connect: impl std::future::Future<Output = Result<C>>,
    ) -> Result<C>
    where
        H: FnOnce(&C) -> HFut,
        HFut: std::future::Future<Output = bool>,
    {
        let mut guard = self.inner.lock().await;
        if let Some((_, c)) = guard.current.as_ref() {
            if is_healthy(c).await {
                return Ok(c.clone());
            }
        }
        let c = connect.await?;
        let gen = guard.next_gen;
        guard.next_gen = gen.wrapping_add(1).max(1);
        guard.current = Some((gen, c.clone()));
        self.current_gen.store(gen, Ordering::Release);
        Ok(c)
    }

    /// Clear the stored connection if `is_healthy` rejects it. A no-op if the
    /// slot is already empty.
    pub(super) async fn evict_if_unhealthy<H, HFut>(&self, is_healthy: H)
    where
        H: FnOnce(&C) -> HFut,
        HFut: std::future::Future<Output = bool>,
    {
        let mut guard = self.inner.lock().await;
        if let Some((_, c)) = guard.current.as_ref() {
            if !is_healthy(c).await {
                guard.current = None;
                self.current_gen.store(0, Ordering::Release);
            }
        }
    }

    /// Remove and return the stored connection only if its generation still
    /// matches `expected_gen`, so a delayed force-reconnect never evicts a
    /// freshly established replacement connection.
    pub(super) async fn take_if_gen(&self, expected_gen: u64) -> Option<C> {
        let mut guard = self.inner.lock().await;
        if guard
            .current
            .as_ref()
            .is_some_and(|(gen, _)| *gen == expected_gen)
        {
            self.current_gen.store(0, Ordering::Release);
            guard.current.take().map(|(_, c)| c)
        } else {
            None
        }
    }
}

/// Seed the upstream query-ID counter from the current time.
/// XORs whole seconds with sub-second nanoseconds so the seed is different on
/// every process start even when two restarts happen within the same second.
pub(super) fn random_id_seed() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.as_secs() as u32) ^ d.subsec_nanos())
        .unwrap_or(0xdeadbeef)
}

/// Map a sequential counter value to a pseudo-random 16-bit DNS query ID.
///
/// Uses a finalizer mix (Murmur3-style) so that consecutive counter values
/// produce outputs that are uniformly scattered across [1, 65535]. An attacker
/// who observes one upstream query ID cannot predict future IDs without knowing
/// the seed.  Avoids 0 because DNS reserves query ID 0 for no practical purpose
/// and several implementations reject it.
#[inline]
pub(super) fn mix16(x: u32) -> u16 {
    let x = x.wrapping_mul(0x45d9f3b);
    let x = x ^ (x >> 16);
    let id = x as u16;
    if id == 0 {
        1
    } else {
        id
    }
}

/// Error returned by [`UpstreamNode::exchange`] when the per-upstream
/// inflight cap is saturated. A distinct type (rather than a bare `anyhow!`)
/// so the resolver can count cap saturation separately from other upstream
/// failures via `err.chain()`. Surfaces to the client as SERVFAIL.
#[derive(Debug)]
pub(crate) struct InflightCapReached;

impl std::fmt::Display for InflightCapReached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("inflight cap reached")
    }
}

impl std::error::Error for InflightCapReached {}

/// Marker error for transient upstream transport failures that do not carry a
/// raw `std::io::Error` (e.g. mux connection lost mid-flight). Used by `serve-stale-reset`.
#[derive(Debug)]
pub(super) struct TransientUpstreamError(pub(super) String);

impl std::fmt::Display for TransientUpstreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TransientUpstreamError {}

fn is_transient_io_error(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        err.kind(),
        ErrorKind::TimedOut
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::NotConnected
            | ErrorKind::BrokenPipe
            | ErrorKind::UnexpectedEof
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkDown
            | ErrorKind::AddrNotAvailable
    )
}

#[cfg(feature = "doq")]
fn is_transient_quic_conn_error(err: &quinn::ConnectionError) -> bool {
    matches!(
        err,
        quinn::ConnectionError::TimedOut
            | quinn::ConnectionError::Reset
            | quinn::ConnectionError::LocallyClosed
    )
}

/// Whitelist of upstream errors eligible to extend `serve-stale-reset` grace.
/// Local overload (`InflightCapReached`), nftset/filter failures, TLS cert
/// failures, HTTP auth/status errors, malformed responses, ECS validation
/// errors, and unknown errors return `false` by default.
pub(crate) fn is_transient_refresh_error(err: &anyhow::Error) -> bool {
    if err
        .chain()
        .any(|e| e.is::<InflightCapReached>() || e.is::<dns::EcsValidationError>())
    {
        return false;
    }
    err.chain().any(|e| {
        if e.is::<tokio::time::error::Elapsed>() || e.is::<TransientUpstreamError>() {
            return true;
        }
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            return is_transient_io_error(io);
        }
        #[cfg(feature = "doh")]
        if let Some(h2_err) = e.downcast_ref::<h2::Error>() {
            return h2_err.is_go_away()
                || h2_err.is_reset()
                || h2_err.get_io().is_some_and(is_transient_io_error);
        }
        #[cfg(feature = "doq")]
        if let Some(conn_err) = e.downcast_ref::<quinn::ConnectionError>() {
            return is_transient_quic_conn_error(conn_err);
        }
        #[cfg(feature = "doq")]
        if let Some(quinn::ReadExactError::ReadError(quinn::ReadError::ConnectionLost(c))) =
            e.downcast_ref::<quinn::ReadExactError>()
        {
            return is_transient_quic_conn_error(c);
        }
        #[cfg(feature = "doq")]
        if let Some(quinn::WriteError::ConnectionLost(c)) = e.downcast_ref::<quinn::WriteError>() {
            return is_transient_quic_conn_error(c);
        }
        false
    })
}

// -- Health tracking ----------------------------------------------------------

/// Per-upstream health state.  All fields are atomic so the hot path reads them lock-free.
///
/// Failover is driven entirely by the EWMA RTT estimate: a failure inflates it
/// (Unbound-style backoff), which—combined with banded selection—steers traffic away
/// from a failing node, while `probe_interval` periodically re-measures it for recovery.
struct HealthStats {
    /// Exponential moving average RTT in microseconds (alpha = 0.25). 0 = no data yet.
    ewma_rtt_us: AtomicU64,
    consecutive_failures: AtomicU32,
    /// AIMD dynamic concurrency window (soft limit on active_inflight).
    /// Starts at max_inflight; +1 on success, /2 on timeout; bounded [1, max_inflight].
    /// Nodes with active_inflight ≥ window are scored higher (deprioritised) by
    /// CONGESTION_SCORE_FACTOR. The hard semaphore in InflightRegistry is unchanged.
    concurrency_window: AtomicU64,
    /// Configured hard cap (upstream-max-inflight). 0 = unlimited (AIMD disabled).
    max_inflight: u64,
}

impl HealthStats {
    fn new(max_inflight: u64) -> Self {
        let window = if max_inflight > 0 {
            max_inflight
        } else {
            u64::MAX
        };
        Self {
            ewma_rtt_us: AtomicU64::new(0),
            consecutive_failures: AtomicU32::new(0),
            concurrency_window: AtomicU64::new(window),
            max_inflight,
        }
    }

    fn record_success(&self, rtt_us: u64) {
        let old = self.ewma_rtt_us.load(Ordering::Relaxed);
        let had_failures = self.consecutive_failures.load(Ordering::Relaxed) != 0;
        let new_ewma = if old == 0 || had_failures {
            // First sample, or first success after failures: adopt the fresh
            // measurement directly.  The stored value is either absent or inflated
            // by failure backoff; blending would keep the node deprioritized long
            // after it has recovered.
            rtt_us
        } else {
            // EWMA alpha=0.25: new = 0.75*old + 0.25*rtt
            old.wrapping_sub(old >> 2).wrapping_add(rtt_us >> 2)
        };
        self.ewma_rtt_us.store(new_ewma, Ordering::Relaxed);
        self.consecutive_failures.store(0, Ordering::Relaxed);
        // AIMD additive increase: window += 1, bounded by max_inflight.
        if self.max_inflight > 0 {
            let w = self.concurrency_window.load(Ordering::Relaxed);
            if w < self.max_inflight {
                self.concurrency_window.store(w + 1, Ordering::Relaxed);
            }
        }
    }

    fn backoff_rtt(&self) {
        // Unbound-style RTT backoff: each failure doubles the RTT estimate so the
        // selection score sheds load after the FIRST failure, steering banded
        // selection away from the node.  Floor covers nodes with no RTT data; cap
        // keeps the estimate recoverable.
        let old = self.ewma_rtt_us.load(Ordering::Relaxed);
        let inflated = old
            .saturating_mul(2)
            .clamp(FAILURE_RTT_FLOOR_US, FAILURE_RTT_CAP_US);
        self.ewma_rtt_us.store(inflated, Ordering::Relaxed);
    }
    fn record_failure(&self, is_timeout: bool) {
        self.backoff_rtt();
        // AIMD multiplicative decrease on timeout (congestion signal only).
        if is_timeout && self.max_inflight > 0 {
            let w = self.concurrency_window.load(Ordering::Relaxed);
            self.concurrency_window
                .store(w.saturating_div(2).max(1), Ordering::Relaxed);
        }
        self.consecutive_failures.fetch_add(1, Ordering::Relaxed);
    }
}

// -- Upstream pool ------------------------------------------------------------

/// Fields shared by every transport's constructor: node name, remote address,
/// per-query timeout, ECS handling, the inflight cap, and the routing fwmark.
/// Bundled into one struct instead of repeating the same positional prefix on
/// `UdpUpstream::create`/`TcpMux::new`/`DoHUpstream::new`/`DoQUpstream::new`/
/// `H3Upstream::new` (which otherwise all need `#[allow(clippy::too_many_arguments)]`
/// and grow another parameter every time a shared knob is added).
pub(super) struct UpstreamCommonConfig {
    pub(super) name: String,
    pub(super) remote: SocketAddr,
    pub(super) timeout: Duration,
    pub(super) mark: Option<u32>,
}

pub struct UpstreamPool {
    timeout: Duration,
    nodes: Vec<UpstreamNode>,
    next: AtomicUsize,
    /// When `Some(δ)`, a second upstream is started after δ with no response.
    hedge_delay: Option<Duration>,
    /// Number of hedged requests currently in Phase 2 (awaiting a secondary response).
    /// Capped at `max(nodes.len(), 4)` to prevent amplification storms when the primary
    /// pool is degraded and every query would otherwise spawn a secondary.
    active_hedges: AtomicU64,
}

/// Per-leader wire images. Keep only one fixed subnet and one stripped
/// packet, even across a long retry chain. IDs are patched by each transport.
#[derive(Default)]
pub(crate) struct QueryWires {
    stripped: Option<Bytes>,
    fixed: Option<(dns::EcsSrc, Bytes)>,
}

impl QueryWires {
    pub(crate) fn stripped(&mut self, original: &Bytes, end: usize) -> Result<&Bytes> {
        if let Some(ref packet) = self.stripped {
            return Ok(packet);
        }
        let packet = dns::rewrite_ecs(original, end, None)?;
        Ok(self.stripped.insert(packet))
    }

    fn packet(
        &mut self,
        original: &Bytes,
        end: usize,
        variant: dns::QueryVariant,
        mode: &EcsMode,
    ) -> Result<Bytes> {
        match mode {
            EcsMode::Strip if variant.ecs_src.is_some() || variant.has_extra_opts => {
                self.stripped(original, end).cloned()
            }
            EcsMode::Strip | EcsMode::Forward => Ok(original.clone()),
            EcsMode::Fixed(subnet) => {
                if let Some((key, packet)) = &self.fixed {
                    if *key == subnet.source {
                        return Ok(packet.clone());
                    }
                }
                let packet = dns::rewrite_ecs(original, end, Some(subnet))?;
                self.fixed = Some((subnet.source, packet.clone()));
                Ok(packet)
            }
        }
    }
}

pub(super) struct UpstreamRequest {
    pub(super) packet: Bytes,
    filtered: bool,
    client_ecs: Option<dns::EcsSrc>,
    pub(super) client_id: u16,
    /// Question bytes (`packet[12..question_end]`) for stale/mismatch response detection.
    pub(super) question: Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientProto {
    Udp,
    Tcp,
}

/// A reply may win DNS error selection even when another attempt vetoes stale renewal.
pub(crate) struct PoolReply {
    pub packet: Bytes,
    pub meta: dns::ResponseMeta,
    pub allow_reset: bool,
    // Only allocated for explicit RCODE checks during failover.
    pub checked: Option<Box<crate::filter::Decision>>,
}

impl PoolReply {
    pub fn new((packet, meta): (Bytes, dns::ResponseMeta)) -> Self {
        Self {
            packet,
            meta,
            allow_reset: true,
            checked: None,
        }
    }

    fn qualifies(&self, end: usize) -> bool {
        if self.meta.rcode != 2 {
            return false;
        }
        if let Some(parsed) = self.checked.as_ref().and_then(|d| d.parsed.as_ref()) {
            return parsed.is_valid_servfail(&self.packet);
        }
        dns::ParsedResponse::parse_checked(
            &self.packet,
            end,
            dns::ResponseNeeds::default().with_ttl(true),
            Some(self.meta),
        )
        .is_valid_servfail(&self.packet)
    }
}

async fn usable(
    result: &mut Result<PoolReply>,
    chain: &crate::filter::Chain<'_>,
    end: usize,
) -> Result<bool> {
    let Ok(reply) = result else { return Ok(false) };
    let Some(code) = retry_code(reply.meta) else {
        return Ok(true);
    };
    if !chain
        .filters
        .iter()
        .any(|f| f.response_rcode & (1 << code) != 0)
    {
        return Ok(false);
    }
    let decision = chain.evaluate(&reply.packet, end, reply.meta).await?;
    let handled = decision
        .index
        .is_some_and(|i| chain.filters[i].response_rcode != 0);
    reply.checked = Some(Box::new(decision));
    Ok(handled)
}

// Both attempts finished. Preserve DNS error precedence independently of
// renewal: the resolver validates the selected SERVFAIL at cache commit.
async fn choose_reply(
    first: Result<PoolReply>,
    mut other: Result<PoolReply>,
    chain: &crate::filter::Chain<'_>,
    end: usize,
) -> Result<PoolReply> {
    let (mut reply, discarded) = match first {
        Err(first) => match other {
            Err(second) => {
                return Err(if is_transient_refresh_error(&first) {
                    second
                } else {
                    first
                })
            }
            Ok(reply) => (reply, Err(first)),
        },
        Ok(first) if usable(&mut other, chain, end).await? => (other?, Ok(first)),
        Ok(first) => (first, other),
    };
    if reply.meta.rcode == 2 {
        reply.allow_reset = match discarded {
            Ok(r) => r.qualifies(end),
            Err(e) => is_transient_refresh_error(&e),
        };
    }
    Ok(reply)
}

impl UpstreamPool {
    pub async fn new(name: &str, addrs: &[UpstreamEndpoint], cfg: &UpstreamConfig) -> Result<Self> {
        let mut nodes = Vec::new();
        for (idx, endpoint) in addrs.iter().cloned().enumerate() {
            let name = format!("{name}-{idx}");
            let ecs_mode = endpoint.ecs_mode.clone();
            let transport = UpstreamTransport::build(name.clone(), &endpoint, cfg).await?;
            let transport = if endpoint.bootstrap.is_some() {
                NodeTransport::Named(Arc::new(NamedTransport {
                    current: arc_swap::ArcSwap::from_pointee((endpoint, transport)),
                    name: name.clone(),
                    cfg: cfg.clone(),
                    refresh: RefreshGuard::default(),
                }))
            } else {
                NodeTransport::Fixed(transport)
            };
            nodes.push(UpstreamNode {
                name,
                ecs_mode,
                transport,
                health: HealthStats::new(cfg.upstream_max_inflight as u64),
                active_inflight: AtomicUsize::new(0),
                last_selected: AtomicU64::new(0),
            });
        }
        Ok(Self {
            timeout: cfg.timeout,
            hedge_delay: cfg.hedge_delay.filter(|_| nodes.len() > 1),
            nodes,
            next: AtomicUsize::new(0),
            active_hedges: AtomicU64::new(0),
        })
    }

    /// Pick the primary node index using probe + EWMA scoring.
    /// Returns `None` only when the pool has no nodes.
    fn select_primary_idx(&self, query_ix: u64) -> Option<usize> {
        // Periodic probe: force-route to the least-recently-selected node every
        // PROBE_INTERVAL queries so deprioritised nodes are re-measured and can recover.
        let probe = self
            .nodes
            .iter()
            .enumerate()
            .min_by_key(|(_, n)| n.last_selected.load(Ordering::Relaxed));
        if let Some((probe_idx, probe_node)) = probe {
            if query_ix.saturating_sub(probe_node.last_selected.load(Ordering::Relaxed))
                >= PROBE_INTERVAL
            {
                return Some(probe_idx);
            }
        }

        // Normal path: banded selection (Unbound-style RTT banding, AdGuard-style
        // load spreading).  Collect each node's score, find the best, then
        // pick pseudo-randomly among all nodes whose score falls within the band.
        // Near-equal nodes share traffic, which keeps their RTT estimates fresh and
        // gives instant warm failover targets; a clearly slower node still gets
        // nothing outside its periodic probe.
        let mut candidates: SmallVec<(usize, u64), 8> = SmallVec::new();
        let mut best_score = u64::MAX;
        for (idx, node) in self.nodes.iter().enumerate() {
            let score = node.selection_score();
            best_score = best_score.min(score);
            candidates.push((idx, score));
        }
        if !candidates.is_empty() {
            let limit = band_limit(best_score, SELECT_BAND_FACTOR, SELECT_BAND_FLOOR_US);
            let in_band = candidates.iter().filter(|&&(_, s)| s <= limit).count();
            // Fibonacci-hash the query counter for a cheap, well-scattered pick.
            let pick = (query_ix.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 33) as usize % in_band;
            let mut seen = 0usize;
            for &(idx, score) in &candidates {
                if score <= limit {
                    if seen == pick {
                        return Some(idx);
                    }
                    seen += 1;
                }
            }
        }

        // Empty pool.
        None
    }

    /// Pick the best secondary node for hedging: the lowest-scoring node that is not
    /// the primary.  Returns `None` only when there is no other node.
    fn select_secondary_idx(&self, primary_idx: usize) -> Option<usize> {
        self.nodes
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != primary_idx)
            .min_by_key(|(_, n)| n.selection_score())
            .map(|(i, _)| i)
    }

    pub(crate) async fn exchange_preparsed(
        &self,
        packet: &Bytes,
        client_id: u16,
        question_end: usize,
        variant: dns::QueryVariant,
        wires: &mut QueryWires,
        chain: &crate::filter::Chain<'_>,
    ) -> Result<PoolReply> {
        let primary_idx = if self.nodes.len() == 1 {
            0
        } else {
            let query_ix = self.next.fetch_add(1, Ordering::Relaxed) as u64;
            let idx = self
                .select_primary_idx(query_ix)
                .context("empty upstream pool")?;
            self.nodes[idx]
                .last_selected
                .store(query_ix, Ordering::Relaxed);
            idx
        };
        let primary_node = &self.nodes[primary_idx];
        let mut request_for = |node: &UpstreamNode| -> Result<_> {
            Ok(UpstreamRequest {
                filtered: !chain.filters.is_empty(),
                client_ecs: variant.ecs_src,
                packet: wires.packet(packet, question_end, variant, &node.ecs_mode)?,
                client_id,
                question: packet.slice(12..question_end),
            })
        };
        let started = tokio::time::Instant::now();
        let request = request_for(primary_node)?;
        let deadline = started + self.timeout;
        let primary = primary_node.exchange(request, deadline);
        if self.nodes.len() == 1 {
            return primary.await;
        }
        tokio::pin!(primary);
        // Some means the primary has finished and must never be polled again.
        let mut finished = if let Some(delay) = self.hedge_delay {
            tokio::select! {
                biased;
                result = &mut primary => Some(result),
                _ = tokio::time::sleep(primary_node.hedge_delay(delay)) => None,
            }
        } else {
            Some(primary.as_mut().await)
        };
        // The cap limits simultaneous attempts only. If full, wait for the
        // primary and run the same sequential failover checks as usual.
        let mut _guard = None;
        if finished.is_none() {
            let active = self.active_hedges.fetch_add(1, Ordering::Relaxed);
            let guard = HedgeGuard(&self.active_hedges);
            if active >= (self.nodes.len() as u64).max(4) {
                drop(guard);
                finished = Some(primary.as_mut().await);
            } else {
                _guard = Some(guard);
            }
        }
        let finished = match finished {
            Some(mut result) => {
                if usable(&mut result, chain, question_end).await? {
                    return result;
                }
                Some(result)
            }
            None => None,
        };
        if tokio::time::Instant::now() >= deadline {
            return match finished {
                Some(result) => result,
                None => primary.await,
            };
        }
        let idx = self
            .select_secondary_idx(primary_idx)
            .ok_or_else(|| anyhow!("missing secondary upstream"))?;
        let request = request_for(&self.nodes[idx])?;
        let mut secondary = Box::pin(self.nodes[idx].exchange(request, deadline));
        let (first, other) = if let Some(result) = finished {
            (result, secondary.await)
        } else {
            tokio::select! {
                mut result = &mut primary => {
                    if usable(&mut result, chain, question_end).await? { return result; }
                    (result, secondary.await)
                },
                mut result = &mut secondary => {
                    if usable(&mut result, chain, question_end).await? {
                        primary_node.health.ewma_rtt_us.fetch_max(started.elapsed().as_micros() as u64, Ordering::Relaxed);
                        return result;
                    }
                    (result, primary.await)
                },
            }
        };
        choose_reply(first, other, chain, question_end).await
    }
}

fn retry_code(meta: dns::ResponseMeta) -> Option<u16> {
    matches!(meta.rcode, 2 | 5).then_some(meta.rcode)
}

// -- Upstream node ------------------------------------------------------------

enum UpstreamTransport {
    Udp(Arc<UdpUpstream>),
    Tcp(Arc<TcpMux>),
    #[cfg(feature = "doh")]
    Doh(Arc<DoHUpstream>),
    #[cfg(feature = "doq")]
    Doq(Arc<DoQUpstream>),
    #[cfg(feature = "h3")]
    H3(Arc<H3Upstream>),
}

enum NodeTransport {
    Fixed(UpstreamTransport),
    Named(Arc<NamedTransport>),
}

struct NamedTransport {
    name: String,
    cfg: UpstreamConfig,
    current: arc_swap::ArcSwap<(UpstreamEndpoint, UpstreamTransport)>,
    refresh: RefreshGuard,
}

impl NamedTransport {
    fn refresh(self: &Arc<Self>) {
        let node = self.clone();
        self.refresh.spawn(10_000, async move {
            let mut endpoint = node.current.load().0.clone();
            let current = endpoint.addr.ip();
            if let Some(source) = &mut endpoint.bootstrap {
                if let Ok(ips) = source.lookup().await {
                    source.ips = ips;
                }
                let ips = &source.ips;
                let index = ips
                    .iter()
                    .position(|ip| *ip == current)
                    .map_or(0, |i| (i + 1) % ips.len());
                endpoint.addr.set_ip(ips[index]);
                if endpoint.addr.ip() != current {
                    if let Ok(next) =
                        UpstreamTransport::build(node.name.clone(), &endpoint, &node.cfg).await
                    {
                        node.current.store(Arc::new((endpoint, next)));
                    }
                }
            }
        });
    }
}

#[repr(align(128))]
struct UpstreamNode {
    name: String,
    ecs_mode: EcsMode,
    transport: NodeTransport,
    health: HealthStats,
    active_inflight: AtomicUsize,
    /// Monotonic query index of the last time this node was selected (probe or normal).
    /// Initialized to 0; used by the probe scheduler to find the least-recently-used node.
    last_selected: AtomicU64,
}

// Also covers retired bootstrap addresses once their last query finishes.
impl Drop for UpstreamTransport {
    fn drop(&mut self) {
        match self {
            Self::Udp(u) => u.shutdown(),
            Self::Tcp(_) => {} // Dropping the mux closes its driver stop channel.
            #[cfg(feature = "doh")]
            Self::Doh(_) => {}
            #[cfg(feature = "doq")]
            Self::Doq(d) => d.shutdown(),
            #[cfg(feature = "h3")]
            Self::H3(h) => h.shutdown(),
        }
    }
}

/// RAII guard that decrements `active_inflight` on drop.
/// Ensures the counter is corrected even when the owning future is cancelled
/// mid-flight by `tokio::select!` (e.g., the losing side of a hedged race).
struct ActiveInflightGuard<'a>(&'a AtomicUsize);

/// RAII guard that decrements `active_hedges` when Phase 2 of a hedged exchange exits,
/// including on cancellation via `tokio::select!`.
struct HedgeGuard<'a>(&'a AtomicU64);

macro_rules! impl_atomic_dec_drop {
    ($guard:ident, $ord:expr) => {
        impl Drop for $guard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, $ord);
            }
        }
    };
}
impl_atomic_dec_drop!(ActiveInflightGuard, Ordering::AcqRel);
impl_atomic_dec_drop!(HedgeGuard, Ordering::Relaxed);

impl UpstreamNode {
    /// Selection score: EWMA RTT × (1 + active_inflight).
    /// Nodes without RTT data score 0 (optimistic) so they tie for best priority and are
    /// tried immediately via round-robin.  Steady-state probing of measured-but-slow nodes
    /// is handled by the `PROBE_INTERVAL` scheduler in `UpstreamPool::exchange`.
    /// When active_inflight ≥ the AIMD concurrency window the score is multiplied by
    /// `CONGESTION_SCORE_FACTOR` to deprioritise the node without blocking it outright.
    fn selection_score(&self) -> u64 {
        let ewma = self.health.ewma_rtt_us.load(Ordering::Relaxed);
        let inflight = self.active_inflight.load(Ordering::Relaxed) as u64;
        let base = if ewma == 0 {
            inflight
        } else {
            ewma.saturating_mul(1 + inflight)
        };
        let window = self.health.concurrency_window.load(Ordering::Relaxed);
        if window > 0 && inflight >= window {
            base.saturating_mul(CONGESTION_SCORE_FACTOR)
        } else {
            base
        }
    }

    /// Adaptive hedge-trigger delay for this node as the primary of a hedged
    /// exchange: `HEDGE_RTT_MULTIPLIER × its own EWMA RTT`, floored at
    /// `HEDGE_MIN_DELAY`. Falls back to `fallback` (the configured `hedge-delay-ms`)
    /// when there's no RTT sample yet, or when the node has just failed —
    /// `record_failure` deliberately inflates the EWMA to steer *selection* away
    /// from a struggling node, so trusting it here would make the hedge wait
    /// *longer* against a node already known to be struggling, backwards from the
    /// point of hedging. `fallback` is always a fixed, sane value to fall back on.
    fn hedge_delay(&self, fallback: Duration) -> Duration {
        if self.health.consecutive_failures.load(Ordering::Relaxed) > 0 {
            return fallback;
        }
        let ewma_us = self.health.ewma_rtt_us.load(Ordering::Relaxed);
        if ewma_us == 0 {
            return fallback;
        }
        Duration::from_micros(ewma_us.saturating_mul(HEDGE_RTT_MULTIPLIER)).max(HEDGE_MIN_DELAY)
    }

    async fn exchange(
        &self,
        req: UpstreamRequest,
        deadline: tokio::time::Instant,
    ) -> Result<PoolReply> {
        let max_inflight = self.health.max_inflight as usize;
        if max_inflight > 0 {
            if self
                .active_inflight
                .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    (n < max_inflight).then_some(n + 1)
                })
                .is_err()
            {
                let err = anyhow::Error::new(InflightCapReached);
                return Err(err.context(format!("upstream {}", self.name)));
            }
        } else {
            self.active_inflight.fetch_add(1, Ordering::Relaxed);
        }
        // Guard ensures the counter is decremented even on future cancellation.
        let _inflight = ActiveInflightGuard(&self.active_inflight);
        let t0 = Instant::now();
        let snapshot;
        let transport = match &self.transport {
            NodeTransport::Fixed(t) => t,
            NodeTransport::Named(node) => {
                snapshot = node.current.load_full();
                &snapshot.1
            }
        };
        let client_ecs = req.client_ecs;
        let filtered = req.filtered;
        let end = 12 + req.question.len();
        let conn_gen = transport.conn_gen();
        let result = transport.exchange(req, deadline).await.and_then(|packet| {
            dns::check_response_ecs(packet, &self.ecs_mode, client_ecs, end, filtered)
        });
        let rtt_us = t0.elapsed().as_micros() as u64;
        match &result {
            Ok((_, meta)) if retry_code(*meta).is_some() => {
                self.health.consecutive_failures.store(0, Ordering::Relaxed);
                self.health.backoff_rtt();
            }
            Ok(_) => {
                self.health.record_success(rtt_us);
            }
            Err(err) => {
                let is_timeout = err
                    .chain()
                    .any(|e| e.downcast_ref::<tokio::time::error::Elapsed>().is_some());
                self.health.record_failure(is_timeout);
                if let NodeTransport::Named(node) = &self.transport {
                    if self.health.consecutive_failures.load(Ordering::Relaxed) >= 3 {
                        node.refresh();
                    }
                }
                if is_timeout {
                    // Sustained timeouts on any persistent transport can mean a
                    // middlebox/NAT/VPN silently black-holed the return path (no
                    // RST/FIN/QUIC close) or a policy route changed underneath
                    // connected sockets — force a rate-limited refresh/reconnect.
                    let failures = self.health.consecutive_failures.load(Ordering::Relaxed);
                    match transport {
                        UpstreamTransport::Udp(u)
                            if failures >= udp::STALE_SOCKET_REFRESH_THRESHOLD =>
                        {
                            u.trigger_refresh();
                        }
                        UpstreamTransport::Tcp(t)
                            if failures >= tcp_mux::STALE_CONNECTION_REFRESH_THRESHOLD =>
                        {
                            if let Some(gen) = conn_gen {
                                t.force_reconnect(gen);
                            }
                        }
                        #[cfg(feature = "doh")]
                        UpstreamTransport::Doh(d)
                            if failures >= tcp_mux::STALE_CONNECTION_REFRESH_THRESHOLD =>
                        {
                            if let Some(gen) = conn_gen {
                                d.force_reconnect(gen);
                            }
                        }
                        #[cfg(feature = "doq")]
                        UpstreamTransport::Doq(d)
                            if failures >= tcp_mux::STALE_CONNECTION_REFRESH_THRESHOLD =>
                        {
                            if let Some(gen) = conn_gen {
                                d.force_reconnect(gen);
                            }
                        }
                        #[cfg(feature = "h3")]
                        UpstreamTransport::H3(h)
                            if failures >= tcp_mux::STALE_CONNECTION_REFRESH_THRESHOLD =>
                        {
                            if let Some(gen) = conn_gen {
                                h.force_reconnect(gen);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        result.map(PoolReply::new)
    }
}

impl UpstreamTransport {
    async fn build(
        name: String,
        endpoint: &UpstreamEndpoint,
        cfg: &UpstreamConfig,
    ) -> Result<Self> {
        let common = UpstreamCommonConfig {
            name,
            remote: endpoint.addr,
            timeout: cfg.timeout,
            mark: endpoint.mark,
        };
        Ok(match endpoint.proto {
            UpstreamProto::Udp => {
                let udp_upstream =
                    UdpUpstream::create(common, cfg.udp_sockets, cfg.udp_buf_size).await?;
                UpstreamTransport::Udp(udp_upstream)
            }
            UpstreamProto::Tcp => UpstreamTransport::Tcp(Arc::new(TcpMux::new(
                common,
                MuxConnector::Tcp,
                cfg.upstream_max_response_bytes,
            ))),
            #[cfg(feature = "dot")]
            UpstreamProto::Tls => {
                make_tls_transport(common, endpoint, cfg.upstream_max_response_bytes)?
            }
            #[cfg(feature = "doh")]
            UpstreamProto::Https => Self::Doh(Arc::new(DoHUpstream::new(
                common,
                endpoint.tls_name()?,
                endpoint.http_path()?,
            )?)),
            #[cfg(feature = "doq")]
            UpstreamProto::Quic => Self::Doq(Arc::new(DoQUpstream::new(
                common,
                endpoint.tls_name()?.to_owned(),
            )?)),
            #[cfg(feature = "h3")]
            UpstreamProto::H3 => Self::H3(Arc::new(H3Upstream::new(
                common,
                endpoint.tls_name()?.to_owned(),
                endpoint.http_path()?,
            )?)),
            #[cfg(not(feature = "dot"))]
            UpstreamProto::Tls => {
                return Err(anyhow!("tls:// upstream requires the 'dot' feature"))
            }
            #[cfg(not(feature = "doh"))]
            UpstreamProto::Https => {
                return Err(anyhow!("https:// upstream requires the 'doh' feature"))
            }
            #[cfg(not(feature = "doq"))]
            UpstreamProto::Quic => {
                return Err(anyhow!("quic:// upstream requires the 'doq' feature"))
            }
            #[cfg(not(feature = "h3"))]
            UpstreamProto::H3 => return Err(anyhow!("h3:// upstream requires the 'h3' feature")),
        })
    }

    /// Snapshot the persistent connection before starting an exchange.
    fn conn_gen(&self) -> Option<u64> {
        let gen = match self {
            Self::Udp(_) => 0,
            Self::Tcp(t) => t.conn_gen(),
            #[cfg(feature = "doh")]
            Self::Doh(d) => d.conn_gen(),
            #[cfg(feature = "doq")]
            Self::Doq(d) => d.conn_gen(),
            #[cfg(feature = "h3")]
            Self::H3(h) => h.conn_gen(),
        };
        (gen != 0).then_some(gen)
    }

    async fn exchange(
        &self,
        req: UpstreamRequest,
        deadline: tokio::time::Instant,
    ) -> Result<Bytes> {
        use tokio::time::timeout_at;
        match self {
            Self::Udp(u) => timeout_at(deadline, u.exchange(req)).await?,
            Self::Tcp(t) => t.exchange(req, deadline).await,
            #[cfg(feature = "doh")]
            Self::Doh(d) => timeout_at(deadline, d.exchange(req)).await?,
            #[cfg(feature = "doq")]
            Self::Doq(d) => timeout_at(deadline, d.exchange(req)).await?,
            #[cfg(feature = "h3")]
            Self::H3(h) => timeout_at(deadline, h.exchange(req)).await?,
        }
    }
}

impl UpstreamEndpoint {
    #[cfg(any(feature = "dot", feature = "doq"))]
    fn tls_name(&self) -> Result<&str> {
        self.server_name.as_deref().context("missing TLS name")
    }
    #[cfg(any(feature = "doh", feature = "h3"))]
    fn http_path(&self) -> Result<&str> {
        self.path.as_deref().context("missing HTTP path")
    }
}

#[cfg(any(feature = "dot", feature = "doq"))]
#[allow(deprecated)]
fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    // ring is the explicitly selected backend for this crate. rustls marks its
    // convenience constructor deprecated because ring lacks post-quantum key
    // exchange, which PathDNS does not offer as an alternative here.
    Arc::new(rustls::crypto::ring::default_provider())
}

#[cfg(feature = "dot")]
fn tls_config() -> Result<rustls::ClientConfig> {
    let roots: rustls::RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    let builder = rustls::ClientConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()
        .context("failed to select TLS protocol versions")?;
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

#[cfg(feature = "dot")]
fn make_tls_transport(
    common: UpstreamCommonConfig,
    endpoint: &UpstreamEndpoint,
    max_response_bytes: usize,
) -> Result<UpstreamTransport> {
    let mut config = tls_config()?;
    // Suppressing the SNI extension must not change certificate identity.
    config.enable_sni = !endpoint.no_sni;
    let server_name = ServerName::try_from(endpoint.tls_name()?.to_owned())
        .with_context(|| format!("invalid TLS server name for {}", endpoint.addr))?;
    Ok(UpstreamTransport::Tcp(Arc::new(TcpMux::new(
        common,
        MuxConnector::Tls {
            config: Arc::new(config),
            server_name,
        },
        max_response_bytes,
    ))))
}

/// TLS uses a bare IP literal, while HTTP authority requires IPv6 brackets.
#[cfg(any(feature = "doh", feature = "h3"))]
fn https_uri(name: &str, host: &str, port: u16, path: &str) -> Result<http::Uri> {
    let mut authority = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port != 443 {
        authority.push(':');
        authority.push_str(&port.to_string());
    }
    http::Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(path)
        .build()
        .with_context(|| format!("upstream {name}: invalid HTTPS URI"))
}

#[cfg(any(feature = "doh", feature = "h3"))]
pub(super) const MAX_DOH_RESPONSE_BYTES: usize = 65_535;

#[cfg(any(feature = "doh", feature = "h3"))]
pub(super) fn build_doh_request(
    uri: http::Uri,
    content_len: Option<usize>,
) -> Result<http::Request<()>, http::Error> {
    let mut builder = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message");
    if let Some(len) = content_len {
        builder = builder.header("content-length", len);
    }
    builder.body(())
}

// -- Low-level TCP / ECS helpers ----------------------------------------------

/// Validate a response received from an upstream (DoH, DoQ, H3, TCP fallback).
/// Checks QR=1, ID match, and QNAME/QTYPE/QCLASS match.
/// Returns an error string (not logged here; caller adds transport context).
pub(crate) fn validate_upstream_response(
    resp: &[u8],
    upstream_id: u16,
    question: &[u8],
) -> Result<()> {
    if !dns::is_reply(resp) {
        return Err(anyhow!("response QR bit not set"));
    }
    if dns::get_id(resp).ok() != Some(upstream_id) {
        return Err(anyhow!("response ID mismatch"));
    }
    if !dns::response_matches(resp, question) {
        return Err(anyhow!("response question mismatch"));
    }
    Ok(())
}

/// Build the wire bytes for an outgoing upstream query, shared by every multiplexed
/// transport (TCP/DoT, DoH, DoQ, DoH3).  Only the upstream DNS ID is transport-specific.
pub(super) fn prepare_query(packet: &Bytes, upstream_id: u16) -> Result<Bytes> {
    if dns::get_id(packet)? == upstream_id {
        return Ok(packet.clone());
    }
    let mut pkt = packet.to_vec();
    dns::set_id(&mut pkt, upstream_id)?;
    Ok(Bytes::from(pkt))
}

/// Validate an upstream response against the query it answers and rewrite its ID back
/// to the client's.  Consumes `resp`, returning the client-facing bytes.  Errors are
/// generic (no transport prefix); callers add their own.
///
/// Used by the transports whose libraries correlate request/response per stream
/// (DoH, DoQ, DoH3).  TCP/DoT instead validates and restores the ID inside
/// `InflightRegistry::complete`, so it only uses [`prepare_query`].
#[cfg(any(feature = "doh", feature = "doq", feature = "h3"))]
pub(super) fn finalize_response(
    mut resp: Vec<u8>,
    upstream_id: u16,
    question: &[u8],
    client_id: u16,
) -> Result<Bytes> {
    validate_upstream_response(&resp, upstream_id, question)?;
    dns::set_id(&mut resp, client_id)?;
    Ok(Bytes::from(resp))
}

/// Stateless one-shot TCP exchange used as fallback for TC-bit UDP responses.
pub(crate) async fn tcp_exchange_packet(
    remote: SocketAddr,
    packet: &[u8],
    timeout: Duration,
    name: &str,
    mark: Option<u32>,
) -> Result<Vec<u8>> {
    // Both callers already bound the entire exchange, including UDP, by one deadline.
    let mut stream = connect_tcp_nodelay(remote, timeout, name, mark).await?;
    tcp_write_framed(&mut stream, packet, name).await?;
    let mut resp = vec![0; stream.read_u16().await? as usize];
    stream.read_exact(&mut resp).await?;
    Ok(resp)
}

/// Open a TCP connection to `remote` with `TCP_NODELAY`, subject to `timeout`.
/// Used by both the plain-TCP and TLS branches of `TcpMux::ensure_connection`.
pub(super) async fn connect_tcp_nodelay(
    remote: SocketAddr,
    timeout: Duration,
    name: &str,
    mark: Option<u32>,
) -> Result<TcpStream> {
    use std::os::unix::io::AsRawFd;
    tokio::time::timeout(timeout, async {
        let socket = if remote.is_ipv6() {
            tokio::net::TcpSocket::new_v6()
        } else {
            tokio::net::TcpSocket::new_v4()
        }
        .with_context(|| format!("upstream {name}: create tcp socket"))?;
        // SO_MARK before connect so the SYN itself carries the fwmark for policy routing.
        if let Some(m) = mark {
            set_so_mark(socket.as_raw_fd(), m).with_context(|| format!("upstream {name}"))?;
        }
        // TCP Fast Open (client): once a cookie is cached for this peer, the request
        // rides in the SYN and the upstream's response comes back without waiting for
        // the handshake to finish — saving one RTT per reconnect. Best-effort: needs
        // Linux 4.11+ and the client bit of net.ipv4.tcp_fastopen (value 1) enabled.
        set_tcp_fastopen_connect(&socket);
        // Keepalive + user-timeout so a persistent DoT/DoH/TCP connection whose peer
        // has silently gone away (NAT drop, upstream restart) is detected and torn
        // down in tens of seconds instead of lingering until the next query stalls.
        set_tcp_keepalive(socket.as_raw_fd());
        let s = socket
            .connect(remote)
            .await
            .with_context(|| format!("upstream {name}: TCP connect to {remote}"))?;
        s.set_nodelay(true)?;
        Ok::<TcpStream, anyhow::Error>(s)
    })
    .await
    .map_err(|e| {
        anyhow::Error::from(e).context(format!("upstream {name} tcp connect timeout: {remote}"))
    })
    .and_then(|r| r)
}

/// Enable `TCP_FASTOPEN_CONNECT` on an unconnected client socket. Best-effort: a
/// failure (old kernel, sysctl disabled) just means the connection proceeds with a
/// normal three-way handshake.
fn set_tcp_fastopen_connect(socket: &tokio::net::TcpSocket) {
    use std::os::unix::io::AsRawFd;
    let yes: libc::c_int = 1;
    let _ = sys::set_socket_i32(
        socket.as_raw_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_FASTOPEN_CONNECT,
        yes,
    );
}

/// Enable TCP keepalive and a user-timeout on an upstream socket. Best-effort.
///
/// - SO_KEEPALIVE + KEEPIDLE/INTVL/CNT: after 30s idle, probe every 10s, declare the
///   peer dead after 3 unanswered probes (~60s total).
/// - TCP_USER_TIMEOUT: fail the connection if *sent* data goes unacknowledged for 30s,
///   which catches a hung peer faster than waiting on keepalive when a query is inflight.
fn set_tcp_keepalive(fd: libc::c_int) {
    let set = |level: libc::c_int, opt: libc::c_int, val: libc::c_int| {
        let _ = sys::set_socket_i32(fd, level, opt, val);
    };
    set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 30);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 10);
    set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3);
    set(libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, 30_000);
}

/// Write a DNS-over-TCP framed message (2-byte big-endian length prefix + payload).
///
/// Two separate write_all calls avoid a Vec allocation per write. tokio-rustls buffers
/// writes internally so both calls flush in one TLS record; plain TCP with TCP_NODELAY
/// sends them back-to-back (DNS framing handles reassembly correctly).
pub(super) async fn tcp_write_framed(
    w: &mut (impl AsyncWrite + Unpin),
    packet: &[u8],
    name: &str,
) -> Result<()> {
    let pkt_len = u16::try_from(packet.len())
        .map_err(|_| anyhow!("upstream {name}: dns packet too large for tcp"))?;
    w.write_all(&pkt_len.to_be_bytes()).await?;
    w.write_all(packet).await?;
    Ok(())
}

// -- Socket buffer helpers ----------------------------------------------------

fn set_buf_size_fd(fd: libc::c_int, size: usize) {
    let size_i32 = size.min(i32::MAX as usize) as libc::c_int;
    for opt in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        let _ = sys::set_socket_i32(fd, libc::SOL_SOCKET, opt, size_i32);
    }
}

/// Set SO_RCVBUF and SO_SNDBUF on a tokio UdpSocket.
pub fn set_socket_buf_size(socket: &tokio::net::UdpSocket, size: usize) {
    if size == 0 {
        return;
    }
    use std::os::unix::io::AsRawFd;
    set_buf_size_fd(socket.as_raw_fd(), size);
}

/// Set SO_RCVBUF and SO_SNDBUF on a raw file descriptor.
pub fn set_raw_socket_buf_size(fd: libc::c_int, size: usize) {
    if size == 0 {
        return;
    }
    set_buf_size_fd(fd, size);
}

/// Apply the Linux `SO_MARK` (fwmark) to an egress socket for policy routing.
///
/// Unlike the buffer-size helpers this is **not** best-effort: a configured `?mark=`
/// that can't be applied (typically missing `CAP_NET_ADMIN`) would silently send the
/// upstream's traffic out the wrong route, so the error is surfaced to the caller.
pub(super) fn set_so_mark(fd: libc::c_int, mark: u32) -> Result<()> {
    sys::set_socket_u32(fd, libc::SOL_SOCKET, libc::SO_MARK, mark).with_context(|| {
        format!("failed to set SO_MARK={mark:#x} (fwmark requires CAP_NET_ADMIN or root)")
    })
}
