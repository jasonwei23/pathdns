//! DNS query pipeline: fast path (parse → opcode/qclass checks → cache), slow path
//! (classify → rule filter chain → upstream → cache store).
//!
//! Listener code owns sockets and framing; this module owns packet lifecycle after a DNS
//! message has been received.

use crate::cache::{CacheKey, CacheWrite, DnsCache, RefreshGuard, RefreshOutcome};
use crate::config::FixedAnswer;
use crate::dns;
use crate::server::{AppState, HotState, Rule, ServerKind};
use crate::singleflight;
use crate::upstream::{ClientProto, QueryWires};
use anyhow::{anyhow, Result};
use bytes::{Bytes, BytesMut};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

struct QueryContext {
    packet: Bytes,
    info: dns::FastQueryInfo,
    probe: crate::cache::CacheProbe,
    qname: std::sync::OnceLock<Arc<str>>,
    peer: SocketAddr,
}

impl QueryContext {
    /// Raw DNS question bytes (qname + qtype + qclass), used as the cache/singleflight key.
    fn question(&self) -> &[u8] {
        &self.packet[12..self.info.question_end]
    }

    /// Followers can have a different ID as well as different question casing.
    fn client_packet(&self, packet: Bytes, id: Option<u16>) -> Result<Bytes> {
        let same_question = &packet[12..self.info.question_end] == self.question();
        if same_question && id.is_none() {
            return Ok(packet);
        }
        let mut buf = BytesMut::from(packet);
        if let Some(id) = id {
            dns::set_id(&mut buf, id)?;
        }
        if !same_question {
            buf[12..self.info.question_end].copy_from_slice(self.question());
        }
        Ok(buf.freeze())
    }

    // Routing, cache insertion and query logging share one lazy conversion.
    fn qname(&self) -> &Arc<str> {
        self.qname.get_or_init(|| {
            dns::qname_from_question(&self.packet, self.info.question_end)
                .unwrap_or_else(|_| Arc::from(""))
        })
    }
}

struct SingleflightLeader<'a> {
    table: &'a singleflight::InflightTable,
    key: CacheKey,
    /// Cancellation must remove only an unpublished flight.
    published: bool,
}

impl SingleflightLeader<'_> {
    fn publish(mut self, packet: Option<&Bytes>) {
        match packet {
            Some(resp) => singleflight::publish_bytes(self.table, &self.key, resp),
            None => singleflight::publish_drop(self.table, &self.key),
        }
        self.published = true;
    }
}

impl Drop for SingleflightLeader<'_> {
    fn drop(&mut self) {
        if !self.published {
            singleflight::remove(self.table, &self.key);
        }
    }
}

/// Result of the synchronous fast path: parse header, check opcode/qclass, check cache.
pub(crate) enum FastPathOutcome {
    /// Ready-to-send response (opcode/qclass rejection or cache hit).
    Response { resp: Bytes },
    /// Cache miss; full async resolution is required. `probe` carries the
    /// `QueryVariant` already parsed while checking the cache **and** the cache
    /// key(s) already computed, both reused by the slow path instead of being
    /// re-derived from the raw packet.
    Miss {
        info: dns::FastQueryInfo,
        probe: crate::cache::CacheProbe,
        local_only: bool,
    },
    /// Malformed packet; drop silently, send no reply.
    Drop,
}

/// Decode a `rule_id` stored in the cache into the upstream's display name.
fn upstream_name_for_rule_id(rule_id: u16, hot: &HotState) -> Option<Arc<str>> {
    hot.rules
        .get(usize::from(rule_id))
        .map(|r| r.server_arc.clone())
}

#[inline]
fn record_query_received(ql: &crate::querylog::QueryLogHandle, proto: ClientProto) {
    // The total is derived as udp + tcp at read time
    // (`QueryLogCounters::queries_total`) — a third global atomic RMW on
    // every received packet bought nothing.
    match proto {
        ClientProto::Udp => ql.counters.queries_udp.fetch_add(1, Ordering::Relaxed),
        ClientProto::Tcp => ql.counters.queries_tcp.fetch_add(1, Ordering::Relaxed),
    };
}

/// Self-renewing response arena for the fast path: each response is written
/// into the buffer and handed out as a zero-copy `Bytes` via
/// [`Self::take`] (`BytesMut::split().freeze()`); the buffer keeps serving
/// later responses from its remaining capacity and renews itself with a
/// fresh `chunk`-sized allocation once the remainder falls below a floor.
///
/// The common cache hit therefore costs one necessary copy (cache entry →
/// arena, where the ID/case/TTL patches happen) and **zero** per-hit
/// allocations — previously each hit also paid a `Bytes::copy_from_slice`
/// (malloc + full second copy) to detach the response from the reused
/// buffer. A plain reusable buffer can't hand out owned bytes without that
/// copy, and naive `split()` reuse degrades into per-hit mallocs once the
/// initial capacity is gone (which is why the copy existed); the explicit
/// chunk renewal is what makes split() safe here, amortizing one malloc
/// across `chunk / avg_response_size` responses. Handed-out `Bytes` keep
/// their (refcounted) chunk alive however long callers hold them — queued
/// in a sendmmsg batch, parked in the pending-send queue — independent of
/// the arena's own renewals.
pub(crate) struct ResponseArena {
    buf: BytesMut,
    chunk: usize,
}

impl ResponseArena {
    /// Renew when remaining capacity drops below this. A response larger than
    /// the remainder is still handled — `BytesMut` reserves a fresh buffer
    /// internally — this only tunes how often the amortized allocation happens.
    const MIN_REMAINING: usize = 2048;

    pub(crate) fn new(chunk: usize) -> Self {
        Self {
            buf: BytesMut::with_capacity(chunk),
            chunk,
        }
    }

    /// The write target for the next response (empty between responses).
    pub(crate) fn buf_mut(&mut self) -> &mut BytesMut {
        &mut self.buf
    }

    /// Read access to the not-yet-taken response (for logging/inspection).
    fn buf(&self) -> &[u8] {
        &self.buf
    }

    /// Detach the written response zero-copy and renew the chunk if it has
    /// run low.
    pub(crate) fn take(&mut self) -> Bytes {
        let resp = self.buf.split().freeze();
        if self.buf.capacity() < Self::MIN_REMAINING {
            self.buf = BytesMut::with_capacity(self.chunk);
        }
        resp
    }
}

/// Per-call scratch buffers and clock for [`try_fast_path_into`].
pub(crate) struct FastPathScratch<'a> {
    pub(crate) arena: &'a mut ResponseArena,
    pub(crate) now: i64,
    pub(crate) log_batch: Option<&'a mut crate::querylog::LogBatch>,
}

/// Fast path (cache hit / local rejection): writes the response into `scratch.arena`
/// and hands it out as a zero-copy `Bytes` — see [`ResponseArena`].
pub(crate) fn try_fast_path_into(
    packet: &[u8],
    peer: SocketAddr,
    proto: ClientProto,
    state: &Arc<AppState>,
    hot: &Arc<HotState>,
    scratch: FastPathScratch<'_>,
) -> FastPathOutcome {
    let FastPathScratch {
        arena,
        now,
        mut log_batch,
    } = scratch;
    let ql = &state.querylog;
    // Check queue capacity *before* taking Instant::now() or cloning/decoding
    // qname so an overloaded querylog queue does no wasted work on cache hits.
    let (log_enabled, collect_event) = match &log_batch {
        Some(batch) => (batch.enabled(), batch.can_collect()),
        None => (ql.collecting(), ql.has_capacity()),
    };
    let t0 = collect_event.then(Instant::now);

    // Non-QUERY opcodes: return NOTIMP per RFC 1035. Requires a full 12-byte header
    // (matching notimp_opcode_reply's own guard) so a 3-11 byte malformed packet
    // falls through to parse_query_fast's length check and is silently dropped,
    // rather than this branch handing back an empty (zero-length) UDP datagram.
    if packet.len() >= 12 && (packet[2] & 0x80) == 0 && (packet[2] >> 3) & 0x0f != 0 {
        record_query_received(ql, proto);
        return FastPathOutcome::Response {
            resp: Bytes::from(dns::notimp_opcode_reply(packet)),
        };
    }

    let fast_info = match dns::parse_query_fast(packet) {
        Ok(info) => info,
        Err(_) => return FastPathOutcome::Drop,
    };
    record_query_received(ql, proto);

    // Non-IN/non-ANY QCLASS: return NOTIMP.
    {
        let i = fast_info.question_end.saturating_sub(2);
        let qclass = u16::from_be_bytes([packet[i], packet[i + 1]]);
        if qclass != 1 && qclass != 255 {
            return FastPathOutcome::Response {
                resp: Bytes::from(
                    dns::notimp_reply(packet, fast_info.question_end).unwrap_or_default(),
                ),
            };
        }
    }

    // Cache hit: write directly into the caller-provided arena. The entry's
    // qname Arc is only cloned when detailed events are collected.
    let (hit, probe) = hot.cache.get_into_with_ecs_fallback(
        packet,
        &fast_info,
        arena.buf_mut(),
        collect_event,
        now,
    );
    // The stripped probe also finds ordinary EDNS queries with no ECS.
    // Only a route independent of the client subnet can share that answer.
    if let Some(meta) = hit.filter(|meta| {
        probe.stripped_key.is_none()
            || hot
                .rules
                .get(usize::from(meta.rule_id))
                .is_some_and(|r| r.strip_ecs)
    }) {
        let hits = if meta.stale {
            &ql.counters.cache_stale_hits
        } else {
            &ql.counters.cache_fresh_hits
        };
        hits.fetch_add(1, Ordering::Relaxed);
        // `meta.qname` is Some exactly when `collect_event` was true above.
        if let Some(qname) = meta.qname {
            let build = |unix_micros| crate::querylog::QueryLogEvent {
                seq: 0,
                unix_micros,
                client: peer.ip(),
                client_port: peer.port(),
                qname,
                qtype: fast_info.qtype,
                // Cache admission excludes extended errors.
                rcode: u16::from(dns::header_rcode(arena.buf())),
                elapsed_us: t0.map_or(0, |t| t.elapsed().as_micros() as u64),
                response_bytes: arena.buf().len() as u32,
                source: if meta.stale { "stale" } else { "cache" },
                upstream: upstream_name_for_rule_id(meta.rule_id, hot),
            };
            match &mut log_batch {
                Some(batch) => batch.push(build(0)),
                None => ql.try_emit_with(|| build(crate::querylog::unix_micros_now())),
            }
        } else if log_enabled {
            match &mut log_batch {
                Some(batch) => batch.record_dropped(),
                None => ql.record_dropped(1),
            }
        }
        if let Some(refresh) = meta.refresh {
            let index = usize::from(meta.rule_id);
            if index < hot.rules.len() {
                if let Some(permit) = state.try_refresh(refresh.prefetch && hot.cache.has_stale) {
                    if let Some(mut guard) = refresh.claim() {
                        let state = state.clone();
                        let hot = hot.clone();
                        let ctx = QueryContext {
                            packet: Bytes::copy_from_slice(packet),
                            info: fast_info,
                            probe,
                            qname: Default::default(),
                            peer,
                        };
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(rule) = hot.rules.get(index) {
                                let _ = exchange_with_dedupe(
                                    &ctx,
                                    &state,
                                    &hot,
                                    rule,
                                    Some(&mut guard),
                                )
                                .await;
                            }
                        });
                    }
                }
            }
        }
        return FastPathOutcome::Response { resp: arena.take() };
    }

    FastPathOutcome::Miss {
        info: fast_info,
        probe,
        local_only: hot.local_only,
    }
}

/// Slow path for cache misses. Skips the fast-path check and reuses the already
/// parsed header/question offsets from `try_fast_path`.
pub(crate) async fn handle_packet_slow_preparsed(
    packet: Bytes,
    peer: SocketAddr,
    proto: ClientProto,
    info: dns::FastQueryInfo,
    probe: crate::cache::CacheProbe,
    permit: &crate::server::InflightPermit,
) -> Result<Option<Bytes>> {
    let state = permit.state();
    let ctx = QueryContext {
        packet,
        info,
        probe,
        qname: Default::default(),
        peer,
    };
    let hot = state.hot.load_full();
    let target = if hot.rules.len() == 1 {
        hot.rules.first()
    } else if hot.routing_index.is_cached() || state.querylog.collecting() {
        hot.routing_index.route(&hot.rules, ctx.qname())
    } else {
        let mut buf = [0; 253];
        let name = dns::qname_in(&ctx.packet, ctx.info.question_end, &mut buf).unwrap_or_default();
        hot.routing_index.route_uncached(&hot.rules, &name)
    }
    .ok_or_else(|| anyhow!("missing catch-all rule"))?;
    // Debug poll frames need the indirection to stay within the worker stack.
    // Optimized builds can keep this future in the enclosing task.
    let exchange = exchange_with_dedupe(&ctx, state, &hot, target, None);
    #[cfg(debug_assertions)]
    let exchange = Box::pin(exchange);
    // Truncate only this client's response, after publication and caching.
    // The UDP sender no longer needs to retain a second query handle.
    let response = exchange.await?;
    Ok(match proto {
        ClientProto::Udp => response.map(|r| dns::maybe_truncate_for_udp(r, &ctx.packet)),
        ClientProto::Tcp => response,
    })
}

/// Resolve one `ServerKind`: a real exchange against its upstream pool, or a
/// local synthesis for a fixed answer (no network I/O, never fails).
async fn exchange(
    ctx: &QueryContext,
    wires: &mut QueryWires,
    kind: &ServerKind,
    filters: &[crate::response_filter::ResponseFilter],
) -> Result<(Bytes, dns::ResponseMeta)> {
    match kind {
        ServerKind::Upstream(pool) => {
            pool.exchange_preparsed(
                &ctx.packet,
                ctx.info.id,
                ctx.info.question_end,
                ctx.probe.variant,
                wires,
                filters,
            )
            .await
        }
        ServerKind::Fixed(set) => {
            synth_fixed_answer(&ctx.packet, ctx.info.question_end, ctx.info.qtype, set).map(|p| {
                let rcode = dns::header_rcode(&p).into();
                (
                    p,
                    dns::ResponseMeta {
                        rcode,
                        private_options: false,
                        sole_opt: false,
                    },
                )
            })
        }
    }
}

/// Synthesise a response for a fixed-answer `upstreams` entry: A/AAAA
/// records, or an RCODE/empty reply.
fn synth_fixed_answer(
    packet: &[u8],
    question_end: usize,
    qtype: u16,
    set: &crate::config::FixedAnswerSet,
) -> Result<Bytes> {
    if !set.answers.is_empty() {
        let mut a: Option<(std::net::Ipv4Addr, u32)> = None;
        let mut aaaa: Option<(std::net::Ipv6Addr, u32)> = None;
        for fa in &set.answers {
            match fa {
                FixedAnswer::A(addr, ttl) => a = Some((*addr, *ttl)),
                FixedAnswer::Aaaa(addr, ttl) => aaaa = Some((*addr, *ttl)),
            }
        }
        return match (qtype, a, aaaa) {
            (1, Some((addr, ttl)), _) => {
                dns::a_reply(packet, question_end, addr, ttl).map(Bytes::from)
            }
            (28, _, Some((addr, ttl))) => {
                dns::aaaa_reply(packet, question_end, addr, ttl).map(Bytes::from)
            }
            _ => dns::empty_reply(packet, question_end).map(Bytes::from),
        };
    }
    // RCODE entry.
    let rcode = set.rcode.unwrap_or(0);
    if rcode == 0 {
        dns::empty_reply(packet, question_end).map(Bytes::from)
    } else {
        dns::rcode_reply(packet, question_end, rcode).map(Bytes::from)
    }
}

struct Completion<'a> {
    packet: Option<Bytes>,
    outcome: RefreshOutcome,
    counter: &'a crate::querylog::ShardedCounter,
    source: &'static str,
    rcode: Option<u16>,
}

struct Answer<'a> {
    packet: Bytes,
    meta: dns::ResponseMeta,
    kind: &'a ServerKind,
    source: &'static str,
    parsed: Option<dns::ParsedResponse>,
    add_ip_filter: Option<usize>,
    add_confirmed: bool,
}

/// One query shares its cache identity and lazily rewritten packets across retries.
struct Resolution<'a> {
    ctx: &'a QueryContext,
    state: &'a AppState,
    target: &'a Rule,
    cache_key: CacheKey,
    ecs_in_query: bool,
    wires: QueryWires,
}

async fn exchange_with_dedupe(
    ctx: &QueryContext,
    state: &Arc<AppState>,
    hot: &HotState,
    target: &Rule,
    refresh: Option<&mut RefreshGuard>,
) -> Result<Option<Bytes>> {
    let started = Instant::now();
    // Every miss carries both the parsed EDNS variant and the applicable keys.
    let variant = ctx.probe.variant;
    let ecs_in_query = target.strip_ecs && variant.ecs_src.is_some();
    // Non-ECS/non-PADDING EDNS options carry semantics in their payloads. They
    // bypass both response caching and singleflight: sharing by option code (or
    // by a partial hash) could return another client's COOKIE, NSID or CHAIN
    // response.
    let cache_key = if ecs_in_query {
        ctx.probe.stripped_key.unwrap_or(ctx.probe.regular_key)
    } else {
        ctx.probe.regular_key
    };
    let flight_key = (!variant.has_extra_opts).then_some(cache_key);
    use singleflight::Registration;
    let registration = match flight_key {
        Some(key) => singleflight::register(&hot.remote_inflight, key, refresh.is_some())?,
        None => Registration::Leader,
    };
    match registration {
        Registration::Coalesced => return Ok(None),
        Registration::Follower(rx) => return follow(ctx, state, target, started, rx).await,
        Registration::Leader => {}
    }
    let mut leader = flight_key.map(|key| SingleflightLeader {
        table: &hot.remote_inflight,
        key,
        published: false,
    });

    let mut resolution = Resolution {
        ctx,
        state,
        target,
        cache_key,
        ecs_in_query,
        wires: QueryWires::default(),
    };
    let result = resolution.exchange_filtered(hot).await;
    // Serialize only background commits with snapshot migration. Publish to
    // waiting clients before waiting for a slow configuration reload.
    let commit = if let (Some(_), Ok(answer)) = (&refresh, &result) {
        let lock = if let Ok(lock) = state.reload_lock.try_lock() {
            lock
        } else {
            if let Some(pending) = leader.take() {
                pending.publish(answer.as_ref().map(|a| &a.packet));
            }
            state.reload_lock.lock().await
        };
        Some((lock, state.hot.load_full()))
    } else {
        None
    };
    let cache = commit
        .as_ref()
        .map_or(&hot.cache, |(_, current)| &current.cache);

    resolution.finish(result, cache, leader, refresh, started)
}

impl Resolution<'_> {
    fn finish(
        &mut self,
        result: Result<Option<Answer<'_>>>,
        cache: &DnsCache,
        leader: Option<SingleflightLeader<'_>>,
        refresh: Option<&mut RefreshGuard>,
        started: Instant,
    ) -> Result<Option<Bytes>> {
        let (ctx, state, target, cache_key) = (self.ctx, self.state, self.target, self.cache_key);
        let counters = &state.querylog.counters;
        let Completion {
            packet,
            outcome,
            counter,
            source,
            rcode,
        } = match result {
            Ok(Some(mut answer)) => {
                let outcome = self.commit_answer(cache, &mut answer, refresh.as_deref());
                Completion {
                    packet: Some(ctx.client_packet(answer.packet, None)?),
                    outcome,
                    counter: &counters.upstream_ok,
                    source: answer.source,
                    rcode: Some(answer.meta.rcode),
                }
            }
            Ok(None) => {
                if let Some(guard) = refresh.as_ref() {
                    cache.invalidate_refresh(cache_key, &guard.job);
                }
                Completion {
                    packet: None,
                    outcome: RefreshOutcome::Invalidated,
                    counter: &counters.filtered,
                    source: "filtered",
                    rcode: None,
                }
            }
            Err(err) => {
                let response =
                    Bytes::from(dns::servfail_reply(&ctx.packet, ctx.info.question_end)?);
                let outcome =
                    if refresh.is_some() && crate::upstream::is_transient_refresh_error(&err) {
                        RefreshOutcome::TransientFailure
                    } else {
                        RefreshOutcome::TerminalFailure
                    };
                if refresh.is_none()
                    && err
                        .chain()
                        .any(|e| e.is::<crate::upstream::InflightCapReached>())
                {
                    counters
                        .upstream_inflight_drops
                        .fetch_add(1, Ordering::Relaxed);
                }
                Completion {
                    packet: Some(response),
                    outcome,
                    counter: &counters.upstream_err,
                    source: "upstream",
                    rcode: None,
                }
            }
        };
        if let Some(leader) = leader {
            leader.publish(packet.as_ref());
        }
        if let Some(guard) = refresh {
            guard.outcome = outcome;
            if guard.job.prefetch {
                let counter = if outcome == RefreshOutcome::Stored {
                    &counters.prefetch_successes
                } else {
                    &counters.prefetch_failures
                };
                counter.fetch_add(1, Ordering::Relaxed);
            }

            return Ok(None);
        }
        let elapsed = started.elapsed().as_micros() as u64;
        record_client_latency(state, elapsed);
        counter.fetch_add(1, Ordering::Relaxed);
        emit_slow_event(
            ctx,
            state,
            packet.as_ref().unwrap_or(&Bytes::new()),
            rcode,
            source,
            &target.server_arc,
            elapsed,
        );
        Ok(packet)
    }
}

async fn follow(
    ctx: &QueryContext,
    state: &AppState,
    target: &Rule,
    started: Instant,
    rx: tokio::sync::oneshot::Receiver<Option<Bytes>>,
) -> Result<Option<Bytes>> {
    // The leader owns transport timeouts and closes the channel on cancellation.
    let published = rx.await;
    let elapsed = started.elapsed().as_micros() as u64;
    record_client_latency(state, elapsed);
    let resp = match published {
        Ok(None) => return Ok(None),
        // Verify the question even on a key match (possible hash collision).
        Ok(Some(resp)) if dns::response_matches(&resp, ctx.question()) => {
            let id = (resp[..2] != ctx.packet[..2]).then_some(ctx.info.id);
            ctx.client_packet(resp, id)?
        }
        // Cancelled leader or unrelated response.
        _ => Bytes::from(dns::servfail_reply(&ctx.packet, ctx.info.question_end)?),
    };
    emit_slow_event(
        ctx,
        state,
        &resp,
        None,
        "singleflight",
        &target.server_arc,
        elapsed,
    );
    Ok(Some(resp))
}

impl<'a> Resolution<'a> {
    async fn exchange_filtered(&mut self, hot: &'a HotState) -> Result<Option<Answer<'a>>> {
        use crate::response_filter::FilterAction;
        let (ctx, state, target) = (self.ctx, self.state, self.target);
        let mut filters = target.filters.iter();
        let mut kind = &target.kind;
        let mut source = "upstream";
        let mut add_confirmed = true;
        // Keep one exchange future for initial, retry and terminal forward requests.
        loop {
            let response = exchange(ctx, &mut self.wires, kind, filters.as_slice()).await;

            let mut parsed = None;
            let action = if filters.len() == 0 {
                FilterAction::Accept
            } else {
                match &response {
                    Ok((resp, meta)) => {
                        apply_filters(ctx, state, &mut filters, resp, &mut parsed, *meta).await?
                    }
                    Err(_) => match filters.find(|filter| filter.upstream_error) {
                        Some(filter) => filter.action,
                        None => FilterAction::Accept,
                    },
                }
            };
            match action {
                FilterAction::Drop => return Ok(None),
                action @ (FilterAction::Accept | FilterAction::AddIp(_)) => {
                    let (packet, meta) = response?;
                    let mut add_ip = None;
                    if let (FilterAction::AddIp(idx), Some(ipset), Some(records)) =
                        (action, &state.ipset, &mut parsed)
                    {
                        let ips = records.take_answer_ips();
                        if !ips.is_empty() {
                            // Refresh leaders can also have foreground followers. Confirm
                            // before either publication path and before taking reload_lock.
                            add_confirmed = ipset.add_filter_ips(target.index, idx, ips).await;
                            add_ip = Some(idx);
                        }
                    }
                    return Ok(Some(Answer {
                        packet,
                        meta,
                        kind,
                        source,
                        parsed,
                        add_ip_filter: add_ip,
                        add_confirmed,
                    }));
                }
                action @ (FilterAction::Retry(i) | FilterAction::Forward(i)) => {
                    source = "forwarded";
                    kind = &hot.servers[i].kind;
                    if matches!(action, FilterAction::Forward(_)) {
                        filters = [].iter();
                    }
                }
            }
        }
    }

    fn commit_answer(
        &mut self,
        cache: &DnsCache,
        answer: &mut Answer<'_>,
        refresh: Option<&RefreshGuard>,
    ) -> RefreshOutcome {
        let (ctx, state, target) = (self.ctx, self.state, self.target);
        let variant = ctx.probe.variant;
        let resp = &answer.packet;
        let mut upstream_servfail = false;
        let write = if answer.add_confirmed && target.cache_response && !variant.has_extra_opts {
            // After a terminal forward only TTLs are needed. Reuse any filter parse.
            let parsed = answer.parsed.take().unwrap_or_else(|| {
                dns::ParsedResponse::parse_checked(
                    resp,
                    ctx.info.question_end,
                    dns::ResponseNeeds::default().with_ttl(true),
                    Some(answer.meta),
                )
            });
            upstream_servfail = refresh.is_some()
                && matches!(answer.kind, ServerKind::Upstream(_))
                && parsed.is_valid_servfail(resp);
            let mut cache_policy = target.cache_policy;
            // Keep the matched rule's policy but honor the answering server's RCODE TTL.
            if let ServerKind::Fixed(set) = answer.kind {
                if set.answers.is_empty() {
                    cache_policy.nodata_ttl = set.rcode_ttl;
                }
            }
            let rule_id = u16::try_from(target.index).unwrap_or(u16::MAX);
            // A cacheable stripped query keeps its OPT header and flags.
            let (cache_query, cache_variant) = if self.ecs_in_query {
                (
                    self.wires.stripped(&ctx.packet).as_ref(),
                    dns::QueryVariant {
                        ecs_src: None,
                        ..variant
                    },
                )
            } else {
                (ctx.packet.as_ref(), variant)
            };
            cache.add(
                crate::cache::CacheInsert {
                    key: self.cache_key,
                    qname: state.querylog.collecting().then(|| ctx.qname().clone()),
                    question_end: ctx.info.question_end,
                    query: cache_query,
                    variant: cache_variant,
                    packet: resp.as_ref(),
                    parsed: &parsed,
                    add_ip_filter: answer.add_ip_filter,
                },
                &cache_policy,
                rule_id,
                refresh.map(|g| &g.job),
            )
        } else {
            CacheWrite::NotStored
        };
        match write {
            CacheWrite::Stored => RefreshOutcome::Stored,
            CacheWrite::Invalidated => RefreshOutcome::Invalidated,
            CacheWrite::NotStored if !answer.add_confirmed || upstream_servfail => {
                RefreshOutcome::TransientFailure
            }
            CacheWrite::NotStored => RefreshOutcome::TerminalFailure,
        }
    }
}

/// Consume filters through the first match. A retry resumes at the next entry.
async fn apply_filters(
    ctx: &QueryContext,
    state: &AppState,
    filters: &mut std::slice::Iter<'_, crate::response_filter::ResponseFilter>,
    resp: &[u8],
    parsed: &mut Option<dns::ParsedResponse>,
    meta: dns::ResponseMeta,
) -> Result<crate::response_filter::FilterAction> {
    use crate::response_filter::FilterAction;
    let end = ctx.info.question_end;
    let qclass = dns::question_qclass(resp, end);
    for filter in filters {
        if !filter.matches_header(meta.rcode, qclass)
            || !filter.matches_records(resp, end, parsed, meta)
        {
            continue;
        }
        if let Some(records) = parsed.as_ref() {
            let matcher = &filter.answer_ip;
            if !matcher.is_empty() {
                let Some(ipset) = &state.ipset else {
                    continue;
                };
                let ips = records.ip_test_slice(matcher.include_additional);
                let mut progress = Default::default();
                let matched = match ipset.try_matches_answer_ip(matcher, ips, &mut progress) {
                    Some(matched) => matched,
                    None => ipset.queue_answer_ip(matcher, ips, progress).await?,
                };
                if !matched {
                    continue;
                }
            }
        }
        return Ok(filter.action);
    }
    Ok(FilterAction::Accept)
}

#[inline]
fn record_client_latency(state: &AppState, elapsed_us: u64) {
    state
        .querylog
        .counters
        .rtt_sum_us
        .fetch_add(elapsed_us, Ordering::Relaxed);
    state
        .querylog
        .counters
        .rtt_count
        .fetch_add(1, Ordering::Relaxed);
}

fn emit_slow_event(
    ctx: &QueryContext,
    state: &AppState,
    resp: &Bytes,
    rcode: Option<u16>,
    source: &'static str,
    upstream: &Arc<str>,
    elapsed_us: u64,
) {
    let peer = ctx.peer;
    let ql = &state.querylog;
    if !ql.collecting() {
        return;
    }
    ql.try_emit_with(|| crate::querylog::QueryLogEvent {
        seq: 0,
        unix_micros: crate::querylog::unix_micros_now(),
        client: peer.ip(),
        client_port: peer.port(),
        qname: ctx.qname().clone(),
        qtype: ctx.info.qtype,
        rcode: rcode.unwrap_or_else(|| dns::rcode(resp)),
        elapsed_us,
        response_bytes: resp.len() as u32,
        source,
        upstream: Some(upstream.clone()),
    });
}
