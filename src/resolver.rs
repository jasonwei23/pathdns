//! DNS query pipeline: fast path (parse → opcode/qclass checks → cache), slow path
//! (classify → rule filter chain → upstream → cache store).
//!
//! Listener code owns sockets and framing; this module owns packet lifecycle after a DNS
//! message has been received.

use crate::cache::{cache_key_with_variant_from_qname_hash, CacheKey};
use crate::config::FixedAnswer;
use crate::dns;
use crate::server::{AppState, HotState, Rule};
use crate::singleflight;
use crate::upstream::ClientProto;
use anyhow::{anyhow, Result};
use bytes::{Bytes, BytesMut};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Rate-limit state for upstream-failure warnings (shared across all targets).
static UPSTREAM_FAIL_LAST_WARN: AtomicU64 = AtomicU64::new(0);

struct QueryContext {
    packet: Bytes,
    info: dns::QueryInfo,
    peer: SocketAddr,
    proto: ClientProto,
}

impl QueryContext {
    /// Raw DNS question bytes (qname + qtype + qclass), used as the cache/singleflight key.
    fn question(&self) -> &[u8] {
        &self.packet[12..self.info.question_end]
    }

    /// Materialize the routing qname into the lazy slot if absent, returning a
    /// borrow. The packet was already validated by `parse_query_fast`, so
    /// `qname_from_question` cannot fail here; an empty fallback keeps the
    /// hot path free of unwrap/expect if that ever changes.
    fn ensure_qname(&mut self) -> &Arc<str> {
        if self.info.qname.is_none() {
            let q = dns::qname_from_question(&self.packet, self.info.question_end)
                .unwrap_or_else(|_| Arc::from(""));
            self.info.qname = Some(q);
        }
        // `is_none` was just handled above, so this is always `Some`.
        self.info.qname.as_ref().unwrap_or_else(|| unreachable!())
    }

    /// An owned clone of the qname, materializing from the packet if the lazy
    /// slot is still empty. Cheap `Arc` clone in the common (already-present)
    /// case; used at the cache-store and querylog-emit sites, which only run
    /// when the qname was already materialized by routing/guard anyway.
    fn qname_owned(&self) -> Arc<str> {
        self.info.qname.clone().unwrap_or_else(|| {
            dns::qname_from_question(&self.packet, self.info.question_end)
                .unwrap_or_else(|_| Arc::from(""))
        })
    }
}

struct SingleflightLeader<'a> {
    table: &'a singleflight::InflightTable,
    key: CacheKey,
    /// Set to true after publish_bytes removes the key so Drop does not
    /// accidentally evict a newly registered leader for the same key.
    published: bool,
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

/// Fast path (cache hit / local rejection): writes the response into `arena`
/// and hands it out as a zero-copy `Bytes` — see [`ResponseArena`].
pub(crate) fn try_fast_path_into(
    packet: &[u8],
    peer: SocketAddr,
    proto: ClientProto,
    state: &AppState,
    arena: &mut ResponseArena,
) -> FastPathOutcome {
    let collecting = state.querylog.collecting();
    let t0 = collecting.then(Instant::now);

    // Non-QUERY opcodes: return NOTIMP per RFC 1035. Requires a full 12-byte header
    // (matching notimp_opcode_reply's own guard) so a 3-11 byte malformed packet
    // falls through to parse_query_fast's length check and is silently dropped,
    // rather than this branch handing back an empty (zero-length) UDP datagram.
    if packet.len() >= 12 && (packet[2] & 0x80) == 0 && (packet[2] >> 3) & 0x0f != 0 {
        record_query_received(&state.querylog, proto);
        return FastPathOutcome::Response {
            resp: Bytes::from(dns::notimp_opcode_reply(packet)),
        };
    }

    let fast_info = match dns::parse_query_fast(packet) {
        Ok(info) => info,
        Err(_) => return FastPathOutcome::Drop,
    };
    record_query_received(&state.querylog, proto);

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
    let hot = state.hot.load();
    let (hit, probe) =
        hot.cache
            .get_into_with_ecs_fallback(packet, &fast_info, arena.buf_mut(), collecting);
    // The stripped probe also finds ordinary EDNS queries with no ECS.
    // Only a route independent of the client subnet can share that answer.
    if let Some(meta) = hit.filter(|meta| {
        probe.stripped_key.is_none()
            || hot
                .rules
                .get(usize::from(meta.rule_id))
                .is_some_and(|r| r.strip_ecs)
    }) {
        let ql = &state.querylog;
        ql.counters.cache_hits.fetch_add(1, Ordering::Relaxed);
        // `meta.qname` is Some exactly when `collecting` was passed into the
        // lookup above; destructuring keeps the two in lockstep.
        if let Some(qname) = meta.qname {
            ql.try_emit_with(|seq| crate::querylog::QueryLogEvent {
                seq,
                unix_micros: crate::querylog::unix_micros_now(),
                client: peer.ip(),
                client_port: peer.port(),
                qname,
                qtype: fast_info.qtype,
                rcode: dns::rcode(arena.buf()),
                elapsed_us: t0.map_or(0, |t| t.elapsed().as_micros() as u64),
                response_bytes: arena.buf().len() as u32,
                source: "cache",
                upstream: upstream_name_for_rule_id(meta.rule_id, &hot),
            });
        }
        return FastPathOutcome::Response { resp: arena.take() };
    }

    FastPathOutcome::Miss {
        info: fast_info,
        probe,
    }
}

/// Slow path for cache misses. Skips the fast-path check and reuses the already
/// parsed header/question offsets from `try_fast_path`.
///
/// `pre_permit`: a semaphore permit acquired BEFORE spawning the task (UDP path).
/// Pass `None` for the TCP path — the permit is acquired inside the function.
pub(crate) async fn handle_packet_slow_preparsed(
    packet: Bytes,
    peer: SocketAddr,
    proto: ClientProto,
    state: Arc<AppState>,
    fast_info: dns::FastQueryInfo,
    probe: crate::cache::CacheProbe,
    pre_permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> Result<Option<Bytes>> {
    let mut info = match dns::parse_query_from_fast(&packet, fast_info, probe.variant) {
        Ok(info) => info,
        Err(_) => return Ok(None),
    };
    // Reuse the cache key(s) the fast-path probe already computed, so the slow
    // path doesn't recompute the key-tail hash for singleflight / cache write.
    info.precomputed_cache_keys = Some((probe.regular_key, probe.stripped_key));
    handle_packet_slow_with_info(packet, peer, proto, state, info, pre_permit).await
}

async fn handle_packet_slow_with_info(
    packet: Bytes,
    peer: SocketAddr,
    proto: ClientProto,
    state: Arc<AppState>,
    info: dns::QueryInfo,
    pre_permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> Result<Option<Bytes>> {
    // Use a pre-acquired permit (UDP path, acquired before spawn) or acquire one now (TCP path).
    let permit = match pre_permit {
        Some(p) => p,
        None => match state.limit.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                // Queue mode: wait up to inflight_queue_ms for a permit before hard-dropping.
                let queue_ms = state.hot.load().cfg.inflight_queue_ms;
                let acquired = if queue_ms > 0 {
                    state
                        .querylog
                        .counters
                        .inflight_queued
                        .fetch_add(1, Ordering::Relaxed);
                    let wait = Duration::from_millis(queue_ms);
                    tokio::time::timeout(wait, state.limit.clone().acquire_owned())
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                } else {
                    None
                };
                match acquired {
                    Some(permit) => permit,
                    None => {
                        state
                            .querylog
                            .counters
                            .inflight_drops
                            .fetch_add(1, Ordering::Relaxed);
                        let servfail = dns::servfail_reply(&packet, info.question_end)
                            .map(Bytes::from)
                            .ok();
                        return Ok(servfail);
                    }
                }
            }
        },
    };

    let _permit = permit;
    resolve_query(
        QueryContext {
            packet,
            info,
            peer,
            proto,
        },
        &state,
    )
    .await
}

async fn resolve_query(mut ctx: QueryContext, state: &Arc<AppState>) -> Result<Option<Bytes>> {
    let hot = state.hot.load_full();
    // The qname *string* is only needed if a consumer downstream reads it: a
    // cache store keeps it on the entry, and a querylog event logs it. Routing
    // itself needs it only when the decision is name-dependent (below). When
    // none of these hold — a constant-route, cache-off, querylog-off forward —
    // the string is never built, saving an allocation per query.
    let need_qname_downstream = hot.cache.is_enabled() || state.querylog.collecting();

    let target = if hot.rules.len() == 1 {
        if need_qname_downstream {
            ctx.ensure_qname();
        }
        hot.rules.first()
    } else {
        hot.routing_index.route(&hot.rules, ctx.ensure_qname())
    }
    .ok_or_else(|| anyhow!("missing catch-all rule"))?;
    // Box this sub-future: it fans out into the full singleflight + filter +
    // upstream-exchange chain. Boxing puts that state on the heap so each
    // ancestor's poll frame holds only a pointer, keeping the synchronous poll
    // stack shallow (unoptimized debug frames otherwise overflow the worker
    // stack — see the runtime builder in lib.rs).
    Box::pin(exchange_with_dedupe(ctx, state, &hot, target)).await
}

/// Resolve one `ServerKind`: a real exchange against its upstream pool, or a
/// local synthesis for a fixed answer (no network I/O, never fails).
async fn exchange_kind(
    packet: Bytes,
    question_end: usize,
    qtype: u16,
    client_id: u16,
    client_proto: ClientProto,
    kind: &crate::server::ServerKind,
) -> Result<Bytes> {
    match kind {
        crate::server::ServerKind::Upstream(pool) => {
            pool.exchange_observed(packet, client_id, client_proto)
                .await
        }
        crate::server::ServerKind::Fixed(set) => {
            synth_fixed_answer(&packet, question_end, qtype, set)
        }
    }
}

/// Synthesise a response for a fixed-answer `route.servers` entry: A/AAAA
/// records, or an RCODE/empty reply. Mirrors the DNS-record-building the old
/// `route.answer` map used, minus CNAME (dropped — see `FixedAnswer`).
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

async fn exchange_with_dedupe(
    ctx: QueryContext,
    state: &Arc<AppState>,
    hot: &HotState,
    target: &Rule,
) -> Result<Option<Bytes>> {
    let started = Instant::now();
    // Reuse the EDNS variant the fast path already parsed while checking the
    // cache (see `dns::QueryInfo::variant`) for cache-key selection and the
    // strip-mode cache-write decision, instead of re-parsing it here.
    let variant = ctx.info.variant;
    let ecs_in_query = target.strip_ecs && variant.ecs_src.is_some();
    // Reuse the key the fast-path probe already computed for this exact
    // (query, variant, strip) combination; recompute only if this query didn't
    // come through the fast-path miss route (then `precomputed_cache_keys` is
    // None). When `ecs_in_query`, the probe necessarily computed the stripped
    // key, so the `regular_key` fallback below is never taken in that arm.
    let ck = match ctx.info.precomputed_cache_keys {
        Some((regular_key, stripped_key)) => {
            if ecs_in_query {
                stripped_key.unwrap_or(regular_key)
            } else {
                regular_key
            }
        }
        None => cache_key_with_variant_from_qname_hash(
            &ctx.packet,
            ctx.info.question_end,
            ctx.info.qname_wire_hash,
            ctx.info.qname_wire_hash_end,
            &variant,
            ecs_in_query,
        ),
    };
    let waiter = singleflight::register(&hot.remote_inflight, ck)?;

    if let Some(rx) = waiter {
        // Allow each retry and a possible terminal forward their own hedge delay.
        let exchanges = target.max_exchanges;
        let cfg = &hot.cfg;
        let deadline = (cfg.timeout + cfg.hedge_delay.unwrap_or_default()) * exchanges
            + Duration::from_secs(1);
        let published = match tokio::time::timeout(deadline, rx).await {
            Ok(Ok(published)) => published,
            // Covers both Err(_timeout) and Ok(Err(_)) — the leader was removed
            // without publishing (upstream error or cancellation); only this
            // path needs a synthesized SERVFAIL, so it's built here instead of
            // unconditionally before the timeout on the common success path.
            _ => {
                let servfail = Bytes::from(
                    dns::servfail_reply(&ctx.packet, ctx.info.question_end).unwrap_or_default(),
                );
                let elapsed = started.elapsed().as_micros() as u64;
                record_client_latency(state, elapsed);
                record_singleflight_hit(state);
                emit_slow_event(
                    &ctx,
                    state,
                    &servfail,
                    "singleflight",
                    Some(target.server_arc.clone()),
                    elapsed,
                );
                return Ok(Some(servfail));
            }
        };
        let Some(resp) = published else {
            // The leader's rule filter decided to drop this query (not an error);
            // followers get the same outcome instead of a synthesized SERVFAIL.
            let elapsed = started.elapsed().as_micros() as u64;
            record_client_latency(state, elapsed);
            record_singleflight_hit(state);
            return Ok(None);
        };
        let elapsed = started.elapsed().as_micros() as u64;
        // Guard against 64-bit hash collision: the leader may have resolved a different
        // question. Verify the response question section matches ours (case-insensitively,
        // since DNS names are compared case-insensitively and some upstreams normalise
        // case in their reply).
        let leader_qend = dns::question_end(&resp);
        if leader_qend != Some(ctx.info.question_end)
            || resp.len() < ctx.info.question_end
            || !resp[12..ctx.info.question_end].eq_ignore_ascii_case(ctx.question())
        {
            let servfail = Bytes::from(
                dns::servfail_reply(&ctx.packet, ctx.info.question_end).unwrap_or_default(),
            );
            record_client_latency(state, elapsed);
            record_singleflight_hit(state);
            emit_slow_event(
                &ctx,
                state,
                &servfail,
                "singleflight",
                Some(target.server_arc.clone()),
                elapsed,
            );
            return Ok(Some(servfail));
        }
        let mut resp = BytesMut::from(resp.as_ref());
        dns::set_id(&mut resp, ctx.info.id)?;
        // Restore the client's original letter case (some upstreams normalise it).
        resp[12..ctx.info.question_end].copy_from_slice(ctx.question());
        let resp = resp.freeze();
        record_client_latency(state, elapsed);
        record_singleflight_hit(state);
        emit_slow_event(
            &ctx,
            state,
            &resp,
            "singleflight",
            Some(target.server_arc.clone()),
            elapsed,
        );
        return Ok(Some(resp));
    }
    // If the leader task is cancelled while awaiting upstream I/O, Drop removes
    // the table entry so later callers can become the new leader instead of waiting forever.
    let mut _leader = SingleflightLeader {
        table: &hot.remote_inflight,
        key: ck,
        published: false,
    };

    let query_for_cache = ctx.packet.clone();
    let skip_cache = target.cache_policy.skip;
    let parse_needs = target
        .response_needs
        .with_ttl(!skip_cache && hot.cache.is_enabled());

    let response = exchange(&ctx, &target.kind).await;
    let result = if target.filters.is_empty() {
        response.map(|bytes| {
            let parsed =
                dns::ParsedResponse::parse_with_needs(&bytes, ctx.info.question_end, parse_needs);
            Some(FilteredResponse {
                resp: bytes,
                source: "upstream",
                forwarded_idx: None,
                add_ip_filter: None,
                parsed,
            })
        })
    } else {
        Box::pin(resolve_with_filters(
            &ctx,
            state,
            hot,
            target,
            response,
            parse_needs,
        ))
        .await
    };
    let upstream_name = target.server.as_str();
    let upstream_arc = target.server_arc.clone();

    match result {
        Ok(Some(FilteredResponse {
            resp,
            source,
            forwarded_idx,
            add_ip_filter,
            parsed,
        })) => {
            // Write to the cache owned by the routing snapshot that resolved this query.
            if !skip_cache && hot.cache.is_enabled() {
                let mut cache_policy = target.cache_policy;
                // Keep the matched rule's policy but honor the answering server's RCODE TTL.
                let kind = forwarded_idx.map_or(&target.kind, |i| &hot.servers[i].kind);
                if let crate::server::ServerKind::Fixed(set) = kind {
                    if set.answers.is_empty() {
                        cache_policy.nodata_ttl = set.rcode_ttl;
                    }
                }
                let rule_id = u16::try_from(target.index).unwrap_or(u16::MAX);
                // `variant` was computed once above (for `ecs_in_query`/`ck`) against
                // `ctx.packet`. When ECS isn't being stripped for storage, the stored
                // query is byte-identical to `ctx.packet`, so reuse `variant` instead of
                // a second `extract_variant` pass in `DnsCache::add`; only the branch
                // where stripping actually changes the bytes needs a fresh one.
                let (cache_query, cache_variant): (bytes::Bytes, dns::QueryVariant) =
                    if ecs_in_query {
                        match dns::strip_edns_ecs(&query_for_cache) {
                            Some(stripped) => {
                                let stripped = bytes::Bytes::from(stripped);
                                let v = dns::extract_variant(&stripped, ctx.info.question_end);
                                (stripped, v)
                            }
                            None => (query_for_cache, variant),
                        }
                    } else {
                        (query_for_cache, variant)
                    };
                hot.cache.add(
                    crate::cache::CacheInsert {
                        key: ck,
                        qname: ctx.qname_owned(),
                        question_end: ctx.info.question_end,
                        query: cache_query,
                        variant: cache_variant,
                        packet: resp.as_ref(),
                        parsed: &parsed,
                        add_ip_filter,
                    },
                    &cache_policy,
                    rule_id,
                );
            }
            // Restore the client's original QNAME letter case (some upstreams normalise
            // it) before sending to this client and publishing to singleflight waiters.
            // `resp` is uniquely owned here (only borrowed above), so `BytesMut::from`
            // takes it by value for a zero-copy conversion instead of a full memcpy.
            let mut resp_mut = BytesMut::from(resp);
            resp_mut[12..ctx.info.question_end].copy_from_slice(ctx.question());
            let resp = resp_mut.freeze();
            singleflight::publish_bytes(&hot.remote_inflight, &ck, resp.clone());
            _leader.published = true;
            let elapsed = started.elapsed().as_micros() as u64;
            record_client_latency(state, elapsed);
            state
                .querylog
                .counters
                .upstream_ok
                .fetch_add(1, Ordering::Relaxed);
            emit_slow_event(&ctx, state, &resp, source, Some(upstream_arc), elapsed);
            Ok(Some(resp))
        }
        Ok(None) => {
            singleflight::publish_drop(&hot.remote_inflight, &ck);
            _leader.published = true;
            let elapsed = started.elapsed().as_micros() as u64;
            record_client_latency(state, elapsed);
            state
                .querylog
                .counters
                .filtered
                .fetch_add(1, Ordering::Relaxed);
            emit_slow_event(
                &ctx,
                state,
                &Bytes::new(),
                "filtered",
                Some(upstream_arc),
                elapsed,
            );
            Ok(None)
        }
        Err(err) => {
            crate::warn_rate_limited!(
                &UPSTREAM_FAIL_LAST_WARN,
                10,
                "dns event=upstream_failed target={} error={err:#}",
                upstream_name
            );
            let servfail = match dns::servfail_reply(&query_for_cache, ctx.info.question_end) {
                Ok(pkt) => pkt,
                Err(_) => return Err(err),
            };
            let servfail = Bytes::from(servfail);
            singleflight::publish_bytes(&hot.remote_inflight, &ck, servfail.clone());
            _leader.published = true;
            let elapsed = started.elapsed().as_micros() as u64;
            record_client_latency(state, elapsed);
            state
                .querylog
                .counters
                .upstream_err
                .fetch_add(1, Ordering::Relaxed);
            // Distinguish saturation of the per-upstream inflight cap from
            // other upstream failures so it is diagnosable on the API.
            if err
                .chain()
                .any(|e| e.is::<crate::upstream::InflightCapReached>())
            {
                state
                    .querylog
                    .counters
                    .upstream_inflight_drops
                    .fetch_add(1, Ordering::Relaxed);
            }
            emit_slow_event(
                &ctx,
                state,
                &servfail,
                "upstream",
                Some(upstream_arc),
                elapsed,
            );
            Ok(Some(servfail))
        }
    }
}

/// Outcome of driving a rule (and its `filter`, if any) to completion.
struct FilteredResponse {
    resp: Bytes,
    source: &'static str,
    forwarded_idx: Option<usize>,
    add_ip_filter: Option<usize>,
    parsed: dns::ParsedResponse,
}

async fn exchange(ctx: &QueryContext, kind: &crate::server::ServerKind) -> Result<Bytes> {
    exchange_kind(
        ctx.packet.clone(),
        ctx.info.question_end,
        ctx.info.qtype,
        ctx.info.id,
        ctx.proto,
        kind,
    )
    .await
}

async fn resolve_with_filters(
    ctx: &QueryContext,
    state: &Arc<AppState>,
    hot: &HotState,
    rule: &Rule,
    mut result: Result<Bytes>,
    parse_needs: dns::ResponseNeeds,
) -> Result<Option<FilteredResponse>> {
    use crate::response_filter::FilterAction;
    let mut forwarded_idx = None;
    let mut add_ip_filter = None;
    let mut parsed: Option<dns::ParsedResponse> = None;
    for (filter_idx, filter) in rule.filters.iter().enumerate() {
        match &result {
            Err(_) if !filter.upstream_error => continue,
            Err(_) => {}
            Ok(resp) => {
                let parsed_resp = parsed.get_or_insert_with(|| {
                    dns::ParsedResponse::parse_with_needs(resp, ctx.info.question_end, parse_needs)
                });
                if !filter.matches_without_answer_ip(parsed_resp) {
                    continue;
                }
                if !filter.answer_ip.is_empty() {
                    let ips =
                        parsed_resp.answer_ips_for_ip_test(filter.answer_ip.include_additional);
                    if !answer_ip_matches(state, &filter.answer_ip, ips).await? {
                        continue;
                    }
                }
            }
        }
        match filter.action {
            FilterAction::Drop => return Ok(None),
            FilterAction::Forward(i) | FilterAction::Retry(i) => {
                result = exchange(ctx, &hot.servers[i].kind).await;
                parsed = None;
                forwarded_idx = Some(i);
                if matches!(filter.action, FilterAction::Forward(_)) {
                    break;
                }
            }
            FilterAction::Accept => {
                if let (true, Some(ipset), Ok(resp)) = (filter.add_ip, &state.ipset, &result) {
                    let parsed_resp = parsed.get_or_insert_with(|| {
                        dns::ParsedResponse::parse_with_needs(
                            resp,
                            ctx.info.question_end,
                            parse_needs,
                        )
                    });
                    let ips = parsed_resp.answer_ips();
                    if !ips.is_empty() {
                        ipset.add_filter_ips(rule.index, filter_idx, ips);
                        add_ip_filter = Some(filter_idx);
                    }
                }
                break;
            }
        }
    }
    let source = if forwarded_idx.is_some() {
        "forwarded"
    } else {
        "upstream"
    };
    let resp = result?;
    let parsed = parsed.unwrap_or_else(|| {
        dns::ParsedResponse::parse_with_needs(&resp, ctx.info.question_end, parse_needs)
    });
    Ok(Some(FilteredResponse {
        resp,
        source,
        forwarded_idx,
        add_ip_filter,
        parsed,
    }))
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

fn record_singleflight_hit(state: &AppState) {
    state
        .querylog
        .counters
        .singleflight_hits
        .fetch_add(1, Ordering::Relaxed);
}

fn emit_slow_event(
    ctx: &QueryContext,
    state: &AppState,
    resp: &Bytes,
    source: &'static str,
    upstream: Option<Arc<str>>,
    elapsed_us: u64,
) {
    let peer = ctx.peer;
    let ql = &state.querylog;
    if !ql.collecting() {
        return;
    }
    ql.try_emit_with(|seq| crate::querylog::QueryLogEvent {
        seq,
        unix_micros: crate::querylog::unix_micros_now(),
        client: peer.ip(),
        client_port: peer.port(),
        qname: ctx.qname_owned(),
        qtype: ctx.info.qtype,
        rcode: dns::rcode(resp),
        elapsed_us,
        response_bytes: resp.len() as u32,
        source,
        upstream,
    });
}

/// Evaluate an `answer-ip` nftset matcher without holding a Tokio worker on
/// Netlink I/O: first try the immediate path; otherwise submit the lookup to
/// the dedicated netlink worker pool.
async fn answer_ip_matches(
    state: &Arc<AppState>,
    matcher: &crate::config::AnswerIpMatcher,
    ips: smallvec::SmallVec<[std::net::IpAddr; 4]>,
) -> Result<bool> {
    let Some(ipset) = &state.ipset else {
        return Ok(false);
    };
    if let Some(result) = ipset.try_matches_answer_ip(matcher, &ips) {
        return result;
    }
    ipset.matches_answer_ip_async(matcher.clone(), ips).await
}
