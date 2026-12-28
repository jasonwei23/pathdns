//! DNS query pipeline: fast path (parse → opcode/qclass checks → cache), slow path
//! (classify → rule filter chain → upstream → cache store).
//!
//! Listener code owns sockets and framing; this module owns packet lifecycle after a DNS
//! message has been received.

use crate::cache::CacheKey;
use crate::config::FixedAnswer;
use crate::dns;
use crate::server::{AppState, HotState, Rule};
use crate::singleflight;
use crate::upstream::ClientProto;
use anyhow::{anyhow, Result};
use bytes::{Bytes, BytesMut};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct QueryContext {
    packet: Bytes,
    info: dns::FastQueryInfo,
    probe: crate::cache::CacheProbe,
    qname: std::sync::OnceLock<Arc<str>>,
    peer: SocketAddr,
    proto: ClientProto,
}

impl QueryContext {
    /// Raw DNS question bytes (qname + qtype + qclass), used as the cache/singleflight key.
    fn question(&self) -> &[u8] {
        &self.packet[12..self.info.question_end]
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

/// Fast path (cache hit / local rejection): writes the response into `arena`
/// and hands it out as a zero-copy `Bytes` — see [`ResponseArena`].
pub(crate) fn try_fast_path_into(
    packet: &[u8],
    peer: SocketAddr,
    proto: ClientProto,
    state: &Arc<AppState>,
    hot: &Arc<HotState>,
    arena: &mut ResponseArena,
) -> FastPathOutcome {
    let ql = &state.querylog;
    let collecting = ql.collecting();
    let t0 = collecting.then(Instant::now);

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
    let (hit, probe) =
        hot.cache
            .get_into_with_ecs_fallback(packet, &fast_info, arena.buf_mut(), collecting);
    // The stripped probe also finds ordinary EDNS queries with no ECS.
    // Only a route independent of the client subnet can share that answer.
    if let Some(meta) = hit.filter(|meta| {
        if meta.stale
            && !hot.rules.get(usize::from(meta.rule_id)).is_some_and(|r| {
                r.cache_response && matches!(r.kind, crate::server::ServerKind::Upstream(_))
            })
        {
            return false;
        }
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
        // `meta.qname` is Some exactly when `collecting` was passed into the
        // lookup above; destructuring keeps the two in lockstep.
        if let Some(qname) = meta.qname {
            ql.try_emit_with(|| crate::querylog::QueryLogEvent {
                seq: 0,
                unix_micros: crate::querylog::unix_micros_now(),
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
            });
        }
        if let Some(refresh) = meta.refresh.filter(|_| meta.rule_id != u16::MAX) {
            let index = usize::from(meta.rule_id);
            if hot.rules.get(index).is_some_and(|r| {
                r.cache_response && matches!(r.kind, crate::server::ServerKind::Upstream(_))
            }) {
                if let Some(permit) = state
                    .prefetch_limit
                    .clone()
                    .try_acquire_owned()
                    .ok()
                    .filter(|_| refresh.claim())
                {
                    let state = state.clone();
                    let hot = hot.clone();
                    let ctx = QueryContext {
                        packet: Bytes::copy_from_slice(packet),
                        info: fast_info,
                        probe,
                        qname: Default::default(),
                        peer,
                        proto,
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = exchange_with_dedupe(
                            &ctx,
                            &state,
                            &hot,
                            &hot.rules[index],
                            Some(&refresh),
                        )
                        .await;
                        refresh.finish();
                    });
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
///
/// `pre_permit`: a semaphore permit acquired BEFORE spawning the task (UDP path).
/// Pass `None` for the TCP path — the permit is acquired inside the function.
pub(crate) async fn handle_packet_slow_preparsed(
    packet: Bytes,
    peer: SocketAddr,
    proto: ClientProto,
    state: Arc<AppState>,
    info: dns::FastQueryInfo,
    probe: crate::cache::CacheProbe,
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
    let ctx = QueryContext {
        packet,
        info,
        probe,
        qname: Default::default(),
        peer,
        proto,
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
    let exchange = exchange_with_dedupe(&ctx, &state, &hot, target, None);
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
async fn exchange(ctx: &QueryContext, kind: &crate::server::ServerKind) -> Result<Bytes> {
    match kind {
        crate::server::ServerKind::Upstream(pool) => {
            pool.exchange_preparsed(
                ctx.packet.clone(),
                ctx.info.id,
                ctx.proto,
                ctx.info.question_end,
            )
            .await
        }
        crate::server::ServerKind::Fixed(set) => {
            synth_fixed_answer(&ctx.packet, ctx.info.question_end, ctx.info.qtype, set)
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
    ctx: &QueryContext,
    state: &Arc<AppState>,
    hot: &HotState,
    target: &Rule,
    refresh: Option<&crate::cache::Refresh>,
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
    let ck = (!variant.has_extra_opts).then_some(cache_key);
    let waiter = match ck {
        Some(key) => singleflight::register(&hot.remote_inflight, key)?,
        None => None,
    };

    if let Some(rx) = waiter {
        if refresh.is_some() {
            return Ok(None);
        }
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
                emit_slow_event(
                    ctx,
                    state,
                    &servfail,
                    "singleflight",
                    &target.server_arc,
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
            return Ok(None);
        };
        let elapsed = started.elapsed().as_micros() as u64;
        // Guard against 64-bit hash collision: the leader may have resolved a different
        // question. Verify the response question section matches ours (case-insensitively,
        // since DNS names are compared case-insensitively and some upstreams normalise
        // case in their reply).
        if !dns::response_matches(&resp, ctx.question()) {
            let servfail = Bytes::from(
                dns::servfail_reply(&ctx.packet, ctx.info.question_end).unwrap_or_default(),
            );
            record_client_latency(state, elapsed);
            emit_slow_event(
                ctx,
                state,
                &servfail,
                "singleflight",
                &target.server_arc,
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
        emit_slow_event(
            ctx,
            state,
            &resp,
            "singleflight",
            &target.server_arc,
            elapsed,
        );
        return Ok(Some(resp));
    }
    // If the leader task is cancelled while awaiting upstream I/O, Drop removes
    // the table entry so later callers can become the new leader instead of waiting forever.
    let mut leader = ck.map(|key| SingleflightLeader {
        table: &hot.remote_inflight,
        key,
        published: false,
    });

    let mut filters = target.filters.iter().enumerate();
    let mut kind = &target.kind;
    let mut forwarded_idx = None;
    let mut terminal = false;
    // Keep one exchange future for initial, retry and terminal forward requests.
    let result = loop {
        let response = exchange(ctx, kind).await;
        if terminal || filters.len() == 0 {
            break response.map(|resp| Some((resp, None, None)));
        }
        let mut parsed = None;
        let action = match &response {
            Ok(resp) => apply_filters(ctx, state, target, &mut filters, resp, &mut parsed).await,
            Err(_) => match filters.find(|(_, filter)| filter.upstream_error) {
                Some((_, filter)) => Ok((filter.action, None)),
                None => Ok((FilterAction::Accept, None)),
            },
        };
        use crate::response_filter::FilterAction;
        match action {
            Err(e) => break Err(e),
            Ok((FilterAction::Drop, _)) => break Ok(None),
            Ok((FilterAction::Accept, add_ip)) => {
                break response.map(|resp| Some((resp, parsed, add_ip)))
            }
            Ok((action @ (FilterAction::Retry(i) | FilterAction::Forward(i)), _)) => {
                forwarded_idx = Some(i);
                kind = &hot.servers[i].kind;
                terminal = matches!(action, FilterAction::Forward(_));
            }
        }
    };

    let record_prefetch = |stored: bool| {
        if refresh.is_some_and(|job| job.prefetch) {
            let counters = &state.querylog.counters;
            let counter = if stored {
                &counters.prefetch_successes
            } else {
                &counters.prefetch_failures
            };
            counter.fetch_add(1, Ordering::Relaxed);
        }
    };

    match result {
        Ok(Some((resp, parsed, add_ip_filter))) => {
            let source = if forwarded_idx.is_some() {
                "forwarded"
            } else {
                "upstream"
            };
            // Write to the cache owned by the routing snapshot that resolved this query.
            let stored = if target.cache_response && !variant.has_extra_opts {
                // After a terminal forward only TTLs are needed. Reuse any filter parse.
                let parsed = parsed.unwrap_or_else(|| {
                    dns::ParsedResponse::parse_with_needs(
                        &resp,
                        ctx.info.question_end,
                        dns::ResponseNeeds::default().with_ttl(true),
                    )
                });
                let mut cache_policy = target.cache_policy;
                // Keep the matched rule's policy but honor the answering server's RCODE TTL.
                if let crate::server::ServerKind::Fixed(set) = kind {
                    if set.answers.is_empty() {
                        cache_policy.nodata_ttl = set.rcode_ttl;
                    }
                }
                let rule_id = u16::try_from(target.index).unwrap_or(u16::MAX);
                // Cache insertion copies synchronously. Only stripping ECS needs
                // a separate query buffer and a fresh variant.
                let stripped = if ecs_in_query {
                    dns::strip_edns_ecs(&ctx.packet)
                } else {
                    None
                };
                let (cache_query, cache_variant) = match stripped.as_deref() {
                    Some(q) => (q, dns::extract_variant(q, ctx.info.question_end)),
                    None => (ctx.packet.as_ref(), variant),
                };
                hot.cache.add(
                    crate::cache::CacheInsert {
                        key: cache_key,
                        qname: state.querylog.collecting().then(|| ctx.qname().clone()),
                        question_end: ctx.info.question_end,
                        query: cache_query,
                        variant: cache_variant,
                        packet: resp.as_ref(),
                        parsed: &parsed,
                        add_ip_filter,
                    },
                    &cache_policy,
                    rule_id,
                )
            } else {
                false
            };
            // Most upstreams echo the original question verbatim.
            let resp = if &resp[12..ctx.info.question_end] == ctx.question() {
                resp
            } else {
                let mut buf = BytesMut::from(resp);
                buf[12..ctx.info.question_end].copy_from_slice(ctx.question());
                buf.freeze()
            };
            if let Some(leader) = leader.as_mut() {
                singleflight::publish_bytes(leader.table, &leader.key, &resp);
                leader.published = true;
            }
            if refresh.is_some() {
                record_prefetch(stored);
                return Ok(None);
            }
            let elapsed = started.elapsed().as_micros() as u64;
            record_client_latency(state, elapsed);
            state
                .querylog
                .counters
                .upstream_ok
                .fetch_add(1, Ordering::Relaxed);
            emit_slow_event(ctx, state, &resp, source, &target.server_arc, elapsed);
            Ok(Some(resp))
        }
        Ok(None) => {
            if let (Some(key), Some(refresh)) = (ck, refresh) {
                hot.cache.invalidate_refresh(key, refresh);
            }
            if let Some(leader) = leader.as_mut() {
                singleflight::publish_drop(leader.table, &leader.key);
                leader.published = true;
            }
            if refresh.is_some() {
                record_prefetch(false);
                return Ok(None);
            }
            let elapsed = started.elapsed().as_micros() as u64;
            record_client_latency(state, elapsed);
            state
                .querylog
                .counters
                .filtered
                .fetch_add(1, Ordering::Relaxed);
            emit_slow_event(
                ctx,
                state,
                &Bytes::new(),
                "filtered",
                &target.server_arc,
                elapsed,
            );
            Ok(None)
        }
        Err(err) => {
            let response = Bytes::from(dns::servfail_reply(&ctx.packet, ctx.info.question_end)?);
            if let Some(leader) = leader.as_mut() {
                singleflight::publish_bytes(leader.table, &leader.key, &response);
                leader.published = true;
            }
            if refresh.is_some() {
                record_prefetch(false);
                return Ok(None);
            }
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
                ctx,
                state,
                &response,
                "upstream",
                &target.server_arc,
                elapsed,
            );
            Ok(Some(response))
        }
    }
}

/// Consume filters through the first match. A retry resumes at the next entry.
async fn apply_filters(
    ctx: &QueryContext,
    state: &AppState,
    rule: &Rule,
    filters: &mut std::iter::Enumerate<
        std::slice::Iter<'_, crate::response_filter::ResponseFilter>,
    >,
    resp: &[u8],
    parsed: &mut Option<dns::ParsedResponse>,
) -> Result<(crate::response_filter::FilterAction, Option<usize>)> {
    use crate::response_filter::FilterAction;
    let end = ctx.info.question_end;
    let mut rcode = None;
    let qclass = dns::question_qclass(resp, end);
    for (idx, filter) in filters {
        let code = if filter.response_rcode == 0 {
            0
        } else {
            *rcode.get_or_insert_with(|| dns::rcode(resp))
        };
        if !filter.matches_header(code, qclass) || !filter.matches_records(resp, end, parsed) {
            continue;
        }
        let mut add_ip = None;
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
            if filter.add_ip {
                if let Some(ipset) = &state.ipset {
                    let ips = records.answer_ips();
                    if !ips.is_empty() {
                        ipset.add_filter_ips(rule.index, idx, ips);
                        add_ip = Some(idx);
                    }
                }
            }
        }
        return Ok((filter.action, add_ip));
    }
    Ok((FilterAction::Accept, None))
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
        rcode: dns::rcode(resp),
        elapsed_us,
        response_bytes: resp.len() as u32,
        source,
        upstream: Some(upstream.clone()),
    });
}
