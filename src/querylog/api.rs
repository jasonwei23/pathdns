//! Read-only JSON and NDJSON endpoints for DNS counters and optional query records.

use crate::querylog::ring::EventRing;
use crate::server::AppState;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Bound connection memory even when clients are slow.
const MAX_CONCURRENT_CONNECTIONS: usize = 256;
static CONNECTION_GATE: OnceLock<tokio::sync::Semaphore> = OnceLock::new();

pub async fn serve(
    listener: TcpListener,
    token: Option<String>,
    ring: Arc<EventRing>,
    state: Arc<AppState>,
) {
    let token = Arc::new(token);
    let gate =
        CONNECTION_GATE.get_or_init(|| tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let mut clients = tokio::task::JoinSet::new();
    let mut errors = crate::listener::ListenerErrors::default();
    loop {
        let (mut conn, _) = match errors.accept(&listener, "API accept").await {
            Ok(conn) => conn,
            Err(err) => {
                eprintln!("{err:#}");
                return;
            }
        };
        // Reject immediately (no queueing) once at the concurrent-connection cap,
        // so a flood of connections can't pile up waiting for a permit either.
        let Ok(permit) = gate.try_acquire() else {
            continue;
        };
        let ring = ring.clone();
        let state = state.clone();
        let token = token.clone();
        while clients.try_join_next().is_some() {}
        clients.spawn(async move {
            let _permit = permit;
            let Ok(Ok(req)) = tokio::time::timeout(
                Duration::from_secs(5),
                read_request(&mut conn, token.as_deref()),
            )
            .await
            else {
                return;
            };

            let (status, body) = match req {
                Request::Unauthorized => {
                    ("401 Unauthorized", br#"{"error":"unauthorized"}"#.to_vec())
                }
                Request::Stats => ("200 OK", render_stats(&state)),
                Request::NotFound => ("404 Not Found", br#"{"error":"not found"}"#.to_vec()),
                Request::Queries {
                    limit,
                    follow,
                    after,
                } => {
                    static STREAMS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(8);
                    if let Ok(_slot) = STREAMS.try_acquire() {
                        let _ = stream_changes(&mut conn, &ring, limit, follow, after).await;
                        return;
                    }
                    (
                        "503 Service Unavailable",
                        br#"{"error":"stream limit"}"#.to_vec(),
                    )
                }
            };

            let header = format!(
                "HTTP/1.1 {status}\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: {}\r\n\
                 Cache-Control: no-store\r\n\
                 Connection: close\r\n\
                 \r\n",
                body.len()
            );
            let _ = tokio::time::timeout(Duration::from_secs(10), async {
                conn.write_all(header.as_bytes()).await?;
                conn.write_all(&body).await
            })
            .await;
        });
    }
}

/// Keep each line small enough for streaming clients even during a full sync.
/// Split the window into ordered chunks and publish once at the end.
async fn write_changes(
    conn: &mut tokio::net::TcpStream,
    frame: &mut Vec<u8>,
    ring: &EventRing,
    cursor: &mut Option<u64>,
    limit: usize,
) -> std::io::Result<()> {
    #[derive(serde::Serialize)]
    struct Batch<'a> {
        reset: bool,
        size: usize,
        more: bool,
        queries: &'a [&'a super::QueryLogEvent],
    }
    let (mut reset, size, chunks, skip) = ring.changes(cursor, limit);
    let events: Vec<_> = chunks.iter().flat_map(|c| c.iter()).skip(skip).collect();
    let mut remaining = events.as_slice();
    loop {
        let (queries, rest) = remaining.split_at(remaining.len().min(50));
        remaining = rest;
        let more = !rest.is_empty();
        serde_json::to_writer(
            &mut *frame,
            &Batch {
                reset,
                size,
                more,
                queries,
            },
        )?;
        frame.push(b'\n');
        conn.write_all(frame).await?;
        frame.clear();
        if !more {
            return Ok(());
        }
        tokio::task::yield_now().await;
        reset = false;
    }
}

/// Incremental NDJSON feed with authentication, connection limits and backpressure.
async fn stream_changes(
    conn: &mut tokio::net::TcpStream,
    ring: &EventRing,
    limit: usize,
    follow: bool,
    mut cursor: Option<u64>,
) -> std::io::Result<()> {
    let mut updates = follow.then(|| ring.subscribe());
    let mut frame = b"HTTP/1.1 200 OK\r\n\
        Content-Type: application/x-ndjson\r\n\
        Cache-Control: no-store\r\n\
        X-Accel-Buffering: no\r\n\
        Connection: close\r\n\r\n"
        .to_vec();
    const BURST: Duration = Duration::from_millis(100);
    const BUSY: Duration = Duration::from_millis(250);
    // The initial sync must not delay the first live update.
    let mut spacing = Duration::ZERO;
    let threshold = limit.min(ring.capacity).div_ceil(2) as u64;
    loop {
        tokio::time::timeout(Duration::from_secs(5), async {
            if let Some(rx) = &mut updates {
                rx.borrow_and_update();
            }
            write_changes(conn, &mut frame, ring, &mut cursor, limit).await
        })
        .await??;
        let Some(updates) = &mut updates else {
            return Ok(());
        };
        let sent = tokio::time::Instant::now();
        // Release the stream permit when a subscriber disconnects while idle.
        let mut byte = [0u8; 1];
        tokio::select! {
            _ = conn.read(&mut byte) => return Ok(()),
            changed = updates.changed() => {
                if changed.is_err() { return Ok(()); }
            }
        }
        let elapsed = sent.elapsed();
        if elapsed < spacing {
            // Wake early at half the retained window. Never extend the
            // deadline, and avoid repeated full snapshots for a slow reader.
            let deadline = sent + spacing;
            if elapsed < Duration::from_millis(20) {
                tokio::time::sleep_until(sent + Duration::from_millis(20)).await;
            }
            if let Some(last) = cursor {
                let ready = updates.wait_for(|&seq| seq.wrapping_sub(last) >= threshold);
                if let Ok(Err(_)) = tokio::time::timeout_at(deadline, ready).await {
                    return Ok(());
                }
            }
        }
        spacing = if elapsed >= BUSY || spacing.is_zero() {
            BURST
        } else {
            BUSY
        };
    }
}

// ── Request parsing ───────────────────────────────────────────────────────────

enum Request {
    Unauthorized,
    NotFound,
    Stats,
    Queries {
        limit: usize,
        follow: bool,
        after: Option<u64>,
    },
}

async fn read_request(
    conn: &mut tokio::net::TcpStream,
    token: Option<&str>,
) -> std::io::Result<Request> {
    let mut buf = vec![0; MAX_HEADER_BYTES];
    let mut total = 0usize;
    let invalid = std::io::ErrorKind::InvalidData;
    let end = loop {
        let n = conn.read(&mut buf[total..]).await?;
        if n == 0 {
            return Err(invalid.into());
        }
        let start = total.saturating_sub(3);
        total += n;
        if let Some(i) = buf[start..total].windows(4).position(|w| w == b"\r\n\r\n") {
            break start + i;
        }
    };
    let text = std::str::from_utf8(&buf[..end]).map_err(|_| invalid)?;
    let mut lines = text.split("\r\n");
    let mut parts = lines.next().unwrap_or_default().split_ascii_whitespace();
    let method = parts.next().ok_or(invalid)?;
    let uri = parts.next().ok_or(invalid)?;
    if !matches!(parts.next(), Some("HTTP/1.0" | "HTTP/1.1")) || parts.next().is_some() {
        return Err(invalid.into());
    }
    if let Some(expected) = token {
        let mut auth = lines.filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("authorization")
                .then_some(value.trim())
        });
        let bearer = auth.next().and_then(|v| v.strip_prefix("Bearer "));
        if auth.next().is_some() || !bearer.is_some_and(|v| ct_str_eq(v.trim(), expected)) {
            return Ok(Request::Unauthorized);
        }
    }
    let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
    Ok(match (method, path) {
        ("GET", "/api/stats") => Request::Stats,
        ("GET", "/api/querylog") => Request::Queries {
            limit: query_param_opt::<usize>(query, "limit")
                .unwrap_or(1000)
                .clamp(1, 10000),
            follow: query_param_opt(query, "follow").unwrap_or(false),
            after: query_param_opt(query, "after"),
        },
        _ => Request::NotFound,
    })
}

fn query_param_opt<T: std::str::FromStr>(query: &str, key: &str) -> Option<T> {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == key)?
        .1
        .parse()
        .ok()
}

const MAX_HEADER_BYTES: usize = 4096;

/// Cache hit rate as a percentage, or 0.0 when there have been no queries yet.
fn hit_rate_pct(hits: u64, total: u64) -> f64 {
    if total > 0 {
        hits as f64 / total as f64 * 100.0
    } else {
        0.0
    }
}

fn render_stats(state: &AppState) -> Vec<u8> {
    let hot = state.hot.load();
    let c = &state.querylog.counters;
    let total = c.queries_total();
    let fresh = c.cache_fresh_hits.load(Ordering::Relaxed);
    let stale = c.cache_stale_hits.load(Ordering::Relaxed);
    let cache = fresh + stale;
    #[derive(serde::Serialize)]
    struct Stats {
        queries_total: u64,
        queries_udp: u64,
        queries_tcp: u64,
        cache_hits: u64,
        cache_fresh_hits: u64,
        cache_stale_hits: u64,
        prefetch_successes: u64,
        prefetch_failures: u64,
        cache_hit_rate_pct: f64,
        upstream_ok: u64,
        upstream_err: u64,
        inflight_drops: u64,
        upstream_inflight_drops: u64,
        udp_truncated: u64,
        udp_send_drops: u64,
        udp_send_errors: u64,
        avg_resolution_us: u64,
        qps_now: u64,
        filtered: u64,
        events_dropped: u64,
        cache_entries: u64,
        cache_capacity: u64,
        add_ip_dropped: u64,
        reload_applied: u64,
        reload_failed_attempts: u64,
        reload_restart_required: u64,
        reload_last_error: Option<String>,
    }
    let rtt_sum = c.rtt_sum_us.load(Ordering::Relaxed);
    let rtt_n = c.rtt_count.load(Ordering::Relaxed);
    let avg_resolution_us = rtt_sum.checked_div(rtt_n).unwrap_or(0);
    let reload = &state.reload;
    serde_json::to_vec(&Stats {
        queries_total: total,
        queries_udp: c.queries_udp.load(Ordering::Relaxed),
        queries_tcp: c.queries_tcp.load(Ordering::Relaxed),
        cache_hits: cache,
        cache_fresh_hits: fresh,
        cache_stale_hits: stale,
        prefetch_successes: c.prefetch_successes.load(Ordering::Relaxed),
        prefetch_failures: c.prefetch_failures.load(Ordering::Relaxed),
        cache_hit_rate_pct: hit_rate_pct(cache, total),
        upstream_ok: c.upstream_ok.load(Ordering::Relaxed),
        upstream_err: c.upstream_err.load(Ordering::Relaxed),
        inflight_drops: c.inflight_drops.load(Ordering::Relaxed),
        upstream_inflight_drops: c.upstream_inflight_drops.load(Ordering::Relaxed),
        udp_truncated: c.udp_truncated.load(Ordering::Relaxed),
        udp_send_drops: c.udp_send_drops.load(Ordering::Relaxed),
        udp_send_errors: c.udp_send_errors.load(Ordering::Relaxed),
        avg_resolution_us,
        qps_now: c.qps_now.load(Ordering::Relaxed),
        filtered: c.filtered.load(Ordering::Relaxed),
        events_dropped: c.events_dropped.load(Ordering::Relaxed),
        cache_entries: hot.cache.entry_count(),
        cache_capacity: hot.cache.capacity(),
        add_ip_dropped: state.ipset.as_ref().map_or(0, |m| m.dropped_ips()),
        reload_applied: reload.applied.load(Ordering::Relaxed),
        reload_failed_attempts: reload.failed_attempts.load(Ordering::Relaxed),
        reload_restart_required: reload.restart_required.load(Ordering::Relaxed),
        reload_last_error: reload.last_error(),
    })
    .unwrap_or_default()
}

/// Constant-time string comparison. Deliberately does not short-circuit on a
/// length mismatch: an early `a.len() != b.len()` return would make the
/// comparison faster for a wrong-length guess than for a same-length wrong
/// guess, leaking the true token length via response timing before the
/// constant-time fold even runs.
fn ct_str_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff: u8 = (a.len() != b.len()) as u8;
    for i in 0..MAX_HEADER_BYTES {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}
