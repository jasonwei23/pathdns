//! Batched-recvmmsg UDP receive path.
//!
//! Each shard drains its socket with `recvmmsg(2)` batches on a plain
//! `tokio::net::UdpSocket`, stopping on a short read, `WouldBlock`, or the
//! per-turn receive budget. This
//! needs no kernel-registered/pinned memory — the batch's backing storage is a
//! plain heap allocation sized `batch_capacity * MAX_PKT`, reused across calls.
//!
//! Packet processing (fast-path cache lookup, slow-path spawn) and the send side
//! (batched `sendmmsg` + bounded pending queue, in `udp_send`) are shared with the
//! rest of the server, so only "how datagrams arrive" is special here.

use crate::sys::UdpPeer;
use crate::{
    dns,
    resolver::{
        handle_packet_slow_preparsed, try_fast_path_into, FastPathOutcome, FastPathScratch,
        ResponseArena,
    },
    server::{AppState, InflightPermit},
    sys::UdpRecvBatch,
    udp_send::{
        drain_pending_sends, send_one_response, try_send_items, SendBatch, BATCH_SIZE,
        PENDING_SEND_CAP,
    },
    upstream::ClientProto,
};
use anyhow::Result;
use bytes::{Bytes, BytesMut};
use std::collections::VecDeque;
use std::future::Future;
use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Poll, Waker};
use std::time::Duration;
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// Receive slot payload size. This holds an inbound *query*, which is tiny — even
/// with EDNS options a query is well under 1 KiB; 2 KiB is ample headroom. (The
/// large EDNS buffer a client advertises governs *response* size, not the query.)
/// Larger datagrams are flagged truncated and dropped.
const MAX_PKT: usize = 2048;

// recvmmsg batch capacity per shard is configured via `runtime.udp-recv-batch`
// (default 64). Memory per shard is a plain, pageable `batch * MAX_PKT` bytes
// (default 64 * 2 KiB = 128 KiB) — this scales with bind addresses × interfaces ×
// worker-threads, since each gets its own shard and batch buffer, but unlike a
// kernel-registered io_uring buffer ring it is ordinary reclaimable heap memory.
// A too-small batch just means the inner drain loop calls recvmmsg one more time
// per wakeup under sustained high-outstanding-query load — cheap relative to a
// larger allocation, so raise this only if the extra syscalls show up in profiles.
/// Fast-path response arena chunk size per UDP shard — see
/// `resolver::try_fast_path_into`. 64 KiB amortizes one allocation across
/// roughly 500+ typical cache-hit responses.
const FAST_PATH_ARENA_CHUNK: usize = 64 * 1024;
/// Per-shard admission wait queue. It is deliberately bounded: overload must
/// not turn into one sleeping Tokio task (and one copied packet) per datagram.
const ADMISSION_QUEUE_CAP: usize = 1024;

// ── Serve loop ────────────────────────────────────────────────────────────────

/// Detach packets from reusable recvmmsg slots. Small chunks bound the
/// storage a single slow request can retain. Large replies own their buffer.
#[derive(Default)]
pub(crate) struct DatagramArena(BytesMut);

impl DatagramArena {
    pub(crate) fn copy(&mut self, packet: &[u8]) -> Bytes {
        if packet.len() > MAX_PKT / 2 {
            return Bytes::copy_from_slice(packet);
        }
        if self.0.capacity() < packet.len() {
            self.0 = BytesMut::with_capacity(MAX_PKT);
        }
        self.0.extend_from_slice(packet);
        self.0.split().freeze()
    }
}

struct BatchBuffers {
    queries: DatagramArena,
    replies: ResponseArena,
    items: Vec<(Bytes, UdpPeer)>,
    log_batch: crate::querylog::LogBatch,
    now: i64,
}

/// Process one received datagram: fast-path cache hit → queue response; miss →
/// resolve local answers inline or spawn the asynchronous resolver.
#[inline]
fn process_packet(
    hot: &Arc<crate::server::HotState>,
    pkt: &[u8],
    peer: UdpPeer,
    state: &Arc<AppState>,
    socket: &Arc<UdpSocket>,
    buffers: &mut BatchBuffers,
    admission: &mpsc::Sender<PendingQuery>,
) {
    let BatchBuffers {
        queries,
        replies: send_buf,
        items: send_items,
        log_batch,
        now,
    } = buffers;
    let now = *now;
    match try_fast_path_into(
        pkt,
        peer.remote,
        ClientProto::Udp,
        state,
        hot,
        FastPathScratch {
            arena: send_buf,
            now,
            log_batch: Some(log_batch),
        },
    ) {
        FastPathOutcome::Response { resp } => {
            let resp = dns::maybe_truncate_for_udp(resp, pkt);
            send_items.push((resp, peer));
        }
        FastPathOutcome::Drop => {}
        FastPathOutcome::Miss {
            info,
            probe,
            local_only,
        } => {
            let packet = queries.copy(pkt);
            let permit = match InflightPermit::try_acquire(state) {
                Some(p) => p,
                None => {
                    let queue_ms = hot.cfg.inflight_queue_ms;
                    if queue_ms > 0 {
                        let pending = PendingQuery {
                            packet,
                            peer,
                            info,
                            probe,
                            deadline: tokio::time::Instant::now() + Duration::from_millis(queue_ms),
                        };
                        if admission.try_send(pending).is_ok() {
                            state
                                .querylog
                                .counters
                                .inflight_queued
                                .fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                    }
                    state
                        .querylog
                        .counters
                        .inflight_drops
                        .fetch_add(1, Ordering::Relaxed);
                    if let Ok(sf) = dns::servfail_reply(pkt, info.question_end) {
                        send_items.push((Bytes::from(sf), peer));
                    }
                    return;
                }
            };
            let resolve = move || async move {
                let _permit = permit;
                handle_packet_slow_preparsed(
                    packet,
                    peer.remote,
                    ClientProto::Udp,
                    info,
                    probe,
                    &_permit,
                )
                .await
            };
            if local_only {
                // Local answers and nonblocking nftset probes normally finish in one poll.
                // A pending future is moved intact to a fresh task, which always polls
                // once on spawn and registers its own waker before it can sleep.
                let mut resolve = Box::pin(resolve());
                match resolve
                    .as_mut()
                    .poll(&mut std::task::Context::from_waker(Waker::noop()))
                {
                    Poll::Ready(Ok(Some(resp))) => send_items.push((resp, peer)),
                    Poll::Ready(_) => {}
                    Poll::Pending => spawn_reply(move || resolve, peer, state, socket),
                }
            } else {
                spawn_reply(resolve, peer, state, socket);
            }
        }
    }
}

struct PendingQuery {
    packet: Bytes,
    peer: UdpPeer,
    info: dns::FastQueryInfo,
    probe: crate::cache::CacheProbe,
    deadline: tokio::time::Instant,
}

// Construct the resolver inside the task so it only occupies one future slot.
fn spawn_reply<F: Future<Output = Result<Option<Bytes>>> + Send + 'static>(
    resolve: impl FnOnce() -> F + Send + 'static,
    peer: UdpPeer,
    state: &Arc<AppState>,
    socket: &Arc<UdpSocket>,
) {
    let state = state.clone();
    let socket = socket.clone();
    tokio::spawn(async move {
        if let Ok(Some(resp)) = resolve().await {
            send_one_response(&socket, &resp, peer, &state).await;
        }
    });
}

async fn admission_loop(
    mut rx: mpsc::Receiver<PendingQuery>,
    state: Arc<AppState>,
    socket: Arc<UdpSocket>,
) {
    while let Some(pending) = rx.recv().await {
        let permit = tokio::time::timeout_at(pending.deadline, InflightPermit::acquire(&state))
            .await
            .ok()
            .flatten();
        if let Some(permit) = permit {
            let resolve = move || async move {
                let _permit = permit;
                handle_packet_slow_preparsed(
                    pending.packet,
                    pending.peer.remote,
                    ClientProto::Udp,
                    pending.info,
                    pending.probe,
                    &_permit,
                )
                .await
            };
            spawn_reply(resolve, pending.peer, &state, &socket);
        } else {
            state
                .querylog
                .counters
                .inflight_drops
                .fetch_add(1, Ordering::Relaxed);
            if let Ok(resp) = dns::servfail_reply(&pending.packet, pending.info.question_end) {
                let resp = Bytes::from(resp);
                send_one_response(&socket, &resp, pending.peer, &state).await;
            }
        }
    }
}

/// Send queued fast-path responses via batched `sendmmsg`, pushing anything the
/// kernel couldn't take into the bounded pending queue.
///
/// A single recvmmsg drain can yield far more datagrams than `BATCH_SIZE`, so sends
/// are issued in `BATCH_SIZE`-sized chunks — `bs`'s send slots are only sized for one
/// batch. The first chunk the kernel can't fully accept
/// ends the loop and the remainder is queued.
fn flush_sends(
    fd: libc::c_int,
    bs: &mut SendBatch,
    send_items: &[(Bytes, UdpPeer)],
    pending_sends: &mut VecDeque<(Bytes, UdpPeer)>,
    state: &Arc<AppState>,
) {
    let mut idx = 0;
    while idx < send_items.len() {
        let end = (idx + BATCH_SIZE).min(send_items.len());
        let chunk = &send_items[idx..end];
        let sent = match try_send_items(fd, bs, chunk) {
            Ok(sent) => sent,
            Err(error) => {
                if error.kind() != std::io::ErrorKind::WouldBlock {
                    state
                        .querylog
                        .counters
                        .udp_send_errors
                        .fetch_add(1, Ordering::Relaxed);
                }
                0
            }
        };
        if sent < chunk.len() {
            // Kernel send buffer is full: queue this chunk's remainder plus every
            // later chunk into the bounded pending queue, then stop.
            let unsent = &send_items[idx + sent..];
            let space = PENDING_SEND_CAP.saturating_sub(pending_sends.len());
            let to_queue = unsent.len().min(space);
            let drop_count = unsent.len() - to_queue;
            if drop_count > 0 {
                state
                    .querylog
                    .counters
                    .udp_send_drops
                    .fetch_add(drop_count as u64, Ordering::Relaxed);
            }
            for (resp, peer) in &unsent[..to_queue] {
                pending_sends.push_back((resp.clone(), *peer));
            }
            return;
        }
        idx = end;
    }
}

fn process_batch(
    batch: &UdpRecvBatch,
    n: usize,
    state: &Arc<AppState>,
    socket: &Arc<UdpSocket>,
    buffers: &mut BatchBuffers,
    admission: &mpsc::Sender<PendingQuery>,
) -> usize {
    let mut truncated = 0;
    let hot = state.hot.load();
    buffers.now = crate::cache::cache_now();
    buffers.log_batch.begin(&state.querylog);
    for i in 0..n {
        let Some(peer) = batch.peer(i) else { continue };
        match batch.payload(i) {
            None => truncated += 1,
            Some([]) => {}
            Some(payload) => process_packet(&hot, payload, peer, state, socket, buffers, admission),
        }
    }
    buffers.log_batch.flush(&state.querylog);
    truncated
}

/// Batched-recvmmsg serve loop for one SO_REUSEPORT shard.
pub(crate) async fn serve_udp_recvmmsg(socket: Arc<UdpSocket>, state: Arc<AppState>) -> Result<()> {
    let fd = socket.as_raw_fd();

    let mut errors = crate::listener::ListenerErrors::default();
    let wildcard = socket.local_addr()?.ip().is_unspecified();
    let mut recv = UdpRecvBatch::new(state.hot.load().cfg.udp_recv_batch, MAX_PKT, wildcard);
    let mut bs = SendBatch::new(BATCH_SIZE, wildcard);

    let mut pending_sends: VecDeque<(Bytes, UdpPeer)> = VecDeque::new();
    let mut buffers = BatchBuffers {
        queries: DatagramArena::default(),
        replies: ResponseArena::new(FAST_PATH_ARENA_CHUNK),
        items: Vec::with_capacity(BATCH_SIZE),
        log_batch: crate::querylog::LogBatch::default(),
        now: 0,
    };
    let (admission_tx, admission_rx) = mpsc::channel(ADMISSION_QUEUE_CAP);
    tokio::spawn(admission_loop(admission_rx, state.clone(), socket.clone()));

    loop {
        // Park on readability; also wake on writable when there are queued sends
        // so a saturated send buffer can't stall the pending queue.
        if pending_sends.is_empty() {
            socket.readable().await?;
        } else {
            tokio::select! {
                r = socket.readable() => { r?; }
                w = socket.writable() => {
                    w?;
                    drain_pending_sends(&socket, fd, &mut bs, &mut pending_sends, &state);
                    continue;
                }
            }
        }

        buffers.items.clear();
        // Bound the drain so a continuously readable socket cannot delay
        // sendmmsg or monopolize the worker that runs upstream tasks.
        let mut processed = 0;
        let may_have_more = loop {
            let n = match socket.try_io(Interest::READABLE, || recv.recv(fd)) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    break Ok(false);
                }
                Err(e) => break Err(e),
            };
            let truncated = process_batch(&recv, n, &state, &socket, &mut buffers, &admission_tx);
            if truncated > 0 {
                state
                    .querylog
                    .counters
                    .udp_truncated
                    .fetch_add(truncated as u64, Ordering::Relaxed);
            }
            if n < recv.capacity() {
                break Ok(false);
            }
            // Misses need the worker to poll resolver tasks. Inline replies
            // can keep draining up to the original 256-packet fairness cap.
            processed += n;
            if processed >= 256 || processed - buffers.items.len() >= BATCH_SIZE {
                break Ok(true);
            }
        };

        flush_sends(fd, &mut bs, &buffers.items, &mut pending_sends, &state);
        if !pending_sends.is_empty() {
            drain_pending_sends(&socket, fd, &mut bs, &mut pending_sends, &state);
        }
        match may_have_more {
            Ok(true) => tokio::task::yield_now().await,
            Ok(false) => {}
            Err(err) => errors.retry("DNS UDP recvmmsg", err).await?,
        }
    }
}
