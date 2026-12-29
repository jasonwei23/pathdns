use super::inflight::InflightRegistry;
use super::{connect_tcp_nodelay, now_ms, UpstreamRequest};
use crate::config::EcsMode;
#[cfg(feature = "dot")]
use anyhow::Context;
use anyhow::{anyhow, Result};
use bytes::{Bytes, BytesMut};
#[cfg(feature = "dot")]
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};

type BoxedWrite = Box<dyn AsyncWrite + Send + Unpin>;
type BoxedRead = Box<dyn AsyncRead + Send + Unpin>;

/// Channel back to a connection's writer task. `None` when not connected.
type WriterTx = Arc<tokio::sync::Mutex<Option<mpsc::Sender<Bytes>>>>;

/// Bound on queued-but-unwritten frames per connection. Backpressure beyond this
/// surfaces as a per-query timeout; a configured inflight cap usually bites first.
const WRITE_QUEUE_CAP: usize = 1024;

/// Cap on bytes coalesced into a single write, so a burst cannot grow the staging
/// buffer without bound. DNS-over-TCP queries are tiny, so this fits thousands.
const MAX_WRITE_BATCH_BYTES: usize = 64 * 1024;

/// Consecutive query timeouts (see `HealthStats::consecutive_failures` in
/// `upstream/mod.rs`) before a TCP mux connection is force-reconnected — same
/// threshold and rationale as UDP's `STALE_SOCKET_REFRESH_THRESHOLD`.
pub(super) const STALE_CONNECTION_REFRESH_THRESHOLD: u32 = 6;

/// Minimum time between force-reconnect attempts, so a genuinely-dead upstream
/// doesn't churn connections on every single failing query.
const REFRESH_COOLDOWN_MS: u64 = 30_000;

pub(super) enum MuxConnector {
    Tcp,
    #[cfg(feature = "dot")]
    Tls {
        config: Arc<rustls::ClientConfig>,
        server_name: ServerName<'static>,
    },
}

pub(super) struct TcpMux {
    pub(super) name: String,
    remote: SocketAddr,
    timeout: Duration,
    connector: MuxConnector,
    /// Sender to the active connection's writer task; `None` when not connected.
    /// Callers clone this under a brief lock and never hold it across a socket write,
    /// so concurrent queries do not serialize on a write mutex.
    writer_tx: WriterTx,
    pending: Arc<InflightRegistry>,
    /// Incremented on every reconnect; reader/writer tasks exit when their birth-generation diverges.
    generation: Arc<AtomicU64>,
    ecs_mode: EcsMode,
    /// Epoch-ms before which reconnect attempts are rejected (exponential backoff).
    /// 0 = reconnect is allowed immediately.
    reconnect_not_before_ms: AtomicU64,
    /// Consecutive failed TCP/TLS connection attempts; reset to 0 on first success.
    reconnect_fail_count: AtomicU32,
    /// Drop the connection when a response frame exceeds this size. 0 = no limit.
    max_response_bytes: usize,
    /// `SO_MARK` (fwmark) applied to each TCP socket before connect, for policy routing.
    mark: Option<u32>,
    /// The current connection generation's teardown signal (set alongside
    /// `writer_tx` in `ensure_connection`), so `force_reconnect` can wake a
    /// reader/writer task that's blocked indefinitely on a half of a silently
    /// dead socket. See `force_reconnect`'s doc comment for why this exists.
    current_torn_down: Mutex<Option<Arc<Notify>>>,
    refresh_guard: super::RefreshGuard,
}

impl TcpMux {
    pub(super) fn new(
        common: super::UpstreamCommonConfig,
        connector: MuxConnector,
        max_response_bytes: usize,
    ) -> Self {
        let super::UpstreamCommonConfig {
            name,
            remote,
            timeout,
            ecs_mode,
            mark,
        } = common;
        Self {
            name,
            remote,
            timeout,
            connector,
            writer_tx: Arc::new(tokio::sync::Mutex::new(None)),
            reconnect_not_before_ms: AtomicU64::new(0),
            reconnect_fail_count: AtomicU32::new(0),
            pending: Arc::new(InflightRegistry::new()),
            generation: Arc::new(AtomicU64::new(0)),
            ecs_mode,
            max_response_bytes,
            mark,
            current_torn_down: Mutex::new(None),
            refresh_guard: super::RefreshGuard::default(),
        }
    }

    /// Open a raw TCP or TLS connection and split it into read/write halves.
    async fn do_connect(&self) -> Result<(BoxedRead, BoxedWrite)> {
        match &self.connector {
            MuxConnector::Tcp => {
                let stream =
                    connect_tcp_nodelay(self.remote, self.timeout, &self.name, self.mark).await?;
                let (r, w) = stream.into_split();
                Ok((Box::new(r), Box::new(w)))
            }
            #[cfg(feature = "dot")]
            MuxConnector::Tls {
                config,
                server_name,
            } => {
                let tcp =
                    connect_tcp_nodelay(self.remote, self.timeout, &self.name, self.mark).await?;
                let connector = tokio_rustls::TlsConnector::from(config.clone());
                let tls =
                    tokio::time::timeout(self.timeout, connector.connect(server_name.clone(), tcp))
                        .await
                        .map_err(|e| {
                            anyhow::Error::from(e).context(format!(
                                "upstream {} tls handshake timeout: {}",
                                self.name, self.remote
                            ))
                        })?
                        .with_context(|| {
                            format!(
                                "upstream {}: TLS handshake failed: {}",
                                self.name, self.remote
                            )
                        })?;
                let (r, w) = tokio::io::split(tls);
                Ok((Box::new(r), Box::new(w)))
            }
        }
    }

    /// Ensure a live connection exists and return a sender to its writer task.
    /// Spawns a reader and a writer task on first connect or reconnect.  Returns an
    /// error immediately (without sleeping) when the upstream is within an
    /// exponential reconnect backoff window.
    async fn ensure_connection(&self) -> Result<mpsc::Sender<Bytes>> {
        let mut guard = self.writer_tx.lock().await;
        if let Some(tx) = guard.as_ref() {
            return Ok(tx.clone());
        }

        // Reject attempts that arrive within the backoff window; no sleep, just
        // an immediate error so callers in the mutex queue drain quickly.
        let now = now_ms();
        let not_before = self.reconnect_not_before_ms.load(Ordering::Relaxed);
        if now < not_before {
            // No connection attempt was made. The previous failure may
            // have been permanent (e.g. a rejected TLS certificate).
            return Err(anyhow!(
                "upstream {} tcp reconnect backoff ({}ms remaining)",
                self.name,
                not_before - now
            ));
        }

        // Keep connection setup out of every transport’s exchange future.
        match Box::pin(self.do_connect()).await {
            Ok((read_half, write_half)) => {
                // Reset backoff on successful connection.
                self.reconnect_fail_count.store(0, Ordering::Relaxed);
                self.reconnect_not_before_ms.store(0, Ordering::Relaxed);

                let my_gen = self.generation.fetch_add(1, Ordering::Release) + 1;
                let (tx, rx) = mpsc::channel::<Bytes>(WRITE_QUEUE_CAP);
                *guard = Some(tx.clone());
                // Per-generation teardown signal: lets whichever side (reader or
                // writer) notices the failure first wake the other one out of a
                // blocking read/write immediately, instead of leaking its task and
                // socket half until the kernel eventually times out the connection.
                let torn_down = Arc::new(Notify::new());
                *self
                    .current_torn_down
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = Some(torn_down.clone());

                // Reader task: correlates responses back to waiters.
                tokio::spawn(mux_reader_loop(
                    read_half,
                    self.pending.clone(),
                    self.generation.clone(),
                    my_gen,
                    self.writer_tx.clone(),
                    self.max_response_bytes,
                    self.timeout,
                    torn_down.clone(),
                ));

                // Writer task: owns the write half and drains the queue, coalescing
                // ready frames into one write.
                tokio::spawn(mux_writer_loop(
                    write_half,
                    rx,
                    self.writer_tx.clone(),
                    self.pending.clone(),
                    self.generation.clone(),
                    my_gen,
                    self.timeout,
                    torn_down,
                ));

                Ok(tx)
            }
            Err(e) => {
                // Exponential backoff: 100ms, 200ms, 400ms, up to 5000ms.
                let failures = self.reconnect_fail_count.fetch_add(1, Ordering::Relaxed) + 1;
                let backoff_ms = (50u64 << failures.min(7)).min(5000);
                self.reconnect_not_before_ms
                    .store(now_ms() + backoff_ms, Ordering::Relaxed);
                Err(e)
            }
        }
    }

    pub(super) async fn exchange(&self, req: UpstreamRequest) -> Result<Bytes> {
        // Register in the shared inflight table: allocates an upstream query ID
        // independently of the client ID and enforces
        // the per-upstream inflight cap.  The registry validates the response
        // question and restores the client ID on delivery, so this path only uses
        // the shared `prepare_query` (not `finalize_response`).
        let (upstream_id, rx, mut guard) =
            self.pending
                .register(&self.name, req.client_id, req.question)?;

        // Apply ECS and patch the upstream ID.
        let pkt = super::prepare_query(&req.packet, &self.ecs_mode, upstream_id)?;

        // Reject packets too large for a u16 DNS-over-TCP length prefix before we
        // hand them off (the writer task frames without re-checking).
        if u16::try_from(pkt.len()).is_err() {
            return Err(anyhow!(
                "upstream {}: dns packet too large for tcp",
                self.name
            ));
        }

        // Hand the query to the connection's writer task. The lock inside
        // `ensure_connection` is held only long enough to clone the channel sender,
        // never across the socket write.
        self.ensure_connection()
            .await?
            .send(pkt)
            .await
            .map_err(|_| {
                super::TransientUpstreamError(format!(
                    "upstream {} tcp connection lost before write",
                    self.name
                ))
            })?;
        let resp = rx.await.map_err(|_| {
            super::TransientUpstreamError(format!(
                "upstream {} tcp response channel closed",
                self.name
            ))
        })?;
        guard.delivered();
        Ok(resp)
    }

    /// Force-disconnect the current connection so the next `exchange()` call
    /// reconnects fresh.
    ///
    /// A live TCP connection normally gets a protocol-level signal (RST/FIN)
    /// when it actually breaks, which `mux_reader_loop`/`mux_writer_loop`
    /// already handle. But a middlebox or NAT that silently black-holes only
    /// the return path leaves the socket looking alive forever — no error, no
    /// close. The reader task's idle wait for the next response has no
    /// timeout by design (so a genuinely idle keep-alive connection isn't
    /// torn down just for being quiet), so once a query is sent into exactly
    /// this kind of black hole, nothing ever wakes the reader and the
    /// connection is stuck "silently dead" until process restart. Sustained
    /// per-query timeouts on this upstream (see caller in `upstream/mod.rs`)
    /// are the only available signal for this, mirroring
    /// `UdpUpstream::trigger_refresh`'s identical rationale for UDP.
    ///
    /// Rate-limited and reentrancy-guarded so a persistently dead upstream
    /// doesn't force-reconnect on every single failing query.
    pub(super) fn force_reconnect(self: &Arc<Self>, expected: u64) {
        if !self.refresh_guard.try_begin(REFRESH_COOLDOWN_MS) {
            return;
        }
        let this = self.clone();
        tokio::spawn(async move {
            let torn_down = {
                let mut guard = this.writer_tx.lock().await;
                if this.conn_gen() != expected {
                    this.refresh_guard.finish();
                    return;
                }
                this.generation.fetch_add(1, Ordering::Release);
                *guard = None;
                this.pending.clear();
                this.current_torn_down
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take()
            };
            if let Some(torn_down) = torn_down {
                torn_down.notify_waiters();
            }
            this.refresh_guard.finish();
        });
    }

    pub(super) fn conn_gen(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Force background reader/writer tasks to exit and drop the socket when
    /// this transport is retired (e.g. config hot-reload or bootstrap IP rotation).
    pub(super) fn shutdown(&self) {
        self.generation.fetch_add(1, Ordering::Release);
        if let Ok(mut guard) = self.writer_tx.try_lock() {
            *guard = None;
        }
        self.pending.clear();
        let torn_down = self
            .current_torn_down
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(torn_down) = torn_down {
            torn_down.notify_waiters();
        }
    }
}

/// Append a length-prefixed DNS frame to `buf`. The caller guarantees `pkt` fits a
/// u16 length prefix (checked in `exchange` before enqueue).
fn push_framed(buf: &mut BytesMut, pkt: &[u8]) {
    buf.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
    buf.extend_from_slice(pkt);
}

/// Tear down the current connection: drop the writer sender (so the writer task
/// winds down), wake all pending waiters, and notify the sibling task (reader or
/// writer) so it stops blocking on its half of the now-dead socket immediately —
/// otherwise, whichever side didn't notice the failure itself (e.g. the reader,
/// idle-blocked with no timeout while only the writer's send failed) would leak
/// its task and file descriptor until the kernel eventually times out the
/// connection (TCP keepalive/`TCP_USER_TIMEOUT`, tens of seconds away).  Only acts
/// while still the current generation, so a stale task cannot stomp a freshly
/// reconnected one.
///
/// The generation check happens *after* acquiring `writer_tx`'s lock, not before,
/// because `ensure_connection` holds that same lock across its entire reconnect
/// (including the connect/handshake) and only bumps `global_gen` and installs the
/// new sender right before releasing it. Checking the generation first and
/// locking second would leave a window where a stale disconnect's check passes,
/// a concurrent reconnect completes, and the stale disconnect then acquires the
/// lock and wipes out the brand-new connection's sender and in-flight queries.
async fn disconnect(
    writer_tx: &WriterTx,
    pending: &Arc<InflightRegistry>,
    global_gen: &Arc<AtomicU64>,
    my_gen: u64,
    torn_down: &Notify,
) {
    let mut guard = writer_tx.lock().await;
    if global_gen.load(Ordering::Acquire) != my_gen {
        return;
    }
    *guard = None;
    pending.clear();
    drop(guard);
    torn_down.notify_waiters();
}

/// Background writer loop for a mux connection.  Drains the queue and coalesces all
/// frames already waiting into a single write — so a burst of concurrent queries
/// costs one syscall (and, for TLS, one record) instead of one per query.  Exits
/// when the channel closes (connection torn down) or the generation changes.
#[allow(clippy::too_many_arguments)]
async fn mux_writer_loop(
    mut writer: BoxedWrite,
    mut rx: mpsc::Receiver<Bytes>,
    writer_tx: WriterTx,
    pending: Arc<InflightRegistry>,
    global_gen: Arc<AtomicU64>,
    my_gen: u64,
    write_timeout: Duration,
    torn_down: Arc<Notify>,
) {
    let mut batch = BytesMut::with_capacity(4096);
    loop {
        let notified = torn_down.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        // Exit quietly if a newer connection or shutdown has superseded us.
        if global_gen.load(Ordering::Acquire) != my_gen {
            return;
        }
        let first = tokio::select! {
            biased;
            _ = notified => return,
            msg = rx.recv() => match msg {
                Some(m) => m,
                None => return,
            },
        };
        if global_gen.load(Ordering::Acquire) != my_gen {
            return;
        }

        batch.clear();
        push_framed(&mut batch, &first);
        while batch.len() < MAX_WRITE_BATCH_BYTES {
            match rx.try_recv() {
                Ok(next) => push_framed(&mut batch, &next),
                Err(_) => break,
            }
        }

        let write_ok = matches!(
            tokio::time::timeout(write_timeout, async {
                writer.write_all(&batch).await?;
                writer.flush().await
            })
            .await,
            Ok(Ok(()))
        );
        if !write_ok {
            disconnect(&writer_tx, &pending, &global_gen, my_gen, &torn_down).await;
            return;
        }
    }
}

/// Background reader loop for a mux connection.
/// Exits when the generation changes (superseded by a new connection) or on read error.
#[allow(clippy::too_many_arguments)]
async fn mux_reader_loop(
    mut reader: BoxedRead,
    pending: Arc<InflightRegistry>,
    global_gen: Arc<AtomicU64>,
    my_gen: u64,
    writer_tx: WriterTx,
    max_response_bytes: usize,
    read_timeout: Duration,
    torn_down: Arc<Notify>,
) {
    let mut buf = BytesMut::with_capacity(4096);
    loop {
        let notified = torn_down.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        // Exit if a newer connection or shutdown has superseded us.
        if global_gen.load(Ordering::Acquire) != my_gen {
            return;
        }

        // Length-prefix read: idle vs active connections are treated differently.
        //
        // When no queries are in flight the connection is idle.  Applying a
        // read timeout here would tear down the connection after `read_timeout`
        // seconds of silence, defeating the purpose of a persistent mux.  We
        // therefore wait for the first byte without any timeout — but still race
        // it against `torn_down`, so a write failure on the *other* half (e.g. a
        // routing blip that breaks only the send direction) wakes this idle read
        // immediately instead of leaking this task and its socket half until the
        // kernel eventually notices via TCP keepalive/`TCP_USER_TIMEOUT`.
        let mut len_buf = [0u8; 2];
        let len_ok = if pending.is_empty() {
            // Idle path: no timeout on the first byte, but still cancellable.
            tokio::select! {
                biased;
                _ = notified => false,
                r = reader.read_exact(&mut len_buf[..1]) => match r {
                    Ok(_) => matches!(
                        tokio::time::timeout(read_timeout, reader.read_exact(&mut len_buf[1..])).await,
                        Ok(Ok(_))
                    ),
                    Err(_) => false,
                },
            }
        } else {
            // Active path: full 2-byte read under timeout.
            matches!(
                tokio::time::timeout(read_timeout, reader.read_exact(&mut len_buf)).await,
                Ok(Ok(_))
            )
        };
        if !len_ok {
            disconnect(&writer_tx, &pending, &global_gen, my_gen, &torn_down).await;
            return;
        }

        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if resp_len < 12 || (max_response_bytes > 0 && resp_len > max_response_bytes) {
            // Malformed or oversized response; disconnect.
            disconnect(&writer_tx, &pending, &global_gen, my_gen, &torn_down).await;
            return;
        }

        buf.clear();
        buf.resize(resp_len, 0);
        // Body read also guarded by the same timeout.
        let body_ok = matches!(
            tokio::time::timeout(read_timeout, reader.read_exact(&mut buf)).await,
            Ok(Ok(_))
        );
        if !body_ok {
            disconnect(&writer_tx, &pending, &global_gen, my_gen, &torn_down).await;
            return;
        }

        pending.complete(&mut buf[..resp_len], Bytes::copy_from_slice);
    }
}
