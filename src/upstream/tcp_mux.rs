use super::inflight::InflightRegistry;
use super::{connect_tcp_nodelay, now_ms, UpstreamRequest};
#[cfg(feature = "dot")]
use anyhow::Context;
use anyhow::{anyhow, Result};
use bytes::{Bytes, BytesMut};
#[cfg(feature = "dot")]
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex};

type BoxedWrite = Box<dyn AsyncWrite + Send + Unpin>;
type BoxedRead = Box<dyn AsyncRead + Send + Unpin>;

struct Connection {
    tx: mpsc::Sender<Bytes>,
    pending: InflightRegistry,
    invalid_frame: AtomicBool,
}

impl Connection {
    fn closed(&self, name: &str) -> anyhow::Error {
        if self.invalid_frame.load(Ordering::Acquire) {
            anyhow!("upstream {name} invalid TCP response length")
        } else {
            super::TransientUpstreamError(format!("upstream {name} tcp connection lost")).into()
        }
    }
}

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
    // Only the slot owns the stop sender. Replacing or dropping it cancels
    // both socket halves even when outstanding requests still hold handles.
    connection: Mutex<Option<(Arc<Connection>, oneshot::Sender<()>)>>,
    generation: AtomicU64,
    /// Epoch-ms before which reconnect attempts are rejected (exponential backoff).
    /// 0 = reconnect is allowed immediately.
    reconnect_not_before_ms: AtomicU64,
    /// Consecutive failed TCP/TLS connection attempts; reset to 0 on first success.
    reconnect_fail_count: AtomicU32,
    /// Drop the connection when a response frame exceeds this size. 0 = no limit.
    max_response_bytes: usize,
    /// `SO_MARK` (fwmark) applied to each TCP socket before connect, for policy routing.
    mark: Option<u32>,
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
            mark,
        } = common;
        Self {
            name,
            remote,
            timeout,
            connector,
            connection: Mutex::new(None),
            reconnect_not_before_ms: AtomicU64::new(0),
            reconnect_fail_count: AtomicU32::new(0),
            generation: AtomicU64::new(0),
            max_response_bytes,
            mark,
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

    async fn ensure_connection(&self) -> Result<Arc<Connection>> {
        let mut slot = self.connection.lock().await;
        if let Some((conn, _)) = slot.as_ref() {
            if !conn.tx.is_closed() {
                return Ok(conn.clone());
            }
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

                let (tx, rx) = mpsc::channel(WRITE_QUEUE_CAP);
                let (stop, stopped) = oneshot::channel();
                let conn = Arc::new(Connection {
                    tx,
                    pending: InflightRegistry::new(),
                    invalid_frame: AtomicBool::new(false),
                });
                let driver = conn.clone();
                let timeout = self.timeout;
                let max = self.max_response_bytes;
                tokio::spawn(async move {
                    // Dropping the writer future closes rx before clear. A racing
                    // registration either gets cleared or fails to enqueue.
                    tokio::select! {
                        _ = stopped => {},
                        _ = mux_reader_loop(read_half, &driver, max, timeout) => {},
                        _ = mux_writer_loop(write_half, rx, timeout) => {},
                    }
                    driver.pending.clear();
                });
                self.generation.fetch_add(1, Ordering::Release);
                *slot = Some((conn.clone(), stop));
                Ok(conn)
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
        let conn = self.ensure_connection().await?;
        let (upstream_id, rx, mut guard) =
            conn.pending
                .register(&self.name, req.client_id, req.question)?;

        // Patch the upstream ID.
        let pkt = super::prepare_query(&req.packet, upstream_id)?;

        // Reject packets too large for a u16 DNS-over-TCP length prefix before we
        // hand them off (the writer task frames without re-checking).
        if u16::try_from(pkt.len()).is_err() {
            return Err(anyhow!(
                "upstream {}: dns packet too large for tcp",
                self.name
            ));
        }

        conn.tx
            .send(pkt)
            .await
            .map_err(|_| conn.closed(&self.name))?;
        let resp = rx.await.map_err(|_| conn.closed(&self.name))?;
        guard.delivered();
        Ok(resp)
    }

    /// A delayed timeout must not retire a replacement connection.
    pub(super) fn force_reconnect(self: &Arc<Self>, expected: u64) {
        let this = self.clone();
        self.refresh_guard.spawn(REFRESH_COOLDOWN_MS, async move {
            let mut slot = this.connection.lock().await;
            if this.conn_gen() == expected {
                slot.take();
            }
        });
    }

    pub(super) fn conn_gen(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
}

/// Append a length-prefixed DNS frame to `buf`. The caller guarantees `pkt` fits a
/// u16 length prefix (checked in `exchange` before enqueue).
fn push_framed(buf: &mut BytesMut, pkt: &[u8]) {
    buf.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
    buf.extend_from_slice(pkt);
}

async fn mux_writer_loop(
    mut writer: BoxedWrite,
    mut rx: mpsc::Receiver<Bytes>,
    write_timeout: Duration,
) {
    let mut batch = BytesMut::with_capacity(4096);
    while let Some(first) = rx.recv().await {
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
            return;
        }
    }
}

async fn mux_reader_loop(
    mut reader: BoxedRead,
    conn: &Connection,
    max_response_bytes: usize,
    read_timeout: Duration,
) {
    let mut buf = BytesMut::with_capacity(4096);
    loop {
        // Idle connections can wait indefinitely for the first byte only.
        let mut len_buf = [0u8; 2];
        let offset = usize::from(conn.pending.is_empty());
        if offset != 0 && reader.read_exact(&mut len_buf[..1]).await.is_err() {
            return;
        }
        if !matches!(
            tokio::time::timeout(read_timeout, reader.read_exact(&mut len_buf[offset..])).await,
            Ok(Ok(_))
        ) {
            return;
        }

        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if resp_len < 12 || (max_response_bytes > 0 && resp_len > max_response_bytes) {
            // Publish the protocol error before closing the queues. It must
            // not renew stale answers for requests sharing this connection.
            conn.invalid_frame.store(true, Ordering::Release);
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
            return;
        }

        conn.pending
            .complete(&mut buf[..resp_len], Bytes::copy_from_slice);
    }
}
