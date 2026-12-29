use super::{mix16, random_id_seed, ConnSlot, UpstreamRequest};
use crate::config::EcsMode;
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use h2::client::SendRequest;
use http::Request;
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

// DNS-over-HTTPS upstream: hand-rolled h2 client over tokio-rustls.
//
// A single TLS+HTTP/2 connection is kept alive across requests (multiplexed
// via h2 streams).  On server-side GOAWAY or any connection error the next
// exchange reconnects transparently.  HTTP/1.1 fallback is not supported;
// the TLS ALPN negotiation requires the server to accept "h2".

pub(super) struct DoHUpstream {
    pub(super) name: String,
    remote: SocketAddr,
    server_name: ServerName<'static>,
    uri: http::Uri,
    timeout: Duration,
    ecs_mode: EcsMode,
    mark: Option<u32>,
    next_id: AtomicU32,
    tls: Arc<tokio_rustls::TlsConnector>,
    /// Shared h2 connection handle; empty when no connection is open.
    conn: ConnSlot<SendRequest<Bytes>>,
    refresh_guard: super::RefreshGuard,
}

impl DoHUpstream {
    pub(super) fn new(
        common: super::UpstreamCommonConfig,
        server_name: &str,
        path: &str,
    ) -> Result<Self> {
        let super::UpstreamCommonConfig {
            name,
            remote,
            timeout,
            ecs_mode,
            mark,
        } = common;
        let sn = ServerName::try_from(server_name)
            .map_err(|_| anyhow!("upstream {name}: invalid DoH server name: {server_name}"))?
            .to_owned();
        let uri = super::https_uri(&name, server_name, remote.port(), path)?;

        let mut tls_cfg = super::tls_config()?;
        tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let tls = Arc::new(tokio_rustls::TlsConnector::from(Arc::new(tls_cfg)));

        Ok(Self {
            name,
            remote,
            server_name: sn,
            uri,
            timeout,
            ecs_mode,
            mark,
            next_id: AtomicU32::new(random_id_seed()),
            tls,
            conn: ConnSlot::new(),
            refresh_guard: super::RefreshGuard::default(),
        })
    }

    pub(super) fn conn_gen(&self) -> u64 {
        self.conn.current_gen()
    }

    /// Evict the cached h2 connection after sustained timeouts so the next
    /// query establishes a fresh TCP+TLS+h2 session instead of multiplexing onto
    /// a silently black-holed connection until TCP_USER_TIMEOUT/keepalive fires.
    /// Only evicts `expected_gen` so a concurrently established replacement is preserved.
    pub(super) fn force_reconnect(self: &Arc<Self>, expected_gen: u64) {
        if !self
            .refresh_guard
            .try_begin(super::STALE_CONN_REFRESH_COOLDOWN_MS)
        {
            return;
        }
        let this = self.clone();
        tokio::spawn(async move {
            let _ = this.conn.take_if_gen(expected_gen).await;
            this.refresh_guard.finish();
        });
    }

    /// Open a fresh TCP+TLS+h2 connection and spawn the connection driver.
    async fn connect(&self) -> Result<SendRequest<Bytes>> {
        // Shared TCP connect path: applies SO_MARK (policy routing), TCP_NODELAY, TFO.
        let tcp = super::connect_tcp_nodelay(self.remote, self.timeout, &self.name, self.mark)
            .await
            .with_context(|| format!("upstream {}: DoH TCP connect", self.name))?;
        let tls = self
            .tls
            .connect(self.server_name.clone(), tcp)
            .await
            .with_context(|| format!("upstream {}: DoH TLS handshake", self.name))?;
        let (sr, conn) = h2::client::handshake(tls)
            .await
            .with_context(|| format!("upstream {}: DoH h2 handshake", self.name))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sr)
    }

    /// Return a clone of the live connection handle, creating one if absent.
    /// Does not itself check liveness — `send_request` below does that with a
    /// `ready()` probe, since a cached-but-momentarily-busy (not dead) h2
    /// connection is normal and shouldn't force a reconnect here.
    async fn get_or_connect(&self) -> Result<SendRequest<Bytes>> {
        self.conn
            .get_or_connect(|_sr: &SendRequest<Bytes>| async { true }, self.connect())
            .await
    }

    /// Send the request headers + body and return the response-header future.
    /// If the existing connection is dead, reconnects once before giving up.
    async fn send_request(
        &self,
        req: Request<()>,
        body: Bytes,
    ) -> Result<h2::client::ResponseFuture> {
        let mut sr = self.get_or_connect().await?;

        // Fast, lock-free speculative check: cheap in the (overwhelmingly
        // common) case where the connection is already ready, since `ready()`
        // consumes its receiver and resolves immediately once genuinely
        // healthy — clone before checking, keep the original for send_request.
        if sr.clone().ready().await.is_err() {
            // The speculative check above suggests this connection is dead,
            // but it ran outside any lock, so a concurrent request could have
            // already reconnected. Re-verify (and only then clear) under one
            // continuous lock hold: unconditionally clearing here — as this
            // used to — could wipe out a fresh, healthy connection a
            // concurrent `get_or_connect` installed in the meantime.
            self.conn
                .evict_if_unhealthy(|c: &SendRequest<Bytes>| {
                    let c = c.clone();
                    async move { c.ready().await.is_ok() }
                })
                .await;
            sr = self.get_or_connect().await?;
            sr.clone()
                .ready()
                .await
                .with_context(|| format!("upstream {}: DoH h2 not ready", self.name))?;
        }

        let (response_fut, mut send_stream) = sr
            .send_request(req, false)
            .with_context(|| format!("upstream {}: DoH send request", self.name))?;
        send_stream
            .send_data(body, true)
            .with_context(|| format!("upstream {}: DoH send body", self.name))?;
        Ok(response_fut)
    }

    pub(super) async fn exchange(&self, req: UpstreamRequest) -> Result<Bytes> {
        let upstream_id = mix16(self.next_id.fetch_add(1, Ordering::Relaxed));
        let body = super::prepare_query(&req.packet, &self.ecs_mode, upstream_id)?;
        let http_req = super::build_doh_request(self.uri.clone(), None)
            .map_err(|e| anyhow!("upstream {}: DoH build request: {e}", self.name))?;

        let response_fut = self.send_request(http_req, body).await?;
        let response = response_fut
            .await
            .with_context(|| format!("upstream {}: DoH response", self.name))?;

        if response.status().as_u16() != 200 {
            return Err(anyhow!(
                "upstream {}: DoH HTTP {}",
                self.name,
                response.status().as_u16()
            ));
        }

        let mut body_stream = response.into_body();
        let mut resp_bytes: Vec<u8> = Vec::with_capacity(512);
        loop {
            match body_stream.data().await {
                None => break,
                Some(Ok(chunk)) => {
                    resp_bytes.extend_from_slice(&chunk);
                    let _ = body_stream.flow_control().release_capacity(chunk.len());
                    if resp_bytes.len() > super::MAX_DOH_RESPONSE_BYTES {
                        return Err(anyhow!(
                            "upstream {}: DoH response too large ({} bytes)",
                            self.name,
                            resp_bytes.len()
                        ));
                    }
                }
                Some(Err(e)) => {
                    return Err(anyhow::Error::from(e)
                        .context(format!("upstream {}: DoH body read", self.name)))
                }
            }
        }

        super::finalize_response(resp_bytes, upstream_id, &req.question, req.client_id)
            .map_err(|e| anyhow!("upstream {}: DoH {e}", self.name))
    }
}
