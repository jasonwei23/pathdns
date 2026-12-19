//! High-level netfilter client: IP adds, nftset metadata and membership tests.
//!
//! `NetfilterClient` owns a `NetlinkSocket` and translates typed requests
//! (via `codec::NetfilterRequest`) into netlink messages.
//!
//! Adds are fire-and-forget: the kernel commits the ipset/nftset entry inside
//! the `send()` syscall, so no ACK recv is needed (duplicates return `EEXIST`,
//! which the kernel reports without us having to read it). Metadata and
//! membership tests read replies; a batch allocates a contiguous sequence
//! range and indexes replies directly by their sequence offset.

use anyhow::Result;
use smallvec::SmallVec;
use std::io;
use std::net::IpAddr;

use super::codec::{self, NetfilterRequest};
use super::config::{NftFamily, NftSetRef, SetName};
use super::socket::NetlinkSocket;

/// Outcome of one netlink test request. `Hit` is terminal for any-IP
/// semantics: a single `NEWSETELEM` already proves the group matches.
#[derive(Debug)]
pub(super) enum RequestOutcome {
    Hit,
    Absent,
    Timeout,
    Error(String),
}

/// Per-group progress for incremental early-stop decisions.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct GroupStatus {
    pub(super) hit: bool,
    pub(super) pending: usize,
    pub(super) incomplete: bool,
}

impl GroupStatus {
    fn add_pending(&mut self) {
        self.pending += 1;
    }

    fn on_hit(&mut self) {
        self.hit = true;
        self.pending = 0;
    }

    fn on_absent(&mut self, ip_len: usize) {
        self.pending = self.pending.saturating_sub(1);
        if ip_len > 1 && !self.hit {
            // An absent multi-element request retries its untested tail.
            self.pending += ip_len - 1;
        }
    }

    fn on_incomplete(&mut self) {
        self.pending = self.pending.saturating_sub(1);
        self.incomplete = true;
    }
}

/// Aggregate result of one batched `answer-ip` lookup.
#[derive(Debug)]
pub(super) struct BatchTestSummary {
    pub(super) groups: SmallVec<[GroupStatus; 4]>,
    pub(super) requests: u32,
    pub(super) errors: u32,
    pub(super) timeouts: u32,
    pub(super) first_error: Option<String>,
}

impl BatchTestSummary {
    fn new(group_count: usize) -> Self {
        Self {
            groups: std::iter::repeat_n(GroupStatus::default(), group_count).collect(),
            requests: 0,
            errors: 0,
            timeouts: 0,
            first_error: None,
        }
    }

    pub(super) fn any_hit(&self) -> bool {
        self.groups.iter().any(|group| group.hit)
    }

    fn record_outcome(&mut self, group: usize, ip_len: usize, outcome: &RequestOutcome) {
        let status = &mut self.groups[group];
        match outcome {
            RequestOutcome::Hit => status.on_hit(),
            RequestOutcome::Absent => status.on_absent(ip_len),
            RequestOutcome::Timeout => {
                status.on_incomplete();
                self.timeouts += 1;
            }
            RequestOutcome::Error(err) => {
                status.on_incomplete();
                self.errors += 1;
                if self.first_error.is_none() {
                    self.first_error = Some(err.clone());
                }
            }
        }
    }

    fn finish_pending(
        &mut self,
        outcomes: &mut [Option<RequestOutcome>],
        requests: &[RequestSpec],
        make: impl Fn(usize) -> RequestOutcome,
    ) {
        for (idx, slot) in outcomes.iter_mut().enumerate() {
            if slot.is_some() {
                continue;
            }
            let outcome = make(idx);
            self.record_outcome(requests[idx].group, requests[idx].ip_len, &outcome);
            *slot = Some(outcome);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct RequestSpec {
    group: usize,
    ip_start: usize,
    ip_len: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestStage {
    Primary,
    Fallback,
}

struct TestSession<'s, 'i, 'f, F: FnMut(&BatchTestSummary) -> bool> {
    groups: &'s [(&'s NftSetRef, &'i [IpAddr])],
    flags: i32,
    stop_when: &'f mut F,
    summary: BatchTestSummary,
    requests: Vec<RequestSpec>,
    fallback: Vec<RequestSpec>,
    chunk_outcomes: Vec<Option<RequestOutcome>>,
}

impl<'s, 'i, 'f, F: FnMut(&BatchTestSummary) -> bool> TestSession<'s, 'i, 'f, F> {
    fn new(
        groups: &'s [(&'s NftSetRef, &'i [IpAddr])],
        flags: i32,
        stop_when: &'f mut F,
        requests: Vec<RequestSpec>,
        fallback: Vec<RequestSpec>,
        chunk_outcomes: Vec<Option<RequestOutcome>>,
    ) -> Self {
        Self {
            groups,
            flags,
            stop_when,
            summary: BatchTestSummary::new(groups.len()),
            requests,
            fallback,
            chunk_outcomes,
        }
    }

    fn prepare_requests(&mut self, per_request_ips: usize) {
        self.requests.clear();
        self.fallback.clear();
        self.chunk_outcomes.clear();
        for (group, &(_, ips)) in self.groups.iter().enumerate() {
            for (chunk_idx, chunk) in ips.chunks(per_request_ips).enumerate() {
                if !chunk.is_empty() {
                    self.requests.push(RequestSpec {
                        group,
                        ip_start: chunk_idx * per_request_ips,
                        ip_len: chunk.len(),
                    });
                    self.summary.groups[group].add_pending();
                }
            }
        }
    }

    fn run(&mut self, client: &mut NetfilterClient) -> Result<()> {
        if self.send_request_chunks(client, RequestStage::Primary)? || self.fallback.is_empty() {
            return Ok(());
        }
        self.send_request_chunks(client, RequestStage::Fallback)?;
        Ok(())
    }

    fn request(&self, stage: RequestStage, index: usize) -> RequestSpec {
        match stage {
            RequestStage::Primary => self.requests[index],
            RequestStage::Fallback => self.fallback[index],
        }
    }

    fn stage_len(&self, stage: RequestStage) -> usize {
        match stage {
            RequestStage::Primary => self.requests.len(),
            RequestStage::Fallback => self.fallback.len(),
        }
    }

    fn chunk_end(
        &self,
        stage: RequestStage,
        start: usize,
        total: usize,
        max_replies: usize,
    ) -> usize {
        let mut end = start;
        let mut estimated_bytes = 0usize;
        let mut estimated_replies = 0usize;
        while end < total {
            let req = self.request(stage, end);
            let ip_count = req.ip_len;
            let byte_budget = 64 + ip_count.saturating_mul(32);
            // A multi-element GETSETELEM emits at most one reply per IP: a
            // missing element replaces an element reply with one ENOENT.
            if end > start
                && (estimated_bytes + byte_budget > MAX_TEST_BATCH_BYTES
                    || estimated_replies + ip_count > max_replies)
            {
                break;
            }
            estimated_bytes += byte_budget;
            estimated_replies += ip_count;
            end += 1;
        }
        end
    }

    fn send_request_chunks(
        &mut self,
        client: &mut NetfilterClient,
        stage: RequestStage,
    ) -> Result<bool> {
        let max_replies = client.sock.max_batch_replies();
        let total = self.stage_len(stage);
        let mut start = 0usize;
        while start < total {
            let end = self.chunk_end(stage, start, total, max_replies);
            let stopped = self.send_multi_test_chunk(client, stage, start, end)?;
            if stopped {
                return Ok(true);
            }
            if stage == RequestStage::Primary {
                self.enqueue_fallback(start);
            }
            start = end;
        }
        Ok(false)
    }

    fn enqueue_fallback(&mut self, start: usize) {
        let Self {
            requests,
            chunk_outcomes,
            fallback,
            summary,
            ..
        } = self;
        for (offset, outcome) in chunk_outcomes.iter().enumerate() {
            let req = requests[start + offset];
            if matches!(outcome, Some(RequestOutcome::Absent))
                && req.ip_len > 1
                && !summary.groups[req.group].hit
            {
                for tail in 1..req.ip_len {
                    fallback.push(RequestSpec {
                        group: req.group,
                        ip_start: req.ip_start + tail,
                        ip_len: 1,
                    });
                }
            }
        }
    }

    fn send_multi_test_chunk(
        &mut self,
        client: &mut NetfilterClient,
        stage: RequestStage,
        start: usize,
        end: usize,
    ) -> Result<bool> {
        let Self {
            groups,
            flags,
            stop_when,
            summary,
            requests,
            fallback,
            chunk_outcomes,
        } = self;
        let chunk = match stage {
            RequestStage::Primary => &requests[start..end],
            RequestStage::Fallback => &fallback[start..end],
        };
        let flags = *flags;
        let base_seq = client.sock.alloc_seq_range(chunk.len() as u32);
        client.send_buf.clear();
        for (idx, req) in chunk.iter().enumerate() {
            let (set, ips) = resolve_request(groups, *req);
            NetfilterRequest::NftSetTestMany {
                family: set.family,
                table: &set.table,
                set: &set.set,
                ips,
            }
            .encode_into(base_seq.wrapping_add(idx as u32), &mut client.send_buf);
        }
        client.sock.send_with_flags(&client.send_buf, flags)?;
        summary.requests += chunk.len() as u32;

        chunk_outcomes.clear();
        chunk_outcomes.extend((0..chunk.len()).map(|_| None));
        let mut remaining = chunk.len();
        let mut hit_seen = false;
        let mut stopped = false;
        let stop_when = &mut **stop_when;

        'receive: while remaining > 0 {
            let count = match client.sock.recv_batch(flags) {
                Ok(count) => count,
                Err(e) if is_timeout(&e) => {
                    summary.finish_pending(chunk_outcomes, chunk, |_| RequestOutcome::Timeout);
                    break;
                }
                Err(e) => {
                    let message = format!("{e:#}");
                    summary.finish_pending(chunk_outcomes, chunk, |_| {
                        RequestOutcome::Error(message.clone())
                    });
                    break;
                }
            };
            for slot in 0..count {
                let result = client.sock.for_each_entry(slot, |entry| {
                    let offset = entry.seq.wrapping_sub(base_seq) as usize;
                    let Some(outcome_slot) = chunk_outcomes.get_mut(offset) else {
                        return;
                    };
                    if outcome_slot.is_some() {
                        return;
                    }
                    let outcome = match codec::decode_nftset_test(entry.msg_type, entry.data) {
                        Ok(true) => RequestOutcome::Hit,
                        Ok(false) => RequestOutcome::Absent,
                        Err(bad) => RequestOutcome::Error(format!("{bad:#}")),
                    };
                    let req = chunk[offset];
                    if matches!(outcome, RequestOutcome::Hit) {
                        hit_seen = true;
                    }
                    summary.record_outcome(req.group, req.ip_len, &outcome);
                    *outcome_slot = Some(outcome);
                    remaining -= 1;
                    if stop_when(summary) {
                        stopped = true;
                    }
                });
                if let Err(e) = result {
                    if stopped {
                        break 'receive;
                    }
                    let message = format!("{e:#}");
                    summary.finish_pending(chunk_outcomes, chunk, |_| {
                        RequestOutcome::Error(message.clone())
                    });
                    break 'receive;
                }
                if stopped {
                    break 'receive;
                }
            }
        }
        if stopped || hit_seen {
            client.sock.drain_nonblocking();
        }
        Ok(stopped)
    }
}

#[derive(Debug)]
pub(super) struct NetfilterClient {
    sock: NetlinkSocket,
    send_buf: Vec<u8>,
    chunk_outcomes: Vec<Option<RequestOutcome>>,
    requests: Vec<RequestSpec>,
    fallback_requests: Vec<RequestSpec>,
}

impl NetfilterClient {
    pub(super) fn new() -> Result<Self> {
        Ok(Self {
            sock: NetlinkSocket::open()?,
            send_buf: Vec::with_capacity(1024),
            chunk_outcomes: Vec::new(),
            requests: Vec::new(),
            fallback_requests: Vec::new(),
        })
    }

    fn send_one(&mut self, req: &NetfilterRequest<'_>, seq: u32, flags: i32) -> Result<()> {
        self.send_buf.clear();
        req.encode_into(seq, &mut self.send_buf);
        self.sock.send_with_flags(&self.send_buf, flags)
    }

    /// Query whether the nftset carries the `NFT_SET_INTERVAL` flag.
    /// Returns `false` on timeout or if the flag is absent.
    pub(super) fn query_nft_interval_flag(
        &mut self,
        family: NftFamily,
        table: &str,
        set: &str,
    ) -> Result<bool> {
        let seq = self.sock.alloc_seq();
        let req = NetfilterRequest::NftSetGetMeta { family, table, set };
        self.send_one(&req, seq, 0)?;
        let info = match self
            .sock
            .recv_for_seq_with(seq, 0, codec::decode_nft_set_info)
        {
            Ok(Ok(info)) => info,
            Ok(Err(e)) => return Err(e),
            Err(e) if is_timeout(&e) => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        Ok(info.flags & codec::NFT_SET_INTERVAL != 0)
    }

    /// Query the nftset's key length (`Some(4)` for IPv4, `Some(16)` for IPv6).
    /// A missing set or a timeout returns `None`.
    pub(super) fn query_nft_key_len(
        &mut self,
        family: NftFamily,
        table: &str,
        set: &str,
    ) -> Result<Option<u32>> {
        let seq = self.sock.alloc_seq();
        let req = NetfilterRequest::NftSetGetMeta { family, table, set };
        self.send_one(&req, seq, 0)?;
        let info = match self
            .sock
            .recv_for_seq_with(seq, 0, codec::decode_nft_set_info)
        {
            Ok(Ok(info)) => info,
            Ok(Err(e)) => return Err(e),
            Err(e) if is_timeout(&e) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(info.key_len)
    }

    /// Test whether `ip` is in the given nftset (including interval ranges).
    /// A missing table/set/element is `Absent`; a receive timeout is reported
    /// separately so diagnostics can count it; other kernel errors are errors.
    ///
    /// Only use MSG_DONTWAIT on a runtime worker.
    pub(super) fn test_nft_set(
        &mut self,
        set: &NftSetRef,
        ip: IpAddr,
        flags: i32,
    ) -> Result<RequestOutcome> {
        let seq = self.sock.alloc_seq();
        let req = NetfilterRequest::NftSetTest {
            family: set.family,
            table: &set.table,
            set: &set.set,
            ip,
        };
        self.send_one(&req, seq, flags)?;
        match self
            .sock
            .recv_for_seq_with(seq, flags, codec::decode_nftset_test)
        {
            Ok(Ok(true)) => Ok(RequestOutcome::Hit),
            Ok(Ok(false)) => Ok(RequestOutcome::Absent),
            Ok(Err(e)) => Err(e),
            Err(e) if is_timeout(&e) => Ok(RequestOutcome::Timeout),
            Err(e) => Err(e.into()),
        }
    }

    /// Test whether any IP in any of the `(set, ips)` groups is present.
    ///
    /// Each group is sent as one multi-element GETSETELEM request (chunked to
    /// keep the nested attribute below `u16::MAX`). One GETSETELEM with several
    /// elements makes the kernel emit one NEWSETELEM per element found and stop
    /// at the first missing element. When that happens before any hit, the
    /// remaining elements are retried as individual requests, so "not found"
    /// is never inferred from an unlucky first element. Requests travel in
    /// netlink sends bounded by encoded bytes and the socket's actual receive
    /// queue capacity. Errors/timeouts are reported per group so callers do not
    /// treat them as absent.
    pub(super) fn test_groups(
        &mut self,
        groups: &[(&NftSetRef, &[IpAddr])],
        flags: i32,
        mut stop_when: impl FnMut(&BatchTestSummary) -> bool,
    ) -> Result<BatchTestSummary> {
        if groups.len() == 1 && groups[0].1.len() == 1 {
            let mut summary = BatchTestSummary::new(groups.len());
            let (set, ips) = groups[0];
            summary.requests = 1;
            match self.test_nft_set(set, ips[0], flags)? {
                RequestOutcome::Hit => summary.groups[0].hit = true,
                RequestOutcome::Absent => {}
                RequestOutcome::Timeout => {
                    summary.timeouts = 1;
                    summary.groups[0].incomplete = true;
                }
                RequestOutcome::Error(err) => return Err(anyhow::anyhow!(err)),
            }
            return Ok(summary);
        }

        let per_request_ips = self
            .sock
            .max_batch_replies()
            .clamp(1, MAX_TEST_IPS_PER_MESSAGE);
        let requests = std::mem::take(&mut self.requests);
        let fallback = std::mem::take(&mut self.fallback_requests);
        let chunk_outcomes = std::mem::take(&mut self.chunk_outcomes);
        let mut session = TestSession::new(
            groups,
            flags,
            &mut stop_when,
            requests,
            fallback,
            chunk_outcomes,
        );
        session.prepare_requests(per_request_ips);
        let result = if session.requests.is_empty() {
            Ok(())
        } else {
            session.run(self)
        };
        let TestSession {
            summary,
            requests,
            fallback,
            chunk_outcomes,
            ..
        } = session;
        self.requests = requests;
        self.fallback_requests = fallback;
        self.chunk_outcomes = chunk_outcomes;
        result?;
        Ok(summary)
    }

    /// Add `ips` to `set`.  Relies on `EEXIST` for duplicates (blind add).
    ///
    /// `interval` selects the nftset element representation: when `true` (the
    /// target set carries `NFT_SET_INTERVAL`) each element is written as a
    /// half-open range via two interval endpoints — `[net, next_net)` for a
    /// masked prefix or `[ip, ip+1)` for a single host. When `false`, elements
    /// are written as plain single keys.
    ///
    /// Fire-and-forget: the kernel processes the add within the `send()` syscall, so no
    /// recv round-trip is needed (errors on these background adds are non-fatal).
    /// For ipset, IPs are grouped by address family and sent in separate messages (the
    /// kernel rejects mixed-family batches); for nftset, all IPs go in one batch.
    pub(super) fn add_many(&mut self, set: &SetName, ips: &[IpAddr], interval: bool) -> Result<()> {
        if ips.is_empty() {
            return Ok(());
        }
        match set {
            SetName::IpSet { name, mask } => self.add_ipset(name, ips, *mask),
            SetName::NftSet {
                family,
                table,
                set: set_name,
                mask,
            } => self.send_chunked(ips, |chunk, seq, buf| {
                NetfilterRequest::NftSetAdd {
                    family: *family,
                    table,
                    set: set_name,
                    ips: chunk,
                    mask: *mask,
                    interval,
                }
                .encode_into(seq, buf)
            }),
        }
    }

    // -- Private helpers --------------------------------------------------------

    /// Send `ips` in `MAX_IPS_PER_MESSAGE`-sized chunks, encoding each chunk via
    /// `encode(chunk, seq, buf)`. Fire-and-forget: keeps sending after a send
    /// error so one bad chunk doesn't abort the rest, but reports the first
    /// error seen (if any).
    fn send_chunked(
        &mut self,
        ips: &[IpAddr],
        mut encode: impl FnMut(&[IpAddr], u32, &mut Vec<u8>),
    ) -> Result<()> {
        let mut first_err: Option<anyhow::Error> = None;
        for chunk in ips.chunks(MAX_IPS_PER_MESSAGE) {
            let seq = self.sock.alloc_seq();
            self.send_buf.clear();
            encode(chunk, seq, &mut self.send_buf);
            if let Err(e) = self.sock.send_raw(&self.send_buf) {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    fn add_ipset(&mut self, name: &str, ips: &[IpAddr], mask: Option<u8>) -> Result<()> {
        // ipset ADD requires that all IPs in one message share the same family.
        let mut v4 = SmallVec::new();
        let mut v6 = SmallVec::new();
        let (v4, v6) = super::split_and_dedup_ips(ips, &mut v4, &mut v6);
        let mut first_err: Option<anyhow::Error> = None;
        for family_ips in [v4, v6] {
            if !family_ips.is_empty() {
                if let Err(e) = self.add_ipset_family(name, family_ips, mask) {
                    first_err.get_or_insert(e);
                }
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    fn add_ipset_family(&mut self, name: &str, ips: &[IpAddr], mask: Option<u8>) -> Result<()> {
        self.send_chunked(ips, |chunk, seq, buf| {
            NetfilterRequest::IpsetAddBatch {
                name,
                ips: chunk,
                mask,
            }
            .encode_into(seq, buf)
        })
    }
}

fn resolve_request<'a>(
    groups: &'a [(&NftSetRef, &[IpAddr])],
    req: RequestSpec,
) -> (&'a NftSetRef, &'a [IpAddr]) {
    let (set, ips) = groups[req.group];
    (set, &ips[req.ip_start..req.ip_start + req.ip_len])
}

/// Cap on IPs encoded into a single netlink message. The nested `IPSET_ATTR_ADT` /
/// `NFTA_SET_ELEM_LIST_ELEMENTS` attribute carries a `u16` length prefix
/// (`NlBuilder::nest`); an interval nftset write emits *two* elements per IP
/// (range start + end), so at up to ~40 bytes per element this could reach
/// ~80,000 bytes for a few thousand IPs in one message — silently overflowing
/// that `u16` length and corrupting the message. The kernel would then see a
/// truncated attribute (or reject it) with pathdns never finding out, since
/// these adds are fire-and-forget. 500 keeps every message comfortably under
/// `u16::MAX` even at double-counted worst-case element sizes.
const MAX_IPS_PER_MESSAGE: usize = 500;

/// Upper bound for a multi-element GETSETELEM nested attribute, kept well below
/// its `u16` length limit. The actual chunk size is capped by the socket's
/// adaptive `max_batch_replies()` so one request never exceeds the receive
/// queue budget.
const MAX_TEST_IPS_PER_MESSAGE: usize = 256;

/// Bound one netlink send containing several test requests. The kernel accepts
/// more, but a conservative datagram keeps allocator pressure and latency low.
const MAX_TEST_BATCH_BYTES: usize = 32 * 1024;

fn is_timeout(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut
}
