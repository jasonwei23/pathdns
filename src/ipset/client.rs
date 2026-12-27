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

// One receive batch. Bits refer to the original, deduplicated group/key
// order, which is stable across the handoff to the blocking worker.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Progress {
    hits: u8,
    absent: u8,
}

impl Progress {
    pub(super) const LIMIT: usize = u8::BITS as usize;
    fn bit(index: usize) -> u8 {
        if index < Self::LIMIT {
            1 << index
        } else {
            0
        }
    }
}

/// Per-group progress for incremental early-stop decisions.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct GroupStatus {
    pub(super) hit: bool,
    pub(super) pending: usize,
    pub(super) incomplete: bool,
}

/// Aggregate result of one batched `answer-ip` lookup.
#[derive(Debug)]
pub(super) struct BatchTestSummary {
    pub(super) groups: SmallVec<[GroupStatus; 4]>,
    pub(super) progress: Progress,
    pub(super) requests: u32,
    pub(super) errors: u32,
    pub(super) timeouts: u32,
    pub(super) first_error: Option<String>,
}

impl BatchTestSummary {
    fn new(groups: &[(&NftSetRef, &[IpAddr])]) -> Self {
        Self {
            groups: groups
                .iter()
                .map(|(_, ips)| GroupStatus {
                    pending: ips.len(),
                    ..Default::default()
                })
                .collect(),
            progress: Progress::default(),
            requests: 0,
            errors: 0,
            timeouts: 0,
            first_error: None,
        }
    }

    pub(super) fn any_hit(&self) -> bool {
        self.groups.iter().any(|group| group.hit)
    }

    fn record(&mut self, group: usize, outcome: RequestOutcome) {
        let status = &mut self.groups[group];
        status.pending -= 1;
        match outcome {
            RequestOutcome::Hit => status.hit = true,
            RequestOutcome::Absent => {}
            RequestOutcome::Timeout => {
                status.incomplete = true;
                self.timeouts += 1;
            }
            RequestOutcome::Error(err) => {
                status.incomplete = true;
                self.errors += 1;
                self.first_error.get_or_insert(err);
            }
        }
    }
}

#[derive(Debug)]
pub(super) struct NetfilterClient {
    sock: NetlinkSocket,
    send_buf: Vec<u8>,
    // Sequence offset -> group. Take each slot once, even on duplicate replies.
    pending: Vec<Option<usize>>,
    base_seq: u32,
}

impl NetfilterClient {
    pub(super) fn new() -> Result<Self> {
        Ok(Self {
            sock: NetlinkSocket::open()?,
            send_buf: Vec::with_capacity(1024),
            pending: Vec::new(),
            base_seq: 0,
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

    pub(super) fn fits_inline(&self, groups: &[(&NftSetRef, &[IpAddr])]) -> bool {
        let mut keys = 0;
        let mut bytes = 0;
        for (set, ips) in groups {
            keys += ips.len();
            bytes += ips.len() * (80 + set.table.len() + set.set.len());
        }
        keys <= Progress::LIMIT.min(self.sock.max_batch_replies()) && bytes <= MAX_TEST_BATCH_BYTES
    }

    /// Pack short answers in one send. For larger answers probe one key per group first.
    /// Each sequence has exactly one reply, even when a key is missing.
    pub(super) fn test_groups(
        &mut self,
        groups: &[(&NftSetRef, &[IpAddr])],
        flags: i32,
        prior: Progress,
        mut stop_when: impl FnMut(&BatchTestSummary) -> bool,
    ) -> Result<BatchTestSummary> {
        let mut summary = BatchTestSummary::new(groups);
        if let [(set, [ip])] = groups {
            summary.requests = 1;
            summary.record(0, self.test_nft_set(set, *ip, flags)?);
            return Ok(summary);
        }
        self.pending.clear();
        self.send_buf.clear();
        let compact = groups.iter().map(|(_, ips)| ips.len()).sum::<usize>() <= Progress::LIMIT;
        // The inline pass sends exactly one batch. Sequence offsets therefore
        // identify the original keys even when replies arrive out of order.
        for first in [true, false] {
            let mut offset = 0;
            for (group, &(set, ips)) in groups.iter().enumerate() {
                let base = offset;
                offset += ips.len();
                if compact && prior.hits & Progress::bit(group) != 0 {
                    summary.groups[group].hit = true;
                }
                if summary.groups[group].hit {
                    continue;
                }
                let split = if compact { ips.len() } else { ips.len().min(1) };
                let keys = if first { &ips[..split] } else { &ips[split..] };
                for (index, &ip) in keys.iter().enumerate() {
                    if compact && prior.absent & Progress::bit(base + index) != 0 {
                        summary.record(group, RequestOutcome::Absent);
                        continue;
                    }
                    // Allow for both padded name attributes and an IPv6 key.
                    let budget = 80 + set.table.len() + set.set.len();
                    if !self.pending.is_empty()
                        && (self.pending.len() >= self.sock.max_batch_replies()
                            || self.send_buf.len() + budget > MAX_TEST_BATCH_BYTES)
                    {
                        self.flush_tests(flags, &mut summary)?;
                        if stop_when(&summary) {
                            return Ok(summary);
                        }
                        if summary.groups[group].hit {
                            break;
                        }
                    }
                    if self.pending.is_empty() {
                        self.base_seq = self
                            .sock
                            .alloc_seq_range(self.sock.max_batch_replies() as u32);
                    }
                    let seq = self.base_seq.wrapping_add(self.pending.len() as u32);
                    NetfilterRequest::NftSetTest {
                        family: set.family,
                        table: &set.table,
                        set: &set.set,
                        ip,
                    }
                    .encode_into(seq, &mut self.send_buf);
                    self.pending.push(Some(group));
                }
            }
            if !self.pending.is_empty() {
                self.flush_tests(flags, &mut summary)?;
                if compact || stop_when(&summary) {
                    break;
                }
            }
        }
        Ok(summary)
    }

    fn flush_tests(&mut self, flags: i32, summary: &mut BatchTestSummary) -> Result<()> {
        let start = self.base_seq;
        self.sock.send_with_flags(&self.send_buf, flags)?;
        summary.requests += self.pending.len() as u32;
        let mut remaining = self.pending.len();
        let result = (|| -> io::Result<()> {
            while remaining > 0 {
                let count = self.sock.recv_batch(flags, remaining)?;
                for slot in 0..count {
                    self.sock.for_each_entry(slot, |entry| {
                        let offset = entry.seq.wrapping_sub(start) as usize;
                        let Some(group) = self.pending.get_mut(offset).and_then(Option::take)
                        else {
                            return;
                        };
                        let outcome = match codec::decode_nftset_test(entry.msg_type, entry.data) {
                            Ok(true) => RequestOutcome::Hit,
                            Ok(false) => RequestOutcome::Absent,
                            Err(err) => RequestOutcome::Error(format!("{err:#}")),
                        };
                        if flags & libc::MSG_DONTWAIT != 0 {
                            match outcome {
                                RequestOutcome::Hit => {
                                    summary.progress.hits |= Progress::bit(group)
                                }
                                RequestOutcome::Absent => {
                                    summary.progress.absent |= Progress::bit(offset)
                                }
                                _ => {}
                            }
                        }
                        summary.record(group, outcome);
                        remaining -= 1;
                    })?;
                }
            }
            Ok(())
        })();
        if let Err(err) = result {
            for group in self.pending.iter().flatten() {
                summary.record(
                    *group,
                    if is_timeout(&err) {
                        RequestOutcome::Timeout
                    } else {
                        RequestOutcome::Error(err.to_string())
                    },
                );
            }
            self.sock.drain_nonblocking();
        }
        self.pending.clear();
        self.send_buf.clear();
        Ok(())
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

/// Bound one netlink send containing several test requests. The kernel accepts
/// more, but a conservative datagram keeps allocator pressure and latency low.
const MAX_TEST_BATCH_BYTES: usize = 32 * 1024;

fn is_timeout(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut
}
