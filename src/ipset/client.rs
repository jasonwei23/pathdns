//! High-level netfilter client: IP adds, nftset metadata and membership tests.
//!
//! `NetfilterClient` owns a `NetlinkSocket` and translates typed requests
//! (via `codec::NetfilterRequest`) into netlink messages.
//!
//! The background writer waits for one ACK per nftset transaction.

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
    pub(super) groups: SmallVec<GroupStatus, 4>,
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

    pub(super) fn set_info(
        &mut self,
        family: NftFamily,
        table: &str,
        set: &str,
        flags: i32,
    ) -> Result<codec::NftSetInfo> {
        let seq = self.sock.alloc_seq();
        self.send_one(
            &NetfilterRequest::NftSetGetMeta { family, table, set },
            seq,
            flags,
        )?;
        self.sock
            .recv_for_seq_with(seq, flags, codec::decode_nft_set_info)?
    }

    // GETSETELEM reports ENOENT for both absent keys and missing sets.
    pub(super) fn confirm_exclusion(
        &mut self,
        set: &NftSetRef,
        ip: IpAddr,
        flags: i32,
    ) -> Result<()> {
        let info = self.set_info(set.family, &set.table, &set.set, flags)?;
        anyhow::ensure!(
            info.key_len == Some(if ip.is_ipv4() { 4 } else { 16 }),
            "incompatible exclusion set {set}"
        );
        Ok(())
    }

    pub(super) fn interval_for_add(&mut self, target: &SetName, v6: bool) -> Result<bool> {
        let SetName::NftSet {
            target: NftSetRef { family, table, set },
            mask,
        } = target
        else {
            return Ok(false);
        };
        let info = self.set_info(*family, table, set, 0)?;
        let width = if v6 { 128 } else { 32 };
        anyhow::ensure!(
            info.key_len == Some(u32::from(width / 8)),
            "wrong nftset key width for {table}@{set}"
        );
        let interval = info.flags & codec::NFT_SET_INTERVAL != 0;
        anyhow::ensure!(
            interval || mask.is_none_or(|m| m == width),
            "prefix requires interval set {table}@{set}"
        );
        Ok(interval)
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

    // One group per key prevents answer-ip's any-match shortcut from
    // skipping the rest of a write batch.
    pub(super) fn missing_hosts(
        &mut self,
        target: &NftSetRef,
        ips: &[IpAddr],
        keys: &mut Vec<(IpAddr, Option<IpAddr>)>,
    ) -> Result<()> {
        for chunk in ips.chunks(self.sock.max_batch_replies()) {
            let groups: SmallVec<_, 4> = chunk
                .iter()
                .map(|ip| (target, std::slice::from_ref(ip)))
                .collect();
            let result = self.test_groups(&groups, 0, Progress::default(), |_| false)?;
            if result.timeouts != 0 {
                return Err(io::Error::from_raw_os_error(libc::ETIMEDOUT).into());
            }
            if let Some(err) = result.first_error {
                anyhow::bail!("{err}")
            }
            for (&ip, status) in chunk.iter().zip(&result.groups) {
                if !status.hit {
                    keys.push((ip, codec::prefix_end(ip, None)));
                }
            }
        }
        Ok(())
    }

    pub(super) fn boundaries(
        &mut self,
        target: &NftSetRef,
        ips: &[IpAddr],
        mask: u8,
    ) -> Result<Vec<(IpAddr, bool)>> {
        let seq = self.sock.alloc_seq();
        self.send_one(&NetfilterRequest::NftSetDump(target), seq, 0)?;
        // Between requested prefixes only the last transition matters.
        // Keep it even if the backend dumps the set in reverse order.
        let mut before = vec![None; ips.len()];
        let mut edges = Vec::new();
        let mut visit = |ip, start| {
            let base = codec::apply_mask(ip, mask);
            match ips.binary_search(&base) {
                Ok(_) => edges.push((ip, start)),
                Err(i) if i < ips.len() => before[i] = before[i].max(Some((ip, start))),
                _ => {}
            }
        };
        loop {
            let n = self
                .sock
                .recv_batch(0, super::socket::RECV_BATCH_CAPACITY)?;
            for slot in 0..n {
                let mut done = Ok(false);
                self.sock.for_each_entry(slot, |entry| {
                    if entry.seq == seq && matches!(done, Ok(false)) {
                        done = codec::decode_boundaries(
                            entry.msg_type,
                            entry.data,
                            ips[0].is_ipv6(),
                            &mut visit,
                        );
                    }
                })?;
                if done? {
                    edges.extend(before.into_iter().flatten());
                    edges.sort_unstable();
                    return Ok(edges);
                }
            }
        }
    }

    pub(super) fn add_chunk(&mut self, req: NetfilterRequest<'_>) -> Result<()> {
        let seq = self.sock.alloc_seq();
        self.send_one(&req, seq, 0)?;
        if matches!(req, NetfilterRequest::NftSetAdd { .. }) {
            self.sock.recv_for_seq_with(seq, 0, codec::decode_ack)??;
        }
        Ok(())
    }
}

/// Bound one netlink send containing several test requests. The kernel accepts
/// more, but a conservative datagram keeps allocator pressure and latency low.
const MAX_TEST_BATCH_BYTES: usize = 32 * 1024;

fn is_timeout(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut
}
