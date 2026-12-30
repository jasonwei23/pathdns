//! High-level netfilter client: IP adds, nftset metadata and membership tests.
//!
//! `NetfilterClient` owns a `NetlinkSocket` and translates typed requests
//! (via `codec::NetfilterRequest`) into netlink messages.
//!
//! The background writer waits for one ACK per nftset transaction or ipset batch.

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
            bytes += ips.len() * test_bytes(set);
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
                    let budget = test_bytes(set);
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
                    self.queue_test(set, ip, group);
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

    fn queue_test(&mut self, set: &NftSetRef, ip: IpAddr, group: usize) {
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

    fn flush_tests(&mut self, flags: i32, summary: &mut BatchTestSummary) -> Result<()> {
        summary.requests += self.pending.len() as u32;
        self.exchange_tests(flags, |group, offset, outcome| {
            if flags & libc::MSG_DONTWAIT != 0 {
                match outcome {
                    RequestOutcome::Hit => summary.progress.hits |= Progress::bit(group),
                    RequestOutcome::Absent => summary.progress.absent |= Progress::bit(offset),
                    _ => {}
                }
            }
            summary.record(group, outcome);
        })
    }

    // Route each reply by sequence, including out-of-order replies. Only
    // answer-ip needs grouped results; add-ip uses the original key index.
    fn exchange_tests(
        &mut self,
        flags: i32,
        mut record: impl FnMut(usize, usize, RequestOutcome),
    ) -> Result<()> {
        let start = self.base_seq;
        self.sock.send_with_flags(&self.send_buf, flags)?;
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
                        record(group, offset, outcome);
                        remaining -= 1;
                    })?;
                }
            }
            Ok(())
        })();
        if let Err(err) = result {
            for (offset, slot) in self.pending.iter().enumerate() {
                let Some(group) = *slot else { continue };
                record(
                    group,
                    offset,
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

    /// One bit per confirmed absence. An incomplete lookup never triggers
    /// a speculative write. Pack misses across probe batches before submitting.
    pub(super) fn add_hosts(
        &mut self,
        target: &NftSetRef,
        ips: &[IpAddr],
        interval: bool,
    ) -> Result<()> {
        if !interval {
            return self.add_nft(target, ips.iter().map(|&ip| (ip, None)));
        }
        let mut missing = [0u64; PROBE_CHUNK.div_ceil(64)];
        self.pending.clear();
        self.send_buf.clear();
        let limit = self
            .sock
            .max_batch_replies()
            .min((MAX_TEST_BATCH_BYTES / test_bytes(target)).max(1));
        for (index, &ip) in ips.iter().enumerate() {
            self.queue_test(target, ip, index);
            if self.pending.len() == limit || index + 1 == ips.len() {
                let mut status = Ok(());
                self.exchange_tests(0, |key, _, outcome| match outcome {
                    RequestOutcome::Absent => missing[key / 64] |= 1u64 << (key % 64),
                    RequestOutcome::Hit => {}
                    RequestOutcome::Error(msg) => status = Err(anyhow::anyhow!(msg)),
                    RequestOutcome::Timeout => {
                        status = Err(io::Error::from_raw_os_error(libc::ETIMEDOUT).into())
                    }
                })?;
                status?;
            }
        }
        if missing[..ips.len().div_ceil(64)]
            .iter()
            .all(|&bits| bits == 0)
        {
            return Ok(());
        }
        let mut keys = ips
            .iter()
            .enumerate()
            .filter(|(i, _)| missing[i / 64] & (1u64 << (i % 64)) != 0)
            .map(|(_, &ip)| (ip, codec::prefix_end(ip, None)))
            .peekable();
        while let Some((ip, _)) = keys.peek().copied() {
            self.add_nft(target, keys.by_ref().take(nft_chunk(ip.is_ipv6(), true)))?;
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

    pub(super) fn add_nft(
        &mut self,
        target: &NftSetRef,
        keys: impl Iterator<Item = (IpAddr, Option<IpAddr>)>,
    ) -> Result<()> {
        let seq = self.sock.alloc_seq();
        self.send_buf.clear();
        codec::encode_nftset_add(target, keys, seq, &mut self.send_buf);
        self.sock.send_with_flags(&self.send_buf, 0)?;
        self.sock.recv_for_seq_with(seq, 0, codec::decode_ack)?
    }

    pub(super) fn add_ipset(&mut self, name: &str, mask: Option<u8>, ips: &[IpAddr]) -> Result<()> {
        let seq = self.sock.alloc_seq();
        self.send_one(&NetfilterRequest::IpsetAddBatch { name, ips, mask }, seq, 0)?;
        self.sock.recv_for_seq_with(seq, 0, codec::decode_ack)?
    }
}

// Keep even an error ACK echoing the request within a 32 KiB receive slot.
// A key costs 16/28 bytes, an interval adds another key and 8 flag bytes.
pub(super) fn nft_chunk(v6: bool, interval: bool) -> usize {
    let key = if v6 { 28 } else { 16 };
    32000 / if interval { 2 * key + 8 } else { key }
}

pub(super) const PROBE_CHUNK: usize = 2048;
pub(super) const ADD_CHUNK: usize = 500;

/// Bound one netlink send containing several test requests. The kernel accepts
/// more, but a conservative datagram keeps allocator pressure and latency low.
const MAX_TEST_BATCH_BYTES: usize = 32 * 1024;

fn test_bytes(set: &NftSetRef) -> usize {
    80 + set.table.len() + set.set.len()
}

fn is_timeout(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut
}
