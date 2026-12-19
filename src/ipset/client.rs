//! High-level netfilter client: IP adds, nftset metadata and membership tests.
//!
//! `NetfilterClient` owns a `NetlinkSocket` and translates typed requests
//! (via `codec::NetfilterRequest`) into netlink messages.
//!
//! Adds are fire-and-forget: the kernel commits the ipset/nftset entry inside
//! the `send()` syscall, so no ACK recv is needed (duplicates return `EEXIST`,
//! which the kernel reports without us having to read it). Metadata and
//! membership tests read replies; batched replies are matched by sequence
//! number.

use anyhow::Result;
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;

use super::codec::{self, NetfilterRequest};
use super::config::{NftFamily, NftSetRef, SetName};
use super::socket::NetlinkSocket;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NftSetTestReply {
    Present,
    Absent,
    Timeout,
}

/// Aggregate result of one batched `answer-ip` lookup.
#[derive(Debug, Default)]
pub(super) struct BatchTestSummary {
    pub(super) hit: bool,
    pub(super) requests: u32,
    pub(super) errors: u32,
    pub(super) timeouts: u32,
    pub(super) first_error: Option<String>,
}

struct TestRequestSpec<'a> {
    set: &'a NftSetRef,
    ips: &'a [IpAddr],
}

#[derive(Clone, Default)]
struct TestOutcome {
    present: usize,
    first_missing: bool,
    error: Option<String>,
    timed_out: bool,
}

struct PendingTest {
    idx: usize,
    total: usize,
    present: usize,
    done: bool,
    first_missing: bool,
    error: Option<String>,
}

impl PendingTest {
    fn into_outcome(self) -> TestOutcome {
        TestOutcome {
            present: self.present,
            first_missing: self.first_missing,
            error: self.error,
            timed_out: false,
        }
    }
}

#[derive(Debug)]
pub(super) struct NetfilterClient {
    sock: NetlinkSocket,
}

impl NetfilterClient {
    pub(super) fn new() -> Result<Self> {
        Ok(Self {
            sock: NetlinkSocket::open()?,
        })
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
        self.sock
            .send_raw(&NetfilterRequest::NftSetGetMeta { family, table, set }.encode(seq))?;
        let msg = match self.sock.recv_for_seq(seq) {
            Ok(msg) => msg,
            Err(e) if is_timeout(&e) => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let info = codec::decode_nft_set_info(msg.msg_type, &msg.data)?;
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
        self.sock
            .send_raw(&NetfilterRequest::NftSetGetMeta { family, table, set }.encode(seq))?;
        let msg = match self.sock.recv_for_seq(seq) {
            Ok(msg) => msg,
            Err(e) if is_timeout(&e) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        Ok(codec::decode_nft_set_info(msg.msg_type, &msg.data)?.key_len)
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
    ) -> Result<NftSetTestReply> {
        let seq = self.sock.alloc_seq();
        self.sock.send_with_flags(
            &NetfilterRequest::NftSetTest {
                family: set.family,
                table: &set.table,
                set: &set.set,
                ip,
            }
            .encode(seq),
            flags,
        )?;
        let msg = match self.sock.recv_with_flags(seq, flags) {
            Ok(msg) => msg,
            Err(e) if is_timeout(&e) => return Ok(NftSetTestReply::Timeout),
            Err(e) => return Err(e.into()),
        };
        Ok(if codec::decode_nftset_test(msg.msg_type, &msg.data)? {
            NftSetTestReply::Present
        } else {
            NftSetTestReply::Absent
        })
    }

    /// Test whether any IP in any of the `(set, ips)` groups is present.
    ///
    /// Each group is sent as one multi-element GETSETELEM request (chunked to
    /// keep the nested attribute below `u16::MAX`). One GETSETELEM with several
    /// elements makes the kernel emit one NEWSETELEM per element found and stop
    /// at the first missing element. When that happens before any hit, the
    /// remaining elements are retried as individual requests, so "not found"
    /// is never inferred from an unlucky first element. All requests for a
    /// group of sets travel in one netlink send.
    pub(super) fn any_ip_in_sets(
        &mut self,
        groups: &[(&NftSetRef, &[IpAddr])],
    ) -> Result<BatchTestSummary> {
        if groups.len() == 1 && groups[0].1.len() == 1 {
            let (set, ips) = groups[0];
            let summary = match self.test_nft_set(set, ips[0], 0)? {
                NftSetTestReply::Present => BatchTestSummary {
                    hit: true,
                    requests: 1,
                    ..BatchTestSummary::default()
                },
                NftSetTestReply::Absent => BatchTestSummary {
                    requests: 1,
                    ..BatchTestSummary::default()
                },
                NftSetTestReply::Timeout => BatchTestSummary {
                    requests: 1,
                    timeouts: 1,
                    ..BatchTestSummary::default()
                },
            };
            return Ok(summary);
        }

        let mut requests: Vec<TestRequestSpec<'_>> = Vec::new();
        for &(set, ips) in groups {
            for chunk in ips.chunks(MAX_TEST_IPS_PER_MESSAGE) {
                if !chunk.is_empty() {
                    requests.push(TestRequestSpec { set, ips: chunk });
                }
            }
        }
        if requests.is_empty() {
            return Ok(BatchTestSummary::default());
        }

        let outcomes = self.send_multi_test_batches(&requests)?;
        let mut summary = BatchTestSummary {
            requests: requests.len() as u32,
            ..BatchTestSummary::default()
        };
        for outcome in &outcomes {
            summary.hit |= outcome.present > 0;
            if let Some(err) = &outcome.error {
                summary.errors += 1;
                if summary.first_error.is_none() {
                    summary.first_error = Some(err.clone());
                }
            }
            if outcome.timed_out {
                summary.timeouts += 1;
            }
        }
        if summary.hit {
            return Ok(summary);
        }

        // The first IP of a request that stopped on a missing element was
        // confirmed absent. Retry only the untested tail, as one request per
        // IP, from the same batch routine (a one-element request cannot stop
        // early).
        let mut fallback_owned: Vec<(&NftSetRef, Vec<IpAddr>)> = Vec::new();
        for (req, outcome) in requests.iter().zip(outcomes.iter()) {
            if outcome.first_missing
                && outcome.present == 0
                && outcome.error.is_none()
                && !outcome.timed_out
                && req.ips.len() > 1
            {
                for &ip in &req.ips[1..] {
                    fallback_owned.push((req.set, vec![ip]));
                }
            }
        }
        if fallback_owned.is_empty() {
            return Ok(summary);
        }
        let fallback: Vec<(&NftSetRef, &[IpAddr])> = fallback_owned
            .iter()
            .map(|(set, ips)| (*set, ips.as_slice()))
            .collect();
        let tail = self.any_ip_in_sets(&fallback)?;
        summary.hit = tail.hit;
        summary.requests += tail.requests;
        summary.errors += tail.errors;
        summary.timeouts += tail.timeouts;
        if summary.first_error.is_none() {
            summary.first_error = tail.first_error;
        }
        Ok(summary)
    }

    /// Send all requests in bounded chunks, returning one outcome per request.
    fn send_multi_test_batches(
        &mut self,
        requests: &[TestRequestSpec<'_>],
    ) -> Result<Vec<TestOutcome>> {
        let mut outcomes = Vec::with_capacity(requests.len());
        let mut start = 0usize;
        while start < requests.len() {
            let mut end = start;
            let mut estimated = 0usize;
            while end < requests.len() {
                let budget = 64 + requests[end].ips.len().saturating_mul(32);
                if end > start && estimated + budget > MAX_TEST_BATCH_BYTES {
                    break;
                }
                estimated += budget;
                end += 1;
            }
            outcomes.extend(self.send_multi_test_chunk(&requests[start..end])?);
            start = end;
        }
        Ok(outcomes)
    }

    fn send_multi_test_chunk(
        &mut self,
        requests: &[TestRequestSpec<'_>],
    ) -> Result<Vec<TestOutcome>> {
        let mut seqs = Vec::with_capacity(requests.len());
        let mut buf = Vec::new();
        for req in requests {
            let seq = self.sock.alloc_seq();
            seqs.push(seq);
            buf.extend_from_slice(
                &NetfilterRequest::NftSetTestMany {
                    family: req.set.family,
                    table: &req.set.table,
                    set: &req.set.set,
                    ips: req.ips,
                }
                .encode(seq),
            );
        }
        self.sock.send_raw(&buf)?;

        let mut pending: HashMap<u32, PendingTest> = seqs
            .iter()
            .enumerate()
            .map(|(idx, &seq)| {
                (
                    seq,
                    PendingTest {
                        idx,
                        total: requests[idx].ips.len(),
                        present: 0,
                        done: false,
                        first_missing: false,
                        error: None,
                    },
                )
            })
            .collect();
        let mut outcomes = vec![TestOutcome::default(); requests.len()];

        while !pending.is_empty() {
            match self.sock.recv_datagram() {
                Ok(messages) => {
                    let mut completed = Vec::new();
                    for msg in messages {
                        let Some(p) = pending.get_mut(&msg.seq) else {
                            continue;
                        };
                        if p.done {
                            continue;
                        }
                        match codec::decode_nftset_test(msg.msg_type, &msg.data) {
                            Ok(true) => {
                                p.present += 1;
                                if p.present >= p.total {
                                    p.done = true;
                                }
                            }
                            Ok(false) => {
                                p.first_missing = true;
                                p.done = true;
                            }
                            Err(bad) => {
                                p.error = Some(format!("{bad:#}"));
                                p.done = true;
                            }
                        }
                        if p.done {
                            completed.push(msg.seq);
                        }
                    }
                    for seq in completed {
                        if let Some(p) = pending.remove(&seq) {
                            let idx = p.idx;
                            outcomes[idx] = p.into_outcome();
                        }
                    }
                }
                Err(e) if is_timeout(&e) => {
                    for (_, p) in pending.drain() {
                        let idx = p.idx;
                        let mut outcome = p.into_outcome();
                        outcome.timed_out = true;
                        outcomes[idx] = outcome;
                    }
                    break;
                }
                Err(e) => {
                    for (_, p) in pending.drain() {
                        let idx = p.idx;
                        let mut outcome = p.into_outcome();
                        outcome.error = Some(format!("{e:#}"));
                        outcomes[idx] = outcome;
                    }
                    break;
                }
            }
        }
        Ok(outcomes)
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
            } => self.send_chunked(ips, |chunk, seq| {
                NetfilterRequest::NftSetAdd {
                    family: *family,
                    table,
                    set: set_name,
                    ips: chunk,
                    mask: *mask,
                    interval,
                }
                .encode(seq)
            }),
        }
    }

    // -- Private helpers --------------------------------------------------------

    /// Send `ips` in `MAX_IPS_PER_MESSAGE`-sized chunks, encoding each chunk via
    /// `encode(chunk, seq)`. Fire-and-forget: keeps sending after a send error so
    /// one bad chunk doesn't abort the rest, but reports the first error seen (if any).
    fn send_chunked(
        &mut self,
        ips: &[IpAddr],
        mut encode: impl FnMut(&[IpAddr], u32) -> Vec<u8>,
    ) -> Result<()> {
        let mut first_err: Option<anyhow::Error> = None;
        for chunk in ips.chunks(MAX_IPS_PER_MESSAGE) {
            let seq = self.sock.alloc_seq();
            if let Err(e) = self.sock.send_raw(&encode(chunk, seq)) {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    fn add_ipset(&mut self, name: &str, ips: &[IpAddr], mask: Option<u8>) -> Result<()> {
        // ipset ADD requires that all IPs in one message share the same family.
        let (v4, v6): (Vec<IpAddr>, Vec<IpAddr>) = ips.iter().copied().partition(IpAddr::is_ipv4);
        let mut first_err: Option<anyhow::Error> = None;
        for family_ips in [v4.as_slice(), v6.as_slice()] {
            if !family_ips.is_empty() {
                if let Err(e) = self.add_ipset_family(name, family_ips, mask) {
                    first_err.get_or_insert(e);
                }
            }
        }
        first_err.map_or(Ok(()), Err)
    }

    fn add_ipset_family(&mut self, name: &str, ips: &[IpAddr], mask: Option<u8>) -> Result<()> {
        self.send_chunked(ips, |chunk, seq| {
            NetfilterRequest::IpsetAddBatch {
                name,
                ips: chunk,
                mask,
            }
            .encode(seq)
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

/// Keep a multi-element GETSETELEM nested attribute well below its `u16`
/// length limit (256 IPv6 keys are a few KiB, not tens).
const MAX_TEST_IPS_PER_MESSAGE: usize = 256;

/// Bound one netlink send containing several test requests. The kernel accepts
/// more, but a conservative datagram keeps allocator pressure and latency low.
const MAX_TEST_BATCH_BYTES: usize = 32 * 1024;

fn is_timeout(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut
}
