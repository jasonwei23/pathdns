//! Bounded, batched ipset/nftset writes. Only the worker owns set names.
use super::client::{nft_chunk, NetfilterClient, ADD_CHUNK, PROBE_CHUNK};
use super::codec::{apply_mask, prefix_end};
use super::config::SetName;
use std::net::IpAddr;
use std::thread;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const MAX_BATCH: usize = 16384;
pub(super) const SPILL_BUDGET: usize = 3 * MAX_BATCH;
pub(super) type AddIps = smallvec::SmallVec<IpAddr, 4>;

pub(super) struct AddJob {
    pub done: Option<tokio::sync::oneshot::Sender<bool>>,
    pub set_id: usize,
    pub ips: AddIps,
    pub _budget: Option<tokio::sync::OwnedSemaphorePermit>,
}

pub(super) fn spawn_add_worker(sets: Vec<SetName>) -> std::io::Result<mpsc::Sender<AddJob>> {
    let (tx, rx) = mpsc::channel(MAX_BATCH);
    thread::Builder::new()
        .name("ipset-add".into())
        .spawn(move || run_add_worker(rx, sets))?;
    Ok(tx)
}

#[derive(Default)]
struct TargetState {
    ips: AddIps,
    interval_checked: Option<Instant>,
    warned: bool,
    receipts: Vec<tokio::sync::oneshot::Sender<bool>>,
}

fn run_add_worker(mut rx: mpsc::Receiver<AddJob>, sets: Vec<SetName>) {
    // IDs already identify a set, mask and address family. Group directly
    // into reusable buffers and visit only targets touched in this batch.
    let mut targets: Vec<_> = sets.iter().map(|_| TargetState::default()).collect();
    let mut active = Vec::new();
    let mut client = None;
    let mut pending = None;
    while let Some(first) = pending.take().or_else(|| rx.blocking_recv()) {
        let mut count = 0;
        for job in std::iter::once(first).chain(std::iter::from_fn(|| rx.try_recv().ok())) {
            if count != 0 && count + job.ips.len() > MAX_BATCH {
                pending = Some(job);
                break;
            }
            let state = &mut targets[job.set_id];
            if let Some(done) = job.done {
                state.receipts.push(done);
            }
            let ips = &mut state.ips;
            if ips.is_empty() {
                active.push(job.set_id);
            }
            count += job.ips.len();
            let mask = sets[job.set_id].mask();
            ips.extend(
                job.ips
                    .into_iter()
                    .map(|ip| mask.map_or(ip, |m| apply_mask(ip, m))),
            );
        }
        for id in active.drain(..) {
            let set = &sets[id];
            let state = &mut targets[id];
            let ips = &mut state.ips;
            if ips.len() > 1 {
                ips.sort_unstable();
                ips.dedup();
            }
            let result = write_group(&mut client, set, ips, &mut state.interval_checked);
            let confirmed = result.unwrap_or_else(|err| {
                if !state.warned {
                    eprintln!("netlink op=add_batch set={set:?} error={err:#}");
                    state.warned = true;
                }
                false
            });
            if confirmed {
                state.warned = false;
            }
            ips.clear();
            for done in state.receipts.drain(..) {
                let _ = done.send(confirmed);
            }
        }
    }
}

// Retry the unconfirmed suffix once. For CIDRs, recompute gaps after any partial commit.
fn write_group(
    client: &mut Option<NetfilterClient>,
    set: &SetName,
    mut ips: &[IpAddr],
    interval_checked: &mut Option<Instant>,
) -> anyhow::Result<bool> {
    let mut retry = true;
    loop {
        let result = (|| {
            let conn = match client {
                Some(c) => c,
                None => client.insert(NetfilterClient::new()?),
            };
            let v6 = ips[0].is_ipv6();
            let width = if v6 { 128 } else { 32 };
            let host = set.mask().is_none_or(|m| m == width);
            // Never reuse a plain-set verdict: after recreation as an interval
            // set a lone start key could cover every address above it.
            let interval = if interval_checked.is_some_and(|t| t.elapsed() < Duration::from_secs(1))
            {
                true
            } else {
                let interval = conn.interval_for_add(set, v6)?;
                *interval_checked = (host && interval).then(Instant::now);
                interval
            };
            if let SetName::NftSet {
                target,
                mask: Some(mask),
            } = set
            {
                if !host {
                    let edges = conn.boundaries(target, ips, *mask)?;
                    let mut gaps = Vec::new();
                    missing_ranges(ips, *mask, &edges, &mut gaps);
                    for chunk in gaps.chunks(nft_chunk(v6, true)) {
                        conn.add_nft(target, chunk.iter().copied())?;
                    }
                    return Ok(());
                }
            }
            let limit = match set {
                SetName::IpSet { .. } => ADD_CHUNK,
                SetName::NftSet { .. } if interval => PROBE_CHUNK,
                SetName::NftSet { .. } => nft_chunk(v6, false),
            };
            while !ips.is_empty() {
                let (chunk, rest) = ips.split_at(ips.len().min(limit));
                match set {
                    SetName::IpSet { name, mask } => conn.add_ipset(name, *mask, chunk)?,
                    SetName::NftSet { target, .. } => conn.add_hosts(target, chunk, interval)?,
                }
                ips = rest;
            }
            Ok::<_, anyhow::Error>(())
        })();
        let Err(err) = result else { return Ok(true) };
        *interval_checked = None;
        let errno = err
            .downcast_ref::<std::io::Error>()
            .and_then(|e| e.raw_os_error());
        match errno {
            // A concurrent insert can roll back the entire nft transaction.
            Some(libc::EEXIST) if matches!(set, SetName::NftSet { .. }) => return Ok(false),
            Some(libc::ENOENT | libc::EINVAL) if retry => (), // Set may have been replaced.
            Some(
                libc::EINTR
                | libc::EAGAIN
                | libc::ENOBUFS
                | libc::ENOMEM
                | libc::ETIMEDOUT
                | libc::ECONNRESET
                | libc::EBADF
                | libc::EMFILE
                | libc::ENFILE,
            ) => {
                *client = None;
                if !retry {
                    return Err(err);
                }
            }
            _ => return Err(err),
        }
        retry = false;
    }
}

// Both inputs are sorted. At a shared boundary an end precedes a start.
// None denotes the address just beyond the maximum IPv4/IPv6 address.
fn missing_ranges(
    ips: &[IpAddr],
    mask: u8,
    edges: &[(IpAddr, bool)],
    out: &mut Vec<(IpAddr, Option<IpAddr>)>,
) {
    let mut edges = edges.iter().copied().peekable();
    let mut covered = false;
    for &ip in ips {
        let end = prefix_end(ip, Some(mask));
        let mut cursor = ip;
        while let Some((at, start)) = edges.next_if(|&(at, _)| end.is_none_or(|e| at < e)) {
            if at > cursor {
                if !covered {
                    out.push((cursor, Some(at)));
                }
                cursor = at;
            }
            covered = start;
        }
        if !covered {
            out.push((cursor, end));
        }
    }
}
