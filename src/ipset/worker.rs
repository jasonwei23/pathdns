//! Bounded, batched ipset/nftset writes. Only the worker owns set names.
use super::client::NetfilterClient;
use super::codec::{prefix_end, NetfilterRequest};
use super::config::SetName;
use std::net::IpAddr;
use std::thread;
use std::time::Duration;
use tokio::sync::mpsc;

const MAX_BATCH: usize = 16384;
pub(super) const JOB_SIZE: usize = 4;

pub(super) struct AddJob {
    pub set_id: usize,
    pub ips: smallvec::SmallVec<IpAddr, JOB_SIZE>,
}

pub(super) fn spawn_add_worker(sets: Vec<SetName>) -> std::io::Result<mpsc::Sender<AddJob>> {
    let (tx, rx) = mpsc::channel(MAX_BATCH);
    thread::Builder::new()
        .name("ipset-add".into())
        .spawn(move || run_add_worker(rx, sets))?;
    Ok(tx)
}

fn run_add_worker(mut rx: mpsc::Receiver<AddJob>, sets: Vec<SetName>) {
    let mut batch = Vec::new();
    let mut keys = Vec::new();
    let mut ips = Vec::new();
    let mut client = None;
    let mut warned = vec![false; sets.len()];
    while let Some(first) = rx.blocking_recv() {
        batch.clear();
        for job in std::iter::once(first).chain(std::iter::from_fn(|| rx.try_recv().ok())) {
            let mask = sets[job.set_id].mask();
            batch.extend(job.ips.into_iter().map(|ip| {
                (
                    job.set_id,
                    mask.map_or(ip, |m| super::codec::apply_mask(ip, m)),
                )
            }));
            if batch.len() > MAX_BATCH - JOB_SIZE {
                break;
            }
        }
        batch.sort_unstable();
        batch.dedup();
        for group in batch.chunk_by(|a, b| a.0 == b.0 && a.1.is_ipv6() == b.1.is_ipv6()) {
            let id = group[0].0;
            let set = &sets[id];
            ips.clear();
            ips.extend(group.iter().map(|x| x.1));
            match write_group(&mut client, set, &ips, &mut keys) {
                Ok(()) => warned[id] = false,
                Err(err) if !warned[id] => {
                    eprintln!("netlink op=add_batch set={set:?} error={err:#}");
                    warned[id] = true;
                }
                Err(_) => {}
            }
        }
    }
}

// Retry the unconfirmed suffix once. For CIDRs, recompute gaps after any partial commit.
fn write_group(
    client: &mut Option<NetfilterClient>,
    set: &SetName,
    mut ips: &[IpAddr],
    keys: &mut Vec<(IpAddr, Option<IpAddr>)>,
) -> anyhow::Result<()> {
    let mut retry = true;
    loop {
        let result = (|| {
            let conn = match client {
                Some(c) => c,
                None => client.insert(NetfilterClient::new()?),
            };
            let v6 = ips[0].is_ipv6();
            let width = if v6 { 128 } else { 32 };
            let interval = conn.interval_for_add(set, v6)?;
            if let SetName::NftSet {
                target,
                mask: Some(mask),
            } = set
            {
                if *mask < width {
                    let edges = conn.boundaries(target, ips, *mask)?;
                    let mut gaps = Vec::new();
                    missing_ranges(ips, *mask, &edges, &mut gaps);
                    for chunk in gaps.chunks(500) {
                        conn.add_chunk(NetfilterRequest::NftSetAdd {
                            target,
                            keys: chunk,
                        })?;
                    }
                    return Ok(());
                }
            }
            while !ips.is_empty() {
                let (chunk, rest) = ips.split_at(ips.len().min(500));
                match set {
                    SetName::IpSet { name, mask } => {
                        conn.add_chunk(NetfilterRequest::IpsetAddBatch {
                            name,
                            ips: chunk,
                            mask: *mask,
                        })?
                    }
                    SetName::NftSet { target, .. } => {
                        keys.clear();
                        if interval {
                            conn.missing_hosts(target, chunk, keys)?;
                        } else {
                            keys.extend(chunk.iter().map(|&ip| (ip, None)));
                        }
                        if !keys.is_empty() {
                            conn.add_chunk(NetfilterRequest::NftSetAdd { target, keys })?;
                        }
                    }
                }
                ips = rest;
            }
            Ok::<_, anyhow::Error>(())
        })();
        let Err(err) = result else { return Ok(()) };
        let errno = err
            .downcast_ref::<std::io::Error>()
            .and_then(|e| e.raw_os_error());
        match errno {
            Some(libc::ENOENT | libc::EINVAL | libc::EEXIST) if retry => (), // Set or coverage changed.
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
                thread::sleep(Duration::from_millis(50));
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
