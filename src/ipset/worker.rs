//! Bounded, batched ipset/nftset writes. Only the worker owns set names.
use super::client::NetfilterClient;
use super::config::SetName;
use std::net::IpAddr;
use std::thread;
use std::time::Duration;
use tokio::sync::mpsc;

const MAX_BATCH: usize = 16384;
pub(super) const JOB_SIZE: usize = 4;

pub(super) struct AddJob {
    pub set_id: usize,
    pub ips: smallvec::SmallVec<[IpAddr; JOB_SIZE]>,
}

pub(super) fn spawn_add_worker(
    sets: Vec<(SetName, bool)>,
) -> std::io::Result<mpsc::Sender<AddJob>> {
    let (tx, rx) = mpsc::channel(MAX_BATCH);
    thread::Builder::new()
        .name("ipset-add".into())
        .spawn(move || run_add_worker(rx, sets))?;
    Ok(tx)
}

fn run_add_worker(mut rx: mpsc::Receiver<AddJob>, sets: Vec<(SetName, bool)>) {
    let mut batch = Vec::new();
    let mut ips = Vec::new();
    let mut client = None;
    let mut warned = false;
    loop {
        // Retry the unsent suffix even when no new DNS answers arrive.
        if batch.is_empty() {
            let Some(first) = rx.blocking_recv() else {
                return;
            };
            for job in std::iter::once(first).chain(std::iter::from_fn(|| rx.try_recv().ok())) {
                batch.extend(job.ips.into_iter().map(|ip| (job.set_id, ip)));
                if batch.len() > MAX_BATCH - JOB_SIZE {
                    break;
                }
            }
            batch.sort_unstable();
            batch.dedup();
        }
        let conn = match &mut client {
            Some(c) => c,
            None => match NetfilterClient::new() {
                Ok(c) => client.insert(c),
                Err(err) => {
                    if rx.is_closed() {
                        return;
                    }
                    if !warned {
                        crate::log_error!(
                            "netlink op=add_worker status=connect_failed error={err:#}"
                        );
                        warned = true;
                    }
                    thread::sleep(Duration::from_secs(1));
                    continue;
                }
            },
        };
        let mut done = 0;
        for group in batch.chunk_by(|a, b| a.0 == b.0) {
            let (set, interval) = &sets[group[0].0];
            ips.clear();
            ips.extend(group.iter().map(|x| x.1));
            if let Err(err) = conn.add_many(set, &ips, *interval) {
                if !warned {
                    crate::log_error!("netlink op=add_batch status=failed error={err:#}");
                    warned = true;
                }
                if super::is_io_error(&err) {
                    client = None;
                    break;
                }
            } else {
                warned = false;
            }
            done += group.len();
        }
        batch.drain(..done);
        if !batch.is_empty() {
            if rx.is_closed() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
}
