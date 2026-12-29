//! Sharded singleflight deduplication table for in-flight DNS requests.
//!
//! Callers register a cache key before sending upstream; subsequent callers with the same
//! key subscribe and wait. When the first caller gets a response it publishes via
//! `publish_bytes`/`publish_drop`, which completes every waiter and removes the key. On
//! upstream error, `remove` clears the key so waiters receive an error from their receiver.
//!
//! A leader's entry is just an (inline-capacity) waiter list — **no channel is
//! allocated until a real follower shows up**. Under high-cardinality traffic
//! (unique qnames, cache disabled/missing) nearly every query is a leader with
//! zero followers, and the previous design paid a `watch::channel` allocation
//! per query for a broadcast that never happened. A `oneshot` per actual
//! follower moves that cost to the (rare) coalescing case, where it is
//! amortized by the upstream round-trip it saves.

use crate::cache::CacheKey;
use anyhow::{anyhow, Result};
use bytes::Bytes;
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Mutex,
};
use tokio::sync::oneshot;

const SHARDS: usize = 128;
const EMPTY: u64 = 0;
const SHARED: u64 = u64::MAX;

/// Followers waiting on a leader. Inline capacity 2: coalescing bursts beyond
/// a couple of concurrent duplicates are rare, and the empty (leader-only)
/// case must stay allocation-free.
type Waiters = SmallVec<[oneshot::Sender<Option<Bytes>>; 2]>;

/// A lone leader occupies just the atomic word. On collision, move it
/// into the map under lock. Stay SHARED until the last entry leaves so
/// a new leader cannot bypass a follower or an existing map entry.
/// Both sentinel values remain valid query keys via the locked path.
#[derive(Default)]
#[repr(align(64))]
struct Shard {
    slot: AtomicU64,
    entries: Mutex<FxHashMap<CacheKey, Waiters>>,
}

impl Shard {
    fn transition(&self, from: u64, to: u64) -> bool {
        self.slot.load(Ordering::Relaxed) == from
            && self
                .slot
                .compare_exchange(from, to, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
    }
}

pub struct InflightTable {
    shards: [Shard; SHARDS],
}

impl InflightTable {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| Shard::default()),
        }
    }

    fn shard(&self, key: CacheKey) -> &Shard {
        // Leave the low bits for bucket selection inside the shard.
        &self.shards[(key >> (u64::BITS - SHARDS.trailing_zeros())) as usize]
    }
}

impl Default for InflightTable {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) enum Registration {
    Leader,
    Follower(oneshot::Receiver<Option<Bytes>>),
    Coalesced,
}

/// Only client requests need a receiver when another leader is active.
pub fn register(table: &InflightTable, key: CacheKey, background: bool) -> Result<Registration> {
    let shard = table.shard(key);
    if key != EMPTY && key != SHARED {
        if shard.transition(EMPTY, key) {
            return Ok(Registration::Leader);
        }
        if background && shard.slot.load(Ordering::Acquire) == key {
            return Ok(Registration::Coalesced);
        }
    }
    let mut inflight = shard
        .entries
        .lock()
        .map_err(|_| anyhow!("singleflight map poisoned"))?;
    // A racing publisher may have emptied the slot since the failed CAS.
    if inflight.is_empty() {
        match shard.slot.swap(SHARED, Ordering::AcqRel) {
            EMPTY | SHARED => {}
            leader => {
                inflight.insert(leader, Waiters::new());
            }
        }
    }
    match inflight.entry(key) {
        std::collections::hash_map::Entry::Occupied(_) if background => Ok(Registration::Coalesced),
        std::collections::hash_map::Entry::Occupied(mut waiters) => {
            let (tx, rx) = oneshot::channel();
            waiters.get_mut().push(tx);
            Ok(Registration::Follower(rx))
        }
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(Waiters::new());
            Ok(Registration::Leader)
        }
    }
}

/// Take `key`'s waiter list out of the table (releasing the shard lock before
/// any sends). Empty when there were no followers or the key wasn't present.
fn take_waiters(table: &InflightTable, key: &CacheKey) -> Waiters {
    let shard = table.shard(*key);
    if *key != EMPTY && *key != SHARED && shard.transition(*key, EMPTY) {
        return Waiters::new();
    }
    let Ok(mut inflight) = shard.entries.lock() else {
        return Waiters::new();
    };
    let waiters = inflight.remove(key);
    if waiters.is_some() && inflight.is_empty() {
        shard.slot.store(EMPTY, Ordering::Release);
    }
    waiters.unwrap_or_default()
}

/// Send a shared response buffer to every waiter for `key` and remove the entry.
pub fn publish_bytes(table: &InflightTable, key: &CacheKey, resp: impl std::borrow::Borrow<Bytes>) {
    let resp = resp.borrow();
    for tx in take_waiters(table, key) {
        let _ = tx.send(Some(resp.clone()));
    }
}

/// Send "no reply" to every waiter for `key` (the leader's rule filter decided to
/// drop this query) and remove the entry. Distinct from `remove`: this is a deliberate,
/// successful outcome, not an error, so waiters propagate it as "send nothing" rather
/// than falling back to SERVFAIL.
pub fn publish_drop(table: &InflightTable, key: &CacheKey) {
    for tx in take_waiters(table, key) {
        let _ = tx.send(None);
    }
}

/// Remove `key` without publishing (called on upstream error so waiters see a dropped
/// sender and their receiver resolves to `Err`).
pub fn remove(table: &InflightTable, key: &CacheKey) {
    drop(take_waiters(table, key));
}
