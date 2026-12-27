//! Shared in-flight query registry for multiplexing transports.
//!
//! UDP socket pools and the TCP/TLS mux both correlate concurrent queries with
//! responses through a 16-bit upstream DNS ID.  This module owns that mechanism
//! in one place: ID allocation (race-free via a per-shard `entry`), the
//! per-upstream inflight cap, RAII cleanup, and response validation/delivery.
//!
//! ## Anti-spoofing order of operations
//! `complete` peeks the entry first and only removes it after the response
//! question matches the registered question.  A stale or spoofed response that
//! recycles a live ID therefore cannot destroy the live waiter's sender; the
//! real response can still arrive and be delivered.

use crate::dns;
use anyhow::{anyhow, Result};
use bytes::Bytes;
use rustc_hash::FxHashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use tokio::sync::{oneshot, Semaphore, SemaphorePermit};

/// Number of lock shards. A power of two so the shard index is a shift of
/// the (already well-mixed) upstream ID; sized to keep cross-thread contention
/// low without the per-entry sharding overhead `DashMap` carried. Mirrors the
/// singleflight table's sharding.
const SHARDS: usize = 64;
// Keep independent sender and receiver locks on separate cache lines.
#[repr(align(64))]
#[derive(Default)]
struct Shard(Mutex<FxHashMap<u16, Entry>>);

struct Entry {
    tx: oneshot::Sender<Bytes>,
    client_id: u16,
    question: Bytes,
    /// Distinguishes a reused ID from a registration being cancelled.
    token: u64,
}

/// Error returned by [`InflightRegistry::register`] when the per-upstream
/// inflight cap is saturated. A distinct type (rather than a bare `anyhow!`)
/// so the resolver can count cap saturation separately from other upstream
/// failures via `err.chain()`. Surfaces to the client as SERVFAIL.
#[derive(Debug)]
pub(crate) struct InflightCapReached;

impl std::fmt::Display for InflightCapReached {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("inflight cap reached")
    }
}

impl std::error::Error for InflightCapReached {}

pub(super) struct InflightRegistry {
    shards: [Shard; SHARDS],
    /// Each candidate gets a unique registration token. Only the wire ID is narrowed.
    next_token: AtomicU64,
    cap: Option<Semaphore>,
}

impl InflightRegistry {
    pub(super) fn new(max_inflight: usize) -> Self {
        let cap = if max_inflight > 0 {
            Some(Semaphore::new(max_inflight))
        } else {
            None
        };
        Self {
            shards: std::array::from_fn(|_| Shard::default()),
            next_token: AtomicU64::new(super::random_id_seed().into()),
            cap,
        }
    }

    /// The shard owning `id`. Keep low bits available to the inner hash map.
    fn shard(&self, id: u16) -> &Shard {
        &self.shards[(id as usize) >> (u16::BITS - SHARDS.trailing_zeros())]
    }

    /// Register a query: allocate an unused upstream ID and store the responder.
    /// The returned guard removes the entry on drop (timeout/error paths); a
    /// delivered response removes it first, making the guard's removal a no-op.
    /// When a per-upstream cap is configured, the guard also holds a semaphore
    /// permit that is released atomically on drop.
    pub(super) fn register(
        &self,
        name: &str,
        client_id: u16,
        question: Bytes,
    ) -> Result<(u16, oneshot::Receiver<Bytes>, InflightGuard<'_>)> {
        let permit = if let Some(sem) = &self.cap {
            match sem.try_acquire() {
                Ok(p) => Some(p),
                Err(_) => {
                    return Err(
                        anyhow::Error::new(InflightCapReached).context(format!("upstream {name}"))
                    )
                }
            }
        } else {
            None
        };
        let (tx, rx) = oneshot::channel();
        for _ in 0..u16::MAX {
            let token = self.next_token.fetch_add(1, Ordering::Relaxed);
            let id = super::mix16(token as u32);
            let owner = self.shard(id);
            let mut shard = owner
                .0
                .lock()
                .map_err(|_| anyhow!("upstream {name} inflight map poisoned"))?;
            match shard.entry(id) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(Entry {
                        tx,
                        client_id,
                        question,
                        token,
                    });
                    return Ok((
                        id,
                        rx,
                        InflightGuard {
                            owner: Some(owner),
                            id,
                            token,
                            _permit: permit,
                        },
                    ));
                }
                std::collections::hash_map::Entry::Occupied(_) => continue,
            }
        }
        Err(anyhow!("upstream {name} inflight table is full"))
    }

    /// Validate the response in `packet` and, when the question matches the
    /// registered entry, rewrite the ID back to the client's and complete the
    /// waiter.  `packet` is the exact received datagram bytes (one message);
    /// taking a slice lets the single-recv and `recvmmsg` batch paths share this.
    pub(super) fn complete(&self, packet: &mut [u8], detach: impl FnOnce(&[u8]) -> Bytes) {
        if !dns::is_reply(packet) || packet[2] & 0x78 != 0 {
            return;
        }
        let id = u16::from_be_bytes([packet[0], packet[1]]);
        let Ok(mut shard) = self.shard(id).0.lock() else {
            return;
        };
        // Validate and remove with one map probe. A mismatch leaves the waiter intact.
        let std::collections::hash_map::Entry::Occupied(slot) = shard.entry(id) else {
            return;
        };
        if !dns::response_matches(packet, &slot.get().question) {
            return;
        }
        let entry = slot.remove();
        drop(shard);
        packet[..2].copy_from_slice(&entry.client_id.to_be_bytes());
        let _ = entry.tx.send(detach(packet));
    }

    /// Returns `true` when no queries are currently in flight.
    pub(super) fn is_empty(&self) -> bool {
        self.shards
            .iter()
            .all(|s| s.0.lock().map(|m| m.is_empty()).unwrap_or(false))
    }

    /// Drop all pending entries; waiters observe a closed channel.
    /// Used by connection-oriented transports when the connection dies.
    pub(super) fn clear(&self) {
        for s in &self.shards {
            if let Ok(mut m) = s.0.lock() {
                m.clear();
            }
        }
    }
}

/// On cancellation, the token prevents stale cleanup from evicting a reused ID.
pub(super) struct InflightGuard<'a> {
    owner: Option<&'a Shard>,
    id: u16,
    token: u64,
    _permit: Option<SemaphorePermit<'a>>,
}

impl InflightGuard<'_> {
    /// Use the registration sequence for round-robin dispatch, before ID mixing.
    pub(super) fn socket_index(&self, count: usize) -> usize {
        if count == 1 {
            0
        } else {
            self.token as usize % count
        }
    }

    /// The receiver got a response, so complete already removed this entry.
    /// Keep the permit until the exchange (including TCP fallback) finishes.
    pub(super) fn delivered(&mut self) {
        self.owner = None;
    }
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        let Some(owner) = self.owner else { return };
        if let Ok(mut shard) = owner.0.lock() {
            // Remove only if the live entry is still this registration's, keyed
            // on `token` (a reused ID may now belong to a different query).
            if let std::collections::hash_map::Entry::Occupied(e) = shard.entry(self.id) {
                if e.get().token == self.token {
                    e.remove();
                }
            }
        }
        // _permit drops here, atomically returning one slot to the semaphore
    }
}
