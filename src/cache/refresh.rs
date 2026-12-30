//! Per-entry refresh claims, retry timing and lifetime decisions.
use super::{cache_now, DnsCache, Entry, RefreshPolicy, MS_PER_SEC};
use std::sync::{atomic::Ordering, Arc};

const STALE_RETRY_MS: i64 = 5_000;

pub(super) enum EntryState {
    Fresh(u64),
    Stale(u64),
    Expired,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefreshOutcome {
    Cancelled,
    Stored,
    Invalidated,
    TransientFailure,
    TerminalFailure,
}

/// A successful cache write replaces the entry and its retry state.
/// Never let a late completion change the deadline of a newer answer.
#[derive(Debug)]
pub(crate) struct Refresh {
    pub(super) entry: Arc<Entry>,
    pub prefetch: bool,
    pub(super) serve_stale: u32,
    pub(super) stale_reset: bool,
}

/// Only a successful claim owns the right to release the entry.
pub(crate) struct RefreshGuard {
    pub job: Refresh,
    pub outcome: RefreshOutcome,
}

impl Refresh {
    pub fn claim(self) -> Option<RefreshGuard> {
        let slot = &self.entry.refresh_after;
        let next = slot.load(Ordering::Acquire);
        if next > cache_now()
            || slot
                .compare_exchange(next, i64::MAX, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
        {
            return None;
        }
        Some(RefreshGuard {
            job: self,
            outcome: RefreshOutcome::Cancelled,
        })
    }
}

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        let entry = &self.job.entry;
        let next = match self.outcome {
            RefreshOutcome::TransientFailure | RefreshOutcome::TerminalFailure => {
                let now = cache_now();
                if self.outcome == RefreshOutcome::TransientFailure
                    && !self.job.prefetch
                    && self.job.stale_reset
                    && self.job.serve_stale > 0
                    && entry.stale_eligible()
                {
                    let grace_ms = i64::from(self.job.serve_stale).saturating_mul(MS_PER_SEC);
                    let extended = now.saturating_add(grace_ms);
                    entry.stale_until.fetch_max(extended, Ordering::Release);
                }
                if self.job.prefetch {
                    // A failed speculative request must never delay a stale refresh.
                    now.saturating_add(10 * MS_PER_SEC).min(entry.fresh_until())
                } else {
                    now.saturating_add(STALE_RETRY_MS)
                }
            }
            RefreshOutcome::Cancelled | RefreshOutcome::Stored | RefreshOutcome::Invalidated => {
                // Cancellation, coalescing and replacement release the claim without a penalty.
                0
            }
        };
        entry.refresh_after.store(next, Ordering::Release);
    }
}

impl Entry {
    #[inline]
    fn ttl_ms(&self) -> u64 {
        u64::from(self.ttl) * MS_PER_SEC as u64
    }

    pub(super) fn prefetch_due(&self, now: i64) -> bool {
        if self.ttl < 5 {
            return false;
        }
        let lifetime_ms = self.ttl_ms();
        let window_ms = (lifetime_ms * 3 / 10)
            .clamp(5_000, 300_000)
            .min(lifetime_ms / 2);
        self.age_ms(now) >= lifetime_ms - window_ms
    }

    fn fresh_until(&self) -> i64 {
        self.inserted.saturating_add(self.ttl_ms() as i64)
    }

    pub(super) fn age_ms(&self, now: i64) -> u64 {
        now.saturating_sub(self.inserted).max(0) as u64
    }

    /// Remaining milliseconds in the current window. Fresh hits never read stale_until.
    pub(super) fn state(&self, now: i64, grace: u32) -> EntryState {
        let age = self.age_ms(now);
        if age < self.ttl_ms() {
            return EntryState::Fresh(self.ttl_ms() - age);
        }
        if grace == 0 || !self.stale_eligible() {
            return EntryState::Expired;
        }
        let deadline = self
            .fresh_until()
            .saturating_add(i64::from(grace) * MS_PER_SEC)
            .max(self.stale_until.load(Ordering::Acquire));
        if deadline > now {
            EntryState::Stale(deadline.saturating_sub(now) as u64)
        } else {
            EntryState::Expired
        }
    }
}

impl DnsCache {
    pub(super) fn refresh_policy(&self, rule_id: u16) -> RefreshPolicy {
        if rule_id == u16::MAX {
            return RefreshPolicy::default();
        }
        self.refresh
            .get(usize::from(rule_id))
            .copied()
            .unwrap_or_default()
    }
}
