//! Post-response rule filters (`rule.filter`): inspect the resolved response, then
//! decide how to answer — RouteDNS-style router/response-blocklist semantics.
//!
//! A rule's `filter` is an ordered list of [`ResponseFilter`] entries; the first
//! entry whose criteria all match decides the response (same first-match
//! convention as the `rules` table itself). Criteria within one entry are ANDed;
//! an entry with no criteria at all is rejected at config parse time. Every
//! entry requires the resolved response, so a rule with any `filter` entries
//! always queries upstream first.
//!
//! Match dimensions:
//! - `answer-ip` — one or more nftset names (`family@table@set`), each
//!   optionally prefixed with `!` to exclude; matches if any resolved answer IP
//!   is in an include set (or there are no include sets) and none is in an
//!   exclude set. The same nftset-reference mechanism as `route.final`'s
//!   `answer-ip` field.
//! - `response-type` — matches if any RR in the answer section has one of these types.
//! - `response-rcode` — matches the response RCODE.
//! - `response-qclass` — matches the response QCLASS.
//!
//! Actions ([`FilterAction`]):
//! - `accept` — return the response as-is. The only action `add-ip` is valid
//!   with (see below) — a `drop`/`forward` entry has no response of its own to
//!   pull IPs from.
//! - `drop` — send no reply at all.
//! - `forward` — answer using a named `route.servers` entry's upstream
//!   directly, bypassing rule-level routing/filters entirely (still
//!   cached/logged under the *matched* rule's own identity — see
//!   `crate::resolver::resolve_with_filters`). An empty/NOERROR reply is just
//!   `forward` to a `RCODE://NOERROR` [fixed-answer server](../README.md);
//!   there is no dedicated action for it.
//! - `retry` — query a named `route.servers` entry like `forward`, but then
//!   continue evaluating the remaining filter entries (strictly after the one
//!   that matched) against the new response. Because the index only moves
//!   forward, a filter list defines a bounded retry chain and cannot loop. If
//!   no later entry matches, the last response is used.
//!
//! `add-ip` populates an ipset/nftset with resolved IPs when an `accept` entry
//! matches — see `crate::ipset`. Since `response-type: A`/`AAAA` already forces
//! the answer section to carry only that record type (a query has exactly one
//! QTYPE), an `add-ip` entry is required to pin `response-type` to exactly one
//! of `A`/`AAAA`, so `add-ip: "myset"` unambiguously targets one address family.

use std::collections::HashSet;

#[derive(Debug, Clone, Copy)]
pub enum FilterAction {
    /// Return the response as-is (see `ResponseFilter::add_ip` for the
    /// optional ipset/nftset side effect this can carry).
    Accept,
    Drop,
    /// Index into `HotState::servers` of the forward target, resolved at startup.
    Forward(usize),
    /// Like `Forward`, but continue at the next filter entry with the new
    /// response (bounded by the filter list's length).
    Retry(usize),
}

#[derive(Debug, Clone)]
pub struct ResponseFilter {
    pub add_ip: bool,
    /// Nftset name(s), with optional `!` exclusion; empty = unconstrained.
    /// See `crate::config::AnswerIpMatcher`.
    pub answer_ip: crate::config::AnswerIpMatcher,
    /// Empty = unconstrained. Matches if any RR in the answer section has one of these types.
    pub response_type: HashSet<u16>,
    /// Empty = unconstrained.
    pub response_rcode: HashSet<u8>,
    /// Empty = unconstrained.
    pub response_qclass: HashSet<u16>,
    pub action: FilterAction,
}

impl ResponseFilter {
    /// Match every criterion except `answer-ip` using the resolved response.
    /// The caller evaluates `answer-ip` through the nftset checker (which is
    /// blocking netlink I/O, so the async resolver awaits it separately).
    pub fn matches_without_answer_ip(&self, resp: &[u8], question_end: usize) -> bool {
        if !self.response_type.is_empty() {
            let types = crate::dns::answer_rr_types(resp, question_end);
            if !types.iter().any(|t| self.response_type.contains(t)) {
                return false;
            }
        }
        if !self.response_rcode.is_empty()
            && !self.response_rcode.contains(&crate::dns::rcode(resp))
        {
            return false;
        }
        if !self.response_qclass.is_empty() {
            let qc = crate::dns::question_qclass(resp, question_end).unwrap_or(0);
            if !self.response_qclass.contains(&qc) {
                return false;
            }
        }
        true
    }
}

/// First filter (in list order, plus its index) whose criteria match the resolved
/// response. The index lets the caller look up this entry's `add-ip` target (if
/// any) in `IpSetManager`, keyed by `(rule_idx, filter_idx)`.
pub fn first_match<'a>(
    filters: &'a [ResponseFilter],
    resp: &[u8],
    question_end: usize,
    mut answer_ip_ok: impl FnMut(&crate::config::AnswerIpMatcher) -> bool,
) -> Option<(usize, &'a ResponseFilter)> {
    for (idx, filter) in filters.iter().enumerate() {
        if !filter.answer_ip.is_empty() && !answer_ip_ok(&filter.answer_ip) {
            continue;
        }
        if filter.matches_without_answer_ip(resp, question_end) {
            return Some((idx, filter));
        }
    }
    None
}
