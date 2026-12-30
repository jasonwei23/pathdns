//! Ordered filters for DNS responses and upstream errors.
//!
//! A rule's `filter` is an ordered list of [`Filter`] entries; the first
//! entry whose criteria all match decides the response (same first-match
//! convention as the `rules` table itself). Criteria within one entry are ANDed;
//! response predicates and upstream errors are mutually exclusive.
//!
//! Match dimensions:
//! - `answer-ip` — one or more nftset names (`family@table@set`), each
//!   optionally prefixed with `!` to exclude; matches if any resolved answer IP
//!   is in an include set (or there are no include sets) and none is in an
//!   exclude set.
//! - `response-type` — matches if any RR in the answer section has one of these types.
//! - `response-rcode` — matches the response RCODE.
//! - `response-qclass` — matches the response QCLASS.
//!
//! Accept and drop terminate evaluation. Add-ip accepts after requesting a set
//! update for one address family. Forward uses the target directly, while retry
//! continues at the next filter with the new response. The filter index only
//! advances, so retry chains are bounded.

use smallvec::SmallVec;

#[derive(Debug, Clone, Copy)]
pub(crate) enum FilterAction {
    Accept,
    AddIp(usize),
    Drop,
    /// Index into `CompiledConfig::servers` of the forward target, resolved at startup.
    Forward(usize),
    /// Like `Forward`, but continue at the next filter entry with the new
    /// response (bounded by the filter list's length).
    Retry(usize),
}

#[derive(Debug, Clone)]
pub(crate) struct Filter {
    pub(crate) needs: crate::dns::ResponseNeeds,
    pub(crate) upstream_error: bool,
    /// Nftset name(s), with optional `!` exclusion; empty = unconstrained.
    /// See `crate::config::AnswerIpMatcher`.
    pub(crate) answer_ip: crate::config::AnswerIpMatcher,
    /// Empty = unconstrained. Matches if any RR in the answer section has one of these types.
    pub(crate) response_type: SmallVec<u16, 4>,
    /// Bitmask of allowed 4-bit header RCODEs (`0` = unconstrained).
    pub(crate) response_rcode: u16,
    /// Empty = unconstrained.
    pub(crate) response_qclass: SmallVec<u16, 2>,
    pub(crate) action: FilterAction,
}

impl Filter {
    pub(crate) fn matches_header(&self, rcode: u16, qclass: Option<u16>) -> bool {
        !self.upstream_error
            && (self.response_rcode == 0
                || (rcode < 16 && self.response_rcode & (1u16 << rcode) != 0))
            && (self.response_qclass.is_empty()
                || self.response_qclass.contains(&qclass.unwrap_or(0)))
    }

    fn matches_type(&self, resp: &crate::dns::ParsedResponse) -> bool {
        self.response_type.is_empty()
            || resp
                .answer_rr_types()
                .iter()
                .any(|t| self.response_type.contains(t))
    }

    /// Only inspect records once header criteria pass. Share the parse until a retry.
    pub(crate) fn matches_records(
        &self,
        packet: &[u8],
        end: usize,
        parsed: &mut Option<crate::dns::ParsedResponse>,
        meta: crate::dns::ResponseMeta,
    ) -> bool {
        use crate::dns;
        if self.response_type.is_empty() && self.answer_ip.is_empty() {
            return true;
        }
        self.matches_type(parsed.get_or_insert_with(|| {
            dns::ParsedResponse::parse_checked(packet, end, self.needs, Some(meta))
        }))
    }
}

/// Evaluate a candidate without consuming retry rules or executing actions.
pub(crate) struct Chain<'a> {
    pub filters: &'a [Filter],
    pub ipset: Option<&'a crate::ipset::IpSetManager>,
}

#[derive(Default)]
pub(crate) struct Decision {
    pub index: Option<usize>,
    pub parsed: Option<crate::dns::ParsedResponse>,
}

impl Chain<'_> {
    pub async fn evaluate(
        &self,
        resp: &[u8],
        end: usize,
        meta: crate::dns::ResponseMeta,
    ) -> anyhow::Result<Decision> {
        use crate::dns;
        let mut decision = Decision::default();
        let qclass = dns::question_qclass(resp, end);
        for (i, filter) in self.filters.iter().enumerate() {
            if !filter.matches_header(meta.rcode, qclass)
                || !filter.matches_records(resp, end, &mut decision.parsed, meta)
            {
                continue;
            }
            if let Some(records) = decision.parsed.as_ref() {
                let matcher = &filter.answer_ip;
                if !matcher.is_empty() {
                    let Some(ipset) = self.ipset else {
                        continue;
                    };
                    let ips = records.ip_test_slice(matcher.include_additional);
                    let mut progress = Default::default();
                    let matched = match ipset.try_matches_answer_ip(matcher, ips, &mut progress) {
                        Some(matched) => matched,
                        None => ipset.queue_answer_ip(matcher, ips, progress).await?,
                    };
                    if !matched {
                        continue;
                    }
                }
            }

            decision.index = Some(i);
            break;
        }
        Ok(decision)
    }
}
