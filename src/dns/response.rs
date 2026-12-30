//! Parse response records once for filtering, address extraction and cache policy.

use smallvec::SmallVec;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// `(byte_offset_of_ttl_field, original_clamped_ttl)` pairs collected from all RR sections.
/// Offsets fit in u32 since DNS packets are at most 65 535 bytes; halves the per-pair size
/// vs `(usize, u32)` on 64-bit targets (8 bytes instead of 16).
pub type TtlOffsets = SmallVec<(u32, u32), 8>;

pub(crate) fn header_rcode(packet: &[u8]) -> u8 {
    if packet.len() < 4 {
        0
    } else {
        packet[3] & 0x0f
    }
}

/// Combine the header nibble with the upper eight bits carried by OPT.
/// Cache admission checks the same bits during its existing record walk.
pub fn rcode(packet: &[u8]) -> u16 {
    let low = u16::from(header_rcode(packet));
    if packet.len() < 12 || packet[10..12] == [0, 0] {
        return low;
    }
    let Some(mut pos) = super::question_end(packet) else {
        return low;
    };
    let count = |i| usize::from(u16::from_be_bytes([packet[i], packet[i + 1]]));
    let before = count(6) + count(8);
    for i in 0..before + count(10) {
        let Some((ty, _, ttl, _, end)) = parse_rr(packet, pos) else {
            break;
        };
        if i >= before && ty == 41 {
            return low | (((ttl >> 24) as u16) << 4);
        }
        pos = end;
    }
    low
}

/// Per-rule response parsing requirements, computed once when the rule is
/// compiled so ordinary rules with no filters/cache skip RR walking entirely.
#[derive(Debug, Clone, Copy, Default)]
pub struct ResponseNeeds {
    pub ttl: bool,
    pub rr_types: bool,
    pub addresses: bool,
    pub hints: bool,
    pub additional: bool,
}

impl ResponseNeeds {
    pub fn with_ttl(mut self, ttl: bool) -> Self {
        self.ttl = ttl;
        self
    }

    fn needs_rr_walk(self) -> bool {
        self.ttl || self.rr_types || self.addresses || self.hints || self.additional
    }
}

/// Parsed response data shared by response filters, answer-ip/add-ip
/// extraction and cache TTL computation. Parsing the packet once avoids
/// walking the same resource records up to four times per query.
#[derive(Debug)]
pub struct ParsedResponse {
    answer_count: usize,
    has_requested_type: bool,
    answer_types: SmallVec<u16, 4>,
    // Answer addresses, then SVCB hints, then optional Additional addresses.
    ips: SmallVec<IpAddr, 4>,
    answer_end: usize,
    hints_end: usize,
    ttl_offsets: TtlOffsets,
    answer_min: u32,
    pub(crate) answer_ttl_count: usize,
    address_families: u8,
    soa_ttl: Option<u32>,
    rr_walk_ok: bool,
    good_reply: bool,
    private_options: bool,
    rcode: u16,
}

impl ParsedResponse {
    pub fn parse_with_needs(packet: &[u8], question_end: usize, needs: ResponseNeeds) -> Self {
        Self::parse_checked(packet, question_end, needs, None)
    }

    pub(crate) fn parse_checked(
        packet: &[u8],
        question_end: usize,
        needs: ResponseNeeds,
        meta: Option<super::ResponseMeta>,
    ) -> Self {
        let mut parsed = Self {
            has_requested_type: false,
            answer_count: 0,
            answer_types: SmallVec::new(),
            ips: SmallVec::new(),
            answer_end: 0,
            hints_end: 0,
            ttl_offsets: SmallVec::new(),
            answer_min: u32::MAX,
            answer_ttl_count: 0,
            address_families: 0,
            soa_ttl: None,
            rr_walk_ok: true,
            good_reply: super::is_reply(packet),
            private_options: meta.is_some_and(|m| m.private_options),
            rcode: meta.map_or_else(|| u16::from(header_rcode(packet)), |m| m.rcode),
        };
        if packet.len() < 12 || question_end > packet.len() {
            parsed.rr_walk_ok = false;
            return parsed;
        }
        if !needs.needs_rr_walk() {
            return parsed;
        }
        parsed.answer_count = u16::from_be_bytes([packet[6], packet[7]]) as usize;
        let ns = u16::from_be_bytes([packet[8], packet[9]]) as usize;
        let ar = u16::from_be_bytes([packet[10], packet[11]]) as usize;
        let sole_opt = meta.is_some_and(|m| m.sole_opt);
        // Never reserve from untrusted header counts alone. Bound the initial
        // spill by the wire length and let exceptional messages grow normally.
        let rr_hint = (parsed.answer_count + ns + ar - usize::from(sole_opt))
            .min((packet.len() - question_end) / 11)
            .min(64);
        if needs.ttl && rr_hint > 8 {
            parsed.ttl_offsets.reserve_exact(rr_hint);
        }
        let mut pos = question_end;

        let qtype = question_qtype(packet, question_end).unwrap_or(0);
        let mut hints = SmallVec::new();
        for _ in 0..parsed.answer_count {
            let Some((rr_type, _class, rr_ttl, rdata, rr_end)) = parse_rr(packet, pos) else {
                parsed.rr_walk_ok = false;
                break;
            };
            if needs.rr_types && !parsed.answer_types.contains(&rr_type) {
                parsed.answer_types.push(rr_type);
            }
            match rr_type {
                1 | 28 if needs.addresses => {
                    if let Some(ip) = parse_a_aaaa_ip(packet, rr_type, rdata, rr_end) {
                        parsed.push_ip(ip, rr_hint);
                    }
                }
                64 | 65 if needs.hints => extend_svcb_hints(packet, rdata, rr_end, &mut hints),
                _ => {}
            }
            parsed.has_requested_type |= rr_type == qtype;
            if needs.ttl && rr_type != 41 {
                parsed.ttl_offsets.push((rdata as u32 - 6, rr_ttl));
                parsed.answer_ttl_count += 1;
                parsed.answer_min = parsed.answer_min.min(rr_ttl);
                parsed.address_families |= match (rr_type, rr_end - rdata) {
                    (1, 4) => 1,
                    (28, 16) => 2,
                    _ => 0,
                };
            }
            pos = rr_end;
        }

        parsed.answer_end = parsed.ips.len();
        if !hints.is_empty() {
            if parsed.ips.is_empty() {
                parsed.ips = hints;
            } else {
                parsed.ips.extend(hints);
            }
        }
        parsed.hints_end = parsed.ips.len();
        if parsed.rr_walk_ok && (needs.ttl || needs.additional) {
            for _ in 0..ns {
                let Some((rr_type, _class, rr_ttl, rdata, rr_end)) = parse_rr(packet, pos) else {
                    parsed.rr_walk_ok = false;
                    return parsed;
                };
                if needs.ttl && rr_type != 41 {
                    parsed.ttl_offsets.push((rdata as u32 - 6, rr_ttl));
                }
                if needs.ttl && rr_type == 6 && parsed.soa_ttl.is_none() {
                    parsed.soa_ttl = extract_soa_minimum(packet, rdata, rr_end)
                        .map(|minimum| rr_ttl.min(minimum));
                    parsed.good_reply &= parsed.soa_ttl.is_some();
                }
                pos = rr_end;
            }

            // The upstream framing walk already proved this OPT is the
            // entire tail. It has no cache TTL or Additional addresses.
            let mut saw_opt = false;
            if sole_opt {
                pos = packet.len();
            }
            for _ in 0..ar - usize::from(sole_opt) {
                let Some((rr_type, _class, rr_ttl, rdata, rr_end)) = parse_rr(packet, pos) else {
                    parsed.rr_walk_ok = false;
                    return parsed;
                };
                if needs.ttl && rr_type == 41 {
                    if saw_opt || rr_ttl >> 16 != 0 || rdata != pos + 11 {
                        parsed.good_reply = false;
                    }
                    // Live replies already passed EDNS validation. Persistence
                    // and standalone callers still need the complete check.
                    if meta.is_none() && !saw_opt {
                        parsed.rcode |= ((rr_ttl >> 24) as u16) << 4;
                        match super::extract_opt_data(&packet[rdata..rr_end], true) {
                            Some((_, extra, _)) => parsed.private_options = extra,
                            None => parsed.good_reply = false,
                        }
                    }
                    saw_opt = true;
                }
                match rr_type {
                    1 | 28 if needs.additional => {
                        if let Some(ip) = parse_a_aaaa_ip(packet, rr_type, rdata, rr_end) {
                            parsed.push_ip(ip, rr_hint);
                        }
                    }
                    _ => {}
                }
                if needs.ttl && rr_type != 41 {
                    parsed.ttl_offsets.push((rdata as u32 - 6, rr_ttl));
                }
                pos = rr_end;
            }
        }
        // Empty answers with authority records but no SOA may be referrals.
        if parsed.answer_count == 0 && ns != 0 && parsed.soa_ttl.is_none() && parsed.rcode == 0 {
            parsed.good_reply = false;
        }
        if needs.ttl && pos != packet.len() {
            parsed.rr_walk_ok = false;
        }
        parsed
    }

    fn push_ip(&mut self, ip: IpAddr, hint: usize) {
        // Mixed CNAME/SVCB records may contain no addresses. Wait for an
        // actual fifth IP before reserving space for the remaining records.
        if self.ips.len() == 4 && hint > 4 {
            self.ips.reserve_exact(hint - 4);
        }
        self.ips.push(ip);
    }

    pub fn answer_rr_types(&self) -> &[u16] {
        &self.answer_types
    }

    pub fn take_answer_ips(&mut self) -> SmallVec<IpAddr, 4> {
        let mut ips = std::mem::take(&mut self.ips);
        self.hints_end = 0;
        ips.truncate(std::mem::take(&mut self.answer_end));
        ips
    }

    pub(crate) fn ip_test_slice(&self, include_additional: bool) -> &[IpAddr] {
        if include_additional {
            &self.ips
        } else {
            &self.ips[..self.hints_end]
        }
    }

    pub(crate) fn positive(&self, qtype: u16) -> bool {
        self.rcode == 0 && self.answer_count != 0 && (qtype == 255 || self.has_requested_type)
    }

    pub(crate) fn allows_stale(&self, qtype: u16) -> bool {
        self.rcode == 0
            && match qtype {
                1 => self.address_families & 1 != 0,
                28 => self.address_families & 2 != 0,
                5 | 64 | 65 => self.positive(qtype),
                _ => false,
            }
    }

    pub(crate) fn is_valid_servfail(&self, packet: &[u8]) -> bool {
        self.rcode == 2 && self.good_reply && self.rr_walk_ok && !super::is_truncated(packet)
    }

    fn valid_result(&self) -> bool {
        self.good_reply && self.rr_walk_ok && matches!(self.rcode, 0 | 3)
    }

    /// The saved packet already contains clamped TTLs, including negative answers.
    pub(crate) fn stored_offsets(&self) -> Option<&[(u32, u32)]> {
        (self.valid_result() && !self.private_options).then_some(&self.ttl_offsets)
    }

    /// Compute effective cache TTL and per-RR TTL offsets from the parsed RR
    /// walk. The cached packet is kept intact, so offsets need no adjustment.
    ///
    /// RFC 2308 negative caching applies to NXDOMAIN and NODATA, including
    /// responses whose Answer section contains only a CNAME/DNAME chain. A
    /// non-empty Answer section is therefore not sufficient to classify a
    /// response as positive: a NOERROR response needs an RR of the requested
    /// type to be positive.
    pub(crate) fn effective_ttl_and_offsets(
        &self,
        qtype: u16,
        nodata_ttl: u32,
        min_ttl: u32,
        max_ttl: u32,
    ) -> Option<(u32, impl ExactSizeIterator<Item = (u32, u32)> + '_)> {
        if !self.valid_result() {
            return None;
        }
        let positive = self.positive(qtype);
        let clamp = move |raw: u32| {
            raw.max(min_ttl)
                .min(if max_ttl == 0 { u32::MAX } else { max_ttl })
        };
        let answer_min = (self.answer_ttl_count != 0).then_some(self.answer_min);
        let ttl = if self.private_options {
            // A valid negative with private options still invalidates the old answer.
            if self.rcode != 3 && (positive || (self.soa_ttl.is_none() && self.answer_count != 0)) {
                return None;
            }
            0
        } else if positive {
            answer_min.map_or(nodata_ttl, clamp)
        } else {
            let soa = self.soa_ttl.unwrap_or(nodata_ttl);
            clamp(soa.min(answer_min.unwrap_or(soa)).min(10800))
        };
        // Apply per-record limits directly while packing the cache wire image.
        let ceiling = if positive { u32::MAX } else { ttl };
        Some((
            ttl,
            self.ttl_offsets
                .iter()
                .map(move |&(offset, raw)| (offset, clamp(raw).min(ceiling))),
        ))
    }
}

pub fn answer_ips(packet: &[u8], question_end: usize) -> SmallVec<IpAddr, 4> {
    ParsedResponse::parse_with_needs(
        packet,
        question_end,
        ResponseNeeds {
            addresses: true,
            ..Default::default()
        },
    )
    .ips
}

// Preserve label boundaries when comparing compressed names, including binary labels.
fn bootstrap_name(packet: &[u8], mut pos: usize) -> anyhow::Result<Vec<u8>> {
    let mut name = Vec::new();
    let mut limit = packet.len();
    let mut jumps = 0;
    while pos < limit {
        let len = packet[pos] as usize;
        if len >= 192 && pos + 1 < limit && jumps < 32 {
            limit = pos;
            pos = ((len & 63) << 8) | packet[pos + 1] as usize;
            jumps += 1;
            continue;
        }
        anyhow::ensure!(
            len <= 63 && pos + len < limit && name.len() + len < 255,
            "invalid bootstrap label"
        );
        name.push(len as u8);
        if len == 0 {
            return Ok(name);
        }
        pos += 1;
        name.extend(packet[pos..pos + len].iter().map(u8::to_ascii_lowercase));
        pos += len;
    }
    anyhow::bail!("invalid bootstrap name")
}

pub(crate) fn bootstrap_ips(
    resp: &[u8],
    mut offset: usize,
    ty: u16,
) -> anyhow::Result<Vec<IpAddr>> {
    let question = bootstrap_name(resp, 12)?;
    let mut owner = &question;
    let mut aliases = std::collections::HashMap::new();
    let mut addresses = Vec::new();
    for _ in 0..u16::from_be_bytes([resp[6], resp[7]]) {
        let (rtype, class, _, start, end) =
            parse_rr(resp, offset).ok_or_else(|| anyhow::anyhow!("malformed bootstrap answer"))?;
        if class == 1 && rtype == 5 {
            anyhow::ensure!(
                super::skip_name(resp, start) == Some(end),
                "invalid bootstrap CNAME length"
            );
            let target = bootstrap_name(resp, start)?;
            let entry = aliases
                .entry(bootstrap_name(resp, offset)?)
                .or_insert_with(|| target.clone());
            anyhow::ensure!(*entry == target, "conflicting bootstrap aliases");
        } else if class == 1 && rtype == ty {
            if let Some(ip) = parse_a_aaaa_ip(resp, rtype, start, end) {
                addresses.push((bootstrap_name(resp, offset)?, ip));
            }
        }
        offset = end;
    }
    for _ in 0..16 {
        let Some(next) = aliases.get(owner) else {
            break;
        };
        owner = next;
    }
    anyhow::ensure!(
        !aliases.contains_key(owner),
        "cyclic or excessive bootstrap aliases"
    );
    let mut ips = Vec::new();
    for (name, ip) in addresses {
        if &name == owner && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    anyhow::ensure!(!ips.is_empty(), "bootstrap: no records of type {ty}");
    Ok(ips)
}

fn parse_a_aaaa_ip(packet: &[u8], rr_type: u16, rdata: usize, rr_end: usize) -> Option<IpAddr> {
    match (rr_type, rr_end - rdata) {
        (1, 4) => Some(IpAddr::V4(Ipv4Addr::new(
            packet[rdata],
            packet[rdata + 1],
            packet[rdata + 2],
            packet[rdata + 3],
        ))),
        (28, 16) => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[rdata..rr_end]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// Parse SVCB/HTTPS RDATA and append any `ipv4hint` / `ipv6hint` addresses.
/// Malformed records contribute nothing; the caller keeps whatever was already
/// collected from earlier records.
fn extend_svcb_hints(packet: &[u8], rdata: usize, rr_end: usize, ips: &mut SmallVec<IpAddr, 4>) {
    if rdata + 2 > rr_end {
        return;
    }
    // SvcPriority (2 bytes), then TargetName, then SvcParams.
    let Some(mut pos) = super::skip_name(packet, rdata + 2) else {
        return;
    };
    if pos > rr_end {
        return;
    }
    while pos + 4 <= rr_end {
        let key = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let len = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]) as usize;
        pos += 4;
        let Some(end) = pos.checked_add(len) else {
            return;
        };
        if end > rr_end {
            return;
        }
        match key {
            // ipv4hint: sequence of 4-byte addresses.
            4 if len.is_multiple_of(4) => {
                ips.reserve(len / 4);
                for chunk in packet[pos..end].as_chunks::<4>().0 {
                    ips.push(IpAddr::V4(Ipv4Addr::new(
                        chunk[0], chunk[1], chunk[2], chunk[3],
                    )));
                }
            }
            // ipv6hint: sequence of 16-byte addresses.
            6 if len.is_multiple_of(16) => {
                ips.reserve(len / 16);
                for chunk in packet[pos..end].as_chunks::<16>().0 {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(chunk);
                    ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
            }
            _ => {}
        }
        pos = end;
    }
}

/// Parse one resource record at `pos`, returning `(rr_type, class, ttl, rdata_start, rr_end)`.
/// Compression-aware via `skip_name`; returns `None` on any out-of-bounds read.
pub(super) fn parse_rr(packet: &[u8], pos: usize) -> Option<(u16, u16, u32, usize, usize)> {
    let name_end = super::skip_name(packet, pos)?;
    if name_end + 10 > packet.len() {
        return None;
    }
    let rr_type = u16::from_be_bytes([packet[name_end], packet[name_end + 1]]);
    let class = u16::from_be_bytes([packet[name_end + 2], packet[name_end + 3]]);
    let ttl = u32::from_be_bytes([
        packet[name_end + 4],
        packet[name_end + 5],
        packet[name_end + 6],
        packet[name_end + 7],
    ]);
    // RFC 2181 §8. OPT uses this word for extended RCODE, version and flags.
    let ttl = if rr_type != 41 && ttl > i32::MAX as u32 {
        0
    } else {
        ttl
    };
    let rdlen = u16::from_be_bytes([packet[name_end + 8], packet[name_end + 9]]) as usize;
    let rdata_start = name_end + 10;
    let rr_end = rdata_start + rdlen;
    if rr_end > packet.len()
        || (class == 1 && ((rr_type == 1 && rdlen != 4) || (rr_type == 28 && rdlen != 16)))
    {
        return None;
    }
    Some((rr_type, class, ttl, rdata_start, rr_end))
}

/// QCLASS of the question section, for `response-qclass` rule filters. Reads the
/// two bytes immediately preceding the question's end (same layout as QTYPE).
pub fn question_qclass(packet: &[u8], question_end: usize) -> Option<u16> {
    if question_end < 2 || question_end > packet.len() {
        return None;
    }
    Some(u16::from_be_bytes([
        packet[question_end - 2],
        packet[question_end - 1],
    ]))
}

/// QTYPE of the question section. The four bytes immediately before
/// `question_end` are QTYPE (2) followed by QCLASS (2).
pub fn question_qtype(packet: &[u8], question_end: usize) -> Option<u16> {
    if question_end < 4 || question_end > packet.len() {
        return None;
    }
    Some(u16::from_be_bytes([
        packet[question_end - 4],
        packet[question_end - 3],
    ]))
}

fn extract_soa_minimum(packet: &[u8], rdata: usize, rdata_end: usize) -> Option<u32> {
    let p = super::skip_name(packet, rdata)?; // past MNAME
    let p = super::skip_name(packet, p)?; // past RNAME
    if p + 20 > rdata_end {
        return None;
    }
    Some(u32::from_be_bytes([
        packet[p + 16],
        packet[p + 17],
        packet[p + 18],
        packet[p + 19],
    ]))
}
