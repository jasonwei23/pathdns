use smallvec::SmallVec;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// `(byte_offset_of_ttl_field, original_clamped_ttl)` pairs collected from all RR sections.
/// Offsets fit in u32 since DNS packets are at most 65 535 bytes; halves the per-pair size
/// vs `(usize, u32)` on 64-bit targets (8 bytes instead of 16).
pub type TtlOffsets = SmallVec<[(u32, u32); 8]>;

pub fn rcode(packet: &[u8]) -> u8 {
    if packet.len() < 4 {
        0
    } else {
        packet[3] & 0x0f
    }
}

fn is_good_reply(packet: &[u8]) -> bool {
    if !super::is_reply(packet) || packet.len() < 12 {
        return false;
    }
    let rc = rcode(packet);
    rc == 0 || rc == 3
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
    pub fn all() -> Self {
        Self {
            ttl: true,
            rr_types: true,
            addresses: true,
            hints: true,
            additional: true,
        }
    }

    pub fn with_ttl(mut self, ttl: bool) -> Self {
        self.ttl = ttl;
        self
    }

    fn needs_rr_walk(self) -> bool {
        self.ttl || self.rr_types || self.addresses || self.hints || self.additional
    }
}

/// Parsed response data shared by response filters, answer-ip/add-ip
/// extraction, OPT sanitization and cache TTL computation. Parsing the packet
/// once avoids walking the same resource records up to four times per query.
#[derive(Debug)]
pub struct ParsedResponse {
    rcode: u8,
    qclass: Option<u16>,
    answer_count: usize,
    answer_types: SmallVec<[u16; 4]>,
    // Answer addresses, then SVCB hints, then optional Additional addresses.
    ips: SmallVec<[IpAddr; 4]>,
    answer_end: usize,
    hints_end: usize,
    ttl_offsets: TtlOffsets,
    answer_ttl_count: usize,
    soa_ttl: Option<u32>,
    rr_walk_ok: bool,
    good_reply: bool,
    opt_rdata: Option<(usize, usize)>,
}

impl ParsedResponse {
    pub fn parse(packet: &[u8], question_end: usize) -> Self {
        Self::parse_with_needs(packet, question_end, ResponseNeeds::all())
    }

    pub fn parse_with_needs(packet: &[u8], question_end: usize, needs: ResponseNeeds) -> Self {
        let qclass = (question_end >= 2 && question_end <= packet.len())
            .then(|| u16::from_be_bytes([packet[question_end - 2], packet[question_end - 1]]));
        let mut parsed = Self {
            rcode: rcode(packet),
            qclass,
            answer_count: 0,
            answer_types: SmallVec::new(),
            ips: SmallVec::new(),
            answer_end: 0,
            hints_end: 0,
            ttl_offsets: SmallVec::new(),
            answer_ttl_count: 0,
            soa_ttl: None,
            rr_walk_ok: true,
            good_reply: is_good_reply(packet),
            opt_rdata: None,
        };
        if packet.len() < 12 || question_end > packet.len() {
            parsed.rr_walk_ok = false;
            return parsed;
        }
        parsed.rcode = packet[3] & 0x0f;
        if !needs.needs_rr_walk() {
            return parsed;
        }
        parsed.answer_count = u16::from_be_bytes([packet[6], packet[7]]) as usize;
        let ns = u16::from_be_bytes([packet[8], packet[9]]) as usize;
        let ar = u16::from_be_bytes([packet[10], packet[11]]) as usize;
        let mut pos = question_end;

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
                        parsed.ips.push(ip);
                    }
                }
                64 | 65 if needs.hints => extend_svcb_hints(packet, rdata, rr_end, &mut hints),
                _ => {}
            }
            if needs.ttl && rr_type != 41 {
                parsed.ttl_offsets.push((rdata as u32 - 6, rr_ttl));
                parsed.answer_ttl_count += 1;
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
                    if let Some(minimum) = extract_soa_minimum(packet, rdata, rr_end) {
                        parsed.soa_ttl = Some(rr_ttl.min(minimum));
                    }
                }
                pos = rr_end;
            }

            for _ in 0..ar {
                let Some((rr_type, _class, rr_ttl, rdata, rr_end)) = parse_rr(packet, pos) else {
                    parsed.rr_walk_ok = false;
                    return parsed;
                };
                match rr_type {
                    1 | 28 if needs.additional => {
                        if let Some(ip) = parse_a_aaaa_ip(packet, rr_type, rdata, rr_end) {
                            parsed.ips.push(ip);
                        }
                    }
                    41 if needs.ttl && parsed.opt_rdata.is_none() => {
                        parsed.opt_rdata = Some((rdata, rr_end));
                    }
                    _ => {}
                }
                if needs.ttl && rr_type != 41 {
                    parsed.ttl_offsets.push((rdata as u32 - 6, rr_ttl));
                }
                pos = rr_end;
            }
        }
        parsed
    }

    pub fn rcode(&self) -> u8 {
        self.rcode
    }

    pub fn question_qclass(&self) -> Option<u16> {
        self.qclass
    }

    pub fn answer_rr_types(&self) -> &[u16] {
        &self.answer_types
    }

    pub fn answer_ips(&self) -> &[IpAddr] {
        &self.ips[..self.answer_end]
    }

    /// IPs used by `answer-ip` tests: Answer A/AAAA plus HTTPS/SVCB hints,
    /// optionally including Additional-section A/AAAA records.
    pub fn answer_ips_for_ip_test(&self, include_additional: bool) -> SmallVec<[IpAddr; 4]> {
        SmallVec::from_slice(self.ip_test_slice(include_additional))
    }

    pub(crate) fn ip_test_slice(&self, include_additional: bool) -> &[IpAddr] {
        if include_additional {
            &self.ips
        } else {
            &self.ips[..self.hints_end]
        }
    }

    /// Strip per-connection options from the OPT RR's RDATA while keeping its
    /// fixed header, using the OPT location found during parsing.
    pub fn strip_opt_rdata(&self, packet: &[u8]) -> Option<Vec<u8>> {
        self.strip_opt_with_spare(packet, 0)
    }

    // The cache appends the non-shared query bytes to this same allocation.
    pub(crate) fn strip_opt_with_spare(&self, packet: &[u8], spare: usize) -> Option<Vec<u8>> {
        let (start, end) = self.opt_rdata?;
        super::ecs::strip_opt_rdata_at(packet, start, end, spare)
    }

    /// Compute effective cache TTL and per-RR TTL offsets from the parsed RR
    /// walk. `opt_stripped` adjusts offsets when the cache copy removed OPT
    /// RDATA bytes.
    pub fn effective_ttl_and_offsets(
        &self,
        nodata_ttl: u32,
        min_ttl: u32,
        max_ttl: u32,
        opt_stripped: bool,
    ) -> Option<(u32, TtlOffsets)> {
        if !self.good_reply || !self.rr_walk_ok {
            return None;
        }
        let strip_shift = if opt_stripped {
            self.opt_rdata
                .filter(|&(start, end)| end > start)
                .map(|(start, end)| (end, end - start))
        } else {
            None
        };
        let adjust_offset = |offset: u32| -> u32 {
            match strip_shift {
                Some((at, len)) if offset as usize >= at => offset - len as u32,
                _ => offset,
            }
        };
        let clamp = |raw: u32| -> u32 {
            let v = raw.max(min_ttl);
            if max_ttl > 0 {
                v.min(max_ttl)
            } else {
                v
            }
        };

        if self.answer_count == 0 {
            let soa = self.soa_ttl.unwrap_or(nodata_ttl).min(10800);
            let effective = clamp(soa);
            let offsets = self
                .ttl_offsets
                .iter()
                .map(|&(offset, _)| (adjust_offset(offset), effective))
                .collect();
            Some((effective, offsets))
        } else {
            let offsets: TtlOffsets = self
                .ttl_offsets
                .iter()
                .map(|&(offset, raw)| (adjust_offset(offset), clamp(raw)))
                .collect();
            let entry_ttl = offsets[..self.answer_ttl_count]
                .iter()
                .map(|&(_, ttl)| ttl)
                .min()
                .unwrap_or(nodata_ttl);
            Some((entry_ttl, offsets))
        }
    }
}

pub fn answer_ips(packet: &[u8], question_end: usize) -> SmallVec<[IpAddr; 4]> {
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

/// IPs used by `answer-ip` tests.
///
/// In addition to Answer-section A/AAAA records, this follows HTTPS/SVCB
/// `ipv4hint`/`ipv6hint` SvcParams (the hints are alternative endpoints for
/// the same service). Additional-section A/AAAA records are included only when
/// `include_additional` is set: for A/AAAA queries that section often holds
/// unrelated glue, so callers opt in per `answer-ip` matcher.
pub fn answer_ips_for_ip_test(
    packet: &[u8],
    question_end: usize,
    include_additional: bool,
) -> SmallVec<[IpAddr; 4]> {
    ParsedResponse::parse(packet, question_end).answer_ips_for_ip_test(include_additional)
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
fn extend_svcb_hints(packet: &[u8], rdata: usize, rr_end: usize, ips: &mut SmallVec<[IpAddr; 4]>) {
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
                for chunk in packet[pos..end].chunks_exact(4) {
                    ips.push(IpAddr::V4(Ipv4Addr::new(
                        chunk[0], chunk[1], chunk[2], chunk[3],
                    )));
                }
            }
            // ipv6hint: sequence of 16-byte addresses.
            6 if len.is_multiple_of(16) => {
                for chunk in packet[pos..end].chunks_exact(16) {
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
    let rdlen = u16::from_be_bytes([packet[name_end + 8], packet[name_end + 9]]) as usize;
    let rdata_start = name_end + 10;
    let rr_end = rdata_start + rdlen;
    if rr_end > packet.len() {
        return None;
    }
    Some((rr_type, class, ttl, rdata_start, rr_end))
}

/// Distinct RR types present in the answer section, for `response-type` rule filters.
pub fn answer_rr_types(packet: &[u8], question_end: usize) -> SmallVec<[u16; 4]> {
    ParsedResponse::parse(packet, question_end)
        .answer_rr_types()
        .iter()
        .copied()
        .collect()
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

/// Compute the effective cache TTL and per-RR TTL offsets for a DNS response.
///
/// Returns `(entry_ttl, offset_ttl_pairs)` where:
/// - `entry_ttl`: minimum clamped TTL across answer-section RRs (or the SOA-derived value for
///   NODATA/NXDOMAIN); governs when the cache entry expires.
/// - `offset_ttl_pairs`: `(byte_offset_of_ttl_field, clamped_rr_ttl)` for every non-OPT RR in
///   all sections.  At serve time each RR is patched to `clamped_rr_ttl - elapsed` so that
///   clients receive an accurate countdown rather than the uniform minimum.
///
/// `min_ttl`/`max_ttl` are applied per-RR; `nodata_ttl` is the fallback when no SOA is present.
/// Negative (NXDOMAIN/NODATA) TTLs are additionally capped at 10800 s per RFC 2308 §5.
pub fn effective_ttl_and_offsets(
    packet: &[u8],
    question_end: usize,
    nodata_ttl: u32,
    min_ttl: u32,
    max_ttl: u32,
) -> Option<(u32, TtlOffsets)> {
    ParsedResponse::parse(packet, question_end)
        .effective_ttl_and_offsets(nodata_ttl, min_ttl, max_ttl, false)
}

/// Patch each RR's TTL field to `original_clamped_ttl − elapsed_secs` (per-RR countdown).
/// Used for fresh cache entries so clients see an accurate remaining-lifetime for every RR.
pub fn patch_ttls_at(packet: &mut [u8], offsets: &[(u32, u32)], elapsed: u32) {
    for &(offset, original_ttl) in offsets {
        let remaining = original_ttl.saturating_sub(elapsed);
        let offset = offset as usize;
        if offset + 4 <= packet.len() {
            packet[offset..offset + 4].copy_from_slice(&remaining.to_be_bytes());
        }
    }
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
