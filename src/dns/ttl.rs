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

pub fn answer_ips(packet: &[u8], question_end: usize) -> SmallVec<[IpAddr; 4]> {
    let mut ips = SmallVec::new();
    if packet.len() < 12 || question_end > packet.len() {
        return ips;
    }

    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = question_end;

    for _ in 0..an {
        let Some((rr_type, _class, _ttl, rdata, rr_end)) = parse_rr(packet, pos) else {
            return ips;
        };
        match (rr_type, rr_end - rdata) {
            (1, 4) => ips.push(IpAddr::V4(Ipv4Addr::new(
                packet[rdata],
                packet[rdata + 1],
                packet[rdata + 2],
                packet[rdata + 3],
            ))),
            (28, 16) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&packet[rdata..rr_end]);
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            _ => {}
        }
        pos = rr_end;
    }

    ips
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
    let mut ips = SmallVec::new();
    if packet.len() < 12 || question_end > packet.len() {
        return ips;
    }

    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let ns = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let ar = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    let mut pos = question_end;

    for _ in 0..an {
        let Some((rr_type, _class, _ttl, rdata, rr_end)) = parse_rr(packet, pos) else {
            return ips;
        };
        match rr_type {
            1 | 28 => push_a_aaaa_ip(packet, rr_type, rdata, rr_end, &mut ips),
            64 | 65 => extend_svcb_hints(packet, rdata, rr_end, &mut ips),
            _ => {}
        }
        pos = rr_end;
    }

    if include_additional {
        for _ in 0..ns {
            let Some((_, _, _, _, rr_end)) = parse_rr(packet, pos) else {
                return ips;
            };
            pos = rr_end;
        }
        for _ in 0..ar {
            let Some((rr_type, _class, _ttl, rdata, rr_end)) = parse_rr(packet, pos) else {
                break;
            };
            if matches!(rr_type, 1 | 28) {
                push_a_aaaa_ip(packet, rr_type, rdata, rr_end, &mut ips);
            }
            pos = rr_end;
        }
    }
    ips
}

fn push_a_aaaa_ip(
    packet: &[u8],
    rr_type: u16,
    rdata: usize,
    rr_end: usize,
    ips: &mut SmallVec<[IpAddr; 4]>,
) {
    match (rr_type, rr_end - rdata) {
        (1, 4) => ips.push(IpAddr::V4(Ipv4Addr::new(
            packet[rdata],
            packet[rdata + 1],
            packet[rdata + 2],
            packet[rdata + 3],
        ))),
        (28, 16) => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[rdata..rr_end]);
            ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        _ => {}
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
    let mut types = SmallVec::new();
    if packet.len() < 12 || question_end > packet.len() {
        return types;
    }
    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = question_end;
    for _ in 0..an {
        let Some((rr_type, _, _, _, rr_end)) = parse_rr(packet, pos) else {
            return types;
        };
        if !types.contains(&rr_type) {
            types.push(rr_type);
        }
        pos = rr_end;
    }
    types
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
    if !is_good_reply(packet) {
        return None;
    }

    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let ns = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let ar = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    let (offset_ttl_pairs, an_offsets, soa_ttl) =
        ttl_offsets_and_soa(packet, question_end, an, ns, ar)?;

    // Apply per-RR min/max clamping.
    let clamp = |raw: u32| -> u32 {
        let v = raw.max(min_ttl);
        if max_ttl > 0 {
            v.min(max_ttl)
        } else {
            v
        }
    };

    if an == 0 {
        // NODATA / NXDOMAIN: RFC 2308 §5 mandates min(SOA_TTL, SOA_MINIMUM), capped at 10800 s.
        let soa = soa_ttl.unwrap_or(nodata_ttl).min(10800);
        let effective = clamp(soa);
        // All RRs in the authority/additional sections share the SOA-derived TTL.
        let offsets = offset_ttl_pairs
            .iter()
            .map(|&(off, _)| (off, effective))
            .collect();
        Some((effective, offsets))
    } else {
        // Positive response: clamp each RR independently.
        let offsets: TtlOffsets = offset_ttl_pairs
            .iter()
            .map(|&(off, raw)| (off, clamp(raw)))
            .collect();
        // Entry lifetime is driven by the minimum of the answer-section TTLs.
        let entry_ttl = offsets[..an_offsets]
            .iter()
            .map(|&(_, t)| t)
            .min()
            .unwrap_or(nodata_ttl);
        Some((entry_ttl, offsets))
    }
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

/// Single pass over all RR sections.
/// Returns `None` if any RR is malformed or truncated (so callers reject the whole response).
/// On success returns:
/// - `offset_ttl_pairs`: `(ttl_byte_offset, raw_rr_ttl)` for all non-OPT records (all sections).
/// - `an_offsets`: how many of those pairs belong to the answer section.
/// - `soa_ttl`: when the authority section has a SOA, `min(SOA_TTL, SOA_MINIMUM)` per RFC 2308.
fn ttl_offsets_and_soa(
    packet: &[u8],
    question_end: usize,
    an: usize,
    ns: usize,
    ar: usize,
) -> Option<(TtlOffsets, usize, Option<u32>)> {
    let total = an + ns + ar;
    let mut offsets: TtlOffsets = SmallVec::new();
    let mut an_offsets = 0usize;
    let mut soa_ttl: Option<u32> = None;

    if packet.len() < 12 || question_end > packet.len() {
        return None;
    }

    let mut pos = question_end;

    for i in 0..total {
        let fixed = super::skip_name(packet, pos)?;
        if fixed + 10 > packet.len() {
            return None;
        }
        let rr_type = u16::from_be_bytes([packet[fixed], packet[fixed + 1]]);
        let rr_ttl = u32::from_be_bytes([
            packet[fixed + 4],
            packet[fixed + 5],
            packet[fixed + 6],
            packet[fixed + 7],
        ]);
        let rdlen = u16::from_be_bytes([packet[fixed + 8], packet[fixed + 9]]) as usize;
        let rdata = fixed + 10;
        let rdata_end = rdata + rdlen;
        if rdata_end > packet.len() {
            return None;
        }

        // OPT (type 41): its TTL field encodes EDNS version + extended RCODE, not a real TTL.
        if rr_type != 41 {
            offsets.push(((fixed + 4) as u32, rr_ttl));
            if i < an {
                an_offsets += 1;
            }
        }

        // SOA in the authority section: extract min(rr_ttl, MINIMUM) for RFC 2308 NODATA/NXDOMAIN.
        if rr_type == 6 && soa_ttl.is_none() && i >= an && i < an + ns {
            if let Some(minimum) = extract_soa_minimum(packet, rdata, rdata_end) {
                soa_ttl = Some(rr_ttl.min(minimum));
            }
        }

        pos = rdata_end;
    }

    Some((offsets, an_offsets, soa_ttl))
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
