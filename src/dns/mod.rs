//! DNS packet parsing, construction, and TTL patching.
//!
//! Responsibilities are split into focused submodules:
//! - [`query`]: query parsing, qname extraction, fast query info
//! - [`builder`]: response construction (empty, NXDOMAIN, A/AAAA/rewrite)
//! - [`ttl`]: TTL scanning / patching, SOA negative-TTL, answer IP extraction
//! - [`ecs`]: EDNS Client Subnet stripping and injection

mod builder;
mod ecs;
mod query;
mod response;

use crate::hasher::Fnv1a;
use bytes::{Bytes, BytesMut};

// Shared types.

#[derive(Debug, Clone, Copy)]
pub struct FastQueryInfo {
    pub id: u16,
    pub qtype: u16,
    pub question_end: usize,
    /// FNV-1a hash of this query's wire-format
    /// QNAME (lowercased), computed as a byproduct of
    /// `parse_query_fast`'s validation walk over the same bytes. Every
    /// query's cache-key derivation (fast path *and* slow path) resumes from
    /// this hash via `cache::cache_key_with_variant_from_qname_hash`, so the
    /// QNAME is scanned exactly once per query instead of once to validate
    /// and again to hash.
    pub(crate) qname_wire_hash: Fnv1a,
    /// Offset in the query's question section (i.e. into
    /// `packet[12..question_end]`) just past `qname_wire_hash`'s coverage —
    /// where QTYPE/QCLASS begins.
    pub(crate) qname_wire_hash_end: usize,
}

// Re-exports.

pub use builder::{
    a_reply, aaaa_reply, empty_reply, notimp_opcode_reply, notimp_reply, rcode_reply,
    servfail_reply, synthetic_query,
};
pub(crate) use ecs::{check_response_ecs, EcsValidationError, ResponseMeta};
pub use ecs::{inject_or_replace_ecs, strip_edns_ecs};
pub(crate) use query::{decode_question_name, qname_in};
pub use query::{get_id, is_reply, is_truncated, parse_query_fast, qname_from_question, set_id};
pub(crate) use response::header_rcode;
pub use response::{
    answer_ips, question_qclass, question_qtype, rcode, ParsedResponse, ResponseNeeds,
};

// ── Query variant ──────────────────────────────────────────────────────────

/// The EDNS properties of a DNS query that determine which cached response can
/// be used to answer it.
///
/// Two queries with identical QNAME/QTYPE/QCLASS **and** identical `QueryVariant`
/// may share a cache entry.  Properties that do not change response content —
/// client DNS ID, EDNS UDP payload size, EDNS PADDING — are excluded.
///
/// ECS source subnet is included so that `ecs=forward` clients from different
/// subnets receive subnet-specific responses rather than sharing a cache entry.
///
/// `has_extra_opts` is set when the query carries any option other than ECS or
/// PADDING.  Those options may carry response-affecting payloads (COOKIE
/// values, CHAIN queries, capability lists, and future/unknown options), so
/// they must bypass both the response cache and singleflight coalescing:
/// hashing only the option code is not enough to make two queries equivalent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QueryVariant {
    /// Client presented an EDNS OPT record.
    pub has_opt: bool,
    /// DNSSEC OK bit — the client wants DNSSEC RRs in the response.
    pub do_bit: bool,
    /// EDNS version declared by the client.
    pub edns_version: u8,
    /// RD (recursion desired) bit from the query flags.
    pub rd: bool,
    /// AD (authenticated data) bit from the query flags.
    pub ad: bool,
    /// CD (checking disabled) bit from the query flags.
    pub cd: bool,
    /// Normalised ECS source network from the client query, or `None` when no
    /// ECS option was present.
    pub ecs_src: Option<EcsSrc>,
    /// True when an EDNS option other than ECS or PADDING is present (or the
    /// EDNS option list is malformed).  Such queries are never cached or
    /// coalesced with another request.
    pub has_extra_opts: bool,
}

/// Normalised ECS source network extracted from a client query.
///
/// Only canonical encodings with zero padding bits are eligible for sharing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EcsSrc {
    /// EDNS address family (1 = IPv4, 2 = IPv6).
    pub family: u16,
    /// Network address as big-endian bytes (IPv4 uses the low 4 bytes: bytes 12–15).
    pub addr: [u8; 16],
    /// Source prefix length.
    pub prefix_len: u8,
}

impl QueryVariant {
    fn no_edns(rd: bool, ad: bool, cd: bool) -> Self {
        Self {
            has_opt: false,
            do_bit: false,
            edns_version: 0,
            rd,
            ad,
            cd,
            ecs_src: None,
            has_extra_opts: false,
        }
    }
}

/// Extract the [`QueryVariant`] from a DNS query packet.
///
/// Unrecognised or malformed additional data disables sharing.
/// The `question_end` argument must point to the byte immediately after the
/// question section (QNAME + QTYPE + QCLASS).
pub fn extract_variant(packet: &[u8], question_end: usize) -> QueryVariant {
    if packet.len() < 12 {
        return QueryVariant::no_edns(false, false, false);
    }
    // Byte 2: QR(1) Opcode(4) AA(1) TC(1) RD(1)
    // Byte 3: RA(1) Z(1) AD(1) CD(1) RCODE(4)
    let rd = (packet[2] & 0x01) != 0;
    let ad = (packet[3] & 0x20) != 0;
    let cd = (packet[3] & 0x10) != 0;

    let Some(opt) = find_opt_record(packet, question_end) else {
        let mut v = QueryVariant::no_edns(rd, ad, cd);
        v.has_extra_opts = packet[10..12] != [0, 0] || packet.len() != question_end;
        return v;
    };

    // OPT TTL layout: ext-rcode(1) version(1) flags(2); DO is bit 15 of flags.
    let edns_version = packet[opt.name_end + 5];
    let do_bit = (packet[opt.name_end + 6] & 0x80) != 0;
    let (ecs_src, extra, _) =
        extract_opt_data(&packet[opt.rdata_start..opt.rdata_end], false).unwrap_or((None, true, 0));
    let has_extra_opts = extra
        || packet[10..12] != [0, 1]
        || opt.rdata_end != packet.len()
        || opt.name_end != question_end + 1
        || packet[opt.name_end + 4] != 0
        || edns_version != 0;
    QueryVariant {
        has_opt: true,
        do_bit,
        edns_version,
        rd,
        ad,
        cd,
        ecs_src,
        has_extra_opts,
    }
}

/// Location of an EDNS OPT (type 41) resource record in `packet`.
pub(super) struct OptLocation {
    pub(super) name_end: usize,
    pub(super) rdata_start: usize,
    pub(super) rdata_end: usize,
}

/// Scan `arcount` additional-section records starting at `pos` for a unique
/// EDNS OPT record (type 41).
///
/// Returns `None` on malformed RR framing or duplicate OPT (RFC 6891 §6.1.1),
/// `Some(None)` when the additional section is valid but has no OPT record,
/// and `Some(Some(loc))` when a unique OPT record is found.
pub(super) fn find_opt_in_additional(
    packet: &[u8],
    mut pos: usize,
    arcount: usize,
    response: bool,
) -> Option<Option<OptLocation>> {
    let mut opt = None;
    for _ in 0..arcount {
        let (rr_type, _, _, rdata_start, rdata_end) = response::parse_rr(packet, pos)?;
        if rr_type == 41 {
            if opt.is_some() || (response && rdata_start != pos + 11) {
                return None;
            }
            opt = Some(OptLocation {
                name_end: rdata_start - 10,
                rdata_start,
                rdata_end,
            });
        }
        pos = rdata_end;
    }
    (!response || pos == packet.len()).then_some(opt)
}

fn find_opt_record(packet: &[u8], question_end: usize) -> Option<OptLocation> {
    if packet.len() < 12 || question_end >= packet.len() {
        return None;
    }
    let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    if arcount == 0 {
        return None;
    }
    find_opt_in_additional(packet, question_end, arcount, false)?
}

/// Separate malformed OPT data from well-framed options that prevent replay.
fn extract_opt_data(mut data: &[u8], response: bool) -> Option<(Option<EcsSrc>, bool, usize)> {
    let len_before = data.len();
    let mut ecs_offset = 0;
    let mut ecs_src = None;
    let mut extra = false;
    while !data.is_empty() {
        let header = data.get(..4)?;
        let code = u16::from_be_bytes([header[0], header[1]]);
        let len = u16::from_be_bytes([header[2], header[3]]) as usize;
        let (value, rest) = data[4..].split_at_checked(len)?;
        match code {
            ecs::ECS_OPTION_CODE if ecs_src.is_none() && len >= 4 => {
                ecs_offset = len_before - data.len();
                ecs_src = Some(parse_ecs_src(value, response)?);
            }
            ecs::ECS_OPTION_CODE => return None,
            12 => {}
            15 if len < 2 => return None, // EDE requires an INFO-CODE.
            _ => extra = true,
        }
        data = rest;
    }
    Some((ecs_src, extra, ecs_offset))
}

/// Parse the ECS OPTION-DATA (everything after the 4-byte option header).
/// OPTION-DATA layout: FAMILY(2) SOURCE-PREFIX-LENGTH(1) SCOPE-PREFIX-LENGTH(1) ADDRESS(var)
fn parse_ecs_src(opt_data: &[u8], response: bool) -> Option<EcsSrc> {
    if opt_data.len() < 4 {
        return None;
    }
    let family = u16::from_be_bytes([opt_data[0], opt_data[1]]);
    let prefix_len = opt_data[2];
    let addr_data = &opt_data[4..];
    let (width, start) = match family {
        1 => (32, 12),
        2 => (128, 0),
        _ => return None,
    };
    let scope = opt_data[3];
    if prefix_len > width
        || scope > width
        || (!response && scope != 0)
        || addr_data.len() != usize::from(prefix_len).div_ceil(8)
    {
        return None;
    }
    // RFC 7871 requires unused low bits of the final byte to be zero.
    // Enforce strictly on upstream responses; on client queries, mask trailing
    // host bits to normalise the subnet so EcsMode::Forward still accepts an
    // upstream's canonicalised echo.
    let unused = (8 - prefix_len % 8) % 8;
    if response && unused != 0 && addr_data.last()? & ((1u8 << unused) - 1) != 0 {
        return None;
    }
    let mut addr = [0; 16];
    addr[start..start + addr_data.len()].copy_from_slice(addr_data);
    if unused != 0 && !addr_data.is_empty() {
        addr[start + addr_data.len() - 1] &= u8::MAX << unused;
    }
    Some(EcsSrc {
        family,
        addr,
        prefix_len,
    })
}

/// Return the byte offset immediately after the question section (QNAME + QTYPE + QCLASS).
/// Works on both query and response packets.  Returns `None` for malformed input.
pub fn question_end(packet: &[u8]) -> Option<usize> {
    if packet.len() < 12 {
        return None;
    }
    let end = skip_name(packet, 12)?;
    if end + 4 > packet.len() {
        return None;
    }
    Some(end + 4)
}

// None means no OPT, so a truncated reply must omit the EDNS stub.
fn udp_limit(packet: &[u8], question_end: usize) -> Option<u16> {
    let pos = find_opt_record(packet, question_end)?.name_end;
    Some(u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]).max(512))
}

/// Minimal EDNS OPT RR to attach to a truncated reply: root name, type 41,
/// a conservative 1232-byte advertised UDP size, extended-RCODE/version/flags 0,
/// no rdata. 1232 follows the DNS flag-day recommendation for the safe payload size.
const TC_OPT_RR: [u8; 11] = [
    0x00, // root name
    0x00, 0x29, // TYPE = 41 (OPT)
    0x04, 0xD0, // CLASS = advertised UDP payload size = 1232
    0x00, 0x00, 0x00, 0x00, // TTL = extended-RCODE(0) | version(0) | flags(0)
    0x00, 0x00, // RDLEN = 0
];

/// If `resp` fits within the client's UDP payload limit it is returned unchanged (zero-copy).
/// If it exceeds the limit, returns a minimal TC=1 stub containing only the DNS header and
/// question section so the client retries over TCP (RFC 1035 §4.2.1).
///
/// When the client used EDNS, the stub also carries a minimal OPT record so the client
/// learns the server is EDNS-capable (RFC 6891 §7).
///
/// `resp` must already have the correct client ID and original question case applied;
/// those bytes are carried into the TC stub as-is.
pub fn maybe_truncate_for_udp(resp: Bytes, query: &[u8]) -> Bytes {
    // Every client accepts at least 512 bytes, even with a smaller OPT CLASS.
    if resp.len() <= 512 {
        return resp;
    }
    let qe = match question_end(query) {
        Some(v) => v,
        None => return resp, // malformed query — can't determine limit, pass through
    };
    let limit = udp_limit(query, qe);
    if resp.len() <= limit.unwrap_or(512) as usize {
        return resp; // fast path: no truncation needed
    }
    // Response exceeds the client's UDP limit.  Build a TC=1 stub by keeping
    // only the header and question section (dropping all resource records).
    if resp.len() < qe || qe < 12 {
        return resp; // unexpected state — don't corrupt
    }
    let client_edns = limit.is_some();
    let cap = if client_edns {
        qe + TC_OPT_RR.len()
    } else {
        qe
    };
    let mut stub = BytesMut::with_capacity(cap);
    stub.extend_from_slice(&resp[..qe]);
    stub[2] |= 0x02; // set TC (truncated) bit
    stub[6] = 0;
    stub[7] = 0; // ANCOUNT = 0
    stub[8] = 0;
    stub[9] = 0; // NSCOUNT = 0
    if client_edns {
        stub.extend_from_slice(&TC_OPT_RR);
        stub[10] = 0;
        stub[11] = 1; // ARCOUNT = 1 (OPT)
    } else {
        stub[10] = 0;
        stub[11] = 0; // ARCOUNT = 0
    }
    stub.freeze()
}

/// Case-insensitive comparison of two DNS question wire-byte slices (`packet[12..question_end]`).
/// Label bytes are compared case-insensitively; QTYPE and QCLASS (last 4 bytes) are exact.
pub fn questions_match(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.len() < 5 {
        return false;
    }
    let end = a.len() - 4;
    // Uncompressed label lengths are 0..=63, outside the ASCII letter
    // ranges. Folding the whole wire name preserves every label boundary.
    a[end..] == b[end..] && a[..end].eq_ignore_ascii_case(&b[..end])
}

/// The expected question came from a validated query. Matching its entire
/// wire representation also proves the response has the same question end.
pub(crate) fn response_matches(packet: &[u8], expected: &[u8]) -> bool {
    packet.get(4..6) == Some(&[0, 1])
        && packet
            .get(12..12 + expected.len())
            .is_some_and(|q| questions_match(q, expected))
}

pub(crate) use response::bootstrap_ips;

// Shared internal helpers.

/// Walk a compressed or uncompressed DNS name starting at `pos`.
/// Returns the byte offset immediately after the name, or `None` on malformed input.
fn skip_name(packet: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *packet.get(pos)?;
        pos += 1;
        if len == 0 {
            return Some(pos);
        }
        if len & 0xc0 == 0xc0 {
            packet.get(pos)?;
            return Some(pos + 1);
        }
        if len & 0xc0 != 0 {
            return None;
        }
        pos += len as usize;
        if pos > packet.len() {
            return None;
        }
    }
}
