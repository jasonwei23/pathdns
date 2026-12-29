use super::EcsSrc;
use crate::config::{EcsMode, EcsSubnet};
use bytes::{Bytes, BytesMut};
use std::net::IpAddr;

/// IANA EDNS(0) option code for Client Subnet (RFC 7871 §6). Note: this is 8,
/// not 11 (0x000b is edns-tcp-keepalive) — getting it wrong means upstreams do
/// not recognise the subnet and `ecs=strip` fails to remove real clients' ECS.
pub(super) const ECS_OPTION_CODE: u16 = 0x0008;

/// Location of an OPT (type 41) resource record found by [`locate_opt`].
struct OptLocation {
    rdata_start: usize,
    rdata_end: usize,
}

/// Walk the question/answer/authority sections to reach the additional section,
/// then locate the first OPT record for ECS stripping or replacement.
///
/// - Returns `None` if the packet is too short or a record along the way
///   doesn't fit (malformed) — callers propagate this as their own failure.
/// - Returns `Some(None)` if the additional section parsed cleanly but held no
///   OPT RR.
/// - Duplicate OPT records are invalid (RFC 6891 §6.1.1).
fn locate_opt(packet: &[u8]) -> Option<Option<OptLocation>> {
    if packet.len() < 12 {
        return None;
    }
    let ar = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    if ar == 0 {
        return Some(None);
    }
    let qd = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let ns = u16::from_be_bytes([packet[8], packet[9]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qd {
        pos = super::skip_name(packet, pos)?;
        pos = pos.checked_add(4).filter(|&p| p <= packet.len())?;
    }
    for _ in 0..(an + ns) {
        let fixed = super::skip_name(packet, pos)?;
        if fixed + 10 > packet.len() {
            return None;
        }
        let rdlen = u16::from_be_bytes([packet[fixed + 8], packet[fixed + 9]]) as usize;
        pos = fixed
            .checked_add(10 + rdlen)
            .filter(|&p| p <= packet.len())?;
    }
    let mut opt = None;
    for _ in 0..ar {
        let name_end = super::skip_name(packet, pos)?;
        if name_end + 10 > packet.len() {
            return None;
        }
        let rr_type = u16::from_be_bytes([packet[name_end], packet[name_end + 1]]);
        let rdlen = u16::from_be_bytes([packet[name_end + 8], packet[name_end + 9]]) as usize;
        let rdata_start = name_end + 10;
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .filter(|&p| p <= packet.len())?;

        if rr_type == 41 {
            if opt.is_some() {
                return None;
            }
            opt = Some(OptLocation {
                rdata_start,
                rdata_end,
            });
        }
        pos = rdata_end;
    }
    Some(opt)
}

/// Returned when an upstream response fails ECS echo validation.
#[derive(Debug)]
pub(crate) struct EcsValidationError(pub(crate) &'static str);

impl std::fmt::Display for EcsValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for EcsValidationError {}

/// Validate the echo against the winning endpoint before filters, sharing or caching.
pub(crate) fn check_response_ecs(
    packet: Bytes,
    mode: &EcsMode,
    client: Option<EcsSrc>,
) -> anyhow::Result<Bytes> {
    let Some(loc) = locate_opt(&packet).ok_or(EcsValidationError("invalid upstream RR layout"))?
    else {
        return Ok(packet);
    };
    let data = &packet[loc.rdata_start..loc.rdata_end];
    let (Some(echo), _) = super::extract_opt_data(data, true)
        .ok_or(EcsValidationError("invalid upstream EDNS options"))?
    else {
        return Ok(packet);
    };
    let EcsMode::Fixed(subnet) = mode else {
        if !(matches!(mode, EcsMode::Forward) && Some(echo) == client) {
            return Err(EcsValidationError("unexpected upstream ECS").into());
        }
        return Ok(packet);
    };
    let expected = encode_ecs_option(subnet);
    if super::parse_ecs_src(&expected[4..], false) != Some(echo) {
        return Err(EcsValidationError("wrong fixed ECS echo").into());
    }
    // Replace the injected option with zero padding to preserve compression
    // pointers in records following OPT. Never expose the configured subnet.
    let mut pos = loc.rdata_start;
    while pos < loc.rdata_end {
        let len = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]) as usize;
        if packet[pos..pos + 2] == ECS_OPTION_CODE.to_be_bytes() {
            let mut out = BytesMut::from(packet);
            out[pos..pos + 2].copy_from_slice(&12u16.to_be_bytes());
            out[pos + 4..pos + 4 + len].fill(0);
            return Ok(out.freeze());
        }
        pos += 4 + len;
    }
    Err(EcsValidationError("missing ECS option").into())
}

/// Strip the EDNS Client Subnet option (code 8) from a DNS query packet.
///
/// Returns `Some(new_packet)` only when ECS was found and removed.
/// Returns `None` when no ECS is present (fast path: no allocation).
/// All other EDNS options are preserved unchanged.
pub fn strip_edns_ecs(packet: &[u8]) -> Option<Vec<u8>> {
    let loc = locate_opt(packet)??;
    rewrite_opt(packet, loc, &[])
}

/// Copy spans between ECS options directly into the final packet. Without
/// a replacement or an existing ECS option the original packet can be used.
fn rewrite_opt(packet: &[u8], loc: OptLocation, replacement: &[u8]) -> Option<Vec<u8>> {
    let mut pos = loc.rdata_start;
    let mut from = 0;
    let mut out = Vec::new();
    while pos + 4 <= loc.rdata_end {
        let code = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let len = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]) as usize;
        let end = pos + 4 + len;
        if end > loc.rdata_end {
            return None;
        }
        if code == ECS_OPTION_CODE {
            if from == 0 {
                out.reserve(packet.len() + replacement.len());
            }
            out.extend_from_slice(&packet[from..pos]);
            from = end;
        }
        pos = end;
    }
    if from == 0 {
        if replacement.is_empty() {
            return None;
        }
        out.reserve(packet.len() + replacement.len());
    }
    out.extend_from_slice(&packet[from..pos]);
    out.extend_from_slice(replacement);
    let len = u16::try_from(out.len() - loc.rdata_start).ok()?;
    out[loc.rdata_start - 2..loc.rdata_start].copy_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&packet[loc.rdata_end..]);
    Some(out)
}

/// Inject or replace the EDNS Client Subnet option in a DNS query packet.
///
/// - If an OPT RR is present: replaces any existing ECS option with the new one.
/// - If no OPT RR is present: appends a minimal OPT RR containing only the ECS option
///   and increments ARCOUNT.
///
/// Always returns a new allocation.
pub fn inject_or_replace_ecs(packet: &[u8], subnet: &EcsSubnet) -> Option<Vec<u8>> {
    if packet.len() < 12 {
        return None;
    }
    let ecs_opt = encode_ecs_option(subnet);
    let ar = u16::from_be_bytes([packet[10], packet[11]]) as usize;

    match locate_opt(packet)? {
        Some(loc) => rewrite_opt(packet, loc, &ecs_opt),
        None => {
            // No OPT RR found: append one with just the ECS option.
            // OPT RR: \x00 (root name) + type=41(2) + udp_size=4096(2) + ttl/flags=0(4) + rdlen(2) + rdata
            let new_rdlen = ecs_opt.len() as u16;
            let mut out = Vec::with_capacity(packet.len() + 11 + ecs_opt.len());
            out.extend_from_slice(packet);
            out.push(0x00); // root name
            out.extend_from_slice(&41u16.to_be_bytes()); // type OPT
            out.extend_from_slice(&4096u16.to_be_bytes()); // UDP payload size
            out.extend_from_slice(&0u32.to_be_bytes()); // extended RCODE + EDNS version + flags
            out.extend_from_slice(&new_rdlen.to_be_bytes());
            out.extend_from_slice(&ecs_opt);
            let new_ar = (ar as u16).wrapping_add(1);
            out[10] = (new_ar >> 8) as u8;
            out[11] = (new_ar & 0xff) as u8;
            Some(out)
        }
    }
}

/// Encode subnet as an EDNS option (code 8) ready to embed in OPT RDATA.
fn encode_ecs_option(subnet: &EcsSubnet) -> smallvec::SmallVec<u8, 24> {
    let (family, full_addr): (u16, [u8; 16]) = match subnet.addr {
        IpAddr::V4(v4) => {
            let mut buf = [0u8; 16];
            buf[..4].copy_from_slice(&v4.octets());
            (1, buf)
        }
        IpAddr::V6(v6) => (2, v6.octets()),
    };
    let prefix_len = subnet.prefix_len;
    let addr_bytes = if family == 1 {
        &full_addr[..4]
    } else {
        &full_addr[..]
    };
    let byte_count = (prefix_len as usize).div_ceil(8).min(addr_bytes.len());
    let addr_truncated = &addr_bytes[..byte_count];

    // ECS data: family(2) + source_prefix_len(1) + scope_prefix_len(1) + address bytes
    let data_len = 4 + byte_count;
    let mut opt = smallvec::SmallVec::new();
    opt.extend(ECS_OPTION_CODE.to_be_bytes()); // option code
    opt.extend((data_len as u16).to_be_bytes()); // option length
    opt.extend(family.to_be_bytes());
    opt.push(prefix_len);
    opt.push(0); // scope prefix len = 0 in queries
    opt.extend(addr_truncated);
    let unused = (8 - prefix_len % 8) % 8;
    if unused != 0 {
        opt[7 + byte_count] &= u8::MAX << unused;
    }
    opt
}
