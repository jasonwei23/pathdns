use super::{EcsSrc, OptLocation};
use crate::config::{EcsMode, EcsSubnet};
use bytes::{Bytes, BytesMut};
use std::net::IpAddr;

/// IANA EDNS(0) option code for Client Subnet (RFC 7871 §6). Note: this is 8,
/// not 11 (0x000b is edns-tcp-keepalive) — getting it wrong means upstreams do
/// not recognise the subnet and `ecs=strip` fails to remove real clients' ECS.
pub(super) const ECS_OPTION_CODE: u16 = 0x0008;

/// Walk the question/answer/authority sections to reach the additional section,
/// then locate the unique OPT record for ECS stripping or replacement.
fn locate_opt(packet: &[u8], checked_question: Option<usize>) -> Option<Option<OptLocation>> {
    if packet.len() < 12 {
        return None;
    }
    let ar = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    if ar == 0 && checked_question.is_none() {
        return Some(None);
    }
    let an = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let ns = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let mut pos = match checked_question {
        Some(end) => end,
        None => {
            let mut end = 12;
            for _ in 0..u16::from_be_bytes([packet[4], packet[5]]) {
                end = super::skip_name(packet, end)?
                    .checked_add(4)
                    .filter(|&p| p <= packet.len())?;
            }
            end
        }
    };
    for _ in 0..(an + ns) {
        let (_, _, _, _, rr_end) = super::response::parse_rr(packet, pos)?;
        pos = rr_end;
    }
    super::find_opt_in_additional(packet, pos, ar, checked_question.is_some())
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

/// Facts shared by upstream selection, filters, logging and cache admission.
#[derive(Clone, Copy)]
pub(crate) struct ResponseMeta {
    pub rcode: u16,
    pub private_options: bool,
    /// Additional consists solely of one validated version-zero OPT with no extended error.
    pub sole_opt: bool,
}

/// The transport already matched the complete question. When filters can
/// trigger side effects, check section boundaries even without an OPT.
pub(crate) fn check_response_ecs(
    packet: Bytes,
    mode: &EcsMode,
    client: Option<EcsSrc>,
    question_end: usize,
    filtered: bool,
) -> anyhow::Result<(Bytes, ResponseMeta)> {
    let mut meta = ResponseMeta {
        rcode: u16::from(super::header_rcode(&packet)),
        private_options: false,
        sole_opt: false,
    };
    if !filtered && packet[10..12] == [0, 0] {
        return Ok((packet, meta));
    }
    let Some(loc) = locate_opt(&packet, Some(question_end))
        .ok_or(EcsValidationError("invalid upstream RR layout"))?
    else {
        return Ok((packet, meta));
    };
    meta.rcode |= u16::from(packet[loc.name_end + 4]) << 4;
    let data = &packet[loc.rdata_start..loc.rdata_end];
    let (echo, extra, offset) = super::extract_opt_data(data, true)
        .ok_or(EcsValidationError("invalid upstream EDNS options"))?;
    meta.private_options = extra;
    meta.sole_opt =
        packet[10..12] == [0, 1] && packet[loc.name_end + 4..loc.name_end + 6] == [0, 0];
    let Some(echo) = echo else {
        return Ok((packet, meta));
    };
    let EcsMode::Fixed(subnet) = mode else {
        if !(matches!(mode, EcsMode::Forward) && Some(echo) == client) {
            return Err(EcsValidationError("unexpected upstream ECS").into());
        }
        return Ok((packet, meta));
    };
    if subnet.source != echo {
        return Err(EcsValidationError("wrong fixed ECS echo").into());
    }
    // Replace the injected option with zero padding to preserve compression
    // pointers in records following OPT. Never expose the configured subnet.
    let pos = loc.rdata_start + offset;
    let len = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]) as usize;
    let mut out = BytesMut::from(packet);
    out[pos..pos + 2].copy_from_slice(&12u16.to_be_bytes());
    out[pos + 4..pos + 4 + len].fill(0);
    Ok((out.freeze(), meta))
}

/// Strip the EDNS Client Subnet option (code 8) from a DNS query packet.
///
/// Returns `Some(new_packet)` only when ECS was found and removed.
/// Returns `None` when no ECS is present (fast path: no allocation).
/// All other EDNS options are preserved unchanged.
pub fn strip_edns_ecs(packet: &[u8]) -> Option<Vec<u8>> {
    let loc = locate_opt(packet, None)??;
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
    let ecs_opt = subnet.option.as_slice();
    let ar = u16::from_be_bytes([packet[10], packet[11]]) as usize;

    match locate_opt(packet, None)? {
        Some(loc) => rewrite_opt(packet, loc, ecs_opt),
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
            out.extend_from_slice(ecs_opt);
            let new_ar = (ar as u16).wrapping_add(1);
            out[10] = (new_ar >> 8) as u8;
            out[11] = (new_ar & 0xff) as u8;
            Some(out)
        }
    }
}

impl EcsSubnet {
    /// Normalize the configured subnet once for both injection and echo checks.
    pub(crate) fn new(addr: IpAddr, prefix_len: u8) -> Self {
        let (family, mut addr, start) = match addr {
            IpAddr::V4(v4) => (1u16, u128::from(u32::from(v4)).to_be_bytes(), 12),
            IpAddr::V6(v6) => (2, v6.octets(), 0),
        };
        let end = start + usize::from(prefix_len).div_ceil(8);
        addr[end..].fill(0);
        let unused = (8 - prefix_len % 8) % 8;
        if unused != 0 {
            addr[end - 1] &= u8::MAX << unused;
        }
        let source = EcsSrc {
            family,
            addr,
            prefix_len,
        };
        let mut option = smallvec::SmallVec::new();
        option.extend(ECS_OPTION_CODE.to_be_bytes());
        option.extend(((4 + end - start) as u16).to_be_bytes());
        option.extend(family.to_be_bytes());
        option.extend([prefix_len, 0]);
        option.extend(&addr[start..end]);
        Self { source, option }
    }
}
