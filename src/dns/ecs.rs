use super::{EcsSrc, OptLocation};
use crate::config::{EcsMode, EcsSubnet};
use bytes::{Bytes, BytesMut};
use std::net::IpAddr;

/// IANA EDNS(0) option code for Client Subnet (RFC 7871 §6). Note: this is 8,
/// not 11 (0x000b is edns-tcp-keepalive) — getting it wrong means upstreams do
/// not recognise the subnet and `ecs=strip` fails to remove real clients' ECS.
pub(super) const ECS_OPTION_CODE: u16 = 0x0008;

/// The question was already validated by the request or transport parser.
fn locate_opt(packet: &[u8], mut pos: usize) -> Option<Option<OptLocation>> {
    let count = |i: usize| usize::from(u16::from_be_bytes([packet[i], packet[i + 1]]));
    let (an, ns, ar) = (count(6), count(8), count(10));
    for _ in 0..(an + ns) {
        let (_, _, _, _, rr_end) = super::response::parse_rr(packet, pos)?;
        pos = rr_end;
    }
    super::find_opt_in_additional(packet, pos, ar, true)
}

/// Returned when a query or response fails ECS validation.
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
    let Some(loc) = locate_opt(&packet, question_end)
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

/// Reuse unchanged packets. Never fall back to the original subnet on a parse error.
pub(crate) fn rewrite_ecs(
    packet: &Bytes,
    end: usize,
    subnet: Option<&EcsSubnet>,
) -> anyhow::Result<Bytes> {
    let replacement = subnet.map_or(&[][..], |s| s.option.as_slice());
    let loc = locate_opt(packet, end).ok_or(EcsValidationError("invalid query RR layout"))?;
    let Some(loc) = loc else {
        if subnet.is_none() {
            return Ok(packet.clone());
        }
        let mut out = Vec::with_capacity(packet.len() + 11 + replacement.len());
        out.extend_from_slice(packet);
        // Root OPT, UDP payload 4096, EDNS version and flags zero.
        out.extend_from_slice(&[0, 0, 41, 16, 0, 0, 0, 0, 0]);
        out.extend_from_slice(&(replacement.len() as u16).to_be_bytes());
        out.extend_from_slice(replacement);
        let ar = u16::from_be_bytes([packet[10], packet[11]]);
        out[10..12].copy_from_slice(
            &ar.checked_add(1)
                .ok_or(EcsValidationError("too many records"))?
                .to_be_bytes(),
        );
        return Ok(Bytes::from(out));
    };
    let data = &packet[loc.rdata_start..loc.rdata_end];
    let (ecs, _, offset) = super::extract_opt_data(data, false)
        .ok_or(EcsValidationError("invalid query EDNS options"))?;
    if ecs.is_none() && subnet.is_none() {
        return Ok(packet.clone());
    }
    let removed = ecs.map_or(0, |src| 8 + usize::from(src.prefix_len).div_ceil(8));
    let pos = loc.rdata_start + offset;
    let mut out = Vec::with_capacity(packet.len() - removed + replacement.len());
    out.extend_from_slice(&packet[..pos]);
    out.extend_from_slice(replacement);
    out.extend_from_slice(&packet[pos + removed..]);
    let len = u16::try_from(data.len() - removed + replacement.len())?;
    out[loc.rdata_start - 2..loc.rdata_start].copy_from_slice(&len.to_be_bytes());
    Ok(Bytes::from(out))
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
