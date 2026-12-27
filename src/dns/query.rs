use anyhow::{anyhow, Result};
use std::sync::Arc;

use super::{FastQueryInfo, QueryInfo, QueryVariant};
use crate::hasher::Fnv1a;

pub fn get_id(packet: &[u8]) -> Result<u16> {
    if packet.len() < 2 {
        return Err(anyhow!("invalid dns packet: too short"));
    }
    Ok(u16::from_be_bytes([packet[0], packet[1]]))
}

pub fn set_id(packet: &mut [u8], id: u16) -> Result<()> {
    if packet.len() < 2 {
        return Err(anyhow!("invalid dns packet: too short"));
    }
    let [hi, lo] = id.to_be_bytes();
    packet[0] = hi;
    packet[1] = lo;
    Ok(())
}

fn is_query(packet: &[u8]) -> bool {
    packet.len() >= 12 && (packet[2] & 0x80) == 0
}

pub fn is_reply(packet: &[u8]) -> bool {
    packet.len() >= 12 && (packet[2] & 0x80) != 0
}

pub fn is_truncated(packet: &[u8]) -> bool {
    packet.len() >= 4 && (packet[2] & 0x02) != 0
}

/// Build a [`QueryInfo`] from the already-validated [`FastQueryInfo`]. The
/// routing qname string is **not** built here — it is materialized lazily
/// (via [`qname_from_question`]) only when a consumer needs the string form,
/// so a constant-route, cache-off, querylog-off forward never allocates it.
/// `packet` is unused now but kept in the signature for API stability with
/// the fast-path callers.
pub fn parse_query_from_fast(
    _packet: &[u8],
    fast: FastQueryInfo,
    variant: QueryVariant,
) -> Result<QueryInfo> {
    Ok(QueryInfo {
        id: fast.id,
        qname: None,
        qtype: fast.qtype,
        question_end: fast.question_end,
        variant,
    })
}

pub fn parse_query_fast(packet: &[u8]) -> Result<FastQueryInfo> {
    if !is_query(packet) {
        return Err(anyhow!("not a dns query"));
    }
    // Opcode must be standard QUERY (0); len >= 12 guaranteed by is_query.
    if (packet[2] >> 3) & 0x0f != 0 {
        return Err(anyhow!("non-QUERY opcode"));
    }
    // Must have exactly one question.
    if u16::from_be_bytes([packet[4], packet[5]]) != 1 {
        return Err(anyhow!("QDCOUNT must be 1"));
    }
    let (qend, qname_wire_hash, qname_wire_hash_end) = skip_query_question(packet, 12)?;
    let qtype = u16::from_be_bytes([packet[qend - 4], packet[qend - 3]]);
    Ok(FastQueryInfo {
        id: get_id(packet)?,
        qtype,
        question_end: qend,
        qname_wire_hash,
        qname_wire_hash_end,
    })
}

/// Validate the question's QNAME and, in the same pass, hash it for the cache
/// key. Returns `(question_end, qname_wire_hash, qname_wire_hash_end)`; the
/// hash includes each length byte, lowercased label bytes and the terminator.
fn skip_query_question(packet: &[u8], mut pos: usize) -> Result<(usize, Fnv1a, usize)> {
    let start = pos;
    let mut h = Fnv1a::new();
    while pos < packet.len() {
        let len = packet[pos] as usize;
        h.write_byte(len as u8);
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xc0) != 0 {
            return Err(anyhow!("compressed qname is invalid in query question"));
        }
        if len > 63 || pos + len > packet.len() {
            return Err(anyhow!("invalid dns query question"));
        }
        for &b in &packet[pos..pos + len] {
            h.write_byte(b.to_ascii_lowercase());
        }
        pos += len;
        // RFC 1035 §2.3.4: full QNAME wire encoding must not exceed 255 bytes.
        if (pos - start) + 1 > 255 {
            return Err(anyhow!("qname exceeds 255-byte wire limit"));
        }
    }
    // Hash-coverage end relative to the question section (packet[12..]).
    let hash_end = pos - start;
    let qend = question_tail(packet, pos)?;
    Ok((qend, h, hash_end))
}

fn question_tail(packet: &[u8], pos: usize) -> Result<usize> {
    if pos + 4 > packet.len() {
        return Err(anyhow!("failed to parse dns query question"));
    }
    Ok(pos + 4)
}

/// Returns the routing qname (lowercased, dot-separated, no trailing dot).
pub fn qname_from_question(packet: &[u8], question_end: usize) -> Result<Arc<str>> {
    Ok(Arc::from(
        qname_in(packet, question_end, &mut [0; 253])?.as_ref(),
    ))
}

pub(crate) fn qname_in<'a>(
    packet: &[u8],
    question_end: usize,
    buf: &'a mut [u8; 253],
) -> Result<std::borrow::Cow<'a, str>> {
    if !is_query(packet) || question_end > packet.len() {
        return Err(anyhow!("invalid dns query"));
    }
    // Replace each length after the first with a dot. The wire limit
    // includes the initial length and the trailing root label.
    let wire = packet
        .get(12..question_end.saturating_sub(4))
        .filter(|w| w.len() <= 255 && w.last() == Some(&0))
        .ok_or_else(|| anyhow!("invalid dns query question"))?;
    let mut pos = 0;
    while pos + 1 < wire.len() {
        let len = wire[pos] as usize;
        let end = pos + 1 + len;
        if !(1..=63).contains(&len) || end >= wire.len() {
            return Err(anyhow!("invalid dns query label"));
        }
        if pos > 0 {
            buf[pos - 1] = b'.';
        }
        buf[pos..end - 1].copy_from_slice(&wire[pos + 1..end]);
        pos = end;
    }
    let name = &mut buf[..pos.saturating_sub(1)];
    name.make_ascii_lowercase();
    Ok(String::from_utf8_lossy(name))
}
