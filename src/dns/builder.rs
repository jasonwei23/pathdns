use crate::config::FixedAnswerSet;
use anyhow::{anyhow, Result};

/// Standard QUERY replies echo the question and RD, set QR and RA, and
/// contain either zero records or one IN address pointing at the question.
fn reply(
    query: &[u8],
    end: usize,
    code: u8,
    address: Option<(u16, &[u8], u32)>,
) -> Result<Vec<u8>> {
    anyhow::ensure!((12..=query.len()).contains(&end), "invalid dns query");
    let extra = address.map_or(0, |(_, data, _)| 12 + data.len());
    let mut buf = Vec::with_capacity(end + extra);
    buf.extend_from_slice(&query[..end]);
    buf[2] = 0x80 | (query[2] & 1);
    buf[3] = 0x80 | (code & 0x0f);
    buf[4..12].copy_from_slice(&[0, 1, 0, u8::from(address.is_some()), 0, 0, 0, 0]);
    if let Some((ty, data, ttl)) = address {
        buf.extend_from_slice(&[0xc0, 0x0c]);
        buf.extend_from_slice(&ty.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes());
        buf.extend_from_slice(&ttl.to_be_bytes());
        buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
        buf.extend_from_slice(data);
    }
    Ok(buf)
}

pub fn rcode_reply(query: &[u8], end: usize, code: u8) -> Result<Vec<u8>> {
    reply(query, end, code, None)
}

pub fn servfail_reply(query: &[u8], end: usize) -> Result<Vec<u8>> {
    rcode_reply(query, end, 2)
}

pub fn fixed_reply(query: &[u8], end: usize, qtype: u16, set: &FixedAnswerSet) -> Result<Vec<u8>> {
    match set {
        FixedAnswerSet::Rcode { code, .. } => rcode_reply(query, end, *code),
        FixedAnswerSet::Addresses { v4, v6, .. } => match (qtype, v4, v6) {
            (1, Some((ip, ttl)), _) => reply(query, end, 0, Some((1, &ip.octets(), *ttl))),
            (28, _, Some((ip, ttl))) => reply(query, end, 0, Some((28, &ip.octets(), *ttl))),
            _ => rcode_reply(query, end, 0),
        },
    }
}

/// NOTIMP response for non-QUERY opcodes. Only the transaction ID and OPCODE
/// are echoed; the question section is omitted because non-QUERY opcode formats
/// are not guaranteed to follow RFC 1035 question layout.
pub fn notimp_opcode_reply(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return vec![];
    }
    let mut buf = [0u8; 12];
    buf[0] = query[0];
    buf[1] = query[1];
    buf[2] = 0x80 | (query[2] & 0x79); // QR=1, OPCODE and RD copied, AA=0, TC=0
    buf[3] = 0x84; // RA=1, RCODE=4 (NOTIMP)
    buf.to_vec()
}

/// Build a minimal DNS query packet for `name` with the given `qtype`.
///
/// Returns `(packet_bytes, question_end)` where `question_end` is the byte
/// offset immediately after the question section.
pub fn synthetic_query(name: &str, qtype: u16) -> Result<(Vec<u8>, usize)> {
    let mut buf = vec![
        0x00, 0x00, // ID = 0
        0x01, 0x00, // QR=0, OPCODE=0, RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, // ANCOUNT=0
        0x00, 0x00, // NSCOUNT=0
        0x00, 0x00, // ARCOUNT=0
    ];
    buf.extend_from_slice(&encode_dns_name(name)?);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&[0x00, 0x01]); // QCLASS=IN
    let question_end = buf.len();
    Ok((buf, question_end))
}

/// Encode a domain name into DNS wire-format labels (RFC 1035 §3.1).
pub fn encode_dns_name(name: &str) -> Result<Vec<u8>> {
    let name = name.trim_end_matches('.');
    let mut out = Vec::new();
    if name.is_empty() {
        out.push(0);
        return Ok(out);
    }
    let mut total = 1usize; // root label
    for label in name.split('.') {
        let len = label.len();
        if len == 0 {
            return Err(anyhow!("DNS name contains an empty label: '{name}'"));
        }
        if len > 63 {
            return Err(anyhow!("DNS label too long ({len} bytes): '{label}'"));
        }
        total += 1 + len;
        if total > 255 {
            return Err(anyhow!("DNS name exceeds 255-byte wire limit: '{name}'"));
        }
        out.push(len as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}
