//! Atomic file writes and headers for the DNS response cache.

use super::{
    cache_key_with_variant_from_qname_hash, cache_now, dns, Arc, CacheInsert, DnsCache, Entry,
    EntryState, Fnv1a, Ordering,
};
use anyhow::{Context, Result};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Write a file atomically:
///   1. Create a sibling `<path>.tmp` file.
///   2. Call `write_fn` with a `BufWriter` over that file.
///   3. Flush and fsync the temporary file.
///   4. Rename the `.tmp` file over `path` and fsync its parent directory.
///
/// If `write_fn` returns an error the `.tmp` file is left in place for
/// diagnostics but the target `path` is not touched.
fn atomic_write<F>(path: &Path, write_fn: F) -> Result<()>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<()>,
{
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp_name);
    let file = File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
    let mut w = BufWriter::new(file);
    write_fn(&mut w)?;
    w.flush().context("flush")?;
    w.get_ref().sync_all().context("fsync temporary file")?;
    drop(w);
    std::fs::rename(&tmp, path)
        .with_context(|| format!("rename {} -> {}", tmp.display(), path.display()))?;
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    File::open(parent)
        .with_context(|| format!("open parent directory {}", parent.display()))?
        .sync_all()
        .with_context(|| format!("fsync parent directory {}", parent.display()))
}

// Keep the identifier stable. Include incompatible layout changes in the fingerprint.
const MAGIC: &[u8] = b"PATHDNS";

fn write_header(w: &mut impl Write, fingerprint: u64, count: u32) -> Result<()> {
    w.write_all(MAGIC)?;
    w.write_all(&fingerprint.to_le_bytes())?;
    w.write_all(&count.to_le_bytes())?;
    Ok(())
}

fn read_header(r: &mut impl Read, fingerprint: u64) -> Result<u32> {
    let mut magic = [0; MAGIC.len()];
    r.read_exact(&mut magic)?;
    anyhow::ensure!(magic == MAGIC, "unrecognised cache file");
    anyhow::ensure!(
        read_u64(r)? == fingerprint,
        "cache layout or configuration changed"
    );
    read_u32(r)
}

fn read_u16(r: &mut impl Read) -> Result<u16> {
    let mut buf = [0u8; 2];
    r.read_exact(&mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

fn read_u32(r: &mut impl Read) -> Result<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

fn read_u64(r: &mut impl Read) -> Result<u64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

fn read_bytes(r: &mut impl Read, buf: &mut Vec<u8>) -> Result<()> {
    // Each field is bounded by the DNS wire length.
    buf.resize(usize::from(read_u16(r)?), 0);
    r.read_exact(buf)?;
    Ok(())
}

const NANOS_PER_SEC: u64 = 1_000_000_000;
const NANOS_PER_MS: u64 = 1_000_000;

impl DnsCache {
    /// The caller serializes writers. Clear before the scan so concurrent changes
    /// request another save. Absolute expiry makes an unchanged file safe to reuse.
    pub fn save_to_file(&self, path: &Path, fingerprint: u64) -> Result<()> {
        let (Some(cache), Some(dirty)) = (&self.cache, &self.dirty) else {
            return Ok(());
        };
        if !dirty.swap(false, Ordering::AcqRel) {
            return Ok(());
        }
        let result = atomic_write(path, |w| {
            write_header(w, fingerprint, 0)?;
            let mut count = 0u32;
            let unix = unix_nanos();
            let now = cache_now();
            for (key, entry) in cache.iter() {
                let grace = self.refresh_policy(entry.rule_id).serve_stale;
                let remaining_ms = match entry.state(now, grace) {
                    EntryState::Fresh(ms) => ms,
                    EntryState::Stale(_) => continue,
                    EntryState::Expired => {
                        Self::remove_expired(cache, key, &entry, grace);
                        continue;
                    }
                };
                let expires = unix + remaining_ms.saturating_mul(NANOS_PER_MS);
                let packet = entry.packet();
                let suffix = &entry.wire[entry.query_start()..];
                let add_ip_filter = entry.add_ip_filter_u32();
                let checksum = record_checksum(
                    expires,
                    entry.ttl,
                    entry.rule_id,
                    add_ip_filter,
                    packet,
                    suffix,
                );
                w.write_all(&expires.to_le_bytes())?;
                w.write_all(&entry.ttl.to_le_bytes())?;
                w.write_all(&entry.rule_id.to_le_bytes())?;
                w.write_all(&add_ip_filter.to_le_bytes())?;
                for bytes in [packet, suffix] {
                    w.write_all(&u16::try_from(bytes.len())?.to_le_bytes())?;
                    w.write_all(bytes)?;
                }
                w.write_all(&checksum.to_le_bytes())?;
                count = count.checked_add(1).context("too many cache entries")?;
            }
            w.rewind()?;
            write_header(w, fingerprint, count)
        });
        if result.is_err() {
            self.mark_dirty();
        }
        result
    }

    /// Called only at startup, before the cache is visible to the listener.
    pub(crate) fn load_entries(
        &self,
        path: &Path,
        fingerprint: u64,
        keep_names: bool,
    ) -> Result<usize> {
        let Some(cache) = &self.cache else {
            return Ok(0);
        };
        let file = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(flag) = &self.dirty {
                    flag.store(false, Ordering::Relaxed);
                }
                return Ok(0);
            }
            Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
        };
        let mut r = BufReader::new(file);
        let count = read_header(&mut r, fingerprint)?;
        let now = cache_now();
        let unix = unix_nanos();
        let mut packet = Vec::new();
        let mut query = Vec::new();
        let mut loaded = 0;
        let result = (|| -> Result<()> {
            for _ in 0..count {
                let expires = read_u64(&mut r)?;
                let ttl = read_u32(&mut r)?;
                let rule_id = read_u16(&mut r)?;
                let add_ip_filter = read_u32(&mut r)?;
                read_bytes(&mut r, &mut packet)?;
                read_bytes(&mut r, &mut query)?;
                anyhow::ensure!(
                    read_u64(&mut r)?
                        == record_checksum(expires, ttl, rule_id, add_ip_filter, &packet, &query),
                    "cache entry checksum mismatch"
                );
                if expires <= unix {
                    continue;
                }
                let lifetime = u64::from(ttl) * NANOS_PER_SEC;
                let remaining = expires - unix;
                // Unsynchronised RTC after reboot. Allow one second of clock skew.
                if remaining > lifetime + NANOS_PER_SEC {
                    continue;
                }
                let age_ms =
                    (lifetime.saturating_sub(remaining) / NANOS_PER_MS).min(i64::MAX as u64) as i64;
                let end = dns::question_end(&packet).context("missing cached question")?;
                let len = query.len();
                anyhow::ensure!(
                    len >= 12
                        && len + end - 12 <= u16::MAX as usize
                        && packet[4..6] == [0, 1]
                        && !dns::is_truncated(&packet),
                    "invalid cached packet"
                );
                // The response contains the original question. Only the request
                // header and additional section were stored separately.
                query.resize(len + end - 12, 0);
                query.copy_within(12..len, end);
                query[12..end].copy_from_slice(&packet[12..end]);
                let fast = dns::parse_query_fast(&query)?;
                let variant = dns::extract_variant(&query, end);
                anyhow::ensure!(
                    fast.question_end == end && !variant.has_extra_opts,
                    "invalid cached query"
                );
                let key = cache_key_with_variant_from_qname_hash(
                    &query,
                    end,
                    fast.qname_wire_hash,
                    fast.qname_wire_hash_end,
                    &variant,
                    false,
                );
                let parsed = dns::ParsedResponse::parse_with_needs(
                    &packet,
                    end,
                    dns::ResponseNeeds::default().with_ttl(true),
                );
                let offsets = parsed.stored_offsets().context("invalid cached response")?;
                let ins = CacheInsert {
                    key,
                    add_ip_filter: (add_ip_filter != u32::MAX).then_some(add_ip_filter as usize),
                    qname: keep_names
                        .then(|| dns::qname_from_question(&query, end))
                        .transpose()?,
                    question_end: end,
                    query: &query,
                    variant,
                    packet: &packet,
                    parsed: &parsed,
                };
                let entry = Entry::pack(
                    ins,
                    fast.qtype,
                    rule_id,
                    ttl,
                    now.saturating_sub(age_ms),
                    offsets.iter().copied(),
                    true,
                )
                .context("invalid cache entry")?;
                self.admit(cache, key, Arc::new(entry));
                loaded += 1;
            }
            anyhow::ensure!(
                r.fill_buf()?.is_empty(),
                "unexpected data after cache entries"
            );
            Ok(())
        })();
        if let Err(e) = result {
            cache.clear();
            return Err(e);
        }
        if let Some(dirty) = &self.dirty {
            dirty.store(false, Ordering::Relaxed);
        }
        Ok(loaded)
    }
}

fn unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
}

// Detect accidental damage before restoring DNS answers or replaying add-ip.
fn record_checksum(
    expires: u64,
    ttl: u32,
    rule: u16,
    filter: u32,
    packet: &[u8],
    suffix: &[u8],
) -> u64 {
    let mut h = Fnv1a::new();
    h.write(&expires.to_le_bytes());
    h.write(&ttl.to_le_bytes());
    h.write(&rule.to_le_bytes());
    h.write(&filter.to_le_bytes());
    h.write(packet);
    h.write_sep();
    h.write(suffix);
    h.finish()
}
