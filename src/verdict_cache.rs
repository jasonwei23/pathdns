//! Cache for `route.final.answer-ip` decisions on unmatched A and AAAA queries.
//!
//! The key includes the question and DNS response variant, so IPv4/IPv6
//! answers and client subnets can route independently. Only decisions based
//! on a primary answer containing IP addresses are cached.
//!
//! Verdicts save beside the DNS response cache at `<persist.path>.verdict`.
//! Their original timestamps are retained across restarts.

use crate::config::VerdictCacheConfig;
use crate::dns::QueryVariant;
use crate::persist::atomic_write;
use anyhow::{Context, Result};
use quick_cache::sync::{Cache, DefaultLifecycle};
use quick_cache::UnitWeighter;
use rustc_hash::FxBuildHasher;
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// On-disk format magic; bump when the layout changes.
const PERSIST_MAGIC: &[u8; 8] = b"PDNSV005";

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Sibling path for the verdict persist file: `<cache_persist_path>.verdict`.
pub fn persist_path_for(cache_path: &Path) -> PathBuf {
    let mut os = cache_path.as_os_str().to_os_string();
    os.push(".verdict");
    PathBuf::from(os)
}

/// Cached verdict plus its insert time (epoch seconds) for expiry on reload.
#[derive(Debug, Clone, Copy)]
struct VerdictEntry {
    is_primary: bool,
    inserted_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct VerdictKey {
    pub qname: Arc<str>,
    pub qtype: u16,
    pub qclass: u16,
    pub variant: QueryVariant,
}

/// Encode a verdict key in a small self-contained binary form. This replaces
/// the MessagePack serializer that was only used for this persistence key.
fn encode_verdict_key(key: &VerdictKey) -> Vec<u8> {
    let qname = key.qname.as_bytes();
    let mut out = Vec::with_capacity(2 + qname.len() + 2 + 2 + 1 + 1 + 1 + 17 + 8);
    out.extend_from_slice(&(qname.len() as u16).to_le_bytes());
    out.extend_from_slice(qname);
    out.extend_from_slice(&key.qtype.to_le_bytes());
    out.extend_from_slice(&key.qclass.to_le_bytes());
    let v = &key.variant;
    let flags = (v.has_opt as u8)
        | ((v.do_bit as u8) << 1)
        | ((v.rd as u8) << 2)
        | ((v.ad as u8) << 3)
        | ((v.cd as u8) << 4);
    out.push(flags);
    out.push(v.edns_version);
    match v.ecs_src {
        Some(ecs) => {
            out.push(1);
            out.extend_from_slice(&ecs.family.to_le_bytes());
            out.extend_from_slice(&ecs.addr);
            out.push(ecs.prefix_len);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&v.extra_opts_hash.to_le_bytes());
    out
}

fn decode_verdict_key(bytes: &[u8]) -> Result<VerdictKey> {
    let mut r = bytes;
    let qname_len = crate::persist::read_u16(&mut r)? as usize;
    anyhow::ensure!(qname_len <= 253, "verdict key qname is too long");
    let mut qname = vec![0u8; qname_len];
    r.read_exact(&mut qname).context("read verdict qname")?;
    let qname = String::from_utf8(qname).context("verdict key qname is not UTF-8")?;
    let qtype = crate::persist::read_u16(&mut r)?;
    let qclass = crate::persist::read_u16(&mut r)?;
    let mut flags = [0u8; 1];
    r.read_exact(&mut flags).context("read verdict flags")?;
    anyhow::ensure!(
        flags[0] & !0x1f == 0,
        "unrecognised verdict key flags 0x{:02x}",
        flags[0]
    );
    let mut edns_version = [0u8; 1];
    r.read_exact(&mut edns_version)
        .context("read verdict EDNS version")?;

    let mut has_ecs = [0u8; 1];
    r.read_exact(&mut has_ecs)
        .context("read verdict ECS marker")?;
    let ecs_src = match has_ecs[0] {
        0 => None,
        1 => {
            let family = crate::persist::read_u16(&mut r)?;
            let mut addr = [0u8; 16];
            r.read_exact(&mut addr)
                .context("read verdict ECS address")?;
            let mut prefix_len = [0u8; 1];
            r.read_exact(&mut prefix_len)
                .context("read verdict ECS prefix")?;
            Some(crate::dns::EcsSrc {
                family,
                addr,
                prefix_len: prefix_len[0],
            })
        }
        other => anyhow::bail!("unrecognised verdict ECS marker {other}"),
    };
    let extra_opts_hash = crate::persist::read_u64(&mut r)?;
    anyhow::ensure!(r.is_empty(), "trailing bytes in verdict key");

    let flags = flags[0];
    Ok(VerdictKey {
        qname: Arc::from(qname),
        qtype,
        qclass,
        variant: QueryVariant {
            has_opt: flags & 0x01 != 0,
            do_bit: flags & 0x02 != 0,
            edns_version: edns_version[0],
            rd: flags & 0x04 != 0,
            ad: flags & 0x08 != 0,
            cd: flags & 0x10 != 0,
            ecs_src,
            extra_opts_hash,
        },
    })
}

#[derive(Debug)]
pub struct VerdictCache {
    inner: Option<Cache<VerdictKey, VerdictEntry, UnitWeighter, FxBuildHasher>>,
    /// TTL in seconds; 0 = entries never expire.
    ttl_secs: u64,
}

impl VerdictCache {
    pub fn new(cfg: Option<&VerdictCacheConfig>) -> Self {
        let Some(cfg) = cfg else {
            return Self {
                inner: None,
                ttl_secs: 0,
            };
        };
        if cfg.capacity == 0 {
            return Self {
                inner: None,
                ttl_secs: 0,
            };
        }

        // TTL is enforced only by the manual `is_expired` check below, not by the
        // cache map: a reload-from-disk carries each entry's original
        // `inserted_unix` deadline, which a map-level TTL clock (re-anchored at
        // reload) would diverge from anyway, so tracking it in the map too would
        // be pure overhead. (quick-cache has no map-level TTL regardless.)
        let cache = Cache::with(
            cfg.capacity,
            cfg.capacity as u64,
            UnitWeighter,
            FxBuildHasher,
            DefaultLifecycle::default(),
        );
        Self {
            inner: Some(cache),
            ttl_secs: cfg.ttl.as_secs(),
        }
    }

    pub fn enabled(&self) -> bool {
        self.inner.is_some()
    }

    /// `true` when an entry inserted at `inserted_unix` is past its deadline.
    /// Every entry (in-process or reloaded) is expired lazily here on read,
    /// against its own original `inserted_unix` deadline.
    fn is_expired(&self, inserted_unix: u64, now: u64) -> bool {
        self.ttl_secs > 0 && now >= inserted_unix.saturating_add(self.ttl_secs)
    }

    pub(crate) fn get(&self, key: &VerdictKey) -> Option<bool> {
        let entry = self.inner.as_ref()?.get(key)?;
        if self.is_expired(entry.inserted_unix, now_unix()) {
            return None;
        }
        Some(entry.is_primary)
    }

    pub(crate) fn add(&self, key: VerdictKey, is_primary: bool) {
        if let Some(cache) = &self.inner {
            cache.insert(
                key,
                VerdictEntry {
                    is_primary,
                    inserted_unix: now_unix(),
                },
            );
        }
    }

    /// Save live verdicts to `path` (atomic tmp + rename).
    ///
    /// `fingerprint` is the same config hash used by the DNS cache persist file;
    /// a verdict cache built under a different rule/fallback config is rejected
    /// on load rather than misapplied.
    pub fn save_to_file(&self, path: &Path, fingerprint: u64) -> Result<usize> {
        let Some(cache) = &self.inner else {
            return Ok(0);
        };
        let now = now_unix();

        let mut entries = Vec::new();
        for (k, v) in cache.iter() {
            if self.is_expired(v.inserted_unix, now) {
                continue;
            }
            entries.push((k, v));
        }

        let count = entries.len();
        atomic_write(path, |w| {
            crate::persist::write_header(w, PERSIST_MAGIC, fingerprint, count as u32)?;
            for (key, entry) in &entries {
                w.write_all(&entry.inserted_unix.to_le_bytes())?;
                w.write_all(&[entry.is_primary as u8])?;
                let key_bytes = encode_verdict_key(key);
                w.write_all(&(key_bytes.len() as u32).to_le_bytes())?;
                w.write_all(&key_bytes)?;
            }
            Ok(())
        })?;
        Ok(count)
    }

    /// Load verdicts from `path`, skipping entries past their original deadline.
    /// Returns the number of entries loaded.
    pub fn load_from_file(&self, path: &Path, fingerprint: u64) -> Result<usize> {
        let Some(cache) = &self.inner else {
            return Ok(0);
        };

        let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
        let mut r = BufReader::new(file);

        let count = crate::persist::read_and_check_header(
            &mut r,
            PERSIST_MAGIC,
            fingerprint,
            "verdict cache",
        )? as usize;
        let now = now_unix();
        let mut loaded = 0usize;
        for _ in 0..count {
            let inserted_unix = crate::persist::read_u64(&mut r)?;
            let mut flag = [0u8; 1];
            r.read_exact(&mut flag)?;
            let key_bytes = crate::persist::read_bytes(&mut r)?;

            if self.is_expired(inserted_unix, now) {
                continue;
            }
            let key = decode_verdict_key(&key_bytes).context("decode verdict key")?;
            cache.insert(
                key,
                VerdictEntry {
                    is_primary: flag[0] != 0,
                    inserted_unix,
                },
            );
            loaded += 1;
        }
        Ok(loaded)
    }
}
