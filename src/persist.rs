//! Atomic file writes and headers for the DNS response cache.

use anyhow::{Context, Result};
use std::fs::File;
use std::io::{BufWriter, Read, Write};
use std::path::Path;

/// Write a file atomically:
///   1. Create a sibling `<path>.tmp` file.
///   2. Call `write_fn` with a `BufWriter` over that file.
///   3. Flush and fsync the temporary file.
///   4. Rename the `.tmp` file over `path` and fsync its parent directory.
///
/// If `write_fn` returns an error the `.tmp` file is left in place for
/// diagnostics but the target `path` is not touched.
pub fn atomic_write<F>(path: &Path, write_fn: F) -> Result<()>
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

pub(crate) fn write_header(w: &mut impl Write, fingerprint: u64, count: u32) -> Result<()> {
    w.write_all(MAGIC)?;
    w.write_all(&fingerprint.to_le_bytes())?;
    w.write_all(&count.to_le_bytes())?;
    Ok(())
}

pub(crate) fn read_header(r: &mut impl Read, fingerprint: u64) -> Result<u32> {
    let mut magic = [0; MAGIC.len()];
    r.read_exact(&mut magic)?;
    anyhow::ensure!(magic == MAGIC, "unrecognised cache file");
    anyhow::ensure!(
        read_u64(r)? == fingerprint,
        "cache layout or configuration changed"
    );
    read_u32(r)
}

pub(crate) fn read_u16(r: &mut impl Read) -> Result<u16> {
    let mut buf = [0u8; 2];
    r.read_exact(&mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

pub(crate) fn read_u32(r: &mut impl Read) -> Result<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

pub(crate) fn read_u64(r: &mut impl Read) -> Result<u64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

pub(crate) fn read_bytes(r: &mut impl Read, buf: &mut Vec<u8>) -> Result<()> {
    // Each field is bounded by the DNS wire length.
    buf.resize(usize::from(read_u16(r)?), 0);
    r.read_exact(buf)?;
    Ok(())
}
