#![forbid(unsafe_code)]
//! Pure-safe ZIP reader for wheels and other module archives.
//!
//! `extract_zip_archive` is archive-agnostic so a later Go module fetch can
//! reuse it. `extract_wheel_zip` adds the PEP 376 `.dist-info/RECORD`
//! bijection on top.
//!
//! The Central Directory is the only source of uncompressed size, compressed
//! size, CRC-32, compression method, and local header offset. General-purpose
//! bit 3 data descriptors are ignored. Every offset uses `checked_add`.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
};

use flate2::read::DeflateDecoder;
use sha2::{Digest, Sha256};
use xqua_os::{Error, FileMode, Host, Result};

/// Compressed download cap for one wheel (`256 MiB`).
pub const MAX_WHEEL_BYTES: u64 = 256 * 1024 * 1024;
/// Cumulative unpacked cap for one wheel (`1 GiB`).
pub const MAX_WHEEL_UNPACKED_BYTES: u64 = 1024 * 1024 * 1024;
/// Central Directory entries allowed in one wheel.
pub const MAX_WHEEL_ENTRIES: u64 = 65_536;
/// Cap for a wheel `.dist-info/RECORD` body (`8 MiB`).
pub const MAX_WHEEL_RECORD_BYTES: u64 = 8 * 1024 * 1024;
/// Ratio guard starts after this much unpacked output (`1 MiB`).
pub const ZIP_RATIO_MIN_UNPACKED: u64 = 1_048_576;
/// Abort when `unpacked / compressed > ZIP_MAX_RATIO` past the floor.
pub const ZIP_MAX_RATIO: u64 = 100;
/// EOCD signature is at most 22 bytes plus a 65,535 byte comment from EOF.
const EOCD_SCAN_BYTES: usize = 65_557;

const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_EOCD64_LOC: u32 = 0x0706_4b50;
const SIG_EOCD64: u32 = 0x0606_4b50;
const SIG_CD: u32 = 0x0201_4b50;
const SIG_LFH: u32 = 0x0403_4b50;
const ZIP64_EXTRA_ID: u16 = 0x0001;

const METHOD_STORE: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
const GP_ENCRYPTED: u16 = 1 << 0;

const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

const CRC_TABLE: [u32; 256] = crc_table();

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        let idx = ((crc ^ u32::from(byte)) & 0xff) as usize;
        crc = CRC_TABLE[idx] ^ (crc >> 8);
    }
    crc
}

#[cfg(test)]
fn crc32_ieee(data: &[u8]) -> u32 {
    !crc32_update(0xffff_ffff, data)
}

/// Caps for [`extract_zip_archive`]. [`ZipLimits::wheel`] matches the wheel pins.
/// Callers such as a Go module fetch can substitute their own caps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZipLimits {
    /// Maximum archive length in bytes.
    pub max_archive_bytes: u64,
    /// Maximum cumulative unpacked bytes.
    pub max_unpacked_bytes: u64,
    /// Maximum Central Directory entries.
    pub max_entries: u64,
    /// Ratio numerator. Abort when unpacked/compressed exceeds this past the floor.
    pub max_ratio: u64,
    /// Unpacked bytes that must be crossed before the ratio guard applies.
    pub ratio_min_unpacked: u64,
    /// Maximum `.dist-info/RECORD` body. Ignored by [`extract_zip_archive`].
    pub max_record_bytes: u64,
}

impl ZipLimits {
    /// Wheel caps from the Python ecosystem pin.
    pub const fn wheel() -> Self {
        Self {
            max_archive_bytes: MAX_WHEEL_BYTES,
            max_unpacked_bytes: MAX_WHEEL_UNPACKED_BYTES,
            max_entries: MAX_WHEEL_ENTRIES,
            max_ratio: ZIP_MAX_RATIO,
            ratio_min_unpacked: ZIP_RATIO_MIN_UNPACKED,
            max_record_bytes: MAX_WHEEL_RECORD_BYTES,
        }
    }
}

impl Default for ZipLimits {
    fn default() -> Self {
        Self::wheel()
    }
}

/// One regular file written under the staging directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedFile {
    /// Archive-relative path using `/` separators.
    pub path: String,
    /// Uncompressed byte length.
    pub size: u64,
    /// IEEE CRC-32 of the uncompressed bytes.
    pub crc32: u32,
    /// SHA-256 of the uncompressed bytes.
    pub sha256: [u8; 32],
    /// Unix mode bit `0o111` when the archive carried a Unix mode.
    pub executable: bool,
}

/// Files materialized by [`extract_zip_archive`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedZip {
    /// Staging directory the caller created the parent of and must delete.
    pub staging: PathBuf,
    /// Regular files, sorted by path.
    pub files: Vec<ExtractedFile>,
    /// Directory entries, sorted by path, not included in `files`.
    pub directories: Vec<String>,
    /// Sum of uncompressed file sizes.
    pub unpacked_bytes: u64,
    /// Input archive length.
    pub archive_bytes: u64,
}

/// A wheel whose `.dist-info/RECORD` matches the extracted files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedWheel {
    /// Underlying archive extraction.
    pub zip: ExtractedZip,
    /// `{name}-{version}.dist-info` directory.
    pub dist_info: String,
    /// Path of the `RECORD` file inside the archive.
    pub record_path: String,
}

struct CdEntry {
    name_raw: Vec<u8>,
    path: String,
    is_dir: bool,
    executable: bool,
    method: u16,
    crc: u32,
    comp_size: u64,
    uncomp_size: u64,
    local_off: u64,
}

struct EndOfCentral {
    entries: u64,
    cd_size: u64,
    cd_offset: u64,
    /// First byte of the ZIP64 end record, or the classic EOCD when absent.
    meta_start: u64,
}

struct RangeSet {
    by_start: BTreeMap<u64, u64>,
}

impl RangeSet {
    fn new() -> Self {
        Self {
            by_start: BTreeMap::new(),
        }
    }

    fn insert(&mut self, start: u64, end: u64) -> Result<()> {
        if end <= start {
            return Ok(());
        }
        if let Some((_, &prev_end)) = self.by_start.range(..=start).next_back()
            && prev_end > start
        {
            return Err(too_large("overlapping local file ranges"));
        }
        if let Some((&next_start, _)) = self.by_start.range(start..).next()
            && next_start < end
        {
            return Err(too_large("overlapping local file ranges"));
        }
        self.by_start.insert(start, end);
        Ok(())
    }
}

fn corrupt(message: impl Into<String>) -> Error {
    Error::operational("pypi.zip_corrupt", message)
}

fn too_large(message: impl Into<String>) -> Error {
    Error::operational("pypi.zip_too_large", message)
}

fn unsafe_entry(message: impl Into<String>) -> Error {
    Error::invariant("pypi.zip_unsafe_entry", message)
}

fn record_mismatch(message: impl Into<String>) -> Error {
    Error::operational("py.record_mismatch", message)
}

fn add_usize(left: usize, right: usize) -> Result<usize> {
    left.checked_add(right)
        .ok_or_else(|| corrupt("offset overflow"))
}

fn add_u64(left: u64, right: u64) -> Result<u64> {
    left.checked_add(right)
        .ok_or_else(|| corrupt("offset overflow"))
}

fn read_array<const N: usize>(buf: &[u8], at: usize) -> Result<[u8; N]> {
    let end = add_usize(at, N)?;
    let slice = buf
        .get(at..end)
        .ok_or_else(|| corrupt("truncated zip field"))?;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}

fn read_u16(buf: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(read_array(buf, at)?))
}

fn read_u32(buf: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(read_array(buf, at)?))
}

fn read_u64(buf: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(read_array(buf, at)?))
}

fn as_usize(offset: u64) -> Result<usize> {
    usize::try_from(offset).map_err(|_| corrupt("offset overflow"))
}

/// Extract a ZIP archive into `staging`.
///
/// `staging` is created if needed. The caller owns it and removes it after
/// publishing or on failure. Compression methods other than store (`0`) and
/// deflate (`8`) are rejected. Encrypted entries, unsafe paths, symlinks,
/// overlapping local ranges, and zip bombs are rejected.
pub fn extract_zip_archive(
    host: &Host<'_>,
    archive_bytes: &[u8],
    staging: &Path,
    limits: &ZipLimits,
) -> Result<ExtractedZip> {
    let archive_len = u64::try_from(archive_bytes.len()).unwrap_or(u64::MAX);
    if archive_len > limits.max_archive_bytes {
        return Err(too_large("archive exceeds the compressed cap"));
    }
    host.fs
        .create_dir_all(staging)
        .map_err(|err| Error::from_io("pypi.zip_extract", err))?;
    host.fp
        .check("pypi.zip.after_staging")
        .map_err(Error::from_fault)?;

    let end = parse_eocd(archive_bytes)?;
    if end.entries > limits.max_entries {
        return Err(too_large("archive exceeds the entry cap"));
    }
    let cd_end = add_u64(end.cd_offset, end.cd_size)?;
    if cd_end > end.meta_start || end.meta_start > archive_len {
        return Err(corrupt(
            "central directory overlaps the end of central directory",
        ));
    }
    let entries = parse_central_directory(archive_bytes, &end)?;
    let mut ranges = RangeSet::new();
    ranges.insert(end.cd_offset, cd_end)?;
    ranges.insert(end.meta_start, archive_len)?;

    let mut files = Vec::new();
    let mut directories = Vec::new();
    let mut seen = BTreeSet::new();
    let mut unpacked = 0u64;
    let mut unique_compressed = 0u64;

    for entry in &entries {
        if !seen.insert(entry.path.clone()) {
            return Err(unsafe_entry(format!("duplicate path {}", entry.path)));
        }
        let (header_start, data_start, data_end, local_name) =
            local_data_range(archive_bytes, entry)?;
        ranges.insert(header_start, data_end)?;
        if local_name != entry.name_raw.as_slice() {
            return Err(corrupt(
                "local file name does not match the central directory",
            ));
        }
        let next_unique = add_u64(unique_compressed, entry.comp_size)?;
        if entry.is_dir {
            if entry.uncomp_size != 0 || entry.comp_size != 0 {
                return Err(corrupt("directory entry has a payload"));
            }
            if entry.crc != 0 {
                return Err(corrupt("directory CRC-32 mismatch"));
            }
            let dir_path = staging_path(staging, &entry.path);
            host.fs
                .create_dir_all(&dir_path)
                .map_err(|err| Error::from_io("pypi.zip_extract", err))?;
            directories.push(entry.path.clone());
            unique_compressed = next_unique;
            continue;
        }
        let declared = add_u64(unpacked, entry.uncomp_size)?;
        if declared > limits.max_unpacked_bytes {
            return Err(too_large("unpacked archive exceeds the cap"));
        }
        let payload = archive_bytes
            .get(as_usize(data_start)?..as_usize(data_end)?)
            .ok_or_else(|| corrupt("local data exceeds archive"))?;
        let dest = staging_path(staging, &entry.path);
        if let Some(parent) = dest.parent() {
            host.fs
                .create_dir_all(parent)
                .map_err(|err| Error::from_io("pypi.zip_extract", err))?;
        }
        let sha256 = write_member(host, payload, entry, &dest, limits, unpacked, next_unique)?;
        unpacked = declared;
        unique_compressed = next_unique;
        files.push(ExtractedFile {
            path: entry.path.clone(),
            size: entry.uncomp_size,
            crc32: entry.crc,
            sha256,
            executable: entry.executable,
        });
    }

    files.sort_by(|left, right| left.path.cmp(&right.path));
    directories.sort();
    Ok(ExtractedZip {
        staging: staging.to_path_buf(),
        files,
        directories,
        unpacked_bytes: unpacked,
        archive_bytes: archive_len,
    })
}

/// Extract a wheel and require a strict `.dist-info/RECORD` bijection.
///
/// Every non-`RECORD` file must be listed with `sha256=<urlsafe-b64-nopad>`
/// and the decimal byte size. Missing `RECORD`, unlisted archive files, and
/// listed files that were not extracted fail with `py.record_mismatch`.
pub fn extract_wheel_zip(
    host: &Host<'_>,
    archive_bytes: &[u8],
    staging: &Path,
    limits: &ZipLimits,
) -> Result<ExtractedWheel> {
    let extracted = extract_zip_archive(host, archive_bytes, staging, limits)?;
    let record = find_record(&extracted.files)?;
    if record.size > limits.max_record_bytes {
        return Err(too_large("RECORD exceeds the cap"));
    }
    let record_path = record.path.clone();
    let dist_info = record_path
        .rsplit_once('/')
        .map(|(dir, _)| dir.to_string())
        .ok_or_else(|| record_mismatch("wheel is missing .dist-info/RECORD"))?;
    let bytes = read_capped(
        host,
        &staging_path(staging, &record_path),
        limits.max_record_bytes,
    )?;
    let mut text = std::str::from_utf8(&bytes)
        .map_err(|_| record_mismatch("RECORD is not UTF-8"))?
        .to_string();
    if let Some(stripped) = text.strip_prefix('\u{feff}') {
        text = stripped.to_string();
    }
    let listed = parse_record(&text)?;
    enforce_record_bijection(&extracted.files, &record_path, &listed)?;
    Ok(ExtractedWheel {
        zip: extracted,
        dist_info,
        record_path,
    })
}

fn parse_eocd(archive: &[u8]) -> Result<EndOfCentral> {
    if archive.len() < 22 {
        return Err(corrupt("missing end of central directory"));
    }
    let window_start = archive.len().saturating_sub(EOCD_SCAN_BYTES);
    let mut pos = archive.len() - 22;
    let eocd_pos = loop {
        if read_u32(archive, pos)? == SIG_EOCD {
            let comment_len = usize::from(read_u16(archive, add_usize(pos, 20)?)?);
            let end = add_usize(pos, 22).and_then(|base| add_usize(base, comment_len));
            if end == Ok(archive.len()) {
                break pos;
            }
        }
        if pos == window_start {
            return Err(corrupt("missing end of central directory"));
        }
        pos -= 1;
    };

    let disk = read_u16(archive, add_usize(eocd_pos, 4)?)?;
    let cd_disk = read_u16(archive, add_usize(eocd_pos, 6)?)?;
    let entries_disk = read_u16(archive, add_usize(eocd_pos, 8)?)?;
    let entries_16 = read_u16(archive, add_usize(eocd_pos, 10)?)?;
    let cd_size_32 = read_u32(archive, add_usize(eocd_pos, 12)?)?;
    let cd_off_32 = read_u32(archive, add_usize(eocd_pos, 16)?)?;
    let need_zip64 = disk == u16::MAX
        || cd_disk == u16::MAX
        || entries_disk == u16::MAX
        || entries_16 == u16::MAX
        || cd_size_32 == u32::MAX
        || cd_off_32 == u32::MAX;
    if !need_zip64 && (disk != 0 || cd_disk != 0) {
        return Err(corrupt("multi-disk zip is not supported"));
    }
    if !need_zip64 && entries_disk != entries_16 {
        return Err(corrupt("central directory entry count mismatch"));
    }

    let (entries, cd_size, cd_offset, meta_start) = if need_zip64 {
        let locator = eocd_pos
            .checked_sub(20)
            .ok_or_else(|| corrupt("missing ZIP64 locator"))?;
        if read_u32(archive, locator)? != SIG_EOCD64_LOC {
            return Err(corrupt("missing ZIP64 locator"));
        }
        let loc_disk = read_u32(archive, add_usize(locator, 4)?)?;
        let zip64_off = read_u64(archive, add_usize(locator, 8)?)?;
        let disks = read_u32(archive, add_usize(locator, 16)?)?;
        if loc_disk != 0 || disks > 1 {
            return Err(corrupt("multi-disk zip is not supported"));
        }
        let parsed = parse_zip64_eocd(archive, zip64_off, locator)?;
        let entries = if entries_16 == u16::MAX {
            parsed.0
        } else {
            u64::from(entries_16)
        };
        let cd_size = if cd_size_32 == u32::MAX {
            parsed.1
        } else {
            u64::from(cd_size_32)
        };
        let cd_offset = if cd_off_32 == u32::MAX {
            parsed.2
        } else {
            u64::from(cd_off_32)
        };
        (entries, cd_size, cd_offset, zip64_off)
    } else {
        (
            u64::from(entries_16),
            u64::from(cd_size_32),
            u64::from(cd_off_32),
            u64::try_from(eocd_pos).map_err(|_| corrupt("offset overflow"))?,
        )
    };

    Ok(EndOfCentral {
        entries,
        cd_size,
        cd_offset,
        meta_start,
    })
}

fn parse_zip64_eocd(archive: &[u8], offset: u64, locator: usize) -> Result<(u64, u64, u64)> {
    let at = as_usize(offset)?;
    let fixed_end = add_usize(at, 56)?;
    if fixed_end > archive.len() {
        return Err(corrupt("truncated ZIP64 end of central directory"));
    }
    if read_u32(archive, at)? != SIG_EOCD64 {
        return Err(corrupt("missing ZIP64 end of central directory"));
    }
    let rec_size = read_u64(archive, add_usize(at, 4)?)?;
    let total = add_u64(12, rec_size)?;
    if total < 56 {
        return Err(corrupt("ZIP64 end of central directory is short"));
    }
    let record_end = add_u64(offset, total)?;
    let locator_pos = u64::try_from(locator).map_err(|_| corrupt("offset overflow"))?;
    if record_end > locator_pos {
        return Err(corrupt(
            "ZIP64 end of central directory overlaps its locator",
        ));
    }
    let archive_len = u64::try_from(archive.len()).unwrap_or(u64::MAX);
    if record_end > archive_len {
        return Err(corrupt("truncated ZIP64 end of central directory"));
    }
    let disk = read_u32(archive, add_usize(at, 16)?)?;
    let cd_disk = read_u32(archive, add_usize(at, 20)?)?;
    if disk != 0 || cd_disk != 0 {
        return Err(corrupt("multi-disk zip is not supported"));
    }
    let entries = read_u64(archive, add_usize(at, 32)?)?;
    let cd_size = read_u64(archive, add_usize(at, 40)?)?;
    let cd_off = read_u64(archive, add_usize(at, 48)?)?;
    Ok((entries, cd_size, cd_off))
}

fn parse_central_directory(archive: &[u8], end: &EndOfCentral) -> Result<Vec<CdEntry>> {
    let mut cursor = as_usize(end.cd_offset)?;
    let cd_end = as_usize(add_u64(end.cd_offset, end.cd_size)?)?;
    if cd_end > archive.len() {
        return Err(corrupt("truncated central directory"));
    }
    let mut entries = Vec::new();
    let mut seen = 0u64;
    while seen < end.entries {
        if cursor >= cd_end {
            return Err(corrupt("central directory ended early"));
        }
        if read_u32(archive, cursor)? != SIG_CD {
            return Err(corrupt("bad central directory signature"));
        }
        let flags = read_u16(archive, add_usize(cursor, 8)?)?;
        let method = read_u16(archive, add_usize(cursor, 10)?)?;
        let crc = read_u32(archive, add_usize(cursor, 16)?)?;
        let comp_32 = read_u32(archive, add_usize(cursor, 20)?)?;
        let uncomp_32 = read_u32(archive, add_usize(cursor, 24)?)?;
        let name_len = usize::from(read_u16(archive, add_usize(cursor, 28)?)?);
        let extra_len = usize::from(read_u16(archive, add_usize(cursor, 30)?)?);
        let comment_len = usize::from(read_u16(archive, add_usize(cursor, 32)?)?);
        let disk = read_u16(archive, add_usize(cursor, 34)?)?;
        let ext_attr = read_u32(archive, add_usize(cursor, 38)?)?;
        let local_32 = read_u32(archive, add_usize(cursor, 42)?)?;
        let name_at = add_usize(cursor, 46)?;
        let extra_at = add_usize(name_at, name_len)?;
        let comment_at = add_usize(extra_at, extra_len)?;
        let next = add_usize(comment_at, comment_len)?;
        if next > cd_end {
            return Err(corrupt("central directory entry exceeds directory"));
        }
        if flags & GP_ENCRYPTED != 0 {
            return Err(corrupt("encrypted zip entries are not supported"));
        }
        if method != METHOD_STORE && method != METHOD_DEFLATE {
            return Err(corrupt("unsupported compression method"));
        }
        if disk != 0 && disk != u16::MAX {
            return Err(corrupt("multi-disk zip is not supported"));
        }
        let name_raw = archive[name_at..extra_at].to_vec();
        let extra = &archive[extra_at..comment_at];
        let (comp_size, uncomp_size, local_off) =
            apply_zip64_extra(extra, comp_32, uncomp_32, local_32, disk)?;
        let (path, is_dir) = normalize_zip_path(&name_raw)?;
        let executable = classify_mode(ext_attr, is_dir)?;
        entries.push(CdEntry {
            name_raw,
            path,
            is_dir,
            executable,
            method,
            crc,
            comp_size,
            uncomp_size,
            local_off,
        });
        cursor = next;
        seen = add_u64(seen, 1)?;
    }
    if cursor != cd_end {
        return Err(corrupt("central directory has trailing bytes"));
    }
    Ok(entries)
}

fn apply_zip64_extra(
    extra: &[u8],
    comp_32: u32,
    uncomp_32: u32,
    local_32: u32,
    disk: u16,
) -> Result<(u64, u64, u64)> {
    let mut comp = u64::from(comp_32);
    let mut uncomp = u64::from(uncomp_32);
    let mut local_off = u64::from(local_32);
    let need =
        comp_32 == u32::MAX || uncomp_32 == u32::MAX || local_32 == u32::MAX || disk == u16::MAX;
    if !need {
        return Ok((comp, uncomp, local_off));
    }
    let data = zip64_extra(extra)?;
    let mut at = 0usize;
    if uncomp_32 == u32::MAX {
        uncomp = read_u64(data, at)?;
        at = add_usize(at, 8)?;
    }
    if comp_32 == u32::MAX {
        comp = read_u64(data, at)?;
        at = add_usize(at, 8)?;
    }
    if local_32 == u32::MAX {
        local_off = read_u64(data, at)?;
        at = add_usize(at, 8)?;
    }
    if disk == u16::MAX {
        let disk64 = read_u32(data, at)?;
        at = add_usize(at, 4)?;
        if disk64 != 0 {
            return Err(corrupt("multi-disk zip is not supported"));
        }
    }
    if at > data.len() {
        return Err(corrupt("truncated ZIP64 extra field"));
    }
    Ok((comp, uncomp, local_off))
}

fn zip64_extra(extra: &[u8]) -> Result<&[u8]> {
    let mut at = 0usize;
    while at < extra.len() {
        let id = read_u16(extra, at)?;
        let size = usize::from(read_u16(extra, add_usize(at, 2)?)?);
        let data_at = add_usize(at, 4)?;
        let next = add_usize(data_at, size)?;
        if next > extra.len() {
            return Err(corrupt("truncated extra field"));
        }
        if id == ZIP64_EXTRA_ID {
            return Ok(&extra[data_at..next]);
        }
        at = next;
    }
    Err(corrupt("missing ZIP64 extra field"))
}

fn normalize_zip_path(raw: &[u8]) -> Result<(String, bool)> {
    if raw.contains(&0) {
        return Err(unsafe_entry("path contains NUL"));
    }
    if raw.contains(&b'\\') {
        return Err(unsafe_entry("path contains a backslash"));
    }
    let text = std::str::from_utf8(raw).map_err(|_| unsafe_entry("path is not UTF-8"))?;
    if text.starts_with('/') {
        return Err(unsafe_entry("path is absolute"));
    }
    let is_dir = text.ends_with('/');
    let trimmed = text.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(unsafe_entry("path is empty"));
    }
    if has_drive_prefix(trimmed) {
        return Err(unsafe_entry("path has a Windows drive prefix"));
    }
    for component in trimmed.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(unsafe_entry("path escapes the archive root"));
        }
        if has_drive_prefix(component) {
            return Err(unsafe_entry("path has a Windows drive prefix"));
        }
    }
    Ok((trimmed.to_string(), is_dir))
}

fn has_drive_prefix(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Returns whether the file is executable. Directories and regular files pass.
fn classify_mode(ext_attr: u32, is_dir_name: bool) -> Result<bool> {
    let mode = ext_attr >> 16;
    let fmt = mode & S_IFMT;
    if fmt == S_IFLNK {
        return Err(unsafe_entry("symlink entry"));
    }
    if fmt != 0 && fmt != S_IFREG && fmt != S_IFDIR {
        return Err(unsafe_entry("non-regular file mode"));
    }
    if is_dir_name && fmt == S_IFREG {
        return Err(unsafe_entry("directory name has a regular file mode"));
    }
    if !is_dir_name && fmt == S_IFDIR {
        return Err(unsafe_entry("file name has a directory mode"));
    }
    Ok(mode & 0o111 != 0)
}

fn local_data_range<'a>(archive: &'a [u8], entry: &CdEntry) -> Result<(u64, u64, u64, &'a [u8])> {
    let start = as_usize(entry.local_off)?;
    if read_u32(archive, start)? != SIG_LFH {
        return Err(corrupt("bad local file header signature"));
    }
    let name_len = usize::from(read_u16(archive, add_usize(start, 26)?)?);
    let extra_len = usize::from(read_u16(archive, add_usize(start, 28)?)?);
    let name_at = add_usize(start, 30)?;
    let name_end = add_usize(name_at, name_len)?;
    let data_at = add_usize(name_end, extra_len)?;
    let name = archive
        .get(name_at..name_end)
        .ok_or_else(|| corrupt("truncated local file header"))?;
    let data_at_u = u64::try_from(data_at).map_err(|_| corrupt("offset overflow"))?;
    let data_end = add_u64(data_at_u, entry.comp_size)?;
    let archive_len = u64::try_from(archive.len()).unwrap_or(u64::MAX);
    if data_end > archive_len {
        return Err(corrupt("local data exceeds archive"));
    }
    let data_end_usize = as_usize(data_end)?;
    if archive.get(data_at..data_end_usize).is_none() {
        return Err(corrupt("local data exceeds archive"));
    }
    Ok((entry.local_off, data_at_u, data_end, name))
}

fn write_member(
    host: &Host<'_>,
    payload: &[u8],
    entry: &CdEntry,
    dest: &Path,
    limits: &ZipLimits,
    unpacked_so_far: u64,
    unique_compressed: u64,
) -> Result<[u8; 32]> {
    if entry.method == METHOD_STORE && entry.comp_size != entry.uncomp_size {
        return Err(corrupt("stored entry size mismatch"));
    }
    if u64::try_from(payload.len()).unwrap_or(u64::MAX) != entry.comp_size {
        return Err(corrupt("local data size mismatch"));
    }
    let room = limits.max_unpacked_bytes.saturating_sub(unpacked_so_far);
    let allow = if entry.uncomp_size > room {
        room.saturating_add(1)
    } else {
        entry.uncomp_size
    };
    let compressed = Cursor::new(payload).take(entry.comp_size);
    let mut writer = host
        .fs
        .create_writer(dest, FileMode::Private)
        .map_err(|err| Error::from_io("pypi.zip_extract", err))?;
    let digest = if entry.method == METHOD_STORE {
        let mut limited = compressed.take(allow);
        stream_member(
            &mut limited,
            &mut *writer,
            entry,
            limits,
            unpacked_so_far,
            unique_compressed,
        )?
    } else {
        let mut decoder = DeflateDecoder::new(compressed).take(allow);
        stream_member(
            &mut decoder,
            &mut *writer,
            entry,
            limits,
            unpacked_so_far,
            unique_compressed,
        )?
    };
    drop(writer);
    Ok(digest)
}

fn stream_member(
    reader: &mut dyn Read,
    writer: &mut dyn Write,
    entry: &CdEntry,
    limits: &ZipLimits,
    unpacked_so_far: u64,
    unique_compressed: u64,
) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut crc = 0xffff_ffffu32;
    let mut written = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = reader
            .read(&mut buf)
            .map_err(|err| corrupt(format!("zip payload could not be read: {err}")))?;
        if read == 0 {
            break;
        }
        let chunk = &buf[..read];
        written = add_u64(written, u64::try_from(read).unwrap_or(u64::MAX))?;
        if written > entry.uncomp_size {
            return Err(corrupt("uncompressed data exceeds central directory size"));
        }
        let unpacked_now = add_u64(unpacked_so_far, written)?;
        check_budget(limits, unpacked_now, unique_compressed)?;
        crc = crc32_update(crc, chunk);
        hasher.update(chunk);
        writer
            .write_all(chunk)
            .map_err(|err| Error::from_io("pypi.zip_extract", err))?;
    }
    if written != entry.uncomp_size {
        return Err(corrupt(
            "uncompressed size does not match central directory",
        ));
    }
    let got = !crc;
    if got != entry.crc {
        return Err(corrupt("CRC-32 does not match central directory"));
    }
    let finished = hasher.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&finished);
    Ok(digest)
}

fn check_budget(limits: &ZipLimits, unpacked: u64, unique_compressed: u64) -> Result<()> {
    if unpacked > limits.max_unpacked_bytes {
        return Err(too_large("unpacked archive exceeds the cap"));
    }
    if unpacked > limits.ratio_min_unpacked
        && unpacked / unique_compressed.max(1) > limits.max_ratio
    {
        return Err(too_large("compression ratio exceeds the cap"));
    }
    Ok(())
}

fn staging_path(staging: &Path, rel: &str) -> PathBuf {
    let mut path = staging.to_path_buf();
    for component in rel.split('/') {
        path.push(component);
    }
    path
}

fn find_record(files: &[ExtractedFile]) -> Result<&ExtractedFile> {
    let mut found: Option<&ExtractedFile> = None;
    for file in files {
        if dist_info_record(&file.path).is_some() {
            if found.is_some() {
                return Err(record_mismatch("wheel has more than one RECORD"));
            }
            found = Some(file);
        }
    }
    found.ok_or_else(|| record_mismatch("wheel is missing .dist-info/RECORD"))
}

fn dist_info_record(path: &str) -> Option<&str> {
    let (dir, file) = path.rsplit_once('/')?;
    if file != "RECORD" || dir.contains('/') || !dir.ends_with(".dist-info") {
        return None;
    }
    let stem_len = dir.len().checked_sub(".dist-info".len())?;
    let stem = &dir[..stem_len];
    if stem.is_empty() || stem.ends_with('.') {
        return None;
    }
    Some(dir)
}

fn read_capped(host: &Host<'_>, path: &Path, max: u64) -> Result<Vec<u8>> {
    let mut reader = host
        .fs
        .open_read(path)
        .map_err(|err| Error::from_io("pypi.zip_extract", err))?;
    let mut limited = (&mut reader).take(max.saturating_add(1));
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|err| Error::from_io("pypi.zip_extract", err))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max {
        return Err(too_large("RECORD exceeds the cap"));
    }
    Ok(buf)
}

struct RecordRow {
    hash: String,
    size: String,
}

fn parse_record(text: &str) -> Result<BTreeMap<String, RecordRow>> {
    let mut rows = BTreeMap::new();
    for raw in text.split('\n') {
        let line = raw.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let (encoded, hash, size) = split_record_fields(line)?;
        let path = percent_decode(&encoded)?;
        if rows.insert(path, RecordRow { hash, size }).is_some() {
            return Err(record_mismatch("RECORD lists a path more than once"));
        }
    }
    Ok(rows)
}

fn split_record_fields(line: &str) -> Result<(String, String, String)> {
    if !line.starts_with('"') {
        let mut parts = line.splitn(3, ',');
        let path = parts
            .next()
            .ok_or_else(|| record_mismatch("RECORD row is missing columns"))?;
        let hash = parts
            .next()
            .ok_or_else(|| record_mismatch("RECORD row is missing columns"))?;
        let size = parts
            .next()
            .ok_or_else(|| record_mismatch("RECORD row is missing columns"))?;
        return Ok((path.to_string(), hash.to_string(), size.to_string()));
    }
    let bytes = line.as_bytes();
    let mut path = Vec::new();
    let mut index = 1usize;
    loop {
        if index >= bytes.len() {
            return Err(record_mismatch("RECORD row has an unclosed quote"));
        }
        if bytes[index] == b'"' {
            let next = index.saturating_add(1);
            if next < bytes.len() && bytes[next] == b'"' {
                path.push(b'"');
                index = add_usize(next, 1)?;
                continue;
            }
            index = add_usize(index, 1)?;
            break;
        }
        path.push(bytes[index]);
        index = add_usize(index, 1)?;
    }
    if index >= bytes.len() || bytes[index] != b',' {
        return Err(record_mismatch("RECORD row is missing columns"));
    }
    index = add_usize(index, 1)?;
    let rest = std::str::from_utf8(&bytes[index..])
        .map_err(|_| record_mismatch("RECORD row is not UTF-8"))?;
    let mut parts = rest.splitn(2, ',');
    let hash = parts
        .next()
        .ok_or_else(|| record_mismatch("RECORD row is missing columns"))?;
    let size = parts
        .next()
        .ok_or_else(|| record_mismatch("RECORD row is missing columns"))?;
    let path = String::from_utf8(path).map_err(|_| record_mismatch("RECORD path is not UTF-8"))?;
    Ok((path, hash.to_string(), size.to_string()))
}

fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hi_at = add_usize(index, 1)?;
            let lo_at = add_usize(index, 2)?;
            if lo_at >= bytes.len() {
                return Err(record_mismatch("RECORD path has a bad escape"));
            }
            let hi = hex_nibble(bytes[hi_at])?;
            let lo = hex_nibble(bytes[lo_at])?;
            out.push((hi << 4) | lo);
            index = add_usize(lo_at, 1)?;
        } else {
            out.push(bytes[index]);
            index = add_usize(index, 1)?;
        }
    }
    String::from_utf8(out).map_err(|_| record_mismatch("RECORD path is not UTF-8"))
}

fn hex_nibble(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(record_mismatch("RECORD path has a bad escape")),
    }
}

fn enforce_record_bijection(
    files: &[ExtractedFile],
    record_path: &str,
    listed: &BTreeMap<String, RecordRow>,
) -> Result<()> {
    if !listed.contains_key(record_path) {
        return Err(record_mismatch("RECORD does not list itself"));
    }
    let mut present = BTreeSet::new();
    for file in files {
        present.insert(file.path.as_str());
        let Some(row) = listed.get(&file.path) else {
            return Err(record_mismatch(format!(
                "{} is not listed in RECORD",
                file.path
            )));
        };
        let expect = format!("sha256={}", urlsafe_b64_nopad(&file.sha256));
        let size = file.size.to_string();
        if file.path == record_path {
            if !row.hash.is_empty() && row.hash != expect {
                return Err(record_mismatch(format!(
                    "RECORD hash mismatch for {}",
                    file.path
                )));
            }
            if !row.size.is_empty() && row.size != size {
                return Err(record_mismatch(format!(
                    "RECORD size mismatch for {}",
                    file.path
                )));
            }
            continue;
        }
        if row.hash != expect {
            return Err(record_mismatch(format!(
                "RECORD hash mismatch for {}",
                file.path
            )));
        }
        if row.size != size {
            return Err(record_mismatch(format!(
                "RECORD size mismatch for {}",
                file.path
            )));
        }
    }
    for path in listed.keys() {
        if !present.contains(path.as_str()) {
            return Err(record_mismatch(format!(
                "RECORD lists {path} which is not in the archive"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let finished = Sha256::digest(data);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&finished);
    digest
}

fn urlsafe_b64_nopad(data: &[u8]) -> String {
    const ALPH: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut index = 0usize;
    while index + 3 <= data.len() {
        let assembled = (u32::from(data[index]) << 16)
            | (u32::from(data[index + 1]) << 8)
            | u32::from(data[index + 2]);
        out.push(ALPH[((assembled >> 18) & 63) as usize] as char);
        out.push(ALPH[((assembled >> 12) & 63) as usize] as char);
        out.push(ALPH[((assembled >> 6) & 63) as usize] as char);
        out.push(ALPH[(assembled & 63) as usize] as char);
        index += 3;
    }
    let rest = data.len() - index;
    if rest == 1 {
        let assembled = u32::from(data[index]) << 16;
        out.push(ALPH[((assembled >> 18) & 63) as usize] as char);
        out.push(ALPH[((assembled >> 12) & 63) as usize] as char);
    } else if rest == 2 {
        let assembled = (u32::from(data[index]) << 16) | (u32::from(data[index + 1]) << 8);
        out.push(ALPH[((assembled >> 18) & 63) as usize] as char);
        out.push(ALPH[((assembled >> 12) & 63) as usize] as char);
        out.push(ALPH[((assembled >> 6) & 63) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::{io::Write, path::PathBuf};

    use flate2::{Compression, write::DeflateEncoder};
    use xqua_os::Host;

    use super::{
        ExtractedWheel, ZipLimits, crc32_ieee, extract_wheel_zip, extract_zip_archive,
        sha256_digest, urlsafe_b64_nopad,
    };

    #[derive(Debug)]
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            Self(xqua_test_support::scratch(tag))
        }

        fn staging(&self) -> PathBuf {
            self.0.join("stage")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    struct Entry {
        name: Vec<u8>,
        method: u16,
        flags: u16,
        unix_mode: u32,
        crc: u32,
        uncomp_size: u32,
        payload: Vec<u8>,
        data_descriptor: bool,
        local_offset_override: Option<u32>,
    }

    fn stored(name: &str, data: &[u8], unix_mode: u32) -> Entry {
        Entry {
            name: name.as_bytes().to_vec(),
            method: 0,
            flags: 0,
            unix_mode,
            crc: crc32_ieee(data),
            uncomp_size: data.len() as u32,
            payload: data.to_vec(),
            data_descriptor: false,
            local_offset_override: None,
        }
    }

    fn push_u16(buf: &mut Vec<u8>, value: u16) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(buf: &mut Vec<u8>, value: u32) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u64(buf: &mut Vec<u8>, value: u64) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn build_zip(entries: &[Entry], zip64: bool) -> Vec<u8> {
        let mut local = Vec::new();
        let mut central = Vec::new();
        for entry in entries {
            let offset = u32::try_from(local.len()).expect("test archive fits u32");
            let cd_offset = entry.local_offset_override.unwrap_or(offset);
            push_u32(&mut local, 0x0403_4b50);
            push_u16(&mut local, 20);
            push_u16(&mut local, entry.flags);
            push_u16(&mut local, entry.method);
            push_u16(&mut local, 0);
            push_u16(&mut local, 0);
            if entry.data_descriptor {
                push_u32(&mut local, 0);
                push_u32(&mut local, 0);
                push_u32(&mut local, 0);
            } else {
                push_u32(&mut local, entry.crc);
                push_u32(&mut local, entry.payload.len() as u32);
                push_u32(&mut local, entry.uncomp_size);
            }
            push_u16(&mut local, entry.name.len() as u16);
            push_u16(&mut local, 0);
            local.extend_from_slice(&entry.name);
            local.extend_from_slice(&entry.payload);
            if entry.data_descriptor {
                push_u32(&mut local, 0x0807_4b50);
                push_u32(&mut local, entry.crc);
                push_u32(&mut local, entry.payload.len() as u32);
                push_u32(&mut local, entry.uncomp_size);
            }

            let made_by = if entry.unix_mode == 0 {
                20u16
            } else {
                (3u16 << 8) | 45
            };
            push_u32(&mut central, 0x0201_4b50);
            push_u16(&mut central, made_by);
            push_u16(&mut central, 20);
            push_u16(&mut central, entry.flags);
            push_u16(&mut central, entry.method);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u32(&mut central, entry.crc);
            if zip64 {
                push_u32(&mut central, u32::MAX);
                push_u32(&mut central, u32::MAX);
            } else {
                push_u32(&mut central, entry.payload.len() as u32);
                push_u32(&mut central, entry.uncomp_size);
            }
            push_u16(&mut central, entry.name.len() as u16);
            if zip64 {
                push_u16(&mut central, 4 + 24);
            } else {
                push_u16(&mut central, 0);
            }
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u16(&mut central, 0);
            push_u32(&mut central, entry.unix_mode << 16);
            if zip64 {
                push_u32(&mut central, u32::MAX);
            } else {
                push_u32(&mut central, cd_offset);
            }
            central.extend_from_slice(&entry.name);
            if zip64 {
                push_u16(&mut central, 0x0001);
                push_u16(&mut central, 24);
                push_u64(&mut central, u64::from(entry.uncomp_size));
                push_u64(&mut central, entry.payload.len() as u64);
                push_u64(&mut central, u64::from(cd_offset));
            }
        }

        let cd_offset = local.len() as u64;
        let cd_size = central.len() as u64;
        let mut out = local;
        out.extend_from_slice(&central);
        if zip64 {
            let zip64_off = out.len() as u64;
            push_u32(&mut out, 0x0606_4b50);
            push_u64(&mut out, 44);
            push_u16(&mut out, (3u16 << 8) | 45);
            push_u16(&mut out, 45);
            push_u32(&mut out, 0);
            push_u32(&mut out, 0);
            push_u64(&mut out, entries.len() as u64);
            push_u64(&mut out, entries.len() as u64);
            push_u64(&mut out, cd_size);
            push_u64(&mut out, cd_offset);
            push_u32(&mut out, 0x0706_4b50);
            push_u32(&mut out, 0);
            push_u64(&mut out, zip64_off);
            push_u32(&mut out, 1);
            push_u32(&mut out, 0x0605_4b50);
            push_u16(&mut out, u16::MAX);
            push_u16(&mut out, u16::MAX);
            push_u16(&mut out, u16::MAX);
            push_u16(&mut out, u16::MAX);
            push_u32(&mut out, u32::MAX);
            push_u32(&mut out, u32::MAX);
            push_u16(&mut out, 0);
        } else {
            push_u32(&mut out, 0x0605_4b50);
            push_u16(&mut out, 0);
            push_u16(&mut out, 0);
            push_u16(&mut out, entries.len() as u16);
            push_u16(&mut out, entries.len() as u16);
            push_u32(&mut out, cd_size as u32);
            push_u32(&mut out, cd_offset as u32);
            push_u16(&mut out, 0);
        }
        out
    }

    fn record_encode(path: &str) -> String {
        let mut out = String::new();
        for byte in path.bytes() {
            let plain =
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/');
            if plain {
                out.push(byte as char);
            } else {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.push('%');
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 0xf) as usize] as char);
            }
        }
        out
    }

    fn record_line(path: &str, data: &[u8]) -> String {
        let digest = sha256_digest(data);
        format!(
            "{},sha256={},{}",
            record_encode(path),
            urlsafe_b64_nopad(&digest),
            data.len()
        )
    }

    fn wheel_entries(record_body: &str, extra: Option<Entry>) -> Vec<Entry> {
        let init = b"x = 1\n";
        let spaced = b"v = 2\n";
        let meta = b"Name: demo\n";
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(meta).expect("deflate metadata");
        let compressed = enc.finish().expect("finish metadata");
        let mut entries = vec![
            stored("demo/", b"", 0o040755),
            stored("demo/__init__.py", init, 0o100644),
            stored("demo/a b.py", spaced, 0o100755),
            Entry {
                name: b"demo-1.0.dist-info/METADATA".to_vec(),
                method: 8,
                flags: 0,
                unix_mode: 0o100644,
                crc: crc32_ieee(meta),
                uncomp_size: meta.len() as u32,
                payload: compressed,
                data_descriptor: false,
                local_offset_override: None,
            },
            stored(
                "demo-1.0.dist-info/RECORD",
                record_body.as_bytes(),
                0o100644,
            ),
        ];
        if let Some(entry) = extra {
            entries.push(entry);
        }
        entries
    }

    fn valid_record() -> String {
        let init = b"x = 1\n";
        let spaced = b"v = 2\n";
        let meta = b"Name: demo\n";
        format!(
            "{}\n{}\n{}\ndemo-1.0.dist-info/RECORD,,\n",
            record_line("demo/__init__.py", init),
            record_line("demo/a b.py", spaced),
            record_line("demo-1.0.dist-info/METADATA", meta),
        )
    }

    fn extract_zip(bytes: &[u8], tag: &str) -> xqua_os::Result<super::ExtractedZip> {
        let scratch = Scratch::new(tag);
        let host = Host::real();
        extract_zip_archive(&host, bytes, &scratch.staging(), &ZipLimits::wheel())
    }

    fn extract_wheel(bytes: &[u8], tag: &str) -> xqua_os::Result<(ExtractedWheel, Scratch)> {
        let scratch = Scratch::new(tag);
        let host = Host::real();
        let wheel = extract_wheel_zip(&host, bytes, &scratch.staging(), &ZipLimits::wheel())?;
        Ok((wheel, scratch))
    }

    #[test]
    fn crc32_ieee_matches_the_check_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        let empty = sha256_digest(b"");
        assert_eq!(
            urlsafe_b64_nopad(&empty),
            "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU"
        );
    }

    #[test]
    fn extracts_a_valid_wheel_with_record_bijection() {
        let archive = build_zip(&wheel_entries(&valid_record(), None), false);
        let (wheel, scratch) = extract_wheel(&archive, "zip-wheel-ok").expect("wheel");
        assert_eq!(wheel.dist_info, "demo-1.0.dist-info");
        assert_eq!(wheel.record_path, "demo-1.0.dist-info/RECORD");
        assert_eq!(wheel.zip.files.len(), 4);
        assert_eq!(wheel.zip.directories, vec!["demo".to_string()]);
        let host = Host::real();
        let init = host
            .fs
            .read(&scratch.staging().join("demo").join("__init__.py"))
            .expect("init");
        assert_eq!(init, b"x = 1\n");
        let meta = host
            .fs
            .read(
                &scratch
                    .staging()
                    .join("demo-1.0.dist-info")
                    .join("METADATA"),
            )
            .expect("metadata");
        assert_eq!(meta, b"Name: demo\n");
        let spaced = wheel
            .zip
            .files
            .iter()
            .find(|file| file.path == "demo/a b.py")
            .expect("spaced");
        assert!(spaced.executable);
        assert_eq!(spaced.sha256, sha256_digest(b"v = 2\n"));
    }

    #[test]
    fn zip64_and_data_descriptor_roundtrip() {
        let mut described = stored("hello.txt", b"hi\n", 0o100644);
        described.data_descriptor = true;
        described.flags = 1 << 3;
        let plain = build_zip(&[described], false);
        let scratch = Scratch::new("zip-descriptor");
        let host = Host::real();
        let got = extract_zip_archive(&host, &plain, &scratch.staging(), &ZipLimits::wheel())
            .expect("descriptor");
        assert_eq!(got.files.len(), 1);
        assert_eq!(got.files[0].path, "hello.txt");
        let body = host
            .fs
            .read(&scratch.staging().join("hello.txt"))
            .expect("body");
        assert_eq!(body, b"hi\n");

        let zip64 = build_zip(&[stored("hello.txt", b"hi\n", 0)], true);
        let scratch64 = Scratch::new("zip-zip64");
        let got64 = extract_zip_archive(&host, &zip64, &scratch64.staging(), &ZipLimits::wheel())
            .expect("zip64");
        assert_eq!(got64.files[0].crc32, crc32_ieee(b"hi\n"));
        let body64 = host
            .fs
            .read(&scratch64.staging().join("hello.txt"))
            .expect("zip64 body");
        assert_eq!(body64, b"hi\n");
    }

    #[test]
    fn tampered_crc_is_corrupt() {
        let mut entry = stored("demo/__init__.py", b"x = 1\n", 0o100644);
        entry.crc ^= 0x00ff_0000;
        let archive = build_zip(&[entry], false);
        let err = extract_zip(&archive, "zip-crc").expect_err("crc");
        assert_eq!(err.code, "pypi.zip_corrupt");
    }

    #[test]
    fn tampered_record_hash_mismatches() {
        let mut body = valid_record();
        let digest = urlsafe_b64_nopad(&sha256_digest(b"x = 1\n"));
        let flipped = if digest.ends_with('A') {
            format!("{}B", &digest[..digest.len() - 1])
        } else {
            format!("{}A", &digest[..digest.len() - 1])
        };
        body = body.replacen(&digest, &flipped, 1);
        let archive = build_zip(&wheel_entries(&body, None), false);
        let err = extract_wheel(&archive, "zip-record").expect_err("record");
        assert_eq!(err.code, "py.record_mismatch");
    }

    #[test]
    fn unlisted_pth_and_missing_record_mismatch() {
        let extra = stored("demo.pth", b"import x\n", 0o100644);
        let archive = build_zip(&wheel_entries(&valid_record(), Some(extra)), false);
        let err = extract_wheel(&archive, "zip-pth").expect_err("pth");
        assert_eq!(err.code, "py.record_mismatch");

        let bare = build_zip(&[stored("demo/__init__.py", b"x = 1\n", 0o100644)], false);
        let err = extract_wheel(&bare, "zip-norecord").expect_err("missing");
        assert_eq!(err.code, "py.record_mismatch");
    }

    #[test]
    fn rejects_traversal_backslash_drive_and_nul() {
        let samples: &[(&[u8], &str)] = &[
            (b"../evil.py", "zip-dotdot"),
            (b"a/../../b.py", "zip-dotdot2"),
            (br"a\b.py", "zip-slash"),
            (b"/etc/passwd", "zip-abs"),
            (b"C:/Windows/x", "zip-drive"),
            (b"a/\0b.py", "zip-nul"),
        ];
        for (name, tag) in samples {
            let entry = Entry {
                name: name.to_vec(),
                method: 0,
                flags: 0,
                unix_mode: 0o100644,
                crc: crc32_ieee(b"x"),
                uncomp_size: 1,
                payload: b"x".to_vec(),
                data_descriptor: false,
                local_offset_override: None,
            };
            let err = extract_zip(&build_zip(&[entry], false), tag).expect_err("unsafe");
            assert_eq!(err.code, "pypi.zip_unsafe_entry", "{tag}");
            assert_eq!(err.exit, 4, "{tag}");
        }
    }

    #[test]
    fn rejects_symlink_and_non_regular_mode() {
        let link = stored("link", b"target", 0o120777);
        let err = extract_zip(&build_zip(&[link], false), "zip-link").expect_err("link");
        assert_eq!(err.code, "pypi.zip_unsafe_entry");
        let fifo = stored("fifo", b"x", 0o010644);
        let err = extract_zip(&build_zip(&[fifo], false), "zip-fifo").expect_err("fifo");
        assert_eq!(err.code, "pypi.zip_unsafe_entry");
    }

    #[test]
    fn rejects_duplicate_central_directory_paths() {
        let entries = [
            stored("pkg/__init__.py", b"a", 0o100644),
            stored("pkg/__init__.py", b"b", 0o100644),
        ];
        let err = extract_zip(&build_zip(&entries, false), "zip-dup").expect_err("dup");
        assert_eq!(err.code, "pypi.zip_unsafe_entry");
    }

    #[test]
    fn rejects_overlapping_local_ranges() {
        let mut second = stored("other.py", b"b", 0o100644);
        second.local_offset_override = Some(0);
        let entries = [stored("first.py", b"a", 0o100644), second];
        let err = extract_zip(&build_zip(&entries, false), "zip-overlap").expect_err("overlap");
        assert_eq!(err.code, "pypi.zip_too_large");
    }

    #[test]
    fn rejects_zip_bomb_ratio() {
        let plain = vec![0u8; 1_200_000];
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&plain).expect("deflate bomb");
        let payload = enc.finish().expect("finish bomb");
        assert!(plain.len() as u64 / (payload.len() as u64).max(1) > 100);
        let entry = Entry {
            name: b"zeros.bin".to_vec(),
            method: 8,
            flags: 0,
            unix_mode: 0o100644,
            crc: crc32_ieee(&plain),
            uncomp_size: plain.len() as u32,
            payload,
            data_descriptor: false,
            local_offset_override: None,
        };
        let err = extract_zip(&build_zip(&[entry], false), "zip-bomb").expect_err("bomb");
        assert_eq!(err.code, "pypi.zip_too_large");
    }
}
