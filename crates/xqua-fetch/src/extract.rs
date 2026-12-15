//! Entry-by-entry tar extraction with a safety matrix,
//! then per-file CAS publication and a canonical tree manifest.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Write},
    path::{Path, PathBuf},
};

use serde_json::json;
use xqua_cas::{Cas, TreeHash, canonical_json};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Host, Result};

/// Extraction limits.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Bytes per file.
    pub max_file_bytes: u64,
    /// Bytes across the archive.
    pub max_total_bytes: u64,
    /// Entry count.
    pub max_entries: u64,
    /// Bytes in one path.
    pub max_path_bytes: usize,
    /// Path components after the package root.
    pub max_depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_file_bytes: 256 * 1024 * 1024,
            max_total_bytes: 1024 * 1024 * 1024,
            max_entries: 100_000,
            max_path_bytes: 4096,
            max_depth: 64,
        }
    }
}

/// One regular file written to the staging tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedFile {
    /// Path relative to the package root, `/` separated.
    pub path: String,
    /// Byte length.
    pub size: u64,
    /// Executable bit from mode `0o111`.
    pub exec: bool,
}

/// A fully extracted crate under a unique staging directory.
#[derive(Clone, Debug)]
pub struct StagedCrate {
    /// The staging directory.
    pub dir: PathBuf,
    /// Regular files, unsorted until publish.
    pub files: Vec<StagedFile>,
}

impl StagedCrate {
    /// Total bytes staged.
    pub fn bytes(&self) -> u64 {
        self.files.iter().map(|file| file.size).sum()
    }
}

enum RootMode<'a> {
    Crate { expected_root: &'a str },
    Npm { top_dir: Option<String> },
}

/// Extract a `.crate` tar stream into `staging`. The caller owns the unique
/// staging path and removes it after publishing.
pub fn extract(
    host: &Host<'_>,
    reader: &mut dyn Read,
    name: &str,
    version: &str,
    staging: &Path,
    limits: &Limits,
) -> Result<StagedCrate> {
    let expected_root = format!("{name}-{version}");
    extract_with_mode(
        host,
        reader,
        staging,
        limits,
        RootMode::Crate {
            expected_root: &expected_root,
        },
    )
}

/// Extract an npm `.tgz` tar stream into `staging`, enforcing a single
/// consistent `top_dir` stripped from every entry. The caller owns the unique
/// staging path and removes it after publishing.
pub fn extract_npm_tarball(
    host: &Host<'_>,
    reader: &mut dyn Read,
    staging: &Path,
    limits: &Limits,
) -> Result<StagedCrate> {
    extract_with_mode(
        host,
        reader,
        staging,
        limits,
        RootMode::Npm { top_dir: None },
    )
}

fn extract_with_mode(
    host: &Host<'_>,
    reader: &mut dyn Read,
    staging: &Path,
    limits: &Limits,
    mut root_mode: RootMode<'_>,
) -> Result<StagedCrate> {
    host.fs
        .create_dir_all(staging)
        .map_err(|e| Error::from_io("crate.staging", e))?;
    host.fp
        .check("crate.extract.after_staging")
        .map_err(Error::from_fault)?;
    // Spool the decompressed archive once so every header's type flag is
    // checked before the tar crate can interpret a sparse or device entry.
    let spooled = staging.join(".xqua-archive.tar");
    spool_archive(host, reader, &spooled, limits)?;
    scan_headers(host, &spooled)?;
    let archive_file = host
        .fs
        .open_read(&spooled)
        .map_err(|e| Error::from_io("crate.extract", e))?;
    let mut archive = tar::Archive::new(archive_file);
    let mut paths = TreePaths::default();
    let mut files = Vec::new();
    let mut entries = 0u64;
    let mut total = 0u64;
    for entry in archive
        .entries()
        .map_err(|e| Error::operational("crate.extract", e.to_string()))?
    {
        let mut entry = entry.map_err(|e| Error::operational("crate.extract", e.to_string()))?;
        entries += 1;
        if entries > limits.max_entries {
            return Err(Error::operational(
                "crate.too_large",
                format!("the archive has more than {} entries", limits.max_entries),
            ));
        }
        let entry_type = entry.header().entry_type();
        let is_file = entry_type.is_file();
        let is_dir = entry_type.is_dir();
        if !is_file && !is_dir {
            return Err(Error::invariant(
                "crate.unsafe_entry",
                "only regular files and directories are allowed",
            ));
        }
        let raw = entry.path_bytes().into_owned();
        if raw.len() > limits.max_path_bytes {
            return Err(Error::operational(
                "crate.too_large",
                format!("a path is longer than {} bytes", limits.max_path_bytes),
            ));
        }
        let path = std::str::from_utf8(&raw)
            .map_err(|_| Error::invariant("crate.unsafe_entry", "a path is not UTF-8"))?;
        // GNU tar names a directory with a trailing slash; that is not an
        // empty component.
        let path = if is_dir {
            path.trim_end_matches('/')
        } else {
            path
        };
        let components = validate_path(path)?;
        if components.len() > limits.max_depth + 1 {
            return Err(Error::operational(
                "crate.too_large",
                format!("a path is deeper than {}", limits.max_depth),
            ));
        }
        let (root, rest) = components.split_first().expect("validated non-empty");
        match &mut root_mode {
            RootMode::Crate { expected_root } => {
                if *root != *expected_root {
                    return Err(Error::invariant(
                        "crate.tree_conflict",
                        format!("the archive root is {root}, not {expected_root}"),
                    ));
                }
                if rest.is_empty() {
                    if is_dir {
                        continue;
                    }
                    return Err(Error::invariant(
                        "crate.tree_conflict",
                        format!("{path}: the package root is a regular file"),
                    ));
                }
            }
            RootMode::Npm { top_dir } => {
                if rest.is_empty() && !is_dir {
                    return Err(Error::invariant(
                        "npm.tarball_invalid",
                        format!("{path}: bare root file is not allowed in an npm tarball"),
                    ));
                }
                match top_dir {
                    None => *top_dir = Some((*root).to_string()),
                    Some(expected) if *root != expected => {
                        return Err(Error::invariant(
                            "npm.tarball_invalid",
                            format!("the archive root is {root}, not {expected}"),
                        ));
                    }
                    Some(_) => {}
                }
                if rest.is_empty() {
                    continue;
                }
            }
        }
        let relative = rest.join("/");
        validate_path(&relative)?;
        let mode = entry
            .header()
            .mode()
            .map_err(|e| Error::operational("crate.extract", e.to_string()))?;
        if mode & 0o7000 != 0 {
            return Err(Error::invariant(
                "crate.unsafe_mode",
                format!("{relative}: setuid, setgid, or sticky bits are not allowed"),
            ));
        }
        if is_dir {
            paths.insert_dir(&relative)?;
            let path = staging.join(rest.iter().collect::<PathBuf>());
            host.fs
                .create_dir_all(&path)
                .map_err(|e| Error::from_io("crate.dir", e))?;
            continue;
        }
        // The effective size is the PAX-adjusted size the tar crate will read,
        // the same value the spool pre-scan uses to skip the data.
        let size = entry.size();
        if size > limits.max_file_bytes {
            return Err(Error::operational(
                "crate.too_large",
                format!("{relative}: {size} bytes exceeds the per-file cap"),
            ));
        }
        total = total.saturating_add(size);
        if total > limits.max_total_bytes {
            return Err(Error::operational(
                "crate.too_large",
                "the archive exceeds the total byte cap",
            ));
        }
        paths.insert_file(&relative)?;
        let path = staging.join(rest.iter().collect::<PathBuf>());
        if let Some(parent) = path.parent() {
            host.fs
                .create_dir_all(parent)
                .map_err(|e| Error::from_io("crate.dir", e))?;
        }
        let mut writer = host
            .fs
            .create_writer(&path, FileMode::Private)
            .map_err(|e| Error::from_io("crate.write", e))?;
        let mut buffer = [0u8; 64 * 1024];
        let mut written = 0u64;
        loop {
            let read = entry
                .read(&mut buffer)
                .map_err(|e| Error::operational("crate.extract", e.to_string()))?;
            if read == 0 {
                break;
            }
            written += read as u64;
            if written > limits.max_file_bytes {
                return Err(Error::operational(
                    "crate.too_large",
                    format!("{relative}: grew past the per-file cap"),
                ));
            }
            writer
                .write_all(&buffer[..read])
                .map_err(|e| Error::from_io("crate.write", e))?;
        }
        drop(writer);
        if written != size {
            return Err(Error::invariant(
                "crate.unsafe_entry",
                format!("{relative}: header says {size} bytes, read {written}"),
            ));
        }
        let file_index = files.len();
        files.push(StagedFile {
            path: relative,
            size: written,
            exec: mode & 0o111 != 0,
        });
        host.fp
            .check(&format!("crate.extract.after_file.{file_index}"))
            .map_err(Error::from_fault)?;
    }
    if matches!(root_mode, RootMode::Npm { top_dir: None }) {
        return Err(Error::invariant(
            "npm.tarball_invalid",
            "npm tarball has no entries",
        ));
    }
    let _ = host.fs.remove_file(&spooled);
    Ok(StagedCrate {
        dir: staging.to_path_buf(),
        files,
    })
}

/// Copy the decompressed archive to a staging file under a hard cap.
fn spool_archive(
    host: &Host<'_>,
    reader: &mut dyn Read,
    spooled: &Path,
    limits: &Limits,
) -> Result<()> {
    let cap = limits
        .max_total_bytes
        .saturating_add(limits.max_entries.saturating_mul(512))
        .saturating_add(1024);
    let mut writer = host
        .fs
        .create_writer(spooled, FileMode::Private)
        .map_err(|e| Error::from_io("crate.extract", e))?;
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|e| Error::operational("crate.extract", e.to_string()))?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > cap {
            return Err(Error::operational(
                "crate.too_large",
                "the decompressed archive exceeds the extraction cap",
            ));
        }
        writer
            .write_all(&buffer[..read])
            .map_err(|e| Error::from_io("crate.extract", e))?;
    }
    drop(writer);
    Ok(())
}

/// PAX local extension data larger than this is refused before it is read.
const MAX_PAX_BYTES: u64 = 1024 * 1024;

/// Scan every tar header and refuse any type other than a regular file, a
/// directory, or a tar extension header. A PAX local `size=` record overrides
/// the next entry's stored size exactly as the tar reader does, so the skip
/// length and the extraction cap agree.
fn scan_headers(host: &Host<'_>, path: &Path) -> Result<()> {
    let mut reader = host
        .fs
        .open_read(path)
        .map_err(|e| Error::from_io("crate.extract", e))?;
    let mut header = [0u8; 512];
    let mut pending_size: Option<u64> = None;
    let mut pending_pax = false;
    loop {
        let mut filled = 0usize;
        while filled < 512 {
            let read = reader
                .read(&mut header[filled..])
                .map_err(|e| Error::operational("crate.extract", e.to_string()))?;
            if read == 0 {
                if filled == 0 {
                    return Ok(());
                }
                return Err(Error::operational(
                    "crate.extract",
                    "a tar header ended early",
                ));
            }
            filled += read;
        }
        if header.iter().all(|byte| *byte == 0) {
            return Ok(());
        }
        let typeflag = header[156];
        let raw_size = parse_tar_size(&header[124..136])
            .ok_or_else(|| Error::operational("crate.extract", "a tar size field is not octal"))?;
        match typeflag {
            b'x' => {
                // A local PAX header describes the next entry. Its own data
                // length is the raw header size; the `size=` record inside it
                // overrides the next entry's stored size. The tar reader only
                // honors it under a ustar or GNU magic and refuses two in a
                // row, so anything else is refused here instead of guessed.
                if !has_tar_magic(&header) || pending_pax {
                    return Err(Error::invariant(
                        "crate.unsafe_entry",
                        "a PAX header is misplaced or has no ustar magic",
                    ));
                }
                if raw_size > MAX_PAX_BYTES {
                    return Err(Error::operational(
                        "crate.too_large",
                        "a PAX header exceeds the cap",
                    ));
                }
                let mut data = vec![0u8; raw_size as usize];
                reader
                    .read_exact(&mut data)
                    .map_err(|e| Error::operational("crate.extract", e.to_string()))?;
                pending_size = pax_size(&data)?;
                pending_pax = true;
                skip_exact(&mut *reader, padding(raw_size))?;
            }
            b'L' | b'K' => {
                // Long names keep a pending PAX header for the real entry.
                skip_padding(&mut *reader, raw_size)?;
            }
            b'g' => {
                // The tar reader hands a global PAX header to the caller as an
                // entry, which consumes any pending local header. The
                // extraction loop then refuses it as a non-file type.
                pending_size = None;
                pending_pax = false;
                skip_padding(&mut *reader, raw_size)?;
            }
            b'0' | 0 | b'5' | b'7' => {
                let size = pending_size.take().unwrap_or(raw_size);
                pending_pax = false;
                skip_padding(&mut *reader, size)?;
            }
            _ => {
                return Err(Error::invariant(
                    "crate.unsafe_entry",
                    format!("tar entry type {:?} is not allowed", typeflag as char),
                ));
            }
        }
    }
}

/// The zero padding after `size` data bytes up to the next 512-byte block.
fn padding(size: u64) -> u64 {
    size.div_ceil(512) * 512 - size
}

/// True for the ustar (`ustar\0` `00`) and GNU (`ustar ` ` \0`) magics, the
/// only headers under which the tar reader interprets extension entries.
fn has_tar_magic(header: &[u8; 512]) -> bool {
    let magic = &header[257..265];
    magic == b"ustar\x0000" || magic == b"ustar  \0"
}

/// Skip `size` data bytes plus the tar padding to the next 512-byte block.
fn skip_padding(reader: &mut dyn Read, size: u64) -> Result<()> {
    skip_exact(reader, size.div_ceil(512) * 512)
}

/// Skip exactly `count` bytes.
fn skip_exact(reader: &mut dyn Read, count: u64) -> Result<()> {
    let mut remaining = count;
    let mut skip = [0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(skip.len() as u64) as usize;
        let read = reader
            .read(&mut skip[..want])
            .map_err(|e| Error::operational("crate.extract", e.to_string()))?;
        if read == 0 {
            return Err(Error::operational(
                "crate.extract",
                "a tar entry ended early",
            ));
        }
        remaining -= read as u64;
    }
    Ok(())
}

/// The first `size` record of a PAX extended header, if any.
///
/// The grammar is strict: every record is `<len> <key>=<value>\n` where
/// `<len>` is the exact record length and the newline is the record's only
/// one. Under that grammar this parser and the tar reader (which splits on
/// newlines and takes the first `size`) always agree; anything looser could be
/// read two ways, so it is refused.
fn pax_size(data: &[u8]) -> Result<Option<u64>> {
    let malformed = || Error::invariant("crate.unsafe_entry", "a PAX header record is malformed");
    let mut size = None;
    let mut found = false;
    let mut rest = data;
    while !rest.is_empty() {
        let space = rest
            .iter()
            .position(|byte| *byte == b' ')
            .ok_or_else(malformed)?;
        let length: usize = std::str::from_utf8(&rest[..space])
            .ok()
            .and_then(|text| text.parse().ok())
            .ok_or_else(malformed)?;
        if length < space + 3 || length > rest.len() {
            return Err(malformed());
        }
        let record = &rest[..length];
        let body = &record[space + 1..length - 1];
        if record[length - 1] != b'\n' || body.contains(&b'\n') {
            return Err(malformed());
        }
        let equals = body
            .iter()
            .position(|byte| *byte == b'=')
            .ok_or_else(malformed)?;
        if !found && &body[..equals] == b"size" {
            found = true;
            // An unparsable value leaves the stored size in force, as it does
            // in the tar reader.
            size = std::str::from_utf8(&body[equals + 1..])
                .ok()
                .and_then(|text| text.parse().ok());
        }
        rest = &rest[length..];
    }
    Ok(size)
}

fn parse_tar_size(field: &[u8]) -> Option<u64> {
    if field.is_empty() {
        return None;
    }
    if field[0] & 0x80 != 0 {
        let mut value = u64::from(field[0] & 0x7f);
        for byte in &field[1..] {
            value = value.checked_mul(256)?.checked_add(u64::from(*byte))?;
        }
        return Some(value);
    }
    let mut value = 0u64;
    let mut saw_digit = false;
    for byte in field {
        match byte {
            b'0'..=b'7' => {
                saw_digit = true;
                value = value.checked_mul(8)?.checked_add(u64::from(byte - b'0'))?;
            }
            b' ' | 0 => {
                if saw_digit {
                    break;
                }
            }
            _ => return None,
        }
    }
    Some(value)
}

/// Publish every staged file into the CAS, then write the tree manifest.
///
/// `--lock-timeout` bounds one wait: the deadline is renewed before each
/// blob and the tree, so the rank 50 and 60 waits of one publish never share
/// one deadline.
pub fn publish(
    host: &Host<'_>,
    home: &Home,
    staged: &StagedCrate,
) -> Result<(TreeHash, Vec<String>, u64)> {
    let fresh = || home.renew_lock_deadline(host.clock.mono_ns());
    let mut files = staged.files.clone();
    files.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    let mut entries = Vec::with_capacity(files.len());
    let mut blobs = Vec::with_capacity(files.len());
    let mut bytes = 0u64;
    for (index, file) in files.iter().enumerate() {
        let path = staged.dir.join(file.path.split('/').collect::<PathBuf>());
        let mut reader = host
            .fs
            .open_read(&path)
            .map_err(|e| Error::from_io("fetch.publish_read", e))?;
        let blob = Cas::new(&fresh(), host).put_blob_stream(&mut *reader)?;
        host.fp
            .check(&format!("fetch.publish.after_blob.{index}"))
            .map_err(Error::from_fault)?;
        entries.push(json!({
            "path": file.path,
            "kind": "file",
            "size": file.size,
            "blob": blob.as_str(),
            "exec": file.exec,
        }));
        blobs.push(blob.as_str().to_string());
        bytes += file.size;
    }
    let manifest = canonical_json(&json!({"v": 1, "entries": entries}))?;
    let tree = Cas::new(&fresh(), host).put_tree(&manifest)?;
    host.fp
        .check("fetch.publish.after_tree")
        .map_err(Error::from_fault)?;
    Ok((tree, blobs, bytes))
}

/// Validate one tar path and return its components. Every rejection uses the
/// spec's code.
fn validate_path(path: &str) -> Result<Vec<&str>> {
    xqua_cas::validate_crate_entry_path(path)
        .map_err(|why| Error::invariant("crate.unsafe_entry", format!("{path}: {why}")))
}

/// Duplicate, case-collision, and file/directory conflict tracking.
#[derive(Default)]
struct TreePaths {
    files: BTreeSet<String>,
    dirs: BTreeSet<String>,
    case: BTreeMap<String, String>,
}

impl TreePaths {
    fn record_case(&mut self, path: &str) -> Result<()> {
        let lower = path.to_ascii_lowercase();
        if let Some(existing) = self.case.get(&lower)
            && existing != path
        {
            return Err(Error::invariant(
                "crate.tree_conflict",
                format!("{path} collides with {existing} case-insensitively"),
            ));
        }
        self.case.insert(lower, path.to_string());
        Ok(())
    }

    fn check_ancestors(&self, path: &str) -> Result<()> {
        let mut prefix = String::new();
        for component in path.split('/') {
            if !prefix.is_empty() {
                if self.files.contains(&prefix) {
                    return Err(Error::invariant(
                        "crate.tree_conflict",
                        format!("{path}: {prefix} is a file"),
                    ));
                }
                prefix.push('/');
            }
            prefix.push_str(component);
        }
        Ok(())
    }

    fn record_parent_dirs(&mut self, path: &str) -> Result<()> {
        let mut prefix = String::new();
        let mut parts = path.split('/').peekable();
        while let Some(component) = parts.next() {
            if parts.peek().is_some() {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(component);
                self.record_case(&prefix)?;
                self.dirs.insert(prefix.clone());
            }
        }
        Ok(())
    }

    fn insert_file(&mut self, path: &str) -> Result<()> {
        if self.dirs.contains(path) {
            return Err(Error::invariant(
                "crate.tree_conflict",
                format!("{path} is both a file and a directory"),
            ));
        }
        self.check_ancestors(path)?;
        self.record_case(path)?;
        self.record_parent_dirs(path)?;
        if !self.files.insert(path.to_string()) {
            return Err(Error::invariant(
                "crate.tree_conflict",
                format!("duplicate path {path}"),
            ));
        }
        Ok(())
    }

    fn insert_dir(&mut self, path: &str) -> Result<()> {
        if self.files.contains(path) {
            return Err(Error::invariant(
                "crate.tree_conflict",
                format!("{path} is both a file and a directory"),
            ));
        }
        self.check_ancestors(path)?;
        self.record_case(path)?;
        self.record_parent_dirs(path)?;
        if !self.dirs.insert(path.to_string()) {
            return Err(Error::invariant(
                "crate.tree_conflict",
                format!("duplicate path {path}"),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use flate2::{Compression, write::GzEncoder};
    use tar::{Builder, Header};
    use xqua_os::Host;

    use super::{Limits, extract_npm_tarball, validate_path};

    fn make_tgz(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut tar = Builder::new(&mut gz);
            for (path, mode, body) in entries {
                let mut header = Header::new_gnu();
                header.set_size(body.len() as u64);
                header.set_mode(*mode);
                header.set_cksum();
                tar.append_data(&mut header, *path, *body)
                    .expect("append tar entry");
            }
            tar.finish().expect("finish tar");
        }
        gz.finish().expect("finish gz")
    }

    #[test]
    fn test_validate_path_rejects_nul_and_devices() {
        let error = validate_path("alpha-1.0.0/x\0y").expect_err("NUL");
        assert_eq!(error.code, "crate.unsafe_entry");
        let error = validate_path("alpha-1.0.0/CON").expect_err("device");
        assert_eq!(error.code, "crate.unsafe_entry");
        let error = validate_path("alpha-1.0.0/../x").expect_err("parent");
        assert_eq!(error.code, "crate.unsafe_entry");
        let error = validate_path("alpha-1.0.0/x.").expect_err("dot");
        assert_eq!(error.code, "crate.unsafe_entry");
    }

    #[test]
    fn test_extract_npm_tarball_strips_single_top_dir_and_tracks_exec() {
        let dir = xqua_test_support::scratch("extract-npm-ok");
        let staging = dir.join("staging");
        let tgz = make_tgz(&[
            ("package/package.json", 0o644, b"{\"name\":\"pkg\"}"),
            ("package/lib/tsc", 0o755, b"#!/bin/sh\necho ok\n"),
        ]);
        let host = Host::real();
        let mut dec = flate2::read::GzDecoder::new(Cursor::new(tgz));
        let staged =
            extract_npm_tarball(&host, &mut dec, &staging, &Limits::default()).expect("extract");
        assert_eq!(staged.files.len(), 2);
        let pkg = staged
            .files
            .iter()
            .find(|f| f.path == "package.json")
            .expect("package.json");
        assert!(!pkg.exec);
        let tsc = staged
            .files
            .iter()
            .find(|f| f.path == "lib/tsc")
            .expect("lib/tsc");
        assert!(tsc.exec);
    }

    #[test]
    fn test_extract_npm_tarball_rejects_bare_file_multi_root_and_implicit_dir_case() {
        let host = Host::real();

        // Bare root file rejected.
        let dir = xqua_test_support::scratch("extract-npm-bare");
        let tgz = make_tgz(&[("index.js", 0o644, b"export {};")]);
        let mut dec = flate2::read::GzDecoder::new(Cursor::new(tgz));
        let err = extract_npm_tarball(&host, &mut dec, &dir.join("s"), &Limits::default())
            .expect_err("bare root file");
        assert_eq!(err.code, "npm.tarball_invalid");

        // Mismatched top-level directories rejected.
        let dir = xqua_test_support::scratch("extract-npm-multi");
        let tgz = make_tgz(&[("a/x.js", 0o644, b"1"), ("b/x.js", 0o644, b"2")]);
        let mut dec = flate2::read::GzDecoder::new(Cursor::new(tgz));
        let err = extract_npm_tarball(&host, &mut dec, &dir.join("s"), &Limits::default())
            .expect_err("multi root");
        assert_eq!(err.code, "npm.tarball_invalid");

        // Implicit parent directory case collision rejected.
        let dir = xqua_test_support::scratch("extract-npm-case");
        let tgz = make_tgz(&[
            ("package/lib/a.js", 0o644, b"1"),
            ("package/LIB/b.js", 0o644, b"2"),
        ]);
        let mut dec = flate2::read::GzDecoder::new(Cursor::new(tgz));
        let err = extract_npm_tarball(&host, &mut dec, &dir.join("s"), &Limits::default())
            .expect_err("implicit dir case collision");
        assert_eq!(err.code, "crate.tree_conflict");
    }
}
