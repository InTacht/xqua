//! Canonical `WritePatch` manifests stored under `DOMAIN_BLOB`, strict path
//! and symlink validation, safe reflink/read-only-hardlink/copy materialization,
//! and LIFO rollback.

use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use xqua_cas::{BlobKey, Cas, canonical_json, hash::is_hex64, validate_tree_entry_path};
use xqua_os::{Error, Fs, Host, Result, Sharing, random_16_hex};

/// Domain tag embedded inside canonical `WritePatch` JSON manifests.
///
/// The manifest blob itself is stored in `cas/blobs` under `DOMAIN_BLOB` so
/// `Cas::get_blob` and `store verify` stay compatible with no extra blob domain.
pub const WRITE_PATCH_DOMAIN: &str = "xqua/writepatch/v1";

/// Current canonical `WritePatch` schema version.
pub const WRITE_PATCH_VERSION: u32 = 1;

/// Maximum entries permitted in a single `WritePatch` manifest.
pub const MAX_WRITE_PATCH_ENTRIES: usize = 65_536;

/// Maximum serialized manifest size in bytes (16 MiB).
pub const MAX_WRITE_PATCH_BYTES: usize = 16 * 1024 * 1024;

/// Error code: invalid entry path (`exit 1`).
pub const ERR_BAD_PATH: &str = "writepatch.bad_path";
/// Error code: symlink/reparse ancestor or escaping symlink target (`exit 4`).
pub const ERR_PATH_ESCAPE: &str = "writepatch.path_escape";
/// Error code: manifest exceeds entry count or byte ceiling (`exit 2`).
pub const ERR_TOO_LARGE: &str = "writepatch.too_large";
/// Error code: bad domain/version, unsorted, duplicate, bad hex64, or non-UTF-8 (`exit 4`).
pub const ERR_CORRUPT: &str = "writepatch.corrupt";
/// Error code: referenced blob missing from CAS (`exit 2`).
pub const ERR_MISSING_BLOB: &str = "writepatch.missing_blob";
/// Error code: stage/link/copy/chmod/symlink/replace/remove failure (`exit 2`).
pub const ERR_IO: &str = "writepatch.io";
/// Error code: undo failure during LIFO rollback (`exit 4`).
pub const ERR_ROLLBACK_INCOMPLETE: &str = "writepatch.rollback_incomplete";

const TEMP_PREFIX: &str = ".xqua-wp-";
const MAX_TEMP_ATTEMPTS: usize = 8;

mod blob_key_serde {
    use serde::{Deserialize, Deserializer, Serializer, de};
    use xqua_cas::BlobKey;

    pub fn serialize<S: Serializer>(key: &BlobKey, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(key.as_str())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<BlobKey, D::Error> {
        let raw = String::deserialize(deserializer)?;
        BlobKey::parse(raw).map_err(de::Error::custom)
    }
}

/// Canonical `WritePatch` manifest describing file additions, modifications,
/// and removals relative to a destination root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WritePatch {
    /// Embedded domain discriminator (`"xqua/writepatch/v1"`).
    pub domain: String,
    /// Schema version (`1`).
    pub v: u32,
    /// Strictly sorted, unique entries ordered by UTF-8 path bytes.
    pub entries: Vec<WritePatchEntry>,
}

/// One filesystem mutation inside a [`WritePatch`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum WritePatchEntry {
    /// Create a new path under `dst_root`.
    Created {
        /// Relative slash-separated path.
        path: String,
        /// File or symlink payload.
        payload: WritePatchPayload,
    },
    /// Replace an existing path under `dst_root`.
    Modified {
        /// Relative slash-separated path.
        path: String,
        /// File or symlink payload.
        payload: WritePatchPayload,
    },
    /// Remove an existing path under `dst_root`.
    Removed {
        /// Relative slash-separated path.
        path: String,
    },
}

impl WritePatchEntry {
    /// Relative path carried by this entry.
    pub fn path(&self) -> &str {
        match self {
            WritePatchEntry::Created { path, .. }
            | WritePatchEntry::Modified { path, .. }
            | WritePatchEntry::Removed { path } => path,
        }
    }

    /// Payload carried by `Created` or `Modified`, or `None` for `Removed`.
    pub fn payload(&self) -> Option<&WritePatchPayload> {
        match self {
            WritePatchEntry::Created { payload, .. }
            | WritePatchEntry::Modified { payload, .. } => Some(payload),
            WritePatchEntry::Removed { .. } => None,
        }
    }
}

/// Payload for a `Created` or `Modified` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum WritePatchPayload {
    /// A regular file stored in CAS under `DOMAIN_BLOB`.
    File {
        /// 64-lowercase-hex BLAKE3 key under `DOMAIN_BLOB`.
        #[serde(with = "blob_key_serde")]
        blob: BlobKey,
        /// Unix permission bits (`<= 0o777`).
        mode: u32,
        /// Expected byte length of the blob.
        size: u64,
    },
    /// A symbolic link whose resolved target stays inside `dst_root`.
    Symlink {
        /// Raw relative symlink target text.
        target: String,
    },
}

impl WritePatch {
    /// Construct and validate a `WritePatch` manifest.
    pub fn new(entries: Vec<WritePatchEntry>) -> Result<Self> {
        let patch = Self {
            domain: WRITE_PATCH_DOMAIN.to_string(),
            v: WRITE_PATCH_VERSION,
            entries,
        };
        patch.validate()?;
        Ok(patch)
    }

    /// Validate domain, version, ceilings, strict path sorting/uniqueness,
    /// path safety, mode range, and symlink containment.
    pub fn validate(&self) -> Result<()> {
        if self.domain != WRITE_PATCH_DOMAIN {
            return Err(Error::invariant(
                ERR_CORRUPT,
                format!(
                    "write patch domain {:?} does not match {:?}",
                    self.domain, WRITE_PATCH_DOMAIN
                ),
            ));
        }
        if self.v != WRITE_PATCH_VERSION {
            return Err(Error::invariant(
                ERR_CORRUPT,
                format!(
                    "unsupported write patch version {} (expected {})",
                    self.v, WRITE_PATCH_VERSION
                ),
            ));
        }
        if self.entries.len() > MAX_WRITE_PATCH_ENTRIES {
            return Err(Error::operational(
                ERR_TOO_LARGE,
                format!(
                    "write patch has {} entries (limit {})",
                    self.entries.len(),
                    MAX_WRITE_PATCH_ENTRIES
                ),
            ));
        }

        let mut prev_path: Option<&str> = None;
        let mut live_symlinks: BTreeSet<&str> = BTreeSet::new();

        for entry in &self.entries {
            let path = entry.path();
            validate_write_patch_path(path)?;

            if let Some(prev) = prev_path {
                match path.as_bytes().cmp(prev.as_bytes()) {
                    std::cmp::Ordering::Equal => {
                        return Err(Error::invariant(
                            ERR_CORRUPT,
                            format!("duplicate write patch entry {path:?}"),
                        ));
                    }
                    std::cmp::Ordering::Less => {
                        return Err(Error::invariant(
                            ERR_CORRUPT,
                            format!("unsorted write patch entry {path:?} after {prev:?}"),
                        ));
                    }
                    std::cmp::Ordering::Greater => {}
                }
            }
            prev_path = Some(path);

            match entry.payload() {
                Some(WritePatchPayload::File { blob, mode, .. }) => {
                    if !is_hex64(blob.as_str()) {
                        return Err(Error::invariant(
                            ERR_CORRUPT,
                            format!("invalid blob key in write patch entry {path:?}"),
                        ));
                    }
                    if *mode > 0o777 {
                        return Err(Error::invariant(
                            ERR_CORRUPT,
                            format!("invalid file mode {mode:#o} for write patch entry {path:?}"),
                        ));
                    }
                }
                Some(WritePatchPayload::Symlink { target }) => {
                    validate_symlink_target(path, target)?;
                    live_symlinks.insert(path);
                }
                None => {}
            }
        }

        // Reject any entry whose strict ancestor is a symlink created or
        // modified inside this same batch.
        if !live_symlinks.is_empty() {
            for entry in &self.entries {
                let path = entry.path();
                for ancestor in strict_ancestors(path) {
                    if live_symlinks.contains(ancestor) {
                        return Err(Error::invariant(
                            ERR_PATH_ESCAPE,
                            format!(
                                "write patch entry {path:?} traverses batch symlink {ancestor:?}"
                            ),
                        ));
                    }
                }
            }
        }

        Ok(())
    }

    /// Encode this manifest as canonical JSON after validation and size check.
    pub fn to_canonical_json(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes = canonical_json(self)?;
        if bytes.len() > MAX_WRITE_PATCH_BYTES {
            return Err(Error::operational(
                ERR_TOO_LARGE,
                format!(
                    "write patch manifest is {} bytes (limit {})",
                    bytes.len(),
                    MAX_WRITE_PATCH_BYTES
                ),
            ));
        }
        Ok(bytes)
    }

    /// Decode and validate a canonical JSON `WritePatch` manifest.
    pub fn from_canonical_json(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_WRITE_PATCH_BYTES {
            return Err(Error::operational(
                ERR_TOO_LARGE,
                format!(
                    "write patch manifest is {} bytes (limit {})",
                    bytes.len(),
                    MAX_WRITE_PATCH_BYTES
                ),
            ));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|e| Error::invariant(ERR_CORRUPT, format!("manifest is not UTF-8: {e}")))?;
        let patch: Self = serde_json::from_str(text)
            .map_err(|e| Error::invariant(ERR_CORRUPT, format!("invalid manifest JSON: {e}")))?;
        patch.validate()?;
        Ok(patch)
    }
}

/// Store a validated canonical `WritePatch` manifest in `cas/blobs` under
/// `DOMAIN_BLOB`.
pub fn store_write_patch(cas: &Cas<'_>, patch: &WritePatch) -> Result<BlobKey> {
    let bytes = patch.to_canonical_json()?;
    cas.put_blob(&bytes)
}

/// Load and validate a `WritePatch` manifest blob from `cas/blobs` under
/// `DOMAIN_BLOB`.
pub fn load_write_patch(cas: &Cas<'_>, key: &BlobKey) -> Result<WritePatch> {
    let bytes = cas.get_blob(key).map_err(map_cas_error)?;
    WritePatch::from_canonical_json(&bytes)
}

/// Policy options for [`materialize_write_patch`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MaterializeOptions {
    /// Permit Unix hardlinks to immutable CAS blobs only when `mode == 0o444`
    /// (exact `0o444`, never `0o555` or writable modes).
    pub allow_hardlink_readonly: bool,
}

/// Summary of operations performed by [`materialize_write_patch`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaterializeReport {
    /// Total entries processed.
    pub applied: usize,
    /// Regular files placed via copy-on-write reflink.
    pub reflinked: usize,
    /// Regular files placed via opt-in `0o444` Unix hardlink.
    pub hardlinked: usize,
    /// Regular files placed via byte copy.
    pub copied: usize,
    /// Symlinks created or updated.
    pub symlinks: usize,
    /// Existing paths removed.
    pub removed: usize,
}

/// Validate a relative `WritePatch` entry path and return its `/` components.
///
/// Enforces [`validate_tree_entry_path`] plus rejection of Windows reserved
/// device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..COM9`, `LPT1..LPT9`,
/// case-insensitive, with or without extension), trailing `.` or `' '`, and
/// alternate data stream colons (`:`).
pub fn validate_write_patch_path(path: &str) -> Result<Vec<&str>> {
    let components = validate_tree_entry_path(path)
        .map_err(|why| Error::usage(ERR_BAD_PATH, format!("invalid path {path:?}: {why}")))?;
    for &component in &components {
        if component.contains(':') {
            return Err(Error::usage(
                ERR_BAD_PATH,
                format!("invalid path {path:?}: ':' is not allowed"),
            ));
        }
        if component.ends_with('.') || component.ends_with(' ') {
            return Err(Error::usage(
                ERR_BAD_PATH,
                format!("invalid path {path:?}: component ends in '.' or space"),
            ));
        }
        if is_windows_reserved_device(component) {
            return Err(Error::usage(
                ERR_BAD_PATH,
                format!("invalid path {path:?}: reserved Windows device name"),
            ));
        }
    }
    Ok(components)
}

/// Validate that a symlink `target` at `link_rel` stays lexically contained
/// inside `dst_root`.
pub fn validate_symlink_target(link_rel: &str, target: &str) -> Result<()> {
    if target.is_empty() || target.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::usage(
            ERR_BAD_PATH,
            format!("invalid symlink target {target:?} for {link_rel:?}"),
        ));
    }
    if target.starts_with('/') || target.starts_with('\\') || has_windows_drive_prefix(target) {
        return Err(Error::invariant(
            ERR_PATH_ESCAPE,
            format!("symlink {link_rel:?} uses absolute target {target:?}"),
        ));
    }
    let mut depth: Vec<&str> = link_rel.split('/').collect();
    // Pop the link filename itself so target resolves relative to its parent.
    depth.pop();
    for segment in target.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if depth.pop().is_none() {
                return Err(Error::invariant(
                    ERR_PATH_ESCAPE,
                    format!("symlink {link_rel:?} target {target:?} escapes root"),
                ));
            }
            continue;
        }
        if segment.contains(':') {
            return Err(Error::usage(
                ERR_BAD_PATH,
                format!("invalid symlink target {target:?} for {link_rel:?}"),
            ));
        }
        depth.push(segment);
    }
    Ok(())
}

enum UndoAction {
    RemoveCreated {
        path: PathBuf,
    },
    RestoreFile {
        dst: PathBuf,
        backup: PathBuf,
        mode: Option<u32>,
        backup_is_hardlink: bool,
    },
    RestoreSymlink {
        dst: PathBuf,
        target: PathBuf,
    },
    RemoveCreatedDir {
        dir: PathBuf,
    },
}

struct PendingBackup {
    path: PathBuf,
    known_unshared: bool,
}

/// Materialize `patch` under `dst_root` from `cas` with atomic per-file
/// replacement and LIFO rollback on any failure.
pub fn materialize_write_patch(
    host: &Host<'_>,
    cas: &Cas<'_>,
    patch: &WritePatch,
    dst_root: &Path,
    opts: MaterializeOptions,
) -> Result<MaterializeReport> {
    host.barrier()?;
    patch.validate()?;
    let fs = host.fs;

    match fs.file_stat(dst_root) {
        Ok(Some(st)) if st.is_dir => {}
        Ok(Some(_)) => {
            return Err(Error::operational(
                ERR_IO,
                format!("destination root {} is not a directory", dst_root.display()),
            ));
        }
        Ok(None) => {
            return Err(Error::operational(
                ERR_IO,
                format!("destination root {} does not exist", dst_root.display()),
            ));
        }
        Err(e) => return Err(Error::from_io(ERR_IO, e)),
    }

    let mut report = MaterializeReport::default();
    let mut undo_stack: Vec<UndoAction> = Vec::new();
    let mut committed_backups: Vec<PendingBackup> = Vec::new();
    let mut created_dirs_seen: BTreeSet<PathBuf> = BTreeSet::new();

    for entry in &patch.entries {
        let components = validate_write_patch_path(entry.path())?;
        let step_result = match entry {
            WritePatchEntry::Created { path, payload } => apply_created(
                fs,
                cas,
                dst_root,
                path,
                &components,
                payload,
                opts,
                &mut created_dirs_seen,
                &mut undo_stack,
                &mut report,
            ),
            WritePatchEntry::Modified { path, payload } => apply_modified(
                fs,
                cas,
                dst_root,
                path,
                &components,
                payload,
                opts,
                &mut created_dirs_seen,
                &mut undo_stack,
                &mut committed_backups,
                &mut report,
            ),
            WritePatchEntry::Removed { .. } => apply_removed(
                fs,
                dst_root,
                &components,
                &mut undo_stack,
                &mut committed_backups,
                &mut report,
            ),
        };
        if let Err(err) = step_result {
            let final_err = rollback_lifo(fs, undo_stack, &committed_backups, err);
            return Err(final_err);
        }
        report.applied += 1;
    }

    for backup in committed_backups {
        let _ = remove_file_safe(fs, &backup.path, backup.known_unshared);
    }

    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn apply_created(
    fs: &dyn Fs,
    cas: &Cas<'_>,
    dst_root: &Path,
    rel_path: &str,
    components: &[&str],
    payload: &WritePatchPayload,
    opts: MaterializeOptions,
    created_dirs_seen: &mut BTreeSet<PathBuf>,
    undo_stack: &mut Vec<UndoAction>,
    report: &mut MaterializeReport,
) -> Result<()> {
    let dst = ensure_safe_parent_dirs(fs, dst_root, components, created_dirs_seen, undo_stack)?;
    match fs.file_stat(&dst) {
        Ok(Some(_)) => {
            return Err(Error::operational(
                ERR_IO,
                format!("created target {} already exists", dst.display()),
            ));
        }
        Ok(None) => {}
        Err(e) => return Err(Error::from_io(ERR_IO, e)),
    }

    let parent = dst
        .parent()
        .ok_or_else(|| Error::invariant(ERR_BAD_PATH, "entry path has no parent"))?;

    match payload {
        WritePatchPayload::File { blob, mode, size } => {
            let (stage, sharing) = stage_blob_file(fs, cas, parent, blob, *mode, *size, opts)?;
            let place = place_new_file(fs, &stage, &dst);
            if let Err(err) = place {
                let _ = remove_file_safe(fs, &stage, sharing != Sharing::Hardlink);
                return Err(err);
            }
            record_sharing(report, sharing);
            undo_stack.push(UndoAction::RemoveCreated { path: dst });
        }
        WritePatchPayload::Symlink { target } => {
            validate_symlink_target(rel_path, target)?;
            ensure_existing_target_ancestors_safe(fs, dst_root, rel_path, target)?;
            fs.create_symlink(Path::new(target), &dst)
                .map_err(|e| Error::from_io(ERR_IO, e))?;
            report.symlinks += 1;
            undo_stack.push(UndoAction::RemoveCreated { path: dst });
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn apply_modified(
    fs: &dyn Fs,
    cas: &Cas<'_>,
    dst_root: &Path,
    rel_path: &str,
    components: &[&str],
    payload: &WritePatchPayload,
    opts: MaterializeOptions,
    created_dirs_seen: &mut BTreeSet<PathBuf>,
    undo_stack: &mut Vec<UndoAction>,
    committed_backups: &mut Vec<PendingBackup>,
    report: &mut MaterializeReport,
) -> Result<()> {
    let dst = ensure_safe_parent_dirs(fs, dst_root, components, created_dirs_seen, undo_stack)?;
    let parent = dst
        .parent()
        .ok_or_else(|| Error::invariant(ERR_BAD_PATH, "entry path has no parent"))?;

    let existing_undo = capture_existing_backup(fs, parent, &dst)?;

    match payload {
        WritePatchPayload::File { blob, mode, size } => {
            let (stage, sharing) = match stage_blob_file(fs, cas, parent, blob, *mode, *size, opts)
            {
                Ok(pair) => pair,
                Err(err) => {
                    discard_unused_backup(fs, existing_undo);
                    return Err(err);
                }
            };
            if let Err(err) = xqua_os::replace_file_no_unprotect(&stage, &dst) {
                let _ = remove_file_safe(fs, &stage, sharing != Sharing::Hardlink);
                discard_unused_backup(fs, existing_undo);
                return Err(Error::from_io(ERR_IO, err));
            }
            record_sharing(report, sharing);
            push_backup_undo(existing_undo, &dst, undo_stack, committed_backups);
        }
        WritePatchPayload::Symlink { target } => {
            if let Err(err) = validate_symlink_target(rel_path, target).and_then(|()| {
                ensure_existing_target_ancestors_safe(fs, dst_root, rel_path, target)
            }) {
                discard_unused_backup(fs, existing_undo);
                return Err(err);
            }
            let stage = match create_symlink_stage(fs, parent, Path::new(target)) {
                Ok(path) => path,
                Err(err) => {
                    discard_unused_backup(fs, existing_undo);
                    return Err(err);
                }
            };
            if let Err(err) = xqua_os::replace_file_no_unprotect(&stage, &dst) {
                let _ = remove_file_safe(fs, &stage, true);
                discard_unused_backup(fs, existing_undo);
                return Err(Error::from_io(ERR_IO, err));
            }
            report.symlinks += 1;
            push_backup_undo(existing_undo, &dst, undo_stack, committed_backups);
        }
    }
    Ok(())
}

fn apply_removed(
    fs: &dyn Fs,
    dst_root: &Path,
    components: &[&str],
    undo_stack: &mut Vec<UndoAction>,
    committed_backups: &mut Vec<PendingBackup>,
    report: &mut MaterializeReport,
) -> Result<()> {
    let dst = verify_existing_parent_dirs(fs, dst_root, components)?;
    let Some(dst) = dst else {
        return Ok(());
    };
    let parent = dst
        .parent()
        .ok_or_else(|| Error::invariant(ERR_BAD_PATH, "entry path has no parent"))?;
    let existing = capture_existing_backup(fs, parent, &dst)?;
    if matches!(existing, ExistingBackup::Absent) {
        return Ok(());
    }
    if let Err(err) = remove_file_safe(fs, &dst, false) {
        discard_unused_backup(fs, existing);
        return Err(Error::from_io(ERR_IO, err));
    }
    report.removed += 1;
    push_backup_undo(existing, &dst, undo_stack, committed_backups);
    Ok(())
}

enum ExistingBackup {
    Absent,
    File {
        backup: PathBuf,
        mode: Option<u32>,
        is_hardlink: bool,
        known_unshared: bool,
    },
    Symlink {
        target: PathBuf,
    },
}

fn capture_existing_backup(fs: &dyn Fs, parent: &Path, dst: &Path) -> Result<ExistingBackup> {
    match fs.file_stat(dst) {
        Ok(None) => Ok(ExistingBackup::Absent),
        Ok(Some(st)) if st.is_symlink => {
            let target = fs.read_link(dst).map_err(|e| Error::from_io(ERR_IO, e))?;
            Ok(ExistingBackup::Symlink { target })
        }
        Ok(Some(st)) if st.is_dir => Err(Error::operational(
            ERR_IO,
            format!("cannot replace or remove directory {}", dst.display()),
        )),
        Ok(Some(_)) => {
            let mode = fs.file_mode(dst).ok().flatten();
            let (backup, is_hardlink) = create_file_backup(fs, parent, dst)?;
            Ok(ExistingBackup::File {
                backup,
                mode,
                is_hardlink,
                known_unshared: !is_hardlink,
            })
        }
        Err(e) => Err(Error::from_io(ERR_IO, e)),
    }
}

fn create_file_backup(fs: &dyn Fs, parent: &Path, dst: &Path) -> Result<(PathBuf, bool)> {
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let bak = parent.join(format!("{TEMP_PREFIX}bak-{}", temp_tag()?));
        // Prefer atomic hardlink backup so dst is never absent before replace.
        match fs.hard_link(dst, &bak) {
            Ok(()) => return Ok((bak, true)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) if is_link_fallback_error(&err) => {
                copy_file_exclusive(fs, dst, &bak).map_err(|e| Error::from_io(ERR_IO, e))?;
                return Ok((bak, false));
            }
            Err(err) => return Err(Error::from_io(ERR_IO, err)),
        }
    }
    Err(Error::operational(
        ERR_IO,
        format!("could not allocate backup file under {}", parent.display()),
    ))
}

fn discard_unused_backup(fs: &dyn Fs, backup: ExistingBackup) {
    if let ExistingBackup::File {
        backup,
        known_unshared,
        ..
    } = backup
    {
        let _ = remove_file_safe(fs, &backup, known_unshared);
    }
}

fn push_backup_undo(
    backup: ExistingBackup,
    dst: &Path,
    undo_stack: &mut Vec<UndoAction>,
    committed_backups: &mut Vec<PendingBackup>,
) {
    match backup {
        ExistingBackup::Absent => {
            undo_stack.push(UndoAction::RemoveCreated {
                path: dst.to_path_buf(),
            });
        }
        ExistingBackup::File {
            backup,
            mode,
            is_hardlink,
            known_unshared,
        } => {
            committed_backups.push(PendingBackup {
                path: backup.clone(),
                known_unshared,
            });
            undo_stack.push(UndoAction::RestoreFile {
                dst: dst.to_path_buf(),
                backup,
                mode,
                backup_is_hardlink: is_hardlink,
            });
        }
        ExistingBackup::Symlink { target } => {
            undo_stack.push(UndoAction::RestoreSymlink {
                dst: dst.to_path_buf(),
                target,
            });
        }
    }
}

fn stage_blob_file(
    fs: &dyn Fs,
    cas: &Cas<'_>,
    parent: &Path,
    blob: &BlobKey,
    mode: u32,
    expected_size: u64,
    opts: MaterializeOptions,
) -> Result<(PathBuf, Sharing)> {
    cas.with_shared_blob_path(blob, |blob_path| {
        let st = match fs.file_stat(blob_path) {
            Ok(Some(st)) if !st.is_dir && !st.is_symlink => st,
            Ok(None) => {
                return Err(Error::operational(
                    ERR_MISSING_BLOB,
                    format!("blob {blob} is missing from CAS"),
                ));
            }
            Ok(Some(_)) => {
                return Err(Error::invariant(
                    ERR_CORRUPT,
                    format!("CAS blob {blob} is not a regular file"),
                ));
            }
            Err(e) => return Err(Error::from_io(ERR_IO, e)),
        };
        if st.size != expected_size {
            return Err(Error::invariant(
                ERR_CORRUPT,
                format!(
                    "blob {blob} size mismatch: expected {expected_size}, got {}",
                    st.size
                ),
            ));
        }

        let (stage, sharing) = place_staged_from_blob(fs, blob_path, parent, mode, opts)?;

        // Never call set_file_mode or set_readonly on a hardlinked inode.
        if sharing != Sharing::Hardlink {
            #[cfg(unix)]
            {
                if let Err(err) = fs.set_file_mode(&stage, mode) {
                    let _ = remove_file_safe(fs, &stage, true);
                    return Err(Error::from_io(ERR_IO, err));
                }
            }
            #[cfg(windows)]
            {
                if mode == 0o444 {
                    if let Err(err) = fs.set_readonly(&stage, true) {
                        let _ = remove_file_safe(fs, &stage, true);
                        return Err(Error::from_io(ERR_IO, err));
                    }
                }
            }
        }
        Ok((stage, sharing))
    })
    .map_err(map_cas_error)
}

fn place_staged_from_blob(
    fs: &dyn Fs,
    blob_path: &Path,
    parent: &Path,
    mode: u32,
    opts: MaterializeOptions,
) -> Result<(PathBuf, Sharing)> {
    // Hardlink is allowed ONLY on Unix when opt-in is true and mode is exact 0o444.
    let can_hardlink = cfg!(unix) && opts.allow_hardlink_readonly && mode == 0o444;
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let stage = parent.join(format!("{TEMP_PREFIX}stage-{}", temp_tag()?));
        match xqua_os::reflink_new(blob_path, &stage) {
            Ok(()) => return Ok((stage, Sharing::Reflink)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) if is_link_fallback_error(&err) => {
                if can_hardlink {
                    match fs.hard_link(blob_path, &stage) {
                        Ok(()) => return Ok((stage, Sharing::Hardlink)),
                        Err(link_err) if link_err.kind() == io::ErrorKind::AlreadyExists => {
                            continue;
                        }
                        Err(link_err) if is_link_fallback_error(&link_err) => {}
                        Err(link_err) => return Err(Error::from_io(ERR_IO, link_err)),
                    }
                }
                match copy_file_exclusive(fs, blob_path, &stage) {
                    Ok(()) => return Ok((stage, Sharing::Copy)),
                    Err(copy_err) if copy_err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(copy_err) => return Err(Error::from_io(ERR_IO, copy_err)),
                }
            }
            Err(err) => return Err(Error::from_io(ERR_IO, err)),
        }
    }
    Err(Error::operational(
        ERR_IO,
        format!("could not allocate stage file under {}", parent.display()),
    ))
}

fn place_new_file(fs: &dyn Fs, stage: &Path, dst: &Path) -> Result<()> {
    // Hardlink + unlink guarantees Created never clobbers a concurrent file.
    match fs.hard_link(stage, dst) {
        Ok(()) => {
            let _ = remove_file_safe(fs, stage, false);
            Ok(())
        }
        Err(err) if is_link_fallback_error(&err) => {
            xqua_os::replace_file_no_unprotect(stage, dst).map_err(|e| Error::from_io(ERR_IO, e))
        }
        Err(err) => Err(Error::from_io(ERR_IO, err)),
    }
}

fn create_symlink_stage(fs: &dyn Fs, parent: &Path, target: &Path) -> Result<PathBuf> {
    for _ in 0..MAX_TEMP_ATTEMPTS {
        let stage = parent.join(format!("{TEMP_PREFIX}sym-{}", temp_tag()?));
        match fs.create_symlink(target, &stage) {
            Ok(()) => return Ok(stage),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(Error::from_io(ERR_IO, err)),
        }
    }
    Err(Error::operational(
        ERR_IO,
        format!(
            "could not allocate symlink stage under {}",
            parent.display()
        ),
    ))
}

fn ensure_safe_parent_dirs(
    fs: &dyn Fs,
    dst_root: &Path,
    components: &[&str],
    created_dirs_seen: &mut BTreeSet<PathBuf>,
    undo_stack: &mut Vec<UndoAction>,
) -> Result<PathBuf> {
    let mut cur = dst_root.to_path_buf();
    let parent_count = components.len().saturating_sub(1);
    for &component in &components[..parent_count] {
        cur.push(component);
        match fs.file_stat(&cur) {
            Ok(Some(st)) if st.is_symlink => {
                return Err(Error::invariant(
                    ERR_PATH_ESCAPE,
                    format!("ancestor {} is a symlink or reparse point", cur.display()),
                ));
            }
            Ok(Some(st)) if st.is_dir => {}
            Ok(Some(_)) => {
                return Err(Error::operational(
                    ERR_IO,
                    format!("ancestor {} is not a directory", cur.display()),
                ));
            }
            Ok(None) => {
                fs.create_dir_all(&cur)
                    .map_err(|e| Error::from_io(ERR_IO, e))?;
                match fs.file_stat(&cur) {
                    Ok(Some(st)) if st.is_dir && !st.is_symlink => {}
                    Ok(Some(st)) if st.is_symlink => {
                        return Err(Error::invariant(
                            ERR_PATH_ESCAPE,
                            format!("created ancestor {} is a symlink", cur.display()),
                        ));
                    }
                    Ok(_) => {
                        return Err(Error::operational(
                            ERR_IO,
                            format!("created ancestor {} is not a directory", cur.display()),
                        ));
                    }
                    Err(e) => return Err(Error::from_io(ERR_IO, e)),
                }
                if created_dirs_seen.insert(cur.clone()) {
                    undo_stack.push(UndoAction::RemoveCreatedDir { dir: cur.clone() });
                }
            }
            Err(e) => return Err(Error::from_io(ERR_IO, e)),
        }
    }
    if let Some(&leaf) = components.last() {
        cur.push(leaf);
    }
    Ok(cur)
}

fn verify_existing_parent_dirs(
    fs: &dyn Fs,
    dst_root: &Path,
    components: &[&str],
) -> Result<Option<PathBuf>> {
    let mut cur = dst_root.to_path_buf();
    let parent_count = components.len().saturating_sub(1);
    for &component in &components[..parent_count] {
        cur.push(component);
        match fs.file_stat(&cur) {
            Ok(Some(st)) if st.is_symlink => {
                return Err(Error::invariant(
                    ERR_PATH_ESCAPE,
                    format!("ancestor {} is a symlink or reparse point", cur.display()),
                ));
            }
            Ok(Some(st)) if st.is_dir => {}
            Ok(Some(_)) | Ok(None) => return Ok(None),
            Err(e) => return Err(Error::from_io(ERR_IO, e)),
        }
    }
    if let Some(&leaf) = components.last() {
        cur.push(leaf);
    }
    Ok(Some(cur))
}

fn ensure_existing_target_ancestors_safe(
    fs: &dyn Fs,
    dst_root: &Path,
    link_rel: &str,
    target: &str,
) -> Result<()> {
    let mut parts: Vec<&str> = link_rel.split('/').collect();
    parts.pop();
    for segment in target.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if parts.pop().is_none() {
                return Err(Error::invariant(
                    ERR_PATH_ESCAPE,
                    format!("symlink {link_rel:?} target {target:?} escapes root"),
                ));
            }
            continue;
        }
        parts.push(segment);
    }
    let mut cur = dst_root.to_path_buf();
    for part in parts.iter().take(parts.len().saturating_sub(1)) {
        cur.push(part);
        match fs.file_stat(&cur) {
            Ok(Some(st)) if st.is_symlink => {
                return Err(Error::invariant(
                    ERR_PATH_ESCAPE,
                    format!(
                        "symlink {link_rel:?} target traverses symlink ancestor {}",
                        cur.display()
                    ),
                ));
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(e) => return Err(Error::from_io(ERR_IO, e)),
        }
    }
    Ok(())
}

fn rollback_lifo(
    fs: &dyn Fs,
    mut undo_stack: Vec<UndoAction>,
    committed_backups: &[PendingBackup],
    orig_err: Error,
) -> Error {
    let mut undo_errors: Vec<String> = Vec::new();
    while let Some(action) = undo_stack.pop() {
        match action {
            UndoAction::RemoveCreated { path } => {
                if let Err(err) = remove_file_safe(fs, &path, false) {
                    undo_errors.push(format!("remove {}: {err}", path.display()));
                }
            }
            UndoAction::RestoreFile {
                dst,
                backup,
                mode,
                backup_is_hardlink,
            } => {
                if let Err(err) = xqua_os::replace_file_no_unprotect(&backup, &dst) {
                    undo_errors.push(format!(
                        "restore {} from {}: {err}",
                        dst.display(),
                        backup.display()
                    ));
                    continue;
                }
                if !backup_is_hardlink
                    && let Some(bits) = mode
                    && cfg!(unix)
                    && let Err(err) = fs.set_file_mode(&dst, bits)
                {
                    undo_errors.push(format!("restore mode {}: {err}", dst.display()));
                }
            }
            UndoAction::RestoreSymlink { dst, target } => {
                if let Some(parent) = dst.parent() {
                    match create_symlink_stage(fs, parent, &target) {
                        Ok(tmp) => {
                            if let Err(err) = xqua_os::replace_file_no_unprotect(&tmp, &dst) {
                                let _ = remove_file_safe(fs, &tmp, true);
                                undo_errors
                                    .push(format!("restore symlink {}: {err}", dst.display()));
                            }
                        }
                        Err(err) => {
                            undo_errors.push(format!(
                                "stage symlink restore {}: {}",
                                dst.display(),
                                err.message
                            ));
                        }
                    }
                } else {
                    undo_errors.push(format!("restore symlink {}: missing parent", dst.display()));
                }
            }
            UndoAction::RemoveCreatedDir { dir } => match fs.read_dir(&dir) {
                Ok(entries) if entries.is_empty() => {
                    if let Err(err) = fs.remove_dir_all(&dir) {
                        undo_errors.push(format!("rmdir {}: {err}", dir.display()));
                    }
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => undo_errors.push(format!("read_dir {}: {err}", dir.display())),
            },
        }
    }

    // Best-effort cleanup of any leftover backup files when rollback succeeded.
    if undo_errors.is_empty() {
        for backup in committed_backups {
            let _ = remove_file_safe(fs, &backup.path, backup.known_unshared);
        }
        return orig_err;
    }

    Error::invariant(
        ERR_ROLLBACK_INCOMPLETE,
        format!(
            "rollback incomplete after {} ({}): {}",
            orig_err.code,
            orig_err.message,
            undo_errors.join("; ")
        ),
    )
}

/// Remove a file without ever clearing read-only bits on a multi-linked inode.
///
/// On Unix, unlinking a `0o444` file requires write permission on its parent
/// directory only, so `chmod` / `set_readonly(false)` is never called.
/// On Windows, `set_readonly(false)` is only attempted when `known_unshared`
/// is true (a copy created by this call), never on a possibly-hardlinked file.
fn remove_file_safe(fs: &dyn Fs, path: &Path, known_unshared: bool) -> io::Result<()> {
    match fs.remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(first) => {
            #[cfg(windows)]
            {
                if known_unshared && first.kind() == io::ErrorKind::PermissionDenied {
                    let _ = fs.set_readonly(path, false);
                    return match fs.remove_file(path) {
                        Ok(()) => Ok(()),
                        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                        Err(e) => Err(e),
                    };
                }
            }
            let _ = known_unshared;
            Err(first)
        }
    }
}

fn copy_file_exclusive(fs: &dyn Fs, src: &Path, dst: &Path) -> io::Result<()> {
    xqua_os::copy_file_exclusive(fs, src, dst)
}

fn is_link_fallback_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    #[cfg(target_os = "linux")]
    {
        matches!(err.raw_os_error(), Some(18 | 95 | 38)) // EXDEV, EOPNOTSUPP, ENOSYS
    }
    #[cfg(target_os = "macos")]
    {
        matches!(err.raw_os_error(), Some(18 | 45 | 102 | 78)) // EXDEV, ENOTSUP, EOPNOTSUPP, ENOSYS
    }
    #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
    {
        matches!(err.raw_os_error(), Some(18)) // EXDEV
    }
    #[cfg(not(unix))]
    {
        false
    }
}

fn map_cas_error(err: Error) -> Error {
    match err.code.as_str() {
        "cas.missing" => Error::operational(ERR_MISSING_BLOB, err.message),
        "cas.corrupt" => Error::invariant(ERR_CORRUPT, err.message),
        _ if err.code.starts_with("cas.") => {
            Error::operational(ERR_IO, format!("{}: {}", err.code, err.message))
        }
        _ => err,
    }
}

fn record_sharing(report: &mut MaterializeReport, sharing: Sharing) {
    match sharing {
        Sharing::Reflink => report.reflinked += 1,
        Sharing::Hardlink => report.hardlinked += 1,
        Sharing::Copy => report.copied += 1,
    }
}

fn temp_tag() -> Result<String> {
    random_16_hex().map_err(|e| Error::from_io(ERR_IO, e))
}

fn strict_ancestors(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(|(idx, _)| &path[..idx])
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn is_windows_reserved_device(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or(component)
        .trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    let rest = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"));
    matches!(
        rest,
        Some(digit) if digit.len() == 1 && matches!(digit.as_bytes()[0], b'1'..=b'9')
    )
}

#[cfg(test)]
mod tests {
    use xqua_home::Home;
    use xqua_os::{EXIT_INVARIANT, EXIT_OPERATIONAL, EXIT_USAGE};

    use super::*;

    fn test_home_and_dst(tag: &str) -> (PathBuf, Home, PathBuf) {
        let base = xqua_test_support::scratch(tag);
        let home_dir = base.join("home");
        let dst = base.join("dst");
        std::fs::create_dir_all(&home_dir).expect("mkdir home");
        std::fs::create_dir_all(&dst).expect("mkdir dst");
        let env_map =
            xqua_home::MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned());
        let host = Host::real();
        let home = Home::resolve(&env_map, &host).expect("resolve home");
        home.ensure(&host).expect("ensure home");
        (base, home, dst)
    }

    fn zero_key() -> BlobKey {
        BlobKey::parse("0".repeat(64)).expect("zero key")
    }

    #[test]
    fn test_manifest_roundtrip_and_domain_blob() {
        let (base, home, _dst) = test_home_and_dst("roundtrip");
        let host = Host::real();
        let cas = Cas::new(&home, &host);
        let blob = cas.put_blob(b"hello").expect("put blob");

        let patch = WritePatch::new(vec![
            WritePatchEntry::Created {
                path: "a/hello.txt".to_string(),
                payload: WritePatchPayload::File {
                    blob,
                    mode: 0o644,
                    size: 5,
                },
            },
            WritePatchEntry::Modified {
                path: "a/link".to_string(),
                payload: WritePatchPayload::Symlink {
                    target: "hello.txt".to_string(),
                },
            },
            WritePatchEntry::Removed {
                path: "b/old.txt".to_string(),
            },
        ])
        .expect("valid patch");

        let key = store_write_patch(&cas, &patch).expect("store");
        let raw = cas.get_blob(&key).expect("raw blob under DOMAIN_BLOB");
        let value: serde_json::Value = serde_json::from_slice(&raw).expect("json");
        assert_eq!(value["domain"], WRITE_PATCH_DOMAIN);
        assert_eq!(value["v"], WRITE_PATCH_VERSION);

        let loaded = load_write_patch(&cas, &key).expect("load");
        assert_eq!(loaded, patch);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_manifest_validation_rejects_corrupt_and_too_large() {
        let bad_domain = serde_json::json!({
            "domain": "xqua/other/v1",
            "v": 1,
            "entries": []
        });
        let err = WritePatch::from_canonical_json(bad_domain.to_string().as_bytes())
            .expect_err("bad domain");
        assert_eq!(err.code, ERR_CORRUPT);
        assert_eq!(err.exit, EXIT_INVARIANT);

        let bad_version = serde_json::json!({
            "domain": WRITE_PATCH_DOMAIN,
            "v": 2,
            "entries": []
        });
        let err = WritePatch::from_canonical_json(bad_version.to_string().as_bytes())
            .expect_err("bad version");
        assert_eq!(err.code, ERR_CORRUPT);
        assert_eq!(err.exit, EXIT_INVARIANT);

        let unsorted = WritePatch::new(vec![
            WritePatchEntry::Removed {
                path: "b".to_string(),
            },
            WritePatchEntry::Removed {
                path: "a".to_string(),
            },
        ])
        .expect_err("unsorted");
        assert_eq!(unsorted.code, ERR_CORRUPT);
        assert_eq!(unsorted.exit, EXIT_INVARIANT);

        let duplicate = WritePatch::new(vec![
            WritePatchEntry::Removed {
                path: "a".to_string(),
            },
            WritePatchEntry::Removed {
                path: "a".to_string(),
            },
        ])
        .expect_err("duplicate");
        assert_eq!(duplicate.code, ERR_CORRUPT);
        assert_eq!(duplicate.exit, EXIT_INVARIANT);

        let bad_hex = serde_json::json!({
            "domain": WRITE_PATCH_DOMAIN,
            "v": 1,
            "entries": [{
                "op": "created",
                "path": "a",
                "payload": {
                    "kind": "file",
                    "blob": "ZZZZ",
                    "mode": 420,
                    "size": 0
                }
            }]
        });
        let err =
            WritePatch::from_canonical_json(bad_hex.to_string().as_bytes()).expect_err("bad hex");
        assert_eq!(err.code, ERR_CORRUPT);
        assert_eq!(err.exit, EXIT_INVARIANT);

        let err = WritePatch::from_canonical_json(&[0xff, 0xfe]).expect_err("non-utf8");
        assert_eq!(err.code, ERR_CORRUPT);
        assert_eq!(err.exit, EXIT_INVARIANT);

        let bad_mode = WritePatch::new(vec![WritePatchEntry::Created {
            path: "suid".to_string(),
            payload: WritePatchPayload::File {
                blob: zero_key(),
                mode: 0o4755,
                size: 0,
            },
        }])
        .expect_err("bad mode");
        assert_eq!(bad_mode.code, ERR_CORRUPT);
        assert_eq!(bad_mode.exit, EXIT_INVARIANT);

        let too_many: Vec<WritePatchEntry> = (0..=MAX_WRITE_PATCH_ENTRIES)
            .map(|i| WritePatchEntry::Removed {
                path: format!("f{i:06}"),
            })
            .collect();
        let err = WritePatch::new(too_many).expect_err("too many entries");
        assert_eq!(err.code, ERR_TOO_LARGE);
        assert_eq!(err.exit, EXIT_OPERATIONAL);

        let oversized = vec![b' '; MAX_WRITE_PATCH_BYTES + 1];
        let err = WritePatch::from_canonical_json(&oversized).expect_err("oversized manifest");
        assert_eq!(err.code, ERR_TOO_LARGE);
        assert_eq!(err.exit, EXIT_OPERATIONAL);
    }

    #[test]
    fn test_path_validation_rejects_windows_reserved_ads_trailing_and_traversals() {
        for bad in [
            "",
            "/abs",
            "a//b",
            "a/..",
            "a\\b",
            "C:/x",
            "CON",
            "con.txt",
            "dir/PRN",
            "AUX.log",
            "NUL",
            "COM1",
            "com9.tar.gz",
            "LPT1",
            "LPT9",
            "CON .txt",
            "foo.",
            "foo ",
            "dir./file",
            "dir /file",
            "a:stream",
            "dir/file:data",
        ] {
            let err = validate_write_patch_path(bad).expect_err(bad);
            assert_eq!(err.code, ERR_BAD_PATH, "path={bad:?}");
            assert_eq!(err.exit, EXIT_USAGE, "path={bad:?}");
        }

        for good in [
            "src/main.rs",
            ".gitignore",
            "..y.js",
            "a..b",
            "COM0",
            "LPT0",
            "console.rs",
        ] {
            assert!(validate_write_patch_path(good).is_ok(), "path={good:?}");
        }
    }

    #[test]
    fn test_symlink_escape_and_batch_traversal_refused() {
        for (link, target) in [
            ("link", "/etc/passwd"),
            ("link", "../outside"),
            ("a/link", "../../outside"),
            ("a/link", "..\\..\\outside"),
        ] {
            let err = validate_symlink_target(link, target).expect_err(target);
            assert_eq!(err.code, ERR_PATH_ESCAPE);
            assert_eq!(err.exit, EXIT_INVARIANT);
        }

        assert!(validate_symlink_target("a/link", "../b.txt").is_ok());

        let traversal = WritePatch::new(vec![
            WritePatchEntry::Created {
                path: "a".to_string(),
                payload: WritePatchPayload::Symlink {
                    target: "sub".to_string(),
                },
            },
            WritePatchEntry::Created {
                path: "a/file.txt".to_string(),
                payload: WritePatchPayload::File {
                    blob: zero_key(),
                    mode: 0o644,
                    size: 0,
                },
            },
        ])
        .expect_err("batch symlink traversal");
        assert_eq!(traversal.code, ERR_PATH_ESCAPE);
        assert_eq!(traversal.exit, EXIT_INVARIANT);

        #[cfg(unix)]
        {
            let (base, home, dst) = test_home_and_dst("sym-ancestor");
            let outside = base.join("outside");
            std::fs::create_dir_all(&outside).expect("mkdir outside");
            std::os::unix::fs::symlink(&outside, dst.join("escape")).expect("symlink");
            let host = Host::real();
            let cas = Cas::new(&home, &host);
            let blob = cas.put_blob(b"x").expect("put");
            let patch = WritePatch::new(vec![WritePatchEntry::Created {
                path: "escape/pwn".to_string(),
                payload: WritePatchPayload::File {
                    blob,
                    mode: 0o644,
                    size: 1,
                },
            }])
            .expect("valid manifest");
            let err =
                materialize_write_patch(&host, &cas, &patch, &dst, MaterializeOptions::default())
                    .expect_err("ancestor symlink escape");
            assert_eq!(err.code, ERR_PATH_ESCAPE);
            assert_eq!(err.exit, EXIT_INVARIANT);
            assert!(!outside.join("pwn").exists());
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn test_materialize_and_hardlink_policy() {
        let (base, home, dst) = test_home_and_dst("materialize");
        let host = Host::real();
        let cas = Cas::new(&home, &host);
        let ro_blob = cas.put_blob(b"ro-data").expect("ro blob");
        let exec_blob = cas.put_blob(b"#!/bin/sh\n").expect("exec blob");
        let mod_blob = cas.put_blob(b"updated").expect("mod blob");

        std::fs::write(dst.join("existing.txt"), b"original").expect("write existing");
        std::fs::write(dst.join("old.txt"), b"delete-me").expect("write old");

        let patch = WritePatch::new(vec![
            WritePatchEntry::Created {
                path: "bin/run.sh".to_string(),
                payload: WritePatchPayload::File {
                    blob: exec_blob,
                    mode: 0o555,
                    size: 10,
                },
            },
            WritePatchEntry::Modified {
                path: "existing.txt".to_string(),
                payload: WritePatchPayload::File {
                    blob: mod_blob,
                    mode: 0o644,
                    size: 7,
                },
            },
            WritePatchEntry::Removed {
                path: "old.txt".to_string(),
            },
            WritePatchEntry::Created {
                path: "ro.txt".to_string(),
                payload: WritePatchPayload::File {
                    blob: ro_blob,
                    mode: 0o444,
                    size: 7,
                },
            },
        ])
        .expect("patch");

        let report = materialize_write_patch(
            &host,
            &cas,
            &patch,
            &dst,
            MaterializeOptions {
                allow_hardlink_readonly: true,
            },
        )
        .expect("materialize");
        assert_eq!(report.applied, 4);
        assert_eq!(report.removed, 1);
        assert_eq!(
            std::fs::read(dst.join("existing.txt")).expect("read"),
            b"updated"
        );
        assert_eq!(std::fs::read(dst.join("ro.txt")).expect("read"), b"ro-data");
        assert!(!dst.join("old.txt").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let exec_meta = std::fs::symlink_metadata(dst.join("bin/run.sh")).expect("exec meta");
            assert_eq!(exec_meta.mode() & 0o777, 0o555);
            // 0o555 must never be hardlinked to a CAS blob.
            assert_eq!(exec_meta.nlink(), 1);
            let ro_meta = std::fs::symlink_metadata(dst.join("ro.txt")).expect("ro meta");
            assert_eq!(ro_meta.mode() & 0o777, 0o444);
        }

        assert_no_wp_temps(&dst);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_materialize_missing_blob_rolls_back_lifo_cleanly() {
        let (base, home, dst) = test_home_and_dst("rollback");
        let host = Host::real();
        let cas = Cas::new(&home, &host);
        let created_blob = cas.put_blob(b"new-file").expect("created blob");
        let mod_blob = cas.put_blob(b"new-existing").expect("mod blob");

        std::fs::write(dst.join("existing.txt"), b"orig-existing").expect("write existing");
        std::fs::write(dst.join("old.txt"), b"keep-me").expect("write old");

        let patch = WritePatch::new(vec![
            WritePatchEntry::Created {
                path: "a/new.txt".to_string(),
                payload: WritePatchPayload::File {
                    blob: created_blob,
                    mode: 0o644,
                    size: 8,
                },
            },
            WritePatchEntry::Modified {
                path: "existing.txt".to_string(),
                payload: WritePatchPayload::File {
                    blob: mod_blob,
                    mode: 0o644,
                    size: 12,
                },
            },
            WritePatchEntry::Removed {
                path: "old.txt".to_string(),
            },
            WritePatchEntry::Created {
                path: "z_missing.txt".to_string(),
                payload: WritePatchPayload::File {
                    blob: zero_key(),
                    mode: 0o644,
                    size: 1,
                },
            },
        ])
        .expect("patch");

        let err = materialize_write_patch(&host, &cas, &patch, &dst, MaterializeOptions::default())
            .expect_err("missing blob should fail");
        assert_eq!(err.code, ERR_MISSING_BLOB);
        assert_eq!(err.exit, EXIT_OPERATIONAL);

        assert!(!dst.join("a/new.txt").exists());
        assert!(!dst.join("a").exists());
        assert_eq!(
            std::fs::read(dst.join("existing.txt")).expect("existing"),
            b"orig-existing"
        );
        assert_eq!(std::fs::read(dst.join("old.txt")).expect("old"), b"keep-me");
        assert_no_wp_temps(&dst);

        let _ = std::fs::remove_dir_all(&base);
    }

    fn assert_no_wp_temps(dir: &Path) {
        for entry in std::fs::read_dir(dir).expect("read_dir") {
            let entry = entry.expect("entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(!name.starts_with(TEMP_PREFIX), "leftover temp {name}");
            let path = entry.path();
            if entry.file_type().expect("ft").is_dir() {
                assert_no_wp_temps(&path);
            }
        }
    }
}
