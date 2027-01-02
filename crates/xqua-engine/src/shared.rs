//! The shared build store: registry compile outputs
//! and registry build-script runs shared by every checkout of one home. This
//! is the only module that touches `<home>/build/shared`.
//!
//! An entry's outputs are immutable once published: it is created by renaming a
//! staged directory onto an absent name, read only after every destination byte
//! is hashed against its recorded blob, and removed only by GC under rank 23
//! exclusive. The one later write replaces `entry.json` atomically, to add the
//! `ReadPatch` an untraced entry lacks, when a traced run made equal outputs.
//! Divergence or corruption poisons a pre for later lookups (forward-only).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use xqua_bridge::Note;
use xqua_cas::{
    BlobKey, TreeHash,
    hash::{DOMAIN_BLOB, DOMAIN_TREE, hash_bytes, hash_copy, hash_stream, hex_encode, is_hex64},
    validate_tree_entry_path,
};
use xqua_home::{Config, Home};
use xqua_os::{Clock, Error, FileMode, Fs, Host, LockMode, RankedFile, Result};

use crate::{
    keys,
    remote::{
        RemoteSharedEnvelope, RemoteSharedKind, RemoteSharedStore, build_remote_shared_envelope,
    },
    statcache::StatCache,
};

/// The scope of every `Shared` portable unit's keys.
pub(crate) const PORTABLE_SCOPE: &str = "portable/v1";

/// Static portability, decided from the plan alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    Portable,
    Checkout,
}

impl Scope {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Scope::Portable => "portable",
            Scope::Checkout => "checkout",
        }
    }
}

/// Why a portable unit runs in its checkout for this run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FallbackWhy {
    Poisoned,
    OtherKey,
    Local,
    LocalInput,
    ClaimWait,
    Gate,
    Reads,
    Corrupt,
    /// `--read-patch off`: the result of a build script is not published.
    ReadPatchOff,
    /// It is compiled incrementally.
    Incremental,
}

impl FallbackWhy {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            FallbackWhy::Poisoned => "poisoned",
            FallbackWhy::OtherKey => "other_key",
            FallbackWhy::Local => "local",
            FallbackWhy::LocalInput => "local_input",
            FallbackWhy::ClaimWait => "claim_wait",
            FallbackWhy::Gate => "gate",
            FallbackWhy::Reads => "reads",
            FallbackWhy::Corrupt => "corrupt",
            FallbackWhy::ReadPatchOff => "readpatch_off",
            FallbackWhy::Incremental => "incremental",
        }
    }
}

/// A per-run decision for a portable unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Placement {
    Shared,
    Fallback(FallbackWhy),
}

impl Placement {
    pub(crate) fn name(self) -> String {
        match self {
            Placement::Shared => "shared".to_string(),
            Placement::Fallback(why) => format!("fallback:{}", why.as_str()),
        }
    }
}

/// The placement rule: a portable unit is `Shared` unless a
/// cause in the table makes it `Fallback`. Markers are read by the caller.
/// `local_input` is `Coordinator::local`, `local` the store's marker on a run.
pub(crate) fn place(
    is_run: bool,
    gate: bool,
    reads_fallback: bool,
    poisoned: bool,
    local: bool,
    local_input: bool,
) -> Placement {
    if local_input {
        Placement::Fallback(FallbackWhy::LocalInput)
    } else if poisoned {
        Placement::Fallback(FallbackWhy::Poisoned)
    } else if reads_fallback {
        Placement::Fallback(FallbackWhy::Reads)
    } else if is_run && gate {
        Placement::Fallback(FallbackWhy::Gate)
    } else if is_run && local {
        Placement::Fallback(FallbackWhy::Local)
    } else {
        Placement::Shared
    }
}

/// Which half of the store an entry lives in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Compile,
    Run,
}

/// Who published an entry (copied into a gate's `shared_from`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Producer {
    pub(crate) checkout_id: String,
    pub(crate) session: String,
    pub(crate) purpose: String,
    pub(crate) run: String,
}

/// One file of an entry.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct FileRef {
    pub(crate) file: String,
    pub(crate) blob: String,
    pub(crate) bytes: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) exec: bool,
}

/// `u/<pre2>/<pre>/<key>/entry.json`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct CompileEntry {
    pub(crate) v: u32,
    pub(crate) kind: String,
    pub(crate) pre: String,
    pub(crate) key: String,
    pub(crate) manifest: BTreeMap<String, String>,
    pub(crate) env_deps: BTreeMap<String, String>,
    /// `rmeta` and `link`.
    pub(crate) outputs: BTreeMap<String, FileRef>,
    pub(crate) diagnostics: FileRef,
    pub(crate) unit: String,
    pub(crate) toolchain_id: String,
    pub(crate) target: String,
    pub(crate) producer: Producer,
    pub(crate) created_ms: u64,
    pub(crate) bytes: u64,
    #[serde(default)]
    pub(crate) read_patch_status: String,
    #[serde(default)]
    pub(crate) read_patch_backend: String,
    #[serde(default)]
    pub(crate) read_patch: Option<xqua_build::ReadPatch>,
    /// Sandbox label of the action that made the outputs. Empty in entries of
    /// older versions and then counts as no sandbox.
    #[serde(default)]
    pub(crate) sandbox: String,
    #[serde(default)]
    pub(crate) sandbox_network: bool,
}

/// `r/<pre2>/<bs_pre>/meta/entry.json`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct RunEntry {
    pub(crate) v: u32,
    pub(crate) kind: String,
    pub(crate) bs_pre: String,
    pub(crate) key: String,
    pub(crate) meta16: String,
    pub(crate) profile_dir: String,
    pub(crate) manifest: BTreeMap<String, String>,
    pub(crate) env_deps: BTreeMap<String, String>,
    pub(crate) directives: FileRef,
    /// Tree digest of `OUT_DIR` (the slot's `out_dir` output).
    pub(crate) out_dir: String,
    pub(crate) unit: String,
    pub(crate) producer: Producer,
    pub(crate) created_ms: u64,
    pub(crate) bytes: u64,
    #[serde(default)]
    pub(crate) read_patch_status: String,
    #[serde(default)]
    pub(crate) read_patch_backend: String,
    #[serde(default)]
    pub(crate) read_patch: Option<xqua_build::ReadPatch>,
    /// Sandbox label of the action that made the outputs. Empty in entries of
    /// older versions and then counts as no sandbox.
    #[serde(default)]
    pub(crate) sandbox: String,
    #[serde(default)]
    pub(crate) sandbox_network: bool,
}

/// A published entry of either kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Entry {
    Compile(Box<CompileEntry>),
    Run(Box<RunEntry>),
}

impl Entry {
    pub(crate) fn key(&self) -> &str {
        match self {
            Entry::Compile(e) => &e.key,
            Entry::Run(e) => &e.key,
        }
    }

    /// Sandbox label of the recorded action and whether it had network access.
    pub(crate) fn sandbox(&self) -> (&str, bool) {
        match self {
            Entry::Compile(e) => (&e.sandbox, e.sandbox_network),
            Entry::Run(e) => (&e.sandbox, e.sandbox_network),
        }
    }

    pub(crate) fn manifest(&self) -> &BTreeMap<String, String> {
        match self {
            Entry::Compile(e) => &e.manifest,
            Entry::Run(e) => &e.manifest,
        }
    }

    pub(crate) fn env_deps(&self) -> &BTreeMap<String, String> {
        match self {
            Entry::Compile(e) => &e.env_deps,
            Entry::Run(e) => &e.env_deps,
        }
    }

    pub(crate) fn read_patch_status(&self) -> &str {
        match self {
            Entry::Compile(e) => &e.read_patch_status,
            Entry::Run(e) => &e.read_patch_status,
        }
    }

    pub(crate) fn read_patch(&self) -> Option<&xqua_build::ReadPatch> {
        match self {
            Entry::Compile(e) => e.read_patch.as_ref(),
            Entry::Run(e) => e.read_patch.as_ref(),
        }
    }
}

/// What a lookup found under one pre.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Lookup {
    Hit(Entry),
    Miss,
    Poisoned,
    Local,
    OtherKey,
}

/// Why a lookup refused an entry it found (receipt `shared_reject`).
///
/// Reasons are stable names, listed in `docs/build-engine.md`: `untraced`,
/// `trace_unusable`, `inputs_changed`, `env_changed`, `outside_package`,
/// `entry_unreadable`, `poisoned`, `local`, or a `verify_read_patch` reason.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SharedReject {
    /// The stable reason name.
    pub reason: String,
    /// The recorded input that differs, when one does.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

impl SharedReject {
    pub(crate) fn new(reason: &str, path: Option<String>) -> Self {
        SharedReject {
            reason: reason.to_string(),
            path,
        }
    }

    /// The first recorded input whose current value differs.
    pub(crate) fn changed(
        entry: &Entry,
        manifest: &BTreeMap<String, String>,
        env_deps: &BTreeMap<String, String>,
    ) -> Self {
        let first = |was: &BTreeMap<String, String>, now: &BTreeMap<String, String>| {
            was.iter()
                .find(|(name, value)| now.get(*name) != Some(*value))
                .map(|(name, _)| name.clone())
        };
        match first(entry.manifest(), manifest) {
            Some(path) => SharedReject::new("inputs_changed", Some(path)),
            None => SharedReject::new("env_changed", first(entry.env_deps(), env_deps)),
        }
    }
}

/// What a publication did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Published {
    New,
    Discarded,
    /// Equal outputs were already published without a trace: `entry.json` now
    /// records this run's `ReadPatch`.
    Traced,
    Divergent {
        ours: String,
        theirs: String,
    },
}

/// A destination whose bytes did not hash to the entry's blob.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Corrupt {
    pub(crate) file: String,
    pub(crate) want: String,
    pub(crate) got: String,
}

/// The store of one home. Constructed only by [`Store::open`].
#[derive(Debug)]
pub(crate) struct Store {
    root: PathBuf,
}

/// Rank 19 held shared from run entry until the `23s` grant.
pub(crate) struct Turnstile {
    _held: RankedFile,
}

/// Rank 23 held shared by the coordinator for the whole run.
pub(crate) struct StoreHold {
    _held: RankedFile,
}

/// Shared hold on `<home>/build/shared/store.lock` (rank 23) to protect
/// shared `OUT_DIR` artifacts from concurrent GC/clean while a built binary runs.
pub struct SharedStoreHold {
    _hold: StoreHold,
}

/// Acquire a shared hold on `<home>/build/shared/store.lock` (rank 19 shared
/// turnstile -> rank 23 shared store lock, then drops rank 19).
pub fn hold_shared_store(
    home: &Home,
    host: &Host<'_>,
    deadline: Option<u64>,
) -> Result<SharedStoreHold> {
    let store = Store::open(home)?;
    let turnstile = store.turnstile(deadline, host.clock)?;
    let hold = store.enter(turnstile, deadline, host.clock)?;
    Ok(SharedStoreHold { _hold: hold })
}

/// An advisory try-only claim on one pre. Its descriptor is duplicated into
/// the supervisor group, which holds it until every member is dead.
#[derive(Debug)]
pub(crate) struct Claim(File);

impl Claim {
    /// A duplicate descriptor of the same lock for the supervisor group.
    pub(crate) fn inheritable(&self) -> io::Result<File> {
        self.0.try_clone()
    }
}

fn io(code: &'static str) -> impl Fn(io::Error) -> Error {
    move |e| Error::from_io(code, e)
}

/// The blob id of a file's bytes (the stat cache's digest).
pub(crate) fn blob_of(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    Ok(hex_encode(&hash_stream(
        DOMAIN_BLOB,
        &mut file as &mut dyn Read,
    )?))
}

/// Copy `src` to the new file `dst`, with its permissions, and return the blob
/// id of the copy. A clone writes no bytes, so it is read for that. Otherwise
/// the bytes are hashed on their way.
///
/// `ceiling: Windows copies and then reads the copy, because only its own copy
/// call clones there, revisit: when xqua_os::reflink_new clones on ReFS`.
fn copy_hashed(src: &Path, dst: &Path) -> io::Result<String> {
    if cfg!(windows) {
        std::fs::copy(src, dst)?;
        return blob_of(dst);
    }
    copy_cloned_hashed(xqua_os::reflink_new, src, dst)
}

/// As [`copy_hashed`], with `clone` as the way to clone a file.
fn copy_cloned_hashed(
    clone: fn(&Path, &Path) -> io::Result<()>,
    src: &Path,
    dst: &Path,
) -> io::Result<String> {
    if clone(src, dst).is_ok() {
        std::fs::set_permissions(dst, std::fs::metadata(src)?.permissions())?;
        return blob_of(dst);
    }
    copy_bytes_hashed(src, dst)
}

fn copy_bytes_hashed(src: &Path, dst: &Path) -> io::Result<String> {
    let mut from = File::open(src)?;
    let mut to = File::create_new(dst)?;
    let id = hash_copy(DOMAIN_BLOB, &mut from, &mut to)?;
    to.set_permissions(from.metadata()?.permissions())?;
    Ok(hex_encode(&id))
}

fn nonce() -> String {
    xqua_os::random_16_hex().unwrap_or_else(|_| format!("{}", std::process::id()))
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_readonly(mode & 0o200 == 0);
    std::fs::set_permissions(path, perms)
}

/// As [`set_mode`], through the seam.
fn set_mode_in(fs: &dyn Fs, path: &Path, mode: u32) -> io::Result<()> {
    if cfg!(unix) {
        fs.set_file_mode(path, mode)
    } else {
        fs.set_readonly(path, mode & 0o200 == 0)
    }
}

#[cfg(unix)]
fn is_exec(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_exec(_path: &Path) -> bool {
    false
}

/// Restore u+w below `path`, so it can be renamed across parents or deleted. On
/// Unix only directories need it, and a file can have a hard link elsewhere, whose
/// mode would change too.
pub(crate) fn make_writable(path: &Path) -> io::Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.is_dir() {
        set_mode(path, 0o755)?;
        for entry in xqua_os::read_dir_counted(path)? {
            make_writable(&entry?.path())?;
        }
    } else if cfg!(not(unix)) && meta.is_file() {
        set_mode(path, 0o644)?;
    }
    Ok(())
}

fn is_readonly_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .is_ok_and(|m| m.file_type().is_file() && m.permissions().mode() & 0o222 == 0)
    }
    #[cfg(not(unix))]
    {
        std::fs::symlink_metadata(path)
            .is_ok_and(|m| m.file_type().is_file() && m.permissions().readonly())
    }
}

/// Make every file 0444 (0555 when executable) and every directory 0555.
fn make_readonly(path: &Path) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.is_dir() {
        for entry in xqua_os::read_dir_counted(path)? {
            make_readonly(&entry?.path())?;
        }
        set_mode(path, 0o555)?;
    } else if meta.is_file() {
        let exec = is_exec(path);
        set_mode(path, if exec { 0o555 } else { 0o444 })?;
    }
    Ok(())
}

/// Summed file bytes below `dir` (symlinks not followed), every listing
/// counted in `io.dirs_read`.
fn tree_bytes(dir: &Path) -> u64 {
    let mut total = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        let Ok(entries) = xqua_os::read_dir_counted(&next) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                stack.push(entry.path());
            } else if let Ok(meta) = entry.metadata() {
                total += meta.len();
            }
        }
    }
    total
}

/// The sum of ledger lines: `+<bytes> <rel>` and `-<bytes> <rel>`, one
/// `O_APPEND` write each. A line without its newline (torn) or holding a
/// NUL (a crash tail of zeros) or failing to parse is skipped.
fn ledger_sum(bytes: &[u8]) -> u64 {
    let mut total: i128 = 0;
    for line in bytes.split_inclusive(|b| *b == b'\n') {
        let Some(line) = line.strip_suffix(b"\n") else {
            continue;
        };
        if line.contains(&0) {
            continue;
        }
        let Ok(text) = std::str::from_utf8(line) else {
            continue;
        };
        let (sign, rest) = match text.split_at_checked(1) {
            Some(("+", rest)) => (1, rest),
            Some(("-", rest)) => (-1, rest),
            _ => continue,
        };
        let Some(Ok(n)) = rest.split(' ').next().map(str::parse::<u64>) else {
            continue;
        };
        total += sign * i128::from(n);
    }
    total.clamp(0, i128::from(u64::MAX)) as u64
}

/// An uncached `OUT_DIR` tree digest in the stat cache's format.
pub(crate) fn tree_digest(dir: &Path) -> io::Result<String> {
    let mut cache = StatCache::load(Path::new(""), Vec::new(), true);
    cache.out_dir_tree(dir)
}

impl Store {
    /// Open the home's store. Refuses `build.store_unsupported` (exit 2,
    /// before any lock) when an exclusive `flock` does not exclude.
    pub(crate) fn open(home: &Home) -> Result<Store> {
        let root = home.path("build/shared");
        for sub in ["u", "r", "claims", "scratch", "clock", "tmp", "trash"] {
            std::fs::create_dir_all(root.join(sub)).map_err(io("build.store_dir"))?;
        }
        Store::open_at(root)
    }

    pub(crate) fn open_at(root: PathBuf) -> Result<Store> {
        let excludes = xqua_os::flock_excludes(&root.join("flock.probe"))?;
        Store::checked(root, excludes)
    }

    /// The refusal itself, apart from the probe.
    fn checked(root: PathBuf, excludes: bool) -> Result<Store> {
        if !excludes {
            let kind = xqua_os::fs_kind(&root)
                .map(|kind| format!("{kind:?}"))
                .unwrap_or_else(|_| "unknown".to_string());
            return Err(Error::operational(
                "build.store_unsupported",
                format!(
                    "{}: flock does not exclude on this filesystem ({kind}); the shared build store needs working OS locks",
                    root.display()
                ),
            ));
        }
        Ok(Store { root })
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    fn turnstile_path(&self) -> PathBuf {
        self.root.join("turnstile.lock")
    }

    fn store_lock_path(&self) -> PathBuf {
        self.root.join("store.lock")
    }

    /// Rank 19 shared: queue behind a GC that holds it exclusive.
    pub(crate) fn turnstile(&self, deadline: Option<u64>, clock: &dyn Clock) -> Result<Turnstile> {
        let held = xqua_os::lock_file(&self.turnstile_path(), LockMode::Shared, deadline, clock)?;
        Ok(Turnstile { _held: held })
    }

    /// Rank 23 shared for the run, then rank 19 is released.
    pub(crate) fn enter(
        &self,
        turnstile: Turnstile,
        deadline: Option<u64>,
        clock: &dyn Clock,
    ) -> Result<StoreHold> {
        let held = xqua_os::lock_file(&self.store_lock_path(), LockMode::Shared, deadline, clock)?;
        drop(turnstile);
        Ok(StoreHold { _held: held })
    }

    /// Exclusive try-lock of `claims/<claim_key>.lock`. `None` when busy.
    pub(crate) fn try_claim_keyed(&self, claim_key: &str) -> Result<Option<Claim>> {
        let path = self.root.join("claims").join(format!("{claim_key}.lock"));
        Ok(xqua_os::try_lock(&path, LockMode::Exclusive)?.map(Claim))
    }

    /// Exclusive try-lock for replacing the record of entry `key`: the claim
    /// does not exclude, because it also covers inputs that `key` leaves out.
    fn try_trace_lock(&self, key: &str) -> Result<Option<Claim>> {
        self.try_claim_keyed(&format!("trace-{key}"))
    }

    fn pre_dir(&self, kind: Kind, pre: &str) -> PathBuf {
        let half = match kind {
            Kind::Compile => "u",
            Kind::Run => "r",
        };
        self.root
            .join(half)
            .join(&pre[..2.min(pre.len())])
            .join(pre)
    }

    /// `r/<pre2>/<bs_pre>/root`, a shared run's target dir.
    pub(crate) fn run_root(&self, bs_pre: &str) -> PathBuf {
        self.pre_dir(Kind::Run, bs_pre).join("root")
    }

    /// The fixed `TMPDIR` of a shared run, which can write the path into its
    /// `OUT_DIR`. Only the holder of the claim on `pre` uses it.
    pub(crate) fn scratch(&self, pre: &str) -> PathBuf {
        self.root.join("scratch").join(pre)
    }

    /// The scratch of a shared run about to execute. What it leaves there
    /// is never ledgered, so the next run does a full pass.
    pub(crate) fn use_scratch(&self, pre: &str) -> PathBuf {
        self.mark_pending();
        self.scratch(pre)
    }

    /// The `TMPDIR` of a shared compile about to execute, for it alone.
    /// Compiles of one `pre` can run at the same time, from two package trees or
    /// after the wait for a claim ended. The first gets the fixed directory with
    /// the claim on it. The others get a new one each and no claim: what a macro
    /// makes of that path is not a function of the key.
    pub(crate) fn compile_scratch(&self, pre: &str) -> Result<(PathBuf, Option<Claim>)> {
        self.mark_pending();
        if let Some(claim) = self.try_claim_keyed(&format!("tmp-{pre}"))? {
            return Ok((self.scratch(pre), Some(claim)));
        }
        let name = xqua_os::random_16_hex().map_err(io("build.store_write"))?;
        Ok((self.root.join("scratch").join(name), None))
    }

    /// Whether one of `files` contains the path of a scratch directory, which
    /// is another one in another home.
    /// `ceiling: a value computed from the path is not found, revisit: when
    /// another home gets the same path`.
    fn names_scratch<'a>(&self, files: impl Iterator<Item = &'a PathBuf>) -> Result<bool> {
        let root = self.root.join("scratch");
        let mut needles = BTreeSet::from([root.to_string_lossy().into_owned()]);
        if let Ok(canon) = std::fs::canonicalize(&root) {
            let canon = xqua_os::simplify_windows_verbatim(canon);
            needles.insert(canon.to_string_lossy().into_owned());
        }
        // As a string literal has it on Windows.
        let escaped: Vec<String> = needles.iter().map(|n| n.replace('\\', "\\\\")).collect();
        needles.extend(escaped);
        for file in files {
            let bytes = std::fs::read(file).map_err(io("build.store_read"))?;
            if needles.iter().any(|n| contains(&bytes, n.as_bytes())) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn ledger_path(&self) -> PathBuf {
        self.root.join("ledger")
    }

    fn pending_path(&self) -> PathBuf {
        self.root.join("gc.pending")
    }

    fn last_full_path(&self) -> PathBuf {
        self.root.join("gc.last_full")
    }

    /// Entry bytes by the ledger (one small read, no walk); `None` when the
    /// ledger is missing or unreadable, which makes the next GC a full pass.
    pub(crate) fn ledger_bytes(&self) -> Option<u64> {
        std::fs::read(self.ledger_path())
            .ok()
            .map(|b| ledger_sum(&b))
    }

    /// Append `+<bytes> <rel>` for a just-renamed entry dir. The ledger is a
    /// hint (no fsync): a lost line under-counts until the next full pass.
    /// Called by publishers holding `23s`.
    fn ledger_add(&self, entry_dir: &Path) {
        use std::io::Write;
        let rel = entry_dir.strip_prefix(&self.root).unwrap_or(entry_dir);
        let line = format!("+{} {}\n", tree_bytes(entry_dir), rel.to_string_lossy());
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.ledger_path())
        {
            let _ = file.write_all(line.as_bytes());
        }
    }

    /// Request a full GC pass (create-only, no lock beyond the caller's
    /// `23s`): a marker or leftover the ledger does not cover was written.
    pub(crate) fn mark_pending(&self) {
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.pending_path());
    }

    /// True when no full pass ran within `interval_secs` of `now_ms`, or the
    /// stamp is missing or in the future.
    fn full_pass_stale(&self, interval_secs: u64, now_ms: u64) -> bool {
        let Some(at) = std::fs::metadata(self.last_full_path())
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
        else {
            return true;
        };
        at > now_ms || now_ms - at > interval_secs.saturating_mul(1000)
    }

    /// Rewrite the ledger from a walk of every entry (temp plus rename, no
    /// fsync) under `23x`; returns the entry bytes.
    fn rewrite_ledger(&self, _hold: &GcHold) -> u64 {
        let mut body = String::new();
        let mut total = 0;
        for (_, path, _) in self.entries_by_use() {
            let bytes = tree_bytes(&path);
            total += bytes;
            let rel = path.strip_prefix(&self.root).unwrap_or(&path);
            body.push_str(&format!("+{bytes} {}\n", rel.to_string_lossy()));
        }
        let temp = self.root.join("tmp").join(format!("ledger-{}", nonce()));
        if std::fs::write(&temp, body).is_err()
            || xqua_os::replace_file(&temp, &self.ledger_path()).is_err()
        {
            let _ = std::fs::remove_file(&temp);
            let _ = std::fs::remove_file(self.ledger_path());
        }
        total
    }

    /// A published run's directives file.
    pub(crate) fn run_directives(&self, bs_pre: &str) -> PathBuf {
        self.pre_dir(Kind::Run, bs_pre).join("meta/directives")
    }

    /// The store-device window sentinel of one worker.
    pub(crate) fn sentinel(&self, name: &str) -> PathBuf {
        self.root.join("clock").join(name)
    }

    /// True when `path` lies in a run root whose `meta/entry.json` is
    /// published: its content is bound by the entry's `out_dir` digest.
    pub(crate) fn in_published_root(&self, path: &Path) -> bool {
        let Ok(rest) = path.strip_prefix(self.root.join("r")) else {
            return false;
        };
        let parts: Vec<_> = rest.components().take(3).collect();
        if parts.len() < 3 || parts[2].as_os_str() != "root" {
            return false;
        }
        self.root
            .join("r")
            .join(parts[0].as_os_str())
            .join(parts[1].as_os_str())
            .join("meta/entry.json")
            .is_file()
    }

    /// The key of a run's published `meta/`, if any.
    pub(crate) fn run_meta_key(&self, bs_pre: &str) -> Option<String> {
        let bytes = std::fs::read(self.pre_dir(Kind::Run, bs_pre).join("meta/entry.json")).ok()?;
        serde_json::from_slice::<RunEntry>(&bytes)
            .ok()
            .map(|e| e.key)
    }

    /// True when a pre carries a `poisoned` marker.
    pub(crate) fn poisoned(&self, kind: Kind, pre: &str) -> bool {
        self.pre_dir(kind, pre).join("poisoned").exists()
    }

    /// True when `pre` or `(pre, key)` carries a `poisoned` marker.
    pub(crate) fn poisoned_key(&self, kind: Kind, pre: &str, key: &str) -> bool {
        let dir = self.pre_dir(kind, pre);
        dir.join("poisoned").exists()
            || (kind == Kind::Compile && dir.join(format!("{key}.poisoned")).exists())
    }

    /// True when a run carries a `local` marker.
    pub(crate) fn local(&self, bs_pre: &str) -> bool {
        self.pre_dir(Kind::Run, bs_pre).join("local").exists()
    }

    /// Mark a pre poisoned: no checkout fetches or publishes under it until
    /// GC removes it.
    pub(crate) fn poison(&self, kind: Kind, pre: &str) -> Result<()> {
        self.mark_pending();
        let dir = self.pre_dir(kind, pre);
        std::fs::create_dir_all(&dir).map_err(io("build.store_write"))?;
        std::fs::write(dir.join("poisoned"), b"").map_err(io("build.store_write"))
    }

    /// Mark `(pre, key)` poisoned for `Kind::Compile` (leaving sibling keys
    /// under `pre` intact); for `Kind::Run`, poisons `pre`.
    pub(crate) fn poison_key(&self, kind: Kind, pre: &str, key: &str) -> Result<()> {
        if kind == Kind::Run {
            return self.poison(kind, pre);
        }
        self.mark_pending();
        let dir = self.pre_dir(kind, pre);
        std::fs::create_dir_all(&dir).map_err(io("build.store_write"))?;
        std::fs::write(dir.join(format!("{key}.poisoned")), b"").map_err(io("build.store_write"))
    }

    /// Mark a run local, under its claim: its result is not published, and the
    /// build that made it may still read the root. Other builds run it in their
    /// checkouts until GC, which waits for every build, removes root and marker.
    pub(crate) fn mark_local(&self, bs_pre: &str) -> Result<()> {
        self.mark_pending();
        let dir = self.pre_dir(Kind::Run, bs_pre);
        std::fs::create_dir_all(&dir).map_err(io("build.store_write"))?;
        std::fs::write(dir.join("local"), b"").map_err(io("build.store_write"))
    }

    /// Record a use (no fsync; its mtime is the last use).
    pub(crate) fn touch_used(&self, kind: Kind, pre: &str, key: &str) {
        let dir = self.pre_dir(kind, pre);
        let path = match kind {
            Kind::Compile => dir.join(format!("{key}.used")),
            Kind::Run => dir.join("used"),
        };
        if let Ok(file) = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&path)
        {
            let _ = file.set_modified(std::time::SystemTime::now());
        }
    }

    /// Look up `pre`. `rekey` recomputes an entry's key against current
    /// inputs and the unit's own environment.
    pub(crate) fn lookup(
        &self,
        kind: Kind,
        pre: &str,
        rekey: &mut dyn FnMut(&Entry) -> Result<String>,
    ) -> Result<Lookup> {
        let dir = self.pre_dir(kind, pre);
        if dir.join("poisoned").exists() {
            return Ok(Lookup::Poisoned);
        }
        match kind {
            Kind::Run => {
                if dir.join("local").exists() {
                    return Ok(Lookup::Local);
                }
                let Ok(bytes) = std::fs::read(dir.join("meta/entry.json")) else {
                    return Ok(Lookup::Miss);
                };
                let entry = match serde_json::from_slice::<RunEntry>(&bytes) {
                    Ok(entry) if entry.bs_pre == pre => Entry::Run(Box::new(entry)),
                    _ => return Ok(Lookup::OtherKey),
                };
                if rekey(&entry)? == entry.key() {
                    Ok(Lookup::Hit(entry))
                } else {
                    Ok(Lookup::OtherKey)
                }
            }
            Kind::Compile => {
                let Ok(read) = xqua_os::read_dir_counted(&dir) else {
                    return Ok(Lookup::Miss);
                };
                let mut candidates: Vec<(i128, String)> = read
                    .flatten()
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                    .map(|e| {
                        let key = e.file_name().to_string_lossy().into_owned();
                        let used = crate::clock::stat(&dir.join(format!("{key}.used")))
                            .ok()
                            .flatten()
                            .map(|s| s.mtime_ns)
                            .unwrap_or(0);
                        (used, key)
                    })
                    .collect();
                candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
                for (_, key) in candidates {
                    let Ok(bytes) = std::fs::read(dir.join(&key).join("entry.json")) else {
                        continue;
                    };
                    let Ok(entry) = serde_json::from_slice::<CompileEntry>(&bytes) else {
                        continue;
                    };
                    if entry.key != key || entry.pre != pre {
                        continue;
                    }
                    let entry = Entry::Compile(Box::new(entry));
                    if rekey(&entry)? == key {
                        if dir.join(format!("{key}.poisoned")).exists() {
                            return Ok(Lookup::Poisoned);
                        }
                        return Ok(Lookup::Hit(entry));
                    }
                }
                Ok(Lookup::Miss)
            }
        }
    }

    /// Copy (reflink where the filesystem clones on copy) each output to a
    /// temp name beside its destination, hash the destination bytes against
    /// the entry (a reflink reads no bytes), fsync, and rename onto the
    /// checkout output path. `Some` names the first mismatch; nothing is renamed
    /// for it or after it.
    pub(crate) fn fetch(
        &self,
        fs: &dyn Fs,
        entry: &CompileEntry,
        dest: &BTreeMap<String, PathBuf>,
    ) -> Result<Option<Corrupt>> {
        let dir = self.pre_dir(Kind::Compile, &entry.pre).join(&entry.key);
        for (name, target) in dest {
            let file = if name == "diagnostics" {
                Some(&entry.diagnostics)
            } else {
                entry.outputs.get(name)
            };
            let Some(file) = file else {
                return Ok(Some(Corrupt {
                    file: name.clone(),
                    want: "present".to_string(),
                    got: "missing".to_string(),
                }));
            };
            let parent = target.parent().unwrap_or(Path::new("."));
            std::fs::create_dir_all(parent).map_err(io("build.shared_fetch"))?;
            let tmp = parent.join(format!(".xqua-fetch-{}", nonce()));
            let src = dir.join(&file.file);
            if cfg!(target_os = "macos") && file.exec && is_exec(&src) && is_readonly_file(&src) {
                match blob_of(&src) {
                    Ok(got) if got == file.blob => {
                        if std::fs::hard_link(&src, &tmp).is_ok() {
                            if fs.rename(&tmp, target).is_ok() {
                                continue;
                            }
                            let _ = std::fs::remove_file(&tmp);
                        }
                    }
                    Ok(got) => {
                        return Ok(Some(Corrupt {
                            file: src.to_string_lossy().into_owned(),
                            want: file.blob.clone(),
                            got,
                        }));
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        return Ok(Some(Corrupt {
                            file: src.to_string_lossy().into_owned(),
                            want: file.blob.clone(),
                            got: keys::ABSENT.to_string(),
                        }));
                    }
                    Err(error) => return Err(Error::from_io("build.shared_fetch", error)),
                }
            }
            let got = match copy_hashed(&src, &tmp) {
                Ok(got) => got,
                Err(error) => {
                    let _ = set_mode(&tmp, 0o644);
                    let _ = std::fs::remove_file(&tmp);
                    if error.kind() == io::ErrorKind::NotFound {
                        return Ok(Some(Corrupt {
                            file: src.to_string_lossy().into_owned(),
                            want: file.blob.clone(),
                            got: keys::ABSENT.to_string(),
                        }));
                    }
                    return Err(Error::from_io("build.shared_fetch", error));
                }
            };
            if got != file.blob {
                let _ = set_mode(&tmp, 0o644);
                let _ = std::fs::remove_file(&tmp);
                return Ok(Some(Corrupt {
                    file: src.to_string_lossy().into_owned(),
                    want: file.blob.clone(),
                    got,
                }));
            }
            let exec = is_exec(&tmp);
            let mode = if exec { 0o755 } else { 0o644 };
            if let Err(error) = Self::place_file(fs, &tmp, target, mode) {
                let _ = set_mode(&tmp, 0o644);
                let _ = std::fs::remove_file(&tmp);
                return Err(Error::from_io("build.shared_fetch", error));
            }
        }
        Ok(None)
    }

    /// Rename the written file `tmp` onto `target`: after a crash it is the old file or
    /// the new one, never a part. The new one is not durable yet.
    fn place_file(fs: &dyn Fs, tmp: &Path, target: &Path, mode: u32) -> io::Result<()> {
        set_mode_in(fs, tmp, mode)?;
        fs.sync_file_ordered(tmp)?;
        fs.rename(tmp, target)
    }

    fn stage_dir(&self) -> Result<PathBuf> {
        let stage = self.root.join("tmp").join(nonce());
        std::fs::create_dir_all(&stage).map_err(io("build.store_write"))?;
        Ok(stage)
    }

    /// Copy `src` into the stage as `name` and hash the copy; a hash other
    /// than `want` exits 4 `engine.output_changed`.
    fn stage_file(stage: &Path, name: &str, src: &Path, want: &str) -> Result<FileRef> {
        let dst = stage.join(name);
        let got = copy_hashed(src, &dst).map_err(io("build.store_write"))?;
        if got != want {
            return Err(Error::invariant(
                "engine.output_changed",
                format!(
                    "{} changed after its slot digest was taken ({want} then {got})",
                    src.display()
                ),
            ));
        }
        let bytes = std::fs::metadata(&dst).map(|m| m.len()).unwrap_or(0);
        Ok(FileRef {
            file: name.to_string(),
            blob: got,
            bytes,
            exec: is_exec(src),
        })
    }

    /// Add `entry.json`, and order the stage before the rename that publishes it. The
    /// sync after that rename makes all of it durable.
    fn finish_stage(fs: &dyn Fs, stage: &Path, entry_json: &[u8]) -> Result<()> {
        let sync = || -> io::Result<()> {
            fs.write_new(&stage.join("entry.json"), entry_json, FileMode::Private)?;
            for item in fs.read_dir(stage)? {
                let path = stage.join(item.name);
                let exec = fs.file_mode(&path)?.is_some_and(|mode| mode & 0o111 != 0);
                fs.sync_file_written(&path)?;
                set_mode_in(fs, &path, if exec { 0o555 } else { 0o444 })?;
            }
            fs.sync_dir_ordered(stage)
        };
        sync().map_err(io("build.store_write"))
    }

    /// Rename a finished stage onto an absent `target` (directory renames
    /// onto absent names only, so a published entry is never replaced).
    /// `Ok(false)` when the target already exists.
    fn rename_stage(fs: &dyn Fs, stage: &Path, target: &Path) -> Result<bool> {
        let parent = target.parent().unwrap_or(Path::new("."));
        fs.create_dir_all(parent).map_err(io("build.store_write"))?;
        let exists = || fs.metadata(target).is_ok();
        if exists() {
            return Ok(false);
        }
        match fs.rename(stage, target) {
            Ok(()) => {}
            Err(_) if exists() => return Ok(false),
            Err(error) => return Err(Error::from_io("build.store_write", error)),
        }
        set_mode_in(fs, target, 0o555).map_err(io("build.store_write"))?;
        fs.sync_dir(parent).map_err(io("build.store_write"))?;
        Ok(true)
    }

    /// Replace the `entry.json` of the published `target` with the stage's
    /// synced one. Readers see the old record or the new one, never a mix.
    /// The caller holds `try_trace_lock`: a second replace would restore the
    /// read-only mode between this one's `set_mode` and its rename.
    fn replace_entry(fs: &dyn Fs, stage: &Path, target: &Path) -> Result<()> {
        let replace = || -> io::Result<()> {
            set_mode_in(fs, target, 0o755)?;
            let replaced = fs.rename(&stage.join("entry.json"), &target.join("entry.json"));
            set_mode_in(fs, target, 0o555)?;
            replaced?;
            fs.sync_dir(target)
        };
        replace().map_err(io("build.store_write"))
    }

    fn discard(&self, host: &Host<'_>, stage: &Path) {
        if self.trash(host, stage, "build.store_write").is_err() {
            self.mark_pending();
        }
    }

    /// Publish a compile entry from the unit's outputs (`srcs` by output
    /// name: `rmeta`, `link`, `diagnostics`), each of which must still hash
    /// to the entry's blob. The caller holds the claim, or bypassed it.
    pub(crate) fn publish_compile(
        &self,
        host: &Host<'_>,
        _claim: Option<&Claim>,
        mut entry: CompileEntry,
        srcs: &BTreeMap<String, PathBuf>,
    ) -> Result<Published> {
        let stage = self.stage_dir()?;
        let staged = (|| -> Result<()> {
            let mut bytes = 0;
            for (name, src) in srcs {
                let want = if name == "diagnostics" {
                    entry.diagnostics.blob.clone()
                } else {
                    entry
                        .outputs
                        .get(name)
                        .map(|f| f.blob.clone())
                        .unwrap_or_default()
                };
                let file = Self::stage_file(&stage, name, src, &want)?;
                bytes += file.bytes;
                if name == "diagnostics" {
                    entry.diagnostics = file;
                } else {
                    entry.outputs.insert(name.clone(), file);
                }
            }
            entry.bytes = bytes;
            Self::finish_stage(host.fs, &stage, &keys::canon(&entry))
        })();
        if let Err(error) = staged {
            self.discard(host, &stage);
            return Err(error);
        }
        let dir = self.pre_dir(Kind::Compile, &entry.pre);
        if self.poisoned_key(Kind::Compile, &entry.pre, &entry.key) {
            self.discard(host, &stage);
            return Ok(Published::Discarded);
        }
        let target = dir.join(&entry.key);
        if Self::rename_stage(host.fs, &stage, &target)? {
            self.touch_used(Kind::Compile, &entry.pre, &entry.key);
            self.ledger_add(&target);
            return Ok(Published::New);
        }
        let theirs = std::fs::read(target.join("entry.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<CompileEntry>(&b).ok());
        let digests = |e: &CompileEntry| -> String {
            let mut all: BTreeMap<String, String> = e
                .outputs
                .iter()
                .map(|(k, v)| (k.clone(), v.blob.clone()))
                .collect();
            all.insert("diagnostics".to_string(), e.diagnostics.blob.clone());
            keys::key("xqua/shared-outputs/v1", &[&keys::canon(&all)])
        };
        let ours = digests(&entry);
        let untraced = theirs
            .as_ref()
            .is_some_and(|t| matches!(t.read_patch_status.as_str(), "untraced" | ""));
        let theirs = theirs.map(|t| digests(&t)).unwrap_or_default();
        let add_trace = ours == theirs
            && untraced
            && entry.read_patch_status == "verified"
            && entry.read_patch.is_some();
        // The trace is optional: when another run is adding one, or the record
        // cannot be replaced, the published entry stays as it is.
        let lock = if add_trace {
            self.try_trace_lock(&entry.key).ok().flatten()
        } else {
            None
        };
        let added = lock.is_some() && Self::replace_entry(host.fs, &stage, &target).is_ok();
        drop(lock);
        self.discard(host, &stage);
        if added {
            self.touch_used(Kind::Compile, &entry.pre, &entry.key);
            return Ok(Published::Traced);
        }
        if ours == theirs {
            return Ok(Published::Discarded);
        }
        self.poison_key(Kind::Compile, &entry.pre, &entry.key)?;
        Ok(Published::Divergent { ours, theirs })
    }

    /// Under the claim, with no entry: move any leftover root (a dead
    /// producer's) into `trash/` after restoring u+w, create an
    /// empty root, and empty the scratch.
    pub(crate) fn reset_run_root(&self, host: &Host<'_>, bs_pre: &str) -> Result<()> {
        // A root that never publishes (a failed or killed run) is not
        // ledgered: the next run's full pass trashes it as an orphan.
        host.barrier()?;
        self.mark_pending();
        let root = self.run_root(bs_pre);
        if root.exists() {
            self.trash(host, &root, "build.store_write")?;
        }
        std::fs::create_dir_all(&root).map_err(io("build.store_write"))?;
        let scratch = self.scratch(bs_pre);
        if scratch.exists() {
            self.trash(host, &scratch, "build.store_write")?;
        }
        std::fs::create_dir_all(&scratch).map_err(io("build.store_write"))
    }

    /// Publish a run: the root must still digest to `entry.out_dir` (the
    /// slot's digest), is made read-only and re-digested (a change exits 4
    /// `engine.output_changed`), then `meta/` is staged and renamed in.
    pub(crate) fn publish_run(
        &self,
        host: &Host<'_>,
        _claim: Option<&Claim>,
        mut entry: RunEntry,
        directives: &Path,
        out_dir: &Path,
    ) -> Result<Published> {
        let root = self.run_root(&entry.bs_pre);
        make_readonly(&root).map_err(io("build.store_write"))?;
        let after = tree_digest(out_dir).map_err(io("build.store_write"))?;
        if after != entry.out_dir {
            return Err(Error::invariant(
                "engine.output_changed",
                format!(
                    "{} changed while it was published ({} then {after})",
                    out_dir.display(),
                    entry.out_dir
                ),
            ));
        }
        let stage = self.stage_dir()?;
        let staged = (|| -> Result<()> {
            let want = entry.directives.blob.clone();
            entry.directives = Self::stage_file(&stage, "directives", directives, &want)?;
            entry.bytes = tree_bytes(&root) + entry.directives.bytes;
            Self::finish_stage(host.fs, &stage, &keys::canon(&entry))
        })();
        if let Err(error) = staged {
            self.discard(host, &stage);
            return Err(error);
        }
        let target = self.pre_dir(Kind::Run, &entry.bs_pre).join("meta");
        if Self::rename_stage(host.fs, &stage, &target)? {
            self.touch_used(Kind::Run, &entry.bs_pre, &entry.key);
            self.ledger_add(&self.pre_dir(Kind::Run, &entry.bs_pre));
            return Ok(Published::New);
        }
        self.discard(host, &stage);
        let theirs = std::fs::read(target.join("entry.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<RunEntry>(&b).ok());
        let digest = |e: &RunEntry| format!("{}:{}", e.directives.blob, e.out_dir);
        let ours = digest(&entry);
        let theirs = theirs.map(|t| digest(&t)).unwrap_or_default();
        if ours == theirs {
            return Ok(Published::Discarded);
        }
        self.poison(Kind::Run, &entry.bs_pre)?;
        Ok(Published::Divergent { ours, theirs })
    }

    pub(crate) fn stage_and_publish_remote_compile(
        &self,
        host: &Host<'_>,
        remote: &dyn RemoteSharedStore,
        entry: CompileEntry,
    ) -> Result<(Published, u64)> {
        if entry.v != 1 || entry.kind != "compile" || !is_hex64(&entry.pre) || !is_hex64(&entry.key)
        {
            return Err(Error::invariant(
                "remote.corrupt",
                "invalid remote compile entry metadata",
            ));
        }
        if self.poisoned_key(Kind::Compile, &entry.pre, &entry.key) {
            return Ok((Published::Discarded, 0));
        }
        let mut files: Vec<&FileRef> = entry.outputs.values().collect();
        files.push(&entry.diagnostics);
        let mut seen_names = std::collections::BTreeSet::new();
        let mut fetched: Vec<(String, Vec<u8>, bool)> = Vec::with_capacity(files.len());
        let mut bytes_down = 0u64;
        for file_ref in files {
            if !is_safe_component(&file_ref.file)
                || file_ref.file == "entry.json"
                || !seen_names.insert(file_ref.file.clone())
            {
                return Err(Error::invariant(
                    "remote.corrupt",
                    format!("invalid remote compile file name {:?}", file_ref.file),
                ));
            }
            let blob_key = BlobKey::parse(file_ref.blob.clone()).map_err(|e| {
                Error::invariant(
                    "remote.corrupt",
                    format!("invalid remote compile blob key: {}", e.message),
                )
            })?;
            let bytes = remote.get_blob(&blob_key)?.ok_or_else(|| {
                Error::invariant(
                    "remote.corrupt",
                    format!("missing remote compile blob {blob_key}"),
                )
            })?;
            if hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes)) != blob_key.as_str() {
                return Err(Error::invariant(
                    "remote.hash_mismatch",
                    format!("remote compile blob {blob_key} failed BLAKE3 check"),
                ));
            }
            if bytes.len() as u64 != file_ref.bytes {
                return Err(Error::invariant(
                    "remote.corrupt",
                    format!(
                        "remote compile file {:?} byte length mismatch (expected {}, got {})",
                        file_ref.file,
                        file_ref.bytes,
                        bytes.len()
                    ),
                ));
            }
            bytes_down = bytes_down.saturating_add(bytes.len() as u64);
            fetched.push((file_ref.file.clone(), bytes, file_ref.exec));
        }
        host.barrier()?;
        let stage = self.stage_dir()?;
        let staged = (|| -> Result<()> {
            for (name, bytes, exec) in &fetched {
                let path = stage.join(name);
                std::fs::write(&path, bytes).map_err(io("build.store_write"))?;
                set_mode(&path, if *exec { 0o755 } else { 0o644 })
                    .map_err(io("build.store_write"))?;
            }
            Self::finish_stage(host.fs, &stage, &keys::canon(&entry))
        })();
        if let Err(error) = staged {
            self.discard(host, &stage);
            return Err(error);
        }
        let dir = self.pre_dir(Kind::Compile, &entry.pre);
        if self.poisoned_key(Kind::Compile, &entry.pre, &entry.key) {
            self.discard(host, &stage);
            return Ok((Published::Discarded, bytes_down));
        }
        let target = dir.join(&entry.key);
        if Self::rename_stage(host.fs, &stage, &target)? {
            self.touch_used(Kind::Compile, &entry.pre, &entry.key);
            self.ledger_add(&target);
            return Ok((Published::New, bytes_down));
        }
        self.discard(host, &stage);
        let theirs = std::fs::read(target.join("entry.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<CompileEntry>(&b).ok());
        let digests = |e: &CompileEntry| -> String {
            let mut all: BTreeMap<String, String> = e
                .outputs
                .iter()
                .map(|(k, v)| (k.clone(), v.blob.clone()))
                .collect();
            all.insert("diagnostics".to_string(), e.diagnostics.blob.clone());
            keys::key("xqua/shared-outputs/v1", &[&keys::canon(&all)])
        };
        let ours = digests(&entry);
        let theirs = theirs.map(|t| digests(&t)).unwrap_or_default();
        if ours == theirs {
            return Ok((Published::Discarded, bytes_down));
        }
        self.poison_key(Kind::Compile, &entry.pre, &entry.key)?;
        Ok((Published::Divergent { ours, theirs }, bytes_down))
    }

    pub(crate) fn stage_and_publish_remote_run(
        &self,
        host: &Host<'_>,
        _claim: &Claim,
        remote: &dyn RemoteSharedStore,
        mut entry: RunEntry,
        out_dir_tree: &str,
        pkg_name: &str,
    ) -> Result<(Published, u64)> {
        if entry.v != 1
            || entry.kind != "run"
            || !is_hex64(&entry.bs_pre)
            || !is_hex64(&entry.key)
            || entry.directives.file != "directives"
            || !is_safe_component(&entry.profile_dir)
            || !is_safe_component(&entry.meta16)
            || !is_safe_component(pkg_name)
        {
            return Err(Error::invariant(
                "remote.corrupt",
                "invalid remote run entry metadata",
            ));
        }
        if self.poisoned(Kind::Run, &entry.bs_pre) || self.local(&entry.bs_pre) {
            return Ok((Published::Discarded, 0));
        }
        let tree_hash = TreeHash::parse(out_dir_tree.to_string()).map_err(|e| {
            Error::invariant(
                "remote.corrupt",
                format!("invalid out_dir_tree hash: {}", e.message),
            )
        })?;
        let tree_bytes_raw = remote.get_tree(&tree_hash)?.ok_or_else(|| {
            Error::invariant(
                "remote.corrupt",
                format!("missing remote out_dir_tree {tree_hash}"),
            )
        })?;
        if hex_encode(&hash_bytes(DOMAIN_TREE, &tree_bytes_raw)) != tree_hash.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("remote out_dir_tree {tree_hash} failed BLAKE3 check"),
            ));
        }
        let mut bytes_down = tree_bytes_raw.len() as u64;
        let tree_val: serde_json::Value = serde_json::from_slice(&tree_bytes_raw).map_err(|e| {
            Error::invariant("remote.corrupt", format!("out_dir_tree is not JSON: {e}"))
        })?;
        let entries = tree_val
            .get("entries")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| {
                Error::invariant("remote.corrupt", "out_dir_tree missing entries array")
            })?;
        let mut unpacked_files: Vec<(String, Vec<u8>, bool)> = Vec::with_capacity(entries.len());
        for item in entries {
            let kind = item
                .get("kind")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    Error::invariant("remote.corrupt", "out_dir_tree entry missing kind")
                })?;
            if kind != "file" {
                return Err(Error::invariant(
                    "remote.corrupt",
                    format!("out_dir_tree forbids non-file entry kind {kind:?}"),
                ));
            }
            let path = item
                .get("path")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    Error::invariant("remote.corrupt", "out_dir_tree entry missing path")
                })?;
            validate_tree_entry_path(path).map_err(|why| {
                Error::invariant(
                    "remote.corrupt",
                    format!("out_dir_tree path {path:?}: {why}"),
                )
            })?;
            let blob_str = item
                .get("blob")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    Error::invariant("remote.corrupt", "out_dir_tree entry missing blob")
                })?;
            let blob_key = BlobKey::parse(blob_str.to_string()).map_err(|e| {
                Error::invariant(
                    "remote.corrupt",
                    format!("out_dir_tree invalid blob key: {}", e.message),
                )
            })?;
            let expected_size = item.get("size").and_then(serde_json::Value::as_u64);
            let exec = item
                .get("exec")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let bytes = remote.get_blob(&blob_key)?.ok_or_else(|| {
                Error::invariant(
                    "remote.corrupt",
                    format!("missing remote out_dir blob {blob_key}"),
                )
            })?;
            if hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes)) != blob_key.as_str() {
                return Err(Error::invariant(
                    "remote.hash_mismatch",
                    format!("remote out_dir blob {blob_key} failed BLAKE3 check"),
                ));
            }
            if let Some(size) = expected_size
                && bytes.len() as u64 != size
            {
                return Err(Error::invariant(
                    "remote.corrupt",
                    format!("remote out_dir file {path:?} size mismatch"),
                ));
            }
            bytes_down = bytes_down.saturating_add(bytes.len() as u64);
            unpacked_files.push((path.to_string(), bytes, exec));
        }
        let dir_blob_key = BlobKey::parse(entry.directives.blob.clone()).map_err(|e| {
            Error::invariant(
                "remote.corrupt",
                format!("invalid directives blob key: {}", e.message),
            )
        })?;
        let directives_bytes = remote.get_blob(&dir_blob_key)?.ok_or_else(|| {
            Error::invariant(
                "remote.corrupt",
                format!("missing remote directives blob {dir_blob_key}"),
            )
        })?;
        if hex_encode(&hash_bytes(DOMAIN_BLOB, &directives_bytes)) != dir_blob_key.as_str() {
            return Err(Error::invariant(
                "remote.hash_mismatch",
                format!("remote directives blob {dir_blob_key} failed BLAKE3 check"),
            ));
        }
        if directives_bytes.len() as u64 != entry.directives.bytes {
            return Err(Error::invariant(
                "remote.corrupt",
                "remote directives byte length mismatch",
            ));
        }
        bytes_down = bytes_down.saturating_add(directives_bytes.len() as u64);

        host.barrier()?;
        let stage_root = self.stage_dir()?;
        let out_rel = PathBuf::from(&entry.profile_dir)
            .join("build")
            .join(format!("{pkg_name}-{}", entry.meta16))
            .join("out");
        let staged_out = stage_root.join(&out_rel);
        let stage_res = (|| -> Result<()> {
            std::fs::create_dir_all(&staged_out).map_err(io("build.store_write"))?;
            for (rel_path, bytes, exec) in &unpacked_files {
                let mut dst = staged_out.clone();
                for part in rel_path.split('/') {
                    dst.push(part);
                }
                if let Some(parent) = dst.parent() {
                    std::fs::create_dir_all(parent).map_err(io("build.store_write"))?;
                }
                std::fs::write(&dst, bytes).map_err(io("build.store_write"))?;
                set_mode(&dst, if *exec { 0o755 } else { 0o644 })
                    .map_err(io("build.store_write"))?;
                host.fs
                    .sync_file_ordered(&dst)
                    .map_err(io("build.store_write"))?;
            }
            let got_out_digest = tree_digest(&staged_out).map_err(io("build.store_write"))?;
            if got_out_digest != entry.out_dir {
                return Err(Error::invariant(
                    "remote.hash_mismatch",
                    format!(
                        "remote OUT_DIR digest mismatch (expected {}, got {got_out_digest})",
                        entry.out_dir
                    ),
                ));
            }
            make_readonly(&stage_root).map_err(io("build.store_write"))?;
            // Keep stage_root itself u+w so rename(2) can update its `..` entry;
            // rename_stage sets 0o555 immediately after moving it into run_root.
            set_mode(&stage_root, 0o755).map_err(io("build.store_write"))?;
            Ok(())
        })();
        if let Err(error) = stage_res {
            self.discard(host, &stage_root);
            return Err(error);
        }

        host.barrier()?;
        let pre_dir = self.pre_dir(Kind::Run, &entry.bs_pre);
        let meta_target = pre_dir.join("meta");
        if meta_target.exists() {
            self.discard(host, &stage_root);
            let theirs = std::fs::read(meta_target.join("entry.json"))
                .ok()
                .and_then(|b| serde_json::from_slice::<RunEntry>(&b).ok());
            let digest = |e: &RunEntry| format!("{}:{}", e.directives.blob, e.out_dir);
            let ours = digest(&entry);
            let theirs = theirs.map(|t| digest(&t)).unwrap_or_default();
            if ours == theirs {
                return Ok((Published::Discarded, bytes_down));
            }
            self.poison(Kind::Run, &entry.bs_pre)?;
            return Ok((Published::Divergent { ours, theirs }, bytes_down));
        }

        let run_root = self.run_root(&entry.bs_pre);
        if run_root.exists() {
            self.trash(host, &run_root, "build.store_write")?;
        }
        std::fs::create_dir_all(&pre_dir).map_err(io("build.store_write"))?;
        if !Self::rename_stage(host.fs, &stage_root, &run_root)? {
            self.discard(host, &stage_root);
            return Err(Error::operational(
                "build.store_write",
                "run root appeared unexpectedly while holding claim",
            ));
        }

        let stage_meta = self.stage_dir()?;
        let meta_res = (|| -> Result<()> {
            let dir_dst = stage_meta.join("directives");
            std::fs::write(&dir_dst, &directives_bytes).map_err(io("build.store_write"))?;
            entry.bytes = tree_bytes(&run_root) + directives_bytes.len() as u64;
            Self::finish_stage(host.fs, &stage_meta, &keys::canon(&entry))
        })();
        if let Err(error) = meta_res {
            self.discard(host, &stage_meta);
            return Err(error);
        }
        if Self::rename_stage(host.fs, &stage_meta, &meta_target)? {
            self.touch_used(Kind::Run, &entry.bs_pre, &entry.key);
            self.ledger_add(&pre_dir);
            return Ok((Published::New, bytes_down));
        }
        self.discard(host, &stage_meta);
        let theirs = std::fs::read(meta_target.join("entry.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<RunEntry>(&b).ok());
        let digest = |e: &RunEntry| format!("{}:{}", e.directives.blob, e.out_dir);
        let ours = digest(&entry);
        let theirs = theirs.map(|t| digest(&t)).unwrap_or_default();
        if ours == theirs {
            return Ok((Published::Discarded, bytes_down));
        }
        self.poison(Kind::Run, &entry.bs_pre)?;
        Ok((Published::Divergent { ours, theirs }, bytes_down))
    }

    pub(crate) fn compile_push_item(&self, pre: &str, key: &str) -> Result<Option<SharedPushItem>> {
        let dir = self.pre_dir(Kind::Compile, pre).join(key);
        if self.poisoned_key(Kind::Compile, pre, key) {
            return Ok(None);
        }
        let Ok(bytes) = std::fs::read(dir.join("entry.json")) else {
            return Ok(None);
        };
        let Ok(entry) = serde_json::from_slice::<CompileEntry>(&bytes) else {
            return Ok(None);
        };
        if entry.v != 1 || entry.pre != pre || entry.key != key {
            return Ok(None);
        }
        let mut blobs = BTreeMap::new();
        let mut blob_keys = Vec::new();
        for file_ref in entry
            .outputs
            .values()
            .chain(std::iter::once(&entry.diagnostics))
        {
            if !is_safe_component(&file_ref.file) {
                return Ok(None);
            }
            let path = dir.join(&file_ref.file);
            if !path.is_file() {
                return Ok(None);
            }
            let Ok(blob_key) = BlobKey::parse(file_ref.blob.clone()) else {
                return Ok(None);
            };
            blob_keys.push(file_ref.blob.clone());
            blobs.insert(blob_key, path);
        }
        if self.names_scratch(blobs.values())? {
            return Ok(None);
        }
        let entry_val = serde_json::to_value(&entry)
            .map_err(|e| Error::operational("json.encode", e.to_string()))?;
        let envelope = build_remote_shared_envelope(
            RemoteSharedKind::Compile,
            pre.to_string(),
            key.to_string(),
            entry_val,
            String::new(),
            blob_keys,
        )?;
        Ok(Some(SharedPushItem {
            envelope,
            blobs,
            tree: None,
        }))
    }

    pub(crate) fn run_push_item(
        &self,
        bs_pre: &str,
        out_dir: &Path,
        forbidden_paths: &[&Path],
    ) -> Result<Option<SharedPushItem>> {
        let pre_dir = self.pre_dir(Kind::Run, bs_pre);
        if self.poisoned(Kind::Run, bs_pre) || self.local(bs_pre) {
            return Ok(None);
        }
        let Ok(bytes) = std::fs::read(pre_dir.join("meta/entry.json")) else {
            return Ok(None);
        };
        let Ok(entry) = serde_json::from_slice::<RunEntry>(&bytes) else {
            return Ok(None);
        };
        if entry.v != 1 || entry.bs_pre != bs_pre || !is_hex64(&entry.key) {
            return Ok(None);
        }
        let directives_path = pre_dir.join("meta/directives");
        let Ok(directives_bytes) = std::fs::read(&directives_path) else {
            return Ok(None);
        };
        if !is_portable_run_entry(&entry, &directives_bytes, forbidden_paths) {
            return Ok(None);
        }
        let Some((tree_hash, tree_bytes, out_blobs)) = build_run_out_dir_tree(out_dir)? else {
            return Ok(None);
        };
        let Ok(dir_blob_key) = BlobKey::parse(entry.directives.blob.clone()) else {
            return Ok(None);
        };
        let mut blobs = out_blobs;
        blobs.insert(dir_blob_key, directives_path);
        if self.names_scratch(blobs.values())? {
            return Ok(None);
        }
        let blob_keys: Vec<String> = blobs.keys().map(|k| k.as_str().to_string()).collect();
        let entry_val = serde_json::to_value(&entry)
            .map_err(|e| Error::operational("json.encode", e.to_string()))?;
        let envelope = build_remote_shared_envelope(
            RemoteSharedKind::Run,
            bs_pre.to_string(),
            entry.key.clone(),
            entry_val,
            tree_hash.as_str().to_string(),
            blob_keys,
        )?;
        Ok(Some(SharedPushItem {
            envelope,
            blobs,
            tree: Some((tree_hash, tree_bytes)),
        }))
    }

    /// Restore u+w, then rename into `trash/` (deleted with no lock held).
    pub(crate) fn trash(&self, host: &Host<'_>, path: &Path, code: &'static str) -> Result<()> {
        host.barrier()?;
        make_writable(path).map_err(io(code))?;
        let dest = self.root.join("trash").join(nonce());
        std::fs::rename(path, dest).map_err(io(code))
    }

    /// Delete everything in `trash/`. Called only with rank 23 released.
    pub(crate) fn empty_trash(&self, host: &Host<'_>) -> Result<()> {
        let Ok(read) = xqua_os::read_dir_counted(self.root.join("trash")) else {
            return Ok(());
        };
        for item in read.flatten() {
            host.barrier()?;
            let path = item.path();
            let _ = make_writable(&path);
            if path.is_dir() {
                let _ = std::fs::remove_dir_all(&path);
            } else {
                let _ = std::fs::remove_file(&path);
            }
        }
        Ok(())
    }

    /// Entry bytes: every compile entry dir and every run dir.
    pub(crate) fn bytes(&self) -> u64 {
        tree_bytes(&self.root.join("u")) + tree_bytes(&self.root.join("r"))
    }

    /// Every published entry with its last use, oldest first: compile
    /// `u/<pre2>/<pre>/<key>` (with `<key>.used`), run `r/<pre2>/<bs_pre>`.
    fn entries_by_use(&self) -> Vec<(i128, PathBuf, Vec<PathBuf>)> {
        let mut out = Vec::new();
        let mtime = |path: &Path| -> Option<i128> {
            crate::clock::stat(path).ok().flatten().map(|s| s.mtime_ns)
        };
        for (half, kind) in [("u", Kind::Compile), ("r", Kind::Run)] {
            for pre_dir in two_level(&self.root.join(half)) {
                match kind {
                    Kind::Run => {
                        let meta = pre_dir.join("meta");
                        let used = mtime(&pre_dir.join("used"))
                            .or_else(|| mtime(&meta))
                            .unwrap_or(0);
                        out.push((used, pre_dir, Vec::new()));
                    }
                    Kind::Compile => {
                        let Ok(read) = xqua_os::read_dir_counted(&pre_dir) else {
                            continue;
                        };
                        for item in read.flatten() {
                            if !item.file_type().is_ok_and(|t| t.is_dir()) {
                                continue;
                            }
                            let name = item.file_name().to_string_lossy().into_owned();
                            let used_path = pre_dir.join(format!("{name}.used"));
                            let poisoned_path = pre_dir.join(format!("{name}.poisoned"));
                            let used = mtime(&used_path)
                                .or_else(|| mtime(&item.path()))
                                .unwrap_or(0);
                            out.push((used, item.path(), vec![used_path, poisoned_path]));
                        }
                    }
                }
            }
        }
        out.sort();
        out
    }
}

/// Every `<half>/<pre2>/<pre>` directory.
fn two_level(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(read) = xqua_os::read_dir_counted(dir) else {
        return out;
    };
    for first in read.flatten() {
        if let Ok(inner) = xqua_os::read_dir_counted(first.path()) {
            for second in inner.flatten() {
                if second.file_type().is_ok_and(|t| t.is_dir()) {
                    out.push(second.path());
                }
            }
        }
    }
    out.sort();
    out
}

fn evicted(reason: &str, path: &Path) -> Note {
    Note {
        kind: "build.evicted",
        data: json!({"kind": "shared", "reason": reason, "path": path.to_string_lossy()}),
    }
}

/// The busy-skip counter.
fn skips_path(store: &Store) -> PathBuf {
    store.root.join("gc.skips")
}

fn read_skips(store: &Store) -> u64 {
    std::fs::read_to_string(skips_path(store))
        .ok()
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(0)
}

/// A held rank 23 exclusive for GC.
pub(crate) struct GcHold {
    _held: RankedFile,
}

/// Enter shared GC: normally a `23x` try; busy skips and counts. Forced
/// (after `shared_gc_busy_skips` skips, or over budget): `19x` then `23x`,
/// each within `shared_gc_wait_secs`, then 19 is released.
pub(crate) fn gc_enter(
    host: &Host<'_>,
    store: &Store,
    config: &Config,
    notes: &mut Vec<Note>,
) -> Result<Option<GcHold>> {
    let skips = read_skips(store);
    // A run decides from the ledger and two flags, no walk.
    // A missing ledger is a full pass; its over-budget test walks once.
    let ledger = store.ledger_bytes();
    let bytes = ledger.unwrap_or_else(|| store.bytes());
    let over = bytes > config.effective_shared_budget_bytes();
    let forced = skips >= config.build_shared_gc_busy_skips || over;
    let due = forced
        || ledger.is_none()
        || store.pending_path().exists()
        || store.full_pass_stale(config.build_shared_gc_interval_secs, host.clock.wall_ms());
    if !due {
        return Ok(None);
    }
    host.barrier()?;
    let held = if forced {
        let deadline = host.clock.mono_ns().saturating_add(
            config
                .build_shared_gc_wait_secs
                .saturating_mul(1_000_000_000),
        );
        let gate = match xqua_os::lock_file(
            &store.turnstile_path(),
            LockMode::Exclusive,
            Some(deadline),
            host.clock,
        ) {
            Ok(gate) => Some(gate),
            Err(error) if error.code == "lock.timeout" => None,
            Err(error) => return Err(error),
        };
        match gate {
            Some(gate) => {
                let held = match xqua_os::lock_file(
                    &store.store_lock_path(),
                    LockMode::Exclusive,
                    Some(deadline),
                    host.clock,
                ) {
                    Ok(held) => Some(held),
                    Err(error) if error.code == "lock.timeout" => None,
                    Err(error) => return Err(error),
                };
                drop(gate);
                held
            }
            None => None,
        }
    } else {
        xqua_os::try_lock_file(&store.store_lock_path(), LockMode::Exclusive)?
    };
    match held {
        Some(held) => {
            let _ = std::fs::write(skips_path(store), b"0\n");
            if forced {
                notes.push(Note {
                    kind: "build.shared_gc",
                    data: json!({"mode": "forced", "skips": skips}),
                });
            }
            Ok(Some(GcHold { _held: held }))
        }
        None => {
            let _ = std::fs::write(skips_path(store), format!("{}\n", skips + 1));
            notes.push(Note {
                kind: "build.shared_gc",
                data: json!({"shared_gc": "busy", "skips": skips + 1, "forced": forced}),
            });
            Ok(None)
        }
    }
}

/// The shared GC passes under a held `23x`: (1) empty `tmp/`
/// and `scratch/`; (2) trash poisoned and local pre dirs and runs without
/// `meta/entry.json`; (3) trash the least recently used entries while over
/// `budget`. Returns the entry bytes left. Trash is emptied by the caller
/// after the hold is dropped.
pub(crate) fn gc_passes(
    host: &Host<'_>,
    store: &Store,
    _hold: &GcHold,
    budget: u64,
    reason: &str,
    notes: &mut Vec<Note>,
) -> Result<u64> {
    for sub in ["tmp", "scratch"] {
        if let Ok(read) = xqua_os::read_dir_counted(store.root.join(sub)) {
            for item in read.flatten() {
                if let Err(err) = store.trash(host, &item.path(), "build.store_gc")
                    && err.code == "journal.barrier_failed"
                {
                    return Err(err);
                }
            }
        }
    }
    if let Ok(read) = xqua_os::read_dir_counted(store.root.join("claims")) {
        for item in read.flatten() {
            let path = item.path();
            if path.is_file()
                && let Ok(Some(guard)) = xqua_os::try_lock_file(&path, xqua_os::LockMode::Exclusive)
            {
                drop(guard);
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    for half in ["u", "r"] {
        for pre_dir in two_level(&store.root.join(half)) {
            if pre_dir.join("poisoned").exists() {
                store.trash(host, &pre_dir, "build.store_gc")?;
                notes.push(evicted("poisoned", &pre_dir));
                continue;
            }
            if half == "r" {
                let why = if pre_dir.join("local").exists() {
                    Some("local")
                } else if !pre_dir.join("meta/entry.json").is_file() {
                    Some("orphan")
                } else {
                    None
                };
                if let Some(why) = why {
                    store.trash(host, &pre_dir, "build.store_gc")?;
                    notes.push(evicted(why, &pre_dir));
                }
                continue;
            }
            // Per-key poisoning and orphan sidecars under `u/<pre2>/<pre>/`.
            if let Ok(read) = xqua_os::read_dir_counted(&pre_dir) {
                let mut poisoned_keys = Vec::new();
                let mut used_keys = Vec::new();
                for entry in read.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if let Some(key) = name.strip_suffix(".poisoned")
                        && !key.is_empty()
                    {
                        poisoned_keys.push(key.to_string());
                    } else if let Some(key) = name.strip_suffix(".used")
                        && !key.is_empty()
                    {
                        used_keys.push(key.to_string());
                    }
                }
                for key in poisoned_keys {
                    let key_dir = pre_dir.join(&key);
                    let poisoned_path = pre_dir.join(format!("{key}.poisoned"));
                    if key_dir.exists() {
                        store.trash(host, &key_dir, "build.store_gc")?;
                        notes.push(evicted("poisoned", &key_dir));
                    } else {
                        notes.push(evicted("poisoned", &poisoned_path));
                    }
                    let _ = std::fs::remove_file(pre_dir.join(format!("{key}.used")));
                    let _ = std::fs::remove_file(&poisoned_path);
                }
                for key in used_keys {
                    if !pre_dir.join(&key).exists()
                        && !pre_dir.join(format!("{key}.poisoned")).exists()
                    {
                        let _ = std::fs::remove_file(pre_dir.join(format!("{key}.used")));
                    }
                }
            }
            if xqua_os::read_dir_counted(&pre_dir).is_ok_and(|mut r| r.next().is_none()) {
                let _ = std::fs::remove_dir(&pre_dir);
            }
        }
    }
    let left = gc_evict(host, store, _hold, reason, notes, &|bytes| bytes <= budget)?;
    // Nothing can mark pending while 23x is held, so the pass covered it.
    let _ = std::fs::remove_file(store.pending_path());
    let _ = xqua_os::touch_mtime(&store.last_full_path());
    Ok(left)
}

/// Trash the least recently used entries until `done(entry bytes)`.
pub(crate) fn gc_evict(
    host: &Host<'_>,
    store: &Store,
    _hold: &GcHold,
    reason: &str,
    notes: &mut Vec<Note>,
    done: &dyn Fn(u64) -> bool,
) -> Result<u64> {
    host.barrier()?;
    let mut bytes = store.bytes();
    if done(bytes) {
        return Ok(store.rewrite_ledger(_hold));
    }
    let u_root = store.root.join("u");
    for (_, path, extra) in store.entries_by_use() {
        if done(bytes) {
            break;
        }
        let size = tree_bytes(&path);
        store.trash(host, &path, "build.store_gc")?;
        for side in extra {
            let _ = std::fs::remove_file(side);
        }
        if path.starts_with(&u_root)
            && let Some(pre_dir) = path.parent()
            && xqua_os::read_dir_counted(pre_dir).is_ok_and(|mut r| r.next().is_none())
        {
            let _ = std::fs::remove_dir(pre_dir);
        }
        bytes = bytes.saturating_sub(size);
        notes.push(evicted(reason, &path));
    }
    Ok(store.rewrite_ledger(_hold))
}

/// A `23x` try for the joint ceiling and low disk. `None` when busy.
pub(crate) fn gc_try(store: &Store) -> Result<Option<GcHold>> {
    Ok(
        xqua_os::try_lock_file(&store.store_lock_path(), LockMode::Exclusive)?
            .map(|held| GcHold { _held: held }),
    )
}

/// Estimate `(removed_count, removed_bytes)` for cleaning `build/shared` down
/// to `budget` without locking or mutating disk.
pub(crate) fn preview_clean(root: &Path, budget: u64) -> (usize, u64) {
    if !root.is_dir() {
        return (0, 0);
    }
    let store = Store {
        root: root.to_path_buf(),
    };
    let mut removed = 0usize;
    let mut reclaimed = 0u64;
    for sub in ["tmp", "scratch", "trash"] {
        if let Ok(entries) = std::fs::read_dir(root.join(sub)) {
            for entry in entries.flatten() {
                removed += 1;
                reclaimed = reclaimed.saturating_add(xqua_bridge::tree_bytes(&entry.path()));
            }
        }
    }
    let by_use = store.entries_by_use();
    let entries_with_sizes: Vec<(PathBuf, u64)> = by_use
        .into_iter()
        .map(|(_, path, _)| {
            let size = xqua_bridge::tree_bytes(&path);
            (path, size)
        })
        .collect();
    let mut remaining: u64 = entries_with_sizes.iter().map(|(_, s)| *s).sum();
    for (_, size) in entries_with_sizes {
        if remaining <= budget {
            break;
        }
        remaining = remaining.saturating_sub(size);
        removed += 1;
        reclaimed = reclaimed.saturating_add(size);
    }
    (removed, reclaimed)
}

/// One portable shared-store entry prepared for upload to remote CAS.
#[derive(Clone, Debug)]
pub struct SharedPushItem {
    pub envelope: RemoteSharedEnvelope,
    pub blobs: BTreeMap<BlobKey, PathBuf>,
    pub tree: Option<(TreeHash, Vec<u8>)>,
}

/// Enumerate all portable non-poisoned compile and run entries under `<home>/build/shared`
/// for `xqua remote push --shared`.
pub fn list_entries_for_push(home: &Home) -> Result<Vec<SharedPushItem>> {
    let root = home.path("build/shared");
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let store = Store { root: root.clone() };
    let mut items = Vec::new();

    for pre_dir in two_level(&root.join("u")) {
        let Some(pre) = pre_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_hex64(pre) || store.poisoned(Kind::Compile, pre) {
            continue;
        }
        let Ok(read) = std::fs::read_dir(&pre_dir) else {
            continue;
        };
        for entry in read.flatten() {
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let Some(key) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !is_hex64(&key) {
                continue;
            }
            if let Some(item) = store.compile_push_item(pre, &key)? {
                items.push(item);
            }
        }
    }

    let vendor_root = home.path("build/vendor");
    let run_root_base = root.join("r");
    let forbidden: [&Path; 3] = [home.root(), &run_root_base, &vendor_root];
    for pre_dir in two_level(&root.join("r")) {
        let Some(bs_pre) = pre_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_hex64(bs_pre) || store.poisoned(Kind::Run, bs_pre) || store.local(bs_pre) {
            continue;
        }
        let Ok(entry_bytes) = std::fs::read(pre_dir.join("meta/entry.json")) else {
            continue;
        };
        let Ok(entry) = serde_json::from_slice::<RunEntry>(&entry_bytes) else {
            continue;
        };
        let Some(out_dir) =
            find_run_out_dir(&pre_dir.join("root"), &entry.profile_dir, &entry.meta16)
        else {
            continue;
        };
        if let Some(item) = store.run_push_item(bs_pre, &out_dir, &forbidden)? {
            items.push(item);
        }
    }
    Ok(items)
}

fn find_run_out_dir(run_root: &Path, profile_dir: &str, meta16: &str) -> Option<PathBuf> {
    if !is_safe_component(profile_dir) || !is_safe_component(meta16) {
        return None;
    }
    let build_dir = run_root.join(profile_dir).join("build");
    let suffix = format!("-{meta16}");
    let entries = std::fs::read_dir(build_dir).ok()?;
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.ends_with(&suffix) {
            let out = entry.path().join("out");
            if out.is_dir() {
                return Some(out);
            }
        }
    }
    None
}

fn is_safe_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_portable_manifest_key(key: &str) -> bool {
    key == "<package-tree>"
        || key == "<PKG>"
        || key.starts_with("<PKG>/")
        || key.starts_with("<vendor:")
}

/// Whether `bytes` contains `needle`, which is not empty.
fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    let mut rest = bytes;
    while let Some(at) = rest.iter().position(|b| *b == needle[0]) {
        rest = &rest[at..];
        if rest.starts_with(needle) {
            return true;
        }
        rest = &rest[1..];
    }
    false
}

pub(crate) fn is_portable_run_entry(
    entry: &RunEntry,
    directives_bytes: &[u8],
    forbidden_paths: &[&Path],
) -> bool {
    if !entry.manifest.keys().all(|k| is_portable_manifest_key(k)) {
        return false;
    }
    let text = String::from_utf8_lossy(directives_bytes);
    for path in forbidden_paths {
        let raw = path.to_string_lossy();
        if !raw.is_empty() && text.contains(raw.as_ref()) {
            return false;
        }
        if let Ok(canon) = std::fs::canonicalize(path) {
            let clean = xqua_os::simplify_windows_verbatim(canon);
            let s = clean.to_string_lossy();
            if !s.is_empty() && text.contains(s.as_ref()) {
                return false;
            }
        }
    }
    true
}

type RunOutDirTree = (TreeHash, Vec<u8>, BTreeMap<BlobKey, PathBuf>);

fn build_run_out_dir_tree(out_dir: &Path) -> Result<Option<RunOutDirTree>> {
    if !out_dir.is_dir() {
        return Ok(None);
    }
    let mut files: Vec<(String, PathBuf, u64, BlobKey, bool)> = Vec::new();
    let mut stack = vec![out_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let read = std::fs::read_dir(&dir).map_err(io("build.store_write"))?;
        for item in read {
            let item = item.map_err(io("build.store_write"))?;
            let path = item.path();
            let meta = std::fs::symlink_metadata(&path).map_err(io("build.store_write"))?;
            if meta.file_type().is_symlink() {
                // Non-file entries are withheld from remote run push.
                return Ok(None);
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(out_dir)
                    .map_err(|e| Error::invariant("build.store_write", e.to_string()))?;
                let parts: Vec<String> = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                let rel_posix = parts.join("/");
                if validate_tree_entry_path(&rel_posix).is_err() {
                    return Ok(None);
                }
                let blob_hex = blob_of(&path).map_err(io("build.store_write"))?;
                let blob_key = BlobKey::parse(blob_hex)?;
                let size = meta.len();
                let exec = is_exec(&path);
                files.push((rel_posix, path, size, blob_key, exec));
            } else {
                return Ok(None);
            }
        }
    }
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut blobs = BTreeMap::new();
    let mut entries = Vec::with_capacity(files.len());
    for (rel_posix, path, size, blob_key, exec) in files {
        entries.push(json!({
            "path": rel_posix,
            "kind": "file",
            "size": size,
            "blob": blob_key.as_str(),
            "exec": exec,
        }));
        blobs.insert(blob_key, path);
    }
    let manifest_bytes = xqua_cas::canonical_json(&json!({"v": 1, "entries": entries}))?;
    let tree_hex = hex_encode(&hash_bytes(DOMAIN_TREE, &manifest_bytes));
    let tree_hash = TreeHash::parse(tree_hex)?;
    Ok(Some((tree_hash, manifest_bytes, blobs)))
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    use xqua_os::Host;

    use super::*;

    /// A store under `<scratch>/build/shared`, so ranks 19 and 23 apply.
    fn store(tag: &str) -> (PathBuf, Store) {
        let dir = xqua_test_support::scratch(&format!("shared-{tag}"));
        let root = dir.join("build/shared");
        for sub in ["u", "r", "claims", "scratch", "clock", "tmp", "trash"] {
            std::fs::create_dir_all(root.join(sub)).expect("store dir");
        }
        (dir, Store::open_at(root).expect("store"))
    }

    fn producer() -> Producer {
        Producer {
            checkout_id: "c1".to_string(),
            session: "cli".to_string(),
            purpose: "dev".to_string(),
            run: "r1".to_string(),
        }
    }

    /// Unit outputs `rmeta`, `link`, `diagnostics` under `dir` with `tag`
    /// in their bytes, and the compile entry naming their blobs.
    fn outputs(
        dir: &Path,
        pre: &str,
        key: &str,
        tag: &str,
    ) -> (CompileEntry, BTreeMap<String, PathBuf>) {
        let mut srcs = BTreeMap::new();
        let mut files = BTreeMap::new();
        let mut diagnostics = None;
        for name in ["rmeta", "link", "diagnostics"] {
            let path = dir.join(format!("{name}.out"));
            std::fs::create_dir_all(dir).expect("dir");
            std::fs::write(&path, format!("{name} {tag}")).expect("write");
            let file = FileRef {
                file: name.to_string(),
                blob: blob_of(&path).expect("blob"),
                bytes: 0,
                exec: false,
            };
            if name == "diagnostics" {
                diagnostics = Some(file);
            } else {
                files.insert(name.to_string(), file);
            }
            srcs.insert(name.to_string(), path);
        }
        let entry = CompileEntry {
            v: 1,
            kind: "compile".to_string(),
            pre: pre.to_string(),
            key: key.to_string(),
            manifest: BTreeMap::from([("src/lib.rs".to_string(), "d1".to_string())]),
            env_deps: BTreeMap::new(),
            outputs: files,
            diagnostics: diagnostics.expect("diagnostics"),
            unit: "dep 0.1.0 (lib)".to_string(),
            toolchain_id: "tc".to_string(),
            target: "x86_64-unknown-linux-gnu".to_string(),
            producer: producer(),
            created_ms: 1,
            bytes: 0,
            read_patch_status: String::new(),
            read_patch_backend: String::new(),
            read_patch: None,
            sandbox: String::new(),
            sandbox_network: false,
        };
        (entry, srcs)
    }

    fn pre(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).expect("meta").permissions().mode() & 0o777
    }

    /// A run root with one file in `OUT_DIR`, and its entry.
    fn run_fixture(
        store: &Store,
        dir: &Path,
        bs_pre: &str,
        key: &str,
        body: &str,
    ) -> (RunEntry, PathBuf, PathBuf) {
        store.reset_run_root(&Host::real(), bs_pre).expect("reset");
        let out = store
            .run_root(bs_pre)
            .join("debug/build/dep-0123456789abcdef/out");
        std::fs::create_dir_all(&out).expect("out");
        std::fs::write(out.join("gen.rs"), body).expect("gen");
        let directives = dir.join(format!("directives-{key}"));
        std::fs::write(&directives, "cargo:rustc-cfg=on\n").expect("directives");
        let entry = RunEntry {
            v: 1,
            kind: "run".to_string(),
            bs_pre: bs_pre.to_string(),
            key: key.to_string(),
            meta16: "0123456789abcdef".to_string(),
            profile_dir: "debug".to_string(),
            manifest: BTreeMap::new(),
            env_deps: BTreeMap::new(),
            directives: FileRef {
                file: "directives".to_string(),
                blob: blob_of(&directives).expect("blob"),
                bytes: 0,
                exec: false,
            },
            out_dir: tree_digest(&out).expect("digest"),
            unit: "dep 0.1.0 (build-script run)".to_string(),
            producer: producer(),
            created_ms: 1,
            bytes: 0,
            read_patch_status: String::new(),
            read_patch_backend: String::new(),
            read_patch: None,
            sandbox: String::new(),
            sandbox_network: false,
        };
        (entry, directives, out)
    }

    /// A clone as a file system without reflink can make one: the new file
    /// has the bytes, but not the permissions.
    fn cloned(src: &Path, dst: &Path) -> io::Result<()> {
        let mut to = File::create_new(dst)?;
        io::copy(&mut File::open(src)?, &mut to).map(|_| ())
    }

    /// The id that comes with a copy is that of the bytes on disk, with and
    /// without a clone, and the copy keeps the permissions. No way of copying
    /// adds an fsync to those of a shared entry.
    #[test]
    fn test_copy_hash_equals_reread_hash() {
        let dir = xqua_test_support::scratch("copy-hash");
        let block = 128 * 1024;
        for (n, len) in [0, 1, block - 1, block, block + 1, 3 * block + 5]
            .into_iter()
            .enumerate()
        {
            let src = dir.join(format!("src-{n}"));
            let bytes: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            std::fs::write(&src, &bytes).expect("src");
            set_mode(&src, 0o555).expect("mode");
            for (how, copy) in [
                ("any", copy_hashed as fn(&Path, &Path) -> io::Result<String>),
                ("bytes", copy_bytes_hashed),
                ("clone", |src, dst| copy_cloned_hashed(cloned, src, dst)),
                ("no clone", |src, dst| {
                    copy_cloned_hashed(|_, _| Err(io::ErrorKind::Unsupported.into()), src, dst)
                }),
            ] {
                let dst = dir.join(format!("{how}-{n}"));
                // The count is that of the whole process, and other tests sync
                // meanwhile: one quiet copy shows that copying adds none.
                let mut quiet = false;
                let mut id = String::new();
                for _ in 0..200 {
                    let _ = std::fs::remove_file(&dst);
                    let before = xqua_os::io_stats().fsyncs;
                    id = copy(&src, &dst).expect("copy");
                    quiet = xqua_os::io_stats().fsyncs == before;
                    if quiet {
                        break;
                    }
                }
                assert!(quiet, "{how} {len}: a copy syncs");
                assert_eq!(id, blob_of(&dst).expect("copy id"), "{how} {len}");
                assert_eq!(id, blob_of(&src).expect("source id"), "{how} {len}");
                assert!(std::fs::read(&dst).expect("copy") == bytes, "{how} {len}");
                #[cfg(unix)]
                assert_eq!(mode(&dst), 0o555, "{how} {len}");
            }
        }
        let missing = copy_hashed(&dir.join("none"), &dir.join("new")).expect_err("no source");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        assert!(!dir.join("new").exists());
    }

    #[test]
    fn test_shared_scope_rules() {
        use FallbackWhy::*;
        // (is_run, gate, reads, poisoned, local) -> placement
        let cases = [
            ((false, false, false, false, false), Placement::Shared),
            ((true, false, false, false, false), Placement::Shared),
            (
                (false, false, false, true, false),
                Placement::Fallback(Poisoned),
            ),
            (
                (true, true, true, true, true),
                Placement::Fallback(Poisoned),
            ),
            (
                (false, false, true, false, false),
                Placement::Fallback(Reads),
            ),
            ((true, true, true, false, true), Placement::Fallback(Reads)),
            ((true, true, false, false, false), Placement::Fallback(Gate)),
            // A gate shares registry compiles; only runs fall back.
            ((false, true, false, false, false), Placement::Shared),
            (
                (true, false, false, false, true),
                Placement::Fallback(Local),
            ),
            ((false, false, false, false, true), Placement::Shared),
        ];
        for ((is_run, gate, reads, poisoned, local), want) in cases {
            assert_eq!(
                place(is_run, gate, reads, poisoned, local, false),
                want,
                "{is_run} {gate} {reads} {poisoned} {local}"
            );
            // Whatever else holds, a local unit is not shared.
            assert_eq!(
                place(is_run, gate, reads, poisoned, local, true),
                Placement::Fallback(LocalInput)
            );
        }
        assert_eq!(Placement::Fallback(ClaimWait).name(), "fallback:claim_wait");
        assert_eq!(Placement::Shared.name(), "shared");
    }

    #[test]
    fn test_shared_lookup_rekeys() {
        let (dir, store) = store("lookup");
        let p = pre(1);
        let (entry, srcs) = outputs(&dir.join("out"), &p, "k1", "a");
        assert_eq!(
            store
                .publish_compile(&Host::real(), None, entry.clone(), &srcs)
                .expect("publish"),
            Published::New
        );
        // The entry's key is recomputed from current inputs by the caller.
        let hit = store
            .lookup(Kind::Compile, &p, &mut |_| Ok("k1".to_string()))
            .expect("lookup");
        assert!(matches!(hit, Lookup::Hit(Entry::Compile(ref e)) if e.key == "k1"));
        let miss = store
            .lookup(Kind::Compile, &p, &mut |_| Ok("other".to_string()))
            .expect("lookup");
        assert_eq!(miss, Lookup::Miss);
        assert_eq!(
            store
                .lookup(Kind::Compile, &pre(2), &mut |_| Ok("k1".to_string()))
                .expect("lookup"),
            Lookup::Miss
        );
        // A run: one key per bs_pre; another key is OtherKey.
        let bs = pre(3);
        let (run, directives, out) = run_fixture(&store, &dir, &bs, "rk", "one");
        store
            .publish_run(&Host::real(), None, run, &directives, &out)
            .expect("publish run");
        assert!(matches!(
            store
                .lookup(Kind::Run, &bs, &mut |_| Ok("rk".to_string()))
                .expect("lookup"),
            Lookup::Hit(Entry::Run(_))
        ));
        assert_eq!(
            store
                .lookup(Kind::Run, &bs, &mut |_| Ok("rk2".to_string()))
                .expect("lookup"),
            Lookup::OtherKey
        );
        assert_eq!(store.run_meta_key(&bs).as_deref(), Some("rk"));
    }

    /// After a crash at any point an entry is absent or complete, its record is the old
    /// one or the new one, and what was reported as published is still there.
    #[test]
    fn test_shared_crash_keeps_order_and_durability() {
        use xqua_os_sim::{SimFs, crash_everywhere};
        let (stage, target) = (Path::new("/s/tmp/1"), Path::new("/s/u/aa/entry"));
        let read = |fs: &SimFs, name: &str| fs.read(&target.join(name)).ok();
        let publish = |fs: &SimFs| -> Result<()> {
            fs.write_new(&stage.join("link"), b"the output", FileMode::Private)
                .map_err(io("test"))?;
            Store::finish_stage(fs, stage, b"{first}")?;
            assert!(Store::rename_stage(fs, stage, target)?);
            Ok(())
        };
        crash_everywhere(
            |_| (),
            publish,
            |fs, crash| {
                if fs.exists(target) {
                    assert_eq!(
                        read(fs, "link").as_deref(),
                        Some(&b"the output"[..]),
                        "{crash:?}"
                    );
                    assert_eq!(
                        read(fs, "entry.json").as_deref(),
                        Some(&b"{first}"[..]),
                        "{crash:?}"
                    );
                } else {
                    assert!(!crash.finished, "lost: {crash:?}");
                }
            },
        );
        crash_everywhere(
            |fs| publish(fs).expect("publish"),
            |fs| {
                Store::finish_stage(fs, stage, b"{second}")?;
                Store::replace_entry(fs, stage, target)
            },
            |fs, crash| {
                assert_eq!(
                    read(fs, "link").as_deref(),
                    Some(&b"the output"[..]),
                    "{crash:?}"
                );
                match read(fs, "entry.json").as_deref() {
                    Some(b"{second}") => {}
                    Some(b"{first}") if !crash.finished => {}
                    other => panic!("{other:?}: {crash:?}"),
                }
            },
        );
        // An output in a checkout may be lost, as after a normal compile.
        let (tmp, output) = (Path::new("/ws/out/.tmp"), Path::new("/ws/out/lib"));
        crash_everywhere(
            |_| (),
            |fs| {
                fs.write_new(tmp, b"the output", FileMode::Private)?;
                Store::place_file(fs, tmp, output, 0o644)
            },
            |fs, crash| {
                let got = fs.read(output).ok();
                assert!(got.is_none_or(|got| got == b"the output"), "{crash:?}");
            },
        );
    }

    #[test]
    fn test_shared_fetch_verifies() {
        let (dir, store) = store("fetch");
        let p = pre(4);
        let (entry, srcs) = outputs(&dir.join("out"), &p, "k", "a");
        store
            .publish_compile(&Host::real(), None, entry.clone(), &srcs)
            .expect("publish");
        let Lookup::Hit(Entry::Compile(published)) = store
            .lookup(Kind::Compile, &p, &mut |_| Ok("k".to_string()))
            .expect("lookup")
        else {
            panic!("no hit");
        };
        let dest: BTreeMap<String, PathBuf> = ["rmeta", "link", "diagnostics"]
            .iter()
            .map(|n| (n.to_string(), dir.join("dest").join(n)))
            .collect();
        assert_eq!(
            store
                .fetch(&xqua_os::RealFs, &published, &dest)
                .expect("fetch"),
            None
        );
        for (name, path) in &dest {
            assert_eq!(
                std::fs::read(path).unwrap(),
                std::fs::read(&srcs[name]).unwrap()
            );
            #[cfg(unix)]
            assert_eq!(mode(path), 0o644, "{name} is writable in the checkout");
            #[cfg(not(unix))]
            assert!(
                !std::fs::metadata(path)
                    .expect("meta")
                    .permissions()
                    .readonly(),
                "{name} is writable in the checkout"
            );
        }
        // Tamper with the published link: the destination hash refuses it
        // and nothing is renamed onto that output.
        let stored = store.pre_dir(Kind::Compile, &p).join("k/link");
        set_mode(&stored, 0o644).unwrap();
        std::fs::write(&stored, "evil").unwrap();
        let fresh_dest: BTreeMap<String, PathBuf> = ["link"]
            .iter()
            .map(|n| (n.to_string(), dir.join("dest2").join(n)))
            .collect();
        let corrupt = store
            .fetch(&xqua_os::RealFs, &published, &fresh_dest)
            .expect("fetch")
            .expect("corrupt");
        assert_eq!(corrupt.want, published.outputs["link"].blob);
        assert!(!fresh_dest["link"].exists());
        let leftovers: Vec<_> = std::fs::read_dir(dir.join("dest2"))
            .unwrap()
            .flatten()
            .collect();
        assert!(leftovers.is_empty(), "a temp copy was left behind");
    }

    #[cfg(unix)]
    fn empty_patch() -> xqua_build::ReadPatch {
        serde_json::from_value(serde_json::json!({
            "v": 1,
            "backend": "seccomp-trace-v1",
            "entries": [],
            "outside_root": false,
            "racy": false,
        }))
        .expect("patch")
    }

    /// Several runs may add a trace to one entry at once; none of them fails,
    /// and a run that finds other outputs meanwhile still poisons the key.
    #[cfg(unix)]
    #[test]
    fn test_concurrent_trace_upgrades() {
        let (dir, store) = store("upgrade-race");
        for round in 0..40u8 {
            let p = pre(100 + round);
            let at = dir.join(format!("r{round}"));
            let (entry, srcs) = outputs(&at.join("first"), &p, "k", "same");
            store
                .publish_compile(&Host::real(), None, entry, &srcs)
                .expect("publish");
            let diverge = round % 2 == 1;
            let start = std::sync::Barrier::new(6);
            let results: Vec<Published> = std::thread::scope(|scope| {
                let runs: Vec<_> = (0..6)
                    .map(|n| {
                        let (store, start, p, at) = (&store, &start, &p, &at);
                        scope.spawn(move || {
                            let text = if diverge && n == 0 { "other" } else { "same" };
                            let (mut entry, srcs) = outputs(&at.join(n.to_string()), p, "k", text);
                            entry.read_patch_status = "verified".to_string();
                            entry.read_patch = Some(empty_patch());
                            start.wait();
                            store.publish_compile(&Host::real(), None, entry, &srcs)
                        })
                    })
                    .collect();
                runs.into_iter()
                    .map(|run| run.join().expect("join").expect("publish"))
                    .collect()
            });
            let target = store.pre_dir(Kind::Compile, &p).join("k");
            assert_eq!(mode(&target), 0o555);
            let found = store
                .lookup(Kind::Compile, &p, &mut |_| Ok("k".to_string()))
                .expect("lookup");
            if diverge {
                assert!(
                    matches!(results[0], Published::Divergent { .. }),
                    "{results:?}"
                );
                assert_eq!(found, Lookup::Poisoned);
            } else {
                assert!(results.contains(&Published::Traced), "{results:?}");
                assert!(
                    matches!(found, Lookup::Hit(Entry::Compile(ref e))
                        if e.read_patch == Some(empty_patch())),
                    "{found:?}"
                );
            }
        }
    }

    #[test]
    fn test_shared_publish_atomic() {
        let (dir, store) = store("atomic");
        let p = pre(5);
        let (entry, srcs) = outputs(&dir.join("a"), &p, "k", "same");
        assert_eq!(
            store
                .publish_compile(&Host::real(), None, entry, &srcs)
                .unwrap(),
            Published::New
        );
        let target = store.pre_dir(Kind::Compile, &p).join("k");
        #[cfg(unix)]
        {
            assert_eq!(mode(&target), 0o555);
            for name in ["entry.json", "rmeta", "link", "diagnostics"] {
                assert_eq!(mode(&target.join(name)), 0o444, "{name}");
            }
        }
        #[cfg(not(unix))]
        for name in ["entry.json", "rmeta", "link", "diagnostics"] {
            assert!(
                std::fs::metadata(target.join(name))
                    .expect("meta")
                    .permissions()
                    .readonly(),
                "{name}"
            );
        }
        // An equal loser discards its stage; the winner is untouched.
        let before = std::fs::read(target.join("entry.json")).unwrap();
        let (entry, srcs) = outputs(&dir.join("b"), &p, "k", "same");
        assert_eq!(
            store
                .publish_compile(&Host::real(), None, entry, &srcs)
                .unwrap(),
            Published::Discarded
        );
        assert_eq!(std::fs::read(target.join("entry.json")).unwrap(), before);
        assert!(!store.poisoned(Kind::Compile, &p));
        assert_eq!(
            std::fs::read_dir(store.root().join("tmp")).unwrap().count(),
            0
        );
        // An equal traced run only adds its trace; a later untraced one does not
        // take it away.
        #[cfg(unix)]
        {
            let (mut entry, srcs) = outputs(&dir.join("t"), &p, "k", "same");
            // A verified status without its trace changes nothing.
            entry.read_patch_status = "verified".to_string();
            assert_eq!(
                store
                    .publish_compile(&Host::real(), None, entry.clone(), &srcs)
                    .unwrap(),
                Published::Discarded
            );
            entry.read_patch = Some(empty_patch());
            assert_eq!(
                store
                    .publish_compile(&Host::real(), None, entry, &srcs)
                    .unwrap(),
                Published::Traced
            );
            assert_eq!(mode(&target), 0o555);
            assert_eq!(mode(&target.join("entry.json")), 0o444);
            let (entry, srcs) = outputs(&dir.join("u"), &p, "k", "same");
            assert_eq!(
                store
                    .publish_compile(&Host::real(), None, entry, &srcs)
                    .unwrap(),
                Published::Discarded
            );
            let stored: CompileEntry =
                serde_json::from_slice(&std::fs::read(target.join("entry.json")).unwrap()).unwrap();
            assert_eq!(stored.read_patch_status, "verified");
            assert_eq!(stored.read_patch, Some(empty_patch()));
        }
        // An output that changed after its digest was taken exits 4.
        let (entry, srcs) = outputs(&dir.join("c"), &pre(6), "k", "x");
        std::fs::write(&srcs["link"], "changed").unwrap();
        let error = store
            .publish_compile(&Host::real(), None, entry, &srcs)
            .unwrap_err();
        assert_eq!(error.code, "engine.output_changed");
        assert_eq!(error.exit, 4);
        assert!(!store.pre_dir(Kind::Compile, &pre(6)).join("k").exists());
    }

    #[test]
    fn test_shared_divergent_poisons() {
        let (dir, store) = store("divergent");
        let p = pre(7);
        let (entry, srcs) = outputs(&dir.join("a"), &p, "k", "ours");
        let host = Host::real();
        store.publish_compile(&host, None, entry, &srcs).unwrap();
        let (entry, srcs) = outputs(&dir.join("b"), &p, "k", "theirs");
        assert!(matches!(
            store.publish_compile(&host, None, entry, &srcs).unwrap(),
            Published::Divergent { .. }
        ));
        assert!(store.poisoned_key(Kind::Compile, &p, "k"));
        assert!(!store.poisoned_key(Kind::Compile, &p, "k2"));
        assert_eq!(
            store
                .lookup(Kind::Compile, &p, &mut |_| Ok("k".to_string()))
                .unwrap(),
            Lookup::Poisoned
        );
        // Forward-only per key: re-publishing "k" discards, while a sibling key
        // "k2" under the same pre still publishes cleanly.
        let (entry_k, srcs_k) = outputs(&dir.join("c-k"), &p, "k", "later-k");
        assert_eq!(
            store
                .publish_compile(&host, None, entry_k, &srcs_k)
                .unwrap(),
            Published::Discarded
        );
        let (entry, srcs) = outputs(&dir.join("c"), &p, "k2", "later");
        assert_eq!(
            store.publish_compile(&host, None, entry, &srcs).unwrap(),
            Published::New
        );
        assert!(store.pre_dir(Kind::Compile, &p).join("k2").exists());
        // Runs: another directives or OUT_DIR under one meta poisons too.
        let bs = pre(8);
        let (run, directives, out) = run_fixture(&store, &dir, &bs, "rk", "one");
        assert_eq!(
            store
                .publish_run(&host, None, run, &directives, &out)
                .unwrap(),
            Published::New
        );
        let Lookup::Hit(Entry::Run(mut other)) = store
            .lookup(Kind::Run, &bs, &mut |_| Ok("rk".to_string()))
            .unwrap()
        else {
            panic!("no run entry");
        };
        let directives = dir.join("directives-other");
        std::fs::write(&directives, "cargo:rustc-cfg=off\n").unwrap();
        other.directives.blob = blob_of(&directives).unwrap();
        assert!(matches!(
            store
                .publish_run(&host, None, *other, &directives, &out)
                .unwrap(),
            Published::Divergent { .. }
        ));
        assert!(store.poisoned(Kind::Run, &bs));
    }

    #[test]
    fn test_shared_run_root_immutable() {
        let (dir, store) = store("root");
        let host = Host::real();
        let bs = pre(9);
        let (run, directives, out) = run_fixture(&store, &dir, &bs, "rk", "one");
        store
            .publish_run(&host, None, run, &directives, &out)
            .unwrap();
        #[cfg(unix)]
        {
            assert_eq!(mode(&out), 0o555);
            assert_eq!(mode(&out.join("gen.rs")), 0o444);
        }
        #[cfg(not(unix))]
        assert!(
            std::fs::metadata(out.join("gen.rs"))
                .expect("meta")
                .permissions()
                .readonly()
        );
        assert!(std::fs::write(out.join("gen.rs"), "x").is_err());
        assert!(store.in_published_root(&out.join("gen.rs")));
        // A leftover root of a dead producer (no meta/) is restored to u+w
        // and trashed by the next claim holder.
        let left = pre(10);
        let (_, _, left_out) = run_fixture(&store, &dir, &left, "rk", "dead");
        make_readonly(&store.run_root(&left)).unwrap();
        assert!(!store.in_published_root(&left_out.join("gen.rs")));
        store.reset_run_root(&host, &left).unwrap();
        assert!(store.run_root(&left).exists());
        assert!(!left_out.exists());
        // The old root and its scratch.
        assert_eq!(
            std::fs::read_dir(store.root().join("trash"))
                .unwrap()
                .count(),
            2
        );
        store.empty_trash(&host).unwrap();
        assert_eq!(
            std::fs::read_dir(store.root().join("trash"))
                .unwrap()
                .count(),
            0
        );
        // A changed OUT_DIR at publication exits 4.
        let changed = pre(11);
        let (run, directives, out) = run_fixture(&store, &dir, &changed, "rk", "one");
        std::fs::write(out.join("gen.rs"), "two").unwrap();
        let error = store
            .publish_run(&host, None, run, &directives, &out)
            .unwrap_err();
        assert_eq!(error.code, "engine.output_changed");
        // The `local` marker.
        let local = pre(12);
        store.mark_local(&local).unwrap();
        assert!(store.local(&local));
        assert_eq!(
            store
                .lookup(Kind::Run, &local, &mut |_| Ok("rk".to_string()))
                .unwrap(),
            Lookup::Local
        );
    }

    #[test]
    fn test_shared_claim_try_only() {
        let (_dir, store) = store("claim");
        let p = pre(13);
        let held = store.try_claim_keyed(&p).unwrap().expect("free");
        assert!(
            store.try_claim_keyed(&p).unwrap().is_none(),
            "a second claim was granted"
        );
        let inherited = held.inheritable().unwrap();
        drop(held);
        // The duplicate descriptor still holds the lock.
        assert!(store.try_claim_keyed(&p).unwrap().is_none());
        drop(inherited);
        assert!(store.try_claim_keyed(&p).unwrap().is_some());
    }

    #[test]
    fn test_shared_store_unsupported() {
        let dir = xqua_test_support::scratch("shared-unsupported");
        let error = Store::checked(dir.join("build/shared"), false).unwrap_err();
        assert_eq!(error.code, "build.store_unsupported");
        assert_eq!(error.exit, 2);
        assert!(Store::checked(dir.join("build/shared"), true).is_ok());
    }

    fn config(budget: u64, skips: u64) -> Config {
        Config {
            build_shared_budget_bytes: budget,
            build_shared_gc_busy_skips: skips,
            build_shared_gc_wait_secs: 1,
            ..Config::default()
        }
    }

    #[test]
    fn test_shared_gc() {
        let (dir, store) = store("gc");
        // Live compile entries a (older use) and b, a poisoned pre, an
        // orphan run root, and a local run.
        let host = Host::real();
        let (ea, sa) = outputs(&dir.join("a"), &pre(20), "ka", "a");
        store.publish_compile(&host, None, ea, &sa).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let (eb, sb) = outputs(&dir.join("b"), &pre(21), "kb", "b");
        store.publish_compile(&host, None, eb, &sb).unwrap();
        store.poison(Kind::Compile, &pre(22)).unwrap();
        run_fixture(&store, &dir, &pre(23), "rk", "orphan");
        store.mark_local(&pre(24)).unwrap();
        let mut notes = Vec::new();
        let hold = gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
            .unwrap()
            .expect("23x free");
        gc_passes(&host, &store, &hold, u64::MAX, "over_budget", &mut notes).unwrap();
        let reasons: Vec<String> = notes
            .iter()
            .filter(|n| n.kind == "build.evicted")
            .map(|n| n.data["reason"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(reasons, ["poisoned", "orphan", "local"]);
        assert!(
            notes
                .iter()
                .all(|n| n.kind != "build.evicted" || n.data["kind"] == "shared")
        );
        assert!(store.pre_dir(Kind::Compile, &pre(20)).join("ka").exists());
        // Over budget: least recently used first, until under it.
        let size_b = tree_bytes(&store.pre_dir(Kind::Compile, &pre(21)).join("kb"));
        notes.clear();
        gc_passes(&host, &store, &hold, size_b, "over_budget", &mut notes).unwrap();
        assert!(!store.pre_dir(Kind::Compile, &pre(20)).join("ka").exists());
        assert!(store.pre_dir(Kind::Compile, &pre(21)).join("kb").exists());
        drop(hold);
        store.empty_trash(&host).unwrap();
        assert_eq!(
            std::fs::read_dir(store.root().join("trash"))
                .unwrap()
                .count(),
            0
        );
        // Busy: a run holding 23s makes the try skip and count.
        let (tx, rx) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let held = {
            let root = store.root().to_path_buf();
            std::thread::spawn(move || {
                let s = Store::open_at(root).unwrap();
                let host = Host::real();
                let t = s.turnstile(None, host.clock).unwrap();
                let hold = s.enter(t, None, host.clock).unwrap();
                tx.send(()).unwrap();
                // Held until the try is over, or the test has failed.
                let _ = released.recv();
                drop(hold);
            })
        };
        rx.recv().unwrap();
        notes.clear();
        // The pass just ran, so only a pending marker makes the next one due.
        store.mark_pending();
        assert!(
            gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
                .unwrap()
                .is_none()
        );
        assert_eq!(notes[0].data["shared_gc"], "busy");
        assert_eq!(read_skips(&store), 1);
        drop(release);
        held.join().unwrap();
    }

    #[test]
    fn test_shared_gc_progress() {
        let (_dir, store) = store("gc-progress");
        std::fs::write(skips_path(&store), "3\n").unwrap();
        let root = store.root().to_path_buf();
        // A run holds 23s for 400 ms; forced GC (3 skips) waits for it
        // through 19x instead of skipping, and new runs queue behind 19.
        let (tx, rx) = std::sync::mpsc::channel();
        let run = std::thread::spawn(move || {
            let s = Store::open_at(root).unwrap();
            let host = Host::real();
            let t = s.turnstile(None, host.clock).unwrap();
            let hold = s.enter(t, None, host.clock).unwrap();
            tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(400));
            drop(hold);
        });
        rx.recv().unwrap();
        let mut notes = Vec::new();
        let host = Host::real();
        let started = std::time::Instant::now();
        let hold = gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
            .unwrap()
            .expect("forced GC completes");
        assert!(started.elapsed() >= std::time::Duration::from_millis(200));
        assert_eq!(notes[0].data["mode"], "forced");
        assert_eq!(read_skips(&store), 0);
        drop(hold);
        run.join().unwrap();
        // A holder that outlives the wait: forced GC gives up and counts.
        std::fs::write(skips_path(&store), "3\n").unwrap();
        let root = store.root().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        let run = std::thread::spawn(move || {
            let s = Store::open_at(root).unwrap();
            let host = Host::real();
            let t = s.turnstile(None, host.clock).unwrap();
            let hold = s.enter(t, None, host.clock).unwrap();
            tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(1800));
            drop(hold);
        });
        rx.recv().unwrap();
        notes.clear();
        assert!(
            gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
                .unwrap()
                .is_none()
        );
        assert_eq!(notes[0].data["forced"], true);
        run.join().unwrap();
    }

    fn set_last_full_age(store: &Store, age_secs: i64) {
        let now = std::time::SystemTime::now();
        let at = if age_secs >= 0 {
            now - std::time::Duration::from_secs(age_secs as u64)
        } else {
            now + std::time::Duration::from_secs(age_secs.unsigned_abs())
        };
        std::fs::File::options()
            .write(true)
            .open(store.last_full_path())
            .unwrap()
            .set_modified(at)
            .unwrap();
    }

    #[test]
    fn test_shared_ledger_budget() {
        let (dir, store) = store("ledger");
        let host = Host::real();
        let mut notes = Vec::new();
        let (ea, sa) = outputs(&dir.join("a"), &pre(30), "ka", "a");
        store.publish_compile(&host, None, ea, &sa).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let (eb, sb) = outputs(&dir.join("b"), &pre(31), "kb", "b");
        store.publish_compile(&host, None, eb, &sb).unwrap();
        assert_eq!(store.ledger_bytes(), Some(store.bytes()));
        // No full pass yet: due. After it, nothing is due and no walk runs.
        let hold = gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
            .unwrap()
            .expect("first pass");
        gc_passes(&host, &store, &hold, u64::MAX, "over_budget", &mut notes).unwrap();
        drop(hold);
        assert_eq!(store.ledger_bytes(), Some(store.bytes()));
        assert!(
            gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
                .unwrap()
                .is_none()
        );
        assert!(notes.is_empty(), "{notes:?}");
        // Over budget by the ledger: forced, least recently used first, and
        // the ledger is rewritten exactly.
        let size_b = tree_bytes(&store.pre_dir(Kind::Compile, &pre(31)).join("kb"));
        let hold = gc_enter(&host, &store, &config(size_b, 3), &mut notes)
            .unwrap()
            .expect("over budget");
        assert_eq!(notes[0].data["mode"], "forced");
        gc_passes(&host, &store, &hold, size_b, "over_budget", &mut notes).unwrap();
        drop(hold);
        assert!(!store.pre_dir(Kind::Compile, &pre(30)).join("ka").exists());
        assert_eq!(store.ledger_bytes(), Some(size_b));
        assert_eq!(store.bytes(), size_b);
        // A crash lost c's line: the ledger under-counts by exactly c (the
        // I1.2 window) until the interval pass recounts.
        let (ec, sc) = outputs(&dir.join("c"), &pre(32), "kc", "c");
        let ledger = std::fs::read(store.ledger_path()).unwrap();
        store.publish_compile(&host, None, ec, &sc).unwrap();
        std::fs::write(store.ledger_path(), &ledger).unwrap();
        let size_c = tree_bytes(&store.pre_dir(Kind::Compile, &pre(32)).join("kc"));
        assert_eq!(store.ledger_bytes().unwrap() + size_c, store.bytes());
        // Torn and zero-filled lines are skipped.
        std::fs::OpenOptions::new()
            .append(true)
            .open(store.ledger_path())
            .unwrap()
            .write_all(b"+5 u/x\0\0\n+77")
            .unwrap();
        assert_eq!(store.ledger_bytes().unwrap() + size_c, store.bytes());
        notes.clear();
        assert!(
            gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
                .unwrap()
                .is_none()
        );
        set_last_full_age(&store, 7200);
        let hold = gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
            .unwrap()
            .expect("interval pass");
        gc_passes(&host, &store, &hold, u64::MAX, "over_budget", &mut notes).unwrap();
        drop(hold);
        assert_eq!(store.ledger_bytes(), Some(store.bytes()));
        // A stamp in the future counts as stale.
        set_last_full_age(&store, -7200);
        assert!(
            gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
                .unwrap()
                .is_some()
        );
        // A missing ledger makes the next run a full pass too.
        set_last_full_age(&store, 0);
        std::fs::remove_file(store.ledger_path()).unwrap();
        assert!(
            gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn test_shared_gc_pending_markers() {
        let host = Host::real();
        for marker in ["poisoned", "local", "scratch"] {
            let (_dir, store) = store(&format!("pending-{marker}"));
            let mut notes = Vec::new();
            let hold = gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
                .unwrap()
                .expect("first pass");
            gc_passes(&host, &store, &hold, u64::MAX, "over_budget", &mut notes).unwrap();
            drop(hold);
            assert!(
                gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
                    .unwrap()
                    .is_none()
            );
            let path = match marker {
                "poisoned" => {
                    store.poison(Kind::Compile, &pre(40)).unwrap();
                    store.pre_dir(Kind::Compile, &pre(40))
                }
                "local" => {
                    store.mark_local(&pre(41)).unwrap();
                    store.pre_dir(Kind::Run, &pre(41))
                }
                _ => {
                    let scratch = store.use_scratch(&pre(42));
                    std::fs::create_dir_all(&scratch).unwrap();
                    std::fs::write(scratch.join("t"), b"tmp").unwrap();
                    scratch
                }
            };
            assert!(store.pending_path().exists(), "{marker}");
            let hold = gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
                .unwrap()
                .expect("pending makes the pass due");
            gc_passes(&host, &store, &hold, u64::MAX, "over_budget", &mut notes).unwrap();
            drop(hold);
            assert!(!path.exists(), "{marker} trashed");
            assert!(!store.pending_path().exists());
        }
    }

    #[test]
    fn test_shared_compiles_never_share_a_scratch() {
        let (_dir, store) = store("scratch");
        let scratch = || store.compile_scratch(&pre(7)).unwrap();
        let (one, first) = scratch();
        assert_eq!(one, store.scratch(&pre(7)));
        let ((two, second), (three, _)) = (scratch(), scratch());
        assert!(first.is_some() && second.is_none());
        assert_eq!(BTreeSet::from([&one, &two, &three]).len(), 3);
        // The next cleanup of the store finds all of them.
        assert_eq!(one.parent(), two.parent());
        assert!(store.pending_path().exists());
        // The path is the same again once the first has ended.
        drop(first);
        let (again, claim) = scratch();
        assert_eq!(again, one);
        assert!(claim.is_some());
    }

    #[cfg(unix)]
    #[test]
    fn test_trash_keeps_the_mode_of_hard_linked_files() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, store) = store("trash-hard-link");
        let kept = dir.join("kept");
        std::fs::write(&kept, "x").unwrap();
        set_mode(&kept, 0o444).unwrap();
        let scratch = store.scratch("a").join("locked");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::hard_link(&kept, scratch.join("link")).unwrap();
        set_mode(&scratch, 0o555).unwrap();
        let host = Host::real();
        store.trash(&host, &store.scratch("a"), "test").unwrap();
        store.empty_trash(&host).unwrap();
        let left = std::fs::read_dir(store.root().join("trash")).unwrap();
        assert_eq!(left.count(), 0);
        let mode = std::fs::metadata(&kept).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o444);
    }

    #[test]
    fn test_names_scratch() {
        let (dir, store) = store("names-scratch");
        let file = dir.join("out");
        let named = |text: &str| {
            std::fs::write(&file, text).unwrap();
            store.names_scratch(std::iter::once(&file)).unwrap()
        };
        assert!(named(&format!("//x{}y", store.scratch("a").display())));
        assert!(!named(&store.root().display().to_string()));
        assert!(!named(""));
    }

    #[test]
    fn test_shared_per_key_poison_isolates_sibling_keys() {
        let (dir, store) = store("per-key-poison");
        let host = Host::real();
        let p = pre(50);
        let (e1, s1) = outputs(&dir.join("k1"), &p, "k1", "one");
        let (e2, s2) = outputs(&dir.join("k2"), &p, "k2", "two");
        assert_eq!(
            store.publish_compile(&host, None, e1, &s1).unwrap(),
            Published::New
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(
            store.publish_compile(&host, None, e2, &s2).unwrap(),
            Published::New
        );

        // Poison only k1; k2 remains healthy and k3 is Miss (never OtherKey).
        store.poison_key(Kind::Compile, &p, "k1").unwrap();
        assert!(store.poisoned_key(Kind::Compile, &p, "k1"));
        assert!(!store.poisoned_key(Kind::Compile, &p, "k2"));
        assert!(!store.poisoned(Kind::Compile, &p));
        assert_eq!(
            store
                .lookup(Kind::Compile, &p, &mut |e| Ok(if e.key() == "k1" {
                    "k1".to_string()
                } else {
                    "other".to_string()
                }))
                .unwrap(),
            Lookup::Poisoned
        );
        assert!(matches!(
            store
                .lookup(Kind::Compile, &p, &mut |_| Ok("k2".to_string()))
                .unwrap(),
            Lookup::Hit(Entry::Compile(ref e)) if e.key == "k2"
        ));
        assert_eq!(
            store
                .lookup(Kind::Compile, &p, &mut |_| Ok("k3".to_string()))
                .unwrap(),
            Lookup::Miss
        );

        // Also seed an orphan .poisoned + .used without a <key>/ dir.
        let pre_dir = store.pre_dir(Kind::Compile, &p);
        std::fs::write(pre_dir.join("k_orphan.poisoned"), b"").unwrap();
        std::fs::write(pre_dir.join("k_orphan.used"), b"").unwrap();

        let mut notes = Vec::new();
        let hold = gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
            .unwrap()
            .expect("23x free");
        gc_passes(&host, &store, &hold, u64::MAX, "over_budget", &mut notes).unwrap();
        drop(hold);
        assert!(!pre_dir.join("k1").exists());
        assert!(!pre_dir.join("k1.used").exists());
        assert!(!pre_dir.join("k1.poisoned").exists());
        assert!(!pre_dir.join("k_orphan.poisoned").exists());
        assert!(!pre_dir.join("k_orphan.used").exists());
        assert!(pre_dir.join("k2").exists(), "sibling k2 survived GC");

        // Poisoning the remaining k2 causes GC to sweep the now-empty pre_dir.
        store.poison_key(Kind::Compile, &p, "k2").unwrap();
        let hold = gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
            .unwrap()
            .expect("23x free");
        gc_passes(&host, &store, &hold, u64::MAX, "over_budget", &mut notes).unwrap();
        drop(hold);
        assert!(!pre_dir.exists(), "empty pre_dir swept after all keys GCed");
    }

    #[test]
    fn test_shared_entry_backward_compat() {
        let compile_legacy = serde_json::json!({
            "v": 1,
            "kind": "compile",
            "pre": pre(1),
            "key": "k1",
            "manifest": {"src/lib.rs": "d1"},
            "env_deps": {},
            "outputs": {},
            "diagnostics": {"file": "diagnostics", "blob": "b", "bytes": 0},
            "unit": "dep 0.1.0 (lib)",
            "toolchain_id": "tc",
            "target": "x86_64-unknown-linux-gnu",
            "producer": producer(),
            "created_ms": 1,
            "bytes": 0
        });
        let compile: CompileEntry = serde_json::from_value(compile_legacy).unwrap();
        assert_eq!(compile.v, 1);
        assert!(compile.read_patch_status.is_empty());
        assert!(compile.read_patch_backend.is_empty());
        assert!(compile.read_patch.is_none());

        let run_legacy = serde_json::json!({
            "v": 1,
            "kind": "run",
            "bs_pre": pre(2),
            "key": "rk",
            "meta16": "0123456789abcdef",
            "profile_dir": "debug",
            "manifest": {},
            "env_deps": {},
            "directives": {"file": "directives", "blob": "b", "bytes": 0},
            "out_dir": "t:1",
            "unit": "dep 0.1.0 (build-script run)",
            "producer": producer(),
            "created_ms": 1,
            "bytes": 0
        });
        let run: RunEntry = serde_json::from_value(run_legacy).unwrap();
        assert_eq!(run.v, 1);
        assert!(run.read_patch_status.is_empty());
        assert!(run.read_patch_backend.is_empty());
        assert!(run.read_patch.is_none());
        assert!(!run.directives.exec);
    }

    #[derive(Default)]
    struct FakeSharedRemote {
        blobs: std::sync::Mutex<BTreeMap<String, Vec<u8>>>,
        trees: std::sync::Mutex<BTreeMap<String, Vec<u8>>>,
    }

    impl RemoteSharedStore for FakeSharedRemote {
        fn sanitized_url(&self) -> String {
            "https://shared.example.invalid".to_string()
        }
        fn can_read(&self) -> bool {
            true
        }
        fn can_write(&self) -> bool {
            true
        }
        fn is_required(&self) -> bool {
            true
        }
        fn find_missing_blobs(&self, keys: &[BlobKey]) -> Result<Vec<BlobKey>> {
            let map = self.blobs.lock().unwrap();
            Ok(keys
                .iter()
                .filter(|k| !map.contains_key(k.as_str()))
                .cloned()
                .collect())
        }
        fn find_missing_trees(&self, keys: &[TreeHash]) -> Result<Vec<TreeHash>> {
            let map = self.trees.lock().unwrap();
            Ok(keys
                .iter()
                .filter(|k| !map.contains_key(k.as_str()))
                .cloned()
                .collect())
        }
        fn get_blob(&self, key: &BlobKey) -> Result<Option<Vec<u8>>> {
            Ok(self.blobs.lock().unwrap().get(key.as_str()).cloned())
        }
        fn put_blob(&self, key: &BlobKey, bytes: &[u8]) -> Result<()> {
            self.blobs
                .lock()
                .unwrap()
                .insert(key.as_str().to_string(), bytes.to_vec());
            Ok(())
        }
        fn get_tree(&self, key: &TreeHash) -> Result<Option<Vec<u8>>> {
            Ok(self.trees.lock().unwrap().get(key.as_str()).cloned())
        }
        fn put_tree(&self, key: &TreeHash, bytes: &[u8]) -> Result<()> {
            self.trees
                .lock()
                .unwrap()
                .insert(key.as_str().to_string(), bytes.to_vec());
            Ok(())
        }
        fn list_shared(&self, _kind: RemoteSharedKind, _pre: &str) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn get_shared(
            &self,
            _kind: RemoteSharedKind,
            _pre: &str,
            _key: &str,
        ) -> Result<Option<RemoteSharedEnvelope>> {
            Ok(None)
        }
        fn put_shared(&self, _envelope: &RemoteSharedEnvelope) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_remote_compile_restores_exec_bit_and_rejects_tamper() {
        let (dir, store) = store("remote-compile-exec");
        let host = Host::real();
        let p = pre(60);
        let k = pre(61);
        let (mut entry, srcs) = outputs(&dir.join("out"), &p, &k, "exec-tag");
        #[cfg(unix)]
        set_mode(&srcs["link"], 0o755).unwrap();
        let remote = FakeSharedRemote::default();
        let mut link_bytes = Vec::new();
        for (name, src) in &srcs {
            let bytes = std::fs::read(src).unwrap();
            let blob = hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes));
            remote
                .blobs
                .lock()
                .unwrap()
                .insert(blob.clone(), bytes.clone());
            let fref = FileRef {
                file: name.clone(),
                blob,
                bytes: bytes.len() as u64,
                exec: name == "link",
            };
            if name == "diagnostics" {
                entry.diagnostics = fref;
            } else {
                if name == "link" {
                    link_bytes = bytes;
                }
                entry.outputs.insert(name.clone(), fref);
            }
        }
        let (pub_res, down) = store
            .stage_and_publish_remote_compile(&host, &remote, entry.clone())
            .expect("publish remote compile");
        assert_eq!(pub_res, Published::New);
        assert!(down > 0);
        let target = store.pre_dir(Kind::Compile, &p).join(&k);
        #[cfg(unix)]
        {
            assert_eq!(mode(&target.join("link")), 0o555);
            assert_eq!(mode(&target.join("rmeta")), 0o444);
        }
        assert_eq!(std::fs::read(target.join("link")).unwrap(), link_bytes);

        // Hash mismatch on remote blob fails with remote.hash_mismatch and leaves no dir.
        let k2 = pre(62);
        let mut bad_entry = entry;
        bad_entry.key = k2.clone();
        let bad_blob = bad_entry.outputs["link"].blob.clone();
        remote
            .blobs
            .lock()
            .unwrap()
            .insert(bad_blob, b"tampered".to_vec());
        let err = store
            .stage_and_publish_remote_compile(&host, &remote, bad_entry)
            .expect_err("tamper must fail");
        assert_eq!(err.code, "remote.hash_mismatch");
        assert!(!store.pre_dir(Kind::Compile, &p).join(&k2).exists());
    }

    #[test]
    fn test_remote_run_rejects_non_file_tree_and_verifies_out_dir() {
        let (dir, store) = store("remote-run");
        let host = Host::real();
        let bs = pre(70);
        let rk = pre(71);
        let (mut run, directives_path, out_dir) =
            run_fixture(&store, &dir, &bs, &rk, "pub fn f() {}");
        let directives_bytes = std::fs::read(&directives_path).unwrap();
        let dir_blob = hex_encode(&hash_bytes(DOMAIN_BLOB, &directives_bytes));
        run.directives = FileRef {
            file: "directives".to_string(),
            blob: dir_blob.clone(),
            bytes: directives_bytes.len() as u64,
            exec: false,
        };
        let (tree_hash, tree_bytes, out_blobs) = build_run_out_dir_tree(&out_dir)
            .expect("tree")
            .expect("some");
        let remote = FakeSharedRemote::default();
        remote
            .blobs
            .lock()
            .unwrap()
            .insert(dir_blob, directives_bytes);
        for (bkey, bpath) in out_blobs {
            remote
                .blobs
                .lock()
                .unwrap()
                .insert(bkey.as_str().to_string(), std::fs::read(bpath).unwrap());
        }
        remote
            .trees
            .lock()
            .unwrap()
            .insert(tree_hash.as_str().to_string(), tree_bytes);
        // Clean local run_root so we test remote staging into a fresh store!
        store.reset_run_root(&host, &bs).unwrap();

        let claim = store.try_claim_keyed(&bs).unwrap().expect("claim");
        let (pub_res, _) = store
            .stage_and_publish_remote_run(
                &host,
                &claim,
                &remote,
                run.clone(),
                tree_hash.as_str(),
                "dep",
            )
            .expect("remote run");
        assert_eq!(pub_res, Published::New);
        assert!(
            store
                .pre_dir(Kind::Run, &bs)
                .join("meta/entry.json")
                .is_file()
        );
        drop(claim);

        // Symlink entry in out_dir_tree must be rejected as remote.corrupt!
        let bs2 = pre(72);
        run.bs_pre = bs2.clone();
        let bad_manifest = xqua_cas::canonical_json(&json!({
            "v": 1,
            "entries": [{
                "path": "bad_link",
                "kind": "symlink",
                "size": 0,
                "target": "/etc/passwd",
                "exec": false
            }]
        }))
        .unwrap();
        let bad_tree_hex = hex_encode(&hash_bytes(DOMAIN_TREE, &bad_manifest));
        remote
            .trees
            .lock()
            .unwrap()
            .insert(bad_tree_hex.clone(), bad_manifest);
        let claim2 = store.try_claim_keyed(&bs2).unwrap().expect("claim2");
        let err = store
            .stage_and_publish_remote_run(&host, &claim2, &remote, run, &bad_tree_hex, "dep")
            .expect_err("symlink entry must be rejected");
        assert_eq!(err.code, "remote.corrupt");
        assert!(
            !store
                .pre_dir(Kind::Run, &bs2)
                .join("meta/entry.json")
                .exists()
        );
    }

    #[test]
    fn test_fetch_exec_immutable_preserves_exec_and_rejects_tamper() {
        let (dir, store) = store("fetch-exec-m6");
        let host = Host::real();
        let p = pre(70);
        let k = pre(71);
        let (mut entry, srcs) = outputs(&dir.join("out"), &p, &k, "exec-m6");
        entry.outputs.get_mut("link").unwrap().exec = true;
        #[cfg(unix)]
        set_mode(&srcs["link"], 0o755).unwrap();
        store
            .publish_compile(&host, None, entry.clone(), &srcs)
            .unwrap();

        let dst_dir = dir.join("dst");
        let mut dest = BTreeMap::new();
        dest.insert("link".to_string(), dst_dir.join("bin"));
        assert_eq!(store.fetch(host.fs, &entry, &dest).unwrap(), None);
        #[cfg(unix)]
        assert!(is_exec(&dst_dir.join("bin")));
        if cfg!(target_os = "macos") {
            assert!(is_readonly_file(&dst_dir.join("bin")));
        }

        // Tamper the shared file and confirm fetch detects corruption.
        let shared_file = store.pre_dir(Kind::Compile, &p).join(&k).join("link");
        set_mode(&shared_file, 0o644).unwrap();
        std::fs::write(&shared_file, b"corrupt").unwrap();
        set_mode(&shared_file, 0o555).unwrap();
        assert!(store.fetch(host.fs, &entry, &dest).unwrap().is_some());
    }

    #[test]
    fn test_gc_passes_sweeps_unlocked_stale_claims() {
        let (_dir, store) = store("gc-stale-claims");
        let host = Host::real();
        let mut notes = Vec::new();
        let claims = store.root().join("claims");
        std::fs::create_dir_all(&claims).unwrap();
        let stale = claims.join("stale-claim");
        let active = claims.join("active-claim");
        std::fs::write(&stale, b"").unwrap();
        std::fs::write(&active, b"").unwrap();
        let _active_guard = xqua_os::try_lock_file(&active, xqua_os::LockMode::Exclusive)
            .unwrap()
            .expect("lock active claim");

        let hold = gc_enter(&host, &store, &config(u64::MAX, 3), &mut notes)
            .unwrap()
            .expect("gc enter");
        gc_passes(&host, &store, &hold, u64::MAX, "over_budget", &mut notes).unwrap();
        drop(hold);

        assert!(!stale.exists(), "unlocked stale claim must be removed");
        assert!(active.exists(), "actively locked claim must remain");
    }
}
