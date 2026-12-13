//! The shared build store: registry compile outputs
//! and registry build-script runs shared by every checkout of one home. This
//! is the only module that touches `<home>/build/shared`.
//!
//! An entry is immutable once published: it is created by renaming a staged
//! directory onto an absent name, read only after every destination byte is
//! hashed against its recorded blob, and removed only by GC under rank 23
//! exclusive. Divergence or corruption poisons a pre for later lookups
//! (forward-only).

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use xqua_bridge::Note;
use xqua_cas::hash::{DOMAIN_BLOB, hash_stream, hex_encode};
use xqua_home::{Config, Home};
use xqua_os::{Clock, Error, Host, LockMode, RankedFile, Result};

use crate::{keys, statcache::StatCache};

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
    ClaimWait,
    Gate,
    Reads,
    Corrupt,
}

impl FallbackWhy {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            FallbackWhy::Poisoned => "poisoned",
            FallbackWhy::OtherKey => "other_key",
            FallbackWhy::Local => "local",
            FallbackWhy::ClaimWait => "claim_wait",
            FallbackWhy::Gate => "gate",
            FallbackWhy::Reads => "reads",
            FallbackWhy::Corrupt => "corrupt",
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
pub(crate) fn place(
    is_run: bool,
    gate: bool,
    reads_fallback: bool,
    poisoned: bool,
    local: bool,
) -> Placement {
    if poisoned {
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

/// What a publication did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Published {
    New,
    Discarded,
    Divergent { ours: String, theirs: String },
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

#[cfg(unix)]
fn is_exec(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_exec(_path: &Path) -> bool {
    false
}

/// Restore u+w on every directory and file below `path`, so it can be
/// renamed across parents or deleted.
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
    } else if meta.is_file() {
        let exec = is_exec(path);
        set_mode(path, if exec { 0o755 } else { 0o644 })?;
    }
    Ok(())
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

/// An uncached tree digest in the stat cache's format.
pub(crate) fn tree_digest(dir: &Path) -> io::Result<String> {
    let mut cache = StatCache::load(Path::new(""), Vec::new(), true);
    cache.tree(dir, &|_| false, &mut |_, _| {})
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

    /// The fixed `TMPDIR` of a shared unit.
    pub(crate) fn scratch(&self, pre: &str) -> PathBuf {
        self.root.join("scratch").join(pre)
    }

    /// The scratch of a shared unit about to execute. What it leaves there
    /// is never ledgered, so the next run does a full pass.
    pub(crate) fn use_scratch(&self, pre: &str) -> PathBuf {
        self.mark_pending();
        self.scratch(pre)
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

    /// Mark a run local: an absent `rerun-if-changed` path is always stale.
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
            if let Err(error) = std::fs::copy(&src, &tmp) {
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
            let got = match blob_of(&tmp) {
                Ok(got) => got,
                Err(error) => {
                    let _ = set_mode(&tmp, 0o644);
                    let _ = std::fs::remove_file(&tmp);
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
            let finalize = set_mode(&tmp, if exec { 0o755 } else { 0o644 })
                .and_then(|()| xqua_os::sync_file_path(&tmp))
                .and_then(|()| xqua_os::replace_file(&tmp, target));
            if let Err(error) = finalize {
                let _ = set_mode(&tmp, 0o644);
                let _ = std::fs::remove_file(&tmp);
                return Err(Error::from_io("build.shared_fetch", error));
            }
        }
        Ok(None)
    }

    fn stage_dir(&self) -> Result<PathBuf> {
        let stage = self.root.join("tmp").join(nonce());
        std::fs::create_dir_all(&stage).map_err(io("build.store_write"))?;
        Ok(stage)
    }

    /// Copy `src` into the stage as `name`, hashing the copy; a hash other
    /// than `want` exits 4 `engine.output_changed`.
    fn stage_file(stage: &Path, name: &str, src: &Path, want: &str) -> Result<FileRef> {
        let dst = stage.join(name);
        std::fs::copy(src, &dst).map_err(io("build.store_write"))?;
        let got = blob_of(&dst).map_err(io("build.store_write"))?;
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
        })
    }

    fn finish_stage(stage: &Path, entry_json: &[u8]) -> Result<()> {
        std::fs::write(stage.join("entry.json"), entry_json).map_err(io("build.store_write"))?;
        for item in xqua_os::read_dir_counted(stage).map_err(io("build.store_write"))? {
            let path = item.map_err(io("build.store_write"))?.path();
            let exec = is_exec(&path);
            xqua_os::sync_file_path(&path).map_err(io("build.store_write"))?;
            set_mode(&path, if exec { 0o555 } else { 0o444 }).map_err(io("build.store_write"))?;
        }
        xqua_os::sync_dir_path(stage).map_err(io("build.store_write"))
    }

    /// Rename a finished stage onto an absent `target` (directory renames
    /// onto absent names only, so a published entry is never replaced).
    /// `Ok(false)` when the target already exists.
    fn rename_stage(stage: &Path, target: &Path) -> Result<bool> {
        let parent = target.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent).map_err(io("build.store_write"))?;
        if target.exists() {
            return Ok(false);
        }
        match std::fs::rename(stage, target) {
            Ok(()) => {}
            Err(_) if target.exists() => return Ok(false),
            Err(error) => return Err(Error::from_io("build.store_write", error)),
        }
        set_mode(target, 0o555).map_err(io("build.store_write"))?;
        xqua_os::sync_dir_path(parent).map_err(io("build.store_write"))?;
        Ok(true)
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
            Self::finish_stage(&stage, &keys::canon(&entry))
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
        if Self::rename_stage(&stage, &target)? {
            self.touch_used(Kind::Compile, &entry.pre, &entry.key);
            self.ledger_add(&target);
            return Ok(Published::New);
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
            Self::finish_stage(&stage, &keys::canon(&entry))
        })();
        if let Err(error) = staged {
            self.discard(host, &stage);
            return Err(error);
        }
        let target = self.pre_dir(Kind::Run, &entry.bs_pre).join("meta");
        if Self::rename_stage(&stage, &target)? {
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
            },
            out_dir: tree_digest(&out).expect("digest"),
            unit: "dep 0.1.0 (build-script run)".to_string(),
            producer: producer(),
            created_ms: 1,
            bytes: 0,
            read_patch_status: String::new(),
            read_patch_backend: String::new(),
            read_patch: None,
        };
        (entry, directives, out)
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
                place(is_run, gate, reads, poisoned, local),
                want,
                "{is_run} {gate} {reads} {poisoned} {local}"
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
        assert_eq!(store.fetch(&published, &dest).expect("fetch"), None);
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
            .fetch(&published, &fresh_dest)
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
        let held = {
            let root = store.root().to_path_buf();
            std::thread::spawn(move || {
                let s = Store::open_at(root).unwrap();
                let host = Host::real();
                let t = s.turnstile(None, host.clock).unwrap();
                let hold = s.enter(t, None, host.clock).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(600));
                drop(hold);
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(150));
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
    }
}
