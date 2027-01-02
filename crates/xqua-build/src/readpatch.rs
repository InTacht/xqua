//! Canonical `ReadPatch` capture normalization, symlink containment,
//! directory-listing hashing, and Phase-2 replay verification.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet, VecDeque},
    ffi::{OsStr, OsString},
    fs::File,
    io,
    path::{Component, Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use xqua_cas::hash::{DOMAIN_BLOB, hash_stream, hex_encode};
use xqua_os::{
    Error, FileStat, RawTraceEvent, RawTraceKind, ReadPatchBackend, ReadPatchMode, ReadPatchStatus,
    Result, SandboxPolicy, TraceOutcome, TraceSetupErrorKind, file_stat, is_enforced_sandbox_label,
};

use crate::{action::RelPath, looks::Looks, result::ResultRecord};

/// Current canonical `ReadPatch` schema version.
pub const READ_PATCH_VERSION: u32 = 1;
/// Schema of a capture that had [mutable external roots](materialize_read_patch_tracked):
/// reads below them are entries with absolute paths. A binary that only knows
/// version 1 sees a version mismatch and re-executes. A native engine unit has
/// it when its only facts outside the root are
/// [facts about any host](ReadPatchEntry::is_host_fact).
pub const READ_PATCH_TRACKED_VERSION: u32 = 2;
/// Schema of a capture that holds [facts outside the root](materialize_read_patch_with_parents)
/// recorded without a declared external root. It is bound to one root and one
/// sandbox, and never leaves this machine.
pub const READ_PATCH_PARENTS_VERSION: u32 = 3;
/// Schema of a capture that also holds user git config facts (`$HOME/.gitconfig`,
/// `$XDG_CONFIG_HOME/git/config`, or `$HOME/.config/git/config`). Bound to root,
/// sandbox, and the unit's git config environment; never leaves this machine.
pub const READ_PATCH_GIT_CONFIG_VERSION: u32 = 4;
/// Maximum normalized workspace entries before failing closed as `Truncated`.
pub const MAX_READPATCH_ENTRIES: usize = 8_192;
/// Maximum entries captured in a confined Seatbelt input manifest before `Truncated`.
pub const MAX_CONFINED_INPUT_ENTRIES: usize = 65_536;
/// Maximum symlink traversal depth before treating a path as uncontained.
pub const MAX_SYMLINK_DEPTH: usize = 40;
/// Maximum entries in a single directory listing digest before `Truncated`.
pub const MAX_DIR_ENTRIES_HASH: usize = 65_536;
/// Maximum deterministic sample paths recorded when `outside_root` triggers.
pub const MAX_OUTSIDE_ROOT_SAMPLES: usize = 4;
/// Maximum deterministic sample strings recorded per impurity flag (`unexpected_writes`,
/// `network_attempts`, `nondet_probes`).
pub const MAX_IMPURITY_SAMPLES: usize = 4;
/// Domain separation prefix for the digest of [`UnitSandbox`] roots.
const SANDBOX_ROOTS_DOMAIN: &str = "xqua/readpatch-sandbox-roots/v1";
/// Domain separation prefix for `hash_dir_listing`.
pub const READPATCH_DIR_DOMAIN: &str = "xqua/readpatch-dir/v1";
/// Same-device racy window margin (1 s, matching `xqua-engine/src/clock.rs`).
pub const MARGIN_NS: i128 = 1_000_000_000;
/// Cross-device racy window margin (2 s ceiling for cross-FS clock skew).
pub const CROSS_DEV_MARGIN_NS: i128 = 2_000_000_000;

const SYSTEM_TREES: &[&str] = &[
    "/usr", "/lib", "/lib64", "/lib32", "/bin", "/sbin", "/etc", "/proc", "/sys", "/dev", "/run",
    "/var/run", "/selinux",
];
const KERNEL_PSEUDO_FS: &[&str] = &["/proc", "/sys", "/dev"];
/// Files of the user below a system tree.
const USER_RUNTIME_DIRS: &str = "/run/user/";
/// Ordinary files below a kernel file system: read by name, never recorded.
const SHARED_MEMORY: &str = "/dev/shm/";
/// Certificate directories that TLS libraries look for. Only their absence is
/// recorded.
const CERTIFICATE_DIRS: &[&str] = &["/var/ssl", "/opt/etc/ssl"];
/// Directories that builds were seen to look for on Ubuntu 24.04 with clang as
/// `cc`. Their absence is common to most hosts and says nothing about one
/// checkout, so an entry with it can be shared.
const HOST_PATHS: &[&str] = &["/opt/rh", "/include"];
/// Where the kernel tells facts about the machine that can change at any time.
const SYSFS: &str = "/sys";
/// What programs read there to count CPUs, as the C library does.
const SYSFS_CPUS: &str = "/sys/devices/system/cpu";
const CGROUPS: &str = "/sys/fs/cgroup";
/// The CPU quota below [`CGROUPS`], which `std::thread::available_parallelism` reads.
const CPU_QUOTA_FILES: &[&str] = &["cpu.max", "cpu.cfs_quota_us", "cpu.cfs_period_us"];
/// What it only looks up, to find the directory with the quota.
const CPU_QUOTA_LOOKUPS: &[&str] = &["cgroup.controllers", "cgroup.procs"];
/// `libselinux` looks here when `ls`, `cp`, `mkdir`, and other programs start.
const SELINUX: &str = "/sys/fs/selinux";
/// Read by the allocator of rustc and rustdoc.
const HUGE_PAGES: &str = "/sys/kernel/mm/transparent_hugepage";
const NONDET_HOST_PROBES: &[&str] = &[
    "/etc/machine-id",
    "/var/lib/dbus/machine-id",
    "/etc/hostname",
    "/proc/uptime",
    "/proc/loadavg",
    "/proc/stat",
    "/proc/meminfo",
    "/proc/sys/kernel/random/boot_id",
    "/proc/sys/kernel/random/uuid",
];

/// Canonical observed input set for one traced execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadPatch {
    /// Schema version ([`READ_PATCH_VERSION`], [`READ_PATCH_TRACKED_VERSION`],
    /// or [`READ_PATCH_PARENTS_VERSION`]).
    pub v: u32,
    /// Backend label (`"seccomp-trace-v1"`).
    pub backend: String,
    /// Normalized entries sorted strictly by `(path, kind_discriminant)`.
    pub entries: Vec<ReadPatchEntry>,
    /// True when a non-system read escaped `root` or hit a special file/loop.
    #[serde(default)]
    pub outside_root: bool,
    /// Up to `MAX_OUTSIDE_ROOT_SAMPLES` deterministic sample paths/reasons that triggered `outside_root`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outside_root_samples: Vec<String>,
    /// True when content that a declared output held before the run is an entry
    /// too. Captures from older binaries dropped it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub output_reads: bool,
    /// Canonical root of the capture. Set in version
    /// [`READ_PATCH_PARENTS_VERSION`] only: from another root, cargo looks in
    /// other directories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    /// Label of the sandbox the action ran in. Set together with `root`: a
    /// sandbox decides which of these paths the action can read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox: Option<String>,
    /// Digest of the sandbox roots that open a path recorded outside the root.
    /// Set together with `sandbox`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_roots: Option<String>,
    /// True when any observed file, directory, or symlink fell inside the
    /// pre-spawn racy modification window.
    #[serde(default)]
    pub racy: bool,
    /// True when a traced test mutated a path outside `allowed_rw_dirs` (excluding `/dev/null`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unexpected_writes: bool,
    /// Up to `MAX_IMPURITY_SAMPLES` deterministic sample paths/reasons for `unexpected_writes`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unexpected_write_samples: Vec<String>,
    /// True when a traced test attempted non-local network activity or external/abstract Unix sockets.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub network_attempts: bool,
    /// Up to `MAX_IMPURITY_SAMPLES` deterministic sample targets for `network_attempts`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_attempt_samples: Vec<String>,
    /// True when a traced test probed nondeterministic host state or `io_uring`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nondet_probes: bool,
    /// Up to `MAX_IMPURITY_SAMPLES` deterministic sample paths/reasons for `nondet_probes`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nondet_probe_samples: Vec<String>,
}

impl ReadPatch {
    /// True when any entry lies outside the action root, at a local path.
    pub fn has_external_reads(&self) -> bool {
        self.entries.iter().any(ReadPatchEntry::is_external)
    }

    /// True when the capture holds only on this machine, under one root.
    pub fn is_root_bound(&self) -> bool {
        self.v >= READ_PATCH_PARENTS_VERSION
    }

    /// True when the capture can hold on another machine: it names nothing
    /// outside the root but [host facts](ReadPatchEntry::is_host_fact).
    pub fn is_shareable(&self) -> bool {
        !self.is_root_bound()
            && self
                .entries
                .iter()
                .filter(|entry| entry.is_external())
                .all(|entry| self.v == READ_PATCH_TRACKED_VERSION && entry.is_host_fact())
    }
}

/// The sandbox that a native engine unit runs in.
#[derive(Clone, Copy, Debug)]
pub struct UnitSandbox<'a> {
    /// Label of what is enforced (`landlock-vN`, `off`, ...).
    pub label: &'a str,
    /// Allowed roots.
    pub policy: Option<&'a SandboxPolicy>,
    /// Allowed user git config paths from the unit's environment.
    pub git_configs: &'a [String],
    /// Resolved linked git worktree `gitdir` / `commondir` directories.
    pub worktree_git_dirs: &'a [PathBuf],
}

impl UnitSandbox<'_> {
    /// True if `path` is a tracked git metadata file/dir inside a linked worktree's
    /// `gitdir` or `commondir` (`HEAD`, `commondir`, `packed-refs`, or under `refs/`).
    pub fn is_worktree_git_path(&self, path: &Path) -> bool {
        self.worktree_git_dirs.iter().any(|dir| {
            let Ok(rel) = path.strip_prefix(dir) else {
                return false;
            };
            let mut comps = rel.components();
            match comps.next() {
                Some(Component::Normal(first)) => {
                    let s = first.to_string_lossy();
                    matches!(s.as_ref(), "HEAD" | "commondir" | "packed-refs" | "refs")
                }
                _ => false,
            }
        })
    }

    /// True if `path` is one of the linked worktree `gitdir` or `commondir` roots.
    pub fn is_worktree_git_dir_root(&self, path: &Path) -> bool {
        self.worktree_git_dirs.iter().any(|dir| path == dir)
    }
}

/// If `start` (or an ancestor) has a `.git` file pointing to a linked worktree
/// (`gitdir: ...`), return the canonicalized `gitdir` and (if present) `commondir`.
pub fn worktree_git_dirs(start: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut cur = Some(start);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if let Ok(meta) = std::fs::symlink_metadata(&dot_git) {
            if meta.is_file()
                && let Ok(text) = std::fs::read_to_string(&dot_git)
                && let Some(raw) = text.lines().next().and_then(|l| l.strip_prefix("gitdir:"))
            {
                let raw = raw.trim();
                if !raw.is_empty() {
                    let p = Path::new(raw);
                    let abs = if p.is_absolute() {
                        p.to_path_buf()
                    } else {
                        dir.join(p)
                    };
                    if let Ok(canon_gitdir) = std::fs::canonicalize(&abs) {
                        let commondir_file = canon_gitdir.join("commondir");
                        if let Ok(common_raw) = std::fs::read_to_string(&commondir_file) {
                            let common_raw = common_raw.trim();
                            if !common_raw.is_empty() {
                                let cp = Path::new(common_raw);
                                let c_abs = if cp.is_absolute() {
                                    cp.to_path_buf()
                                } else {
                                    canon_gitdir.join(cp)
                                };
                                if let Ok(canon_common) = std::fs::canonicalize(&c_abs)
                                    && canon_common != canon_gitdir
                                {
                                    dirs.push(canon_common);
                                }
                            }
                        }
                        dirs.push(canon_gitdir);
                    }
                }
            }
            break;
        }
        cur = dir.parent();
    }
    dirs
}

/// Returns the two user git config paths (`$HOME/.gitconfig` and
/// `$XDG_CONFIG_HOME/git/config`, else `$HOME/.config/git/config`) from `env`
/// when they are absolute and contain no `..` components.
pub fn user_git_config_paths(env: &BTreeMap<String, String>) -> Vec<String> {
    let clean_abs = |raw: &str| -> Option<PathBuf> {
        if raw.is_empty() {
            return None;
        }
        let path = Path::new(raw);
        if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
            return None;
        }
        Some(path.to_path_buf())
    };
    let mut out = Vec::new();
    let home = xqua_os::env_get(env, "HOME")
        .or_else(|| {
            if cfg!(windows) {
                xqua_os::env_get(env, "USERPROFILE")
            } else {
                None
            }
        })
        .and_then(clean_abs);
    if let Some(ref home_dir) = home
        && let Some(s) = home_dir.join(".gitconfig").to_str()
    {
        out.push(s.to_string());
    }
    let xdg = xqua_os::env_get(env, "XDG_CONFIG_HOME").and_then(clean_abs);
    let xdg_cfg = xdg
        .map(|dir| dir.join("git/config"))
        .or_else(|| home.map(|dir| dir.join(".config/git/config")));
    if let Some(path) = xdg_cfg
        && let Some(s) = path.to_str()
        && !out.iter().any(|existing| existing == s)
    {
        out.push(s.to_string());
    }
    out
}

fn no_symlink_path(path: &Path) -> bool {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp);
        if matches!(comp, Component::Normal(_))
            && let Ok(meta) = std::fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return false;
        }
    }
    true
}

impl UnitSandbox<'_> {
    /// Digest of the roots that open an external path of `entries`. Other
    /// roots, such as the outputs of units that ran before, cannot change what
    /// the unit learned there.
    fn roots_digest(&self, entries: &[ReadPatchEntry]) -> String {
        let mut opened = BTreeSet::new();
        if let Some(policy) = self.policy
            && is_enforced_sandbox_label(self.label)
        {
            opened = [
                &policy.ro_paths,
                &policy.rw_paths,
                &policy.optional_ro_paths,
                &policy.rw_files,
            ]
            .into_iter()
            .flatten()
            .map(|root| canonicalize_lenient(root))
            .filter(|root| {
                entries
                    .iter()
                    .any(|e| e.is_external() && Path::new(e.path()).starts_with(root))
            })
            .collect();
        }
        let mut hasher = blake3::Hasher::new();
        hasher.update(SANDBOX_ROOTS_DOMAIN.as_bytes());
        hasher.update(&[0u8]);
        for root in &opened {
            let bytes = os_str_bytes(root.as_os_str());
            hasher.update(&(bytes.len() as u64).to_le_bytes());
            hasher.update(bytes);
        }
        hex_encode(hasher.finalize().as_bytes())
    }
}

/// One normalized observed filesystem fact relative to the action root, or at
/// an absolute path when it lies in a tracked external root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ReadPatchEntry {
    /// Existing regular file content digest (`xqua/blob/v1`).
    File { path: String, blob: String },
    /// Observed non-existent path (`ENOENT` / `ENOTDIR` probe).
    Absent { path: String },
    /// Observed directory listing (`getdents*`) digest (`xqua/readpatch-dir/v1`).
    Dir { path: String, digest: String },
    /// Directory existence observation without listing (`stat` / `chdir`).
    DirExists { path: String },
    /// Observed symlink relative path and raw `readlink` target string.
    Symlink { path: String, target: String },
}

impl ReadPatchEntry {
    /// True for a fact outside the action root, recorded by absolute path.
    pub fn is_external(&self) -> bool {
        Path::new(self.path()).is_absolute()
    }

    /// True for the absence of a directory that a compiler looks for on every
    /// host. Unlike other facts outside the root it may be shared.
    pub fn is_host_fact(&self) -> bool {
        matches!(self, ReadPatchEntry::Absent { path } if HOST_PATHS.contains(&path.as_str()))
    }

    /// Path carried by this entry.
    pub fn path(&self) -> &str {
        match self {
            ReadPatchEntry::File { path, .. }
            | ReadPatchEntry::Absent { path }
            | ReadPatchEntry::Dir { path, .. }
            | ReadPatchEntry::DirExists { path }
            | ReadPatchEntry::Symlink { path, .. } => path,
        }
    }

    fn kind_discriminant(&self) -> u8 {
        match self {
            ReadPatchEntry::File { .. } => 0,
            ReadPatchEntry::Absent { .. } => 1,
            ReadPatchEntry::Dir { .. } => 2,
            ReadPatchEntry::DirExists { .. } => 3,
            ReadPatchEntry::Symlink { .. } => 4,
        }
    }

    fn payload(&self) -> &str {
        match self {
            ReadPatchEntry::File { blob, .. } => blob,
            ReadPatchEntry::Dir { digest, .. } => digest,
            ReadPatchEntry::Symlink { target, .. } => target,
            ReadPatchEntry::Absent { .. } | ReadPatchEntry::DirExists { .. } => "",
        }
    }
}

impl Ord for ReadPatchEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.path(), self.kind_discriminant(), self.payload()).cmp(&(
            other.path(),
            other.kind_discriminant(),
            other.payload(),
        ))
    }
}

impl PartialOrd for ReadPatchEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Result of verifying a stored `ReadPatch` against current filesystem state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadPatchVerification {
    /// Every recorded entry matches current state and the capture is clean.
    Fresh,
    /// At least one entry changed or the capture itself cannot be trusted.
    Stale {
        reason: String,
        path: Option<String>,
    },
}

/// Result of hashing a single-level directory listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirDigestResult {
    /// Sorted `(name, kind_tag)` BLAKE3 digest under [`READPATCH_DIR_DOMAIN`].
    Digest(String),
    /// Directory exceeded [`MAX_DIR_ENTRIES_HASH`].
    Truncated,
}

/// Pre-spawn sentinel `(dev, mtime_ns)` and wall-clock `t0_wall_ns` for racy checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureClock {
    /// Filesystem device id of the pre-spawn sentinel.
    pub dev: u64,
    /// Filesystem mtime of the pre-spawn sentinel (`0` if unavailable).
    pub mtime_ns: i128,
    /// Wall clock nanoseconds captured just before spawn.
    pub t0_wall_ns: i128,
}

/// Pre-spawn snapshot of one staged task input file.
///
/// Used to suppress `racy_read` false misses only when `unshared == true` and
/// post-exit stat and BLAKE3 blob hash match this snapshot identically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedSnapshot {
    /// Canonical `xqua/blob/v1` BLAKE3 digest captured after staging.
    pub blob: String,
    /// Filesystem device id (`st_dev`).
    pub dev: u64,
    /// Filesystem inode (`st_ino`).
    pub ino: u64,
    /// File byte size (`st_size`).
    pub size: u64,
    /// Last modification timestamp in nanoseconds.
    pub mtime_ns: i128,
    /// Status-change timestamp in nanoseconds.
    pub ctime_ns: i128,
    /// True only when staging produced an unshared file (`Reflink` or `Copy`
    /// with verified `nlink == 1` and read-only mode applied).
    pub unshared: bool,
}

impl StagedSnapshot {
    /// True when `self` is unshared and matches the post-exit stat and digest.
    pub fn matches_unchanged(&self, st: &FileStat, blob: &str) -> bool {
        self.unshared
            && self.dev == st.dev
            && self.ino == st.ino
            && self.size == st.size
            && self.mtime_ns == st.mtime_ns
            && self.ctime_ns == st.ctime_ns
            && self.blob == blob
    }
}

/// Which crate directories below `build/vendor/c` an action may read. Every
/// project of a home has its crates there, so a crate that the action key does
/// not cover, or a listing, sets `outside_root`.
#[derive(Clone, Debug, Default)]
pub struct CrateReads {
    /// The directory that holds every crate directory.
    pub root: PathBuf,
    /// The crate ids the action key covers.
    pub ids: BTreeSet<String>,
    /// Set for a registry unit, which may read nothing else below the home
    /// than its allowed paths.
    pub unit: Option<RegistryUnitReads>,
}

/// What only a registry unit needs.
#[derive(Clone, Debug, Default)]
pub struct RegistryUnitReads {
    /// Library search directories. A library that is missing there is not a
    /// fact about the unit; an existing file needs an allowed path.
    pub search_dirs: Vec<PathBuf>,
    /// The directory a compiler writes to, shared with other units, and the
    /// text that is in the name of everything this unit writes there.
    pub outputs: Option<(PathBuf, String)>,
}

/// [`CrateReads`] with resolved prefixes.
struct CrateRule<'a> {
    roots: Vec<PathBuf>,
    ids: &'a BTreeSet<String>,
    unit: bool,
    search: Vec<PathBuf>,
    outputs: Vec<PathBuf>,
    output_stem: &'a str,
}

/// What tools look for in every directory above the one they start in: cargo,
/// rustc, git, and the like. xqua gives nothing in its home such a name, so in
/// a directory above a crate it stays missing.
const LOOKED_UP: [&str; 23] = [
    "Cargo.toml",
    "Cargo.lock",
    ".cargo",
    "rust-toolchain",
    "rust-toolchain.toml",
    "rustfmt.toml",
    ".rustfmt.toml",
    "clippy.toml",
    ".clippy.toml",
    ".git",
    ".gitignore",
    ".gitattributes",
    ".gitmodules",
    "HEAD",
    "commondir",
    "objects",
    "refs",
    ".hg",
    ".jj",
    ".svn",
    ".ignore",
    ".editorconfig",
    ".env",
];

/// Subdirectories in which the loader looks for a library variant.
const LOADER_DIRS: [&str; 5] = ["glibc-hwcaps", "tls", "haswell", "avx512_1", "x86_64"];

/// What the rule says about one resolved path outside the root.
enum CrateVerdict {
    Allowed,
    Outside,
    /// Not in its area: the other rules decide.
    Other,
}

impl<'a> CrateRule<'a> {
    fn new(reads: &'a CrateReads) -> Self {
        let search = reads
            .unit
            .as_ref()
            .map_or(&[][..], |unit| &unit.search_dirs);
        let outputs = reads.unit.as_ref().and_then(|unit| unit.outputs.as_ref());
        let search: Vec<&Path> = search.iter().map(PathBuf::as_path).collect();
        CrateRule {
            roots: expand_prefixes(&[&reads.root]),
            ids: &reads.ids,
            unit: reads.unit.is_some(),
            search: expand_prefixes(&search),
            outputs: outputs.map_or_else(Vec::new, |(dir, _)| expand_prefixes(&[dir])),
            output_stem: outputs.map_or("", |(_, stem)| stem),
        }
    }

    /// True for a file the unit writes itself, also in a temporary directory
    /// that rustc makes next to its outputs and removes again. One that is still
    /// there has another author, such as a macro that keeps a file. The unit's
    /// own names are all of this run, because the engine removes older ones.
    fn is_output(&self, path: &Path) -> bool {
        let first = self.outputs.iter().find_map(|dir| {
            let name = path.strip_prefix(dir).ok()?.components().next()?;
            Some((dir, name.as_os_str().to_str()?))
        });
        first.is_some_and(|(dir, name)| {
            // `rmetaAbCd12`, `.tmpAbCd12.temp-archive`.
            let is_temp = ["rmeta", "rustc", ".tmp"].iter().any(|prefix| {
                let rest = name.strip_prefix(prefix).unwrap_or_default();
                let random = rest.split('.').next().unwrap_or_default();
                random.len() == 6 && is_alphanumeric(random)
            });
            name.contains(self.output_stem)
                || (is_temp && std::fs::symlink_metadata(dir.join(name)).is_err())
        })
    }

    /// True for a missing name in a search directory that no artifact of
    /// another unit can take later: those have a hash. A library with a hash
    /// is looked for in every search directory before the one that has it.
    fn is_loader_miss(&self, name: &str) -> bool {
        if LOADER_DIRS.contains(&name) {
            return true;
        }
        let Some((stem, _)) = name.split_once(".so") else {
            return false;
        };
        let hashed = stem
            .rsplit_once('-')
            .is_some_and(|(_, hash)| hash.len() >= 8 && is_hex(hash));
        !hashed || self.search.iter().any(|dir| dir.join(name).is_file())
    }

    fn verdict(
        &self,
        path: &Path,
        kind: RawTraceKind,
        home: &[PathBuf],
        allowed: &[PathBuf],
        scratch: &[PathBuf],
    ) -> CrateVerdict {
        if let Some(rel) = self
            .roots
            .iter()
            .find_map(|root| path.strip_prefix(root).ok())
            && let Some(id) = rel.components().next()
        {
            let known = id
                .as_os_str()
                .to_str()
                .is_some_and(|id| self.ids.contains(id));
            if known {
                return CrateVerdict::Allowed;
            }
        } else if !self.unit {
            // A test may see that `c` exists, but not which crates are in it.
            let listed = kind == RawTraceKind::Dir && self.roots.iter().any(|root| root == path);
            return if listed {
                CrateVerdict::Outside
            } else {
                CrateVerdict::Other
            };
        }
        if self.unit && !matches_any_prefix(path, home) {
            return CrateVerdict::Other;
        }
        let in_crates = matches_any_prefix(path, &self.roots);
        // A path that contains the home would allow all of it.
        let below_home = |root: &&PathBuf| matches_any_prefix(root, home);
        let covers = |root: &PathBuf| path.starts_with(root);
        let is_allowed = || self.is_output(path) || allowed.iter().filter(below_home).any(covers);
        if !in_crates && is_allowed() {
            return CrateVerdict::Allowed;
        }
        if kind == RawTraceKind::Dir {
            return CrateVerdict::Outside;
        }
        // Tools stat the directories on the way to a file and look for
        // `Cargo.toml` and the like in each of them. Any other missing name
        // can be there later, as a crate or as an artifact of another unit.
        //
        // `ceiling: the times and link count of such a directory are not a
        // fact, revisit: when the trace tells a stat for them apart`.
        let on_the_way = |dir: &Path| {
            matches_any_prefix(dir, home)
                && (self.roots.iter().any(|root| root.starts_with(dir))
                    || self.outputs.iter().any(|out| out.starts_with(dir))
                    || is_strict_ancestor_of_any(dir, allowed)
                    || is_strict_ancestor_of_any(dir, scratch))
        };
        match first_missing(path) {
            None if path.is_dir()
                && (on_the_way(path) || self.search.iter().any(|dir| dir == path)) =>
            {
                CrateVerdict::Allowed
            }
            Some((dir, name))
                if (on_the_way(&dir) && LOOKED_UP.contains(&name.as_str()))
                    || (self.search.contains(&dir) && self.is_loader_miss(&name)) =>
            {
                CrateVerdict::Allowed
            }
            _ => CrateVerdict::Outside,
        }
    }
}

/// The deepest existing directory of `path` and the first name that is missing
/// in it; `None` when `path` exists.
fn first_missing(path: &Path) -> Option<(PathBuf, String)> {
    let mut missing = None;
    for dir in path.ancestors() {
        if std::fs::symlink_metadata(dir).is_ok() {
            return missing.map(|name| (dir.to_path_buf(), name));
        }
        missing = dir
            .file_name()
            .map(|name| name.to_string_lossy().into_owned());
    }
    None
}

fn is_hex(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_alphanumeric(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// What a lookup or read below `/sys` means. The number of CPUs and the CPU quota
/// never count, because too many programs ask for them to size their thread pools.
/// `ceiling: a test that depends on them is replayed after they changed, revisit: when
/// the trace tells such a test from a thread pool`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SysfsReads {
    /// Nothing: it is dropped, as in every version before 0.11.
    /// `ceiling: a result that depends on it is replayed after it changed, revisit:
    /// when such reads can be recorded`.
    Dropped,
    /// A nondeterministic host probe.
    Impure,
    /// The same, except for the huge page setting, which `rustdoc` reads in every run.
    /// `ceiling: a doctest that reads anything in its directory is replayed after that
    /// changed, revisit: when the trace tells rustdoc from its doctests`.
    ImpureExceptRustdoc,
}

impl SysfsReads {
    /// Whether an access to `path` outside [`SYSFS_CPUS`] does not count.
    fn allows(self, kind: RawTraceKind, path: &Path) -> bool {
        let named = |files: &[&str]| {
            files
                .iter()
                .any(|file| path.file_name() == Some(file.as_ref()))
        };
        let quota = path.starts_with(CGROUPS)
            && (named(CPU_QUOTA_FILES) || (kind == RawTraceKind::Path && named(CPU_QUOTA_LOOKUPS)));
        let selinux = kind == RawTraceKind::Path && path == Path::new(SELINUX);
        let huge_pages = self == Self::ImpureExceptRustdoc && path.starts_with(HUGE_PAGES);
        (quota || selinux || huge_pages)
            && !path.components().any(|comp| comp == Component::ParentDir)
    }
}

/// Configuration for normalizing raw trace events into a canonical [`ReadPatch`].
pub struct NormalizeConfig<'a> {
    /// Canonical root against which workspace/package entries are relativized
    /// (`read_patch_root`, defaulting to `workdir`).
    pub root: &'a Path,
    /// Scratch `TMPDIR` excluded from workspace entries and external alerts.
    pub scratch_dir: &'a Path,
    /// `$XQUA_HOME` root excluded from workspace entries and external alerts.
    pub home_root: &'a Path,
    /// Declared output paths (relative to `root` or absolute) excluded as self-produced.
    pub exclude_under_root: &'a [PathBuf],
    /// Record files below `exclude_under_root` whose content from before the
    /// run was read. Other observations there stay excluded.
    pub record_output_reads: bool,
    /// External prefixes whose content the action key already covers. Reads
    /// below them are neither recorded nor flagged as `outside_root`.
    pub allowed_external_ro: &'a [PathBuf],
    /// Allowed read-write directories (e.g. `[scratch_dir, target_tmp]`) for test impurity sensing.
    pub allowed_rw_dirs: &'a [&'a Path],
    /// When `true` (compile/build actions), `$XQUA_HOME` is exempted from workspace and
    /// external read tracking. When `false` (test suites), test accesses into non-exempt
    /// `$XQUA_HOME` dirs set `outside_root = true`.
    pub exempt_home_root: bool,
    /// When `true` (test suites), classify `WriteMutation`, `NetAttempt`, `NondetProbe`,
    /// and nondeterministic host probes into `ReadPatch` impurity flags.
    pub sense_impurities: bool,
    /// Sandboxed test suites do not drop reads below `/sys`.
    pub sysfs: SysfsReads,
    /// Pre-spawn `Option<FileStat>` map for declared output ancestor directories
    /// under `root`: `Some(st)` when the directory existed before spawn, or
    /// `None` when a strict subdirectory ancestor (`!= "."`) did not yet exist.
    pub pre_output_parent_stats: &'a BTreeMap<String, Option<FileStat>>,
    /// Pre-spawn sentinel and wall-clock timestamps for racy checks.
    pub t0: CaptureClock,
    /// Optional pre-spawn snapshots for staged task inputs keyed by
    /// slash-separated relative path under `root`. Racy suppression applies
    /// only when every snapshot has `unshared == true` and post-exit
    /// stat+BLAKE3 matches.
    pub staged_snapshots: Option<&'a BTreeMap<String, StagedSnapshot>>,
    /// The crate directories the action may read; `None` applies no rule.
    pub crate_reads: Option<&'a CrateReads>,
    /// Looks at young inputs from before the start. Without one, a young input
    /// is racy.
    pub looks: Option<&'a Looks>,
}

/// Materialized trace capture ready for CAS storage and `ResultRecord` persistence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedReadPatch {
    /// Resulting status (`verified`, `untraced`, `truncated`, `off`).
    pub status: ReadPatchStatus,
    /// Backend that produced the capture.
    pub backend: ReadPatchBackend,
    /// Canonical patch when `status == ReadPatchStatus::Verified`.
    pub patch: Option<ReadPatch>,
    /// Diagnostic detail when untraced or truncated.
    pub detail: String,
}

/// Action to take for a Phase-1 cache hit given stored `read_patch_status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayPolicy {
    /// Replay without checking a `ReadPatch` blob.
    SkipPhase2,
    /// Load and verify the stored `ReadPatch` blob before replaying.
    VerifyBlob,
    /// Do not replay; re-execute (or fail closed under `Require`).
    MustReexecute,
}

#[derive(Clone, Copy, Default)]
struct ObservedFlags {
    path: bool,
    dir: bool,
    /// An external path that existed when the action looked.
    seen: bool,
    /// Only the absence of this path is a usable fact.
    absent_only: bool,
}

/// Lookups outside the root in a capture that records them.
struct ParentLookups<'a> {
    capture: ParentCapture<'a>,
    /// Eligible lookups that an exemption drops.
    held: BTreeMap<String, ObservedFlags>,
    /// Observations that are dropped without a fact of their own.
    unrecorded: BTreeSet<String>,
}

impl<'a> ParentLookups<'a> {
    fn new(capture: ParentCapture<'a>) -> Self {
        Self {
            capture,
            held: BTreeMap::new(),
            unrecorded: BTreeSet::new(),
        }
    }
}

/// Parameters of a capture that records [`ParentLookups`].
#[derive(Clone, Copy)]
struct ParentCapture<'a> {
    sandbox: UnitSandbox<'a>,
    /// Paths whose absence is a fact of this machine.
    certificates: &'a [&'a str],
    /// Paths whose absence is a [host fact](ReadPatchEntry::is_host_fact).
    host: &'a [&'a str],
}

impl ParentCapture<'_> {
    fn is_absent_only(&self, path: &Path) -> bool {
        self.certificates
            .iter()
            .chain(self.host)
            .any(|known| path == Path::new(known))
    }

    fn is_git_config(&self, path: &Path) -> bool {
        self.sandbox
            .git_configs
            .iter()
            .any(|known| path == Path::new(known))
            || self.sandbox.is_worktree_git_path(path)
            || self.sandbox.is_worktree_git_dir_root(path)
    }

    /// True for an absolute path that ties the capture to this machine.
    fn binds(&self, path: &str) -> bool {
        Path::new(path).is_absolute() && !self.host.contains(&path)
    }
}

#[derive(Clone)]
pub(crate) enum PathStep {
    Prefix(OsString),
    Root,
    Cur,
    Parent,
    Normal(OsString),
}

/// Collect pre-spawn `Option<FileStat>` snapshots for every ancestor directory
/// (under `root`) of each declared output relative to `workdir` (`Some(st)` when
/// an existing non-symlink directory, `None` when a missing strict subdirectory).
pub fn collect_output_parent_stats(
    root: &Path,
    workdir: &Path,
    outputs: &[RelPath],
) -> BTreeMap<String, Option<FileStat>> {
    let mut out_stats = BTreeMap::new();
    if outputs.is_empty() {
        return out_stats;
    }
    let canonical_root = canonicalize_lenient(root);
    for rel in outputs {
        let mut cur = canonicalize_lenient(&workdir.join(rel.as_str()));
        while let Some(parent) = cur.parent() {
            let parent_buf = parent.to_path_buf();
            if !path_is_inside(&parent_buf, &canonical_root) {
                break;
            }
            if let Ok(rel_parent) = parent_buf.strip_prefix(&canonical_root)
                && let Some(rel_str) = rel_to_slash_utf8(rel_parent)
                && !out_stats.contains_key(&rel_str)
            {
                match file_stat(&parent_buf) {
                    Ok(Some(st)) if st.is_dir && !st.is_symlink => {
                        out_stats.insert(rel_str, Some(st));
                    }
                    Ok(None) if rel_str != "." => {
                        out_stats.insert(rel_str, None);
                    }
                    _ => {}
                }
            }
            if parent_buf == canonical_root {
                break;
            }
            cur = parent_buf;
        }
    }
    out_stats
}

/// Normalize raw trace events against `cfg`, materialize file/dir hashes and
/// absent entries, and enforce symlink containment, racy window, and
/// [`MAX_READPATCH_ENTRIES`].
pub fn materialize_read_patch(
    outcome: TraceOutcome,
    mode: ReadPatchMode,
    cfg: &NormalizeConfig<'_>,
) -> Result<CapturedReadPatch> {
    materialize_read_patch_tracked(outcome, mode, cfg, &[])
}

/// [`materialize_read_patch`] for an action that may read `tracked`: external
/// prefixes that can change without changing the action key. Reads below them,
/// and external symlinks on the way, become entries with absolute paths.
pub fn materialize_read_patch_tracked(
    outcome: TraceOutcome,
    mode: ReadPatchMode,
    cfg: &NormalizeConfig<'_>,
    tracked: &[PathBuf],
) -> Result<CapturedReadPatch> {
    materialize(outcome, mode, cfg, tracked, None)
}

/// [`materialize_read_patch`] for a native engine unit that ran under the
/// `sandbox`. What cargo looks up in the directories above the root becomes
/// entries with absolute paths instead of `outside_root`, and so does the
/// absence of the well-known certificate directories and of the compiler
/// directories in `HOST_PATHS`.
///
/// `ceiling: eligible lookups that an exemption covers (such as ~/.cargo when
/// ~/.cargo/bin is on PATH), and links outside the root that lead into the root
/// or an exempt tree (such as a linked ~/.cargo), count only next to another
/// fact outside the root, so that a registry build script which makes only
/// those stays shareable. A host fact is no such fact, revisit: when shared
/// entries can carry facts of this machine`.
pub fn materialize_read_patch_with_parents(
    outcome: TraceOutcome,
    mode: ReadPatchMode,
    cfg: &NormalizeConfig<'_>,
    sandbox: UnitSandbox<'_>,
) -> Result<CapturedReadPatch> {
    let capture = ParentCapture {
        sandbox,
        certificates: CERTIFICATE_DIRS,
        host: HOST_PATHS,
    };
    materialize(outcome, mode, cfg, &[], Some(capture))
}

fn materialize(
    outcome: TraceOutcome,
    mode: ReadPatchMode,
    cfg: &NormalizeConfig<'_>,
    tracked: &[PathBuf],
    parents: Option<ParentCapture<'_>>,
) -> Result<CapturedReadPatch> {
    let events_and_backend = match outcome {
        TraceOutcome::Off => {
            return Ok(CapturedReadPatch {
                status: ReadPatchStatus::Off,
                backend: ReadPatchBackend::Off,
                patch: None,
                detail: String::new(),
            });
        }
        TraceOutcome::Untraced { backend, reason } => {
            return Ok(CapturedReadPatch {
                status: ReadPatchStatus::Untraced,
                backend,
                patch: None,
                detail: reason,
            });
        }
        TraceOutcome::Truncated { backend, reason } => {
            return Ok(CapturedReadPatch {
                status: ReadPatchStatus::Truncated,
                backend,
                patch: None,
                detail: reason,
            });
        }
        TraceOutcome::Aborted { reason } => {
            let backend = if cfg!(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )) {
                ReadPatchBackend::SeccompTraceV1
            } else {
                ReadPatchBackend::Unsupported
            };
            return Ok(CapturedReadPatch {
                status: ReadPatchStatus::Truncated,
                backend,
                patch: None,
                detail: reason,
            });
        }
        TraceOutcome::SetupError {
            kind,
            errno,
            reason,
        } => {
            return Err(map_setup_error(kind, errno, &reason));
        }
        TraceOutcome::Captured {
            backend, events, ..
        } => (backend, events),
    };

    if mode == ReadPatchMode::Off {
        return Ok(CapturedReadPatch {
            status: ReadPatchStatus::Off,
            backend: ReadPatchBackend::Off,
            patch: None,
            detail: String::new(),
        });
    }

    let (backend, events) = events_and_backend;
    let canonical_root = canonicalize_lenient(cfg.root);
    let lexical_root = lexical_normalize_abs(cfg.root);
    let scratch_prefixes = expand_prefixes(&[cfg.scratch_dir]);
    let home_prefixes = expand_prefixes(&[cfg.home_root]);
    let exclude_prefixes = expand_root_excludes(cfg.root, &canonical_root, cfg.exclude_under_root);
    let allowed_ro_prefixes = expand_allowed_ro(&canonical_root, cfg.allowed_external_ro);
    let tracked_prefixes = expand_allowed_ro(&canonical_root, tracked);
    let allowed_rw_prefixes = expand_prefixes(cfg.allowed_rw_dirs);
    let crate_rule = cfg.crate_reads.map(CrateRule::new);

    let mut observed_symlinks: BTreeMap<String, (String, FileStat)> = BTreeMap::new();
    let mut observed_paths: BTreeMap<String, ObservedFlags> = BTreeMap::new();
    let mut written_excluded: BTreeSet<PathBuf> = BTreeSet::new();
    let mut outside_samples: BTreeSet<String> = BTreeSet::new();
    let mut unexpected_write_samples: BTreeSet<String> = BTreeSet::new();
    let mut network_attempt_samples: BTreeSet<String> = BTreeSet::new();
    let mut nondet_probe_samples: BTreeSet<String> = BTreeSet::new();
    let mut lookups = parents.map(ParentLookups::new);
    let mut folders = Folders::default();

    let (vanished, events): (Vec<_>, Vec<_>) = events
        .into_iter()
        .partition(|event| event.kind == RawTraceKind::Vanished);
    let excluded = |kind| match kind {
        RawTraceKind::Content if cfg.record_output_reads => &[][..],
        _ => &exclude_prefixes[..],
    };
    for event in events {
        match process_raw_event(
            &event,
            &canonical_root,
            &lexical_root,
            &scratch_prefixes,
            &home_prefixes,
            excluded(event.kind),
            &exclude_prefixes,
            cfg.record_output_reads,
            &mut written_excluded,
            &allowed_ro_prefixes,
            &tracked_prefixes,
            &allowed_rw_prefixes,
            cfg.exempt_home_root,
            cfg.sense_impurities,
            cfg.sysfs,
            crate_rule.as_ref(),
            &mut observed_symlinks,
            &mut observed_paths,
            lookups.as_mut(),
            &mut folders,
        ) {
            Ok(EventEffect::None) => {}
            Ok(EventEffect::OutsideRoot(sample)) => {
                outside_samples.insert(sample);
            }
            Ok(EventEffect::UnexpectedWrite(sample)) => {
                unexpected_write_samples.insert(sample);
            }
            Ok(EventEffect::NetAttempt(sample)) => {
                network_attempt_samples.insert(sample);
            }
            Ok(EventEffect::NondetProbe(sample)) => {
                nondet_probe_samples.insert(sample);
            }
            Err(TruncateReason::NonUtf8Path) => {
                return Ok(CapturedReadPatch {
                    status: ReadPatchStatus::Truncated,
                    backend,
                    patch: None,
                    detail: "non_utf8_path".to_string(),
                });
            }
        }
    }

    // A fact about this machine makes the patch replayable where it was not
    // before, so some of what was dropped has to count next to it: lookups at
    // the names cargo uses above the root, links, and directory listings.
    // ceiling: any other lookup that an exemption covers stays unrecorded, such
    // as one at a directory above a PATH entry, revisit: when exempt trees are
    // tracked for engine units too.
    if let Some(lookups) = lookups
        && observed_paths
            .keys()
            .any(|path| lookups.capture.binds(path))
    {
        outside_samples.extend(lookups.unrecorded);
        observed_paths.extend(lookups.held);
    }

    let mut entries = Vec::with_capacity(observed_symlinks.len() + observed_paths.len());
    let mut racy = false;
    for event in vanished {
        // Resolve it like the read it belongs to; only a recorded path matters.
        racy |= event.abs_path.starts_with(SHARED_MEMORY.as_bytes());
        let mut paths = BTreeMap::new();
        let mut lookups = parents.map(ParentLookups::new);
        let resolved = process_raw_event(
            &RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: event.abs_path,
            },
            &canonical_root,
            &lexical_root,
            &scratch_prefixes,
            &home_prefixes,
            excluded(RawTraceKind::Content),
            &exclude_prefixes,
            cfg.record_output_reads,
            &mut BTreeSet::new(),
            &allowed_ro_prefixes,
            &tracked_prefixes,
            &allowed_rw_prefixes,
            cfg.exempt_home_root,
            cfg.sense_impurities,
            cfg.sysfs,
            crate_rule.as_ref(),
            &mut BTreeMap::new(),
            &mut paths,
            lookups.as_mut(),
            &mut folders,
        );
        paths.extend(lookups.into_iter().flat_map(|lookups| lookups.held));
        racy |= match resolved {
            Err(_) => true,
            Ok(EventEffect::OutsideRoot(path)) if observed_paths.contains_key(&path) => true,
            Ok(_) => paths.keys().any(|path| observed_paths.contains_key(path)),
        };
    }
    let (all_unshared, staged_parent_dirs) = match cfg.staged_snapshots {
        Some(snaps) if !snaps.is_empty() && snaps.values().all(|s| s.unshared) => {
            (true, collect_staged_parent_dirs(snaps))
        }
        _ => (false, BTreeSet::new()),
    };

    for (rel_path, (target, st)) in observed_symlinks {
        if entries.len() >= MAX_READPATCH_ENTRIES {
            return Ok(truncated_capture(backend, "entry_cap"));
        }
        if stat_is_racy(&st, cfg.t0) {
            racy = true;
        }
        entries.push(ReadPatchEntry::Symlink {
            path: rel_path,
            target,
        });
    }

    for (rel_path, flags) in observed_paths {
        if entries.len() >= MAX_READPATCH_ENTRIES {
            return Ok(truncated_capture(backend, "entry_cap"));
        }
        let full = if rel_path == "." {
            canonical_root.clone()
        } else {
            canonical_root.join(&rel_path)
        };
        // An external path the supervisor cannot inspect cannot be revalidated.
        let external = Path::new(&rel_path).is_absolute();
        let stat_opt = match file_stat(&full) {
            Ok(stat) => stat,
            Err(_) if external => {
                outside_samples.insert(rel_path);
                continue;
            }
            Err(e) => return Err(Error::from_io("readpatch.stat", e)),
        };
        if flags.absent_only && stat_opt.is_some() {
            outside_samples.insert(rel_path);
            continue;
        }
        match stat_opt {
            None => {
                // It was there for a part of the run.
                racy |= flags.seen;
                if all_unshared
                    && cfg
                        .staged_snapshots
                        .is_some_and(|snaps| snaps.contains_key(&rel_path))
                {
                    racy = true;
                }
                entries.push(ReadPatchEntry::Absent { path: rel_path });
            }
            Some(st) if st.is_symlink => {
                if external && parents.is_some_and(|p| p.is_git_config(&full)) {
                    outside_samples.insert(rel_path);
                    continue;
                }
                // Path became a symlink between traversal and materialization.
                racy = true;
                let target = std::fs::read_link(&full)
                    .map_err(|e| Error::from_io("readpatch.readlink", e))?;
                let Some(target_str) = target.to_str() else {
                    return Ok(truncated_capture(backend, "non_utf8_path"));
                };
                entries.push(ReadPatchEntry::Symlink {
                    path: rel_path,
                    target: target_str.to_string(),
                });
            }
            Some(st) if st.is_dir => {
                let staged_dir_clean = all_unshared && staged_parent_dirs.contains(&rel_path);
                if flags.dir {
                    match hash_dir_listing(&full) {
                        Ok(DirDigestResult::Digest(digest)) => {
                            racy |= !staged_dir_clean
                                && may_have_changed(&full, Some(&digest), cfg.t0, cfg.looks);
                            entries.push(ReadPatchEntry::Dir {
                                path: rel_path,
                                digest,
                            });
                        }
                        Ok(DirDigestResult::Truncated) => {
                            return Ok(truncated_capture(backend, "dir_entry_cap"));
                        }
                        Err(err) if err.code == "io.not_found" => {
                            racy = true;
                            entries.push(ReadPatchEntry::Absent { path: rel_path });
                        }
                        Err(_) if external => {
                            outside_samples.insert(rel_path);
                        }
                        Err(err) => return Err(err),
                    }
                } else if rel_path == "." {
                    // `canonical_root` itself is an existing directory precondition of both
                    // execution and verification; skip vacuous `DirExists(".")` so creating
                    // top-level dirs like `target/` does not falsely set `racy = true`.
                    // (`getdents64(".")` enters `flags.dir` above and remains strict.)
                } else {
                    match cfg.pre_output_parent_stats.get(&rel_path) {
                        Some(None) => {
                            // Self-created parent directory of a declared output (absent before
                            // spawn, never enumerated via getdents): skip recording as an input
                            // so both warm runs and post-clean CAS restores replay cleanly.
                        }
                        Some(Some(pre)) => {
                            let output_parent_clean = pre.is_dir
                                && !stat_is_racy(pre, cfg.t0)
                                && pre.dev == st.dev
                                && pre.ino == st.ino;
                            racy |= !output_parent_clean
                                && !staged_dir_clean
                                && may_have_changed(&full, None, cfg.t0, cfg.looks);
                            entries.push(ReadPatchEntry::DirExists { path: rel_path });
                        }
                        _ => {
                            racy |= !staged_dir_clean
                                && may_have_changed(&full, None, cfg.t0, cfg.looks);
                            entries.push(ReadPatchEntry::DirExists { path: rel_path });
                        }
                    }
                }
            }
            Some(_) => {
                let meta = match std::fs::symlink_metadata(&full) {
                    Ok(meta) => meta,
                    Err(e) if is_absent_io(&e) => {
                        racy = true;
                        entries.push(ReadPatchEntry::Absent { path: rel_path });
                        continue;
                    }
                    Err(e) => return Err(Error::from_io("readpatch.stat", e)),
                };
                if !meta.file_type().is_file() {
                    // FIFO, socket, or device node: never open; fail closed on replay.
                    outside_samples.insert(format!("special:{rel_path}"));
                    continue;
                }
                let hashed = match hash_regular_file_blob(&full) {
                    Err(_) if external => {
                        outside_samples.insert(rel_path);
                        continue;
                    }
                    hashed => hashed?,
                };
                match hashed {
                    Some(blob) => {
                        let snap = if all_unshared {
                            cfg.staged_snapshots.and_then(|snaps| snaps.get(&rel_path))
                        } else {
                            None
                        };
                        racy |= match snap {
                            Some(snap) => !matches!(
                                file_stat(&full),
                                Ok(Some(st)) if snap.matches_unchanged(&st, &blob)
                            ),
                            None => may_have_changed(&full, Some(&blob), cfg.t0, cfg.looks),
                        };
                        entries.push(ReadPatchEntry::File {
                            path: rel_path,
                            blob,
                        });
                    }
                    None => {
                        racy = true;
                        entries.push(ReadPatchEntry::Absent { path: rel_path });
                    }
                }
            }
        }
    }

    entries.sort();
    let bound = parents.filter(|capture| entries.iter().any(|e| capture.binds(e.path())));
    let has_git_config = parents.is_some_and(|capture| {
        entries
            .iter()
            .any(|e| capture.is_git_config(Path::new(e.path())))
    });
    let external = !tracked.is_empty() || entries.iter().any(ReadPatchEntry::is_external);
    let sandbox_roots = bound.map(|capture| capture.sandbox.roots_digest(&entries));
    let outside_root = !outside_samples.is_empty();
    let outside_root_samples: Vec<String> = outside_samples
        .into_iter()
        .take(MAX_OUTSIDE_ROOT_SAMPLES)
        .collect();
    let unexpected_writes = !unexpected_write_samples.is_empty();
    let unexpected_write_samples: Vec<String> = unexpected_write_samples
        .into_iter()
        .take(MAX_IMPURITY_SAMPLES)
        .collect();
    let network_attempts = !network_attempt_samples.is_empty();
    let network_attempt_samples: Vec<String> = network_attempt_samples
        .into_iter()
        .take(MAX_IMPURITY_SAMPLES)
        .collect();
    let nondet_probes = !nondet_probe_samples.is_empty();
    let nondet_probe_samples: Vec<String> = nondet_probe_samples
        .into_iter()
        .take(MAX_IMPURITY_SAMPLES)
        .collect();

    Ok(CapturedReadPatch {
        status: ReadPatchStatus::Verified,
        backend,
        patch: Some(ReadPatch {
            v: if has_git_config {
                READ_PATCH_GIT_CONFIG_VERSION
            } else if bound.is_some() {
                READ_PATCH_PARENTS_VERSION
            } else if external {
                READ_PATCH_TRACKED_VERSION
            } else {
                READ_PATCH_VERSION
            },
            backend: backend.label().to_string(),
            entries,
            outside_root,
            outside_root_samples,
            output_reads: cfg.record_output_reads,
            root: bound.and_then(|_| canonical_root.to_str().map(str::to_string)),
            sandbox: bound.map(|capture| capture.sandbox.label.to_string()),
            sandbox_roots,
            racy,
            unexpected_writes,
            unexpected_write_samples,
            network_attempts,
            network_attempt_samples,
            nondet_probes,
            nondet_probe_samples,
        }),
        detail: String::new(),
    })
}

#[cfg(test)]
thread_local! {
    /// How many path parts [`process_raw_event`] looked up.
    static LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Called once, right before the next input is hashed.
    static BEFORE_HASH: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

/// Folders on the way to the paths of one capture that are no links, or are
/// absent. A compiler looks for each of its tools in every `PATH` folder, and
/// each level of such a path can cost milliseconds on a mounted Windows drive.
/// It only saves the lookup: every check of the path itself runs each time.
#[derive(Default)]
struct Folders {
    plain: HashSet<PathBuf>,
}

impl Folders {
    fn remember(&mut self, path: &Path, on_the_way: bool) {
        if on_the_way {
            self.plain.insert(path.to_path_buf());
        }
    }
}

enum TruncateReason {
    NonUtf8Path,
}

enum EventEffect {
    None,
    OutsideRoot(String),
    UnexpectedWrite(String),
    NetAttempt(String),
    NondetProbe(String),
}

fn resolve_symlinks_only(
    raw_path: &Path,
    allow_private_pty: bool,
) -> std::result::Result<std::result::Result<PathBuf, String>, TruncateReason> {
    let mut queue: VecDeque<PathStep> = raw_path.components().map(step_from_component).collect();
    let mut cur = PathBuf::new();
    let mut depth = 0usize;

    while let Some(step) = queue.pop_front() {
        match step {
            PathStep::Prefix(prefix) => cur.push(prefix),
            PathStep::Root => cur.push(std::path::MAIN_SEPARATOR.to_string()),
            PathStep::Cur => {}
            PathStep::Parent => {
                cur.pop();
            }
            PathStep::Normal(name) => {
                cur.push(&name);
                if is_kernel_pseudo_fs(&cur)
                    && !(cur == Path::new("/dev") && !queue.is_empty())
                    && cur != Path::new("/dev/null")
                    && !(allow_private_pty && is_private_pty_dev(&cur))
                {
                    return Ok(Err(raw_path.to_string_lossy().into_owned()));
                }
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        depth += 1;
                        if depth > MAX_SYMLINK_DEPTH {
                            return Ok(Err(format!("symlink_loop:{}", cur.display())));
                        }
                        let target = match std::fs::read_link(&cur) {
                            Ok(t) => t,
                            Err(_) => return Ok(Err(format!("readlink_err:{}", cur.display()))),
                        };
                        if target.is_absolute() {
                            cur = PathBuf::new();
                        } else {
                            cur.pop();
                        }
                        for comp in target.components().rev() {
                            queue.push_front(step_from_component(comp));
                        }
                    }
                    Ok(_) => {}
                    Err(err) if is_absent_io(&err) => {}
                    Err(_) => return Ok(Err(format!("stat_err:{}", cur.display()))),
                }
            }
        }
    }

    Ok(Ok(cur))
}

#[allow(clippy::too_many_arguments)]
fn process_raw_event(
    event: &RawTraceEvent,
    canonical_root: &Path,
    lexical_root: &Path,
    scratch_prefixes: &[PathBuf],
    home_prefixes: &[PathBuf],
    exclude_prefixes: &[PathBuf],
    all_exclude_prefixes: &[PathBuf],
    record_output_reads: bool,
    written_excluded: &mut BTreeSet<PathBuf>,
    allowed_ro_prefixes: &[PathBuf],
    tracked_prefixes: &[PathBuf],
    allowed_rw_prefixes: &[PathBuf],
    exempt_home_root: bool,
    sense_impurities: bool,
    sysfs: SysfsReads,
    crate_rule: Option<&CrateRule<'_>>,
    observed_symlinks: &mut BTreeMap<String, (String, FileStat)>,
    observed_paths: &mut BTreeMap<String, ObservedFlags>,
    mut lookups: Option<&mut ParentLookups<'_>>,
    folders: &mut Folders,
) -> std::result::Result<EventEffect, TruncateReason> {
    if event.abs_path.is_empty() {
        return Ok(EventEffect::None);
    }

    match event.kind {
        RawTraceKind::NetAttempt => {
            if !sense_impurities {
                return Ok(EventEffect::None);
            }
            if let Some(raw_sock) = event.abs_path.strip_prefix(b"unix-path:") {
                let raw_path = xqua_os::simplify_windows_verbatim(
                    bytes_to_path(raw_sock).ok_or(TruncateReason::NonUtf8Path)?,
                );
                if !raw_path.is_absolute() {
                    return Ok(EventEffect::NetAttempt(format!(
                        "unix:{}",
                        raw_path.display()
                    )));
                }
                let resolved = match resolve_symlinks_only(&raw_path, false)? {
                    Ok(p) => p,
                    Err(err_sample) => return Ok(EventEffect::NetAttempt(err_sample)),
                };
                if matches_any_prefix(&resolved, allowed_rw_prefixes) {
                    return Ok(EventEffect::None);
                }
                return Ok(EventEffect::NetAttempt(format!(
                    "unix:{}",
                    resolved.display()
                )));
            }
            let label = std::str::from_utf8(&event.abs_path)
                .map_err(|_| TruncateReason::NonUtf8Path)?
                .to_string();
            return Ok(EventEffect::NetAttempt(label));
        }
        RawTraceKind::NondetProbe => {
            if !sense_impurities {
                return Ok(EventEffect::None);
            }
            let label = std::str::from_utf8(&event.abs_path)
                .map_err(|_| TruncateReason::NonUtf8Path)?
                .to_string();
            return Ok(EventEffect::NondetProbe(label));
        }
        RawTraceKind::WriteMutation => {
            if !sense_impurities {
                return Ok(EventEffect::None);
            }
            let raw_path = xqua_os::simplify_windows_verbatim(
                bytes_to_path(&event.abs_path).ok_or(TruncateReason::NonUtf8Path)?,
            );
            if !raw_path.is_absolute() {
                return Ok(EventEffect::UnexpectedWrite(
                    raw_path.to_string_lossy().into_owned(),
                ));
            }
            let resolved = match resolve_symlinks_only(&raw_path, true)? {
                Ok(p) => p,
                Err(err_sample) => return Ok(EventEffect::UnexpectedWrite(err_sample)),
            };
            if resolved == Path::new("/dev/null")
                || is_private_pty_dev(&resolved)
                || matches_any_prefix(&resolved, allowed_rw_prefixes)
            {
                return Ok(EventEffect::None);
            }
            return Ok(EventEffect::UnexpectedWrite(
                resolved.to_string_lossy().into_owned(),
            ));
        }
        RawTraceKind::Opaque => {
            return Ok(EventEffect::OutsideRoot(format!(
                "unseen:{}",
                String::from_utf8_lossy(&event.abs_path)
            )));
        }
        RawTraceKind::Path
        | RawTraceKind::Content
        | RawTraceKind::Dir
        | RawTraceKind::WriteCreate
        | RawTraceKind::Vanished => {}
    }

    let raw_path = xqua_os::simplify_windows_verbatim(
        bytes_to_path(&event.abs_path).ok_or(TruncateReason::NonUtf8Path)?,
    );
    if !raw_path.is_absolute() {
        return Ok(EventEffect::None);
    }

    let is_exempt_external = |path: &Path| {
        matches_any_prefix(path, scratch_prefixes)
            || (exempt_home_root && matches_any_prefix(path, home_prefixes))
            || (matches_any_prefix(path, allowed_ro_prefixes) && !is_shared_memory_file(path))
            || is_immutable_system_tree(path)
            || is_absent_terminfo_probe(path)
            || (sense_impurities && is_private_pty_dev(path))
    };

    // `..` is popped by name below, which the kernel does not do when the
    // directory before it is missing. Such a path is no fact outside the root.
    let mut direct = !raw_path
        .components()
        .any(|comp| comp == Component::ParentDir);
    let mut worktree_path_clean = true;

    let mut queue: VecDeque<PathStep> = raw_path.components().map(step_from_component).collect();
    let mut cur = PathBuf::new();
    let mut depth = 0usize;

    while let Some(step) = queue.pop_front() {
        match step {
            PathStep::Prefix(prefix) => cur.push(prefix),
            PathStep::Root => cur.push(std::path::MAIN_SEPARATOR.to_string()),
            PathStep::Cur => {}
            PathStep::Parent => {
                if !std::fs::symlink_metadata(&cur).is_ok_and(|m| m.is_dir()) {
                    worktree_path_clean = false;
                }
                cur.pop();
            }
            PathStep::Normal(name) => {
                cur.push(&name);
                if sense_impurities && is_nondet_host_probe(&cur) {
                    return Ok(EventEffect::NondetProbe(cur.to_string_lossy().into_owned()));
                }
                // Followed to its end, because links in there lead out of the CPU directory.
                let in_sysfs = sysfs != SysfsReads::Dropped
                    && path_is_inside(&cur, Path::new(SYSFS))
                    && !path_is_inside(&cur, canonical_root);
                if in_sysfs
                    && !path_is_inside(&cur, Path::new(SYSFS_CPUS))
                    && !is_strict_ancestor(&cur, Path::new(SYSFS_CPUS))
                {
                    if sysfs.allows(event.kind, &raw_path) {
                        return Ok(EventEffect::None);
                    }
                    return Ok(EventEffect::NondetProbe(
                        raw_path.to_string_lossy().into_owned(),
                    ));
                }
                let toward_shared_memory =
                    !queue.is_empty() && Path::new(SHARED_MEMORY).starts_with(&cur);
                if is_kernel_pseudo_fs(&cur)
                    && !in_sysfs
                    && !toward_shared_memory
                    && !path_is_inside(&cur, canonical_root)
                    && !(sense_impurities && is_nondet_probe_prefix(&cur))
                {
                    return Ok(EventEffect::None);
                }
                let on_the_way = !queue.is_empty();
                if on_the_way && folders.plain.contains(&cur) {
                    continue;
                }
                #[cfg(test)]
                LOOKUPS.set(LOOKUPS.get() + 1);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        direct = false;
                        worktree_path_clean = false;
                        if let Some(lookups) = lookups.as_deref_mut()
                            && !path_is_inside(&cur, canonical_root)
                            && (is_parent_lookup(&cur, canonical_root) || !is_exempt_external(&cur))
                        {
                            // Where it leads may be dropped, and with it the link.
                            lookups.unrecorded.insert(format!("link:{}", cur.display()));
                        }
                        if path_is_inside(&cur, canonical_root)
                            && cur != canonical_root
                            && !should_skip_inside_root(
                                &cur,
                                canonical_root,
                                scratch_prefixes,
                                home_prefixes,
                                exclude_prefixes,
                                exempt_home_root,
                            )
                        {
                            let rel = cur
                                .strip_prefix(canonical_root)
                                .expect("cur starts with canonical_root");
                            let rel_str =
                                rel_to_slash_utf8(rel).ok_or(TruncateReason::NonUtf8Path)?;
                            let target = match std::fs::read_link(&cur) {
                                Ok(t) => t,
                                Err(_) => {
                                    return Ok(EventEffect::OutsideRoot(format!(
                                        "readlink_err:{rel_str}"
                                    )));
                                }
                            };
                            let target_str = target.to_str().ok_or(TruncateReason::NonUtf8Path)?;
                            if let Ok(Some(st)) = file_stat(&cur) {
                                observed_symlinks
                                    .entry(rel_str.clone())
                                    .or_insert_with(|| (target_str.to_string(), st));
                            }
                            depth += 1;
                            if depth > MAX_SYMLINK_DEPTH {
                                return Ok(EventEffect::OutsideRoot(format!(
                                    "symlink_loop:{rel_str}"
                                )));
                            }
                            if target.is_absolute() {
                                cur = PathBuf::new();
                            } else {
                                cur.pop();
                            }
                            for comp in target.components().rev() {
                                queue.push_front(step_from_component(comp));
                            }
                        } else {
                            depth += 1;
                            if depth > MAX_SYMLINK_DEPTH {
                                return Ok(EventEffect::OutsideRoot(format!(
                                    "symlink_loop:{}",
                                    cur.display()
                                )));
                            }
                            let target = match std::fs::read_link(&cur) {
                                Ok(t) => t,
                                Err(_) => {
                                    return Ok(EventEffect::OutsideRoot(format!(
                                        "readlink_err:{}",
                                        cur.display()
                                    )));
                                }
                            };
                            // Retargeting `~/tools/current` changes what a
                            // tracked root holds, so the link is a fact too.
                            if !tracked_prefixes.is_empty()
                                && !path_is_inside(&cur, canonical_root)
                                && !is_exempt_external(&cur)
                            {
                                let (Some(path), Some(link)) = (cur.to_str(), target.to_str())
                                else {
                                    return Ok(EventEffect::OutsideRoot(
                                        cur.to_string_lossy().into_owned(),
                                    ));
                                };
                                if let Ok(Some(st)) = file_stat(&cur) {
                                    observed_symlinks
                                        .entry(path.to_string())
                                        .or_insert_with(|| (link.to_string(), st));
                                }
                            }
                            if target.is_absolute() {
                                cur = PathBuf::new();
                            } else {
                                cur.pop();
                            }
                            for comp in target.components().rev() {
                                queue.push_front(step_from_component(comp));
                            }
                        }
                    }
                    Ok(_) => folders.remember(&cur, on_the_way),
                    Err(err) if is_absent_io(&err) => folders.remember(&cur, on_the_way),
                    Err(_) => {
                        if path_is_inside(&cur, canonical_root) {
                            return Ok(EventEffect::OutsideRoot(format!(
                                "stat_err:{}",
                                cur.display()
                            )));
                        }
                    }
                }
            }
        }
    }

    if path_is_inside(&cur, canonical_root) {
        if record_output_reads
            && matches!(
                event.kind,
                RawTraceKind::WriteCreate | RawTraceKind::WriteMutation
            )
            && matches_any_prefix(&cur, all_exclude_prefixes)
        {
            written_excluded.insert(cur.clone());
        }
        if record_output_reads
            && event.kind == RawTraceKind::Content
            && matches_any_prefix(&cur, all_exclude_prefixes)
            && written_excluded.contains(&cur)
        {
            return Ok(EventEffect::None);
        }
        if should_skip_inside_root(
            &cur,
            canonical_root,
            scratch_prefixes,
            home_prefixes,
            exclude_prefixes,
            exempt_home_root,
        ) {
            return Ok(EventEffect::None);
        }
        if event.kind == RawTraceKind::WriteCreate {
            let parent = cur.parent().unwrap_or(&cur);
            if path_is_inside(parent, canonical_root)
                && !should_skip_inside_root(
                    parent,
                    canonical_root,
                    scratch_prefixes,
                    home_prefixes,
                    exclude_prefixes,
                    exempt_home_root,
                )
            {
                let parent_rel = parent
                    .strip_prefix(canonical_root)
                    .expect("parent starts with canonical_root");
                let parent_rel_str =
                    rel_to_slash_utf8(parent_rel).ok_or(TruncateReason::NonUtf8Path)?;
                if !observed_symlinks.contains_key(&parent_rel_str) {
                    observed_paths.entry(parent_rel_str).or_default().path = true;
                }
            }
            return Ok(EventEffect::None);
        }
        let rel = cur
            .strip_prefix(canonical_root)
            .expect("cur starts with canonical_root");
        let rel_str = rel_to_slash_utf8(rel).ok_or(TruncateReason::NonUtf8Path)?;
        if observed_symlinks.contains_key(&rel_str) {
            return Ok(EventEffect::None);
        }
        let entry = observed_paths.entry(rel_str).or_default();
        match event.kind {
            RawTraceKind::Path | RawTraceKind::Content | RawTraceKind::WriteCreate => {
                entry.path = true;
            }
            RawTraceKind::Dir => entry.dir = true,
            RawTraceKind::WriteMutation
            | RawTraceKind::NetAttempt
            | RawTraceKind::NondetProbe
            | RawTraceKind::Vanished
            | RawTraceKind::Opaque => {}
        }
        return Ok(EventEffect::None);
    }

    if sense_impurities && is_nondet_host_probe(&cur) {
        return Ok(EventEffect::NondetProbe(cur.to_string_lossy().into_owned()));
    }
    if sysfs != SysfsReads::Dropped
        && is_strict_ancestor(&cur, Path::new(SYSFS_CPUS))
        && cur != Path::new("/")
    {
        return Ok(EventEffect::NondetProbe(cur.to_string_lossy().into_owned()));
    }

    if let Some(rule) = crate_rule
        && !matches_any_prefix(&cur, scratch_prefixes)
        && !matches_any_prefix(&cur, exclude_prefixes)
    {
        match rule.verdict(
            &cur,
            event.kind,
            home_prefixes,
            allowed_ro_prefixes,
            scratch_prefixes,
        ) {
            CrateVerdict::Allowed => return Ok(EventEffect::None),
            CrateVerdict::Outside => {
                return Ok(EventEffect::OutsideRoot(cur.to_string_lossy().into_owned()));
            }
            CrateVerdict::Other => {}
        }
    }

    // ceiling: listing an ancestor of the root, scratch, home, or an exempt or
    // tracked prefix is not recorded, revisit: when path resolution (stat) and
    // enumeration (getdents) of ancestors are told apart here.
    let is_exempt_ancestor = |path: &Path| {
        is_strict_ancestor(path, canonical_root)
            || is_strict_ancestor(path, lexical_root)
            || is_strict_ancestor_of_any(path, scratch_prefixes)
            || (exempt_home_root && is_strict_ancestor_of_any(path, home_prefixes))
            || is_strict_ancestor_of_any(path, allowed_ro_prefixes)
            || is_strict_ancestor_of_any(path, tracked_prefixes)
    };

    if let Some(lookups) = lookups.as_deref_mut()
        && matches!(
            event.kind,
            RawTraceKind::Path | RawTraceKind::Content | RawTraceKind::Dir
        )
    {
        if lookups.capture.sandbox.is_worktree_git_path(&cur) {
            let sample = cur.to_string_lossy().into_owned();
            if worktree_path_clean
                && no_symlink_path(&cur)
                && let Some(path) = cur.to_str()
            {
                let flags = observed_paths.entry(path.to_string()).or_default();
                if event.kind == RawTraceKind::Dir {
                    flags.dir = true;
                } else {
                    flags.path = true;
                    flags.seen |= event.kind == RawTraceKind::Path;
                }
                return Ok(EventEffect::None);
            }
            return Ok(EventEffect::OutsideRoot(sample));
        }
        if lookups.capture.sandbox.is_worktree_git_dir_root(&cur)
            && event.kind == RawTraceKind::Path
        {
            let sample = cur.to_string_lossy().into_owned();
            if worktree_path_clean
                && no_symlink_path(&cur)
                && let Some(path) = cur.to_str()
            {
                let flags = observed_paths.entry(path.to_string()).or_default();
                flags.path = true;
                flags.seen = true;
                return Ok(EventEffect::None);
            }
            return Ok(EventEffect::OutsideRoot(sample));
        }
    }

    if let Some(lookups) = lookups.as_deref_mut()
        && matches!(event.kind, RawTraceKind::Path | RawTraceKind::Content)
    {
        if lookups
            .capture
            .sandbox
            .git_configs
            .iter()
            .any(|known| cur == Path::new(known))
        {
            let sample = cur.to_string_lossy().into_owned();
            if direct
                && no_symlink_path(&cur)
                && let Some(path) = cur.to_str()
            {
                let flags = observed_paths.entry(path.to_string()).or_default();
                flags.path = true;
                flags.seen |= event.kind == RawTraceKind::Path;
                return Ok(EventEffect::None);
            }
            return Ok(EventEffect::OutsideRoot(sample));
        }
        let absent_only = lookups.capture.is_absent_only(&cur);
        if absent_only || is_parent_lookup(&cur, canonical_root) {
            let sample = cur.to_string_lossy().into_owned();
            let dropped = is_exempt_external(&cur) || is_exempt_ancestor(&cur);
            let eligible = direct && (!absent_only || event.kind == RawTraceKind::Content);
            let (true, Some(path)) = (eligible, cur.to_str()) else {
                if dropped {
                    lookups.unrecorded.insert(sample);
                    return Ok(EventEffect::None);
                }
                return Ok(EventEffect::OutsideRoot(sample));
            };
            let facts = if dropped {
                &mut lookups.held
            } else {
                observed_paths
            };
            let flags = facts.entry(path.to_string()).or_default();
            flags.path = true;
            flags.seen |= event.kind == RawTraceKind::Path;
            flags.absent_only |= absent_only;
            // An old config can arrive by a rename of the directory, which
            // changes the times of the directory only.
            if !absent_only
                && let Some(dir) = cur.parent().filter(|dir| dir.ends_with(".cargo"))
                && let Some(dir) = dir.to_str()
            {
                facts.entry(dir.to_string()).or_default().path = true;
            }
            return Ok(EventEffect::None);
        }
    }

    // Outside canonical_root. Mutable /tmp and /var/tmp outside scratch_dir
    // remain untracked external reads and trigger outside_root = true.
    if is_exempt_external(&cur) {
        return Ok(EventEffect::None);
    }
    // Checked before the ancestor exemption: listing a tracked directory that
    // holds an exempt file (the tool itself) is still an observed read.
    if matches_any_prefix(&cur, tracked_prefixes) {
        if event.kind == RawTraceKind::WriteCreate {
            return Ok(EventEffect::None);
        }
        let Some(path) = cur.to_str() else {
            return Ok(EventEffect::OutsideRoot(cur.to_string_lossy().into_owned()));
        };
        let entry = observed_paths.entry(path.to_string()).or_default();
        if event.kind == RawTraceKind::Dir {
            entry.dir = true;
        } else {
            entry.path = true;
        }
        return Ok(EventEffect::None);
    }
    if is_exempt_ancestor(&cur) {
        if let Some(lookups) = lookups
            && event.kind == RawTraceKind::Dir
        {
            lookups.unrecorded.insert(format!("list:{}", cur.display()));
        }
        return Ok(EventEffect::None);
    }

    // Semaphores and buffers the action made and removed are its own.
    if is_shared_memory_file(&cur)
        && matches!(std::fs::symlink_metadata(&cur), Err(ref e) if is_absent_io(e))
    {
        return Ok(EventEffect::None);
    }

    Ok(EventEffect::OutsideRoot(cur.to_string_lossy().into_owned()))
}

/// True for a path where cargo looks for a workspace or its configuration in a
/// directory above `canonical_root`.
fn is_parent_lookup(path: &Path, canonical_root: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    let above_root =
        |dir: Option<&Path>| dir.is_some_and(|d| is_strict_ancestor(d, canonical_root));
    let parent = path.parent();
    if name == "Cargo.toml" || name == ".cargo" {
        return above_root(parent);
    }
    (name == "config" || name == "config.toml")
        && parent.is_some_and(|dir| dir.ends_with(".cargo"))
        && above_root(parent.and_then(Path::parent))
}

fn should_skip_inside_root(
    resolved: &Path,
    canonical_root: &Path,
    scratch_prefixes: &[PathBuf],
    home_prefixes: &[PathBuf],
    exclude_prefixes: &[PathBuf],
    exempt_home_root: bool,
) -> bool {
    if !matches_any_prefix(canonical_root, scratch_prefixes)
        && matches_any_prefix(resolved, scratch_prefixes)
    {
        return true;
    }
    if exempt_home_root
        && !matches_any_prefix(canonical_root, home_prefixes)
        && matches_any_prefix(resolved, home_prefixes)
    {
        return true;
    }
    matches_any_prefix(resolved, exclude_prefixes)
}

/// Compute deterministic single-level sorted `(name, kind_tag)` BLAKE3 digest
/// under [`READPATCH_DIR_DOMAIN`] using `std::fs::read_dir` (never `read_dir_counted`).
pub fn hash_dir_listing(dir: &Path) -> Result<DirDigestResult> {
    #[cfg(test)]
    BEFORE_HASH.take().into_iter().for_each(|change| change());
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if is_absent_io(&e) => return Err(Error::from_io("io.not_found", e)),
        Err(e) => return Err(Error::from_io("readpatch.read_dir", e)),
    };
    let mut items: Vec<(Vec<u8>, u8)> = Vec::new();
    for entry in entries {
        if items.len() >= MAX_DIR_ENTRIES_HASH {
            return Ok(DirDigestResult::Truncated);
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) if is_absent_io(&e) => continue,
            Err(e) => return Err(Error::from_io("readpatch.read_dir", e)),
        };
        let ft = match entry.file_type() {
            Ok(ft) => ft,
            Err(e) if is_absent_io(&e) => continue,
            Err(e) => return Err(Error::from_io("readpatch.read_dir", e)),
        };
        let kind_byte = if ft.is_file() {
            b'f'
        } else if ft.is_dir() {
            b'd'
        } else if ft.is_symlink() {
            b'l'
        } else {
            b'o'
        };
        let name_bytes = os_str_bytes(&entry.file_name()).to_vec();
        items.push((name_bytes, kind_byte));
    }
    items.sort();
    let mut hasher = blake3::Hasher::new();
    hasher.update(READPATCH_DIR_DOMAIN.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(&(items.len() as u32).to_le_bytes());
    for (name, kind) in &items {
        hasher.update(&(name.len() as u32).to_le_bytes());
        hasher.update(name);
        hasher.update(&[*kind]);
    }
    Ok(DirDigestResult::Digest(hex_encode(
        hasher.finalize().as_bytes(),
    )))
}

/// Optional warm file content hasher (for example backed by `xquad`'s
/// watch-invalidated `WarmHashCache`) used on local statcache misses in dev
/// mode without adding an `xqua-daemon` dependency to `xqua-build`.
pub trait WarmFileHasher: Send + Sync {
    /// Return the `xqua/blob/v1` hex digest for `path` under `workdir`, or
    /// `Ok(None)` when `path` is absent or not a regular file.
    fn hash_file(&self, workdir: &Path, path: &Path) -> Result<Option<String>>;

    /// Batch-hash `paths` under `workdir`, preserving input order.
    fn hash_files(&self, workdir: &Path, paths: &[PathBuf]) -> Result<Vec<Option<String>>> {
        let mut out = Vec::with_capacity(paths.len());
        for path in paths {
            out.push(self.hash_file(workdir, path)?);
        }
        Ok(out)
    }
}

/// Stream-hash a regular file under `xqua/blob/v1` without ever opening a
/// FIFO, socket, device node, directory, or symlink.
pub fn hash_regular_file_blob(path: &Path) -> Result<Option<String>> {
    #[cfg(test)]
    BEFORE_HASH.take().into_iter().for_each(|change| change());
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if is_absent_io(&e) => return Ok(None),
        Err(e) => return Err(Error::from_io("readpatch.stat", e)),
    };
    if !meta.file_type().is_file() {
        return Ok(None);
    }
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(e) if is_absent_io(&e) => return Ok(None),
        Err(e) => return Err(Error::from_io("readpatch.open", e)),
    };
    let hash =
        hash_stream(DOMAIN_BLOB, &mut file).map_err(|e| Error::from_io("readpatch.read", e))?;
    Ok(Some(hex_encode(&hash)))
}

/// Verify a stored [`ReadPatch`] against current filesystem state under `root`.
/// `hash_file` and `hash_dir` allow `xqua-build` to hash directly and
/// `xqua-engine` to route through `StatCache` with zero extra fsyncs.
///
/// A patch that [is bound to its root](ReadPatch::is_root_bound) is always
/// stale here, because this caller names no sandbox. See
/// [`verify_read_patch_sandboxed`].
pub fn verify_read_patch<FFile, FDir>(
    root: &Path,
    patch: &ReadPatch,
    hash_file: &mut FFile,
    hash_dir: &mut FDir,
) -> Result<ReadPatchVerification>
where
    FFile: FnMut(&Path) -> Result<Option<String>>,
    FDir: FnMut(&Path) -> Result<Option<String>>,
{
    verify(root, patch, None, hash_file, hash_dir)
}

/// [`verify_read_patch`] for a unit that would run under `sandbox`.
pub fn verify_read_patch_sandboxed<FFile, FDir>(
    root: &Path,
    patch: &ReadPatch,
    sandbox: UnitSandbox<'_>,
    hash_file: &mut FFile,
    hash_dir: &mut FDir,
) -> Result<ReadPatchVerification>
where
    FFile: FnMut(&Path) -> Result<Option<String>>,
    FDir: FnMut(&Path) -> Result<Option<String>>,
{
    verify(root, patch, Some(sandbox), hash_file, hash_dir)
}

fn verify<FFile, FDir>(
    root: &Path,
    patch: &ReadPatch,
    sandbox: Option<UnitSandbox<'_>>,
    hash_file: &mut FFile,
    hash_dir: &mut FDir,
) -> Result<ReadPatchVerification>
where
    FFile: FnMut(&Path) -> Result<Option<String>>,
    FDir: FnMut(&Path) -> Result<Option<String>>,
{
    if !(READ_PATCH_VERSION..=READ_PATCH_GIT_CONFIG_VERSION).contains(&patch.v) {
        return Ok(ReadPatchVerification::Stale {
            reason: "version_mismatch".to_string(),
            path: None,
        });
    }
    if patch.outside_root {
        return Ok(ReadPatchVerification::Stale {
            reason: "outside_root".to_string(),
            path: None,
        });
    }
    if patch.racy {
        return Ok(ReadPatchVerification::Stale {
            reason: "racy_capture".to_string(),
            path: None,
        });
    }
    if patch.unexpected_writes {
        return Ok(ReadPatchVerification::Stale {
            reason: "unexpected_writes".to_string(),
            path: patch.unexpected_write_samples.first().cloned(),
        });
    }
    if patch.network_attempts {
        return Ok(ReadPatchVerification::Stale {
            reason: "network_attempts".to_string(),
            path: patch.network_attempt_samples.first().cloned(),
        });
    }
    if patch.nondet_probes {
        return Ok(ReadPatchVerification::Stale {
            reason: "nondet_probes".to_string(),
            path: patch.nondet_probe_samples.first().cloned(),
        });
    }
    let canonical_root = canonicalize_lenient(root);
    if patch.is_root_bound() {
        let reason = if patch.root.is_none() || patch.root.as_deref() != canonical_root.to_str() {
            Some("root_moved")
        } else if !sandbox.is_some_and(|sandbox| {
            patch.sandbox.as_deref() == Some(sandbox.label)
                && patch.sandbox_roots == Some(sandbox.roots_digest(&patch.entries))
        }) {
            Some("sandbox_changed")
        } else {
            None
        };
        if let Some(reason) = reason {
            return Ok(ReadPatchVerification::Stale {
                reason: reason.to_string(),
                path: None,
            });
        }
    }

    for entry in &patch.entries {
        let external = patch.v >= READ_PATCH_TRACKED_VERSION && entry.is_external();
        let (candidate, bound) = if external {
            let path = PathBuf::from(entry.path());
            let top = path.ancestors().last().unwrap_or(&path).to_path_buf();
            (path, top)
        } else {
            let rel = entry.path();
            // Outside Windows, a backslash is a character of a name, not a separator.
            let checked = match cfg!(windows) {
                true => RelPath::parse(rel),
                false => RelPath::parse(rel.replace('\\', "_")),
            };
            checked.map_err(|e| {
                Error::invariant(
                    "readpatch.corrupt",
                    format!(
                        "invalid readpatch entry path {:?}: {}",
                        entry.path(),
                        e.message
                    ),
                )
            })?;
            let candidate = if rel == "." {
                root.to_path_buf()
            } else {
                root.join(rel)
            };
            (candidate, canonical_root.clone())
        };
        // An external path that can no longer be inspected is a changed input.
        if external && file_stat(&candidate).is_err() {
            return Ok(ReadPatchVerification::Stale {
                reason: "external_unreadable".to_string(),
                path: Some(entry.path().to_string()),
            });
        }
        if external
            && patch.v >= READ_PATCH_GIT_CONFIG_VERSION
            && !entry.is_host_fact()
            && !CERTIFICATE_DIRS.contains(&entry.path())
            && !is_parent_lookup(&candidate, &canonical_root)
            && (!sandbox.is_some_and(|s| {
                s.git_configs.iter().any(|g| g == entry.path())
                    || s.is_worktree_git_path(&candidate)
                    || (matches!(entry, ReadPatchEntry::DirExists { .. })
                        && s.is_worktree_git_dir_root(&candidate))
            }) || !no_symlink_path(&candidate))
        {
            return Ok(ReadPatchVerification::Stale {
                reason: "git_config_changed".to_string(),
                path: Some(entry.path().to_string()),
            });
        }
        match entry {
            ReadPatchEntry::File { path, blob } => {
                let Some(resolved) = resolve_contained(&candidate, &bound, true) else {
                    return Ok(ReadPatchVerification::Stale {
                        reason: "file_changed".to_string(),
                        path: Some(path.clone()),
                    });
                };
                match hash_file(&resolved).or_else(|e| if external { Ok(None) } else { Err(e) })? {
                    Some(cur) if cur == *blob => {}
                    _ => {
                        return Ok(ReadPatchVerification::Stale {
                            reason: "file_changed".to_string(),
                            path: Some(path.clone()),
                        });
                    }
                }
            }
            ReadPatchEntry::Absent { path } => {
                let st = file_stat(&candidate).map_err(|e| Error::from_io("readpatch.stat", e))?;
                if st.is_some() {
                    return Ok(ReadPatchVerification::Stale {
                        reason: "absent_created".to_string(),
                        path: Some(path.clone()),
                    });
                }
            }
            ReadPatchEntry::Dir { path, digest } => {
                let Some(resolved) = resolve_contained(&candidate, &bound, false) else {
                    return Ok(ReadPatchVerification::Stale {
                        reason: "dir_changed".to_string(),
                        path: Some(path.clone()),
                    });
                };
                match hash_dir(&resolved).or_else(|e| if external { Ok(None) } else { Err(e) })? {
                    Some(cur) if cur == *digest => {}
                    _ => {
                        return Ok(ReadPatchVerification::Stale {
                            reason: "dir_changed".to_string(),
                            path: Some(path.clone()),
                        });
                    }
                }
            }
            ReadPatchEntry::DirExists { path } => {
                if resolve_contained(&candidate, &bound, false).is_none() {
                    return Ok(ReadPatchVerification::Stale {
                        reason: "dir_missing".to_string(),
                        path: Some(path.clone()),
                    });
                }
            }
            ReadPatchEntry::Symlink { path, target } => {
                let st = file_stat(&candidate).map_err(|e| Error::from_io("readpatch.stat", e))?;
                let Some(st) = st else {
                    return Ok(ReadPatchVerification::Stale {
                        reason: "symlink_changed".to_string(),
                        path: Some(path.clone()),
                    });
                };
                if !st.is_symlink {
                    return Ok(ReadPatchVerification::Stale {
                        reason: "symlink_changed".to_string(),
                        path: Some(path.clone()),
                    });
                }
                let actual = match std::fs::read_link(&candidate) {
                    Ok(actual) => actual,
                    Err(_) => {
                        return Ok(ReadPatchVerification::Stale {
                            reason: "symlink_changed".to_string(),
                            path: Some(path.clone()),
                        });
                    }
                };
                if actual.to_str() != Some(target.as_str()) {
                    return Ok(ReadPatchVerification::Stale {
                        reason: "symlink_changed".to_string(),
                        path: Some(path.clone()),
                    });
                }
            }
        }
    }

    Ok(ReadPatchVerification::Fresh)
}

/// Capture a deterministic `ReadPatch` manifest covering every readable file,
/// directory listing, and symlink reachable under `ro_paths` inside `root`.
///
/// Always emits [`ReadPatchStatus::Confined`] and
/// [`ReadPatchBackend::ConfinedSeatbeltV1`] on success (never `Verified` or
/// `"seccomp-trace-v1"`). Skips `.git` and `exclude_under_root`, rejects
/// symlink escapes and special files via `outside_root`, and caps captured
/// entries at [`MAX_CONFINED_INPUT_ENTRIES`].
pub fn capture_confined_manifest(
    root: &Path,
    ro_paths: &[PathBuf],
    exclude_under_root: &[PathBuf],
    t0: CaptureClock,
) -> Result<CapturedReadPatch> {
    capture_confined_manifest_with(root, ro_paths, exclude_under_root, t0, |path| {
        hash_regular_file_blob(path)
    })
}

/// As [`capture_confined_manifest`], routing regular-file hashing through
/// `hash_file` (for example `StatCache` backed by `WarmHashCache`) while
/// preserving `t0` compile-window raciness checks.
pub fn capture_confined_manifest_with<FFile>(
    root: &Path,
    ro_paths: &[PathBuf],
    exclude_under_root: &[PathBuf],
    t0: CaptureClock,
    mut hash_file: FFile,
) -> Result<CapturedReadPatch>
where
    FFile: FnMut(&Path) -> Result<Option<String>>,
{
    let backend = ReadPatchBackend::ConfinedSeatbeltV1;
    let canonical_root = canonicalize_lenient(root);
    let lexical_root = lexical_normalize_abs(root);
    let exclude_prefixes = expand_root_excludes(root, &canonical_root, exclude_under_root);

    let mut entries: BTreeSet<ReadPatchEntry> = BTreeSet::new();
    let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut outside_samples: BTreeSet<String> = BTreeSet::new();
    let mut racy = false;
    let mut queue: VecDeque<PathBuf> = VecDeque::new();

    for raw_p in ro_paths {
        let lex_abs = if raw_p.is_absolute() {
            lexical_normalize_abs(raw_p)
        } else {
            lexical_normalize_abs(&canonical_root.join(raw_p))
        };
        let candidate = if path_is_inside(&lex_abs, &canonical_root) {
            lex_abs
        } else if let Ok(rel) = lex_abs.strip_prefix(&lexical_root) {
            canonical_root.join(rel)
        } else {
            outside_samples.insert(lex_abs.to_string_lossy().into_owned());
            continue;
        };
        if let Ok(rel) = candidate.strip_prefix(&canonical_root)
            && has_git_component(rel)
        {
            continue;
        }
        if matches_any_prefix(&candidate, &exclude_prefixes) {
            continue;
        }
        queue.push_back(candidate);
    }

    while let Some(candidate) = queue.pop_front() {
        if entries.len() >= MAX_CONFINED_INPUT_ENTRIES {
            return Ok(truncated_capture(backend, "entry_cap"));
        }
        let Ok(rel) = candidate.strip_prefix(&canonical_root) else {
            outside_samples.insert(candidate.to_string_lossy().into_owned());
            continue;
        };
        if has_git_component(rel) || matches_any_prefix(&candidate, &exclude_prefixes) {
            continue;
        }
        let Some(rel_str) = rel_to_slash_utf8(rel) else {
            return Ok(truncated_capture(backend, "non_utf8_path"));
        };

        let stat_opt = file_stat(&candidate).map_err(|e| Error::from_io("readpatch.stat", e))?;
        let Some(st) = stat_opt else {
            entries.insert(ReadPatchEntry::Absent { path: rel_str });
            continue;
        };

        if st.is_symlink {
            let target = match std::fs::read_link(&candidate) {
                Ok(t) => t,
                Err(_) => {
                    outside_samples.insert(format!("readlink_err:{rel_str}"));
                    continue;
                }
            };
            let Some(target_str) = target.to_str() else {
                return Ok(truncated_capture(backend, "non_utf8_path"));
            };
            let resolved = match resolve_symlinks_only(&candidate, false) {
                Ok(Ok(p)) => p,
                Ok(Err(sample)) => {
                    outside_samples.insert(sample);
                    continue;
                }
                Err(TruncateReason::NonUtf8Path) => {
                    return Ok(truncated_capture(backend, "non_utf8_path"));
                }
            };
            if !path_is_inside(&resolved, &canonical_root) {
                outside_samples.insert(format!("symlink_escape:{rel_str}"));
                continue;
            }
            if stat_is_racy(&st, t0) {
                racy = true;
            }
            entries.insert(ReadPatchEntry::Symlink {
                path: rel_str,
                target: target_str.to_string(),
            });
            continue;
        }

        let resolved = match resolve_symlinks_only(&candidate, false) {
            Ok(Ok(p)) => p,
            Ok(Err(sample)) => {
                outside_samples.insert(sample);
                continue;
            }
            Err(TruncateReason::NonUtf8Path) => {
                return Ok(truncated_capture(backend, "non_utf8_path"));
            }
        };
        if !path_is_inside(&resolved, &canonical_root) {
            outside_samples.insert(format!("escape:{rel_str}"));
            continue;
        }

        if st.is_dir {
            if !visited_dirs.insert(candidate.clone()) {
                continue;
            }
            match hash_dir_listing(&candidate) {
                Ok(DirDigestResult::Digest(digest)) => {
                    racy |= may_have_changed(&candidate, Some(&digest), t0, None);
                    entries.insert(ReadPatchEntry::Dir {
                        path: rel_str,
                        digest,
                    });
                }
                Ok(DirDigestResult::Truncated) => {
                    return Ok(truncated_capture(backend, "dir_entry_cap"));
                }
                Err(err) if err.code == "io.not_found" => {
                    racy = true;
                    entries.insert(ReadPatchEntry::Absent { path: rel_str });
                    continue;
                }
                Err(err) => return Err(err),
            }
            let dir_iter = match std::fs::read_dir(&candidate) {
                Ok(iter) => iter,
                Err(e) if is_absent_io(&e) => {
                    racy = true;
                    continue;
                }
                Err(e) => return Err(Error::from_io("readpatch.read_dir", e)),
            };
            let mut children: Vec<PathBuf> = Vec::new();
            for item in dir_iter {
                let item = match item {
                    Ok(item) => item,
                    Err(e) if is_absent_io(&e) => continue,
                    Err(e) => return Err(Error::from_io("readpatch.read_dir", e)),
                };
                let name = item.file_name();
                if name == OsStr::new(".git") {
                    continue;
                }
                let child = candidate.join(name);
                if matches_any_prefix(&child, &exclude_prefixes) {
                    continue;
                }
                children.push(child);
            }
            children.sort();
            for child in children {
                queue.push_back(child);
            }
        } else {
            let meta = match std::fs::symlink_metadata(&candidate) {
                Ok(meta) => meta,
                Err(e) if is_absent_io(&e) => {
                    racy = true;
                    entries.insert(ReadPatchEntry::Absent { path: rel_str });
                    continue;
                }
                Err(e) => return Err(Error::from_io("readpatch.stat", e)),
            };
            if !meta.file_type().is_file() {
                outside_samples.insert(format!("special:{rel_str}"));
                continue;
            }
            match hash_file(&candidate)? {
                Some(blob) => {
                    racy |= may_have_changed(&candidate, Some(&blob), t0, None);
                    entries.insert(ReadPatchEntry::File {
                        path: rel_str,
                        blob,
                    });
                }
                None => {
                    racy = true;
                    entries.insert(ReadPatchEntry::Absent { path: rel_str });
                }
            }
        }
    }

    let outside_root = !outside_samples.is_empty();
    let outside_root_samples: Vec<String> = outside_samples
        .into_iter()
        .take(MAX_OUTSIDE_ROOT_SAMPLES)
        .collect();

    Ok(CapturedReadPatch {
        status: ReadPatchStatus::Confined,
        backend,
        patch: Some(ReadPatch {
            v: READ_PATCH_VERSION,
            backend: backend.label().to_string(),
            entries: entries.into_iter().collect(),
            outside_root,
            outside_root_samples,
            output_reads: false,
            root: None,
            sandbox: None,
            sandbox_roots: None,
            racy,
            unexpected_writes: false,
            unexpected_write_samples: Vec::new(),
            network_attempts: false,
            network_attempt_samples: Vec::new(),
            nondet_probes: false,
            nondet_probe_samples: Vec::new(),
        }),
        detail: String::new(),
    })
}

/// Check whether a stored `read_patch_status` satisfies `requested` on a host
/// with `host_backend`.
///
/// Callers must explicitly pass `allow_confined = true` to accept
/// `"confined"` records; legacy callers pass `false` so Seatbelt-confined
/// records never leak into `verified_only` or trace-only paths.
pub fn read_patch_status_allows_replay(
    stored_status: &str,
    requested: ReadPatchMode,
    host_backend: ReadPatchBackend,
    allow_confined: bool,
) -> ReplayPolicy {
    if requested == ReadPatchMode::Off {
        return ReplayPolicy::SkipPhase2;
    }
    match stored_status {
        "verified" => ReplayPolicy::VerifyBlob,
        "confined" if allow_confined => ReplayPolicy::VerifyBlob,
        "untraced" | "" => match requested {
            ReadPatchMode::Off => ReplayPolicy::SkipPhase2,
            ReadPatchMode::Auto => {
                if host_backend == ReadPatchBackend::SeccompTraceV1 {
                    ReplayPolicy::MustReexecute
                } else {
                    ReplayPolicy::SkipPhase2
                }
            }
            ReadPatchMode::Require => ReplayPolicy::MustReexecute,
        },
        _ => ReplayPolicy::MustReexecute,
    }
}

/// Whether `record` can replay for a request in `mode`. `tracer` names the
/// tracer of this host and is asked only when it matters.
///
/// The key of a tool from an untrusted toolchain leaves out the other files of
/// that toolchain, so without a verified ReadPatch such a record never replays.
pub fn record_replay_policy(
    record: &ResultRecord,
    mode: ReadPatchMode,
    tracer: impl FnOnce() -> ReadPatchBackend,
) -> ReplayPolicy {
    let status = record.read_patch_status.as_str();
    if record.tool.is_untrusted() {
        return if status == "verified" {
            ReplayPolicy::VerifyBlob
        } else {
            ReplayPolicy::MustReexecute
        };
    }
    let backend = if mode == ReadPatchMode::Auto && matches!(status, "untraced" | "") {
        tracer()
    } else {
        ReadPatchBackend::Unsupported
    };
    read_patch_status_allows_replay(status, mode, backend, false)
}

fn map_setup_error(kind: TraceSetupErrorKind, errno: i32, reason: &str) -> Error {
    match kind {
        TraceSetupErrorKind::SandboxFailed => {
            Error::operational("sandbox.setup_failed", reason.to_string())
        }
        TraceSetupErrorKind::Unsupported => Error::operational(
            "readpatch.unsupported",
            format!("{reason} (errno {errno}); pass --read-patch auto or --read-patch off"),
        ),
        TraceSetupErrorKind::SetupFailed => Error::operational(
            "readpatch.setup_failed",
            format!("{reason} (errno {errno})"),
        ),
    }
}

fn truncated_capture(backend: ReadPatchBackend, detail: &str) -> CapturedReadPatch {
    CapturedReadPatch {
        status: ReadPatchStatus::Truncated,
        backend,
        patch: None,
        detail: detail.to_string(),
    }
}

fn collect_staged_parent_dirs(snaps: &BTreeMap<String, StagedSnapshot>) -> BTreeSet<String> {
    let mut dirs = BTreeSet::new();
    for key in snaps.keys() {
        let mut cur = key.as_str();
        while let Some((parent, _)) = cur.rsplit_once('/') {
            if parent.is_empty() {
                break;
            }
            if !dirs.insert(parent.to_string()) {
                break;
            }
            cur = parent;
        }
    }
    dirs
}

fn has_git_component(rel: &Path) -> bool {
    rel.components()
        .any(|c| c == Component::Normal(OsStr::new(".git")))
}

/// Whether the file or folder at `path` may have changed while the action ran. Call
/// it after `digest`, what is recorded about it, was taken: a change between a stat
/// and the hash would get the new hash with the old times.
fn may_have_changed(
    path: &Path,
    digest: Option<&str>,
    t0: CaptureClock,
    looks: Option<&Looks>,
) -> bool {
    if let Some(still) = looks.and_then(|looks| looks.stood_still(path, digest)) {
        return !still;
    }
    match file_stat(path) {
        Ok(Some(st)) => stat_is_racy(&st, t0),
        Ok(None) | Err(_) => true,
    }
}

fn stat_is_racy(st: &FileStat, t0: CaptureClock) -> bool {
    let valid_sentinel = t0.mtime_ns > 0;
    let margin = if valid_sentinel && st.dev == t0.dev {
        MARGIN_NS
    } else {
        CROSS_DEV_MARGIN_NS
    };
    let ref_ns = if valid_sentinel {
        t0.mtime_ns
    } else {
        t0.t0_wall_ns
    };
    st.mtime_ns >= ref_ns - margin || st.ctime_ns >= ref_ns - margin
}

fn resolve_contained(
    candidate: &Path,
    canonical_root: &Path,
    expect_file: bool,
) -> Option<PathBuf> {
    let meta = std::fs::symlink_metadata(candidate).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    let resolved = xqua_os::simplify_windows_verbatim(std::fs::canonicalize(candidate).ok()?);
    if !path_is_inside(&resolved, canonical_root) {
        return None;
    }
    let resolved_meta = std::fs::symlink_metadata(&resolved).ok()?;
    let type_ok = if expect_file {
        resolved_meta.file_type().is_file()
    } else {
        resolved_meta.file_type().is_dir()
    };
    type_ok.then_some(resolved)
}

pub(crate) fn step_from_component(comp: Component<'_>) -> PathStep {
    match comp {
        Component::Prefix(p) => PathStep::Prefix(p.as_os_str().to_os_string()),
        Component::RootDir => PathStep::Root,
        Component::CurDir => PathStep::Cur,
        Component::ParentDir => PathStep::Parent,
        Component::Normal(s) => PathStep::Normal(s.to_os_string()),
    }
}

fn bytes_to_path(bytes: &[u8]) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Some(PathBuf::from(OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes).ok().map(PathBuf::from)
    }
}

fn os_str_bytes(s: &OsStr) -> &[u8] {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        s.as_bytes()
    }
    #[cfg(not(unix))]
    {
        s.as_encoded_bytes()
    }
}

fn rel_to_slash_utf8(rel: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(s) => parts.push(s.to_str()?),
            _ => return None,
        }
    }
    if parts.is_empty() {
        Some(".".to_string())
    } else {
        Some(parts.join("/"))
    }
}

fn path_is_inside(path: &Path, root: &Path) -> bool {
    path == root || path.starts_with(root)
}

fn is_strict_ancestor(candidate: &Path, descendant: &Path) -> bool {
    candidate != descendant && descendant.starts_with(candidate)
}

fn is_strict_ancestor_of_any(candidate: &Path, prefixes: &[PathBuf]) -> bool {
    prefixes
        .iter()
        .any(|prefix| is_strict_ancestor(candidate, prefix))
}

fn is_private_pty_dev(path: &Path) -> bool {
    if path == Path::new("/dev/ptmx")
        || path == Path::new("/dev/tty")
        || path == Path::new("/dev/pts")
        || path == Path::new("/dev/pts/ptmx")
    {
        return true;
    }
    path.strip_prefix("/dev/pts")
        .ok()
        .and_then(|rest| rest.to_str())
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

fn is_kernel_pseudo_fs(path: &Path) -> bool {
    KERNEL_PSEUDO_FS
        .iter()
        .any(|tree| path_is_inside(path, Path::new(tree)))
        && !is_shared_memory_file(path)
}

fn is_nondet_host_probe(path: &Path) -> bool {
    NONDET_HOST_PROBES
        .iter()
        .any(|probe| path == Path::new(probe))
}

fn is_nondet_probe_prefix(path: &Path) -> bool {
    NONDET_HOST_PROBES
        .iter()
        .any(|probe| is_strict_ancestor(path, Path::new(probe)))
}

fn is_absent_terminfo_probe(path: &Path) -> bool {
    let mut prefix = PathBuf::new();
    for comp in path.components() {
        prefix.push(comp);
        if comp == Component::Normal(OsStr::new(".terminfo")) {
            return matches!(std::fs::symlink_metadata(&prefix), Err(ref e) if is_absent_io(e));
        }
    }
    false
}

fn matches_any_prefix(path: &Path, prefixes: &[PathBuf]) -> bool {
    prefixes.iter().any(|prefix| path_is_inside(path, prefix))
}

// ceiling: system trees (`/usr`, `/etc`, `/lib*`, ...) are exempt although a
// package upgrade or an `/etc` or `/usr/local` edit changes them without
// changing the key, revisit: if a cheap system-image identity can enter the key.
/// Whether `path` is in a directory of the operating system, whose content is
/// no fact about a project.
pub fn is_immutable_system_tree(path: &Path) -> bool {
    SYSTEM_TREES
        .iter()
        .any(|tree| path_is_inside(path, Path::new(tree)))
        && !is_shared_memory_file(path)
        && !is_strict_ancestor(Path::new(USER_RUNTIME_DIRS), path)
}

fn is_shared_memory_file(path: &Path) -> bool {
    path != Path::new(SHARED_MEMORY) && path.starts_with(SHARED_MEMORY)
}

fn expand_prefixes(paths: &[&Path]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for path in paths {
        let lex = lexical_normalize_abs(path);
        let canon = canonicalize_lenient(path);
        out.push(lex);
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    out
}

fn expand_root_excludes(
    raw_root: &Path,
    canonical_root: &Path,
    excludes: &[PathBuf],
) -> Vec<PathBuf> {
    let lexical_root = lexical_normalize_abs(raw_root);
    let mut out = Vec::new();
    for excl in excludes {
        if excl.is_absolute() {
            let lex = lexical_normalize_abs(excl);
            let canon = canonicalize_lenient(excl);
            if let Ok(rel) = lex.strip_prefix(&lexical_root) {
                out.push(canonical_root.join(rel));
            }
            out.push(lex);
            if !out.contains(&canon) {
                out.push(canon);
            }
        } else {
            let joined = lexical_normalize_abs(&canonical_root.join(excl));
            out.push(joined);
        }
    }
    out
}

fn expand_allowed_ro(canonical_root: &Path, allowed: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for path in allowed {
        let resolved_in = if path.is_absolute() {
            path.to_path_buf()
        } else {
            canonical_root.join(path)
        };
        let lex = lexical_normalize_abs(&resolved_in);
        let canon = canonicalize_lenient(&resolved_in);
        out.push(lex);
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    out
}

fn lexical_normalize_abs(path: &Path) -> PathBuf {
    let path = xqua_os::simplify_windows_verbatim(path.to_path_buf());
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(std::path::MAIN_SEPARATOR.to_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => out.push(name),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(std::path::MAIN_SEPARATOR.to_string());
    }
    out
}

fn canonicalize_lenient(path: &Path) -> PathBuf {
    let normalized = lexical_normalize_abs(path);
    let mut existing = normalized.clone();
    let mut tail: Vec<OsString> = Vec::new();
    while std::fs::symlink_metadata(&existing).is_err() {
        match existing.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                if !existing.pop() {
                    break;
                }
            }
            None => break,
        }
    }
    let mut out =
        xqua_os::simplify_windows_verbatim(std::fs::canonicalize(&existing).unwrap_or(existing));
    for name in tail.iter().rev() {
        out.push(name);
    }
    out
}

pub(crate) fn is_absent_io(err: &io::Error) -> bool {
    let common = matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    );
    #[cfg(windows)]
    {
        common || matches!(err.raw_os_error(), Some(2 | 3 | 123 | 267))
    }
    #[cfg(not(windows))]
    {
        common
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[cfg(unix)]
    fn old_clock() -> CaptureClock {
        // Set t0 well in the future relative to freshly written test files only
        // when explicitly desired; for standard clean tests we compute from file stat.
        CaptureClock {
            dev: 0,
            mtime_ns: 0,
            t0_wall_ns: 0,
        }
    }

    fn clean_clock_for(path: &Path) -> CaptureClock {
        let st = file_stat(path).expect("stat").expect("exists");
        CaptureClock {
            dev: st.dev,
            mtime_ns: st.mtime_ns + 10 * MARGIN_NS,
            t0_wall_ns: st.mtime_ns + 10 * MARGIN_NS,
        }
    }

    fn cfg<'a>(
        root: &'a Path,
        scratch: &'a Path,
        home: &'a Path,
        excludes: &'a [PathBuf],
        allowed: &'a [PathBuf],
        pre_output_parent_stats: &'a BTreeMap<String, Option<FileStat>>,
        t0: CaptureClock,
    ) -> NormalizeConfig<'a> {
        NormalizeConfig {
            root,
            scratch_dir: scratch,
            home_root: home,
            exclude_under_root: excludes,
            record_output_reads: false,
            allowed_external_ro: allowed,
            allowed_rw_dirs: &[],
            exempt_home_root: true,
            sense_impurities: false,
            sysfs: SysfsReads::Dropped,
            pre_output_parent_stats,
            t0,
            staged_snapshots: None,
            looks: None,
            crate_reads: None,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sysfs_reads_count_where_asked() {
        use SysfsReads::{Dropped, Impure, ImpureExceptRustdoc};
        let dir = canonicalize_lenient(&xqua_test_support::scratch("rp-sysfs"));
        let (ws, scratch) = (dir.join("ws"), dir.join("scratch"));
        fs::create_dir_all(&ws).expect("ws");
        fs::create_dir_all(&scratch).expect("scratch");
        std::os::unix::fs::symlink("/sys/class/net", ws.join("link")).expect("link");
        std::os::unix::fs::symlink("/sys/devices/system/cpu", ws.join("cpu")).expect("link");
        let empty = BTreeMap::new();
        let t0 = clean_clock_for(&ws);
        let seen = |kind: RawTraceKind, sysfs: SysfsReads, path: &str| {
            let mut cfg = cfg(&ws, &scratch, &dir, &[], &[], &empty, t0);
            (cfg.sense_impurities, cfg.sysfs) = (true, sysfs);
            let outcome = TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind,
                    abs_path: ws.join(path).to_string_lossy().into_owned().into_bytes(),
                }],
            };
            let captured = materialize_read_patch(outcome, ReadPatchMode::Auto, &cfg);
            captured
                .expect("capture")
                .patch
                .expect("patch")
                .nondet_probe_samples
        };
        let samples = |sysfs, path: &str| seen(RawTraceKind::Content, sysfs, path);
        let linked = ws.join("link").display().to_string();
        for path in [
            "/sys",
            "/sys/devices/system",
            "/sys/fs/cgroup",
            "/sys/fs/cgroup/a.slice/memory.max",
            "/sys/fs/cgroup/cgroup.controllers",
            "/sys/fs/cgroup/../cpu.max",
            "/sys/class/cpu.max",
            "/sys/class/net/eth0/address",
            "/sys/devices/system/cpu/../node",
            linked.as_str(),
        ] {
            assert_eq!(samples(Impure, path).len(), 1, "{path}");
            assert!(samples(Dropped, path).is_empty(), "{path}");
        }
        for path in [
            "/sys/devices/system/cpu",
            "/sys/devices/system/cpu/online",
            "cpu/online",
            "/sys/fs/cgroup/cpu.max",
            "/sys/fs/cgroup/a.slice/cpu.max",
            "/sys/fs/cgroup/cpu/a/cpu.cfs_quota_us",
            "/sys/fs/cgroup/cpu/a/cpu.cfs_period_us",
        ] {
            assert!(samples(Impure, path).is_empty(), "{path}");
        }
        // The names are only looked up, never read.
        for (path, count) in [
            ("/sys/fs/cgroup/a.slice/cgroup.controllers", 0),
            ("/sys/fs/cgroup/a.slice/cgroup.procs", 0),
            ("/sys/fs/cgroup/a.slice/memory.max", 1),
            ("/sys/fs/selinux", 0),
            ("/sys/fs/selinux/enforce", 1),
        ] {
            assert_eq!(
                seen(RawTraceKind::Path, Impure, path).len(),
                count,
                "{path}"
            );
            assert_eq!(samples(Impure, path).len(), 1, "{path}");
        }
        for (path, tests, rustdoc) in [
            ("/sys/fs/cgroup/a.slice/cpu.max", 0, 0),
            ("/sys/fs/cgroup/a.slice/memory.max", 1, 1),
            ("/sys/kernel/mm/transparent_hugepage/enabled", 1, 0),
        ] {
            assert_eq!(samples(Impure, path).len(), tests, "{path}");
            assert_eq!(samples(ImpureExceptRustdoc, path).len(), rustdoc, "{path}");
        }
    }

    /// The folders remembered within a capture change nothing in it: it equals
    /// the captures of each path alone, in any order, with links in the way too.
    #[cfg(unix)]
    #[test]
    fn test_patch_equal_with_and_without_folder_memory() {
        use RawTraceKind::{Content, Dir, Path as Look};
        let world = Parents::new("rp-folders");
        let ws = &world.ws;
        fs::create_dir_all(ws.join("src/deep")).expect("deep");
        fs::create_dir_all(world.up.join("side")).expect("side");
        for file in ["src/a.rs", "src/deep/b.rs", "../side/c.rs"] {
            fs::write(ws.join(file), file).expect("file");
        }
        for (to, link) in [
            ("src", "in"),
            ("in/deep", "twice"),
            ("../side", "out"),
            ("loop", "loop"),
            ("nowhere", "dangling"),
        ] {
            std::os::unix::fs::symlink(to, ws.join(link)).expect("link");
        }
        let events: Vec<_> = [
            (Content, "src/a.rs"),
            (Content, "in/a.rs"),
            (Content, "src/deep/b.rs"),
            (Look, "in/deep/b.rs"),
            (Dir, "twice"),
            (Look, "twice/b.rs"),
            (Look, "in/../src/a.rs"),
            (Content, "out/c.rs"),
            (Look, "loop/x"),
            (Look, "dangling/x"),
            (Look, "none/x"),
            (Look, "none/y/z"),
            (Look, "src/a.rs/x"),
            (Dir, "src"),
            (Content, "../Cargo.toml"),
        ]
        .map(|(kind, path)| (kind, ws.join(path)))
        .into();
        let mut reversed = events.clone();
        reversed.reverse();

        let together = world.capture_plain(&events);
        let alone: Vec<_> = events
            .iter()
            .map(|event| world.capture_plain(std::slice::from_ref(event)))
            .collect();
        let entries: BTreeSet<_> = alone.iter().flat_map(|patch| &patch.entries).collect();
        assert!(entries.len() > 10, "{entries:?}");
        assert_eq!(together.entries.iter().collect::<BTreeSet<_>>(), entries);
        let outside: BTreeSet<_> = alone
            .iter()
            .flat_map(|patch| &patch.outside_root_samples)
            .collect();
        assert_eq!(
            together
                .outside_root_samples
                .iter()
                .collect::<BTreeSet<_>>(),
            outside
        );
        assert_eq!(together, world.capture_plain(&reversed));
        assert_eq!(world.capture(&events), world.capture(&reversed));
    }

    #[cfg(unix)]
    #[test]
    fn test_folders_are_looked_up_once_per_capture() {
        let world = Parents::new("rp-folders-once");
        let folder = world.exempt.join("bin/none");
        let lookups = |tools: usize| {
            let events: Vec<_> = (0..tools)
                .map(|n| (RawTraceKind::Path, folder.join(format!("tool{n}"))))
                .collect();
            LOOKUPS.set(0);
            world.capture_plain(&events);
            LOOKUPS.get()
        };
        assert_eq!(lookups(50) - lookups(1), 49);
    }

    #[test]
    fn test_crate_reads_rule() {
        let dir = xqua_test_support::scratch("rp-crate-reads");
        let dir = canonicalize_lenient(&dir);
        let home = dir.join("home");
        let root = home.join("build/vendor/c");
        let (own, other) = ("a".repeat(32), "b".repeat(32));
        for id in [&own, &other] {
            fs::create_dir_all(root.join(id).join("pkg")).expect("crate");
            fs::write(root.join(id).join("pkg/lib.rs"), "").expect("lib");
        }
        let (out, deps) = (home.join("engine/out"), home.join("engine/deps"));
        let writes = home.join("writes/w1");
        fs::create_dir_all(home.join("shared/scratch/s1")).expect("scratch");
        for path in [&out, &deps, &writes, &home.join("engine/other")] {
            fs::create_dir_all(path).expect("dir");
            fs::write(path.join("f"), "").expect("file");
        }
        fs::write(writes.join("rmetaXyXyXy"), "").expect("kept");
        let mut reads = CrateReads {
            root: root.clone(),
            ids: BTreeSet::from([own.clone()]),
            unit: Some(RegistryUnitReads {
                search_dirs: vec![deps.clone()],
                outputs: Some((writes.clone(), "own-0123456789abcdef".into())),
            }),
        };
        let verdict = |reads: &CrateReads, path: PathBuf, kind: RawTraceKind| {
            let allowed = expand_prefixes(&[&out]);
            let homes = expand_prefixes(&[&home]);
            let scratch = expand_prefixes(&[&home.join("shared/scratch/s1")]);
            match CrateRule::new(reads).verdict(&path, kind, &homes, &allowed, &scratch) {
                CrateVerdict::Allowed => "allowed",
                CrateVerdict::Outside => "outside",
                CrateVerdict::Other => "other",
            }
        };
        let file = RawTraceKind::Path;
        let list = RawTraceKind::Dir;
        for (path, kind, want) in [
            (root.join(&own).join("pkg/lib.rs"), file, "allowed"),
            (root.join(&own), list, "allowed"),
            (root.join(&other).join("pkg/lib.rs"), file, "outside"),
            (root.join(&other), file, "outside"),
            // A walk up from the crate finds nothing, but may not list.
            (root.join("Cargo.toml"), file, "allowed"),
            (home.join("build/Cargo.toml"), file, "allowed"),
            (home.join("Cargo.toml"), file, "allowed"),
            (root.clone(), file, "allowed"),
            (root.clone(), list, "outside"),
            (home.join("build/vendor"), list, "outside"),
            (home.clone(), list, "outside"),
            // Another project can add this crate later.
            (root.join("c".repeat(32)), file, "outside"),
            // A compiler looks at the parents of its temporary directory.
            (home.join("shared/scratch"), file, "allowed"),
            (home.join("shared/scratch"), list, "outside"),
            (home.join("shared/scratch/.git"), file, "allowed"),
            (home.join("shared/scratch/0a"), file, "outside"),
            // Names that something in the home can get later.
            (home.join("config.toml"), file, "outside"),
            (home.join("engine/new-0123456789abcdef"), file, "outside"),
            // The rest of the home.
            (out.join("f"), file, "allowed"),
            // The loader looks for libraries. An artifact has a hash.
            (deps.clone(), file, "allowed"),
            (deps.clone(), list, "outside"),
            (deps.join("libc.so.6"), file, "allowed"),
            (
                deps.join("glibc-hwcaps/x86-64-v3/libc.so.6"),
                file,
                "allowed",
            ),
            (deps.join("libz-0123456789abcdef.so"), file, "outside"),
            (deps.join("libz-0123456789abcdef.rmeta"), file, "outside"),
            (deps.join("missing"), file, "outside"),
            (deps.join("f"), file, "outside"),
            // What the compiler writes next to the artifacts of others.
            (home.join("writes"), file, "allowed"),
            (writes.clone(), file, "allowed"),
            (writes.clone(), list, "outside"),
            (writes.join("f"), file, "outside"),
            (
                writes.join("libown-0123456789abcdef.rmeta"),
                file,
                "allowed",
            ),
            (writes.join("rmetaAbCd12/full.rmeta"), file, "allowed"),
            (writes.join("rustcAbCd12"), list, "allowed"),
            (
                writes.join(".tmpAbCd12.temp-archive/tmp.a"),
                file,
                "allowed",
            ),
            // A name like those of rustc that is still there.
            (writes.join("rmetaXyXyXy"), file, "outside"),
            (home.join("engine/other/f"), file, "outside"),
            (home.join("engine/other/missing"), file, "outside"),
            (dir.join("elsewhere"), file, "other"),
        ] {
            assert_eq!(verdict(&reads, path.clone(), kind), want, "{path:?}");
        }
        // A test: only the crates have a rule.
        reads.unit = None;
        for (path, kind, want) in [
            (root.join(&own).join("pkg/lib.rs"), file, "allowed"),
            (root.join(&other).join("pkg/lib.rs"), file, "outside"),
            (root.clone(), list, "outside"),
            (root.clone(), file, "other"),
            (home.join("engine/other/f"), file, "other"),
        ] {
            assert_eq!(verdict(&reads, path.clone(), kind), want, "test {path:?}");
        }
    }

    #[test]
    fn test_replay_matrix_all_cells() {
        use ReadPatchBackend::{Off as BOff, SeccompTraceV1 as Sup, Unsupported as Unsup};
        use ReadPatchMode::{Auto, Off, Require};
        use ReplayPolicy::{MustReexecute as Reexec, SkipPhase2 as Skip, VerifyBlob as Verify};

        for status in [
            "verified",
            "confined",
            "untraced",
            "",
            "truncated",
            "off",
            "unknown",
        ] {
            assert_eq!(
                read_patch_status_allows_replay(status, Off, Sup, false),
                Skip
            );
            assert_eq!(
                read_patch_status_allows_replay(status, Off, Unsup, false),
                Skip
            );
            assert_eq!(
                read_patch_status_allows_replay(status, Off, BOff, false),
                Skip
            );
            assert_eq!(
                read_patch_status_allows_replay(status, Off, Sup, true),
                Skip
            );
        }

        assert_eq!(
            read_patch_status_allows_replay("verified", Auto, Sup, false),
            Verify
        );
        assert_eq!(
            read_patch_status_allows_replay("verified", Auto, Unsup, false),
            Verify
        );
        assert_eq!(
            read_patch_status_allows_replay("verified", Require, Sup, false),
            Verify
        );
        assert_eq!(
            read_patch_status_allows_replay("verified", Require, Unsup, false),
            Verify
        );

        assert_eq!(
            read_patch_status_allows_replay("confined", Auto, Sup, false),
            Reexec
        );
        assert_eq!(
            read_patch_status_allows_replay("confined", Auto, Unsup, false),
            Reexec
        );
        assert_eq!(
            read_patch_status_allows_replay("confined", Require, Unsup, false),
            Reexec
        );
        assert_eq!(
            read_patch_status_allows_replay("confined", Auto, Sup, true),
            Verify
        );
        assert_eq!(
            read_patch_status_allows_replay("confined", Auto, Unsup, true),
            Verify
        );
        assert_eq!(
            read_patch_status_allows_replay("confined", Require, Unsup, true),
            Verify
        );

        assert_eq!(
            read_patch_status_allows_replay("untraced", Auto, Sup, false),
            Reexec
        );
        assert_eq!(
            read_patch_status_allows_replay("untraced", Auto, Unsup, false),
            Skip
        );
        assert_eq!(
            read_patch_status_allows_replay("untraced", Require, Sup, false),
            Reexec
        );
        assert_eq!(
            read_patch_status_allows_replay("untraced", Require, Unsup, false),
            Reexec
        );

        assert_eq!(
            read_patch_status_allows_replay("", Auto, Sup, false),
            Reexec
        );
        assert_eq!(
            read_patch_status_allows_replay("", Auto, Unsup, false),
            Skip
        );
        assert_eq!(
            read_patch_status_allows_replay("", Require, Sup, false),
            Reexec
        );

        for status in ["truncated", "off"] {
            assert_eq!(
                read_patch_status_allows_replay(status, Auto, Sup, false),
                Reexec
            );
            assert_eq!(
                read_patch_status_allows_replay(status, Auto, Unsup, false),
                Reexec
            );
            assert_eq!(
                read_patch_status_allows_replay(status, Require, Sup, false),
                Reexec
            );
            assert_eq!(
                read_patch_status_allows_replay(status, Require, Unsup, false),
                Reexec
            );
        }
    }

    #[test]
    fn test_materialize_and_verify_five_variants() {
        let dir = xqua_test_support::scratch("rp-five-variants");
        let ws = dir.join("ws");
        let home = dir.join("home");
        let scratch = home.join("scratch");
        fs::create_dir_all(ws.join("data")).expect("data");
        fs::create_dir_all(ws.join("opt")).expect("opt");
        fs::create_dir_all(&scratch).expect("scratch");
        let input = ws.join("input.txt");
        fs::write(&input, b"hello").expect("write");
        fs::write(ws.join("data/a.txt"), b"1").expect("a");

        #[cfg(unix)]
        std::os::unix::fs::symlink("input.txt", ws.join("link.txt")).expect("symlink");
        #[cfg(unix)]
        std::os::unix::fs::symlink("missing_target", ws.join("dangling.txt")).expect("dangling");

        let t0 = clean_clock_for(&input);
        let phase1 = BTreeMap::new();
        #[allow(unused_mut)]
        let mut events = vec![
            RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: ws
                    .join("input.txt")
                    .to_string_lossy()
                    .into_owned()
                    .into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: ws
                    .join("absent.cfg")
                    .to_string_lossy()
                    .into_owned()
                    .into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::Dir,
                abs_path: ws.join("data").to_string_lossy().into_owned().into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: ws.join("opt").to_string_lossy().into_owned().into_bytes(),
            },
        ];
        #[cfg(unix)]
        {
            events.push(RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: ws
                    .join("link.txt")
                    .to_string_lossy()
                    .into_owned()
                    .into_bytes(),
            });
            events.push(RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: ws
                    .join("dangling.txt")
                    .to_string_lossy()
                    .into_owned()
                    .into_bytes(),
            });
        }

        let captured = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events,
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &phase1, t0),
        )
        .expect("materialize");
        assert_eq!(captured.status, ReadPatchStatus::Verified);
        let patch = captured.patch.expect("patch");
        assert!(!patch.outside_root);
        assert!(!patch.racy);

        let verify = |p: &ReadPatch| {
            verify_read_patch(
                &ws,
                p,
                &mut |path| hash_regular_file_blob(path),
                &mut |path| match hash_dir_listing(path) {
                    Ok(DirDigestResult::Digest(d)) => Ok(Some(d)),
                    Ok(DirDigestResult::Truncated) => Ok(None),
                    Err(e) if e.code == "io.not_found" => Ok(None),
                    Err(e) => Err(e),
                },
            )
            .expect("verify")
        };

        assert_eq!(verify(&patch), ReadPatchVerification::Fresh);

        // Mutate DirExists by removing opt/
        fs::remove_dir(ws.join("opt")).expect("rmdir opt");
        assert_eq!(
            verify(&patch),
            ReadPatchVerification::Stale {
                reason: "dir_missing".to_string(),
                path: Some("opt".to_string()),
            }
        );
        fs::create_dir(ws.join("opt")).expect("restore opt");
        assert_eq!(verify(&patch), ReadPatchVerification::Fresh);

        // Create Absent path
        fs::write(ws.join("absent.cfg"), b"x").expect("create absent");
        assert_eq!(
            verify(&patch),
            ReadPatchVerification::Stale {
                reason: "absent_created".to_string(),
                path: Some("absent.cfg".to_string()),
            }
        );
        fs::remove_file(ws.join("absent.cfg")).expect("rm absent");
        assert_eq!(verify(&patch), ReadPatchVerification::Fresh);

        // Mutate Dir listing
        fs::write(ws.join("data/b.txt"), b"2").expect("add b");
        assert_eq!(
            verify(&patch),
            ReadPatchVerification::Stale {
                reason: "dir_changed".to_string(),
                path: Some("data".to_string()),
            }
        );
        fs::remove_file(ws.join("data/b.txt")).expect("rm b");
        assert_eq!(verify(&patch), ReadPatchVerification::Fresh);

        // Retarget symlink
        #[cfg(unix)]
        {
            fs::remove_file(ws.join("dangling.txt")).expect("rm dangling");
            std::os::unix::fs::symlink("other_missing", ws.join("dangling.txt")).expect("retarget");
            assert_eq!(
                verify(&patch),
                ReadPatchVerification::Stale {
                    reason: "symlink_changed".to_string(),
                    path: Some("dangling.txt".to_string()),
                }
            );
        }
    }

    #[test]
    fn test_lexical_out_parent_and_ancestor_and_tmp_external() {
        let dir = xqua_test_support::scratch("rp-norm-rules");
        let ws = dir.join("ws");
        let home = dir.join("home");
        let scratch = home.join("scratch");
        fs::create_dir_all(ws.join("out")).expect("out");
        fs::create_dir_all(&scratch).expect("scratch");
        let secret = ws.join("secret.txt");
        fs::write(&secret, b"top-secret").expect("secret");
        let out_file = ws.join("out/produced.txt");
        fs::write(&out_file, b"ignored").expect("out_file");

        let t0 = clean_clock_for(&secret);
        let phase1 = BTreeMap::new();
        let excludes = vec![PathBuf::from("out")];

        // 1. out/../secret.txt must NOT be skipped by `out` prefix; strict ancestor `dir` ignored.
        let events = vec![
            RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: ws
                    .join("out/../secret.txt")
                    .to_string_lossy()
                    .into_owned()
                    .into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: out_file.to_string_lossy().into_owned().into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: dir.to_string_lossy().into_owned().into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: scratch
                    .join("tmp.txt")
                    .to_string_lossy()
                    .into_owned()
                    .into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: b"/usr/lib/libc.so.6".to_vec(),
            },
        ];
        let captured = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events,
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &excludes, &[], &phase1, t0),
        )
        .expect("materialize");
        let patch = captured.patch.expect("patch");
        assert!(!patch.outside_root);
        assert_eq!(patch.entries.len(), 1);
        assert!(matches!(
            &patch.entries[0],
            ReadPatchEntry::File { path, .. } if path == "secret.txt"
        ));

        // 2. Mutable external path outside scratch_dir MUST set outside_root = true.
        #[cfg(unix)]
        let ext_path_bytes = b"/tmp/external-mutable-input.txt".to_vec();
        #[cfg(not(unix))]
        let ext_path_bytes = dir
            .join("external-mutable-input.txt")
            .to_string_lossy()
            .into_owned()
            .into_bytes();
        let ext_events = vec![RawTraceEvent {
            kind: RawTraceKind::Path,
            abs_path: ext_path_bytes,
        }];
        let ext = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: ext_events,
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &excludes, &[], &phase1, t0),
        )
        .expect("ext");
        assert!(ext.patch.expect("ext patch").outside_root);

        // 3. RawTraceKind::WriteCreate skips declared output `bin/tool` and its
        // freshly created parent dir `bin/` without marking racy, while undeclared
        // `opt/probe.txt` records parent `DirExists("opt")` and `/tmp/ext.txt` sets outside_root.
        let bin_dir = ws.join("bin");
        let opt_dir = ws.join("opt");
        fs::create_dir_all(&bin_dir).expect("bin_dir");
        fs::create_dir_all(&opt_dir).expect("opt_dir");
        let fresh_st = file_stat(&bin_dir).expect("stat").expect("exists");
        let fresh_t0 = CaptureClock {
            dev: fresh_st.dev,
            mtime_ns: fresh_st.mtime_ns,
            t0_wall_ns: fresh_st.mtime_ns,
        };
        let mut opt_clean_t0_parent = BTreeMap::new();
        let mut opt_pre = file_stat(&opt_dir).expect("opt stat").expect("opt exists");
        opt_pre.mtime_ns = fresh_t0.mtime_ns - 2 * MARGIN_NS;
        opt_pre.ctime_ns = fresh_t0.mtime_ns - 2 * MARGIN_NS;
        opt_clean_t0_parent.insert("opt".to_string(), Some(opt_pre));

        let wc_inside = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![
                    RawTraceEvent {
                        kind: RawTraceKind::WriteCreate,
                        abs_path: bin_dir
                            .join("tool")
                            .to_string_lossy()
                            .into_owned()
                            .into_bytes(),
                    },
                    RawTraceEvent {
                        kind: RawTraceKind::WriteCreate,
                        abs_path: opt_dir
                            .join("probe.txt")
                            .to_string_lossy()
                            .into_owned()
                            .into_bytes(),
                    },
                ],
            },
            ReadPatchMode::Auto,
            &cfg(
                &ws,
                &scratch,
                &home,
                &[PathBuf::from("bin/tool")],
                &[],
                &opt_clean_t0_parent,
                fresh_t0,
            ),
        )
        .expect("wc_inside");
        let wc_patch = wc_inside.patch.expect("wc patch");
        assert!(!wc_patch.racy);
        assert!(!wc_patch.outside_root);
        assert_eq!(
            wc_patch.entries,
            vec![ReadPatchEntry::DirExists {
                path: "opt".to_string()
            }]
        );

        #[cfg(unix)]
        let wc_ext_path_bytes = b"/tmp/ext-write-create.txt".to_vec();
        #[cfg(not(unix))]
        let wc_ext_path_bytes = dir
            .join("ext-write-create.txt")
            .to_string_lossy()
            .into_owned()
            .into_bytes();
        let wc_ext = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::WriteCreate,
                    abs_path: wc_ext_path_bytes,
                }],
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &phase1, t0),
        )
        .expect("wc_ext");
        assert!(wc_ext.patch.expect("wc_ext patch").outside_root);
    }

    /// A change between the stat and the hash must not get the new hash with the old
    /// times. Both capture functions, for a file and for a listed folder.
    #[test]
    fn test_stat_follows_hash() {
        let dir = xqua_test_support::scratch("rp-stat-hash");
        let (ws, home) = (dir.join("ws"), dir.join("home"));
        let scratch = home.join("scratch");
        fs::create_dir_all(ws.join("listed")).expect("ws");
        fs::create_dir_all(&scratch).expect("scratch");
        fs::write(ws.join("file"), "A").expect("write");
        let parents = BTreeMap::new();
        let ctime = |path: &Path| file_stat(path).expect("stat").expect("exists").ctime_ns;
        for (kind, name) in [(RawTraceKind::Path, "file"), (RawTraceKind::Dir, "listed")] {
            let path = ws.join(name);
            for traced in [true, false] {
                let racy = |t0| {
                    let captured = if traced {
                        let outcome = TraceOutcome::Captured {
                            backend: ReadPatchBackend::SeccompTraceV1,
                            stops: 0,
                            events: vec![RawTraceEvent {
                                kind,
                                abs_path: path.to_string_lossy().into_owned().into_bytes(),
                            }],
                        };
                        let config = cfg(&ws, &scratch, &home, &[], &[], &parents, t0);
                        materialize_read_patch(outcome, ReadPatchMode::Auto, &config)
                    } else {
                        capture_confined_manifest(&ws, std::slice::from_ref(&path), &[], t0)
                    };
                    captured.expect("capture").patch.expect("patch").racy
                };
                // The input is 10 ms too old to be racy, the change 10 ms too young.
                let old = ctime(&path);
                let mut t0 = clean_clock_for(&path);
                t0.mtime_ns = old + MARGIN_NS + 10_000_000;
                t0.t0_wall_ns = t0.mtime_ns;
                assert!(!racy(t0), "{name}, traced: {traced}");
                let target = path.clone();
                BEFORE_HASH.set(Some(Box::new(move || {
                    while ctime(&target) <= old + 20_000_000 {
                        if target.is_dir() {
                            fs::write(target.join("new"), "").expect("create");
                            fs::remove_file(target.join("new")).expect("remove");
                        } else {
                            fs::write(&target, "B").expect("change");
                        }
                    }
                })));
                assert!(
                    racy(t0),
                    "{name}, traced: {traced}: changed before the hash"
                );
            }
        }
    }

    /// A look proves a young file and folder; without one they are racy as before.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_looks_decide_about_young_inputs() {
        let dir = xqua_test_support::scratch("rp-looks");
        let (ws, home) = (dir.join("ws"), dir.join("home"));
        let scratch = home.join("scratch");
        fs::create_dir_all(ws.join("listed")).expect("ws");
        fs::create_dir_all(&scratch).expect("scratch");
        fs::write(ws.join("file"), "A").expect("write");
        let ws = fs::canonicalize(&ws).expect("canonical");
        let folder = File::open(&ws).expect("open");
        if xqua_os::quiet_dir(&folder).expect("fstatfs").is_none() {
            eprintln!("skipped: {} is not on ext4", ws.display());
            return;
        }
        let inputs = [ws.join("file"), ws.join("listed")];
        let young = clean_clock_for(&inputs[0]);
        let t0 = CaptureClock {
            mtime_ns: file_stat(&inputs[1]).expect("stat").expect("dir").ctime_ns + MARGIN_NS / 2,
            ..young
        };
        let clock = crate::FsClock {
            dev: t0.dev,
            ns: t0.mtime_ns,
        };
        let parents = BTreeMap::new();
        let racy = |kind, path: &Path, looks: Option<&Looks>| {
            let outcome = TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind,
                    abs_path: path.to_string_lossy().into_owned().into_bytes(),
                }],
            };
            let mut config = cfg(&ws, &scratch, &home, &[], &[], &parents, t0);
            config.looks = looks;
            let captured = materialize_read_patch(outcome, ReadPatchMode::Auto, &config);
            captured.expect("capture").patch.expect("patch").racy
        };
        let looks = Looks::take(vec![clock], inputs.clone());
        let unnamed = Looks::take(vec![clock], []);
        for (kind, path) in [
            (RawTraceKind::Path, &inputs[0]),
            (RawTraceKind::Path, &inputs[1]),
            (RawTraceKind::Dir, &inputs[1]),
        ] {
            assert!(racy(kind, path, None));
            assert!(racy(kind, path, Some(&unnamed)));
            assert!(!racy(kind, path, Some(&looks)));
        }
        fs::write(&inputs[0], "B").expect("change");
        fs::write(inputs[1].join("new"), "").expect("create");
        assert!(racy(RawTraceKind::Path, &inputs[0], Some(&looks)));
        assert!(racy(RawTraceKind::Path, &inputs[1], Some(&looks)));
        assert!(racy(RawTraceKind::Dir, &inputs[1], Some(&looks)));
    }

    #[test]
    fn test_non_aba_racy_window() {
        let dir = xqua_test_support::scratch("rp-racy-aba");
        let ws = dir.join("ws");
        let home = dir.join("home");
        let scratch = home.join("scratch");
        fs::create_dir_all(&ws).expect("ws");
        fs::create_dir_all(&scratch).expect("scratch");
        let tracked = ws.join("tracked.txt");
        let undeclared = ws.join("undeclared.txt");
        fs::write(&tracked, b"A").expect("write tracked");
        fs::write(&undeclared, b"U").expect("write undeclared");

        // 1. Regular files inside the 1s racy window MUST ALWAYS mark racy = true
        // (zero H(pre) == H(post) ABA bypass).
        let empty_parents = BTreeMap::new();
        let st = file_stat(&undeclared).expect("stat").expect("exists");
        let racy_t0 = CaptureClock {
            dev: st.dev,
            mtime_ns: st.mtime_ns + 100_000, // 0.1 ms after write -> inside 1s margin!
            t0_wall_ns: st.mtime_ns + 100_000,
        };

        let file_cap = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: tracked.to_string_lossy().into_owned().into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &empty_parents, racy_t0),
        )
        .expect("file_cap");
        assert!(file_cap.patch.expect("file_cap patch").racy);

        // 2. Arbitrary DirExists inside the 1s racy window MUST mark racy = true.
        let fresh_dir = ws.join("fresh_dir");
        fs::create_dir_all(&fresh_dir).expect("fresh_dir");
        let dir_cap = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: fresh_dir.to_string_lossy().into_owned().into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &empty_parents, racy_t0),
        )
        .expect("dir_cap");
        assert!(dir_cap.patch.expect("dir_cap patch").racy);

        // 3. Declared output parent DirExists stays clean iff pre-spawn stat was
        // clean (!stat_is_racy) and (dev, ino) matches after child wrote output.
        let out_dir = ws.join("out");
        fs::create_dir_all(&out_dir).expect("out_dir");
        let out_pre = file_stat(&out_dir).expect("out pre").expect("exists");
        let clean_t0 = CaptureClock {
            dev: out_pre.dev,
            mtime_ns: out_pre.mtime_ns + 10 * MARGIN_NS,
            t0_wall_ns: out_pre.mtime_ns + 10 * MARGIN_NS,
        };
        let outs = vec![RelPath::parse("out/result.txt".to_string()).expect("rel")];
        let collected = collect_output_parent_stats(&ws, &ws, &outs);
        assert_eq!(
            collected.get("out").copied().flatten().map(|s| s.ino),
            Some(out_pre.ino)
        );
        assert!(collected.get(".").and_then(|s| *s).is_some());
        // Simulate child creating out/result.txt -> bumps out_dir mtime >= clean_t0.
        std::thread::sleep(std::time::Duration::from_millis(5));
        fs::write(out_dir.join("result.txt"), b"ok").expect("write output");
        // Set t0 such that pre is clean (< t0 - margin) while post (> t0) is racy.
        let out_post = file_stat(&out_dir).expect("out post").expect("exists");
        let bracket_t0 = CaptureClock {
            dev: out_post.dev,
            mtime_ns: out_post.mtime_ns,
            t0_wall_ns: out_post.mtime_ns,
        };
        // Adjust synthetic clean pre for deterministic clock test regardless of OS sleep resolution.
        let mut clean_pre_map = BTreeMap::new();
        let mut synthetic_pre = out_post;
        synthetic_pre.mtime_ns = bracket_t0.mtime_ns - 2 * MARGIN_NS;
        synthetic_pre.ctime_ns = bracket_t0.mtime_ns - 2 * MARGIN_NS;
        clean_pre_map.insert("out".to_string(), Some(synthetic_pre));

        let clean_dir_exists = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: out_dir.to_string_lossy().into_owned().into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &cfg(
                &ws,
                &scratch,
                &home,
                &[PathBuf::from("out/result.txt")],
                &[],
                &clean_pre_map,
                bracket_t0,
            ),
        )
        .expect("clean_dir_exists");
        assert!(!clean_dir_exists.patch.expect("clean DirExists patch").racy);

        // 4. Changed ino OR racy pre-spawn stat STILL marks DirExists racy = true.
        let mut bad_ino_map = BTreeMap::new();
        let mut bad_ino = synthetic_pre;
        bad_ino.ino = synthetic_pre.ino.wrapping_add(1);
        bad_ino_map.insert("out".to_string(), Some(bad_ino));
        let bad_ino_cap = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: out_dir.to_string_lossy().into_owned().into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &bad_ino_map, bracket_t0),
        )
        .expect("bad_ino");
        assert!(bad_ino_cap.patch.expect("bad ino patch").racy);

        let mut racy_pre_map = BTreeMap::new();
        racy_pre_map.insert("out".to_string(), Some(out_post));
        let racy_pre_cap = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: out_dir.to_string_lossy().into_owned().into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &racy_pre_map, bracket_t0),
        )
        .expect("racy_pre");
        assert!(racy_pre_cap.patch.expect("racy pre patch").racy);

        // 5. RawTraceKind::Dir (getdents64) on that same output parent STILL marks racy = true!
        let dir_list_cap = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Dir,
                    abs_path: out_dir.to_string_lossy().into_owned().into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &clean_pre_map, bracket_t0),
        )
        .expect("dir_list");
        assert!(dir_list_cap.patch.expect("dir list patch").racy);

        // 6. Self-created declared output ancestor (`bin` absent pre-spawn) receiving
        // RawTraceKind::Path is skipped cleanly; receiving RawTraceKind::Dir still marks racy.
        let self_bin_rel = vec![RelPath::parse("bin/sub/tool".to_string()).expect("bin rel")];
        let collected_absent = collect_output_parent_stats(&ws, &ws, &self_bin_rel);
        assert_eq!(collected_absent.get("bin").copied(), Some(None));
        assert_eq!(collected_absent.get("bin/sub").copied(), Some(None));

        let self_bin = ws.join("bin");
        fs::create_dir_all(&self_bin).expect("mkdir self_bin");
        let self_bin_st = file_stat(&self_bin).expect("stat").expect("exists");
        let self_t0 = CaptureClock {
            dev: self_bin_st.dev,
            mtime_ns: self_bin_st.mtime_ns,
            t0_wall_ns: self_bin_st.mtime_ns,
        };
        let skip_self_bin = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: self_bin.to_string_lossy().into_owned().into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &collected_absent, self_t0),
        )
        .expect("skip_self_bin");
        let skip_patch = skip_self_bin.patch.expect("skip patch");
        assert!(!skip_patch.racy);
        assert!(skip_patch.entries.is_empty());

        let dir_self_bin = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Dir,
                    abs_path: self_bin.to_string_lossy().into_owned().into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &collected_absent, self_t0),
        )
        .expect("dir_self_bin");
        let dir_self_patch = dir_self_bin.patch.expect("dir self patch");
        assert!(dir_self_patch.racy);
        assert!(matches!(
            dir_self_patch.entries.as_slice(),
            [ReadPatchEntry::Dir { path, .. }] if path == "bin"
        ));

        // 7. Vacuous DirExists(".") on canonical_root is skipped cleanly inside racy window,
        // while RawTraceKind::Dir (getdents64) on "." STILL records Dir(".") and sets racy = true.
        let root_path_cap = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: ws.to_string_lossy().into_owned().into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &empty_parents, self_t0),
        )
        .expect("root_path_cap");
        let root_path_patch = root_path_cap.patch.expect("root path patch");
        assert!(!root_path_patch.racy);
        assert!(root_path_patch.entries.is_empty());

        let root_dir_cap = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Dir,
                    abs_path: ws.to_string_lossy().into_owned().into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &empty_parents, self_t0),
        )
        .expect("root_dir_cap");
        let root_dir_patch = root_dir_cap.patch.expect("root dir patch");
        assert!(root_dir_patch.racy);
        assert!(matches!(
            root_dir_patch.entries.as_slice(),
            [ReadPatchEntry::Dir { path, .. }] if path == "."
        ));

        let racy_cap = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: undeclared.to_string_lossy().into_owned().into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &empty_parents, racy_t0),
        )
        .expect("racy");
        assert!(racy_cap.patch.expect("racy patch").racy);
        let _ = clean_t0;
    }

    #[cfg(unix)]
    #[test]
    fn test_special_file_never_opened_and_symlink_loop_contained() {
        let dir = xqua_test_support::scratch("rp-special-loop");
        let ws = dir.join("ws");
        let home = dir.join("home");
        let scratch = home.join("scratch");
        fs::create_dir_all(&ws).expect("ws");
        fs::create_dir_all(&scratch).expect("scratch");
        let sock_path = ws.join("test.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock_path).expect("bind unix sock");
        let phase1 = BTreeMap::new();
        let events = vec![RawTraceEvent {
            kind: RawTraceKind::Path,
            abs_path: sock_path.to_string_lossy().into_owned().into_bytes(),
        }];
        let cap = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events,
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &phase1, old_clock()),
        )
        .expect("sock");
        assert!(cap.patch.expect("patch").outside_root);

        // Verify refuses a File entry replaced by a socket without calling hash_file.
        let fake_patch = ReadPatch {
            v: READ_PATCH_VERSION,
            backend: "seccomp-trace-v1".to_string(),
            entries: vec![ReadPatchEntry::File {
                path: "test.sock".to_string(),
                blob: "0".repeat(64),
            }],
            outside_root: false,
            outside_root_samples: Vec::new(),
            output_reads: false,
            root: None,
            sandbox: None,
            sandbox_roots: None,
            racy: false,
            unexpected_writes: false,
            unexpected_write_samples: Vec::new(),
            network_attempts: false,
            network_attempt_samples: Vec::new(),
            nondet_probes: false,
            nondet_probe_samples: Vec::new(),
        };
        let mut called = false;
        let res = verify_read_patch(
            &ws,
            &fake_patch,
            &mut |_| {
                called = true;
                Ok(Some("0".repeat(64)))
            },
            &mut |_| Ok(None),
        )
        .expect("verify");
        assert!(!called, "hash_file must never be called on a socket");
        assert_eq!(
            res,
            ReadPatchVerification::Stale {
                reason: "file_changed".to_string(),
                path: Some("test.sock".to_string()),
            }
        );

        let version_bad = ReadPatch {
            v: READ_PATCH_GIT_CONFIG_VERSION + 1,
            ..fake_patch.clone()
        };
        assert_eq!(
            verify_read_patch(&ws, &version_bad, &mut |_| Ok(None), &mut |_| Ok(None))
                .expect("verify"),
            ReadPatchVerification::Stale {
                reason: "version_mismatch".to_string(),
                path: None,
            }
        );
        let outside_bad = ReadPatch {
            outside_root: true,
            ..fake_patch.clone()
        };
        assert_eq!(
            verify_read_patch(&ws, &outside_bad, &mut |_| Ok(None), &mut |_| Ok(None))
                .expect("verify"),
            ReadPatchVerification::Stale {
                reason: "outside_root".to_string(),
                path: None,
            }
        );
        let racy_bad = ReadPatch {
            racy: true,
            ..fake_patch
        };
        assert_eq!(
            verify_read_patch(&ws, &racy_bad, &mut |_| Ok(None), &mut |_| Ok(None))
                .expect("verify"),
            ReadPatchVerification::Stale {
                reason: "racy_capture".to_string(),
                path: None,
            }
        );

        // Self-loop symlink stops at MAX_SYMLINK_DEPTH and sets outside_root = true.
        std::os::unix::fs::symlink("loop_a", ws.join("loop_b")).expect("loop b");
        std::os::unix::fs::symlink("loop_b", ws.join("loop_a")).expect("loop a");
        let events = vec![RawTraceEvent {
            kind: RawTraceKind::Path,
            abs_path: ws
                .join("loop_a")
                .to_string_lossy()
                .into_owned()
                .into_bytes(),
        }];
        let cap = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events,
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &phase1, old_clock()),
        )
        .expect("loop");
        assert!(cap.patch.expect("patch").outside_root);
    }

    /// A root `up/ws` whose parent directory `up` holds what cargo looks up.
    /// `up/.cargo/bin` is exempt, as a `PATH` directory is.
    #[cfg(unix)]
    struct Parents {
        up: PathBuf,
        ws: PathBuf,
        exempt: PathBuf,
        cert: PathBuf,
        host: PathBuf,
    }

    #[cfg(unix)]
    impl Parents {
        fn new(tag: &str) -> Self {
            let dir = canonicalize_lenient(&xqua_test_support::scratch(tag));
            let up = dir.join("up");
            let world = Self {
                ws: up.join("ws"),
                exempt: dir.join("exempt"),
                cert: dir.join("var/ssl"),
                host: dir.join("opt/rh"),
                up,
            };
            fs::create_dir_all(world.ws.join("src")).expect("ws");
            fs::create_dir_all(&world.exempt).expect("exempt");
            fs::create_dir_all(dir.join("var")).expect("var");
            fs::create_dir_all(dir.join("opt")).expect("opt");
            world
        }

        fn capture_at(&self, events: &[(RawTraceKind, PathBuf)], margin: i128) -> ReadPatch {
            self.capture_in(events, margin, LANDLOCK)
        }

        fn capture_in(
            &self,
            events: &[(RawTraceKind, PathBuf)],
            margin: i128,
            sandbox: UnitSandbox<'_>,
        ) -> ReadPatch {
            let parents = ParentCapture {
                sandbox,
                certificates: &[self.cert.to_str().expect("utf8")],
                host: &[self.host.to_str().expect("utf8")],
            };
            self.materialize(events, margin, Some(parents))
        }

        fn materialize(
            &self,
            events: &[(RawTraceKind, PathBuf)],
            margin: i128,
            parents: Option<ParentCapture<'_>>,
        ) -> ReadPatch {
            use std::os::unix::ffi::OsStrExt;
            let dir = self.up.parent().expect("dir");
            let sentinel = dir.join("sentinel");
            fs::write(&sentinel, b"s").expect("sentinel");
            let st = file_stat(&sentinel).expect("stat").expect("exists");
            let t0 = CaptureClock {
                dev: st.dev,
                mtime_ns: st.mtime_ns + margin,
                t0_wall_ns: st.mtime_ns + margin,
            };
            let events = events
                .iter()
                .map(|(kind, path)| RawTraceEvent {
                    kind: *kind,
                    abs_path: path.as_os_str().as_bytes().to_vec(),
                })
                .collect();
            let allowed = [self.exempt.clone(), self.up.join(".cargo/bin")];
            let captured = materialize(
                TraceOutcome::Captured {
                    backend: ReadPatchBackend::SeccompTraceV1,
                    stops: 0,
                    events,
                },
                ReadPatchMode::Auto,
                &cfg(
                    &self.ws,
                    &dir.join("scratch"),
                    &dir.join("home"),
                    &[],
                    &allowed,
                    &BTreeMap::new(),
                    t0,
                ),
                &[],
                parents,
            )
            .expect("materialize");
            captured.patch.expect("patch")
        }

        /// A capture that started long after the last change here.
        fn capture(&self, events: &[(RawTraceKind, PathBuf)]) -> ReadPatch {
            self.capture_at(events, 10 * MARGIN_NS)
        }

        /// The same capture without the rules for lookups above the root.
        fn capture_plain(&self, events: &[(RawTraceKind, PathBuf)]) -> ReadPatch {
            self.materialize(events, 10 * MARGIN_NS, None)
        }

        /// `fresh`, or why the patch is stale.
        fn check(&self, patch: &ReadPatch) -> String {
            check_in(&self.ws, patch, Some(LANDLOCK))
        }

        /// The lookup of a missing `up/Cargo.toml`: one fact outside the root.
        fn fact(&self) -> (RawTraceKind, PathBuf) {
            (RawTraceKind::Content, self.up.join("Cargo.toml"))
        }

        /// The lookup of a missing directory that clang tries on every host.
        fn host_fact(&self) -> (RawTraceKind, PathBuf) {
            (RawTraceKind::Content, self.host.clone())
        }
    }

    #[cfg(unix)]
    const LANDLOCK: UnitSandbox<'static> = UnitSandbox {
        label: "landlock-v4",
        policy: None,
        git_configs: &[],
        worktree_git_dirs: &[],
    };

    #[cfg(unix)]
    fn check_in(root: &Path, patch: &ReadPatch, sandbox: Option<UnitSandbox<'_>>) -> String {
        let mut hash_dir = |path: &Path| match hash_dir_listing(path)? {
            DirDigestResult::Digest(digest) => Ok(Some(digest)),
            DirDigestResult::Truncated => Ok(None),
        };
        let mut hash_file = hash_regular_file_blob;
        let verified = match sandbox {
            Some(sandbox) => {
                verify_read_patch_sandboxed(root, patch, sandbox, &mut hash_file, &mut hash_dir)
            }
            None => verify_read_patch(root, patch, &mut hash_file, &mut hash_dir),
        };
        match verified.expect("verify") {
            ReadPatchVerification::Fresh => "fresh".to_string(),
            ReadPatchVerification::Stale { reason, .. } => reason,
        }
    }

    #[cfg(unix)]
    fn link(target: impl AsRef<Path>, at: &Path) {
        std::os::unix::fs::symlink(target, at).expect("symlink");
    }

    #[cfg(unix)]
    #[test]
    fn test_parent_lookup_names() {
        let root = Path::new("/a/b/ws");
        for path in [
            "/Cargo.toml",
            "/a/Cargo.toml",
            "/a/b/Cargo.toml",
            "/a/b/.cargo",
            "/a/.cargo/config",
            "/.cargo/config.toml",
        ] {
            assert!(is_parent_lookup(Path::new(path), root), "{path}");
        }
        for path in [
            "/",
            "/a/b",
            "/a/b/ws/Cargo.toml",
            "/a/b/ws/.cargo/config.toml",
            "/a/other/Cargo.toml",
            "/a/b/ws2/.cargo",
            "/a/b/.cargo/credentials.toml",
            "/a/b/.cargo/bin/config.toml",
            "/a/b/config.toml",
            "/a/b/cargo.toml",
            "/a/b/.Cargo/config.toml",
            "/a/b/Cargo.lock",
        ] {
            assert!(!is_parent_lookup(Path::new(path), root), "{path}");
        }
    }

    /// Each kind of change at each recorded name makes the patch stale (R4).
    #[cfg(unix)]
    #[test]
    fn test_parent_facts_are_rechecked() {
        for (n, name) in [
            "Cargo.toml",
            ".cargo",
            ".cargo/config",
            ".cargo/config.toml",
        ]
        .iter()
        .enumerate()
        {
            let world = Parents::new(&format!("rp-parent-recheck-{n}"));
            let path = world.up.join(name);
            let events = |kind| [(kind, path.clone()), world.fact()];
            let absent = world.capture(&events(RawTraceKind::Content));
            assert_eq!(absent.v, READ_PATCH_PARENTS_VERSION);
            assert!(!absent.outside_root, "{absent:?}");
            assert_eq!(world.check(&absent), "fresh");
            assert!(absent.entries.contains(&ReadPatchEntry::Absent {
                path: path.to_str().unwrap().to_string()
            }));

            fs::create_dir_all(path.parent().unwrap()).unwrap();
            link("nowhere", &path);
            assert_eq!(world.check(&absent), "absent_created", "{name}: link");
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
            assert_eq!(world.check(&absent), "absent_created", "{name}: directory");
            fs::remove_dir(&path).unwrap();
            fs::write(&path, b"one").unwrap();
            assert_eq!(world.check(&absent), "absent_created", "{name}: file");

            let file = world.capture(&events(RawTraceKind::Content));
            assert_eq!(world.check(&file), "fresh", "{name}: {file:?}");
            fs::write(&path, b"two").unwrap();
            assert_eq!(world.check(&file), "file_changed", "{name}: edit");
            fs::remove_file(&path).unwrap();
            assert_eq!(world.check(&file), "file_changed", "{name}: delete");
            fs::create_dir(&path).unwrap();
            assert_eq!(world.check(&file), "file_changed", "{name}: type");

            let dir = world.capture(&events(RawTraceKind::Path));
            assert_eq!(world.check(&dir), "fresh", "{name}: {dir:?}");
            fs::remove_dir(&path).unwrap();
            assert_eq!(world.check(&dir), "dir_missing", "{name}: rmdir");

            // Never opened, and no fact.
            let _socket = std::os::unix::net::UnixListener::bind(&path).expect("socket");
            let special = world.capture(&events(RawTraceKind::Path));
            assert!(special.outside_root, "{name}: {special:?}");
            fs::remove_file(&path).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_unreadable_parent_file_is_no_fact() {
        use std::os::unix::fs::PermissionsExt;
        let world = Parents::new("rp-parent-unreadable");
        let path = world.up.join("Cargo.toml");
        fs::write(&path, b"x").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        if File::open(&path).is_ok() {
            return; // Permissions do not bind this user.
        }
        let patch = world.capture(&[(RawTraceKind::Path, path)]);
        assert!(patch.outside_root, "{patch:?}");
        assert_eq!(world.check(&patch), "outside_root");
    }

    /// Other reads outside the root count as before, next to a fact too (R3).
    #[cfg(unix)]
    #[test]
    fn test_other_outside_reads_stay_outside_root() {
        let world = Parents::new("rp-parent-other");
        let up = &world.up;
        for (kind, path) in [
            (RawTraceKind::Content, up.join("other.txt")),
            (RawTraceKind::Content, up.join(".cargo/credentials.toml")),
            (RawTraceKind::WriteCreate, up.join("Cargo.toml")),
            (RawTraceKind::Dir, up.join("Cargo.toml")),
        ] {
            let patch = world.capture(&[world.fact(), (kind, path.clone())]);
            assert_eq!(world.check(&patch), "outside_root", "{kind:?} {path:?}");
        }
        // Without a fact, a patch is the same as before.
        fs::write(world.ws.join("in.txt"), b"x").unwrap();
        let plain = world.capture(&[(RawTraceKind::Content, world.ws.join("in.txt"))]);
        assert_eq!(plain.v, READ_PATCH_VERSION);
        let json = serde_json::to_string(&plain).unwrap();
        assert!(!json.contains("root\":\"") && !json.contains("sandbox"));
        assert_eq!(world.check(&plain), "fresh");
    }

    /// P1 and P20.
    #[cfg(unix)]
    #[test]
    fn test_parent_lookup_through_dotdot_is_no_fact() {
        let world = Parents::new("rp-parent-dotdot");
        let raw = world.up.join("gone/../Cargo.toml");
        let patch = world.capture(&[(RawTraceKind::Content, raw)]);
        assert!(patch.outside_root, "{patch:?}");
        assert_eq!(world.check(&patch), "outside_root");

        // Below the root nothing changes.
        fs::write(world.ws.join("x"), b"x").unwrap();
        let patch = world.capture(&[
            world.fact(),
            (RawTraceKind::Content, world.ws.join("src/../x")),
        ]);
        assert_eq!(world.check(&patch), "fresh");
    }

    /// P2: next to a fact, a link at an eligible name counts, also when an
    /// exemption covers the link. The link itself is recorded nowhere, so
    /// retargeting it would go unseen.
    #[cfg(unix)]
    #[test]
    fn test_link_at_a_parent_name_is_outside_root() {
        let mut world = Parents::new("rp-parent-link");
        let at = world.up.join(".cargo");
        for exempt in [world.exempt.clone(), at.clone()] {
            let targets = [world.ws.join("dots"), world.exempt.join("dots")];
            world.exempt = exempt;
            for target in targets {
                fs::create_dir_all(&target).unwrap();
                fs::write(target.join("config.toml"), b"x").unwrap();
                link(&target, &at);
                let config = (RawTraceKind::Content, at.join("config.toml"));
                let patch = world.capture(&[config, world.fact()]);
                fs::remove_file(&at).unwrap();
                fs::create_dir(&at).unwrap();
                assert_eq!(world.check(&patch), "outside_root", "{target:?}");
                fs::remove_dir(&at).unwrap();
            }
        }
    }

    /// P2: without a fact, such a link changes nothing, so a unit that finds a
    /// program through a linked `~/.cargo` stays fresh, and one that reads
    /// other files through it stays stale.
    #[cfg(unix)]
    #[test]
    fn test_link_at_a_parent_name_alone_changes_nothing() {
        let world = Parents::new("rp-parent-link-alone");
        let other = world.up.parent().unwrap().join("other");
        let at = world.up.join(".cargo");
        for (target, expected) in [
            (world.ws.join("dots"), "fresh"),
            (world.exempt.join("dots"), "fresh"),
            (other, "outside_root"),
        ] {
            fs::create_dir_all(&target).unwrap();
            fs::write(target.join("config.toml"), b"x").unwrap();
            link(&target, &at);
            for name in ["config.toml", "config", "tool", "."] {
                for kind in [RawTraceKind::Path, RawTraceKind::Content, RawTraceKind::Dir] {
                    let events = [(kind, at.join(name))];
                    let patch = world.capture(&events);
                    assert_eq!(patch, world.capture_plain(&events), "{events:?}");
                    // The target itself is above the exempt `.cargo/bin`.
                    if name != "." {
                        assert_eq!(world.check(&patch), expected, "{events:?}");
                    }
                }
            }
            fs::remove_file(&at).unwrap();
        }
    }

    /// P3 and P16.
    #[cfg(unix)]
    #[test]
    fn test_exempt_lookups_count_next_to_a_fact() {
        let world = Parents::new("rp-parent-held");
        let cargo_home = world.up.join(".cargo");
        fs::create_dir_all(cargo_home.join("bin")).unwrap();
        let lookup = (RawTraceKind::Path, cargo_home.clone());

        let alone = world.capture(std::slice::from_ref(&lookup));
        assert_eq!(alone.v, READ_PATCH_VERSION);
        assert!(alone.entries.is_empty() && !alone.outside_root);

        let patch = world.capture(&[lookup, world.fact()]);
        assert_eq!(world.check(&patch), "fresh");
        fs::remove_dir_all(&cargo_home).unwrap();
        assert_eq!(world.check(&patch), "dir_missing");
    }

    /// P4.
    #[cfg(unix)]
    #[test]
    fn test_ancestor_listing_counts_next_to_a_fact() {
        let world = Parents::new("rp-parent-list");
        let listing = (RawTraceKind::Dir, world.up.clone());
        let alone = world.capture(std::slice::from_ref(&listing));
        assert_eq!(world.check(&alone), "fresh");
        let patch = world.capture(&[listing, world.fact()]);
        fs::write(world.up.join("new"), b"").unwrap();
        assert_eq!(world.check(&patch), "outside_root");
    }

    /// P5.
    #[cfg(unix)]
    #[test]
    fn test_parent_facts_are_bound_to_the_sandbox() {
        let world = Parents::new("rp-parent-sandbox");
        let patch = world.capture(&[world.fact()]);
        assert_eq!(patch.sandbox.as_deref(), Some("landlock-v4"));
        assert_eq!(world.check(&patch), "fresh");
        for label in [Some("landlock-v7"), Some("off"), Some(""), None] {
            let sandbox = label.map(|label| UnitSandbox { label, ..LANDLOCK });
            assert_eq!(check_in(&world.ws, &patch, sandbox), "sandbox_changed");
        }
        let unlabelled = ReadPatch {
            sandbox: None,
            ..patch
        };
        assert_eq!(world.check(&unlabelled), "sandbox_changed");
    }

    /// The label says which sandbox was enforced, not what it opened.
    #[cfg(unix)]
    #[test]
    fn test_parent_facts_are_bound_to_the_sandbox_roots() {
        let world = Parents::new("rp-parent-sandbox-roots");
        let sandbox = |label, policy| UnitSandbox {
            label,
            policy: Some(policy),
            git_configs: &[],
            worktree_git_dirs: &[],
        };
        let closed = SandboxPolicy {
            ro_paths: vec![world.ws.clone()],
            ..SandboxPolicy::default()
        };
        let mut other = closed.clone();
        other.rw_paths.push(world.exempt.clone());
        let mut opened = closed.clone();
        opened.optional_ro_paths.push(world.up.clone());

        for (label, before, after, expected) in [
            ("landlock-v4", &closed, &closed, "fresh"),
            ("landlock-v4", &closed, &other, "fresh"),
            ("landlock-v4", &closed, &opened, "sandbox_changed"),
            ("landlock-v4", &opened, &opened, "fresh"),
            ("landlock-v4", &opened, &closed, "sandbox_changed"),
            // Nothing was enforced, so the roots mean nothing.
            ("off", &closed, &opened, "fresh"),
        ] {
            let patch = world.capture_in(&[world.fact()], 10 * MARGIN_NS, sandbox(label, before));
            assert_eq!(
                check_in(&world.ws, &patch, Some(sandbox(label, after))),
                expected,
                "{label} {before:?} {after:?}"
            );
            let undigested = ReadPatch {
                sandbox_roots: None,
                ..patch
            };
            assert_eq!(
                check_in(&world.ws, &undigested, Some(sandbox(label, before))),
                "sandbox_changed"
            );
        }
    }

    /// P7: moved deeper, every old fact still holds, but cargo now also looks
    /// in directories that the patch does not name.
    #[cfg(unix)]
    #[test]
    fn test_parent_facts_are_bound_to_the_root() {
        let world = Parents::new("rp-parent-root");
        let patch = world.capture(&[world.fact()]);
        assert_eq!(patch.root.as_deref(), world.ws.to_str());
        let deeper = world.up.join("deeper");
        fs::create_dir(&deeper).unwrap();
        fs::rename(&world.ws, deeper.join("ws")).unwrap();
        fs::write(deeper.join("Cargo.toml"), b"[workspace]").unwrap();
        for sandbox in [Some(LANDLOCK), None] {
            assert_eq!(
                check_in(&deeper.join("ws"), &patch, sandbox),
                "root_moved",
                "{sandbox:?}"
            );
        }
        let rootless = ReadPatch {
            root: None,
            ..patch
        };
        assert_eq!(world.check(&rootless), "root_moved");
    }

    /// P8.
    #[cfg(unix)]
    #[test]
    fn test_config_lookup_records_its_directory() {
        for name in ["config", "config.toml"] {
            let world = Parents::new(&format!("rp-parent-config-dir-{name}"));
            let dir = world.up.join(".cargo");
            let patch = world.capture(&[(RawTraceKind::Content, dir.join(name))]);
            assert_eq!(world.check(&patch), "fresh");
            fs::create_dir(&dir).unwrap();
            assert_eq!(world.check(&patch), "absent_created", "{name}");
        }
    }

    /// P9: seen during the run, gone at its end.
    #[cfg(unix)]
    #[test]
    fn test_parent_file_gone_after_the_run_is_racy() {
        let world = Parents::new("rp-parent-gone");
        let path = world.up.join("Cargo.toml");
        let patch = world.capture(&[(RawTraceKind::Path, path.clone())]);
        assert_eq!(world.check(&patch), "racy_capture");
        let patch = world.capture(&[world.fact(), (RawTraceKind::Vanished, path)]);
        assert_eq!(world.check(&patch), "racy_capture");
    }

    /// R9.
    #[cfg(unix)]
    #[test]
    fn test_parent_file_changed_during_the_run_is_racy() {
        let world = Parents::new("rp-parent-racy");
        fs::write(world.up.join("Cargo.toml"), b"x").unwrap();
        let patch = world.capture_at(&[world.fact()], 0);
        assert_eq!(world.check(&patch), "racy_capture");
    }

    /// P17.
    #[cfg(unix)]
    #[test]
    fn test_certificate_directory_is_a_fact_only_when_absent() {
        let world = Parents::new("rp-parent-cert");
        let cert = |kind| (kind, world.cert.clone());
        let absent = world.capture(&[cert(RawTraceKind::Content)]);
        assert_eq!(absent.v, READ_PATCH_PARENTS_VERSION);
        assert_eq!(world.check(&absent), "fresh");

        let var = world.cert.parent().unwrap();
        for (kind, path) in [
            (RawTraceKind::Path, world.cert.clone()),
            (RawTraceKind::Content, var.join("x/../ssl")),
            (RawTraceKind::Content, world.cert.join("cert.pem")),
            (RawTraceKind::Content, var.join("ssl2")),
        ] {
            let patch = world.capture(&[(kind, path.clone())]);
            assert_eq!(world.check(&patch), "outside_root", "{kind:?} {path:?}");
        }

        fs::write(&world.cert, b"x").unwrap();
        assert_eq!(world.check(&absent), "absent_created");
        let file = world.capture(&[cert(RawTraceKind::Content)]);
        assert_eq!(world.check(&file), "outside_root", "file");
        fs::remove_file(&world.cert).unwrap();
        fs::create_dir(&world.cert).unwrap();
        for kind in [RawTraceKind::Content, RawTraceKind::Path] {
            let dir = world.capture(&[cert(kind)]);
            assert_eq!(world.check(&dir), "outside_root", "directory {kind:?}");
        }
        fs::remove_dir(&world.cert).unwrap();
        let back = world.capture(&[cert(RawTraceKind::Content)]);
        assert_eq!(world.check(&back), "fresh");
    }

    /// H1 and H2: absent, it is a fact that holds under every root and sandbox.
    #[cfg(unix)]
    #[test]
    fn test_host_path_is_a_fact_only_when_absent() {
        let world = Parents::new("rp-host");
        let absent = world.capture(&[world.host_fact()]);
        assert_eq!(absent.v, READ_PATCH_TRACKED_VERSION);
        assert_eq!(
            (&absent.root, &absent.sandbox, &absent.sandbox_roots),
            (&None, &None, &None)
        );
        assert_eq!(
            absent.entries,
            [ReadPatchEntry::Absent {
                path: world.host.to_str().unwrap().to_string()
            }]
        );
        assert_eq!(world.check(&absent), "fresh");
        assert_eq!(check_in(&world.exempt, &absent, None), "fresh");

        let opt = world.host.parent().unwrap();
        link(opt, &world.up.join("linked"));
        for (kind, path) in [
            (RawTraceKind::Path, world.host.clone()),
            (RawTraceKind::Dir, world.host.clone()),
            (RawTraceKind::WriteCreate, world.host.clone()),
            (RawTraceKind::Content, opt.join("x/../rh")),
            (RawTraceKind::Content, world.up.join("linked/rh")),
            (RawTraceKind::Content, world.host.join("devtoolset")),
            (RawTraceKind::Content, opt.join("rh2")),
        ] {
            let patch = world.capture(&[(kind, path.clone())]);
            assert_eq!(world.check(&patch), "outside_root", "{kind:?} {path:?}");
        }
        let vanished = (RawTraceKind::Vanished, world.host.clone());
        let patch = world.capture(&[world.host_fact(), vanished]);
        assert_eq!(world.check(&patch), "racy_capture");

        for create in [
            |path: &Path| fs::write(path, b"x").unwrap(),
            |path: &Path| fs::create_dir(path).unwrap(),
            |path: &Path| link("nowhere", path),
        ] {
            create(&world.host);
            assert_eq!(world.check(&absent), "absent_created");
            let present = world.capture(&[world.host_fact()]);
            assert_eq!(world.check(&present), "outside_root");
            if fs::remove_file(&world.host).is_err() {
                fs::remove_dir(&world.host).unwrap();
            }
            assert_eq!(world.check(&absent), "fresh");
        }
    }

    /// H2: any other fact outside the root binds the patch to this machine.
    #[cfg(unix)]
    #[test]
    fn test_host_fact_next_to_a_local_fact_is_bound() {
        let world = Parents::new("rp-host-bound");
        for local in [world.fact(), (RawTraceKind::Content, world.cert.clone())] {
            let patch = world.capture(&[world.host_fact(), local]);
            assert_eq!(patch.v, READ_PATCH_PARENTS_VERSION);
            assert_eq!(patch.entries.len(), 2);
            assert!(patch.root.is_some() && patch.sandbox_roots.is_some());
            assert!(!patch.is_shareable());
            assert_eq!(world.check(&patch), "fresh");
        }
    }

    /// H3: what an exemption drops stays dropped next to a host fact alone.
    #[cfg(unix)]
    #[test]
    fn test_host_fact_triggers_no_other_rule() {
        let world = Parents::new("rp-host-trigger");
        let cargo_home = world.up.join(".cargo");
        fs::create_dir_all(cargo_home.join("bin")).unwrap();
        let at = world.up.join("current");
        fs::write(world.exempt.join("x"), b"x").unwrap();
        link(&world.exempt, &at);
        let alone = world.capture(&[world.host_fact()]);
        for dropped in [
            (RawTraceKind::Path, cargo_home),
            (RawTraceKind::Dir, world.up.clone()),
            (RawTraceKind::Content, at.join("x")),
        ] {
            let patch = world.capture(&[world.host_fact(), dropped.clone()]);
            assert_eq!(patch, alone, "{dropped:?}");
            // The same event does count next to a fact about this machine.
            let bound = world.capture(&[world.host_fact(), world.fact(), dropped]);
            assert!(bound.outside_root || bound.entries.len() > 2, "{bound:?}");
        }
    }

    /// H5: only the listed names, only as absent, and only in version 2.
    #[cfg(unix)]
    #[test]
    fn test_only_host_facts_are_shareable() {
        let world = Parents::new("rp-host-share");
        let plain = world.capture(&[]);
        let patch = |v, entries: &[ReadPatchEntry]| ReadPatch {
            v,
            entries: entries.to_vec(),
            ..plain.clone()
        };
        let absent = |path: &str| ReadPatchEntry::Absent { path: path.into() };
        let inside = absent("src/x");
        let host = [absent("/include"), absent("/opt/rh"), inside.clone()];
        assert!(patch(1, std::slice::from_ref(&inside)).is_shareable());
        assert!(patch(2, std::slice::from_ref(&inside)).is_shareable());
        assert!(patch(2, &host).is_shareable());
        for v in [1, 3, 4] {
            assert!(!patch(v, &host).is_shareable(), "version {v}");
        }
        assert!(!patch(3, &[]).is_shareable());
        let path = || "/opt/rh".to_string();
        for forged in [
            absent("/opt/rh/x"),
            absent("/opt/rh/"),
            absent("/var/ssl"),
            absent("/Cargo.toml"),
            ReadPatchEntry::DirExists { path: path() },
            ReadPatchEntry::File {
                path: path(),
                blob: "11".repeat(32),
            },
            ReadPatchEntry::Dir {
                path: path(),
                digest: "11".repeat(32),
            },
            ReadPatchEntry::Symlink {
                path: path(),
                target: "x".into(),
            },
        ] {
            let entries = [host[0].clone(), forged];
            assert!(!patch(2, &entries).is_shareable(), "{entries:?}");
        }
    }

    /// P18.
    #[cfg(unix)]
    #[test]
    fn test_dropped_links_count_next_to_a_fact() {
        let world = Parents::new("rp-parent-other-link");
        fs::write(world.ws.join("x"), b"x").unwrap();
        fs::write(world.exempt.join("x"), b"x").unwrap();
        let at = world.up.join("current");
        for target in [&world.ws, &world.exempt] {
            link(target, &at);
            let read = (RawTraceKind::Content, at.join("x"));
            let alone = world.capture(std::slice::from_ref(&read));
            assert!(!alone.outside_root, "{alone:?}");
            let patch = world.capture(&[read, world.fact()]);
            fs::remove_file(&at).unwrap();
            assert_eq!(world.check(&patch), "outside_root", "{target:?}");
        }
    }

    /// P19: an absent certificate directory is a fact like any other.
    #[cfg(unix)]
    #[test]
    fn test_a_certificate_fact_triggers_the_same_rules() {
        let world = Parents::new("rp-parent-trigger");
        let cert = (RawTraceKind::Content, world.cert.clone());
        let cargo_home = world.up.join(".cargo");
        fs::create_dir_all(cargo_home.join("bin")).unwrap();

        let held = world.capture(&[cert.clone(), (RawTraceKind::Path, cargo_home.clone())]);
        assert_eq!(world.check(&held), "fresh");
        fs::remove_dir_all(&cargo_home).unwrap();
        assert_eq!(world.check(&held), "dir_missing");

        let listed = world.capture(&[cert, (RawTraceKind::Dir, world.up.clone())]);
        assert_eq!(world.check(&listed), "outside_root");
    }

    #[test]
    fn test_outside_root_samples_cap_order_and_legacy_deser() {
        let dir = xqua_test_support::scratch("rp-outside-samples");
        let ws = dir.join("ws");
        let scratch = dir.join("scratch");
        let home = dir.join("home");
        fs::create_dir_all(&ws).expect("ws");
        fs::create_dir_all(&scratch).expect("scratch");
        fs::create_dir_all(&home).expect("home");
        fs::write(ws.join("in.txt"), b"ok").expect("in");
        let sentinel = scratch.join("sentinel");
        fs::write(&sentinel, b"s").expect("sentinel");
        let t0 = clean_clock_for(&sentinel);
        let empty = BTreeMap::new();

        // Clean patch: empty outside_root_samples omitted in serialized JSON.
        let clean_cap = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: ws
                        .join("in.txt")
                        .to_string_lossy()
                        .into_owned()
                        .into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &empty, t0),
        )
        .expect("clean");
        let clean_patch = clean_cap.patch.expect("clean patch");
        assert!(!clean_patch.outside_root);
        assert!(clean_patch.outside_root_samples.is_empty());
        let json_str = serde_json::to_string(&clean_patch).expect("serialize");
        assert!(!json_str.contains("outside_root_samples"));

        // External paths outside ws, scratch, and home: sorted, deduplicated, and
        // capped at MAX_OUTSIDE_ROOT_SAMPLES.
        let ext_dir = canonicalize_lenient(&dir.join("ext"));
        let mut ext_events = Vec::new();
        for name in [
            "z_ext.txt",
            "a_ext.txt",
            "a_ext.txt",
            "d_ext.txt",
            "b_ext.txt",
            "c_ext.txt",
        ] {
            ext_events.push(RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: ext_dir
                    .join(name)
                    .to_string_lossy()
                    .into_owned()
                    .into_bytes(),
            });
        }
        let ext_cap = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: ext_events,
            },
            ReadPatchMode::Auto,
            &cfg(&ws, &scratch, &home, &[], &[], &empty, t0),
        )
        .expect("ext");
        let ext_patch = ext_cap.patch.expect("ext patch");
        assert!(ext_patch.outside_root);
        let expected_samples: Vec<String> = ["a_ext.txt", "b_ext.txt", "c_ext.txt", "d_ext.txt"]
            .into_iter()
            .map(|name| ext_dir.join(name).to_string_lossy().into_owned())
            .collect();
        assert_eq!(ext_patch.outside_root_samples, expected_samples);

        // Legacy v0.4.1 ReadPatch JSON without outside_root_samples or impurity fields deserializes cleanly.
        let legacy = r#"{"v":1,"backend":"seccomp-trace-v1","entries":[],"outside_root":false,"racy":false}"#;
        let decoded: ReadPatch = serde_json::from_str(legacy).expect("legacy deser");
        assert!(decoded.outside_root_samples.is_empty());
        assert!(!decoded.unexpected_writes);
        assert!(decoded.unexpected_write_samples.is_empty());
        assert!(!decoded.network_attempts);
        assert!(decoded.network_attempt_samples.is_empty());
        assert!(!decoded.nondet_probes);
        assert!(decoded.nondet_probe_samples.is_empty());
        assert!(!json_str.contains("unexpected_writes"));
        assert!(!json_str.contains("network_attempts"));
        assert!(!json_str.contains("nondet_probes"));
    }

    #[test]
    fn test_impurity_sensing_writes_net_nondet_and_home_exemption() {
        let dir = xqua_test_support::scratch("rp-impurities");
        let ws = dir.join("ws");
        let target_tmp = ws.join("target/tmp");
        let home = dir.join("home");
        let scratch = home.join("build/scratch/t1/tmp");
        let ro_vendor = home.join("build/vendor");
        fs::create_dir_all(&target_tmp).expect("target_tmp");
        fs::create_dir_all(&scratch).expect("scratch");
        fs::create_dir_all(&ro_vendor).expect("vendor");
        fs::write(ws.join("data.txt"), b"ok").expect("data");
        fs::write(ro_vendor.join("lib.rs"), b"// lib").expect("vendor lib");
        let home_secret_dir = home.join("state");
        fs::create_dir_all(&home_secret_dir).expect("home state");
        fs::write(home_secret_dir.join("secret.json"), b"{}").expect("secret");
        let t0 = clean_clock_for(&ws.join("data.txt"));
        let empty = BTreeMap::new();
        let rw_dirs = [scratch.as_path(), target_tmp.as_path()];
        let excludes = [PathBuf::from("target/tmp")];
        let allowed_ro = [ro_vendor.clone()];

        let test_cfg = NormalizeConfig {
            root: &ws,
            scratch_dir: &scratch,
            home_root: &home,
            exclude_under_root: &excludes,
            record_output_reads: false,
            allowed_external_ro: &allowed_ro,
            allowed_rw_dirs: &rw_dirs,
            exempt_home_root: false,
            sense_impurities: true,
            sysfs: SysfsReads::Impure,
            pre_output_parent_stats: &empty,
            t0,
            staged_snapshots: None,
            looks: None,
            crate_reads: None,
        };

        // 1. Clean run: writes in scratch/target_tmp, /dev/null, allowed unix sock in scratch,
        // allowed system/proc paths (/proc/self/maps, /proc/thread-self/stat, /etc/localtime,
        // /etc/ld.so.cache, /dev/urandom, /dev/zero), and allowed_ro vendor read all stay clean.
        let mut clean_events = vec![
            RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: ws
                    .join("data.txt")
                    .to_string_lossy()
                    .into_owned()
                    .into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: ro_vendor
                    .join("lib.rs")
                    .to_string_lossy()
                    .into_owned()
                    .into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::WriteMutation,
                abs_path: scratch
                    .join("out.txt")
                    .to_string_lossy()
                    .into_owned()
                    .into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::WriteMutation,
                abs_path: target_tmp
                    .join("it.txt")
                    .to_string_lossy()
                    .into_owned()
                    .into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::NetAttempt,
                abs_path: format!("unix-path:{}", scratch.join("ipc.sock").display()).into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::NetAttempt,
                abs_path: format!("unix-path:{}", target_tmp.join("ipc2.sock").display())
                    .into_bytes(),
            },
        ];
        if cfg!(target_os = "linux") {
            clean_events.extend([
                RawTraceEvent {
                    kind: RawTraceKind::WriteMutation,
                    abs_path: b"/dev/null".to_vec(),
                },
                RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: b"/proc/self/maps".to_vec(),
                },
                RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: b"/proc/thread-self/stat".to_vec(),
                },
                RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: b"/etc/ld.so.cache".to_vec(),
                },
                RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: b"/etc/localtime".to_vec(),
                },
                RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: b"/dev/urandom".to_vec(),
                },
                RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: b"/dev/zero".to_vec(),
                },
            ]);
        }
        let clean = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: clean_events,
            },
            ReadPatchMode::Auto,
            &test_cfg,
        )
        .expect("clean");
        let clean_patch = clean.patch.expect("clean patch");
        assert!(!clean_patch.outside_root);
        assert!(!clean_patch.racy);
        assert!(!clean_patch.unexpected_writes);
        assert!(!clean_patch.network_attempts);
        assert!(!clean_patch.nondet_probes);

        // 2. Non-exempt home access sets outside_root = true when exempt_home_root == false.
        let home_leak = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: home_secret_dir
                        .join("secret.json")
                        .to_string_lossy()
                        .into_owned()
                        .into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &test_cfg,
        )
        .expect("home_leak");
        assert!(home_leak.patch.expect("home leak patch").outside_root);

        // 2b. Absent external .terminfo probe is ignored, while existing .terminfo triggers outside_root.
        let ext_terminfo = dir.join("user_home/.terminfo");
        let absent_terminfo = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: ext_terminfo
                        .join("x/xterm-256color")
                        .to_string_lossy()
                        .into_owned()
                        .into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &test_cfg,
        )
        .expect("absent_terminfo");
        assert!(
            !absent_terminfo
                .patch
                .expect("absent terminfo patch")
                .outside_root
        );

        fs::create_dir_all(ext_terminfo.join("x")).expect("create terminfo");
        fs::write(ext_terminfo.join("x/xterm-256color"), b"data").expect("write terminfo");
        let existing_terminfo = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: vec![RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: ext_terminfo
                        .join("x/xterm-256color")
                        .to_string_lossy()
                        .into_owned()
                        .into_bytes(),
                }],
            },
            ReadPatchMode::Auto,
            &test_cfg,
        )
        .expect("existing_terminfo");
        assert!(
            existing_terminfo
                .patch
                .expect("existing terminfo patch")
                .outside_root
        );

        // 3. Unexpected writes (workspace file + fd:<n>), network attempts (inet, abstract unix,
        // outside unix path), and nondet probes (io_uring, and on Unix /proc/uptime,
        // /etc/machine-id, /proc/sys/kernel/random/boot_id) all set flags and make
        // verify_read_patch return Stale.
        let mut impure_events = vec![
            RawTraceEvent {
                kind: RawTraceKind::WriteMutation,
                abs_path: ws
                    .join("dirty.txt")
                    .to_string_lossy()
                    .into_owned()
                    .into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::WriteMutation,
                abs_path: b"fd:7".to_vec(),
            },
            RawTraceEvent {
                kind: RawTraceKind::NetAttempt,
                abs_path: b"socket:af_inet".to_vec(),
            },
            RawTraceEvent {
                kind: RawTraceKind::NetAttempt,
                abs_path: b"unix:abstract".to_vec(),
            },
            RawTraceEvent {
                kind: RawTraceKind::NetAttempt,
                abs_path: format!("unix-path:{}", ws.join("escape.sock").display()).into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::NondetProbe,
                abs_path: b"io_uring".to_vec(),
            },
        ];
        if cfg!(target_os = "linux") {
            impure_events.extend([
                RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: b"/proc/uptime".to_vec(),
                },
                RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: b"/etc/machine-id".to_vec(),
                },
                RawTraceEvent {
                    kind: RawTraceKind::Path,
                    abs_path: b"/proc/sys/kernel/random/boot_id".to_vec(),
                },
            ]);
        }
        let impure = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: impure_events,
            },
            ReadPatchMode::Auto,
            &test_cfg,
        )
        .expect("impure");
        let impure_patch = impure.patch.expect("impure patch");
        assert!(impure_patch.unexpected_writes);
        assert!(
            impure_patch
                .unexpected_write_samples
                .iter()
                .any(|s| s == "fd:7")
        );
        assert!(impure_patch.network_attempts);
        assert!(
            impure_patch
                .network_attempt_samples
                .iter()
                .any(|s| s == "socket:af_inet")
        );
        assert!(
            impure_patch
                .network_attempt_samples
                .iter()
                .any(|s| s == "unix:abstract")
        );
        assert!(
            impure_patch
                .network_attempt_samples
                .iter()
                .any(|s| s.starts_with("unix:") && s.contains("escape.sock"))
        );
        assert!(impure_patch.nondet_probes);
        assert!(
            impure_patch
                .nondet_probe_samples
                .iter()
                .any(|s| s == "io_uring")
        );
        if cfg!(target_os = "linux") {
            assert!(
                impure_patch
                    .nondet_probe_samples
                    .iter()
                    .any(|s| s == "/proc/uptime")
            );
            assert!(
                impure_patch
                    .nondet_probe_samples
                    .iter()
                    .any(|s| s == "/etc/machine-id")
            );
            assert!(
                impure_patch
                    .nondet_probe_samples
                    .iter()
                    .any(|s| s == "/proc/sys/kernel/random/boot_id")
            );
        }

        assert_eq!(
            verify_read_patch(&ws, &impure_patch, &mut |_| Ok(None), &mut |_| Ok(None))
                .expect("verify"),
            ReadPatchVerification::Stale {
                reason: "unexpected_writes".to_string(),
                path: impure_patch.unexpected_write_samples.first().cloned(),
            }
        );
        let net_only = ReadPatch {
            unexpected_writes: false,
            unexpected_write_samples: Vec::new(),
            ..impure_patch.clone()
        };
        assert_eq!(
            verify_read_patch(&ws, &net_only, &mut |_| Ok(None), &mut |_| Ok(None))
                .expect("verify"),
            ReadPatchVerification::Stale {
                reason: "network_attempts".to_string(),
                path: net_only.network_attempt_samples.first().cloned(),
            }
        );
        let nondet_only = ReadPatch {
            network_attempts: false,
            network_attempt_samples: Vec::new(),
            ..net_only
        };
        assert_eq!(
            verify_read_patch(&ws, &nondet_only, &mut |_| Ok(None), &mut |_| Ok(None))
                .expect("verify"),
            ReadPatchVerification::Stale {
                reason: "nondet_probes".to_string(),
                path: nondet_only.nondet_probe_samples.first().cloned(),
            }
        );
    }

    #[test]
    fn test_staged_snapshots_racy_suppression_unshared_vs_hardlink_and_parent_dir() {
        let dir = xqua_test_support::scratch("rp-staged-snaps");
        let stage = dir.join("stage");
        let in_dir = stage.join("in");
        let sub_dir = in_dir.join("sub");
        let home = dir.join("home");
        let scratch = home.join("scratch");
        fs::create_dir_all(&sub_dir).expect("sub_dir");
        fs::create_dir_all(&scratch).expect("scratch");
        let a_path = sub_dir.join("a.txt");
        fs::write(&a_path, b"alpha").expect("write a");
        let b_path = in_dir.join("b.txt");
        fs::write(&b_path, b"beta").expect("write b");

        let a_st = file_stat(&a_path).expect("stat a").expect("a exists");
        let b_st = file_stat(&b_path).expect("stat b").expect("b exists");
        let a_blob = hash_regular_file_blob(&a_path)
            .expect("hash a")
            .expect("a blob");
        let b_blob = hash_regular_file_blob(&b_path)
            .expect("hash b")
            .expect("b blob");

        let racy_t0 = CaptureClock {
            dev: a_st.dev,
            mtime_ns: a_st.mtime_ns.max(b_st.mtime_ns) + 100_000,
            t0_wall_ns: a_st.mtime_ns.max(b_st.mtime_ns) + 100_000,
        };
        let empty = BTreeMap::new();
        let events = vec![
            RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: a_path.to_string_lossy().into_owned().into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::Dir,
                abs_path: in_dir.to_string_lossy().into_owned().into_bytes(),
            },
            RawTraceEvent {
                kind: RawTraceKind::Path,
                abs_path: sub_dir.to_string_lossy().into_owned().into_bytes(),
            },
        ];

        // 1. All unshared + matching stat+blob suppresses racy on file, Dir(in), and DirExists(in/sub).
        let mut unshared_snaps = BTreeMap::new();
        unshared_snaps.insert(
            "in/sub/a.txt".to_string(),
            StagedSnapshot {
                blob: a_blob.clone(),
                dev: a_st.dev,
                ino: a_st.ino,
                size: a_st.size,
                mtime_ns: a_st.mtime_ns,
                ctime_ns: a_st.ctime_ns,
                unshared: true,
            },
        );
        unshared_snaps.insert(
            "in/b.txt".to_string(),
            StagedSnapshot {
                blob: b_blob.clone(),
                dev: b_st.dev,
                ino: b_st.ino,
                size: b_st.size,
                mtime_ns: b_st.mtime_ns,
                ctime_ns: b_st.ctime_ns,
                unshared: true,
            },
        );
        let mut c = cfg(&stage, &scratch, &home, &[], &[], &empty, racy_t0);
        c.staged_snapshots = Some(&unshared_snaps);
        let clean = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: events.clone(),
            },
            ReadPatchMode::Auto,
            &c,
        )
        .expect("materialize unshared");
        assert!(!clean.patch.expect("patch").racy);

        // 2. If any staged snapshot has unshared == false (hardlink fallback), racy is NOT suppressed.
        let mut mixed_snaps = unshared_snaps.clone();
        mixed_snaps.get_mut("in/b.txt").unwrap().unshared = false;
        c.staged_snapshots = Some(&mixed_snaps);
        let mixed = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: events.clone(),
            },
            ReadPatchMode::Auto,
            &c,
        )
        .expect("materialize mixed");
        assert!(mixed.patch.expect("patch").racy);

        // 3. Matching blob alone with changed mtime/ino/size/ctime sets racy = true (ABA safe).
        let mut bad_stat_snaps = unshared_snaps.clone();
        bad_stat_snaps.get_mut("in/sub/a.txt").unwrap().ino = a_st.ino.wrapping_add(1);
        c.staged_snapshots = Some(&bad_stat_snaps);
        let bad_stat = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events: events.clone(),
            },
            ReadPatchMode::Auto,
            &c,
        )
        .expect("materialize bad stat");
        assert!(bad_stat.patch.expect("patch").racy);

        let mut bad_blob_snaps = unshared_snaps.clone();
        bad_blob_snaps.get_mut("in/sub/a.txt").unwrap().blob = "0".repeat(64);
        c.staged_snapshots = Some(&bad_blob_snaps);
        let bad_blob = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events,
            },
            ReadPatchMode::Auto,
            &c,
        )
        .expect("materialize bad blob");
        assert!(bad_blob.patch.expect("patch").racy);
    }

    #[test]
    fn test_capture_confined_manifest_skips_git_and_catches_symlink_escape() {
        let dir = xqua_test_support::scratch("rp-confined-manifest");
        let ws = dir.join("ws");
        let src = ws.join("src");
        let git = ws.join(".git");
        let excluded = ws.join("target/tmp");
        fs::create_dir_all(&src).expect("src");
        fs::create_dir_all(&git).expect("git");
        fs::create_dir_all(&excluded).expect("excluded");
        let lib = src.join("lib.rs");
        fs::write(&lib, b"pub fn ok() {}").expect("lib");
        fs::write(git.join("HEAD"), b"ref: refs/heads/main\n").expect("head");
        fs::write(excluded.join("scratch.tmp"), b"tmp").expect("tmp");
        let outside_file = dir.join("outside.txt");
        fs::write(&outside_file, b"secret").expect("outside");

        let t0 = clean_clock_for(&lib);
        let cap = capture_confined_manifest(
            &ws,
            &[
                PathBuf::from("src"),
                PathBuf::from(".git"),
                PathBuf::from("missing.cfg"),
            ],
            &[PathBuf::from("target/tmp")],
            t0,
        )
        .expect("confined capture");
        assert_eq!(cap.status, ReadPatchStatus::Confined);
        assert_eq!(cap.backend, ReadPatchBackend::ConfinedSeatbeltV1);
        let patch = cap.patch.expect("patch");
        assert_eq!(patch.backend, "confined-seatbelt-v1");
        assert!(!patch.outside_root);
        assert!(!patch.racy);
        assert!(
            patch
                .entries
                .iter()
                .any(|e| matches!(e, ReadPatchEntry::File { path, .. } if path == "src/lib.rs"))
        );
        assert!(
            patch
                .entries
                .iter()
                .any(|e| matches!(e, ReadPatchEntry::Dir { path, .. } if path == "src"))
        );
        assert!(
            patch
                .entries
                .iter()
                .any(|e| matches!(e, ReadPatchEntry::Absent { path } if path == "missing.cfg"))
        );
        assert!(!patch.entries.iter().any(|e| e.path().starts_with(".git")));

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_file, src.join("escape.txt")).expect("symlink");
            let esc = capture_confined_manifest(&ws, &[PathBuf::from("src")], &[], t0)
                .expect("escape capture");
            assert_eq!(esc.status, ReadPatchStatus::Confined);
            let esc_patch = esc.patch.expect("esc patch");
            assert!(esc_patch.outside_root);
            assert!(
                esc_patch
                    .outside_root_samples
                    .iter()
                    .any(|s| s.contains("escape.txt"))
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_git_config_change_runs_script() {
        let world = Parents::new("rp-git-config");
        let home_a = world.up.join("home_a");
        let home_b = world.up.join("home_b");
        let xdg_a = world.up.join("xdg_a");
        fs::create_dir_all(home_a.join(".config/git")).expect("home_a");
        fs::create_dir_all(&home_b).expect("home_b");
        fs::create_dir_all(xdg_a.join("git")).expect("xdg_a");

        let mut env_a = BTreeMap::new();
        env_a.insert("HOME".to_string(), home_a.to_str().unwrap().to_string());
        let cfgs_a = user_git_config_paths(&env_a);
        assert_eq!(cfgs_a.len(), 2);

        let gitconfig_a = home_a.join(".gitconfig");
        let xdg_default_a = home_a.join(".config/git/config");

        let sb_a = UnitSandbox {
            label: "landlock-v4",
            policy: None,
            git_configs: &cfgs_a,
            worktree_git_dirs: &[],
        };
        // 1. Initially absent -> recorded as Absent, v=4, root-bound, not shareable.
        let p_absent = world.capture_in(
            &[
                (RawTraceKind::Content, gitconfig_a.clone()),
                (RawTraceKind::Content, xdg_default_a.clone()),
            ],
            MARGIN_NS * 10,
            sb_a,
        );
        assert_eq!(p_absent.v, READ_PATCH_GIT_CONFIG_VERSION);
        assert!(p_absent.is_root_bound());
        assert!(!p_absent.is_shareable());
        assert!(!p_absent.outside_root);
        assert_eq!(check_in(&world.ws, &p_absent, Some(sb_a)), "fresh");

        // 2. Creating ~/.gitconfig makes the absent patch stale.
        fs::write(&gitconfig_a, "[user]\nname = a\n").expect("write gitconfig");
        assert_eq!(check_in(&world.ws, &p_absent, Some(sb_a)), "absent_created");

        // 3. Capture with existing ~/.gitconfig -> fresh, then modify -> stale, then delete -> stale.
        let p_file = world.capture_in(
            &[(RawTraceKind::Content, gitconfig_a.clone())],
            MARGIN_NS * 10,
            sb_a,
        );
        assert_eq!(p_file.v, READ_PATCH_GIT_CONFIG_VERSION);
        assert_eq!(check_in(&world.ws, &p_file, Some(sb_a)), "fresh");

        fs::write(&gitconfig_a, "[user]\nname = b\n").expect("modify gitconfig");
        assert_eq!(check_in(&world.ws, &p_file, Some(sb_a)), "file_changed");

        fs::remove_file(&gitconfig_a).expect("remove gitconfig");
        assert_eq!(check_in(&world.ws, &p_file, Some(sb_a)), "file_changed");

        // 4. Changing HOME or XDG_CONFIG_HOME invalidates the cached patch.
        let mut env_b = BTreeMap::new();
        env_b.insert("HOME".to_string(), home_b.to_str().unwrap().to_string());
        let cfgs_b = user_git_config_paths(&env_b);
        let sb_b = UnitSandbox {
            label: "landlock-v4",
            policy: None,
            git_configs: &cfgs_b,
            worktree_git_dirs: &[],
        };
        assert_eq!(
            check_in(&world.ws, &p_absent, Some(sb_b)),
            "git_config_changed"
        );

        let mut env_xdg = BTreeMap::new();
        env_xdg.insert("HOME".to_string(), home_a.to_str().unwrap().to_string());
        env_xdg.insert(
            "XDG_CONFIG_HOME".to_string(),
            xdg_a.to_str().unwrap().to_string(),
        );
        let cfgs_xdg = user_git_config_paths(&env_xdg);
        assert!(cfgs_xdg.iter().any(|p| p.ends_with("xdg_a/git/config")));

        // 5. Replacing ~/.gitconfig with a symlink sets outside_root.
        let outside_target = world.up.join("outside.gitconfig");
        fs::write(&outside_target, "[user]\nname = link\n").expect("outside");
        std::os::unix::fs::symlink(&outside_target, &gitconfig_a).expect("symlink");
        let p_sym = world.capture_in(
            &[(RawTraceKind::Content, gitconfig_a.clone())],
            MARGIN_NS * 10,
            sb_a,
        );
        assert!(p_sym.outside_root);
    }

    #[cfg(unix)]
    #[test]
    fn test_worktree_git_dirs_tracked_and_invalidates() {
        let dir = xqua_test_support::scratch("rp-worktree-gitdir");
        let main_git = dir.join("repo/.git");
        let wt_git = main_git.join("worktrees/wt1");
        let ws = dir.join("wt1");
        fs::create_dir_all(main_git.join("refs/heads")).unwrap();
        fs::create_dir_all(&wt_git).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join(".git"), format!("gitdir: {}\n", wt_git.display())).unwrap();
        fs::write(wt_git.join("commondir"), "../..\n").unwrap();
        fs::write(wt_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(main_git.join("refs/heads/main"), "1111111\n").unwrap();

        let git_dirs = worktree_git_dirs(&ws);
        assert_eq!(git_dirs.len(), 2);

        let sb = UnitSandbox {
            label: "landlock-v4",
            policy: None,
            git_configs: &[],
            worktree_git_dirs: &git_dirs,
        };
        let world = Parents::new("rp-worktree-gitdir-world");
        let patch = world.capture_in(
            &[
                (RawTraceKind::Content, wt_git.join("HEAD")),
                (RawTraceKind::Content, main_git.join("refs/heads/main")),
            ],
            MARGIN_NS * 10,
            sb,
        );
        assert!(!patch.outside_root, "{patch:?}");
        assert!(patch.is_root_bound());
        assert_eq!(check_in(&world.ws, &patch, Some(sb)), "fresh");

        fs::write(main_git.join("refs/heads/main"), "2222222\n").unwrap();
        assert_eq!(check_in(&world.ws, &patch, Some(sb)), "file_changed");
    }

    #[cfg(unix)]
    #[test]
    fn test_worktree_git_dirs_relative_commondir_parent_traversal() {
        let dir = xqua_test_support::scratch("rp-worktree-commondir-dotdot");
        let main_git = dir.join("repo/.git");
        let wt_git = main_git.join("worktrees/wt1");
        let ws = dir.join("wt1");
        fs::create_dir_all(main_git.join("refs/heads/chore")).unwrap();
        fs::create_dir_all(&wt_git).unwrap();
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join(".git"), format!("gitdir: {}\n", wt_git.display())).unwrap();
        fs::write(wt_git.join("commondir"), "../..\n").unwrap();
        fs::write(wt_git.join("HEAD"), "ref: refs/heads/chore/wt-test\n").unwrap();
        fs::write(main_git.join("refs/heads/chore/wt-test"), "1111111\n").unwrap();

        let git_dirs = worktree_git_dirs(&ws);
        assert_eq!(git_dirs.len(), 2);

        let sb = UnitSandbox {
            label: "landlock-v4",
            policy: None,
            git_configs: &[],
            worktree_git_dirs: &git_dirs,
        };
        let world = Parents::new("rp-worktree-dotdot-world");
        let patch = world.capture_in(
            &[
                (RawTraceKind::Path, wt_git.clone()),
                (RawTraceKind::Content, wt_git.join("HEAD")),
                (RawTraceKind::Content, wt_git.join("commondir")),
                (
                    RawTraceKind::Content,
                    wt_git.join("../..").join("refs/heads/chore/wt-test"),
                ),
                (
                    RawTraceKind::Content,
                    wt_git.join("../..").join("packed-refs"),
                ),
            ],
            MARGIN_NS * 10,
            sb,
        );
        assert!(!patch.outside_root, "{patch:?}");
        assert!(patch.is_root_bound());
        assert_eq!(check_in(&world.ws, &patch, Some(sb)), "fresh");

        fs::write(main_git.join("refs/heads/chore/wt-test"), "2222222\n").unwrap();
        assert_eq!(check_in(&world.ws, &patch, Some(sb)), "file_changed");

        // Missing directory before `..` must fail closed as outside_root.
        let bad_missing = world.capture_in(
            &[(
                RawTraceKind::Content,
                wt_git.join("missing/../../refs/heads/chore/wt-test"),
            )],
            MARGIN_NS * 10,
            sb,
        );
        assert!(bad_missing.outside_root, "{bad_missing:?}");

        // Symlinked ref must fail closed as outside_root.
        let target = dir.join("outside.ref");
        fs::write(&target, "3333333\n").unwrap();
        let sym_ref = main_git.join("refs/heads/chore/sym-ref");
        std::os::unix::fs::symlink(&target, &sym_ref).unwrap();
        let bad_sym = world.capture_in(
            &[(
                RawTraceKind::Content,
                wt_git.join("../..").join("refs/heads/chore/sym-ref"),
            )],
            MARGIN_NS * 10,
            sb,
        );
        assert!(bad_sym.outside_root, "{bad_sym:?}");
    }

    #[test]
    fn test_record_output_reads_distinguishes_preexisting_from_written_tmp() {
        let dir = xqua_test_support::scratch("rp-output-reads");
        let ws = dir.join("ws");
        let scratch = dir.join("scratch");
        let home = dir.join("home");
        let tmp = ws.join("target/tmp");
        fs::create_dir_all(&tmp).expect("tmp");
        fs::create_dir_all(&scratch).expect("scratch");
        fs::create_dir_all(&home).expect("home");
        let preexisting = tmp.join("seed.txt");
        let self_written = tmp.join("out.txt");
        fs::write(&preexisting, b"seed").expect("write seed");
        fs::write(&self_written, b"old").expect("write out");
        let t0 = clean_clock_for(&preexisting);
        let excludes = [PathBuf::from("target/tmp")];
        let empty = BTreeMap::new();
        let rw_dirs = [scratch.as_path(), tmp.as_path()];
        let cfg = NormalizeConfig {
            root: &ws,
            scratch_dir: &scratch,
            home_root: &home,
            exclude_under_root: &excludes,
            record_output_reads: true,
            allowed_external_ro: &[],
            allowed_rw_dirs: &rw_dirs,
            exempt_home_root: false,
            sense_impurities: true,
            sysfs: SysfsReads::Impure,
            pre_output_parent_stats: &empty,
            t0,
            staged_snapshots: None,
            looks: None,
            crate_reads: None,
        };
        let events = vec![
            RawTraceEvent {
                kind: RawTraceKind::Content,
                abs_path: preexisting.to_string_lossy().as_bytes().to_vec(),
            },
            RawTraceEvent {
                kind: RawTraceKind::WriteCreate,
                abs_path: self_written.to_string_lossy().as_bytes().to_vec(),
            },
            RawTraceEvent {
                kind: RawTraceKind::Content,
                abs_path: self_written.to_string_lossy().as_bytes().to_vec(),
            },
        ];
        let cap = materialize_read_patch(
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 0,
                events,
            },
            ReadPatchMode::Auto,
            &cfg,
        )
        .expect("materialize");
        let patch = cap.patch.expect("patch");
        assert!(!patch.racy, "written-then-read tmp file must not mark racy");
        assert!(
            patch.entries.iter().any(
                |e| matches!(e, ReadPatchEntry::File { path, .. } if path == "target/tmp/seed.txt")
            ),
            "pre-existing tmp read must be recorded: {:?}",
            patch.entries
        );
        assert!(
            !patch.entries.iter().any(
                |e| matches!(e, ReadPatchEntry::File { path, .. } if path == "target/tmp/out.txt")
            ),
            "self-written tmp read must stay excluded: {:?}",
            patch.entries
        );
    }
}
