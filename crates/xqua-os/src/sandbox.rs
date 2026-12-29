//! Sandbox policy types. Linux enforcement lives in `sys::landlock`, macOS
//! Seatbelt enforcement in `sys::seatbelt`, and Windows restricted-token and
//! Job Object restrictions in `sys::windows_sandbox`. These types stay free of
//! `serde`; callers that speak JSON encode them.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{Error, HeldDir, Result};

/// How strictly a spawn applies the OS sandbox.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SandboxMode {
    /// Enforce when the OS supports sandboxing (or apply partial fallback on
    /// Windows). Otherwise run and report `unsupported`.
    #[default]
    Auto,
    /// Refuse to spawn when the OS cannot enforce full FS + network policy.
    Require,
    /// Do not apply an OS sandbox.
    Off,
}

impl SandboxMode {
    /// Stable spelling: `auto`, `require`, or `off`.
    pub fn as_str(self) -> &'static str {
        match self {
            SandboxMode::Auto => "auto",
            SandboxMode::Require => "require",
            SandboxMode::Off => "off",
        }
    }

    /// Parse a config or CLI spelling.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(SandboxMode::Auto),
            "require" => Some(SandboxMode::Require),
            "off" => Some(SandboxMode::Off),
            _ => None,
        }
    }
}

/// Enforced OS sandbox backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxBackend {
    /// Linux Landlock ruleset at `abi`.
    Landlock {
        /// Kernel ABI reported by `landlock_create_ruleset`.
        abi: u32,
    },
    /// macOS Seatbelt (`sandbox_init`) profile.
    Seatbelt,
}

/// What an enforced sandbox does about the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetState {
    /// The network is open, or this system cannot close it.
    Unenforced,
    /// The machine's network is closed.
    Closed(ClosedNet),
}

impl NetState {
    /// `Closed` without an own loopback when `closed`, else `Unenforced`.
    pub fn without_loopback(closed: bool) -> Self {
        match closed {
            true => NetState::Closed(ClosedNet::NoLocalTcp(None)),
            false => NetState::Unenforced,
        }
    }
}

/// What a run with a closed network can still reach.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClosedNet {
    /// The run has its own network namespace: its processes reach each other over
    /// loopback, and no IP traffic leaves it.
    OwnLoopback,
    /// TCP bind and connect (all networking on Seatbelt) are denied, loopback
    /// included. Holds the reason when the caller asked for an own loopback.
    NoLocalTcp(Option<LoopbackError>),
}

/// Why a run has no own loopback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoopbackError {
    /// The step that failed.
    pub step: LoopbackStep,
    /// The OS error, or 0 when nothing was tried.
    pub errno: i32,
}

/// What a run needs for its own loopback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LoopbackStep {
    /// Not tried for root, which would lose its rights over files of other users.
    RootUser = 1,
    /// A standard stream is an internet socket, which keeps its network.
    InheritedSocket,
    /// Make the namespaces.
    Unshare,
    /// Give up `setgroups`.
    SetGroups,
    /// Keep the user id.
    UidMap,
    /// Keep the group id.
    GidMap,
    /// Set the loopback interface up.
    LoopbackUp,
}

impl LoopbackStep {
    #[cfg(target_os = "linux")]
    pub(crate) const ALL: [Self; 7] = [
        Self::RootUser,
        Self::InheritedSocket,
        Self::Unshare,
        Self::SetGroups,
        Self::UidMap,
        Self::GidMap,
        Self::LoopbackUp,
    ];

    /// The step with the number `code`, as it comes from the child.
    #[cfg(target_os = "linux")]
    pub(crate) fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|step| *step as u8 == code)
    }

    /// Stable name for messages and JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RootUser => "root user",
            Self::InheritedSocket => "standard stream is an internet socket",
            Self::Unshare => "unshare",
            Self::SetGroups => "setgroups",
            Self::UidMap => "uid_map",
            Self::GidMap => "gid_map",
            Self::LoopbackUp => "loopback up",
        }
    }
}

impl std::fmt::Display for LoopbackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.step.as_str())?;
        if self.errno != 0 {
            write!(f, ": {}", std::io::Error::from_raw_os_error(self.errno))?;
        }
        Ok(())
    }
}

/// What a spawn actually enforced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SandboxStatus {
    /// Full filesystem default-deny sandbox is enforced.
    Enforced {
        /// Enforcing OS backend.
        backend: SandboxBackend,
        /// What holds for the network.
        net: NetState,
    },
    /// Partial OS restriction fallback (not full filesystem/network containment).
    Fallback {
        /// Stable fallback label, such as `windows-restricted-v2`.
        kind: &'static str,
    },
    /// The OS cannot enforce sandboxing under `Auto`.
    Unsupported,
    /// The caller set `SandboxMode::Off`.
    Off,
}

impl SandboxStatus {
    /// Receipt label: `landlock-vN`, `seatbelt-v1`, `windows-restricted-v2`,
    /// `unsupported`, or `off`.
    pub fn label(&self) -> String {
        match self {
            SandboxStatus::Enforced {
                backend: SandboxBackend::Landlock { abi },
                ..
            } => format!("landlock-v{abi}"),
            SandboxStatus::Enforced {
                backend: SandboxBackend::Seatbelt,
                ..
            } => "seatbelt-v1".to_string(),
            SandboxStatus::Fallback { kind } => (*kind).to_string(),
            SandboxStatus::Unsupported => "unsupported".to_string(),
            SandboxStatus::Off => "off".to_string(),
        }
    }

    /// True when full OS filesystem sandboxing was applied.
    pub fn is_enforced(&self) -> bool {
        matches!(self, SandboxStatus::Enforced { .. })
    }

    /// True when the machine's network is closed: TCP bind and connect are denied
    /// (all networking on Seatbelt), or the run has only its own loopback.
    pub fn net_enforced(&self) -> bool {
        self.closed_net().is_some()
    }

    /// True when the run has its own loopback.
    pub fn own_loopback(&self) -> bool {
        self.closed_net() == Some(ClosedNet::OwnLoopback)
    }

    /// Why the run has no own loopback although the caller asked for one.
    pub fn loopback_error(&self) -> Option<LoopbackError> {
        match self.closed_net() {
            Some(ClosedNet::NoLocalTcp(error)) => error,
            _ => None,
        }
    }

    fn closed_net(&self) -> Option<ClosedNet> {
        match self {
            SandboxStatus::Enforced {
                net: NetState::Closed(net),
                ..
            } => Some(*net),
            _ => None,
        }
    }
}

/// True when `label` names an enforced OS sandbox (`landlock-vN` with `N >= 1`,
/// or `seatbelt-v1`). Partial fallbacks (`windows-restricted-v1`,
/// `windows-restricted-v2`), `unsupported`, `off`, and empty strings return `false`.
pub fn is_enforced_sandbox_label(label: &str) -> bool {
    if label == "seatbelt-v1" {
        return true;
    }
    label.strip_prefix("landlock-v").is_some_and(|rest| {
        !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
            && rest.parse::<u32>().is_ok_and(|abi| abi >= 1)
    })
}

/// Paths and network rights for one spawn.
///
/// Required RW paths must exist before the ruleset is built. Missing
/// optional RO paths are skipped. `network` allows TCP bind and connect
/// on ABI 4 and newer; `false` denies them, except inside an own loopback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxPolicy {
    /// Auto, require, or off.
    pub mode: SandboxMode,
    /// Read and execute. Directories cover their subtree.
    pub ro_paths: Vec<PathBuf>,
    /// Read, write, execute, create, unlink, and truncate.
    pub rw_paths: Vec<PathBuf>,
    /// Read and execute, skipped when the path is missing.
    pub optional_ro_paths: Vec<PathBuf>,
    /// Read and execute paths denied on macOS Seatbelt (emits both `file-read*`
    /// and `process-exec*` denies). Fails closed if missing or un-canonicalizable.
    pub deny_ro_paths: Vec<PathBuf>,
    /// Engine-computed read and execute allowlist paths (for example
    /// `target/deps` or `host/deps`) emitted after enclosing non-`.git` denies
    /// in `deny_ro_paths` on macOS Seatbelt. `.git` denies always stay last.
    pub ro_override_paths: Vec<PathBuf>,
    /// File-only read and write paths, such as `/dev/null`.
    pub rw_files: Vec<PathBuf>,
    /// Allow TCP bind and connect when the ABI supports network rules.
    pub network: bool,
    /// Ask for an own loopback while `network` is false. Only Linux has one, and only
    /// where the system allows it; [`SandboxStatus`] says whether the run got it.
    pub own_loopback: bool,
    /// Ask for a private pseudo-terminal namespace (`/dev/pts`, `/dev/ptmx`).
    /// On Linux, mounts a private `devpts` instance inside the child mount namespace
    /// when user namespaces are permitted.
    pub own_pty: bool,
    /// Open directories for entries of `ro_paths` and `rw_paths`, see
    /// [`SandboxPolicy::hold`].
    pub held_dirs: Vec<Arc<HeldDir>>,
}

impl SandboxPolicy {
    /// True when this policy asks for an own loopback and it would mean something.
    pub fn wants_own_loopback(&self) -> bool {
        self.own_loopback && !self.network && self.mode != SandboxMode::Off
    }

    /// True when this policy asks for a private PTY namespace.
    pub fn wants_own_pty(&self) -> bool {
        self.own_pty && self.mode != SandboxMode::Off
    }

    /// Give the access of the entry `dir.path()` of `ro_paths` or `rw_paths` to the
    /// directory that is open, not to what its path names at the start of the program.
    /// The start fails when the path names another directory by then. No effect
    /// without such an entry.
    ///
    /// `ceiling: Seatbelt rules are made from paths, so on macOS the directory can
    /// still change after that check, revisit: when Seatbelt accepts open files`.
    pub fn hold(&mut self, dir: impl Into<Arc<HeldDir>>) {
        let dir = dir.into();
        if self.lists(dir.path()) {
            self.held_dirs.push(dir);
        }
    }

    /// Open the canonical directory `path` and [`SandboxPolicy::hold`] it, when it is
    /// an entry and the policy applies a sandbox.
    pub fn hold_path(&mut self, path: &Path) -> Result<()> {
        if self.mode != SandboxMode::Off && self.lists(path) {
            let dir = HeldDir::open(path).map_err(|e| Error::from_io("sandbox.setup_failed", e))?;
            self.hold(dir);
        }
        Ok(())
    }

    /// The same rules for later use: an open directory uses up a file descriptor.
    pub fn without_held_dirs(&self) -> Self {
        Self {
            held_dirs: Vec::new(),
            ..self.clone()
        }
    }

    fn lists(&self, path: &Path) -> bool {
        self.rw_paths
            .iter()
            .chain(&self.ro_paths)
            .any(|entry| entry == path)
    }

    /// The open directory for the entry `path`.
    #[cfg(target_os = "linux")]
    pub(crate) fn held(&self, path: &Path) -> Option<&HeldDir> {
        self.held_dirs
            .iter()
            .map(Arc::as_ref)
            .find(|dir| dir.path() == path)
    }
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            mode: SandboxMode::Auto,
            ro_paths: Vec::new(),
            rw_paths: Vec::new(),
            optional_ro_paths: Vec::new(),
            deny_ro_paths: Vec::new(),
            ro_override_paths: Vec::new(),
            rw_files: Vec::new(),
            network: false,
            own_loopback: false,
            own_pty: false,
            held_dirs: Vec::new(),
        }
    }
}

/// `/dev/null`, the file-only RW path every sandboxed spawn gets.
pub fn dev_null() -> PathBuf {
    PathBuf::from("/dev/null")
}

/// System trees a dynamic linker, libc, and compiler toolchain need.
/// Missing entries are optional and skipped on `ENOENT`/`ENOTDIR`.
pub fn system_optional_ro(network: bool) -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let mut paths: Vec<PathBuf> = [
            "/System",
            "/System/Volumes/Preboot/Cryptexes",
            "/System/Library/Cryptexes",
            "/private/preboot",
            "/usr",
            "/bin",
            "/sbin",
            "/Library/Developer",
            "/Library/Frameworks",
            "/Library/Apple",
            "/Library/Preferences",
            "/Applications/Xcode.app",
            "/var/db/xcode_select_link",
            "/private/var/db/xcode_select_link",
            "/opt/homebrew",
            "/usr/local",
            "/private/etc",
            "/etc",
            "/private/var/db",
            "/var/db",
            "/private/var/select",
            "/var/select",
            "/dev/urandom",
            "/dev/zero",
            "/dev/random",
            "/dev/fd",
            "/dev/dtracehelper",
            "/dev/tty",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        fn push_xcode_contents(paths: &mut Vec<PathBuf>, candidate: &Path) {
            let resolved =
                std::fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
            if resolved.ends_with("Contents/Developer")
                && let Some(contents) = resolved.parent()
            {
                paths.push(contents.to_path_buf());
            }
        }
        push_xcode_contents(&mut paths, Path::new("/var/db/xcode_select_link"));
        for key in ["DEVELOPER_DIR", "SDKROOT"] {
            if let Some(val) = std::env::var_os(key)
                && !val.is_empty()
            {
                let path = PathBuf::from(val);
                if key == "DEVELOPER_DIR" {
                    push_xcode_contents(&mut paths, &path);
                }
                paths.push(path);
            }
        }
        if let Some(home) = std::env::var_os("HOME")
            && !home.is_empty()
        {
            let plist = PathBuf::from(home).join("Library/Preferences/com.apple.dt.Xcode.plist");
            // In the home of somebody else (`sudo -E`) it cannot be reached, and nothing
            // that runs in the sandbox could read it.
            let unreachable = std::fs::symlink_metadata(&plist)
                .is_err_and(|err| err.kind() == std::io::ErrorKind::PermissionDenied);
            if !unreachable {
                paths.push(plist);
            }
        }
        if network {
            for net_path in [
                "/private/var/run/mDNSResponder",
                "/var/run/mDNSResponder",
                "/private/etc/resolv.conf",
                "/var/run/resolv.conf",
            ] {
                paths.push(PathBuf::from(net_path));
            }
        }
        paths
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut paths = vec![
            "/usr",
            "/lib",
            "/lib64",
            "/lib32",
            "/bin",
            "/sbin",
            "/etc",
            "/proc",
            "/sys/devices/system/cpu",
            "/dev/urandom",
            "/dev/zero",
            "/dev/random",
        ];
        if network {
            paths.push("/run/systemd/resolve");
        }
        paths.into_iter().map(PathBuf::from).collect()
    }
}

fn eco_toolchain_root_from_components(
    components: &[std::path::Component<'_>],
) -> Option<Option<PathBuf>> {
    let mut acc = PathBuf::new();
    for (index, component) in components.iter().enumerate() {
        acc.push(component);
        if component.as_os_str() == "toolchains" {
            let next = components.get(index + 1)?;
            let eco = next.as_os_str();
            if eco != "js" && eco != "python" && eco != "go" {
                return None;
            }
            acc.push(next);
            let Some(tool) = components.get(index + 2) else {
                return Some(None);
            };
            if tool.as_os_str() == "bin" {
                return Some(None);
            }
            let Some(entry) = components.get(index + 3) else {
                return Some(None);
            };
            if components.get(index + 4).is_none() {
                return Some(None);
            }
            acc.push(tool);
            acc.push(entry);
            return Some(Some(acc));
        }
    }
    None
}

/// Directory a compiler or tool may read.
///
/// A rustup proxy that lives in `~/.cargo/bin` is not a toolchain. Granting
/// that directory would open the cargo home. The real toolchain is the
/// `toolchains/<name>` directory once `rustc` has been resolved. Adopted JS,
/// Python, and Go toolchains resolve one level deeper to
/// `toolchains/<js|python|go>/<tool>/<entry>`. A path that stops at
/// `toolchains/go` or `toolchains/go/<tool>` yields `Some(None)`.
pub fn toolchain_root(tool: &Path) -> Option<PathBuf> {
    let canon = std::fs::canonicalize(tool).ok()?;
    #[cfg(windows)]
    let canon = crate::simplify_windows_verbatim(canon);
    let components: Vec<_> = canon.components().collect();
    if let Some(eco_root) = eco_toolchain_root_from_components(&components) {
        return eco_root;
    }
    let mut acc = PathBuf::new();
    for (index, component) in components.iter().enumerate() {
        acc.push(component);
        if component.as_os_str() == "toolchains" {
            let name = components.get(index + 1)?;
            acc.push(name);
            return Some(acc);
        }
    }
    let parent = canon.parent()?;
    let parent_name = parent.file_name().and_then(|name| name.to_str());
    if parent_name != Some("bin") {
        if is_broad_root(parent) {
            return None;
        }
        return Some(parent.to_path_buf());
    }
    let root = parent.parent()?;
    if is_broad_root(root) || is_cargo_home(root) {
        return None;
    }
    if is_home(root) {
        return Some(parent.to_path_buf());
    }
    Some(root.to_path_buf())
}

/// The toolchain directory named by `tool` before symlink resolution.
///
/// A path toolchain's `bin/cargo` is often a symlink to rustup. `toolchain_root`
/// follows that link. `cargo` then execs `cargo-clippy` beside the symlink,
/// so the path toolchain directory has to be readable too. `~/.cargo` and
/// `$HOME` are never returned.
pub fn toolchain_link_root(tool: &Path) -> Option<PathBuf> {
    let components: Vec<_> = tool.components().collect();
    if let Some(eco_root) = eco_toolchain_root_from_components(&components) {
        return eco_root;
    }
    let parent = tool.parent()?;
    if parent.file_name().and_then(|name| name.to_str()) != Some("bin") {
        return None;
    }
    let root = parent.parent()?;
    if is_broad_root(root) || is_cargo_home(root) || is_home(root) {
        return None;
    }
    Some(root.to_path_buf())
}

/// Root of the unpacked read-only JS package store (`<home>/build/js/store`).
#[allow(dead_code)] // Re-exported from xqua-os crate root at shard join.
pub fn js_store_root(home_root: &Path) -> PathBuf {
    home_root.join("build/js/store")
}

/// Root of materialized virtual `node_modules` trees (`<home>/build/js/nm`).
#[allow(dead_code)] // Re-exported from xqua-os crate root at shard join.
pub fn js_nm_root(home_root: &Path) -> PathBuf {
    home_root.join("build/js/nm")
}

/// Root of unpacked read-only PyPI wheels (`<home>/build/py/store`).
pub fn py_store_root(home_root: &Path) -> PathBuf {
    home_root.join("build/py/store")
}

/// Root of materialized virtual Python environments (`<home>/build/py/envs`).
pub fn py_envs_root(home_root: &Path) -> PathBuf {
    home_root.join("build/py/envs")
}

/// Root of unpacked read-only Go modules (`<home>/build/go/store`).
pub fn go_store_root(home_root: &Path) -> PathBuf {
    home_root.join("build/go/store")
}

/// Root of read-only Go module caches (`<home>/build/go/modcache`).
pub fn go_modcache_root(home_root: &Path) -> PathBuf {
    home_root.join("build/go/modcache")
}

/// Root of ephemeral staged task sandboxes (`<home>/build/scratch/staged`).
pub fn staged_scratch_root(home_root: &Path) -> PathBuf {
    home_root.join("build/scratch/staged")
}

/// True for a broad `toolchains/go`, `toolchains/go/<tool>`, `build/go/store`,
/// `build/go/modcache`, or `build/go/modcache/<key>` mount.
pub fn is_wide_go_mount(path: &Path) -> bool {
    if path.ends_with("toolchains/go")
        || path.ends_with("build/go/store")
        || path.ends_with("build/go/modcache")
    {
        return true;
    }
    path.parent().is_some_and(|parent| {
        parent.ends_with("toolchains/go") || parent.ends_with("build/go/modcache")
    })
}

/// Fail closed with `go.sandbox_wide_mount` when `path` is a broad Go mount.
pub fn reject_wide_go_mount(path: &Path) -> Result<()> {
    if is_wide_go_mount(path) {
        Err(Error::operational(
            "go.sandbox_wide_mount",
            "sandbox refused a broad Go toolchain, store, or module cache mount",
        ))
    } else {
        Ok(())
    }
}

fn is_broad_root(path: &Path) -> bool {
    matches!(
        path.as_os_str().to_str(),
        Some(
            "/" | "/usr"
                | "/bin"
                | "/lib"
                | "/lib64"
                | "/lib32"
                | "/sbin"
                | "/System"
                | "/Library"
                | "/Applications"
        )
    )
}

fn is_cargo_home(path: &Path) -> bool {
    path.file_name().and_then(|name| name.to_str()) == Some(".cargo")
}

fn is_home(path: &Path) -> bool {
    std::env::var_os("HOME").is_some_and(|home| path == Path::new(&home))
        || std::env::var_os("USERPROFILE").is_some_and(|home| path == Path::new(&home))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_kept_for_later_hold_no_directory() {
        let dir = xqua_test_support::scratch("policy-held");
        let dir = crate::simplify_windows_verbatim(std::fs::canonicalize(dir).unwrap());
        let mut policy = SandboxPolicy {
            rw_paths: vec![dir.clone()],
            ..SandboxPolicy::default()
        };
        let open = Arc::new(HeldDir::open(&dir).unwrap());
        policy.hold(Arc::clone(&open));
        let kept = policy.without_held_dirs();
        assert_eq!((policy.held_dirs.len(), kept.held_dirs.len()), (1, 0));
        assert_eq!(kept.rw_paths, policy.rw_paths);
        drop(policy);
        assert_eq!(Arc::strong_count(&open), 1);
    }

    #[test]
    fn enforced_label_predicate_and_status_labels() {
        assert!(is_enforced_sandbox_label("landlock-v1"));
        assert!(is_enforced_sandbox_label("landlock-v4"));
        assert!(is_enforced_sandbox_label("seatbelt-v1"));
        assert!(!is_enforced_sandbox_label("landlock-v0"));
        assert!(!is_enforced_sandbox_label("landlock-v"));
        assert!(!is_enforced_sandbox_label("landlock-v4a"));
        assert!(!is_enforced_sandbox_label("windows-restricted-v1"));
        assert!(!is_enforced_sandbox_label("windows-restricted-v2"));
        assert!(!is_enforced_sandbox_label("unsupported"));
        assert!(!is_enforced_sandbox_label("off"));
        assert!(!is_enforced_sandbox_label(""));

        let sb = SandboxStatus::Enforced {
            backend: SandboxBackend::Seatbelt,
            net: NetState::without_loopback(true),
        };
        assert!(sb.is_enforced());
        assert_eq!(sb.label(), "seatbelt-v1");

        let fb = SandboxStatus::Fallback {
            kind: crate::WINDOWS_FALLBACK_LABEL,
        };
        assert!(!fb.is_enforced());
        assert_eq!(fb.label(), "windows-restricted-v2");
    }

    #[test]
    fn status_tells_the_closed_networks_apart() {
        let status = |net| SandboxStatus::Enforced {
            backend: SandboxBackend::Landlock { abi: 4 },
            net,
        };
        let error = LoopbackError {
            step: LoopbackStep::SetGroups,
            errno: 13,
        };
        let refused = NetState::Closed(ClosedNet::NoLocalTcp(Some(error)));
        for (net, enforced, own, why) in [
            (NetState::Unenforced, false, false, None),
            (NetState::Closed(ClosedNet::OwnLoopback), true, true, None),
            (NetState::without_loopback(true), true, false, None),
            (refused, true, false, Some(error)),
        ] {
            let status = status(net);
            assert_eq!(status.net_enforced(), enforced, "{net:?}");
            assert_eq!(status.own_loopback(), own, "{net:?}");
            assert_eq!(status.loopback_error(), why, "{net:?}");
            assert_eq!(status.label(), "landlock-v4", "the label never changes");
        }
        assert!(error.to_string().starts_with("setgroups: "), "{error}");
    }

    #[test]
    fn broad_roots_include_macos_system_trees() {
        assert!(is_broad_root(Path::new("/System")));
        assert!(is_broad_root(Path::new("/Library")));
        assert!(is_broad_root(Path::new("/Applications")));
    }

    #[test]
    fn js_toolchain_roots_narrow_to_single_entry() {
        let dir = xqua_test_support::scratch("sandbox-js-root");
        let rust_bin = dir.join("toolchains/1.97.1-x86_64/bin/rustc");
        let tsgo_bin =
            dir.join("toolchains/js/tsgo/7.0.2-linux-x64-0123456789abcdef/package/lib/tsc");
        let node_bin = dir.join("toolchains/js/node/22.11.0-linux-x64-fedcba9876543210/bin/node");
        let bad_js_bin = dir.join("toolchains/js/bin/node");
        for path in [&rust_bin, &tsgo_bin, &node_bin, &bad_js_bin] {
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(path, b"").expect("touch");
        }

        assert_eq!(
            toolchain_root(&rust_bin),
            Some(dir.join("toolchains/1.97.1-x86_64"))
        );
        assert_eq!(
            toolchain_root(&tsgo_bin),
            Some(dir.join("toolchains/js/tsgo/7.0.2-linux-x64-0123456789abcdef"))
        );
        assert_eq!(
            toolchain_root(&node_bin),
            Some(dir.join("toolchains/js/node/22.11.0-linux-x64-fedcba9876543210"))
        );
        assert_eq!(toolchain_root(&bad_js_bin), None);
        assert_eq!(toolchain_root(&dir.join("toolchains/js")), None);

        assert_eq!(
            toolchain_link_root(&tsgo_bin),
            Some(dir.join("toolchains/js/tsgo/7.0.2-linux-x64-0123456789abcdef"))
        );
        assert_eq!(
            toolchain_link_root(&node_bin),
            Some(dir.join("toolchains/js/node/22.11.0-linux-x64-fedcba9876543210"))
        );
        assert_eq!(toolchain_link_root(&bad_js_bin), None);

        assert_eq!(js_store_root(&dir), dir.join("build/js/store"));
        assert_eq!(js_nm_root(&dir), dir.join("build/js/nm"));

        let py_bin =
            dir.join("toolchains/python/ruff/0.8.4-x86_64-unknown-linux-gnu-0123456789abcdef/ruff");
        std::fs::create_dir_all(py_bin.parent().expect("parent")).expect("mkdir");
        std::fs::write(&py_bin, b"").expect("touch");
        assert_eq!(
            toolchain_root(&py_bin),
            Some(
                dir.join("toolchains/python/ruff/0.8.4-x86_64-unknown-linux-gnu-0123456789abcdef")
            )
        );
        assert_eq!(
            toolchain_link_root(&py_bin),
            Some(
                dir.join("toolchains/python/ruff/0.8.4-x86_64-unknown-linux-gnu-0123456789abcdef")
            )
        );
        assert_eq!(toolchain_root(&dir.join("toolchains/python")), None);
        assert_eq!(toolchain_root(&dir.join("toolchains/python/ruff")), None);
        assert_eq!(
            toolchain_link_root(&dir.join("toolchains/python/ruff")),
            None
        );
        assert_eq!(py_store_root(&dir), dir.join("build/py/store"));
        assert_eq!(py_envs_root(&dir), dir.join("build/py/envs"));

        let go_bin =
            dir.join("toolchains/go/go/1.22.5-x86_64-unknown-linux-gnu-0123456789abcdef/bin/go");
        std::fs::create_dir_all(go_bin.parent().expect("parent")).expect("mkdir");
        std::fs::write(&go_bin, b"").expect("touch");
        assert_eq!(
            toolchain_root(&go_bin),
            Some(dir.join("toolchains/go/go/1.22.5-x86_64-unknown-linux-gnu-0123456789abcdef"))
        );
        assert_eq!(toolchain_root(&dir.join("toolchains/go")), None);
        assert_eq!(toolchain_root(&dir.join("toolchains/go/go")), None);
        assert!(is_wide_go_mount(&dir.join("toolchains/go")));
        assert!(is_wide_go_mount(&dir.join("build/go/store")));
        assert!(is_wide_go_mount(&dir.join("build/go/modcache")));
        assert!(is_wide_go_mount(&dir.join("build/go/modcache/abc")));
        assert!(!is_wide_go_mount(&dir.join("build/go/store/pkg")));
        assert_eq!(
            reject_wide_go_mount(&dir.join("build/go/modcache"))
                .expect_err("wide")
                .code,
            "go.sandbox_wide_mount"
        );
        assert_eq!(go_store_root(&dir), dir.join("build/go/store"));
        assert_eq!(go_modcache_root(&dir), dir.join("build/go/modcache"));
        assert_eq!(staged_scratch_root(&dir), dir.join("build/scratch/staged"));
    }
}
