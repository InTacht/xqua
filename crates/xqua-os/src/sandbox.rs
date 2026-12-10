//! Sandbox policy types. Linux enforcement lives in `sys::landlock`.
//! These types stay free of `serde`; callers that speak JSON encode them.

use std::path::{Path, PathBuf};

/// How strictly a spawn applies the OS sandbox.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SandboxMode {
    /// Enforce when the kernel supports Landlock. Otherwise run and report
    /// `unsupported`.
    #[default]
    Auto,
    /// Refuse to spawn when the kernel cannot enforce the policy.
    Require,
    /// Do not apply Landlock.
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

/// What a spawn actually enforced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SandboxStatus {
    /// Landlock is enforced at this ABI. `net_enforced` is true when TCP
    /// bind and connect are denied.
    Enforced {
        /// Kernel ABI reported by `landlock_create_ruleset`.
        abi: u32,
        /// TCP restrictions are active.
        net_enforced: bool,
    },
    /// The kernel has no Landlock, or this is not Linux, under `Auto`.
    Unsupported,
    /// The caller set `SandboxMode::Off`.
    Off,
}

impl SandboxStatus {
    /// Receipt label: `landlock-vN`, `unsupported`, or `off`.
    pub fn label(&self) -> String {
        match self {
            SandboxStatus::Enforced { abi, .. } => format!("landlock-v{abi}"),
            SandboxStatus::Unsupported => "unsupported".to_string(),
            SandboxStatus::Off => "off".to_string(),
        }
    }

    /// True when Landlock was applied.
    pub fn is_enforced(&self) -> bool {
        matches!(self, SandboxStatus::Enforced { .. })
    }
}

/// Paths and network rights for one spawn.
///
/// Required RW paths must exist before the ruleset is built. Missing
/// optional RO paths are skipped. `network` allows TCP bind and connect
/// on ABI 4 and newer; `false` denies them.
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
    /// File-only read and write paths, such as `/dev/null`.
    pub rw_files: Vec<PathBuf>,
    /// Allow TCP bind and connect when the ABI supports network rules.
    pub network: bool,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            mode: SandboxMode::Auto,
            ro_paths: Vec::new(),
            rw_paths: Vec::new(),
            optional_ro_paths: Vec::new(),
            rw_files: Vec::new(),
            network: false,
        }
    }
}

/// `/dev/null`, the file-only RW path every sandboxed spawn gets.
pub fn dev_null() -> PathBuf {
    PathBuf::from("/dev/null")
}

/// Linux system trees a dynamic linker, libc, and rustc need.
/// Missing entries are optional and skipped on `ENOENT`.
pub fn system_optional_ro(network: bool) -> Vec<PathBuf> {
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

/// Directory a compiler or tool may read.
///
/// A rustup proxy that lives in `~/.cargo/bin` is not a toolchain. Granting
/// that directory would open the cargo home. The real toolchain is the
/// `toolchains/<name>` directory once `rustc` has been resolved.
pub fn toolchain_root(tool: &Path) -> Option<PathBuf> {
    let canon = std::fs::canonicalize(tool).ok()?;
    #[cfg(windows)]
    let canon = crate::simplify_windows_verbatim(canon);
    let components: Vec<_> = canon.components().collect();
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

fn is_broad_root(path: &Path) -> bool {
    matches!(
        path.as_os_str().to_str(),
        Some("/" | "/usr" | "/bin" | "/lib" | "/lib64" | "/lib32" | "/sbin")
    )
}

fn is_cargo_home(path: &Path) -> bool {
    path.file_name().and_then(|name| name.to_str()) == Some(".cargo")
}

fn is_home(path: &Path) -> bool {
    std::env::var_os("HOME").is_some_and(|home| path == Path::new(&home))
        || std::env::var_os("USERPROFILE").is_some_and(|home| path == Path::new(&home))
}
