#![forbid(unsafe_code)]
//! Test-only fixtures.
//!
//! Every fixture lives outside the repository workspace (so nested Cargo and
//! Git discovery cannot escape into this repo), outside `std::env::temp_dir()`
//! (which `xqua-home` refuses with `home.in_tmp`), never under `~/.xqua`, and
//! never under an ambient `XQUA_HOME`. Tests pass the returned path to the
//! code and to child processes explicitly.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

mod cleanup;
mod mapped;
pub mod registry;

pub use mapped::MappedFile;

static COUNTER: AtomicU64 = AtomicU64::new(0);

// Keep scratch base directories short so `<base>/xt/<tag>-<pid>-<n>/home/run/xquad.sock`
// stays below the 107-byte Linux and 103-byte macOS Unix socket path limits.
const MAX_BASE_BYTES: usize = 48;

fn has_workspace_manifest(dir: &Path) -> bool {
    let manifest = dir.join("Cargo.toml");
    fs::read_to_string(&manifest).is_ok_and(|text| text.contains("[workspace]"))
}

fn find_workspace_from(start: PathBuf) -> Option<PathBuf> {
    let mut cur = fs::canonicalize(&start).unwrap_or(start);
    loop {
        if has_workspace_manifest(&cur) {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

fn workspace_root() -> PathBuf {
    let candidates = [
        std::env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from),
        std::env::current_dir().ok(),
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf)),
    ];
    for start in candidates.into_iter().flatten() {
        if let Some(root) = find_workspace_from(start) {
            return root;
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn is_usable_base(dir: &Path, ws: &Path, tmp: &Path) -> bool {
    dir.is_absolute() && !dir.starts_with(ws) && !dir.starts_with(tmp)
}

fn candidate_bases() -> Vec<PathBuf> {
    let mut bases = Vec::new();
    for var in ["CARGO_TARGET_DIR", "XDG_CACHE_HOME", "LOCALAPPDATA"] {
        if let Some(dir) = std::env::var_os(var).map(PathBuf::from) {
            bases.push(dir);
        }
    }
    if let Some(home) = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
    {
        bases.push(home.join(".cache"));
    }
    bases
}

fn scratch_root() -> PathBuf {
    let ws = workspace_root();
    let tmp = std::env::temp_dir();
    let tmp_canon = fs::canonicalize(&tmp).unwrap_or_else(|_| tmp.clone());
    let usable = |p: &Path| is_usable_base(p, &ws, &tmp) && is_usable_base(p, &ws, &tmp_canon);
    let candidates = candidate_bases();

    for dir in &candidates {
        if usable(dir) && dir.as_os_str().len() <= MAX_BASE_BYTES {
            return dir.join("xt");
        }
    }
    for dir in &candidates {
        if usable(dir) {
            return dir.join("xt");
        }
    }
    ws.join("target").join("xt")
}

/// A fresh scratch directory unique to this process and call.
///
/// The previous contents, if any, are removed before use. A later test process
/// removes the directory; that of a failed test stays for a day.
pub fn scratch(tag: &str) -> PathBuf {
    fresh(&scratch_root(), tag)
}

fn fresh(base: &Path, tag: &str) -> PathBuf {
    let dir = base.join(format!(
        "{tag}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    cleanup::register(&dir);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create isolated test scratch dir");
    dir
}

/// A fresh canonical directory below `~/.cache`, which a path grant may name. It is
/// removed like one from [`scratch`].
pub fn grantable(tag: &str) -> PathBuf {
    let user = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .expect("a user home");
    let dir = fresh(&user.join(".cache").join("xt"), tag);
    let dir = fs::canonicalize(&dir).expect("canonical directory");
    // Windows canonical paths start with `\\?\`, which a grant cannot name.
    match dir.to_str().and_then(|text| text.strip_prefix(r"\\?\")) {
        Some(plain) => PathBuf::from(plain),
        None => dir,
    }
}

/// A fresh isolated home directory under the test scratch root.
pub fn home(tag: &str) -> PathBuf {
    let dir = scratch(tag).join("home");
    fs::create_dir_all(&dir).expect("create isolated test home");
    dir
}

/// Run `script` with `sh` and `TMPDIR` set to `tmpdir`; it must succeed.
#[cfg(unix)]
pub fn sh_with_tmpdir(script: &str, tmpdir: &Path) {
    let status = std::process::Command::new("sh")
        .args(["-c", script])
        .env("TMPDIR", tmpdir)
        .status()
        .expect("sh");
    assert!(status.success(), "{script}");
}

/// Shell code that nests directories in `$TMPDIR` until their path is too long for
/// the system, with a file in the last one, which gets `mode`. With `555`, only
/// [`unlock`] makes the tree removable.
#[cfg(unix)]
pub fn deep_tree(mode: &str) -> String {
    format!(
        "(cd \"$TMPDIR\" && n=$(printf '%0200d' 0) && i=0 && \
         while [ $i -lt 25 ]; do mkdir $n && cd -P $n || exit 1; i=$((i+1)); done && \
         : > f && chmod {mode} .)"
    )
}

/// Give the owner access to every directory below `dir`, however deep.
#[cfg(unix)]
pub fn unlock(dir: &Path) {
    let status = std::process::Command::new("find")
        .arg(dir)
        .args(["-type", "d", "!", "-perm", "-700"])
        .args(["-execdir", "chmod", "u+rwx", "{}", ";"])
        .env("PATH", "/usr/bin:/bin")
        .status()
        .expect("find");
    assert!(status.success());
}
