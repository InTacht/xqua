//! `xqua shim`: transparent `cargo` multi-call shim (`install`, `uninstall`,
//! `status`, and `argv[0] = cargo` dispatch with anti-recursion and fallback).

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::json;
use xqua_eco_rust::manifest;
use xqua_home::Home;
use xqua_os::{Error, Host, LockMode, Result, lock_with};

use crate::{Cli, Cmd, build, fetch, fmt, lock, metadata, output::Output};

const MAX_SHIM_DEPTH: u32 = 4;

/// `xqua shim` arguments.
#[derive(Args, Debug)]
pub struct ShimArgs {
    /// Shim subcommand.
    #[command(subcommand)]
    pub cmd: ShimCmd,
}

/// `xqua shim` subcommands.
#[derive(Subcommand, Debug)]
pub enum ShimCmd {
    /// Install the `cargo` multi-call shim into `--dir` (default `~/.local/bin` on Unix).
    Install {
        /// Target directory for the `cargo` shim.
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Copy the `xqua` binary instead of creating a symlink/hardlink.
        #[arg(long)]
        copy: bool,
        /// Replace an existing non-shim `cargo` binary in `--dir`.
        #[arg(long)]
        force: bool,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Remove the `cargo` shim installed by `xqua shim install`.
    Uninstall {
        /// Target directory containing the `cargo` shim.
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
    /// Inspect shim installation state, PATH precedence, and resolved real `cargo`.
    Status {
        /// Target directory to inspect.
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Print the JSON envelope.
        #[arg(long)]
        json: bool,
    },
}

impl ShimArgs {
    /// The dotted command name for the JSON envelope.
    pub fn command(&self) -> &'static str {
        match self.cmd {
            ShimCmd::Install { .. } => "shim.install",
            ShimCmd::Uninstall { .. } => "shim.uninstall",
            ShimCmd::Status { .. } => "shim.status",
        }
    }

    /// Whether the output is JSON.
    pub fn json(&self) -> bool {
        match &self.cmd {
            ShimCmd::Install { json, .. }
            | ShimCmd::Uninstall { json, .. }
            | ShimCmd::Status { json, .. } => *json,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ShimState {
    v: u32,
    shim_path: String,
    mode: String,
    xqua_exe: String,
    xqua_blake3: String,
}

struct ShimStageGuard(Option<PathBuf>);

impl ShimStageGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> &Path {
        self.0.as_deref().expect("stage path")
    }

    fn commit(mut self) {
        self.0 = None;
    }
}

impl Drop for ShimStageGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// True when `argv[0]` invokes `cargo` (or `cargo.exe` on Windows).
pub fn is_cargo_invocation(arg0: &OsStr) -> bool {
    let Some(name) = Path::new(arg0).file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    #[cfg(windows)]
    {
        name.eq_ignore_ascii_case("cargo") || name.eq_ignore_ascii_case("cargo.exe")
    }
    #[cfg(not(windows))]
    {
        name == "cargo"
    }
}

fn shim_binary_name() -> &'static str {
    if cfg!(windows) { "cargo.exe" } else { "cargo" }
}

fn default_shim_dir() -> Result<PathBuf> {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(local).join("xqua").join("bin"));
        }
        if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(profile).join(".local").join("bin"));
        }
        Err(Error::home(
            "home.unresolved",
            "set LOCALAPPDATA or USERPROFILE, or pass --dir",
        ))
    }
    #[cfg(not(windows))]
    {
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return Ok(PathBuf::from(home).join(".local").join("bin"));
        }
        Err(Error::home(
            "home.unresolved",
            "set HOME or pass --dir to choose the shim directory",
        ))
    }
}

fn resolve_target_dir(host: &Host<'_>, dir: Option<&Path>, cwd: &Path) -> Result<PathBuf> {
    let raw = match dir {
        Some(path) if path.is_absolute() => path.to_path_buf(),
        Some(path) => cwd.join(path),
        None => default_shim_dir()?,
    };
    Ok(canonicalize_lenient(host, &manifest::normalize(&raw)))
}

fn canonicalize_lenient(host: &Host<'_>, path: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut cur = Some(path);
    while let Some(candidate) = cur {
        if let Ok(canon) = host.fs.canonicalize(candidate) {
            let mut out = xqua_os::simplify_windows_verbatim(canon);
            for part in tail.into_iter().rev() {
                out.push(part);
            }
            return manifest::normalize(&out);
        }
        if let Some(name) = candidate.file_name() {
            tail.push(name.to_os_string());
        }
        cur = candidate.parent();
    }
    manifest::normalize(path)
}

fn forbidden_cargo_dirs(host: &Host<'_>) -> Vec<PathBuf> {
    let mut raw_roots = Vec::new();
    for env_key in ["CARGO_HOME", "RUSTUP_HOME"] {
        if let Some(val) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
            raw_roots.push(PathBuf::from(val));
        }
    }
    for env_key in ["HOME", "USERPROFILE"] {
        if let Some(val) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
            let base = PathBuf::from(val);
            raw_roots.push(base.join(".cargo"));
            raw_roots.push(base.join(".rustup"));
        }
    }
    let mut out = Vec::new();
    for root in raw_roots {
        let norm = manifest::normalize(&root);
        let canon = canonicalize_lenient(host, &norm);
        if !out.contains(&norm) {
            out.push(norm);
        }
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    out
}

fn check_not_forbidden_dir(host: &Host<'_>, target_dir: &Path) -> Result<()> {
    let norm = manifest::normalize(target_dir);
    let canon = canonicalize_lenient(host, &norm);
    for forbidden in forbidden_cargo_dirs(host) {
        if norm == forbidden
            || norm.starts_with(&forbidden)
            || canon == forbidden
            || canon.starts_with(&forbidden)
        {
            return Err(Error::operational(
                "shim.forbidden_dir",
                format!(
                    "refusing shim target {} inside Cargo/Rustup directory {}",
                    target_dir.display(),
                    forbidden.display()
                ),
            ));
        }
    }
    Ok(())
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

fn is_xqua_shim_or_broken_link(path: &Path) -> bool {
    if xqua_os::is_xqua_shim_binary(path) {
        return true;
    }
    if let Ok(target) = std::fs::read_link(path) {
        return target
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "xqua" || n.eq_ignore_ascii_case("xqua.exe"));
    }
    false
}

/// Locate the real `cargo` binary, skipping any `xqua` shim in `PATH`,
/// `$CARGO_HOME/bin`, or `rustup which cargo`.
pub fn find_real_cargo() -> Result<PathBuf> {
    let bin_name = shim_binary_name();
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let cand = dir.join(bin_name);
            if is_executable_file(&cand) && !xqua_os::is_xqua_shim_binary(&cand) {
                return Ok(cand);
            }
        }
    }

    let cargo_home = std::env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".cargo"))
        })
        .or_else(|| {
            std::env::var_os("USERPROFILE")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".cargo"))
        });
    if let Some(home) = cargo_home {
        let cand = home.join("bin").join(bin_name);
        if is_executable_file(&cand) && !xqua_os::is_xqua_shim_binary(&cand) {
            return Ok(cand);
        }
    }

    let mut cmd = std::process::Command::new("rustup");
    cmd.args(["which", "cargo"]).env("XQUA_SHIM_BYPASS", "1");
    if let Ok(out) = xqua_os::spawn_probe(&mut cmd)
        && out.status.success()
    {
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !raw.is_empty() {
            let cand = PathBuf::from(raw);
            if is_executable_file(&cand) && !xqua_os::is_xqua_shim_binary(&cand) {
                return Ok(cand);
            }
        }
    }

    Err(Error::operational(
        "shim.real_cargo_missing",
        "no real cargo binary found in PATH, CARGO_HOME, or via rustup",
    ))
}

fn path_precedence(
    host: &Host<'_>,
    target_dir: &Path,
    shim_path: &Path,
) -> (bool, Option<String>, bool) {
    let bin_name = shim_binary_name();
    let canon_dir = canonicalize_lenient(host, target_dir);
    let mut dir_in_path = false;
    let mut first_cargo: Option<PathBuf> = None;
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            if canonicalize_lenient(host, &dir) == canon_dir {
                dir_in_path = true;
            }
            if first_cargo.is_none() {
                let cand = dir.join(bin_name);
                if is_executable_file(&cand) {
                    first_cargo = Some(cand);
                }
            }
        }
    }
    let precedes = first_cargo.as_ref().is_some_and(|first| {
        let canon_first = canonicalize_lenient(host, first);
        let canon_shim = canonicalize_lenient(host, shim_path);
        canon_first == canon_shim
            || xqua_os::file_stat(first)
                .ok()
                .flatten()
                .zip(xqua_os::file_stat(shim_path).ok().flatten())
                .is_some_and(|(a, b)| {
                    (a.dev != 0 || a.ino != 0) && a.dev == b.dev && a.ino == b.ino
                })
    });
    (
        dir_in_path,
        first_cargo.map(|p| p.display().to_string()),
        precedes,
    )
}

/// Run `xqua shim`.
pub fn run(home: &Home, host: &Host<'_>, args: &ShimArgs) -> Result<Output> {
    let cwd = std::env::current_dir().map_err(|e| Error::from_io("shim.cwd", e))?;
    run_in(home, host, args, &cwd)
}

/// Run `xqua shim` with an explicit working directory.
pub fn run_in(home: &Home, host: &Host<'_>, args: &ShimArgs, cwd: &Path) -> Result<Output> {
    match &args.cmd {
        ShimCmd::Install {
            dir, copy, force, ..
        } => install(home, host, dir.as_deref(), *copy, *force, cwd),
        ShimCmd::Uninstall { dir, .. } => uninstall(home, host, dir.as_deref(), cwd),
        ShimCmd::Status { dir, .. } => status(home, host, dir.as_deref(), cwd),
    }
}

fn hash_exe_blake3(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path).map_err(|e| Error::from_io("shim.hash", e))?;
    let digest = xqua_cas::hash::hash_stream(xqua_cas::hash::DOMAIN_TOOL, &mut file)
        .map_err(|e| Error::from_io("shim.hash", e))?;
    Ok(xqua_cas::hash::hex_encode(&digest))
}

fn copy_stage_to_target(xqua_exe: &Path, target_dir: &Path, shim_path: &Path) -> Result<()> {
    let shim_name = shim_binary_name();
    let rand = xqua_os::random_16_hex().map_err(|e| Error::from_io("shim.random", e))?;
    let stage_path = target_dir.join(format!(".{shim_name}.xqua-tmp-{rand}"));
    let stage = ShimStageGuard::new(stage_path);
    {
        let mut src =
            std::fs::File::open(xqua_exe).map_err(|e| Error::from_io("shim.install", e))?;
        let mut dst = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(stage.path())
            .map_err(|e| Error::from_io("shim.install", e))?;
        std::io::copy(&mut src, &mut dst).map_err(|e| Error::from_io("shim.install", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            dst.set_permissions(std::fs::Permissions::from_mode(0o755))
                .map_err(|e| Error::from_io("shim.install", e))?;
        }
        xqua_os::sync_handle(&dst).map_err(|e| Error::from_io("shim.install", e))?;
    }
    #[cfg(unix)]
    {
        std::fs::rename(stage.path(), shim_path).map_err(|e| Error::from_io("shim.install", e))?;
        let _ = xqua_os::sync_dir_path(target_dir);
    }
    #[cfg(not(unix))]
    {
        xqua_os::replace_file(stage.path(), shim_path)
            .map_err(|e| Error::from_io("shim.install", e))?;
    }
    stage.commit();
    Ok(())
}

fn install(
    home: &Home,
    host: &Host<'_>,
    dir: Option<&Path>,
    copy: bool,
    force: bool,
    cwd: &Path,
) -> Result<Output> {
    let target_dir = resolve_target_dir(host, dir, cwd)?;
    check_not_forbidden_dir(host, &target_dir)?;

    let _lock = lock_with(
        host.fs,
        &home.path("state/shim.lock"),
        LockMode::Exclusive,
        home.lock_deadline_ns(),
        host.clock,
    )?;

    host.fs
        .create_dir_all(&target_dir)
        .map_err(|e| Error::from_io("shim.install", e))?;
    let target_dir = canonicalize_lenient(host, &target_dir);
    check_not_forbidden_dir(host, &target_dir)?;

    let shim_name = shim_binary_name();
    let shim_path = target_dir.join(shim_name);
    let existed_before = match std::fs::symlink_metadata(&shim_path) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(Error::operational(
                    "shim.target_exists",
                    format!("{} is a directory", shim_path.display()),
                ));
            }
            if !is_xqua_shim_or_broken_link(&shim_path) && !force {
                return Err(Error::operational(
                    "shim.target_exists",
                    format!(
                        "{} already exists and is not an xqua shim; pass --force to replace it",
                        shim_path.display()
                    ),
                ));
            }
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(Error::from_io("shim.install", err)),
    };

    let raw_exe = std::env::current_exe().map_err(|e| Error::from_io("shim.current_exe", e))?;
    let xqua_exe =
        xqua_os::simplify_windows_verbatim(host.fs.canonicalize(&raw_exe).unwrap_or(raw_exe));
    let xqua_blake3 = hash_exe_blake3(&xqua_exe)?;

    let mode = if copy {
        copy_stage_to_target(&xqua_exe, &target_dir, &shim_path)?;
        "copy"
    } else {
        #[cfg(unix)]
        {
            let rand = xqua_os::random_16_hex().map_err(|e| Error::from_io("shim.random", e))?;
            let stage_path = target_dir.join(format!(".{shim_name}.xqua-tmp-{rand}"));
            let stage = ShimStageGuard::new(stage_path);
            std::os::unix::fs::symlink(&xqua_exe, stage.path())
                .map_err(|e| Error::from_io("shim.install", e))?;
            std::fs::rename(stage.path(), &shim_path)
                .map_err(|e| Error::from_io("shim.install", e))?;
            let _ = xqua_os::sync_dir_path(&target_dir);
            stage.commit();
            "symlink"
        }
        #[cfg(not(unix))]
        {
            let rand = xqua_os::random_16_hex().map_err(|e| Error::from_io("shim.random", e))?;
            let stage_path = target_dir.join(format!(".{shim_name}.xqua-tmp-{rand}"));
            let stage = ShimStageGuard::new(stage_path);
            if std::fs::hard_link(&xqua_exe, stage.path()).is_ok() {
                xqua_os::replace_file(stage.path(), &shim_path)
                    .map_err(|e| Error::from_io("shim.install", e))?;
                stage.commit();
                "hardlink"
            } else {
                drop(stage);
                copy_stage_to_target(&xqua_exe, &target_dir, &shim_path)?;
                "copy"
            }
        }
    };

    let state = ShimState {
        v: 1,
        shim_path: shim_path.display().to_string(),
        mode: mode.to_string(),
        xqua_exe: xqua_exe.display().to_string(),
        xqua_blake3: xqua_blake3.clone(),
    };
    let state_bytes = serde_json::to_vec_pretty(&state)
        .map_err(|e| Error::operational("shim.state", e.to_string()))?;
    let state_path = home.path("state/shim.json");
    if let Err(err) =
        xqua_os::atomic_write_mode(host.fs, &home.cas_tmp(), &state_path, &state_bytes, 0o644)
            .map_err(|e| Error::from_io("shim.state", e))
    {
        if !existed_before {
            let _ = std::fs::remove_file(&shim_path);
        }
        return Err(err);
    }

    let (in_path, first_cargo, precedes) = path_precedence(host, &target_dir, &shim_path);
    let real_cargo = find_real_cargo().ok().map(|p| p.display().to_string());
    let data = json!({
        "installed": true,
        "shim_path": state.shim_path,
        "mode": state.mode,
        "xqua_exe": state.xqua_exe,
        "xqua_blake3": state.xqua_blake3,
        "in_path": in_path,
        "first_cargo_in_path": first_cargo,
        "precedes_real_cargo": precedes,
        "real_cargo": real_cargo,
    });
    let mut human = format!(
        "installed {} ({}) -> {}",
        shim_path.display(),
        mode,
        xqua_exe.display()
    );
    if !in_path || !precedes {
        human.push_str(&format!(
            "\nnote: ensure {} precedes real cargo in PATH",
            target_dir.display()
        ));
    }
    Ok(Output::new(data, human))
}

fn uninstall(home: &Home, host: &Host<'_>, dir: Option<&Path>, cwd: &Path) -> Result<Output> {
    let target_dir = resolve_target_dir(host, dir, cwd)?;
    check_not_forbidden_dir(host, &target_dir)?;

    let _lock = lock_with(
        host.fs,
        &home.path("state/shim.lock"),
        LockMode::Exclusive,
        home.lock_deadline_ns(),
        host.clock,
    )?;

    let shim_path = target_dir.join(shim_binary_name());
    let removed = match std::fs::symlink_metadata(&shim_path) {
        Ok(meta) => {
            if meta.is_dir() || !is_xqua_shim_or_broken_link(&shim_path) {
                return Err(Error::operational(
                    "shim.not_an_xqua_shim",
                    format!(
                        "{} is not an xqua shim; refusing to remove",
                        shim_path.display()
                    ),
                ));
            }
            std::fs::remove_file(&shim_path).map_err(|e| Error::from_io("shim.uninstall", e))?;
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(Error::from_io("shim.uninstall", err)),
    };

    let state_path = home.path("state/shim.json");
    if let Ok(bytes) = host.fs.read(&state_path)
        && let Ok(state) = serde_json::from_slice::<ShimState>(&bytes)
    {
        let state_shim = canonicalize_lenient(host, Path::new(&state.shim_path));
        if state_shim == canonicalize_lenient(host, &shim_path) {
            let _ = host.fs.remove_file(&state_path);
        }
    } else if removed {
        let _ = host.fs.remove_file(&state_path);
    }

    let data = json!({
        "removed": removed,
        "shim_path": shim_path.display().to_string(),
    });
    let human = if removed {
        format!("removed {}", shim_path.display())
    } else {
        format!("no shim at {}", shim_path.display())
    };
    Ok(Output::new(data, human))
}

fn status(home: &Home, host: &Host<'_>, dir: Option<&Path>, cwd: &Path) -> Result<Output> {
    let target_dir = resolve_target_dir(host, dir, cwd)?;
    let shim_path = target_dir.join(shim_binary_name());
    let state_path = home.path("state/shim.json");
    let recorded = host
        .fs
        .read(&state_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<ShimState>(&bytes).ok());

    let meta = std::fs::symlink_metadata(&shim_path).ok();
    let exists = meta.is_some();
    let is_shim = exists && is_xqua_shim_or_broken_link(&shim_path);
    let symlink_target = std::fs::read_link(&shim_path)
        .ok()
        .map(|p| p.display().to_string());
    let detected_mode = if !exists {
        None
    } else if symlink_target.is_some() {
        Some("symlink".to_string())
    } else if let Some(ref st) = recorded
        && canonicalize_lenient(host, Path::new(&st.shim_path))
            == canonicalize_lenient(host, &shim_path)
    {
        Some(st.mode.clone())
    } else {
        Some("copy".to_string())
    };

    let (in_path, first_cargo, precedes) = path_precedence(host, &target_dir, &shim_path);
    let real_cargo = find_real_cargo().ok().map(|p| p.display().to_string());

    let data = json!({
        "shim_dir": target_dir.display().to_string(),
        "shim_path": shim_path.display().to_string(),
        "installed": is_shim,
        "exists": exists,
        "mode": detected_mode,
        "symlink_target": symlink_target,
        "in_path": in_path,
        "first_cargo_in_path": first_cargo,
        "precedes_real_cargo": precedes,
        "real_cargo": real_cargo,
        "state": recorded,
    });
    let human = format!(
        "shim_path={} installed={} in_path={} precedes_real_cargo={} real_cargo={}",
        shim_path.display(),
        is_shim,
        in_path,
        precedes,
        real_cargo.as_deref().unwrap_or("none"),
    );
    Ok(Output::new(data, human))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ShimTarget {
    Bridge(Vec<String>),
    Bench(Vec<String>),
    Fmt(Vec<String>),
    Metadata(Vec<String>),
    Fetch(Vec<String>),
    Lock(Vec<String>),
}

fn is_valid_lint_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.starts_with('@')
        && name
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b':'))
}

fn validate_clippy_tail(tail: &[String]) -> bool {
    let mut index = 0;
    while index < tail.len() {
        let token = tail[index].as_str();
        if token == "--no-deps" {
            index += 1;
            continue;
        }
        if matches!(
            token,
            "-D" | "--deny"
                | "-W"
                | "--warn"
                | "-A"
                | "--allow"
                | "-F"
                | "--forbid"
                | "--force-warn"
        ) {
            let Some(lint) = tail.get(index + 1) else {
                return false;
            };
            if !is_valid_lint_name(lint) {
                return false;
            }
            index += 2;
            continue;
        }
        if token == "--cap-lints" {
            let Some(level) = tail.get(index + 1).map(String::as_str) else {
                return false;
            };
            if !matches!(level, "allow" | "warn" | "deny" | "forbid") {
                return false;
            }
            index += 2;
            continue;
        }
        if let Some(level) = token.strip_prefix("--cap-lints=") {
            if !matches!(level, "allow" | "warn" | "deny" | "forbid") {
                return false;
            }
            index += 1;
            continue;
        }
        let attached = token
            .strip_prefix("--deny=")
            .or_else(|| token.strip_prefix("--warn="))
            .or_else(|| token.strip_prefix("--allow="))
            .or_else(|| token.strip_prefix("--forbid="))
            .or_else(|| token.strip_prefix("--force-warn="))
            .or_else(|| token.strip_prefix("-D"))
            .or_else(|| token.strip_prefix("-W"))
            .or_else(|| token.strip_prefix("-A"))
            .or_else(|| token.strip_prefix("-F"));
        if let Some(lint) = attached {
            if !is_valid_lint_name(lint) {
                return false;
            }
            index += 1;
            continue;
        }
        return false;
    }
    true
}

fn validate_engine_cargo_args(sub: &str, rest: &[String]) -> bool {
    let mut index = 0;
    let mut seen_test_name = false;
    while index < rest.len() {
        let token = rest[index].as_str();
        if token == "--" {
            let tail = &rest[index + 1..];
            return match sub {
                "test" | "rustc" => true,
                "clippy" => validate_clippy_tail(tail),
                _ => false,
            };
        }
        if matches!(
            token,
            "--release"
                | "-r"
                | "--workspace"
                | "--all"
                | "--no-default-features"
                | "--all-features"
                | "--locked"
                | "--offline"
                | "--frozen"
                | "-q"
                | "--quiet"
                | "--lib"
                | "--bins"
                | "--tests"
                | "--all-targets"
        ) {
            index += 1;
            continue;
        }
        if token == "--no-deps" {
            if sub != "clippy" {
                return false;
            }
            index += 1;
            continue;
        }
        if matches!(token, "--doc" | "--no-run" | "--no-fail-fast") {
            if sub != "test" {
                return false;
            }
            index += 1;
            continue;
        }
        if matches!(
            token,
            "-p" | "--package"
                | "--exclude"
                | "-F"
                | "--features"
                | "-j"
                | "--jobs"
                | "--bin"
                | "--test"
                | "--profile"
                | "--target"
                | "--manifest-path"
                | "--target-dir"
        ) {
            let Some(next) = rest.get(index + 1) else {
                return false;
            };
            if next == "--" {
                return false;
            }
            index += 2;
            continue;
        }
        if token == "--crate-type" {
            if sub != "rustc" {
                return false;
            }
            let Some(next) = rest.get(index + 1) else {
                return false;
            };
            if next == "--" {
                return false;
            }
            index += 2;
            continue;
        }
        if [
            "--package=",
            "--exclude=",
            "--features=",
            "--jobs=",
            "--bin=",
            "--test=",
            "--profile=",
            "--target=",
            "--manifest-path=",
            "--target-dir=",
        ]
        .iter()
        .any(|prefix| token.strip_prefix(prefix).is_some_and(|v| !v.is_empty()))
        {
            index += 1;
            continue;
        }
        if token
            .strip_prefix("--crate-type=")
            .is_some_and(|v| !v.is_empty())
        {
            if sub != "rustc" {
                return false;
            }
            index += 1;
            continue;
        }
        if !token.starts_with('-') {
            if sub == "test" && !seen_test_name {
                seen_test_name = true;
                index += 1;
                continue;
            }
            return false;
        }
        return false;
    }
    true
}

fn classify_cargo_argv(args: &[String]) -> Option<ShimTarget> {
    let mut index = 1;
    let mut toolchain: Option<String> = None;
    let mut leading_quiet = false;

    while index < args.len() {
        let token = args[index].as_str();
        if let Some(spec) = token.strip_prefix('+') {
            if toolchain.is_some() || spec.is_empty() {
                return None;
            }
            toolchain = Some(spec.to_string());
            index += 1;
        } else if token == "-q" || token == "--quiet" {
            leading_quiet = true;
            index += 1;
        } else if token.starts_with('-') {
            return None;
        } else {
            break;
        }
    }

    let sub = args.get(index)?.as_str();
    let rest = &args[index + 1..];
    if toolchain.is_some() && sub != "fmt" {
        return None;
    }

    match sub {
        "c" | "check" | "b" | "build" | "t" | "test" | "clippy" | "rustc" => {
            let canon = match sub {
                "c" => "check",
                "b" => "build",
                "t" => "test",
                other => other,
            };
            if !validate_engine_cargo_args(canon, rest) {
                return None;
            }
            let mut out = vec!["xqua".to_string(), canon.to_string()];
            if leading_quiet {
                out.push("-q".to_string());
            }
            out.extend(rest.iter().cloned());
            Some(ShimTarget::Bridge(out))
        }
        "bench" => {
            let mut out = vec!["xqua".to_string(), "bench".to_string()];
            if leading_quiet {
                out.push("-q".to_string());
            }
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if tok == "--" {
                    out.extend(rest[i..].iter().cloned());
                    break;
                }
                if matches!(
                    tok,
                    "--workspace"
                        | "--all"
                        | "--no-default-features"
                        | "--all-features"
                        | "--no-run"
                        | "--locked"
                        | "--offline"
                        | "--frozen"
                        | "-q"
                        | "--quiet"
                ) {
                    if !matches!(tok, "--locked" | "--offline" | "--frozen") {
                        out.push(if tok == "--all" {
                            "--workspace".to_string()
                        } else {
                            tok.to_string()
                        });
                    }
                    i += 1;
                } else if matches!(
                    tok,
                    "-p" | "--package"
                        | "--exclude"
                        | "--bench"
                        | "-F"
                        | "--features"
                        | "-j"
                        | "--jobs"
                        | "--manifest-path"
                        | "--target-dir"
                ) {
                    let val = rest.get(i + 1)?;
                    if val == "--" {
                        return None;
                    }
                    out.push(tok.to_string());
                    out.push(val.clone());
                    i += 2;
                } else if [
                    "--package=",
                    "--exclude=",
                    "--bench=",
                    "--features=",
                    "--jobs=",
                    "--manifest-path=",
                    "--target-dir=",
                ]
                .iter()
                .any(|p| tok.strip_prefix(p).is_some_and(|v| !v.is_empty()))
                {
                    out.push(tok.to_string());
                    i += 1;
                } else {
                    return None;
                }
            }
            Some(ShimTarget::Bench(out))
        }
        "fmt" => {
            if leading_quiet {
                return None;
            }
            let mut out = vec!["xqua".to_string(), "fmt".to_string()];
            if let Some(tc) = toolchain {
                out.push("--toolchain".to_string());
                out.push(tc);
            }
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if tok == "--" {
                    out.extend(rest[i..].iter().cloned());
                    break;
                }
                if matches!(tok, "--all" | "--check") {
                    out.push(tok.to_string());
                    i += 1;
                } else {
                    return None;
                }
            }
            Some(ShimTarget::Fmt(out))
        }
        "metadata" => {
            if leading_quiet {
                return None;
            }
            let mut out = vec!["xqua".to_string(), "metadata".to_string()];
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if matches!(
                    tok,
                    "--no-deps"
                        | "--all-features"
                        | "--no-default-features"
                        | "--offline"
                        | "--locked"
                        | "--frozen"
                ) {
                    out.push(tok.to_string());
                    i += 1;
                } else if matches!(
                    tok,
                    "--format-version"
                        | "--manifest-path"
                        | "--filter-platform"
                        | "-F"
                        | "--features"
                ) {
                    let val = rest.get(i + 1)?;
                    if val == "--" {
                        return None;
                    }
                    out.push(tok.to_string());
                    out.push(val.clone());
                    i += 2;
                } else if [
                    "--format-version=",
                    "--manifest-path=",
                    "--filter-platform=",
                    "--features=",
                ]
                .iter()
                .any(|p| tok.strip_prefix(p).is_some_and(|v| !v.is_empty()))
                {
                    out.push(tok.to_string());
                    i += 1;
                } else {
                    return None;
                }
            }
            Some(ShimTarget::Metadata(out))
        }
        "fetch" => {
            let mut out = vec!["xqua".to_string(), "fetch".to_string()];
            if leading_quiet {
                out.push("-q".to_string());
            }
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if matches!(tok, "--offline" | "-q" | "--quiet") {
                    out.push(tok.to_string());
                    i += 1;
                } else if tok == "--manifest-path" {
                    let val = rest.get(i + 1)?;
                    if val == "--" {
                        return None;
                    }
                    out.push(tok.to_string());
                    out.push(val.clone());
                    i += 2;
                } else if tok
                    .strip_prefix("--manifest-path=")
                    .is_some_and(|v| !v.is_empty())
                {
                    out.push(tok.to_string());
                    i += 1;
                } else {
                    return None;
                }
            }
            Some(ShimTarget::Fetch(out))
        }
        "generate-lockfile" => {
            if leading_quiet {
                return None;
            }
            let mut out = vec![
                "xqua".to_string(),
                "lock".to_string(),
                "--generate".to_string(),
            ];
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if matches!(tok, "--offline" | "-w" | "--workspace") {
                    out.push(tok.to_string());
                    i += 1;
                } else if tok == "--manifest-path" {
                    let val = rest.get(i + 1)?;
                    if val == "--" {
                        return None;
                    }
                    out.push(tok.to_string());
                    out.push(val.clone());
                    i += 2;
                } else if tok
                    .strip_prefix("--manifest-path=")
                    .is_some_and(|v| !v.is_empty())
                {
                    out.push(tok.to_string());
                    i += 1;
                } else {
                    return None;
                }
            }
            Some(ShimTarget::Lock(out))
        }
        "update" => {
            if leading_quiet {
                return None;
            }
            let mut out = vec![
                "xqua".to_string(),
                "lock".to_string(),
                "--update".to_string(),
            ];
            let mut i = 0;
            while i < rest.len() {
                let tok = rest[i].as_str();
                if matches!(tok, "--offline" | "-w" | "--workspace") {
                    out.push(tok.to_string());
                    i += 1;
                } else if matches!(tok, "--manifest-path" | "-p" | "--package" | "--precise") {
                    let val = rest.get(i + 1)?;
                    if val == "--" {
                        return None;
                    }
                    out.push(tok.to_string());
                    out.push(val.clone());
                    i += 2;
                } else if ["--manifest-path=", "--package=", "--precise="]
                    .iter()
                    .any(|p| tok.strip_prefix(p).is_some_and(|v| !v.is_empty()))
                {
                    out.push(tok.to_string());
                    i += 1;
                } else {
                    return None;
                }
            }
            Some(ShimTarget::Lock(out))
        }
        _ => None,
    }
}

fn should_fallback(err: &Error) -> bool {
    err.code.starts_with("conformance.")
        || err.code.starts_with("home.")
        || matches!(
            err.code.as_str(),
            "toolchain.no_channel"
                | "toolchain.component_missing"
                | "manifest.patch_unsupported"
                | "manifest.patch_git_unsupported"
                | "manifest.replace_unsupported"
                | "manifest.cargo_features_unsupported"
                | "lock.git_source_unsupported"
                | "lock.registry_unsupported"
                | "lock.replace_unsupported"
        )
}

/// Whether the command in `args`, after `+toolchain` and the global flags, is one with
/// which cargo itself builds. Its tests and build scripts must not see the wait for the
/// build lock. Others, such as an alias for `cargo run`, can start an `xqua` that needs
/// it.
fn cargo_builds(args: &[OsString]) -> bool {
    const WITH_VALUE: &[&str] = &["--color", "--config", "--explain", "-C", "-Z"];
    const BUILDS: &[&str] = &[
        "b", "bench", "build", "c", "check", "clippy", "d", "doc", "fix", "install", "package",
        "publish", "r", "run", "rustc", "rustdoc", "t", "test",
    ];
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if WITH_VALUE.iter().any(|flag| arg == *flag) {
            args.next();
        } else if !matches!(arg.as_encoded_bytes().first(), Some(b'-' | b'+')) {
            return BUILDS.iter().any(|name| arg == *name);
        }
    }
    false
}

fn fallback_to_real_cargo(raw: &[OsString], next_depth: u32) -> ! {
    match find_real_cargo() {
        Ok(program) => {
            let mut env = BTreeMap::new();
            if !cargo_builds(raw.get(1..).unwrap_or_default()) {
                crate::lock_wait::pass_on(&mut env);
            }
            let err = xqua_os::exec_passthrough(&program, raw, next_depth, &env);
            eprintln!("xqua-shim: failed to exec {}: {err}", program.display());
            std::process::exit(xqua_os::EXIT_OPERATIONAL);
        }
        Err(err) => {
            eprintln!("xqua-shim: error[{}]: {}", err.code, err.message);
            std::process::exit(err.exit);
        }
    }
}

fn finish_shim_error(raw: &[OsString], next_depth: u32, allow_fallback: bool, err: Error) -> ! {
    if allow_fallback && should_fallback(&err) {
        fallback_to_real_cargo(raw, next_depth);
    }
    eprintln!("xqua: {}: {}", err.code, err.message);
    std::process::exit(err.exit);
}

/// Dispatch a `cargo` multi-call invocation (`argv[0] = cargo`), either
/// translating to native `xqua` or falling back transparently to real `cargo`.
pub fn dispatch_cargo_shim(raw: &[OsString]) -> ! {
    let depth = std::env::var("XQUA_SHIM_DEPTH")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(0);
    if depth >= MAX_SHIM_DEPTH {
        eprintln!(
            "xqua-shim: error[shim.recursion_detected]: XQUA_SHIM_DEPTH={depth} exceeds limit {MAX_SHIM_DEPTH}"
        );
        std::process::exit(xqua_os::EXIT_INVARIANT);
    }

    let bypass = std::env::var_os("XQUA_SHIM_BYPASS").is_some_and(|v| v == "1");
    let in_action =
        std::env::var_os(xqua_build::IN_ACTION_ENV).is_some_and(|v| !v.is_empty() && v != "0");
    if bypass || in_action {
        fallback_to_real_cargo(raw, depth + 1);
    }

    let allow_fallback = std::env::var_os("XQUA_SHIM_FALLBACK").is_none_or(|v| v != "0");

    let Some(args) = raw
        .iter()
        .map(|arg| arg.to_str().map(str::to_string))
        .collect::<Option<Vec<String>>>()
    else {
        fallback_to_real_cargo(raw, depth + 1);
    };

    let Some(target) = classify_cargo_argv(&args) else {
        fallback_to_real_cargo(raw, depth + 1);
    };

    let timeout_ns = 120u64.saturating_mul(1_000_000_000);
    let host = Host::real();
    let next_depth = depth + 1;

    match target {
        ShimTarget::Bridge(argv) => {
            let os_argv: Vec<OsString> = argv.iter().map(OsString::from).collect();
            let Some(bridge) = build::split_argv(&os_argv) else {
                fallback_to_real_cargo(raw, next_depth);
            };
            let home = match crate::open_home(&host, timeout_ns) {
                Ok(home) => home,
                Err(err) => finish_shim_error(raw, next_depth, allow_fallback, err),
            };
            match build::run_bridge(&home, &host, &bridge) {
                Ok((data, exit)) => {
                    crate::print_bridge_human_summary(&bridge, &data, exit);
                    std::process::exit(exit);
                }
                Err(err) => finish_shim_error(raw, next_depth, allow_fallback, err),
            }
        }
        ShimTarget::Bench(argv) => {
            let Ok(cli) = Cli::try_parse_from(&argv) else {
                fallback_to_real_cargo(raw, next_depth);
            };
            let Cmd::Bench(bench_args) = cli.cmd else {
                fallback_to_real_cargo(raw, next_depth);
            };
            let home = match crate::open_home(&host, timeout_ns) {
                Ok(home) => home,
                Err(err) => finish_shim_error(raw, next_depth, allow_fallback, err),
            };
            match crate::bench::run(&home, &host, &bench_args) {
                Ok((_data, human, exit)) => {
                    if !human.is_empty() {
                        println!("{human}");
                    }
                    std::process::exit(exit);
                }
                Err(err) => finish_shim_error(raw, next_depth, allow_fallback, err),
            }
        }
        ShimTarget::Fmt(argv) => {
            let Ok(cli) = Cli::try_parse_from(&argv) else {
                fallback_to_real_cargo(raw, next_depth);
            };
            let Cmd::Fmt(fmt_args) = cli.cmd else {
                fallback_to_real_cargo(raw, next_depth);
            };
            let home = match crate::open_home(&host, timeout_ns) {
                Ok(home) => home,
                Err(err) => finish_shim_error(raw, next_depth, allow_fallback, err),
            };
            match fmt::run(&home, &host, &fmt_args) {
                Ok((_data, exit)) => std::process::exit(exit),
                Err(err) => finish_shim_error(raw, next_depth, allow_fallback, err),
            }
        }
        ShimTarget::Metadata(argv) => {
            let Ok(cli) = Cli::try_parse_from(&argv) else {
                fallback_to_real_cargo(raw, next_depth);
            };
            let Cmd::Metadata(meta_args) = cli.cmd else {
                fallback_to_real_cargo(raw, next_depth);
            };
            if let Some(ver) = meta_args.format_version
                && ver != 1
            {
                let err = Error::usage(
                    "metadata.bad_format_version",
                    format!("unsupported --format-version `{ver}`; only `1` is supported"),
                );
                finish_shim_error(raw, next_depth, allow_fallback, err);
            }
            let home_res = if meta_args.no_deps {
                crate::resolve_home(&host, timeout_ns)
            } else {
                crate::open_home(&host, timeout_ns)
            };
            let home = match home_res {
                Ok(home) => home,
                Err(err) => finish_shim_error(raw, next_depth, allow_fallback, err),
            };
            match metadata::run(&home, &host, &meta_args) {
                Ok(meta) => {
                    if meta_args.format_version.is_none() {
                        eprintln!(
                            "warning: please specify `--format-version` flag explicitly to avoid compatibility problems"
                        );
                    }
                    println!("{}", serde_json::to_string(&meta).expect("encode metadata"));
                    std::process::exit(0);
                }
                Err(err) => finish_shim_error(raw, next_depth, allow_fallback, err),
            }
        }
        ShimTarget::Fetch(argv) => {
            let Ok(cli) = Cli::try_parse_from(&argv) else {
                fallback_to_real_cargo(raw, next_depth);
            };
            let Cmd::Fetch(fetch_args) = cli.cmd else {
                fallback_to_real_cargo(raw, next_depth);
            };
            let home = match crate::open_home(&host, timeout_ns) {
                Ok(home) => home,
                Err(err) => finish_shim_error(raw, next_depth, allow_fallback, err),
            };
            match fetch::run(&home, &host, &fetch_args) {
                Ok(out) => {
                    if !out.human.is_empty() && !fetch_args.quiet {
                        eprintln!("{}", out.human);
                    }
                    std::process::exit(0);
                }
                Err(err) => finish_shim_error(raw, next_depth, allow_fallback, err),
            }
        }
        ShimTarget::Lock(argv) => {
            let Ok(cli) = Cli::try_parse_from(&argv) else {
                fallback_to_real_cargo(raw, next_depth);
            };
            let Cmd::Lock(lock_args) = cli.cmd else {
                fallback_to_real_cargo(raw, next_depth);
            };
            let home = match crate::open_home(&host, timeout_ns) {
                Ok(home) => home,
                Err(err) => finish_shim_error(raw, next_depth, allow_fallback, err),
            };
            match lock::run(&home, &host, &lock_args) {
                Ok(lock::LockResult::Output(out)) => {
                    if !out.human.is_empty() {
                        eprintln!("{}", out.human);
                    }
                    std::process::exit(0);
                }
                Ok(lock::LockResult::Exit { human, exit, .. }) => {
                    if !human.is_empty() {
                        eprintln!("{human}");
                    }
                    std::process::exit(exit);
                }
                Err(err) => finish_shim_error(raw, next_depth, allow_fallback, err),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|i| (*i).to_string()).collect()
    }

    #[test]
    fn test_is_cargo_invocation() {
        assert!(is_cargo_invocation(OsStr::new("cargo")));
        assert!(is_cargo_invocation(OsStr::new("/usr/local/bin/cargo")));
        assert!(!is_cargo_invocation(OsStr::new("xqua")));
        assert!(!is_cargo_invocation(OsStr::new("/usr/local/bin/xqua")));
        #[cfg(windows)]
        {
            assert!(is_cargo_invocation(OsStr::new("C:\\bin\\CARGO.EXE")));
        }
    }

    #[test]
    fn test_classify_cargo_argv_matrix() {
        assert_eq!(
            classify_cargo_argv(&s(&["cargo", "c", "--all-targets", "--locked"])),
            Some(ShimTarget::Bridge(s(&[
                "xqua",
                "check",
                "--all-targets",
                "--locked"
            ])))
        );
        assert_eq!(
            classify_cargo_argv(&s(&["cargo", "-q", "b", "--release", "-p", "foo"])),
            Some(ShimTarget::Bridge(s(&[
                "xqua",
                "build",
                "-q",
                "--release",
                "-p",
                "foo"
            ])))
        );
        assert_eq!(
            classify_cargo_argv(&s(&[
                "cargo",
                "t",
                "my_test",
                "--",
                "--nocapture",
                "--exact"
            ])),
            Some(ShimTarget::Bridge(s(&[
                "xqua",
                "test",
                "my_test",
                "--",
                "--nocapture",
                "--exact"
            ])))
        );
        assert_eq!(
            classify_cargo_argv(&s(&[
                "cargo",
                "clippy",
                "--no-deps",
                "--",
                "-D",
                "warnings",
                "-Aclippy::all"
            ])),
            Some(ShimTarget::Bridge(s(&[
                "xqua",
                "clippy",
                "--no-deps",
                "--",
                "-D",
                "warnings",
                "-Aclippy::all"
            ])))
        );
        assert_eq!(
            classify_cargo_argv(&s(&["cargo", "+nightly", "fmt", "--all", "--", "--check"])),
            Some(ShimTarget::Fmt(s(&[
                "xqua",
                "fmt",
                "--toolchain",
                "nightly",
                "--all",
                "--",
                "--check"
            ])))
        );
        assert_eq!(
            classify_cargo_argv(&s(&[
                "cargo",
                "metadata",
                "--format-version",
                "1",
                "--no-deps"
            ])),
            Some(ShimTarget::Metadata(s(&[
                "xqua",
                "metadata",
                "--format-version",
                "1",
                "--no-deps"
            ])))
        );
        assert_eq!(
            classify_cargo_argv(&s(&["cargo", "fetch", "--offline"])),
            Some(ShimTarget::Fetch(s(&["xqua", "fetch", "--offline"])))
        );
        assert_eq!(
            classify_cargo_argv(&s(&["cargo", "generate-lockfile", "--offline"])),
            Some(ShimTarget::Lock(s(&[
                "xqua",
                "lock",
                "--generate",
                "--offline"
            ])))
        );
        assert_eq!(
            classify_cargo_argv(&s(&["cargo", "update", "-w", "--offline"])),
            Some(ShimTarget::Lock(s(&[
                "xqua",
                "lock",
                "--update",
                "-w",
                "--offline"
            ])))
        );
        assert_eq!(
            classify_cargo_argv(&s(&[
                "cargo",
                "update",
                "-p",
                "serde",
                "--precise",
                "1.0.210"
            ])),
            Some(ShimTarget::Lock(s(&[
                "xqua",
                "lock",
                "--update",
                "-p",
                "serde",
                "--precise",
                "1.0.210"
            ])))
        );

        // Unsupported forms must return None (triggering fallback to real cargo).
        for unsupported in [
            s(&["cargo"]),
            s(&["cargo", "--version"]),
            s(&["cargo", "-V"]),
            s(&["cargo", "--help"]),
            s(&["cargo", "-Z", "unstable-options", "check"]),
            s(&["cargo", "+nightly", "check"]),
            s(&["cargo", "tree"]),
            s(&["cargo", "doc"]),
            s(&["cargo", "check", "--message-format=json"]),
            s(&["cargo", "check", "--help"]),
            s(&["cargo", "check", "--", "extra"]),
            s(&["cargo", "clippy", "--", "--fix"]),
            s(&["cargo", "fmt", "-p", "foo"]),
            s(&["cargo", "-q", "fmt"]),
            s(&["cargo", "update", "--dry-run"]),
            s(&["cargo", "check", "--via", "cargo"]),
            s(&["cargo", "check", "--json"]),
        ] {
            assert_eq!(
                classify_cargo_argv(&unsupported),
                None,
                "expected fallback for {unsupported:?}"
            );
        }
    }

    #[test]
    fn test_should_fallback_codes() {
        for code in [
            "conformance.git_unsupported",
            "conformance.unsupported",
            "home.relative",
            "toolchain.no_channel",
            "toolchain.component_missing",
            "manifest.patch_unsupported",
            "manifest.patch_git_unsupported",
            "manifest.replace_unsupported",
            "manifest.cargo_features_unsupported",
            "lock.git_source_unsupported",
            "lock.registry_unsupported",
            "lock.replace_unsupported",
        ] {
            assert!(should_fallback(&Error::operational(code, "x")), "{code}");
        }
        for code in ["lock.unresolvable", "lock.stale", "manifest.parse"] {
            assert!(!should_fallback(&Error::operational(code, "x")), "{code}");
        }
    }
}
