//! Toolchain discovery and adoption. An installed rustup or path toolchain is
//! recorded, never copied or modified; nothing is downloaded.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    process::Command,
};

use xqua_os::{Error, Host, Result};

use crate::{
    HOST_TRIPLE, ids,
    xqua_lock::{ToolchainPin, XquaLock},
};

/// The fields xqua reads from `rustc -vV`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustcVersion {
    /// The release line, for example `1.97.1`.
    pub release: String,
    /// The compiler commit hash.
    pub commit_hash: String,
    /// The compiler host triple.
    pub host: String,
    /// The complete `rustc -vV` output.
    pub full: String,
}

/// The captured `cargo -V` output. The version hash frames both streams as the
/// spec requires, so a cargo that writes to stderr is still pinned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CargoVersion {
    /// Trimmed standard output.
    pub stdout: String,
    /// Trimmed standard error.
    pub stderr: String,
}

/// The portable identity stored in `xqua.lock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolchainIdentity {
    /// Compiler host triple.
    pub host: String,
    /// Compiler release.
    pub release: String,
    /// Compiler commit hash.
    pub commit_hash: String,
    /// `cargo -V` stdout when `bin/cargo` is present; `None` for a Cargo-less toolchain.
    pub cargo_version: Option<String>,
    /// Framed `xqua/tool-version/v1` hash when `bin/cargo` is present; `None` otherwise.
    pub cargo_version_hash: Option<String>,
    /// Framed 64-hex toolchain id (`xqua/toolchain/v1` or `xqua/toolchain-nocargo/v1`).
    pub id: String,
}

impl ToolchainIdentity {
    /// Build an identity from the probed values. Both `cargo -V` streams enter
    /// the version hash when `cargo` is present.
    pub fn new(
        host: &str,
        release: &str,
        commit_hash: &str,
        cargo_version: Option<&CargoVersion>,
    ) -> Self {
        let cargo_version_hash =
            cargo_version.map(|cv| ids::cargo_version_hash(&cv.stdout, &cv.stderr));
        let id = ids::toolchain_id(host, release, commit_hash, cargo_version_hash.as_deref());
        ToolchainIdentity {
            host: host.to_string(),
            release: release.to_string(),
            commit_hash: commit_hash.to_string(),
            cargo_version: cargo_version.map(|cv| cv.stdout.clone()),
            cargo_version_hash,
            id,
        }
    }
}

/// Where a toolchain comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolchainSource {
    /// A rustup-managed channel.
    Rustup,
    /// A directory with `bin/rustc` (and optional `bin/cargo`).
    Path,
}

/// A `rust-toolchain.toml` request, before validation.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ToolchainInput {
    /// The channel name.
    pub channel: Option<String>,
    /// The path toolchain directory.
    pub path: Option<PathBuf>,
    /// Declared components that must be installed.
    pub components: Vec<String>,
    /// Declared targets that must be installed.
    pub targets: Vec<String>,
    /// True when the legacy plain `rust-toolchain` file supplied the channel.
    pub legacy: bool,
}

/// The probe seam. Production runs `rustup` and `rustc`; tests use a fake.
pub trait ToolchainProbe {
    /// Resolve a tool inside a channel.
    fn which(&self, channel: &str, tool: &str) -> Result<PathBuf>;
    /// Resolve `cargo` inside a channel when installed (`Ok(None)` when the
    /// channel has no `cargo` component; `Err` on probe/rustup failure).
    fn which_cargo(&self, channel: &str) -> Result<Option<PathBuf>>;
    /// Read `rustc -vV`.
    fn rustc_version(&self, rustc: &Path) -> Result<RustcVersion>;
    /// Read `cargo -V`, capturing both streams.
    fn cargo_version(&self, cargo: &Path) -> Result<CargoVersion>;
    /// Installed components for a channel.
    fn components(&self, channel: &str) -> Result<BTreeSet<String>>;
    /// Installed targets for a channel.
    fn targets(&self, channel: &str) -> Result<BTreeSet<String>>;
    /// Every installed toolchain name.
    fn installed(&self) -> Result<BTreeSet<String>>;
}

/// A fully resolved toolchain.
#[derive(Clone, Debug)]
pub struct ResolvedToolchain {
    /// The channel, or `path`.
    pub channel: String,
    /// Where the toolchain came from.
    pub source: ToolchainSource,
    /// The compiler binary.
    pub rustc: PathBuf,
    /// `<toolchain>/bin/cargo` when present; `None` for a Cargo-less toolchain.
    pub cargo: Option<PathBuf>,
    /// `rustc -vV`.
    pub version: RustcVersion,
    /// `cargo -V` stdout when present; `None` for a Cargo-less toolchain.
    pub cargo_version: Option<String>,
    /// The portable identity.
    pub identity: ToolchainIdentity,
    /// Installed targets.
    pub targets: BTreeSet<String>,
}

impl ResolvedToolchain {
    /// The pin stored in `xqua.lock`.
    pub fn pin(&self) -> ToolchainPin {
        ToolchainPin {
            host: self.identity.host.clone(),
            channel: self.channel.clone(),
            release: self.identity.release.clone(),
            commit_hash: self.identity.commit_hash.clone(),
            cargo_version: self.identity.cargo_version.clone(),
            source: match self.source {
                ToolchainSource::Rustup => "rustup".to_string(),
                ToolchainSource::Path => "path".to_string(),
            },
        }
    }
}

/// Nearest ancestor directory at or above `start` containing a `.git` entry
/// (directory or gitfile). Returns `None` if no git root exists above `start`.
pub fn find_git_root(host: &Host<'_>, start: &Path) -> Option<PathBuf> {
    let mut cur = canon_lenient(host, start);
    loop {
        if host.fs.metadata(&cur.join(".git")).is_ok() {
            return Some(cur);
        }
        if !cur.pop() {
            return None;
        }
    }
}

/// Walk upward from `start` up to and including `ceiling` (both canonicalized
/// leniently) returning the first directory containing `rust-toolchain.toml`
/// or `rust-toolchain`. Returns `start.to_path_buf()` if none is found inside
/// `[start ..= ceiling]` or if `start` is not inside `ceiling`.
pub fn discover_toolchain_dir(host: &Host<'_>, start: &Path, ceiling: &Path) -> PathBuf {
    let start_canon = canon_lenient(host, start);
    let ceil_canon = canon_lenient(host, ceiling);
    if !start_canon.starts_with(&ceil_canon) {
        return start.to_path_buf();
    }
    let mut cur = start_canon;
    loop {
        if host.fs.metadata(&cur.join("rust-toolchain.toml")).is_ok()
            || host.fs.metadata(&cur.join("rust-toolchain")).is_ok()
        {
            return cur;
        }
        if cur == ceil_canon || !cur.pop() {
            break;
        }
    }
    start.to_path_buf()
}

fn canon_lenient(host: &Host<'_>, path: &Path) -> PathBuf {
    host.fs
        .canonicalize(path)
        .map(xqua_os::simplify_windows_verbatim)
        .unwrap_or_else(|_| crate::manifest::normalize(path))
}

/// Read `rust-toolchain.toml`, else the legacy plain `rust-toolchain`, under
/// `root`.
pub fn read_toolchain_file(host: &Host<'_>, root: &Path) -> Result<Option<ToolchainInput>> {
    let toml_path = root.join("rust-toolchain.toml");
    if host.fs.metadata(&toml_path).is_ok() {
        let bytes = host
            .fs
            .read(&toml_path)
            .map_err(|e| Error::from_io("toolchain.read", e))?;
        if host.fs.metadata(&root.join("rust-toolchain")).is_ok() {
            eprintln!(
                "warning: both rust-toolchain.toml and rust-toolchain exist; using the TOML file"
            );
        }
        return Ok(Some(parse_toolchain_toml(&bytes, &toml_path)?));
    }
    let legacy = root.join("rust-toolchain");
    let bytes = match host.fs.read(&legacy) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::from_io("toolchain.read", e)),
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Error::operational("toolchain.invalid", "rust-toolchain is not UTF-8"))?;
    // The legacy file may itself be TOML with a `[toolchain]` table, or a plain
    // channel name.
    if text.trim_start().starts_with('[') {
        return Ok(Some(parse_toolchain_toml(&bytes, &legacy)?));
    }
    let channel = text.trim();
    if channel.is_empty() {
        return Err(Error::operational(
            "toolchain.no_channel",
            "rust-toolchain is empty",
        ));
    }
    Ok(Some(ToolchainInput {
        channel: Some(channel.to_string()),
        legacy: true,
        ..ToolchainInput::default()
    }))
}

fn parse_toolchain_toml(bytes: &[u8], path: &Path) -> Result<ToolchainInput> {
    if bytes.starts_with(b"\xef\xbb\xbf") {
        return Err(Error::operational(
            "toolchain.invalid",
            format!("{} starts with a byte order mark", path.display()),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::operational("toolchain.invalid", "rust-toolchain.toml is not UTF-8"))?;
    let doc: toml_edit::DocumentMut = text
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| Error::operational("toolchain.invalid", e.to_string()))?;
    let table = doc
        .get("toolchain")
        .and_then(toml_edit::Item::as_table)
        .ok_or_else(|| {
            Error::operational(
                "toolchain.no_channel",
                format!("{} has no [toolchain] table", path.display()),
            )
        })?;
    let string_list = |key: &str| -> Vec<String> {
        table
            .get(key)
            .and_then(toml_edit::Item::as_array)
            .map(|array| {
                array
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    Ok(ToolchainInput {
        channel: table
            .get("channel")
            .and_then(toml_edit::Item::as_str)
            .map(str::to_string),
        path: table
            .get("path")
            .and_then(toml_edit::Item::as_str)
            .map(PathBuf::from),
        components: string_list("components"),
        targets: string_list("targets"),
        legacy: false,
    })
}

/// Validate a channel name and return the exact installed name. Custom names
/// are accepted only when `rustup toolchain list` contains them.
pub fn validate_channel(
    probe: &dyn ToolchainProbe,
    channel: &str,
    host_triple: &str,
) -> Result<()> {
    if channel.is_empty() || channel.starts_with('-') {
        return Err(Error::operational(
            "toolchain.channel_invalid",
            format!("{channel:?} is not a channel name"),
        ));
    }
    let installed = probe.installed()?;
    if installed.contains(channel) {
        return Ok(());
    }
    // Grammar: <base>[-<date>][-<host triple>].
    let rest = strip_base(channel)?;
    let rest = strip_date(rest);
    if let Some(tail) = rest.strip_prefix('-') {
        if !looks_like_triple(tail) {
            return Err(Error::operational(
                "toolchain.channel_invalid",
                format!("{channel:?} has an unrecognized suffix"),
            ));
        }
        if tail != host_triple {
            return Err(Error::operational(
                "toolchain.host_mismatch",
                format!("{channel:?} targets {tail}, but this host is {host_triple}"),
            ));
        }
    } else if !rest.is_empty() {
        return Err(Error::operational(
            "toolchain.channel_invalid",
            format!("{channel:?} has an unrecognized suffix"),
        ));
    } else if installed.contains(&format!("{channel}-{host_triple}")) {
        return Ok(());
    }
    Err(Error::operational(
        "toolchain.not_installed",
        format!("{channel} is not installed"),
    ))
}

fn strip_base(channel: &str) -> Result<&str> {
    for base in ["stable", "beta", "nightly"] {
        if let Some(rest) = channel.strip_prefix(base) {
            return Ok(rest);
        }
    }
    // SemVer: digits '.' digits '.' digits.
    let bytes = channel.as_bytes();
    let mut index = 0;
    for _ in 0..3 {
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return Err(Error::operational(
                "toolchain.channel_invalid",
                format!("{channel:?} is not a channel name"),
            ));
        }
        if index < bytes.len() && bytes[index] == b'.' {
            index += 1;
        }
    }
    Ok(&channel[index..])
}

fn strip_date(rest: &str) -> &str {
    let Some(tail) = rest.strip_prefix('-') else {
        return rest;
    };
    let bytes = tail.as_bytes();
    let date = bytes.len() >= 10
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit);
    if date { &tail[10..] } else { rest }
}

fn looks_like_triple(text: &str) -> bool {
    text.matches('-').count() >= 2
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// The channel `xqua toolchain resolve --channel <c>` recorded in `lock` for
/// `host_triple`, when no toolchain file under `root` names a channel or a
/// path. Pass it to [`resolve`] as the explicit channel: the toolchain file
/// stays authoritative, and the recorded release is still checked against the
/// pin afterwards.
pub fn recorded_channel(
    host: &Host<'_>,
    root: &Path,
    lock: Option<&XquaLock>,
    host_triple: &str,
) -> Result<Option<String>> {
    if read_toolchain_file(host, root)?
        .is_some_and(|input| input.channel.is_some() || input.path.is_some())
    {
        return Ok(None);
    }
    Ok(lock
        .and_then(|lock| lock.pin_for(host_triple))
        .filter(|pin| pin.source == "rustup")
        .map(|pin| pin.channel.clone()))
}

/// Resolve a toolchain from the explicit channel (if any), else the file under
/// `root`. No file, no path, and no channel is `toolchain.no_channel`.
pub fn resolve(
    host: &Host<'_>,
    probe: &dyn ToolchainProbe,
    root: &Path,
    explicit_channel: Option<&str>,
    host_triple: &str,
) -> Result<ResolvedToolchain> {
    let input = read_toolchain_file(host, root)?;
    let channel = match explicit_channel {
        Some(channel) => Some(channel.to_string()),
        None => input.as_ref().and_then(|input| input.channel.clone()),
    };
    let path = input.as_ref().and_then(|input| input.path.clone());
    match (channel, path) {
        (Some(channel), _) => {
            validate_channel(probe, &channel, host_triple)?;
            resolve_rustup(host, probe, &channel, input.as_ref(), host_triple)
        }
        (None, Some(path)) => resolve_path(host, probe, &path, root),
        (None, None) => Err(Error::operational(
            "toolchain.no_channel",
            "no Rust toolchain is selected for this workspace: run `xqua toolchain resolve --channel stable` (or another installed channel) to record one in xqua.lock, or add a rust-toolchain.toml",
        )),
    }
}

fn resolve_rustup(
    _host: &Host<'_>,
    probe: &dyn ToolchainProbe,
    channel: &str,
    input: Option<&ToolchainInput>,
    _host_triple: &str,
) -> Result<ResolvedToolchain> {
    let rustc = probe.which(channel, "rustc")?;
    let version = probe.rustc_version(&rustc)?;
    let installed_components = probe.components(channel)?;
    let installed_targets = probe.targets(channel)?;
    if let Some(input) = input {
        for component in &input.components {
            if !installed_components.contains(component) {
                return Err(Error::operational(
                    "toolchain.component_missing",
                    format!("component {component} is not installed for {channel}"),
                ));
            }
        }
        for target in &input.targets {
            if !installed_targets.contains(target) {
                return Err(Error::operational(
                    "toolchain.target_missing",
                    format!("target {target} is not installed for {channel}"),
                ));
            }
        }
    }
    let cargo = probe.which_cargo(channel)?;
    let cargo_version = match &cargo {
        Some(c) => Some(probe.cargo_version(c)?),
        None => None,
    };
    let identity = ToolchainIdentity::new(
        &version.host,
        &version.release,
        &version.commit_hash,
        cargo_version.as_ref(),
    );
    Ok(ResolvedToolchain {
        channel: channel.to_string(),
        source: ToolchainSource::Rustup,
        rustc,
        cargo,
        version,
        cargo_version: cargo_version.map(|cv| cv.stdout),
        identity,
        targets: installed_targets,
    })
}

fn resolve_path_bin(host: &Host<'_>, dir: &Path, name: &str) -> Result<Option<PathBuf>> {
    let exe = std::env::consts::EXE_SUFFIX;
    let bin_dir = dir.join("bin");
    let primary = bin_dir.join(format!("{name}{exe}"));
    match host.fs.metadata(&primary) {
        Ok(meta) if !meta.is_dir => return Ok(Some(primary)),
        Ok(_) => {
            return Err(Error::operational(
                "toolchain.path_invalid",
                format!("{}/bin/{name}{exe} is a directory", dir.display()),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(Error::from_io("toolchain.read", e)),
    }
    if !exe.is_empty() {
        let bare = bin_dir.join(name);
        match host.fs.metadata(&bare) {
            Ok(meta) if !meta.is_dir => return Ok(Some(bare)),
            Ok(_) => {
                return Err(Error::operational(
                    "toolchain.path_invalid",
                    format!("{}/bin/{name} is a directory", dir.display()),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::from_io("toolchain.read", e)),
        }
    }
    Ok(None)
}

fn resolve_path(
    host: &Host<'_>,
    probe: &dyn ToolchainProbe,
    path: &Path,
    root: &Path,
) -> Result<ResolvedToolchain> {
    let dir = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    let rustc = resolve_path_bin(host, &dir, "rustc")?.ok_or_else(|| {
        Error::operational(
            "toolchain.path_invalid",
            format!("{} has no bin/rustc", dir.display()),
        )
    })?;
    let cargo = resolve_path_bin(host, &dir, "cargo")?;
    let version = probe.rustc_version(&rustc)?;
    let cargo_version = match &cargo {
        Some(c) => Some(probe.cargo_version(c)?),
        None => None,
    };
    let identity = ToolchainIdentity::new(
        &version.host,
        &version.release,
        &version.commit_hash,
        cargo_version.as_ref(),
    );
    Ok(ResolvedToolchain {
        channel: "path".to_string(),
        source: ToolchainSource::Path,
        rustc,
        cargo,
        version,
        cargo_version: cargo_version.map(|cv| cv.stdout),
        identity,
        targets: BTreeSet::new(),
    })
}

/// The adoption record written under `<home>/toolchains/rust/<id>.toml`.
pub fn adoption_record(resolved: &ResolvedToolchain) -> String {
    let mut out = String::new();
    out.push_str("version = 1\n");
    out.push_str(&format!("id = {}\n", toml_string(&resolved.identity.id)));
    out.push_str(&format!(
        "host = {}\n",
        toml_string(&resolved.identity.host)
    ));
    out.push_str(&format!("channel = {}\n", toml_string(&resolved.channel)));
    out.push_str(&format!(
        "release = {}\n",
        toml_string(&resolved.identity.release)
    ));
    out.push_str(&format!(
        "commit_hash = {}\n",
        toml_string(&resolved.identity.commit_hash)
    ));
    if let Some(cargo_version) = &resolved.identity.cargo_version {
        out.push_str(&format!("cargo_version = {}\n", toml_string(cargo_version)));
    }
    if let Some(cargo_version_hash) = &resolved.identity.cargo_version_hash {
        out.push_str(&format!(
            "cargo_version_hash = {}\n",
            toml_string(cargo_version_hash)
        ));
    }
    out.push_str(&format!(
        "source = {}\n",
        toml_string(match resolved.source {
            ToolchainSource::Rustup => "rustup",
            ToolchainSource::Path => "path",
        })
    ));
    out.push_str(&format!(
        "rustc = {}\n",
        toml_string(&path_text(&resolved.rustc))
    ));
    if let Some(cargo) = &resolved.cargo {
        out.push_str(&format!("cargo = {}\n", toml_string(&path_text(cargo))));
    }
    out.push_str(&format!(
        "targets = [{}]\n",
        resolved
            .targets
            .iter()
            .map(|target| toml_string(target))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.push_str(&format!(
        "rustc_vv = {}\n",
        toml_string(&resolved.version.full)
    ));
    out
}

fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The production probe: `rustup` and `rustc` with no shell, no ambient
/// `RUSTUP_TOOLCHAIN`, and an explicit `--toolchain` for every rustup call.
pub struct RealProbe;

impl RealProbe {
    fn run_raw(path: &Path, args: &[&str]) -> Result<std::process::Output> {
        let mut cmd = Command::new(path);
        cmd.args(args)
            .env_remove("RUSTUP_TOOLCHAIN")
            .env_remove("RUSTC")
            .env_remove("CARGO");
        xqua_os::spawn_probe(&mut cmd)
            .map_err(|e| Error::operational("toolchain.probe", e.to_string()))
    }

    fn command(path: &Path, args: &[&str]) -> Result<std::process::Output> {
        let output = Self::run_raw(path, args)?;
        if !output.status.success() {
            return Err(Error::operational(
                "toolchain.probe",
                format!(
                    "{} {:?} exited {}: {}",
                    path.display(),
                    args,
                    output.status.code().unwrap_or(-1),
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ));
        }
        Ok(output)
    }

    fn rustup_bin() -> Result<PathBuf> {
        which_on_path("rustup")
            .ok_or_else(|| Error::operational("toolchain.probe", "rustup was not found on PATH"))
    }

    fn rustup(args: &[&str]) -> Result<std::process::Output> {
        let rustup = Self::rustup_bin()?;
        Self::command(&rustup, args)
    }

    fn rustup_raw(args: &[&str]) -> Result<(PathBuf, std::process::Output)> {
        let rustup = Self::rustup_bin()?;
        let output = Self::run_raw(&rustup, args)?;
        Ok((rustup, output))
    }
}

fn which_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let exe = std::env::consts::EXE_SUFFIX;
    let exe_name = format!("{name}{exe}");
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(&exe_name);
        if candidate.is_file() {
            return Some(candidate);
        }
        if !exe.is_empty() {
            let bare = dir.join(name);
            if bare.is_file() {
                return Some(bare);
            }
        }
    }
    None
}

impl ToolchainProbe for RealProbe {
    fn which(&self, channel: &str, tool: &str) -> Result<PathBuf> {
        let tool = match tool {
            "rustc" => "rustc",
            "cargo" => "cargo",
            _ => {
                return Err(Error::operational(
                    "toolchain.probe",
                    format!("unknown tool {tool:?}"),
                ));
            }
        };
        let output = Self::rustup(&["which", "--toolchain", channel, tool])?;
        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if text.is_empty() {
            return Err(Error::operational(
                "toolchain.probe",
                format!("rustup which {tool} returned nothing"),
            ));
        }
        Ok(PathBuf::from(text))
    }

    fn which_cargo(&self, channel: &str) -> Result<Option<PathBuf>> {
        let args = ["which", "--toolchain", channel, "cargo"];
        let (rustup, output) = Self::rustup_raw(&args)?;
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if text.is_empty() {
                return Err(Error::operational(
                    "toolchain.probe",
                    "rustup which cargo returned nothing",
                ));
            }
            let path = PathBuf::from(text);
            return Ok(path.is_file().then_some(path));
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("not installed")
            || lower.contains("no such file")
            || lower.contains("does not have")
        {
            return Ok(None);
        }
        Err(Error::operational(
            "toolchain.probe",
            format!(
                "{} {:?} exited {}: {}",
                rustup.display(),
                args,
                output.status.code().unwrap_or(-1),
                stderr.trim()
            ),
        ))
    }

    fn rustc_version(&self, rustc: &Path) -> Result<RustcVersion> {
        let output = Self::command(rustc, &["-vV"])?;
        let full = String::from_utf8_lossy(&output.stdout)
            .trim_end()
            .to_string();
        let field = |name: &str| -> Option<String> {
            full.lines()
                .find_map(|line| line.strip_prefix(name).map(str::trim).map(str::to_string))
        };
        let release = field("release:")
            .ok_or_else(|| Error::operational("toolchain.probe", "rustc -vV has no release"))?;
        let commit_hash = field("commit-hash:")
            .ok_or_else(|| Error::operational("toolchain.probe", "rustc -vV has no commit-hash"))?;
        let host = field("host:")
            .ok_or_else(|| Error::operational("toolchain.probe", "rustc -vV has no host"))?;
        Ok(RustcVersion {
            release,
            commit_hash,
            host,
            full,
        })
    }

    fn cargo_version(&self, cargo: &Path) -> Result<CargoVersion> {
        let output = Self::command(cargo, &["-V"])?;
        Ok(CargoVersion {
            stdout: String::from_utf8_lossy(&output.stdout).trim().to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        })
    }

    fn components(&self, channel: &str) -> Result<BTreeSet<String>> {
        let output = Self::rustup(&["component", "list", "--installed", "--toolchain", channel])?;
        Ok(first_words(&String::from_utf8_lossy(&output.stdout)))
    }

    fn targets(&self, channel: &str) -> Result<BTreeSet<String>> {
        let output = Self::rustup(&["target", "list", "--installed", "--toolchain", channel])?;
        Ok(first_words(&String::from_utf8_lossy(&output.stdout)))
    }

    fn installed(&self) -> Result<BTreeSet<String>> {
        let output = Self::rustup(&["toolchain", "list"])?;
        Ok(first_words(&String::from_utf8_lossy(&output.stdout)))
    }
}

fn first_words(output: &str) -> BTreeSet<String> {
    output
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_string)
        .collect()
}

/// Check a resolved toolchain against a `--locked` pin.
pub fn check_locked(
    resolved: &ResolvedToolchain,
    lock: Option<&crate::xqua_lock::XquaLock>,
) -> Result<()> {
    let lock = lock.ok_or_else(|| {
        Error::operational(
            "toolchain.pin_missing",
            format!("xqua.lock has no pin for host {HOST_TRIPLE}"),
        )
    })?;
    let pin = lock.pin_for(&resolved.identity.host).ok_or_else(|| {
        Error::operational(
            "toolchain.pin_missing",
            format!("xqua.lock has no pin for host {}", resolved.identity.host),
        )
    })?;
    if pin.release != resolved.identity.release
        || pin.commit_hash != resolved.identity.commit_hash
        || pin.cargo_version != resolved.identity.cargo_version
    {
        return Err(Error::operational(
            "toolchain.pin_stale",
            format!(
                "installed toolchain {} ({}) does not match the pin",
                resolved.identity.release, resolved.identity.commit_hash
            ),
        ));
    }
    Ok(())
}
