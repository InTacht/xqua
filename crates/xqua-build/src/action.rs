//! Action model, tool identity, and the framed action key.
//!
//! `platform_key` folds host, target, the invoked name, the resolved tool path
//! and file hash, the tool version hash, and the PATH digest. `task_key` folds
//! the tool file and version hashes, argv, cwd, the declared environment, the
//! input trees, and the declared outputs. `action_key` folds the two. Every
//! vector is `u32_le(count)` followed by framed elements, so order and
//! boundaries are unambiguous.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
};

use serde::{Deserialize, Serialize};
use xqua_cas::hash::{hash, hash_stream, hex_encode, path_digest};
use xqua_home::{Config, JobMemorySource};
use xqua_os::{Error, Result};

/// The tool behind an action: what was invoked, the real path it resolved to,
/// that file's hash, and the version hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolId {
    /// The name as written in `argv[0]`.
    pub invoked: String,
    /// The resolved executable path (behind a rustup proxy when applicable).
    pub tool_path: PathBuf,
    /// BLAKE3 of the tool file under `xqua/tool/v1`.
    pub file_hash: String,
    /// Hash of the tool version output under `xqua/tool-version/v1`.
    pub version_hash: String,
}

impl ToolId {
    /// True when the tool reported a version that is part of the action key.
    pub(crate) fn has_version(&self) -> bool {
        !self.version_hash.is_empty()
            && self.version_hash != unprobed_version_hash()
            && !self.is_untrusted()
    }

    /// True for a tool of a rustup toolchain that only the repository vouches
    /// for. Its other files are not in the action key.
    pub fn is_untrusted(&self) -> bool {
        self.version_hash == untrusted_version_hash()
    }
}

/// A validated relative path: UTF-8, `/` separated, relative, no `..`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RelPath(String);

impl RelPath {
    /// Validate a relative path.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.is_empty() {
            return Err(Error::usage("path.empty", "a relative path is not empty"));
        }
        if value.starts_with('/') || value.contains('\\') {
            return Err(Error::usage(
                "path.absolute",
                format!("{value} is not a relative `/`-separated path"),
            ));
        }
        for part in value.split('/') {
            if part == ".." {
                return Err(Error::usage(
                    "path.parent",
                    format!("{value} must not contain `..`"),
                ));
            }
        }
        Ok(Self(value))
    }

    /// The path string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RelPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// A validated input mount name: non-empty ASCII.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Mount(String);

impl Mount {
    /// Validate a mount name.
    pub fn parse(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.is_empty() || !value.is_ascii() {
            return Err(Error::usage(
                "mount.bad_name",
                "a mount name is non-empty ASCII",
            ));
        }
        Ok(Self(value))
    }

    /// The mount name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Mount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Everything that determines one action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionSpec {
    /// The resolved tool.
    pub tool: ToolId,
    /// The full argument vector, `argv[0]` included.
    pub argv: Vec<String>,
    /// Working directory relative to the action root.
    pub cwd: RelPath,
    /// Declared input trees by mount name.
    pub inputs: BTreeMap<Mount, xqua_cas::TreeHash>,
    /// The effective environment (fixed set merged with declared values).
    /// `PATH` enters the platform key only; every other name enters the task
    /// key.
    pub env: BTreeMap<String, String>,
    /// Host triple or label.
    pub host: String,
    /// Target triple or label.
    pub target: String,
    /// Declared output paths.
    pub outputs: Vec<RelPath>,
}

/// The three keys of one action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionKey {
    /// Platform part.
    pub platform_key: String,
    /// Task part.
    pub task_key: String,
    /// Fold of the two.
    pub key: String,
}

/// How a process ended. A signal death is a distinct outcome, never a
/// completed execution: only `Exited` is replayable, so a result type can
/// never say `finished` without an exit code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum ProcessOutcome {
    /// The process exited with this code; replayable.
    Exited {
        /// Exit code.
        exit: i32,
    },
    /// The process died from this signal; never replayed.
    Signaled {
        /// Signal number.
        signal: i32,
    },
    /// The process was cancelled by xqua; never replayed.
    Cancelled,
}

impl ProcessOutcome {
    /// The stored state spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            ProcessOutcome::Exited { .. } => "finished",
            ProcessOutcome::Signaled { .. } => "signaled",
            ProcessOutcome::Cancelled => "cancelled",
        }
    }

    /// The exit code a caller should use: the process code, `128 + signal`,
    /// or 130 for a cancellation. Only `Exited(0)` yields zero.
    pub fn exit_code(self) -> i32 {
        match self {
            ProcessOutcome::Exited { exit } => exit,
            ProcessOutcome::Signaled { signal } => 128 + signal,
            ProcessOutcome::Cancelled => 130,
        }
    }

    /// True when a stored result of this outcome may be replayed.
    pub fn is_replayable(self) -> bool {
        matches!(self, ProcessOutcome::Exited { .. })
    }

    /// The exit code recorded in evidence.
    pub fn evidence_exit(self) -> i32 {
        match self {
            ProcessOutcome::Exited { exit } => exit,
            ProcessOutcome::Signaled { signal } => 128 + signal,
            ProcessOutcome::Cancelled => -1,
        }
    }
}

/// The fixed machine job budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// Job slots from CPU count.
    pub cpu: u32,
    /// Total memory budget in bytes.
    pub mem_bytes: u64,
    /// Memory reserved per running job in bytes.
    pub mem_per_job: u64,
    /// Per-stream captured stdout/stderr ceiling in bytes; extra bytes are
    /// discarded and the result records a truncation marker.
    pub output_bytes: u64,
}

impl Budget {
    /// The budget from a parsed home config.
    pub fn from_config(config: &Config) -> Self {
        Self {
            cpu: config.jobs_cpu,
            mem_bytes: config.mem_bytes,
            mem_per_job: config.mem_per_job,
            output_bytes: config.output_bytes,
        }
    }

    /// The budget of a run that was asked for `requested` jobs. More than the
    /// default number raises it, up to the CPU count. A memory limit that the
    /// user wrote stays a hard cap. When `requested` is `None`, a positive
    /// `XQUA_JOBS` environment variable caps the concurrency.
    pub fn for_jobs(config: &Config, requested: Option<u32>) -> Self {
        let env_cap = std::env::var("XQUA_JOBS").ok();
        Self::for_jobs_with_env(config, requested, env_cap.as_deref())
    }

    /// Like [`Budget::for_jobs`], with an explicit `XQUA_JOBS` value.
    pub fn for_jobs_with_env(
        config: &Config,
        requested: Option<u32>,
        xqua_jobs_env: Option<&str>,
    ) -> Self {
        let mut budget = Self::from_config(config);
        if let Some(jobs) = requested {
            if config.job_memory_source != JobMemorySource::User {
                let wanted = u64::from(jobs.min(budget.cpu)).saturating_mul(budget.mem_per_job);
                budget.mem_bytes = budget.mem_bytes.max(wanted);
            }
        } else if let Some(cap) = xqua_jobs_env
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&n| n >= 1)
        {
            budget.cpu = budget.cpu.min(cap);
        }
        budget
    }

    /// The number of concurrent jobs: `min(cpu, mem_bytes / mem_per_job)`,
    /// never less than one. Memory is a fixed reservation per job, not
    /// what the job uses.
    pub fn max_jobs(&self) -> u32 {
        let by_memory = self
            .mem_bytes
            .checked_div(self.mem_per_job)
            .unwrap_or(u32::MAX as u64)
            .min(u32::MAX as u64) as u32;
        self.cpu.min(by_memory).max(1)
    }

    /// Populate `env` with unkeyed runtime budget hints (`XQUA_EFFECTIVE_JOBS`,
    /// `XQUA_CPU_BUDGET`, `XQUA_MEMORY_BUDGET_BYTES`) without overwriting any
    /// key already present in `env` or `skip`.
    pub fn export_unkeyed_env(
        &self,
        env: &mut BTreeMap<String, String>,
        skip: Option<&BTreeMap<String, String>>,
    ) {
        for (name, value) in [
            ("XQUA_EFFECTIVE_JOBS", self.max_jobs().to_string()),
            ("XQUA_CPU_BUDGET", self.cpu.to_string()),
            ("XQUA_MEMORY_BUDGET_BYTES", self.mem_bytes.to_string()),
        ] {
            let present = xqua_os::env_get(env, name).is_some()
                || skip.is_some_and(|s| xqua_os::env_get(s, name).is_some());
            if !present {
                xqua_os::env_upsert(env, name, value);
            }
        }
    }
}

/// Build the framed action key for `spec`, given the effective `PATH`.
pub fn build_key(spec: &ActionSpec, path: &str) -> Result<ActionKey> {
    let argv_blob = vector(spec.argv.iter().map(|arg| arg.as_bytes().to_vec()));
    let mut env_items: Vec<Vec<u8>> = Vec::new();
    for (key, value) in &spec.env {
        if key == "PATH" {
            continue;
        }
        let mut item = key.as_bytes().to_vec();
        item.push(0);
        item.extend_from_slice(value.as_bytes());
        env_items.push(item);
    }
    let env_blob = vector(env_items.into_iter());
    let mut input_blob_items: Vec<Vec<u8>> = Vec::new();
    for (mount, tree) in &spec.inputs {
        let mut item = mount.as_str().as_bytes().to_vec();
        item.push(0);
        item.extend_from_slice(tree.as_str().as_bytes());
        input_blob_items.push(item);
    }
    let input_blob = vector(input_blob_items.into_iter());
    let output_blob = vector(
        spec.outputs
            .iter()
            .map(|out| out.as_str().as_bytes().to_vec()),
    );
    let path_hash = path_digest(path);

    let platform_key = hex_encode(&hash(
        "xqua/platform/v1",
        &[
            b"host",
            spec.host.as_bytes(),
            b"target",
            spec.target.as_bytes(),
            b"invoked",
            spec.tool.invoked.as_bytes(),
            b"tool_path",
            spec.tool.tool_path.to_string_lossy().as_bytes(),
            b"tool_file",
            spec.tool.file_hash.as_bytes(),
            b"tool_version",
            spec.tool.version_hash.as_bytes(),
            b"path",
            path_hash.as_bytes(),
        ],
    ));
    let task_key = hex_encode(&hash(
        "xqua/task/v1",
        &[
            b"tool_file",
            spec.tool.file_hash.as_bytes(),
            b"tool_version",
            spec.tool.version_hash.as_bytes(),
            b"argv",
            &argv_blob,
            b"cwd",
            spec.cwd.as_str().as_bytes(),
            b"env",
            &env_blob,
            b"inputs",
            &input_blob,
            b"outputs",
            &output_blob,
        ],
    ));
    let key = hex_encode(&hash(
        "xqua/action/v1",
        &[platform_key.as_bytes(), task_key.as_bytes()],
    ));
    Ok(ActionKey {
        platform_key,
        task_key,
        key,
    })
}

fn vector(items: impl Iterator<Item = Vec<u8>>) -> Vec<u8> {
    let items: Vec<Vec<u8>> = items.collect();
    let mut out = Vec::new();
    out.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for item in items {
        out.extend_from_slice(&(item.len() as u64).to_le_bytes());
        out.extend_from_slice(&item);
    }
    out
}

/// Compiler and toolchain binaries that rustup wraps with a proxy in
/// `~/.cargo/bin`.
pub const RUSTUP_PROXIED_TOOLS: &[&str] = &[
    "cargo",
    "rustc",
    "rustdoc",
    "rustfmt",
    "cargo-fmt",
    "clippy-driver",
    "cargo-clippy",
];

/// Resolve a tool through `PATH`, following a rustup proxy to the selected
/// toolchain when `argv[0]` is a rustup-proxied Rust tool. A missing tool is
/// exit 2 `tool.unresolved`.
pub fn resolve_tool(invoked: &str, path: &str) -> Result<ToolId> {
    resolve_tool_in_env(invoked, path, &BTreeMap::new())
}

/// Resolve a tool through `PATH`, honoring a declared `RUSTUP_TOOLCHAIN` in
/// `declared_env` when following a rustup proxy.
///
/// Resolution runs outside the sandbox and `declared_env` can come from a
/// repository, so a declared `PATH` never chooses which `rustup` runs, and a
/// toolchain only the repository vouches for is hashed but not executed.
pub fn resolve_tool_in_env(
    invoked: &str,
    path: &str,
    declared_env: &BTreeMap<String, String>,
) -> Result<ToolId> {
    let located = which_filtered(invoked, path, |candidate| {
        invoked != "cargo" || !xqua_os::is_xqua_shim_binary(candidate)
    })
    .ok_or_else(|| Error::operational("tool.unresolved", format!("{invoked} is not on PATH")))?;
    let real = std::fs::canonicalize(&located).unwrap_or_else(|_| located.clone());

    if RUSTUP_PROXIED_TOOLS.contains(&invoked) && is_rustup_proxy(&real) {
        // `rustup which` runs without a shell and honors declared or ambient
        // RUSTUP_TOOLCHAIN. A proxy that cannot be resolved is refused instead
        // of keying the proxy binary with an empty version, which would hide a
        // toolchain switch.
        let own_path = xqua_os::env_get(declared_env, "PATH")
            .map(|_| std::env::var("PATH").unwrap_or_default());
        let rustup = which("rustup", own_path.as_deref().unwrap_or(path)).ok_or_else(|| {
            Error::operational(
                "tool.unresolved",
                format!("{invoked} is a rustup proxy but rustup is not on PATH"),
            )
        })?;
        let mut cmd = Command::new(&rustup);
        cmd.arg("which");
        if let Some(tc) =
            xqua_os::env_get(declared_env, "RUSTUP_TOOLCHAIN").filter(|value| !value.is_empty())
        {
            cmd.arg("--toolchain").arg(tc).env("RUSTUP_TOOLCHAIN", tc);
        }
        cmd.arg(invoked);
        let output = xqua_os::spawn_probe(&mut cmd).map_err(|e| {
            Error::operational(
                "tool.unresolved",
                format!("rustup which {invoked} failed: {e}"),
            )
        })?;
        if !output.status.success() {
            return Err(Error::operational(
                "tool.unresolved",
                format!(
                    "rustup which {invoked} failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
            ));
        }
        let resolved = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let tool_path = PathBuf::from(&resolved);
        if resolved.is_empty() || !tool_path.is_file() {
            return Err(Error::operational(
                "tool.unresolved",
                format!("rustup which {invoked} did not resolve a tool file"),
            ));
        }
        let file_hash = hash_file(&tool_path)?;
        // An untrusted toolchain is keyed by its binary only. A ReadPatch tracks
        // the other files its tools read, and a result without one never
        // replays.
        // `ceiling: without a tracer these actions run every time, revisit: when
        // version probes run in the sandbox`.
        let trusted = tool_path
            .ancestors()
            .nth(2)
            .is_some_and(|dir| xqua_os::trusted_toolchain_dir(dir).is_some());
        let version_hash = if trusted {
            let (stdout, stderr) = version_output(invoked, &tool_path)?;
            hex_encode(&hash(
                "xqua/tool-version/v1",
                &[stdout.as_slice(), stderr.as_slice()],
            ))
        } else {
            untrusted_version_hash()
        };
        return Ok(ToolId {
            invoked: invoked.to_string(),
            tool_path,
            file_hash,
            version_hash,
        });
    }

    let file_hash = hash_file(&real)?;
    let version_hash = unprobed_version_hash();
    Ok(ToolId {
        invoked: invoked.to_string(),
        tool_path: real,
        file_hash,
        version_hash,
    })
}

/// The identity of a tool at a known path: no `PATH` lookup and no rustup
/// proxy resolution. The caller supplies the version hash it already framed
/// (for cargo, the toolchain hash over `cargo -V`).
pub fn tool_at(invoked: &str, tool_path: &Path, version_hash: String) -> Result<ToolId> {
    let file_hash = hash_file(tool_path)?;
    Ok(ToolId {
        invoked: invoked.to_string(),
        tool_path: tool_path.to_path_buf(),
        file_hash,
        version_hash,
    })
}

/// The version hash of a tool whose version was never probed.
fn unprobed_version_hash() -> String {
    hex_encode(&hash("xqua/tool-version/v1", &[b""]))
}

/// The version hash of a tool that was not probed because its toolchain is not
/// trusted.
fn untrusted_version_hash() -> String {
    hex_encode(&hash("xqua/tool-untrusted/v1", &[]))
}

fn hash_file(path: &Path) -> Result<String> {
    let mut file = std::fs::File::open(path).map_err(|e| Error::from_io("tool.open", e))?;
    let hash =
        hash_stream("xqua/tool/v1", &mut file).map_err(|e| Error::from_io("tool.hash", e))?;
    Ok(hex_encode(&hash))
}

fn is_rustup_proxy(real: &Path) -> bool {
    let exe = std::env::consts::EXE_SUFFIX;
    let names = ["rustup", "rustup-init"];
    if let Some(name) = real.file_name().and_then(|n| n.to_str())
        && names.iter().any(|base| matches_exe_name(name, base, exe))
    {
        return true;
    }
    // A rustup proxy also lives alongside an executable `rustup` (or
    // `rustup-init`) in the same directory, such as `~/.cargo/bin` or
    // Homebrew's Cellar bin dir where macOS ad-hoc codesigning gives each
    // proxy binary a distinct file hash. A real toolchain bin dir never
    // contains `rustup`.
    if let Some(parent) = real.parent() {
        for base in names {
            if is_executable(&parent.join(format!("{base}{exe}")))
                || (!exe.is_empty() && is_executable(&parent.join(base)))
            {
                return true;
            }
        }
    }
    false
}

fn matches_exe_name(actual: &str, base: &str, exe: &str) -> bool {
    if cfg!(windows) {
        actual.eq_ignore_ascii_case(base)
            || (!exe.is_empty() && actual.eq_ignore_ascii_case(&format!("{base}{exe}")))
    } else {
        actual == base || (!exe.is_empty() && actual == format!("{base}{exe}"))
    }
}

fn version_output(invoked: &str, tool_path: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let args: &[&str] = if invoked == "rustc" {
        &["-vV"]
    } else {
        &["-V"]
    };
    let mut cmd = Command::new(tool_path);
    cmd.args(args);
    if invoked == "cargo" {
        cmd.env("XQUA_SHIM_BYPASS", "1");
    }
    let output = xqua_os::spawn_probe(&mut cmd).map_err(|e| Error::from_io("tool.version", e))?;
    Ok((output.stdout, output.stderr))
}

/// Find `name` on `path`. A name containing a separator is used as given.
pub fn which(name: &str, path: &str) -> Option<PathBuf> {
    which_filtered(name, path, |_| true)
}

fn which_filtered(
    name: &str,
    path: &str,
    mut accept: impl FnMut(&Path) -> bool,
) -> Option<PathBuf> {
    if name.contains('/') || name.contains('\\') {
        let candidate = PathBuf::from(name);
        return (is_executable(&candidate) && accept(&candidate)).then_some(candidate);
    }
    let separator = if cfg!(windows) { ';' } else { ':' };
    for dir in path.split(separator) {
        if dir.is_empty() {
            continue;
        }
        let candidate = Path::new(dir).join(name);
        if is_executable(&candidate) && accept(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat", "com"] {
                let with_ext = Path::new(dir).join(format!("{name}.{ext}"));
                if is_executable(&with_ext) && accept(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::{resolve_tool, version_output};

    #[cfg(unix)]
    #[test]
    fn test_resolve_cargo_skips_shim_and_version_output_sets_bypass() {
        use std::os::unix::fs::PermissionsExt;

        let dir = xqua_test_support::scratch("action-shim-filter");
        let shim_dir = dir.join("shim-bin");
        let real_dir = dir.join("real-bin");
        std::fs::create_dir_all(&shim_dir).expect("shim dir");
        std::fs::create_dir_all(&real_dir).expect("real dir");

        let shim_cargo = shim_dir.join("cargo");
        let mut shim_bytes = b"#!/bin/sh\n# ".to_vec();
        shim_bytes.extend_from_slice(xqua_os::XQUA_SHIM_MARKER_PREFIX);
        shim_bytes.extend_from_slice(xqua_os::XQUA_SHIM_MARKER_SUFFIX);
        shim_bytes.extend_from_slice(b"\nexit 99\n");
        std::fs::write(&shim_cargo, &shim_bytes).expect("write shim");
        std::fs::set_permissions(&shim_cargo, std::fs::Permissions::from_mode(0o755))
            .expect("chmod shim");

        let real_cargo = real_dir.join("cargo");
        std::fs::write(
            &real_cargo,
            "#!/bin/sh\nprintf 'bypass=%s\\n' \"$XQUA_SHIM_BYPASS\"\n",
        )
        .expect("write real cargo");
        std::fs::set_permissions(&real_cargo, std::fs::Permissions::from_mode(0o755))
            .expect("chmod real");

        let path = format!("{}:{}", shim_dir.display(), real_dir.display());
        let resolved = resolve_tool("cargo", &path).expect("resolves real cargo past shim");
        assert_eq!(
            resolved.tool_path,
            std::fs::canonicalize(&real_cargo).expect("canonical real cargo")
        );

        let (stdout, _) = version_output("cargo", &real_cargo).expect("version output");
        assert_eq!(stdout, b"bypass=1\n");

        let shim_only_path = shim_dir.to_string_lossy().into_owned();
        let err = resolve_tool("cargo", &shim_only_path)
            .expect_err("shim-only PATH must fail with tool.unresolved");
        assert_eq!(err.code, "tool.unresolved");
    }
}
