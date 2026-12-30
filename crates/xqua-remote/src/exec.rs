//! Opt-in sandboxed remote execution (`exec-v1`) over `xqua server --exec`.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use xqua_cas::{
    BlobKey, TreeHash, canonical_json,
    hash::{DOMAIN_BLOB, DOMAIN_TREE, hash_bytes, hex_encode, is_hex64},
    validate_tree_entry_path,
};
use xqua_os::{
    DirectCommand, Error, FileMode, Host, ProcessTree, ReadPatchBackend, ReadPatchMode, Result,
    SandboxMode, SandboxPolicy, SupervisedCommand, SupervisedStdio, TraceHandle, TraceOutcome,
    TraceRequest, TraceSetupErrorKind, dev_null, env_upsert, random_16_hex, system_optional_ro,
    termination_requested,
};

use crate::{
    ObjectKind,
    frame::MAX_TREE_BYTES,
    secret::RedactedSecret,
    store::{IndexedObject, InflightReadGuard, ObjectStore, StorageIndex},
};

/// Maximum `POST {prefix}/v1/exec` request body size (256 KiB).
pub const MAX_EXEC_REQUEST_BYTES: usize = 262_144;

/// Maximum `POST {prefix}/v1/exec` response body size (256 KiB).
pub const MAX_EXEC_RESPONSE_BYTES: usize = 262_144;

/// Maximum number of `argv` entries per remote exec request.
pub const MAX_EXEC_ARGV: usize = 256;

/// Maximum total UTF-8 byte length across `argv` entries (64 KiB).
pub const MAX_EXEC_ARGV_BYTES: usize = 65_536;

/// Maximum number of `env` variables per remote exec request.
pub const MAX_EXEC_ENV_VARS: usize = 128;

/// Maximum total UTF-8 byte length across `env` keys and values (64 KiB).
pub const MAX_EXEC_ENV_BYTES: usize = 65_536;

/// Maximum number of declared `outputs` paths per remote exec request.
pub const MAX_EXEC_OUTPUTS: usize = 256;

/// Maximum number of files materialized into a remote exec workspace.
pub const MAX_EXEC_WORKSPACE_FILES: usize = 10_000;

/// Default server `--exec-max-workspace-bytes` cap (256 MiB).
pub const DEFAULT_EXEC_MAX_WORKSPACE_BYTES: u64 = 268_435_456;

/// Maximum captured bytes per stdout/stderr stream (16 MiB).
pub const MAX_EXEC_STREAM_BYTES: usize = 16_777_216;

/// Default server `--exec-max-concurrent` slot limit.
pub const DEFAULT_EXEC_MAX_CONCURRENT: usize = 4;

/// Default server `--exec-timeout-secs` cap (5 minutes).
pub const DEFAULT_EXEC_TIMEOUT_SECS: u64 = 300;

const BLOCKED_ENV_EXACT: &[&str] = &[
    "PATH",
    "PATHEXT",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "SYSTEMROOT",
    "COMSPEC",
    "IFS",
    "ENV",
    "BASH_ENV",
    "CDPATH",
    "PROMPT_COMMAND",
    "SHELLOPTS",
    "GLIBC_TUNABLES",
    "GCONV_PATH",
    "LOCPATH",
    "NLSPATH",
    "HOSTALIASES",
    "GETCONF_DIR",
    "MALLOC_TRACE",
    "TZDIR",
    "RESOLV_HOST_CONF",
    "RES_OPTIONS",
    "LOCALDOMAIN",
    "NIS_PATH",
];

const BLOCKED_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_", "BASH_FUNC_", "XQUA_", "AWS_"];

/// Requested or configured sandbox enforcement for `exec-v1` (`Off` is unrepresentable).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecSandboxMode {
    #[default]
    Auto,
    Require,
}

impl ExecSandboxMode {
    /// Stable lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            ExecSandboxMode::Auto => "auto",
            ExecSandboxMode::Require => "require",
        }
    }

    /// Parse `"auto"` or `"require"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(ExecSandboxMode::Auto),
            "require" => Some(ExecSandboxMode::Require),
            _ => None,
        }
    }

    fn to_os(self) -> SandboxMode {
        match self {
            ExecSandboxMode::Auto => SandboxMode::Auto,
            ExecSandboxMode::Require => SandboxMode::Require,
        }
    }
}

/// Requested `ReadPatch` syscall tracing mode for `exec-v1`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecReadPatchMode {
    #[default]
    Auto,
    Require,
    Off,
}

impl ExecReadPatchMode {
    /// Stable lowercase spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            ExecReadPatchMode::Auto => "auto",
            ExecReadPatchMode::Require => "require",
            ExecReadPatchMode::Off => "off",
        }
    }

    /// Parse `"auto"`, `"require"`, or `"off"`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(ExecReadPatchMode::Auto),
            "require" => Some(ExecReadPatchMode::Require),
            "off" => Some(ExecReadPatchMode::Off),
            _ => None,
        }
    }

    fn to_os(self) -> ReadPatchMode {
        match self {
            ExecReadPatchMode::Auto => ReadPatchMode::Auto,
            ExecReadPatchMode::Require => ReadPatchMode::Require,
            ExecReadPatchMode::Off => ReadPatchMode::Off,
        }
    }
}

fn default_cwd() -> String {
    ".".to_string()
}

/// Wire request JSON for `POST {prefix}/v1/exec` (`exec-v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecRequest {
    pub v: u32,
    #[serde(default)]
    pub workspace_tree: String,
    pub argv: Vec<String>,
    #[serde(default = "default_cwd")]
    pub cwd: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub sandbox: ExecSandboxMode,
    #[serde(default)]
    pub read_patch: ExecReadPatchMode,
}

/// Wire response JSON for `POST {prefix}/v1/exec` (`exec-v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecResponse {
    pub v: u32,
    pub state: String,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub stdout_blob: String,
    pub stderr_blob: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    #[serde(default)]
    pub output_tree: String,
    pub worker_host: String,
    pub sandbox: String,
    pub network: bool,
    pub net_enforced: bool,
    pub read_patch_status: String,
    pub read_patch_backend: String,
    pub read_patch_entries: u64,
    #[serde(default)]
    pub unverified: Vec<String>,
}

/// Server-side `exec-v1` configuration.
#[derive(Clone, Debug)]
pub struct ExecServerConfig {
    pub sandbox: ExecSandboxMode,
    pub max_concurrent: usize,
    pub timeout_secs: u64,
    pub max_workspace_bytes: u64,
    pub supervisor: Option<PathBuf>,
    pub exec_token: Option<RedactedSecret>,
}

impl Default for ExecServerConfig {
    fn default() -> Self {
        Self {
            sandbox: ExecSandboxMode::Require,
            max_concurrent: DEFAULT_EXEC_MAX_CONCURRENT,
            timeout_secs: DEFAULT_EXEC_TIMEOUT_SECS,
            max_workspace_bytes: DEFAULT_EXEC_MAX_WORKSPACE_BYTES,
            supervisor: None,
            exec_token: None,
        }
    }
}

/// RAII concurrency slot guard for `active_execs`.
pub struct ExecConcurrencyGuard {
    active: Arc<AtomicUsize>,
}

impl ExecConcurrencyGuard {
    /// Atomically acquire an execution slot below `max_concurrent`.
    pub fn try_acquire(active: &Arc<AtomicUsize>, max_concurrent: usize) -> Option<Self> {
        let mut cur = active.load(Ordering::Acquire);
        loop {
            if cur >= max_concurrent {
                return None;
            }
            match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(Self {
                        active: Arc::clone(active),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ExecConcurrencyGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII cleanup guard for `v1/exec-tmp/<pid>-<nonce>`.
pub struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    /// Guard `path` for recursive cleanup on drop.
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Guarded directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        remove_dir_all_permissive(&self.path);
    }
}

fn set_dirs_0700_no_follow(dir: &Path) {
    #[cfg(unix)]
    {
        let fs = Host::real().fs;
        let Ok(meta) = std::fs::symlink_metadata(dir) else {
            return;
        };
        if !meta.file_type().is_dir() {
            return;
        }
        let _ = fs.set_file_mode(dir, 0o700);
        let Ok(entries) = fs.read_dir(dir) else {
            return;
        };
        for entry in entries {
            if entry.is_dir {
                let child = dir.join(&entry.name);
                set_dirs_0700_no_follow(&child);
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

fn remove_dir_all_permissive(path: &Path) {
    set_dirs_0700_no_follow(path);
    let _ = Host::real().fs.remove_dir_all(path);
}

/// True when `sandbox: "require"` can be strictly enforced (Linux Landlock ABI >= 4).
pub fn exec_sandbox_require_supported() -> bool {
    #[cfg(target_os = "linux")]
    {
        xqua_os::require_satisfiable(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Validate `ExecServerConfig` bounds and host `Require` capability at startup.
pub fn validate_exec_server_config(cfg: &ExecServerConfig) -> Result<()> {
    if !(1..=64).contains(&cfg.max_concurrent) {
        return Err(Error::usage(
            "server.bad_exec_config",
            "exec-max-concurrent must be between 1 and 64",
        ));
    }
    if !(1..=3600).contains(&cfg.timeout_secs) {
        return Err(Error::usage(
            "server.bad_exec_config",
            "exec-timeout-secs must be between 1 and 3600",
        ));
    }
    if !(1_024..=10_737_418_240).contains(&cfg.max_workspace_bytes) {
        return Err(Error::usage(
            "server.bad_exec_config",
            "exec-max-workspace-bytes must be between 1024 and 10737418240",
        ));
    }
    if cfg.sandbox == ExecSandboxMode::Require && !exec_sandbox_require_supported() {
        return Err(Error::operational(
            "server.exec_sandbox_unsupported",
            "--exec-sandbox require requires Linux with Landlock ABI >= 4",
        ));
    }
    Ok(())
}

/// Reap orphaned `v1/exec-tmp/*` directories older than `max_age_secs`.
pub fn sweep_stale_exec_tmp(store: &ObjectStore, max_age_secs: u64) -> Result<usize> {
    let host = Host::real();
    let fs = host.fs;
    if fs.is_symlink(store.root()).unwrap_or(false) {
        return Err(Error::invariant(
            "remote.symlink_refused",
            format!("symlink refused at {}", store.root().display()),
        ));
    }
    let v1 = store.root().join("v1");
    if fs.is_symlink(&v1).unwrap_or(false) {
        return Err(Error::invariant(
            "remote.symlink_refused",
            format!("symlink refused at {}", v1.display()),
        ));
    }
    let exec_tmp = v1.join("exec-tmp");
    if fs.is_symlink(&exec_tmp).unwrap_or(false) {
        return Err(Error::invariant(
            "remote.symlink_refused",
            format!("symlink refused at {}", exec_tmp.display()),
        ));
    }
    let entries = match fs.read_dir(&exec_tmp) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(Error::from_io("remote.transport", e)),
    };
    let now_ms = host.clock.wall_ms();
    let max_age_ms = max_age_secs.saturating_mul(1000);
    let mut removed = 0usize;
    for entry in entries {
        if !entry.is_dir {
            continue;
        }
        let path = exec_tmp.join(&entry.name);
        if fs.is_symlink(&path).unwrap_or(false) {
            continue;
        }
        if let Ok(meta) = fs.metadata(&path)
            && let Some(mod_ms) = meta.modified_ms
            && now_ms.saturating_sub(mod_ms) >= max_age_ms
        {
            set_dirs_0700_no_follow(&path);
            if fs.remove_dir_all(&path).is_ok() {
                removed += 1;
            }
        }
    }
    Ok(removed)
}

/// True when `key` is blocked by the `exec-v1` environment variable policy.
pub fn is_blocked_exec_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    BLOCKED_ENV_EXACT.contains(&upper.as_str())
        || BLOCKED_ENV_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
}

/// Validate an environment key/value pair for `exec-v1` requests.
pub fn validate_exec_env_pair(key: &str, val: &str) -> Result<()> {
    if key.is_empty() || key.contains('=') || key.contains('\0') {
        return Err(Error::usage(
            "remote.exec_invalid_request",
            format!("invalid environment key {key:?}"),
        ));
    }
    if val.contains('\0') {
        return Err(Error::usage(
            "remote.exec_invalid_request",
            format!("environment variable {key} contains NUL byte"),
        ));
    }
    if is_blocked_exec_env_key(key) {
        return Err(Error::usage(
            "remote.exec_invalid_request",
            format!("environment variable {key} is forbidden in exec-v1"),
        ));
    }
    Ok(())
}

fn validate_request(req: &ExecRequest, cfg: &ExecServerConfig) -> Result<u64> {
    if req.v != 1 {
        return Err(Error::usage(
            "remote.exec_invalid_request",
            format!("unsupported exec-v1 version {}", req.v),
        ));
    }
    if !req.workspace_tree.is_empty() {
        TreeHash::parse(&req.workspace_tree).map_err(|e| {
            Error::usage(
                "remote.exec_invalid_request",
                format!("invalid workspace_tree: {}", e.message),
            )
        })?;
    }
    if req.argv.is_empty() || req.argv.len() > MAX_EXEC_ARGV {
        return Err(Error::usage(
            "remote.exec_invalid_request",
            format!("argv must have 1..={MAX_EXEC_ARGV} entries"),
        ));
    }
    if req.argv[0].is_empty() {
        return Err(Error::usage(
            "remote.exec_invalid_request",
            "argv[0] must not be empty",
        ));
    }
    let mut argv_bytes = 0usize;
    for arg in &req.argv {
        if arg.contains('\0') {
            return Err(Error::usage(
                "remote.exec_invalid_request",
                "argv contains NUL byte",
            ));
        }
        argv_bytes = argv_bytes.saturating_add(arg.len());
        if argv_bytes > MAX_EXEC_ARGV_BYTES {
            return Err(Error::usage(
                "remote.exec_invalid_request",
                "argv exceeds 64 KiB byte cap",
            ));
        }
    }
    if req.cwd != "." {
        validate_tree_entry_path(&req.cwd).map_err(|why| {
            Error::usage(
                "remote.exec_invalid_request",
                format!("invalid cwd {:?}: {why}", req.cwd),
            )
        })?;
    }
    if req.env.len() > MAX_EXEC_ENV_VARS {
        return Err(Error::usage(
            "remote.exec_invalid_request",
            format!("env exceeds {MAX_EXEC_ENV_VARS} variables"),
        ));
    }
    let mut env_bytes = 0usize;
    for (k, v) in &req.env {
        validate_exec_env_pair(k, v)?;
        env_bytes = env_bytes.saturating_add(k.len()).saturating_add(v.len());
        if env_bytes > MAX_EXEC_ENV_BYTES {
            return Err(Error::usage(
                "remote.exec_invalid_request",
                "env exceeds 64 KiB byte cap",
            ));
        }
    }
    if req.outputs.len() > MAX_EXEC_OUTPUTS {
        return Err(Error::usage(
            "remote.exec_invalid_request",
            format!("outputs exceeds {MAX_EXEC_OUTPUTS} entries"),
        ));
    }
    for out in &req.outputs {
        validate_tree_entry_path(out).map_err(|why| {
            Error::usage(
                "remote.exec_invalid_request",
                format!("invalid output path {out:?}: {why}"),
            )
        })?;
    }
    match req.timeout_secs {
        Some(t) if (1..=cfg.timeout_secs).contains(&t) => Ok(t),
        Some(t) => Err(Error::usage(
            "remote.exec_invalid_request",
            format!(
                "timeout_secs {t} outside server range 1..={}",
                cfg.timeout_secs
            ),
        )),
        None => Ok(cfg.timeout_secs),
    }
}

#[derive(Debug)]
struct MaterializedEntry {
    path: String,
    size: u64,
    blob: BlobKey,
    exec: bool,
}

fn parse_workspace_entries(manifest_bytes: &[u8]) -> Result<Vec<MaterializedEntry>> {
    let value: Value = serde_json::from_slice(manifest_bytes).map_err(|e| {
        Error::invariant(
            "remote.corrupt",
            format!("invalid workspace tree JSON: {e}"),
        )
    })?;
    let entries = value
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::invariant("remote.corrupt", "workspace tree missing entries"))?;
    if entries.len() > MAX_EXEC_WORKSPACE_FILES {
        return Err(Error::operational(
            "remote.exec_workspace_too_large",
            format!(
                "workspace tree has {} entries (max {MAX_EXEC_WORKSPACE_FILES})",
                entries.len()
            ),
        ));
    }
    let mut parsed = Vec::with_capacity(entries.len());
    let mut file_paths = BTreeSet::new();
    let mut dir_prefixes = BTreeSet::new();

    for entry in entries {
        let path = entry
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invariant("remote.corrupt", "tree entry missing path"))?;
        let components = validate_tree_entry_path(path).map_err(|why| {
            Error::invariant(
                "remote.corrupt",
                format!("invalid entry path {path:?}: {why}"),
            )
        })?;
        let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind == "symlink" {
            return Err(Error::usage(
                "remote.exec_symlink_refused",
                format!("symlink entry {path:?} is forbidden in workspace_tree"),
            ));
        }
        if kind != "file" {
            return Err(Error::invariant(
                "remote.corrupt",
                format!("unsupported workspace entry kind {kind:?} at {path:?}"),
            ));
        }
        let size = entry
            .get("size")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::invariant("remote.corrupt", "tree file entry missing size"))?;
        let blob_hex = entry
            .get("blob")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invariant("remote.corrupt", "tree file entry missing blob"))?;
        let blob = BlobKey::parse(blob_hex.to_string()).map_err(|e| {
            Error::invariant(
                "remote.corrupt",
                format!("invalid entry blob: {}", e.message),
            )
        })?;
        let exec = entry.get("exec").and_then(Value::as_bool).unwrap_or(false);

        if !file_paths.insert(path.to_string()) {
            return Err(Error::usage(
                "remote.exec_invalid_request",
                format!("duplicate workspace entry path {path:?}"),
            ));
        }
        if dir_prefixes.contains(path) {
            return Err(Error::usage(
                "remote.exec_invalid_request",
                format!("workspace path collision at {path:?}"),
            ));
        }
        let mut prefix = String::new();
        for comp in &components[..components.len() - 1] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(comp);
            if file_paths.contains(&prefix) {
                return Err(Error::usage(
                    "remote.exec_invalid_request",
                    format!("workspace file/directory collision at {prefix:?}"),
                ));
            }
            dir_prefixes.insert(prefix.clone());
        }
        parsed.push(MaterializedEntry {
            path: path.to_string(),
            size,
            blob,
            exec,
        });
    }
    Ok(parsed)
}

fn create_exec_temp_layout(
    store: &ObjectStore,
) -> Result<(TempDirGuard, PathBuf, PathBuf, PathBuf)> {
    let fs = Host::real().fs;
    if fs.is_symlink(store.root()).unwrap_or(false) {
        return Err(Error::invariant(
            "remote.symlink_refused",
            format!("symlink refused at {}", store.root().display()),
        ));
    }
    let v1 = store.root().join("v1");
    if fs.is_symlink(&v1).unwrap_or(false) {
        return Err(Error::invariant(
            "remote.symlink_refused",
            format!("symlink refused at {}", v1.display()),
        ));
    }
    let exec_tmp = v1.join("exec-tmp");
    if fs.is_symlink(&exec_tmp).unwrap_or(false) {
        return Err(Error::invariant(
            "remote.symlink_refused",
            format!("symlink refused at {}", exec_tmp.display()),
        ));
    }
    fs.create_dir_all(&exec_tmp)
        .map_err(|e| Error::from_io("remote.exec_failed", e))?;
    if fs.is_symlink(&v1).unwrap_or(false) || fs.is_symlink(&exec_tmp).unwrap_or(false) {
        return Err(Error::invariant(
            "remote.symlink_refused",
            "symlink refused in exec-tmp hierarchy",
        ));
    }
    let rand = random_16_hex().map_err(|e| Error::from_io("remote.exec_failed", e))?;
    let session_dir = exec_tmp.join(format!("{}-{}", std::process::id(), &rand[..16]));
    let ws_dir = session_dir.join("ws");
    let tmp_dir = session_dir.join("tmp");
    let home_dir = session_dir.join("home");
    let guard = TempDirGuard::new(session_dir);
    for dir in [&ws_dir, &tmp_dir, &home_dir] {
        fs.create_dir_all(dir)
            .map_err(|e| Error::from_io("remote.exec_failed", e))?;
    }
    Ok((guard, ws_dir, tmp_dir, home_dir))
}

fn materialize_workspace(
    tree_hex: &str,
    ws_dir: &Path,
    store: &ObjectStore,
    index: &Arc<StorageIndex>,
    max_workspace_bytes: u64,
    stop: &Arc<AtomicBool>,
) -> Result<()> {
    if tree_hex.is_empty() {
        return Ok(());
    }
    let fs = Host::real().fs;
    let tree_key = TreeHash::parse(tree_hex)?;
    let _tree_pin = index.pin_read(IndexedObject::cas(ObjectKind::Tree, tree_key.as_str()));
    let manifest_bytes = store.get_tree(&tree_key)?.ok_or_else(|| {
        Error::operational(
            "remote.not_found",
            format!("workspace_tree {tree_key} not found in CAS"),
        )
    })?;
    let entries = parse_workspace_entries(&manifest_bytes)?;
    let mut total_bytes = 0u64;
    for entry in entries {
        if stop.load(Ordering::Acquire) || termination_requested() {
            return Err(Error::operational(
                "remote.unavailable",
                "server shutting down",
            ));
        }
        let _blob_pin = index.pin_read(IndexedObject::cas(ObjectKind::Blob, entry.blob.as_str()));
        let bytes = store.get_blob(&entry.blob)?.ok_or_else(|| {
            Error::operational(
                "remote.not_found",
                format!("workspace blob {} not found in CAS", entry.blob),
            )
        })?;
        if bytes.len() as u64 != entry.size {
            return Err(Error::invariant(
                "remote.corrupt",
                format!(
                    "workspace entry {:?} size mismatch: manifest={} actual={}",
                    entry.path,
                    entry.size,
                    bytes.len()
                ),
            ));
        }
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        if total_bytes > max_workspace_bytes {
            return Err(Error::operational(
                "remote.exec_workspace_too_large",
                format!("materialized workspace exceeds {max_workspace_bytes} byte limit"),
            ));
        }
        let mut dst = ws_dir.to_path_buf();
        for seg in entry.path.split('/') {
            dst.push(seg);
        }
        if let Some(parent) = dst.parent() {
            fs.create_dir_all(parent)
                .map_err(|e| Error::from_io("remote.exec_failed", e))?;
        }
        fs.write_new(&dst, &bytes, FileMode::Private)
            .map_err(|e| Error::from_io("remote.exec_failed", e))?;
        let mode = if entry.exec { 0o755 } else { 0o644 };
        let _ = fs.set_file_mode(&dst, mode);
    }
    Ok(())
}

pub(crate) fn is_ancestor_or_descendant(a: &Path, b: &Path) -> bool {
    a == b || a.starts_with(b) || b.starts_with(a)
}

fn sanitize_server_path(canon_data_dir: &Path) -> Vec<PathBuf> {
    let fs = Host::real().fs;
    let Some(raw) = std::env::var_os("PATH") else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in std::env::split_paths(&raw) {
        if entry.as_os_str().is_empty() || !entry.is_absolute() {
            continue;
        }
        let Ok(canon) = fs.canonicalize(&entry) else {
            continue;
        };
        let Ok(meta) = std::fs::symlink_metadata(&canon) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        if is_ancestor_or_descendant(&canon, canon_data_dir) {
            continue;
        }
        if seen.insert(canon.clone()) {
            dirs.push(canon);
        }
    }
    dirs
}

pub(crate) fn is_executable_regular_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.file_type().is_file() && (meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        meta.file_type().is_file()
    }
}

pub(crate) fn resolve_cwd_dir(ws_dir: &Path, canon_ws: &Path, req_cwd: &str) -> Result<PathBuf> {
    if req_cwd == "." {
        return Ok(canon_ws.to_path_buf());
    }
    let fs = Host::real().fs;
    let mut cur = ws_dir.to_path_buf();
    for seg in req_cwd.split('/') {
        cur.push(seg);
        if fs.is_symlink(&cur).unwrap_or(false) {
            return Err(Error::usage(
                "remote.exec_symlink_refused",
                format!("cwd traverses symlink at {seg:?}"),
            ));
        }
    }
    let meta = std::fs::symlink_metadata(&cur).map_err(|_| {
        Error::usage(
            "remote.exec_invalid_request",
            format!("cwd {:?} does not exist in workspace", req_cwd),
        )
    })?;
    if !meta.file_type().is_dir() {
        return Err(Error::usage(
            "remote.exec_invalid_request",
            format!("cwd {:?} is not a directory", req_cwd),
        ));
    }
    let canon = fs
        .canonicalize(&cur)
        .map_err(|e| Error::from_io("remote.exec_invalid_request", e))?;
    if !canon.starts_with(canon_ws) {
        return Err(Error::usage(
            "remote.exec_output_escape",
            "cwd escapes workspace root",
        ));
    }
    Ok(canon)
}

fn resolve_tool_path(
    arg0: &str,
    cwd_dir: &Path,
    canon_ws: &Path,
    canon_data_dir: &Path,
    sanitized_path: &[PathBuf],
) -> Result<PathBuf> {
    let fs = Host::real().fs;
    let p = Path::new(arg0);
    if p.is_absolute() {
        let canon = fs.canonicalize(p).map_err(|_| {
            Error::usage(
                "remote.exec_tool_not_found",
                format!("tool {arg0:?} not found"),
            )
        })?;
        if is_ancestor_or_descendant(&canon, canon_data_dir)
            || !sanitized_path.iter().any(|dir| canon.starts_with(dir))
            || !is_executable_regular_file(&canon)
        {
            return Err(Error::usage(
                "remote.exec_tool_not_found",
                format!("tool {arg0:?} is not inside sanitized server PATH"),
            ));
        }
        return Ok(canon);
    }

    if arg0.contains('/') || arg0.contains('\\') {
        let mut cur = cwd_dir.to_path_buf();
        for comp in p.components() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    if cur == canon_ws || !cur.pop() || !cur.starts_with(canon_ws) {
                        return Err(Error::usage(
                            "remote.exec_tool_not_found",
                            format!("tool {arg0:?} escapes workspace"),
                        ));
                    }
                }
                Component::Normal(seg) => {
                    cur.push(seg);
                    if fs.is_symlink(&cur).unwrap_or(false) {
                        return Err(Error::usage(
                            "remote.exec_symlink_refused",
                            format!("relative tool {arg0:?} traverses or targets a symlink"),
                        ));
                    }
                }
                Component::Prefix(_) | Component::RootDir => {
                    return Err(Error::usage(
                        "remote.exec_tool_not_found",
                        format!("invalid tool path {arg0:?}"),
                    ));
                }
            }
        }
        let meta = std::fs::symlink_metadata(&cur).map_err(|_| {
            Error::usage(
                "remote.exec_tool_not_found",
                format!("tool {arg0:?} not found in workspace"),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err(Error::usage(
                "remote.exec_symlink_refused",
                format!("relative tool {arg0:?} is a symlink"),
            ));
        }
        if !meta.file_type().is_file() {
            return Err(Error::usage(
                "remote.exec_tool_not_found",
                format!("tool {arg0:?} is not a regular file"),
            ));
        }
        let canon = fs.canonicalize(&cur).map_err(|_| {
            Error::usage(
                "remote.exec_tool_not_found",
                format!("tool {arg0:?} not found"),
            )
        })?;
        if !canon.starts_with(canon_ws) || !is_executable_regular_file(&canon) {
            return Err(Error::usage(
                "remote.exec_tool_not_found",
                format!("tool {arg0:?} is not an executable inside workspace"),
            ));
        }
        return Ok(canon);
    }

    if arg0 == "." || arg0 == ".." {
        return Err(Error::usage(
            "remote.exec_tool_not_found",
            format!("invalid tool name {arg0:?}"),
        ));
    }

    for dir in sanitized_path {
        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut candidates = vec![dir.join(arg0)];
        #[cfg(windows)]
        if Path::new(arg0).extension().is_none() {
            let exts =
                std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
            for ext in exts.split(';').filter(|e| !e.is_empty()) {
                candidates.push(dir.join(format!("{arg0}{ext}")));
            }
        }
        for cand in candidates {
            let Ok(canon) = fs.canonicalize(&cand) else {
                continue;
            };
            if is_ancestor_or_descendant(&canon, canon_data_dir) {
                continue;
            }
            if is_executable_regular_file(&canon) {
                return Ok(canon);
            }
        }
    }

    Err(Error::usage(
        "remote.exec_tool_not_found",
        format!("tool {arg0:?} not found in sanitized PATH"),
    ))
}

fn build_child_env(
    sanitized_path: &[PathBuf],
    tmp_dir: &Path,
    home_dir: &Path,
    req_env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let path_joined = std::env::join_paths(sanitized_path)
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    env_upsert(&mut env, "PATH", path_joined);
    env_upsert(&mut env, "HOME", home_dir.to_string_lossy().into_owned());
    env_upsert(&mut env, "TMPDIR", tmp_dir.to_string_lossy().into_owned());
    env_upsert(&mut env, "LANG", "C.UTF-8".to_string());
    #[cfg(windows)]
    {
        for key in ["SYSTEMROOT", "COMSPEC", "PATHEXT"] {
            if let Ok(val) = std::env::var(key)
                && !val.is_empty()
            {
                env_upsert(&mut env, key, val);
            }
        }
        env_upsert(
            &mut env,
            "USERPROFILE",
            home_dir.to_string_lossy().into_owned(),
        );
        env_upsert(&mut env, "TEMP", tmp_dir.to_string_lossy().into_owned());
        env_upsert(&mut env, "TMP", tmp_dir.to_string_lossy().into_owned());
    }
    for (k, v) in req_env {
        env_upsert(&mut env, k, v.clone());
    }
    env
}

fn build_sandbox_policy(
    mode: ExecSandboxMode,
    canon_ws: &Path,
    canon_tmp: &Path,
    canon_home: &Path,
    canon_data_dir: &Path,
) -> SandboxPolicy {
    let fs = Host::real().fs;
    let host_home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .map(|p| fs.canonicalize(&p).unwrap_or(p));

    let mut optional_ro_paths = Vec::new();
    for path in system_optional_ro(false) {
        if path == Path::new("/proc") || path.starts_with("/proc/") {
            continue;
        }
        let cmp = fs.canonicalize(&path).unwrap_or_else(|_| path.clone());
        if is_ancestor_or_descendant(&cmp, canon_data_dir) {
            continue;
        }
        if let Some(ref hh) = host_home
            && is_ancestor_or_descendant(&cmp, hh)
        {
            continue;
        }
        optional_ro_paths.push(path);
    }

    #[cfg(target_os = "linux")]
    {
        for proc_file in ["/proc/cpuinfo", "/proc/meminfo", "/proc/stat"] {
            let p = Path::new(proc_file);
            if p.exists() {
                optional_ro_paths.push(p.to_path_buf());
            }
        }
    }

    SandboxPolicy {
        mode: mode.to_os(),
        ro_paths: Vec::new(),
        rw_paths: vec![
            canon_ws.to_path_buf(),
            canon_tmp.to_path_buf(),
            canon_home.to_path_buf(),
        ],
        optional_ro_paths,
        deny_ro_paths: Vec::new(),
        ro_override_paths: Vec::new(),
        rw_files: vec![dev_null()],
        network: false,
        own_loopback: false,
        own_pty: false,
        held_dirs: Vec::new(),
    }
}

fn spawn_stream_reader<R: Read + Send + 'static>(
    mut reader: R,
    cap: usize,
) -> std::thread::JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut truncated = false;
        let mut buf = [0u8; 64 * 1024];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out.len() < cap {
                        let take = (cap - out.len()).min(n);
                        out.extend_from_slice(&buf[..take]);
                        if take < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                    if truncated {
                        let _ = io::copy(&mut reader, &mut io::sink());
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        (out, truncated)
    })
}

pub(crate) fn map_spawn_error(err: io::Error) -> Error {
    let msg = err.to_string();
    if err.kind() == io::ErrorKind::Unsupported || msg.contains("sandbox.unsupported") {
        Error::operational(
            "remote.exec_sandbox_unsupported",
            "host cannot enforce sandbox: require",
        )
    } else if msg.contains("readpatch.unsupported") {
        Error::operational(
            "remote.exec_readpatch_unsupported",
            "host cannot enforce read_patch: require",
        )
    } else if msg.contains("sandbox.setup_failed") {
        Error::operational("remote.exec_sandbox_failed", msg)
    } else {
        Error::operational("remote.exec_failed", msg)
    }
}

fn store_blob_pinned(
    store: &ObjectStore,
    index: &Arc<StorageIndex>,
    max_bytes: u64,
    max_blob_bytes: u64,
    bytes: &[u8],
    pins: &mut Vec<InflightReadGuard>,
) -> Result<BlobKey> {
    let len = bytes.len() as u64;
    if len > max_bytes {
        return Err(Error::operational(
            "remote.quota_exceeded",
            "captured blob exceeds server max_bytes",
        ));
    }
    if len > max_blob_bytes {
        return Err(Error::operational(
            "remote.exec_workspace_too_large",
            "captured blob exceeds server max_blob_bytes",
        ));
    }
    let hex = hex_encode(&hash_bytes(DOMAIN_BLOB, bytes));
    let key = BlobKey::parse(hex)?;
    pins.push(index.pin_read(IndexedObject::cas(ObjectKind::Blob, key.as_str())));
    let outcome = store.put_blob(&key, bytes)?;
    index.record_put(
        IndexedObject::cas(ObjectKind::Blob, key.as_str()),
        outcome.bytes,
        None,
        &[],
    );
    Ok(key)
}

fn is_exec_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        Host::real()
            .fs
            .file_mode(path)
            .ok()
            .flatten()
            .is_some_and(|m| m & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Execute one validated `ExecRequest` inside an isolated `v1/exec-tmp/` workspace.
#[allow(clippy::too_many_arguments)]
pub fn execute_request(
    req: &ExecRequest,
    store: &ObjectStore,
    index: &Arc<StorageIndex>,
    max_bytes: u64,
    max_blob_bytes: u64,
    cfg: &ExecServerConfig,
    stop: &Arc<AtomicBool>,
) -> Result<ExecResponse> {
    let timeout_secs = validate_request(req, cfg)?;
    let effective_sandbox =
        if cfg.sandbox == ExecSandboxMode::Require || req.sandbox == ExecSandboxMode::Require {
            ExecSandboxMode::Require
        } else {
            ExecSandboxMode::Auto
        };
    if effective_sandbox == ExecSandboxMode::Require && !exec_sandbox_require_supported() {
        return Err(Error::operational(
            "remote.exec_sandbox_unsupported",
            "sandbox: require requires Linux with Landlock ABI >= 4",
        ));
    }
    if cfg.supervisor.is_none() && req.read_patch == ExecReadPatchMode::Require {
        return Err(Error::operational(
            "remote.exec_readpatch_unsupported",
            "read_patch: require requires supervisor binary",
        ));
    }
    if stop.load(Ordering::Acquire) || termination_requested() {
        return Err(Error::operational(
            "remote.unavailable",
            "server shutting down",
        ));
    }

    let fs = Host::real().fs;
    let canon_data_dir = fs
        .canonicalize(store.root())
        .unwrap_or_else(|_| store.root().to_path_buf());
    let (_tmp_guard, ws_dir, tmp_dir, home_dir) = create_exec_temp_layout(store)?;
    materialize_workspace(
        &req.workspace_tree,
        &ws_dir,
        store,
        index,
        cfg.max_workspace_bytes,
        stop,
    )?;

    let canon_ws = fs
        .canonicalize(&ws_dir)
        .map_err(|e| Error::from_io("remote.exec_failed", e))?;
    let canon_tmp = fs
        .canonicalize(&tmp_dir)
        .map_err(|e| Error::from_io("remote.exec_failed", e))?;
    let canon_home = fs
        .canonicalize(&home_dir)
        .map_err(|e| Error::from_io("remote.exec_failed", e))?;

    let cwd_dir = resolve_cwd_dir(&ws_dir, &canon_ws, &req.cwd)?;
    let sanitized_path = sanitize_server_path(&canon_data_dir);
    let tool_path = resolve_tool_path(
        &req.argv[0],
        &cwd_dir,
        &canon_ws,
        &canon_data_dir,
        &sanitized_path,
    )?;
    let child_env = build_child_env(&sanitized_path, &canon_tmp, &canon_home, &req.env);
    let policy = build_sandbox_policy(
        effective_sandbox,
        &canon_ws,
        &canon_tmp,
        &canon_home,
        &canon_data_dir,
    );

    let trace_req = match req.read_patch {
        ExecReadPatchMode::Off => None,
        mode => Some(TraceRequest {
            mode: mode.to_os(),
            sense_impurities: false,
        }),
    };

    let started = Instant::now();
    let (mut tree, sandbox_status, trace_handle) = if let Some(sup) = cfg.supervisor.as_deref() {
        ProcessTree::spawn_supervised_traced(&SupervisedCommand {
            argv: &req.argv,
            tool_path: &tool_path,
            cwd: &cwd_dir,
            env: &child_env,
            supervisor: sup,
            inherit: &[],
            sandbox: Some(&policy),
            grants: None,
            stdio: SupervisedStdio::PipedNullStdin,
            trace: trace_req,
            trace_skip_dir: None,
            trace_skip_dir_extra: None,
            trace_prefer_notify: false,
        })
        .map_err(map_spawn_error)?
    } else {
        let tree = ProcessTree::spawn_direct(&DirectCommand {
            argv: &req.argv,
            tool_path: &tool_path,
            invoked: &req.argv[0],
            cwd: &cwd_dir,
            env: &child_env,
            inherit: &[],
            sandbox: Some(&policy),
            grants: None,
            stdio: SupervisedStdio::PipedNullStdin,
        })
        .map_err(map_spawn_error)?;
        let status = tree.sandbox_status().clone();
        let handle = match req.read_patch {
            ExecReadPatchMode::Off => TraceHandle::off(),
            ExecReadPatchMode::Auto => TraceHandle::immediate(TraceOutcome::Untraced {
                backend: ReadPatchBackend::Unsupported,
                reason: "no supervisor configured".to_string(),
            }),
            ExecReadPatchMode::Require => unreachable!(),
        };
        (tree, status, handle)
    };

    let stream_cap = (MAX_EXEC_STREAM_BYTES as u64).min(max_blob_bytes) as usize;
    let stdout_handle = tree
        .take_stdout()
        .map(|r| spawn_stream_reader(r, stream_cap));
    let stderr_handle = tree
        .take_stderr()
        .map(|r| spawn_stream_reader(r, stream_cap));
    let trace_handle_thread = std::thread::spawn(move || trace_handle.collect());

    let deadline = started + Duration::from_secs(timeout_secs);
    let (state, exit_code) = loop {
        if stop.load(Ordering::Acquire) || termination_requested() {
            let _ = tree.kill();
            let _ = tree.wait();
            break ("cancelled".to_string(), 130);
        }
        if Instant::now() >= deadline {
            let _ = tree.kill();
            let _ = tree.wait();
            break ("timeout".to_string(), 124);
        }
        match tree.try_wait() {
            Ok(Some(status)) => {
                // Kill any surviving descendants unconditionally before joining pipe readers.
                let _ = tree.kill();
                if let Some(code) = status.code() {
                    break ("exited".to_string(), code);
                }
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    let sig = status.signal().unwrap_or(1);
                    break ("signaled".to_string(), 128 + sig);
                }
                #[cfg(not(unix))]
                {
                    break ("exited".to_string(), 1);
                }
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(e) => {
                let _ = tree.kill();
                return Err(Error::operational("remote.exec_failed", e.to_string()));
            }
        }
    };
    let duration_ms = started.elapsed().as_millis() as u64;
    drop(tree);

    let (stdout_bytes, stdout_truncated) = stdout_handle
        .map(|h| h.join().unwrap_or_default())
        .unwrap_or_default();
    let (stderr_bytes, stderr_truncated) = stderr_handle
        .map(|h| h.join().unwrap_or_default())
        .unwrap_or_default();
    let trace_outcome = trace_handle_thread
        .join()
        .unwrap_or_else(|_| TraceOutcome::Aborted {
            reason: "trace reader panicked".to_string(),
        });

    let sandbox_label = sandbox_status.label();
    let net_enforced = sandbox_status.net_enforced();
    let mut unverified = Vec::new();
    if !sandbox_status.is_enforced() {
        unverified.push("sandbox:unenforced".to_string());
    } else if !net_enforced {
        unverified.push("network:unenforced".to_string());
    }

    let (read_patch_status, read_patch_backend, read_patch_entries) = match trace_outcome {
        TraceOutcome::SetupError { kind, reason, .. } => match kind {
            TraceSetupErrorKind::SandboxFailed => {
                return Err(Error::operational("remote.exec_sandbox_failed", reason));
            }
            TraceSetupErrorKind::Unsupported => {
                if req.read_patch == ExecReadPatchMode::Require {
                    return Err(Error::operational(
                        "remote.exec_readpatch_unsupported",
                        reason,
                    ));
                }
                unverified.push("readpatch:unverified".to_string());
                (
                    "untraced".to_string(),
                    ReadPatchBackend::Unsupported.label().to_string(),
                    0,
                )
            }
            TraceSetupErrorKind::SetupFailed => {
                if req.read_patch == ExecReadPatchMode::Require {
                    return Err(Error::operational("remote.exec_readpatch_failed", reason));
                }
                unverified.push("readpatch:unverified".to_string());
                (
                    "untraced".to_string(),
                    ReadPatchBackend::Unsupported.label().to_string(),
                    0,
                )
            }
        },
        TraceOutcome::Captured {
            backend, events, ..
        } => (
            "verified".to_string(),
            backend.label().to_string(),
            events.len() as u64,
        ),
        TraceOutcome::Off => {
            unverified.push("readpatch:off".to_string());
            ("off".to_string(), "off".to_string(), 0)
        }
        TraceOutcome::Untraced { backend, reason } => {
            if req.read_patch == ExecReadPatchMode::Require {
                return Err(Error::operational(
                    "remote.exec_readpatch_unsupported",
                    reason,
                ));
            }
            unverified.push("readpatch:unverified".to_string());
            ("untraced".to_string(), backend.label().to_string(), 0)
        }
        TraceOutcome::Truncated { backend, reason } => {
            if req.read_patch == ExecReadPatchMode::Require
                && state != "timeout"
                && state != "cancelled"
            {
                return Err(Error::operational("remote.exec_readpatch_failed", reason));
            }
            unverified.push("readpatch:truncated".to_string());
            ("truncated".to_string(), backend.label().to_string(), 0)
        }
        TraceOutcome::Aborted { reason } => {
            if state == "timeout" || state == "cancelled" {
                (
                    "untraced".to_string(),
                    ReadPatchBackend::SeccompTraceV1.label().to_string(),
                    0,
                )
            } else if req.read_patch == ExecReadPatchMode::Require {
                return Err(Error::operational("remote.exec_readpatch_failed", reason));
            } else {
                unverified.push("readpatch:truncated".to_string());
                (
                    "truncated".to_string(),
                    ReadPatchBackend::SeccompTraceV1.label().to_string(),
                    0,
                )
            }
        }
    };

    if state == "timeout" {
        unverified.push("exec:timeout".to_string());
    } else if state == "cancelled" {
        unverified.push("exec:cancelled".to_string());
    }

    let mut pins = Vec::new();
    let stdout_blob = store_blob_pinned(
        store,
        index,
        max_bytes,
        max_blob_bytes,
        &stdout_bytes,
        &mut pins,
    )?;
    let stderr_blob = store_blob_pinned(
        store,
        index,
        max_bytes,
        max_blob_bytes,
        &stderr_bytes,
        &mut pins,
    )?;

    let unique_outputs: BTreeSet<&str> = req.outputs.iter().map(String::as_str).collect();
    let mut remaining_output_cap = cfg.max_workspace_bytes;
    let mut output_entries = Vec::new();

    for out_rel in unique_outputs {
        let mut cur = ws_dir.to_path_buf();
        let mut symlink_found = false;
        for seg in out_rel.split('/') {
            cur.push(seg);
            if fs.is_symlink(&cur).unwrap_or(false) {
                symlink_found = true;
                break;
            }
        }
        if symlink_found {
            return Err(Error::usage(
                "remote.exec_symlink_refused",
                format!("output {out_rel:?} traverses or targets a symlink"),
            ));
        }
        let meta = match std::fs::symlink_metadata(&cur) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if state == "exited" && exit_code == 0 {
                    return Err(Error::usage(
                        "remote.exec_missing_output",
                        format!("declared output {out_rel:?} missing after exit 0"),
                    ));
                }
                continue;
            }
            Err(e) => return Err(Error::from_io("remote.exec_failed", e)),
        };
        if meta.file_type().is_symlink() {
            return Err(Error::usage(
                "remote.exec_symlink_refused",
                format!("output {out_rel:?} is a symlink"),
            ));
        }
        if !meta.file_type().is_file() {
            return Err(Error::usage(
                "remote.exec_invalid_request",
                format!("output {out_rel:?} is not a regular file"),
            ));
        }
        let canon_out = fs
            .canonicalize(&cur)
            .map_err(|e| Error::from_io("remote.exec_failed", e))?;
        if !canon_out.starts_with(&canon_ws) {
            return Err(Error::usage(
                "remote.exec_output_escape",
                format!("output {out_rel:?} escapes workspace root"),
            ));
        }
        let declared_len = meta.len();
        if declared_len > max_bytes {
            return Err(Error::operational(
                "remote.quota_exceeded",
                format!("output {out_rel:?} exceeds server max_bytes"),
            ));
        }
        if declared_len > max_blob_bytes || declared_len > remaining_output_cap {
            return Err(Error::operational(
                "remote.exec_workspace_too_large",
                format!("output {out_rel:?} exceeds size cap"),
            ));
        }
        let bytes = fs
            .read(&canon_out)
            .map_err(|e| Error::from_io("remote.exec_failed", e))?;
        let actual_len = bytes.len() as u64;
        if actual_len > max_bytes {
            return Err(Error::operational(
                "remote.quota_exceeded",
                format!("output {out_rel:?} exceeds server max_bytes"),
            ));
        }
        if actual_len > max_blob_bytes || actual_len > remaining_output_cap {
            return Err(Error::operational(
                "remote.exec_workspace_too_large",
                format!("output {out_rel:?} exceeds size cap"),
            ));
        }
        remaining_output_cap -= actual_len;
        let exec = is_exec_file(&canon_out);
        let blob_key =
            store_blob_pinned(store, index, max_bytes, max_blob_bytes, &bytes, &mut pins)?;
        output_entries.push(json!({
            "path": out_rel,
            "kind": "file",
            "size": actual_len,
            "blob": blob_key.as_str(),
            "exec": exec,
        }));
    }

    let output_tree = if output_entries.is_empty() {
        String::new()
    } else {
        output_entries.sort_by(|a, b| {
            let left = a.get("path").and_then(Value::as_str).unwrap_or("");
            let right = b.get("path").and_then(Value::as_str).unwrap_or("");
            left.as_bytes().cmp(right.as_bytes())
        });
        let manifest = canonical_json(&json!({"v": 1, "entries": output_entries}))?;
        if manifest.len() > MAX_TREE_BYTES {
            return Err(Error::operational(
                "remote.exec_workspace_too_large",
                "output_tree exceeds 16 MiB cap",
            ));
        }
        if manifest.len() as u64 > max_bytes {
            return Err(Error::operational(
                "remote.quota_exceeded",
                "output_tree exceeds server max_bytes",
            ));
        }
        let tree_hex = hex_encode(&hash_bytes(DOMAIN_TREE, &manifest));
        let tree_key = TreeHash::parse(tree_hex)?;
        pins.push(index.pin_read(IndexedObject::cas(ObjectKind::Tree, tree_key.as_str())));
        let outcome = store.put_tree(&tree_key, &manifest)?;
        index.record_put(
            IndexedObject::cas(ObjectKind::Tree, tree_key.as_str()),
            outcome.bytes,
            None,
            &[],
        );
        tree_key.as_str().to_string()
    };

    let _ = index.maybe_evict(store, max_bytes);
    drop(pins);

    debug_assert!(is_hex64(stdout_blob.as_str()));
    debug_assert!(is_hex64(stderr_blob.as_str()));

    Ok(ExecResponse {
        v: 1,
        state,
        exit_code,
        duration_ms,
        stdout_blob: stdout_blob.as_str().to_string(),
        stderr_blob: stderr_blob.as_str().to_string(),
        stdout_truncated,
        stderr_truncated,
        output_tree,
        worker_host: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        sandbox: sandbox_label,
        network: false,
        net_enforced,
        read_patch_status,
        read_patch_backend,
        read_patch_entries,
        unverified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_temp_dir(label: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "xqua-remote-exec-unit-{label}-{}-{}",
            std::process::id(),
            random_16_hex().expect("rand")
        ));
        Host::real().fs.create_dir_all(&base).expect("mkdir");
        base
    }

    #[test]
    fn test_exec_request_validation_env_and_paths() {
        let cfg = ExecServerConfig {
            sandbox: ExecSandboxMode::Auto,
            timeout_secs: 60,
            ..Default::default()
        };
        let mut req = ExecRequest {
            v: 1,
            workspace_tree: String::new(),
            argv: vec!["echo".to_string(), "ok".to_string()],
            cwd: ".".to_string(),
            env: BTreeMap::new(),
            outputs: vec!["out/result.txt".to_string()],
            timeout_secs: Some(30),
            sandbox: ExecSandboxMode::Auto,
            read_patch: ExecReadPatchMode::Off,
        };
        assert_eq!(validate_request(&req, &cfg).expect("valid"), 30);

        for bad_key in [
            "PATH",
            "path",
            "LD_PRELOAD",
            "dyld_library_path",
            "XQUA_HOME",
            "AWS_SECRET_ACCESS_KEY",
            "BASH_FUNC_foo%%",
            "HOME",
            "TMPDIR",
            "BAD=KEY",
        ] {
            req.env.clear();
            req.env.insert(bad_key.to_string(), "1".to_string());
            let err = validate_request(&req, &cfg).expect_err("blocked env");
            assert_eq!(err.code, "remote.exec_invalid_request", "{bad_key}");
        }
        req.env.clear();

        req.cwd = "../escape".to_string();
        assert_eq!(
            validate_request(&req, &cfg).unwrap_err().code,
            "remote.exec_invalid_request"
        );
        req.cwd = ".".to_string();

        req.outputs = vec!["../escape".to_string()];
        assert_eq!(
            validate_request(&req, &cfg).unwrap_err().code,
            "remote.exec_invalid_request"
        );
        req.outputs = vec!["out.txt".to_string()];

        req.timeout_secs = Some(61);
        assert_eq!(
            validate_request(&req, &cfg).unwrap_err().code,
            "remote.exec_invalid_request"
        );
    }

    #[test]
    fn test_workspace_manifest_rejects_symlinks_and_collisions() {
        let symlink_manifest = br#"{"v":1,"entries":[{"path":"link","kind":"symlink","size":0,"target":"/etc/passwd"}]}"#;
        let err = parse_workspace_entries(symlink_manifest).unwrap_err();
        assert_eq!(err.code, "remote.exec_symlink_refused");

        let hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let collision = format!(
            r#"{{"v":1,"entries":[{{"path":"a","kind":"file","size":1,"blob":"{hash}"}},{{"path":"a/b","kind":"file","size":1,"blob":"{hash}"}}]}}"#
        );
        let err = parse_workspace_entries(collision.as_bytes()).unwrap_err();
        assert_eq!(err.code, "remote.exec_invalid_request");
    }

    #[test]
    fn test_concurrency_guard_and_stale_tmp_sweep() {
        let active = Arc::new(AtomicUsize::new(0));
        let g1 = ExecConcurrencyGuard::try_acquire(&active, 1).expect("slot 1");
        assert!(ExecConcurrencyGuard::try_acquire(&active, 1).is_none());
        drop(g1);
        assert_eq!(active.load(Ordering::Acquire), 0);
        assert!(ExecConcurrencyGuard::try_acquire(&active, 1).is_some());

        let root = test_temp_dir("sweep");
        let store = ObjectStore::new(root.clone());
        let old_dir = root.join("v1/exec-tmp/123-deadbeef");
        Host::real().fs.create_dir_all(&old_dir).expect("old dir");
        let file_in_old = old_dir.join("file.txt");
        Host::real()
            .fs
            .write_new(&file_in_old, b"hi", FileMode::Private)
            .expect("write");
        #[cfg(unix)]
        let _ = Host::real().fs.set_file_mode(&old_dir, 0o500);
        let removed = sweep_stale_exec_tmp(&store, 0).expect("sweep");
        assert_eq!(removed, 1);
        assert!(!old_dir.exists());
        let _ = Host::real().fs.remove_dir_all(&root);
    }
}
