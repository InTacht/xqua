//! Content-addressed `TestSuiteKey` computation, `TestResultRecord` schema,
//! local CAS lookup/publish, Phase-2 `ReadPatch` verification, and optional
//! `RemoteActionStore` reuse (`replay_scope == "portable"` only).

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Mutex,
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use xqua_build::{
    ReadPatch, ReadPatchVerification, RemoteActionStore, RemoteObjKind, RemoteObjRef, ToolId,
    verify_read_patch,
};
use xqua_cas::{
    BlobKey, Cas, canonical_json,
    hash::{DOMAIN_BLOB, DOMAIN_TREE, hash, hash_bytes, hash_stream, hex_encode},
};
use xqua_home::{TestEnvIsolation, TestSandboxMode};
use xqua_os::{Error, Result, is_enforced_sandbox_label};

use crate::{keys, statcache::StatCache};

/// v2: passes stored as v1 may rest on files that an earlier run left in the
/// shared temp directory, so they are not used again.
pub const TEST_RESULT_DOMAIN: &str = "xqua/test-result/v2";
pub const TEST_RESULT_SCHEMA: &str = "xqua.test_result.v1";
pub const MAX_EVIDENCE_TEST_KEYS: usize = 2048;

/// Content-addressed key and posture metadata for one test binary or doctest suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestSuiteKey {
    pub key: String,
    pub env_digest: String,
    pub replay_scope: String,
    /// In a run with local units, a result that is local for another reason than the key
    /// says serves this checkout.
    pub accepts_local: bool,
    pub test_args: Vec<String>,
    /// Present only for Seatbelt-confined suites; keeps those records local-only in Wave 6A.
    pub confinement_tag: Option<String>,
}

/// Inputs for computing a canonical [`TestSuiteKey`] for a compiled test binary.
pub(crate) struct BinTestKeyInputs<'a> {
    pub(crate) target: &'a str,
    pub(crate) package_name: &'a str,
    pub(crate) target_label: &'a str,
    pub(crate) exe: &'a Path,
    pub(crate) bin_exes: &'a BTreeMap<String, PathBuf>,
    pub(crate) plugin_search_dirs: &'a [PathBuf],
    pub(crate) out_dir: Option<&'a Path>,
    pub(crate) own_directive_envs: &'a [(String, String)],
    pub(crate) test_name: Option<&'a str>,
    pub(crate) test_args: &'a [String],
    pub(crate) workers: u32,
    pub(crate) env_exec: &'a BTreeMap<String, String>,
    pub(crate) tokens: &'a keys::Tokens,
    pub(crate) pkg_dir: &'a Path,
    pub(crate) scratch_dir: &'a Path,
    pub(crate) cargo_exe: Option<&'a Path>,
    pub(crate) isolation_mode: TestEnvIsolation,
    pub(crate) env_allowlist: &'a [String],
    pub(crate) sandbox_posture: (&'a str, bool, bool),
    pub(crate) replay_scope: &'a str,
    pub(crate) confinement_tag: Option<&'a str>,
}

/// Inputs for computing a canonical [`TestSuiteKey`] for a `rustdoc --test` doctest suite.
pub(crate) struct DoctestKeyInputs<'a> {
    pub(crate) target: &'a str,
    pub(crate) package_name: &'a str,
    pub(crate) crate_name: &'a str,
    pub(crate) lib_unit_key: &'a str,
    pub(crate) rustdoc: &'a ToolId,
    pub(crate) extern_digests: &'a BTreeMap<String, String>,
    pub(crate) rustdoc_flags: &'a [String],
    pub(crate) plugin_search_dirs: &'a [PathBuf],
    pub(crate) out_dir: Option<&'a Path>,
    pub(crate) own_directive_envs: &'a [(String, String)],
    pub(crate) test_name: Option<&'a str>,
    pub(crate) test_args: &'a [String],
    pub(crate) workers: u32,
    pub(crate) env_exec: &'a BTreeMap<String, String>,
    pub(crate) tokens: &'a keys::Tokens,
    pub(crate) pkg_dir: &'a Path,
    pub(crate) scratch_dir: &'a Path,
    pub(crate) cargo_exe: Option<&'a Path>,
    pub(crate) isolation_mode: TestEnvIsolation,
    pub(crate) env_allowlist: &'a [String],
    pub(crate) sandbox_posture: (&'a str, bool, bool),
    pub(crate) replay_scope: &'a str,
    pub(crate) confinement_tag: Option<&'a str>,
}

/// Cached hermetic test execution record stored in CAS packs (`xqua.test_result.v1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestResultRecord {
    pub schema: String,
    pub v: u32,
    pub kind: String,
    pub key: String,
    pub suite_kind: String,
    pub unit: String,
    pub target: String,
    pub replay_scope: String,
    pub test_args: Vec<String>,
    pub env_digest: String,
    pub passed: usize,
    pub failed: usize,
    pub ignored: usize,
    pub exit: i32,
    pub stdout_blob: String,
    pub stderr_blob: String,
    pub duration_ms: u64,
    pub sandbox: String,
    pub net_enforced: bool,
    pub read_patch_status: String,
    pub read_patch_backend: String,
    pub read_patch_blob: String,
    pub read_patch_entries: u32,
    pub created_at_ms: u64,
    pub session: String,
    pub checkout: String,
    pub host: String,
}

/// Local or remote lookup outcome for one test suite.
#[derive(Debug)]
pub(crate) enum CacheLookup {
    HitLocal {
        record: TestResultRecord,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    },
    HitRemote {
        record: TestResultRecord,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        read_patch_bytes: Vec<u8>,
        bytes_down: u64,
    },
    Miss {
        stale_reason: Option<(String, Option<String>)>,
        remote_warning: Option<(String, String)>,
    },
}

impl TestResultRecord {
    /// Validate record invariants; `corrupt_code` is `"test.cache_corrupt"` for
    /// local CAS or `"remote.corrupt"` for remote CAS.
    pub fn validate(&self, expected_key: &str, corrupt_code: &'static str) -> Result<()> {
        let status_backend_ok = match (
            self.read_patch_status.as_str(),
            self.read_patch_backend.as_str(),
        ) {
            ("verified", "seccomp-trace-v1") => true,
            ("confined", "confined-seatbelt-v1") => {
                self.sandbox == "seatbelt-v1" && self.net_enforced
            }
            _ => false,
        };
        if self.schema != TEST_RESULT_SCHEMA
            || self.v != 1
            || self.kind != "test_result"
            || self.key != expected_key
            || !matches!(self.suite_kind.as_str(), "bin_test" | "doctest")
            || !matches!(self.replay_scope.as_str(), "local" | "portable")
            || self.exit != 0
            || self.failed != 0
            || !status_backend_ok
            || self.read_patch_blob.is_empty()
        {
            return Err(Error::invariant(
                corrupt_code,
                format!("test result record failed integrity validation for key {expected_key}"),
            ));
        }
        BlobKey::parse(&self.read_patch_blob).map_err(|_| {
            Error::invariant(corrupt_code, "test result record invalid read_patch_blob")
        })?;
        if !self.stdout_blob.is_empty() {
            BlobKey::parse(&self.stdout_blob).map_err(|_| {
                Error::invariant(corrupt_code, "test result record invalid stdout_blob")
            })?;
        }
        if !self.stderr_blob.is_empty() {
            BlobKey::parse(&self.stderr_blob).map_err(|_| {
                Error::invariant(corrupt_code, "test result record invalid stderr_blob")
            })?;
        }
        if self.replay_scope == "portable"
            && (!self.net_enforced || !is_enforced_sandbox_label(&self.sandbox))
        {
            return Err(Error::invariant(
                corrupt_code,
                "portable test result record requires enforced network-isolated sandbox",
            ));
        }
        Ok(())
    }
}

/// `open_network_label` is the sandbox label of a run outside a gate that may use the
/// network, else `None`. No such record has `net_enforced`: its trace has shown that
/// the suite opened no socket, and the label that it ran under the same sandbox.
pub(crate) fn replay_posture_ok(
    record: &TestResultRecord,
    is_gate: bool,
    sandbox_mode: TestSandboxMode,
    expected_replay_scope: &str,
    allow_confined: bool,
    open_network_label: Option<&str>,
) -> bool {
    if record.exit != 0 || record.failed != 0 {
        return false;
    }
    let is_verified =
        record.read_patch_status == "verified" && record.read_patch_backend == "seccomp-trace-v1";
    let is_confined = record.read_patch_status == "confined"
        && record.read_patch_backend == "confined-seatbelt-v1"
        && record.sandbox == "seatbelt-v1"
        && record.net_enforced;
    if !is_verified && !(allow_confined && is_confined) {
        return false;
    }
    if is_gate {
        return record.replay_scope == "portable"
            && record.net_enforced
            && is_enforced_sandbox_label(&record.sandbox);
    }
    if expected_replay_scope == "portable" && record.replay_scope != "portable" {
        return false;
    }
    match sandbox_mode {
        TestSandboxMode::Off => false,
        TestSandboxMode::Auto | TestSandboxMode::Require => {
            (record.net_enforced && is_enforced_sandbox_label(&record.sandbox))
                || (is_verified
                    && record.replay_scope == "local"
                    && open_network_label == Some(record.sandbox.as_str()))
        }
        TestSandboxMode::Trace => is_verified,
    }
}

pub(crate) fn compute_bin_test_key(
    inputs: &BinTestKeyInputs<'_>,
    stat: &mut StatCache,
) -> Result<TestSuiteKey> {
    let exe_blob = hash_file_with_stat(inputs.exe, stat)?;
    let mut bin_exe_blobs = BTreeMap::new();
    for (var, path) in inputs.bin_exes {
        if let Ok(blob) = hash_file_with_stat(path, stat) {
            bin_exe_blobs.insert(var.clone(), blob);
        }
    }
    let plugin_dylib_blobs = collect_plugin_dylib_blobs(inputs.plugin_search_dirs, stat)?;
    let out_dir_tree = match inputs.out_dir {
        Some(dir) => hash_out_dir_tree(dir)?,
        None => String::new(),
    };
    let own_envs_norm = tokenize_directive_envs(
        inputs.own_directive_envs,
        inputs.tokens,
        inputs.pkg_dir,
        inputs.out_dir,
    );
    let test_env_norm = normalize_test_env(
        inputs.tokens,
        inputs.pkg_dir,
        inputs.scratch_dir,
        inputs.out_dir,
        inputs.cargo_exe,
        inputs.env_exec,
        inputs.isolation_mode,
        inputs.env_allowlist,
    );
    let env_digest = keys::key("xqua/test-env/v1", &[&keys::canon(&test_env_norm)]);
    let eff_threads =
        effective_rust_test_threads(inputs.workers, inputs.test_args, inputs.env_exec);
    let canon_args = inputs.test_args.to_vec();

    let payload = if let Some(tag) = inputs.confinement_tag {
        keys::canon(&(
            (
                1u32,
                "bin_test",
                inputs.target,
                inputs.package_name,
                inputs.target_label,
            ),
            (
                exe_blob,
                bin_exe_blobs,
                plugin_dylib_blobs,
                out_dir_tree,
                own_envs_norm,
            ),
            (inputs.test_name, &canon_args, eff_threads, &test_env_norm),
            (inputs.sandbox_posture, inputs.replay_scope, "required"),
            tag,
        ))
    } else {
        keys::canon(&(
            (
                1u32,
                "bin_test",
                inputs.target,
                inputs.package_name,
                inputs.target_label,
            ),
            (
                exe_blob,
                bin_exe_blobs,
                plugin_dylib_blobs,
                out_dir_tree,
                own_envs_norm,
            ),
            (inputs.test_name, &canon_args, eff_threads, &test_env_norm),
            (inputs.sandbox_posture, inputs.replay_scope, "required"),
        ))
    };
    let key = keys::key(TEST_RESULT_DOMAIN, &[&payload]);
    Ok(TestSuiteKey {
        key,
        env_digest,
        replay_scope: inputs.replay_scope.to_string(),
        accepts_local: false,
        test_args: canon_args,
        confinement_tag: inputs.confinement_tag.map(str::to_string),
    })
}

pub(crate) fn compute_doctest_key(
    inputs: &DoctestKeyInputs<'_>,
    stat: &mut StatCache,
) -> Result<TestSuiteKey> {
    let plugin_dylib_blobs = collect_plugin_dylib_blobs(inputs.plugin_search_dirs, stat)?;
    let out_dir_tree = match inputs.out_dir {
        Some(dir) => hash_out_dir_tree(dir)?,
        None => String::new(),
    };
    let own_envs_norm = tokenize_directive_envs(
        inputs.own_directive_envs,
        inputs.tokens,
        inputs.pkg_dir,
        inputs.out_dir,
    );
    let test_env_norm = normalize_test_env(
        inputs.tokens,
        inputs.pkg_dir,
        inputs.scratch_dir,
        inputs.out_dir,
        inputs.cargo_exe,
        inputs.env_exec,
        inputs.isolation_mode,
        inputs.env_allowlist,
    );
    let env_digest = keys::key("xqua/test-env/v1", &[&keys::canon(&test_env_norm)]);
    let eff_threads =
        effective_rust_test_threads(inputs.workers, inputs.test_args, inputs.env_exec);
    let canon_args = inputs.test_args.to_vec();
    let target_label = format!("doctest:{}", inputs.crate_name);

    let payload = if let Some(tag) = inputs.confinement_tag {
        keys::canon(&(
            (
                1u32,
                "doctest",
                inputs.target,
                inputs.package_name,
                target_label,
            ),
            (
                inputs.lib_unit_key,
                &inputs.rustdoc.file_hash,
                &inputs.rustdoc.version_hash,
                inputs.extern_digests,
                inputs.rustdoc_flags,
            ),
            (plugin_dylib_blobs, out_dir_tree, own_envs_norm),
            (inputs.test_name, &canon_args, eff_threads, &test_env_norm),
            (inputs.sandbox_posture, inputs.replay_scope, "required"),
            tag,
        ))
    } else {
        keys::canon(&(
            (
                1u32,
                "doctest",
                inputs.target,
                inputs.package_name,
                target_label,
            ),
            (
                inputs.lib_unit_key,
                &inputs.rustdoc.file_hash,
                &inputs.rustdoc.version_hash,
                inputs.extern_digests,
                inputs.rustdoc_flags,
            ),
            (plugin_dylib_blobs, out_dir_tree, own_envs_norm),
            (inputs.test_name, &canon_args, eff_threads, &test_env_norm),
            (inputs.sandbox_posture, inputs.replay_scope, "required"),
        ))
    };
    let key = keys::key(TEST_RESULT_DOMAIN, &[&payload]);
    Ok(TestSuiteKey {
        key,
        env_digest,
        replay_scope: inputs.replay_scope.to_string(),
        accepts_local: false,
        test_args: canon_args,
        confinement_tag: inputs.confinement_tag.map(str::to_string),
    })
}

fn effective_rust_test_threads(
    workers: u32,
    test_args: &[String],
    env_exec: &BTreeMap<String, String>,
) -> String {
    if test_args
        .iter()
        .any(|a| a == "--test-threads" || a.starts_with("--test-threads="))
    {
        return String::new();
    }
    if let Some(val) = xqua_os::env_get(env_exec, "RUST_TEST_THREADS") {
        return val.to_string();
    }
    if workers <= 1 {
        "auto".to_string()
    } else {
        String::new()
    }
}

fn hash_file_with_stat(path: &Path, stat: &mut StatCache) -> Result<String> {
    if let Ok(Some(hashed)) = stat.file(path) {
        return Ok(hashed.blob);
    }
    let mut file = std::fs::File::open(path).map_err(|e| Error::from_io("engine.test_io", e))?;
    let digest =
        hash_stream(DOMAIN_BLOB, &mut file).map_err(|e| Error::from_io("engine.test_io", e))?;
    Ok(hex_encode(&digest))
}

fn collect_plugin_dylib_blobs(
    dirs: &[PathBuf],
    stat: &mut StatCache,
) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let is_dylib =
                name.ends_with(".so") || name.ends_with(".dylib") || name.ends_with(".dll");
            if is_dylib && !out.contains_key(name) {
                let blob = hash_file_with_stat(&path, stat)?;
                out.insert(name.to_string(), blob);
            }
        }
    }
    Ok(out)
}

fn hash_out_dir_tree(out_dir: &Path) -> Result<String> {
    if !out_dir.is_dir() {
        return Ok(String::new());
    }
    let mut files: Vec<(String, String, u64, String)> = Vec::new();
    let mut stack = vec![out_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(read) = std::fs::read_dir(&dir) else {
            return Ok(String::new());
        };
        for item in read {
            let item = item.map_err(|e| Error::from_io("engine.test_io", e))?;
            let path = item.path();
            let meta = std::fs::symlink_metadata(&path)
                .map_err(|e| Error::from_io("engine.test_io", e))?;
            let rel = path
                .strip_prefix(out_dir)
                .map_err(|e| Error::invariant("engine.test_io", e.to_string()))?;
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if meta.file_type().is_symlink() {
                let target =
                    std::fs::read_link(&path).map_err(|e| Error::from_io("engine.test_io", e))?;
                files.push((
                    rel_posix,
                    "symlink".to_string(),
                    0,
                    target.to_string_lossy().into_owned(),
                ));
            } else if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                let mut file =
                    std::fs::File::open(&path).map_err(|e| Error::from_io("engine.test_io", e))?;
                let blob = hex_encode(
                    &hash_stream(DOMAIN_BLOB, &mut file)
                        .map_err(|e| Error::from_io("engine.test_io", e))?,
                );
                files.push((rel_posix, "file".to_string(), meta.len(), blob));
            }
        }
    }
    files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let manifest_bytes = canonical_json(&json!({"v": 1, "entries": files}))?;
    Ok(hex_encode(&hash_bytes(DOMAIN_TREE, &manifest_bytes)))
}

fn tokenize_directive_envs(
    envs: &[(String, String)],
    tokens: &keys::Tokens,
    pkg_dir: &Path,
    out_dir: Option<&Path>,
) -> BTreeMap<String, String> {
    let mut tok = tokens.with(pkg_dir, "<PKG>");
    if let Some(dir) = out_dir {
        tok = tok.with(dir, "<OUT_DIR>");
    }
    envs.iter()
        .map(|(k, v)| (k.clone(), tok.apply(v)))
        .collect()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn normalize_test_env(
    tokens: &keys::Tokens,
    pkg_dir: &Path,
    scratch_dir: &Path,
    out_dir: Option<&Path>,
    cargo_exe: Option<&Path>,
    env: &BTreeMap<String, String>,
    isolation_mode: TestEnvIsolation,
    env_allowlist: &[String],
) -> BTreeMap<String, String> {
    let mut tok = tokens.with(pkg_dir, "<PKG>").with(scratch_dir, "<TMPDIR>");
    if let Some(dir) = out_dir {
        tok = tok.with(dir, "<OUT_DIR>");
    }
    let mut out = BTreeMap::new();
    for (name, value) in env {
        let drop_volatile = if cfg!(windows) {
            matches!(
                name.to_ascii_uppercase().as_str(),
                "CARGO_MAKEFLAGS" | "PWD" | "SHLVL" | "_" | "OLDPWD" | "XQUA_IN_ACTION"
            )
        } else {
            matches!(
                name.as_str(),
                "CARGO_MAKEFLAGS" | "PWD" | "SHLVL" | "_" | "OLDPWD" | "XQUA_IN_ACTION"
            )
        };
        if drop_volatile {
            continue;
        }
        if isolation_mode == TestEnvIsolation::Strict
            && name == "HOME"
            && !Path::new(value).starts_with(scratch_dir)
            && !env_allowlist.iter().any(|k| k == "HOME")
        {
            continue;
        }
        let norm_val = if name == "CARGO" {
            if let Some(cargo) = cargo_exe
                && Path::new(value) == cargo
            {
                "<TOOLCHAIN>/bin/cargo".to_string()
            } else {
                tok.apply(value)
            }
        } else if name == "CARGO_TARGET_TMPDIR" {
            "<TMPDIR>".to_string()
        } else if name == "TMPDIR" || name == "TEMP" || name == "TMP" {
            if Path::new(value) == scratch_dir {
                "<TMPDIR>".to_string()
            } else {
                tok.apply(value)
            }
        } else if name == "OUT_DIR" {
            "<OUT_DIR>".to_string()
        } else if let Some(bin_name) = name.strip_prefix("CARGO_BIN_EXE_") {
            format!("<BIN_EXE:{bin_name}>")
        } else if name == "PATH" {
            let tokenized = tok.apply(value);
            hex_encode(&hash("xqua/test-path/v1", &[tokenized.as_bytes()]))
        } else {
            tok.apply(value)
        };
        out.insert(name.clone(), norm_val);
    }
    out
}

/// Look up `suite_key` in local CAS (and optionally `remote` when `replay_scope == "portable"`),
/// validate integrity, and verify `ReadPatch` Phase 2 against `workspace_root` using `stat`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn lookup_cached_suite(
    cas: &Cas<'_>,
    remote: Option<&dyn RemoteActionStore>,
    workspace_root: &Path,
    stat: &Mutex<&mut StatCache>,
    suite_key: &TestSuiteKey,
    is_gate: bool,
    sandbox_mode: TestSandboxMode,
    allow_confined: bool,
    open_network_label: Option<&str>,
) -> Result<CacheLookup> {
    match cas.get_record(&suite_key.key) {
        Ok(payload) => {
            let record: TestResultRecord = serde_json::from_slice(&payload).map_err(|e| {
                Error::invariant(
                    "test.cache_corrupt",
                    format!("corrupt local TestResultRecord: {e}"),
                )
            })?;
            record.validate(&suite_key.key, "test.cache_corrupt")?;
            if !replay_posture_ok(
                &record,
                is_gate,
                sandbox_mode,
                match suite_key.accepts_local {
                    true => "local",
                    false => &suite_key.replay_scope,
                },
                allow_confined,
                open_network_label,
            ) {
                return Ok(CacheLookup::Miss {
                    stale_reason: None,
                    remote_warning: None,
                });
            }
            let rp_key = BlobKey::parse(&record.read_patch_blob)?;
            let rp_bytes = match cas.get_blob(&rp_key) {
                Ok(b) => b,
                Err(e) if e.code == "cas.missing" => {
                    return Ok(CacheLookup::Miss {
                        stale_reason: None,
                        remote_warning: None,
                    });
                }
                Err(e) => return Err(e),
            };
            let patch: ReadPatch = serde_json::from_slice(&rp_bytes).map_err(|e| {
                Error::invariant(
                    "test.cache_corrupt",
                    format!("corrupt local ReadPatch blob: {e}"),
                )
            })?;
            if patch.backend != record.read_patch_backend {
                return Err(Error::invariant(
                    "test.cache_corrupt",
                    format!(
                        "local ReadPatch backend `{}` does not match record backend `{}`",
                        patch.backend, record.read_patch_backend
                    ),
                ));
            }
            if patch.outside_root
                || patch.racy
                || patch.unexpected_writes
                || patch.network_attempts
                || patch.nondet_probes
            {
                return Ok(CacheLookup::Miss {
                    stale_reason: None,
                    remote_warning: None,
                });
            }
            match verify_patch_with_stat(workspace_root, &patch, stat)? {
                ReadPatchVerification::Fresh => {}
                ReadPatchVerification::Stale { reason, path } => {
                    return Ok(CacheLookup::Miss {
                        stale_reason: Some((reason, path)),
                        remote_warning: None,
                    });
                }
            }
            let stdout = if record.stdout_blob.is_empty() {
                Vec::new()
            } else {
                let key = BlobKey::parse(&record.stdout_blob)?;
                match cas.get_blob(&key) {
                    Ok(b) => b,
                    Err(e) if e.code == "cas.missing" => {
                        return Ok(CacheLookup::Miss {
                            stale_reason: None,
                            remote_warning: None,
                        });
                    }
                    Err(e) => return Err(e),
                }
            };
            let stderr = if record.stderr_blob.is_empty() {
                Vec::new()
            } else {
                let key = BlobKey::parse(&record.stderr_blob)?;
                match cas.get_blob(&key) {
                    Ok(b) => b,
                    Err(e) if e.code == "cas.missing" => {
                        return Ok(CacheLookup::Miss {
                            stale_reason: None,
                            remote_warning: None,
                        });
                    }
                    Err(e) => return Err(e),
                }
            };
            return Ok(CacheLookup::HitLocal {
                record,
                stdout,
                stderr,
            });
        }
        Err(e) if e.code == "cas.record_missing" => {}
        Err(e) => return Err(e),
    }

    let Some(remote) = remote else {
        return Ok(CacheLookup::Miss {
            stale_reason: None,
            remote_warning: None,
        });
    };
    if !remote.can_read()
        || suite_key.replay_scope != "portable"
        || suite_key.confinement_tag.is_some()
    {
        return Ok(CacheLookup::Miss {
            stale_reason: None,
            remote_warning: None,
        });
    }

    match try_remote_lookup(
        remote,
        workspace_root,
        stat,
        suite_key,
        is_gate,
        sandbox_mode,
        allow_confined,
    ) {
        Ok(Some(hit)) => Ok(hit),
        Ok(None) => Ok(CacheLookup::Miss {
            stale_reason: None,
            remote_warning: None,
        }),
        Err(err) => {
            if remote.is_required() {
                Err(err)
            } else {
                Ok(CacheLookup::Miss {
                    stale_reason: None,
                    remote_warning: Some((err.code.to_string(), err.message)),
                })
            }
        }
    }
}

fn try_remote_lookup(
    remote: &dyn RemoteActionStore,
    workspace_root: &Path,
    stat: &Mutex<&mut StatCache>,
    suite_key: &TestSuiteKey,
    is_gate: bool,
    sandbox_mode: TestSandboxMode,
    allow_confined: bool,
) -> Result<Option<CacheLookup>> {
    let Some(payload) = remote.get_record(&suite_key.key)? else {
        return Ok(None);
    };
    let mut bytes_down = u64::try_from(payload.len()).unwrap_or(u64::MAX);
    let record: TestResultRecord = serde_json::from_slice(&payload)
        .map_err(|e| Error::invariant("remote.corrupt", format!("remote TestResultRecord: {e}")))?;
    record.validate(&suite_key.key, "remote.corrupt")?;
    if record.read_patch_backend == "confined-seatbelt-v1" {
        return Err(Error::invariant(
            "remote.corrupt",
            "remote returned local-only confined-seatbelt-v1 test record",
        ));
    }
    if !replay_posture_ok(
        &record,
        is_gate,
        sandbox_mode,
        &suite_key.replay_scope,
        allow_confined,
        // Such records are local, and only portable ones come from a remote.
        None,
    ) {
        return Ok(None);
    }

    let rp_key = BlobKey::parse(&record.read_patch_blob)?;
    let Some(rp_bytes) = remote.get_blob(&rp_key)? else {
        return Ok(None);
    };
    bytes_down = bytes_down.saturating_add(u64::try_from(rp_bytes.len()).unwrap_or(0));
    verify_blob_hash(&rp_key, &rp_bytes)?;
    let patch: ReadPatch = serde_json::from_slice(&rp_bytes)
        .map_err(|e| Error::invariant("remote.corrupt", format!("remote ReadPatch: {e}")))?;
    if patch.backend != record.read_patch_backend {
        return Err(Error::invariant(
            "remote.corrupt",
            format!(
                "remote ReadPatch backend `{}` does not match record backend `{}`",
                patch.backend, record.read_patch_backend
            ),
        ));
    }
    if patch.outside_root
        || patch.racy
        || patch.unexpected_writes
        || patch.network_attempts
        || patch.nondet_probes
        || patch.has_external_reads()
    {
        return Ok(None);
    }
    if verify_patch_with_stat(workspace_root, &patch, stat)? != ReadPatchVerification::Fresh {
        return Ok(None);
    }

    let stdout = if record.stdout_blob.is_empty() {
        Vec::new()
    } else {
        let key = BlobKey::parse(&record.stdout_blob)?;
        let Some(bytes) = remote.get_blob(&key)? else {
            return Ok(None);
        };
        bytes_down = bytes_down.saturating_add(u64::try_from(bytes.len()).unwrap_or(0));
        verify_blob_hash(&key, &bytes)?;
        bytes
    };
    let stderr = if record.stderr_blob.is_empty() {
        Vec::new()
    } else {
        let key = BlobKey::parse(&record.stderr_blob)?;
        let Some(bytes) = remote.get_blob(&key)? else {
            return Ok(None);
        };
        bytes_down = bytes_down.saturating_add(u64::try_from(bytes.len()).unwrap_or(0));
        verify_blob_hash(&key, &bytes)?;
        bytes
    };

    Ok(Some(CacheLookup::HitRemote {
        record,
        stdout,
        stderr,
        read_patch_bytes: rp_bytes,
        bytes_down,
    }))
}

fn verify_blob_hash(expected: &BlobKey, bytes: &[u8]) -> Result<()> {
    let actual = hex_encode(&hash_bytes(DOMAIN_BLOB, bytes));
    if actual != expected.as_str() {
        return Err(Error::invariant(
            "remote.hash_mismatch",
            format!(
                "remote blob {} failed BLAKE3 check (got {actual})",
                expected.as_str()
            ),
        ));
    }
    Ok(())
}

pub(crate) fn verify_patch_with_stat(
    workspace_root: &Path,
    patch: &ReadPatch,
    stat: &Mutex<&mut StatCache>,
) -> Result<ReadPatchVerification> {
    verify_read_patch(
        workspace_root,
        patch,
        &mut |p| {
            let mut guard = stat
                .lock()
                .map_err(|_| Error::invariant("engine.lock", "stat cache mutex poisoned"))?;
            guard
                .file(p)
                .map(|opt| opt.map(|h| h.blob))
                .map_err(|e| Error::from_io("readpatch.stat", e))
        },
        &mut |p| {
            let mut guard = stat
                .lock()
                .map_err(|_| Error::invariant("engine.lock", "stat cache mutex poisoned"))?;
            guard
                .dir_digest(p)
                .map_err(|e| Error::from_io("readpatch.stat", e))
        },
    )
}

/// Persist verified blobs and [`TestResultRecord`] into local CAS (coordinator only, after `barrier()`).
pub(crate) fn store_local_record(
    cas: &Cas<'_>,
    record: &TestResultRecord,
    read_patch_bytes: &[u8],
    stdout: &[u8],
    stderr: &[u8],
) -> Result<()> {
    record.validate(&record.key, "test.cache_corrupt")?;
    let patch: ReadPatch = serde_json::from_slice(read_patch_bytes).map_err(|e| {
        Error::invariant(
            "test.cache_corrupt",
            format!("corrupt ReadPatch blob before store: {e}"),
        )
    })?;
    if patch.backend != record.read_patch_backend {
        return Err(Error::invariant(
            "test.cache_corrupt",
            format!(
                "ReadPatch backend `{}` does not match record backend `{}`",
                patch.backend, record.read_patch_backend
            ),
        ));
    }
    if !stdout.is_empty() {
        cas.put_blob(stdout)?;
    }
    if !stderr.is_empty() {
        cas.put_blob(stderr)?;
    }
    cas.put_blob(read_patch_bytes)?;
    let payload = canonical_json(record)?;
    cas.put_record(&record.key, &payload)?;
    Ok(())
}

/// Push missing blobs and [`TestResultRecord`] to `remote` when `replay_scope == "portable"`
/// and no recorded read is an absolute path of this machine.
pub(crate) fn push_remote_record(
    remote: &dyn RemoteActionStore,
    record: &TestResultRecord,
    read_patch_bytes: &[u8],
    stdout: &[u8],
    stderr: &[u8],
) -> Result<u64> {
    if !remote.can_write()
        || record.replay_scope != "portable"
        || record.read_patch_backend == "confined-seatbelt-v1"
    {
        return Ok(0);
    }
    if serde_json::from_slice::<ReadPatch>(read_patch_bytes)
        .is_ok_and(|patch| patch.has_external_reads())
    {
        return Ok(0);
    }
    let mut refs = Vec::with_capacity(4);
    refs.push(RemoteObjRef {
        kind: RemoteObjKind::Blob,
        key: record.read_patch_blob.clone(),
    });
    if !record.stdout_blob.is_empty() {
        refs.push(RemoteObjRef {
            kind: RemoteObjKind::Blob,
            key: record.stdout_blob.clone(),
        });
    }
    if !record.stderr_blob.is_empty() {
        refs.push(RemoteObjRef {
            kind: RemoteObjKind::Blob,
            key: record.stderr_blob.clone(),
        });
    }
    refs.push(RemoteObjRef {
        kind: RemoteObjKind::Record,
        key: record.key.clone(),
    });
    let missing = remote.find_missing(&refs)?;
    if missing.is_empty() {
        return Ok(0);
    }
    let payload = canonical_json(record)?;
    let mut bytes_up = 0u64;
    for item in missing {
        match item.kind {
            RemoteObjKind::Blob => {
                let bytes = if item.key == record.read_patch_blob {
                    read_patch_bytes
                } else if item.key == record.stdout_blob {
                    stdout
                } else if item.key == record.stderr_blob {
                    stderr
                } else {
                    continue;
                };
                let key = BlobKey::parse(&item.key)?;
                remote.put_blob(&key, bytes)?;
                bytes_up = bytes_up.saturating_add(u64::try_from(bytes.len()).unwrap_or(0));
            }
            RemoteObjKind::Record => {
                remote.put_record(&record.key, &payload)?;
                bytes_up = bytes_up.saturating_add(u64::try_from(payload.len()).unwrap_or(0));
            }
            RemoteObjKind::Tree => {}
        }
    }
    remote.record_push(bytes_up);
    Ok(bytes_up)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(
        key: &str,
        scope: &str,
        net_enforced: bool,
        sandbox: &str,
    ) -> TestResultRecord {
        TestResultRecord {
            schema: TEST_RESULT_SCHEMA.to_string(),
            v: 1,
            kind: "test_result".to_string(),
            key: key.to_string(),
            suite_kind: "bin_test".to_string(),
            unit: "app 0.1.0 (lib test)".to_string(),
            target: "x86_64-unknown-linux-gnu".to_string(),
            replay_scope: scope.to_string(),
            test_args: vec!["--nocapture".to_string()],
            env_digest: "b".repeat(64),
            passed: 3,
            failed: 0,
            ignored: 0,
            exit: 0,
            stdout_blob: String::new(),
            stderr_blob: String::new(),
            duration_ms: 12,
            sandbox: sandbox.to_string(),
            net_enforced,
            read_patch_status: "verified".to_string(),
            read_patch_backend: "seccomp-trace-v1".to_string(),
            read_patch_blob: "c".repeat(64),
            read_patch_entries: 2,
            created_at_ms: 12345,
            session: "cli".to_string(),
            checkout: "d".repeat(32),
            host: "x86_64-linux".to_string(),
        }
    }

    #[test]
    fn test_record_validation_and_posture() {
        let key = "a".repeat(64);
        let local_ok = sample_record(&key, "local", false, "off");
        local_ok.validate(&key, "test.cache_corrupt").unwrap();
        assert!(replay_posture_ok(
            &local_ok,
            false,
            TestSandboxMode::Trace,
            "local",
            false,
            None,
        ));
        assert!(!replay_posture_ok(
            &local_ok,
            true,
            TestSandboxMode::Auto,
            "portable",
            false,
            None,
        ));

        let portable_ok = sample_record(&key, "portable", true, "landlock-v4");
        portable_ok.validate(&key, "test.cache_corrupt").unwrap();
        assert!(replay_posture_ok(
            &portable_ok,
            true,
            TestSandboxMode::Auto,
            "portable",
            false,
            None,
        ));
        assert!(replay_posture_ok(
            &portable_ok,
            false,
            TestSandboxMode::Require,
            "portable",
            false,
            None,
        ));

        let mut bad_failed = portable_ok.clone();
        bad_failed.failed = 1;
        assert_eq!(
            bad_failed
                .validate(&key, "test.cache_corrupt")
                .unwrap_err()
                .code,
            "test.cache_corrupt"
        );

        let mut bad_untraced = portable_ok.clone();
        bad_untraced.read_patch_status = "untraced".to_string();
        assert_eq!(
            bad_untraced
                .validate(&key, "remote.corrupt")
                .unwrap_err()
                .code,
            "remote.corrupt"
        );

        let bad_portable = sample_record(&key, "portable", false, "landlock-v4");
        assert_eq!(
            bad_portable
                .validate(&key, "test.cache_corrupt")
                .unwrap_err()
                .code,
            "test.cache_corrupt"
        );
    }

    #[test]
    fn test_normalize_test_env_redacts_volatile_and_tokens() {
        let ws = Path::new("/ws");
        let pkg = Path::new("/ws/crates/app");
        let scratch = Path::new("/home/x/.xqua/build/scratch/abc/tmp");
        let out_dir = Path::new("/home/x/.xqua/build/engine/abc/debug/build/app-123/out");
        let cargo = Path::new("/tc/bin/cargo");
        let tokens = keys::Tokens::new(&[(ws, "<WS>"), (Path::new("/tc"), "<TOOLCHAIN>")]);
        let mut env = BTreeMap::new();
        env.insert("PWD".to_string(), "/ws".to_string());
        env.insert("SHLVL".to_string(), "3".to_string());
        env.insert("XQUA_IN_ACTION".to_string(), "1".to_string());
        env.insert("CARGO".to_string(), "/tc/bin/cargo".to_string());
        env.insert("TMPDIR".to_string(), scratch.to_string_lossy().into_owned());
        env.insert(
            "OUT_DIR".to_string(),
            out_dir.to_string_lossy().into_owned(),
        );
        env.insert(
            "CARGO_BIN_EXE_cli".to_string(),
            "/ws/target/debug/cli".to_string(),
        );
        env.insert(
            "CARGO_MANIFEST_DIR".to_string(),
            pkg.to_string_lossy().into_owned(),
        );
        env.insert("PATH".to_string(), "/tc/bin:/usr/bin".to_string());

        let norm = normalize_test_env(
            &tokens,
            pkg,
            scratch,
            Some(out_dir),
            Some(cargo),
            &env,
            TestEnvIsolation::Strict,
            &[],
        );
        assert!(!norm.contains_key("PWD"));
        assert!(!norm.contains_key("SHLVL"));
        assert!(!norm.contains_key("XQUA_IN_ACTION"));
        assert_eq!(norm["CARGO"], "<TOOLCHAIN>/bin/cargo");
        assert_eq!(norm["TMPDIR"], "<TMPDIR>");
        assert_eq!(norm["OUT_DIR"], "<OUT_DIR>");
        assert_eq!(norm["CARGO_BIN_EXE_cli"], "<BIN_EXE:cli>");
        assert_eq!(norm["CARGO_MANIFEST_DIR"], "<PKG>");
        assert_eq!(norm["PATH"].len(), 64);
    }

    #[test]
    fn test_local_cas_lookup_and_stale_invalidation() {
        let dir = xqua_test_support::scratch("test-cache-local-cas");
        let home_dir = dir.join("home");
        let ws_dir = dir.join("ws");
        std::fs::create_dir_all(&ws_dir).unwrap();
        let data_file = ws_dir.join("fixture.txt");
        std::fs::write(&data_file, b"v1").unwrap();

        let host = xqua_os::Host::real();
        let home = xqua_home::Home::resolve(
            &xqua_home::MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().as_ref()),
            &host,
        )
        .unwrap();
        home.ensure(&host).unwrap();
        let cas = Cas::new(&home, &host);

        let data_blob = hex_encode(&hash_bytes(DOMAIN_BLOB, b"v1"));
        let patch = ReadPatch {
            v: 1,
            backend: "seccomp-trace-v1".to_string(),
            entries: vec![xqua_build::ReadPatchEntry::File {
                path: "fixture.txt".to_string(),
                blob: data_blob,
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
        let rp_bytes = canonical_json(&patch).unwrap();
        let rp_blob = hex_encode(&hash_bytes(DOMAIN_BLOB, &rp_bytes));
        let key = "e".repeat(64);
        let mut rec = sample_record(&key, "local", false, "off");
        rec.read_patch_blob = rp_blob;
        store_local_record(&cas, &rec, &rp_bytes, b"", b"").unwrap();

        let suite_key = TestSuiteKey {
            accepts_local: false,
            key: key.clone(),
            env_digest: rec.env_digest.clone(),
            replay_scope: "local".to_string(),
            test_args: rec.test_args.clone(),
            confinement_tag: None,
        };
        let mut stat = StatCache::load(&dir.join("statcache"), Vec::new(), true);
        let stat_mutex = Mutex::new(&mut stat);
        let hit = lookup_cached_suite(
            &cas,
            None,
            &ws_dir,
            &stat_mutex,
            &suite_key,
            false,
            TestSandboxMode::Trace,
            false,
            None,
        )
        .unwrap();
        assert!(matches!(hit, CacheLookup::HitLocal { .. }));

        // Mutating tracked runtime file causes Phase-2 stale miss.
        std::fs::write(&data_file, b"v2").unwrap();
        let miss = lookup_cached_suite(
            &cas,
            None,
            &ws_dir,
            &stat_mutex,
            &suite_key,
            false,
            TestSandboxMode::Trace,
            false,
            None,
        )
        .unwrap();
        assert!(matches!(
            miss,
            CacheLookup::Miss {
                stale_reason: Some((ref r, Some(ref p))),
                ..
            } if r == "file_changed" && p == "fixture.txt"
        ));
    }

    struct StubRemote {
        record: Option<Vec<u8>>,
        blobs: BTreeMap<String, Vec<u8>>,
        required: bool,
        reads: std::sync::atomic::AtomicUsize,
        writes: std::sync::atomic::AtomicUsize,
    }

    impl RemoteActionStore for StubRemote {
        fn sanitized_url(&self) -> String {
            "stub://local".to_string()
        }
        fn can_read(&self) -> bool {
            true
        }
        fn can_write(&self) -> bool {
            true
        }
        fn is_required(&self) -> bool {
            self.required
        }
        fn get_record(&self, _key: &str) -> Result<Option<Vec<u8>>> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(self.record.clone())
        }
        fn get_blob(&self, key: &BlobKey) -> Result<Option<Vec<u8>>> {
            Ok(self.blobs.get(key.as_str()).cloned())
        }
        fn get_tree(&self, _hash: &xqua_cas::TreeHash) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn find_missing(&self, refs: &[RemoteObjRef]) -> Result<Vec<RemoteObjRef>> {
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(refs.to_vec())
        }
        fn put_blob(&self, _key: &BlobKey, _bytes: &[u8]) -> Result<()> {
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn put_tree(&self, _hash: &xqua_cas::TreeHash, _bytes: &[u8]) -> Result<()> {
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn put_record(&self, _key: &str, _bytes: &[u8]) -> Result<()> {
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn record_hit(&self, _bytes_down: u64) {}
        fn record_push(&self, _bytes_up: u64) {}
        fn record_warning(&self, _code: &str, _message: &str) {}
    }

    #[test]
    fn records_with_external_reads_stay_local() {
        let dir = xqua_test_support::scratch("tc-external-local");
        let fixture = dir.join("ext/fixture.txt");
        std::fs::create_dir_all(fixture.parent().unwrap()).unwrap();
        std::fs::write(&fixture, b"v1").unwrap();
        let ws = dir.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let env = xqua_home::MapEnv::new()
            .with_var("XQUA_HOME", dir.join("home").to_string_lossy().into_owned());
        let host = xqua_os::Host::real();
        let home = xqua_home::Home::resolve(&env, &host).unwrap();
        home.ensure(&host).unwrap();
        let cas = Cas::new(&home, &host);

        for (external, writes) in [(true, 0), (false, 3)] {
            let blob = hex_encode(&hash_bytes(DOMAIN_BLOB, b"v1"));
            let patch = ReadPatch {
                v: xqua_build::READ_PATCH_TRACKED_VERSION,
                backend: "seccomp-trace-v1".to_string(),
                entries: if external {
                    vec![xqua_build::ReadPatchEntry::File {
                        path: fixture.to_string_lossy().into_owned(),
                        blob,
                    }]
                } else {
                    Vec::new()
                },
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
            let bytes = canonical_json(&patch).unwrap();
            let key = "d".repeat(64);
            let mut record = sample_record(&key, "portable", true, "landlock-v4");
            record.read_patch_blob = hex_encode(&hash_bytes(DOMAIN_BLOB, &bytes));
            let remote = StubRemote {
                record: Some(canonical_json(&record).unwrap()),
                blobs: BTreeMap::from([(record.read_patch_blob.clone(), bytes.clone())]),
                required: true,
                reads: std::sync::atomic::AtomicUsize::new(0),
                writes: std::sync::atomic::AtomicUsize::new(0),
            };
            push_remote_record(&remote, &record, &bytes, b"", b"").unwrap();
            assert_eq!(
                remote.writes.load(std::sync::atomic::Ordering::SeqCst),
                writes
            );

            let suite_key = TestSuiteKey {
                accepts_local: false,
                key,
                env_digest: record.env_digest.clone(),
                replay_scope: "portable".to_string(),
                test_args: record.test_args.clone(),
                confinement_tag: None,
            };
            let mut stat = StatCache::load(&dir.join("statcache"), Vec::new(), true);
            let found = lookup_cached_suite(
                &cas,
                Some(&remote),
                &ws,
                &Mutex::new(&mut stat),
                &suite_key,
                false,
                TestSandboxMode::Trace,
                false,
                None,
            )
            .unwrap();
            assert_eq!(
                matches!(found, CacheLookup::Miss { .. }),
                external,
                "a remote record must not vouch for paths of another machine"
            );
        }
    }

    /// Whether `record` replays outside a gate under `mode` with the network open.
    fn replays_open(record: &TestResultRecord, mode: TestSandboxMode, label: &str) -> bool {
        replay_posture_ok(record, false, mode, "local", false, Some(label))
    }

    #[test]
    fn open_network_record_replays_under_the_same_label() {
        let record = sample_record(&"a".repeat(64), "local", false, "landlock-v6");
        for mode in [TestSandboxMode::Auto, TestSandboxMode::Require] {
            assert!(replays_open(&record, mode, "landlock-v6"));
            // The caller denies the network.
            assert!(!replay_posture_ok(
                &record, false, mode, "local", false, None
            ));
        }
        assert!(!replays_open(&record, TestSandboxMode::Off, "landlock-v6"));
        let mut untraced = record.clone();
        untraced.read_patch_status = "untraced".to_string();
        assert!(!replays_open(
            &untraced,
            TestSandboxMode::Auto,
            "landlock-v6"
        ));
    }

    #[test]
    fn label_change_does_not_replay() {
        for (made, now) in [
            ("unsupported", "landlock-v6"),
            ("landlock-v5", "landlock-v6"),
            ("landlock-v6", "unsupported"),
        ] {
            let record = sample_record(&"a".repeat(64), "local", false, made);
            assert!(!replays_open(&record, TestSandboxMode::Auto, now));
        }
    }

    #[test]
    fn trace_record_does_not_replay_under_auto() {
        let record = sample_record(&"a".repeat(64), "local", false, "off");
        assert!(replays_open(&record, TestSandboxMode::Trace, "off"));
        assert!(!replays_open(&record, TestSandboxMode::Auto, "landlock-v6"));
    }

    #[test]
    fn gate_refuses_network_allowed_record() {
        let record = sample_record(&"a".repeat(64), "local", false, "landlock-v6");
        for label in [None, Some("landlock-v6")] {
            let auto = TestSandboxMode::Auto;
            assert!(!replay_posture_ok(
                &record, true, auto, "portable", false, label
            ));
        }
    }

    #[test]
    fn test_confined_validation_and_posture() {
        let key = "a".repeat(64);
        let mut confined = sample_record(&key, "portable", true, "seatbelt-v1");
        confined.read_patch_status = "confined".to_string();
        confined.read_patch_backend = "confined-seatbelt-v1".to_string();
        confined.validate(&key, "test.cache_corrupt").unwrap();

        assert!(!replay_posture_ok(
            &confined,
            true,
            TestSandboxMode::Auto,
            "portable",
            false,
            None,
        ));
        assert!(replay_posture_ok(
            &confined,
            true,
            TestSandboxMode::Auto,
            "portable",
            true,
            None,
        ));
        assert!(!replay_posture_ok(
            &confined,
            false,
            TestSandboxMode::Trace,
            "portable",
            true,
            None,
        ));
        assert!(replay_posture_ok(
            &confined,
            false,
            TestSandboxMode::Auto,
            "portable",
            true,
            None,
        ));

        let mut bad_sb = confined.clone();
        bad_sb.sandbox = "landlock-v4".to_string();
        assert_eq!(
            bad_sb
                .validate(&key, "test.cache_corrupt")
                .unwrap_err()
                .code,
            "test.cache_corrupt"
        );

        let mut bad_net = confined.clone();
        bad_net.net_enforced = false;
        assert_eq!(
            bad_net
                .validate(&key, "test.cache_corrupt")
                .unwrap_err()
                .code,
            "test.cache_corrupt"
        );

        let mut forged_verified = confined.clone();
        forged_verified.read_patch_status = "verified".to_string();
        assert_eq!(
            forged_verified
                .validate(&key, "test.cache_corrupt")
                .unwrap_err()
                .code,
            "test.cache_corrupt"
        );

        let mut forged_backend = sample_record(&key, "portable", true, "seatbelt-v1");
        forged_backend.read_patch_status = "confined".to_string();
        assert_eq!(
            forged_backend
                .validate(&key, "test.cache_corrupt")
                .unwrap_err()
                .code,
            "test.cache_corrupt"
        );
    }

    #[test]
    fn test_suite_key_byte_identical_without_confinement_tag() {
        let dir = xqua_test_support::scratch("test-suite-key-pre-wave6a");
        let exe = dir.join("unit_test_bin");
        std::fs::write(&exe, b"bin").unwrap();
        let pkg_dir = dir.join("pkg");
        let scratch = dir.join("scratch");
        let tokens = keys::Tokens::new(&[(dir.as_path(), "<WS>")]);
        let env_exec = BTreeMap::new();
        let bin_exes = BTreeMap::new();
        let mut stat = StatCache::load(&dir.join("statcache"), Vec::new(), true);

        let inputs = BinTestKeyInputs {
            target: "x86_64-unknown-linux-gnu",
            package_name: "app",
            target_label: "lib",
            exe: &exe,
            bin_exes: &bin_exes,
            plugin_search_dirs: &[],
            out_dir: None,
            own_directive_envs: &[],
            test_name: None,
            test_args: &[],
            workers: 4,
            env_exec: &env_exec,
            tokens: &tokens,
            pkg_dir: &pkg_dir,
            scratch_dir: &scratch,
            cargo_exe: None,
            isolation_mode: TestEnvIsolation::Strict,
            env_allowlist: &[],
            sandbox_posture: ("auto", false, true),
            replay_scope: "portable",
            confinement_tag: None,
        };
        let computed = compute_bin_test_key(&inputs, &mut stat).unwrap();
        assert_eq!(computed.confinement_tag, None);

        let exe_blob = hash_file_with_stat(&exe, &mut stat).unwrap();
        let test_env_norm = normalize_test_env(
            &tokens,
            &pkg_dir,
            &scratch,
            None,
            None,
            &env_exec,
            TestEnvIsolation::Strict,
            &[],
        );
        let legacy_payload = keys::canon(&(
            (1u32, "bin_test", "x86_64-unknown-linux-gnu", "app", "lib"),
            (
                exe_blob,
                BTreeMap::<String, String>::new(),
                BTreeMap::<String, String>::new(),
                String::new(),
                BTreeMap::<String, String>::new(),
            ),
            (
                Option::<&str>::None,
                &Vec::<String>::new(),
                "",
                &test_env_norm,
            ),
            (("auto", false, true), "portable", "required"),
        ));
        let legacy_key = keys::key(TEST_RESULT_DOMAIN, &[&legacy_payload]);
        assert_eq!(computed.key, legacy_key);

        let confined_inputs = BinTestKeyInputs {
            confinement_tag: Some("confined:seatbelt-v1:pkg:abc"),
            ..inputs
        };
        let confined = compute_bin_test_key(&confined_inputs, &mut stat).unwrap();
        assert_ne!(confined.key, legacy_key);
        assert_eq!(
            confined.confinement_tag.as_deref(),
            Some("confined:seatbelt-v1:pkg:abc")
        );
    }

    #[test]
    fn test_forged_patch_backend_and_remote_confined_guards() {
        let dir = xqua_test_support::scratch("test-cache-forged-backend");
        let home_dir = dir.join("home");
        let ws_dir = dir.join("ws");
        std::fs::create_dir_all(&ws_dir).unwrap();
        let host = xqua_os::Host::real();
        let home = xqua_home::Home::resolve(
            &xqua_home::MapEnv::new().with_var("XQUA_HOME", home_dir.to_string_lossy().as_ref()),
            &host,
        )
        .unwrap();
        home.ensure(&host).unwrap();
        let cas = Cas::new(&home, &host);

        let forged_patch = ReadPatch {
            v: 1,
            backend: "seccomp-trace-v1".to_string(),
            entries: Vec::new(),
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
        let forged_rp_bytes = canonical_json(&forged_patch).unwrap();
        let forged_rp_blob = hex_encode(&hash_bytes(DOMAIN_BLOB, &forged_rp_bytes));
        let key = "f".repeat(64);
        let mut confined_rec = sample_record(&key, "portable", true, "seatbelt-v1");
        confined_rec.read_patch_status = "confined".to_string();
        confined_rec.read_patch_backend = "confined-seatbelt-v1".to_string();
        confined_rec.read_patch_blob = forged_rp_blob.clone();

        // store_local_record rejects patch.backend mismatch.
        let err = store_local_record(&cas, &confined_rec, &forged_rp_bytes, b"", b"").unwrap_err();
        assert_eq!(err.code, "test.cache_corrupt");

        // Write mismatched local CAS entry directly to verify lookup_local rejects it.
        cas.put_blob(&forged_rp_bytes).unwrap();
        cas.put_record(&key, &canonical_json(&confined_rec).unwrap())
            .unwrap();
        let suite_key = TestSuiteKey {
            accepts_local: false,
            key: key.clone(),
            env_digest: confined_rec.env_digest.clone(),
            replay_scope: "portable".to_string(),
            test_args: confined_rec.test_args.clone(),
            confinement_tag: None,
        };
        let mut stat = StatCache::load(&dir.join("statcache"), Vec::new(), true);
        let stat_mutex = Mutex::new(&mut stat);
        let err = lookup_cached_suite(
            &cas,
            None,
            &ws_dir,
            &stat_mutex,
            &suite_key,
            true,
            TestSandboxMode::Auto,
            true,
            None,
        )
        .unwrap_err();
        assert_eq!(err.code, "test.cache_corrupt");

        // push_remote_record skips confined-seatbelt-v1.
        let remote_push = StubRemote {
            record: None,
            blobs: BTreeMap::new(),
            required: true,
            reads: std::sync::atomic::AtomicUsize::new(0),
            writes: std::sync::atomic::AtomicUsize::new(0),
        };
        let pushed =
            push_remote_record(&remote_push, &confined_rec, &forged_rp_bytes, b"", b"").unwrap();
        assert_eq!(pushed, 0);
        assert_eq!(
            remote_push.writes.load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        // lookup_cached_suite skips remote pull when confinement_tag is Some.
        let confined_key = TestSuiteKey {
            accepts_local: false,
            key: "0".repeat(64),
            confinement_tag: Some("confined:seatbelt-v1:pkg:xyz".to_string()),
            ..suite_key.clone()
        };
        let miss = lookup_cached_suite(
            &cas,
            Some(&remote_push),
            &ws_dir,
            &stat_mutex,
            &confined_key,
            true,
            TestSandboxMode::Auto,
            true,
            None,
        )
        .unwrap();
        assert!(matches!(miss, CacheLookup::Miss { .. }));
        assert_eq!(
            remote_push.reads.load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        // try_remote_lookup fails closed with remote.corrupt on confined-seatbelt-v1.
        let remote_confined = StubRemote {
            record: Some(canonical_json(&confined_rec).unwrap()),
            blobs: BTreeMap::from([(forged_rp_blob.clone(), forged_rp_bytes.clone())]),
            required: true,
            reads: std::sync::atomic::AtomicUsize::new(0),
            writes: std::sync::atomic::AtomicUsize::new(0),
        };
        let err = try_remote_lookup(
            &remote_confined,
            &ws_dir,
            &stat_mutex,
            &suite_key,
            true,
            TestSandboxMode::Auto,
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, "remote.corrupt");

        // try_remote_lookup fails closed with remote.corrupt on forged patch.backend mismatch.
        let mut verified_rec = sample_record(&key, "portable", true, "landlock-v4");
        let bad_patch = ReadPatch {
            backend: "confined-seatbelt-v1".to_string(),
            ..forged_patch
        };
        let bad_rp_bytes = canonical_json(&bad_patch).unwrap();
        let bad_rp_blob = hex_encode(&hash_bytes(DOMAIN_BLOB, &bad_rp_bytes));
        verified_rec.read_patch_blob = bad_rp_blob.clone();
        let remote_mismatch = StubRemote {
            record: Some(canonical_json(&verified_rec).unwrap()),
            blobs: BTreeMap::from([(bad_rp_blob, bad_rp_bytes)]),
            required: true,
            reads: std::sync::atomic::AtomicUsize::new(0),
            writes: std::sync::atomic::AtomicUsize::new(0),
        };
        let err = try_remote_lookup(
            &remote_mismatch,
            &ws_dir,
            &stat_mutex,
            &suite_key,
            true,
            TestSandboxMode::Auto,
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, "remote.corrupt");
    }

    #[test]
    fn test_capability_env_changes_test_cache_key() {
        let dir = xqua_test_support::scratch("test-cache-cap-env");
        let pkg_dir = dir.join("pkg");
        let scratch = dir.join("scratch");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::create_dir_all(&scratch).unwrap();
        let exe = dir.join("app-test");
        std::fs::write(&exe, b"bin").unwrap();
        let tokens = keys::Tokens::new(&[(&dir, "WS")]);
        let bin_exes = BTreeMap::new();
        let mut stat = StatCache::load(&dir.join("statcache"), Vec::new(), true);

        let key_for = |env_exec: &BTreeMap<String, String>, stat: &mut StatCache| {
            compute_bin_test_key(
                &BinTestKeyInputs {
                    target: "x86_64-unknown-linux-gnu",
                    package_name: "app",
                    target_label: "lib",
                    exe: &exe,
                    bin_exes: &bin_exes,
                    plugin_search_dirs: &[],
                    out_dir: None,
                    own_directive_envs: &[],
                    test_name: None,
                    test_args: &[],
                    workers: 4,
                    env_exec,
                    tokens: &tokens,
                    pkg_dir: &pkg_dir,
                    scratch_dir: &scratch,
                    cargo_exe: None,
                    isolation_mode: TestEnvIsolation::Strict,
                    env_allowlist: &[],
                    sandbox_posture: ("auto", false, true),
                    replay_scope: "portable",
                    confinement_tag: None,
                },
                stat,
            )
            .unwrap()
            .key
        };

        let base_env = BTreeMap::from([
            ("XQUA_CAPABILITY_PROFILE".to_string(), "pure".to_string()),
            (
                "XQUA_VIRTUAL_CLOCK_MS".to_string(),
                "1700000000000".to_string(),
            ),
            ("TZ".to_string(), "UTC".to_string()),
        ]);
        let base_key = key_for(&base_env, &mut stat);

        let mut clock_changed = base_env.clone();
        clock_changed.insert(
            "XQUA_VIRTUAL_CLOCK_MS".to_string(),
            "1700000001000".to_string(),
        );
        assert_ne!(key_for(&clock_changed, &mut stat), base_key);

        let mut override_changed = base_env;
        override_changed.insert("TZ".to_string(), "America/New_York".to_string());
        assert_ne!(key_for(&override_changed, &mut stat), base_key);
    }
}
