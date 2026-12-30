//! Built-in zero-dep C/C++ compiler shim (`xqua-cc` / `xqua-c++`), macOS
//! probe `dsymutil` skip, and `MacosSdkCache` (`xcrun` bypass).
//!
//! Dispatched early in `xqua-cli::main()` via `argv[0]` (`xqua-cc`,
//! `xqua-c++`, or `.exe` on Windows) or `argv[1] == "--xqua-internal-cc"`.
//! Fails closed to direct passthrough on any unsupported flag, PCH, response
//! file, stdin input, or preprocessor error.

use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::UNIX_EPOCH,
};

use serde::{Deserialize, Serialize};
use xqua_cas::hash::{hash, hash_bytes, hex_encode, is_hex64};
use xqua_os::{Error, Result};

const CC_OBJ_DOMAIN: &str = "xqua/cc-obj/v1";
const CC_ENTRY_DOMAIN: &str = "xqua/cc-entry/v1";
const XQCC_MAGIC: &[u8; 8] = b"XQCC\x01\0\0\0";
const XQCC_HEADER_LEN: usize = 8 + 4 + 8 + 32;
const MAX_CACHED_OBJ_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CACHE_ENTRIES: usize = 2048;

const ENV_REAL_CC: &str = "XQUA_CC_REAL_CC";
const ENV_REAL_CXX: &str = "XQUA_CC_REAL_CXX";
const ENV_REAL_CC_DIGEST: &str = "XQUA_CC_REAL_CC_DIGEST";
const ENV_REAL_CXX_DIGEST: &str = "XQUA_CC_REAL_CXX_DIGEST";
const ENV_CACHE_DIR: &str = "XQUA_CC_CACHE_DIR";
const ENV_SKIP_PROBE_DSYM: &str = "XQUA_CC_MACOS_SKIP_PROBE_DSYM";
const ENV_CC_MODE: &str = "XQUA_CC_MODE";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CcKind {
    Cc,
    Cxx,
}

/// Detect whether `argv` invokes the built-in C/C++ shim (`xqua-cc`,
/// `xqua-c++`, or `--xqua-internal-cc`), and if so, execute it and exit the
/// process with the compiler's exit code.
pub fn dispatch_if_requested() {
    let raw: Vec<OsString> = std::env::args_os().collect();
    let Some((kind, args)) = detect_invocation(&raw) else {
        return;
    };
    let code = run_shim(kind, &args);
    std::process::exit(code);
}

fn detect_invocation(raw: &[OsString]) -> Option<(CcKind, Vec<OsString>)> {
    if let Some(arg0) = raw.first()
        && let Some(kind) = cc_kind_from_arg0(arg0)
    {
        return Some((kind, raw[1..].to_vec()));
    }
    if raw.get(1).is_some_and(|a| a == "--xqua-internal-cc") {
        let kind = match std::env::var(ENV_CC_MODE).ok().as_deref() {
            Some("cxx") => CcKind::Cxx,
            _ => CcKind::Cc,
        };
        return Some((kind, raw[2..].to_vec()));
    }
    None
}

fn cc_kind_from_arg0(arg0: &std::ffi::OsStr) -> Option<CcKind> {
    let name = Path::new(arg0).file_name()?.to_str()?;
    #[cfg(windows)]
    {
        if name.eq_ignore_ascii_case("xqua-cc") || name.eq_ignore_ascii_case("xqua-cc.exe") {
            return Some(CcKind::Cc);
        }
        if name.eq_ignore_ascii_case("xqua-c++") || name.eq_ignore_ascii_case("xqua-c++.exe") {
            return Some(CcKind::Cxx);
        }
        None
    }
    #[cfg(not(windows))]
    {
        match name {
            "xqua-cc" => Some(CcKind::Cc),
            "xqua-c++" => Some(CcKind::Cxx),
            _ => None,
        }
    }
}

fn run_shim(kind: CcKind, args: &[OsString]) -> i32 {
    let (real_var, digest_var) = match kind {
        CcKind::Cc => (ENV_REAL_CC, ENV_REAL_CC_DIGEST),
        CcKind::Cxx => (ENV_REAL_CXX, ENV_REAL_CXX_DIGEST),
    };
    let Some(real_cc) = std::env::var_os(real_var).filter(|v| !v.is_empty()) else {
        eprintln!("xqua-cc: {real_var} is not set");
        return 127;
    };
    let real_path = PathBuf::from(&real_cc);
    if is_self_executable(&real_path) {
        eprintln!(
            "xqua-cc: refusing recursive invocation of {}",
            real_path.display()
        );
        return 127;
    }

    let skip_probe_dsym = std::env::var(ENV_SKIP_PROBE_DSYM).ok().as_deref() == Some("1");
    let effective_args = if skip_probe_dsym {
        maybe_strip_probe_debug_flags(args)
    } else {
        args.to_vec()
    };

    let cache_dir = std::env::var_os(ENV_CACHE_DIR)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    if let Some(cache_dir) = cache_dir
        && let Some(parsed) = parse_cacheable_compile(&effective_args)
    {
        let compiler_digest = std::env::var(digest_var)
            .ok()
            .filter(|d| is_hex64(d))
            .or_else(|| hash_file_hex(&real_path).ok());
        if let Some(compiler_digest) = compiler_digest
            && let Some(code) =
                try_cached_compile(&real_path, &compiler_digest, &cache_dir, &parsed)
        {
            return code;
        }
    }

    exec_passthrough(&real_path, &effective_args)
}

fn is_self_executable(candidate: &Path) -> bool {
    let Ok(self_exe) = std::env::current_exe() else {
        return false;
    };
    let Ok(self_canon) = fs::canonicalize(&self_exe) else {
        return false;
    };
    let Ok(cand_canon) = fs::canonicalize(candidate) else {
        return false;
    };
    self_canon == cand_canon
}

fn exec_passthrough(real_cc: &Path, args: &[OsString]) -> i32 {
    match Command::new(real_cc).args(args).status() {
        Ok(status) => status_code(status),
        Err(err) => {
            eprintln!("xqua-cc: failed to spawn {}: {err}", real_cc.display());
            127
        }
    }
}

fn status_code(status: std::process::ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

/// Strip `-g*` flags on macOS throwaway probe links (never on `-c`, `-E`, `-S`,
/// or non-probe outputs) so `clang` does not spawn `dsymutil`.
pub(crate) fn maybe_strip_probe_debug_flags(args: &[OsString]) -> Vec<OsString> {
    if !is_probe_link(args) {
        return args.to_vec();
    }
    args.iter()
        .filter(|arg| {
            let Some(s) = arg.to_str() else {
                return true;
            };
            !is_strip_debug_flag(s)
        })
        .cloned()
        .collect()
}

fn is_strip_debug_flag(flag: &str) -> bool {
    matches!(flag, "-g" | "-g1" | "-g2" | "-g3" | "-ggdb") || flag.starts_with("-gdwarf")
}

fn is_probe_link(args: &[OsString]) -> bool {
    let mut output: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let s = args[i].to_string_lossy();
        if matches!(s.as_ref(), "-c" | "-E" | "-S") {
            return false;
        }
        if s == "-o" {
            if let Some(next) = args.get(i + 1) {
                output = Some(next.to_string_lossy().into_owned());
                i += 2;
                continue;
            }
        } else if let Some(rest) = s.strip_prefix("-o")
            && !rest.is_empty()
        {
            output = Some(rest.to_string());
        }
        i += 1;
    }
    let Some(out) = output else {
        return false;
    };
    is_probe_output_path(Path::new(&out))
}

fn is_probe_output_path(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && (name.starts_with("conftest")
            || name.starts_with("probe")
            || name.starts_with("rust_out")
            || name.starts_with("cargo_probe")
            || name.starts_with("cc_probe"))
    {
        return true;
    }
    let mut tmps = Vec::new();
    for var in ["TMPDIR", "TMP", "TEMP"] {
        if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            tmps.push(PathBuf::from(val));
        }
    }
    tmps.into_iter().any(|tmp| path.starts_with(&tmp))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CacheableCompile {
    pub(crate) original_args: Vec<OsString>,
    pub(crate) preproc_args: Vec<OsString>,
    pub(crate) normalized_flags: Vec<String>,
    pub(crate) output_obj: PathBuf,
    pub(crate) needs_cwd_in_key: bool,
}

/// Strictly parse `args` for a single-TU `-c` compilation with explicit `-o <obj>`.
/// Returns `None` (failing closed to passthrough) on any unsupported flag, PCH,
/// dependency-file generation, response file, stdin, or multiple source files.
pub(crate) fn parse_cacheable_compile(args: &[OsString]) -> Option<CacheableCompile> {
    let mut has_c = false;
    let mut output_obj: Option<PathBuf> = None;
    let mut source_count = 0usize;
    let mut preproc_args = Vec::with_capacity(args.len());
    let mut normalized_flags = Vec::with_capacity(args.len());
    let mut has_debug_flag = false;
    let mut has_prefix_map = false;

    let mut i = 0;
    while i < args.len() {
        let s = args[i].to_str()?;
        if s.starts_with('@') {
            return None;
        }
        if matches!(
            s,
            "-E" | "-S"
                | "-M"
                | "-MM"
                | "-MD"
                | "-MMD"
                | "-MP"
                | "-MG"
                | "-save-temps"
                | "-emit-llvm"
                | "-ftest-coverage"
                | "--coverage"
                | "-pch"
        ) {
            return None;
        }
        if matches!(s, "-MF" | "-MT" | "-MQ" | "-include-pch")
            || s.starts_with("-MF")
            || s.starts_with("-MT")
            || s.starts_with("-MQ")
            || s.starts_with("-Wp,")
            || s.starts_with("-fprofile")
            || s.starts_with("-fsanitize-coverage")
            || (s.starts_with("-x") && s.ends_with("-header"))
        {
            return None;
        }
        if s == "-c" {
            if has_c {
                return None;
            }
            has_c = true;
            preproc_args.push(OsString::from("-E"));
            i += 1;
            continue;
        }
        if s == "-o" {
            if output_obj.is_some() {
                return None;
            }
            let next = args.get(i + 1)?.to_str()?;
            if is_special_output(next) {
                return None;
            }
            output_obj = Some(PathBuf::from(next));
            i += 2;
            continue;
        }
        if let Some(rest) = s.strip_prefix("-o")
            && !rest.is_empty()
        {
            if output_obj.is_some() {
                return None;
            }
            if is_special_output(rest) {
                return None;
            }
            output_obj = Some(PathBuf::from(rest));
            i += 1;
            continue;
        }
        if s == "-x" {
            let lang = args.get(i + 1)?.to_str()?;
            if lang.ends_with("-header") {
                return None;
            }
            preproc_args.push(args[i].clone());
            preproc_args.push(args[i + 1].clone());
            normalized_flags.push(s.to_string());
            normalized_flags.push(lang.to_string());
            i += 2;
            continue;
        }
        if s == "-" {
            return None;
        }
        if takes_next_arg(s) {
            let next = args.get(i + 1)?.to_str()?;
            preproc_args.push(args[i].clone());
            preproc_args.push(args[i + 1].clone());
            normalized_flags.push(s.to_string());
            normalized_flags.push(next.to_string());
            i += 2;
            continue;
        }
        if !s.starts_with('-') {
            if is_c_source_path(s) {
                source_count += 1;
                preproc_args.push(args[i].clone());
                i += 1;
                continue;
            }
            return None;
        }
        if s.starts_with("-g") {
            has_debug_flag = true;
        }
        if s.starts_with("-ffile-prefix-map=") || s.starts_with("-fdebug-prefix-map=") {
            has_prefix_map = true;
        }
        preproc_args.push(args[i].clone());
        normalized_flags.push(s.to_string());
        i += 1;
    }

    if !has_c || source_count != 1 {
        return None;
    }
    let output_obj = output_obj?;
    Some(CacheableCompile {
        original_args: args.to_vec(),
        preproc_args,
        normalized_flags,
        output_obj,
        needs_cwd_in_key: has_debug_flag && !has_prefix_map,
    })
}

fn is_special_output(out: &str) -> bool {
    out == "-" || out == "/dev/null" || out.eq_ignore_ascii_case("NUL")
}

fn takes_next_arg(flag: &str) -> bool {
    matches!(
        flag,
        "-I" | "-isystem"
            | "-iquote"
            | "-idirafter"
            | "-D"
            | "-U"
            | "-include"
            | "-target"
            | "-arch"
            | "-isysroot"
    )
}

fn is_c_source_path(path: &str) -> bool {
    let Some(ext) = Path::new(path).extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext,
        "c" | "cc" | "cpp" | "cxx" | "C" | "m" | "mm" | "S" | "s" | "i" | "ii"
    )
}

fn try_cached_compile(
    real_cc: &Path,
    compiler_digest: &str,
    cache_dir: &Path,
    parsed: &CacheableCompile,
) -> Option<i32> {
    let preproc_out = Command::new(real_cc)
        .args(&parsed.preproc_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !preproc_out.status.success() {
        return None;
    }

    let cwd_bytes = if parsed.needs_cwd_in_key {
        std::env::current_dir()
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        String::new()
    };
    let flags_json = serde_json::to_vec(&parsed.normalized_flags).ok()?;
    let cache_key = hex_encode(&hash(
        CC_OBJ_DOMAIN,
        &[
            compiler_digest.as_bytes(),
            &flags_json,
            cwd_bytes.as_bytes(),
            &preproc_out.stdout,
        ],
    ));
    let entry_path = cache_dir.join(format!("{cache_key}.xqcc"));

    if let Ok(bytes) = fs::read(&entry_path) {
        if let Some((stderr_bytes, obj_bytes)) = decode_xqcc(&bytes) {
            if write_atomic(&parsed.output_obj, obj_bytes).is_ok() {
                let _ = io::stderr().write_all(stderr_bytes);
                return Some(0);
            }
        } else {
            let _ = fs::remove_file(&entry_path);
        }
    }

    let output = Command::new(real_cc)
        .args(&parsed.original_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .ok()?;
    let _ = io::stdout().write_all(&output.stdout);
    let _ = io::stderr().write_all(&output.stderr);
    let code = status_code(output.status);
    if output.status.success()
        && let Ok(meta) = fs::metadata(&parsed.output_obj)
        && meta.is_file()
        && meta.len() <= MAX_CACHED_OBJ_BYTES
        && let Ok(obj_bytes) = fs::read(&parsed.output_obj)
        && let Some(encoded) = encode_xqcc(&output.stderr, &obj_bytes)
    {
        let _ = fs::create_dir_all(cache_dir);
        let _ = prune_cache_if_needed(cache_dir);
        let _ = write_atomic(&entry_path, &encoded);
    }
    Some(code)
}

pub(crate) fn encode_xqcc(stderr_bytes: &[u8], obj_bytes: &[u8]) -> Option<Vec<u8>> {
    let stderr_len = u32::try_from(stderr_bytes.len()).ok()?;
    let obj_len = u64::try_from(obj_bytes.len()).ok()?;
    let digest = hash(CC_ENTRY_DOMAIN, &[stderr_bytes, obj_bytes]);
    let mut out = Vec::with_capacity(XQCC_HEADER_LEN + stderr_bytes.len() + obj_bytes.len());
    out.extend_from_slice(XQCC_MAGIC);
    out.extend_from_slice(&stderr_len.to_le_bytes());
    out.extend_from_slice(&obj_len.to_le_bytes());
    out.extend_from_slice(&digest);
    out.extend_from_slice(stderr_bytes);
    out.extend_from_slice(obj_bytes);
    Some(out)
}

pub(crate) fn decode_xqcc(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    if bytes.len() < XQCC_HEADER_LEN || &bytes[0..8] != XQCC_MAGIC {
        return None;
    }
    let stderr_len = u32::from_le_bytes(bytes[8..12].try_into().ok()?) as usize;
    let obj_len = u64::from_le_bytes(bytes[12..20].try_into().ok()?) as usize;
    let expected_end = XQCC_HEADER_LEN
        .checked_add(stderr_len)?
        .checked_add(obj_len)?;
    if bytes.len() != expected_end {
        return None;
    }
    let recorded_digest = &bytes[20..52];
    let stderr_bytes = &bytes[XQCC_HEADER_LEN..XQCC_HEADER_LEN + stderr_len];
    let obj_bytes = &bytes[XQCC_HEADER_LEN + stderr_len..];
    let actual_digest = hash(CC_ENTRY_DOMAIN, &[stderr_bytes, obj_bytes]);
    if recorded_digest != actual_digest {
        return None;
    }
    Some((stderr_bytes, obj_bytes))
}

fn write_atomic(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let pid = std::process::id();
    let tmp = parent.join(format!(
        ".xqua-cc-{pid}-{}.tmp",
        dest.file_name().and_then(|n| n.to_str()).unwrap_or("out")
    ));
    let res = (|| {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        drop(f);
        xqua_os::Host::real().fs.rename(&tmp, dest)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn prune_cache_if_needed(cache_dir: &Path) -> io::Result<()> {
    let entries = fs::read_dir(cache_dir)?;
    let mut files: Vec<(u128, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("xqcc") {
            continue;
        }
        let mtime = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        files.push((mtime, path));
    }
    if files.len() < MAX_CACHE_ENTRIES {
        return Ok(());
    }
    files.sort_by_key(|(mtime, _)| *mtime);
    let drop_count = files.len() + 1 - MAX_CACHE_ENTRIES;
    for (_, path) in files.into_iter().take(drop_count) {
        let _ = fs::remove_file(path);
    }
    Ok(())
}

fn hash_file_hex(path: &Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(hex_encode(&hash_bytes("xqua/cc-bin/v1", &buf)))
}

/// Stat fingerprint for `MacosSdkCache` invalidation.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StatStamp {
    pub(crate) size: u64,
    pub(crate) mtime_ns: i128,
    pub(crate) ino: u64,
}

/// Cached macOS SDK & real Xcode clang paths stored under `<home>/build/engine/cfg/`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MacosSdkCache {
    pub(crate) v: u32,
    pub(crate) developer_dir: String,
    pub(crate) sdkroot: String,
    pub(crate) toolchains: String,
    pub(crate) sdk_path: String,
    pub(crate) sdk_version: String,
    pub(crate) real_clang: String,
    pub(crate) real_clangxx: String,
    pub(crate) xcrun_stat: Option<StatStamp>,
    pub(crate) xcode_select_target: Option<String>,
    pub(crate) sdk_settings_stat: Option<StatStamp>,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
impl MacosSdkCache {
    pub(crate) fn cache_path(
        cfg_dir: &Path,
        developer_dir: &str,
        sdkroot: &str,
        toolchains: &str,
    ) -> PathBuf {
        let fp = hex_encode(&hash(
            "xqua/macos-sdk-key/v1",
            &[
                developer_dir.as_bytes(),
                sdkroot.as_bytes(),
                toolchains.as_bytes(),
            ],
        ));
        cfg_dir.join(format!("macos-sdk-v1-{}.json", &fp[..16]))
    }

    pub(crate) fn is_fresh(
        &self,
        developer_dir: &str,
        sdkroot: &str,
        toolchains: &str,
        xcrun_stat: Option<&StatStamp>,
        xcode_select_target: Option<&str>,
        sdk_settings_stat: Option<&StatStamp>,
    ) -> bool {
        self.v == 1
            && self.developer_dir == developer_dir
            && self.sdkroot == sdkroot
            && self.toolchains == toolchains
            && self.xcrun_stat.as_ref() == xcrun_stat
            && self.xcode_select_target.as_deref() == xcode_select_target
            && self.sdk_settings_stat.as_ref() == sdk_settings_stat
            && !self.sdk_path.is_empty()
            && !self.real_clang.is_empty()
    }

    pub(crate) fn load_if_fresh(
        path: &Path,
        developer_dir: &str,
        sdkroot: &str,
        toolchains: &str,
        xcrun_stat: Option<&StatStamp>,
        xcode_select_target: Option<&str>,
    ) -> Option<Self> {
        let bytes = fs::read(path).ok()?;
        let parsed: Self = serde_json::from_slice(&bytes).ok()?;
        let sdk_settings_stat = stat_stamp(
            Path::new(&parsed.sdk_path)
                .join("SDKSettings.json")
                .as_path(),
        );
        if parsed.is_fresh(
            developer_dir,
            sdkroot,
            toolchains,
            xcrun_stat,
            xcode_select_target,
            sdk_settings_stat.as_ref(),
        ) && Path::new(&parsed.real_clang).is_file()
        {
            Some(parsed)
        } else {
            None
        }
    }

    pub(crate) fn save(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_vec(self)
            .map_err(|e| Error::invariant("engine.macos_sdk_cache", e.to_string()))?;
        write_atomic(path, &json).map_err(|e| Error::from_io("engine.macos_sdk_cache", e))
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn stat_stamp(path: &Path) -> Option<StatStamp> {
    let meta = fs::metadata(path).ok()?;
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0);
    #[cfg(unix)]
    let ino = {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    };
    #[cfg(not(unix))]
    let ino = 0;
    Some(StatStamp {
        size: meta.len(),
        mtime_ns,
        ino,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parse_cacheable_accepts_simple_and_rejects_unsupported() {
        let ok = parse_cacheable_compile(&os(&[
            "-O2",
            "-I",
            "include",
            "-DFOO=1",
            "-c",
            "src/foo.c",
            "-o",
            "out/foo.o",
        ]))
        .expect("simple compile");
        assert_eq!(ok.output_obj, PathBuf::from("out/foo.o"));
        assert!(!ok.needs_cwd_in_key);
        assert_eq!(
            ok.preproc_args,
            os(&["-O2", "-I", "include", "-DFOO=1", "-E", "src/foo.c"])
        );

        let with_g =
            parse_cacheable_compile(&os(&["-g", "-c", "a.c", "-o", "a.o"])).expect("debug compile");
        assert!(with_g.needs_cwd_in_key);

        let with_g_prefix = parse_cacheable_compile(&os(&[
            "-g",
            "-ffile-prefix-map=/a=/b",
            "-c",
            "a.c",
            "-o",
            "a.o",
        ]))
        .expect("prefix map compile");
        assert!(!with_g_prefix.needs_cwd_in_key);

        for bad in [
            &["-E", "a.c"][..],
            &["-S", "a.c", "-o", "a.s"][..],
            &["-c", "-MD", "a.c", "-o", "a.o"][..],
            &["-c", "-MF", "a.d", "a.c", "-o", "a.o"][..],
            &["-c", "-save-temps", "a.c", "-o", "a.o"][..],
            &["-c", "@args.txt", "a.c", "-o", "a.o"][..],
            &["-c", "-", "-o", "a.o"][..],
            &["-c", "a.c", "-o", "-"][..],
            &["-c", "-x", "c-header", "a.h", "-o", "a.pch"][..],
            &["-c", "a.c", "b.c", "-o", "a.o"][..],
        ] {
            assert!(parse_cacheable_compile(&os(bad)).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn macos_probe_dsymutil_skip_only_strips_probe_links() {
        let probe = os(&["-g", "-O0", "-o", "conftest", "conftest.c"]);
        assert_eq!(
            maybe_strip_probe_debug_flags(&probe),
            os(&["-O0", "-o", "conftest", "conftest.c"])
        );

        let compile = os(&["-g", "-c", "foo.c", "-o", "foo.o"]);
        assert_eq!(maybe_strip_probe_debug_flags(&compile), compile);

        let normal_link = os(&["-g", "-o", "my_tool", "main.o"]);
        assert_eq!(maybe_strip_probe_debug_flags(&normal_link), normal_link);
    }

    #[test]
    fn xqcc_roundtrip_and_corruption_detection() {
        let encoded = encode_xqcc(b"warn: unused\n", b"\x7fELFobj").expect("encode");
        let (stderr, obj) = decode_xqcc(&encoded).expect("decode");
        assert_eq!(stderr, b"warn: unused\n");
        assert_eq!(obj, b"\x7fELFobj");

        let mut corrupt = encoded.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xff;
        assert!(decode_xqcc(&corrupt).is_none());
    }

    #[test]
    fn macos_sdk_cache_roundtrip_and_invalidation() {
        let tmp = tempfile_dir("macos-sdk-cache");
        let sdk_dir = tmp.join("MacOSX.sdk");
        fs::create_dir_all(&sdk_dir).unwrap();
        let settings = sdk_dir.join("SDKSettings.json");
        fs::write(&settings, b"{}").unwrap();
        let clang = tmp.join("clang");
        fs::write(&clang, b"clang").unwrap();

        let stamp = stat_stamp(&settings);
        let cache = MacosSdkCache {
            v: 1,
            developer_dir: "/Dev".into(),
            sdkroot: String::new(),
            toolchains: String::new(),
            sdk_path: sdk_dir.to_string_lossy().into_owned(),
            sdk_version: "15.0".into(),
            real_clang: clang.to_string_lossy().into_owned(),
            real_clangxx: clang.to_string_lossy().into_owned(),
            xcrun_stat: None,
            xcode_select_target: Some("/Dev".into()),
            sdk_settings_stat: stamp,
        };
        let path = MacosSdkCache::cache_path(&tmp, "/Dev", "", "");
        cache.save(&path).unwrap();

        let hit = MacosSdkCache::load_if_fresh(&path, "/Dev", "", "", None, Some("/Dev"))
            .expect("cache hit");
        assert_eq!(hit.sdk_version, "15.0");

        assert!(
            MacosSdkCache::load_if_fresh(&path, "/OtherDev", "", "", None, Some("/Dev")).is_none()
        );
        assert!(
            MacosSdkCache::load_if_fresh(&path, "/Dev", "", "", None, Some("/Changed")).is_none()
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn end_to_end_cc_cache_hit_miss_corruption_and_header_invalidation() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile_dir("cc-e2e");
        let cache_dir = tmp.join("cache");
        let count_file = tmp.join("count.txt");
        let header = tmp.join("inc.h");
        let src = tmp.join("unit.c");
        let obj = tmp.join("unit.o");
        fs::write(&header, b"#define VAL 1\n").unwrap();
        fs::write(&src, b"#include \"inc.h\"\nint v = VAL;\n").unwrap();

        let fake_cc = tmp.join("fake-cc.sh");
        let script = format!(
            "#!/bin/sh\nset -e\n\
            mode=compile\n\
            out=''\n\
            src=''\n\
            inc=''\n\
            for a in \"$@\"; do\n\
              case \"$a\" in\n\
                -E) mode=preproc ;;\n\
                -o) prev=o ;;\n\
                -I) prev=I ;;\n\
                *) if [ \"$prev\" = o ]; then out=\"$a\"; prev=''; \
                   elif [ \"$prev\" = I ]; then inc=\"$a\"; prev=''; \
                   elif [ \"${{a%.c}}\" != \"$a\" ]; then src=\"$a\"; fi ;;\n\
              esac\n\
            done\n\
            if [ \"$mode\" = preproc ]; then\n\
              cat \"$inc/inc.h\" \"$src\"\n\
              exit 0\n\
            fi\n\
            echo x >> \"{}\"\n\
            echo 'fake-warn: ok' >&2\n\
            printf 'OBJ:' > \"$out\"\n\
            cat \"$inc/inc.h\" >> \"$out\"\n",
            count_file.display()
        );
        fs::write(&fake_cc, script).unwrap();
        fs::set_permissions(&fake_cc, fs::Permissions::from_mode(0o755)).unwrap();

        let compile_args = os(&[
            "-I",
            &tmp.to_string_lossy(),
            "-c",
            &src.to_string_lossy(),
            "-o",
            &obj.to_string_lossy(),
        ]);
        let digest = hash_file_hex(&fake_cc).unwrap();
        let parsed = parse_cacheable_compile(&compile_args).unwrap();

        // 1st compile: miss -> invokes fake_cc once.
        assert_eq!(
            try_cached_compile(&fake_cc, &digest, &cache_dir, &parsed),
            Some(0)
        );
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 1);
        assert!(fs::read_to_string(&obj).unwrap().contains("VAL 1"));

        // 2nd compile: hit -> does NOT invoke fake_cc.
        fs::remove_file(&obj).unwrap();
        assert_eq!(
            try_cached_compile(&fake_cc, &digest, &cache_dir, &parsed),
            Some(0)
        );
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 1);
        assert!(fs::read_to_string(&obj).unwrap().contains("VAL 1"));

        // Corrupt cache entry -> recovers cleanly by recompiling.
        let xqcc = fs::read_dir(&cache_dir)
            .unwrap()
            .flatten()
            .find(|e| e.path().extension().and_then(|s| s.to_str()) == Some("xqcc"))
            .unwrap()
            .path();
        fs::write(&xqcc, b"corrupt").unwrap();
        assert_eq!(
            try_cached_compile(&fake_cc, &digest, &cache_dir, &parsed),
            Some(0)
        );
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 2);

        // Header edit -> preprocessed output changes -> cache miss.
        fs::write(&header, b"#define VAL 2\n").unwrap();
        assert_eq!(
            try_cached_compile(&fake_cc, &digest, &cache_dir, &parsed),
            Some(0)
        );
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 3);
        assert!(fs::read_to_string(&obj).unwrap().contains("VAL 2"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn bare_relative_output_parent_resolves_to_dot() {
        let parsed = parse_cacheable_compile(&os(&["-c", "foo.c", "-o", "foo.o"])).unwrap();
        assert_eq!(parsed.output_obj, PathBuf::from("foo.o"));
        let parent = parsed
            .output_obj
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        assert_eq!(parent, Path::new("."));
        assert!(
            parse_cacheable_compile(&os(&["-xc-header", "-c", "foo.h", "-o", "foo.pch"])).is_none()
        );
    }

    fn tempfile_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "xqua-cc-test-{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}
