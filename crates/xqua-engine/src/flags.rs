//! Rustflags, linker, and Dev cross-toolchain environment resolution.
//!
//! Implements Cargo 1.100.1 precedence for rustflags (5 tiers) and linkers
//! (3 tiers), fail-closed flag validation, and bounded Dev-only sandbox RO
//! root discovery.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path, PathBuf},
};

use serde::Serialize;
use xqua_bridge::{ConfigFile, Purpose};
use xqua_cas::hash::{hash, hex_encode};
use xqua_eco_rust::cfg::{Cfg, Platform};
use xqua_os::{Error, Result};

use crate::{keys, statcache::StatCache};

/// Maximum number of user rustflags or extra `xqua rustc --` tokens accepted.
pub(crate) const MAX_RUSTFLAGS_TOKENS: usize = 256;

/// Maximum combined byte length of user rustflags or extra `xqua rustc --` tokens.
pub(crate) const MAX_RUSTFLAGS_BYTES: usize = 32 * 1024;

/// Maximum number of canonical external RO roots granted per unit in Dev mode.
const MAX_EXTERNAL_RO_ROOTS: usize = 64;

/// A resolved custom linker from Cargo config or `CARGO_TARGET_<T>_LINKER`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResolvedLinker {
    /// Value emitted to `-C linker=<arg>` (resolved against config base or cwd
    /// if relative with a path separator; bare executable name kept verbatim).
    pub(crate) arg: String,
    /// Anchor directory for resolving relative paths with separators.
    pub(crate) base: PathBuf,
}

/// Resolved rustflags, linkers, checkout-scope flags, and Dev cross-toolchain
/// build-script env for one engine plan.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ResolvedFlags {
    pub(crate) host_rustflags: Vec<String>,
    pub(crate) target_rustflags: Vec<String>,
    pub(crate) host_linker: Option<ResolvedLinker>,
    pub(crate) target_linker: Option<ResolvedLinker>,
    /// True if host rustflags include `--remap-path-prefix`, `-L`, `-l`,
    /// `-C linker=`, or `-C link-arg=@`.
    pub(crate) host_forces_checkout: bool,
    /// True if target rustflags include `--remap-path-prefix`, `-L`, `-l`,
    /// `-C linker=`, or `-C link-arg=@`.
    pub(crate) target_forces_checkout: bool,
    /// Dev-only forwarded C/cross-toolchain env vars for `Target::Run` (empty in Gate).
    pub(crate) cross_script_env: BTreeMap<String, String>,
}

/// Audit summary produced by [`validate_rustflags`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FlagsAudit {
    pub(crate) linker_override: Option<String>,
    pub(crate) forces_checkout: bool,
    pub(crate) extra_ro_hints: Vec<PathBuf>,
    pub(crate) response_files: Vec<PathBuf>,
}

/// Extracted user `-L` search directories and `@file` linker response files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UserLinkerInputs {
    pub(crate) lib_dirs: Vec<PathBuf>,
    pub(crate) response_files: Vec<PathBuf>,
}

/// Uppercase triple suffix for `CARGO_TARGET_<T>_*` env vars (`-` and `.` -> `_`).
pub(crate) fn env_triple_upper(triple: &str) -> String {
    triple.to_ascii_uppercase().replace(['-', '.'], "_")
}

fn refuse_rustflags(why: impl std::fmt::Display) -> Error {
    Error::operational(
        "conformance.rustflags_refused",
        format!("{why}; use --via cargo"),
    )
}

fn refuse_linker(why: impl std::fmt::Display) -> Error {
    Error::operational(
        "conformance.linker_refused",
        format!("{why}; use --via cargo"),
    )
}

fn is_flag_or_eq(tok: &str, flag: &str) -> bool {
    tok == flag
        || tok
            .strip_prefix(flag)
            .is_some_and(|rest| rest.starts_with('='))
}

fn is_apple_dyld_token(token: &str) -> bool {
    token.starts_with("@rpath")
        || token.starts_with("@loader_path")
        || token.starts_with("@executable_path")
}

/// Extract a response file path from a single linker arg (`@file` or `-Wl,@file`).
/// Returns `Some("")` if `@` appears with an empty path, and ignores Apple dyld
/// `@rpath` / `@loader_path` / `@executable_path` tokens.
fn extract_rsp_from_link_arg(arg: &str) -> Option<&str> {
    if let Some(rest) = arg.strip_prefix('@') {
        if !is_apple_dyld_token(arg) {
            return Some(rest);
        }
        return None;
    }
    if let Some(wl) = arg.strip_prefix("-Wl,") {
        for part in wl.split(',') {
            if let Some(rest) = part.strip_prefix('@')
                && !is_apple_dyld_token(part)
            {
                return Some(rest);
            }
        }
    }
    None
}

fn parse_search_dir(spec: &str) -> PathBuf {
    if let Some((kind, path)) = spec.split_once('=')
        && matches!(
            kind,
            "dependency" | "crate" | "native" | "framework" | "all"
        )
    {
        return PathBuf::from(path);
    }
    PathBuf::from(spec)
}

fn is_forbidden_codegen_key(normalized_key: &str) -> bool {
    matches!(
        normalized_key,
        "metadata"
            | "extra-filename"
            | "incremental"
            | "lto"
            | "embed-bitcode"
            | "linker-plugin-lto"
            | "save-temps"
            | "profile-use"
            | "profile-generate"
    )
}

fn audit_codegen_option(
    opt: &str,
    purpose: Purpose,
    origin: &str,
    audit: &mut FlagsAudit,
) -> Result<()> {
    let (raw_key, val_opt) = match opt.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (opt, None),
    };
    let key = raw_key.replace('_', "-");
    if is_forbidden_codegen_key(&key) {
        return Err(refuse_rustflags(format!(
            "{origin}: `-C {opt}` is owned by xqua and cannot be overridden"
        )));
    }
    if key == "linker" {
        let Some(val) = val_opt else {
            return Err(refuse_linker(format!(
                "{origin}: `-C {opt}` is missing a linker value"
            )));
        };
        if val.trim().is_empty() || val.contains('\0') {
            return Err(refuse_linker(format!(
                "{origin}: `-C {opt}` has an empty or invalid linker value"
            )));
        }
        if purpose == Purpose::Gate {
            return Err(refuse_linker(format!(
                "{origin}: custom `-C linker=...` is forbidden in Gate mode"
            )));
        }
        audit.linker_override = Some(val.to_string());
        audit.forces_checkout = true;
    } else if key == "link-arg" {
        if let Some(val) = val_opt
            && let Some(rsp) = extract_rsp_from_link_arg(val)
        {
            if purpose == Purpose::Gate {
                return Err(refuse_rustflags(format!(
                    "{origin}: response-file linker arg `{val}` is forbidden in Gate mode"
                )));
            }
            audit.forces_checkout = true;
            if !rsp.is_empty() {
                audit.response_files.push(PathBuf::from(rsp));
            }
        }
    } else if key == "link-args"
        && let Some(val) = val_opt
    {
        for piece in val.split_ascii_whitespace() {
            if let Some(rsp) = extract_rsp_from_link_arg(piece) {
                if purpose == Purpose::Gate {
                    return Err(refuse_rustflags(format!(
                        "{origin}: response-file linker arg `{piece}` is forbidden in Gate mode"
                    )));
                }
                audit.forces_checkout = true;
                if !rsp.is_empty() {
                    audit.response_files.push(PathBuf::from(rsp));
                }
            }
        }
    }
    Ok(())
}

/// Validate rustflags or `xqua rustc -- <extra>` tokens fail-closed.
pub(crate) fn validate_rustflags(
    tokens: &[String],
    purpose: Purpose,
    origin: &str,
) -> Result<FlagsAudit> {
    if tokens.len() > MAX_RUSTFLAGS_TOKENS {
        return Err(refuse_rustflags(format!(
            "{origin}: {} tokens exceeds limit of {MAX_RUSTFLAGS_TOKENS}",
            tokens.len()
        )));
    }
    let total_bytes: usize = tokens.iter().map(String::len).sum();
    if total_bytes > MAX_RUSTFLAGS_BYTES {
        return Err(refuse_rustflags(format!(
            "{origin}: {total_bytes} bytes exceeds limit of {MAX_RUSTFLAGS_BYTES}"
        )));
    }
    for tok in tokens {
        if tok.contains('\0') {
            return Err(refuse_rustflags(format!("{origin}: NUL byte in rustflag")));
        }
    }

    let mut audit = FlagsAudit::default();
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if tok.starts_with('@') {
            return Err(refuse_rustflags(format!(
                "{origin}: response file `{tok}` is not allowed"
            )));
        }
        if !tok.starts_with('-') {
            return Err(refuse_rustflags(format!(
                "{origin}: unexpected positional argument `{tok}`"
            )));
        }
        if tok == "-Z" || tok.starts_with("-Z") {
            return Err(refuse_rustflags(format!(
                "{origin}: unstable `-Z` flag `{tok}` is not supported"
            )));
        }
        if is_flag_or_eq(tok, "--out-dir")
            || tok == "-o"
            || (tok.starts_with("-o") && !tok.starts_with("--"))
            || is_flag_or_eq(tok, "--emit")
            || is_flag_or_eq(tok, "--crate-name")
            || is_flag_or_eq(tok, "--crate-type")
            || is_flag_or_eq(tok, "--target")
            || is_flag_or_eq(tok, "--error-format")
            || is_flag_or_eq(tok, "--json")
            || is_flag_or_eq(tok, "--sysroot")
            || is_flag_or_eq(tok, "--extern")
            || is_flag_or_eq(tok, "--print")
            || is_flag_or_eq(tok, "--explain")
            || matches!(
                tok,
                "-v" | "-V" | "--version" | "--verbose" | "-h" | "--help"
            )
        {
            return Err(refuse_rustflags(format!(
                "{origin}: flag `{tok}` is owned by xqua or unsafe"
            )));
        }

        if tok == "-C" || tok == "--codegen" {
            let Some(opt) = tokens.get(i + 1).map(String::as_str) else {
                return Err(refuse_rustflags(format!(
                    "{origin}: `{tok}` is missing its codegen option"
                )));
            };
            audit_codegen_option(opt, purpose, origin, &mut audit)?;
            i += 2;
            continue;
        }
        if let Some(opt) = tok
            .strip_prefix("--codegen=")
            .or_else(|| tok.strip_prefix("-C"))
        {
            if opt.is_empty() {
                return Err(refuse_rustflags(format!(
                    "{origin}: empty codegen option `{tok}`"
                )));
            }
            audit_codegen_option(opt, purpose, origin, &mut audit)?;
            i += 1;
            continue;
        }

        if tok == "--remap-path-prefix" {
            if tokens.get(i + 1).is_none() {
                return Err(refuse_rustflags(format!(
                    "{origin}: `--remap-path-prefix` is missing a value"
                )));
            }
            if purpose == Purpose::Gate {
                return Err(refuse_rustflags(format!(
                    "{origin}: `--remap-path-prefix` is forbidden in Gate mode"
                )));
            }
            audit.forces_checkout = true;
            i += 2;
            continue;
        }
        if tok.starts_with("--remap-path-prefix=") {
            if purpose == Purpose::Gate {
                return Err(refuse_rustflags(format!(
                    "{origin}: `--remap-path-prefix` is forbidden in Gate mode"
                )));
            }
            audit.forces_checkout = true;
            i += 1;
            continue;
        }

        if tok == "-L" {
            let Some(val) = tokens.get(i + 1).map(String::as_str) else {
                return Err(refuse_rustflags(format!(
                    "{origin}: `-L` is missing a search path"
                )));
            };
            if purpose == Purpose::Gate {
                return Err(refuse_rustflags(format!(
                    "{origin}: external `-L` flag is forbidden in Gate mode"
                )));
            }
            audit.forces_checkout = true;
            audit.extra_ro_hints.push(parse_search_dir(val));
            i += 2;
            continue;
        }
        if let Some(val) = tok.strip_prefix("-L") {
            if purpose == Purpose::Gate {
                return Err(refuse_rustflags(format!(
                    "{origin}: external `-L` flag is forbidden in Gate mode"
                )));
            }
            audit.forces_checkout = true;
            audit.extra_ro_hints.push(parse_search_dir(val));
            i += 1;
            continue;
        }

        if tok == "-l" {
            if tokens.get(i + 1).is_none() {
                return Err(refuse_rustflags(format!(
                    "{origin}: `-l` is missing a library name"
                )));
            }
            audit.forces_checkout = true;
            i += 2;
            continue;
        }
        if tok.starts_with("-l") {
            audit.forces_checkout = true;
            i += 1;
            continue;
        }

        if matches!(
            tok,
            "--cfg"
                | "--check-cfg"
                | "--edition"
                | "--color"
                | "--diagnostic-width"
                | "--cap-lints"
                | "-A"
                | "-W"
                | "-D"
                | "-F"
                | "--allow"
                | "--warn"
                | "--deny"
                | "--forbid"
                | "--force-warn"
        ) {
            if tokens.get(i + 1).is_none() {
                return Err(refuse_rustflags(format!(
                    "{origin}: `{tok}` is missing a value"
                )));
            }
            i += 2;
            continue;
        }

        i += 1;
    }

    Ok(audit)
}

/// Resolve rustflags for a single `(triple, cfgs)` using Cargo 1.100.1 5-tier precedence.
fn resolve_rustflags_for_triple(
    purpose: Purpose,
    sorted_configs: &[&ConfigFile],
    caller_env: &BTreeMap<String, String>,
    triple: &str,
    cfgs: &[Cfg],
) -> Vec<String> {
    if purpose == Purpose::Dev {
        if let Some(raw) = xqua_os::env_get(caller_env, "CARGO_ENCODED_RUSTFLAGS") {
            if raw.is_empty() {
                return Vec::new();
            }
            return raw.split('\x1f').map(str::to_string).collect();
        }
        if let Some(raw) = xqua_os::env_get(caller_env, "RUSTFLAGS") {
            return raw.split_ascii_whitespace().map(str::to_string).collect();
        }
    }

    // Tier 3: concatenate matching [target.<triple>].rustflags and
    // [target.'cfg(...)'].rustflags lowest-to-highest, then append
    // CARGO_TARGET_<UPPER>_RUSTFLAGS last.
    let mut tier3 = Vec::new();
    for cfg_file in sorted_configs.iter().rev() {
        for entry in &cfg_file.target_rustflags {
            let matches = if entry.target.starts_with("cfg(") {
                Platform::parse(&entry.target).is_ok_and(|p| p.matches(triple, cfgs))
            } else {
                entry.target == triple
            };
            if matches {
                tier3.extend(entry.flags.iter().cloned());
            }
        }
    }
    if purpose == Purpose::Dev {
        let env_key = format!("CARGO_TARGET_{}_RUSTFLAGS", env_triple_upper(triple));
        if let Some(raw) = xqua_os::env_get(caller_env, &env_key) {
            tier3.extend(raw.split_ascii_whitespace().map(str::to_string));
        }
    }
    if !tier3.is_empty() {
        return tier3;
    }

    // Merged Tier 4/5: [build].rustflags lowest-to-highest + CARGO_BUILD_RUSTFLAGS.
    let mut build_flags = Vec::new();
    for cfg_file in sorted_configs.iter().rev() {
        if let Some(flags) = &cfg_file.build_rustflags {
            build_flags.extend(flags.iter().cloned());
        }
    }
    if purpose == Purpose::Dev
        && let Some(raw) = xqua_os::env_get(caller_env, "CARGO_BUILD_RUSTFLAGS")
    {
        build_flags.extend(raw.split_ascii_whitespace().map(str::to_string));
    }
    build_flags
}

fn resolve_linker_path(raw: &str, base: &Path) -> ResolvedLinker {
    let p = Path::new(raw);
    let arg = if (raw.contains('/') || raw.contains('\\')) && p.is_relative() {
        base.join(p).to_string_lossy().into_owned()
    } else {
        raw.to_string()
    };
    ResolvedLinker {
        arg,
        base: base.to_path_buf(),
    }
}

/// Resolve linker for a single `(triple, cfgs)` using Cargo 1.100.1 3-tier precedence.
fn resolve_linker_for_triple(
    purpose: Purpose,
    sorted_configs: &[&ConfigFile],
    caller_env: &BTreeMap<String, String>,
    effective_cwd: &Path,
    triple: &str,
    cfgs: &[Cfg],
) -> Result<Option<ResolvedLinker>> {
    if purpose == Purpose::Dev {
        let env_key = format!("CARGO_TARGET_{}_LINKER", env_triple_upper(triple));
        if let Some(raw) = xqua_os::env_get(caller_env, &env_key) {
            if raw.trim().is_empty() || raw.contains('\0') {
                return Err(refuse_linker(format!(
                    "{env_key} is empty or contains invalid characters"
                )));
            }
            return Ok(Some(resolve_linker_path(raw, effective_cwd)));
        }
    }

    // Tier 2: highest-precedence exact [target.<triple>].linker.
    for cfg_file in sorted_configs {
        for entry in &cfg_file.target_linkers {
            if !entry.target.starts_with("cfg(") && entry.target == triple {
                if purpose == Purpose::Gate {
                    return Err(refuse_linker(format!(
                        "{}: `[target.{triple}].linker` is forbidden in Gate mode",
                        cfg_file.path.display()
                    )));
                }
                return Ok(Some(resolve_linker_path(&entry.linker, &entry.base)));
            }
        }
    }

    // Tier 3: unique matching [target.'cfg(...)'].linker across ALL configs.
    let mut matched_cfgs: BTreeMap<&str, (&ConfigFile, &str, &Path)> = BTreeMap::new();
    for cfg_file in sorted_configs {
        for entry in &cfg_file.target_linkers {
            if entry.target.starts_with("cfg(")
                && Platform::parse(&entry.target).is_ok_and(|p| p.matches(triple, cfgs))
            {
                matched_cfgs.entry(entry.target.as_str()).or_insert((
                    *cfg_file,
                    entry.linker.as_str(),
                    entry.base.as_path(),
                ));
            }
        }
    }
    if matched_cfgs.len() > 1 {
        let keys: Vec<&str> = matched_cfgs.keys().copied().collect();
        return Err(refuse_linker(format!(
            "multiple `[target.'cfg(...)'].linker` entries match `{triple}`: {}",
            keys.join(", ")
        )));
    }
    if let Some((cfg_file, linker, base)) = matched_cfgs.into_values().next() {
        if purpose == Purpose::Gate {
            return Err(refuse_linker(format!(
                "{}: custom target linker is forbidden in Gate mode",
                cfg_file.path.display()
            )));
        }
        return Ok(Some(resolve_linker_path(linker, base)));
    }

    Ok(None)
}

/// Resolve host and target rustflags, linkers, and Dev cross-toolchain script env.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_flags(
    purpose: Purpose,
    configs: &[ConfigFile],
    caller_env: &BTreeMap<String, String>,
    effective_cwd: &Path,
    host_triple: &str,
    host_cfgs: &[Cfg],
    target_triple: &str,
    target_cfgs: &[Cfg],
    explicit_target: bool,
) -> Result<ResolvedFlags> {
    let mut sorted: Vec<&ConfigFile> = configs.iter().collect();
    sorted.sort_by_key(|c| (c.from_cargo_home, c.scan_order));

    let target_rustflags =
        resolve_rustflags_for_triple(purpose, &sorted, caller_env, target_triple, target_cfgs);
    let target_audit = validate_rustflags(&target_rustflags, purpose, "target rustflags")?;

    let (host_rustflags, host_audit) = if explicit_target {
        (Vec::new(), FlagsAudit::default())
    } else {
        (target_rustflags.clone(), target_audit.clone())
    };

    let host_linker = resolve_linker_for_triple(
        purpose,
        &sorted,
        caller_env,
        effective_cwd,
        host_triple,
        host_cfgs,
    )?;
    let target_linker = if target_triple == host_triple && target_cfgs == host_cfgs {
        host_linker.clone()
    } else {
        resolve_linker_for_triple(
            purpose,
            &sorted,
            caller_env,
            effective_cwd,
            target_triple,
            target_cfgs,
        )?
    };

    let cross_script_env =
        collect_cross_script_env(purpose, caller_env, host_triple, target_triple);

    Ok(ResolvedFlags {
        host_rustflags,
        target_rustflags,
        host_linker,
        target_linker,
        host_forces_checkout: host_audit.forces_checkout,
        target_forces_checkout: target_audit.forces_checkout,
        cross_script_env,
    })
}

/// Extract last `-C linker=<p>` / `-Clinker=<p>` / `--codegen linker=<p>` /
/// `--codegen=linker=<p>` from `extra_args` followed by `flags` (matching
/// argv order where `flags` appear after `extra_args`), falling back to `configured`.
pub(crate) fn effective_linker_arg<'a>(
    configured: Option<&'a ResolvedLinker>,
    flags: &'a [String],
    extra_args: &'a [String],
) -> Option<&'a str> {
    let mut override_linker: Option<&'a str> = None;
    let combined: Vec<&'a String> = extra_args.iter().chain(flags.iter()).collect();
    let mut i = 0;
    while i < combined.len() {
        let tok = combined[i].as_str();
        let opt = if tok == "-C" || tok == "--codegen" {
            i += 1;
            combined.get(i).map(|s| s.as_str())
        } else {
            tok.strip_prefix("--codegen=")
                .or_else(|| tok.strip_prefix("-C"))
        };
        if let Some(opt) = opt
            && let Some((raw_key, val)) = opt.split_once('=')
            && raw_key.replace('_', "-") == "linker"
            && !val.trim().is_empty()
        {
            override_linker = Some(val);
        }
        i += 1;
    }
    override_linker.or_else(|| configured.map(|l| l.arg.as_str()))
}

/// Extract user `-L` search directories and `-C link-arg=@...` /
/// `-C link-args=@...` response files, resolved against `cwd`.
pub(crate) fn extract_user_linker_inputs(
    flags: &[String],
    extra_args: &[String],
    cwd: &Path,
) -> UserLinkerInputs {
    let mut out = UserLinkerInputs::default();
    let mut seen_dirs = BTreeSet::new();
    let mut seen_rsps = BTreeSet::new();
    let anchor = |p: PathBuf| -> PathBuf { if p.is_relative() { cwd.join(p) } else { p } };

    let combined: Vec<&String> = extra_args.iter().chain(flags.iter()).collect();
    let mut i = 0;
    while i < combined.len() {
        let tok = combined[i].as_str();
        if tok == "-L" {
            if let Some(val) = combined.get(i + 1) {
                let dir = anchor(parse_search_dir(val));
                if seen_dirs.insert(dir.clone()) {
                    out.lib_dirs.push(dir);
                }
            }
            i += 2;
            continue;
        }
        if let Some(val) = tok.strip_prefix("-L") {
            let dir = anchor(parse_search_dir(val));
            if seen_dirs.insert(dir.clone()) {
                out.lib_dirs.push(dir);
            }
            i += 1;
            continue;
        }

        let opt = if tok == "-C" || tok == "--codegen" {
            i += 1;
            combined.get(i).map(|s| s.as_str())
        } else {
            tok.strip_prefix("--codegen=")
                .or_else(|| tok.strip_prefix("-C"))
        };
        if let Some(opt) = opt
            && let Some((raw_key, val)) = opt.split_once('=')
        {
            let key = raw_key.replace('_', "-");
            if key == "link-arg" {
                if let Some(rsp) = extract_rsp_from_link_arg(val)
                    && !rsp.is_empty()
                {
                    let p = anchor(PathBuf::from(rsp));
                    if seen_rsps.insert(p.clone()) {
                        out.response_files.push(p);
                    }
                }
            } else if key == "link-args" {
                for piece in val.split_ascii_whitespace() {
                    if let Some(rsp) = extract_rsp_from_link_arg(piece)
                        && !rsp.is_empty()
                    {
                        let p = anchor(PathBuf::from(rsp));
                        if seen_rsps.insert(p.clone()) {
                            out.response_files.push(p);
                        }
                    }
                }
            }
        }
        i += 1;
    }
    out
}

/// Whether a `-l` among rustc arguments names a library with a folder, such as
/// `-l dylib:+verbatim=sub/libx.so`.
pub(crate) fn names_nested_lib(args: &[String]) -> bool {
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let lib = match arg.strip_prefix("-l") {
            Some("") => args.next().map(String::as_str),
            lib => lib,
        };
        if lib.is_some_and(|lib| lib.contains(['/', '\\'])) {
            return true;
        }
    }
    false
}

/// The files and programs that extra rustc arguments name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NamedInputs {
    /// Paths as written. A relative one starts at the compiler's directory.
    pub(crate) paths: Vec<String>,
    /// Directories, written in the same way, that hold only data for a link.
    pub(crate) dirs: Vec<String>,
    /// Programs that are looked up by name.
    pub(crate) programs: Vec<String>,
    /// An argument whose meaning is not known here.
    pub(crate) unclear: bool,
}

/// Codegen options whose value names no file, and `linker`, which the caller
/// looks at itself.
const PLAIN_CODEGEN: [&str; 40] = [
    "ar",
    "code-model",
    "codegen-units",
    "collapse-macro-debuginfo",
    "control-flow-guard",
    "debug-assertions",
    "debuginfo",
    "default-linker-libraries",
    "dwarf-version",
    "force-frame-pointers",
    "force-unwind-tables",
    "inline-threshold",
    "instrument-coverage",
    "jump-tables",
    "link-dead-code",
    "link-self-contained",
    "linker",
    "linker-features",
    "linker-flavor",
    "no-prepopulate-passes",
    "no-redzone",
    "no-stack-check",
    "no-vectorize-loops",
    "no-vectorize-slp",
    "opt-level",
    "overflow-checks",
    "panic",
    "passes",
    "prefer-dynamic",
    "relocation-model",
    "relro-level",
    "remark",
    "rpath",
    "soft-float",
    "split-debuginfo",
    "strip",
    "symbol-mangling-version",
    "target-cpu",
    "target-feature",
    "unsafe-allow-abi-mismatch",
];

/// rustc flags whose value, the next argument or the rest, names no file that
/// rustc reads.
const PLAIN_FLAGS: [&str; 18] = [
    "--allow",
    "--cap-lints",
    "--cfg",
    "--check-cfg",
    "--color",
    "--deny",
    "--diagnostic-width",
    "--edition",
    "--forbid",
    "--force-warn",
    "--remap-path-prefix",
    "--warn",
    "-A",
    "-D",
    "-F",
    "-L",
    "-W",
    "-l",
];

/// Linker options whose value, the next word, is no file.
const PLAIN_LINK_VALUES: [&str; 14] = [
    "-arch",
    "-compatibility_version",
    "-current_version",
    "-e",
    "-framework",
    "-h",
    "-install_name",
    "-m",
    "-soname",
    "-target",
    "-u",
    "-undefined",
    "-weak_framework",
    "-z",
];

/// Linker options without a value.
const PLAIN_LINK_WORDS: [&str; 55] = [
    "--allow-multiple-definition",
    "--allow-undefined",
    "--as-needed",
    "--build-id",
    "--eh-frame-hdr",
    "--emit-relocs",
    "--end-group",
    "--export-dynamic",
    "--export-table",
    "--gc-sections",
    "--import-memory",
    "--no-allow-shlib-undefined",
    "--no-as-needed",
    "--no-eh-frame-hdr",
    "--no-entry",
    "--no-export-dynamic",
    "--no-gc-sections",
    "--no-pie",
    "--no-rosegment",
    "--no-undefined",
    "--no-whole-archive",
    "--relax",
    "--shared-memory",
    "--stack-first",
    "--start-group",
    "--strip-all",
    "--strip-debug",
    "--threads",
    "--undefined-version",
    "--whole-archive",
    "-Bdynamic",
    "-Bstatic",
    "-Bsymbolic",
    "-Bsymbolic-functions",
    "-ObjC",
    "-dead_strip",
    "-export_dynamic",
    "-g",
    "-headerpad_max_install_names",
    "-ld_classic",
    "-no-pie",
    "-nodefaultlibs",
    "-nolibc",
    "-nostartfiles",
    "-nostdlib",
    "-pie",
    "-pthread",
    "-rdynamic",
    "-s",
    "-search_paths_first",
    "-shared",
    "-static",
    "-static-libgcc",
    "-static-libstdc++",
    "-static-pie",
];

/// Starts of linker options that hold their value and name no file.
const PLAIN_LINK_PREFIXES: [&str; 22] = [
    "--build-id=",
    "--compress-debug-sections=",
    "--defsym=",
    "--export-if-defined=",
    "--export=",
    "--hash-style=",
    "--icf=",
    "--initial-memory=",
    "--max-memory=",
    "--pack-dyn-relocs=",
    "--target=",
    "--thread-count=",
    "--threads=",
    "--undefined=",
    "--warn-",
    "-O",
    "-flto",
    "-fsanitize=",
    "-l",
    "-m",
    "-soname=",
    "-z",
];

/// Linker options that name a file or directory: the rest of the word, or the
/// next one.
const PATH_LINK_FLAGS: [&str; 11] = [
    "--dynamic-linker",
    "--dynamic-list",
    "--sysroot",
    "--version-script",
    "-B",
    "-T",
    "-dynamic-linker",
    "-fplugin",
    "-isysroot",
    "-plugin",
    "-specs",
];

/// Linker options that name directories in which only libraries are looked for.
const DIR_LINK_FLAGS: [&str; 6] = [
    "--rpath",
    "--rpath-link",
    "-F",
    "-L",
    "-rpath",
    "-rpath-link",
];

/// Options of the MSVC linker, without the `/`, that name no file.
const PLAIN_MSVC_LINK: [&str; 20] = [
    "BREPRO",
    "CETCOMPAT",
    "DEBUG",
    "DYNAMICBASE",
    "ENTRY",
    "EXPORT",
    "FORCE",
    "GUARD",
    "HIGHENTROPYVA",
    "IGNORE",
    "INCLUDE",
    "INCREMENTAL",
    "LARGEADDRESSAWARE",
    "LTCG",
    "MACHINE",
    "NODEFAULTLIB",
    "NOLOGO",
    "NXCOMPAT",
    "OPT",
    "STACK",
];

/// Unstable options that name no file. `validate_rustflags` refuses all of
/// them today; the list keeps them from costing reuse if it ever accepts some.
const PLAIN_UNSTABLE: [&str; 20] = [
    "branch-protection",
    "cf-protection",
    "dylib-lto",
    "embed-metadata",
    "fmt-debug",
    "function-sections",
    "hint-mostly-unused",
    "inline-mir",
    "location-detail",
    "macro-backtrace",
    "mir-opt-level",
    "next-solver",
    "plt",
    "polonius",
    "sanitizer",
    "share-generics",
    "stack-protector",
    "threads",
    "tune-cpu",
    "unstable-options",
];

/// What `args`, rustflags or further rustc arguments, name for a unit that
/// links or, without `links`, for one that starts no linker. What a program
/// named here reads is not known, so whatever this does not know is `unclear`.
/// A `-L` of rustc itself is left out: [`digest_user_linker_inputs`] puts the
/// content of its directory in the key of every unit.
pub(crate) fn named_inputs<'a>(args: impl Iterator<Item = &'a String>, links: bool) -> NamedInputs {
    let mut out = NamedInputs::default();
    let mut link: Vec<&str> = Vec::new();
    let mut args = args.map(String::as_str);
    while let Some(arg) = args.next() {
        let codegen = match arg {
            "-C" | "--codegen" => args.next(),
            _ => arg.strip_prefix("--codegen=").or(arg.strip_prefix("-C")),
        };
        if let Some(option) = codegen {
            let (key, value) = option.split_once('=').unwrap_or((option, ""));
            match key.replace('_', "-").as_str() {
                "link-arg" => link.push(value),
                "link-args" => link.extend(value.split_ascii_whitespace()),
                // LLVM loads a plugin with one of these.
                "llvm-args" => out.unclear |= value.contains(['/', '\\']) || value.contains("load"),
                // Without a path to the plugin of a linker.
                "linker-plugin-lto" => {
                    out.unclear |= !["", "yes", "no", "on", "off", "y", "n"].contains(&value);
                }
                key => out.unclear |= !PLAIN_CODEGEN.contains(&key),
            }
        } else if let Some(option) = arg.strip_prefix("-Z") {
            let option = if option.is_empty() {
                args.next()
            } else {
                Some(option)
            };
            let key = option.unwrap_or_default().split('=').next();
            let key = key.unwrap_or_default().replace('_', "-");
            out.unclear |= !PLAIN_UNSTABLE.contains(&key.as_str());
        } else if PLAIN_FLAGS.contains(&arg) {
            args.next();
        } else {
            let plain = PLAIN_FLAGS.iter().any(|flag| {
                let rest = arg.strip_prefix(flag);
                rest.is_some_and(|rest| !flag.starts_with("--") || rest.starts_with('='))
            });
            out.unclear |= !plain && arg != "-g" && arg != "-O";
        }
    }
    if links {
        named_by_link_args(&link, &mut out);
    }
    out
}

/// What the arguments of a linker or of the C compiler driver name.
pub(crate) fn named_by_link_args(args: &[&str], out: &mut NamedInputs) {
    let mut words = args.iter().flat_map(|arg| match arg.strip_prefix("-Wl,") {
        Some(words) => words.split(',').collect(),
        None => vec![*arg],
    });
    while let Some(word) = words.next() {
        let program = ["-fuse-ld=", "--ld-path="];
        if let Some(name) = program.iter().find_map(|flag| word.strip_prefix(flag)) {
            if name.contains(['/', '\\']) {
                out.paths.push(name.to_string());
            } else {
                out.programs
                    .extend([name.to_string(), format!("ld.{name}")]);
            }
            continue;
        }
        if let Some(file) = word.strip_prefix('@') {
            // The words of the file are not looked at.
            if !is_apple_dyld_token(word) {
                out.paths.push(file.to_string());
            }
            continue;
        }
        if word.is_empty()
            || word == "-Xlinker"
            || word.starts_with("$ORIGIN")
            || PLAIN_LINK_WORDS.contains(&word)
        {
            continue;
        }
        if PLAIN_LINK_VALUES.contains(&word) {
            // The value can follow in an argument for the linker of its own.
            words.by_ref().find(|word| *word != "-Xlinker");
            continue;
        }
        let dirs = DIR_LINK_FLAGS.iter().find_map(|flag| {
            let rest = word.strip_prefix(flag)?;
            match flag.len() {
                2 => Some(rest),
                _ if rest.is_empty() => Some(rest),
                _ => rest.strip_prefix('='),
            }
        });
        if let Some(dirs) = dirs {
            let dirs = match dirs {
                "" => words.by_ref().find(|word| *word != "-Xlinker"),
                dirs => Some(dirs),
            };
            // A place that the finished program is relative to is no directory now.
            let dirs = dirs.unwrap_or_default().split(':');
            let dirs = dirs.filter(|dir| !dir.starts_with('$') && !is_apple_dyld_token(dir));
            out.dirs.extend(dirs.map(str::to_string));
            continue;
        }
        if let Some(option) = word.strip_prefix('/') {
            let name = option.split(':').next().unwrap_or_default();
            if PLAIN_MSVC_LINK.contains(&name.to_ascii_uppercase().as_str()) {
                continue;
            }
        }
        if !word.starts_with('-') {
            out.paths.push(word.to_string());
            continue;
        }
        // A path in the next word is taken there.
        if PATH_LINK_FLAGS.contains(&word) {
            continue;
        }
        let path = PATH_LINK_FLAGS.iter().find_map(|flag| {
            let rest = word.strip_prefix(flag)?;
            // `-B` and `-T` are directly followed by it.
            match flag.len() {
                2 => Some(rest),
                _ => rest.strip_prefix('='),
            }
        });
        if let Some(path) = path {
            out.paths.push(path.to_string());
        } else {
            let plain = PLAIN_LINK_PREFIXES
                .iter()
                .any(|flag| word.starts_with(flag));
            out.unclear |= !plain || word == "-lto_library";
        }
    }
}

/// Digest user `-L` directory trees and `-C link-arg=@file` response files via
/// `StatCache` so any mutation invalidates the build cache cleanly. Returns
/// `None` when neither `-L` dirs nor `@file` response files are present.
pub(crate) fn digest_user_linker_inputs(
    stat: &mut StatCache,
    cwd: &Path,
    flags: &[String],
    extra_args: &[String],
) -> std::io::Result<Option<String>> {
    let inputs = extract_user_linker_inputs(flags, extra_args, cwd);
    if inputs.lib_dirs.is_empty() && inputs.response_files.is_empty() {
        return Ok(None);
    }
    let mut dir_digests = Vec::with_capacity(inputs.lib_dirs.len());
    for dir in &inputs.lib_dirs {
        let digest = stat.path(dir, &mut |_, _, _| {})?;
        dir_digests.push((dir.to_string_lossy().into_owned(), digest));
    }
    let mut rsp_digests = Vec::with_capacity(inputs.response_files.len());
    for rsp in &inputs.response_files {
        let digest = stat.path(rsp, &mut |_, _, _| {})?;
        rsp_digests.push((rsp.to_string_lossy().into_owned(), digest));
    }
    let payload = keys::canon(&(dir_digests, rsp_digests));
    Ok(Some(hex_encode(&hash(
        "xqua/user-linker-inputs/v1",
        &[&payload],
    ))))
}

const EXACT_CROSS_ENV_KEYS: [&str; 28] = [
    "CC",
    "CXX",
    "AR",
    "RANLIB",
    "CFLAGS",
    "CXXFLAGS",
    "CPPFLAGS",
    "LDFLAGS",
    "CRATE_CC_NO_DEFAULTS",
    "TARGET_CC",
    "TARGET_CXX",
    "TARGET_AR",
    "TARGET_CFLAGS",
    "TARGET_CXXFLAGS",
    "HOST_CC",
    "HOST_CXX",
    "HOST_AR",
    "HOST_CFLAGS",
    "HOST_CXXFLAGS",
    "BINDGEN_EXTRA_CLANG_ARGS",
    "LIBCLANG_PATH",
    "CLANG_PATH",
    "LLVM_CONFIG_PATH",
    "PKG_CONFIG",
    "PKG_CONFIG_PATH",
    "PKG_CONFIG_LIBDIR",
    "PKG_CONFIG_SYSROOT_DIR",
    "PKG_CONFIG_ALLOW_CROSS",
];

const EXTRA_EXACT_CROSS_ENV_KEY: &str = "PKG_CONFIG_ALL_STATIC";

const SUFFIXED_CROSS_ENV_PREFIXES: [&str; 14] = [
    "CC_",
    "CXX_",
    "AR_",
    "RANLIB_",
    "CFLAGS_",
    "CXXFLAGS_",
    "CPPFLAGS_",
    "LDFLAGS_",
    "CRATE_CC_NO_DEFAULTS_",
    "BINDGEN_EXTRA_CLANG_ARGS_",
    "PKG_CONFIG_PATH_",
    "PKG_CONFIG_LIBDIR_",
    "PKG_CONFIG_SYSROOT_DIR_",
    "PKG_CONFIG_ALLOW_CROSS_",
];

fn is_cross_env_key(name: &str, host_triple: &str, target_triple: &str) -> bool {
    let key: std::borrow::Cow<'_, str> = if cfg!(windows) {
        std::borrow::Cow::Owned(name.to_ascii_uppercase())
    } else {
        std::borrow::Cow::Borrowed(name)
    };
    match key.as_ref() {
        "ANDROID_NDK_HOME" | "ANDROID_NDK_ROOT" => {
            return target_triple.contains("android");
        }
        "IPHONEOS_DEPLOYMENT_TARGET" => return target_triple.contains("-apple-ios"),
        "TVOS_DEPLOYMENT_TARGET" => return target_triple.contains("-apple-tvos"),
        "WATCHOS_DEPLOYMENT_TARGET" => return target_triple.contains("-apple-watchos"),
        "XROS_DEPLOYMENT_TARGET" => {
            return target_triple.contains("-apple-xros")
                || target_triple.contains("-apple-visionos");
        }
        "SDKROOT" | "DEVELOPER_DIR" | "MACOSX_DEPLOYMENT_TARGET" => {
            return host_triple.contains("apple") || target_triple.contains("apple");
        }
        _ => {}
    }
    if EXACT_CROSS_ENV_KEYS.contains(&key.as_ref()) || key.as_ref() == EXTRA_EXACT_CROSS_ENV_KEY {
        return true;
    }
    let host_dash = host_triple.to_string();
    let host_under = host_triple.replace(['-', '.'], "_");
    let host_upper = env_triple_upper(host_triple);
    let target_dash = target_triple.to_string();
    let target_under = target_triple.replace(['-', '.'], "_");
    let target_upper = env_triple_upper(target_triple);
    let suffixes = [
        host_dash.as_str(),
        host_under.as_str(),
        host_upper.as_str(),
        target_dash.as_str(),
        target_under.as_str(),
        target_upper.as_str(),
    ];
    for prefix in SUFFIXED_CROSS_ENV_PREFIXES {
        if let Some(rest) = key.strip_prefix(prefix) {
            if cfg!(windows) {
                let upper = rest.to_ascii_uppercase();
                if upper == host_upper || upper == target_upper {
                    return true;
                }
            } else if suffixes.contains(&rest) {
                return true;
            }
        }
    }
    false
}

/// Curated allowlist of C/cross-toolchain env vars forwarded to `script_env`
/// in `Purpose::Dev` only. Returns an empty map in `Purpose::Gate`.
pub(crate) fn collect_cross_script_env(
    purpose: Purpose,
    caller_env: &BTreeMap<String, String>,
    host_triple: &str,
    target_triple: &str,
) -> BTreeMap<String, String> {
    if purpose == Purpose::Gate {
        return BTreeMap::new();
    }
    let mut out = BTreeMap::new();
    for (name, value) in caller_env {
        if !value.contains('\0') && is_cross_env_key(name, host_triple, target_triple) {
            xqua_os::env_upsert(&mut out, name, value.clone());
        }
    }
    out
}

/// Split a shell-quoted flag string (e.g. `BINDGEN_EXTRA_CLANG_ARGS` or `CFLAGS`)
/// into unquoted tokens (`--sysroot="..."`, `-idirafter "..."`).
fn split_shell_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\n' | '\r' => {
                if in_token {
                    out.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            '\'' => {
                in_token = true;
                for inner in chars.by_ref() {
                    if inner == '\'' {
                        break;
                    }
                    cur.push(inner);
                }
            }
            '"' => {
                in_token = true;
                while let Some(inner) = chars.next() {
                    if inner == '"' {
                        break;
                    }
                    if inner == '\\' && matches!(chars.peek(), Some('"' | '\\')) {
                        if let Some(escaped) = chars.next() {
                            cur.push(escaped);
                        }
                    } else {
                        cur.push(inner);
                    }
                }
            }
            '\\' if cfg!(unix) => {
                in_token = true;
                if let Some(escaped) = chars.next() {
                    cur.push(escaped);
                }
            }
            other => {
                in_token = true;
                cur.push(other);
            }
        }
    }
    if in_token {
        out.push(cur);
    }
    out
}

fn resolve_executable(raw: &str, path_env: &str, cwd: &Path) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        let p = PathBuf::from(trimmed);
        return Some(if p.is_relative() { cwd.join(p) } else { p });
    }
    for dir in std::env::split_paths(path_env) {
        let candidate = dir.join(trimmed);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        if candidate.extension().is_none() {
            let exe = dir.join(format!("{trimmed}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

/// A path a caller variable asks the sandbox to open.
struct Candidate {
    variable: String,
    path: PathBuf,
    /// False for a tool with no root to grant (one in the cargo home): it is
    /// only checked for a [`DroppedRoot`].
    grantable: bool,
}

impl Candidate {
    fn new(variable: &str, path: PathBuf) -> Self {
        Candidate {
            variable: variable.to_string(),
            path,
            grantable: true,
        }
    }
}

fn parse_shebang_interpreter(exe: &Path, path_env: &str, cwd: &Path) -> Option<PathBuf> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(exe).ok()?;
    let mut buf = [0u8; 512];
    let n = file.read(&mut buf).ok()?;
    let head = buf.get(..n)?;
    let rest = head.strip_prefix(b"#!")?;
    let line_end = rest
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
        .unwrap_or(rest.len());
    let line = std::str::from_utf8(&rest[..line_end]).ok()?.trim();
    let mut parts = line.split_whitespace();
    let interp = parts.next()?;
    let is_env = Path::new(interp).file_name().and_then(|s| s.to_str()) == Some("env");
    if is_env {
        for tok in parts {
            if tok.starts_with('-') || tok.contains('=') {
                continue;
            }
            return resolve_executable(tok, path_env, cwd);
        }
        None
    } else {
        resolve_executable(interp, path_env, cwd)
    }
}

fn push_tool_roots_with_shebang(
    variable: &str,
    exe: &Path,
    path_env: &str,
    cwd: &Path,
    candidates: &mut Vec<Candidate>,
    depth: u8,
) {
    let shebang = if depth < 4 {
        parse_shebang_interpreter(exe, path_env, cwd)
    } else {
        None
    };
    let roots = [
        xqua_os::toolchain_root(exe),
        xqua_os::toolchain_link_root(exe),
    ];
    let all_none = roots.iter().all(Option::is_none);
    if shebang.is_some() || (depth > 0 && all_none) {
        candidates.push(Candidate::new(variable, exe.to_path_buf()));
    } else if all_none {
        candidates.push(Candidate {
            grantable: false,
            ..Candidate::new(variable, exe.to_path_buf())
        });
    }
    candidates.extend(
        roots
            .into_iter()
            .flatten()
            .map(|root| Candidate::new(variable, root)),
    );
    if let Some(interp_exe) = shebang {
        push_tool_roots_with_shebang(variable, &interp_exe, path_env, cwd, candidates, depth + 1);
    }
}

fn canonicalize_simplified(path: &Path) -> Option<PathBuf> {
    let canon = std::fs::canonicalize(path).ok()?;
    Some(xqua_os::simplify_windows_verbatim(canon))
}

/// Why the sandbox does not open a root the caller asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DropReason {
    /// Below a `$HOME/.*` directory.
    HiddenHome,
    /// Inside the xqua home.
    XquaHome,
    /// `$HOME` itself or a directory that contains it.
    Home,
    /// A filesystem root or a single-component directory.
    TooBroad,
}

impl DropReason {
    /// The rule in words, for a note.
    pub(crate) fn describe(self) -> &'static str {
        match self {
            DropReason::HiddenHome => "it is under a hidden directory of the home folder",
            DropReason::XquaHome => "it is inside the xqua home",
            DropReason::Home => "it contains the home folder",
            DropReason::TooBroad => "it is too close to the filesystem root",
        }
    }
}

/// A compiler or SDK root that a caller variable names and the sandbox does
/// not open.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct DroppedRoot {
    /// The variable the path came from.
    pub variable: String,
    /// The canonical path.
    pub path: PathBuf,
    /// The rule that dropped it.
    pub reason: DropReason,
}

/// What [`collect_safe_external_ro_roots`] grants and what it drops.
#[derive(Debug, Default)]
pub(crate) struct ExternalRoots {
    pub(crate) roots: Vec<PathBuf>,
    pub(crate) dropped: Vec<DroppedRoot>,
}

/// `Ok` with the canonical root when it may be opened, else the rule that
/// forbids it. `None` when the path does not exist.
fn safe_external_ro_root(
    candidate: &Path,
    canon_home_root: &Path,
    user_homes: &[PathBuf],
) -> Option<std::result::Result<PathBuf, (PathBuf, DropReason)>> {
    let canon = canonicalize_simplified(candidate)?;
    if !canon.is_absolute() {
        return None;
    }
    let normal_count = canon
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    if normal_count < 2 {
        return Some(Err((canon, DropReason::TooBroad)));
    }
    if canon.starts_with(canon_home_root) {
        return Some(Err((canon, DropReason::XquaHome)));
    }
    for user_home in user_homes {
        if user_home.starts_with(&canon) {
            return Some(Err((canon, DropReason::Home)));
        }
        if let Ok(rel) = canon.strip_prefix(user_home)
            && let Some(Component::Normal(first)) = rel.components().next()
            && first.to_string_lossy().starts_with('.')
        {
            return Some(Err((canon, DropReason::HiddenHome)));
        }
    }
    Some(Ok(canon))
}

fn is_tool_env_var(upper_key: &str) -> bool {
    matches!(
        upper_key,
        "CC" | "CXX"
            | "AR"
            | "RANLIB"
            | "TARGET_CC"
            | "TARGET_CXX"
            | "TARGET_AR"
            | "HOST_CC"
            | "HOST_CXX"
            | "HOST_AR"
            | "CLANG_PATH"
            | "LLVM_CONFIG_PATH"
            | "PKG_CONFIG"
    ) || upper_key.starts_with("CC_")
        || upper_key.starts_with("CXX_")
        || upper_key.starts_with("AR_")
        || upper_key.starts_with("RANLIB_")
}

fn is_dir_env_var(upper_key: &str) -> bool {
    matches!(
        upper_key,
        "LIBCLANG_PATH"
            | "SDKROOT"
            | "DEVELOPER_DIR"
            | "ANDROID_NDK_HOME"
            | "ANDROID_NDK_ROOT"
            | "PKG_CONFIG_SYSROOT_DIR"
    ) || upper_key.starts_with("PKG_CONFIG_SYSROOT_DIR_")
}

fn is_path_list_env_var(upper_key: &str) -> bool {
    matches!(upper_key, "PKG_CONFIG_PATH" | "PKG_CONFIG_LIBDIR")
        || upper_key.starts_with("PKG_CONFIG_PATH_")
        || upper_key.starts_with("PKG_CONFIG_LIBDIR_")
}

fn is_flags_env_var(upper_key: &str) -> bool {
    matches!(
        upper_key,
        "BINDGEN_EXTRA_CLANG_ARGS"
            | "CFLAGS"
            | "CXXFLAGS"
            | "CPPFLAGS"
            | "LDFLAGS"
            | "TARGET_CFLAGS"
            | "TARGET_CXXFLAGS"
            | "HOST_CFLAGS"
            | "HOST_CXXFLAGS"
    ) || upper_key.starts_with("BINDGEN_EXTRA_CLANG_ARGS_")
        || upper_key.starts_with("CFLAGS_")
        || upper_key.starts_with("CXXFLAGS_")
        || upper_key.starts_with("CPPFLAGS_")
        || upper_key.starts_with("LDFLAGS_")
}

fn extract_flag_dir_paths(val: &str, cwd: &Path, candidates: &mut Vec<PathBuf>) {
    let tokens = split_shell_tokens(val);
    let anchor = |raw: &str| -> PathBuf {
        let p = PathBuf::from(raw);
        if p.is_relative() { cwd.join(p) } else { p }
    };
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if let Some(dir) = tok.strip_prefix("--sysroot=") {
            if !dir.is_empty() {
                candidates.push(anchor(dir));
            }
            i += 1;
            continue;
        }
        if matches!(
            tok,
            "--sysroot" | "-isysroot" | "-isystem" | "-idirafter" | "-I" | "-L"
        ) {
            if let Some(dir) = tokens.get(i + 1)
                && !dir.is_empty()
            {
                candidates.push(anchor(dir));
            }
            i += 2;
            continue;
        }
        for prefix in ["-isysroot", "-isystem", "-idirafter", "-I", "-L"] {
            if let Some(dir) = tok.strip_prefix(prefix)
                && !dir.is_empty()
            {
                candidates.push(anchor(dir));
                break;
            }
        }
        i += 1;
    }
}

/// Collect bounded, validated external RO roots for sandbox + ReadPatch
/// (max 64 unique canonical roots).
///
/// In `Purpose::Gate`, always returns an empty `Vec`.
/// In `Purpose::Dev`, derives roots strictly from `linker_arg` and caller-trusted
/// `cross_script_env`, never repo `.cargo/config.toml` `-L` paths. Rejects `/`,
/// single-component dirs, `$HOME`, ancestors of `$HOME`, any `$HOME/.*`, and
/// `starts_with(home_root)`; each rejection is returned with its variable.
pub(crate) fn collect_safe_external_ro_roots(
    purpose: Purpose,
    linker_arg: Option<&str>,
    cross_script_env: &BTreeMap<String, String>,
    path_env: &str,
    cwd: &Path,
    home_root: &Path,
) -> ExternalRoots {
    let vars: &[&str] = if cfg!(windows) {
        &["HOME", "USERPROFILE"]
    } else {
        &["HOME"]
    };
    let mut user_homes = Vec::new();
    for var in vars {
        if let Some(raw) = std::env::var_os(var)
            && !raw.is_empty()
            && let Some(canon) = canonicalize_simplified(Path::new(&raw))
        {
            user_homes.push(canon);
        }
    }
    collect_safe_external_ro_roots_with_homes(
        purpose,
        linker_arg,
        cross_script_env,
        path_env,
        cwd,
        home_root,
        &user_homes,
    )
}

fn collect_safe_external_ro_roots_with_homes(
    purpose: Purpose,
    linker_arg: Option<&str>,
    cross_script_env: &BTreeMap<String, String>,
    path_env: &str,
    cwd: &Path,
    home_root: &Path,
    user_homes: &[PathBuf],
) -> ExternalRoots {
    if purpose == Purpose::Gate {
        return ExternalRoots::default();
    }

    let mut candidates = Vec::new();

    if let Some(raw) = linker_arg
        && let Some(exe) = resolve_executable(raw, path_env, cwd)
    {
        push_tool_roots_with_shebang("linker", &exe, path_env, cwd, &mut candidates, 0);
    }

    for (name, val) in cross_script_env {
        let upper = name.to_ascii_uppercase();
        if is_tool_env_var(&upper) {
            let tokens = split_shell_tokens(val);
            if let Some(first) = tokens.first()
                && let Some(exe) = resolve_executable(first, path_env, cwd)
            {
                push_tool_roots_with_shebang(name, &exe, path_env, cwd, &mut candidates, 0);
            } else if let Some(exe) = resolve_executable(val, path_env, cwd) {
                push_tool_roots_with_shebang(name, &exe, path_env, cwd, &mut candidates, 0);
            }
        } else if is_dir_env_var(&upper) {
            let p = PathBuf::from(val);
            let p = if p.is_relative() { cwd.join(p) } else { p };
            candidates.push(Candidate::new(name, p));
        } else if is_path_list_env_var(&upper) {
            for entry in std::env::split_paths(val) {
                let entry = if entry.is_relative() {
                    cwd.join(entry)
                } else {
                    entry
                };
                candidates.push(Candidate::new(name, entry));
            }
        } else if is_flags_env_var(&upper) {
            let mut dirs = Vec::new();
            extract_flag_dir_paths(val, cwd, &mut dirs);
            candidates.extend(dirs.into_iter().map(|dir| Candidate::new(name, dir)));
        }
    }

    let canon_home_root = canonicalize_simplified(home_root)
        .unwrap_or_else(|| xqua_os::simplify_windows_verbatim(home_root.to_path_buf()));

    let mut seen = BTreeSet::new();
    let mut out = ExternalRoots::default();
    for candidate in candidates {
        if out.roots.len() >= MAX_EXTERNAL_RO_ROOTS {
            break;
        }
        match safe_external_ro_root(&candidate.path, &canon_home_root, user_homes) {
            Some(Ok(safe)) => {
                if candidate.grantable && seen.insert(safe.clone()) {
                    out.roots.push(safe);
                }
            }
            Some(Err((path, reason))) => {
                let dropped = DroppedRoot {
                    variable: candidate.variable,
                    path,
                    reason,
                };
                if !out.dropped.contains(&dropped) {
                    out.dropped.push(dropped);
                }
            }
            None => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use xqua_bridge::{TargetLinker, TargetRustflags};
    use xqua_eco_rust::cfg::parse_cfg_list;

    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn test_names_nested_lib() {
        for (args, nested) in [
            (&["-lstatic:-bundle,+verbatim=sub/x.a"][..], true),
            (&["-Copt-level=1", "-l", "static:+verbatim=sub/x.a"], true),
            (&["-lfoo", "-l", "bar", "-l", "sub\\baz"], true),
            (&["-lfoo", "-l", "bar", "-L", "native=/opt/x"], false),
            (&["-L/opt/x", "-Clinker=/usr/bin/cc", "-l"], false),
            (&[], false),
        ] {
            assert_eq!(names_nested_lib(&vec_s(args)), nested, "{args:?}");
        }
    }

    #[test]
    fn test_named_inputs() {
        let named = |args: &[&str]| named_inputs(vec_s(args).iter(), true);
        // Nothing that the project can have changed.
        for args in [
            &["-Copt-level=3", "-C", "target-cpu=native", "-g", "-O"][..],
            &["--codegen=strip=symbols", "--cfg", "a=\"/x\"", "--cfg=b"],
            &[
                "-Awarnings",
                "-D",
                "unused",
                "--cap-lints=warn",
                "-lz",
                "-l",
                "z",
            ],
            &["--remap-path-prefix", "/a=/b", "--remap-path-prefix=/a=/b"],
            &[
                "-Clink-arg=-Wl,--as-needed,-z,now,-O1",
                "-Clink-arg=-pthread",
            ],
            &["-Clink-arg=-undefined", "-Clink-arg=dynamic_lookup"],
            &["-Clink-args=-Xlinker -z -Xlinker relro -zstack-size=1"],
            &["-Clink-arg=-Wl,-rpath,$ORIGIN/../lib", "-Clinker=/x/cc"],
            &["-Clink-arg=-rpath", "-Clink-arg=@loader_path/lib"],
            &["-L/p/x", "-L", "native=/p/x"],
            &["-Zthreads=8", "-Z", "share-generics=y", "-Zmir_opt_level=1"],
            &["-Clinker-plugin-lto", "-Cllvm-args=-inline-threshold=5"],
            &["-Clink-arg=/STACK:8000000", "-Clink-arg=/debug:none"],
            &["-Clink-args=--max-memory=1 -static-libgcc"],
        ] {
            assert_eq!(named(args), NamedInputs::default(), "{args:?}");
        }
        for args in [
            &["-Clink-arg=/p/x"][..],
            &["-C", "link-arg=-B/p/x"],
            &["--codegen", "link_arg=-B/p/x"],
            &["--codegen=link-args=-B /p/x"],
            &["-Clink-arg=-B", "-Clink-arg=/p/x"],
            &["-Clink-args=-s -B/p/x"],
            &["-Clink-arg=-fuse-ld=/p/x"],
            &["-Clink-arg=--ld-path=/p/x"],
            &["-Clink-arg=-Wl,--ld-path=/p/x"],
            &["-Clink-arg=@/p/x"],
            &["-Clink-arg=-Wl,@/p/x"],
            &["-Clink-arg=-Wl,-z,now,-T,/p/x"],
            &["-Clink-arg=-Wl,--version-script=/p/x"],
            &["-Clink-arg=-Xlinker", "-Clink-arg=/p/x"],
            &["-Clink-arg=-specs=/p/x"],
        ] {
            let want = NamedInputs {
                paths: vec_s(&["/p/x"]),
                ..NamedInputs::default()
            };
            assert_eq!(named(args), want, "{args:?}");
        }
        for args in [
            &["-Clink-arg=-L/p/x"][..],
            &["-Clink-arg=-L", "-Clink-arg=/p/x"],
            &["-Clink-arg=-Wl,-rpath,/p/x"],
            &["-Clink-args=-Wl,-rpath=$ORIGIN:/p/x"],
            &["-Clink-args=-Xlinker -rpath -Xlinker /p/x"],
        ] {
            let want = NamedInputs {
                dirs: vec_s(&["/p/x"]),
                ..NamedInputs::default()
            };
            assert_eq!(named(args), want, "{args:?}");
            assert_eq!(
                named_inputs(vec_s(args).iter(), false),
                NamedInputs::default(),
                "{args:?}"
            );
        }
        let plugin = vec_s(&["-Zcodegen-backend=/p/x", "-Clink-arg=-B/p/x"]);
        let plugin = named_inputs(plugin.iter(), false);
        assert!(plugin.unclear && plugin.paths.is_empty());
        let mold = named(&["-Clink-arg=-fuse-ld=mold"]);
        assert_eq!(mold.programs, ["mold", "ld.mold"]);
        assert!(!mold.unclear && mold.paths.is_empty());
        for args in [
            &["-Zcodegen-backend=/p/x"][..],
            &["-Cllvm-args=-load=/p/x"],
            &["-Clinker-plugin-lto=/p/x"],
            &["-Clink-arg=-lto_library"],
            &["-Clink-arg=-fpass-plugin=/p/x"],
            &["-Clink-arg=-wrapper"],
            &["--unknown"],
            &["-Cunknown=1"],
        ] {
            assert!(named(args).unclear, "{args:?}");
        }
    }

    fn empty_cfg(scan_order: usize, from_cargo_home: bool) -> ConfigFile {
        ConfigFile {
            path: PathBuf::from(format!("/cfg/{scan_order}/config.toml")),
            sha256: "00".repeat(32),
            linkers: Vec::new(),
            rustflags: Vec::new(),
            env: Vec::new(),
            links_overrides: Vec::new(),
            engine_unsupported: Vec::new(),
            target_dir: None,
            from_cargo_home,
            scan_order,
            build_rustflags: None,
            target_rustflags: Vec::new(),
            target_linkers: Vec::new(),
        }
    }

    #[test]
    fn test_env_triple_upper() {
        assert_eq!(
            env_triple_upper("x86_64-unknown-linux-gnu"),
            "X86_64_UNKNOWN_LINUX_GNU"
        );
        assert_eq!(
            env_triple_upper("thumbv7em-none-eabihf"),
            "THUMBV7EM_NONE_EABIHF"
        );
        assert_eq!(
            env_triple_upper("x86_64-pc-windows-msvc"),
            "X86_64_PC_WINDOWS_MSVC"
        );
        assert_eq!(
            env_triple_upper("riscv32i-unknown-none-elf"),
            "RISCV32I_UNKNOWN_NONE_ELF"
        );
        assert_eq!(
            env_triple_upper("aarch64-apple-ios.sim"),
            "AARCH64_APPLE_IOS_SIM"
        );
    }

    #[test]
    fn test_validate_rustflags_refuses_dangerous_and_normalized_underscore() {
        for bad in [
            vec_s(&["@argfile"]),
            vec_s(&["-Z", "threads=8"]),
            vec_s(&["-Zmacro-backtrace"]),
            vec_s(&["--out-dir", "/tmp"]),
            vec_s(&["--out-dir=/tmp"]),
            vec_s(&["-o", "/tmp/a"]),
            vec_s(&["-o/tmp/a"]),
            vec_s(&["--emit", "llvm-ir"]),
            vec_s(&["--emit=asm"]),
            vec_s(&["--crate-name=foo"]),
            vec_s(&["--crate-type=staticlib"]),
            vec_s(&["--target=wasm32-unknown-unknown"]),
            vec_s(&["--error-format=short"]),
            vec_s(&["--json=artifacts"]),
            vec_s(&["--sysroot", "/evil"]),
            vec_s(&["--sysroot=/evil"]),
            vec_s(&["--extern", "foo=/evil/libfoo.rlib"]),
            vec_s(&["--extern=foo=/evil"]),
            vec_s(&["--print", "cfg"]),
            vec_s(&["--print=sysroot"]),
            vec_s(&["-v"]),
            vec_s(&["-V"]),
            vec_s(&["--version"]),
            vec_s(&["-h"]),
            vec_s(&["--help"]),
            vec_s(&["--explain", "E0001"]),
            vec_s(&["-C", "metadata=foo"]),
            vec_s(&["-C", "extra_filename=bar"]),
            vec_s(&["--codegen", "extra-filename=bar"]),
            vec_s(&["--codegen=incremental=/tmp"]),
            vec_s(&["-Clto=fat"]),
            vec_s(&["-Cembed_bitcode=no"]),
            vec_s(&["-C", "linker_plugin_lto"]),
            vec_s(&["-C", "save_temps"]),
            vec_s(&["-C", "profile_use=/tmp/p"]),
            vec_s(&["-C", "profile_generate=/tmp/p"]),
            vec_s(&["stray_positional"]),
            vec_s(&["--cfg", "foo", "stray"]),
            vec_s(&["-C"]),
            vec_s(&["--cfg"]),
            vec_s(&["a\0b"]),
        ] {
            let err = validate_rustflags(&bad, Purpose::Dev, "test").unwrap_err();
            assert_eq!(err.code, "conformance.rustflags_refused", "{bad:?}");
        }

        // Caps: > 256 tokens or > 32 KiB.
        let too_many = vec!["-O".to_string(); MAX_RUSTFLAGS_TOKENS + 1];
        assert_eq!(
            validate_rustflags(&too_many, Purpose::Dev, "test")
                .unwrap_err()
                .code,
            "conformance.rustflags_refused"
        );
        let too_big = vec![format!("--cfg=a=\"{}\"", "x".repeat(MAX_RUSTFLAGS_BYTES))];
        assert_eq!(
            validate_rustflags(&too_big, Purpose::Dev, "test")
                .unwrap_err()
                .code,
            "conformance.rustflags_refused"
        );

        // Linker errors.
        for bad_linker in [
            vec_s(&["-C", "linker="]),
            vec_s(&["--codegen=linker="]),
            vec_s(&["-C", "linker"]),
            vec_s(&["-C", "linker=   "]),
        ] {
            let err = validate_rustflags(&bad_linker, Purpose::Dev, "test").unwrap_err();
            assert_eq!(err.code, "conformance.linker_refused", "{bad_linker:?}");
        }

        // Gate refuses custom linker, -L, --remap-path-prefix, and -C link-arg=@...
        assert_eq!(
            validate_rustflags(&vec_s(&["-C", "linker=clang"]), Purpose::Gate, "test")
                .unwrap_err()
                .code,
            "conformance.linker_refused"
        );
        for gate_bad in [
            vec_s(&["-L", "/opt/lib"]),
            vec_s(&["-Lnative=/opt/lib"]),
            vec_s(&["--remap-path-prefix", "/a=/b"]),
            vec_s(&["-C", "link-arg=@rsp.txt"]),
            vec_s(&["-C", "link-args=-foo -Wl,@rsp.txt"]),
        ] {
            assert_eq!(
                validate_rustflags(&gate_bad, Purpose::Gate, "test")
                    .unwrap_err()
                    .code,
                "conformance.rustflags_refused",
                "{gate_bad:?}"
            );
        }

        // Valid Dev flags including -O, --cfg, -l, -L, --remap-path-prefix,
        // -C link-arg, and Apple @rpath.
        let ok = validate_rustflags(
            &vec_s(&[
                "-O",
                "--cfg",
                "getrandom_backend=\"custom\"",
                "--check-cfg",
                "cfg(custom)",
                "-C",
                "link-arg=-zstack-size=8388608",
                "-C",
                "link-arg=-Wl,-rpath,@loader_path",
            ]),
            Purpose::Gate,
            "test",
        )
        .unwrap();
        assert!(!ok.forces_checkout);
        assert!(ok.linker_override.is_none());

        let dev_audit = validate_rustflags(
            &vec_s(&[
                "-L",
                "native=/opt/lib",
                "-C",
                "link-arg=@rsp.txt",
                "--codegen=linker=./pwn.sh",
            ]),
            Purpose::Dev,
            "test",
        )
        .unwrap();
        assert!(dev_audit.forces_checkout);
        assert_eq!(dev_audit.linker_override.as_deref(), Some("./pwn.sh"));
        assert_eq!(dev_audit.extra_ro_hints, [PathBuf::from("/opt/lib")]);
        assert_eq!(dev_audit.response_files, [PathBuf::from("rsp.txt")]);
    }

    #[test]
    fn test_precedence_5_tier_rustflags_and_3_tier_linker() {
        let target = "x86_64-unknown-linux-gnu";
        let cfgs = parse_cfg_list("unix\ntarget_os=\"linux\"\n").unwrap();

        let mut repo_cfg = empty_cfg(0, false);
        repo_cfg.build_rustflags = Some(vec_s(&["--cfg", "from_build_repo"]));
        repo_cfg.target_rustflags.push(TargetRustflags {
            target: target.to_string(),
            flags: vec_s(&["--cfg", "from_target_repo"]),
        });
        repo_cfg.target_rustflags.push(TargetRustflags {
            target: "cfg(unix)".to_string(),
            flags: vec_s(&["--cfg", "from_cfg_repo"]),
        });

        let mut home_cfg = empty_cfg(0, true);
        home_cfg.build_rustflags = Some(vec_s(&["--cfg", "from_build_home"]));
        home_cfg.target_rustflags.push(TargetRustflags {
            target: target.to_string(),
            flags: vec_s(&["--cfg", "from_target_home"]),
        });

        let configs = vec![repo_cfg, home_cfg];
        let cwd = Path::new("/ws");

        // Tier 3: home < repo, plus CARGO_TARGET_<T>_RUSTFLAGS last.
        let env = BTreeMap::from([(
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS".to_string(),
            "--cfg from_target_env".to_string(),
        )]);
        let res = resolve_flags(
            Purpose::Dev,
            &configs,
            &env,
            cwd,
            target,
            &cfgs,
            target,
            &cfgs,
            true,
        )
        .unwrap();
        assert!(res.host_rustflags.is_empty());
        assert_eq!(
            res.target_rustflags,
            vec_s(&[
                "--cfg",
                "from_target_home",
                "--cfg",
                "from_target_repo",
                "--cfg",
                "from_cfg_repo",
                "--cfg",
                "from_target_env",
            ])
        );

        // Tier 2 RUSTFLAGS overrides Tier 3; empty RUSTFLAGS yields [].
        let env_rf = BTreeMap::from([
            ("RUSTFLAGS".to_string(), "--cfg from_rustflags".to_string()),
            (
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS".to_string(),
                "--cfg ignored".to_string(),
            ),
        ]);
        let res = resolve_flags(
            Purpose::Dev,
            &configs,
            &env_rf,
            cwd,
            target,
            &cfgs,
            target,
            &cfgs,
            false,
        )
        .unwrap();
        assert_eq!(res.target_rustflags, vec_s(&["--cfg", "from_rustflags"]));
        assert_eq!(res.host_rustflags, res.target_rustflags);

        // Tier 1 CARGO_ENCODED_RUSTFLAGS="" overrides RUSTFLAGS with [].
        let env_enc = BTreeMap::from([
            ("CARGO_ENCODED_RUSTFLAGS".to_string(), String::new()),
            ("RUSTFLAGS".to_string(), "--cfg ignored".to_string()),
        ]);
        let res = resolve_flags(
            Purpose::Dev,
            &configs,
            &env_enc,
            cwd,
            target,
            &cfgs,
            target,
            &cfgs,
            false,
        )
        .unwrap();
        assert!(res.target_rustflags.is_empty());

        // Tier 4/5: [build].rustflags lowest-to-highest + CARGO_BUILD_RUSTFLAGS.
        let mut build_only_repo = empty_cfg(0, false);
        build_only_repo.build_rustflags = Some(vec_s(&["--cfg", "b_repo"]));
        let mut build_only_home = empty_cfg(0, true);
        build_only_home.build_rustflags = Some(vec_s(&["--cfg", "b_home"]));
        let env_build = BTreeMap::from([("CARGO_BUILD_RUSTFLAGS".to_string(), String::new())]);
        let res = resolve_flags(
            Purpose::Dev,
            &[build_only_repo, build_only_home],
            &env_build,
            cwd,
            target,
            &cfgs,
            target,
            &cfgs,
            true,
        )
        .unwrap();
        assert_eq!(
            res.target_rustflags,
            vec_s(&["--cfg", "b_home", "--cfg", "b_repo"])
        );

        // Linker: multiple distinct matching cfg(...) linkers refuse conformance.linker_refused.
        let mut cfg_a = empty_cfg(0, false);
        cfg_a.target_linkers.push(TargetLinker {
            target: "cfg(unix)".to_string(),
            linker: "ld-a".to_string(),
            base: PathBuf::from("/ws"),
        });
        let mut cfg_b = empty_cfg(0, true);
        cfg_b.target_linkers.push(TargetLinker {
            target: "cfg(target_os = \"linux\")".to_string(),
            linker: "ld-b".to_string(),
            base: PathBuf::from("/home"),
        });
        let err = resolve_flags(
            Purpose::Dev,
            &[cfg_a.clone(), cfg_b.clone()],
            &BTreeMap::new(),
            cwd,
            target,
            &cfgs,
            target,
            &cfgs,
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, "conformance.linker_refused");

        // Empty CARGO_TARGET_<T>_LINKER fails closed.
        let err = resolve_flags(
            Purpose::Dev,
            &[],
            &BTreeMap::from([(
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER".to_string(),
                "   ".to_string(),
            )]),
            cwd,
            target,
            &cfgs,
            target,
            &cfgs,
            true,
        )
        .unwrap_err();
        assert_eq!(err.code, "conformance.linker_refused");
    }

    #[test]
    fn test_effective_linker_arg_order_and_codegen_variants() {
        let configured = ResolvedLinker {
            arg: "cfg-ld".to_string(),
            base: PathBuf::from("/ws"),
        };
        let extra = vec_s(&["--codegen", "linker=extra-ld"]);
        let flags = vec_s(&["--codegen=linker=flags-ld"]);
        assert_eq!(
            effective_linker_arg(Some(&configured), &flags, &extra),
            Some("flags-ld")
        );
        assert_eq!(
            effective_linker_arg(Some(&configured), &[], &extra),
            Some("extra-ld")
        );
        assert_eq!(
            effective_linker_arg(Some(&configured), &[], &[]),
            Some("cfg-ld")
        );
    }

    #[test]
    fn test_collect_safe_external_ro_roots_filters_unsafe_and_unquotes() {
        let base = xqua_test_support::scratch("safe-ro-roots");
        let home_root = base.join("xqua-home");
        let fake_home = base.join("fake-user-home");
        let dot_ssh = fake_home.join(".ssh");
        let ok_dir = base.join("opt/my sysroot");
        std::fs::create_dir_all(&home_root).unwrap();
        std::fs::create_dir_all(&dot_ssh).unwrap();
        std::fs::create_dir_all(&ok_dir).unwrap();
        let canon_fake_home = canonicalize_simplified(&fake_home).unwrap();

        let mut env = BTreeMap::new();
        env.insert(
            "BINDGEN_EXTRA_CLANG_ARGS".to_string(),
            format!(
                "--sysroot=\"{}\" -idirafter \"{}\" -idirafter \"{}\" -I/",
                ok_dir.display(),
                home_root.display(),
                dot_ssh.display(),
            ),
        );
        env.insert("SDKROOT".to_string(), "/".to_string());

        // Gate always returns empty.
        assert!(
            collect_safe_external_ro_roots_with_homes(
                Purpose::Gate,
                Some("/bin/sh"),
                &env,
                "",
                &base,
                &home_root,
                std::slice::from_ref(&canon_fake_home),
            )
            .roots
            .is_empty()
        );

        let roots = collect_safe_external_ro_roots_with_homes(
            Purpose::Dev,
            None,
            &env,
            "",
            &base,
            &home_root,
            &[canon_fake_home],
        );
        let dropped: Vec<(&str, &Path, DropReason)> = roots
            .dropped
            .iter()
            .map(|d| (d.variable.as_str(), d.path.as_path(), d.reason))
            .collect();
        let canon_home_root = canonicalize_simplified(&home_root).unwrap();
        let canon_ssh = canonicalize_simplified(&dot_ssh).unwrap();
        // On Windows `/` is the root of the base's drive.
        let canon_fs_root = canonicalize_simplified(base.ancestors().last().unwrap()).unwrap();
        let args = "BINDGEN_EXTRA_CLANG_ARGS";
        assert_eq!(
            dropped,
            [
                (args, canon_home_root.as_path(), DropReason::XquaHome),
                (args, canon_ssh.as_path(), DropReason::HiddenHome),
                (args, canon_fs_root.as_path(), DropReason::TooBroad),
                ("SDKROOT", canon_fs_root.as_path(), DropReason::TooBroad),
            ]
        );
        let roots = roots.roots;
        let canon_ok = xqua_os::simplify_windows_verbatim(std::fs::canonicalize(&ok_dir).unwrap());
        assert_eq!(roots, vec![canon_ok]);

        // Also verify triple-suffixed BINDGEN_EXTRA_CLANG_ARGS_* and CC_* resolve cleanly.
        let ext_sysroot = base.join("ext/sysroot");
        let ext_inc = base.join("ext/extra inc");
        let fake_cc = base.join("ext/bin/fake-cc");
        std::fs::create_dir_all(&ext_sysroot).unwrap();
        std::fs::create_dir_all(&ext_inc).unwrap();
        std::fs::create_dir_all(fake_cc.parent().unwrap()).unwrap();
        std::fs::write(&fake_cc, "#!/bin/sh\nexit 0\n").unwrap();
        let mut cross_env = BTreeMap::new();
        cross_env.insert(
            "CC_x86_64_unknown_linux_gnu".to_string(),
            fake_cc.display().to_string(),
        );
        cross_env.insert(
            "BINDGEN_EXTRA_CLANG_ARGS_x86_64_unknown_linux_gnu".to_string(),
            format!(
                "--sysroot=\"{}\" -idirafter \"{}\"",
                ext_sysroot.display(),
                ext_inc.display()
            ),
        );
        let cross_roots = collect_safe_external_ro_roots_with_homes(
            Purpose::Dev,
            None,
            &cross_env,
            "",
            &base,
            &home_root,
            &[canonicalize_simplified(&fake_home).unwrap()],
        )
        .roots;
        let canon_sysroot = canonicalize_simplified(&ext_sysroot).unwrap();
        let canon_inc = canonicalize_simplified(&ext_inc).unwrap();
        assert!(cross_roots.contains(&canon_sysroot), "{cross_roots:?}");
        assert!(cross_roots.contains(&canon_inc), "{cross_roots:?}");

        // Target-scoped platform SDK vars must NOT leak into unrelated host targets
        // (e.g. GitHub ubuntu-24.04 ANDROID_NDK_HOME / ANDROID_NDK_ROOT on Linux builds).
        let platform_env = BTreeMap::from([
            ("ANDROID_NDK_HOME".to_string(), "/ndk".to_string()),
            ("ANDROID_NDK_ROOT".to_string(), "/ndk-root".to_string()),
            ("IPHONEOS_DEPLOYMENT_TARGET".to_string(), "15.0".to_string()),
            ("SDKROOT".to_string(), "/sdk".to_string()),
        ]);
        assert!(
            collect_cross_script_env(
                Purpose::Dev,
                &platform_env,
                "x86_64-unknown-linux-gnu",
                "x86_64-unknown-linux-gnu",
            )
            .is_empty()
        );
        let android = collect_cross_script_env(
            Purpose::Dev,
            &platform_env,
            "x86_64-unknown-linux-gnu",
            "aarch64-linux-android",
        );
        assert_eq!(
            android.get("ANDROID_NDK_HOME").map(String::as_str),
            Some("/ndk")
        );
        assert_eq!(
            android.get("ANDROID_NDK_ROOT").map(String::as_str),
            Some("/ndk-root")
        );
        assert!(!android.contains_key("IPHONEOS_DEPLOYMENT_TARGET"));
        assert!(!android.contains_key("SDKROOT"));

        let ios = collect_cross_script_env(
            Purpose::Dev,
            &platform_env,
            "aarch64-apple-darwin",
            "aarch64-apple-ios",
        );
        assert_eq!(
            ios.get("IPHONEOS_DEPLOYMENT_TARGET").map(String::as_str),
            Some("15.0")
        );
        assert_eq!(ios.get("SDKROOT").map(String::as_str), Some("/sdk"));
        assert!(!ios.contains_key("ANDROID_NDK_HOME"));
    }
}
