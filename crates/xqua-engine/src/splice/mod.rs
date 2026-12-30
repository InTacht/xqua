//! Pure-Rust, zero-dependency reversible differential binary splicer.
//!
//! Dispatched early in `xqua-cli::main()` via `argv[0]` (`xqua-splice-cc` on
//! Unix, `xqua-splice-link.exe` on Windows (deliberately not ending in `ld` so
//! `rustc` preserves `Cc::Yes` / `Msvc` linker flavor), or `--xqua-internal-splice`.
//! Always starts warm splices from an immutable `baseline.bin` and fails closed
//! to the real linker on any unsupported construct.

pub(crate) mod elf;
pub(crate) mod macho;
pub(crate) mod pe;

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    time::UNIX_EPOCH,
};

use serde::{Deserialize, Serialize};
use xqua_cas::hash::{hash, hash_bytes, hex_encode};

const MAX_BASELINE_BYTES: u64 = 256 * 1024 * 1024;
const SPLICE_META_FILE: &str = "baseline.xqsp";
const SPLICE_BIN_FILE: &str = "baseline.bin";
const SPLICE_MAP_FILE: &str = "baseline.map";
const SPLICE_RESULT_FILE: &str = "last_result.json";

const ENV_REAL_LD: &str = "XQUA_LD_REAL";
const ENV_SPLICE_DIR: &str = "XQUA_LD_SPLICE_DIR";
const ENV_LD_MODE: &str = "XQUA_LD_MODE";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum BinaryFormat {
    Elf64,
    Macho64,
    Pe64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SpliceAction {
    Baseline,
    SplicedUnchanged,
    SplicedInplace,
    SplicedSegment,
    Fallback,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SpliceResult {
    pub(crate) action: SpliceAction,
    pub(crate) reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LeafObjRecord {
    pub(crate) obj_id: String,
    pub(crate) blake3: String,
    pub(crate) data_hash: String,
    #[serde(default)]
    pub(crate) rodata_hashes: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SymSlot {
    pub(crate) obj_id: String,
    pub(crate) name: String,
    pub(crate) global: bool,
    pub(crate) vaddr: u64,
    pub(crate) file_off: u64,
    pub(crate) size: u64,
    pub(crate) content_hash: String,
    pub(crate) has_lsda: bool,
    #[serde(default)]
    pub(crate) gc_stripped: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct BaselineMeta {
    pub(crate) v: u32,
    pub(crate) format: BinaryFormat,
    pub(crate) dep_fingerprint: String,
    pub(crate) baseline_blake3: String,
    pub(crate) out_bin_name: String,
    pub(crate) leaf_objs: Vec<LeafObjRecord>,
    pub(crate) global_syms: BTreeMap<String, SymSlot>,
    pub(crate) local_syms: BTreeMap<String, BTreeMap<String, SymSlot>>,
    pub(crate) all_defined_addrs: BTreeMap<String, u64>,
    pub(crate) plt_addrs: BTreeMap<String, u64>,
}

pub(crate) struct BaselineIndex {
    pub(crate) global_syms: BTreeMap<String, SymSlot>,
    pub(crate) local_syms: BTreeMap<(String, String), SymSlot>,
    pub(crate) all_defined_addrs: BTreeMap<String, u64>,
    pub(crate) plt_addrs: BTreeMap<String, u64>,
}

/// Extracted relocatable object representation shared across format backends.
#[derive(Clone, Debug)]
pub(crate) struct ParsedLeafObj {
    pub(crate) obj_id: String,
    pub(crate) blake3: String,
    pub(crate) functions: Vec<ParsedFunc>,
    pub(crate) rodata_blobs: BTreeMap<String, Vec<u8>>,
    pub(crate) rodata_hashes: BTreeMap<String, String>,
    pub(crate) non_text_rodata_refs: bool,
    pub(crate) data_hash: String,
    pub(crate) has_unsupported_sections: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedEhFrame {
    pub(crate) cie: Vec<u8>,
    pub(crate) fde: Vec<u8>,
    pub(crate) pc_begin_off: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedFunc {
    pub(crate) name: String,
    pub(crate) global: bool,
    pub(crate) code: Vec<u8>,
    pub(crate) relocs: Vec<ParsedReloc>,
    pub(crate) content_hash: String,
    pub(crate) has_lsda: bool,
    pub(crate) eh_frame: Option<ParsedEhFrame>,
}

#[derive(Clone, Debug)]
pub(crate) struct ParsedReloc {
    pub(crate) offset: u64,
    pub(crate) kind: u32,
    pub(crate) addend: i64,
    pub(crate) target_name: String,
    pub(crate) target_local: bool,
    pub(crate) target_section_data: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub(crate) struct ChangedFunc {
    pub(crate) obj_id: String,
    pub(crate) func: ParsedFunc,
    pub(crate) slot: SymSlot,
}

#[derive(Clone, Debug)]
pub(crate) struct SpliceOutput {
    pub(crate) bytes: Vec<u8>,
    pub(crate) action: SpliceAction,
}

/// Read the last recorded splicer outcome from `<splice_dir>/last_result.json`.
pub(crate) fn read_last_result(splice_dir: &Path) -> Option<SpliceResult> {
    let bytes = fs::read(splice_dir.join(SPLICE_RESULT_FILE)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Detect `xqua-splice-cc` / `xqua-splice-link` / `--xqua-internal-splice` and run.
pub fn dispatch_if_requested() {
    let raw: Vec<OsString> = std::env::args_os().collect();
    let Some(args) = detect_invocation(&raw) else {
        return;
    };
    let code = run_splice(&args);
    std::process::exit(code);
}

fn detect_invocation(raw: &[OsString]) -> Option<Vec<OsString>> {
    if let Some(arg0) = raw.first()
        && is_splice_arg0(arg0)
    {
        return Some(raw[1..].to_vec());
    }
    if raw.get(1).is_some_and(|a| a == "--xqua-internal-splice") {
        return Some(raw[2..].to_vec());
    }
    None
}

fn is_splice_arg0(arg0: &std::ffi::OsStr) -> bool {
    let Some(name) = Path::new(arg0).file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    #[cfg(windows)]
    {
        name.eq_ignore_ascii_case("xqua-splice-link")
            || name.eq_ignore_ascii_case("xqua-splice-link.exe")
            || name.eq_ignore_ascii_case("xqua-splice-cc")
            || name.eq_ignore_ascii_case("xqua-splice-cc.exe")
    }
    #[cfg(not(windows))]
    {
        matches!(name, "xqua-splice-cc" | "xqua-splice-link")
    }
}

fn run_splice(raw_args: &[OsString]) -> i32 {
    let Some(real_ld) = std::env::var_os(ENV_REAL_LD).filter(|v| !v.is_empty()) else {
        eprintln!("xqua-splice: {ENV_REAL_LD} is not set");
        return 127;
    };
    let real_path = PathBuf::from(&real_ld);
    if is_self_executable(&real_path) {
        eprintln!(
            "xqua-splice: refusing recursive invocation of {}",
            real_path.display()
        );
        return 127;
    }

    let splice_dir = std::env::var_os(ENV_SPLICE_DIR)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let mode = std::env::var(ENV_LD_MODE).unwrap_or_else(|_| "auto".to_string());
    let Some(splice_dir) = splice_dir else {
        return exec_real_ld(&real_path, raw_args, None);
    };

    let expanded = expand_response_files(raw_args);
    let Some(out_bin) = extract_output_bin(&expanded) else {
        return exec_real_ld(&real_path, raw_args, None);
    };

    let leaf_paths = collect_leaf_objects(&expanded);
    if leaf_paths.is_empty() {
        write_result(&splice_dir, SpliceAction::Fallback, Some("no_leaf_objects"));
        return exec_real_ld(&real_path, raw_args, None);
    }

    let dep_fp = compute_dep_fingerprint(&real_path, &expanded, &leaf_paths);
    let baseline_meta = load_baseline_meta(&splice_dir);

    if let Some(meta) = baseline_meta {
        let baseline_path = splice_dir.join(SPLICE_BIN_FILE);
        if meta.dep_fingerprint == dep_fp
            && let Ok(base_bytes) = fs::read(&baseline_path)
            && hex_encode(&hash_bytes("xqua/splice-bin/v1", &base_bytes)) == meta.baseline_blake3
        {
            match try_warm_splice(&meta, &base_bytes, &leaf_paths, &out_bin) {
                Ok(action) => {
                    write_result(&splice_dir, action, None);
                    return 0;
                }
                Err(reason) => {
                    if mode == "require" {
                        eprintln!("xqua-splice: --link-splice require refused fallback: {reason}");
                        write_result(&splice_dir, SpliceAction::Fallback, Some(&reason));
                        return 2;
                    }
                    let code = run_and_record_baseline(
                        &real_path,
                        raw_args,
                        &expanded,
                        &out_bin,
                        &leaf_paths,
                        &dep_fp,
                        &splice_dir,
                        Some(reason),
                    );
                    return code;
                }
            }
        }
    }

    run_and_record_baseline(
        &real_path,
        raw_args,
        &expanded,
        &out_bin,
        &leaf_paths,
        &dep_fp,
        &splice_dir,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_and_record_baseline(
    real_path: &Path,
    raw_args: &[OsString],
    expanded: &[OsString],
    out_bin: &Path,
    leaf_paths: &[PathBuf],
    dep_fp: &str,
    splice_dir: &Path,
    fallback_reason: Option<String>,
) -> i32 {
    let map_path = splice_dir.join(SPLICE_MAP_FILE);
    let is_msvc = is_msvc_style(expanded);
    let code = exec_real_ld(real_path, raw_args, is_msvc.then_some(map_path.as_path()));
    if code != 0 {
        write_result(
            splice_dir,
            SpliceAction::Fallback,
            fallback_reason.as_deref().or(Some("real_ld_failed")),
        );
        return code;
    }

    if let Err(reason) = capture_baseline(out_bin, leaf_paths, dep_fp, splice_dir, is_msvc) {
        write_result(
            splice_dir,
            SpliceAction::Fallback,
            fallback_reason.as_deref().or(Some(&reason)),
        );
        return 0;
    }

    if let Some(reason) = fallback_reason {
        write_result(splice_dir, SpliceAction::Fallback, Some(&reason));
    } else {
        write_result(splice_dir, SpliceAction::Baseline, None);
    }
    0
}

fn capture_baseline(
    out_bin: &Path,
    leaf_paths: &[PathBuf],
    dep_fp: &str,
    splice_dir: &Path,
    is_msvc: bool,
) -> std::result::Result<(), String> {
    let meta = fs::metadata(out_bin).map_err(|e| format!("stat_out_bin:{e}"))?;
    if !meta.is_file() || meta.len() > MAX_BASELINE_BYTES {
        return Err("baseline_too_large".into());
    }
    let bin_bytes = fs::read(out_bin).map_err(|e| format!("read_out_bin:{e}"))?;
    let format = detect_binary_format(&bin_bytes)?;
    let parsed_leaves = parse_all_leaves(format, leaf_paths)?;
    let map_bytes = if is_msvc {
        fs::read(splice_dir.join(SPLICE_MAP_FILE)).ok()
    } else {
        None
    };

    let idx = match format {
        BinaryFormat::Elf64 => elf::index_baseline(&bin_bytes, &parsed_leaves)?,
        BinaryFormat::Macho64 => macho::index_baseline(&bin_bytes, &parsed_leaves)?,
        BinaryFormat::Pe64 => pe::index_baseline(&bin_bytes, map_bytes.as_deref(), &parsed_leaves)?,
    };
    let (global_syms, local_syms_flat, all_defined_addrs, plt_addrs) = (
        idx.global_syms,
        idx.local_syms,
        idx.all_defined_addrs,
        idx.plt_addrs,
    );
    let mut local_syms: BTreeMap<String, BTreeMap<String, SymSlot>> = BTreeMap::new();
    for ((obj_id, name), slot) in local_syms_flat {
        local_syms.entry(obj_id).or_default().insert(name, slot);
    }

    let baseline_blake3 = hex_encode(&hash_bytes("xqua/splice-bin/v1", &bin_bytes));
    let leaf_objs = parsed_leaves
        .into_iter()
        .map(|l| LeafObjRecord {
            obj_id: l.obj_id,
            blake3: l.blake3,
            data_hash: l.data_hash,
            rodata_hashes: l.rodata_hashes,
        })
        .collect();
    let baseline_meta = BaselineMeta {
        v: 1,
        format,
        dep_fingerprint: dep_fp.to_string(),
        baseline_blake3,
        out_bin_name: out_bin
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("out")
            .to_string(),
        leaf_objs,
        global_syms,
        local_syms,
        all_defined_addrs,
        plt_addrs,
    };

    fs::create_dir_all(splice_dir).map_err(|e| format!("mkdir_splice:{e}"))?;
    write_atomic(
        &splice_dir.join(SPLICE_BIN_FILE),
        &bin_bytes,
        is_executable_format(format),
    )
    .map_err(|e| format!("write_baseline_bin:{e}"))?;
    let json = serde_json::to_vec(&baseline_meta).map_err(|e| format!("json:{e}"))?;
    write_atomic(&splice_dir.join(SPLICE_META_FILE), &json, false)
        .map_err(|e| format!("write_baseline_meta:{e}"))?;
    Ok(())
}

fn try_warm_splice(
    meta: &BaselineMeta,
    base_bytes: &[u8],
    leaf_paths: &[PathBuf],
    out_bin: &Path,
) -> std::result::Result<SpliceAction, String> {
    let parsed_leaves = parse_all_leaves(meta.format, leaf_paths)?;
    let new_records: Vec<LeafObjRecord> = parsed_leaves
        .iter()
        .map(|l| LeafObjRecord {
            obj_id: l.obj_id.clone(),
            blake3: l.blake3.clone(),
            data_hash: l.data_hash.clone(),
            rodata_hashes: l.rodata_hashes.clone(),
        })
        .collect();
    if new_records == meta.leaf_objs {
        write_atomic(out_bin, base_bytes, is_executable_format(meta.format))
            .map_err(|e| format!("write_out_bin:{e}"))?;
        return Ok(SpliceAction::SplicedUnchanged);
    }
    if parsed_leaves.len() != meta.leaf_objs.len() {
        return Err("data_section_changed".into());
    }
    for (leaf, base) in parsed_leaves.iter().zip(meta.leaf_objs.iter()) {
        if leaf.data_hash != base.data_hash {
            return Err("data_section_changed".into());
        }
    }

    let mut local_name_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for leaf in &parsed_leaves {
        for f in &leaf.functions {
            if !f.global {
                *local_name_counts.entry(f.name.as_str()).or_default() += 1;
            }
        }
    }
    let mut base_local_by_name: BTreeMap<&str, Vec<&SymSlot>> = BTreeMap::new();
    for by_name in meta.local_syms.values() {
        for (name, slot) in by_name {
            base_local_by_name
                .entry(name.as_str())
                .or_default()
                .push(slot);
        }
    }

    let mut new_globals = BTreeSet::new();
    let mut changed_funcs = Vec::new();
    let mut new_rodata: BTreeMap<(String, String), Vec<u8>> = BTreeMap::new();

    for leaf in &parsed_leaves {
        if let Some(reason) = &leaf.has_unsupported_sections {
            return Err(reason.clone());
        }
        for (k, v) in &leaf.rodata_blobs {
            new_rodata.insert((leaf.obj_id.clone(), k.clone()), v.clone());
        }
        for func in &leaf.functions {
            if func.global {
                new_globals.insert(func.name.clone());
            }
            let slot = if func.global {
                meta.global_syms.get(&func.name)
            } else {
                meta.local_syms
                    .get(&leaf.obj_id)
                    .and_then(|by_name| by_name.get(&func.name))
                    .or_else(|| {
                        (local_name_counts.get(func.name.as_str()).copied() == Some(1))
                            .then(|| {
                                base_local_by_name
                                    .get(func.name.as_str())
                                    .filter(|v| v.len() == 1)
                                    .map(|v| v[0])
                            })
                            .flatten()
                    })
            };
            let Some(slot) = slot else {
                return Err(format!("symbol_added:{}", func.name));
            };
            if slot.gc_stripped {
                if slot.content_hash != func.content_hash {
                    return Err(format!("gc_stripped_symbol_changed:{}", func.name));
                }
                continue;
            }
            if slot.content_hash != func.content_hash {
                if slot.has_lsda || func.has_lsda {
                    return Err(format!("unwind_lsda_changed:{}", func.name));
                }
                changed_funcs.push(ChangedFunc {
                    obj_id: leaf.obj_id.clone(),
                    func: func.clone(),
                    slot: slot.clone(),
                });
            }
        }
    }

    for g in meta.global_syms.keys() {
        if !new_globals.contains(g) {
            return Err(format!("symbol_removed:{g}"));
        }
    }

    if changed_funcs.is_empty() {
        // Non-code leaf metadata or data changed without matching a known function change.
        return Err("non_function_leaf_change".into());
    }

    for (leaf, base) in parsed_leaves.iter().zip(meta.leaf_objs.iter()) {
        if leaf.rodata_hashes == base.rodata_hashes {
            continue;
        }
        if leaf.non_text_rodata_refs {
            return Err("rodata_changed_non_text".into());
        }
        let mut changed_rodata_secs = BTreeSet::new();
        for (sec, hash) in &leaf.rodata_hashes {
            if base.rodata_hashes.get(sec) != Some(hash) {
                changed_rodata_secs.insert(sec.as_str());
            }
        }
        for sec in base.rodata_hashes.keys() {
            if !leaf.rodata_hashes.contains_key(sec) {
                changed_rodata_secs.insert(sec.as_str());
            }
        }
        let changed_fn_names: BTreeSet<&str> = changed_funcs
            .iter()
            .filter(|cf| cf.obj_id == leaf.obj_id)
            .map(|cf| cf.func.name.as_str())
            .collect();
        let mut referenced_by_changed = BTreeSet::new();
        for func in &leaf.functions {
            for r in &func.relocs {
                if changed_rodata_secs.contains(r.target_name.as_str()) {
                    if !changed_fn_names.contains(func.name.as_str()) {
                        return Err("rodata_changed_unchanged_fn".into());
                    }
                    referenced_by_changed.insert(r.target_name.as_str());
                }
            }
        }
        if changed_rodata_secs
            .iter()
            .any(|sec| !referenced_by_changed.contains(sec))
        {
            return Err("rodata_changed_unchanged_fn".into());
        }
    }

    let outcome = match meta.format {
        BinaryFormat::Elf64 => elf::splice(meta, base_bytes, &changed_funcs, &new_rodata)?,
        BinaryFormat::Macho64 => macho::splice(meta, base_bytes, &changed_funcs, &new_rodata)?,
        BinaryFormat::Pe64 => pe::splice(meta, base_bytes, &changed_funcs, &new_rodata)?,
    };

    write_atomic(out_bin, &outcome.bytes, is_executable_format(meta.format))
        .map_err(|e| format!("write_out_bin:{e}"))?;
    Ok(outcome.action)
}

fn parse_all_leaves(
    format: BinaryFormat,
    leaf_paths: &[PathBuf],
) -> std::result::Result<Vec<ParsedLeafObj>, String> {
    let mut out = Vec::with_capacity(leaf_paths.len());
    let mut aux_idx = 0usize;
    for path in leaf_paths {
        let bytes = fs::read(path).map_err(|e| format!("read_leaf:{e}"))?;
        let blake3 = hex_encode(&hash_bytes("xqua/splice-leaf/v1", &bytes));
        let stem = path.file_name().and_then(|n| n.to_str()).unwrap_or("leaf");
        let obj_id = stable_cgu_id(stem, &mut aux_idx);
        let parsed = match format {
            BinaryFormat::Elf64 => elf::parse_leaf(&obj_id, &blake3, &bytes)?,
            BinaryFormat::Macho64 => macho::parse_leaf(&obj_id, &blake3, &bytes)?,
            BinaryFormat::Pe64 => pe::parse_leaf(&obj_id, &blake3, &bytes)?,
        };
        out.push(parsed);
    }
    out.sort_by(|a, b| a.obj_id.cmp(&b.obj_id));
    Ok(out)
}

fn stable_cgu_id(file_name: &str, aux_idx: &mut usize) -> String {
    for sep in ["-cgu.", ".cgu."] {
        if let Some(pos) = file_name.find(sep) {
            let after = &file_name[pos + sep.len()..];
            let end = after.find('.').unwrap_or(after.len());
            let digits = &after[..end];
            if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
                return format!("cgu.{digits}");
            }
        }
    }
    let id = format!("aux.{aux_idx}");
    *aux_idx += 1;
    id
}

fn detect_binary_format(bytes: &[u8]) -> std::result::Result<BinaryFormat, String> {
    if bytes.len() >= 16 && &bytes[0..4] == b"\x7fELF" && bytes[4] == 2 && bytes[5] == 1 {
        return Ok(BinaryFormat::Elf64);
    }
    if bytes.len() >= 32 && u32::from_le_bytes(bytes[0..4].try_into().unwrap()) == 0xFEED_FACF {
        return Ok(BinaryFormat::Macho64);
    }
    if bytes.len() >= 64 && &bytes[0..2] == b"MZ" {
        return Ok(BinaryFormat::Pe64);
    }
    Err("unsupported_binary_format".into())
}

fn is_executable_format(format: BinaryFormat) -> bool {
    matches!(format, BinaryFormat::Elf64 | BinaryFormat::Macho64)
}

fn exec_real_ld(real_ld: &Path, raw_args: &[OsString], msvc_map: Option<&Path>) -> i32 {
    let mut cmd = Command::new(real_ld);
    cmd.args(raw_args);
    if let Some(map_path) = msvc_map {
        let mut arg = OsString::from("/MAP:");
        arg.push(map_path.as_os_str());
        cmd.arg(arg);
    }
    match cmd.status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(err) => {
            eprintln!("xqua-splice: failed to spawn {}: {err}", real_ld.display());
            127
        }
    }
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

fn is_msvc_style(args: &[OsString]) -> bool {
    args.iter().any(|a| {
        a.to_str().is_some_and(|s| {
            s.starts_with("/OUT:") || s.starts_with("-OUT:") || s.eq_ignore_ascii_case("/NOLOGO")
        })
    })
}

pub(crate) fn expand_response_files(args: &[OsString]) -> Vec<OsString> {
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        let Some(s) = arg.to_str() else {
            out.push(arg.clone());
            continue;
        };
        if let Some(path) = s.strip_prefix('@')
            && !path.is_empty()
            && let Ok(bytes) = fs::read(path)
        {
            let text = decode_response_bytes(&bytes);
            out.extend(split_response_args(&text).into_iter().map(OsString::from));
            continue;
        }
        out.push(arg.clone());
    }
    out
}

fn decode_response_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn split_response_args(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if c == '\\'
                    && q == '"'
                    && let Some(&next) = chars.peek()
                {
                    if next == '"' || next == '\\' {
                        cur.push(chars.next().unwrap());
                    } else {
                        cur.push(c);
                    }
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c.is_whitespace() {
                    if in_token {
                        out.push(std::mem::take(&mut cur));
                        in_token = false;
                    }
                } else if c == '"' || c == '\'' {
                    quote = Some(c);
                    in_token = true;
                } else if c == '\\'
                    && cfg!(unix)
                    && let Some(next) = chars.next()
                {
                    cur.push(next);
                    in_token = true;
                } else {
                    cur.push(c);
                    in_token = true;
                }
            }
        }
    }
    if in_token {
        out.push(cur);
    }
    out
}

fn extract_output_bin(args: &[OsString]) -> Option<PathBuf> {
    let mut i = 0;
    while i < args.len() {
        let Some(s) = args[i].to_str() else {
            i += 1;
            continue;
        };
        if s == "-o" {
            return args.get(i + 1).map(PathBuf::from);
        }
        if let Some(rest) = s.strip_prefix("-o")
            && !rest.is_empty()
        {
            return Some(PathBuf::from(rest));
        }
        if let Some(rest) = s.strip_prefix("/OUT:").or_else(|| s.strip_prefix("-OUT:"))
            && !rest.is_empty()
        {
            return Some(PathBuf::from(rest));
        }
        i += 1;
    }
    None
}

fn is_leaf_rcgu_obj(path: &str) -> bool {
    let file_name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    file_name.contains(".rcgu.") && (file_name.ends_with(".o") || file_name.ends_with(".obj"))
}

fn collect_leaf_objects(args: &[OsString]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for arg in args {
        let Some(s) = arg.to_str() else {
            continue;
        };
        if !s.starts_with('-') && is_leaf_rcgu_obj(s) {
            out.push(PathBuf::from(s));
        }
    }
    out.sort();
    out
}

fn normalize_rustc_temp_path(p: &Path) -> Option<String> {
    let comps: Vec<String> = p
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => s.to_str().map(str::to_string),
            _ => None,
        })
        .collect();
    for (idx, comp) in comps.iter().enumerate() {
        if comp.len() == 11
            && comp.starts_with("rustc")
            && comp[5..].bytes().all(|b| b.is_ascii_alphanumeric())
        {
            let rest = comps[idx + 1..].join("/");
            return Some(if rest.is_empty() {
                "<RUSTC_TMP>".to_string()
            } else {
                format!("<RUSTC_TMP>/{rest}")
            });
        }
    }
    None
}

fn hash_small_or_stat(parts: &mut Vec<Vec<u8>>, path: &Path, key: &[u8]) {
    parts.push(key.to_vec());
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_archive_or_shared =
        matches!(ext.as_str(), "rlib" | "a" | "lib" | "so" | "dylib" | "dll");
    if let Ok(meta) = fs::metadata(path) {
        if meta.is_file()
            && !is_archive_or_shared
            && meta.len() <= 2 * 1024 * 1024
            && let Ok(bytes) = fs::read(path)
        {
            parts.push(hash_bytes("xqua/splice-dep-file/v1", &bytes).to_vec());
            return;
        }
        parts.push(meta.len().to_le_bytes().to_vec());
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        parts.push(mtime.to_le_bytes().to_vec());
    }
}

fn hash_raw_dylib_dir(parts: &mut Vec<Vec<u8>>, dir: &Path, norm: &str) {
    parts.push(norm.as_bytes().to_vec());
    let mut entries = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file()
                && let Some(name) = p.file_name().and_then(|n| n.to_str())
                && let Ok(bytes) = fs::read(&p)
            {
                entries.push((
                    name.to_string(),
                    hash_bytes("xqua/splice-dep-file/v1", &bytes),
                ));
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, digest) in entries {
        parts.push(name.into_bytes());
        parts.push(digest.to_vec());
    }
}

fn compute_dep_fingerprint(
    real_ld: &Path,
    expanded: &[OsString],
    leaf_paths: &[PathBuf],
) -> String {
    let leaf_set: BTreeSet<&Path> = leaf_paths.iter().map(PathBuf::as_path).collect();
    let mut parts: Vec<Vec<u8>> = Vec::new();
    parts.push(real_ld.to_string_lossy().as_bytes().to_vec());
    if let Ok(meta) = fs::metadata(real_ld) {
        parts.push(meta.len().to_le_bytes().to_vec());
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        parts.push(mtime.to_le_bytes().to_vec());
    }
    let mut i = 0usize;
    while i < expanded.len() {
        let s = expanded[i].to_string_lossy();
        if s == "-o" {
            i += 2;
            continue;
        }
        if s.starts_with("-o") || s.starts_with("/OUT:") || s.starts_with("-OUT:") {
            i += 1;
            continue;
        }
        if !s.starts_with('-') && leaf_set.contains(Path::new(s.as_ref())) {
            i += 1;
            continue;
        }
        if s == "-L"
            && let Some(dir_os) = expanded.get(i + 1)
        {
            let dir_s = dir_os.to_string_lossy();
            let dir_p = Path::new(dir_s.as_ref());
            if let Some(norm) = normalize_rustc_temp_path(dir_p)
                && norm == "<RUSTC_TMP>/raw-dylibs"
            {
                parts.push(b"-L".to_vec());
                hash_raw_dylib_dir(&mut parts, dir_p, &norm);
                i += 2;
                continue;
            }
        }
        if let Some((prefix, dir_s)) = s
            .strip_prefix("-L")
            .map(|d| ("-L", d))
            .or_else(|| s.strip_prefix("/LIBPATH:").map(|d| ("/LIBPATH:", d)))
            .or_else(|| s.strip_prefix("-LIBPATH:").map(|d| ("-LIBPATH:", d)))
            && !dir_s.is_empty()
        {
            let dir_p = Path::new(dir_s);
            if let Some(norm) = normalize_rustc_temp_path(dir_p)
                && norm == "<RUSTC_TMP>/raw-dylibs"
            {
                parts.push(prefix.as_bytes().to_vec());
                hash_raw_dylib_dir(&mut parts, dir_p, &norm);
                i += 1;
                continue;
            }
        }
        if let Some((prefix, file_s)) = s
            .strip_prefix("-Wl,--version-script=")
            .map(|p| ("-Wl,--version-script=", p))
            .or_else(|| {
                s.strip_prefix("-Wl,-exported_symbols_list,")
                    .map(|p| ("-Wl,-exported_symbols_list,", p))
            })
            .or_else(|| s.strip_prefix("/DEF:").map(|p| ("/DEF:", p)))
        {
            parts.push(prefix.as_bytes().to_vec());
            let fp = Path::new(file_s);
            let key = normalize_rustc_temp_path(fp).unwrap_or_else(|| file_s.to_string());
            hash_small_or_stat(&mut parts, fp, key.as_bytes());
            i += 1;
            continue;
        }
        let candidate = Path::new(s.as_ref());
        if let Some(norm) = normalize_rustc_temp_path(candidate) {
            if candidate.is_file() {
                if let Ok(bytes) = fs::read(candidate) {
                    parts.push(norm.into_bytes());
                    parts.push(hash_bytes("xqua/splice-dep-file/v1", &bytes).to_vec());
                    i += 1;
                    continue;
                }
            } else if candidate.is_dir() && norm == "<RUSTC_TMP>/raw-dylibs" {
                hash_raw_dylib_dir(&mut parts, candidate, &norm);
                i += 1;
                continue;
            }
        }
        if candidate.is_file() {
            hash_small_or_stat(&mut parts, candidate, s.as_bytes());
        } else {
            parts.push(s.as_bytes().to_vec());
        }
        i += 1;
    }
    let slices: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    hex_encode(&hash("xqua/splice-dep-fp/v1", &slices))
}

fn load_baseline_meta(splice_dir: &Path) -> Option<BaselineMeta> {
    let bytes = fs::read(splice_dir.join(SPLICE_META_FILE)).ok()?;
    let meta: BaselineMeta = serde_json::from_slice(&bytes).ok()?;
    (meta.v == 1).then_some(meta)
}

fn write_result(splice_dir: &Path, action: SpliceAction, reason: Option<&str>) {
    let _ = fs::create_dir_all(splice_dir);
    let res = SpliceResult {
        action,
        reason: reason.map(str::to_string),
    };
    if let Ok(json) = serde_json::to_vec(&res) {
        let _ = write_atomic(&splice_dir.join(SPLICE_RESULT_FILE), &json, false);
    }
}

fn write_atomic(dest: &Path, bytes: &[u8], executable: bool) -> std::io::Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".xqua-splice-{}-{}.tmp",
        std::process::id(),
        dest.file_name().and_then(|n| n.to_str()).unwrap_or("out")
    ));
    let res = (|| {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        #[cfg(unix)]
        if executable {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o755));
        }
        #[cfg(not(unix))]
        let _ = executable;
        drop(f);
        xqua_os::Host::real().fs.rename(&tmp, dest)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

pub(crate) fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(off..off + 2)?.try_into().ok()?,
    ))
}

pub(crate) fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(off..off + 4)?.try_into().ok()?,
    ))
}

pub(crate) fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(off..off + 8)?.try_into().ok()?,
    ))
}

pub(crate) fn read_i32_le(bytes: &[u8], off: usize) -> Option<i32> {
    Some(i32::from_le_bytes(
        bytes.get(off..off + 4)?.try_into().ok()?,
    ))
}

pub(crate) fn read_i64_le(bytes: &[u8], off: usize) -> Option<i64> {
    Some(i64::from_le_bytes(
        bytes.get(off..off + 8)?.try_into().ok()?,
    ))
}

pub(crate) fn read_cstr(table: &[u8], off: usize) -> String {
    let Some(tail) = table.get(off..) else {
        return String::new();
    };
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    String::from_utf8_lossy(&tail[..end]).into_owned()
}

pub(crate) fn align_up(val: u64, align: u64) -> u64 {
    if align <= 1 {
        val
    } else {
        (val + align - 1) & !(align - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_file_expansion_handles_utf8_and_utf16le() {
        let tmp = std::env::temp_dir().join(format!("xqua-splice-rsp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let rsp8 = tmp.join("args8.rsp");
        fs::write(&rsp8, b"\"/path with space/a.rcgu.o\" -o \"out bin\"\n").unwrap();
        let expanded8 = expand_response_files(&[OsString::from(format!("@{}", rsp8.display()))]);
        assert_eq!(
            expanded8,
            vec![
                OsString::from("/path with space/a.rcgu.o"),
                OsString::from("-o"),
                OsString::from("out bin"),
            ]
        );

        let rsp16 = tmp.join("args16.rsp");
        let mut bytes16 = vec![0xFFu8, 0xFEu8];
        for u in "\"foo.rcgu.obj\" /OUT:\"app.exe\"".encode_utf16() {
            bytes16.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(&rsp16, &bytes16).unwrap();
        let expanded16 = expand_response_files(&[OsString::from(format!("@{}", rsp16.display()))]);
        assert_eq!(
            expanded16,
            vec![
                OsString::from("foo.rcgu.obj"),
                OsString::from("/OUT:app.exe")
            ]
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn dep_fingerprint_changes_when_non_rcgu_object_edits() {
        let tmp = std::env::temp_dir().join(format!("xqua-splice-fp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let fake_ld = tmp.join("ld");
        fs::write(&fake_ld, b"ld").unwrap();
        let extra_o = tmp.join("helper.o");
        fs::write(&extra_o, b"v1").unwrap();
        let leaf = tmp.join("app.rcgu.o");
        fs::write(&leaf, b"leaf").unwrap();

        let args = vec![
            OsString::from(&leaf),
            OsString::from(&extra_o),
            OsString::from("-o"),
            OsString::from(tmp.join("app")),
        ];
        let fp1 = compute_dep_fingerprint(&fake_ld, &args, std::slice::from_ref(&leaf));
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&extra_o, b"v2-longer").unwrap();
        let fp2 = compute_dep_fingerprint(&fake_ld, &args, &[leaf]);
        assert_ne!(fp1, fp2);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn dep_fingerprint_stable_across_rustc_temp_dirs() {
        let tmp = std::env::temp_dir().join(format!("xqua-splice-rtmp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let dir1 = tmp.join("rustcAbCd12");
        let dir2 = tmp.join("rustcXyZ987");
        fs::create_dir_all(dir1.join("raw-dylibs")).unwrap();
        fs::create_dir_all(dir2.join("raw-dylibs")).unwrap();
        let fake_ld = tmp.join("ld");
        fs::write(&fake_ld, b"ld").unwrap();
        let sym1 = dir1.join("symbols.o");
        let sym2 = dir2.join("symbols.o");
        fs::write(&sym1, b"same-symbols-bytes").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&sym2, b"same-symbols-bytes").unwrap();
        let leaf = tmp.join("app.rcgu.o");
        fs::write(&leaf, b"leaf").unwrap();

        let args1 = vec![
            OsString::from(&sym1),
            OsString::from(&leaf),
            OsString::from("-L"),
            OsString::from(dir1.join("raw-dylibs")),
            OsString::from("-o"),
            OsString::from(tmp.join("app")),
        ];
        let args2 = vec![
            OsString::from(&sym2),
            OsString::from(&leaf),
            OsString::from("-L"),
            OsString::from(dir2.join("raw-dylibs")),
            OsString::from("-o"),
            OsString::from(tmp.join("app")),
        ];
        let fp1 = compute_dep_fingerprint(&fake_ld, &args1, std::slice::from_ref(&leaf));
        let fp2 = compute_dep_fingerprint(&fake_ld, &args2, std::slice::from_ref(&leaf));
        assert_eq!(fp1, fp2);

        fs::write(&sym2, b"different-symbols").unwrap();
        let fp3 = compute_dep_fingerprint(&fake_ld, &args2, &[leaf]);
        assert_ne!(fp1, fp3);
        let _ = fs::remove_dir_all(&tmp);
    }
}
