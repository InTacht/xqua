//! Sandboxed Lean 4 formal verification, whole-workspace axiom auditing, and CAS `.olean` cache.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::ErrorKind,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use serde_json::Value;
use xqua_build::{
    CaptureClock, ProcessOutcome, ReadPatch, ReadPatchVerification, RelPath,
    TracedEphemeralOutcome, default_env, hash_dir_listing, hash_regular_file_blob, tree_from_paths,
    truncate_utf8_bytes, verify_read_patch,
};
use xqua_cas::{
    BlobKey, Cas, TreeHash, canonical_json,
    hash::{hash, hex_encode},
};
use xqua_eco_rust::{RealProbe, check_lean_locked, read_lean_toolchain_file, resolve_lean};
use xqua_home::Home;
use xqua_os::{
    Error, Fs, Host, ReadPatchBackend, ReadPatchMode, ReadPatchStatus, Result, SandboxMode,
    SandboxStatus, is_enforced_sandbox_label, probe_read_patch,
};
use xqua_workspace::ProveFormalSpec;

use crate::{
    corpus::record_formal_certificate,
    model::{
        FormalCertificateRecord, FormalIndexEntry, FormalReport, FormalRunOptions, LeanGoalExcerpt,
        MAX_GOAL_EXCERPT_BYTES, MAX_GOAL_EXCERPTS, ProveEnv, materialize_prove_read_patch,
        run_traced_with_timeout,
    },
    promote::{
        atomic_write_same_parent, check_rel_path_symlinks_and_containment,
        validate_workspace_rel_path,
    },
};

const FORMAL_CERT_SCHEMA: &str = "xqua.prove_formal.v1";
const LEAN_BUILD_TIMEOUT_MS: u64 = 300_000;

/// Parsed result of the ephemeral `_XquaAxiomAudit.lean` JSON output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeanAuditOutcome {
    pub theorems_verified: Vec<String>,
    pub axioms_used: Vec<String>,
    pub sorry_count: u32,
}

#[derive(Debug, Deserialize)]
struct AuditJson {
    #[serde(default)]
    schema: Option<String>,
    #[serde(default)]
    declarations: Vec<AuditDeclaration>,
}

#[derive(Debug, Deserialize)]
struct AuditDeclaration {
    name: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    axioms: Vec<String>,
    #[serde(default)]
    is_unsafe: bool,
    #[serde(default)]
    implemented_by: bool,
}

/// Parse and strictly validate the JSON emitted by `_XquaAxiomAudit.lean` via `XQUA_PROVE_AUDIT_OUT`.
pub fn parse_and_audit_lean_json(
    bytes: &[u8],
    forbid_sorry: bool,
    allowed_axioms: &[String],
) -> Result<LeanAuditOutcome> {
    let parsed: AuditJson = serde_json::from_slice(bytes).map_err(|e| {
        Error::invariant(
            "prove.formal_failed",
            format!("invalid Lean axiom audit JSON: {e}"),
        )
    })?;
    if let Some(schema) = &parsed.schema
        && schema != "xqua.lean_audit.v1"
    {
        return Err(Error::invariant(
            "prove.formal_failed",
            format!("unexpected Lean axiom audit schema {schema:?}"),
        ));
    }

    let allowed: BTreeSet<&str> = allowed_axioms.iter().map(String::as_str).collect();
    let mut theorems_verified: BTreeSet<String> = BTreeSet::new();
    let mut axioms_used: BTreeSet<String> = BTreeSet::new();
    let mut sorry_count = 0u32;

    for decl in &parsed.declarations {
        if decl.is_unsafe || decl.implemented_by {
            return Err(Error::invariant(
                "prove.lean_unsafe_or_implemented_by",
                format!(
                    "Lean declaration {:?} uses `unsafe` or `@[implemented_by]`",
                    decl.name
                ),
            ));
        }
        for ax in &decl.axioms {
            let is_sorry = ax == "sorryAx" || ax.ends_with(".sorryAx");
            if is_sorry {
                sorry_count = sorry_count.saturating_add(1);
                if forbid_sorry {
                    return Err(Error::invariant(
                        "prove.lean_sorry_detected",
                        format!("Lean declaration {:?} uses `sorryAx`", decl.name),
                    ));
                }
                axioms_used.insert(ax.clone());
                continue;
            }
            axioms_used.insert(ax.clone());
            if !allowed.contains(ax.as_str()) {
                return Err(Error::invariant(
                    "prove.lean_untracked_axiom",
                    format!(
                        "Lean declaration {:?} uses untracked axiom {:?}",
                        decl.name, ax
                    ),
                ));
            }
        }
        let is_theorem = decl
            .kind
            .as_deref()
            .is_none_or(|k| matches!(k, "thm" | "theorem"));
        if is_theorem {
            theorems_verified.insert(decl.name.clone());
        }
    }

    Ok(LeanAuditOutcome {
        theorems_verified: theorems_verified.into_iter().collect(),
        axioms_used: axioms_used.into_iter().collect(),
        sorry_count,
    })
}

fn resolve_lake_dir(fs: &dyn Fs, ws_root: &Path, raw: Option<&str>) -> Result<(String, PathBuf)> {
    match raw.map(str::trim) {
        None | Some("") | Some(".") => Ok((".".to_string(), ws_root.to_path_buf())),
        Some(dir) => {
            let rel = validate_workspace_rel_path(dir)?;
            let canon_root = fs
                .canonicalize(ws_root)
                .map_err(|e| Error::from_io("prove.ws_root", e))?;
            check_rel_path_symlinks_and_containment(fs, ws_root, &canon_root, rel.as_str())?;
            let abs = ws_root.join(rel.as_str());
            Ok((rel.as_str().to_string(), abs))
        }
    }
}

fn verify_contained_symlink(
    fs: &dyn Fs,
    path: &Path,
    canon_base: &Path,
    base_label: &Path,
) -> Result<()> {
    let target = fs.canonicalize(path).map_err(|_| {
        Error::invariant(
            "prove.symlink_refused",
            format!(
                "broken or escaping symlink {} under {}",
                path.display(),
                base_label.display()
            ),
        )
    })?;
    if !target.starts_with(canon_base) {
        return Err(Error::invariant(
            "prove.symlink_refused",
            format!(
                "symlink {} escapes {}",
                path.display(),
                base_label.display()
            ),
        ));
    }
    Ok(())
}

fn collect_lake_inputs_and_modules(
    fs: &dyn Fs,
    lake_dir: &Path,
    src_dir_prefix: Option<&str>,
    extra_targets: &[String],
) -> Result<(Vec<RelPath>, Vec<String>)> {
    let canon_lake = fs
        .canonicalize(lake_dir)
        .map_err(|e| Error::from_io("prove.lake_dir", e))?;

    let mut rel_paths: BTreeSet<String> = BTreeSet::new();
    let mut modules: BTreeSet<String> = BTreeSet::new();
    for target in extra_targets {
        let trimmed = target.trim();
        if !trimmed.is_empty() {
            modules.insert(trimmed.to_string());
        }
    }

    let mut stack = vec![lake_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries = fs
            .read_dir(&dir)
            .map_err(|e| Error::from_io("prove.lake_walk", e))?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            if entry.name == "." || entry.name == ".." || entry.name == ".git" {
                continue;
            }
            let child = dir.join(&entry.name);
            let rel_path = child
                .strip_prefix(lake_dir)
                .map_err(|_| Error::invariant("prove.lake_walk", "path left lake_dir"))?;
            let rel_str = rel_path.to_string_lossy().replace('\\', "/");

            if rel_str == ".lake/build" || rel_str.starts_with(".lake/build/") {
                continue;
            }

            if fs.is_symlink(&child).unwrap_or(false) {
                verify_contained_symlink(fs, &child, &canon_lake, lake_dir)?;
            }

            if entry.is_dir {
                stack.push(child);
                continue;
            }

            let is_root_cfg = matches!(
                rel_str.as_str(),
                "lakefile.toml" | "lakefile.lean" | "lake-manifest.json" | "lean-toolchain"
            );
            let is_lean_src = rel_str.ends_with(".lean");
            let is_vendored_pkg = rel_str.starts_with(".lake/packages/");

            if is_root_cfg || is_lean_src || is_vendored_pkg {
                rel_paths.insert(rel_str.clone());
            }

            if is_lean_src
                && !rel_str.starts_with(".lake/")
                && rel_str != "lakefile.lean"
                && !rel_str.starts_with("_XquaAxiomAudit")
            {
                let stripped = rel_str.strip_suffix(".lean").unwrap_or(&rel_str);
                let without_src = match src_dir_prefix {
                    Some(prefix) if !prefix.is_empty() => stripped
                        .strip_prefix(&format!("{prefix}/"))
                        .unwrap_or(stripped),
                    _ => stripped,
                };
                let mod_name = without_src.replace('/', ".");
                if !mod_name.is_empty() {
                    modules.insert(mod_name);
                }
            }
        }
    }

    let parsed_rels = rel_paths
        .into_iter()
        .map(RelPath::parse)
        .collect::<Result<Vec<_>>>()?;
    Ok((parsed_rels, modules.into_iter().collect()))
}

fn detect_src_dir(fs: &dyn Fs, lake_dir: &Path) -> Option<String> {
    let toml_path = lake_dir.join("lakefile.toml");
    if let Ok(bytes) = fs.read(&toml_path)
        && let Ok(text) = std::str::from_utf8(&bytes)
    {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("srcDir") {
                let rest = rest.trim_start();
                if let Some(val) = rest.strip_prefix('=') {
                    let clean = val
                        .trim()
                        .trim_matches('"')
                        .trim_matches('\'')
                        .trim_matches('/');
                    if !clean.is_empty() && clean != "." {
                        return Some(clean.to_string());
                    }
                }
            }
        }
    }
    None
}

fn stage_clean_lake_work(fs: &dyn Fs, src_dir: &Path, dst_dir: &Path) -> Result<()> {
    let canon_src = fs
        .canonicalize(src_dir)
        .map_err(|e| Error::from_io("prove.lake_stage", e))?;
    let _ = fs.remove_dir_all(dst_dir);
    fs.create_dir_all(dst_dir)
        .map_err(|e| Error::from_io("prove.lake_stage", e))?;

    let mut stack = vec![src_dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let mut entries = fs
            .read_dir(&cur)
            .map_err(|e| Error::from_io("prove.lake_stage", e))?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            if entry.name == "." || entry.name == ".." || entry.name == ".git" {
                continue;
            }
            let abs_src = cur.join(&entry.name);
            let rel = abs_src
                .strip_prefix(src_dir)
                .map_err(|_| Error::invariant("prove.lake_stage", "path left lake_dir"))?;
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if rel_str == ".lake/build" || rel_str.starts_with(".lake/build/") {
                continue;
            }

            if fs.is_symlink(&abs_src).unwrap_or(false) {
                verify_contained_symlink(fs, &abs_src, &canon_src, src_dir)?;
            }

            let abs_dst = dst_dir.join(rel);
            if entry.is_dir {
                fs.create_dir_all(&abs_dst)
                    .map_err(|e| Error::from_io("prove.lake_stage", e))?;
                stack.push(abs_src);
            } else {
                if let Some(parent) = abs_dst.parent() {
                    fs.create_dir_all(parent)
                        .map_err(|e| Error::from_io("prove.lake_stage", e))?;
                }
                let bytes = fs
                    .read(&abs_src)
                    .map_err(|e| Error::from_io("prove.lake_stage", e))?;
                fs.write_new(&abs_dst, &bytes, xqua_os::FileMode::Private)
                    .map_err(|e| Error::from_io("prove.lake_stage", e))?;
            }
        }
    }
    Ok(())
}

fn frame_list(items: &[String]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&(items.len() as u64).to_le_bytes());
    for item in items {
        buf.extend_from_slice(&(item.len() as u64).to_le_bytes());
        buf.extend_from_slice(item.as_bytes());
    }
    buf
}

#[allow(clippy::too_many_arguments)]
fn compute_formal_action_key(
    host_triple: &str,
    lean_hash: &str,
    lake_hash: &str,
    lib_digest: &str,
    lake_dir_rel: &str,
    input_tree: &TreeHash,
    lean_targets: &[String],
    forbid_sorry: bool,
    allowed_axioms: &[String],
    sandbox: SandboxMode,
    read_patch: ReadPatchMode,
) -> String {
    let mut sorted_targets = lean_targets.to_vec();
    sorted_targets.sort();
    sorted_targets.dedup();
    let mut sorted_axioms = allowed_axioms.to_vec();
    sorted_axioms.sort();
    sorted_axioms.dedup();

    let schema_ver = 1u32.to_le_bytes();
    let targets_buf = frame_list(&sorted_targets);
    let forbid_byte = [u8::from(forbid_sorry)];
    let axioms_buf = frame_list(&sorted_axioms);

    hex_encode(&hash(
        "xqua/prove-formal/v1",
        &[
            &schema_ver,
            host_triple.as_bytes(),
            lean_hash.as_bytes(),
            lake_hash.as_bytes(),
            lib_digest.as_bytes(),
            lake_dir_rel.as_bytes(),
            input_tree.as_str().as_bytes(),
            &targets_buf,
            &forbid_byte,
            &axioms_buf,
            sandbox.as_str().as_bytes(),
            b"net=false",
            read_patch.as_str().as_bytes(),
        ],
    ))
}

fn materialize_olean_tree(
    cas: &Cas<'_>,
    fs: &dyn Fs,
    lake_dir_abs: &Path,
    olean_tree_hex: &str,
) -> Result<()> {
    let tree_hash = TreeHash::parse(olean_tree_hex)?;
    let manifest_bytes = cas.get_tree(&tree_hash)?;
    let manifest: Value = serde_json::from_slice(&manifest_bytes).map_err(|e| {
        Error::invariant(
            "cas.corrupt",
            format!("corrupt .olean tree manifest {olean_tree_hex}: {e}"),
        )
    })?;
    let entries = manifest
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::invariant("cas.corrupt", "tree manifest missing entries"))?;

    let canon_lake = fs
        .canonicalize(lake_dir_abs)
        .map_err(|e| Error::from_io("prove.materialize_olean", e))?;
    let base_rel = ".lake/build/lib/lean";
    check_rel_path_symlinks_and_containment(fs, lake_dir_abs, &canon_lake, base_rel)?;

    for entry in entries {
        let Some(path) = entry.get("path").and_then(Value::as_str) else {
            continue;
        };
        if entry.get("kind").and_then(Value::as_str) != Some("file") {
            continue;
        }
        let rel_entry = validate_workspace_rel_path(path)?;
        let full_rel = format!("{base_rel}/{}", rel_entry.as_str());
        check_rel_path_symlinks_and_containment(fs, lake_dir_abs, &canon_lake, &full_rel)?;
        let blob_str = entry
            .get("blob")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invariant("cas.corrupt", "file entry missing blob"))?;
        let blob_key = BlobKey::parse(blob_str)?;
        let bytes = cas.get_blob(&blob_key)?;
        let dst = lake_dir_abs.join(&full_rel);
        atomic_write_same_parent(fs, &dst, &bytes)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn try_replay_cached_formal(
    cas: &Cas<'_>,
    fs: &dyn Fs,
    env: &ProveEnv,
    formal_key: &str,
    lake_dir_rel: &str,
    lake_dir_abs: &Path,
    spec: &ProveFormalSpec,
    opts: &FormalRunOptions,
    assumptions: &[String],
) -> Result<Option<FormalReport>> {
    if opts.no_cache || env.read_patch == ReadPatchMode::Off {
        return Ok(None);
    }
    if probe_read_patch().backend != ReadPatchBackend::SeccompTraceV1 {
        return Ok(None);
    }
    let record_bytes = match cas.get_record(formal_key) {
        Ok(bytes) => bytes,
        Err(err) if err.code == "cas.record_missing" => return Ok(None),
        Err(err) => return Err(err),
    };
    let record: FormalCertificateRecord = match serde_json::from_slice(&record_bytes) {
        Ok(rec) => rec,
        Err(_) => return Ok(None),
    };
    if record.schema != FORMAL_CERT_SCHEMA
        || record.v != 1
        || record.kind != "formal_cert"
        || record.key != formal_key
        || record.sorry_count != 0
        || !record.untracked_axioms.is_empty()
        || record.read_patch_status != "verified"
        || record.read_patch_backend != ReadPatchBackend::SeccompTraceV1.label()
        || !record.net_enforced
    {
        return Ok(None);
    }
    if env.sandbox == SandboxMode::Require && !is_enforced_sandbox_label(&record.sandbox) {
        return Ok(None);
    }

    let rp_key = match BlobKey::parse(&record.read_patch_blob) {
        Ok(k) => k,
        Err(_) => return Ok(None),
    };
    let rp_bytes = match cas.get_blob(&rp_key) {
        Ok(b) => b,
        Err(_) => return Ok(None),
    };
    let patch: ReadPatch = match serde_json::from_slice(&rp_bytes) {
        Ok(p) => p,
        Err(_) => return Ok(None),
    };
    if patch.outside_root
        || patch.racy
        || patch.unexpected_writes
        || patch.network_attempts
        || patch.nondet_probes
    {
        return Ok(None);
    }
    let verification = verify_read_patch(
        lake_dir_abs,
        &patch,
        &mut |p| hash_regular_file_blob(p),
        &mut |p| match hash_dir_listing(p)? {
            xqua_build::DirDigestResult::Digest(d) => Ok(Some(d)),
            xqua_build::DirDigestResult::Truncated => Ok(None),
        },
    )?;
    if verification != ReadPatchVerification::Fresh {
        return Ok(None);
    }

    let olean_tree = match TreeHash::parse(&record.olean_tree) {
        Ok(t) => t,
        Err(_) => return Ok(None),
    };
    if cas.get_tree(&olean_tree).is_err() {
        return Ok(None);
    }
    let audit_key = match BlobKey::parse(&record.audit_blob) {
        Ok(k) => k,
        Err(_) => return Ok(None),
    };
    let log_key = match BlobKey::parse(&record.log_blob) {
        Ok(k) => k,
        Err(_) => return Ok(None),
    };
    if cas.get_blob(&audit_key).is_err() || cas.get_blob(&log_key).is_err() {
        return Ok(None);
    }

    if opts.materialize_olean {
        materialize_olean_tree(cas, fs, lake_dir_abs, &record.olean_tree)?;
    }

    let mut unverified = Vec::new();
    if record.theorems_verified.is_empty() && !spec.lean_targets.is_empty() {
        unverified.push("formal:zero_theorems_audited".to_string());
    }

    Ok(Some(FormalReport {
        lean_configured: true,
        lean_available: true,
        lean_passed: true,
        replayed: true,
        toolchain: Some(record.toolchain),
        lake_dir: Some(lake_dir_rel.to_string()),
        targets: record.targets,
        theorems_verified_count: record.theorems_verified.len(),
        theorems_verified: record.theorems_verified,
        axioms_used: record.axioms_used,
        sorry_count: record.sorry_count,
        untracked_axioms: Vec::new(),
        cert_record: Some(formal_key.to_string()),
        olean_tree: Some(record.olean_tree),
        audit_blob: Some(record.audit_blob),
        log_blob: Some(record.log_blob),
        read_patch_blob: Some(record.read_patch_blob),
        read_patch_status: record.read_patch_status,
        read_patch_backend: record.read_patch_backend,
        sandbox: record.sandbox,
        net_enforced: record.net_enforced,
        goal_excerpts: Vec::new(),
        assumptions: assumptions.to_vec(),
        unverified,
        rust_formal: None,
        duration_ms: 0,
    }))
}

fn render_axiom_audit_lean(modules: &[String]) -> String {
    let mut out = String::from("import Lean\n");
    for m in modules {
        out.push_str(&format!("import {m}\n"));
    }
    out.push_str(
        r#"
open Lean Elab Command in
#eval show CommandElabM Unit from do
  let some outPath ← IO.getEnv "XQUA_PROVE_AUDIT_OUT"
    | throwError "missing XQUA_PROVE_AUDIT_OUT"
  let env ← getEnv
  let targetNames : Array String := #[
"#,
    );
    for (idx, m) in modules.iter().enumerate() {
        if idx > 0 {
            out.push_str(",\n");
        }
        out.push_str(&format!("    \"{m}\""));
    }
    out.push_str(
        r#"
  ]
  let mut decls : Array Json := #[]
  for (name, cinfo) in env.constants.toList do
    if name.isInternal then
      continue
    let inScope := match env.getModuleIdxFor? name with
      | some modIdx =>
        let modName := (env.allImportedModuleNames.getD modIdx.toNat Name.anonymous).toString
        targetNames.isEmpty || targetNames.contains modName
      | none => true
    if !inScope then
      continue
    let kind := match cinfo with
      | .thmInfo _ => "thm"
      | .defnInfo _ => "def"
      | .opaqueInfo _ => "opaque"
      | .axiomInfo _ => "axiom"
      | _ => "other"
    let axioms ← liftCoreM (Lean.collectAxioms name)
    let axJson := Json.arr (axioms.map (fun a => Json.str a.toString))
    let isUnsafe := cinfo.isUnsafe
    let implementedBy := (Lean.Compiler.getImplementedBy? env name).isSome
    decls := decls.push (Json.mkObj [
      ("name", Json.str name.toString),
      ("kind", Json.str kind),
      ("axioms", axJson),
      ("is_unsafe", Json.bool isUnsafe),
      ("implemented_by", Json.bool implementedBy)
    ])
  let payload := Json.mkObj [
    ("schema", Json.str "xqua.lean_audit.v1"),
    ("declarations", Json.arr decls)
  ]
  IO.FS.writeFile ⟨outPath⟩ payload.compress
"#,
    );
    out
}

fn extract_goal_excerpts(stdout: &[u8], stderr: &[u8]) -> Vec<LeanGoalExcerpt> {
    let mut excerpts = Vec::new();
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(stderr),
        String::from_utf8_lossy(stdout)
    );
    for line in combined.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("error:") || trimmed.contains("unsolved goals") {
            let (file, line_no) = parse_lean_loc(trimmed);
            excerpts.push(LeanGoalExcerpt {
                file,
                line: line_no,
                declaration: None,
                excerpt: truncate_utf8_bytes(trimmed, MAX_GOAL_EXCERPT_BYTES),
            });
            if excerpts.len() >= MAX_GOAL_EXCERPTS {
                break;
            }
        }
    }
    if excerpts.is_empty() {
        let fallback = combined.trim();
        if !fallback.is_empty() {
            excerpts.push(LeanGoalExcerpt {
                file: "<lake>".to_string(),
                line: None,
                declaration: None,
                excerpt: truncate_utf8_bytes(fallback, MAX_GOAL_EXCERPT_BYTES),
            });
        }
    }
    excerpts
}

fn parse_lean_loc(line: &str) -> (String, Option<u32>) {
    let mut parts = line.splitn(3, ':');
    let file = parts.next().unwrap_or("<lean>").trim();
    let line_no = parts.next().and_then(|s| s.trim().parse::<u32>().ok());
    if file.is_empty() || line_no.is_none() {
        ("<lean>".to_string(), None)
    } else {
        (file.to_string(), line_no)
    }
}

fn collect_olean_paths(fs: &dyn Fs, olean_root: &Path) -> Result<Vec<RelPath>> {
    if !fs.metadata(olean_root).is_ok_and(|m| m.is_dir) {
        return Ok(Vec::new());
    }
    let canon_root = fs
        .canonicalize(olean_root)
        .map_err(|e| Error::from_io("prove.olean_walk", e))?;
    let mut rels = BTreeSet::new();
    let mut stack = vec![olean_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries = fs
            .read_dir(&dir)
            .map_err(|e| Error::from_io("prove.olean_walk", e))?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            let child = dir.join(&entry.name);
            if fs.is_symlink(&child).unwrap_or(false) {
                verify_contained_symlink(fs, &child, &canon_root, olean_root)?;
            }
            if entry.is_dir {
                stack.push(child);
            } else {
                let rel = child
                    .strip_prefix(olean_root)
                    .map_err(|_| Error::invariant("prove.olean_walk", "path left olean root"))?;
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                rels.insert(rel_str);
            }
        }
    }
    rels.into_iter().map(RelPath::parse).collect()
}

fn prepend_path_env(env: &mut BTreeMap<String, String>, bin_dir: &Path) {
    let existing = xqua_os::env_get(env, "PATH").unwrap_or("");
    let sep = if cfg!(windows) { ";" } else { ":" };
    let updated = if existing.is_empty() {
        bin_dir.to_string_lossy().into_owned()
    } else {
        format!("{}{sep}{existing}", bin_dir.display())
    };
    xqua_os::env_upsert(env, "PATH", updated);
}

type MergedTraceOutcome = (String, bool, String, String, Option<ReadPatch>, Vec<String>);

#[allow(clippy::too_many_arguments)]
fn merge_trace_outcomes(
    home: &Home,
    env: &ProveEnv,
    lake_dir_abs: &Path,
    scratch_dir: &Path,
    ro_paths: &[PathBuf],
    t0_build: CaptureClock,
    traced_build: &TracedEphemeralOutcome,
    t0_audit: CaptureClock,
    traced_audit: &TracedEphemeralOutcome,
) -> Result<MergedTraceOutcome> {
    let allowed_rw = [scratch_dir];
    let (cap_build, mut imp_build) = materialize_prove_read_patch(
        home,
        lake_dir_abs,
        scratch_dir,
        ro_paths,
        &allowed_rw,
        t0_build,
        env.read_patch,
        traced_build,
        true,
    )?;
    let (cap_audit, imp_audit) = materialize_prove_read_patch(
        home,
        lake_dir_abs,
        scratch_dir,
        ro_paths,
        &allowed_rw,
        t0_audit,
        env.read_patch,
        traced_audit,
        true,
    )?;
    for imp in imp_audit {
        if !imp_build.contains(&imp) {
            imp_build.push(imp);
        }
    }
    let sandbox = traced_build.outcome.sandbox.clone();
    let net_enforced = matches!(
        traced_build.sandbox_status,
        SandboxStatus::Enforced {
            net_enforced: true,
            ..
        }
    ) && matches!(
        traced_audit.sandbox_status,
        SandboxStatus::Enforced {
            net_enforced: true,
            ..
        }
    );

    let (status, backend, merged_patch) = if cap_build.status == ReadPatchStatus::Verified
        && cap_audit.status == ReadPatchStatus::Verified
    {
        let merged = match (cap_build.patch, cap_audit.patch) {
            (Some(mut p1), Some(p2)) => {
                p1.entries.extend(p2.entries);
                p1.entries.sort();
                p1.entries.dedup();
                p1.outside_root |= p2.outside_root;
                p1.racy |= p2.racy;
                p1.unexpected_writes |= p2.unexpected_writes;
                p1.network_attempts |= p2.network_attempts;
                p1.nondet_probes |= p2.nondet_probes;
                Some(p1)
            }
            (p1, p2) => p1.or(p2),
        };
        (
            ReadPatchStatus::Verified.as_str().to_string(),
            cap_build.backend.label().to_string(),
            merged,
        )
    } else if cap_build.status != ReadPatchStatus::Verified {
        (
            cap_build.status.as_str().to_string(),
            cap_build.backend.label().to_string(),
            None,
        )
    } else {
        (
            cap_audit.status.as_str().to_string(),
            cap_audit.backend.label().to_string(),
            None,
        )
    };

    Ok((
        sandbox,
        net_enforced,
        status,
        backend,
        merged_patch,
        imp_build,
    ))
}

/// Execute pinned Lean 4 formal verification (`lake build` + whole-workspace `lake env lean --trust=0`
/// axiom audit) with CAS `.olean` caching and strict `sorry` / untracked axiom / `unsafe` rejection.
pub fn run_lean_formal(
    home: &Home,
    host: &Host<'_>,
    env: &ProveEnv,
    ws_key: &str,
    spec: &ProveFormalSpec,
    opts: &FormalRunOptions,
) -> Result<FormalReport> {
    let start_ns = host.clock.mono_ns();
    let (lake_dir_rel, lake_dir_abs) = resolve_lake_dir(
        host.fs,
        &env.ws_root,
        opts.lake_dir_override
            .as_deref()
            .or(spec.lake_dir.as_deref()),
    )?;

    let explicit_channel = match spec.lean_toolchain.as_deref() {
        Some(ch) => Some(ch.to_string()),
        None => {
            if let Some(ch) = read_lean_toolchain_file(host, &lake_dir_abs)? {
                Some(ch)
            } else {
                read_lean_toolchain_file(host, &env.ws_root)?
            }
        }
    };

    let resolved = match resolve_lean(
        host,
        &RealProbe,
        &lake_dir_abs,
        explicit_channel.as_deref(),
        &env.host_triple,
    ) {
        Ok(res) => res,
        Err(err) if err.code == "prove.lean_missing" => {
            let must_fail = opts.require
                || spec.require_verified
                || env.prove_spec.fail_on_unverified
                || (opts.explicit_formal_cmd && !opts.allow_missing);
            if must_fail {
                return Err(err);
            }
            let duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
            return Ok(FormalReport {
                lean_configured: true,
                lean_available: false,
                lean_passed: true,
                replayed: false,
                toolchain: None,
                lake_dir: Some(lake_dir_rel),
                targets: spec.lean_targets.clone(),
                read_patch_status: env.read_patch.as_str().to_string(),
                read_patch_backend: "unsupported".to_string(),
                sandbox: env.sandbox.as_str().to_string(),
                unverified: vec!["formal:lean:toolchain_missing".to_string()],
                duration_ms,
                ..FormalReport::default()
            });
        }
        Err(err) => return Err(err),
    };

    let mut assumptions = Vec::new();
    match check_lean_locked(&resolved, env.xqua_lock.as_ref()) {
        Ok(()) => {}
        Err(err) if err.code == "prove.lean_unpinned" && opts.allow_unpinned => {
            assumptions.push("lean:unpinned".to_string());
        }
        Err(err) => return Err(err),
    }
    if !spec.forbid_sorry {
        assumptions.push("lean:sorry_allowed".to_string());
    }

    match host.fs.metadata(&lake_dir_abs) {
        Ok(meta) if meta.is_dir => {}
        Ok(_) | Err(_) => {
            return Err(Error::operational(
                "prove.formal_failed",
                format!("Lean lake_dir {} does not exist", lake_dir_abs.display()),
            ));
        }
    }

    let cas = Cas::new(home, host);
    let src_dir_prefix = detect_src_dir(host.fs, &lake_dir_abs);
    let (input_rels, discovered_modules) = collect_lake_inputs_and_modules(
        host.fs,
        &lake_dir_abs,
        src_dir_prefix.as_deref(),
        &spec.lean_targets,
    )?;
    let input_tree = tree_from_paths(host.fs, &cas, &lake_dir_abs, &input_rels)?;
    let formal_key = compute_formal_action_key(
        &env.host_triple,
        &resolved.lean_hash,
        &resolved.lake_hash,
        &resolved.lib_digest,
        &lake_dir_rel,
        &input_tree,
        &spec.lean_targets,
        spec.forbid_sorry,
        &spec.allowed_axioms,
        env.sandbox,
        env.read_patch,
    );

    if let Some(mut cached) = try_replay_cached_formal(
        &cas,
        host.fs,
        env,
        &formal_key,
        &lake_dir_rel,
        &lake_dir_abs,
        spec,
        opts,
        &assumptions,
    )? {
        cached.duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
        return Ok(cached);
    }

    let scratch_dir = home
        .path("build/scratch")
        .join(format!("prove-formal-{ws_key}"));
    let _ = host.fs.remove_dir_all(&scratch_dir);
    host.fs
        .create_dir_all(&scratch_dir)
        .map_err(|e| Error::from_io("prove.scratch", e))?;

    let lake_work = scratch_dir.join("lake_work");
    let tmp_dir = scratch_dir.join("tmp");
    host.fs
        .create_dir_all(&tmp_dir)
        .map_err(|e| Error::from_io("prove.scratch", e))?;
    stage_clean_lake_work(host.fs, &lake_dir_abs, &lake_work)?;

    let mut ro_paths = Vec::new();
    if let Some(tc_root) = resolved.toolchain_root() {
        ro_paths.push(tc_root.to_path_buf());
    }
    if let Some(lean_bin_dir) = resolved.lean.parent() {
        ro_paths.push(lean_bin_dir.to_path_buf());
    }
    if let Some(lake_bin_dir) = resolved.lake.parent() {
        ro_paths.push(lake_bin_dir.to_path_buf());
    }

    let mut child_env = default_env(&env.extra_env);
    xqua_os::env_upsert(&mut child_env, "LAKE_NO_CLOUD", "1".to_string());
    xqua_os::env_upsert(&mut child_env, "ELAN_OFFLINE", "1".to_string());
    xqua_os::env_upsert(
        &mut child_env,
        "TMPDIR",
        tmp_dir.to_string_lossy().into_owned(),
    );
    if let Some(bin_dir) = resolved.lean.parent() {
        prepend_path_env(&mut child_env, bin_dir);
    }

    let mut build_argv = vec![
        resolved.lake.to_string_lossy().into_owned(),
        "build".to_string(),
    ];
    build_argv.extend(spec.lean_targets.iter().cloned());

    let rw_paths = [scratch_dir.clone()];
    let timeout_ms = env.prove_config.fuzz_timeout_ms.max(LEAN_BUILD_TIMEOUT_MS);
    let (traced_build, t0_build) = run_traced_with_timeout(
        home,
        host,
        env,
        &resolved.lake,
        &build_argv,
        &lake_work,
        &child_env,
        &scratch_dir,
        &ro_paths,
        &rw_paths,
        timeout_ms,
        true,
    )?;

    let mut combined_log = Vec::new();
    combined_log.extend_from_slice(&traced_build.outcome.stdout);
    if !traced_build.outcome.stdout.is_empty() && !traced_build.outcome.stderr.is_empty() {
        combined_log.push(b'\n');
    }
    combined_log.extend_from_slice(&traced_build.outcome.stderr);

    let build_log_text = String::from_utf8_lossy(&combined_log);
    if spec.forbid_sorry && build_log_text.contains("declaration uses 'sorry'") {
        return Err(Error::invariant(
            "prove.lean_sorry_detected",
            "Lean build output reported `declaration uses 'sorry'`",
        ));
    }

    if !matches!(
        traced_build.outcome.outcome,
        ProcessOutcome::Exited { exit: 0 }
    ) {
        let log_blob = cas.put_blob(&combined_log)?;
        let excerpts =
            extract_goal_excerpts(&traced_build.outcome.stdout, &traced_build.outcome.stderr);
        let (captured, _) = materialize_prove_read_patch(
            home,
            &lake_dir_abs,
            &scratch_dir,
            &ro_paths,
            &[&scratch_dir],
            t0_build,
            env.read_patch,
            &traced_build,
            true,
        )?;
        let duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
        return Ok(FormalReport {
            lean_configured: true,
            lean_available: true,
            lean_passed: false,
            replayed: false,
            toolchain: Some(format!("lean:{}", resolved.version)),
            lake_dir: Some(lake_dir_rel),
            targets: spec.lean_targets.clone(),
            log_blob: Some(log_blob.as_str().to_string()),
            read_patch_status: captured.status.as_str().to_string(),
            read_patch_backend: captured.backend.label().to_string(),
            sandbox: traced_build.outcome.sandbox,
            net_enforced: matches!(
                traced_build.sandbox_status,
                SandboxStatus::Enforced {
                    net_enforced: true,
                    ..
                }
            ),
            goal_excerpts: excerpts,
            assumptions,
            duration_ms,
            ..FormalReport::default()
        });
    }

    let audit_script_path = scratch_dir.join("_XquaAxiomAudit.lean");
    let audit_out_path = scratch_dir.join("audit.json");
    let _ = host.fs.remove_file(&audit_out_path);
    let script_source = render_axiom_audit_lean(&discovered_modules);
    host.fs
        .write_new(
            &audit_script_path,
            script_source.as_bytes(),
            xqua_os::FileMode::Private,
        )
        .map_err(|e| Error::from_io("prove.lean_audit_write", e))?;

    let mut audit_env = child_env.clone();
    xqua_os::env_upsert(
        &mut audit_env,
        "XQUA_PROVE_AUDIT_OUT",
        audit_out_path.to_string_lossy().into_owned(),
    );
    let audit_argv = vec![
        resolved.lake.to_string_lossy().into_owned(),
        "env".to_string(),
        "lean".to_string(),
        "--trust=0".to_string(),
        audit_script_path.to_string_lossy().into_owned(),
    ];

    let (traced_audit, t0_audit) = run_traced_with_timeout(
        home,
        host,
        env,
        &resolved.lake,
        &audit_argv,
        &lake_work,
        &audit_env,
        &scratch_dir,
        &ro_paths,
        &rw_paths,
        timeout_ms,
        true,
    )?;

    if !traced_audit.outcome.stdout.is_empty() {
        combined_log.push(b'\n');
        combined_log.extend_from_slice(&traced_audit.outcome.stdout);
    }
    if !traced_audit.outcome.stderr.is_empty() {
        combined_log.push(b'\n');
        combined_log.extend_from_slice(&traced_audit.outcome.stderr);
    }

    let audit_log_text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&traced_audit.outcome.stdout),
        String::from_utf8_lossy(&traced_audit.outcome.stderr)
    );
    if spec.forbid_sorry && audit_log_text.contains("declaration uses 'sorry'") {
        return Err(Error::invariant(
            "prove.lean_sorry_detected",
            "Lean axiom audit reported `declaration uses 'sorry'`",
        ));
    }

    let log_blob = cas.put_blob(&combined_log)?;

    if !matches!(
        traced_audit.outcome.outcome,
        ProcessOutcome::Exited { exit: 0 }
    ) {
        let excerpts =
            extract_goal_excerpts(&traced_audit.outcome.stdout, &traced_audit.outcome.stderr);
        let (sandbox, net_enforced, rp_status, rp_backend, _, _) = merge_trace_outcomes(
            home,
            env,
            &lake_dir_abs,
            &scratch_dir,
            &ro_paths,
            t0_build,
            &traced_build,
            t0_audit,
            &traced_audit,
        )?;
        let duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
        return Ok(FormalReport {
            lean_configured: true,
            lean_available: true,
            lean_passed: false,
            replayed: false,
            toolchain: Some(format!("lean:{}", resolved.version)),
            lake_dir: Some(lake_dir_rel),
            targets: spec.lean_targets.clone(),
            log_blob: Some(log_blob.as_str().to_string()),
            read_patch_status: rp_status,
            read_patch_backend: rp_backend,
            sandbox,
            net_enforced,
            goal_excerpts: excerpts,
            assumptions,
            duration_ms,
            ..FormalReport::default()
        });
    }

    let audit_bytes = match host.fs.read(&audit_out_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(Error::operational(
                "prove.formal_failed",
                "Lean axiom auditor exited 0 without writing XQUA_PROVE_AUDIT_OUT",
            ));
        }
        Err(e) => return Err(Error::from_io("prove.lean_audit_read", e)),
    };

    let audit = parse_and_audit_lean_json(&audit_bytes, spec.forbid_sorry, &spec.allowed_axioms)?;
    let audit_blob = cas.put_blob(&audit_bytes)?;

    let olean_lean_dir = lake_work.join(".lake/build/lib/lean");
    let olean_fallback_dir = lake_work.join(".lake/build/lib");
    let olean_root = if host.fs.metadata(&olean_lean_dir).is_ok_and(|m| m.is_dir) {
        olean_lean_dir
    } else {
        olean_fallback_dir
    };
    let olean_rels = collect_olean_paths(host.fs, &olean_root)?;
    let olean_tree = tree_from_paths(host.fs, &cas, &olean_root, &olean_rels)?;

    if opts.materialize_olean {
        materialize_olean_tree(&cas, host.fs, &lake_dir_abs, olean_tree.as_str())?;
    }

    let (sandbox, net_enforced, read_patch_status, read_patch_backend, merged_patch, impurities) =
        merge_trace_outcomes(
            home,
            env,
            &lake_dir_abs,
            &scratch_dir,
            &ro_paths,
            t0_build,
            &traced_build,
            t0_audit,
            &traced_audit,
        )?;

    let read_patch_blob = if let Some(patch) = &merged_patch {
        let patch_bytes = canonical_json(patch)?;
        Some((cas.put_blob(&patch_bytes)?, patch_bytes.len() as u64))
    } else {
        None
    };

    let mut unverified = Vec::new();
    if audit.theorems_verified.is_empty() && !spec.lean_targets.is_empty() {
        unverified.push("formal:zero_theorems_audited".to_string());
    }
    for imp in &impurities {
        unverified.push(format!("formal:impurity:{imp}"));
    }

    let can_cache = audit.sorry_count == 0
        && read_patch_status == ReadPatchStatus::Verified.as_str()
        && net_enforced
        && impurities.is_empty()
        && !assumptions
            .iter()
            .any(|a| a == "lean:unpinned" || a == "lean:sorry_allowed");

    let cert_record = if can_cache {
        let rp_blob_hex = read_patch_blob
            .as_ref()
            .map(|(k, _)| k.as_str().to_string())
            .unwrap_or_default();
        let rp_blob_size = read_patch_blob.as_ref().map_or(0, |(_, s)| *s);
        let now_ms = host.clock.wall_ms();
        let record = FormalCertificateRecord {
            schema: FORMAL_CERT_SCHEMA.to_string(),
            v: 1,
            kind: "formal_cert".to_string(),
            key: formal_key.clone(),
            toolchain: format!("lean:{}", resolved.version),
            lean_hash: resolved.lean_hash,
            lake_hash: resolved.lake_hash,
            lake_dir: lake_dir_rel.clone(),
            targets: spec.lean_targets.clone(),
            theorems_verified: audit.theorems_verified.clone(),
            axioms_used: audit.axioms_used.clone(),
            sorry_count: audit.sorry_count,
            untracked_axioms: Vec::new(),
            olean_tree: olean_tree.as_str().to_string(),
            audit_blob: audit_blob.as_str().to_string(),
            log_blob: log_blob.as_str().to_string(),
            sandbox: sandbox.clone(),
            net_enforced,
            read_patch_status: read_patch_status.clone(),
            read_patch_backend: read_patch_backend.clone(),
            read_patch_blob: rp_blob_hex.clone(),
            created_at_ms: now_ms,
        };
        let payload = canonical_json(&record)?;
        cas.put_record(&formal_key, &payload)?;
        record_formal_certificate(
            home,
            host,
            ws_key,
            FormalIndexEntry {
                key: formal_key.clone(),
                olean_tree: olean_tree.as_str().to_string(),
                audit_blob: audit_blob.as_str().to_string(),
                audit_size: audit_bytes.len() as u64,
                log_blob: log_blob.as_str().to_string(),
                log_size: combined_log.len() as u64,
                read_patch_blob: rp_blob_hex,
                read_patch_size: rp_blob_size,
                created_at_ms: now_ms,
            },
        )?;
        Some(formal_key)
    } else {
        None
    };

    let duration_ms = host.clock.mono_ns().saturating_sub(start_ns) / 1_000_000;
    Ok(FormalReport {
        lean_configured: true,
        lean_available: true,
        lean_passed: true,
        replayed: false,
        toolchain: Some(format!("lean:{}", resolved.version)),
        lake_dir: Some(lake_dir_rel),
        targets: spec.lean_targets.clone(),
        theorems_verified_count: audit.theorems_verified.len(),
        theorems_verified: audit.theorems_verified,
        axioms_used: audit.axioms_used,
        sorry_count: audit.sorry_count,
        untracked_axioms: Vec::new(),
        cert_record,
        olean_tree: Some(olean_tree.as_str().to_string()),
        audit_blob: Some(audit_blob.as_str().to_string()),
        log_blob: Some(log_blob.as_str().to_string()),
        read_patch_blob: read_patch_blob.map(|(k, _)| k.as_str().to_string()),
        read_patch_status,
        read_patch_backend,
        sandbox,
        net_enforced,
        goal_excerpts: Vec::new(),
        assumptions,
        unverified,
        rust_formal: None,
        duration_ms,
    })
}
