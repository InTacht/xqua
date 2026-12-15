//! Crash-to-test promotion with symlink/containment, `[scope].protected`, and same-parent staging.

use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use xqua_build::RelPath;
use xqua_cas::{BlobKey, Cas};
use xqua_home::Home;
use xqua_os::{Error, FileMode, Fs, Host, Result};
use xqua_workspace::{ProveSpec, ScopePolicy, classify_paths};

use crate::{
    corpus::{load_all_corpus_indexes, load_corpus_index, mark_crash_promoted},
    model::{CrashArtifact, MAX_INLINE_PROMOTE_BYTES, PromoteReport},
};

static PROMOTE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Parse and strictly normalize a repo-relative path for workspace writes.
pub fn validate_workspace_rel_path(raw: &str) -> Result<RelPath> {
    if raw.chars().any(|ch| (ch as u32) < 0x20 || ch == '\u{7f}') {
        return Err(Error::usage(
            "prove.invalid_path",
            format!("path {raw:?} contains control characters"),
        ));
    }
    if raw.ends_with('/') || raw.contains("//") {
        return Err(Error::usage(
            "prove.invalid_path",
            format!("path {raw:?} must not end with `/` or contain `//`"),
        ));
    }
    let rel = RelPath::parse(raw)?;
    for part in rel.as_str().split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(Error::usage(
                "prove.invalid_path",
                format!("path {raw:?} contains an invalid segment {part:?}"),
            ));
        }
    }
    Ok(rel)
}

/// Walk every component of `rel` under `root`, refusing any symlink component or
/// canonicalization escape outside `canon_root` (`prove.symlink_refused`, exit 4).
pub fn check_rel_path_symlinks_and_containment(
    fs: &dyn Fs,
    root: &Path,
    canon_root: &Path,
    rel: &str,
) -> Result<()> {
    let mut cur = root.to_path_buf();
    let mut deepest_existing = root.to_path_buf();
    let parts: Vec<&str> = rel.split('/').collect();
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        let is_last = idx + 1 == parts.len();
        match fs.is_symlink(&cur) {
            Ok(true) => {
                return Err(Error::invariant(
                    "prove.symlink_refused",
                    format!(
                        "path {rel:?} traverses or targets symlink {}",
                        cur.display()
                    ),
                ));
            }
            Ok(false) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(Error::from_io("prove.path_check", e)),
        }
        match fs.metadata(&cur) {
            Ok(meta) => {
                if !is_last && !meta.is_dir {
                    return Err(Error::invariant(
                        "prove.symlink_refused",
                        format!(
                            "path {rel:?} traverses non-directory ancestor {}",
                            cur.display()
                        ),
                    ));
                }
                if meta.is_dir {
                    deepest_existing = cur.clone();
                } else {
                    deepest_existing = cur.parent().unwrap_or(root).to_path_buf();
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(e) => return Err(Error::from_io("prove.path_check", e)),
        }
    }
    let canon_existing = fs.canonicalize(&deepest_existing).map_err(|_| {
        Error::invariant(
            "prove.symlink_refused",
            format!("failed to canonicalize ancestor of {rel:?}"),
        )
    })?;
    if !canon_existing.starts_with(canon_root) {
        return Err(Error::invariant(
            "prove.symlink_refused",
            format!("path {rel:?} escapes root {}", canon_root.display()),
        ));
    }
    Ok(())
}

/// Atomically write `bytes` to `dst` using a temp file staged in `dst`'s own parent directory
/// (`0o644` permissions, synced and renamed via `Fs::rename` / `xqua_os::replace_file`).
pub fn atomic_write_same_parent(fs: &dyn Fs, dst: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dst.parent().ok_or_else(|| {
        Error::operational(
            "prove.promote_write",
            format!("destination {} has no parent directory", dst.display()),
        )
    })?;
    fs.create_dir_all(parent)
        .map_err(|e| Error::from_io("prove.promote_mkdir", e))?;
    let seq = PROMOTE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp = parent.join(format!(".xqua-tmp-{}-{seq}", std::process::id()));
    let cleanup = |fs: &dyn Fs, tmp: &Path| {
        let _ = fs.set_readonly(tmp, false);
        let _ = fs.remove_file(tmp);
    };
    if let Err(err) = fs.write_new(&temp, bytes, FileMode::Private) {
        cleanup(fs, &temp);
        return Err(Error::from_io("prove.promote_write", err));
    }
    if let Err(err) = fs.sync_file(&temp) {
        cleanup(fs, &temp);
        return Err(Error::from_io("prove.promote_sync", err));
    }
    if let Err(err) = fs.set_file_mode(&temp, 0o644) {
        cleanup(fs, &temp);
        return Err(Error::from_io("prove.promote_mode", err));
    }
    if let Err(err) = fs.rename(&temp, dst) {
        cleanup(fs, &temp);
        return Err(Error::from_io("prove.promote_rename", err));
    }
    fs.sync_dir(parent)
        .map_err(|e| Error::from_io("prove.promote_sync_dir", e))?;
    Ok(())
}

fn sanitize_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        format!("t_{out}")
    } else {
        out
    }
}

fn resolve_crash_artifact(
    home: &Home,
    host: &Host<'_>,
    ws_key: &str,
    crash_id_or_blob: &str,
    target_filter: Option<&str>,
) -> Result<CrashArtifact> {
    let query = crash_id_or_blob.trim();
    if query.is_empty() {
        return Err(Error::operational(
            "prove.crash_not_found",
            "crash id or blob key must not be empty",
        ));
    }
    let indexes = if let Some(target) = target_filter {
        vec![load_corpus_index(home, host, ws_key, target)?]
    } else {
        load_all_corpus_indexes(home, host, ws_key)?
    };

    let mut exact = Vec::new();
    let mut prefix = Vec::new();
    for idx in indexes {
        for crash in idx.crashes {
            if crash.crash_id == query || crash.minimized_blob == query || crash.raw_blob == query {
                exact.push(crash);
            } else if crash.crash_id.starts_with(query)
                || crash.minimized_blob.starts_with(query)
                || crash.raw_blob.starts_with(query)
            {
                prefix.push(crash);
            }
        }
    }
    let matches = if !exact.is_empty() { exact } else { prefix };
    match matches.len() {
        0 => Err(Error::operational(
            "prove.crash_not_found",
            format!("crash artifact {query:?} not found in corpus index"),
        )),
        1 => Ok(matches.into_iter().next().expect("single match")),
        _ => Err(Error::usage(
            "prove.crash_ambiguous",
            format!(
                "crash prefix {query:?} matches multiple artifacts; pass --target or a full id"
            ),
        )),
    }
}

fn render_regression_test(
    crash: &CrashArtifact,
    fn_name: &str,
    minimized_bytes: &[u8],
    fixture_rel_from_test_file: Option<&str>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "// Generated by `xqua prove promote` for target `{}` (crash `{}`).\n",
        crash.target, crash.crash_id
    ));
    out.push_str(&format!("// Repro: {}\n", crash.repro_cmd));
    out.push_str(&format!("// Minimized blob: {}\n\n", crash.minimized_blob));
    if let Some(fixture) = fixture_rel_from_test_file {
        out.push_str(&format!(
            "const CRASH_INPUT: &[u8] = include_bytes!(\"{fixture}\");\n\n"
        ));
    } else {
        out.push_str("const CRASH_INPUT: &[u8] = &[\n");
        for chunk in minimized_bytes.chunks(16) {
            out.push_str("    ");
            for byte in chunk {
                out.push_str(&format!("0x{byte:02x}, "));
            }
            out.push('\n');
        }
        out.push_str("];\n\n");
    }
    out.push_str("#[test]\n");
    out.push_str(&format!("fn {fn_name}() {{\n"));
    out.push_str(&format!(
        "    assert_eq!(CRASH_INPUT.len(), {});\n",
        minimized_bytes.len()
    ));
    out.push_str(
        "    // Invoke the target parser or property invariant with `CRASH_INPUT` here.\n",
    );
    out.push_str("    let _ = CRASH_INPUT;\n");
    out.push_str("}\n");
    out
}

/// Promote a minimized crash artifact into a deterministic workspace `#[test]` regression file.
#[allow(clippy::too_many_arguments)]
pub fn promote_crash(
    home: &Home,
    host: &Host<'_>,
    ws_root: &Path,
    ws_key: &str,
    prove_spec: &ProveSpec,
    scope: &ScopePolicy,
    crash_id_or_blob: &str,
    target_filter: Option<&str>,
    out_override: Option<&str>,
    force: bool,
) -> Result<PromoteReport> {
    let crash = resolve_crash_artifact(home, host, ws_key, crash_id_or_blob, target_filter)?;
    let fuzz_spec = prove_spec.fuzz.iter().find(|f| f.name == crash.target);
    let promote_dir = fuzz_spec
        .map(|f| f.promote_dir.trim_end_matches('/'))
        .filter(|d| !d.is_empty())
        .unwrap_or("tests/regressions");

    let target_ident = sanitize_ident(&crash.target);
    let crash_short = &crash.crash_id[..crash.crash_id.len().min(12)];
    let fn_name = format!(
        "prove_regression_{target_ident}_{}",
        sanitize_ident(crash_short)
    );

    let out_rel = if let Some(raw_out) = out_override {
        validate_workspace_rel_path(raw_out)?
    } else {
        validate_workspace_rel_path(&format!("{promote_dir}/{fn_name}.rs"))?
    };

    let cas = Cas::new(home, host);
    let min_key = BlobKey::parse(&crash.minimized_blob)?;
    let minimized_bytes = cas.get_blob(&min_key)?;

    let out_parent_rel = out_rel
        .as_str()
        .rsplit_once('/')
        .map(|(parent, _)| parent)
        .unwrap_or("");
    let fixture_rel = if minimized_bytes.len() > MAX_INLINE_PROMOTE_BYTES {
        let raw_fix = if out_parent_rel.is_empty() {
            format!("fixtures/{crash_short}.bin")
        } else {
            format!("{out_parent_rel}/fixtures/{crash_short}.bin")
        };
        Some(validate_workspace_rel_path(&raw_fix)?)
    } else {
        None
    };

    // Enforce symlink/containment and [scope].protected BEFORE any mkdir or file write.
    let canon_root = host
        .fs
        .canonicalize(ws_root)
        .map_err(|e| Error::from_io("prove.ws_root", e))?;
    check_rel_path_symlinks_and_containment(host.fs, ws_root, &canon_root, out_rel.as_str())?;
    if let Some(ref fix) = fixture_rel {
        check_rel_path_symlinks_and_containment(host.fs, ws_root, &canon_root, fix.as_str())?;
    }

    let mut scope_paths = vec![out_rel.as_str().to_string()];
    if let Some(ref fix) = fixture_rel {
        scope_paths.push(fix.as_str().to_string());
    }
    let classification = classify_paths(scope, &scope_paths);
    if !classification.protected_hits.is_empty() {
        return Err(Error::operational(
            "prove.promote_protected_path",
            format!(
                "promoted path(s) match [scope].protected: {}",
                classification.protected_hits.join(", ")
            ),
        )
        .with_detail_list("paths", classification.protected_hits));
    }
    let high_risk_promoted = !classification.high_risk_hits.is_empty();

    let test_abs = ws_root.join(out_rel.as_str());
    let existed = host.fs.metadata(&test_abs).is_ok();
    if existed && !force {
        return Err(Error::operational(
            "prove.promote_exists",
            format!(
                "regression test {} already exists; pass --force to overwrite",
                out_rel.as_str()
            ),
        ));
    }
    let fixture_abs: Option<PathBuf> = fixture_rel.as_ref().map(|rel| ws_root.join(rel.as_str()));
    if let Some(ref fix_abs) = fixture_abs
        && host.fs.metadata(fix_abs).is_ok()
        && !force
    {
        return Err(Error::operational(
            "prove.promote_exists",
            format!(
                "crash fixture {} already exists; pass --force to overwrite",
                fixture_rel.as_ref().expect("fixture").as_str()
            ),
        ));
    }

    let fixture_include = fixture_rel
        .as_ref()
        .map(|_| format!("fixtures/{crash_short}.bin"));
    let test_source = render_regression_test(
        &crash,
        &fn_name,
        &minimized_bytes,
        fixture_include.as_deref(),
    );

    if let Some(ref fix_abs) = fixture_abs {
        atomic_write_same_parent(host.fs, fix_abs, &minimized_bytes)?;
    }
    atomic_write_same_parent(host.fs, &test_abs, test_source.as_bytes())?;

    mark_crash_promoted(
        home,
        host,
        ws_key,
        &crash.target,
        &crash.crash_id,
        out_rel.as_str(),
    )?;

    Ok(PromoteReport {
        crash_id: crash.crash_id,
        target: crash.target,
        raw_blob: crash.raw_blob,
        minimized_blob: crash.minimized_blob,
        test_path: out_rel.as_str().to_string(),
        fixture_path: fixture_rel.map(|r| r.as_str().to_string()),
        high_risk_promoted,
        overwritten: existed,
    })
}
