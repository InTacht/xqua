//! Strict JSONC `tsconfig.json` parser and bounded `extends` / `references` / `paths` resolver.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use serde_json::Value;
use xqua_os::{Error, Host, Result};

use crate::ids::{lexical_join_norm, to_rel_posix};

/// Maximum `extends` inheritance chain depth before failing closed.
pub const MAX_TSCONFIG_EXTENDS_DEPTH: usize = 16;

/// Parsed TypeScript project configuration (`tsconfig.json`).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct TsConfig {
    /// Workspace-relative POSIX path.
    pub path: String,
    pub extends: Vec<String>,
    pub root_dir: Option<String>,
    pub out_dir: Option<String>,
    pub ts_build_info_file: Option<String>,
    pub composite: bool,
    pub no_emit: bool,
    pub base_url: Option<String>,
    pub paths: BTreeMap<String, Vec<String>>,
    pub references: Vec<String>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub files: Vec<String>,
}

impl TsConfig {
    /// Parse a single `tsconfig.json` byte slice without following `extends`.
    pub fn parse(bytes: &[u8], rel_path: &str) -> Result<Self> {
        if bytes.starts_with(b"\xef\xbb\xbf") {
            return Err(Error::operational(
                "js.manifest_invalid",
                format!("{rel_path} starts with a byte order mark"),
            ));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| {
            Error::operational(
                "js.manifest_invalid",
                format!("{rel_path} is not valid UTF-8"),
            )
        })?;
        let cleaned = strip_jsonc(text, rel_path, "js.manifest_invalid")?;
        let val: Value = serde_json::from_str(&cleaned)
            .map_err(|e| Error::operational("js.manifest_invalid", format!("{rel_path}: {e}")))?;
        let obj = val.as_object().ok_or_else(|| {
            Error::operational(
                "js.manifest_invalid",
                format!("{rel_path} root must be a JSON object"),
            )
        })?;

        let extends = match obj.get("extends") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let s = item.as_str().ok_or_else(|| {
                        Error::operational(
                            "js.manifest_invalid",
                            format!("{rel_path}: extends entries must be strings"),
                        )
                    })?;
                    out.push(s.to_string());
                }
                out
            }
            Some(_) => {
                return Err(Error::operational(
                    "js.manifest_invalid",
                    format!("{rel_path}: extends must be a string or array"),
                ));
            }
        };

        let mut cfg = TsConfig {
            path: rel_path.to_string(),
            extends,
            ..TsConfig::default()
        };

        if let Some(co_val) = obj.get("compilerOptions") {
            let co = co_val.as_object().ok_or_else(|| {
                Error::operational(
                    "js.manifest_invalid",
                    format!("{rel_path}: compilerOptions must be an object"),
                )
            })?;
            cfg.root_dir = opt_str(co.get("rootDir"), "compilerOptions.rootDir", rel_path)?;
            cfg.out_dir = opt_str(co.get("outDir"), "compilerOptions.outDir", rel_path)?;
            cfg.ts_build_info_file = opt_str(
                co.get("tsBuildInfoFile"),
                "compilerOptions.tsBuildInfoFile",
                rel_path,
            )?;
            cfg.composite = match co.get("composite") {
                None => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(Error::operational(
                        "js.manifest_invalid",
                        format!("{rel_path}: compilerOptions.composite must be boolean"),
                    ));
                }
            };
            cfg.no_emit = match co.get("noEmit") {
                None => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return Err(Error::operational(
                        "js.manifest_invalid",
                        format!("{rel_path}: compilerOptions.noEmit must be boolean"),
                    ));
                }
            };
            cfg.base_url = opt_str(co.get("baseUrl"), "compilerOptions.baseUrl", rel_path)?;
            if let Some(paths_val) = co.get("paths") {
                let paths_obj = paths_val.as_object().ok_or_else(|| {
                    Error::operational(
                        "js.manifest_invalid",
                        format!("{rel_path}: compilerOptions.paths must be an object"),
                    )
                })?;
                for (alias, targets) in paths_obj {
                    let list = str_array(Some(targets), "compilerOptions.paths", rel_path)?;
                    cfg.paths.insert(alias.clone(), list);
                }
            }
        }

        if let Some(refs_val) = obj.get("references") {
            let arr = refs_val.as_array().ok_or_else(|| {
                Error::operational(
                    "js.manifest_invalid",
                    format!("{rel_path}: references must be an array"),
                )
            })?;
            for item in arr {
                let p = item
                    .as_object()
                    .and_then(|o| o.get("path"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        Error::operational(
                            "js.manifest_invalid",
                            format!("{rel_path}: each reference must have a string path"),
                        )
                    })?;
                cfg.references.push(p.to_string());
            }
        }

        cfg.include = str_array(obj.get("include"), "include", rel_path)?;
        cfg.exclude = str_array(obj.get("exclude"), "exclude", rel_path)?;
        cfg.files = str_array(obj.get("files"), "files", rel_path)?;

        Ok(cfg)
    }

    /// Load a `tsconfig.json` and resolve its `extends` chain up to `MAX_TSCONFIG_EXTENDS_DEPTH`,
    /// refusing worktree escapes against `ceiling`.
    pub fn load(
        host: &Host<'_>,
        ws_root: &Path,
        tsconfig_path: &Path,
        ceiling: Option<&Path>,
    ) -> Result<Self> {
        let canon_root = host
            .fs
            .canonicalize(ws_root)
            .unwrap_or_else(|_| ws_root.to_path_buf());
        let canon_ceiling =
            ceiling.map(|c| host.fs.canonicalize(c).unwrap_or_else(|_| c.to_path_buf()));
        let mut visited = BTreeSet::new();
        load_recursive(
            host,
            &canon_root,
            tsconfig_path,
            canon_ceiling.as_deref(),
            0,
            &mut visited,
        )
    }
}

fn load_recursive(
    host: &Host<'_>,
    ws_root: &Path,
    tsconfig_path: &Path,
    ceiling: Option<&Path>,
    depth: usize,
    visiting: &mut BTreeSet<PathBuf>,
) -> Result<TsConfig> {
    if depth > MAX_TSCONFIG_EXTENDS_DEPTH {
        return Err(Error::operational(
            "js.manifest_invalid",
            format!(
                "tsconfig extends chain exceeded MAX_TSCONFIG_EXTENDS_DEPTH ({MAX_TSCONFIG_EXTENDS_DEPTH})"
            ),
        ));
    }
    let canon_file = host
        .fs
        .canonicalize(tsconfig_path)
        .unwrap_or_else(|_| tsconfig_path.to_path_buf());
    if let Some(ceil) = ceiling
        && !canon_file.starts_with(ceil)
    {
        return Err(Error::operational(
            "conformance.external_path_dependency",
            format!(
                "tsconfig {} escapes ceiling {}",
                canon_file.display(),
                ceil.display()
            ),
        ));
    }
    if !visiting.insert(canon_file.clone()) {
        return Err(Error::operational(
            "js.manifest_invalid",
            format!("cyclic tsconfig extends at {}", canon_file.display()),
        ));
    }

    let rel_path = to_rel_posix(ws_root, &canon_file)
        .unwrap_or_else(|| canon_file.to_string_lossy().replace('\\', "/"));
    let bytes = host.fs.read(&canon_file).map_err(|e| {
        Error::operational(
            "js.manifest_invalid",
            format!("reading {}: {e}", canon_file.display()),
        )
    })?;
    let child = TsConfig::parse(&bytes, &rel_path)?;
    let parent_dir = canon_file.parent().unwrap_or(ws_root);

    // Validate references stay within ceiling if set.
    if let Some(ceil) = ceiling {
        for r in &child.references {
            let target = resolve_tsconfig_target(parent_dir, r);
            check_within_ceiling(host, parent_dir, &target, ceil, "references")?;
        }
        for targets in child.paths.values() {
            for t in targets {
                if !t.contains('*') {
                    let base = child
                        .base_url
                        .as_deref()
                        .map(|b| parent_dir.join(b))
                        .unwrap_or_else(|| parent_dir.to_path_buf());
                    check_within_ceiling(host, &base, Path::new(t), ceil, "paths")?;
                }
            }
        }
    }

    if child.extends.is_empty() {
        visiting.remove(&canon_file);
        return Ok(child);
    }

    let mut merged = TsConfig {
        path: child.path.clone(),
        extends: child.extends.clone(),
        ..TsConfig::default()
    };
    for ext in &child.extends {
        if let Some(ext_path) = resolve_extends_path(host, ws_root, parent_dir, ext, ceiling)? {
            let base = load_recursive(host, ws_root, &ext_path, ceiling, depth + 1, visiting)?;
            apply_base(&mut merged, base);
        }
    }
    apply_child(&mut merged, child);
    visiting.remove(&canon_file);
    Ok(merged)
}

fn check_within_ceiling(
    host: &Host<'_>,
    base_dir: &Path,
    target: &Path,
    ceiling: &Path,
    field: &str,
) -> Result<()> {
    let joined = if target.is_absolute() {
        target.to_path_buf()
    } else {
        lexical_join_norm(base_dir, target).ok_or_else(|| {
            Error::operational(
                "conformance.external_path_dependency",
                format!("tsconfig {field} {} escapes root", target.display()),
            )
        })?
    };
    let resolved = host.fs.canonicalize(&joined).unwrap_or(joined);
    if !resolved.starts_with(ceiling) {
        return Err(Error::operational(
            "conformance.external_path_dependency",
            format!(
                "tsconfig {field} {} escapes ceiling {}",
                resolved.display(),
                ceiling.display()
            ),
        ));
    }
    Ok(())
}

fn resolve_extends_path(
    host: &Host<'_>,
    ws_root: &Path,
    from_dir: &Path,
    spec: &str,
    ceiling: Option<&Path>,
) -> Result<Option<PathBuf>> {
    let is_rel = spec.starts_with("./")
        || spec.starts_with("../")
        || spec.starts_with(".\\")
        || spec.starts_with("..\\")
        || Path::new(spec).is_absolute();
    if is_rel {
        let joined = lexical_join_norm(from_dir, Path::new(spec)).ok_or_else(|| {
            Error::operational(
                "conformance.external_path_dependency",
                format!("tsconfig extends {spec:?} escapes filesystem root"),
            )
        })?;
        let candidate = if joined.extension().is_some() {
            joined
        } else {
            let with_json = joined.with_extension("json");
            if host.fs.metadata(&with_json).is_ok() {
                with_json
            } else {
                joined.join("tsconfig.json")
            }
        };
        if let Some(ceil) = ceiling {
            check_within_ceiling(host, from_dir, &candidate, ceil, "extends")?;
        }
        return Ok(Some(candidate));
    }

    // Bare specifier (e.g. "@tsconfig/node22" or "@tsconfig/node22/tsconfig.json").
    // A package-root extend is a directory; fall back to its tsconfig.json.
    let nm_cand = ws_root.join("node_modules").join(spec);
    if let Ok(meta) = host.fs.metadata(&nm_cand) {
        if meta.is_dir {
            return Ok(Some(nm_cand.join("tsconfig.json")));
        }
        return Ok(Some(nm_cand));
    }
    let nm_json = ws_root.join("node_modules").join(format!("{spec}.json"));
    if host.fs.metadata(&nm_json).is_ok() {
        return Ok(Some(nm_json));
    }
    Ok(None)
}

/// Resolve a `tsconfig.json` `references[i].path` relative to the referencing config's dir.
pub fn resolve_tsconfig_target(from_dir: &Path, ref_path: &str) -> PathBuf {
    let p = from_dir.join(ref_path);
    if p.extension().is_some_and(|e| e == "json") {
        p
    } else {
        p.join("tsconfig.json")
    }
}

fn apply_base(dst: &mut TsConfig, base: TsConfig) {
    if base.root_dir.is_some() {
        dst.root_dir = base.root_dir;
    }
    if base.out_dir.is_some() {
        dst.out_dir = base.out_dir;
    }
    if base.ts_build_info_file.is_some() {
        dst.ts_build_info_file = base.ts_build_info_file;
    }
    dst.composite |= base.composite;
    dst.no_emit |= base.no_emit;
    if base.base_url.is_some() {
        dst.base_url = base.base_url;
    }
    for (k, v) in base.paths {
        dst.paths.insert(k, v);
    }
    if !base.include.is_empty() {
        dst.include = base.include;
    }
    if !base.exclude.is_empty() {
        dst.exclude = base.exclude;
    }
    if !base.files.is_empty() {
        dst.files = base.files;
    }
}

fn apply_child(dst: &mut TsConfig, child: TsConfig) {
    if child.root_dir.is_some() {
        dst.root_dir = child.root_dir;
    }
    if child.out_dir.is_some() {
        dst.out_dir = child.out_dir;
    }
    if child.ts_build_info_file.is_some() {
        dst.ts_build_info_file = child.ts_build_info_file;
    }
    if child.composite {
        dst.composite = true;
    }
    if child.no_emit {
        dst.no_emit = true;
    }
    if child.base_url.is_some() {
        dst.base_url = child.base_url;
    }
    for (k, v) in child.paths {
        dst.paths.insert(k, v);
    }
    if !child.references.is_empty() {
        dst.references = child.references;
    }
    if !child.include.is_empty() {
        dst.include = child.include;
    }
    if !child.exclude.is_empty() {
        dst.exclude = child.exclude;
    }
    if !child.files.is_empty() {
        dst.files = child.files;
    }
}

fn opt_str(val: Option<&Value>, field: &str, rel_path: &str) -> Result<Option<String>> {
    match val {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(Error::operational(
            "js.manifest_invalid",
            format!("{rel_path}: {field} must be a string"),
        )),
    }
}

fn str_array(val: Option<&Value>, field: &str, rel_path: &str) -> Result<Vec<String>> {
    let Some(val) = val else {
        return Ok(Vec::new());
    };
    let arr = val.as_array().ok_or_else(|| {
        Error::operational(
            "js.manifest_invalid",
            format!("{rel_path}: {field} must be an array"),
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            Error::operational(
                "js.manifest_invalid",
                format!("{rel_path}: {field} elements must be strings"),
            )
        })?;
        out.push(s.to_string());
    }
    Ok(out)
}

/// Strip JSONC `//` line comments, `/* */` block comments, and trailing commas
/// before `}` or `]` while preserving string contents verbatim.
pub(crate) fn strip_jsonc(input: &str, rel_path: &str, code: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                no_comments.push(b'"');
                i += 1;
                while i < bytes.len() {
                    let b = bytes[i];
                    no_comments.push(b);
                    i += 1;
                    if b == b'\\' && i < bytes.len() {
                        no_comments.push(bytes[i]);
                        i += 1;
                    } else if b == b'"' {
                        break;
                    }
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                let mut closed = false;
                while i + 1 < bytes.len() {
                    if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        i += 2;
                        closed = true;
                        break;
                    }
                    if bytes[i] == b'\n' {
                        no_comments.push(b'\n');
                    }
                    i += 1;
                }
                if !closed {
                    return Err(Error::operational(
                        code,
                        format!("{rel_path}: unterminated block comment"),
                    ));
                }
            }
            b => {
                no_comments.push(b);
                i += 1;
            }
        }
    }

    // Second pass: remove trailing commas before `}` or `]` outside strings.
    let mut out = Vec::with_capacity(no_comments.len());
    let mut j = 0;
    while j < no_comments.len() {
        match no_comments[j] {
            b'"' => {
                out.push(b'"');
                j += 1;
                while j < no_comments.len() {
                    let b = no_comments[j];
                    out.push(b);
                    j += 1;
                    if b == b'\\' && j < no_comments.len() {
                        out.push(no_comments[j]);
                        j += 1;
                    } else if b == b'"' {
                        break;
                    }
                }
            }
            b',' => {
                let mut k = j + 1;
                while k < no_comments.len() && no_comments[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k < no_comments.len() && matches!(no_comments[k], b'}' | b']') {
                    j += 1; // drop trailing comma
                } else {
                    out.push(b',');
                    j += 1;
                }
            }
            b => {
                out.push(b);
                j += 1;
            }
        }
    }

    String::from_utf8(out).map_err(|e| Error::operational(code, format!("{rel_path}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tsconfig_jsonc_and_paths() {
        let raw = br#"{
  // line comment with trailing comma
  "extends": "./tsconfig.base.json",
  /* block comment */
  "compilerOptions": {
    "rootDir": "src",
    "outDir": "dist",
    "tsBuildInfoFile": ".tsbuildinfo",
    "composite": true,
    "noEmit": false,
    "baseUrl": ".",
    "paths": {
      "@intacht/flow/*": ["./.flow/types/flow/*.d.ts"],
    },
  },
  "references": [{ "path": "../ui" },],
  "include": ["src/**/*",],
}"#;
        let cfg = TsConfig::parse(raw, "examples/starter/tsconfig.json").expect("parse");
        assert_eq!(cfg.extends, vec!["./tsconfig.base.json"]);
        assert_eq!(cfg.root_dir.as_deref(), Some("src"));
        assert_eq!(cfg.out_dir.as_deref(), Some("dist"));
        assert!(cfg.composite);
        assert_eq!(
            cfg.paths.get("@intacht/flow/*").expect("path"),
            &vec!["./.flow/types/flow/*.d.ts".to_string()]
        );
        assert_eq!(cfg.references, vec!["../ui"]);
    }

    #[test]
    fn test_tsconfig_extends_and_ceiling_refusal() {
        let dir = xqua_test_support::scratch("eco-js-tsconfig");
        let ws = dir.join("ws");
        std::fs::create_dir_all(ws.join("app")).expect("app");
        std::fs::write(
            ws.join("tsconfig.base.json"),
            r#"{"compilerOptions":{"noEmit":true,"baseUrl":"."}}"#,
        )
        .expect("base");
        std::fs::write(
            ws.join("app/tsconfig.json"),
            r#"{"extends":"../tsconfig.base.json","include":["src"]}"#,
        )
        .expect("app");
        std::fs::write(
            ws.join("app/escape.json"),
            r#"{"extends":"../../outside.json"}"#,
        )
        .expect("escape");
        std::fs::write(dir.join("outside.json"), "{}").expect("outside");

        let host = Host::real();
        let resolved =
            TsConfig::load(&host, &ws, &ws.join("app/tsconfig.json"), Some(&ws)).expect("load");
        assert!(resolved.no_emit);
        assert_eq!(resolved.include, vec!["src"]);

        let err =
            TsConfig::load(&host, &ws, &ws.join("app/escape.json"), Some(&ws)).expect_err("escape");
        assert_eq!(err.code, "conformance.external_path_dependency");
    }

    #[test]
    fn test_tsconfig_extends_node_modules_package_root() {
        let dir = xqua_test_support::scratch("eco-js-tsconfig-extends-pkg");
        let ws = dir.join("ws");
        let pkg = ws.join("node_modules/@tsconfig/node22");
        std::fs::create_dir_all(&pkg).expect("pkg");
        std::fs::write(
            pkg.join("tsconfig.json"),
            r#"{"compilerOptions":{"noEmit":true}}"#,
        )
        .expect("base");
        std::fs::write(
            ws.join("tsconfig.json"),
            r#"{"extends":"@tsconfig/node22","include":["src"]}"#,
        )
        .expect("app");

        let host = Host::real();
        let resolved =
            TsConfig::load(&host, &ws, &ws.join("tsconfig.json"), Some(&ws)).expect("load");
        assert!(resolved.no_emit);
        assert_eq!(resolved.include, vec!["src"]);
    }
}
