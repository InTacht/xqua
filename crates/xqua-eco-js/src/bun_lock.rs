//! Text `bun.lock` (lockfileVersion 1) parser.
//!
//! Bun writes a JSONC document. `packages` values are tuples
//! `[ "name@version", "<registry or tarball URL or empty>", { meta }, "sha512-..." ]`.
//! Workspace packages are one-element tuples `["name@workspace:<rel>"]`.
//! An empty registry string means the default npm tarball
//! `https://registry.npmjs.org/<name>/-/<tarball>.tgz`.
//!
//! The result is a [`PackageLock`] so fetch and the JS engine share one install
//! model. `xqua lock` checks this file and never rewrites it.
//! Binary `bun.lockb` is not this format.

use std::{collections::BTreeMap, path::Path};

use serde_json::{Map, Value};
use xqua_os::{Error, Result};

use crate::{
    lock::{
        NpmLockPackage, PackageLock, parse_lock_bin, parse_sri_integrity, validate_resolved_url,
    },
    pnpm_lock::default_tarball,
    tsconfig::strip_jsonc,
};

/// Parse a text `bun.lock`.
pub(crate) fn parse_bun_lock(bytes: &[u8], path: &Path) -> Result<PackageLock> {
    let text = std::str::from_utf8(bytes).map_err(|_| {
        Error::operational(
            "js.lock_invalid",
            format!("{} is not valid UTF-8", path.display()),
        )
    })?;
    parse_bun_text(text, path)
}

pub(crate) fn parse_bun_text(text: &str, path: &Path) -> Result<PackageLock> {
    let cleaned = strip_jsonc(text, &path.display().to_string(), "js.lock_invalid")?;
    let val: Value = serde_json::from_str(&cleaned)
        .map_err(|e| Error::operational("js.lock_invalid", format!("{}: {e}", path.display())))?;
    let obj = val.as_object().ok_or_else(|| {
        Error::operational(
            "js.lock_invalid",
            format!("{} root must be a JSON object", path.display()),
        )
    })?;
    convert(obj, path)
}

/// Valid text bun locks are check-only. Canonicalization never rewrites them.
pub(crate) fn check_bun_canonical(bytes: &[u8]) -> Result<bool> {
    let _parsed = parse_bun_lock(bytes, Path::new("bun.lock"))?;
    Ok(true)
}

/// Content sniff for `PackageLock::check_canonical`, which does not see the path.
pub(crate) fn looks_like_bun_lock(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with('{') {
        return false;
    }
    if text.contains("\"lockfileVersion\": 2")
        || text.contains("\"lockfileVersion\": 3")
        || text.contains("\"lockfileVersion\":2")
        || text.contains("\"lockfileVersion\":3")
    {
        return false;
    }
    let v1 = text.contains("\"lockfileVersion\": 1") || text.contains("\"lockfileVersion\":1");
    if !v1 || !text.contains("\"packages\"") {
        return false;
    }
    text.contains("@workspace:")
        || text.contains("\", \"\",")
        || text.contains("\",\"\",")
        || text.contains("\": [")
}

pub(crate) fn is_bun_lock_input(path: &Path, text: &str) -> bool {
    path.file_name().and_then(|name| name.to_str()) == Some("bun.lock")
        || looks_like_bun_lock(text.as_bytes())
}

fn convert(obj: &Map<String, Value>, path: &Path) -> Result<PackageLock> {
    let lockfile_version = obj
        .get("lockfileVersion")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            Error::operational(
                "js.lockfile_unsupported",
                format!("{}: missing integer lockfileVersion", path.display()),
            )
        })?;
    if lockfile_version != 1 {
        return Err(Error::operational(
            "js.lockfile_unsupported",
            format!(
                "{}: unsupported bun lockfileVersion {lockfile_version} (expected 1)",
                path.display()
            ),
        ));
    }

    let workspaces = obj.get("workspaces").and_then(Value::as_object);
    let mut members: BTreeMap<String, (String, String)> = BTreeMap::new();
    if let Some(workspaces) = workspaces {
        for (dir, entry) in workspaces {
            if dir.is_empty() {
                continue;
            }
            validate_rel_path(dir, path, "workspace path")?;
            let entry = entry
                .as_object()
                .ok_or_else(|| lock_err(path, format!("workspaces[{dir:?}] must be an object")))?;
            let name = entry
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if !name.is_empty() {
                validate_pkg_name(&name, path)?;
            }
            let version = entry
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            validate_token(&version, path, "workspace version")?;
            members.insert(dir.clone(), (name, version));
        }
    }

    let root_meta = workspaces
        .and_then(|map| map.get(""))
        .and_then(Value::as_object);
    let root_name = root_meta
        .and_then(|meta| meta.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !root_name.is_empty() {
        validate_pkg_name(&root_name, path)?;
    }
    let root_version = root_meta
        .and_then(|meta| meta.get("version"))
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(version) = &root_version {
        validate_token(version, path, "root version")?;
    }

    let packages_obj = obj
        .get("packages")
        .and_then(Value::as_object)
        .ok_or_else(|| lock_err(path, "missing \"packages\" object"))?;

    let mut packages = BTreeMap::new();
    packages.insert(
        String::new(),
        blank(
            String::new(),
            root_name.clone(),
            root_version.clone().unwrap_or_default(),
        ),
    );
    for (dir, (name, version)) in &members {
        packages.insert(
            dir.clone(),
            blank(dir.clone(), name.clone(), version.clone()),
        );
    }

    for (key, entry) in packages_obj {
        validate_pkg_key(key, path)?;
        let tuple = entry
            .as_array()
            .ok_or_else(|| lock_err(path, format!("packages[{key:?}] must be an array")))?;
        let id = tuple
            .first()
            .and_then(Value::as_str)
            .ok_or_else(|| lock_err(path, format!("packages[{key:?}][0] must be a string id")))?;
        let spec = parse_id(id, path)?;
        match spec {
            BunSpec::Workspace { name, rel } => {
                validate_pkg_name(&name, path)?;
                validate_rel_path(&rel, path, "workspace path")?;
                let version = members
                    .get(&rel)
                    .map(|(_, version)| version.clone())
                    .unwrap_or_default();
                let member_name = members
                    .get(&rel)
                    .map(|(member_name, _)| member_name.clone())
                    .filter(|member_name| !member_name.is_empty())
                    .unwrap_or_else(|| name.clone());
                packages
                    .entry(rel.clone())
                    .or_insert_with(|| blank(rel.clone(), member_name.clone(), version.clone()));
                let link_path = format!("node_modules/{name}");
                validate_rel_path(&link_path, path, "install path")?;
                let mut link = blank(link_path.clone(), member_name, version);
                link.link = true;
                link.resolved = Some(rel);
                packages.insert(link_path, link);
            }
            BunSpec::Registry { name, version } => {
                validate_pkg_name(&name, path)?;
                validate_token(&version, path, "version")?;
                if version.is_empty() {
                    return Err(lock_err(
                        path,
                        format!("external package {key:?} is missing version"),
                    ));
                }
                let registry = match tuple.get(1) {
                    None => "",
                    Some(Value::String(s)) => s.as_str(),
                    Some(_) => {
                        return Err(lock_err(
                            path,
                            format!("packages[{key:?}][1] must be a registry string"),
                        ));
                    }
                };
                let tail = tuple_meta_and_integrity(tuple, key, path)?;
                let meta = tail.meta;
                let integrity_raw = tail.integrity;
                let integrity = match integrity_raw {
                    Some(raw) => Some(parse_sri_integrity(raw)?),
                    None => {
                        return Err(Error::operational(
                            "npm.integrity_missing",
                            format!(
                                "{}: external package {key:?} ({name}@{version}) is missing integrity",
                                path.display()
                            ),
                        ));
                    }
                };
                let resolved = Some(bun_tarball_url(registry, &name, &version, path)?);
                let bin = parse_lock_bin(meta.and_then(|obj| obj.get("bin")), &name)?;
                for target in bin.values() {
                    validate_rel_path(target, path, "bin path")?;
                }
                let os = parse_os_cpu(meta.and_then(|obj| obj.get("os")), path, "os")?;
                let cpu = parse_os_cpu(meta.and_then(|obj| obj.get("cpu")), path, "cpu")?;
                let optional = meta
                    .and_then(|obj| obj.get("optional"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let install_path = install_path_for_key(key);
                validate_rel_path(&install_path, path, "install path")?;
                packages.insert(
                    install_path.clone(),
                    NpmLockPackage {
                        install_path,
                        name,
                        version,
                        resolved,
                        integrity,
                        dev: false,
                        optional,
                        link: false,
                        in_bundle: false,
                        has_install_script: false,
                        bin,
                        os,
                        cpu,
                    },
                );
            }
        }
    }

    Ok(PackageLock {
        name: root_name,
        version: root_version,
        lockfile_version: 1,
        packages,
    })
}

enum BunSpec {
    Workspace { name: String, rel: String },
    Registry { name: String, version: String },
}

fn parse_id(id: &str, path: &Path) -> Result<BunSpec> {
    validate_token(id, path, "package id")?;
    let (name, spec) = split_name_spec(id)
        .ok_or_else(|| lock_err(path, format!("package id {id:?} is missing a version")))?;
    if let Some(rel) = spec.strip_prefix("workspace:") {
        return Ok(BunSpec::Workspace {
            name: name.to_string(),
            rel: rel.to_string(),
        });
    }
    if let Some(alias) = spec.strip_prefix("npm:") {
        let (alias_name, alias_version) = split_name_spec(alias)
            .ok_or_else(|| lock_err(path, format!("npm alias {id:?} is missing a version")))?;
        return Ok(BunSpec::Registry {
            name: alias_name.to_string(),
            version: alias_version.to_string(),
        });
    }
    Ok(BunSpec::Registry {
        name: name.to_string(),
        version: spec.to_string(),
    })
}

fn split_name_spec(id: &str) -> Option<(&str, &str)> {
    let bytes = id.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut i = usize::from(bytes[0] == b'@');
    while i < bytes.len() && bytes[i] != b'@' {
        i += 1;
    }
    if i == 0 || i >= bytes.len() {
        return None;
    }
    Some((&id[..i], &id[i + 1..]))
}

struct TupleTail<'a> {
    meta: Option<&'a Map<String, Value>>,
    integrity: Option<&'a str>,
}

fn tuple_meta_and_integrity<'a>(
    tuple: &'a [Value],
    key: &str,
    path: &Path,
) -> Result<TupleTail<'a>> {
    match tuple.len() {
        3 => match &tuple[2] {
            Value::String(integrity) => Ok(TupleTail {
                meta: None,
                integrity: Some(integrity.as_str()),
            }),
            Value::Object(_) => Ok(TupleTail {
                meta: tuple[2].as_object(),
                integrity: None,
            }),
            _ => Err(lock_err(
                path,
                format!("packages[{key:?}][2] must be a meta object or integrity string"),
            )),
        },
        4 => {
            let meta = match &tuple[2] {
                Value::Object(obj) => Some(obj),
                Value::Null => None,
                _ => {
                    return Err(lock_err(
                        path,
                        format!("packages[{key:?}][2] must be an object"),
                    ));
                }
            };
            let integrity = tuple[3].as_str().ok_or_else(|| {
                lock_err(
                    path,
                    format!("packages[{key:?}][3] must be an integrity string"),
                )
            })?;
            Ok(TupleTail {
                meta,
                integrity: Some(integrity),
            })
        }
        other => Err(lock_err(
            path,
            format!(
                "packages[{key:?}] has {other} elements (expected 3 or 4 for a registry package, or 1 for a workspace)"
            ),
        )),
    }
}

fn bun_tarball_url(registry: &str, name: &str, version: &str, path: &Path) -> Result<String> {
    validate_token(registry, path, "registry")?;
    let url = if registry.is_empty() {
        default_tarball(name, version)
    } else {
        let trimmed = registry.trim_end_matches('/');
        if trimmed.ends_with(".tgz") {
            trimmed.to_string()
        } else {
            let bare = name.rsplit('/').next().unwrap_or(name);
            format!("{trimmed}/{name}/-/{bare}-{version}.tgz")
        }
    };
    validate_resolved_url(&url)?;
    Ok(url)
}

fn install_path_for_key(key: &str) -> String {
    let parts = split_pkg_key(key);
    let mut out = format!("node_modules/{}", parts[0]);
    for part in parts.iter().skip(1) {
        out.push_str("/node_modules/");
        out.push_str(part);
    }
    out
}

fn split_pkg_key(key: &str) -> Vec<String> {
    let segs: Vec<&str> = key.split('/').filter(|seg| !seg.is_empty()).collect();
    let mut parts = Vec::new();
    let mut i = 0;
    while i < segs.len() {
        if segs[i].starts_with('@') && i + 1 < segs.len() {
            parts.push(format!("{}/{}", segs[i], segs[i + 1]));
            i += 2;
        } else {
            parts.push(segs[i].to_string());
            i += 1;
        }
    }
    if parts.is_empty() {
        parts.push(key.to_string());
    }
    parts
}

fn parse_os_cpu(val: Option<&Value>, path: &Path, field: &str) -> Result<Vec<String>> {
    match val {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(item)) => {
            validate_token(item, path, field)?;
            Ok(vec![item.clone()])
        }
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let text = item
                    .as_str()
                    .ok_or_else(|| lock_err(path, format!("{field} elements must be strings")))?;
                validate_token(text, path, field)?;
                out.push(text.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(lock_err(path, format!("{field} must be a string or array"))),
    }
}

fn blank(install_path: String, name: String, version: String) -> NpmLockPackage {
    NpmLockPackage {
        install_path,
        name,
        version,
        resolved: None,
        integrity: None,
        dev: false,
        optional: false,
        link: false,
        in_bundle: false,
        has_install_script: false,
        bin: BTreeMap::new(),
        os: Vec::new(),
        cpu: Vec::new(),
    }
}

fn validate_pkg_name(name: &str, path: &Path) -> Result<()> {
    validate_token(name, path, "package name")?;
    if name.starts_with('/') || name.starts_with('\\') || name.starts_with("./") {
        return Err(lock_err(path, format!("absolute package name {name:?}")));
    }
    if let Some(rest) = name.strip_prefix('@') {
        let Some((scope, pkg)) = rest.split_once('/') else {
            return Err(lock_err(
                path,
                format!("invalid scoped package name {name:?}"),
            ));
        };
        if scope.is_empty()
            || pkg.is_empty()
            || scope.contains('/')
            || pkg.contains('/')
            || scope == "."
            || pkg == "."
        {
            return Err(lock_err(
                path,
                format!("invalid scoped package name {name:?}"),
            ));
        }
    } else if name.contains('/') || name == "." {
        return Err(lock_err(path, format!("invalid package name {name:?}")));
    }
    Ok(())
}

fn validate_pkg_key(key: &str, path: &Path) -> Result<()> {
    validate_token(key, path, "package key")?;
    if key.starts_with('/') || key.starts_with('\\') {
        return Err(lock_err(path, format!("absolute package key {key:?}")));
    }
    if key.is_empty() {
        return Err(lock_err(path, "empty package key"));
    }
    for seg in key.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(lock_err(
                path,
                format!("package key {key:?} has an unsafe path segment"),
            ));
        }
    }
    Ok(())
}

fn validate_rel_path(raw: &str, path: &Path, what: &str) -> Result<()> {
    validate_token(raw, path, what)?;
    if raw.is_empty() {
        return Err(lock_err(path, format!("empty {what}")));
    }
    if raw.starts_with('/') || raw.starts_with('\\') || raw.starts_with("~/") {
        return Err(lock_err(path, format!("absolute {what} {raw:?}")));
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err(lock_err(path, format!("absolute {what} {raw:?}")));
    }
    for seg in raw.split(['/', '\\']) {
        if seg == ".." {
            return Err(lock_err(
                path,
                format!("{what} {raw:?} escapes the workspace"),
            ));
        }
    }
    Ok(())
}

fn validate_token(raw: &str, path: &Path, what: &str) -> Result<()> {
    if raw.contains('\0') || raw.contains("..") {
        return Err(lock_err(
            path,
            format!("{what} {raw:?} contains an unsafe sequence"),
        ));
    }
    Ok(())
}

fn lock_err(path: &Path, message: impl AsRef<str>) -> Error {
    Error::operational(
        "js.lock_invalid",
        format!("{}: {}", path.display(), message.as_ref()),
    )
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha512};

    use super::*;

    fn sri() -> String {
        format!("sha512-{}", b64_encode(&Sha512::digest(b"bun-pkg")))
    }

    fn b64_encode(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((n >> 6) & 63) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(n & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn parse(text: &str) -> Result<PackageLock> {
        parse_bun_lock(text.as_bytes(), Path::new("bun.lock"))
    }

    #[test]
    fn v1_workspace_scoped_bin_alias_and_default_registry() {
        let integrity = sri();
        let text = format!(
            r#"{{
  // bun text lock
  "lockfileVersion": 1,
  "workspaces": {{
    "": {{
      "name": "demo",
      "version": "1.0.0",
    }},
    "packages/ui": {{
      "name": "@demo/ui",
      "version": "0.1.0",
    }},
  }},
  "packages": {{
    "@demo/ui": ["@demo/ui@workspace:packages/ui"],
    "@scope/pkg": ["@scope/pkg@1.2.3", "", {{ "bin": {{ "scope-pkg": "bin/scope.js" }}, "peerDependencies": {{ "react": "^18.2.0" }} }}, "{integrity}"],
    "left-pad": ["left-pad@1.0.0", "", {{ "bin": "./index.js", "os": "linux", "cpu": ["x64"] }}, "{integrity}"],
    "string-width": ["string-width@npm:string-width-cjs@4.2.3", "", {{}}, "{integrity}"],
    "@scope/pkg/@nested/dep": ["@nested/dep@2.0.0", "https://registry.example.test", {{}}, "{integrity}"],
  }},
}}"#
        );
        let lock = parse(&text).expect("bun lock");
        assert!(looks_like_bun_lock(text.as_bytes()));
        assert!(PackageLock::check_canonical(text.as_bytes()).expect("canonical"));
        assert_eq!(lock.lockfile_version, 1);
        assert_eq!(lock.name, "demo");
        assert_eq!(lock.version.as_deref(), Some("1.0.0"));

        let root = lock.packages.get("").expect("root");
        assert_eq!(root.name, "demo");
        let member = lock.packages.get("packages/ui").expect("member");
        assert_eq!(member.name, "@demo/ui");
        assert_eq!(member.version, "0.1.0");
        let link = lock.packages.get("node_modules/@demo/ui").expect("link");
        assert!(link.link);
        assert_eq!(link.resolved.as_deref(), Some("packages/ui"));

        let scoped = lock
            .packages
            .get("node_modules/@scope/pkg")
            .expect("scoped");
        assert_eq!(scoped.name, "@scope/pkg");
        assert_eq!(scoped.version, "1.2.3");
        assert_eq!(
            scoped.resolved.as_deref(),
            Some("https://registry.npmjs.org/@scope/pkg/-/pkg-1.2.3.tgz")
        );
        assert!(scoped.integrity.is_some());
        assert_eq!(
            scoped.bin.get("scope-pkg").map(String::as_str),
            Some("bin/scope.js")
        );

        let left = lock.packages.get("node_modules/left-pad").expect("left");
        assert_eq!(
            left.resolved.as_deref(),
            Some("https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz")
        );
        assert_eq!(
            left.bin.get("left-pad").map(String::as_str),
            Some("./index.js")
        );
        assert_eq!(left.os, vec!["linux".to_string()]);
        assert_eq!(left.cpu, vec!["x64".to_string()]);

        let alias = lock
            .packages
            .get("node_modules/string-width")
            .expect("alias");
        assert_eq!(alias.name, "string-width-cjs");
        assert_eq!(alias.version, "4.2.3");
        assert_eq!(
            alias.resolved.as_deref(),
            Some("https://registry.npmjs.org/string-width-cjs/-/string-width-cjs-4.2.3.tgz")
        );

        let nested = lock
            .packages
            .get("node_modules/@scope/pkg/node_modules/@nested/dep")
            .expect("nested");
        assert_eq!(nested.name, "@nested/dep");
        assert_eq!(
            nested.resolved.as_deref(),
            Some("https://registry.example.test/@nested/dep/-/dep-2.0.0.tgz")
        );
    }

    #[test]
    fn refuses_sha1_integrity() {
        let text = r#"{
  "lockfileVersion": 1,
  "packages": {
    "left-pad": ["left-pad@1.0.0", "", {}, "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="],
  },
}"#;
        let err = parse(text).expect_err("sha1");
        assert_eq!(err.code, "npm.integrity_weak");
    }

    #[test]
    fn refuses_missing_integrity() {
        let text = r#"{
  "lockfileVersion": 1,
  "packages": {
    "left-pad": ["left-pad@1.0.0", "", {}],
  },
}"#;
        let err = parse(text).expect_err("missing sri");
        assert_eq!(err.code, "npm.integrity_missing");
    }

    #[test]
    fn refuses_path_traversal_absolute_and_null() {
        let integrity = sri();
        let traversal = r#"{
  "lockfileVersion": 1,
  "packages": {
    "evil": ["evil@workspace:../../etc/passwd"],
  },
}"#;
        let err = parse(traversal).expect_err("traversal");
        assert_eq!(err.code, "js.lock_invalid");
        assert!(err.message.contains("escapes") || err.message.contains("unsafe"));

        let absolute = r#"{
  "lockfileVersion": 1,
  "workspaces": { "/etc": { "name": "abs", "version": "1.0.0" } },
  "packages": {},
}"#;
        let err = parse(absolute).expect_err("absolute");
        assert_eq!(err.code, "js.lock_invalid");

        let null_byte = format!(
            "{{\"lockfileVersion\":1,\"packages\":{{\"bad\\u0000\":[\"bad\\u0000@1.0.0\",\"\",{{}},\"{integrity}\"]}}}}"
        );
        let err = parse(&null_byte).expect_err("null");
        assert_eq!(err.code, "js.lock_invalid");
    }
}
