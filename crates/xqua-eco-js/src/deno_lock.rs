//! Deno `deno.lock` (v4 and v5) parser.
//!
//! Parses the `"npm"` section into [`PackageLock`] so `xqua lock`, `xqua fetch`,
//! and the JS engine share one install model. `deno.lock` files are check-only
//! and never rewritten. Non-empty `"jsr"` or `"remote"` sections fail closed
//! with `js.lockfile_unsupported`.

use std::{collections::BTreeMap, path::Path};

use serde_json::Value;
use xqua_os::{Error, Result};

use crate::{
    lock::{
        NpmLockPackage, PackageLock, parse_lock_bin, parse_sri_integrity, parse_string_list,
        validate_resolved_url,
    },
    pnpm_lock::default_tarball,
};

/// True when `path` ends with `deno.lock`.
pub(crate) fn is_deno_lock_path(path: &Path) -> bool {
    path.file_name().and_then(|name| name.to_str()) == Some("deno.lock")
}

/// True when `input` should be parsed as `deno.lock`.
pub(crate) fn is_deno_lock_input(path: &Path, text: &str) -> bool {
    is_deno_lock_path(path) || text_looks_like_deno_lock(text)
}

/// Content sniff for `PackageLock::check_canonical`, which does not see the path.
pub(crate) fn looks_like_deno_lock(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    text_looks_like_deno_lock(text)
}

fn text_looks_like_deno_lock(text: &str) -> bool {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if !trimmed.starts_with('{') || text.contains("\"lockfileVersion\"") {
        return false;
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return false;
    };
    matches!(val.get("version").and_then(Value::as_str), Some("4" | "5"))
}

/// Valid `deno.lock` files are check-only. Canonicalization never rewrites them.
pub(crate) fn check_deno_canonical(bytes: &[u8]) -> Result<bool> {
    let _parsed = parse_deno_lock(bytes, Path::new("deno.lock"))?;
    Ok(true)
}

/// Parse `deno.lock` bytes (v4 or v5) into [`PackageLock`].
pub(crate) fn parse_deno_lock(bytes: &[u8], path: &Path) -> Result<PackageLock> {
    if bytes.starts_with(b"\xef\xbb\xbf") {
        return Err(Error::operational(
            "js.lock_invalid",
            format!("{} starts with a byte order mark", path.display()),
        ));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| {
        Error::operational(
            "js.lock_invalid",
            format!("{} is not valid UTF-8", path.display()),
        )
    })?;
    parse_deno_text(text, path)
}

pub(crate) fn parse_deno_text(text: &str, path: &Path) -> Result<PackageLock> {
    let val: Value = serde_json::from_str(text)
        .map_err(|e| Error::operational("js.lock_invalid", format!("{}: {e}", path.display())))?;
    let obj = val.as_object().ok_or_else(|| {
        Error::operational(
            "js.lock_invalid",
            format!("{} root must be a JSON object", path.display()),
        )
    })?;
    let version_str = obj.get("version").and_then(Value::as_str).ok_or_else(|| {
        Error::operational(
            "js.lock_invalid",
            format!("{}: missing string \"version\" field", path.display()),
        )
    })?;
    let lockfile_version = match version_str {
        "4" => 4u32,
        "5" => 5u32,
        other => {
            return Err(Error::operational(
                "js.lock_invalid",
                format!(
                    "{}: unsupported deno.lock version {other:?}; expected \"4\" or \"5\"",
                    path.display()
                ),
            ));
        }
    };

    for unsupported_key in ["jsr", "remote"] {
        if let Some(map) = obj.get(unsupported_key).and_then(Value::as_object)
            && !map.is_empty()
        {
            return Err(Error::operational(
                "js.lockfile_unsupported",
                format!(
                    "{}: deno.lock contains JSR or remote URL packages; only npm packages are supported",
                    path.display()
                ),
            ));
        }
    }

    let mut packages: BTreeMap<String, NpmLockPackage> = BTreeMap::new();
    packages.insert(
        String::new(),
        NpmLockPackage {
            install_path: String::new(),
            name: String::new(),
            version: String::new(),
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
        },
    );

    let mut seen_versions: BTreeMap<(String, String), ()> = BTreeMap::new();
    if let Some(npm) = obj.get("npm").and_then(Value::as_object) {
        for (spec, entry_val) in npm {
            let (name, version) = parse_npm_spec(spec, path)?;
            let entry = entry_val.as_object().ok_or_else(|| {
                Error::operational(
                    "js.lock_invalid",
                    format!("{}: npm[{spec:?}] must be an object", path.display()),
                )
            })?;
            let integrity_raw = entry.get("integrity").and_then(Value::as_str).ok_or_else(
                || {
                    Error::operational(
                        "npm.integrity_missing",
                        format!(
                            "{}: external package {spec:?} ({name}@{version}) is missing integrity",
                            path.display()
                        ),
                    )
                },
            )?;
            let integrity = parse_sri_integrity(integrity_raw)?;
            let resolved = match entry.get("tarball").and_then(Value::as_str) {
                Some(url) if !url.is_empty() => {
                    validate_resolved_url(url)?;
                    url.to_string()
                }
                _ => default_tarball(&name, &version),
            };
            let bin = parse_lock_bin(entry.get("bin"), &name)?;
            let os = parse_string_list(entry.get("os"))?;
            let cpu = parse_string_list(entry.get("cpu"))?;

            if seen_versions
                .insert((name.clone(), version.clone()), ())
                .is_some()
            {
                continue;
            }
            let primary_path = format!("node_modules/{name}");
            let install_path = if packages.contains_key(&primary_path) {
                let safe_ver: String = version
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                format!("node_modules/.deno-multi/{safe_ver}/node_modules/{name}")
            } else {
                primary_path
            };
            packages.insert(
                install_path.clone(),
                NpmLockPackage {
                    install_path,
                    name,
                    version,
                    resolved: Some(resolved),
                    integrity: Some(integrity),
                    dev: false,
                    optional: false,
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

    Ok(PackageLock {
        name: String::new(),
        version: None,
        lockfile_version,
        packages,
    })
}

fn parse_npm_spec(spec: &str, path: &Path) -> Result<(String, String)> {
    let (name, raw_ver) = if let Some(after_at) = spec.strip_prefix('@') {
        let sep = after_at.find('@').ok_or_else(|| {
            Error::operational(
                "js.lock_invalid",
                format!("{}: invalid scoped npm key {spec:?}", path.display()),
            )
        })?;
        (&spec[..1 + sep], &spec[2 + sep..])
    } else {
        let sep = spec.find('@').ok_or_else(|| {
            Error::operational(
                "js.lock_invalid",
                format!("{}: invalid npm key {spec:?}", path.display()),
            )
        })?;
        (&spec[..sep], &spec[sep + 1..])
    };
    let version = raw_ver.split('_').next().unwrap_or(raw_ver);
    if name.is_empty()
        || version.is_empty()
        || name.contains("..")
        || name.contains('\\')
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
        || version.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(Error::operational(
            "js.lock_invalid",
            format!("{}: invalid npm package key {spec:?}", path.display()),
        ));
    }
    Ok((name.to_string(), version.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA512_EMPTY: &str = "sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==";

    #[test]
    fn test_parse_deno_v4_and_v5_valid() {
        let v4 = format!(
            "{{\n\
               \"version\": \"4\",\n\
               \"npm\": {{\n\
                 \"@scope/pkg@1.2.3_react@18.2.0\": {{\n\
                   \"integrity\": \"{SHA512_EMPTY}\",\n\
                   \"tarball\": \"http://127.0.0.1:9999/scope-pkg-1.2.3.tgz\"\n\
                 }},\n\
                 \"left-pad@1.0.0\": {{\n\
                   \"integrity\": \"{SHA512_EMPTY}\"\n\
                 }}\n\
               }}\n\
             }}\n"
        );
        let parsed = parse_deno_lock(v4.as_bytes(), Path::new("deno.lock")).expect("v4");
        assert_eq!(parsed.lockfile_version, 4);
        let scoped = parsed
            .packages
            .get("node_modules/@scope/pkg")
            .expect("scoped");
        assert_eq!(scoped.version, "1.2.3");
        assert_eq!(
            scoped.resolved.as_deref(),
            Some("http://127.0.0.1:9999/scope-pkg-1.2.3.tgz")
        );
        let lp = parsed
            .packages
            .get("node_modules/left-pad")
            .expect("left-pad");
        assert_eq!(
            lp.resolved.as_deref(),
            Some("https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz")
        );

        let v5 = format!(
            "{{\"version\": \"5\", \"npm\": {{\"left-pad@1.0.0\": {{\"integrity\": \"{SHA512_EMPTY}\"}}}}}}"
        );
        let parsed_v5 = parse_deno_lock(v5.as_bytes(), Path::new("deno.lock")).expect("v5");
        assert_eq!(parsed_v5.lockfile_version, 5);
    }

    #[test]
    fn test_parse_deno_refusals() {
        let jsr = r#"{"version": "4", "jsr": {"@std/path@1.0.0": {"integrity": "abc"}}}"#;
        let err = parse_deno_lock(jsr.as_bytes(), Path::new("deno.lock")).unwrap_err();
        assert_eq!(err.code, "js.lockfile_unsupported");

        let remote = r#"{"version": "4", "remote": {"https://example.com/a.ts": "abc"}}"#;
        let err = parse_deno_lock(remote.as_bytes(), Path::new("deno.lock")).unwrap_err();
        assert_eq!(err.code, "js.lockfile_unsupported");

        let v3 = r#"{"version": "3", "npm": {}}"#;
        let err = parse_deno_lock(v3.as_bytes(), Path::new("deno.lock")).unwrap_err();
        assert_eq!(err.code, "js.lock_invalid");

        let missing = r#"{"version": "4", "npm": {"left-pad@1.0.0": {}}}"#;
        let err = parse_deno_lock(missing.as_bytes(), Path::new("deno.lock")).unwrap_err();
        assert_eq!(err.code, "npm.integrity_missing");

        let weak = r#"{"version": "4", "npm": {"left-pad@1.0.0": {"integrity": "sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk="}}}"#;
        let err = parse_deno_lock(weak.as_bytes(), Path::new("deno.lock")).unwrap_err();
        assert_eq!(err.code, "npm.integrity_weak");
    }
}
