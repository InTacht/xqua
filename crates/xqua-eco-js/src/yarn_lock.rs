//! Yarn Classic `yarn.lock` (v1) parser.
//!
//! Parses `# yarn lockfile v1` stanzas into [`PackageLock`] so `xqua lock`,
//! `xqua fetch`, and the JS engine share one install model. Yarn v1 lockfiles
//! are check-only and never rewritten. Yarn Berry (`__metadata:` header) uses
//! zip checksums rather than npm tarball SRI and fails closed with
//! `js.lockfile_unsupported`.

use std::{collections::BTreeMap, path::Path};

use xqua_os::{Error, Result};

use crate::lock::{NpmLockPackage, PackageLock, parse_sri_integrity, validate_resolved_url};

const YARN_V1_HEADER: &str = "# yarn lockfile v1";

/// True when `path` ends with `yarn.lock`.
pub(crate) fn is_yarn_lock_path(path: &Path) -> bool {
    path.file_name().and_then(|name| name.to_str()) == Some("yarn.lock")
}

/// True when `input` should be parsed as Yarn lockfile.
pub(crate) fn is_yarn_lock_input(path: &Path, text: &str) -> bool {
    is_yarn_lock_path(path) || text_looks_like_yarn_lock(text)
}

/// Content sniff for `PackageLock::check_canonical`, which does not see the path.
pub(crate) fn looks_like_yarn_lock(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    text_looks_like_yarn_lock(text)
}

fn text_looks_like_yarn_lock(text: &str) -> bool {
    let trimmed = text.trim_start_matches('\u{feff}');
    trimmed.starts_with(YARN_V1_HEADER)
        || trimmed.contains(&format!("\n{YARN_V1_HEADER}"))
        || trimmed.lines().any(|line| line == "__metadata:")
}

/// Valid Yarn v1 lockfiles are check-only. Canonicalization never rewrites them.
pub(crate) fn check_yarn_canonical(bytes: &[u8]) -> Result<bool> {
    let _parsed = parse_yarn_lock(bytes, Path::new("yarn.lock"))?;
    Ok(true)
}

/// Parse Yarn v1 lock bytes into [`PackageLock`].
pub(crate) fn parse_yarn_lock(bytes: &[u8], path: &Path) -> Result<PackageLock> {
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
    parse_yarn_text(text, path)
}

pub(crate) fn parse_yarn_text(text: &str, path: &Path) -> Result<PackageLock> {
    if text.lines().any(|line| line.trim_end() == "__metadata:") {
        return Err(Error::operational(
            "js.lockfile_unsupported",
            format!(
                "{}: Yarn Berry lockfiles use zip checksums rather than npm tarball SRI; use Yarn v1, package-lock.json, pnpm-lock.yaml, or text bun.lock",
                path.display()
            ),
        ));
    }
    let has_v1_header = text
        .lines()
        .take(10)
        .any(|line| line.trim() == YARN_V1_HEADER);
    if !has_v1_header {
        return Err(Error::operational(
            "js.lock_invalid",
            format!("{}: missing `{YARN_V1_HEADER}` header", path.display()),
        ));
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

    let mut current: Option<Stanza> = None;
    let mut in_nested_block = false;
    let mut seen_versions: BTreeMap<(String, String), ()> = BTreeMap::new();

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            if trimmed.is_empty() {
                in_nested_block = false;
                if let Some(stanza) = current.take() {
                    finish_stanza(stanza, path, &mut packages, &mut seen_versions)?;
                }
            }
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_nested_block = false;
            if let Some(stanza) = current.take() {
                finish_stanza(stanza, path, &mut packages, &mut seen_versions)?;
            }
            let header = line.strip_suffix(':').ok_or_else(|| {
                Error::operational(
                    "js.lock_invalid",
                    format!(
                        "{}: expected stanza header ending with ':' near {:?}",
                        path.display(),
                        line
                    ),
                )
            })?;
            let name = parse_first_selector_name(header, path)?;
            current = Some(Stanza {
                name,
                version: None,
                resolved: None,
                integrity: None,
            });
            continue;
        }

        let Some(stanza) = current.as_mut() else {
            return Err(Error::operational(
                "js.lock_invalid",
                format!(
                    "{}: unexpected indented line outside stanza",
                    path.display()
                ),
            ));
        };

        let indent = line
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        if indent >= 4 {
            continue;
        }
        if in_nested_block && indent >= 4 {
            continue;
        }
        in_nested_block = false;

        if trimmed.ends_with(':') {
            in_nested_block = true;
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("version ") {
            stanza.version = Some(unquote(rest.trim()));
        } else if let Some(rest) = trimmed.strip_prefix("resolved ") {
            stanza.resolved = Some(unquote(rest.trim()));
        } else if let Some(rest) = trimmed.strip_prefix("integrity ") {
            stanza.integrity = Some(unquote(rest.trim()));
        }
    }

    if let Some(stanza) = current.take() {
        finish_stanza(stanza, path, &mut packages, &mut seen_versions)?;
    }

    Ok(PackageLock {
        name: String::new(),
        version: None,
        lockfile_version: 1,
        packages,
    })
}

struct Stanza {
    name: String,
    version: Option<String>,
    resolved: Option<String>,
    integrity: Option<String>,
}

fn finish_stanza(
    stanza: Stanza,
    path: &Path,
    packages: &mut BTreeMap<String, NpmLockPackage>,
    seen_versions: &mut BTreeMap<(String, String), ()>,
) -> Result<()> {
    validate_name(&stanza.name, path)?;
    let version = stanza.version.unwrap_or_default();
    validate_token(&version, path, "version")?;
    if version.is_empty() {
        return Err(Error::operational(
            "js.lock_invalid",
            format!(
                "{}: package {:?} is missing version",
                path.display(),
                stanza.name
            ),
        ));
    }
    let resolved = match stanza.resolved {
        Some(raw) => {
            let url = raw.split('#').next().unwrap_or(&raw).to_string();
            validate_resolved_url(&url)?;
            Some(url)
        }
        None => None,
    };
    let integrity_raw = stanza.integrity.ok_or_else(|| {
        Error::operational(
            "npm.integrity_missing",
            format!(
                "{}: external package {:?} ({}@{version}) is missing integrity",
                path.display(),
                stanza.name,
                stanza.name
            ),
        )
    })?;
    let integrity = parse_sri_integrity(&integrity_raw)?;

    if seen_versions
        .insert((stanza.name.clone(), version.clone()), ())
        .is_some()
    {
        return Ok(());
    }

    let primary_path = format!("node_modules/{}", stanza.name);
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
        format!(
            "node_modules/.yarn-multi/{safe_ver}/node_modules/{}",
            stanza.name
        )
    } else {
        primary_path
    };

    packages.insert(
        install_path.clone(),
        NpmLockPackage {
            install_path,
            name: stanza.name,
            version,
            resolved,
            integrity: Some(integrity),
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
    Ok(())
}

fn parse_first_selector_name(header: &str, path: &Path) -> Result<String> {
    let first = if let Some(rest) = header.strip_prefix('"') {
        let end = rest.find('"').ok_or_else(|| {
            Error::operational(
                "js.lock_invalid",
                format!(
                    "{}: unterminated quoted selector {:?}",
                    path.display(),
                    header
                ),
            )
        })?;
        &rest[..end]
    } else {
        header.split(',').next().unwrap_or(header).trim()
    };
    let name = if let Some(after_at) = first.strip_prefix('@') {
        let sep = after_at.find('@').ok_or_else(|| {
            Error::operational(
                "js.lock_invalid",
                format!("{}: invalid scoped selector {:?}", path.display(), first),
            )
        })?;
        &first[..1 + sep]
    } else {
        let sep = first.find('@').ok_or_else(|| {
            Error::operational(
                "js.lock_invalid",
                format!("{}: invalid selector {:?}", path.display(), first),
            )
        })?;
        &first[..sep]
    };
    validate_name(name, path)?;
    Ok(name.to_string())
}

fn unquote(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        raw[1..raw.len() - 1].to_string()
    } else {
        raw.to_string()
    }
}

fn validate_name(name: &str, path: &Path) -> Result<()> {
    if name.is_empty()
        || name.contains("..")
        || name.contains('\\')
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(Error::operational(
            "js.lock_invalid",
            format!("{}: invalid package name {name:?}", path.display()),
        ));
    }
    if let Some(rest) = name.strip_prefix('@') {
        let mut parts = rest.split('/');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(scope), Some(pkg), None) if !scope.is_empty() && !pkg.is_empty() => Ok(()),
            _ => Err(Error::operational(
                "js.lock_invalid",
                format!("{}: invalid scoped package name {name:?}", path.display()),
            )),
        }
    } else if name.contains('/') {
        Err(Error::operational(
            "js.lock_invalid",
            format!("{}: invalid unscoped package name {name:?}", path.display()),
        ))
    } else {
        Ok(())
    }
}

fn validate_token(value: &str, path: &Path, label: &str) -> Result<()> {
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::operational(
            "js.lock_invalid",
            format!("{}: invalid {label} {value:?}", path.display()),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA512_EMPTY: &str = "sha512-z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==";

    #[test]
    fn test_parse_yarn_v1_valid_scoped_and_multi_selector() {
        let raw = format!(
            "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n\
             # yarn lockfile v1\n\n\
             \"@scope/pkg@^1.0.0\", \"@scope/pkg@~1.2.0\":\n\
             \x20 version \"1.2.3\"\n\
             \x20 resolved \"https://registry.yarnpkg.org/@scope/pkg/-/pkg-1.2.3.tgz#deadbeef\"\n\
             \x20 integrity {SHA512_EMPTY}\n\
             \x20 dependencies:\n\
             \x20   left-pad \"^1.0.0\"\n\n\
             left-pad@^1.0.0:\n\
             \x20 version \"1.0.0\"\n\
             \x20 resolved \"https://registry.yarnpkg.org/left-pad/-/left-pad-1.0.0.tgz#abcd\"\n\
             \x20 integrity {SHA512_EMPTY}\n"
        );
        let parsed = parse_yarn_lock(raw.as_bytes(), Path::new("yarn.lock")).expect("parse");
        assert_eq!(parsed.lockfile_version, 1);
        assert!(parsed.packages.contains_key(""));
        let scoped = parsed
            .packages
            .get("node_modules/@scope/pkg")
            .expect("scoped");
        assert_eq!(scoped.version, "1.2.3");
        assert_eq!(
            scoped.resolved.as_deref(),
            Some("https://registry.yarnpkg.org/@scope/pkg/-/pkg-1.2.3.tgz")
        );
        let lp = parsed
            .packages
            .get("node_modules/left-pad")
            .expect("left-pad");
        assert_eq!(lp.version, "1.0.0");
    }

    #[test]
    fn test_parse_yarn_refusals() {
        let berry = "__metadata:\n  version: 8\n";
        let err = parse_yarn_lock(berry.as_bytes(), Path::new("yarn.lock")).unwrap_err();
        assert_eq!(err.code, "js.lockfile_unsupported");

        let missing_integrity = "# yarn lockfile v1\n\nfoo@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\"\n";
        let err =
            parse_yarn_lock(missing_integrity.as_bytes(), Path::new("yarn.lock")).unwrap_err();
        assert_eq!(err.code, "npm.integrity_missing");

        let weak = "# yarn lockfile v1\n\nfoo@^1.0.0:\n  version \"1.0.0\"\n  integrity sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk=\n";
        let err = parse_yarn_lock(weak.as_bytes(), Path::new("yarn.lock")).unwrap_err();
        assert_eq!(err.code, "npm.integrity_weak");

        let bad_url = format!(
            "# yarn lockfile v1\n\nfoo@^1.0.0:\n  version \"1.0.0\"\n  resolved \"ftp://evil.example/foo.tgz\"\n  integrity {SHA512_EMPTY}\n"
        );
        assert!(parse_yarn_lock(bad_url.as_bytes(), Path::new("yarn.lock")).is_err());
    }
}
