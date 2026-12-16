//! Line-oriented `go.mod` and `go.work` parsers, replace resolution, and ceiling checks.

use std::path::Path;

use semver::Version;
use xqua_os::{Error, Host, Result};

use crate::ids::{CanonicalGoModulePath, MAX_GO_MOD_BYTES, MAX_GO_WORKSPACE_MODULES};

/// One `require` line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoRequire {
    /// Unescaped module path.
    pub path: CanonicalGoModulePath,
    /// Canonical module version (`v1.2.3`).
    pub version: String,
    /// True when the line comment contains `indirect`.
    pub indirect: bool,
}

/// One `exclude` or a module coordinate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoModuleRef {
    /// Unescaped module path.
    pub path: CanonicalGoModulePath,
    /// Canonical module version.
    pub version: String,
}

/// One `replace` directive. A missing `old_version` matches every version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoReplace {
    /// Module path being replaced.
    pub old_path: CanonicalGoModulePath,
    /// When set, only this version is replaced.
    pub old_version: Option<String>,
    /// Replacement module path, or a relative directory when [`Self::local`].
    pub new_path: String,
    /// Replacement version. Absent for a local directory.
    pub new_version: Option<String>,
    /// True when the target is a relative or absolute directory.
    pub local: bool,
}

/// One `retract` directive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GoRetract {
    /// A single retracted version.
    Version(String),
    /// An inclusive retracted range.
    Range(String, String),
}

/// A parsed `go.mod`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoModFile {
    /// `module` path.
    pub module: CanonicalGoModulePath,
    /// `go` directive, when present (`1.22.0`).
    pub go_version: Option<String>,
    /// `toolchain` directive, when present (`go1.22.5`).
    pub toolchain: Option<String>,
    /// Required modules in source order.
    pub requires: Vec<GoRequire>,
    /// Excluded modules.
    pub excludes: Vec<GoModuleRef>,
    /// Replace directives in source order.
    pub replaces: Vec<GoReplace>,
    /// Retract directives.
    pub retracts: Vec<GoRetract>,
}

/// A parsed `go.work`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoWorkFile {
    /// `go` directive, when present.
    pub go_version: Option<String>,
    /// `toolchain` directive, when present.
    pub toolchain: Option<String>,
    /// `use` directories, repo-relative as written.
    pub uses: Vec<String>,
    /// Workspace replaces. These override member `go.mod` replaces.
    pub replaces: Vec<GoReplace>,
}

/// A module coordinate that must have an `h1:` archive line in `go.sum`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SumTarget {
    /// Unescaped module path after replace resolution.
    pub module: String,
    /// Unescaped version after replace resolution.
    pub version: String,
}

/// Read and parse `go.mod` through `host`.
pub fn load_go_mod(host: &Host<'_>, path: &Path) -> Result<GoModFile> {
    let bytes = read_capped(host, path, "go.mod")?;
    parse_go_mod(&bytes)
}

/// Read and parse `go.work` through `host`.
pub fn load_go_work(host: &Host<'_>, path: &Path) -> Result<GoWorkFile> {
    let bytes = read_capped(host, path, "go.work")?;
    parse_go_work(&bytes)
}

fn read_capped(host: &Host<'_>, path: &Path, what: &str) -> Result<Vec<u8>> {
    let bytes = host
        .fs
        .read(path)
        .map_err(|e| Error::from_io("go.mod_parse", e))?;
    if bytes.len() > MAX_GO_MOD_BYTES {
        return Err(Error::operational(
            "go.mod_too_large",
            format!("{what} exceeds {MAX_GO_MOD_BYTES} bytes"),
        ));
    }
    Ok(bytes)
}

/// Parse `go.mod` bytes. Fails closed on BOM, bad UTF-8, duplicates, and bad versions.
pub fn parse_go_mod(bytes: &[u8]) -> Result<GoModFile> {
    let lines = prep_lines(bytes, "go.mod")?;
    let blocks = split_blocks(&lines, true)?;
    let mut module = None;
    let mut go_version = None;
    let mut toolchain = None;
    let mut requires = Vec::new();
    let mut excludes = Vec::new();
    let mut replaces = Vec::new();
    let mut retracts = Vec::new();
    for block in blocks {
        match block.directive.as_str() {
            "module" => {
                if module.is_some() || block.args.len() != 1 || !block.inner.is_empty() {
                    return Err(mod_invalid(
                        "go.mod module directive is missing or repeated",
                    ));
                }
                module = Some(CanonicalGoModulePath::parse(&block.args[0])?);
            }
            "go" => {
                if go_version.is_some() || block.args.len() != 1 || !block.inner.is_empty() {
                    return Err(mod_invalid("go.mod go directive is missing or repeated"));
                }
                if !is_go_language_version(&block.args[0]) {
                    return Err(mod_invalid(format!("invalid go version {}", block.args[0])));
                }
                go_version = Some(block.args[0].clone());
            }
            "toolchain" => {
                if toolchain.is_some() || block.args.len() != 1 || !block.inner.is_empty() {
                    return Err(mod_invalid("go.mod toolchain directive is invalid"));
                }
                toolchain = Some(block.args[0].clone());
            }
            "godebug" => {}
            "require" => parse_require_block(&block, &mut requires)?,
            "exclude" => parse_exclude_block(&block, &mut excludes)?,
            "replace" => parse_replace_block(&block, &mut replaces)?,
            "retract" => parse_retract_block(&block, &mut retracts)?,
            other => {
                return Err(Error::operational(
                    "go.mod_parse",
                    format!("unknown go.mod directive {other:?}"),
                ));
            }
        }
    }
    let Some(module) = module else {
        return Err(mod_invalid("go.mod is missing a module directive"));
    };
    if requires.len() > MAX_GO_WORKSPACE_MODULES {
        return Err(mod_invalid("go.mod require list exceeds the module cap"));
    }
    Ok(GoModFile {
        module,
        go_version,
        toolchain,
        requires,
        excludes,
        replaces,
        retracts,
    })
}

/// Parse `go.work` bytes.
pub fn parse_go_work(bytes: &[u8]) -> Result<GoWorkFile> {
    let lines = prep_lines(bytes, "go.work")?;
    let blocks = split_blocks(&lines, false)?;
    let mut go_version = None;
    let mut toolchain = None;
    let mut uses = Vec::new();
    let mut replaces = Vec::new();
    for block in blocks {
        match block.directive.as_str() {
            "go" => {
                if go_version.is_some() || block.args.len() != 1 || !block.inner.is_empty() {
                    return Err(mod_invalid("go.work go directive is invalid"));
                }
                if !is_go_language_version(&block.args[0]) {
                    return Err(mod_invalid(format!("invalid go version {}", block.args[0])));
                }
                go_version = Some(block.args[0].clone());
            }
            "toolchain" => {
                if toolchain.is_some() || block.args.len() != 1 || !block.inner.is_empty() {
                    return Err(mod_invalid("go.work toolchain directive is invalid"));
                }
                toolchain = Some(block.args[0].clone());
            }
            "godebug" => {}
            "use" => {
                let rows = if block.inner.is_empty() {
                    vec![block.args.clone()]
                } else if block.args.is_empty() {
                    block.inner.clone()
                } else {
                    return Err(Error::operational(
                        "go.mod_parse",
                        "go.work use block mixes a header argument with a body",
                    ));
                };
                for row in rows {
                    if row.len() != 1 {
                        return Err(mod_invalid("go.work use expects one path"));
                    }
                    check_use_path(&row[0])?;
                    uses.push(row[0].clone());
                }
            }
            "replace" => parse_replace_block(&block, &mut replaces)?,
            other => {
                return Err(Error::operational(
                    "go.mod_parse",
                    format!("unknown go.work directive {other:?}"),
                ));
            }
        }
    }
    if uses.len() > MAX_GO_WORKSPACE_MODULES {
        return Err(mod_invalid("go.work use list exceeds the module cap"));
    }
    Ok(GoWorkFile {
        go_version,
        toolchain,
        uses,
        replaces,
    })
}

/// True when `rel` stays inside `base` after lexical normalization.
pub fn path_stays_inside(base: &str, rel: &str) -> bool {
    if rel.starts_with('/') || rel.starts_with('\\') || is_windows_abs(rel) {
        return false;
    }
    let mut stack: Vec<&str> = base
        .split(['/', '\\'])
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    for part in rel.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if stack.pop().is_none() {
                return false;
            }
        } else {
            stack.push(part);
        }
    }
    true
}

/// Resolve requires through `go.mod` replaces, then `go.work` replaces.
/// Local directory targets are omitted. Remote targets are the sum coordinates.
pub fn resolve_sum_targets(
    requires: &[GoRequire],
    mod_replaces: &[GoReplace],
    work_replaces: &[GoReplace],
) -> Result<Vec<SumTarget>> {
    let mut out = Vec::new();
    for req in requires {
        if let Some(target) = lookup_replace(req, work_replaces, mod_replaces)? {
            out.push(target);
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

fn lookup_replace(
    req: &GoRequire,
    work_replaces: &[GoReplace],
    mod_replaces: &[GoReplace],
) -> Result<Option<SumTarget>> {
    let path = req.path.as_str();
    let chosen = find_replace(work_replaces, path, &req.version)
        .or_else(|| find_replace(mod_replaces, path, &req.version));
    let Some(rep) = chosen else {
        return Ok(Some(SumTarget {
            module: path.to_string(),
            version: req.version.clone(),
        }));
    };
    if rep.local {
        return Ok(None);
    }
    let version = rep.new_version.clone().ok_or_else(|| {
        mod_invalid(format!(
            "remote replace for {} is missing a version",
            rep.old_path
        ))
    })?;
    Ok(Some(SumTarget {
        module: rep.new_path.clone(),
        version,
    }))
}

fn find_replace<'a>(replaces: &'a [GoReplace], path: &str, version: &str) -> Option<&'a GoReplace> {
    let mut versionless = None;
    for rep in replaces {
        if rep.old_path.as_str() != path {
            continue;
        }
        if rep.old_version.as_deref() == Some(version) {
            return Some(rep);
        }
        if rep.old_version.is_none() {
            versionless = Some(rep);
        }
    }
    versionless
}

struct Block {
    directive: String,
    args: Vec<String>,
    inner: Vec<Vec<String>>,
}

struct Line {
    tokens: Vec<String>,
    indirect: bool,
}

fn prep_lines(bytes: &[u8], what: &str) -> Result<Vec<Line>> {
    if bytes.len() > MAX_GO_MOD_BYTES {
        return Err(Error::operational(
            "go.mod_too_large",
            format!("{what} exceeds {MAX_GO_MOD_BYTES} bytes"),
        ));
    }
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(Error::operational(
            "go.mod_parse",
            format!("{what} starts with a byte order mark"),
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::operational("go.mod_parse", format!("{what} is not UTF-8")))?;
    let mut lines = Vec::new();
    for raw in text.split('\n') {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        let (code, comment) = split_comment(raw).map_err(|()| {
            Error::operational("go.mod_parse", format!("{what} has an unclosed quote"))
        })?;
        let tokens = tokenize(code).map_err(|()| {
            Error::operational("go.mod_parse", format!("{what} has an unclosed quote"))
        })?;
        lines.push(Line {
            tokens,
            indirect: comment.split_whitespace().any(|w| w == "indirect"),
        });
    }
    Ok(lines)
}

fn split_blocks(lines: &[Line], track_indirect: bool) -> Result<Vec<Block>> {
    let mut blocks = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].tokens.is_empty() {
            i += 1;
            continue;
        }
        let directive = lines[i].tokens[0].clone();
        if lines[i].tokens.len() >= 2 && lines[i].tokens[1] == "(" {
            if lines[i].tokens.len() != 2 {
                return Err(Error::operational(
                    "go.mod_parse",
                    format!("{directive} block header has trailing tokens"),
                ));
            }
            i += 1;
            let mut inner = Vec::new();
            let mut closed = false;
            while i < lines.len() {
                if lines[i].tokens == [")".to_string()] {
                    closed = true;
                    i += 1;
                    break;
                }
                if lines[i].tokens.iter().any(|t| t == "(" || t == ")") {
                    return Err(Error::operational(
                        "go.mod_parse",
                        format!("{directive} block is nested"),
                    ));
                }
                if !lines[i].tokens.is_empty() {
                    let mut row = lines[i].tokens.clone();
                    if track_indirect && lines[i].indirect {
                        row.push("//indirect".to_string());
                    }
                    inner.push(row);
                }
                i += 1;
            }
            if !closed {
                return Err(Error::operational(
                    "go.mod_parse",
                    format!("{directive} block is missing ')'"),
                ));
            }
            blocks.push(Block {
                directive,
                args: Vec::new(),
                inner,
            });
        } else {
            let mut args = lines[i].tokens[1..].to_vec();
            if track_indirect && lines[i].indirect {
                args.push("//indirect".to_string());
            }
            blocks.push(Block {
                directive,
                args,
                inner: Vec::new(),
            });
            i += 1;
        }
    }
    Ok(blocks)
}

fn parse_require_block(block: &Block, out: &mut Vec<GoRequire>) -> Result<()> {
    let rows = directive_rows(block)?;
    for mut row in rows {
        let indirect = row.last() == Some(&"//indirect".to_string());
        if indirect {
            row.pop();
        }
        if row.len() != 2 {
            return Err(mod_invalid("require expects a module path and version"));
        }
        let path = CanonicalGoModulePath::parse(&row[0])?;
        let version = check_module_version(&row[1])?;
        check_major_match(path.as_str(), &version)?;
        if out.iter().any(|req| req.path.as_str() == path.as_str()) {
            return Err(mod_invalid(format!(
                "duplicate require for {}",
                path.as_str()
            )));
        }
        out.push(GoRequire {
            path,
            version,
            indirect,
        });
    }
    Ok(())
}

fn parse_exclude_block(block: &Block, out: &mut Vec<GoModuleRef>) -> Result<()> {
    for row in directive_rows(block)? {
        if row.len() != 2 {
            return Err(mod_invalid("exclude expects a module path and version"));
        }
        let path = CanonicalGoModulePath::parse(&row[0])?;
        let version = check_module_version(&row[1])?;
        out.push(GoModuleRef { path, version });
    }
    Ok(())
}

fn parse_replace_block(block: &Block, out: &mut Vec<GoReplace>) -> Result<()> {
    for row in directive_rows(block)? {
        let rep = parse_replace_row(&row)?;
        if out.iter().any(|existing| {
            existing.old_path.as_str() == rep.old_path.as_str()
                && existing.old_version == rep.old_version
        }) {
            return Err(mod_invalid(format!(
                "duplicate replace for {}",
                rep.old_path
            )));
        }
        out.push(rep);
    }
    Ok(())
}

fn parse_replace_row(row: &[String]) -> Result<GoReplace> {
    let Some(arrow) = row.iter().position(|t| t == "=>") else {
        return Err(Error::operational("go.mod_parse", "replace is missing =>"));
    };
    let left = &row[..arrow];
    let right = &row[arrow + 1..];
    if left.is_empty() || left.len() > 2 || right.is_empty() || right.len() > 2 {
        return Err(mod_invalid("replace has the wrong number of tokens"));
    }
    let old_path = CanonicalGoModulePath::parse(&left[0])?;
    let old_version = if left.len() == 2 {
        Some(check_module_version(&left[1])?)
    } else {
        None
    };
    let local = is_local_target(&right[0]);
    if local {
        if right.len() != 1 {
            return Err(mod_invalid("a local replace target has no version"));
        }
        if !path_stays_inside(".", &right[0]) && !right[0].starts_with('.') {
            return Err(mod_invalid("local replace target escapes the workspace"));
        }
        if is_windows_abs(&right[0]) || right[0].starts_with('/') {
            return Err(mod_invalid("local replace target must be relative"));
        }
        return Ok(GoReplace {
            old_path,
            old_version,
            new_path: right[0].clone(),
            new_version: None,
            local: true,
        });
    }
    if right.len() != 2 {
        return Err(mod_invalid("remote replace target requires a version"));
    }
    let new_path = CanonicalGoModulePath::parse(&right[0])?;
    let new_version = check_module_version(&right[1])?;
    check_major_match(new_path.as_str(), &new_version)?;
    Ok(GoReplace {
        old_path,
        old_version,
        new_path: new_path.as_str().to_string(),
        new_version: Some(new_version),
        local: false,
    })
}

fn parse_retract_block(block: &Block, out: &mut Vec<GoRetract>) -> Result<()> {
    let rows = directive_rows(block)?;
    for row in rows {
        let text = row.join("");
        if let Some(inner) = text.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let mut parts = inner.split(',').map(str::trim).filter(|s| !s.is_empty());
            let low = parts
                .next()
                .ok_or_else(|| mod_invalid("retract range is empty"))?;
            let high = parts
                .next()
                .ok_or_else(|| mod_invalid("retract range is missing a high version"))?;
            if parts.next().is_some() {
                return Err(mod_invalid("retract range has extra versions"));
            }
            out.push(GoRetract::Range(
                check_module_version(low)?,
                check_module_version(high)?,
            ));
        } else if row.len() == 1 {
            out.push(GoRetract::Version(check_module_version(&row[0])?));
        } else {
            return Err(mod_invalid("retract expects a version or a range"));
        }
    }
    Ok(())
}

fn directive_rows(block: &Block) -> Result<Vec<Vec<String>>> {
    if block.inner.is_empty() {
        if block.args.is_empty() {
            return Err(mod_invalid(format!(
                "{} directive is empty",
                block.directive
            )));
        }
        Ok(vec![block.args.clone()])
    } else if block.args.is_empty() {
        Ok(block.inner.clone())
    } else {
        Err(Error::operational(
            "go.mod_parse",
            format!(
                "{} block mixes a header argument with a body",
                block.directive
            ),
        ))
    }
}

/// Accept `vMAJOR.MINOR.PATCH` with optional pre-release and `+incompatible`.
pub fn check_module_version(raw: &str) -> Result<String> {
    if !raw.starts_with('v') || raw.contains('!') || !raw.is_ascii() {
        return Err(mod_invalid(format!("invalid module version {raw:?}")));
    }
    Version::parse(&raw[1..])
        .map_err(|_| mod_invalid(format!("invalid module version {raw:?}")))?;
    Ok(raw.to_string())
}

fn check_major_match(path: &str, version: &str) -> Result<()> {
    if version.ends_with("+incompatible") {
        return Ok(());
    }
    let ver_major = Version::parse(&version[1..])
        .map_err(|_| mod_invalid(format!("invalid module version {version:?}")))?
        .major;
    let path_major = path_major(path);
    let ok = match path_major {
        Some(major) => major == ver_major,
        None => ver_major == 0 || ver_major == 1,
    };
    if ok {
        Ok(())
    } else {
        Err(mod_invalid(format!(
            "module path {path} does not match version {version}"
        )))
    }
}

fn path_major(path: &str) -> Option<u64> {
    let last = path.rsplit('/').next().unwrap_or(path);
    if let Some(rest) = last.strip_prefix('v')
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        let major: u64 = rest.parse().ok()?;
        if major >= 2 {
            return Some(major);
        }
    }
    if let Some((_, rest)) = last.rsplit_once(".v")
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        let major: u64 = rest.parse().ok()?;
        if major >= 2 {
            return Some(major);
        }
    }
    None
}

fn is_go_language_version(raw: &str) -> bool {
    let mut parts = raw.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let patch = parts.next();
    if parts.next().is_some() {
        return false;
    }
    if let Some(patch) = patch
        && (patch.is_empty() || !patch.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().all(|b| b.is_ascii_digit())
}

fn is_local_target(path: &str) -> bool {
    path.starts_with('.') || path.starts_with('/') || path.starts_with('\\') || is_windows_abs(path)
}

fn is_windows_abs(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn check_use_path(path: &str) -> Result<()> {
    if path.is_empty() || is_local_target(path) && (path.starts_with('/') || is_windows_abs(path)) {
        return Err(mod_invalid(format!(
            "go.work use path {path:?} is absolute"
        )));
    }
    if !path_stays_inside(".", path) {
        return Err(mod_invalid(format!(
            "go.work use path {path:?} escapes the workspace"
        )));
    }
    Ok(())
}

fn split_comment(line: &str) -> std::result::Result<(&str, &str), ()> {
    let bytes = line.as_bytes();
    let mut in_quote = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' && !escaped(bytes, i) {
            in_quote = !in_quote;
        } else if !in_quote && bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return Ok((&line[..i], &line[i + 2..]));
        }
        i += 1;
    }
    if in_quote { Err(()) } else { Ok((line, "")) }
}

fn tokenize(code: &str) -> std::result::Result<Vec<String>, ()> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut chars = code.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quote {
            if c == '\\' {
                let Some(next) = chars.next() else {
                    return Err(());
                };
                cur.push(next);
            } else if c == '"' {
                in_quote = false;
                out.push(std::mem::take(&mut cur));
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            if !cur.is_empty() {
                return Err(());
            }
            in_quote = true;
        } else if c.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if in_quote {
        return Err(());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

fn escaped(bytes: &[u8], idx: usize) -> bool {
    let mut slashes = 0;
    let mut j = idx;
    while j > 0 && bytes[j - 1] == b'\\' {
        slashes += 1;
        j -= 1;
    }
    slashes % 2 == 1
}

fn mod_invalid(message: impl Into<String>) -> Error {
    Error::operational("go.mod_invalid", message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mod_work_and_resolves_remote_replace() {
        let src = r#"
module example.com/foo

go 1.22.0

toolchain go1.22.5

require (
    example.com/bar v1.2.3
    example.com/baz/v2 v2.0.1 // indirect
)

replace example.com/bar => example.com/bar v1.2.4
replace example.com/local => ./local
"#;
        let parsed = parse_go_mod(src.as_bytes()).expect("mod");
        assert_eq!(parsed.module.as_str(), "example.com/foo");
        assert_eq!(parsed.go_version.as_deref(), Some("1.22.0"));
        assert_eq!(parsed.requires.len(), 2);
        assert!(parsed.requires[1].indirect);
        let targets = resolve_sum_targets(&parsed.requires, &parsed.replaces, &[]).expect("sum");
        assert_eq!(
            targets,
            vec![
                SumTarget {
                    module: "example.com/bar".to_string(),
                    version: "v1.2.4".to_string(),
                },
                SumTarget {
                    module: "example.com/baz/v2".to_string(),
                    version: "v2.0.1".to_string(),
                },
            ]
        );
        let work = parse_go_work(
            b"go 1.22\n\nuse (\n\t./mod\n)\n\nreplace example.com/bar => example.com/other v0.9.0\n",
        )
        .expect("work");
        assert_eq!(work.uses, vec!["./mod".to_string()]);
        let overridden =
            resolve_sum_targets(&parsed.requires, &parsed.replaces, &work.replaces).expect("over");
        assert!(
            overridden.iter().any(|target| {
                target.module == "example.com/other" && target.version == "v0.9.0"
            })
        );
        assert!(
            overridden
                .iter()
                .any(|target| target.module == "example.com/baz/v2")
        );
        assert!(parse_go_mod(b"\xef\xbb\xbfmodule example.com/foo\n").is_err());
        assert_eq!(
            parse_go_mod(b"go 1.22\n").expect_err("no module").code,
            "go.mod_invalid"
        );
        assert!(parse_go_work(b"go 1.22\nuse ../escape\n").is_err());
        assert!(path_stays_inside(".", "./mod"));
        assert!(!path_stays_inside(".", "../escape"));
    }
}
