//! rustc dep-info: Makefile rules with backslash escapes plus `# env-dep:`
//! lines. Any malformed content is `engine.dep_info` (exit 4).

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use xqua_os::{Error, Result};

/// The parsed dep-info of one unit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DepInfo {
    /// Every prerequisite, resolved against the unit's cwd, sorted, unique.
    pub(crate) paths: Vec<PathBuf>,
    /// `env!` and `option_env!` reads: name to the value rustc saw, `None`
    /// when unset.
    pub(crate) env: BTreeMap<String, Option<String>>,
}

fn bad(path: &Path, why: &str) -> Error {
    Error::invariant("engine.dep_info", format!("{}: {why}", path.display()))
}

/// Split a rule's prerequisite list on unescaped spaces.
fn split_escaped(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.peek() {
                Some(' ') | Some('\\') | Some('#') | Some(':') => {
                    current.push(chars.next().unwrap_or_default());
                }
                _ => current.push('\\'),
            },
            ' ' | '\t' => {
                if !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(c),
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// rustc escapes `\n` and `\\` in env-dep values.
fn unescape_env(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Find the rule separator: the first `:` followed by space or end that is
/// not escaped.
fn rule_split(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b':' if bytes.get(index + 1).is_none_or(|b| *b == b' ') => {
                return Some((&line[..index], &line[index + 1..]));
            }
            _ => index += 1,
        }
    }
    None
}

/// Parse dep-info text produced for a unit whose cwd is `cwd`.
pub(crate) fn parse(text: &str, cwd: &Path, file: &Path) -> Result<DepInfo> {
    let mut info = DepInfo::default();
    let mut paths = std::collections::BTreeSet::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# env-dep:") {
            let (name, value) = match rest.split_once('=') {
                Some((name, value)) => (name.to_string(), Some(unescape_env(value))),
                None => (rest.to_string(), None),
            };
            if name.is_empty() {
                return Err(bad(file, "an env-dep line without a name"));
            }
            info.env.insert(name, value);
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let (_, prereqs) =
            rule_split(line).ok_or_else(|| bad(file, "a line that is not a rule"))?;
        for token in split_escaped(prereqs) {
            let path = Path::new(&token);
            paths.insert(if path.is_absolute() {
                path.to_path_buf()
            } else {
                cwd.join(path)
            });
        }
    }
    info.paths = paths.into_iter().collect();
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dep_info_parse() {
        let text = "/e/deps/a-1.rmeta: src/lib.rs src/my\\ mod.rs /o/out/gen.rs\n\nsrc/lib.rs:\nsrc/my\\ mod.rs:\n/o/out/gen.rs:\n\n# env-dep:CARGO_PKG_NAME=a\n# env-dep:MULTI=x\\ny\n# env-dep:GONE\n";
        let info = parse(text, Path::new("/w"), Path::new("a.d")).unwrap();
        assert_eq!(
            info.paths,
            [
                PathBuf::from("/o/out/gen.rs"),
                PathBuf::from("/w/src/lib.rs"),
                PathBuf::from("/w/src/my mod.rs"),
            ]
        );
        assert_eq!(info.env["CARGO_PKG_NAME"].as_deref(), Some("a"));
        assert_eq!(info.env["MULTI"].as_deref(), Some("x\ny"));
        assert_eq!(info.env["GONE"], None);
        let error = parse(
            "garbage without a rule\n",
            Path::new("/w"),
            Path::new("a.d"),
        )
        .unwrap_err();
        assert_eq!(error.code, "engine.dep_info");
    }
}
