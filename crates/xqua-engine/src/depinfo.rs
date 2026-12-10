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
fn split_escaped(text: &str, windows_paths: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.peek() {
                Some(' ') | Some('#') => {
                    current.push(chars.next().unwrap_or_default());
                }
                Some('\\') | Some(':') if !windows_paths => {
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
fn rule_split(line: &str, windows_paths: bool) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' if windows_paths => {
                if matches!(bytes.get(index + 1), Some(b' ' | b':')) {
                    index += 2;
                } else {
                    index += 1;
                }
            }
            b'\\' => index += 2,
            b':' if bytes.get(index + 1).is_none_or(|b| *b == b' ') => {
                return Some((&line[..index], &line[index + 1..]));
            }
            _ => index += 1,
        }
    }
    None
}

fn is_windows_absolute(token: &str) -> bool {
    let bytes = token.as_bytes();
    let has_drive = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/');
    has_drive || bytes.starts_with(b"\\\\") || bytes.starts_with(b"//")
}

/// Parse dep-info text produced for a unit whose cwd is `cwd`, using the
/// host platform's path-escaping rules.
pub(crate) fn parse(text: &str, cwd: &Path, file: &Path) -> Result<DepInfo> {
    parse_for_platform(text, cwd, file, cfg!(windows))
}

/// Parse dep-info text using explicit Windows (`windows_paths = true`) or Unix
/// (`windows_paths = false`) backslash-escaping rules.
pub(crate) fn parse_for_platform(
    text: &str,
    cwd: &Path,
    file: &Path,
    windows_paths: bool,
) -> Result<DepInfo> {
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
        let (_, prereqs) = rule_split(line, windows_paths)
            .ok_or_else(|| bad(file, "a line that is not a rule"))?;
        for token in split_escaped(prereqs, windows_paths) {
            let path = Path::new(&token);
            let is_abs = if windows_paths {
                path.is_absolute() || is_windows_absolute(&token)
            } else {
                path.is_absolute() || token.starts_with('/')
            };
            paths.insert(if is_abs {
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
        let info = parse_for_platform(text, Path::new("/w"), Path::new("a.d"), false).unwrap();
        assert_eq!(
            info.paths,
            [
                PathBuf::from("/o/out/gen.rs"),
                Path::new("/w").join("src/lib.rs"),
                Path::new("/w").join("src/my mod.rs"),
            ]
        );
        assert_eq!(info.env["CARGO_PKG_NAME"].as_deref(), Some("a"));
        assert_eq!(info.env["MULTI"].as_deref(), Some("x\ny"));
        assert_eq!(info.env["GONE"], None);
        let error = parse_for_platform(
            "garbage without a rule\n",
            Path::new("/w"),
            Path::new("a.d"),
            false,
        )
        .unwrap_err();
        assert_eq!(error.code, "engine.dep_info");
    }

    #[test]
    fn test_dep_info_windows_and_unc_paths() {
        let cwd = Path::new(r"C:\work\app");
        let text = concat!(
            "C:\\e\\deps\\a-1.rmeta: src\\lib.rs ",
            "C:\\Users\\my\\ user\\src\\my\\ mod.rs ",
            "C:\\dir\\hash\\#1.rs ",
            "\\\\?\\C:\\verbatim\\gen.rs ",
            "\\\\server\\share\\unc\\file.rs\n",
            "\n",
            "src\\lib.rs:\n",
            "C:\\Users\\my\\ user\\src\\my\\ mod.rs:\n",
            "\\\\?\\C:\\verbatim\\gen.rs:\n",
            "\\\\server\\share\\unc\\file.rs:\n",
            "# env-dep:CARGO_PKG_NAME=winapp\n",
        );
        let info = parse_for_platform(text, cwd, Path::new("a.d"), true).unwrap();
        let mut expected = vec![
            cwd.join(r"src\lib.rs"),
            PathBuf::from(r"C:\Users\my user\src\my mod.rs"),
            PathBuf::from(r"C:\dir\hash#1.rs"),
            PathBuf::from(r"\\?\C:\verbatim\gen.rs"),
            PathBuf::from(r"\\server\share\unc\file.rs"),
        ];
        expected.sort();
        assert_eq!(info.paths, expected);
        assert_eq!(info.env["CARGO_PKG_NAME"].as_deref(), Some("winapp"));
    }
}
