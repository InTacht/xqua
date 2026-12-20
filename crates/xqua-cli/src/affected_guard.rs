//! Guards for `--affected` check-target narrowing across `Cargo.lock` deltas (C1 and C2).
//!
//! When `xqua-intel` narrows a root `Cargo.lock` change (`lockfile_delta_check`),
//! two conditions require widening back to the full workspace:
//! - C1: `xqua-engine` previously observed a workspace unit reading `Cargo.lock`
//!   via `ReadPatch` (`lockfile_readpatch_reader`).
//! - C2: a `clippy`/`lint` invocation enables the `cargo` lint group or
//!   `multiple_crate_versions` via CLI flags, manifest lint tables, or crate
//!   attributes (`lockfile_clippy_cargo_lint`).

use std::path::Path;

use xqua_eco_rust::manifest::load_workspace;
use xqua_home::Home;
use xqua_os::Host;

const CLIPPY_PREFIX: &str = "clippy::";
const CARGO_LINT: &str = "cargo";
const MULTI_VER_LINT: &str = "multiple_crate_versions";
const MAX_SCAN_FILES: usize = 4096;
const MAX_SCAN_BYTES: usize = 16 * 1024 * 1024;

/// Return the widening reason if a `lockfile_delta_check` narrowing must widen
/// back to the full workspace under C1 or C2.
pub(crate) fn lockfile_delta_widen_reason(
    host: &Host<'_>,
    home: &Home,
    workspace_root: &Path,
    is_clippy: bool,
    argv: &[String],
    fallback_reasons: &[String],
) -> Option<&'static str> {
    if !fallback_reasons.iter().any(|r| r == "lockfile_delta_check") {
        return None;
    }
    if !xqua_engine::workspace_lockfile_readers(host, home, workspace_root).is_empty() {
        return Some("lockfile_readpatch_reader");
    }
    if is_clippy && clippy_cargo_lint_enabled(host, workspace_root, argv) {
        return Some("lockfile_clippy_cargo_lint");
    }
    None
}

/// Return true if CLI args, workspace/member manifests, or workspace `.rs` files
/// enable clippy's `cargo` group or `multiple_crate_versions` lint.
///
/// Fails wide (returns `true`) if manifests or source files cannot be read or
/// exceed scan caps.
pub(crate) fn clippy_cargo_lint_enabled(
    host: &Host<'_>,
    workspace_root: &Path,
    clippy_argv: &[String],
) -> bool {
    if argv_enables_cargo_lint(clippy_argv) {
        return true;
    }
    let root_manifest = workspace_root.join("Cargo.toml");
    let Ok(root_bytes) = host.fs.read(&root_manifest) else {
        return true;
    };
    let Ok(root_text) = std::str::from_utf8(&root_bytes) else {
        return true;
    };
    if manifest_enables_cargo_lint(root_text) {
        return true;
    }
    let Ok(ws) = load_workspace(host, &root_manifest) else {
        return true;
    };
    let mut files_seen = 0usize;
    let mut bytes_seen = 0usize;
    for member in &ws.members {
        let Ok(bytes) = host.fs.read(&member.manifest_path) else {
            return true;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return true;
        };
        if manifest_enables_cargo_lint(text) {
            return true;
        }
        match scan_rs_dir(host, &member.dir, &mut files_seen, &mut bytes_seen) {
            Ok(true) => return true,
            Ok(false) => {}
            Err(()) => return true,
        }
    }
    false
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_qualified_lint(text: &str) -> bool {
    let bytes = text.as_bytes();
    for lint in [CARGO_LINT, MULTI_VER_LINT] {
        let needle = format!("{CLIPPY_PREFIX}{lint}");
        let mut from = 0;
        while let Some(rel) = text[from..].find(&needle) {
            let start = from + rel;
            let end = start + needle.len();
            let left_ok = start == 0 || !is_ident_char(bytes[start - 1]);
            let right_ok = end == bytes.len() || !is_ident_char(bytes[end]);
            if left_ok && right_ok {
                return true;
            }
            from = start + 1;
        }
    }
    false
}

fn is_bare_cargo_lint_name(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed == CARGO_LINT || trimmed == MULTI_VER_LINT || has_qualified_lint(trimmed)
}

fn argv_enables_cargo_lint(argv: &[String]) -> bool {
    let mut i = 0;
    while i < argv.len() {
        let tok = argv[i].as_str();
        if matches!(tok, "-A" | "--allow") {
            i += 2;
            continue;
        }
        if matches!(tok, "-W" | "-D" | "-F" | "--warn" | "--deny" | "--forbid") {
            if let Some(next) = argv.get(i + 1)
                && is_bare_cargo_lint_name(next)
            {
                return true;
            }
            i += 2;
            continue;
        }
        if tok.starts_with("-A") || tok.starts_with("--allow=") {
            i += 1;
            continue;
        }
        if let Some(rest) = tok
            .strip_prefix("--warn=")
            .or_else(|| tok.strip_prefix("--deny="))
            .or_else(|| tok.strip_prefix("--forbid="))
            .or_else(|| tok.strip_prefix("-W"))
            .or_else(|| tok.strip_prefix("-D"))
            .or_else(|| tok.strip_prefix("-F"))
        {
            if is_bare_cargo_lint_name(rest) {
                return true;
            }
            i += 1;
            continue;
        }
        i += 1;
    }
    false
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double {
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => {}
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn value_is_allow(raw_value: &str) -> bool {
    let v = raw_value.trim();
    if v == "\"allow\"" || v == "'allow'" {
        return true;
    }
    if let Some(inner) = v.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        for part in inner.split(',') {
            if let Some((k, val)) = part.split_once('=')
                && k.trim() == "level"
            {
                let lvl = val.trim();
                return lvl == "\"allow\"" || lvl == "'allow'";
            }
        }
    }
    false
}

fn manifest_enables_cargo_lint(text: &str) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Other,
        LintsRoot,
        LintsClippy,
        LintsClippyTarget,
    }

    let mut section = Section::Other;
    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let name = header.trim();
            section = if matches!(name, "lints" | "workspace.lints") {
                Section::LintsRoot
            } else if matches!(name, "lints.clippy" | "workspace.lints.clippy") {
                Section::LintsClippy
            } else if name == format!("lints.clippy.{CARGO_LINT}")
                || name == format!("lints.clippy.{MULTI_VER_LINT}")
                || name == format!("workspace.lints.clippy.{CARGO_LINT}")
                || name == format!("workspace.lints.clippy.{MULTI_VER_LINT}")
            {
                Section::LintsClippyTarget
            } else {
                Section::Other
            };
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().trim_matches('"').trim_matches('\'');
        match section {
            Section::Other => {}
            Section::LintsRoot => {
                let matches_key = key == format!("clippy.{CARGO_LINT}")
                    || key == format!("clippy.{MULTI_VER_LINT}")
                    || key == format!("{CLIPPY_PREFIX}{CARGO_LINT}")
                    || key == format!("{CLIPPY_PREFIX}{MULTI_VER_LINT}");
                if matches_key && !value_is_allow(raw_val) {
                    return true;
                }
            }
            Section::LintsClippy => {
                if (key == CARGO_LINT || key == MULTI_VER_LINT) && !value_is_allow(raw_val) {
                    return true;
                }
            }
            Section::LintsClippyTarget => {
                if key == "level" && !value_is_allow(raw_val) {
                    return true;
                }
            }
        }
    }
    false
}

fn scan_rs_dir(
    host: &Host<'_>,
    dir: &Path,
    files_seen: &mut usize,
    bytes_seen: &mut usize,
) -> Result<bool, ()> {
    let entries = std::fs::read_dir(dir).map_err(|_| ())?;
    let mut stack = vec![entries];
    while let Some(iter) = stack.last_mut() {
        let Some(entry) = iter.next() else {
            stack.pop();
            continue;
        };
        let entry = entry.map_err(|_| ())?;
        let ft = entry.file_type().map_err(|_| ())?;
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let path = entry.path();
        if ft.is_dir() {
            if name == "target" || name == ".git" {
                continue;
            }
            stack.push(std::fs::read_dir(&path).map_err(|_| ())?);
            continue;
        }
        if !ft.is_file() || path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        *files_seen += 1;
        if *files_seen > MAX_SCAN_FILES {
            return Err(());
        }
        let bytes = host.fs.read(&path).map_err(|_| ())?;
        *bytes_seen += bytes.len();
        if *bytes_seen > MAX_SCAN_BYTES {
            return Err(());
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| ())?;
        if rust_source_enables_cargo_lint(text) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn rust_source_enables_cargo_lint(text: &str) -> bool {
    for raw_line in text.lines() {
        let code = raw_line.split("//").next().unwrap_or("");
        if !has_qualified_lint(code) {
            continue;
        }
        let compacted: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        if (compacted.contains("allow(") || compacted.contains("expect("))
            && !compacted.contains("warn(")
            && !compacted.contains("deny(")
            && !compacted.contains("forbid(")
        {
            continue;
        }
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    fn q(name: &str) -> String {
        format!("{CLIPPY_PREFIX}{name}")
    }

    #[test]
    fn test_argv_enables_cargo_lint() {
        let cargo_q = q(CARGO_LINT);
        let mv_q = q(MULTI_VER_LINT);
        assert!(argv_enables_cargo_lint(&s(&[
            "clippy", "--", "-W", &cargo_q
        ])));
        assert!(argv_enables_cargo_lint(&s(&["clippy", "--", "-D", &mv_q])));
        assert!(argv_enables_cargo_lint(&s(&[
            "clippy", "--", "-F", CARGO_LINT
        ])));
        assert!(argv_enables_cargo_lint(&s(&[
            "clippy",
            "--",
            &format!("--warn={cargo_q}")
        ])));
        assert!(argv_enables_cargo_lint(&s(&[
            "clippy",
            "--",
            &format!("-D{mv_q}")
        ])));
        assert!(!argv_enables_cargo_lint(&s(&[
            "clippy", "--", "-A", &cargo_q
        ])));
        assert!(!argv_enables_cargo_lint(&s(&[
            "clippy",
            "--",
            &format!("--allow={mv_q}")
        ])));
        assert!(!argv_enables_cargo_lint(&s(&[
            "clippy", "--", "-D", "warnings"
        ])));
    }

    #[test]
    fn test_manifest_enables_cargo_lint() {
        assert!(manifest_enables_cargo_lint(&format!(
            "[workspace.lints.clippy]\n{CARGO_LINT} = \"warn\"\n"
        )));
        assert!(manifest_enables_cargo_lint(&format!(
            "[lints.clippy]\n{MULTI_VER_LINT} = {{ level = \"deny\", priority = -1 }}\n"
        )));
        assert!(manifest_enables_cargo_lint(&format!(
            "[lints.clippy.{CARGO_LINT}]\nlevel = \"forbid\"\n"
        )));
        assert!(!manifest_enables_cargo_lint(&format!(
            "[workspace.lints.clippy]\n{CARGO_LINT} = \"allow\"\n"
        )));
        assert!(!manifest_enables_cargo_lint(&format!(
            "[lints.clippy]\n{MULTI_VER_LINT} = {{ level = \"allow\" }}\n"
        )));
        assert!(!manifest_enables_cargo_lint(
            "[workspace.lints.rust]\nunsafe_code = \"forbid\"\n"
        ));
    }

    #[test]
    fn test_rust_source_enables_cargo_lint() {
        let cargo_q = q(CARGO_LINT);
        let mv_q = q(MULTI_VER_LINT);
        assert!(rust_source_enables_cargo_lint(&format!(
            "#![warn({cargo_q})]\n"
        )));
        assert!(rust_source_enables_cargo_lint(&format!(
            "#![deny({mv_q})]\n"
        )));
        assert!(!rust_source_enables_cargo_lint(&format!(
            "// see {cargo_q}\nfn main() {{}}\n"
        )));
        assert!(!rust_source_enables_cargo_lint(&format!(
            "#![allow({cargo_q})]\n"
        )));
        assert!(rust_source_enables_cargo_lint(&format!(
            "#![allow({cargo_q})]\n#![warn({mv_q})]\n"
        )));
        assert!(!rust_source_enables_cargo_lint(&format!(
            "fn f() {{ let _ = \"{cargo_q}_extra\"; }}\n"
        )));
    }

    #[test]
    fn test_lockfile_delta_widen_reason_gates_on_reason_and_cache() {
        let dir = xqua_test_support::scratch("affected-guard");
        let _ = std::fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        std::fs::create_dir_all(ws.join("src")).expect("ws src");
        std::fs::write(
            ws.join("Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .expect("manifest");
        std::fs::write(ws.join("src/lib.rs"), "pub fn f() {}\n").expect("lib.rs");

        let host = Host::real();
        let home_dir = dir.join("home");
        let env = xqua_home::MapEnv::new().with_var("XQUA_HOME", home_dir.to_str().expect("utf8"));
        let home = Home::resolve(&env, &host).expect("resolve home");
        home.ensure(&host).expect("ensure home");

        // No lockfile_delta_check -> never widens.
        assert_eq!(
            lockfile_delta_widen_reason(&host, &home, &ws, true, &s(&["-D", &q(CARGO_LINT)]), &[]),
            None
        );

        let delta = s(&["lockfile_changed", "lockfile_delta_check"]);
        assert_eq!(
            lockfile_delta_widen_reason(&host, &home, &ws, false, &[], &delta),
            None
        );
        assert_eq!(
            lockfile_delta_widen_reason(
                &host,
                &home,
                &ws,
                true,
                &s(&["-W", &q(CARGO_LINT)]),
                &delta
            ),
            Some("lockfile_clippy_cargo_lint")
        );

        let readers = BTreeSet::from(["app".to_string()]);
        xqua_engine::record_workspace_lockfile_readers(&host, &home, &ws, &readers)
            .expect("record readers");
        assert_eq!(
            lockfile_delta_widen_reason(&host, &home, &ws, false, &[], &delta),
            Some("lockfile_readpatch_reader")
        );
    }
}
