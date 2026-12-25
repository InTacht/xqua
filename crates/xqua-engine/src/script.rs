//! Build-script directives and the script environment.

use std::{collections::BTreeMap, path::Path};

use xqua_eco_rust::cfg::Cfg;
use xqua_os::{Error, Result};

/// Where a `rustc-link-arg*` directive applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LinkArgTarget {
    All,
    Bins,
    Bin(String),
    Tests,
    Cdylib,
    Examples,
    /// Benches: inert until those targets are built.
    Inert,
}

/// The parsed output of one build-script run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Directives {
    pub(crate) rerun_paths: Vec<String>,
    pub(crate) rerun_envs: Vec<String>,
    pub(crate) link_libs: Vec<String>,
    pub(crate) link_search: Vec<String>,
    pub(crate) cfgs: Vec<String>,
    pub(crate) check_cfgs: Vec<String>,
    pub(crate) envs: Vec<(String, String)>,
    pub(crate) link_args: Vec<(LinkArgTarget, String)>,
    pub(crate) warnings: Vec<String>,
    pub(crate) errors: Vec<String>,
    pub(crate) metadata: Vec<(String, String)>,
}

fn directive_error(why: String) -> Error {
    Error::operational(
        "conformance.script_directive",
        format!("{why}; the native engine does not support it, use --via cargo"),
    )
}

/// Parse a script's stdout. `cargo::KEY=VALUE` and legacy `cargo:KEY=VALUE`;
/// an unknown `cargo::` key refuses, an unknown legacy key is metadata.
pub(crate) fn parse_directives(stdout: &str, package: &str) -> Result<Directives> {
    let mut out = Directives::default();
    for line in stdout.lines() {
        let (new_syntax, rest) = if let Some(rest) = line.strip_prefix("cargo::") {
            (true, rest)
        } else if let Some(rest) = line.strip_prefix("cargo:") {
            (false, rest)
        } else {
            continue;
        };
        let Some((key, value)) = rest.split_once('=') else {
            if new_syntax {
                return Err(directive_error(format!(
                    "`{package}`'s build script printed `{line}` without a value"
                )));
            }
            continue;
        };
        let value = value.to_string();
        match key {
            "rerun-if-changed" => out.rerun_paths.push(value),
            "rerun-if-env-changed" => out.rerun_envs.push(value),
            "rustc-link-lib" => out.link_libs.push(value),
            "rustc-link-search" => out.link_search.push(value),
            "rustc-flags" => parse_flags(&value, &mut out, package)?,
            "rustc-cfg" => out.cfgs.push(value),
            "rustc-check-cfg" => out.check_cfgs.push(value),
            "rustc-env" => {
                let (name, val) = value.split_once('=').ok_or_else(|| {
                    directive_error(format!("`{package}`: rustc-env without `=`: {value}"))
                })?;
                out.envs.push((name.to_string(), val.to_string()));
            }
            "rustc-link-arg" => out.link_args.push((LinkArgTarget::All, value)),
            "rustc-link-arg-bins" => out.link_args.push((LinkArgTarget::Bins, value)),
            "rustc-link-arg-bin" => {
                let (bin, arg) = value.split_once('=').ok_or_else(|| {
                    directive_error(format!("`{package}`: rustc-link-arg-bin without `=`"))
                })?;
                out.link_args
                    .push((LinkArgTarget::Bin(bin.to_string()), arg.to_string()));
            }
            "rustc-cdylib-link-arg" | "rustc-link-arg-cdylib" => {
                out.link_args.push((LinkArgTarget::Cdylib, value))
            }
            "rustc-link-arg-tests" => out.link_args.push((LinkArgTarget::Tests, value)),
            "rustc-link-arg-examples" => out.link_args.push((LinkArgTarget::Examples, value)),
            "rustc-link-arg-benches" => out.link_args.push((LinkArgTarget::Inert, value)),
            "warning" => out.warnings.push(value),
            "error" => out.errors.push(value),
            "metadata" if new_syntax => {
                let (name, val) = value
                    .split_once('=')
                    .ok_or_else(|| directive_error(format!("`{package}`: metadata without `=`")))?;
                out.metadata.push((name.to_string(), val.to_string()));
            }
            other if new_syntax => {
                return Err(directive_error(format!(
                    "`{package}`'s build script printed `cargo::{other}`"
                )));
            }
            other => out.metadata.push((other.to_string(), value)),
        }
    }
    Ok(out)
}

/// Cargo 1.97.1's rule for a script's `rustc-env=RUSTC_BOOTSTRAP`
/// (`custom_build.rs`, probed with `cargo +1.97.1 build` on a lib `my-lib`:
/// caller unset, `0`, `other`, `my-lib` exit 101; `1`, `my_lib`,
/// `other,my_lib` exit 0 with a warning). Allowed only when cargo's channel
/// allows nightly features (a nightly or dev cargo, or the caller's
/// `RUSTC_BOOTSTRAP=1`) or the caller's comma list names the lib crate
/// (`-` as `_`); then it is a warning and the variable is never set.
/// Otherwise it is an error. `caller` is the forwarded caller value: a gate
/// forwards none, so a gate always refuses on a stable toolchain.
pub(crate) fn rustc_bootstrap(
    directives: &mut Directives,
    whence: &str,
    lib_name: Option<&str>,
    caller: Option<&str>,
    nightly: bool,
) {
    let mut kept = Vec::new();
    for (name, value) in std::mem::take(&mut directives.envs) {
        if name != "RUSTC_BOOTSTRAP" {
            kept.push((name, value));
            continue;
        }
        let lib = lib_name.map(|n| n.replace('-', "_"));
        let named = match (caller, lib.as_deref()) {
            (Some(list), Some(lib)) => list.split(',').any(|item| item == lib),
            _ => false,
        };
        let head = format!(
            "cannot set `RUSTC_BOOTSTRAP={value}` from {whence}.\nnote: crates cannot set `RUSTC_BOOTSTRAP` themselves, as doing so would subvert the stability guarantees of Rust for your project."
        );
        if nightly || caller == Some("1") || named {
            directives.warnings.push(head);
        } else {
            directives.errors.push(format!(
                "{head}\nhelp: If you're sure you want to do this in your project, set the environment variable `RUSTC_BOOTSTRAP={}` before running cargo instead.",
                lib.as_deref().unwrap_or("1")
            ));
        }
    }
    directives.envs = kept;
}

/// `rustc-flags`: only `-l` and `-L`, joined or separate.
fn parse_flags(value: &str, out: &mut Directives, package: &str) -> Result<()> {
    let mut tokens = value.split_whitespace();
    while let Some(token) = tokens.next() {
        let (flag, rest) = token.split_at(token.len().min(2));
        let arg = if rest.is_empty() {
            tokens.next().map(str::to_string)
        } else {
            Some(rest.to_string())
        };
        let Some(arg) = arg else {
            return Err(directive_error(format!(
                "`{package}`: rustc-flags `{value}` lacks a value"
            )));
        };
        match flag {
            "-l" => out.link_libs.push(arg),
            "-L" => out.link_search.push(arg),
            _ => {
                return Err(directive_error(format!(
                    "`{package}`: rustc-flags `{value}` carries more than -l and -L"
                )));
            }
        }
    }
    Ok(())
}

/// cargo's envify: uppercase, `-` to `_`.
pub(crate) fn envify(text: &str) -> String {
    text.chars()
        .map(|c| c.to_ascii_uppercase())
        .map(|c| if c == '-' { '_' } else { c })
        .collect()
}

/// `CARGO_CFG_*` from the host cfg set, grouped by key in print order.
pub(crate) fn cfg_env(cfgs: &[Cfg], debug_assertions: bool) -> BTreeMap<String, String> {
    let mut grouped: Vec<(String, Option<Vec<String>>)> = Vec::new();
    for cfg in cfgs {
        match cfg {
            Cfg::Name(name) => {
                if !grouped.iter().any(|(key, _)| key == name) {
                    grouped.push((name.clone(), None));
                }
            }
            Cfg::KeyPair(key, value) => match grouped.iter_mut().find(|(k, _)| k == key) {
                Some((_, Some(list))) => list.push(value.clone()),
                Some((_, slot)) => *slot = Some(vec![value.clone()]),
                None => grouped.push((key.clone(), Some(vec![value.clone()]))),
            },
        }
    }
    let mut out = BTreeMap::new();
    for (key, values) in grouped {
        let value = values.map(|list| list.join(",")).unwrap_or_default();
        out.insert(format!("CARGO_CFG_{}", envify(&key)), value);
    }
    if debug_assertions {
        out.insert("CARGO_CFG_DEBUG_ASSERTIONS".to_string(), String::new());
    }
    out
}

/// The path a `rustc-link-search` value names, without its `kind=` prefix.
pub(crate) fn search_path(value: &str) -> &str {
    for kind in ["dependency=", "crate=", "native=", "framework=", "all="] {
        if let Some(path) = value.strip_prefix(kind) {
            return path;
        }
    }
    value
}

/// True when a search path lies inside the engine dir (cargo's
/// `CargoArtifact` class, ordered before external paths).
pub(crate) fn is_artifact_path(value: &str, engine_dir: &Path) -> bool {
    Path::new(search_path(value)).starts_with(engine_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_directive_parse() {
        let text = "cargo:rerun-if-changed=build.rs\ncargo::rustc-cfg=foo\ncargo:rustc-flags=-l dylib=c -L native=/opt/x -lm\ncargo:KEY=legacy\ncargo::metadata=KEY2=modern\ncargo::rustc-env=A=b=c\nnoise\ncargo::rustc-link-arg-bins=-Wl,--version-script=vers.map\n";
        let parsed = parse_directives(text, "p").unwrap();
        assert_eq!(parsed.rerun_paths, ["build.rs"]);
        assert_eq!(parsed.cfgs, ["foo"]);
        assert_eq!(parsed.link_libs, ["dylib=c", "m"]);
        assert_eq!(parsed.link_search, ["native=/opt/x"]);
        assert_eq!(
            parsed.metadata,
            [
                ("KEY".to_string(), "legacy".to_string()),
                ("KEY2".to_string(), "modern".to_string())
            ]
        );
        assert_eq!(parsed.envs, [("A".to_string(), "b=c".to_string())]);
        assert_eq!(parsed.link_args.len(), 1);
        let error = parse_directives("cargo::frobnicate=1\n", "p").unwrap_err();
        assert_eq!(error.code, "conformance.script_directive");
    }

    #[test]
    fn test_script_rustc_bootstrap_rule() {
        // The cargo 1.97.1 probe table (lib `my-lib`, crate `my_lib`).
        let text = "cargo:rustc-env=RUSTC_BOOTSTRAP=1\ncargo:rustc-env=KEEP=yes\n";
        let run = |caller: Option<&str>, lib: Option<&str>, nightly: bool| {
            let mut d = parse_directives(text, "my-lib").unwrap();
            rustc_bootstrap(
                &mut d,
                "build script of `my-lib v0.1.0`",
                lib,
                caller,
                nightly,
            );
            assert_eq!(
                d.envs,
                [("KEEP".to_string(), "yes".to_string())],
                "never set"
            );
            d
        };
        for caller in [None, Some("0"), Some("other"), Some("my-lib")] {
            let d = run(caller, Some("my_lib"), false);
            assert_eq!(d.errors.len(), 1, "{caller:?}");
            assert!(d.errors[0].contains("set the environment variable `RUSTC_BOOTSTRAP=my_lib`"));
            assert!(d.warnings.is_empty());
        }
        for caller in [Some("1"), Some("my_lib"), Some("other,my_lib")] {
            let d = run(caller, Some("my_lib"), false);
            assert!(d.errors.is_empty(), "{caller:?}");
            assert!(d.warnings[0].starts_with("cannot set `RUSTC_BOOTSTRAP=1`"));
        }
        // A nightly cargo warns; a lib-less package's help names `1`.
        assert!(run(None, Some("my_lib"), true).errors.is_empty());
        let d = run(Some("x"), None, false);
        assert!(d.errors[0].ends_with("`RUSTC_BOOTSTRAP=1` before running cargo instead."));
    }
}
