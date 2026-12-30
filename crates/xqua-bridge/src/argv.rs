//! The bridge argv: `xqua <sub> --via cargo [CARGO_ARG...]`, and the caller
//! cargo argument refusals.

use std::path::{Path, PathBuf};

use xqua_os::{Error, Result};

use crate::{Sub, target_dir::validate_target_dir_raw};

/// A parsed bridge invocation. Built only by [`parse_bridge_argv`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeArgs {
    sub: Sub,
    cargo_args: Vec<String>,
    target_dir: Option<PathBuf>,
}

impl BridgeArgs {
    /// The cargo subcommand.
    pub fn sub(&self) -> Sub {
        self.sub
    }

    /// The caller's cargo arguments, unchecked until planning.
    pub fn cargo_args(&self) -> &[String] {
        &self.cargo_args
    }

    /// The `--target-dir` argument value when present before `--`.
    pub fn target_dir(&self) -> Option<&Path> {
        self.target_dir.as_deref()
    }
}

fn extract_target_dir(args: &[String]) -> Option<PathBuf> {
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        if token == "--" {
            break;
        }
        if token == "--target-dir" {
            let next = args.get(index + 1).map(String::as_str)?;
            if next == "--" {
                return None;
            }
            return validate_target_dir_raw(next).ok();
        }
        if let Some(raw) = token.strip_prefix("--target-dir=") {
            return validate_target_dir_raw(raw).ok();
        }
        index += 1;
    }
    None
}

fn unsupported() -> Error {
    Error::operational(
        "conformance.unsupported",
        "the only --via engine is cargo; use --via cargo or drop --via for the native engine",
    )
}

/// Parse `xqua <build|check|test|lint|clippy|rustc> --via cargo [CARGO_ARG...]`.
///
/// `Ok(None)` means the argv is not a bridge run: not an xqua build subcommand
/// at all (the first element is not exactly `xqua`, or the second is not one
/// of the supported verbs), or any of them with no `--via`, which the native engine
/// runs. `--via` naming any engine but `cargo` is `conformance.unsupported`.
/// `--in` or `--json` before `--via` is `gate.bridge_argv`: the CLI strips its
/// own flags before calling, so only a declared gate argv can carry them.
pub fn parse_bridge_argv(argv: &[String]) -> Result<Option<BridgeArgs>> {
    if argv.len() < 2 || argv[0] != "xqua" {
        return Ok(None);
    }
    let Some(sub) = Sub::parse(&argv[1]) else {
        return Ok(None);
    };
    let is_via = |token: &String| token == "--via" || token.starts_with("--via=");
    let before_sep: Vec<&String> = argv
        .iter()
        .skip(2)
        .take_while(|token| token.as_str() != "--")
        .collect();
    // R9: reject --affected / --base / --granularity in declared gate argvs (even with --via cargo).
    if before_sep.iter().any(|token| {
        token.as_str() == "--affected"
            || token.as_str() == "--base"
            || token.starts_with("--base=")
            || token.as_str() == "--granularity"
            || token.starts_with("--granularity=")
    }) {
        return Err(Error::usage(
            "gate.affected_forbidden",
            "a gate run never accepts --affected, --base, or --granularity; gates must test the full declared scope",
        ));
    }
    // A literal `--` ends the xqua flags; a `--via` after it is not ours.
    let index = argv
        .iter()
        .skip(2)
        .take_while(|token| token.as_str() != "--")
        .position(is_via)
        .map(|at| at + 2);
    let before = &argv[2..index.unwrap_or(argv.len())];
    if before
        .iter()
        .any(|token| token == "--in" || token.starts_with("--in=") || token == "--json")
    {
        return Err(Error::usage(
            "gate.bridge_argv",
            "a bridge gate argv carries neither --in nor --json; the gate supplies the session",
        ));
    }
    let Some(index) = index else {
        return Ok(None);
    };
    let token = &argv[index];
    let (via, rest) = match token.strip_prefix("--via=") {
        Some(value) => (Some(value), index + 1),
        None => (argv.get(index + 1).map(String::as_str), index + 2),
    };
    if via != Some("cargo") {
        return Err(unsupported());
    }
    if before
        .iter()
        .any(|token| token.as_str() == "--why-rerun" || token.starts_with("--why-rerun="))
    {
        return Err(refused("--why-rerun"));
    }
    if !before.is_empty() {
        return Err(unsupported());
    }
    let cargo_args = argv.get(rest..).unwrap_or(&[]).to_vec();
    let target_dir = extract_target_dir(&cargo_args);
    Ok(Some(BridgeArgs {
        sub,
        cargo_args,
        target_dir,
    }))
}

/// Caller arguments after the refusals of planning step 6.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CargoArgs {
    /// Arguments passed to cargo, in order.
    pub(crate) passed: Vec<String>,
    /// The single `--target` value, when present.
    pub(crate) target: Option<String>,
    /// The single `--target-dir` value, stripped from `passed`.
    pub(crate) target_dir: Option<PathBuf>,
}

fn refused(form: &str) -> Error {
    Error::operational(
        "conformance.argv_refused",
        format!("{form} is refused with --via cargo"),
    )
}

/// Apply the argv refusals for `sub`. Scanning stops at the first literal `--`;
/// that token and everything after it reach cargo unchanged.
pub(crate) fn check_cargo_args_for(sub: Sub, args: &[String]) -> Result<CargoArgs> {
    const VALUED: [&str; 2] = ["--config", "--manifest-path"];
    let mut passed = Vec::new();
    let mut target: Option<String> = None;
    let mut target_dir: Option<PathBuf> = None;
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        if token == "--" {
            passed.extend(args[index..].iter().cloned());
            break;
        }
        if token == "--why-rerun" || token.starts_with("--why-rerun=") {
            return Err(refused("--why-rerun"));
        }
        if token == "--crate-type" {
            if sub != Sub::Rustc {
                return Err(refused("--crate-type"));
            }
            let value = args
                .get(index + 1)
                .filter(|v| v.as_str() != "--")
                .ok_or_else(|| refused("--crate-type without a value"))?;
            passed.push(token.to_string());
            passed.push(value.clone());
            index += 2;
            continue;
        }
        if token.starts_with("--crate-type=") {
            if sub != Sub::Rustc {
                return Err(refused(token));
            }
            passed.push(token.to_string());
            index += 1;
            continue;
        }
        if token == "--target-dir" {
            let next = args
                .get(index + 1)
                .map(String::as_str)
                .filter(|v| *v != "--")
                .ok_or_else(|| refused("--target-dir without a value"))?;
            let path = validate_target_dir_raw(next)?;
            if target_dir.is_some() {
                return Err(refused("a second --target-dir"));
            }
            target_dir = Some(path);
            index += 2;
            continue;
        }
        if let Some(raw) = token.strip_prefix("--target-dir=") {
            let path = validate_target_dir_raw(raw)?;
            if target_dir.is_some() {
                return Err(refused("a second --target-dir"));
            }
            target_dir = Some(path);
            index += 1;
            continue;
        }
        for option in VALUED {
            if token == option {
                let following = args.get(index + 1).map(String::as_str).unwrap_or("");
                return Err(refused(&format!("{option} {following}")));
            }
            if token.starts_with(&format!("{option}=")) {
                return Err(refused(token));
            }
        }
        // Any single-dash token containing `Z` may carry `-Z` grouped behind
        // other short flags (`-vZunstable-options`); refusing it is the safe
        // direction. Tokens after `--` are never parsed by cargo 1.97.1
        // (build and check reject them, test hands them to the test binary,
        // clippy to clippy-driver), so they pass unchanged.
        let short_with_z =
            token.starts_with('-') && !token.starts_with("--") && token.contains('Z');
        if short_with_z || token.starts_with('+') {
            return Err(refused(token));
        }
        if matches!(token, "--offline" | "--locked" | "--frozen") {
            // The bridge adds `--frozen` itself.
            index += 1;
            continue;
        }
        let value = if token == "--target" {
            let value = args
                .get(index + 1)
                .ok_or_else(|| refused("--target without a value"))?;
            passed.push(token.to_string());
            passed.push(value.clone());
            index += 2;
            Some(value.clone())
        } else if let Some(value) = token.strip_prefix("--target=") {
            passed.push(token.to_string());
            index += 1;
            Some(value.to_string())
        } else {
            passed.push(token.to_string());
            index += 1;
            None
        };
        if let Some(value) = value {
            if target.is_some() {
                return Err(refused("a second --target"));
            }
            target = Some(value);
        }
    }
    Ok(CargoArgs {
        passed,
        target,
        target_dir,
    })
}

#[cfg(test)]
pub(crate) fn check_cargo_args(args: &[String]) -> Result<CargoArgs> {
    check_cargo_args_for(Sub::Build, args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_string()).collect()
    }

    #[test]
    fn test_why_rerun_refused_with_via_cargo() {
        for sub in ["build", "check", "test", "lint", "clippy"] {
            for before in [
                s(&["xqua", sub, "--why-rerun", "--via", "cargo"]),
                s(&["xqua", sub, "--why-rerun=true", "--via=cargo"]),
                s(&["xqua", sub, "--release", "--why-rerun", "--via", "cargo"]),
            ] {
                let err = parse_bridge_argv(&before).expect_err("before --via cargo must refuse");
                assert_eq!(err.code, "conformance.argv_refused", "{before:?}");
                assert_eq!(err.exit, 2, "{before:?}");
                assert_eq!(err.message, "--why-rerun is refused with --via cargo");
            }

            let native = parse_bridge_argv(&s(&["xqua", sub, "--why-rerun"]))
                .expect("native invocation returns Ok(None)");
            assert!(native.is_none());
        }

        for after in [
            s(&["--why-rerun"]),
            s(&["--why-rerun=true"]),
            s(&["--release", "--why-rerun"]),
            s(&["--why-rerun", "--", "--nocapture"]),
        ] {
            let err = check_cargo_args(&after).expect_err("after --via cargo must refuse");
            assert_eq!(err.code, "conformance.argv_refused", "{after:?}");
            assert_eq!(err.exit, 2, "{after:?}");
            assert_eq!(err.message, "--why-rerun is refused with --via cargo");
        }

        let after_sep = check_cargo_args(&s(&["--", "--why-rerun"])).expect("after -- passes");
        assert_eq!(after_sep.passed, s(&["--", "--why-rerun"]));
    }
}
