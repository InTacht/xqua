//! The bridge argv: `xqua <sub> --via cargo [CARGO_ARG...]`, and the caller
//! cargo argument refusals.

use xqua_os::{Error, Result};

use crate::Sub;

/// A parsed bridge invocation. Built only by [`parse_bridge_argv`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeArgs {
    sub: Sub,
    cargo_args: Vec<String>,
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
}

fn unsupported() -> Error {
    Error::operational(
        "conformance.unsupported",
        "the only --via engine is cargo; use --via cargo or drop --via for the native engine",
    )
}

/// Parse `xqua <build|check|test|lint|clippy> --via cargo [CARGO_ARG...]`.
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
    // R9: reject --affected / --base in declared gate argvs (even with --via cargo).
    if before_sep.iter().any(|token| {
        token.as_str() == "--affected" || token.as_str() == "--base" || token.starts_with("--base=")
    }) {
        return Err(Error::usage(
            "gate.affected_forbidden",
            "a gate run never accepts --affected or --base; gates must test the full declared scope",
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
    if !before.is_empty() {
        return Err(unsupported());
    }
    let token = &argv[index];
    let (via, rest) = match token.strip_prefix("--via=") {
        Some(value) => (Some(value), index + 1),
        None => (argv.get(index + 1).map(String::as_str), index + 2),
    };
    if via != Some("cargo") {
        return Err(unsupported());
    }
    Ok(Some(BridgeArgs {
        sub,
        cargo_args: argv.get(rest..).unwrap_or(&[]).to_vec(),
    }))
}

/// Caller arguments after the refusals of planning step 6.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CargoArgs {
    /// Arguments passed to cargo, in order.
    pub(crate) passed: Vec<String>,
    /// The single `--target` value, when present.
    pub(crate) target: Option<String>,
}

fn refused(form: &str) -> Error {
    Error::operational(
        "conformance.argv_refused",
        format!("{form} is refused with --via cargo"),
    )
}

/// Apply the argv refusals. Scanning stops at the first literal `--`; that
/// token and everything after it reach cargo unchanged.
pub(crate) fn check_cargo_args(args: &[String]) -> Result<CargoArgs> {
    const VALUED: [&str; 3] = ["--config", "--target-dir", "--manifest-path"];
    let mut passed = Vec::new();
    let mut target: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        let token = args[index].as_str();
        if token == "--" {
            passed.extend(args[index..].iter().cloned());
            break;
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
    Ok(CargoArgs { passed, target })
}
