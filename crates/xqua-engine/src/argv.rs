//! `xqua build|check|test [ENGINE_ARG...] [TARGET_SELECTOR...]`: the exact
//! argument set the engine accepts. Anything else refuses
//! `conformance.argv_unsupported` naming the token and `--via cargo`.

use xqua_os::{Error, Result};

use crate::Mode;

/// A parsed engine invocation. Built only by [`parse_engine_argv`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineArgs {
    pub(crate) mode: Mode,
    pub(crate) release: bool,
    pub(crate) packages: Vec<String>,
    pub(crate) workspace: bool,
    pub(crate) features: Vec<String>,
    pub(crate) no_default_features: bool,
    pub(crate) all_features: bool,
    pub(crate) jobs: Option<u32>,
    pub(crate) lib: bool,
    pub(crate) bins: bool,
    pub(crate) bin: Vec<String>,
    pub(crate) tests: bool,
    pub(crate) test: Vec<String>,
    pub(crate) doc: bool,
    pub(crate) all_targets: bool,
    pub(crate) no_run: bool,
    pub(crate) no_fail_fast: bool,
    pub(crate) test_name: Option<String>,
    pub(crate) test_args: Vec<String>,
    pub(crate) argv: Vec<String>,
}

impl EngineArgs {
    /// Check, build, or test.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// `--release`.
    pub fn release(&self) -> bool {
        self.release
    }

    /// The argv as given, `xqua` first.
    pub fn argv(&self) -> &[String] {
        &self.argv
    }
}

fn unsupported(token: &str) -> Error {
    Error::operational(
        "conformance.argv_unsupported",
        format!("`{token}` is not supported by the native engine; use --via cargo"),
    )
}

/// Parse `xqua <build|check|test> ...`.
///
/// `Ok(None)` means the argv is not an engine invocation: not `xqua build`,
/// `xqua check`, or `xqua test`, or `--via` appears before `--` (the bridge
/// owns it). `--in` and `--json` before `--` refuse `gate.bridge_argv`: the
/// CLI strips its own flags first, so only a declared gate argv can carry them.
pub fn parse_engine_argv(argv: &[String]) -> Result<Option<EngineArgs>> {
    if argv.len() < 2 || argv[0] != "xqua" {
        return Ok(None);
    }
    let mode = match argv[1].as_str() {
        "build" => Mode::Build,
        "check" => Mode::Check,
        "test" => Mode::Test,
        _ => return Ok(None),
    };
    let rest = &argv[2..];
    let before_sep = match rest.iter().position(|t| t == "--") {
        Some(pos) => &rest[..pos],
        None => rest,
    };
    if before_sep
        .iter()
        .any(|token| token == "--via" || token.starts_with("--via="))
    {
        return Ok(None);
    }
    let mut args = EngineArgs {
        mode,
        release: false,
        packages: Vec::new(),
        workspace: false,
        features: Vec::new(),
        no_default_features: false,
        all_features: false,
        jobs: None,
        lib: false,
        bins: false,
        bin: Vec::new(),
        tests: false,
        test: Vec::new(),
        doc: false,
        all_targets: false,
        no_run: false,
        no_fail_fast: false,
        test_name: None,
        test_args: Vec::new(),
        argv: argv.to_vec(),
    };
    let mut index = 0;
    let value = |index: &mut usize, token: &str| -> Result<String> {
        *index += 1;
        rest.get(*index)
            .cloned()
            .ok_or_else(|| unsupported(&format!("{token} without a value")))
    };
    while index < rest.len() {
        let token = rest[index].as_str();
        if token == "--" {
            if mode != Mode::Test {
                return Err(unsupported("--"));
            }
            args.test_args = rest[index + 1..].to_vec();
            break;
        }
        if token == "--in" || token.starts_with("--in=") || token == "--json" {
            return Err(Error::usage(
                "gate.bridge_argv",
                "an engine gate argv carries neither --in nor --json; the gate supplies the session",
            ));
        }
        match token {
            "--release" | "-r" => args.release = true,
            "--workspace" | "--all" => args.workspace = true,
            "--no-default-features" => args.no_default_features = true,
            "--all-features" => args.all_features = true,
            "--locked" | "--offline" | "--frozen" => {}
            "--lib" => args.lib = true,
            "--bins" => args.bins = true,
            "--tests" => args.tests = true,
            "--all-targets" => args.all_targets = true,
            "--doc" | "--no-run" | "--no-fail-fast" => {
                if mode != Mode::Test {
                    return Err(unsupported(token));
                }
                match token {
                    "--doc" => args.doc = true,
                    "--no-run" => args.no_run = true,
                    "--no-fail-fast" => args.no_fail_fast = true,
                    _ => unreachable!(),
                }
            }
            "-p" | "--package" => {
                let name = value(&mut index, token)?;
                args.packages.push(name);
            }
            "--features" | "-F" => {
                let list = value(&mut index, token)?;
                push_features(&mut args.features, &list);
            }
            "-j" | "--jobs" => {
                let text = value(&mut index, token)?;
                args.jobs = Some(parse_jobs(&text)?);
            }
            "--bin" => {
                let name = value(&mut index, token)?;
                args.bin.push(name);
            }
            "--test" => {
                let name = value(&mut index, token)?;
                args.test.push(name);
            }
            _ => {
                if let Some(name) = token.strip_prefix("--package=") {
                    args.packages.push(name.to_string());
                } else if let Some(list) = token.strip_prefix("--features=") {
                    push_features(&mut args.features, list);
                } else if let Some(text) = token.strip_prefix("--jobs=") {
                    args.jobs = Some(parse_jobs(text)?);
                } else if let Some(name) = token.strip_prefix("--bin=") {
                    args.bin.push(name.to_string());
                } else if let Some(name) = token.strip_prefix("--test=") {
                    args.test.push(name.to_string());
                } else if !token.starts_with('-') {
                    if mode != Mode::Test || args.test_name.is_some() {
                        return Err(unsupported(token));
                    }
                    args.test_name = Some(token.to_string());
                } else {
                    return Err(unsupported(token));
                }
            }
        }
        index += 1;
    }
    if args.doc
        && (args.lib
            || args.bins
            || !args.bin.is_empty()
            || args.tests
            || !args.test.is_empty()
            || args.all_targets)
    {
        return Err(unsupported("--doc with target selectors"));
    }
    Ok(Some(args))
}

fn push_features(out: &mut Vec<String>, list: &str) {
    out.extend(
        list.split([',', ' '])
            .filter(|part| !part.is_empty())
            .map(str::to_string),
    );
}

fn parse_jobs(text: &str) -> Result<u32> {
    match text.parse::<u32>() {
        Ok(jobs) if jobs > 0 => Ok(jobs),
        _ => Err(unsupported(&format!("--jobs {text}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn test_engine_argv() {
        let args = parse_engine_argv(&argv(
            "xqua build --release -p a --package=b --features x,y --features=a/z -j 3 --locked",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(args.mode, Mode::Build);
        assert!(args.release);
        assert_eq!(args.packages, ["a", "b"]);
        assert_eq!(args.features, ["x", "y", "a/z"]);
        assert_eq!(args.jobs, Some(3));
        assert!(
            parse_engine_argv(&argv("xqua build --via cargo"))
                .unwrap()
                .is_none()
        );
        assert!(parse_engine_argv(&argv("xqua clippy")).unwrap().is_none());
        for bad in [
            "--target",
            "--profile",
            "--examples",
            "--benches",
            "--message-format",
            "--manifest-path",
            "--target-dir",
            "--config",
            "-Z",
            "+nightly",
            "--",
        ] {
            let error = parse_engine_argv(&argv(&format!("xqua check {bad} x"))).unwrap_err();
            assert_eq!(error.code, "conformance.argv_unsupported", "{bad}");
            assert!(error.message.contains("--via cargo"));
        }
        let error = parse_engine_argv(&argv("xqua build --json")).unwrap_err();
        assert_eq!(error.code, "gate.bridge_argv");
    }

    #[test]
    fn test_engine_argv_target_selection() {
        for sub in ["build", "check", "test"] {
            let args = parse_engine_argv(&argv(&format!(
                "xqua {sub} --lib --bins --bin a --bin=b --tests --test t1 --test=t2 --all-targets"
            )))
            .unwrap()
            .unwrap();
            assert!(args.lib);
            assert!(args.bins);
            assert_eq!(args.bin, ["a", "b"]);
            assert!(args.tests);
            assert_eq!(args.test, ["t1", "t2"]);
            assert!(args.all_targets);
        }

        let test_args = parse_engine_argv(&argv(
            "xqua test -p pkg --no-run --no-fail-fast my_test -- --nocapture --via cargo --in foo",
        ))
        .unwrap()
        .unwrap();
        assert_eq!(test_args.mode, Mode::Test);
        assert_eq!(test_args.packages, ["pkg"]);
        assert!(test_args.no_run);
        assert!(test_args.no_fail_fast);
        assert_eq!(test_args.test_name.as_deref(), Some("my_test"));
        assert_eq!(
            test_args.test_args,
            ["--nocapture", "--via", "cargo", "--in", "foo"]
        );

        let doc = parse_engine_argv(&argv("xqua test --doc --release"))
            .unwrap()
            .unwrap();
        assert!(doc.doc);
        assert!(doc.release);

        // --via before -- still routes to bridge.
        assert!(
            parse_engine_argv(&argv("xqua test --via cargo -- --nocapture"))
                .unwrap()
                .is_none()
        );

        // Test-only flags and positional args are refused on build and check.
        for sub in ["build", "check"] {
            for flag in ["--doc", "--no-run", "--no-fail-fast", "my_test", "--"] {
                let err = parse_engine_argv(&argv(&format!("xqua {sub} {flag}"))).unwrap_err();
                assert_eq!(err.code, "conformance.argv_unsupported", "{sub} {flag}");
                assert!(err.message.contains("--via cargo"));
            }
        }

        // Second positional TESTNAME is refused on test.
        let err = parse_engine_argv(&argv("xqua test one two")).unwrap_err();
        assert_eq!(err.code, "conformance.argv_unsupported");

        // --doc mixed with any target selector is refused.
        for sel in [
            "--lib",
            "--bins",
            "--bin x",
            "--tests",
            "--test x",
            "--all-targets",
        ] {
            let err = parse_engine_argv(&argv(&format!("xqua test --doc {sel}"))).unwrap_err();
            assert_eq!(err.code, "conformance.argv_unsupported", "{sel}");
        }
    }
}
