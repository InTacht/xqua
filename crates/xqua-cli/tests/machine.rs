//! `xqua machine` and `xqua connect` on a computer that is not set up. What they do on a
//! machine is tested in `xqua-machine`, because it needs root.

use std::{
    path::Path,
    process::{Command, Output},
};

use serde_json::Value;

fn xqua(home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xqua"))
        .args(args)
        .env("XQUA_HOME", home)
        .output()
        .expect("run xqua")
}

fn error_of(home: &Path, args: &[&str]) -> (Option<i32>, String) {
    let output = xqua(home, args);
    let answer: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        let error = String::from_utf8_lossy(&output.stderr);
        panic!("{args:?} gave no JSON: {error}")
    });
    assert_eq!(answer["ok"], false, "{args:?}");
    let code = answer["error"]["code"].as_str().expect("code");
    (output.status.code(), code.to_string())
}

const CHANGES: [&[&str]; 11] = [
    &["machine", "setup", "--yes", "--json"],
    &["machine", "remove", "--yes", "--json"],
    &["machine", "unblock", "a", "--json"],
    &["machine", "join", "--runner", "github", "--json"],
    &["machine", "drain", "--json"],
    &["machine", "resume", "--json"],
    &["machine", "leave", "--json"],
    &["machine", "tools", "add", "rust", "--json"],
    &[
        "machine",
        "tools",
        "add",
        "xcode",
        "--from",
        "/x.xip",
        "--accept-license",
        "--json",
    ],
    &["connect", "github", "ExampleOrg", "--json"],
    &["connect", "github", "ExampleOrg", "--no-browser", "--json"],
];

const LOOKS: [&[&str]; 3] = [
    &["machine", "ls", "--json"],
    &["machine", "check", "--json"],
    &["machine", "tools", "ls", "--json"],
];

#[test]
fn commands_need_macos_and_then_root() {
    let home = xqua_test_support::scratch("machine").join("home");
    let expected = if cfg!(target_os = "macos") {
        "machine.needs_root"
    } else {
        "machine.unsupported_os"
    };
    for args in CHANGES {
        let found = error_of(&home, args);
        assert_eq!(found, (Some(2), expected.to_string()), "{args:?}");
    }
    let expected = if cfg!(target_os = "macos") {
        "machine.not_set_up"
    } else {
        "machine.unsupported_os"
    };
    // A computer that runs these tests can itself be a machine.
    if !Path::new("/private/var/db/xqua-machine").exists() {
        for args in LOOKS {
            let found = error_of(&home, args);
            assert_eq!(found, (Some(2), expected.to_string()), "{args:?}");
        }
    }
    assert!(
        !home.exists(),
        "they leave nothing in the home of the caller"
    );
}

#[test]
fn internal_commands_are_not_in_the_help_and_refuse_people() {
    let home = xqua_test_support::scratch("machine").join("home");
    let help = xqua(&home, &["machine", "--help"]);
    let help = String::from_utf8_lossy(&help.stdout).into_owned();
    assert!(help.contains("setup") && help.contains("tools"), "{help}");
    for args in [
        &["machine", "run"][..],
        &["machine", "helper"],
        &["machine", "run-job", "xq0000000000000000"],
        &["machine", "eject", "/dev/disk0"],
    ] {
        assert!(
            !help.contains(&format!("\n  {} ", args[1])),
            "{args:?}: {help}"
        );
        let output = xqua(&home, args);
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {error}");
        assert!(error.contains("xqua: machine."), "{args:?}: {error}");
    }
    assert!(!home.exists());
}
