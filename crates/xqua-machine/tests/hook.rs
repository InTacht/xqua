//! The script that holds a job back until the machine has checked it, with a `sleep`
//! that takes no time.

#![cfg(unix)]

use std::{
    os::unix::{fs::PermissionsExt as _, process::ExitStatusExt as _},
    path::{Path, PathBuf},
    process::{Command, Output},
};

/// Run the hook in `dir` as GitHub's runner does. `body` is its `sleep`.
fn run(dir: &Path, body: &str) -> Output {
    let executable = |path: &PathBuf, text: &str| {
        std::fs::write(path, text).expect("write");
        let mode = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(path, mode).expect("mode");
    };
    let (hook, sleep) = (dir.join("hook.sh"), dir.join("sleep"));
    executable(
        &sleep,
        &format!("#!/bin/sh\ncd '{}'\n{body}", dir.display()),
    );
    let [verdict, refusal] = ["it's allowed", "it's refused"].map(|name| dir.join(name));
    let script = xqua_machine::hook_script(&verdict, &refusal, &sleep.display().to_string());
    executable(&hook, &script);
    let shell = ["/bin/bash", "/bin/sh"].into_iter();
    let shell = shell.into_iter().find(|shell| Path::new(shell).exists());
    let mut command = Command::new(shell.expect("shell"));
    command.arg("-e").arg(&hook).output().expect("run")
}

#[test]
fn hook_without_verdict_never_returns() {
    let dir = xqua_test_support::scratch("hook-never");
    // Its `sleep` fails each time, which must not end the script either. After far more
    // calls than two minutes have seconds, only a signal ends it.
    let body =
        "echo \"$1\" >> calls\nn=$(wc -l < calls)\n[ \"$n\" -lt 200 ] || kill -9 $PPID\nexit 1\n";
    let output = run(&dir, body);
    assert_eq!(output.status.signal(), Some(9), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(text.matches("::error::").count(), 1, "{text}");
    let calls = std::fs::read_to_string(dir.join("calls")).expect("calls");
    assert_eq!(calls.lines().take_while(|line| *line == "1").count(), 120);
}

#[test]
fn hook_shows_the_reason_of_a_refusal_and_never_returns() {
    let dir = xqua_test_support::scratch("hook-refused");
    // After the reason, a verdict changes nothing.
    let body = "echo \"$1\" >> calls\nn=$(wc -l < calls)\n\
                [ \"$n\" -lt 5 ] || { echo '::error::why' > \"it's refused\"; : > \"it's allowed\"; }\n\
                [ \"$n\" -lt 20 ] || kill -9 $PPID\n";
    let output = run(&dir, body);
    assert_eq!(output.status.signal(), Some(9), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(text.matches("::error::").count(), 1, "{text}");
    assert!(text.contains("::error::why"), "{text}");
    let calls = std::fs::read_to_string(dir.join("calls")).expect("calls");
    assert_eq!(calls.lines().filter(|line| *line == "1").count(), 5);
}

#[test]
fn hook_returns_after_the_verdict() {
    let dir = xqua_test_support::scratch("hook-verdict");
    let body = "echo x >> calls\nn=$(wc -l < calls)\n[ \"$n\" -lt 5 ] || : > \"it's allowed\"\n";
    let output = run(&dir, body);
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!text.contains("::error::"), "{text}");
}
