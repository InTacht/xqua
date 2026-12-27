use super::*;
use crate::Trust;

#[test]
fn prepared_home_sets_the_tool_paths() {
    let tools = Tools {
        rust: true,
        xcodes: [
            ("27.1", "a"),
            ("27.10", "b"),
            ("26.4.1", "c"),
            ("27.2", "d"),
        ]
        .map(|(version, app)| Xcode {
            version: version.to_string(),
            app: PathBuf::from(format!("/Applications/{app}.app")),
        })
        .to_vec(),
    };
    assert_eq!(tools.labels(), ["rust", "xcode-26", "xcode-27"]);
    let home = std::env::temp_dir().join("slot");
    let env = tools.environment(&home, Some("XCODE-27")).expect("env");
    assert_eq!(Path::new(&env["HOME"]), home);
    let first = std::env::split_paths(&env["PATH"]).next();
    assert_eq!(first, Some(home.join(".cargo/bin")));
    let developer = Path::new("/Applications/b.app/Contents/Developer");
    assert_eq!(Path::new(&env["DEVELOPER_DIR"]), developer);
    // Both follow HOME, so that a copy never leads to the original.
    assert!(!env.contains_key("CARGO_HOME") && !env.contains_key("RUSTUP_HOME"));
    let env = tools.environment(&home, None).expect("env");
    assert!(!env.contains_key("DEVELOPER_DIR"));
    let error = tools.environment(&home, Some("xcode-25")).expect_err("25");
    assert_eq!(error.code, "machine.no_tool");
    assert!(error.message.contains("xcode-25"), "{error}");
    assert!(Tools::default().labels().is_empty());
}

#[test]
fn job_asking_for_a_missing_tool_is_not_taken_and_named() {
    let config = MachineConfig {
        id: "0a1b2c3d".to_string(),
        name: "m".to_string(),
        pool: "mini".to_string(),
        jobs: 1,
        job_minutes: 120,
        tools: vec!["rust".to_string()],
        github: vec![crate::GithubOrg {
            org: "o".to_string(),
            app_id: 1,
            installation_id: 1,
            group: "Default".to_string(),
            private_group: None,
            public_group: None,
            max_jobs: None,
        }],
    };
    let job = |trust, repo: &str, labels: &[&str]| WaitingJob {
        org: "o".to_string(),
        repo: repo.to_string(),
        trust,
        job_id: 1,
        labels: labels.iter().map(|label| label.to_string()).collect(),
        queued_at: 0,
    };
    let waiting = [
        job(Trust::Public, "o/a", &["mini", "xcode-27"]),
        job(
            Trust::Private,
            "o/b",
            &["mini-private", "Xcode-27", "android"],
        ),
        // Its class is the reason here, not a tool.
        job(Trust::Untrusted, "o/c", &["mini", "zig"]),
    ];
    assert_eq!(crate::next_job(&config, &[], &waiting, &[], 0), None);
    let missing = missing_labels(&config, &waiting);
    let repos = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
    let expected = [
        ("android", repos(&["o/b"])),
        ("xcode-27", repos(&["o/a", "o/b"])),
    ];
    let expected = expected.map(|(label, repos)| (label.to_string(), repos));
    assert_eq!(missing, BTreeMap::from(expected));
    let fine = [job(Trust::Public, "o/a", &["mini", "rust"])];
    assert!(missing_labels(&config, &fine).is_empty());
}

#[cfg(unix)]
#[test]
fn job_cannot_write_machine_tools() {
    use std::{fs, os::unix::fs::PermissionsExt as _};
    let dir = std::fs::canonicalize(xqua_test_support::scratch("mt-write")).expect("dir");
    let (apps, app) = (dir.join("apps"), dir.join("apps/Xcode.app"));
    fs::create_dir_all(&app).expect("dir");
    let mode = |path: &Path, mode| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("mode");
    };
    let check = || check_read_only(&xqua_os::RealFs, &app);
    check().expect("read-only for others");
    // Whoever can write to a folder can replace what is in it.
    for path in [&app, &apps] {
        mode(path, 0o777);
        let error = check().expect_err("writable");
        assert_eq!(error.code, "machine.tool_writable");
        assert!(
            error.message.contains(&path.display().to_string()),
            "{error}"
        );
        mode(path, 0o755);
    }
    std::os::unix::fs::symlink(&app, dir.join("link")).expect("link");
    let link = check_read_only(&xqua_os::RealFs, &dir.join("link"));
    assert_eq!(link.expect_err("link").code, "machine.tool_writable");
}
