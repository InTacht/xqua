//! Read-only `xqua_intel::index_status` integration tests.

use std::process::Command;

use xqua_home::{Home, MapEnv};
use xqua_intel::{IndexFreshness, index_status, index_workspace};
use xqua_os::Host;

#[test]
fn test_index_status_transitions_from_not_rust_to_missing_to_fresh() {
    let dir = xqua_test_support::scratch("intel-index-status");
    let home_dir = dir.join("home");
    let host = Host::real();
    let env = MapEnv::new()
        .with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned())
        .with_temp_dir(std::env::temp_dir().join("unrelated-tmp"));
    let home = Home::resolve(&env, &host).expect("home");
    home.ensure(&host).expect("ensure home");

    let plain = dir.join("plain");
    std::fs::create_dir_all(&plain).unwrap();
    assert_eq!(
        index_status(&home, &host, &plain).unwrap(),
        IndexFreshness::NotRust
    );

    let ws = dir.join("ws");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(ws.join("src/lib.rs"), "pub fn ping() -> u32 { 1 }\n").unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&ws)
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test"]);
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "init"]);

    let before = index_status(&home, &host, &ws).unwrap();
    assert!(
        matches!(before, IndexFreshness::Missing { .. }),
        "{before:?}"
    );

    let rep = index_workspace(&home, &host, &ws, None, false).expect("index workspace");
    let after = index_status(&home, &host, &ws).unwrap();
    assert_eq!(
        after,
        IndexFreshness::Fresh {
            base_commit: rep.base_commit.expect("commit"),
            index_key: rep.index_key.expect("key"),
        }
    );
}

#[test]
fn test_index_status_js_workspace_is_missing_then_fresh() {
    let dir = xqua_test_support::scratch("intel-index-status-js");
    let home_dir = dir.join("home");
    let host = Host::real();
    let env = MapEnv::new()
        .with_var("XQUA_HOME", home_dir.to_string_lossy().into_owned())
        .with_temp_dir(std::env::temp_dir().join("unrelated-tmp"));
    let home = Home::resolve(&env, &host).expect("home");
    home.ensure(&host).expect("ensure home");

    let plain = dir.join("notes");
    std::fs::create_dir_all(&plain).unwrap();
    std::fs::write(plain.join("README.md"), "not a workspace\n").unwrap();
    assert_eq!(
        index_status(&home, &host, &plain).unwrap(),
        IndexFreshness::NotRust
    );

    let ws = dir.join("js-ws");
    std::fs::create_dir_all(ws.join("src")).unwrap();
    std::fs::write(
        ws.join("package.json"),
        "{\"name\":\"@acme/app\",\"version\":\"0.1.0\",\"private\":true}\n",
    )
    .unwrap();
    std::fs::write(ws.join("src/index.ts"), "export const value = 1;\n").unwrap();
    std::fs::write(ws.join("tsconfig.json"), "{}\n").unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&ws)
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test"]);
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "init"]);

    let before = index_status(&home, &host, &ws).unwrap();
    assert!(
        matches!(before, IndexFreshness::Missing { .. }),
        "{before:?}"
    );
    let rep = index_workspace(&home, &host, &ws, None, false).expect("index js workspace");
    let after = index_status(&home, &host, &ws).unwrap();
    assert_eq!(
        after,
        IndexFreshness::Fresh {
            base_commit: rep.base_commit.expect("commit"),
            index_key: rep.index_key.expect("key"),
        }
    );
}
