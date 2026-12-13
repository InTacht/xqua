//! End-to-end CLI tests for O(1) CAS session snapshots, `/bakeoff` forking,
//! read-only `xqua session stats`, and native engine `--why-rerun`.

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Duration,
};

use flate2::{Compression, write::GzEncoder};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use xqua_eco_rust::lock::CargoLock;
use xqua_test_support::registry::{RegistryEntry, RegistryServer};

const BIN: &str = env!("CARGO_BIN_EXE_xqua");
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_TARGET_TMPDIR")
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("XQUA_TEST_HOOKS")
        .env_remove("XQUA_TEST_WAL_FAIL")
        .env_remove("XQUA_TEST_DEV_KILL_AFTER");
    cmd
}

fn xqua(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    command(home, cwd).args(args).output().expect("run xqua")
}

fn ok(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed ({:?}):\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn json_out(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, text).expect("write");
}

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdout(Stdio::null())
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?} failed in {}", cwd.display());
}

fn commit_all(cwd: &Path, message: &str) {
    git(cwd, &["add", "-A"]);
    git(
        cwd,
        &[
            "-c",
            "user.name=SnapTest",
            "-c",
            "user.email=snap@example.com",
            "commit",
            "-q",
            "-m",
            message,
        ],
    );
}

fn fresh_home(root: &Path) -> PathBuf {
    let home = root.join("home");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::write(home.join("config.toml"), "[daemon]\nenabled = false\n").expect("config");
    home
}

fn host_toolchain_toml() -> String {
    if let Ok(out) = Command::new("rustc").args(["--print", "sysroot"]).output()
        && out.status.success()
    {
        let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let escaped = serde_json::to_string(&sysroot).unwrap();
        return format!("[toolchain]\npath = {escaped}\n");
    }
    "[toolchain]\nchannel = \"1.97.1-x86_64-unknown-linux-gnu\"\n".to_string()
}

fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn regdep_bytes() -> Vec<u8> {
    let files = [
        (
            "Cargo.toml",
            "[package]\nname = \"regdep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        ),
        ("src/lib.rs", "pub fn seven() -> u32 {\n    7\n}\n"),
    ];
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for (path, body) in files {
            let mut header = tar::Header::new_gnu();
            header
                .set_path(format!("regdep-0.1.0/{path}"))
                .expect("path");
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, body.as_bytes()).expect("append");
        }
        builder.finish().expect("finish");
    }
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&tar_bytes).expect("gzip");
    encoder.finish().expect("gzip")
}

fn init_single_repo_workspace(
    home: &Path,
    dir: &Path,
    repo: &Path,
    ws_name: &str,
    extra_toml: &str,
) -> (String, PathBuf) {
    let repo_add = xqua(
        home,
        dir,
        &["repo", "add", repo.to_str().unwrap(), "--json"],
    );
    ok(&repo_add, "repo add");
    let repo_id = json_out(&repo_add)["data"]["repo_id"]
        .as_str()
        .unwrap()
        .to_string();

    let wsdir = dir.join(format!("ws-{ws_name}"));
    ok(
        &xqua(
            home,
            dir,
            &[
                "workspace",
                "init",
                wsdir.to_str().unwrap(),
                "--name",
                ws_name,
            ],
        ),
        "workspace init",
    );
    write(
        &wsdir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"{ws_name}\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n{extra_toml}"
        ),
    );
    (repo_id, wsdir)
}

#[test]
fn test_session_snapshot_restore_preserves_target_and_handles_dirty_files() {
    let dir = xqua_test_support::scratch("cli-snap-restore");
    let home = fresh_home(&dir);
    let repo = dir.join("repo");

    write(&repo.join(".gitignore"), "/target\n/.xqua-engine\n");
    write(&repo.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n");
    write(&repo.join("tracked_del.txt"), "will be deleted\n");
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");

    let (_, wsdir) = init_single_repo_workspace(&home, &dir, &repo, "sr", "");
    let sess_out = xqua(
        &home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "sr",
            "--slug",
            "s1",
            "--json",
        ],
    );
    ok(&sess_out, "session new");
    let sess_json = json_out(&sess_out);
    assert!(
        sess_json["data"].get("forked_from").is_none(),
        "non-forked session must omit forked_from"
    );
    let sess_id = sess_json["data"]["id"].as_str().unwrap().to_string();
    let wt = xqua_os::simplify_windows_verbatim(PathBuf::from(
        sess_json["data"]["repos"][0]["worktree"].as_str().unwrap(),
    ));

    // Snapshot succeeds in Created state.
    let created_snap = xqua(
        &home,
        &wt,
        &[
            "session",
            "snapshot",
            &sess_id,
            "--id",
            "cp-created",
            "--json",
        ],
    );
    ok(&created_snap, "snapshot in created");

    // Restore is refused in Created state with session.invalid_transition (exit 4).
    let bad_restore = xqua(
        &home,
        &wt,
        &["session", "restore", &sess_id, "cp-created", "--json"],
    );
    assert_eq!(bad_restore.status.code(), Some(4));
    assert_eq!(
        json_out(&bad_restore)["error"]["code"],
        "session.invalid_transition"
    );

    ok(&xqua(&home, &wt, &["session", "open", &sess_id]), "open");

    // Prepare gitignored target/ and .xqua-engine/ warm files that restore must preserve.
    write(&wt.join("target/debug/warm.bin"), "keep-target-cache");
    write(&wt.join(".xqua-engine/slot.json"), "keep-engine-cache");

    // Apply dirty worktree changes: modify tracked, delete tracked, add untracked, exec bit, relative symlink.
    write(&wt.join("src/lib.rs"), "pub fn v() -> i32 { 42 }\n");
    std::fs::remove_file(wt.join("tracked_del.txt")).unwrap();
    write(&wt.join("untracked.txt"), "hello-untracked\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = wt.join("bin/tool.sh");
        write(&script, "#!/bin/sh\necho ok\n");
        let mut perms = std::fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script, perms).unwrap();
        std::os::unix::fs::symlink("src/lib.rs", wt.join("lib_link.rs")).unwrap();
    }

    let snap_out = xqua(
        &home,
        &wt,
        &[
            "session", "snapshot", &sess_id, "--id", "cp-1", "--label", "dirty-cp", "--json",
        ],
    );
    ok(&snap_out, "snapshot cp-1");
    let snap_data = &json_out(&snap_out)["data"];
    assert_eq!(snap_data["id"], "cp-1");
    assert_eq!(snap_data["label"], "dirty-cp");
    assert!(
        snap_data["repos"][0]["dirty_files"].as_u64().unwrap() >= 3,
        "snap_data: {snap_data}"
    );

    let list_human = xqua(&home, &wt, &["session", "snapshots", &sess_id]);
    ok(&list_human, "snapshots human");
    let list_text = String::from_utf8_lossy(&list_human.stdout);
    assert!(list_text.contains("cp-created"));
    assert!(list_text.contains("cp-1"));
    assert!(list_text.contains("dirty-cp"));

    // Mutate worktree away from cp-1.
    write(&wt.join("src/lib.rs"), "pub fn v() -> i32 { 999 }\n");
    write(&wt.join("tracked_del.txt"), "recreated\n");
    write(&wt.join("extra_trash.txt"), "remove-me\n");
    std::fs::remove_file(wt.join("untracked.txt")).unwrap();
    #[cfg(unix)]
    {
        std::fs::remove_file(wt.join("bin/tool.sh")).unwrap();
        std::fs::remove_file(wt.join("lib_link.rs")).unwrap();
    }

    let restored = xqua(
        &home,
        &wt,
        &["session", "restore", &sess_id, "cp-1", "--json"],
    );
    ok(&restored, "restore cp-1");

    assert_eq!(
        std::fs::read_to_string(wt.join("src/lib.rs")).unwrap(),
        "pub fn v() -> i32 { 42 }\n"
    );
    assert!(!wt.join("tracked_del.txt").exists());
    assert!(!wt.join("extra_trash.txt").exists());
    assert_eq!(
        std::fs::read_to_string(wt.join("untracked.txt")).unwrap(),
        "hello-untracked\n"
    );
    assert_eq!(
        std::fs::read_to_string(wt.join("target/debug/warm.bin")).unwrap(),
        "keep-target-cache"
    );
    assert_eq!(
        std::fs::read_to_string(wt.join(".xqua-engine/slot.json")).unwrap(),
        "keep-engine-cache"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(wt.join("bin/tool.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0, "expected executable bit restored");
        let link_meta = std::fs::symlink_metadata(wt.join("lib_link.rs")).unwrap();
        assert!(link_meta.file_type().is_symlink());
        assert_eq!(
            std::fs::read_link(wt.join("lib_link.rs")).unwrap(),
            PathBuf::from("src/lib.rs")
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn test_bakeoff_fork_shared_store_reuse_across_worktrees() {
    let dir = xqua_test_support::scratch("cli-bakeoff-shared");
    let home = fresh_home(&dir);
    let krate = regdep_bytes();
    let server = RegistryServer::start(vec![
        RegistryEntry::new(
            format!("/{}", xqua_fetch::index::index_path("regdep")),
            format!(
                "{{\"name\":\"regdep\",\"vers\":\"0.1.0\",\"deps\":[],\"cksum\":\"{}\",\"features\":{{}},\"yanked\":false}}\n",
                sha256(&krate)
            ),
        ),
        RegistryEntry::new("/crates/regdep/0.1.0/download", krate.clone()),
    ])
    .expect("registry");
    let port = server.port();
    server.set_entry(RegistryEntry::new(
        "/config.json",
        format!("{{\"dl\":\"http://127.0.0.1:{port}/crates\"}}").into_bytes(),
    ));

    let repo = dir.join("repo");
    write(
        &repo.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nregdep = \"=0.1.0\"\n",
    );
    write(
        &repo.join("src/lib.rs"),
        "pub fn val() -> u32 { regdep::seven() }\n",
    );
    let raw_lock = format!(
        "# This file is automatically @generated by Cargo.\n\
         # It is not intended for manual editing.\nversion = 4\n\n\
         [[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"regdep\",\n]\n\n\
         [[package]]\nname = \"regdep\"\nversion = \"0.1.0\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{}\"\n",
        sha256(&krate)
    );
    let canonical = CargoLock::parse(raw_lock.as_bytes())
        .expect("lock")
        .serialize()
        .expect("serialize");
    std::fs::write(repo.join("Cargo.lock"), canonical).expect("Cargo.lock");
    write(
        &repo.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.97.1-x86_64-unknown-linux-gnu\"\n",
    );
    write(&repo.join(".gitignore"), "/target\n/xqua.lock\n");
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");

    ok(
        &xqua(&home, &repo, &["fetch", "--registry", &server.url()]),
        "fetch",
    );

    let (_, wsdir) = init_single_repo_workspace(&home, &dir, &repo, "bake", "");
    let parent = xqua(
        &home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "bake",
            "--slug",
            "parent",
            "--json",
        ],
    );
    ok(&parent, "session new parent");
    let parent_json = json_out(&parent);
    let parent_id = parent_json["data"]["id"].as_str().unwrap().to_string();
    let parent_base_commit = parent_json["data"]["repos"][0]["base_commit"]
        .as_str()
        .unwrap()
        .to_string();
    let parent_wt = xqua_os::simplify_windows_verbatim(PathBuf::from(
        parent_json["data"]["repos"][0]["worktree"]
            .as_str()
            .unwrap(),
    ));
    ok(
        &xqua(&home, &parent_wt, &["session", "open", &parent_id]),
        "open parent",
    );

    // Warm parent session so `regdep` lands in `~/.xqua/build/shared/`.
    settle();
    let parent_check = xqua(&home, &parent_wt, &["check", "--json"]);
    ok(&parent_check, "parent check");

    // Snapshot dirty state, then fork candidate A from snapshot and candidate B from live worktree.
    write(
        &parent_wt.join("src/lib.rs"),
        "pub fn val() -> u32 { regdep::seven() + 1 }\n",
    );
    ok(
        &xqua(
            &home,
            &parent_wt,
            &[
                "session", "snapshot", &parent_id, "--id", "snap-a", "--json",
            ],
        ),
        "snapshot snap-a",
    );

    write(
        &parent_wt.join("src/lib.rs"),
        "pub fn val() -> u32 { regdep::seven() + 2 }\n",
    );

    let fork_a = xqua(
        &home,
        &parent_wt,
        &[
            "session",
            "fork",
            &parent_id,
            "--slug",
            "cand-a",
            "--from-snapshot",
            "snap-a",
            "--open",
            "--json",
        ],
    );
    ok(&fork_a, "fork cand-a");
    let fork_a_json = json_out(&fork_a);
    assert_eq!(fork_a_json["data"]["state"], "active");
    assert_eq!(fork_a_json["data"]["forked_from"]["session_id"], parent_id);
    assert_eq!(fork_a_json["data"]["forked_from"]["snapshot_id"], "snap-a");
    assert_eq!(
        fork_a_json["data"]["repos"][0]["base_commit"],
        parent_base_commit
    );
    let wt_a = xqua_os::simplify_windows_verbatim(PathBuf::from(
        fork_a_json["data"]["repos"][0]["worktree"]
            .as_str()
            .unwrap(),
    ));
    assert!(
        std::fs::read_to_string(wt_a.join("src/lib.rs"))
            .unwrap()
            .contains("+ 1")
    );

    let fork_b = xqua(
        &home,
        &parent_wt,
        &[
            "session", "fork", &parent_id, "--slug", "cand-b", "--open", "--json",
        ],
    );
    ok(&fork_b, "fork cand-b");
    let fork_b_json = json_out(&fork_b);
    assert_eq!(fork_b_json["data"]["forked_from"]["session_id"], parent_id);
    assert!(fork_b_json["data"]["forked_from"]["snapshot_id"].is_null());
    let wt_b = xqua_os::simplify_windows_verbatim(PathBuf::from(
        fork_b_json["data"]["repos"][0]["worktree"]
            .as_str()
            .unwrap(),
    ));
    assert!(
        std::fs::read_to_string(wt_b.join("src/lib.rs"))
            .unwrap()
            .contains("+ 2")
    );

    // Parent remains completely untouched (only `snap-a` exists).
    let parent_snaps = json_out(&xqua(
        &home,
        &parent_wt,
        &["session", "snapshots", &parent_id, "--json"],
    ));
    assert_eq!(
        parent_snaps["data"]["snapshots"].as_array().unwrap().len(),
        1
    );

    // Both forked candidate worktrees immediately reuse shared registry store units.
    settle();
    for (label, wt) in [("cand-a", &wt_a), ("cand-b", &wt_b)] {
        let chk = xqua(&home, wt, &["check", "--json"]);
        ok(&chk, &format!("{label} check"));
        let data = &json_out(&chk)["data"];
        assert!(
            data["shared_hits"].as_u64().unwrap_or(0) > 0,
            "{label} expected shared_hits > 0: {data}"
        );
    }

    drop(server);
}

#[test]
fn test_session_stats_zero_write_and_exact_counts() {
    let dir = xqua_test_support::scratch("cli-session-stats");
    let home = fresh_home(&dir);

    let key = json_out(&xqua(&home, &dir, &["key", "keygen", "--json"]));
    let key_id = key["data"]["id"].as_str().unwrap().to_string();
    let key_pub = key["data"]["public"].as_str().unwrap().to_string();

    let repo = dir.join("repo");
    write(
        &repo.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &repo.join("src/lib.rs"),
        "pub fn ok() -> i32 { 7 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn passes() { assert_eq!(super::ok(), 7); }\n}\n",
    );
    write(&repo.join(".gitignore"), "/target\n");
    write(
        &repo.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
    );
    write(&repo.join("rust-toolchain.toml"), &host_toolchain_toml());
    git(&repo, &["init", "-q", "-b", "main"]);
    commit_all(&repo, "init");

    let gate_policy = format!(
        "\n[sessions]\nlanding = \"gated\"\n\n\
         [gates]\nrequired = [\"ok\"]\n\
         [[gates.checks]]\nname = \"ok\"\nargv = [\"true\"]\n\n\
         [gates.signing]\nrequired = true\n\
         [[gates.signing.trusted_keys]]\nid = \"{key_id}\"\npublic = \"{key_pub}\"\nlabel = \"stats\"\n"
    );
    let (_, wsdir) = init_single_repo_workspace(&home, &dir, &repo, "st", &gate_policy);
    let sess_out = xqua(
        &home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "st",
            "--slug",
            "w1",
            "--json",
        ],
    );
    ok(&sess_out, "session new");
    let work_id = json_out(&sess_out)["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let wt = xqua_os::simplify_windows_verbatim(PathBuf::from(
        json_out(&sess_out)["data"]["repos"][0]["worktree"]
            .as_str()
            .unwrap(),
    ));
    ok(&xqua(&home, &wt, &["session", "open", &work_id]), "open");

    // Take 2 snapshots sharing `dirty_a.txt` to test CAS blob deduplication in stats.
    write(&wt.join("dirty_a.txt"), "shared-blob-payload\n");
    ok(
        &xqua(
            &home,
            &wt,
            &["session", "snapshot", &work_id, "--id", "s1", "--json"],
        ),
        "snapshot s1",
    );
    write(&wt.join("dirty_b.txt"), "second-blob\n");
    ok(
        &xqua(
            &home,
            &wt,
            &["session", "snapshot", &work_id, "--id", "s2", "--json"],
        ),
        "snapshot s2",
    );
    std::fs::remove_file(wt.join("dirty_a.txt")).unwrap();
    std::fs::remove_file(wt.join("dirty_b.txt")).unwrap();

    // Run native check and test in the session.
    settle();
    ok(&xqua(&home, &wt, &["check", "--json"]), "check");
    settle();
    ok(&xqua(&home, &wt, &["test", "--json"]), "test");

    // Run declared gate + signed approval from a review session.
    ok(
        &xqua(
            &home,
            &wt,
            &[
                "run", "--in", &work_id, "--gate", "ok", "--json", "--", "true",
            ],
        ),
        "run gate",
    );
    let ev_ls = json_out(&xqua(
        &home,
        &wt,
        &[
            "evidence",
            "ls",
            "--session",
            &work_id,
            "--kind",
            "gate",
            "--json",
        ],
    ));
    let gate_ev_id = ev_ls["data"]["records"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let rev = json_out(&xqua(
        &home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "st",
            "--slug",
            "rev-1",
            "--kind",
            "review",
            "--json",
        ],
    ));
    let rev_id = rev["data"]["id"].as_str().unwrap().to_string();
    ok(
        &xqua(
            &home,
            &wsdir,
            &[
                "evidence",
                "approve",
                &gate_ev_id,
                "--session",
                &rev_id,
                "--sign-key",
                &key_id,
                "--json",
            ],
        ),
        "approve",
    );

    // Run `session stats` twice and verify zero writes + exact counts.
    let first_stats = xqua(&home, &wt, &["session", "stats", &work_id, "--json"]);
    ok(&first_stats, "stats 1");
    let d1 = json_out(&first_stats)["data"].clone();

    let second_stats = xqua(&home, &wt, &["session", "stats", &work_id, "--json"]);
    ok(&second_stats, "stats 2");
    let d2 = json_out(&second_stats)["data"].clone();
    assert_eq!(
        d1, d2,
        "read-only stats must be repeatable with zero writes"
    );

    assert_eq!(d1["session"]["id"], work_id);
    assert_eq!(d1["snapshots"]["count"], 2);
    assert_eq!(d1["snapshots"]["unique_overlay_blobs"], 2);
    assert_eq!(
        d1["snapshots"]["overlay_bytes"],
        ("shared-blob-payload\n".len() + "second-blob\n".len()) as u64
    );
    assert_eq!(d1["builds"]["total_runs"], 2);
    assert_eq!(d1["builds"]["succeeded"], 2);
    assert_eq!(d1["builds"]["failed"], 0);
    assert!(d1["builds"]["cache_hit_rate_ppm"].as_u64().unwrap() <= 1_000_000);
    assert_eq!(d1["tests"]["runs"], 1);
    assert!(d1["tests"]["passed"].as_u64().unwrap() >= 1);
    assert_eq!(d1["evidence"]["gates"], 1);
    assert_eq!(d1["evidence"]["approvals"], 1);
    assert_eq!(d1["evidence"]["signed_approvals"], 1);
    assert!(d1["events"]["total"].as_u64().unwrap() >= 4);

    // Human mode prints pure-ASCII summary.
    let human_stats = xqua(&home, &wt, &["session", "stats", &work_id]);
    ok(&human_stats, "stats human");
    let text = String::from_utf8_lossy(&human_stats.stdout);
    assert!(text.contains("snapshots: count=2"));
    assert!(text.contains("signed=1"));
}

#[test]
fn test_why_rerun_cli_human_json_affected_and_refusals() {
    let dir = xqua_test_support::scratch("cli-why-rerun");
    let home = fresh_home(&dir);
    let ws = dir.join("repo");

    write(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&ws.join("src/lib.rs"), "pub fn val() -> i32 { 10 }\n");
    write(
        &ws.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n",
    );
    write(&ws.join(".gitignore"), "/target\n");
    write(&ws.join("rust-toolchain.toml"), &host_toolchain_toml());
    git(&ws, &["init", "-q", "-b", "main"]);
    commit_all(&ws, "init");

    // 1. Cold check with --why-rerun --json emits pure JSON and cold_slot entry.
    settle();
    let cold_json = xqua(&home, &ws, &["check", "--why-rerun", "--json"]);
    ok(&cold_json, "cold --why-rerun --json");
    let cold_val = json_out(&cold_json);
    let cold_entries = cold_val["data"]["why_rerun"].as_array().unwrap();
    assert!(!cold_entries.is_empty());
    assert!(cold_entries.iter().any(|e| e["reason"] == "cold_slot"));

    // 2. Toggle --why-rerun off then on on warm slot: zero rebuilds, field omitted when off.
    settle();
    let warm_off = xqua(&home, &ws, &["check", "--json"]);
    ok(&warm_off, "warm off");
    let warm_off_val = json_out(&warm_off);
    assert_eq!(warm_off_val["data"]["executed"], 0);
    assert!(warm_off_val["data"].get("why_rerun").is_none());

    let warm_on = xqua(&home, &ws, &["check", "--why-rerun", "--json"]);
    ok(&warm_on, "warm on");
    let warm_on_val = json_out(&warm_on);
    assert_eq!(warm_on_val["data"]["executed"], 0);
    assert_eq!(warm_on_val["data"]["why_rerun"], json!([]));

    // 3. Edit source and run human `xqua check --why-rerun`: stderr has `why-rerun:`, stdout is empty.
    write(&ws.join("src/lib.rs"), "pub fn val() -> i32 { 20 }\n");
    commit_all(&ws, "edit");
    settle();
    let human_edit = xqua(&home, &ws, &["check", "--why-rerun"]);
    ok(&human_edit, "human --why-rerun");
    assert!(
        human_edit.stdout.is_empty(),
        "human --why-rerun must not touch stdout: {}",
        String::from_utf8_lossy(&human_edit.stdout)
    );
    let stderr = String::from_utf8_lossy(&human_edit.stderr);
    assert!(stderr.contains("exit=0"), "stderr: {stderr}");
    assert!(stderr.contains("why-rerun: "), "stderr: {stderr}");
    assert!(stderr.contains("input_changed"), "stderr: {stderr}");

    // 4. --affected --why-rerun on clean worktree (targets_empty): includes `"why_rerun": []`.
    let aff_clean = xqua(
        &home,
        &ws,
        &["check", "--affected", "--why-rerun", "--json"],
    );
    ok(&aff_clean, "affected clean --why-rerun --json");
    let aff_val = json_out(&aff_clean);
    assert_eq!(aff_val["data"]["affected"]["skipped_all"], true);
    assert_eq!(aff_val["data"]["why_rerun"], json!([]));

    let aff_human = xqua(&home, &ws, &["check", "--affected", "--why-rerun"]);
    ok(&aff_human, "affected clean --why-rerun human");
    assert!(aff_human.stdout.is_empty());

    // 5. --via cargo + --why-rerun refuses in both positions with conformance.argv_refused (exit 2).
    for argv in [
        &["check", "--via", "cargo", "--why-rerun", "--json"][..],
        &["check", "--why-rerun", "--via", "cargo", "--json"][..],
        &["check", "--via", "cargo", "--why-rerun=1", "--json"][..],
    ] {
        let out = xqua(&home, &ws, argv);
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for {argv:?}");
        assert_eq!(
            json_out(&out)["error"]["code"],
            "conformance.argv_refused",
            "argv: {argv:?}"
        );
    }

    // 6. Declared gate argv carrying --why-rerun refuses with gate.override_forbidden (exit 1).
    let gate_toml = r#"
[gates]
required = ["bad_native"]

[[gates.checks]]
name = "bad_native"
argv = ["xqua", "check", "--why-rerun"]

[[gates.checks]]
name = "bad_lint_eq"
argv = ["xqua", "lint", "--why-rerun=true"]

[[gates.checks]]
name = "bad_cargo"
argv = ["xqua", "check", "--via", "cargo", "--why-rerun"]
"#;
    let (_, wsdir) = init_single_repo_workspace(&home, &dir, &ws, "gate-why", gate_toml);
    let sess_out = json_out(&xqua(
        &home,
        &wsdir,
        &[
            "session",
            "new",
            "--workspace",
            "gate-why",
            "--slug",
            "g1",
            "--json",
        ],
    ));
    let sess_id = sess_out["data"]["id"].as_str().unwrap().to_string();
    let wt = xqua_os::simplify_windows_verbatim(PathBuf::from(
        sess_out["data"]["repos"][0]["worktree"].as_str().unwrap(),
    ));
    ok(&xqua(&home, &wt, &["session", "open", &sess_id]), "open");

    for (gate_name, argv) in [
        ("bad_native", &["xqua", "check", "--why-rerun"][..]),
        ("bad_lint_eq", &["xqua", "lint", "--why-rerun=true"][..]),
        (
            "bad_cargo",
            &["xqua", "check", "--via", "cargo", "--why-rerun"][..],
        ),
    ] {
        let mut args = vec!["run", "--in", &sess_id, "--gate", gate_name, "--json", "--"];
        args.extend_from_slice(argv);
        let out = xqua(&home, &wt, &args);
        assert_eq!(out.status.code(), Some(1), "gate {gate_name} exit");
        assert_eq!(
            json_out(&out)["error"]["code"],
            "gate.override_forbidden",
            "gate {gate_name}"
        );
    }
}
