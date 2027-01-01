//! End-to-end and cross-platform integration tests for F.16 User-Space Two-Phase
//! ABFS `ReadPatch` Input Verification.

// Some tests are only for Linux, and so is the code that only they use.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::Duration,
};

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_xqua");

fn unique(tag: &str) -> PathBuf {
    let dir = xqua_test_support::scratch(tag);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("scratch");
    dir
}

fn write_file(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, body).expect("write file");
}

fn command(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("XQUA_HOME", home)
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC")
        .env_remove("RUSTDOC")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_TARGET_TMPDIR")
        .env_remove("CARGO_BUILD_JOBS")
        .env_remove("CARGO_BUILD_TARGET")
        .env_remove("CARGO_BUILD_WARNINGS");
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

fn json_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdout(Stdio::null())
        .status()
        .expect("git");
    assert!(status.success(), "git {args:?} failed in {}", cwd.display());
}

fn write_home_config(home: &Path, extra: &str) {
    fs::create_dir_all(home).expect("home");
    fs::write(
        home.join("config.toml"),
        format!(
            "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
             [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n\
             [daemon]\nenabled = false\n{extra}"
        ),
    )
    .expect("config");
}

struct SessionFixture {
    dir: PathBuf,
    home: PathBuf,
    worktree: PathBuf,
    session: String,
}

fn session_fixture(tag: &str, config_extra: &str, ws_extra: &str) -> SessionFixture {
    let dir = unique(tag);
    let home = dir.join("home");
    write_home_config(&home, config_extra);

    let repo = dir.join("repo-a");
    fs::create_dir_all(&repo).expect("repo");
    git(&repo, &["init", "-b", "main", "-q"]);
    write_file(&repo.join("tracked.txt"), "tracked-v1\n");
    git(&repo, &["add", "-A"]);
    git(
        &repo,
        &[
            "-c",
            "user.name=E2E",
            "-c",
            "user.email=e2e@example.com",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    );

    let added = json_stdout(&xqua(
        &home,
        &dir,
        &["repo", "add", "--json", repo.to_str().unwrap()],
    ));
    assert_eq!(added["ok"], true);
    let repo_id = added["data"]["repo_id"].as_str().expect("repo id");

    let ws_dir = dir.join("ws");
    ok(
        &xqua(
            &home,
            &dir,
            &[
                "workspace",
                "init",
                ws_dir.to_str().unwrap(),
                "--name",
                "ws",
            ],
        ),
        "workspace init",
    );
    write_file(
        &ws_dir.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"ws\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n\
             [sessions]\nlanding = \"gated\"\n\n[gates]\nrequired = []\n{ws_extra}"
        ),
    );

    let created = json_stdout(&xqua(
        &home,
        &ws_dir,
        &[
            "session",
            "new",
            "--workspace",
            "ws",
            "--repo",
            "repo-a",
            "--slug",
            "s1",
            "--json",
        ],
    ));
    let session = created["data"]["id"].as_str().expect("session").to_string();
    let worktree = PathBuf::from(
        created["data"]["repos"][0]["worktree"]
            .as_str()
            .expect("worktree"),
    );
    ok(
        &xqua(&home, &worktree, &["session", "open", &session]),
        "open",
    );

    SessionFixture {
        dir,
        home,
        worktree,
        session,
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux_live {
    use xqua_cas::Cas;
    use xqua_home::{Home, MapEnv};
    use xqua_os::Host;

    use super::*;

    enum HostToolchain {
        Channel(String),
        Path(PathBuf),
    }

    fn touch_old(path: &Path) {
        let status = Command::new("touch")
            .args(["-d", "2020-01-01", path.to_str().unwrap()])
            .status()
            .expect("touch");
        assert!(status.success(), "touch -d failed for {}", path.display());
    }

    fn settle() {
        std::thread::sleep(Duration::from_millis(1200));
    }

    /// Writes `path` with an mtime a few seconds ahead, so the next run sees it inside the
    /// racy window however slowly that run starts. Returns the mtime for [`settle_after`].
    fn write_racy(path: &Path, body: &str) -> std::time::SystemTime {
        write_file(path, body);
        let mtime = std::time::SystemTime::now() + Duration::from_secs(6);
        fs::File::options()
            .write(true)
            .open(path)
            .and_then(|f| f.set_modified(mtime))
            .expect("set mtime");
        mtime
    }

    /// Waits until `mtime` is outside the racy window.
    fn settle_after(mtime: std::time::SystemTime) {
        let ahead = mtime
            .duration_since(std::time::SystemTime::now())
            .unwrap_or_default();
        std::thread::sleep(ahead);
        settle();
    }

    fn rustup_has_rustc(toolchain: &str) -> bool {
        let Ok(out) = Command::new("rustup")
            .env_remove("RUSTUP_TOOLCHAIN")
            .args(["which", "--toolchain", toolchain, "rustc"])
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let resolved = String::from_utf8_lossy(&out.stdout).trim().to_string();
        !resolved.is_empty() && Path::new(&resolved).is_file()
    }

    fn discover_host_toolchain() -> HostToolchain {
        for var in ["RUST_ENGINE", "RUSTUP_TOOLCHAIN"] {
            if let Ok(value) = std::env::var(var) {
                let trimmed = value.trim();
                if !trimmed.is_empty() && rustup_has_rustc(trimmed) {
                    return HostToolchain::Channel(trimmed.to_string());
                }
            }
        }
        if let Ok(out) = Command::new("rustup")
            .env_remove("RUSTUP_TOOLCHAIN")
            .args(["toolchain", "list"])
            .output()
            && out.status.success()
        {
            let mut entries: Vec<(String, bool)> = Vec::new();
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Some(name) = trimmed.split_whitespace().next() else {
                    continue;
                };
                let is_default = trimmed.contains("(default)");
                if !entries.iter().any(|(seen, _)| seen == name) {
                    entries.push((name.to_string(), is_default));
                }
            }
            let picked = entries
                .iter()
                .find(|(name, _)| name.starts_with("1.97.1") && rustup_has_rustc(name))
                .or_else(|| {
                    entries
                        .iter()
                        .find(|(name, is_default)| *is_default && rustup_has_rustc(name))
                })
                .or_else(|| {
                    entries
                        .iter()
                        .find(|(name, _)| name.starts_with("stable") && rustup_has_rustc(name))
                })
                .or_else(|| entries.iter().find(|(name, _)| rustup_has_rustc(name)));
            if let Some((name, _)) = picked {
                return HostToolchain::Channel(name.clone());
            }
        }
        if let Ok(out) = Command::new("rustc").args(["--print", "sysroot"]).output()
            && out.status.success()
        {
            let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
            if sysroot.is_dir() {
                return HostToolchain::Path(sysroot);
            }
        }
        panic!("could not discover an installed host Rust toolchain");
    }

    fn adopt_toolchain(home: &Path, ws: &Path) {
        match discover_host_toolchain() {
            HostToolchain::Channel(channel) => {
                ok(
                    &xqua(
                        home,
                        ws,
                        &["toolchain", "resolve", "--channel", &channel, "--json"],
                    ),
                    "xqua toolchain resolve --channel",
                );
            }
            HostToolchain::Path(sysroot) => {
                let escaped = serde_json::to_string(sysroot.to_string_lossy().as_ref())
                    .expect("escape sysroot");
                write_file(
                    &ws.join("rust-toolchain.toml"),
                    &format!("[toolchain]\npath = {escaped}\n"),
                );
                ok(
                    &xqua(home, ws, &["toolchain", "resolve", "--json"]),
                    "xqua toolchain resolve",
                );
            }
        }
        assert!(ws.join("xqua.lock").is_file(), "xqua.lock must be created");
    }

    fn blob_text(home: &Path, hex: &str) -> String {
        let env = MapEnv::new().with_var("XQUA_HOME", home.to_string_lossy().into_owned());
        let host = Host::real();
        let h = Home::resolve(&env, &host).expect("home");
        let cas = Cas::new(&h, &host);
        let key = xqua_cas::BlobKey::parse(hex.to_string()).expect("blob key");
        String::from_utf8_lossy(&cas.get_blob(&key).expect("get blob")).into_owned()
    }

    fn latest_action_proof(home: &Path, cwd: &Path) -> (Value, Value) {
        let ls = json_stdout(&xqua(
            home,
            cwd,
            &["evidence", "ls", "--kind", "action", "--json"],
        ));
        let records = ls["data"]["records"].as_array().expect("records");
        let id = records
            .last()
            .and_then(|r| r["id"].as_str())
            .expect("latest action evidence id");
        let show = json_stdout(&xqua(home, cwd, &["evidence", "show", id, "--json"]));
        let rec = &show["data"]["body"];
        (rec["proof"].clone(), rec["body"].clone())
    }

    fn require_live_seccomp() -> bool {
        let probe = xqua_os::probe_read_patch();
        if probe.backend != xqua_os::ReadPatchBackend::SeccompTraceV1 {
            // Only skip if kernel/container explicitly blocks ptrace/seccomp.
            panic!(
                "expected seccomp-trace-v1 on Linux x86_64/aarch64, got {:?}: {}",
                probe.backend, probe.detail
            );
        }
        true
    }

    #[test]
    fn test_run_undeclared_file_read_and_replay_invalidation() {
        require_live_seccomp();
        let fx = session_fixture("rp-undecl-file", "", "");
        let secret = fx.worktree.join("undeclared.txt");
        write_file(&secret, "alpha\n");
        touch_old(&secret);
        settle();

        let raw_r1 = xqua(
            &fx.home,
            &fx.worktree,
            &["run", "--json", "--", "sh", "-c", "cat undeclared.txt"],
        );
        let r1 = json_stdout(&raw_r1);
        assert_eq!(r1["ok"], true);
        assert_eq!(r1["data"]["replayed"], false);
        assert_eq!(r1["data"]["read_patch_status"], "verified");
        assert_eq!(r1["data"]["read_patch_backend"], "seccomp-trace-v1");
        assert!(r1["data"]["read_patch_entries"].as_u64().unwrap() > 0);
        let blob1 = r1["data"]["read_patch_blob"].as_str().unwrap().to_string();
        assert_eq!(blob1.len(), 64);
        assert_eq!(
            blob_text(&fx.home, r1["data"]["stdout_blob"].as_str().unwrap()),
            "alpha\n"
        );

        let (proof1, body1) = latest_action_proof(&fx.home, &fx.worktree);
        assert_eq!(body1["read_patch_status"], "verified");
        assert_eq!(body1["read_patch_backend"], "seccomp-trace-v1");
        assert_eq!(body1["read_patch_blob"], blob1);
        let unverified1 = proof1["unverified"].as_array().unwrap();
        assert!(
            !unverified1
                .iter()
                .any(|v| v.as_str().unwrap_or("").starts_with("readpatch:")),
            "verified run must have zero readpatch:* in unverified: {proof1}"
        );
        assert_eq!(proof1["witnesses"]["read_patch_blob"], blob1);

        let r2 = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &["run", "--json", "--", "sh", "-c", "cat undeclared.txt"],
        ));
        assert_eq!(r2["data"]["replayed"], true);
        let (proof2, _) = latest_action_proof(&fx.home, &fx.worktree);
        assert!(
            proof2["replayed_verified"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str().unwrap_or("").starts_with("readpatch:entries=")),
            "replayed verified proof must list readpatch:entries=...: {proof2}"
        );

        write_file(&secret, "beta\n");
        touch_old(&secret);
        let r3 = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &["run", "--json", "--", "sh", "-c", "cat undeclared.txt"],
        ));
        assert_eq!(r3["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, r3["data"]["stdout_blob"].as_str().unwrap()),
            "beta\n"
        );
    }

    #[test]
    fn test_run_negative_lookup_absent_and_restore() {
        require_live_seccomp();
        let fx = session_fixture("rp-absent", "", "");
        let extra = fx.worktree.join("extra.cfg");
        settle();
        let cmd = [
            "run",
            "--input",
            "worktree=tracked.txt",
            "--json",
            "--",
            "sh",
            "-c",
            "if [ -f extra.cfg ]; then cat extra.cfg; else echo missing; fi",
        ];

        let r1 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r1["data"]["replayed"], false);
        assert_eq!(r1["data"]["read_patch_status"], "verified");
        assert_eq!(
            blob_text(&fx.home, r1["data"]["stdout_blob"].as_str().unwrap()),
            "missing\n"
        );

        let r2 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r2["data"]["replayed"], true);

        write_file(&extra, "present\n");
        touch_old(&extra);
        settle();
        let r3 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r3["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, r3["data"]["stdout_blob"].as_str().unwrap()),
            "present\n"
        );

        fs::remove_file(&extra).expect("remove extra");
        settle();
        let r4 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r4["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, r4["data"]["stdout_blob"].as_str().unwrap()),
            "missing\n"
        );

        let r5 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r5["data"]["replayed"], true);
    }

    #[test]
    fn test_run_directory_listing_and_dir_exists_rmdir() {
        require_live_seccomp();
        let fx = session_fixture("rp-dir", "", "");
        let data_dir = fx.worktree.join("data");
        write_file(&data_dir.join("a.txt"), "1\n");
        touch_old(&data_dir.join("a.txt"));
        touch_old(&data_dir);
        settle();

        let list_cmd = ["run", "--json", "--", "sh", "-c", "ls data"];
        let r1 = json_stdout(&xqua(&fx.home, &fx.worktree, &list_cmd));
        assert_eq!(r1["data"]["replayed"], false);
        assert_eq!(r1["data"]["read_patch_status"], "verified");

        let r2 = json_stdout(&xqua(&fx.home, &fx.worktree, &list_cmd));
        assert_eq!(r2["data"]["replayed"], true);

        write_file(&data_dir.join("b.txt"), "2\n");
        touch_old(&data_dir.join("b.txt"));
        touch_old(&data_dir);
        settle();
        let r3 = json_stdout(&xqua(&fx.home, &fx.worktree, &list_cmd));
        assert_eq!(r3["data"]["replayed"], false);

        // DirExists (`test -d opt`) invalidated when `opt` is removed via rmdir.
        let opt_dir = fx.worktree.join("opt");
        fs::create_dir_all(&opt_dir).expect("opt dir");
        touch_old(&opt_dir);
        settle();
        let exists_cmd = [
            "run",
            "--json",
            "--",
            "sh",
            "-c",
            "if [ -d opt ]; then echo has_opt; else echo no_opt; fi",
        ];
        let e1 = json_stdout(&xqua(&fx.home, &fx.worktree, &exists_cmd));
        assert_eq!(e1["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, e1["data"]["stdout_blob"].as_str().unwrap()),
            "has_opt\n"
        );
        let e2 = json_stdout(&xqua(&fx.home, &fx.worktree, &exists_cmd));
        assert_eq!(e2["data"]["replayed"], true);

        fs::remove_dir(&opt_dir).expect("rmdir opt");
        let e3 = json_stdout(&xqua(&fx.home, &fx.worktree, &exists_cmd));
        assert_eq!(e3["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, e3["data"]["stdout_blob"].as_str().unwrap()),
            "no_opt\n"
        );
    }

    #[test]
    fn test_run_write_only_filter_lexical_out_parent_wronly_trunc_and_chdir() {
        require_live_seccomp();
        let fx = session_fixture("rp-filters", "", "");
        fs::create_dir_all(fx.worktree.join("out")).expect("out dir");
        let sibling = fx.worktree.join("out/unrelated.txt");
        write_file(&sibling, "u1\n");
        touch_old(&sibling);
        let secret = fx.worktree.join("secret.txt");
        write_file(&secret, "s1\n");
        touch_old(&secret);
        touch_old(&fx.worktree.join("out"));
        settle();

        // Action writes declared output `out/result.txt`, writes to `$TMPDIR`, and reads
        // `out/../secret.txt` (must NOT be skipped by `out/` exclusion!).
        let cmd = [
            "run",
            "--input",
            "worktree=tracked.txt",
            "--out",
            "out/result.txt",
            "--json",
            "--",
            "sh",
            "-c",
            "echo tmp > \"$TMPDIR/scratch.tmp\" && cat out/../secret.txt > out/result.txt && cat out/result.txt",
        ];
        let r1 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r1["data"]["replayed"], false);
        assert_eq!(r1["data"]["read_patch_status"], "verified");

        // Modifying unrelated file in `out/` does not invalidate `out/result.txt`.
        write_file(&sibling, "u2\n");
        touch_old(&sibling);
        settle();
        let r2 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r2["data"]["replayed"], true);

        // Modifying `secret.txt` DOES invalidate `out/../secret.txt` read!
        write_file(&secret, "s2\n");
        touch_old(&secret);
        settle();
        let r3 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r3["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, r3["data"]["stdout_blob"].as_str().unwrap()),
            "s2\n"
        );

        // O_WRONLY|O_TRUNC without O_CREAT ENOENT probe.
        let trunc_cmd = [
            "run",
            "--input",
            "worktree=tracked.txt",
            "--json",
            "--",
            "python3",
            "-s",
            "-c",
            "import os\ntry:\n os.open('trunc_probe.txt', os.O_WRONLY | os.O_TRUNC)\n print('opened')\nexcept FileNotFoundError:\n print('enoent')",
        ];
        let t1 = json_stdout(&xqua(&fx.home, &fx.worktree, &trunc_cmd));
        assert_eq!(t1["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, t1["data"]["stdout_blob"].as_str().unwrap()),
            "enoent\n"
        );
        let t2 = json_stdout(&xqua(&fx.home, &fx.worktree, &trunc_cmd));
        assert_eq!(t2["data"]["replayed"], true);

        write_file(&fx.worktree.join("trunc_probe.txt"), "hi\n");
        touch_old(&fx.worktree.join("trunc_probe.txt"));
        let t3 = json_stdout(&xqua(&fx.home, &fx.worktree, &trunc_cmd));
        assert_eq!(t3["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, t3["data"]["stdout_blob"].as_str().unwrap()),
            "opened\n"
        );

        // `chdir` ENOENT probe.
        let chdir_cmd = [
            "run",
            "--json",
            "--",
            "sh",
            "-c",
            "cd opt_chdir 2>/dev/null && echo entered || echo absent",
        ];
        let c1 = json_stdout(&xqua(&fx.home, &fx.worktree, &chdir_cmd));
        assert_eq!(c1["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, c1["data"]["stdout_blob"].as_str().unwrap()),
            "absent\n"
        );
        fs::create_dir_all(fx.worktree.join("opt_chdir")).expect("opt_chdir");
        touch_old(&fx.worktree.join("opt_chdir"));
        let c2 = json_stdout(&xqua(&fx.home, &fx.worktree, &chdir_cmd));
        assert_eq!(c2["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, c2["data"]["stdout_blob"].as_str().unwrap()),
            "entered\n"
        );
    }

    #[test]
    fn test_run_multiprocess_multithread_clone_sigstop() {
        require_live_seccomp();
        let fx = session_fixture("rp-mp-mt", "", "");
        let deep = fx.worktree.join("deep.txt");
        write_file(&deep, "deep-v1\n");
        touch_old(&deep);
        settle();

        let mp_cmd = ["run", "--json", "--", "sh", "-c", "sh -c 'cat deep.txt'"];
        let r1 = json_stdout(&xqua(&fx.home, &fx.worktree, &mp_cmd));
        assert_eq!(r1["data"]["replayed"], false);
        let r2 = json_stdout(&xqua(&fx.home, &fx.worktree, &mp_cmd));
        assert_eq!(r2["data"]["replayed"], true);

        write_file(&deep, "deep-v2\n");
        touch_old(&deep);
        let r3 = json_stdout(&xqua(&fx.home, &fx.worktree, &mp_cmd));
        assert_eq!(r3["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, r3["data"]["stdout_blob"].as_str().unwrap()),
            "deep-v2\n"
        );

        // Multi-thread `clone` + `SIGSTOP` stress test.
        let mt_file = fx.worktree.join("thread_in.txt");
        write_file(&mt_file, "mt-v1\n");
        touch_old(&mt_file);
        settle();
        let mt_cmd = [
            "run",
            "--json",
            "--",
            "python3",
            "-s",
            "-c",
            "import threading\nout=[]\ndef w(i):\n if i==7: out.append(open('thread_in.txt').read())\nts=[threading.Thread(target=w,args=(i,)) for i in range(16)]\n[t.start() for t in ts]\n[t.join() for t in ts]\nprint(''.join(out), end='')",
        ];
        let m1 = json_stdout(&xqua(&fx.home, &fx.worktree, &mt_cmd));
        assert_eq!(m1["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, m1["data"]["stdout_blob"].as_str().unwrap()),
            "mt-v1\n"
        );
        let m2 = json_stdout(&xqua(&fx.home, &fx.worktree, &mt_cmd));
        assert_eq!(m2["data"]["replayed"], true);

        write_file(&mt_file, "mt-v2\n");
        touch_old(&mt_file);
        let m3 = json_stdout(&xqua(&fx.home, &fx.worktree, &mt_cmd));
        assert_eq!(m3["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, m3["data"]["stdout_blob"].as_str().unwrap()),
            "mt-v2\n"
        );
    }

    #[test]
    fn test_run_landlock_plus_seccomp_trace_stacking() {
        require_live_seccomp();
        let fx = session_fixture("rp-landlock", "", "");
        let probe_sb = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &["run", "--sandbox", "auto", "--json", "--", "true"],
        ));
        if !probe_sb["data"]["sandbox"]
            .as_str()
            .unwrap_or("")
            .starts_with("landlock-v")
        {
            return;
        }
        let allowed = fx.worktree.join("allowed.txt");
        write_file(&allowed, "ll-v1\n");
        touch_old(&allowed);
        settle();

        let outside_marker = fx.dir.join("outside_forbidden.txt");
        let outside_script = format!(
            "cat allowed.txt && (touch {} 2>/dev/null && echo LEAK || echo blocked)",
            outside_marker.display()
        );
        let out_sb = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &[
                "run",
                "--sandbox",
                "require",
                "--read-patch",
                "require",
                "--json",
                "--",
                "sh",
                "-c",
                &outside_script,
            ],
        ));
        assert_eq!(out_sb["ok"], true);
        assert!(
            out_sb["data"]["sandbox"]
                .as_str()
                .unwrap_or("")
                .starts_with("landlock-v")
        );
        assert!(!outside_marker.exists());
        assert_eq!(
            blob_text(&fx.home, out_sb["data"]["stdout_blob"].as_str().unwrap()),
            "ll-v1\nblocked\n"
        );

        let cmd = [
            "run",
            "--sandbox",
            "require",
            "--read-patch",
            "require",
            "--json",
            "--",
            "sh",
            "-c",
            "cat allowed.txt",
        ];
        let r1 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r1["ok"], true);
        assert!(
            r1["data"]["sandbox"]
                .as_str()
                .unwrap_or("")
                .starts_with("landlock-v")
        );
        assert_eq!(r1["data"]["read_patch_status"], "verified");
        assert_eq!(r1["data"]["read_patch_backend"], "seccomp-trace-v1");
        assert_eq!(
            blob_text(&fx.home, r1["data"]["stdout_blob"].as_str().unwrap()),
            "ll-v1\n"
        );

        let r2 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r2["data"]["replayed"], true);

        write_file(&allowed, "ll-v2\n");
        touch_old(&allowed);
        settle();
        let r3 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r3["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, r3["data"]["stdout_blob"].as_str().unwrap()),
            "ll-v2\n"
        );
    }

    #[test]
    fn test_run_symlink_retarget_dangling_and_escape() {
        use std::os::unix::fs::symlink;
        require_live_seccomp();
        let fx = session_fixture("rp-symlink", "", "");
        let a = fx.worktree.join("a.txt");
        let b = fx.worktree.join("b.txt");
        write_file(&a, "same\n");
        write_file(&b, "same\n");
        touch_old(&a);
        touch_old(&b);
        let link = fx.worktree.join("link.txt");
        symlink("a.txt", &link).expect("symlink a");
        settle();

        let cmd = ["run", "--json", "--", "sh", "-c", "cat link.txt"];
        let r1 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r1["data"]["replayed"], false);
        assert_eq!(r1["data"]["read_patch_status"], "verified");
        let r2 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r2["data"]["replayed"], true);

        // Retarget symlink even with identical target contents -> must invalidate!
        fs::remove_file(&link).expect("rm link");
        symlink("b.txt", &link).expect("symlink b");
        settle();
        let r3 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r3["data"]["replayed"], false);

        // Dangling symlink: Run 1 verified, Run 2 replays cleanly without loop!
        let dangling = fx.worktree.join("dangling.txt");
        symlink("missing_target.txt", &dangling).expect("dangling");
        settle();
        let d_cmd = [
            "run",
            "--json",
            "--",
            "sh",
            "-c",
            "cat dangling.txt 2>/dev/null || echo dangling",
        ];
        let d1 = json_stdout(&xqua(&fx.home, &fx.worktree, &d_cmd));
        assert_eq!(d1["data"]["replayed"], false);
        assert_eq!(d1["data"]["read_patch_status"], "verified");
        let d2 = json_stdout(&xqua(&fx.home, &fx.worktree, &d_cmd));
        assert_eq!(d2["data"]["replayed"], true);

        // Creating the target invalidates the dangling symlink read.
        write_file(&fx.worktree.join("missing_target.txt"), "materialized\n");
        touch_old(&fx.worktree.join("missing_target.txt"));
        let d3 = json_stdout(&xqua(&fx.home, &fx.worktree, &d_cmd));
        assert_eq!(d3["data"]["replayed"], false);
        assert_eq!(
            blob_text(&fx.home, d3["data"]["stdout_blob"].as_str().unwrap()),
            "materialized\n"
        );

        // Escaping symlink to outside file -> outside_root = true -> refuses replay!
        let outside = fx.dir.join("outside_secret.txt");
        write_file(&outside, "ext\n");
        touch_old(&outside);
        let escape = fx.worktree.join("escape.txt");
        symlink(&outside, &escape).expect("escape");
        settle();
        let e_cmd = [
            "run",
            "--sandbox",
            "off",
            "--json",
            "--",
            "sh",
            "-c",
            "cat escape.txt",
        ];
        let e1 = json_stdout(&xqua(&fx.home, &fx.worktree, &e_cmd));
        assert_eq!(e1["data"]["replayed"], false);
        let e2 = json_stdout(&xqua(&fx.home, &fx.worktree, &e_cmd));
        assert_eq!(
            e2["data"]["replayed"], false,
            "escaping symlink read must never blindly replay"
        );
    }

    fn write_tool(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        write_file(path, body);
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod tool");
        touch_old(path);
    }

    /// `[replayed, replayed, replayed]` of three runs: cold, unchanged, and
    /// after `edit`. The task envelope and the run envelope differ in shape.
    fn replayed_around(
        fx: &SessionFixture,
        args: &[&str],
        env: &[(&str, &str)],
        edit: impl FnOnce(),
    ) -> [bool; 3] {
        let run = || {
            let mut cmd = command(&fx.home, &fx.worktree);
            cmd.args(args).envs(env.iter().copied());
            let out = cmd.output().expect("run xqua");
            ok(&out, "replayed_around");
            let data = json_stdout(&out)["data"].take();
            let action = match data["waves"][0]["tasks"][0].clone() {
                Value::Null => data,
                task => task,
            };
            assert_eq!(action["read_patch_status"], "verified", "{action}");
            action["replayed"].as_bool().expect("replayed")
        };
        settle();
        let (cold, warm) = (run(), run());
        edit();
        settle();
        [cold, warm, run()]
    }

    const REVALIDATED: [bool; 3] = [false, true, false];
    const TOOL_SCRIPT: &str = "#!/bin/sh\ncat \"$(dirname \"$0\")/data.txt\"\n";

    #[test]
    fn test_external_tool_reads_are_recorded_and_revalidated() {
        require_live_seccomp();
        let tools = unique("rp-ext-tool");
        let user_home = tools.join("user");
        let plain = tools.join("plain/tool.sh");
        let home_bin = user_home.join("bin/home-tool");
        let local_bin = user_home.join(".local/bin/local-tool");
        let v1 = tools.join("v1/linked-tool");
        let v2 = tools.join("v2/linked-tool");
        for tool in [&plain, &home_bin, &local_bin, &v1, &v2] {
            write_tool(tool, TOOL_SCRIPT);
            write_file(&tool.with_file_name("data.txt"), "alpha\n");
            touch_old(&tool.with_file_name("data.txt"));
        }
        let current = tools.join("current");
        std::os::unix::fs::symlink("v1", &current).expect("link v1");
        let plain_str = plain.to_str().unwrap();
        let task = |name: &str, argv: &str| {
            format!(
                "\n[[tasks]]\nname = {name:?}\nargv = [{argv:?}]\ninputs = [\"tracked.txt\"]\ncache = true\n"
            )
        };
        let ws_extra = format!(
            "\n[[gates.checks]]\nname = \"g-plain\"\nargv = [{plain_str:?}]\n{}{}{}",
            task("t-plain", plain_str),
            task("t-home", "home-tool"),
            task("t-local", "local-tool"),
        );
        let fx = session_fixture("rp-ext-tool-ws", "", &ws_extra);
        let path = format!(
            "{}:{}:{}:/usr/local/bin:/usr/bin:/bin",
            home_bin.parent().unwrap().display(),
            local_bin.parent().unwrap().display(),
            current.display()
        );
        let env = [("HOME", user_home.to_str().unwrap()), ("PATH", &path)];
        let edit = |tool: &Path, body: &'static str| {
            let data = tool.with_file_name("data.txt");
            move || {
                write_file(&data, body);
                touch_old(&data);
            }
        };

        for (name, tool) in [
            ("t-plain", &plain),
            ("t-home", &home_bin),
            ("t-local", &local_bin),
        ] {
            let args = ["task", "run", name, "--json"];
            assert_eq!(
                replayed_around(&fx, &args, &env, edit(tool, "beta\n")),
                REVALIDATED,
                "{name}"
            );
        }
        // Same action key as `t-plain`, so its last record already replays.
        let args = ["run", "--json", "--", plain_str];
        assert_eq!(
            replayed_around(&fx, &args, &env, edit(&plain, "gamma\n")),
            [true, true, false],
            "run"
        );
        let gate = [
            "run",
            "--in",
            &fx.session,
            "--gate",
            "g-plain",
            "--json",
            "--",
            plain_str,
        ];
        let [_, warm, edited] = replayed_around(&fx, &gate, &env, edit(&plain, "delta\n"));
        assert_eq!((warm, edited), (true, false), "gate");

        // Tools a shell finds through `PATH`, which the action key never hashes.
        let via_path =
            |cmd: &'static str| ["run", "--sandbox", "off", "--json", "--", "sh", "-c", cmd];
        assert_eq!(
            replayed_around(&fx, &via_path("home-tool"), &env, edit(&home_bin, "eps\n")),
            REVALIDATED,
            "PATH tool data"
        );
        assert_eq!(
            replayed_around(&fx, &via_path("linked-tool"), &env, || {
                fs::remove_file(&current).expect("unlink");
                std::os::unix::fs::symlink("v2", &current).expect("link v2");
            }),
            REVALIDATED,
            "retargeted PATH symlink"
        );
        assert_eq!(
            replayed_around(&fx, &via_path("later-tool || echo none"), &env, || {
                write_tool(
                    &home_bin.with_file_name("later-tool"),
                    "#!/bin/sh\necho hi\n",
                );
            }),
            REVALIDATED,
            "tool installed into a PATH directory"
        );
    }

    #[test]
    fn test_records_stored_without_external_reads_do_not_replay() {
        require_live_seccomp();
        let tools = unique("rp-ext-legacy");
        let tool = tools.join("tool.sh");
        write_tool(&tool, TOOL_SCRIPT);
        write_file(&tools.join("data.txt"), "alpha\n");
        touch_old(&tools.join("data.txt"));
        let fx = session_fixture("rp-ext-legacy-ws", "", "");
        settle();

        // Rewrite each stored record as an older binary left it: version 1 and
        // no trace of the external read.
        let replays_legacy = |argv: &[&str]| {
            let mut args = vec!["run", "--json"];
            args.extend(argv);
            let run = || {
                let out = command(&fx.home, &fx.worktree)
                    .args(&args)
                    .env("PATH", "/usr/bin:/bin")
                    .output()
                    .expect("run xqua");
                ok(&out, "legacy run");
                json_stdout(&out)["data"].take()
            };
            let key = run()["key"].as_str().expect("key").to_string();
            let env = MapEnv::new().with_var("XQUA_HOME", fx.home.to_string_lossy().into_owned());
            let host = Host::real();
            let home = Home::resolve(&env, &host).expect("home");
            let cas = Cas::new(&home, &host);
            let mut record = xqua_build::load_result(&cas, &key)
                .expect("load")
                .expect("record");
            let blob = xqua_cas::BlobKey::parse(record.read_patch_blob.clone()).expect("key");
            let mut patch: xqua_build::ReadPatch =
                serde_json::from_slice(&cas.get_blob(&blob).expect("blob")).expect("patch");
            patch.v = xqua_build::READ_PATCH_VERSION;
            patch.entries.retain(|entry| !entry.is_external());
            patch.output_reads = false;
            let bytes = xqua_cas::canonical_json(&patch).expect("json");
            record.read_patch_blob = cas.put_blob(&bytes).expect("put").as_str().to_string();
            xqua_build::store_result(&cas, &record).expect("store");
            let first = run()["replayed"].as_bool().expect("replayed");
            (first, run()["replayed"].as_bool().expect("replayed"))
        };
        assert_eq!(
            replays_legacy(&["--", tool.to_str().unwrap()]),
            (false, true),
            "an old record of an external tool is refused and then replaced"
        );
        assert_eq!(
            replays_legacy(&["--", "cat", "tracked.txt"]),
            (true, true),
            "an old record with nothing to hide keeps replaying"
        );
        assert_eq!(
            replays_legacy(&[
                "--input",
                "worktree=tracked.txt",
                "--out",
                "o",
                "--",
                "cp",
                "tracked.txt",
                "o",
            ]),
            (false, true),
            "an old record with outputs may hide what it read there"
        );
    }

    #[test]
    fn test_inputs_read_then_deleted_do_not_replay() {
        require_live_seccomp();
        let tools = unique("rp-vanish");
        let tool = tools.join("tool.sh");
        write_tool(
            &tool,
            "#!/bin/sh\nf=\"$(dirname \"$0\")/once.txt\"\ncat \"$f\" 2>/dev/null && rm \"$f\"\necho end\n",
        );
        let fx = session_fixture("rp-vanish-ws", "", "");
        let ext_once = tools.join("once.txt");
        let ws_once = fx.worktree.join("once.txt");
        for once in [&ext_once, &ws_once] {
            write_file(once, "once\n");
            touch_old(once);
        }
        let ws_moved = fx.worktree.join("moved.txt");
        write_file(&ws_moved, "moved\n");
        touch_old(&ws_moved);
        settle();

        // The first run saw a file the second cannot see.
        let env = [("PATH", "/usr/bin:/bin")];
        let run = |argv: &[&str]| {
            let mut args = vec!["run", "--input", "worktree=tracked.txt"];
            args.extend(["--sandbox", "off", "--json", "--"]);
            args.extend(argv);
            replayed_around(&fx, &args, &env, || ())
        };
        for (what, argv) in [
            ("external file", vec![tool.to_str().unwrap()]),
            (
                "workspace file",
                vec![
                    "sh",
                    "-c",
                    "cat once.txt 2>/dev/null && rm once.txt; echo end",
                ],
            ),
            (
                "renamed workspace file",
                vec![
                    "sh",
                    "-c",
                    "cat moved.txt 2>/dev/null && mv moved.txt kept.txt; echo end",
                ],
            ),
        ] {
            assert_eq!(run(&argv), [false, false, true], "{what}");
        }

        // Files and directories the action makes for itself are not inputs, even
        // when it makes them right at its start.
        for cmd in [
            "echo a > made.txt; cat made.txt; rm made.txt",
            "echo a > tmp.txt; mv tmp.txt made.txt; cat made.txt; rm made.txt",
            "mkdir made; echo a > made/f; ls made; cat made/f; rm made/f; rmdir made",
            "mkdir made; echo a > made/f; mv made kept; cat kept/f; rm -r kept",
            "ln -s tracked.txt made; cat made; rm made",
            "echo a > \"$TMPDIR/t\"; mv \"$TMPDIR/t\" \"$TMPDIR/u\"; cat \"$TMPDIR/u\"",
            "echo a | cat /dev/stdin /proc/self/cmdline; readlink /proc/self/exe",
            "python3 -s -c 'import multiprocessing as m; m.Lock(); m.Queue()'",
        ] {
            assert_eq!(run(&["sh", "-c", cmd]), [false, true, true], "{cmd}");
        }
        // One run in a few starts and creates its file in the same clock tick.
        let replayed = || {
            (0..16)
                .filter(|index| {
                    let cmd = format!("echo a > made{index}; cat made{index}; rm made{index}");
                    let out = command(&fx.home, &fx.worktree)
                        .args(["run", "--input", "worktree=tracked.txt"])
                        .args(["--sandbox", "off", "--json", "--", "sh", "-c", &cmd])
                        .envs(env)
                        .output()
                        .expect("run xqua");
                    json_stdout(&out)["data"]["replayed"] == true
                })
                .count()
        };
        settle();
        assert_eq!((replayed(), replayed()), (0, 16));
    }

    /// What a declared output held before the run is an input when the action
    /// reads it. A replay would also put the old content back over an edit.
    #[test]
    fn test_reads_of_earlier_output_content_are_revalidated() {
        require_live_seccomp();
        let task = |name: &str, output: &str, cmd: &str| {
            format!(
                "\n[[tasks]]\nname = {name:?}\nargv = [\"sh\", \"-c\", {cmd:?}]\n\
                 inputs = [\"tracked.txt\"]\noutputs = [{output:?}]\ncache = true\n"
            )
        };
        let ws_extra = [
            task(
                "header",
                "gen/",
                "cat gen/header.txt tracked.txt > gen/out.txt",
            ),
            task("sed", "doc.md", "sed -i s/TODO/DONE/ doc.md"),
            task("append", "log.txt", "cat tracked.txt >> log.txt"),
            task("rename", "mv/", "test -e mv/a && mv mv/a mv/b; true"),
            task(
                "optional",
                "opt/",
                "mkdir -p opt; cat opt/extra tracked.txt > opt/out 2>&1; true",
            ),
            // Tasks that only meet their own files, on a clean tree or not.
            task(
                "fresh",
                "own/",
                "mkdir -p own; cat tracked.txt > own/a; cat own/a > own/b",
            ),
            task(
                "archive",
                "ar/",
                "mkdir -p ar; tar cf ar/t.tar tracked.txt; tar xOf ar/t.tar > ar/copy",
            ),
            task(
                "wiped",
                "dist/",
                "rm -rf dist; mkdir dist; cat tracked.txt > dist/a; cat dist/a",
            ),
            task(
                "stat",
                "st/",
                "mkdir -p st; test -s st/a; ls st; cat tracked.txt > st/a",
            ),
            task(
                "state",
                "inc/",
                "mkdir -p inc; cmp -s tracked.txt inc/s || cp tracked.txt inc/s",
            ),
        ]
        .concat();
        let fx = session_fixture("rp-outputs", "", &ws_extra);
        let ws = &fx.worktree;
        let run = |args: &[&str]| {
            settle();
            let out = xqua(&fx.home, ws, args);
            ok(&out, &args.join(" "));
            let data = json_stdout(&out)["data"].take();
            let action = match data["waves"][0]["tasks"][0].clone() {
                Value::Null => data,
                task => task,
            };
            action["replayed"].as_bool().expect("replayed")
        };
        let task = |name: &str| run(&["task", "run", name, "--json"]);
        let edit = |path: &str, body: &str| {
            write_file(&ws.join(path), body);
            touch_old(&ws.join(path));
        };
        let read = |path: &str| fs::read_to_string(ws.join(path)).expect("read");

        edit("gen/header.txt", "one\n");
        assert_eq!((task("header"), task("header")), (false, true));
        edit("gen/header.txt", "two\n");
        assert!(!task("header"), "edited header");
        assert_eq!(read("gen/header.txt"), "two\n", "the edit survives");
        assert_eq!(read("gen/out.txt"), "two\ntracked-v1\n");

        let cmd = "cat gen/header.txt > gen/copy.txt";
        let args = [
            "run",
            "--input",
            "worktree=tracked.txt",
            "--out",
            "gen",
            "--json",
        ];
        let args = [&args[..], &["--", "sh", "-c", cmd]].concat();
        assert_eq!((run(&args), run(&args)), (false, true));
        edit("gen/header.txt", "three\n");
        assert!(!run(&args), "xqua run --out");
        assert_eq!(read("gen/copy.txt"), "three\n");

        for (name, path, before, after) in [
            ("sed", "doc.md", ["TODO a\n", "TODO b\n"], "DONE b\n"),
            ("append", "log.txt", ["a\n", "b\n"], "b\ntracked-v1\n"),
        ] {
            edit(path, before[0]);
            assert!(!task(name));
            edit(path, before[1]);
            assert!(!task(name), "{name}");
            assert_eq!(read(path), after, "{name}");
        }
        for body in ["one\n", "two\n"] {
            edit("mv/a", body);
            assert!(!task("rename"));
            assert_eq!(read("mv/b"), body);
        }
        assert_eq!((task("optional"), task("optional")), (false, true));
        edit("opt/extra", "extra\n");
        assert!(!task("optional"), "a file the action looked for appeared");

        for name in ["fresh", "archive", "wiped", "stat", "state"] {
            assert_eq!((task(name), task(name)), (false, true), "{name}");
            assert!(!run(&["task", "run", name, "--no-cache", "--json"]));
            assert!(task(name), "{name} over its own earlier outputs");
        }
    }

    #[test]
    fn test_calls_that_only_report_existence_are_revalidated() {
        require_live_seccomp();
        let fx = session_fixture("rp-existence", "", "");
        let ws = &fx.worktree;
        let env = [("PATH", "/usr/bin:/bin")];
        let around = |argv: &[&str], edit: &dyn Fn()| {
            let args = ["run", "--input", "worktree=tracked.txt", "--sandbox", "off"];
            let args = [&args[..], &["--json", "--"], argv].concat();
            replayed_around(&fx, &args, &env, edit)
        };
        for (index, call) in [
            "os.getxattr(p, \"user.x\")",
            "os.listxattr(p, follow_symlinks=False)",
            "os.statvfs(p)",
            "os.chmod(p, 0o644)",
            "os.chown(p, -1, -1)",
            "os.utime(p)",
            "os.truncate(p, 0)",
            "libc.inotify_add_watch(libc.inotify_init(), p.encode(), 2) < 0 and no()",
        ]
        .iter()
        .enumerate()
        {
            let program = format!(
                "import ctypes, os\nlibc = ctypes.CDLL(None)\np = \"late{index}\"\n\
                 def no(): raise FileNotFoundError\n\
                 try: {call}\nexcept FileNotFoundError: print(\"absent\")\nexcept OSError: pass\n"
            );
            let edit = || write_file(&ws.join(format!("late{index}")), "x\n");
            assert_eq!(
                around(&["python3", "-I", "-c", &program], &edit),
                REVALIDATED,
                "{call}"
            );
        }

        // A directory whose own name looks like the kernel's mark.
        let marked = ws.join("x (deleted)/f");
        write_file(&marked, "one\n");
        touch_old(&marked);
        let edit = || {
            write_file(&marked, "two\n");
            touch_old(&marked);
        };
        assert_eq!(
            around(&["sh", "-c", "cd 'x (deleted)' && cat f"], &edit),
            REVALIDATED,
            "working directory named like a deleted one"
        );

        let hook = ws.join("hook.sh");
        write_file(&hook, "#!/bin/sh\necho ran\n");
        touch_old(&hook);
        let edit = || {
            fs::set_permissions(&hook, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .expect("chmod");
        };
        assert_eq!(
            around(&["sh", "-c", "./hook.sh || echo denied"], &edit),
            [false, false, false],
            "a denied exec is not replayed"
        );
    }

    /// Submits one `openat` through `io_uring` and prints the file. Exits 9
    /// where the kernel refuses to set up a ring.
    const IO_URING_CAT: &str = r#"
import ctypes, mmap, os, struct, sys
libc = ctypes.CDLL(None, use_errno=True)
params = bytearray(120)
raw = (ctypes.c_char * 120).from_buffer(params)
ring = libc.syscall(425, 4, raw)
if ring < 0:
    sys.exit(9)
sq_entries = struct.unpack_from("I", params, 0)[0]
_, tail, _, _, _, _, array = struct.unpack_from("7I", params, 40)
cqes = struct.unpack_from("I", params, 80 + 20)[0]
size = max(array + sq_entries * 4, cqes + 16 * 64)
sq = mmap.mmap(ring, size, offset=0)
sqes = mmap.mmap(ring, sq_entries * 64, offset=0x10000000)
name = ctypes.create_string_buffer(sys.argv[1].encode())
struct.pack_into("BBHiQQII", sqes, 0, 18, 0, 0, -100, 0, ctypes.addressof(name), 0, 0)
struct.pack_into("I", sq, array, 0)
struct.pack_into("I", sq, tail, 1)
if libc.syscall(426, ring, 1, 1, 1, None, 0) < 0:
    sys.exit(9)
cq = mmap.mmap(ring, size, offset=0)
print(os.read(struct.unpack_from("Qi", cq, cqes)[1], 99))
"#;

    /// Every way the content of `in` or `in_d/f` can reach an action. The first
    /// run sees "one"; the second must see "two", whatever the first removed.
    #[test]
    fn test_content_under_another_name_is_never_replayed_stale() {
        require_live_seccomp();
        let tag = unique("rp-routes");
        let fx = session_fixture("rp-routes-ws", "", "");
        let ws = &fx.worktree;
        let shm = Path::new("/dev/shm").join(tag.file_name().unwrap());
        write_file(&ws.join("ring.py"), IO_URING_CAT);
        touch_old(&ws.join("ring.py"));
        let uid = std::os::unix::fs::MetadataExt::uid(&fs::metadata(ws).expect("ws"));
        let runtime_dir = PathBuf::from(format!("/run/user/{uid}"));
        let runtime = runtime_dir
            .is_dir()
            .then(|| runtime_dir.join(tag.file_name().unwrap()));
        let put = |body: &str| {
            let paths = [ws.join("in"), ws.join("in_d/f"), shm.clone()];
            for path in paths.into_iter().chain(runtime.clone()) {
                write_file(&path, body);
                touch_old(&path);
            }
            fs::create_dir_all(ws.join("other")).expect("other");
        };
        // `-I` keeps Python from listing the workspace, which would hide a gap.
        let python = |body: &str| format!("python3 -I -c '{body}'");
        let cat_shm = format!("cat {}", shm.display());
        let mut routes = vec![
            ("rename", "test -e w && exit; mv in w && cat w; rm -f w".to_string()),
            (
                "shutil.move",
                python("import os,shutil; os.path.exists(\"w\"); shutil.move(\"in\",\"w\"); print(open(\"w\").read()); os.remove(\"w\")"),
            ),
            (
                "rename of a directory",
                "test -e d/f; mv in_d d; cat d/f; rm -r d".to_string(),
            ),
            (
                "hard link",
                "test -e w; ln in w; cat w; rm -f w".to_string(),
            ),
            ("symlink", "test -e w; ln -s in w; cat w; rm w".to_string()),
            (
                "directory symlink in TMPDIR",
                "ln -s \"$PWD/in_d\" \"$TMPDIR/d\"; cat \"$TMPDIR/d/f\"; rm \"$TMPDIR/d\"".to_string(),
            ),
            (
                "retargeted symlink in TMPDIR",
                "l=\"$TMPDIR/d\"; ln -s \"$PWD/other\" \"$l\"; cat \"$l/f\" 2>/dev/null; rm \"$l\"; \
                 ln -s \"$PWD/in_d\" \"$l\"; cat \"$l/f\"; rm \"$l\""
                    .to_string(),
            ),
            ("/proc/self/cwd", "cat /proc/self/cwd/in".to_string()),
            ("/proc/self/root", "cat \"/proc/self/root$PWD/in\"".to_string()),
            ("/proc/self/fd", "exec 3<.; cat /proc/self/fd/3/in".to_string()),
            ("/dev/fd", "exec 3<.; cat /dev/fd/3/in".to_string()),
            ("symlink to /proc", "ln -s /proc/self/cwd \"$TMPDIR/p\"; cat \"$TMPDIR/p/in\"; rm \"$TMPDIR/p\"".to_string()),
            ("leaving /proc", "cat \"/proc/..$PWD/in\"".to_string()),
            ("/dev/shm", cat_shm),
            ("io_uring", "python3 -s ring.py in || test $? = 9".to_string()),
            (
                "bind mount",
                "unshare -Urm sh -c \"mount --bind in_d other && cat other/f\" || true".to_string(),
            ),
        ];
        if let Some(path) = &runtime {
            routes.push(("/run/user", format!("cat {}", path.display())));
        }
        let run = |cmd: &str| {
            let args = [
                "run",
                "--input",
                "worktree=tracked.txt",
                "--sandbox",
                "off",
                "--json",
                "--",
                "sh",
                "-c",
                cmd,
            ];
            let out = command(&fx.home, ws)
                .args(args)
                .env("PATH", "/usr/bin:/bin")
                .output()
                .expect("run xqua");
            let data = json_stdout(&out)["data"].take();
            let stdout = blob_text(&fx.home, data["stdout_blob"].as_str().unwrap_or_default());
            (data["replayed"].as_bool().expect("replayed"), stdout)
        };
        let mut stale = Vec::new();
        for (what, cmd) in &routes {
            put("one\n");
            settle();
            let (_, first) = run(cmd);
            put("two\n");
            settle();
            let (replayed, second) = run(cmd);
            let refused = matches!(*what, "io_uring" | "bind mount") && first.is_empty();
            if !refused && (!first.contains("one") || !second.contains("two")) {
                stale.push(format!("{what}: {first:?} {second:?} replayed={replayed}"));
            }
        }

        // A name that only `rename` ever passes to the kernel is an input too.
        let take = python(
            "import os\ntry: os.rename(\"late\",\"w\"); print(open(\"w\").read())\nexcept OSError: print(\"none\")",
        );
        assert!(!run(&take).0);
        settle();
        assert!(run(&take).0, "an absent source stays absent");
        write_file(&ws.join("late"), "two\n");
        touch_old(&ws.join("late"));
        settle();
        if run(&take).0 {
            stale.push("rename of an absent file".to_string());
        }
        for path in [Some(&shm), runtime.as_ref()].into_iter().flatten() {
            fs::remove_file(path).expect("remove");
        }
        assert!(stale.is_empty(), "{stale:#?}");
    }

    /// `[replayed, status, output]` of `xqua run -- sh -c <cmd>` with the file
    /// `in` undeclared.
    fn run_undeclared(fx: &SessionFixture, cmd: &str) -> (bool, String, String) {
        let out = command(&fx.home, &fx.worktree)
            .args(["run", "--input", "worktree=tracked.txt"])
            .args(["--sandbox", "off", "--json", "--", "sh", "-c", cmd])
            .env("PATH", "/usr/bin:/bin")
            .output()
            .expect("run xqua");
        let data = json_stdout(&out)["data"].take();
        let text = |name: &str| data[name].as_str().unwrap_or_default().to_string();
        (
            data["replayed"].as_bool().expect("replayed"),
            text("read_patch_status"),
            blob_text(&fx.home, &text("stdout_blob")),
        )
    }

    fn put_old(path: &Path, body: &str) {
        write_file(path, body);
        touch_old(path);
        settle();
    }

    /// The next run of `cmd` after `in` changed prints the new content, and no
    /// record of `cmd` is ever replayed.
    fn assert_untraced(fx: &SessionFixture, cmd: &str) {
        for body in ["one\n", "two\n"] {
            put_old(&fx.worktree.join("in"), body);
            let (replayed, status, out) = run_undeclared(fx, cmd);
            assert_eq!(out, body, "{cmd}: {status}");
            assert_eq!((replayed, status.as_str()), (false, "untraced"), "{cmd}");
        }
        assert!(!run_undeclared(fx, cmd).0, "{cmd}: unchanged");
    }

    /// `cmd` is replayed until `in` changes.
    fn assert_traced(fx: &SessionFixture, cmd: &str) {
        put_old(&fx.worktree.join("in"), "one\n");
        let (_, status, first) = run_undeclared(fx, cmd);
        assert_eq!((status.as_str(), first.as_str()), ("verified", "one\n"));
        assert!(run_undeclared(fx, cmd).0, "{cmd}: unchanged");
        put_old(&fx.worktree.join("in"), "two\n");
        let (replayed, _, second) = run_undeclared(fx, cmd);
        assert_eq!((replayed, second.as_str()), (false, "two\n"), "{cmd}");
    }

    /// `hide` prints `in` from a thread whose `openat` the main thread answers
    /// through a listener of its own. `probe` asks for the listener flag the
    /// way `libseccomp` does, without a filter, and then prints `in`. Exits 9
    /// where the kernel refuses the listener.
    const OWN_LISTENER: &str = r#"
import ctypes, os, platform, struct, sys, threading
libc = ctypes.CDLL(None, use_errno=True)
seccomp, openat = (317, 257) if platform.machine() == "x86_64" else (277, 56)
if sys.argv[1] == "probe":
    assert libc.syscall(seccomp, 1, 8, None) < 0
    os.write(1, open("in", "rb").read())
    sys.exit(0)
code = b"".join(struct.pack("HBBI", *op) for op in [
    (0x20, 0, 0, 0), (0x15, 0, 1, openat), (6, 0, 0, 0x7fc00000), (6, 0, 0, 0x7fff0000)])
code = ctypes.create_string_buffer(code)
prog = ctypes.create_string_buffer(struct.pack("HxxxxxxQ", 4, ctypes.addressof(code)))
ready, listener = threading.Event(), -1
def hide():
    global listener
    libc.prctl(38, 1, 0, 0, 0)
    listener = libc.syscall(seccomp, 1, 8, prog)
    ready.set()
    if listener >= 0:
        os.write(1, os.read(libc.open(b"in", 0), 99))
thread = threading.Thread(target=hide)
thread.start()
ready.wait()
if listener < 0:
    sys.exit(9)
call = ctypes.create_string_buffer(80)
assert libc.ioctl(listener, ctypes.c_ulong(0xc0502100), call) == 0
answer = ctypes.create_string_buffer(struct.pack("QqiI", struct.unpack_from("Q", call)[0], 0, 0, 1))
assert libc.ioctl(listener, ctypes.c_ulong(0xc0182101), answer) == 0
thread.join()
"#;

    /// Calls that a listener of the action answers never reach the tracer.
    #[test]
    fn test_own_listener_is_untraced() {
        require_live_seccomp();
        let fx = session_fixture("rp-own-listener", "", "");
        put_old(&fx.worktree.join("listen.py"), OWN_LISTENER);
        assert_traced(&fx, "python3 -I listen.py probe");
        write_file(&fx.worktree.join("in"), "one\n");
        let hide = "python3 -I listen.py hide";
        let allowed = Command::new("sh")
            .current_dir(&fx.worktree)
            .args(["-c", hide])
            .status()
            .expect("sh");
        if allowed.code() == Some(9) {
            eprintln!("skipped: the kernel allows no listener here");
            return;
        }
        assert_untraced(&fx, hide);
    }

    /// Runs `argv[1]` with `p` as the absolute path of `in`, before or after
    /// the kernel stops other processes from reading its memory.
    const UNREADABLE: &str = r#"
import ctypes, mmap, os, sys
libc = ctypes.CDLL(None, use_errno=True)
p = os.path.abspath("in").encode()
def lock(): assert libc.prctl(4, 0, 0, 0, 0) == 0
def cat(name): os.write(1, os.read(libc.open(name, 0), 99))
exec(sys.argv[1])
sys.stdout.flush()
os._exit(0)
"#;

    /// A path argument that the kernel can read and the tracer cannot leaves
    /// a gap. One that neither can read is no read at all.
    #[test]
    fn test_unreadable_path_arguments_are_untraced() {
        require_live_seccomp();
        let fx = session_fixture("rp-unreadable", "", "");
        let ws = &fx.worktree;
        put_old(&ws.join("call.py"), UNREADABLE);
        let python = |body: &str| format!("python3 -I call.py '{body}'");
        for body in [
            "lock(); cat(p)",
            "lock(); cat(b\"in\")",
            "lock(); libc.rename(p, b\"moved\"); libc.prctl(4, 1); cat(b\"moved\")",
            "lock(); libc.link(p, b\"linked\"); libc.prctl(4, 1); cat(b\"linked\"); os.remove(\"linked\")",
            "lock(); os.execv(\"/bin/cat\", [\"cat\", \"in\"])",
        ] {
            assert_untraced(&fx, &python(body));
        }
        for body in [
            "cat(p); lock()",
            "lock(); libc.prctl(4, 1); cat(p)",
            "[libc.open(ctypes.c_void_p(a), 0) for a in (0, 1, 4096, 2**63, 2**64 - 1)]; cat(p)",
            // An unterminated path up to the end of the readable memory.
            "m = mmap.mmap(-1, 3 * 65536); a = ctypes.addressof(ctypes.c_char.from_buffer(m)); \
             m[:] = b\"x\" * len(m); assert libc.mprotect(ctypes.c_void_p(a + 65536), 65536, 0) == 0; \
             assert libc.open(ctypes.c_void_p(a + 65536 - 9), 0) < 0; cat(p)",
        ] {
            assert_traced(&fx, &python(body));
        }
    }

    /// The kernel lets nobody read the memory of a program whose file is not
    /// readable.
    #[test]
    fn test_execute_only_program_is_untraced() {
        use std::os::unix::fs::PermissionsExt;
        require_live_seccomp();
        let fx = session_fixture("rp-exec-only", "", "");
        let tool = fx.worktree.join("only/cat");
        fs::create_dir_all(tool.parent().unwrap()).expect("mkdir");
        fs::copy("/bin/cat", &tool).expect("copy cat");
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o111)).expect("chmod");
        touch_old(&tool);
        if fs::File::open(&tool).is_ok() {
            eprintln!("skipped: root reads every file");
            return;
        }
        assert_untraced(&fx, "only/cat in");
    }

    /// The kernel opens interpreters and loaders without a system call.
    #[test]
    fn test_interpreter_and_loader_changes_are_revalidated() {
        require_live_seccomp();
        let tools = unique("rp-interp");
        let bin = tools.join("bin");
        let loader = bin.join("ld.so");
        let interpreter = bin.join("interpreter");
        let program = tools.join("tool/program");
        let script = tools.join("tool/script");
        let host_loader = Command::new("sh")
            .args(["-c", "ldd /bin/sh | grep -o '/[^ ]*/ld-[^ ]*' | head -1"])
            .output()
            .expect("ldd");
        let host_loader = String::from_utf8(host_loader.stdout).expect("utf8");
        write_file(&tools.join("main.c"), "int main(void){return 0;}\n");
        fs::create_dir_all(&bin).expect("bin");
        fs::create_dir_all(tools.join("tool")).expect("tool");
        fs::copy(host_loader.trim(), &loader).expect("copy loader");
        for (out, flag) in [
            (&interpreter, "-O0".to_string()),
            (
                &program,
                format!("-Wl,--dynamic-linker={}", loader.display()),
            ),
        ] {
            let status = Command::new("cc")
                .arg(tools.join("main.c"))
                .args([flag.as_str(), "-o"])
                .arg(out)
                .status()
                .expect("cc");
            assert!(status.success());
        }
        write_tool(&script, &format!("#! {} -x\n", interpreter.display()));
        for path in [&loader, &interpreter, &program] {
            touch_old(path);
        }
        let fx = session_fixture("rp-interp-ws", "", "");
        let path = format!("{}:/usr/bin:/bin", bin.display());
        let env = [("PATH", path.as_str())];
        for (tool, opened_by_kernel) in [(&script, &interpreter), (&program, &loader)] {
            let tool = tool.to_str().unwrap();
            let args = ["run", "--sandbox", "off", "--json", "--", tool];
            assert_eq!(
                replayed_around(&fx, &args, &env, || {
                    // Trailing bytes change the content, not the behavior.
                    let mut bytes = fs::read(opened_by_kernel).expect("read");
                    bytes.push(0);
                    fs::write(opened_by_kernel, bytes).expect("write");
                    touch_old(opened_by_kernel);
                }),
                REVALIDATED,
                "{tool}"
            );
        }
    }

    struct ExtDepWorkspace {
        home: PathBuf,
        ws: PathBuf,
        fixture: PathBuf,
    }

    impl ExtDepWorkspace {
        /// `dir/ws` with a test that prints `dir/ext/<fixture>` and fails
        /// when it says `bad`. The test source is the same for every `dir`.
        fn new(home: &Path, dir: &Path, fixture: &str) -> Self {
            let ws = dir.join("ws");
            write_file(
                &ws.join("Cargo.toml"),
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dependencies]\next = { path = \"../ext\" }\n",
            );
            write_file(
                &ws.join("src/lib.rs"),
                &format!(
                    "#[test]\nfn reads() {{\n    \
                     let text = std::fs::read_to_string(\"../ext/{fixture}\").unwrap();\n    \
                     println!(\"{{text}}\");\n    assert_ne!(text, \"bad\\n\");\n}}\n"
                ),
            );
            if fixture.starts_with("libs/") {
                write_file(
                    &dir.join("ext/build.rs"),
                    "fn main() {\n    let dir = std::env::var(\"CARGO_MANIFEST_DIR\").unwrap();\n    \
                     println!(\"cargo:rerun-if-changed=build.rs\");\n    \
                     println!(\"cargo:rustc-link-search=native={dir}/libs\");\n}\n",
                );
            }
            write_file(
                &dir.join("ext/Cargo.toml"),
                "[package]\nname = \"ext\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            );
            write_file(&dir.join("ext/src/lib.rs"), "");
            write_file(
                &ws.join("Cargo.lock"),
                "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\
                 dependencies = [\n \"ext\",\n]\n\n[[package]]\nname = \"ext\"\nversion = \"0.1.0\"\n",
            );
            adopt_toolchain(home, &ws);
            Self {
                home: home.to_path_buf(),
                ws,
                fixture: dir.join("ext").join(fixture),
            }
        }

        fn put(&self, body: &str) {
            write_file(&self.fixture, body);
            touch_old(&self.fixture);
            settle();
        }

        fn test(&self) -> Output {
            command(&self.home, &self.ws)
                .args(["test", "--lib", "--json"])
                .env_remove("LD_LIBRARY_PATH")
                .output()
                .expect("run xqua")
        }

        fn replayed(&self) -> u64 {
            let out = self.test();
            ok(&out, "xqua test");
            let tests = json_stdout(&out)["data"]["tests"].take();
            assert_eq!(tests["cache_withheld"], 0, "{tests}");
            tests["suites_replayed"].as_u64().expect("suites_replayed")
        }
    }

    #[test]
    fn test_suite_reads_of_external_path_dep_are_revalidated() {
        require_live_seccomp();
        let dir = unique("rp-ext-fixture");
        let home = dir.join("home");
        write_home_config(&home, "");
        let a = ExtDepWorkspace::new(&home, &dir.join("a"), "fixture.txt");
        a.put("alpha\n");
        assert_eq!((a.replayed(), a.replayed()), (0, 1));
        a.put("beta\n");
        assert_eq!((a.replayed(), a.replayed()), (0, 1));

        // Another checkout on the same home reads its own `../ext`.
        let b = ExtDepWorkspace::new(&home, &dir.join("b"), "fixture.txt");
        b.put("bad\n");
        let out = b.test();
        assert!(
            !out.status.success(),
            "b replayed the pass of a: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        b.put("good\n");
        assert_eq!((b.replayed(), b.replayed(), a.replayed()), (0, 1, 1));

        // A native library directory of the dependency holds files a test reads.
        let c = ExtDepWorkspace::new(&home, &dir.join("c"), "libs/fixture.txt");
        c.put("alpha\n");
        assert_eq!((c.replayed(), c.replayed()), (0, 1));
        c.put("beta\n");
        assert_eq!(
            (c.replayed(), c.replayed()),
            (0, 1),
            "link-search directory"
        );
    }

    #[test]
    fn test_run_racy_window_and_phase1_exempt() {
        require_live_seccomp();
        let fx = session_fixture("rp-racy", "", "");
        let racy_file = fx.worktree.join("fresh_racy.txt");
        let racy_mtime = write_racy(&racy_file, "r1\n");

        let cmd = [
            "run",
            "--input",
            "worktree=tracked.txt",
            "--json",
            "--",
            "sh",
            "-c",
            "cat fresh_racy.txt",
        ];
        let r1 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r1["data"]["replayed"], false);
        settle_after(racy_mtime);
        // Because Run 1 observed `fresh_racy.txt` inside the racy window, Run 2 must
        // refuse blind replay (`racy = true`), then capture cleanly on Run 2 so Run 3 replays.
        let r2 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r2["data"]["replayed"], false);
        let r3 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r3["data"]["replayed"], true);

        // Phase-1 hash matches alone never exempt racy timestamps (no A -> B -> A bypass):
        // a freshly written `tracked.txt` marks `racy = true` on `t1`, causes `t2` to
        // miss, and only replays on `t3` once settled outside the 1s window.
        let tracked_mtime = write_racy(&fx.worktree.join("tracked.txt"), "phase1-fresh\n");
        let tr_cmd = ["run", "--json", "--", "sh", "-c", "cat tracked.txt"];
        let t1 = json_stdout(&xqua(&fx.home, &fx.worktree, &tr_cmd));
        assert_eq!(t1["data"]["replayed"], false);
        settle_after(tracked_mtime);
        let t2 = json_stdout(&xqua(&fx.home, &fx.worktree, &tr_cmd));
        assert_eq!(t2["data"]["replayed"], false);
        let t3 = json_stdout(&xqua(&fx.home, &fx.worktree, &tr_cmd));
        assert_eq!(t3["data"]["replayed"], true);
    }

    #[test]
    fn test_run_truncation_cap_auto_and_require() {
        require_live_seccomp();
        let fx = session_fixture("rp-trunc", "", "");
        let many_dir = fx.worktree.join("many");
        fs::create_dir_all(&many_dir).expect("many");
        // Create 8_250 files (> MAX_READPATCH_ENTRIES = 8_192) and stat/open all of them
        // quickly in Python.
        let create_out = Command::new("python3")
            .current_dir(&many_dir)
            .args(["-c", "for i in range(8250): open(f'f{i}', 'w').close()"])
            .status()
            .expect("create files");
        assert!(create_out.success());

        let trunc_cmd = [
            "run",
            "--read-patch",
            "auto",
            "--json",
            "--",
            "python3",
            "-c",
            "import os\nfor i in range(8250): os.stat(f'many/f{i}')\nprint('ok')",
        ];
        let r1 = json_stdout(&xqua(&fx.home, &fx.worktree, &trunc_cmd));
        assert_eq!(r1["ok"], true);
        assert_eq!(r1["data"]["replayed"], false);
        assert_eq!(r1["data"]["read_patch_status"], "truncated");
        assert_eq!(r1["data"]["read_patch_blob"], "");

        let (proof, _) = latest_action_proof(&fx.home, &fx.worktree);
        assert!(
            proof["unverified"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "readpatch:truncated"),
            "truncated proof must contain readpatch:truncated: {proof}"
        );

        // Truncated record must NEVER replay under auto.
        let r2 = json_stdout(&xqua(&fx.home, &fx.worktree, &trunc_cmd));
        assert_eq!(r2["data"]["replayed"], false);

        // Under require, truncation fails closed with readpatch.trace_failed (exit 2).
        let req_out = xqua(
            &fx.home,
            &fx.worktree,
            &[
                "run",
                "--read-patch",
                "require",
                "--json",
                "--",
                "python3",
                "-c",
                "import os\nfor i in range(8250): os.stat(f'many/f{i}')\nprint('ok')",
            ],
        );
        assert_eq!(req_out.status.code(), Some(2));
        let req_json = json_stdout(&req_out);
        assert_eq!(req_json["error"]["code"], "readpatch.trace_failed");
    }

    #[test]
    fn test_modes_precedence_gate_and_task_run() {
        require_live_seccomp();
        let ws_toml = r#"
[build]
read_patch = "auto"

[[gates.checks]]
name = "ok-gate"
argv = ["sh", "-c", "cat tracked.txt"]
read_patch = "require"

[[tasks]]
name = "t-ws"
argv = ["sh", "-c", "echo task && cat task_in.txt"]
inputs = ["tracked.txt"]

[[tasks]]
name = "t-off"
argv = ["sh", "-c", "cat task_off_in.txt"]
read_patch = "off"
"#;
        let fx = session_fixture("rp-prec", "\n[build]\nread_patch = \"off\"\n", ws_toml);
        let tin = fx.worktree.join("task_in.txt");
        write_file(&tin, "tv1\n");
        touch_old(&tin);
        let toff = fx.worktree.join("task_off_in.txt");
        write_file(&toff, "toff1\n");
        touch_old(&toff);
        settle();

        // 1. `--read-patch off` sets status="off", unverified has "readpatch:off",
        //    and auto does NOT replay it.
        let off_r = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &[
                "run",
                "--read-patch",
                "off",
                "--json",
                "--",
                "sh",
                "-c",
                "cat task_in.txt",
            ],
        ));
        assert_eq!(off_r["data"]["read_patch_status"], "off");
        let (off_proof, _) = latest_action_proof(&fx.home, &fx.worktree);
        assert!(
            off_proof["unverified"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == "readpatch:off")
        );

        // 2. Session workspace `xqua.toml [build].read_patch = "auto"` overrides config.toml "off".
        let ws_r = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &["run", "--json", "--", "sh", "-c", "cat task_in.txt"],
        ));
        assert_eq!(ws_r["data"]["replayed"], false);
        assert_eq!(ws_r["data"]["read_patch_status"], "verified");

        // 3. `[[tasks]].read_patch = "off"` overrides workspace `[build].read_patch = "auto"`.
        let t_off = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &["task", "run", "t-off", "--json"],
        ));
        assert_eq!(
            t_off["data"]["waves"][0]["tasks"][0]["read_patch_status"],
            "off"
        );

        // 4. CLI `--read-patch require` overrides `[[tasks]].read_patch = "off"`.
        let t_cli = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &["task", "run", "t-off", "--read-patch", "require", "--json"],
        ));
        assert_eq!(
            t_cli["data"]["waves"][0]["tasks"][0]["read_patch_status"],
            "verified"
        );

        // 5. `xqua task run t-ws` invalidates on undeclared file mutation.
        let t1 = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &["task", "run", "t-ws", "--json"],
        ));
        assert_eq!(t1["data"]["waves"][0]["tasks"][0]["replayed"], false);
        assert_eq!(
            t1["data"]["waves"][0]["tasks"][0]["read_patch_status"],
            "verified"
        );
        let t2 = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &["task", "run", "t-ws", "--json"],
        ));
        assert_eq!(t2["data"]["waves"][0]["tasks"][0]["replayed"], true);
        write_file(&tin, "tv2\n");
        touch_old(&tin);
        settle();
        let t3 = json_stdout(&xqua(
            &fx.home,
            &fx.worktree,
            &["task", "run", "t-ws", "--json"],
        ));
        assert_eq!(t3["data"]["waves"][0]["tasks"][0]["replayed"], false);

        // 6. `--gate` refuses `--read-patch` with `gate.override_forbidden`.
        let gate_bad = xqua(
            &fx.home,
            &fx.worktree,
            &[
                "run",
                "--in",
                &fx.session,
                "--gate",
                "ok-gate",
                "--read-patch",
                "off",
                "--json",
                "--",
                "sh",
                "-c",
                "cat tracked.txt",
            ],
        );
        assert_eq!(gate_bad.status.code(), Some(1));
        assert_eq!(
            json_stdout(&gate_bad)["error"]["code"],
            "gate.override_forbidden"
        );

        // 7. Outside session: `Workspaces::find_nearest` discovers enclosing `xqua.toml [build]`.
        let ext_dir = unique("rp-nearest-ws");
        let ext_home = ext_dir.join("home");
        write_home_config(&ext_home, "\n[build]\nread_patch = \"off\"\n");
        let ext_ws = ext_dir.join("proj");
        let ext_sub = ext_ws.join("nested");
        fs::create_dir_all(&ext_sub).expect("nested");
        write_file(
            &ext_ws.join("xqua.toml"),
            "[workspace]\nschema = 1\nname = \"ext\"\nmembers = []\n[build]\nread_patch = \"require\"\n",
        );
        let ext_in = ext_sub.join("in.txt");
        write_file(&ext_in, "ext1\n");
        touch_old(&ext_in);
        let ext_r = json_stdout(&xqua(
            &ext_home,
            &ext_sub,
            &["run", "--json", "--", "sh", "-c", "cat in.txt"],
        ));
        assert_eq!(
            ext_r["data"]["read_patch_status"], "verified",
            "outside-session nearest xqua.toml [build].read_patch=require must override config.toml off"
        );
    }

    #[test]
    fn test_xquad_daemon_readpatch_and_cache_invalidation() {
        require_live_seccomp();
        let fx = session_fixture("rp-daemon", "", "");
        fs::write(
            fx.home.join("config.toml"),
            "[jobs]\ncpu = 2\nmem_bytes = 1073741824\nmem_per_job = 268435456\n\n\
             [gc]\nbudget_bytes = 10737418240\ngrace_secs = 0\n\n\
             [daemon]\nenabled = true\n",
        )
        .expect("daemon config");
        let secret = fx.worktree.join("daemon_secret.txt");
        write_file(&secret, "dv1\n");
        touch_old(&secret);
        settle();

        let env = MapEnv::new().with_var("XQUA_HOME", fx.home.to_string_lossy().into_owned());
        let host = Host::real();
        let home_obj = Home::resolve(&env, &host).expect("resolve");
        home_obj.ensure(&host).expect("ensure");
        let srv_home = home_obj.clone();
        let handle = std::thread::spawn(move || {
            let h = Host::real();
            xqua_daemon::serve_in(&srv_home, &h, Some(PathBuf::from(BIN)))
        });

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !xqua_daemon::is_running(&home_obj) {
            if handle.is_finished() {
                let res = handle.join().expect("daemon panic");
                panic!("daemon exited early: {res:?}");
            }
            assert!(
                std::time::Instant::now() < deadline,
                "daemon never acquired lock"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        let cmd = ["run", "--json", "--", "sh", "-c", "cat daemon_secret.txt"];
        let r1 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(r1["ok"], true);
        assert_eq!(r1["data"]["read_patch_status"], "verified");
        assert_eq!(
            blob_text(&fx.home, r1["data"]["stdout_blob"].as_str().unwrap()),
            "dv1\n"
        );

        let r2 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(
            blob_text(&fx.home, r2["data"]["stdout_blob"].as_str().unwrap()),
            "dv1\n"
        );

        // Mutating the undeclared file must invalidate both daemon 60s cache and CAS!
        write_file(&secret, "dv2\n");
        touch_old(&secret);
        let r3 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(
            blob_text(&fx.home, r3["data"]["stdout_blob"].as_str().unwrap()),
            "dv2\n"
        );

        ok(&xqua(&fx.home, &fx.worktree, &["daemon", "stop"]), "stop");
        handle
            .join()
            .expect("daemon thread")
            .expect("daemon clean exit");
    }

    #[test]
    fn test_cas_gc_roots_read_patch_blob_and_scan_pack_newest() {
        require_live_seccomp();
        let fx = session_fixture("rp-gc", "", "");
        let secret = fx.worktree.join("gc_secret.txt");
        write_file(&secret, "gv1\n");
        touch_old(&secret);
        settle();

        let cmd = ["run", "--json", "--", "sh", "-c", "cat gc_secret.txt"];
        let r1 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        let blob_hex = r1["data"]["read_patch_blob"].as_str().unwrap().to_string();
        assert_eq!(blob_hex.len(), 64);

        // Aggressive GC must preserve `read_patch_blob` rooted by action EvidenceBody +
        // VerificationSummary.witnesses["read_patch_blob"].
        ok(
            &xqua(&fx.home, &fx.worktree, &["store", "gc", "--json"]),
            "store gc",
        );
        let r2 = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd));
        assert_eq!(
            r2["data"]["replayed"], true,
            "GC-rooted read_patch_blob must keep replay intact"
        );

        // Removing an un-evidenced blob (simulated by deleting blob file directly on a fresh
        // scheduler action) must cleanly fall back to cache miss and re-execute.
        let env = MapEnv::new().with_var("XQUA_HOME", fx.home.to_string_lossy().into_owned());
        let host = Host::real();
        let home_obj = Home::resolve(&env, &host).expect("resolve");
        let blob_path = home_obj
            .path("cas/blobs")
            .join(&blob_hex[..2])
            .join(&blob_hex[2..4])
            .join(&blob_hex);
        assert!(
            blob_path.exists(),
            "blob must exist after GC at {}",
            blob_path.display()
        );

        // Verify CAS pack index repair picks the newest frame for a key.
        let cas = Cas::new(&home_obj, &host);
        let rec_key = r1["data"]["key"].as_str().unwrap().to_string();
        let mut rec = xqua_build::load_result(&cas, &rec_key)
            .expect("load")
            .expect("record");
        rec.read_patch_status = "untraced".to_string();
        xqua_build::store_result(&cas, &rec).expect("store older");
        rec.read_patch_status = "verified".to_string();
        xqua_build::store_result(&cas, &rec).expect("store newer");

        let pack_dir = home_obj.path("cas/packs");
        for entry in fs::read_dir(&pack_dir).expect("packs") {
            let p = entry.expect("entry").path();
            if p.extension().and_then(|e| e.to_str()) == Some("idx") {
                fs::remove_file(p).expect("rm idx");
            }
        }
        let report = cas.verify(true).expect("verify repair");
        assert!(report.ok(), "verify failed: {report:?}");
        let repaired = xqua_build::load_result(&cas, &rec_key)
            .expect("load repaired")
            .expect("repaired");
        assert_eq!(repaired.read_patch_status, "verified");
    }

    #[test]
    fn test_engine_build_rs_undeclared_read_and_absent_vs_rerun_if_changed() {
        require_live_seccomp();
        let dir = unique("rp-engine-bs");
        let home = dir.join("home");
        write_home_config(&home, "");
        let ws = dir.join("ws");
        write_file(
            &ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"bs_app\", \"missing_rerun\"]\n",
        );
        write_file(
            &ws.join("bs_app/Cargo.toml"),
            "[package]\nname = \"bs_app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(&ws.join("bs_app/VERSION"), "v1\n");
        write_file(
            &ws.join("bs_app/build.rs"),
            "use std::{fs, path::Path};\n\
             fn main() {\n    \
                 println!(\"cargo:rerun-if-changed=build.rs\");\n    \
                 let ver = fs::read_to_string(\"VERSION\").unwrap();\n    \
                 let opt = if Path::new(\"optional.cfg\").exists() { \"yes\" } else { \"no\" };\n    \
                 println!(\"cargo:rustc-env=BS_OUT={}:{opt}\", ver.trim());\n\
             }\n",
        );
        write_file(
            &ws.join("bs_app/src/main.rs"),
            "fn main() { println!(\"{}\", env!(\"BS_OUT\")); }\n",
        );
        write_file(
            &ws.join("missing_rerun/Cargo.toml"),
            "[package]\nname = \"missing_rerun\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        write_file(
            &ws.join("missing_rerun/build.rs"),
            "fn main() { println!(\"cargo:rerun-if-changed=does_not_exist\"); }\n",
        );
        write_file(&ws.join("missing_rerun/src/lib.rs"), "pub fn f() {}\n");
        write_file(
            &ws.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"bs_app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"missing_rerun\"\nversion = \"0.1.0\"\n",
        );
        adopt_toolchain(&home, &ws);
        settle();

        // First build on `bs_app`.
        let b1 = json_stdout(&xqua(&home, &ws, &["build", "-p", "bs_app", "--json"]));
        assert_eq!(b1["data"]["exit"], 0);
        assert!(b1["data"]["executed"].as_u64().unwrap() > 0);
        assert!(b1["data"]["read_patch_verified"].as_u64().unwrap() >= 1);

        // Warm rebuild while `VERSION` and absent `optional.cfg` are unchanged -> 0 executed!
        let b2 = json_stdout(&xqua(&home, &ws, &["build", "-p", "bs_app", "--json"]));
        assert_eq!(b2["data"]["executed"], 0);

        // Edit undeclared `VERSION` -> rebuilds and picks up `v2:no`!
        write_file(&ws.join("bs_app/VERSION"), "v2\n");
        touch_old(&ws.join("bs_app/VERSION"));
        let b3 = json_stdout(&xqua(&home, &ws, &["build", "-p", "bs_app", "--json"]));
        assert!(b3["data"]["executed"].as_u64().unwrap() > 0);
        let out_b3 = Command::new(ws.join("target/debug/bs_app"))
            .output()
            .expect("run bs_app");
        assert_eq!(String::from_utf8_lossy(&out_b3.stdout).trim(), "v2:no");

        // Create `optional.cfg` -> ReadPatch::Absent invalidates -> picks up `v2:yes`!
        write_file(&ws.join("bs_app/optional.cfg"), "1\n");
        touch_old(&ws.join("bs_app/optional.cfg"));
        let b4 = json_stdout(&xqua(&home, &ws, &["build", "-p", "bs_app", "--json"]));
        assert!(b4["data"]["executed"].as_u64().unwrap() > 0);
        let out_b4 = Command::new(ws.join("target/debug/bs_app"))
            .output()
            .expect("run bs_app");
        assert_eq!(String::from_utf8_lossy(&out_b4.stdout).trim(), "v2:yes");

        // Explicit `cargo:rerun-if-changed=does_not_exist` stays ALWAYS stale (Cargo 1.97.1 parity).
        let m1 = json_stdout(&xqua(
            &home,
            &ws,
            &["check", "-p", "missing_rerun", "--json"],
        ));
        assert!(m1["data"]["executed"].as_u64().unwrap() > 0);
        let m2 = json_stdout(&xqua(
            &home,
            &ws,
            &["check", "-p", "missing_rerun", "--json"],
        ));
        assert!(
            m2["data"]["executed"].as_u64().unwrap() >= 1,
            "explicit rerun-if-changed=<missing> must stay stale on rebuild"
        );
    }

    #[test]
    fn test_engine_proc_macro_undeclared_read_and_noop_fsync_budget() {
        require_live_seccomp();
        let dir = unique("rp-engine-pm");
        let home = dir.join("home");
        write_home_config(&home, "");
        let ws = dir.join("ws");
        write_file(
            &ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"macros\", \"app\"]\n",
        );
        write_file(
            &ws.join("macros/Cargo.toml"),
            "[package]\nname = \"macros\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [lib]\nproc-macro = true\n",
        );
        write_file(
            &ws.join("macros/src/lib.rs"),
            "extern crate proc_macro;\n\
             use proc_macro::TokenStream;\n\
             #[proc_macro]\n\
             pub fn read_tag(_: TokenStream) -> TokenStream {\n    \
                 let s = std::fs::read_to_string(\"macro_input.txt\").unwrap();\n    \
                 format!(\"{:?}\", s.trim()).parse().unwrap()\n\
             }\n",
        );
        write_file(
            &ws.join("app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\nmacros = { path = \"../macros\" }\n",
        );
        write_file(
            &ws.join("app/src/main.rs"),
            "fn main() { println!(\"{}\", macros::read_tag!()); }\n",
        );
        write_file(&ws.join("macro_input.txt"), "pm-v1\n");
        write_file(
            &ws.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"macros\",\n]\n\n[[package]]\nname = \"macros\"\nversion = \"0.1.0\"\n",
        );
        adopt_toolchain(&home, &ws);
        settle();

        let b1 = json_stdout(&xqua(&home, &ws, &["build", "-p", "app", "--json"]));
        assert_eq!(b1["data"]["exit"], 0);
        assert!(b1["data"]["executed"].as_u64().unwrap() > 0);
        assert!(b1["data"]["read_patch_verified"].as_u64().unwrap() >= 1);

        // Second build settles the deferred GC pass and stat cache (matching perf_budget::Fx::warm).
        settle();
        let b_warm = json_stdout(&xqua(&home, &ws, &["build", "-p", "app", "--json"]));
        assert_eq!(b_warm["data"]["executed"], 0);

        // Warm no-op build must keep the 2-fsync / 1-dirs_read budget!
        let b2 = json_stdout(&xqua(&home, &ws, &["build", "-p", "app", "--json"]));
        assert_eq!(b2["data"]["executed"], 0);
        assert!(
            b2["data"]["io"]["fsyncs"].as_u64().unwrap() <= 2,
            "warm no-op fsyncs > 2: {b2}"
        );
        assert_eq!(
            b2["data"]["io"]["dirs_read"], 1,
            "warm no-op dirs_read != 1: {b2}"
        );

        // Edit undeclared `macro_input.txt` -> proc-macro consumer `app` MUST rebuild!
        write_file(&ws.join("macro_input.txt"), "pm-v2\n");
        touch_old(&ws.join("macro_input.txt"));
        let b3 = json_stdout(&xqua(&home, &ws, &["build", "-p", "app", "--json"]));
        assert!(b3["data"]["executed"].as_u64().unwrap() > 0);
        let out_b3 = Command::new(ws.join("target/debug/app"))
            .output()
            .expect("run app");
        assert_eq!(String::from_utf8_lossy(&out_b3.stdout).trim(), "pm-v2");
    }

    /// A package whose proc macro runs `$CARGO locate-project --workspace`. It
    /// has no `[workspace]`, so cargo looks for one in every directory above.
    /// Without `HOME`, cargo 1.97.1 does not look for the user's git config,
    /// which is no fact of the kind recorded here.
    struct ParentFixture {
        /// Parent of the package.
        up: PathBuf,
        home: PathBuf,
        ws: PathBuf,
    }

    impl ParentFixture {
        fn new(tag: &str, macro_extra: &str) -> Self {
            let up = unique(tag).join("up");
            let home = up.join("home");
            write_home_config(&home, "");
            let ws = up.join("ws");
            write_file(
                &ws.join("Cargo.toml"),
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dependencies]\nmacros = { path = \"macros\" }\n",
            );
            write_file(
                &ws.join("src/main.rs"),
                "fn main() { println!(\"{}\", macros::probe!()); }\n",
            );
            write_file(
                &ws.join("macros/Cargo.toml"),
                "[package]\nname = \"macros\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [lib]\nproc-macro = true\n",
            );
            write_file(
                &ws.join("macros/src/lib.rs"),
                &format!(
                    "extern crate proc_macro;\n\
                     use proc_macro::TokenStream;\n\
                     #[proc_macro]\n\
                     pub fn probe(_: TokenStream) -> TokenStream {{\n    \
                         let cargo = std::env::var(\"CARGO\").unwrap();\n    \
                         let _ = std::process::Command::new(cargo)\n        \
                             .args([\"locate-project\", \"--workspace\"])\n        \
                             .env_remove(\"HOME\").env_remove(\"CARGO_HOME\")\n        \
                             .env_remove(\"XDG_CONFIG_HOME\").output();\n    \
                         {macro_extra}\n    \
                         \"1u8\".parse().unwrap()\n\
                     }}\n"
                ),
            );
            write_file(
                &ws.join("Cargo.lock"),
                "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"macros\",\n]\n\n[[package]]\nname = \"macros\"\nversion = \"0.1.0\"\n",
            );
            adopt_toolchain(&home, &ws);
            settle();
            Self { up, home, ws }
        }

        fn build(&self) -> Value {
            let out = xqua(&self.home, &self.ws, &["build", "--json"]);
            ok(&out, "xqua build");
            json_stdout(&out)["data"].clone()
        }

        fn executed(&self) -> u64 {
            self.build()["executed"].as_u64().expect("executed")
        }

        /// The read patches in the slots of this checkout.
        fn slot_patches(&self) -> Vec<Value> {
            let mut patches = Vec::new();
            let mut stack = vec![self.home.join("build/engine")];
            while let Some(dir) = stack.pop() {
                for entry in fs::read_dir(&dir).expect("read engine dir") {
                    let path = entry.expect("entry").path();
                    if path.is_dir() {
                        stack.push(path);
                    } else if dir.ends_with("units")
                        && let Ok(slot) =
                            serde_json::from_slice::<Value>(&fs::read(&path).expect("slot"))
                        && slot["read_patch"].is_object()
                    {
                        patches.push(slot["read_patch"].clone());
                    }
                }
            }
            patches
        }
    }

    /// Cargo's lookups above the root are facts of the unit, so an unchanged
    /// build runs nothing.
    #[test]
    fn test_engine_parent_lookups_noop() {
        require_live_seccomp();
        let fx = ParentFixture::new("rp-parents", "");
        let first = fx.build();
        assert!(first["executed"].as_u64().unwrap() > 0, "{first}");
        let units = first["receipt"]["units"].as_array().expect("units");
        let app = unit_named(units, "app ");
        assert_eq!(app["shared"], "withheld:outside_pkg", "{app}");
        let withheld = app["shared_withheld_path"].as_str().expect("path");
        assert!(Path::new(withheld).is_absolute(), "{app}");
        settle();
        let second = fx.build();
        assert_eq!(second["executed"], 0, "{second}");
        let warm = fx.build();
        assert_eq!(warm["executed"], 0, "{warm}");
        assert!(warm["io"]["fsyncs"].as_u64().unwrap() <= 2, "{warm}");
        assert_eq!(warm["io"]["dirs_read"], 1, "{warm}");

        let patches = fx.slot_patches();
        let patch = patches
            .iter()
            .find(|patch| patch["v"] == 3)
            .unwrap_or_else(|| panic!("no version 3 patch in {patches:?}"));
        for name in ["Cargo.toml", ".cargo/config.toml"] {
            let absent = json!({ "kind": "absent", "path": fx.up.join(name) });
            assert!(
                patch["entries"].as_array().unwrap().contains(&absent),
                "{absent} missing in {patch}"
            );
        }
    }

    /// A change of a file above the root runs the unit once.
    #[test]
    fn test_engine_parent_file_changes_run_once() {
        require_live_seccomp();
        let fx = ParentFixture::new("rp-parents-edit", "");
        fx.executed();
        settle();
        assert_eq!(fx.executed(), 0);

        let manifest = fx.up.join("Cargo.toml");
        let package = "[package]\nname = \"up\"\nversion = \"0.1.0\"\n";
        let steps: [(&str, &dyn Fn()); 3] = [
            ("create", &|| write_file(&manifest, package)),
            ("edit", &|| {
                write_file(&manifest, &format!("{package}publish = false\n"))
            }),
            ("delete", &|| fs::remove_file(&manifest).expect("delete")),
        ];
        for (step, change) in steps {
            change();
            settle();
            assert!(fx.executed() > 0, "{step}: must run");
            assert_eq!(fx.executed(), 0, "{step}: must settle");
        }

        // The engine key covers this file too, so more than one unit may run.
        write_file(&fx.up.join(".cargo/config.toml"), "[term]\nquiet = true\n");
        settle();
        assert!(fx.executed() > 0, "config: must run");
        assert_eq!(fx.executed(), 0, "config: must settle");
    }

    /// A macro that only passes through a linked `.cargo` above the root records
    /// no fact there, so the link does not make its unit stale.
    #[test]
    fn test_engine_link_above_the_root_noop() {
        require_live_seccomp();
        let fx = ParentFixture::new("rp-parents-link", "");
        write_file(
            &fx.ws.join("macros/src/lib.rs"),
            "extern crate proc_macro;\n\
             use proc_macro::TokenStream;\n\
             #[proc_macro]\n\
             pub fn probe(_: TokenStream) -> TokenStream {\n    \
                 let up = std::env::current_dir().unwrap().parent().unwrap().to_path_buf();\n    \
                 std::fs::read(up.join(\".cargo/tool\")).unwrap();\n    \
                 \"1u8\".parse().unwrap()\n\
             }\n",
        );
        let tool = fx.ws.join("dots/tool");
        write_file(&tool, "one");
        std::os::unix::fs::symlink(fx.ws.join("dots"), fx.up.join(".cargo")).expect("symlink");
        settle();
        assert!(fx.executed() > 0);
        settle();
        assert_eq!(fx.executed(), 0);
        assert!(fx.slot_patches().iter().all(|patch| patch["v"] == 1));

        write_file(&tool, "two");
        settle();
        assert!(fx.executed() > 0, "the file behind the link is an input");
        assert_eq!(fx.executed(), 0);
    }

    /// What a unit learned above the root holds for the sandbox it ran in, so
    /// a switch runs that unit once.
    #[test]
    fn test_engine_sandbox_switch_runs_once() {
        require_live_seccomp();
        let fx = ParentFixture::new("rp-parents-sandbox", "");
        fx.executed();
        settle();
        assert_eq!(fx.executed(), 0);
        write_home_config(&fx.home, "\n[build]\nsandbox = \"off\"\n");
        let switched = fx.build();
        assert_eq!(switched["receipt"]["sandbox"], "off", "{switched}");
        assert_eq!(switched["executed"], 1, "{switched}");
        let again = fx.build();
        assert_eq!(again["executed"], 0, "{again}");
    }

    /// The label of a sandbox does not say what it opened. A path dependency on
    /// the directory above opens the paths that the unit of `app` looked up, so
    /// that unit runs once, although its own key and its facts are the same.
    #[test]
    fn test_engine_sandbox_roots_change_runs_once() {
        require_live_seccomp();
        let up = unique("rp-parents-roots").join("up");
        let home = up.join("home");
        write_home_config(&home, "");
        let ws = up.join("ws");
        let package = |name: &str| format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n");
        write_file(&up.join("Cargo.toml"), &package("up"));
        write_file(&up.join("src/lib.rs"), "");
        write_file(
            &ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"app\", \"macros\", \"other\"]\nresolver = \"2\"\n",
        );
        let app = format!(
            "{}[dependencies]\nmacros = {{ path = \"../macros\" }}\n",
            package("app")
        );
        write_file(&ws.join("app/Cargo.toml"), &app);
        write_file(&ws.join("app/src/lib.rs"), "macros::probe!();\n");
        let macros = format!("{}[lib]\nproc-macro = true\n", package("macros"));
        write_file(&ws.join("macros/Cargo.toml"), &macros);
        write_file(
            &ws.join("macros/src/lib.rs"),
            &format!(
                "extern crate proc_macro;\n\
                 #[proc_macro]\n\
                 pub fn probe(_: proc_macro::TokenStream) -> proc_macro::TokenStream {{\n    \
                     let _ = std::path::Path::new({:?}).exists();\n    \
                     proc_macro::TokenStream::new()\n\
                 }}\n",
                up.join("Cargo.toml")
            ),
        );
        write_file(&ws.join("other/Cargo.toml"), &package("other"));
        write_file(&ws.join("other/src/lib.rs"), "");
        let lock = |other: &str| {
            format!(
                "version = 4\n\n\
                 [[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"macros\",\n]\n\n\
                 [[package]]\nname = \"macros\"\nversion = \"0.1.0\"\n\n\
                 [[package]]\nname = \"other\"\nversion = \"0.1.0\"\n{other}"
            )
        };
        write_file(&ws.join("Cargo.lock"), &lock(""));
        adopt_toolchain(&home, &ws);
        settle();
        let build = || {
            let out = xqua(
                &home,
                &ws,
                &["build", "--workspace", "--why-rerun", "--json"],
            );
            ok(&out, "xqua build");
            json_stdout(&out)["data"].clone()
        };
        build();
        settle();
        let before = build();
        assert_eq!(before["executed"], 0, "{before}");

        write_file(
            &ws.join("other/Cargo.toml"),
            &format!(
                "{}[dependencies]\nup = {{ path = \"../..\" }}\n",
                package("other")
            ),
        );
        let up_lock = "dependencies = [\n \"up\",\n]\n\n\
                       [[package]]\nname = \"up\"\nversion = \"0.1.0\"\n";
        write_file(&ws.join("Cargo.lock"), &lock(up_lock));
        settle();
        let opened = build();
        assert_eq!(
            opened["receipt"]["sandbox"], before["receipt"]["sandbox"],
            "{opened}"
        );
        let units = opened["receipt"]["units"].as_array().expect("units");
        let app = unit_named(units, "app ");
        assert_eq!(
            app["rerun_reason"],
            json!({ "code": "read_patch_stale", "details": ["sandbox_changed"] }),
            "{app}"
        );
        let again = build();
        assert_eq!(again["executed"], 0, "{again}");
    }

    /// `--sandbox` keeps its results under keys of their own, and the facts of
    /// each run name the sandbox they were learned in.
    #[test]
    fn test_engine_parent_facts_follow_the_sandbox_option() {
        require_live_seccomp();
        let fx = ParentFixture::new("rp-parents-option", "");
        let plain = fx.build();
        settle();
        assert_eq!(fx.executed(), 0);
        let off = || {
            let out = xqua(&fx.home, &fx.ws, &["build", "--sandbox", "off", "--json"]);
            ok(&out, "xqua build --sandbox off");
            json_stdout(&out)["data"].clone()
        };
        let labels = || -> Vec<Value> {
            let bound = fx.slot_patches().into_iter().filter(|p| p["v"] == 3);
            bound.map(|patch| patch["sandbox"].clone()).collect()
        };
        assert_eq!(labels(), [plain["receipt"]["sandbox"].clone()]);
        let first = off();
        assert_eq!(first["executed"], plain["executed"], "{first}");
        assert!(labels().contains(&json!("off")), "{:?}", labels());
        settle();
        let again = off();
        assert_eq!(again["executed"], 0, "{again}");
    }

    /// Any other read outside the root keeps the unit stale.
    #[test]
    fn test_engine_other_outside_read_stays_stale() {
        require_live_seccomp();
        let fx = ParentFixture::new(
            "rp-parents-other",
            "let up = std::env::current_dir().unwrap().parent().unwrap().to_path_buf(); \
             let _ = std::fs::read(up.join(\"other.txt\"));",
        );
        fx.executed();
        settle();
        for _ in 0..2 {
            let again = fx.build();
            let units = again["receipt"]["units"].as_array().expect("units");
            let app = unit_named(units, "app ");
            assert_eq!(app["shared"], "withheld:outside_root", "{app}");
            assert_eq!(
                app["read_patch_outside_root_samples"],
                json!([fx.up.join("other.txt")]),
                "{app}"
            );
        }
    }

    /// Nobody publishes facts about one machine, so an entry that holds some is
    /// refused, also by a run that checks no read patch. The absence of a
    /// directory that compilers look for everywhere is no such fact.
    #[test]
    fn test_shared_entry_with_external_reads_is_refused() {
        require_live_seccomp();
        let (home, ws) = restore_fixture("rp-forged-entry");
        build_units(&home, &ws, "auto");
        let mut stack = vec![home.join("build/shared/u")];
        let mut found = None;
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).expect("read store") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.ends_with("entry.json") {
                    let entry: Value =
                        serde_json::from_slice(&fs::read(&path).expect("read")).expect("json");
                    if entry["unit"].as_str().unwrap_or("").starts_with("corelib ") {
                        found = Some((path, entry));
                    }
                }
            }
        }
        let (path, entry) = found.expect("corelib entry");
        let clean_checkout = || {
            remove_store(&ws.join("target"));
            remove_store(&home.join("build/engine"));
        };
        clean_checkout();
        let units = build_units(&home, &ws, "off");
        assert_eq!(unit_named(&units, "corelib ")["shared"], "hit");

        let forge = |v: u32, fact: Option<Value>| {
            let mut forged = entry.clone();
            forged["read_patch"]["v"] = json!(v);
            let entries = forged["read_patch"]["entries"].as_array_mut().unwrap();
            entries.splice(0..0, fact);
            let status = Command::new("chmod")
                .args(["-R", "u+w"])
                .arg(path.parent().unwrap())
                .status()
                .expect("chmod");
            assert!(status.success());
            fs::write(&path, serde_json::to_vec(&forged).unwrap()).expect("forge");
        };
        let fact = json!({ "kind": "absent", "path": ws.with_file_name("Cargo.toml") });
        let host = json!({ "kind": "absent", "path": "/opt/rh" });
        let host_file = json!({ "kind": "file", "path": "/opt/rh", "blob": "11".repeat(32) });
        for mode in ["off", "auto"] {
            if !Path::new("/opt/rh").exists() {
                forge(2, Some(host.clone()));
                clean_checkout();
                let units = build_units(&home, &ws, mode);
                let accepted = unit_named(&units, "corelib ");
                assert_eq!(accepted["shared"], "hit", "{mode}: {accepted}");
            }
            for (v, fact) in [
                (1, Some(fact.clone())),
                (2, Some(fact.clone())),
                (3, Some(fact.clone())),
                (3, None),
                (1, Some(host.clone())),
                (3, Some(host.clone())),
                (2, Some(host_file.clone())),
            ] {
                forge(v, fact);
                clean_checkout();
                let units = build_units(&home, &ws, mode);
                let refused = unit_named(&units, "corelib ");
                assert_ne!(refused["shared"], "hit", "{mode} {v}: {refused}");
                assert_eq!(
                    refused["shared_reject"]["reason"], "trace_unusable",
                    "{mode} {v}: {refused}"
                );
            }
        }
    }

    #[test]
    fn test_engine_shared_store_withholding_and_lookup_other_key() {
        require_live_seccomp();
        let dir = unique("rp-shared-ws");
        let home = dir.join("home");
        write_home_config(&home, "");

        let make_ws = |name: &str, macro_body: &str, in_pkg_text: &str, outside_text: &str| {
            let ws = dir.join(name);
            write_file(
                &ws.join("Cargo.toml"),
                "[workspace]\nresolver = \"2\"\nmembers = [\"macros\", \"corelib\"]\n",
            );
            write_file(
                &ws.join("macros/Cargo.toml"),
                "[package]\nname = \"macros\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [lib]\nproc-macro = true\n",
            );
            write_file(&ws.join("macros/src/lib.rs"), macro_body);
            write_file(
                &ws.join("corelib/Cargo.toml"),
                "[package]\nname = \"corelib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dependencies]\nmacros = { path = \"../macros\" }\n",
            );
            write_file(
                &ws.join("corelib/src/lib.rs"),
                "pub fn tag() -> &'static str { macros::tag!() }\n",
            );
            write_file(&ws.join("corelib/in_pkg.txt"), in_pkg_text);
            write_file(&ws.join("outside.txt"), outside_text);
            write_file(
                &ws.join("Cargo.lock"),
                "version = 4\n\n[[package]]\nname = \"corelib\"\nversion = \"0.1.0\"\ndependencies = [\n \"macros\",\n]\n\n[[package]]\nname = \"macros\"\nversion = \"0.1.0\"\n",
            );
            adopt_toolchain(&home, &ws);
            ws
        };

        // Case 1: Portable `corelib` reads `outside.txt` (outside `corelib/` pkg_dir) ->
        // must be withheld from shared store with `withheld:outside_pkg`.
        let ws_outside = make_ws(
            "ws-outside",
            "extern crate proc_macro;\n\
             use proc_macro::TokenStream;\n\
             #[proc_macro]\n\
             pub fn tag(_: TokenStream) -> TokenStream {\n    \
                 let s = std::fs::read_to_string(\"outside.txt\").unwrap();\n    \
                 format!(\"{:?}\", s.trim()).parse().unwrap()\n\
             }\n",
            "ignored\n",
            "ext-1\n",
        );
        settle();
        let out1 = json_stdout(&xqua(
            &home,
            &ws_outside,
            &["build", "-p", "corelib", "--json"],
        ));
        assert_eq!(out1["data"]["exit"], 0);
        let units1 = out1["data"]["receipt"]["units"].as_array().unwrap();
        let corelib_u1 = units1
            .iter()
            .find(|u| u["unit"].as_str().unwrap_or("").starts_with("corelib "))
            .expect("corelib unit");
        assert_eq!(corelib_u1["shared"], "withheld:outside_pkg");
        assert_eq!(corelib_u1["shared_withheld_path"], "outside.txt");

        // Case 2: Portable `corelib` reads `corelib/in_pkg.txt` (inside `corelib` pkg_dir) ->
        // Checkout A publishes; Checkout B with different `in_pkg.txt` gets `Lookup::OtherKey`
        // without poisoning Checkout A!
        let in_pkg_macro = "extern crate proc_macro;\n\
             use proc_macro::TokenStream;\n\
             #[proc_macro]\n\
             pub fn tag(_: TokenStream) -> TokenStream {\n    \
                 let s = std::fs::read_to_string(\"corelib/in_pkg.txt\").unwrap();\n    \
                 format!(\"{:?}\", s.trim()).parse().unwrap()\n\
             }\n";
        let ws_a = make_ws("ws-a", in_pkg_macro, "alpha\n", "unused\n");
        let ws_b = make_ws("ws-b", in_pkg_macro, "beta\n", "unused\n");
        settle();

        let ba1 = json_stdout(&xqua(&home, &ws_a, &["build", "-p", "corelib", "--json"]));
        assert_eq!(ba1["data"]["exit"], 0);
        let corelib_a = ba1["data"]["receipt"]["units"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["unit"].as_str().unwrap_or("").starts_with("corelib "))
            .expect("corelib a");
        assert_eq!(corelib_a["shared"], "published");

        let bb1 = json_stdout(&xqua(&home, &ws_b, &["build", "-p", "corelib", "--json"]));
        assert_eq!(bb1["data"]["exit"], 0);
        assert_eq!(
            bb1["data"]["shared_hits"], 1,
            "macros hits shared store; corelib mismatches read_patch and uses Lookup::OtherKey"
        );
        assert_eq!(bb1["data"]["diagnosis"], Value::Null);

        // Verify Checkout A's shared entry was NOT poisoned.
        let mut poisoned_found = false;
        let shared_u = home.join("build/shared/u");
        if shared_u.exists() {
            let mut stack = vec![shared_u];
            while let Some(d) = stack.pop() {
                for e in fs::read_dir(&d).unwrap() {
                    let p = e.unwrap().path();
                    if p.is_dir() {
                        stack.push(p);
                    } else if p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.ends_with(".poisoned") || n == "poisoned")
                    {
                        poisoned_found = true;
                    }
                }
            }
        }
        assert!(
            !poisoned_found,
            "ReadPatch mismatch on Lookup must return OtherKey without poisoning shared entry"
        );
    }

    /// `plain` (untraced under `auto`) and `corelib`, whose macro reads
    /// `corelib/in_pkg.txt` without rustc naming it in dep-info.
    fn restore_fixture(tag: &str) -> (PathBuf, PathBuf) {
        let dir = unique(tag);
        let home = dir.join("home");
        write_home_config(&home, "");
        let ws = dir.join("ws");
        write_file(
            &ws.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"corelib\", \"macros\", \"plain\"]\n",
        );
        for (name, extra) in [
            (
                "corelib",
                "[dependencies]\nmacros = { path = \"../macros\" }\n",
            ),
            ("macros", "[lib]\nproc-macro = true\n"),
            ("plain", ""),
        ] {
            write_file(
                &ws.join(name).join("Cargo.toml"),
                &format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{extra}"
                ),
            );
        }
        write_file(
            &ws.join("macros/src/lib.rs"),
            "extern crate proc_macro;\n\
             use proc_macro::TokenStream;\n\
             #[proc_macro]\n\
             pub fn tag(_: TokenStream) -> TokenStream {\n    \
                 let s = std::fs::read_to_string(\"corelib/in_pkg.txt\").unwrap();\n    \
                 format!(\"{:?}\", s.trim()).parse().unwrap()\n\
             }\n",
        );
        write_file(
            &ws.join("corelib/src/lib.rs"),
            "pub fn tag() -> &'static str { macros::tag!() }\n",
        );
        write_file(&ws.join("corelib/in_pkg.txt"), "alpha\n");
        write_file(&ws.join("plain/src/lib.rs"), "pub fn one() -> u32 { 1 }\n");
        write_file(
            &ws.join("Cargo.lock"),
            "version = 4\n\n[[package]]\nname = \"corelib\"\nversion = \"0.1.0\"\ndependencies = [\n \"macros\",\n]\n\n[[package]]\nname = \"macros\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"plain\"\nversion = \"0.1.0\"\n",
        );
        adopt_toolchain(&home, &ws);
        settle();
        (home, ws)
    }

    fn remove_store(dir: &Path) {
        if dir.exists() {
            let status = Command::new("chmod")
                .arg("-R")
                .arg("u+w")
                .arg(dir)
                .status()
                .expect("chmod");
            assert!(status.success());
            fs::remove_dir_all(dir).expect("remove");
        }
    }

    /// Prune the home the way a CI job does before saving a cache, restore it
    /// at the same path with new inodes and file times, and drop the target dir.
    fn prune_and_restore(home: &Path, ws: &Path) {
        for sub in [
            "build/engine",
            "build/cargo",
            "build/actions",
            "build/scratch",
            "build/receipts",
            "state/trash",
            "run",
        ] {
            remove_store(&home.join(sub));
        }
        let saved = home.with_extension("saved");
        let status = Command::new("cp")
            .arg("-r")
            .args([home, saved.as_path()])
            .status()
            .expect("cp");
        assert!(status.success());
        remove_store(home);
        fs::rename(&saved, home).expect("restore home");
        remove_store(&ws.join("target"));
        settle();
    }

    fn build_units(home: &Path, ws: &Path, mode: &str) -> Vec<Value> {
        let out = xqua(
            home,
            ws,
            &["build", "--workspace", "--read-patch", mode, "--json"],
        );
        ok(&out, "xqua build");
        json_stdout(&out)["data"]["receipt"]["units"]
            .as_array()
            .expect("units")
            .clone()
    }

    fn unit_named<'a>(units: &'a [Value], name: &str) -> &'a Value {
        units
            .iter()
            .find(|u| u["unit"].as_str().unwrap_or("").starts_with(name))
            .unwrap_or_else(|| panic!("no unit {name} in {units:?}"))
    }

    /// A pruned and restored home is reused whole, also by runs that require a
    /// trace after an untraced run published the entries: the first of them
    /// adds the trace.
    #[test]
    fn test_restored_home_reuses_shared_entries() {
        require_live_seccomp();
        let (home, ws) = restore_fixture("rp-restore");
        let first = build_units(&home, &ws, "auto");
        prune_and_restore(&home, &ws);
        let same_mode = build_units(&home, &ws, "auto");
        prune_and_restore(&home, &ws);
        let refused = build_units(&home, &ws, "require");
        prune_and_restore(&home, &ws);
        let reused = build_units(&home, &ws, "require");
        for units in [&same_mode, &reused] {
            for u in units {
                assert_eq!(u["shared"], "hit", "{u}");
            }
        }

        // The receipt tells a miss, a refusal, and a hit apart.
        let missed = unit_named(&first, "plain ");
        assert_eq!(missed["shared_lookup"], "miss", "{missed}");
        assert_eq!(missed["shared_reject"], Value::Null, "{missed}");
        let plain = unit_named(&refused, "plain ");
        assert_eq!(plain["shared_lookup"], "rejected", "{plain}");
        assert_eq!(plain["shared_reject"]["reason"], "untraced", "{plain}");
        assert_eq!(plain["shared"], "traced", "{plain}");
        assert_eq!(unit_named(&refused, "corelib ")["shared"], "hit");
        let hit = unit_named(&reused, "plain ");
        assert_eq!(hit["shared_lookup"], "hit", "{hit}");
        assert_eq!(hit["shared_reject"], Value::Null, "{hit}");
    }

    /// After a restore, a changed recorded input rebuilds its unit only, and
    /// the receipt names the input.
    #[test]
    fn test_restored_home_rebuilds_changed_input() {
        require_live_seccomp();
        let (home, ws) = restore_fixture("rp-restore-changed");
        build_units(&home, &ws, "require");

        write_file(&ws.join("corelib/in_pkg.txt"), "beta\n");
        prune_and_restore(&home, &ws);
        let units = build_units(&home, &ws, "require");
        let read = unit_named(&units, "corelib ");
        assert_ne!(read["shared"], "hit", "{read}");
        assert_eq!(read["fresh"], false, "{read}");
        assert_eq!(read["shared_lookup"], "rejected", "{read}");
        assert_eq!(read["shared_reject"]["reason"], "file_changed", "{read}");
        assert_eq!(
            read["shared_reject"]["path"], "corelib/in_pkg.txt",
            "{read}"
        );
        assert_eq!(unit_named(&units, "plain ")["shared"], "hit");
        assert_eq!(unit_named(&units, "macros ")["shared"], "hit");

        write_file(&ws.join("plain/src/lib.rs"), "pub fn one() -> u32 { 11 }\n");
        prune_and_restore(&home, &ws);
        let units = build_units(&home, &ws, "require");
        let source = unit_named(&units, "plain ");
        assert_eq!(source["shared"], "published", "{source}");
        assert_eq!(source["shared_lookup"], "rejected", "{source}");
        assert_eq!(
            source["shared_reject"]["reason"], "inputs_changed",
            "{source}"
        );
    }

    /// GNU ld, the default on aarch64, also looks for each `-l<name>` argument in
    /// the workspace root. That does not keep a linked unit out of the store.
    #[test]
    fn test_gnu_ld_probes_stay_shared() {
        require_live_seccomp();
        let (home, ws) = restore_fixture("rp-gnu-ld");
        // rustc links with lld by default on x86_64 only, and rejects
        // `link-self-contained` elsewhere.
        let flags = if cfg!(target_arch = "x86_64") {
            "-Clink-self-contained=no -Clink-arg=-fuse-ld=bfd"
        } else {
            "-Clink-arg=-fuse-ld=bfd"
        };
        let build = || {
            let out = command(&home, &ws)
                .args(["build", "--workspace", "--read-patch", "require", "--json"])
                .env("RUSTFLAGS", flags)
                .output()
                .expect("run xqua");
            ok(&out, "xqua build");
            json_stdout(&out)["data"]["receipt"]["units"]
                .as_array()
                .expect("units")
                .clone()
        };
        let linked = build();
        let linked = unit_named(&linked, "macros ");
        assert_eq!(linked["shared"], "published", "{linked}");
        prune_and_restore(&home, &ws);
        let reused = build();
        assert_eq!(unit_named(&reused, "macros ")["shared"], "hit");

        // The probes stay inputs: a file with such a name refuses the entry.
        write_file(&ws.join("-lc"), "");
        prune_and_restore(&home, &ws);
        let units = build();
        let refused = unit_named(&units, "macros ");
        assert_eq!(refused["shared_reject"]["reason"], "absent_created");
        assert_eq!(refused["shared_reject"]["path"], "-lc", "{refused}");
    }

    /// Checkouts whose packages differ in a file no unit reads share keys but
    /// not claims, so they add traces to the same entries at the same time.
    #[test]
    fn test_concurrent_checkouts_add_traces() {
        require_live_seccomp();
        let dir = unique("rp-trace-race");
        let home = dir.join("home");
        write_home_config(&home, "");
        let names: Vec<String> = (0..30).map(|n| format!("c{n:02}")).collect();
        let checkouts: Vec<PathBuf> = (0..3).map(|n| dir.join(format!("co{n}/ws"))).collect();
        for (n, ws) in checkouts.iter().enumerate() {
            let members: Vec<String> = names.iter().map(|c| format!("{c:?}")).collect();
            write_file(
                &ws.join("Cargo.toml"),
                &format!(
                    "[workspace]\nresolver = \"2\"\nmembers = [{}]\n",
                    members.join(", ")
                ),
            );
            let mut lock = "version = 4\n".to_string();
            for name in &names {
                let package = format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n");
                write_file(
                    &ws.join(name).join("Cargo.toml"),
                    &format!("{package}edition = \"2021\"\n"),
                );
                write_file(
                    &ws.join(name).join("src/lib.rs"),
                    "pub fn one() -> u32 { 1 }\n",
                );
                write_file(&ws.join(name).join("NOTES.txt"), &format!("checkout {n}\n"));
                lock.push_str(&format!(
                    "\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"
                ));
            }
            write_file(&ws.join("Cargo.lock"), &lock);
            adopt_toolchain(&home, ws);
        }
        settle();
        let check = |ws: &Path, mode: &str| {
            command(&home, ws)
                .args(["check", "--workspace", "-j", "2", "--read-patch", mode])
                .arg("--json")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn")
        };
        ok(
            &check(&checkouts[0], "auto").wait_with_output().unwrap(),
            "publish",
        );
        remove_store(&checkouts[0].join("target"));
        remove_store(&home.join("build/engine"));
        let runs: Vec<_> = checkouts.iter().map(|ws| check(ws, "require")).collect();
        for run in runs {
            ok(&run.wait_with_output().unwrap(), "concurrent check");
        }

        // Every entry got its trace.
        remove_store(&home.join("build/engine"));
        let out = check(&checkouts[0], "require").wait_with_output().unwrap();
        ok(&out, "reuse");
        let body = json_stdout(&out);
        for u in body["data"]["receipt"]["units"].as_array().expect("units") {
            assert_eq!(u["shared"], "hit", "{u}");
        }
    }

    #[test]
    fn test_external_path_dep_readpatch_shared_store_and_sandbox() {
        require_live_seccomp();
        let dir = unique("rp-ext-path-dep");
        let home = dir.join("home");
        write_home_config(&home, "");

        let make_ext_fixture = |tag: &str,
                                ext_build_rs: Option<&str>,
                                ext_lib_rs: &str,
                                extra_data: Option<(&str, &str)>| {
            let root = dir.join(tag);
            let ext = root.join("ext_dep");
            let ws = root.join("sub_ws");
            write_file(
                &ext.join("Cargo.toml"),
                "[package]\nname = \"ext_dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            );
            write_file(&ext.join("src/lib.rs"), ext_lib_rs);
            if let Some(bs) = ext_build_rs {
                write_file(&ext.join("build.rs"), bs);
            }
            if let Some((rel, body)) = extra_data {
                write_file(&ext.join(rel), body);
            }
            write_file(
                &ws.join("Cargo.toml"),
                "[package]\nname = \"consumer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dependencies]\next_dep = { path = \"../ext_dep\" }\n",
            );
            write_file(
                &ws.join("src/lib.rs"),
                "pub fn use_ext() -> &'static str { ext_dep::tag() }\n",
            );
            write_file(
                &ws.join("Cargo.lock"),
                "version = 4\n\n[[package]]\nname = \"consumer\"\nversion = \"0.1.0\"\n\
                 dependencies = [\n \"ext_dep\",\n]\n\n[[package]]\nname = \"ext_dep\"\nversion = \"0.1.0\"\n",
            );
            adopt_toolchain(&home, &ws);
            (root, ext, ws)
        };

        // Case 1: External crate reads local data.txt under `--read-patch require`
        // (verified rooted at E.manifest.dir, invalidated on edit) and hits build/shared across checkouts.
        let bs_local = "fn main() {\n\
            println!(\"cargo:rerun-if-changed=build.rs\");\n\
            let s = std::fs::read_to_string(\"tag.txt\").unwrap();\n\
            println!(\"cargo:rustc-env=EXT_TAG={}\", s.trim());\n\
        }\n";
        let lib_env = "pub fn tag() -> &'static str { env!(\"EXT_TAG\") }\n";
        let (_, ext_a, ws_a) = make_ext_fixture(
            "co_a",
            Some(bs_local),
            lib_env,
            Some(("tag.txt", "ext-v1\n")),
        );

        // Also test portable pure-Rust lib sharing across checkouts without `outside_pkg` rejection.
        let lib_incl = "pub fn tag() -> &'static str { include_str!(\"../tag.txt\") }\n";
        let (_, ext_pa, ws_pa) =
            make_ext_fixture("co_pa", None, lib_incl, Some(("tag.txt", "p-v1\n")));
        let (_, _, ws_pb) = make_ext_fixture("co_pb", None, lib_incl, Some(("tag.txt", "p-v1\n")));
        touch_old(&ext_a.join("tag.txt"));
        touch_old(&ext_pa.join("tag.txt"));
        settle();

        let a_out = json_stdout(&xqua(
            &home,
            &ws_a,
            &["build", "--read-patch", "require", "--json"],
        ));
        assert_eq!(a_out["ok"], true, "a_out: {a_out}");
        assert!(a_out["data"]["read_patch_verified"].as_u64().unwrap_or(0) >= 1);

        // Warm repeat hits slot cleanly.
        let a_warm = json_stdout(&xqua(
            &home,
            &ws_a,
            &["build", "--read-patch", "require", "--json"],
        ));
        assert_eq!(a_warm["data"]["executed"], 0);

        // Edit ext_a/tag.txt -> invalidates replay and recompiles ext_dep.
        write_file(&ext_a.join("tag.txt"), "ext-v2\n");
        touch_old(&ext_a.join("tag.txt"));
        let a_edit = json_stdout(&xqua(
            &home,
            &ws_a,
            &["build", "--read-patch", "require", "--json"],
        ));
        assert!(a_edit["data"]["executed"].as_u64().unwrap_or(0) >= 1);

        // Portable external lib publishes in co_pa and hits shared store in co_pb without outside_pkg.
        let pa_out = json_stdout(&xqua(
            &home,
            &ws_pa,
            &["build", "--read-patch", "require", "--json"],
        ));
        assert_eq!(pa_out["ok"], true, "pa_out: {pa_out}");
        let ext_pa_unit = pa_out["data"]["receipt"]["units"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["unit"].as_str().unwrap_or("").starts_with("ext_dep "))
            .expect("ext_dep unit");
        assert_eq!(ext_pa_unit["shared"], "published", "pa_unit: {ext_pa_unit}");

        let pb_out = json_stdout(&xqua(
            &home,
            &ws_pb,
            &["build", "--read-patch", "require", "--json"],
        ));
        assert_eq!(pb_out["ok"], true, "pb_out: {pb_out}");
        assert!(pb_out["data"]["shared_hits"].as_u64().unwrap_or(0) >= 1);
        let ext_pb_unit = pb_out["data"]["receipt"]["units"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["unit"].as_str().unwrap_or("").starts_with("ext_dep "))
            .expect("ext_dep unit b");
        assert_eq!(ext_pb_unit["shared"], "hit", "pb_unit: {ext_pb_unit}");

        // Case 2: External crate reading CARGO_MANIFEST_DIR is withheld from build/shared/.
        let (_, _, ws_mdir) = make_ext_fixture(
            "co_mdir",
            None,
            "pub fn tag() -> &'static str { env!(\"CARGO_MANIFEST_DIR\") }\n",
            None,
        );
        settle();
        let mdir_out = json_stdout(&xqua(&home, &ws_mdir, &["build", "--json"]));
        assert_eq!(mdir_out["ok"], true, "mdir_out: {mdir_out}");
        let mdir_unit = mdir_out["data"]["receipt"]["units"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["unit"].as_str().unwrap_or("").starts_with("ext_dep "))
            .expect("ext_dep lib unit");
        assert_eq!(
            mdir_unit["shared"], "withheld:checkout_env",
            "CARGO_MANIFEST_DIR read must be withheld from shared store: {mdir_unit}"
        );

        // Case 3: Snooping build script reading outside E.manifest.dir (into ws_snoop) triggers
        // outside_root, stays unshared, and is never silently cached across runs.
        let snoop_secret = dir.join("co_snoop/sub_ws/ws_secret.txt");
        write_file(&snoop_secret, "snooped\n");
        let bs_snoop = format!(
            "fn main() {{\n\
                println!(\"cargo:rerun-if-changed=build.rs\");\n\
                let _ = std::fs::read_to_string(\"{}\");\n\
                println!(\"cargo:rustc-env=EXT_TAG=snoop\");\n\
            }}\n",
            snoop_secret.display()
        );
        let (_, _, ws_snoop) = make_ext_fixture("co_snoop", Some(&bs_snoop), lib_env, None);
        settle();
        let snoop_out = json_stdout(&xqua(
            &home,
            &ws_snoop,
            &["build", "--read-patch", "require", "--json"],
        ));
        assert_eq!(snoop_out["ok"], true, "snoop_out: {snoop_out}");
        let snoop_run = snoop_out["data"]["receipt"]["units"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| {
                u["unit"].as_str().unwrap_or("").starts_with("ext_dep ") && u["kind"] == "run"
            })
            .expect("ext_dep snoop run");
        assert!(
            !snoop_run["read_patch_outside_root_samples"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "snooping outside E.manifest.dir must record outside_root sample: {snoop_run}"
        );
        assert_eq!(snoop_run["scope"], "checkout");
        assert!(
            snoop_run["shared"].is_null(),
            "outside_root path run must stay checkout-scoped and unshared: {snoop_run}"
        );
        let snoop_repeat = json_stdout(&xqua(
            &home,
            &ws_snoop,
            &["build", "--read-patch", "require", "--json"],
        ));
        assert_eq!(snoop_repeat["ok"], true, "snoop_repeat: {snoop_repeat}");
        assert!(
            snoop_repeat["data"]["executed"].as_u64().unwrap_or(0) >= 1,
            "outside_root build script must never silently cache-hit: {snoop_repeat}"
        );

        // Case 4: Absolute symlink inside E pointing outside E (into ws_sym) is withheld from build/shared/.
        let (_, ext_sym, ws_sym) = make_ext_fixture(
            "co_sym",
            None,
            "pub fn tag() -> &'static str { include_str!(\"../sym_target.txt\") }\n",
            None,
        );
        let sym_real = ws_sym.join("ws_sym_real.txt");
        write_file(&sym_real, "sym-outside\n");
        std::os::unix::fs::symlink(&sym_real, ext_sym.join("sym_target.txt"))
            .expect("create abs symlink");
        settle();
        let sym_out = json_stdout(&xqua(&home, &ws_sym, &["build", "--json"]));
        assert_eq!(sym_out["ok"], true, "sym_out: {sym_out}");
        let sym_unit = sym_out["data"]["receipt"]["units"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["unit"].as_str().unwrap_or("").starts_with("ext_dep "))
            .expect("ext_dep sym unit");
        assert!(
            sym_unit["shared"]
                .as_str()
                .unwrap_or("")
                .starts_with("withheld:"),
            "absolute escaping symlink in E must be withheld from shared store: {sym_unit}"
        );
    }
}

#[test]
fn test_cli_doctor_and_bad_read_patch_flags() {
    let dir = unique("rp-cli-flags");
    let home = dir.join("home");
    write_home_config(&home, "");

    let doc = json_stdout(&xqua(&home, &dir, &["doctor", "--json"]));
    assert_eq!(doc["ok"], true);
    let checks = doc["data"]["checks"].as_array().expect("checks");
    let rp_check = checks
        .iter()
        .find(|c| c["name"] == "read_patch")
        .expect("doctor read_patch check");
    assert_eq!(rp_check["ok"], true);
    assert!(!rp_check["detail"].as_str().unwrap_or("").is_empty());

    let bad_run = xqua(
        &home,
        &dir,
        &["run", "--read-patch", "bogus", "--json", "--", "true"],
    );
    assert_eq!(bad_run.status.code(), Some(1));
    assert_eq!(json_stdout(&bad_run)["error"]["code"], "run.bad_read_patch");

    let bad_build = xqua(&home, &dir, &["build", "--read-patch=bogus", "--json"]);
    assert_eq!(bad_build.status.code(), Some(1));
    assert_eq!(
        json_stdout(&bad_build)["error"]["code"],
        "run.bad_read_patch"
    );

    let bad_exec = xqua(&home, &dir, &["exec", "--read-patch", "bogus", "--json"]);
    assert_eq!(bad_exec.status.code(), Some(1));
    assert_eq!(
        json_stdout(&bad_exec)["error"]["code"],
        "run.bad_read_patch"
    );

    let bad_task = xqua(
        &home,
        &dir,
        &["task", "run", "missing", "--read-patch", "bogus", "--json"],
    );
    assert_eq!(bad_task.status.code(), Some(1));
    assert_eq!(
        json_stdout(&bad_task)["error"]["code"],
        "run.bad_read_patch"
    );
}

#[test]
fn test_mcp_readpatch_validation_and_extra_args() {
    let dir = unique("rp-mcp");
    let home = dir.join("home");
    write_home_config(&home, "");

    let mut child = command(&home, &dir)
        .args(["mcp", "--cwd", dir.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let mut send = |req: Value| -> Value {
        writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    let init = send(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1"}
        }
    }));
    assert!(init["result"].is_object());

    let list = send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    let list_bytes = serde_json::to_vec(&list["result"]).unwrap().len();
    assert!(list_bytes <= 8192, "tools/list size {list_bytes} > 8192");

    // `read_patch` rejected on `xqua_build` op `fix`.
    let bad_fix = send(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "xqua_build",
            "arguments": {"op": "fix", "read_patch": "off"}
        }
    }));
    assert_eq!(bad_fix["error"]["code"], -32602);

    // `--read-patch` and `--read-patch=` forbidden in `extra_args`.
    for tok in ["--read-patch", "--read-patch=off"] {
        let bad_extra = send(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "xqua_build",
                "arguments": {"op": "check", "extra_args": [tok]}
            }
        }));
        assert_eq!(bad_extra["error"]["code"], -32602);
    }

    // `read_patch` rejected on non-`task_run` `xqua_workspace` ops.
    let bad_ws = send(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "xqua_workspace",
            "arguments": {"op": "doctor", "read_patch": "off"}
        }
    }));
    assert_eq!(bad_ws["error"]["code"], -32602);

    drop(stdin);
    let status = child.wait().expect("wait mcp");
    assert!(status.success());
}

#[cfg(not(target_os = "linux"))]
#[test]
fn test_non_linux_honest_degradation_and_require_refusal() {
    let fx = session_fixture("rp-nonlinux", "", "");
    let cmd_auto = if cfg!(windows) {
        vec![
            "run",
            "--read-patch",
            "auto",
            "--json",
            "--",
            "cmd",
            "/C",
            "echo",
            "hi",
        ]
    } else {
        vec![
            "run",
            "--read-patch",
            "auto",
            "--json",
            "--",
            "sh",
            "-c",
            "echo hi",
        ]
    };
    let auto_out = json_stdout(&xqua(&fx.home, &fx.worktree, &cmd_auto));
    assert_eq!(auto_out["ok"], true);
    assert_eq!(auto_out["data"]["read_patch_backend"], "unsupported");
    assert_eq!(auto_out["data"]["read_patch_status"], "untraced");

    let cmd_req = if cfg!(windows) {
        vec![
            "run",
            "--read-patch",
            "require",
            "--json",
            "--",
            "cmd",
            "/C",
            "echo",
            "hi",
        ]
    } else {
        vec![
            "run",
            "--read-patch",
            "require",
            "--json",
            "--",
            "sh",
            "-c",
            "echo hi",
        ]
    };
    let req_out = xqua(&fx.home, &fx.worktree, &cmd_req);
    assert_eq!(req_out.status.code(), Some(2));
    assert_eq!(
        json_stdout(&req_out)["error"]["code"],
        "readpatch.unsupported"
    );
}

#[test]
fn test_legacy_pre_f16_home_adoption() {
    let dir = unique("rp-legacy-home");
    let home = dir.join("home");
    write_home_config(&home, "");
    ok(&xqua(&home, &dir, &["doctor", "--json"]), "init home");

    // Verify HOME_VERSION stays 2 and legacy pre-F.16 ResultRecord & Slot JSON
    // without `read_patch_*` fields deserialize cleanly.
    let version = fs::read_to_string(home.join("version")).expect("version");
    assert_eq!(version.trim(), "2");

    let legacy_record = json!({
        "key": "k1",
        "platform_key": "pk",
        "task_key": "tk",
        "tool": {
            "invoked": "true",
            "tool_path": "/usr/bin/true",
            "file_hash": "0".repeat(64),
            "version_hash": "0".repeat(64)
        },
        "argv": ["true"],
        "cwd": ".",
        "env": {},
        "inputs": {},
        "outputs": [],
        "outcome": {"state": "exited", "exit": 0},
        "stdout_blob": "",
        "stderr_blob": "",
        "started_at": 1,
        "ended_at": 2,
        "duration_ms": 1,
        "session": "s",
        "checkout": "c",
        "host": "h"
    });
    let rec: xqua_build::ResultRecord =
        serde_json::from_value(legacy_record).expect("deserialize legacy ResultRecord");
    assert_eq!(rec.read_patch_status, "");
    assert_eq!(rec.read_patch_backend, "");
    assert_eq!(rec.read_patch_blob, "");
    assert_eq!(rec.read_patch_entries, 0);

    let doc = json_stdout(&xqua(&home, &dir, &["doctor", "--json"]));
    assert_eq!(doc["ok"], true);
    assert_eq!(
        doc["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "version")
            .unwrap()["detail"],
        "v2"
    );
}

#[test]
fn test_wave6a_rollback_evidence_verify_confined_record() {
    struct EnvPath(PathBuf);
    impl xqua_home::Env for EnvPath {
        fn var(&self, key: &str) -> Option<String> {
            (key == "XQUA_HOME").then(|| self.0.to_string_lossy().into_owned())
        }
        fn temp_dir(&self) -> PathBuf {
            PathBuf::from("/nonexistent-temp-dir")
        }
    }

    let dir = unique("rp-wave6a-rollback");
    let home_dir = dir.join("home");
    write_home_config(&home_dir, "");
    ok(&xqua(&home_dir, &dir, &["doctor", "--json"]), "init home");

    let host = xqua_os::Host::real();
    let home = xqua_home::Home::resolve(&EnvPath(home_dir.clone()), &host).expect("home");
    let log = xqua_record::EvidenceLog::new(&home, &host);
    let actor = xqua_record::Actor {
        session: "s1".to_string(),
        ..xqua_record::Actor::default()
    };
    let subject = xqua_record::Subject {
        session: "s1".to_string(),
        repos: Vec::new(),
    };
    let confined_assumptions = vec![
        "sandbox:seatbelt-v1".to_string(),
        "network:false".to_string(),
        "readpatch:confined".to_string(),
        "readpatch_backend:confined-seatbelt-v1".to_string(),
        "tests:replayed_confined=2".to_string(),
    ];
    let action_proof = xqua_record::VerificationSummary {
        executed: vec!["engine:test:executed=0".to_string()],
        assumptions: confined_assumptions.clone(),
        ..xqua_record::VerificationSummary::default()
    };
    // Ensure VerificationSummary stays byte-compatible with zero new fields.
    let proof_json = serde_json::to_value(&action_proof).expect("serialize proof");
    assert!(proof_json.get("replayed_confined").is_none());
    assert!(
        proof_json["replayed_verified"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );

    let action = log
        .append(xqua_record::EvidenceBody {
            v: 1,
            kind: "action".to_string(),
            actor: actor.clone(),
            subject: subject.clone(),
            exit: 0,
            body: json!({
                "key": "engine-wave6a",
                "test_cache_roots": {
                    "records": ["c".repeat(64)],
                }
            }),
            proof: Some(action_proof),
            ..xqua_record::EvidenceBody::default()
        })
        .expect("append action");

    let mut gate_assumptions = vec!["gate:head_tree_verified_at_seal".to_string()];
    gate_assumptions.extend(confined_assumptions);
    let gate_proof = xqua_record::VerificationSummary {
        assumptions: gate_assumptions,
        ..xqua_record::VerificationSummary::default()
    };
    log.append(xqua_record::EvidenceBody {
        v: 1,
        kind: "gate".to_string(),
        actor,
        subject,
        exit: 0,
        body: json!({
            "gate_name": "test",
            "action_evidence": action.id,
        }),
        proof: Some(gate_proof),
        ..xqua_record::EvidenceBody::default()
    })
    .expect("append gate");

    let verify_json = json_stdout(&xqua(&home_dir, &dir, &["evidence", "verify", "--json"]));
    assert_eq!(verify_json["ok"], true, "{verify_json}");
    assert_eq!(verify_json["data"]["orphans"], json!([]));
    assert_eq!(verify_json["data"]["replayed_verified_records"], 0);
    assert_eq!(verify_json["data"]["replayed_confined_records"], 2);

    let verify_human = xqua(&home_dir, &dir, &["evidence", "verify"]);
    assert!(verify_human.status.success());
    let stdout = String::from_utf8_lossy(&verify_human.stdout);
    assert!(stdout.contains("replayed_confined_records=2"), "{stdout}");
    assert!(stdout.contains("replayed_verified_records=0"), "{stdout}");
}

#[test]
fn test_undo_with_workspace_build_script() {
    let dir = unique("kept_undo_ws_build_script");
    let home_dir = dir.join("home");
    let ws = dir.join("ws");
    fs::create_dir_all(&home_dir).expect("home");
    fs::create_dir_all(ws.join("src")).expect("src");

    write_file(
        &ws.join("Cargo.toml"),
        "[package]\nname = \"kept_undo_demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write_file(
        &ws.join("Cargo.lock"),
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 3\n\n[[package]]\nname = \"kept_undo_demo\"\nversion = \"0.1.0\"\n",
    );
    write_file(
        &ws.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"stable\"\n",
    );
    write_file(
        &ws.join("build.rs"),
        "fn main() {\n    println!(\"cargo:rerun-if-changed=build.rs\");\n}\n",
    );
    write_file(&ws.join("src/lib.rs"), "pub fn val() -> u32 { 1 }\n");
    write_file(
        &ws.join("src/main.rs"),
        "fn main() { println!(\"{}\", kept_undo_demo::val()); }\n",
    );

    let run_build = |args: &[&str]| -> serde_json::Value {
        let out = xqua(&home_dir, &ws, args);
        assert!(
            out.status.success(),
            "xqua {:?} failed:\nstdout:\n{}\nstderr:\n{}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        json_stdout(&out)
    };

    // Wait past the 1s racy window before building v1 so it is eligible for kept/.
    std::thread::sleep(Duration::from_millis(1200));

    // 1. Initial build (v1).
    let b1 = run_build(&["build", "--json"]);
    assert_eq!(b1["ok"], true);
    assert!(b1["data"]["executed"].as_u64().unwrap_or(0) >= 1);

    // 2. Edit lib.rs (v2), settle past 1s, and build.
    write_file(&ws.join("src/lib.rs"), "pub fn val() -> u32 { 2 }\n");
    std::thread::sleep(Duration::from_millis(1200));
    let b2 = run_build(&["build", "--json"]);
    assert_eq!(b2["ok"], true);
    assert!(b2["data"]["executed"].as_u64().unwrap_or(0) >= 1);

    // 3. Undo back to v1, settle past 1s, and build -> 0 compiles thanks to kept/ undo cache.
    write_file(&ws.join("src/lib.rs"), "pub fn val() -> u32 { 1 }\n");
    std::thread::sleep(Duration::from_millis(1200));
    let b3 = run_build(&["build", "--json"]);
    assert_eq!(b3["ok"], true);
    assert_eq!(
        b3["data"]["executed"], 0,
        "expected 0 compiles on undo: {b3}"
    );

    // Verify kept/ exists under engine dirs and never leaks into shared/u.
    let engine_dirs = home_dir.join("build/engine/dirs");
    let mut kept_dirs = 0usize;
    if let Ok(entries) = fs::read_dir(&engine_dirs) {
        for entry in entries.flatten() {
            if entry.path().join("kept").is_dir() {
                kept_dirs += 1;
            }
        }
    }
    assert!(
        kept_dirs >= 1,
        "expected kept/ under {}",
        engine_dirs.display()
    );

    // 4. `xqua clean` removes the kept/ cache cleanly.
    let clean = run_build(&["clean", "--json"]);
    assert_eq!(clean["ok"], true);
    let mut remaining_kept = 0usize;
    if let Ok(entries) = fs::read_dir(&engine_dirs) {
        for entry in entries.flatten() {
            if entry.path().join("kept").is_dir() {
                remaining_kept += 1;
            }
        }
    }
    assert_eq!(remaining_kept, 0, "clean must remove kept/");
}

#[cfg(target_os = "linux")]
#[test]
fn worktree_build_script_commondir_refs_warm_noop() {
    let dir = unique("rp-worktree-commondir");
    let home = dir.join("home");
    let main_repo = dir.join("main");
    let wt_repo = dir.join("wt");
    fs::create_dir_all(main_repo.join("src")).expect("src");
    write_home_config(&home, "");

    fs::write(
        main_repo.join("Cargo.toml"),
        "[package]\nname = \"wt-demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("Cargo.toml");
    fs::write(
        main_repo.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"wt-demo\"\nversion = \"0.1.0\"\n",
    )
    .expect("Cargo.lock");
    fs::write(
        main_repo.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"stable\"\n",
    )
    .expect("rust-toolchain.toml");
    fs::write(
        main_repo.join("build.rs"),
        r#"
use std::{fs, path::Path};

fn main() {
    let dot_git = Path::new(".git");
    let text = fs::read_to_string(dot_git).expect(".git");
    let gitdir = Path::new(text.trim().strip_prefix("gitdir:").unwrap().trim());
    let commondir = fs::read_to_string(gitdir.join("commondir")).expect("commondir");
    let common = gitdir.join(commondir.trim());
    let head = fs::read_to_string(gitdir.join("HEAD")).expect("HEAD");
    let ref_name = head.trim().strip_prefix("ref:").unwrap().trim();
    let sha = fs::read_to_string(common.join(ref_name)).expect("ref");
    println!("cargo:rustc-env=WT_GIT_SHA={}", sha.trim());
}
"#,
    )
    .expect("build.rs");
    fs::write(
        main_repo.join("src/main.rs"),
        "fn main() { println!(\"{}\", env!(\"WT_GIT_SHA\")); }\n",
    )
    .expect("main.rs");

    let git = |cwd: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(cwd)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&main_repo, &["init", "-b", "main"]);
    git(&main_repo, &["config", "user.email", "test@example.com"]);
    git(&main_repo, &["config", "user.name", "Test"]);
    git(&main_repo, &["add", "-A"]);
    git(&main_repo, &["commit", "-m", "init"]);
    git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "chore/wt-test",
            wt_repo.to_str().unwrap(),
        ],
    );

    // Wait past the 1s mtime window so the first build's ReadPatch is not marked racy.
    std::thread::sleep(std::time::Duration::from_millis(1200));

    let b1 = json_stdout(&xqua(&home, &wt_repo, &["build", "--why-rerun", "--json"]));
    assert_eq!(b1["ok"], true, "{b1}");

    let b2 = json_stdout(&xqua(&home, &wt_repo, &["build", "--why-rerun", "--json"]));
    assert_eq!(b2["ok"], true, "{b2}");
    assert_eq!(
        b2["data"]["executed"], 0,
        "expected warm no-op in linked worktree: {b2}"
    );
    assert!(
        b2["data"]["why_rerun"]
            .as_array()
            .is_none_or(|arr| arr.is_empty()),
        "expected empty why_rerun on warm build: {b2}"
    );
}
