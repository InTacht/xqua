//! Process tests for capacity grants of the native
//! engine through the real binary and the real rustc 1.97.1, and the bench
//! harness report. Every home and workspace lives under the cargo target
//! dir; no test reads ambient `XQUA_HOME`.

// These tests drive the real rustc and cargo 1.97.1 for Linux x86_64 and
// compare against that toolchain's exact behaviour. On any other target the
// file compiles to nothing, so the suite reports zero tests there.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

use serde_json::Value;
use xqua_eco_rust::lock::CargoLock;

const BIN: &str = env!("CARGO_BIN_EXE_xqua");
const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";

// ---- process helpers

fn command(home: &Path, cwd: &Path) -> Command {
    let mut command = Command::new(BIN);
    command
        .current_dir(cwd)
        .env("XQUA_HOME", home)
        // Fixture toolchains sit in the scratch directory beside the home.
        .env("XQUA_TRUSTED_TOOLCHAINS", home.parent().expect("scratch"))
        .env_remove("XQUA_IN_SUITE")
        .env_remove("XQUA_IN_ACTION")
        .env_remove("XQUA_ACTION_KEY")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_JOBS");
    command
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, text).expect("write");
}

/// Sources written in the last second are racy (the compile-window rule
/// leaves no slot), so a fixture settles before an engine run.
fn settle() {
    std::thread::sleep(Duration::from_millis(1100));
}

fn real_tool(name: &str) -> PathBuf {
    let output = Command::new("rustup")
        .args(["which", name, "--toolchain", TOOLCHAIN])
        .output()
        .expect("rustup which");
    assert!(output.status.success(), "rustup which {name}");
    PathBuf::from(String::from_utf8_lossy(&output.stdout).trim())
}

/// A path toolchain under `dir` whose `bin/rustc` is the shell script
/// `body`; `bin/cargo` and `bin/rustdoc` are the real 1.97.1 binaries.
fn hook_toolchain(dir: &Path, body: &str) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).expect("bin");
    write(&bin.join("rustc"), body);
    std::fs::set_permissions(bin.join("rustc"), std::fs::Permissions::from_mode(0o755))
        .expect("chmod");
    symlink(real_tool("cargo"), bin.join("cargo")).expect("cargo link");
    symlink(real_tool("rustdoc"), bin.join("rustdoc")).expect("rustdoc link");
    dir.to_path_buf()
}

struct Fx {
    dir: PathBuf,
    home: PathBuf,
    ws: PathBuf,
}

/// A workspace of `libs` independent path libs `l0..` and one bin `app`
/// over all of them. No registry package, so nothing is fetched.
fn fixture(tag: &str, libs: usize) -> Fx {
    let dir = xqua_test_support::scratch(tag);
    let home = dir.join("home");
    // The probe rustc counts jobs by creating files in `live/`, outside every
    // unit output directory. Landlock would deny that, so this fixture opts out.
    write(
        &home.join("config.toml"),
        "[gc]\ngrace_secs = 0\n\n[daemon]\nenabled = false\n[build]\nsandbox = \"off\"\n",
    );
    let ws = dir.join("ws");
    let names: Vec<String> = (0..libs).map(|i| format!("l{i}")).collect();
    let members: Vec<String> = names.iter().map(|n| format!("\"{n}\", ")).collect();
    write(
        &ws.join("Cargo.toml"),
        &format!(
            "[workspace]\nmembers = [{}\"app\"]\nresolver = \"2\"\n",
            members.concat()
        ),
    );
    let manifest = |name: &str, deps: &str| {
        format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\n{deps}"
        )
    };
    let mut lock = String::from(
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n",
    );
    let mut deps = String::new();
    let mut calls = Vec::new();
    for name in &names {
        write(&ws.join(name).join("Cargo.toml"), &manifest(name, ""));
        write(
            &ws.join(name).join("src/lib.rs"),
            "pub fn one() -> u32 {\n    1\n}\n",
        );
        deps.push_str(&format!("{name} = {{ path = \"../{name}\" }}\n"));
        lock.push_str(&format!(" \"{name}\",\n"));
        calls.push(format!("{name}::one()"));
    }
    lock.push_str("]\n");
    for name in &names {
        lock.push_str(&format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"
        ));
    }
    write(&ws.join("app/Cargo.toml"), &manifest("app", &deps));
    write(
        &ws.join("app/src/main.rs"),
        &format!(
            "fn main() {{\n    println!(\"{{}}\", {});\n}}\n",
            calls.join(" + ")
        ),
    );
    let canonical = CargoLock::parse(lock.as_bytes())
        .expect("fixture lock")
        .serialize()
        .expect("serialize");
    std::fs::write(ws.join("Cargo.lock"), canonical).expect("lock");
    Fx { dir, home, ws }
}

fn use_toolchain(fx: &Fx, toolchain: &Path) {
    write(
        &fx.ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\npath = \"{}\"\n", toolchain.display()),
    );
}

/// Run the engine, killing it after `limit`: a hung run fails the test
/// instead of the suite.
fn engine_within(fx: &Fx, args: &[&str], env: &[(&str, &str)], limit: Duration) -> Output {
    let mut child = command(&fx.home, &fx.ws)
        .args(args)
        .arg("--json")
        .envs(env.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn xqua");
    let pid = child.id().to_string();
    let started = Instant::now();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
        if done_rx.recv_timeout(limit).is_err() {
            let _ = Command::new("kill").args(["-KILL", &pid]).status();
            return true;
        }
        false
    });
    let mut stdout = Vec::new();
    let mut err = Vec::new();
    let mut out_pipe = child.stdout.take().expect("stdout");
    let mut err_pipe = child.stderr.take().expect("stderr");
    let err_reader = std::thread::spawn(move || {
        let _ = std::io::Read::read_to_end(&mut err_pipe, &mut err);
        err
    });
    let _ = std::io::Read::read_to_end(&mut out_pipe, &mut stdout);
    let status = child.wait().expect("wait");
    let _ = done_tx.send(());
    let killed = watchdog.join().expect("watchdog");
    let output = Output {
        status,
        stdout,
        stderr: err_reader.join().expect("stderr reader"),
    };
    assert!(
        !killed,
        "xqua {args:?} did not end within {limit:?} (ran {:?}):\n{}",
        started.elapsed(),
        stderr(&output)
    );
    output
}

fn engine(fx: &Fx, args: &[&str]) -> Output {
    engine_within(fx, args, &[], Duration::from_secs(300))
}

fn data(output: &Output) -> Value {
    let text = String::from_utf8_lossy(&output.stdout);
    let value: Value = serde_json::from_str(text.trim())
        .unwrap_or_else(|e| panic!("not JSON ({e}): {text}\n{}", stderr(output)));
    value["data"].clone()
}

fn assert_exit(output: &Output, code: i32, what: &str) {
    let text = stderr(output);
    assert_eq!(output.status.code(), Some(code), "{what}:\n{text}");
    // A grant that outlives its dispatch ends the run `engine.grant_leak`.
    assert!(!text.contains("engine.grant_leak"), "{what}:\n{text}");
}

// ---- Compile capacity

/// `check -j 4` over 8 independent libs keeps exactly 4 rustc running, never
/// 5, in the steady state too: the earlier rule reached 4 only until
/// the unit holding the implicit token finished, then ran 3. Each lib's
/// rustc registers itself in `live/` and logs how many are registered. The
/// first 4 (wave 1) compile once all 4 are registered; the 4 that start
/// after them (wave 2) compile only once all 4 of wave 2 are registered (or
/// 20 s passed), so reaching 4 never depends on how long a compile takes.
#[test]
fn test_engine_j4_reaches_four() {
    let fx = fixture("e2q-j4", 8);
    let live = fx.dir.join("live");
    std::fs::create_dir_all(&live).expect("live");
    let counts = fx.dir.join("counts");
    let body = format!(
        "#!/bin/sh\nd={dir}\ncase \" $* \" in *\" --crate-name l\"[0-7]\" \"*)\n  if [ -e $d/reached1 ]; then w=2; else w=1; fi\n  : > $d/live/$w-$$\n  i=0\n  while [ ! -e $d/reached$w ] && [ $i -lt 400 ]; do\n    ls $d/live | wc -l >> $d/counts\n    if [ $(ls $d/live | grep -c \"^$w-\") -ge 4 ]; then : > $d/reached$w; fi\n    sleep 0.05\n    i=$((i + 1))\n  done\n  ls $d/live | wc -l >> $d/counts\n  {real} \"$@\"\n  code=$?\n  rm -f $d/live/$w-$$\n  exit $code\n  ;;\nesac\nexec {real} \"$@\"\n",
        dir = fx.dir.display(),
        real = real_tool("rustc").display()
    );
    use_toolchain(&fx, &hook_toolchain(&fx.dir.join("tc"), &body));
    settle();
    let started = Instant::now();
    let out = engine(&fx, &["check", "-j", "4"]);
    let elapsed = started.elapsed();
    assert_exit(&out, 0, "check -j 4");
    assert_eq!(data(&out)["executed"], 9, "{}", data(&out));
    let seen: Vec<u32> = std::fs::read_to_string(&counts)
        .expect("counts")
        .lines()
        .map(|line| line.trim().parse().expect("count"))
        .collect();
    let max = seen.iter().max().copied().unwrap_or(0);
    assert_eq!(max, 4, "-j 4 must reach 4 concurrent rustc and never 5");
    assert!(
        fx.dir.join("reached2").exists() && elapsed < Duration::from_secs(15),
        "the last 4 libs never ran 4 at once ({elapsed:?}, {} samples, last {:?})",
        seen.len(),
        seen.last()
    );
}

/// The most rustc that `check` with `args` runs at once in a home with these
/// `[jobs]` keys. Every lib waits until `want` of them run, or 3 s.
fn most_at_once(tag: &str, jobs: &str, args: &[&str], want: u64) -> u64 {
    let fx = fixture(tag, want as usize);
    let config = fx.home.join("config.toml");
    let base = std::fs::read_to_string(&config).expect("config");
    write(&config, &format!("[jobs]\n{jobs}\n{base}"));
    let live = fx.dir.join("live");
    std::fs::create_dir_all(&live).expect("live");
    let body = format!(
        "#!/bin/sh\nd={dir}\ncase \" $* \" in *\" --crate-name l\"[0-9]*)\n  : > $d/live/$$\n  i=0\n  while [ $(ls $d/live | wc -l) -lt {want} ] && [ $i -lt 60 ]; do\n    sleep 0.05\n    i=$((i + 1))\n  done\n  ls $d/live | wc -l >> $d/counts\n  sleep 0.2\n  {real} \"$@\"\n  code=$?\n  rm -f $d/live/$$\n  exit $code\n  ;;\nesac\nexec {real} \"$@\"\n",
        dir = fx.dir.display(),
        real = real_tool("rustc").display()
    );
    use_toolchain(&fx, &hook_toolchain(&fx.dir.join("tc"), &body));
    settle();
    let out = engine(&fx, &[&["check"], args].concat());
    assert_exit(&out, 0, "check");
    std::fs::read_to_string(fx.dir.join("counts"))
        .expect("counts")
        .lines()
        .map(|line| line.trim().parse().expect("count"))
        .max()
        .expect("a lib ran")
}

/// `-j` above the default number of jobs really runs that many units at once,
/// so it also raises the slots that all runs of a home share. A limit the user
/// wrote is a hard cap.
#[test]
fn test_explicit_jobs_above_memory_limit() {
    let pair = "cpu = 1024\nmem_bytes = 8589934592\nmem_per_job = 2147483648\n";
    let default = xqua_home::default_job_memory(xqua_os::usable_memory()) >> 31;
    // On a machine with very much memory this would need too many processes.
    if default <= 32 {
        let more = default + 2;
        let jobs = more.to_string();
        assert_eq!(most_at_once("jobs-raise", pair, &["-j", &jobs], more), more);
    }
    let user = "cpu = 1024\nmem_bytes = 8589934593\nmem_per_job = 2147483648\n";
    assert_eq!(most_at_once("jobs-cap", user, &["-j", "6"], 6), 4);
    assert_eq!(most_at_once("jobs-lower", pair, &["-j", "2"], 4), 2);
}

/// Every way a dispatch ends returns its grant: the run then ends with its
/// own exit code, never `engine.grant_leak` and never a hang. Here: success,
/// a failed unit, a cancelled unit, and a result store failure. The paths
/// that need the shared store (satisfied from the store, fetched, deferred
/// on a busy claim) end the same way in `shared_cache.rs`
/// (`test_shared_two_checkouts_equal`, `test_shared_claim_defer`), where a
/// kept grant fails the unit's next dispatch.
#[test]
fn test_engine_grant_paths_release() {
    let fx = fixture("e2q-paths", 2);
    let ctl = fx.dir.join("ctl");
    std::fs::create_dir_all(&ctl).expect("ctl");
    let body = format!(
        "#!/bin/sh\ncase \" $* \" in *\" --crate-name l0 \"*)\n  if [ -e {ctl}/sleep ]; then touch {ctl}/started; sleep 60; fi\n  ;;\nesac\nexec {real} \"$@\"\n",
        ctl = ctl.display(),
        real = real_tool("rustc").display()
    );
    use_toolchain(&fx, &hook_toolchain(&fx.dir.join("tc"), &body));
    settle();
    let lib = fx.ws.join("l0/src/lib.rs");
    let good = std::fs::read_to_string(&lib).expect("lib");

    assert_exit(&engine(&fx, &["build", "-j", "2"]), 0, "first build");

    // A failed unit.
    write(&lib, &format!("{good}fn broken( {{}}\n"));
    settle();
    assert_exit(&engine(&fx, &["build", "-j", "2"]), 101, "compile error");

    // A cancelled unit.
    write(&lib, &format!("{good}// cancelled\n"));
    settle();
    write(&ctl.join("sleep"), "");
    let child = command(&fx.home, &fx.ws)
        .args(["build", "-j", "2", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn xqua");
    let deadline = Instant::now() + Duration::from_secs(120);
    while !ctl.join("started").exists() {
        assert!(Instant::now() < deadline, "l0 never started");
        std::thread::sleep(Duration::from_millis(50));
    }
    let status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("kill");
    assert!(status.success());
    assert_exit(&child.wait_with_output().expect("wait"), 130, "SIGINT");
    std::fs::remove_file(ctl.join("sleep")).expect("rm sleep");

    // A result store failure: the pack dir refuses the record.
    let packs = fx.home.join("cas/packs");
    let pack_files: Vec<PathBuf> = std::fs::read_dir(&packs)
        .expect("packs")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "pack"))
        .collect();
    assert!(!pack_files.is_empty(), "no pack in {}", packs.display());
    let set_mode = |mode: u32| {
        for path in &pack_files {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        }
    };
    set_mode(0o444);
    let refused = engine(&fx, &["build", "-j", "2"]);
    set_mode(0o644);
    assert_exit(&refused, 2, "store failure");
    let text = stderr(&refused);
    assert!(
        text.contains("error[cas.pack_append]: l0 0.1.0 (lib)"),
        "the store failure did not fail l0:\n{text}"
    );

    // Nothing was left behind: the same checkout builds.
    let last = engine(&fx, &["build", "-j", "2"]);
    assert_exit(&last, 0, "last build");
    assert_eq!(data(&last)["exit"], 0, "{}", data(&last));
}

/// A worker that panics still ends its unit, so the run fails
/// `engine.worker_panic` instead of waiting forever for the unit's event.
#[cfg(feature = "test-hooks")]
#[test]
fn test_engine_worker_panic_ends_run() {
    let fx = fixture("e2q-panic", 2);
    write(
        &fx.ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    settle();
    let out = engine_within(
        &fx,
        &["build", "-j", "2"],
        &[
            ("XQUA_TEST_HOOKS", "1"),
            ("XQUA_TEST_WORKER_PANIC", "l0/src/lib.rs"),
        ],
        Duration::from_secs(120),
    );
    assert_exit(&out, 4, "worker panic");
    assert!(
        stderr(&out).contains("engine.worker_panic"),
        "{}",
        stderr(&out)
    );
    // The hook off: the same checkout builds, so no lock or grant stayed.
    assert_exit(
        &engine(&fx, &["build", "-j", "2"]),
        0,
        "build after the panic",
    );
}

// ---- Bench report

/// The harness report (`scripts/bench/report.py`) judges a cold
/// workload on its quiet pairs alone: the fsync probe never
/// filters the verdict, and the probe-gated and ungated medians are
/// reported beside it.
#[test]
fn test_bench_report_disk_gate_is_diagnostic() {
    let dir = xqua_test_support::scratch("e2q-report");
    let report = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/bench/report.py");
    let pair = |engine: u32, quiet: bool, before: u32, after: u32| {
        serde_json::json!({
            "workload": "cold-check", "engine_ms": engine, "cargo_ms": 1000, "first": "engine",
            "quiet": quiet, "idle": 90, "bo": 0, "executed": 1,
            "fsync_before_us": before, "fsync_after_us": after,
            "disk_ok": before < 5000, "disk_after_ok": after < 5000,
        })
        .to_string()
    };
    // 9 quiet pairs with a fast disk at 1.10 x, 5 quiet pairs with a slow
    // disk at 2.00 x, 1 pair that was not quiet.
    let mut lines: Vec<String> = (0..9).map(|_| pair(1100, true, 2000, 2100)).collect();
    lines.extend((0..5).map(|_| pair(2000, true, 9000, 2000)));
    lines.push(pair(5000, false, 1000, 8000));
    let run = |lines: &[String]| -> Value {
        let pairs = dir.join("pairs.ndjson");
        std::fs::write(&pairs, lines.join("\n") + "\n").expect("pairs");
        let out = Command::new("python3")
            .arg("-I")
            .arg(&report)
            .arg(&pairs)
            .arg("cold-check")
            .output()
            .expect("python3");
        assert!(out.status.success(), "{}", stderr(&out));
        serde_json::from_slice::<Value>(&out.stdout).expect("report JSON")["cold-check"].clone()
    };
    let w = run(&lines);
    // Judged on all 14 quiet pairs: median engine 1100 of 14 is 1100.
    assert_eq!(w["judged_on"], "quiet", "{w}");
    assert_eq!(
        (&w["quiet_pairs"], &w["total_pairs"]),
        (&14.into(), &15.into()),
        "{w}"
    );
    assert_eq!(
        (&w["engine_median"], &w["ratio"]),
        (&1100.into(), &"1.100".into()),
        "{w}"
    );
    assert_eq!(w["verdict"], "PASS", "{w}");
    assert_eq!(w["disk_gated"]["pairs"], 9, "{w}");
    assert_eq!(w["disk_gated"]["ratio"], "1.100", "{w}");
    assert_eq!(w["ungated"]["pairs"], 15, "{w}");
    assert_eq!(w["excluded"]["not_quiet"], 1, "{w}");
    assert_eq!(w["excluded"]["disk_before"], 5, "{w}");
    assert_eq!(w["disk_after_slow"], 1, "{w}");
    assert_eq!(w["pairs"][0]["fsync_before_us"], 2000, "{w}");
    assert_eq!(w["pairs"][0]["fsync_after_us"], 2100, "{w}");

    // The slow-disk pairs count against the bar: 5 fast and 9 slow quiet
    // pairs fail it although every probe-gated pair is at 1.10 x.
    let mut slow: Vec<String> = (0..5).map(|_| pair(1100, true, 2000, 2000)).collect();
    slow.extend((0..9).map(|_| pair(2000, true, 9000, 9000)));
    let w = run(&slow);
    assert_eq!(w["verdict"], "FAIL", "{w}");
    assert_eq!(w["ratio"], "2.000", "{w}");
    assert_eq!(w["disk_gated"]["ratio"], "1.100", "{w}");
    assert_eq!(w["disk_gated"]["conclusive"], false, "{w}");

    // Fewer than 8 quiet pairs is INCONCLUSIVE whatever the disk says.
    let mut few: Vec<String> = (0..7).map(|_| pair(1100, true, 2000, 2000)).collect();
    few.extend((0..9).map(|_| pair(1100, false, 2000, 2000)));
    assert_eq!(run(&few)["verdict"], "INCONCLUSIVE");
}
