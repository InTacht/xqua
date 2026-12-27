//! An edit compiles once, although the edited file is young, and a file that changes
//! while the compiler runs is never stored under the wrong hash. The rule is in
//! `docs/build-engine.md`, "Compile-window rule".

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime},
};

use serde_json::Value;
use xqua_test_support::MappedFile;

mod common;
use common::{command, ok_json, write};

const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";
const APP: &str = "app 0.1.0 (bin app)";
const MAIN: &str = "mod part;\nfn main() {\n    println!(\"{}\", part::VALUE);\n}\n";
/// Expands to nothing, slowly.
const SLOW: &str = "#[proc_macro]\npub fn slow(_: proc_macro::TokenStream) -> proc_macro::TokenStream {\n    std::thread::sleep(std::time::Duration::from_millis(1500));\n    proc_macro::TokenStream::new()\n}\n";

fn part(value: u32) -> String {
    format!("pub const VALUE: u32 = {value:04};\n")
}

/// A project whose first build is done. Its rustc waits in `ctl` when asked to.
struct Fx {
    home: PathBuf,
    ws: PathBuf,
    ctl: PathBuf,
    read_patch: &'static str,
}

impl Fx {
    /// `None` where the tests do not run on ext4: every young file is racy there.
    fn new(tag: &str) -> Option<Self> {
        Self::with(tag, "auto", &[])
    }

    /// Other or more files than usual.
    fn with(tag: &str, read_patch: &'static str, files: &[(&str, &str)]) -> Option<Self> {
        let mut fx = Self::unbuilt(tag, MAIN, "", "");
        fx.read_patch = read_patch;
        for (name, text) in files {
            write(&fx.ws.join(name), text);
        }
        let dir = std::fs::File::open(&fx.ws).expect("ws");
        if not_on_ext4(&dir) {
            eprintln!("skipped: {} is not on ext4", fx.ws.display());
            return None;
        }
        fx.first_build();
        Some(fx)
    }

    /// With a macro in its dependencies the unit is traced.
    fn traced(tag: &str) -> Self {
        let main = format!("slow::slow!();\n{MAIN}");
        let fx = Self::unbuilt(
            tag,
            &main,
            "[dependencies]\nslow = { path = \"slow\" }\n",
            "dependencies = [\n \"slow\",\n]\n",
        );
        write(
            &fx.ws.join("slow/Cargo.toml"),
            "[package]\nname = \"slow\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[lib]\nproc-macro = true\n",
        );
        write(&fx.ws.join("slow/src/lib.rs"), SLOW);
        let lock = fx.ws.join("Cargo.lock");
        let text = std::fs::read_to_string(&lock).expect("lock");
        write(
            &lock,
            &format!("{text}\n[[package]]\nname = \"slow\"\nversion = \"0.1.0\"\n"),
        );
        fx.first_build();
        let data = fx.build();
        assert_eq!(data["receipt"]["read_patch_verified"], 1, "{data}");
        fx
    }

    fn unbuilt(tag: &str, main: &str, dependencies: &str, locked: &str) -> Self {
        let dir = common::canonical(&xqua_test_support::scratch(tag));
        let (home, ctl) = (dir.join("home"), dir.join("ctl"));
        // A folder of its own: tests create others next to `dir` at any time.
        let ws = dir.join("in/ws");
        write(
            &home.join("config.toml"),
            "[daemon]\nenabled = false\n[build]\nsandbox = \"off\"\n",
        );
        std::fs::create_dir_all(&ctl).expect("ctl");
        let bin = dir.join("tc/bin");
        std::fs::create_dir_all(&bin).expect("bin");
        let real = |tool: &str| {
            let out = Command::new("rustup")
                .args(["which", tool, "--toolchain", TOOLCHAIN])
                .output()
                .expect("rustup which");
            assert!(out.status.success(), "rustup which {tool}");
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        for tool in ["cargo", "rustdoc"] {
            symlink(real(tool), bin.join(tool)).expect("link");
        }
        if locked.is_empty() {
            let body = format!(
                "#!/bin/sh\nc={ctl}\ncase \" $* \" in *\" --crate-name app \"*)\n  if [ -e $c/hold ]; then\n    touch $c/started; while [ ! -e $c/go ]; do sleep 0.01; done\n    {real} \"$@\"; rc=$?\n    touch $c/compiled; while [ ! -e $c/end ]; do sleep 0.01; done\n    exit $rc\n  fi\n;;\nesac\nexec {real} \"$@\"\n",
                ctl = ctl.display(),
                real = real("rustc")
            );
            write(&bin.join("rustc"), &body);
            std::fs::set_permissions(bin.join("rustc"), PermissionsExt::from_mode(0o755))
                .expect("chmod");
        } else {
            symlink(real("rustc"), bin.join("rustc")).expect("link");
        }
        write(
            &ws.join("rust-toolchain.toml"),
            &format!("[toolchain]\npath = \"{}\"\n", dir.join("tc").display()),
        );
        write(
            &ws.join("Cargo.toml"),
            &format!(
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n{dependencies}"
            ),
        );
        write(
            &ws.join("Cargo.lock"),
            &format!("version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n{locked}"),
        );
        write(&ws.join("src/main.rs"), main);
        write(&ws.join("src/part.rs"), &part(1));
        Self {
            home,
            ws,
            ctl,
            read_patch: "auto",
        }
    }

    fn first_build(&self) {
        std::thread::sleep(Duration::from_millis(1100));
        self.build();
        self.expect_next(1, 0);
        std::thread::sleep(Duration::from_millis(1100));
    }

    fn part(&self) -> PathBuf {
        self.ws.join("src/part.rs")
    }

    fn command(&self) -> Command {
        let mut command = command(&self.home, &self.ws);
        command
            .env("XQUA_TRUSTED_TOOLCHAINS", self.home.parent().expect("dir"))
            .args(["build", "--json", "--read-patch", self.read_patch])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn build(&self) -> Value {
        ok_json(&self.command().output().expect("run xqua"), "build")["data"].clone()
    }

    fn app(&self) -> u32 {
        let app = self.ws.join("target/debug/app");
        let out = Command::new(app).output().expect("run app");
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        text.parse().expect("a number")
    }

    /// The next build runs `units` units, and the program prints `value`.
    fn expect_next(&self, value: u32, units: u64) {
        let data = self.build();
        assert_eq!(self.app(), value, "{data}");
        assert_eq!(data["executed"], units, "{data}");
    }

    /// Build, calling `before` when the compiler was started and has not read
    /// anything, and `after` when it is done and has not ended.
    fn build_with(&self, before: impl FnOnce(), after: impl FnOnce()) -> Value {
        for name in ["started", "go", "compiled", "end"] {
            let _ = std::fs::remove_file(self.ctl.join(name));
        }
        let flag = |name: &str| write(&self.ctl.join(name), "");
        flag("hold");
        let child = self.command().spawn().expect("spawn xqua");
        self.wait_for("started");
        before();
        flag("go");
        self.wait_for("compiled");
        after();
        flag("end");
        let out = child.wait_with_output().expect("wait");
        std::fs::remove_file(self.ctl.join("hold")).expect("release");
        ok_json(&out, "build")["data"].clone()
    }

    /// Build a traced unit, calling `during` while its macro sleeps.
    fn build_with_macro(&self, during: impl FnOnce()) -> Value {
        let start = SystemTime::now();
        let child = self.command().spawn().expect("spawn xqua");
        let clocks = self.ws.join("target/.xqua-engine/clock");
        let started = || {
            let mut files = std::fs::read_dir(&clocks).expect("clocks").flatten();
            files.any(|file| {
                let written = file.metadata().and_then(|meta| meta.modified());
                let worker = file.file_name().to_string_lossy().contains("-w");
                worker && written.is_ok_and(|time| time > start)
            })
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        while !started() {
            assert!(Instant::now() < deadline, "no unit started");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(300));
        during();
        let out = child.wait_with_output().expect("wait");
        ok_json(&out, "build")["data"].clone()
    }

    fn wait_for(&self, name: &str) {
        let deadline = Instant::now() + Duration::from_secs(120);
        while !self.ctl.join(name).exists() {
            assert!(Instant::now() < deadline, "{name} never appeared");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// The unit ran, its result is used, and nothing was stored: the build after it
    /// compiles again and has `value`.
    fn assert_refused(&self, data: &Value, value: u32) {
        self.assert_unit_refused(APP, data, value);
    }

    fn assert_unit_refused(&self, name: &str, data: &Value, value: u32) {
        assert_eq!(named(data, name)["racy"], true, "{data}");
        let next = self.build();
        assert_eq!(named(&next, name)["fresh"], false, "{next}");
        assert_eq!(self.app(), value, "{next}");
    }

    fn swap(&self, one: &str, other: &str) {
        let at = |name: &str| self.ws.join(name);
        std::fs::rename(at(one), at("away")).expect("away");
        std::fs::rename(at(other), at(one)).expect("in");
        std::fs::rename(at("away"), at(other)).expect("out");
    }

    /// Another `src`, with `value`.
    fn other_folder(&self, value: u32) {
        write(&self.ws.join("other/main.rs"), MAIN);
        write(&self.ws.join("other/part.rs"), &part(value));
    }
}

fn unit(data: &Value) -> &Value {
    named(data, APP)
}

fn named<'a>(data: &'a Value, name: &str) -> &'a Value {
    let units = data["receipt"]["units"].as_array().expect("units");
    units.iter().find(|u| u["unit"] == name).expect(name)
}

/// Write a file that stays young by its times, however long the start of xqua takes.
fn write_ahead(path: &Path, text: &str) {
    write(path, text);
    set_ahead(path);
}

fn set_ahead(path: &Path) {
    let file = std::fs::File::options().write(true).open(path);
    let ahead = SystemTime::now() + Duration::from_secs(3600);
    file.expect("open").set_modified(ahead).expect("touch");
}

fn not_on_ext4(dir: &std::fs::File) -> bool {
    xqua_os::quiet_dir(dir).expect("fstatfs").is_none()
}

fn ctime(path: &Path) -> (i64, i64) {
    let meta = std::fs::metadata(path).expect("stat");
    (meta.ctime(), meta.ctime_nsec())
}

/// The number in `part.rs`, changed through a mapping.
struct Mapped(MappedFile);

impl Mapped {
    /// `None` without Python.
    fn new(path: &Path) -> Option<Self> {
        MappedFile::new(path).map(Self)
    }

    fn store(&mut self, value: u32) {
        self.0.store(23, &format!("{value:04}"));
    }
}

#[test]
fn test_edit_compiles_once() {
    let Some(fx) = Fx::new("once") else { return };
    for value in 2..5 {
        write(&fx.part(), &part(value));
        fx.expect_next(value, 1);
        fx.expect_next(value, 0);
    }
}

/// An editor writes a new file and renames it, which makes the folder young too. The
/// unit is traced, so the folder is an input where the trace works.
#[test]
fn test_atomic_save_compiles_once() {
    let Some(_) = Fx::new("save-probe") else {
        return;
    };
    let fx = Fx::traced("save");
    for value in 2..4 {
        write(&fx.ws.join("src/.part.new"), &part(value));
        std::fs::rename(fx.ws.join("src/.part.new"), fx.part()).expect("rename");
        fx.expect_next(value, 1);
        fx.expect_next(value, 0);
    }
}

#[test]
fn test_mapped_a_b_a_is_refused() {
    let Some(fx) = Fx::new("mapped") else { return };
    let Some(mut mapped) = Mapped::new(&fx.part()) else {
        return;
    };
    mapped.store(2);
    set_ahead(&fx.part());
    let stamp = ctime(&fx.part());
    let mapped = std::cell::RefCell::new(mapped);
    let store = |value| mapped.borrow_mut().store(value);
    let data = fx.build_with(|| store(3), || store(2));
    assert_eq!(ctime(&fx.part()), stamp, "no store moved the time");
    assert_eq!(fx.app(), 3);
    fx.assert_refused(&data, 2);
}

#[test]
fn test_written_a_b_a_is_refused() {
    let Some(fx) = Fx::new("written") else { return };
    write_ahead(&fx.part(), &part(2));
    let mtime = std::fs::metadata(fx.part()).expect("stat").modified();
    let data = fx.build_with(
        || write(&fx.part(), &part(3)),
        || {
            write(&fx.part(), &part(2));
            let file = std::fs::File::options().write(true).open(fx.part());
            let file = file.expect("open");
            file.set_modified(mtime.expect("mtime")).expect("touch");
        },
    );
    assert_eq!(fx.app(), 3);
    fx.assert_refused(&data, 2);
}

/// The bytes of a write that was stamped before the start land after the compiler
/// read the file. The writer still has it open.
#[test]
fn test_late_bytes_of_an_open_writer_are_refused() {
    let Some(fx) = Fx::new("late-bytes") else {
        return;
    };
    let Some(mut mapped) = Mapped::new(&fx.part()) else {
        return;
    };
    mapped.store(2);
    set_ahead(&fx.part());
    let data = fx.build_with(|| (), || mapped.store(3));
    assert_eq!(fx.app(), 2);
    fx.assert_refused(&data, 3);
}

/// The hash caches keep their second: a change right after the end is found, also when
/// it leaves every time as it was.
#[test]
fn test_late_change_is_not_trusted_by_next_build() {
    let Some(fx) = Fx::new("late") else { return };
    for round in 0..5 {
        let value = 10 * (round + 1);
        write(&fx.part(), &part(value));
        fx.expect_next(value, 1);
        write(&fx.part(), &part(value + 1));
        fx.expect_next(value + 1, 1);
        fx.expect_next(value + 1, 0);
        fx.expect_next(value + 1, 0);
    }
    let Some(mut mapped) = Mapped::new(&fx.part()) else {
        return;
    };
    // With the usual times a slow build finds an old file, whose mapped stores go
    // unnoticed. The second round keeps the file young.
    for (first, ahead) in [(100, false), (200, true)] {
        // The kernel may write the page back between the two stores. The second one
        // then moves the time and proves nothing, so it starts over with new values.
        let unmoved = (0..10)
            .map(|attempt| first + 2 * attempt)
            .find_map(|value| {
                let start = Instant::now();
                mapped.store(value);
                if ahead {
                    set_ahead(&fx.part());
                }
                fx.build();
                let stamp = ctime(&fx.part());
                mapped.store(value + 1);
                (ctime(&fx.part()) == stamp).then_some((value + 1, start))
            });
        let (value, start) = unmoved.expect("every second store moved the time");
        if !ahead && start.elapsed() >= Duration::from_secs(1) {
            eprintln!("the build with the usual times was too slow");
            continue;
        }
        for _ in 0..2 {
            fx.build();
            assert_eq!(fx.app(), value, "ahead: {ahead}");
        }
    }
}

#[test]
fn test_folder_swap_is_refused() {
    let Some(fx) = Fx::new("swap") else { return };
    fx.other_folder(5);
    for young in [false, true] {
        if young {
            write(&fx.part(), &part(3));
        } else {
            // Only `main.rs` is new to the unit; `part.rs` is an old input.
            write(&fx.part(), &part(2));
            std::thread::sleep(Duration::from_millis(1100));
        }
        let value = if young { 3 } else { 2 };
        let there_and_back = fx.build_with(|| fx.swap("src", "other"), || fx.swap("src", "other"));
        assert_eq!(fx.app(), 5, "the compiler read the other folder");
        fx.assert_refused(&there_and_back, value);
        std::thread::sleep(Duration::from_millis(1100));
    }
    // An old folder that comes and stays.
    write(&fx.part(), &part(4));
    std::thread::sleep(Duration::from_millis(1100));
    let stays = fx.build_with(|| (), || fx.swap("src", "other"));
    assert_eq!(fx.app(), 4);
    fx.assert_refused(&stays, 5);
}

#[test]
fn test_link_change_is_refused() {
    let Some(fx) = Fx::new("link") else { return };
    fx.other_folder(5);
    std::fs::rename(fx.ws.join("src"), fx.ws.join("real")).expect("rename");
    let point = |target: &str| {
        let _ = std::fs::remove_file(fx.ws.join("src"));
        symlink(target, fx.ws.join("src")).expect("link");
    };
    point("real");
    std::thread::sleep(Duration::from_millis(1100));
    fx.build();
    write(&fx.ws.join("real/part.rs"), &part(2));
    std::thread::sleep(Duration::from_millis(1100));
    let data = fx.build_with(|| point("other"), || point("real"));
    assert_eq!(fx.app(), 5, "the compiler followed the other link");
    fx.assert_refused(&data, 2);
}

/// The same for a traced unit. Nobody can hold its compiler without being an input, so
/// the macro sleeps. The trace names `src`, whose own times show the swap, but no folder
/// above the project.
#[test]
fn test_folder_swap_in_a_traced_unit_is_refused() {
    let Some(probe) = Fx::new("swap-probe") else {
        return;
    };
    drop(probe);
    let fx = Fx::traced("swap-traced");
    let dir = fx.home.parent().expect("dir");
    let swaps: [(u32, &dyn Fn()); 2] = [
        (2, &|| {
            fx.other_folder(5);
            fx.swap("src", "other");
            fx.swap("src", "other");
        }),
        (3, &|| {
            std::fs::rename(dir.join("in"), dir.join("away")).expect("away");
            std::fs::rename(dir.join("away"), dir.join("in")).expect("back");
        }),
    ];
    for (value, swap) in swaps {
        write(&fx.part(), &part(value));
        let data = fx.build_with_macro(swap);
        fx.assert_refused(&data, value);
        std::thread::sleep(Duration::from_millis(1100));
    }
}

/// A build script reads two files and deletes one before it ends. The package tree is
/// hashed without that file, so only a trace, or the times of the other, show it.
#[test]
fn test_file_deleted_by_a_script_is_refused() {
    const SCRIPT: &str = "app 0.1.0 (build-script run)";
    let files = [
        (
            "src/main.rs",
            "fn main() {\n    println!(\"{}\", env!(\"SUM\"));\n}\n",
        ),
        (
            "build.rs",
            "fn main() {\n    let read = |name| std::fs::read_to_string(name).map_or(0, |n| n.trim().parse::<u32>().unwrap());\n    let (a, b) = (read(\"a.txt\"), read(\"b.txt\"));\n    println!(\"cargo:rustc-env=SUM={}\", a + b);\n    if a == 2 {\n        let _ = std::fs::remove_file(\"b.txt\");\n    }\n}\n",
        ),
        ("a.txt", "1"),
        ("b.txt", "0"),
    ];
    for read_patch in ["off", "auto"] {
        let tag = format!("script-{read_patch}");
        let Some(fx) = Fx::with(&tag, read_patch, &files) else {
            return;
        };
        write(&fx.ws.join("b.txt"), "10");
        std::thread::sleep(Duration::from_millis(1100));
        fx.build();
        assert_eq!(fx.app(), 11);
        write_ahead(&fx.ws.join("a.txt"), "2");
        let data = fx.build();
        assert_eq!(fx.app(), 12, "the script read both files");
        fx.assert_unit_refused(SCRIPT, &data, 2);
    }
}

/// The dep-info names a file that is gone when the compiler ends.
#[test]
fn test_file_deleted_during_a_compile_is_refused() {
    let main = format!("const _: &str = include_str!(\"gone.txt\");\n{MAIN}");
    let files = [("src/main.rs", main.as_str()), ("src/gone.txt", "")];
    let Some(fx) = Fx::with("deleted", "auto", &files) else {
        return;
    };
    let gone = fx.ws.join("src/gone.txt");
    for young in [true, false] {
        write(&gone, "");
        std::thread::sleep(Duration::from_millis(1100));
        fx.build();
        if young {
            write_ahead(&fx.part(), &part(2));
        } else {
            write(&fx.part(), &part(3));
            std::thread::sleep(Duration::from_millis(1100));
        }
        let data = fx.build_with(|| (), || std::fs::remove_file(&gone).expect("remove"));
        assert_eq!(unit(&data)["racy"], true, "young: {young}: {data}");
        let next = fx.command().output().expect("run xqua");
        assert!(!next.status.success(), "young: {young}: stored without it");
    }
}

/// A macro can read and delete a file that nothing but a trace shows.
#[test]
fn test_untraced_macro_keeps_one_second() {
    if Fx::new("macro-probe").is_none() {
        return;
    }
    let mut fx = Fx::traced("macro-off");
    for (read_patch, racy) in [("auto", false), ("off", true)] {
        fx.read_patch = read_patch;
        write_ahead(&fx.part(), &part(2 + u32::from(racy)));
        let data = fx.build();
        assert_eq!(unit(&data)["racy"], racy, "{read_patch}: {data}");
    }
}

/// Tasks and test results take no looks: an input that is young by its times is racy,
/// although the last result names it and it stands still.
#[test]
fn test_tasks_and_tests_keep_one_second() {
    let files = [
        ("data.txt", "1"),
        (
            "tests/rt.rs",
            "#[test]\nfn reads() {\n    std::fs::read_to_string(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/data.txt\")).unwrap();\n}\n",
        ),
        (
            "xqua.toml",
            "[workspace]\nschema = 1\nname = \"w\"\nmembers = []\n\n[[tasks]]\nname = \"copy\"\nargv = [\"sh\", \"-c\", \"cat data.txt > out.txt\"]\ninputs = [\"data.txt\"]\noutputs = [\"out.txt\"]\n",
        ),
    ];
    let Some(fx) = Fx::with("others", "auto", &files) else {
        return;
    };
    let run = |args: &[&str]| {
        let mut command = command(&fx.home, &fx.ws);
        command
            .env("XQUA_TRUSTED_TOOLCHAINS", fx.home.parent().expect("dir"))
            // It names a folder outside the project, which withholds a test result.
            .env_remove("LD_LIBRARY_PATH");
        let out = command.args(args).arg("--json").output().expect("run xqua");
        ok_json(&out, args[0])["data"].clone()
    };
    let replays = || {
        let tests = run(&["test"]);
        let reports = tests["tests"]["suite_reports"].as_array().expect("suites");
        let suite = reports.iter().find(|r| r["suite"] == "app::test:rt");
        let task = run(&["task", "run", "copy"]);
        [
            suite.expect("rt")["status"] == "replayed_verified",
            task["waves"][0]["tasks"][0]["replayed"] == true,
        ]
    };
    replays();
    std::thread::sleep(Duration::from_millis(1100));
    replays();
    assert_eq!(replays(), [true, true], "nothing changed");
    write_ahead(&fx.ws.join("data.txt"), "2");
    for _ in 0..2 {
        assert_eq!(replays(), [false, false], "young");
    }
}

/// What the last result does not name is young without a look. The other file is known.
#[test]
fn test_unnamed_young_input_is_racy() {
    let Some(fx) = Fx::new("unnamed") else { return };
    write_ahead(&fx.ws.join("src/new.rs"), "pub const NEW: u32 = 7;\n");
    write(
        &fx.ws.join("src/part.rs"),
        "#[path = \"new.rs\"]\nmod new;\npub const VALUE: u32 = new::NEW;\n",
    );
    let data = fx.build();
    fx.assert_refused(&data, 7);
}

/// A file that appears next to an old input is no reason to compile again.
#[test]
fn test_file_created_in_source_folder() {
    let Some(fx) = Fx::new("created") else { return };
    write(&fx.part(), &part(2));
    std::thread::sleep(Duration::from_millis(1100));
    let data = fx.build_with(|| write(&fx.ws.join("src/notes.txt"), "x"), || ());
    assert_eq!(unit(&data)["racy"], false, "{data}");
    fx.expect_next(2, 0);
}

/// Edits at random moments of a build. `EDIT_RACE_ROUNDS` sets how many.
#[test]
fn test_random_writer_never_stale() {
    let Some(fx) = Fx::new("random") else { return };
    let rounds = std::env::var("EDIT_RACE_ROUNDS").map_or(10, |n| n.parse().expect("a number"));
    let mut seed = 1u64;
    let mut random = |below: u64| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 33) % below
    };
    let edit = |value: u32, how: u64| match how {
        0 => write(&fx.part(), &part(value)),
        1 => {
            write(&fx.ws.join("src/part.new"), &part(value));
            std::fs::rename(fx.ws.join("src/part.new"), fx.part()).expect("rename");
        }
        _ => {
            let mut file = std::fs::File::options().write(true).open(fx.part());
            let file = file.as_mut().expect("open");
            file.write_all(part(value).as_bytes()).expect("write");
        }
    };
    // Up to a little after the end of a build that compiles.
    write(&fx.part(), &part(2));
    let start = Instant::now();
    fx.expect_next(2, 1);
    let longest = start.elapsed().as_millis() as u64 * 5 / 4;
    let mut again = 0;
    let mut round = 0;
    // On a busy machine, every edit of a few rounds can miss the compiler.
    while round < rounds || (again == 0 && round < rounds * 10) {
        let value = 1000 + (round * 2) % 8000;
        edit(value, random(3));
        let child = fx.command().spawn().expect("spawn xqua");
        std::thread::sleep(Duration::from_millis(random(longest)));
        edit(value + 1, random(3));
        let _ = child.wait_with_output().expect("wait");
        for _ in 0..2 {
            let data = fx.build();
            assert_eq!(fx.app(), value + 1, "round {round}: {data}");
            again += data["executed"].as_u64().expect("executed");
        }
        round += 1;
    }
    eprintln!("rounds={round} longest={longest}ms compiles in the two builds after={again}");
    assert!(again > 0, "no edit came after the start of a compiler");
}
