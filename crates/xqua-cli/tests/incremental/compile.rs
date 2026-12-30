//! When a crate is compiled incrementally, and the one repeat after a failure.

use std::{
    io::{BufRead, BufReader, Read},
    process::{Child, ChildStderr, Stdio},
    time::Duration,
};

use serde_json::json;

use super::*;

/// The mark of no crate: only the run is on.
pub(super) const AUTO: &str = "nothing";
const BUILD: [&str; 3] = ["build", "--workspace", "--json"];
const OTHER_BOOT: &str = "66666666-7777-4888-8999-000000000000";
const INCREMENTAL: &str = "fallback:incremental";

/// What `base` says, in a module of its own, so that an edit beside it keeps its object.
fn say(word: &str) -> String {
    format!("pub fn who() -> &'static str {{\n    \"{word}\"\n}}\n")
}

fn beside(n: u32) -> String {
    format!("mod say;\npub use say::who;\npub fn n() -> u32 {{\n    {n}\n}}\n")
}

/// `base`, `mid` on it, the program `app` on that, which also asks the macro `mac` for the
/// text of `data.txt`, and `other` beside them. A file `slow` makes the macro sleep, and
/// with a file `peek` it says whether it can read the folder that is named there.
pub(super) fn small(ws: &Path) {
    let files = [
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"app\", \"base\", \"mac\", \"mid\", \"other\"]\n"
                .to_string(),
        ),
        (
            "Cargo.lock",
            lock(&[
                ("app", &["mac", "mid"]),
                ("base", &[]),
                ("mac", &[]),
                ("mid", &["base"]),
                ("other", &[]),
            ]),
        ),
        ("data.txt", "data".to_string()),
        ("base/Cargo.toml", manifest("base", "")),
        ("base/src/lib.rs", beside(0)),
        ("base/src/say.rs", say("zero")),
        ("mac/Cargo.toml", manifest("mac", "[lib]\nproc-macro = true\n")),
        (
            "mac/src/lib.rs",
            r#"use proc_macro::TokenStream;

#[proc_macro]
pub fn data(_: TokenStream) -> TokenStream {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let root = std::path::Path::new(&dir).parent().unwrap();
    let read = |name: &str| std::fs::read_to_string(root.join(name));
    if let Ok(ms) = read("slow") {
        std::thread::sleep(std::time::Duration::from_millis(ms.trim().parse().unwrap()));
    }
    let text = match read("peek") {
        Ok(dir) if std::fs::read_dir(dir.trim()).is_ok() => "seen".to_string(),
        Ok(_) => "denied".to_string(),
        Err(_) => read("data.txt").unwrap(),
    };
    format!("{:?}", text.trim()).parse().unwrap()
}
"#
            .to_string(),
        ),
        (
            "mid/Cargo.toml",
            manifest("mid", "[dependencies]\nbase = { path = \"../base\" }\n"),
        ),
        (
            "mid/src/lib.rs",
            "pub fn who() -> &'static str {\n    base::who()\n}\n".to_string(),
        ),
        (
            "app/Cargo.toml",
            manifest(
                "app",
                "[features]\nloud = []\n[dependencies]\nmac = { path = \"../mac\" }\nmid = { path = \"../mid\" }\n",
            ),
        ),
        ("app/src/main.rs", main("")),
        ("other/Cargo.toml", manifest("other", "")),
        ("other/src/lib.rs", "pub fn n() -> u32 {\n    1\n}\n".to_string()),
    ];
    commit_workspace(ws, &files);
}

fn main(more: &str) -> String {
    format!("{more}fn main() {{\n    println!(\"{{}} {{}}\", mid::who(), mac::data!());\n}}\n")
}

impl Fx {
    fn small(tag: &str) -> Self {
        let fx = Self::empty(tag);
        small(&fx.ws);
        fx
    }

    /// `base` was built twice after its first build, so it has a filled folder.
    fn warm(tag: &str) -> Self {
        let fx = Self::small(tag);
        fx.build();
        fx.edit("one");
        fx.build();
        fx.edit("two");
        let built = fx.build();
        assert_eq!(unit(&built, BASE)["placement"], INCREMENTAL, "{built}");
        fx
    }

    fn put(&self, name: &str, text: &str) {
        write(&self.ws.join(name), text);
    }

    fn edit(&self, word: &str) {
        self.put("base/src/say.rs", &say(word));
    }

    fn auto(&self, args: &[&str]) -> Command {
        self.hooked_command(args, AUTO, "")
    }

    fn build(&self) -> Value {
        data(&mut self.auto(&BUILD))
    }

    fn says(&self, text: &str) {
        assert_eq!(self.program(&self.ws), text);
    }

    /// The engine directory of the checkout.
    fn engine(&self) -> PathBuf {
        let dirs = std::fs::read_dir(self.home.join("build/engine/dirs")).expect("dirs");
        let mut dirs = dirs.map(|entry| entry.expect("entry").path());
        let dir = dirs.next().expect("an engine directory");
        assert!(dirs.next().is_none(), "one engine directory");
        dir
    }

    /// The folders of `name`, or of all crates.
    fn folders(&self, name: &str) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let incr_root = self.engine().join("debug/incr");
        for lane in ["build", "check", "clippy"] {
            let Ok(dirs) = std::fs::read_dir(incr_root.join(lane)) else {
                continue;
            };
            for entry in dirs.flatten() {
                let dir = entry.path();
                let found = dir.file_name().expect("name").to_string_lossy();
                if dir.is_dir() && found.starts_with(name) {
                    out.push(dir);
                }
            }
        }
        out
    }

    fn folder(&self, name: &str) -> PathBuf {
        let folders = self.folders(name);
        assert_eq!(folders.len(), 1, "{folders:?}");
        folders[0].clone()
    }

    /// Fill the files in the engine directory that `picked` accepts with zeros, as a
    /// power loss can.
    fn zero(&self, picked: impl Fn(&Path) -> bool) -> usize {
        self.damage(picked, |bytes| bytes.fill(0))
    }

    /// Change those files. Their times in `statcache` are as if nothing had happened.
    fn damage(&self, picked: impl Fn(&Path) -> bool, change: impl Fn(&mut [u8])) -> usize {
        use std::os::unix::fs::MetadataExt;

        use xqua_cas::slab::{
            SLAB_MAGIC, SlabKind, SlabReader, SlabWriter, decode_slab, encode_slab,
        };

        #[derive(Clone)]
        struct ScEntry {
            dev: u64,
            ino: u64,
            size: u64,
            mtime_ns: i128,
            ctime_ns: i128,
            blob: String,
            hashed_at_ns: i128,
        }

        let cache = self.engine().join("debug/statcache");
        let mut entries: std::collections::BTreeMap<String, ScEntry> = std::fs::read(&cache)
            .ok()
            .and_then(|bytes| {
                if bytes.starts_with(&SLAB_MAGIC) {
                    let body = decode_slab(&bytes, SlabKind::StatCache)?;
                    let mut r = SlabReader::new(body);
                    let count = usize::try_from(r.read_u32()?).ok()?;
                    let mut map = std::collections::BTreeMap::new();
                    for _ in 0..count {
                        let path = r.read_str()?.to_string();
                        let dev = r.read_u64()?;
                        let ino = r.read_u64()?;
                        let size = r.read_u64()?;
                        let mtime_ns = r.read_i128()?;
                        let ctime_ns = r.read_i128()?;
                        let blob = r.read_str()?.to_string();
                        let hashed_at_ns = r.read_i128()?;
                        map.insert(
                            path,
                            ScEntry {
                                dev,
                                ino,
                                size,
                                mtime_ns,
                                ctime_ns,
                                blob,
                                hashed_at_ns,
                            },
                        );
                    }
                    r.is_empty().then_some(map)
                } else {
                    None
                }
            })
            .unwrap_or_default();
        let mut found = Vec::new();
        files_below(&self.engine(), &mut found);
        found.retain(|path| picked(path));
        for path in &found {
            let mut bytes = std::fs::read(path).expect("read");
            change(&mut bytes);
            std::fs::write(path, bytes).expect("write");
            let stat = std::fs::metadata(path).expect("stat");
            if let Some(entry) = entries.get_mut(path.to_str().expect("path")) {
                let ns = |secs: i64, nanos: i64| (secs as i128) * 1_000_000_000 + (nanos as i128);
                entry.mtime_ns = ns(stat.mtime(), stat.mtime_nsec());
                entry.ctime_ns = ns(stat.ctime(), stat.ctime_nsec());
                // Long after the write, so that the time says something.
                entry.hashed_at_ns = (stat.mtime() as i128 + 60) * 1_000_000_000;
            }
        }
        let mut w = SlabWriter::new();
        w.write_u32(u32::try_from(entries.len()).expect("count"));
        for (path, e) in &entries {
            w.write_str(path);
            w.write_u64(e.dev);
            w.write_u64(e.ino);
            w.write_u64(e.size);
            w.write_i128(e.mtime_ns);
            w.write_i128(e.ctime_ns);
            w.write_str(&e.blob);
            w.write_i128(e.hashed_at_ns);
        }
        let encoded = encode_slab(SlabKind::StatCache, &w.into_bytes());
        std::fs::write(&cache, encoded).expect("statcache");
        found.len()
    }

    fn zero_objects(&self, name: &str) {
        let folder = self.folder(name);
        let zeroed = self.zero(|path| {
            path.starts_with(&folder) && path.extension().is_some_and(|ext| ext == "o")
        });
        assert!(zeroed > 0, "no object in {}", folder.display());
    }

    /// Fill the program with zeros, where it was linked to.
    fn zero_program(&self) {
        let deps = self.engine().join("debug/deps");
        let zeroed = self.zero(|path| {
            let name = path.file_name().expect("name").to_string_lossy();
            path.starts_with(&deps) && name.starts_with("app-") && !name.contains('.')
        });
        assert_eq!(zeroed, 1);
    }
}

fn files_below(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            files_below(&path, found);
        } else {
            found.push(path);
        }
    }
}

fn is_empty(dir: &Path) -> bool {
    std::fs::read_dir(dir).expect("dir").next().is_none()
}

fn data(cmd: &mut Command) -> Value {
    let out = cmd.output().expect("run xqua");
    ok_json(&out, &format!("{cmd:?}"))["data"].clone()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

const NOTE: &str = "failed in an incremental build; building once more without it";

/// The run was repeated because of `label`, and nothing is local any more.
fn repeated(data: &Value, label: &str) {
    let incremental = &data["receipt"]["incremental"];
    assert_eq!(incremental["on"], false, "{data}");
    assert_eq!(incremental["why"], "repeat", "{data}");
    assert_eq!(incremental["repeat"]["unit"], label, "{data}");
    for unit in data["receipt"]["units"].as_array().expect("units") {
        assert_eq!(unit["origin"], "clean", "{unit}");
    }
}

fn first_error(data: &Value) -> &str {
    let repeat = &data["receipt"]["incremental"]["repeat"];
    repeat["first_error"].as_str().expect("text")
}

fn not_repeated(out: &Output) -> Value {
    let data = common::first_json(out)["data"].clone();
    let incremental = &data["receipt"]["incremental"];
    assert_eq!(incremental["repeat"], Value::Null, "{data}");
    assert!(!stderr(out).contains(NOTE), "{}", stderr(out));
    data
}

#[test]
fn test_first_edit_clean_then_incremental() {
    let fx = Fx::small("incr-edits");
    let first = fx.build();
    assert_eq!(
        first["receipt"]["incremental"],
        json!({"on": true, "why": null, "repeat": null})
    );
    assert!(fx.folders("").is_empty());

    fx.edit("one");
    let second = fx.build();
    for label in [BASE, MID, APP] {
        assert_eq!(origin(&second, label), "clean", "{second}");
    }
    for label in [BASE, MID] {
        assert_eq!(unit(&second, label)["shared"], "published", "{second}");
    }
    assert_eq!(fx.folders("").len(), 3);
    assert!(is_empty(&fx.folder("base-")));
    fx.says("one data");

    fx.edit("two");
    let third = fx.build();
    for (label, name) in [(BASE, "base-"), (MID, "mid-"), (APP, "app-")] {
        let unit = unit(&third, label);
        assert_eq!(unit["origin"], "local", "{third}");
        assert_eq!(unit["placement"], INCREMENTAL, "{third}");
        assert!(!is_empty(&fx.folder(name)), "{name}");
        assert_ne!(unit["shared"], "published", "{third}");
    }
    assert_eq!(origin(&third, OTHER), "clean", "{third}");
    fx.says("two data");
    let warm = fx.build();
    assert_eq!(warm["executed"], 0, "{warm}");
    assert_eq!(origin(&warm, BASE), "local", "{warm}");

    // Back to a published source: the store has it, and it is asked first.
    fx.edit("one");
    let back = fx.build();
    assert_eq!(unit(&back, BASE)["shared"], "hit", "{back}");
    assert_eq!(origin(&back, BASE), "clean", "{back}");
    fx.says("one data");

    // With the setting that everybody has, nothing local stays.
    fx.edit("two");
    fx.build();
    let off = fx.run(&BUILD, "", "");
    assert_eq!(off["receipt"]["incremental"]["why"], "config", "{off}");
    for label in [BASE, MID, APP] {
        assert_eq!(origin(&off, label), "clean", "{off}");
    }
    fx.says("two data");
}

/// A racy result has no slot, and the crate is known by its outputs.
#[test]
fn test_racy_edits_become_incremental() {
    let fx = Fx::small("incr-racy");
    let args = ["build", "--workspace", "--json", "--read-patch", "off"];
    let edit = |n: u32| {
        fx.put("app/src/main.rs", &main(&format!("// {n}\n")));
        let file = std::fs::File::options()
            .append(true)
            .open(fx.ws.join("app/src/main.rs"));
        let soon = std::time::SystemTime::now() + Duration::from_secs(3600);
        file.expect("open").set_modified(soon).expect("time");
        data(&mut fx.auto(&args))
    };
    for n in 0..4 {
        let built = edit(n);
        assert_eq!(unit(&built, APP)["racy"], true, "{built}");
        let expected = if n < 2 { "clean" } else { "local" };
        assert_eq!(origin(&built, APP), expected, "{n}: {built}");
    }
}

/// The units above used the metadata of a crate whose compile then crashed.
#[test]
fn test_repeat_after_early_metadata() {
    for (how, said) in [
        ("ice", "injected"),
        ("engine", "injected"),
        ("finish", "error[engine."),
    ] {
        let fx = Fx::warm(&format!("incr-early-{how}"));
        fx.edit("three");
        let mut cmd = fx.auto(&BUILD);
        cmd.env("XQUA_TEST_FAIL_UNIT", format!("base:{how}"));
        let out = cmd.output().expect("run xqua");
        let built = ok_json(&out, how)["data"].clone();
        repeated(&built, BASE);
        assert_eq!(stderr(&out).matches(NOTE).count(), 1, "{}", stderr(&out));
        assert!(!stderr(&out).contains(said), "{}", stderr(&out));
        let first = &built["receipt"]["incremental"]["repeat"]["first_error"];
        assert!(first.as_str().expect("text").contains(said), "{first}");
        fx.says("three data");
        assert!(fx.folders("").is_empty());
        // The repeat did not know which young files to look at first, so `base` can be
        // compiled once more.
        let next = fx.build();
        assert_eq!(next["receipt"]["incremental"]["on"], true, "{next}");
        assert!(next["executed"].as_u64() <= Some(1), "{next}");
        fx.says("three data");
        assert_eq!(fx.build()["executed"], 0);
    }
}

/// An object of `base` is damaged, and the link of the program finds it.
#[test]
fn test_repeat_heals_damaged_base() {
    let fx = Fx::warm("incr-heal");
    let slots = || holds(&fx.engine().join("debug/units"), "\"origin\":\"local\"");
    data(&mut fx.auto(&["test", "--workspace", "--no-run", "--json"]));
    assert!(slots());
    fx.zero_objects("base-");
    fx.put("base/src/lib.rs", &beside(1));
    let healed = fx.build();
    repeated(&healed, APP);
    assert!(!slots(), "also of units that this build does not have");
    fx.says("two data");
    for n in 2..4 {
        fx.put("base/src/lib.rs", &beside(n));
        let next = fx.build();
        assert_eq!(next["receipt"]["incremental"]["on"], true, "{next}");
        fx.says("two data");
    }
}

/// A link error of the source itself.
const MISSING: &str = "unsafe extern \"C\" {\n    fn not_there();\n}\npub fn call() {\n    unsafe { not_there() }\n}\n";

#[test]
fn test_repeat_at_most_once() {
    let fx = Fx::warm("incr-twice");
    let good = std::fs::read_to_string(fx.ws.join("app/src/main.rs")).expect("main");
    let bad = format!(
        "{MISSING}{}",
        good.replace("fn main() {", "fn main() {\n    call();")
    );
    fx.put("app/src/main.rs", &bad);
    let out = fx.auto(&BUILD).output().expect("run xqua");
    assert_eq!(out.status.code(), Some(101));
    let data = common::first_json(&out)["data"].clone();
    repeated_unit(&data);
    let text = stderr(&out);
    assert_eq!(text.matches(NOTE).count(), 1, "{text}");
    assert_eq!(text.matches("linking with").count(), 1, "{text}");

    // The folder is gone, so the next build knows at once.
    fx.put("app/src/main.rs", &format!("// again\n{bad}"));
    let out = fx.auto(&BUILD).output().expect("run xqua");
    assert_eq!(out.status.code(), Some(101));
    not_repeated(&out);
    let text = stderr(&out);
    assert_eq!(text.matches("linking with").count(), 1, "{text}");
    fx.put("app/src/main.rs", &good);
    fx.build();
    fx.says("two data");
}

fn repeated_unit(data: &Value) {
    let repeat = &data["receipt"]["incremental"]["repeat"];
    assert_eq!(repeat["unit"], APP, "{data}");
    let first = repeat["first_error"].as_str().expect("text");
    assert!(first.contains("not_there"), "{first}");
}

#[test]
fn test_no_repeat() {
    let fx = Fx::warm("incr-once");
    // A clean macro panics in a crate that is local.
    std::fs::remove_file(fx.ws.join("data.txt")).expect("data.txt");
    fx.put("app/src/main.rs", &main("// again\n"));
    let out = fx.auto(&BUILD).output().expect("run xqua");
    assert_eq!(out.status.code(), Some(101));
    let data = not_repeated(&out);
    assert_eq!(unit(&data, APP)["placement"], INCREMENTAL, "{data}");
    let text = stderr(&out);
    assert_eq!(text.matches("macro panicked").count(), 1, "{text}");
    fx.put("data.txt", "data");

    // The source is wrong.
    fx.put(
        "base/src/lib.rs",
        &format!("{}pub fn bad() -> u32 {{\n    \"\"\n}}\n", beside(0)),
    );
    let out = fx.auto(&BUILD).output().expect("run xqua");
    assert_eq!(out.status.code(), Some(101));
    assert_eq!(not_repeated(&out)["receipt"]["incremental"]["on"], true);
    assert!(
        stderr(&out).contains("mismatched types"),
        "{}",
        stderr(&out)
    );
    // Also when something else fails that a local result can have caused.
    let mac = std::fs::read_to_string(fx.ws.join("mac/src/lib.rs")).expect("mac");
    let broken = std::fs::read_to_string(fx.ws.join("base/src/lib.rs")).expect("base");
    fx.put("base/src/lib.rs", &beside(0));
    for n in 0..2 {
        fx.put("mac/src/lib.rs", &format!("{mac}// {n}\n"));
        fx.build();
    }
    fx.put("mac/src/lib.rs", &format!("{mac}// 2\n"));
    fx.put("base/src/lib.rs", &broken);
    let mut cmd = fx.auto(&BUILD);
    let out = cmd.env("XQUA_TEST_FAIL_UNIT", "mac:ice").output();
    let out = out.expect("run xqua");
    let text = stderr(&out);
    assert!(text.contains("injected ice"), "{text}");
    assert!(text.contains("mismatched types"), "{text}");
    not_repeated(&out);
    fx.put("base/src/lib.rs", &beside(0));

    // What failed is not local.
    fx.put("other/src/lib.rs", "pub fn n() -> u32 {\n    2\n}\n");
    let mut cmd = fx.auto(&BUILD);
    let out = cmd.env("XQUA_TEST_FAIL_UNIT", "other:ice").output();
    let out = out.expect("run xqua");
    assert_eq!(out.status.code(), Some(101));
    assert_eq!(origin(&not_repeated(&out), OTHER), "clean");

    // Nothing is incremental.
    fx.put(
        "app/src/main.rs",
        &main(MISSING).replace("fn main() {", "fn main() {\n    call();"),
    );
    let out = fx.hooked(&BUILD, "", "");
    assert_eq!(out.status.code(), Some(101));
    not_repeated(&out);
}

/// Ctrl-C ends the run in the attempt that it hits.
#[test]
fn test_no_repeat_after_interrupt() {
    let fx = Fx::warm("incr-int");
    fx.edit("three");
    fx.put("slow", "60000");
    let interrupt = |waits: [&[&str]; 2], exit: i32, notes: usize| {
        let mut cmd = fx.auto(&BUILD[..2]);
        cmd.env("XQUA_TEST_FAIL_UNIT", "base:ice");
        let (mut child, mut lines) = started(&mut cmd);
        let mut text = String::new();
        for words in waits {
            read_until(&mut lines, &mut text, words);
        }
        let pid = child.id().to_string();
        let sent = Command::new("kill").args(["-INT", &pid]).status();
        assert!(sent.expect("kill").success());
        lines.read_to_string(&mut text).expect("stderr");
        assert_eq!(child.wait().expect("wait").code(), Some(exit), "{text}");
        assert_eq!(text.matches(NOTE).count(), notes, "{text}");
    };
    // In the second attempt, while `app` waits for the slow macro.
    interrupt([&[NOTE], &["Compiling", "app"]], 130, 1);

    // In the first one, after `base` failed and while `other` waits for the macro.
    std::fs::remove_file(fx.ws.join("slow")).expect("slow");
    for word in ["four", "five"] {
        fx.edit(word);
        fx.build();
    }
    other_uses_mac(&fx.ws, 0);
    fx.edit("six");
    fx.put("slow", "60000");
    interrupt([&["Compiling", "other"], &["Failed", "base"]], 101, 0);
    std::fs::remove_file(fx.ws.join("slow")).expect("slow");
    fx.build();
    fx.says("six data");
}

/// Start a build that shows its progress, so one without `--json`.
fn started(cmd: &mut Command) -> (Child, BufReader<ChildStderr>) {
    let cmd = cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn");
    let lines = BufReader::new(child.stderr.take().expect("stderr"));
    (child, lines)
}

/// Add lines to `text`, up to one that has all `words`.
fn read_until(lines: &mut BufReader<ChildStderr>, text: &mut String, words: &[&str]) {
    loop {
        let before = text.len();
        assert_ne!(lines.read_line(text).expect("line"), 0, "{words:?}: {text}");
        if words.iter().all(|word| text[before..].contains(word)) {
            return;
        }
    }
}

/// `other` asks the macro for the text, too, and `n` is an edit of it.
fn other_uses_mac(ws: &Path, n: u32) {
    let toml = manifest("other", "[dependencies]\nmac = { path = \"../mac\" }\n");
    write(&ws.join("other/Cargo.toml"), &toml);
    let packages: [(&str, &[&str]); 5] = [
        ("app", &["mac", "mid"]),
        ("base", &[]),
        ("mac", &[]),
        ("mid", &["base"]),
        ("other", &["mac"]),
    ];
    write(&ws.join("Cargo.lock"), &lock(&packages));
    let source = format!("// {n}\npub fn text() -> &'static str {{\n    mac::data!()\n}}\n");
    write(&ws.join("other/src/lib.rs"), &source);
}

/// Another checkout with the same source does not wait for an incremental compile, which
/// will never publish a result.
#[test]
fn test_incremental_compile_holds_no_claim() {
    let fx = Fx::small("incr-claim");
    // `app`, which is compiled clean and holds its claim, also waits for the macro.
    let args = ["build", "-p", "other", "--json"];
    let second = fx.dir.join("second");
    small(&second);
    for n in 0..2 {
        other_uses_mac(&fx.ws, n);
        data(&mut fx.auto(&args));
    }
    for ws in [&fx.ws, &second] {
        other_uses_mac(ws, 2);
    }
    fx.put("slow", "60000");
    let (mut child, mut lines) = started(&mut fx.auto(&args[..3]));
    read_until(&mut lines, &mut String::new(), &["Compiling", "other"]);
    let folder = fx.folder("other-");
    let mut cmd = fx.hooked_command(&args, "", "");
    let out = cmd.current_dir(&second).output().expect("run xqua");
    let running = child.try_wait().expect("wait").is_none();
    child.kill().expect("kill");
    child.wait().expect("wait");
    assert!(running, "the first build had ended: {}", stderr(&out));
    assert!(!is_empty(&folder), "the compile was not incremental");
    let built = ok_json(&out, "the second checkout")["data"].clone();
    assert_eq!(unit(&built, OTHER)["fresh"], false, "{built}");
    assert!(!stderr(&out).contains("Blocking"), "{}", stderr(&out));
}

/// The compiler blames a source that a local macro or build script wrote.
#[test]
fn test_repeat_when_local_code_wrote_the_source() {
    let fx = Fx::small("incr-code");
    // `app` gets the macro through `mid`.
    let needs = |name: &str, deps: &[&str]| {
        let deps = deps
            .iter()
            .map(|dep| format!("{dep} = {{ path = \"../{dep}\" }}\n"));
        let text = format!("[dependencies]\n{}", deps.collect::<String>());
        fx.put(&format!("{name}/Cargo.toml"), &manifest(name, &text));
    };
    needs("app", &["mid"]);
    needs("mid", &["base", "mac"]);
    fx.put(
        "Cargo.lock",
        &lock(&[
            ("app", &["mid"]),
            ("base", &[]),
            ("mac", &[]),
            ("mid", &["base", "mac"]),
            ("other", &[]),
        ]),
    );
    fx.put("mid/src/lib.rs", "pub use base::who;\npub use mac;\n");
    let app = |more: &str| {
        fx.put(
            "app/src/main.rs",
            &main(more).replace("mac::", "mid::mac::"),
        )
    };
    app("");
    let mac = std::fs::read_to_string(fx.ws.join("mac/src/lib.rs")).expect("mac");
    let begin = "pub fn data(_: TokenStream) -> TokenStream {\n";
    // The object of `data` is made again for each `n`, that of `helps` is not.
    let edit = |n: u32| {
        let more = format!("{begin}    assert_eq!((help::helps(), {n}), (\"good_word\", {n}));\n");
        let text = mac.replace(begin, &more);
        fx.put("mac/src/lib.rs", &format!("mod help;\n{text}"));
    };
    let help = "#[inline(never)]\npub fn helps() -> &'static str {\n    \"good_word\"\n}\n";
    fx.put("mac/src/help.rs", help);
    for n in 0..3 {
        edit(n);
        fx.build();
    }
    // The macro panics.
    let folder = fx.folder("mac-");
    fx.damage(
        |path| path.starts_with(&folder) && path.extension().is_some_and(|ext| ext == "o"),
        |bytes| replace_in(bytes, "good_word", "evil_word"),
    );
    edit(3);
    let built = fx.build();
    repeated(&built, APP);
    assert!(first_error(&built).contains("evil_word"), "{built}");
    fx.says("zero data");

    // It does not load. A racy result would be made again, so there is one more build.
    for n in 4..6 {
        edit(n);
        fx.build();
    }
    assert_eq!(origin(&fx.build(), "mac 0.1.0 (lib)"), "local");
    let deps = fx.engine().join("debug/deps");
    let damaged = fx.damage(
        |path| {
            let name = path.file_name().expect("name").to_string_lossy();
            path.starts_with(&deps) && name.starts_with("libmac-") && name.ends_with(".so")
        },
        |bytes| replace_in(bytes, "memcpy", "memcpx"),
    );
    assert_eq!(damaged, 1);
    app("// again\n");
    let built = fx.build();
    repeated(&built, APP);
    assert!(first_error(&built).contains("E0463"), "{built}");
    fx.says("zero data");

    // A script that writes a source with a type error.
    let fx = Fx::new("incr-code-script");
    fx.put(
        "other/Cargo.toml",
        &manifest(
            "other",
            "[build-dependencies]\nbase = { path = \"../base\" }\n",
        ),
    );
    fx.put(
        "Cargo.lock",
        &lock(&[
            ("app", &["mid"]),
            ("base", &[]),
            ("mid", &["base"]),
            ("other", &["base"]),
        ]),
    );
    fx.put(
        "other/build.rs",
        "fn main() {\n    let n = if base::who() == \"one\" { \"no\" } else { \"1\" };\n    let dir = std::path::PathBuf::from(std::env::var_os(\"OUT_DIR\").unwrap());\n    std::fs::write(dir.join(\"n.rs\"), format!(\"pub fn n() -> u32 {{ {n:?}.len() as u32 + {n} }}\")).unwrap();\n}\n",
    );
    fx.put(
        "other/src/lib.rs",
        "include!(concat!(env!(\"OUT_DIR\"), \"/n.rs\"));\n",
    );
    repeated(&fx.run(&BUILD, "base=one", ""), OTHER);
}

/// Put `new`, which has the same length, in the place of each `old`.
fn replace_in(bytes: &mut [u8], old: &str, new: &str) {
    for at in 0..bytes.len().saturating_sub(old.len()) {
        if bytes[at..].starts_with(old.as_bytes()) {
            bytes[at..at + old.len()].copy_from_slice(new.as_bytes());
        }
    }
}

/// rustc makes do without files that are lost, and says so. That is of no use to anybody,
/// and would be shown until the next compile.
#[test]
fn test_no_warnings_about_lost_files() {
    let fx = Fx::warm("incr-lost");
    let own = fx.folder("base-").display().to_string();
    let mut files = Vec::new();
    files_below(&fx.folder("base-"), &mut files);
    for file in files {
        if file.extension().is_some_and(|ext| ext == "o") {
            std::fs::remove_file(&file).expect("remove");
        } else if file.ends_with("dep-graph.bin") {
            write(&file, "cut");
        }
    }
    let text = beside(1).replace("mod say;", "fn unused() {}\nmod say;");
    fx.put("base/src/lib.rs", &text);
    for _ in 0..2 {
        let out = fx.auto(&BUILD).output().expect("run xqua");
        let data = ok_json(&out, "lost")["data"].clone();
        assert_eq!(origin(&data, BASE), "local", "{data}");
        assert_eq!(data["diagnostics"]["warnings"], 1, "{data}");
        assert!(stderr(&out).contains("unused"), "{}", stderr(&out));
        assert!(!stderr(&out).contains(&own), "{}", stderr(&out));
    }
    fx.says("two data");
}

/// The third variant of a unit pushes the first one out, with its folder.
#[test]
fn test_folder_goes_with_its_unit() {
    let fx = Fx::warm("incr-prune");
    let folder = fx.folder("base-");
    let toml = std::fs::read_to_string(fx.ws.join("Cargo.toml")).expect("Cargo.toml");
    for level in 1..3 {
        assert!(folder.is_dir());
        fx.put(
            "Cargo.toml",
            &format!("{toml}[profile.dev.package.base]\nopt-level = {level}\n"),
        );
        fx.build();
    }
    assert!(!folder.exists());
}

/// A build script and a test that count their runs. Neither is above a local result.
#[test]
fn test_repeat_runs_effects_once() {
    let fx = Fx::small("incr-effects");
    fx.configure("[build]\nsandbox = \"off\"\n");
    let config = fx.home.join("config.toml");
    let text = std::fs::read_to_string(&config).expect("config");
    write(
        &config,
        &text.replace("sandbox = \"auto\"", "sandbox = \"off\""),
    );
    let (scripts, tests) = (fx.dir.join("scripts"), fx.dir.join("tests"));
    let count = |path: &Path| {
        format!(
            "use std::io::Write;\n    let file = std::fs::File::options().create(true).append(true).open({path:?});\n    file.unwrap().write_all(b\"x\").unwrap();\n"
        )
    };
    let runs = |path: &Path| std::fs::read(path).map_or(0, |bytes| bytes.len());
    fx.put(
        "other/build.rs",
        &format!(
            "fn main() {{\n    println!(\"cargo::rerun-if-changed=input\");\n    {}}}\n",
            count(&scripts)
        ),
    );
    fx.put("other/input", "0");
    fx.put(
        "other/src/lib.rs",
        &format!("#[test]\nfn counted() {{\n    {}}}\n", count(&tests)),
    );
    // A trace would see that the script reads the file that it writes.
    let args = ["test", "--workspace", "--json", "--read-patch", "off"];
    std::thread::sleep(Duration::from_millis(1100));
    data(&mut fx.auto(&args));
    for word in ["one", "two"] {
        fx.edit(word);
        data(&mut fx.auto(&args));
    }
    let (scripts_before, tests_before) = (runs(&scripts), runs(&tests));
    assert_eq!(scripts_before, 1);
    assert!(tests_before > 0);
    fx.edit("three");
    fx.put("other/input", "1");
    std::thread::sleep(Duration::from_millis(1100));
    let mut cmd = fx.auto(&args);
    let tested = data(cmd.env("XQUA_TEST_FAIL_UNIT", "base:ice"));
    assert_eq!(
        tested["receipt"]["incremental"]["why"], "repeat",
        "{tested}"
    );
    assert_eq!(runs(&scripts), scripts_before + 1, "{tested}");
    assert_eq!(runs(&tests), tests_before + 1);
}

/// A kill between the two attempts.
#[test]
fn test_failed_attempt_leaves_nothing() {
    for point in ["discard1", "discard2"] {
        let fx = Fx::warm(&format!("incr-{point}"));
        fx.edit("a_word_of_its_own");
        let mut cmd = fx.auto(&BUILD);
        cmd.env("XQUA_TEST_FAIL_UNIT", "base:ice");
        let out = cmd.env("XQUA_TEST_INCR_KILL", point).output();
        assert_eq!(out.expect("run xqua").status.code(), None, "{point}");
        assert_eq!(fx.left("a_word_of_its_own"), (false, false));
        fx.build();
        fx.says("a_word_of_its_own data");
        // Control: a clean result with these bytes is found.
        fx.run(&BUILD, "", "");
        assert!(fx.left("a_word_of_its_own").0);
    }
}

/// The program and the objects are damaged, and nothing but the boot tells.
#[test]
fn test_other_boot() {
    let fx = Fx::warm("incr-boot");
    fx.zero_program();
    assert_eq!(fx.build()["executed"], 0, "the damage does not show");
    for (n, point) in ["", "boot2", "boot3"].iter().enumerate() {
        let boot = OTHER_BOOT.replace("66666666", &format!("6666666{n}"));
        let run = |point: &str| {
            let mut cmd = fx.auto(&BUILD);
            cmd.env("XQUA_TEST_BOOT_ID", &boot);
            let out = cmd.env("XQUA_TEST_INCR_KILL", point).output();
            out.expect("run xqua")
        };
        if !point.is_empty() {
            assert_eq!(run(point).status.code(), None, "{point}");
        }
        let built = ok_json(&run(""), point)["data"].clone();
        assert_eq!(unit(&built, APP)["fresh"], false, "{point}: {built}");
        fx.says("two data");

        // The folder is filled again, then damaged with the program.
        for k in 0..2 {
            fx.put("base/src/lib.rs", &beside(10 * n as u32 + k + 1));
            ok_json(&run(""), "edit");
        }
        assert!(!is_empty(&fx.folder("base-")));
        fx.zero_objects("base-");
        fx.zero_program();
    }
}

/// Another compiler at the same place: its files have other times.
#[test]
fn test_other_compiler_stat() {
    let fx = Fx::warm("incr-compiler");
    let file = fx.engine().join("debug/incr/build/boot");
    let mut boot: Value = serde_json::from_slice(&std::fs::read(&file).expect("boot")).unwrap();
    let files = boot["compiler"].as_array_mut().expect("files");
    let names: Vec<&str> = files.iter().filter_map(|file| file[0].as_str()).collect();
    for name in ["/bin/rustc", "/lib/librustc_driver"] {
        assert!(names.iter().any(|found| found.contains(name)), "{names:?}");
    }
    files[1][1] = json!(1);
    std::fs::write(&file, boot.to_string()).expect("boot");
    fx.zero_program();
    let built = fx.build();
    assert_eq!(unit(&built, APP)["fresh"], false, "{built}");
    assert!(fx.folders("base-").is_empty());
    fx.says("two data");
}

/// The object code of `base` changes, and its metadata does not. `mid` stays as it is, but
/// what its doctest links is not the same.
#[test]
fn test_doctest_key_covers_all_below() {
    let fx = Fx::new("incr-doctest-below");
    let args = ["test", "--workspace", "--doc", "--json"];
    let edit = |n: u32| {
        let path = fx.ws.join("base/src/lib.rs");
        let text = std::fs::read_to_string(&path).expect("base");
        write(
            &path,
            &format!("{text}pub fn n{n}() -> u32 {{\n    {n}\n}}\n"),
        );
    };
    data(&mut fx.auto(&args));
    edit(1);
    data(&mut fx.auto(&args));
    edit(2);
    let first = data(&mut fx.auto(&args));
    assert_eq!(unit(&first, BASE)["placement"], INCREMENTAL, "{first}");

    let folder = fx.folder("base-");
    std::fs::remove_dir_all(&folder).expect("folder");
    std::fs::create_dir(&folder).expect("folder");
    let deps = fx.engine().join("debug/deps");
    for entry in std::fs::read_dir(deps).expect("deps") {
        let path = entry.expect("entry").path();
        let name = path.file_name().expect("name").to_string_lossy();
        if name.starts_with("libbase-") && name.ends_with(".rlib") {
            std::fs::remove_file(&path).expect("remove");
        }
    }
    let second = data(&mut fx.auto(&args));
    assert_eq!(unit(&second, MID)["fresh"], true, "{second}");
    for label in [BASE, MID] {
        assert_ne!(
            unit(&first, label)["key"],
            unit(&second, label)["key"],
            "{label}"
        );
    }
}

/// rustc keeps no result of a macro, so what it reads is read each time.
#[test]
fn test_macro_runs_in_each_incremental_compile() {
    let fx = Fx::small("incr-macro-runs");
    fx.build();
    for n in 1..5 {
        fx.put("data.txt", &format!("data{n}"));
        fx.put("app/src/main.rs", &main(&format!("// {n}\n")));
        let args = [BUILD.as_slice(), &["--read-patch", "off"]].concat();
        let built = data(&mut fx.auto(&args));
        let expected = if n == 1 { "clean" } else { "local" };
        assert_eq!(origin(&built, APP), expected, "{built}");
        fx.says(&format!("zero data{n}"));
    }
}

/// The folder of a unit is open to that unit alone.
#[test]
fn test_other_unit_cannot_read_incr() {
    let fx = Fx::small("incr-peek");
    fx.configure("[build]\nsandbox = \"require\"\n");
    if fx.auto(&BUILD).output().expect("run xqua").status.code() != Some(0) {
        eprintln!("skipped: no sandbox here");
        return;
    }
    for word in ["one", "two"] {
        fx.edit(word);
        fx.build();
    }
    for (name, expected) in [("app-", "seen"), ("base-", "denied"), ("mid-", "denied")] {
        fx.put("peek", fx.folder(name).to_str().expect("path"));
        fx.put("app/src/main.rs", &main(&format!("// {name}\n")));
        let built = fx.build();
        assert_eq!(unit(&built, APP)["placement"], INCREMENTAL, "{built}");
        fx.says(&format!("two {expected}"));
    }
}

#[test]
fn test_off_switches() {
    let fx = Fx::warm("incr-off");
    let why = |cmd: &mut Command| {
        let built = data(cmd);
        for unit in built["receipt"]["units"].as_array().expect("units") {
            assert_eq!(unit["origin"], "clean", "{unit}");
        }
        assert_eq!(built["receipt"]["incremental"]["on"], false, "{built}");
        built["receipt"]["incremental"]["why"].clone()
    };
    fx.edit("three");
    assert_eq!(why(fx.auto(&BUILD).env("CI", "true")), "ci");
    assert_eq!(
        why(fx.auto(&BUILD).env("CARGO_INCREMENTAL", "0")),
        "cargo_env"
    );
    let release = [BUILD.as_slice(), &["--release"]].concat();
    assert_eq!(why(&mut fx.auto(&release)), "release");
    assert_eq!(
        why(fx.auto(&BUILD).env("XQUA_TEST_BOOT_ID", "x")),
        "no_boot_id"
    );
    let mut suite = fx.auto(&BUILD);
    suite.env_remove("XQUA_TEST_BOOT_ID");
    assert_eq!(why(suite.env("XQUA_IN_SUITE", "1")), "in_suite");

    // The setting, and the flag over it.
    fx.configure("[build]\nincremental = \"auto\"\n");
    let off = [BUILD.as_slice(), &["--incremental", "off"]].concat();
    let mut cmd = fx.hooked_command(&off, "", "");
    assert_eq!(why(cmd.env("XQUA_TEST_BOOT_ID", BOOT)), "config");
    let mut cmd = fx.hooked_command(&BUILD, "", "");
    let built = data(cmd.env("XQUA_TEST_BOOT_ID", BOOT));
    assert_eq!(built["receipt"]["incremental"]["on"], true, "{built}");
    for args in [["build", "--incremental=on"], ["build", "--incremental"]] {
        let out = fx.hooked(&args, "", "");
        assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    }

    // A repository can turn it off, for one crate too.
    fx.put(
        "Cargo.toml",
        "[workspace]\nresolver = \"3\"\nmembers = [\"app\", \"base\", \"mac\", \"mid\", \"other\"]\n\
         [profile.dev.package.base]\nincremental = false\n",
    );
    for word in ["four", "five", "six"] {
        fx.edit(word);
        let built = fx.build();
        assert_eq!(origin(&built, BASE), "clean", "{built}");
        assert_eq!(unit(&built, MID)["placement"], INCREMENTAL, "{built}");
    }
}

/// Over its budget, an engine directory first loses what only saves time.
#[test]
fn test_budget_drops_incr_first() {
    let fx = Fx::warm("incr-budget");
    let size = |dir: &Path| {
        let mut files = Vec::new();
        files_below(dir, &mut files);
        let sizes = files
            .iter()
            .map(|file| std::fs::symlink_metadata(file).expect("file").len());
        (files.len(), sizes.sum::<u64>())
    };
    let incr = size(&fx.engine().join("debug/incr")).1;
    let budget = size(&fx.engine()).1 - incr / 2;
    let (deps, _) = size(&fx.engine().join("debug/deps"));
    fx.configure(&format!("[build]\nengine_dir_budget_bytes = {budget}\n"));
    fx.edit("three");
    let built = fx.build();
    assert_eq!(unit(&built, BASE)["placement"], INCREMENTAL, "{built}");
    assert!(!fx.engine().join("debug/incr").exists());
    assert_eq!(size(&fx.engine().join("debug/deps")).0, deps);
    fx.says("three data");
    assert_eq!(fx.build()["executed"], 0);
}

#[test]
fn test_not_more_crates_than_cargo() {
    let fx = Fx::small("incr-cargo");
    let cargo = || {
        let mut cmd = fx.command(&fx.ws, &[]);
        let path = Command::new("rustup")
            .args(["which", "cargo", "--toolchain", TOOLCHAIN])
            .output()
            .expect("rustup which");
        let path = String::from_utf8_lossy(&path.stdout).trim().to_string();
        let bin = Path::new(&path).parent().expect("bin").display();
        let mut run = Command::new(&path);
        for (name, value) in cmd.args([""; 0]).get_envs() {
            match value {
                Some(value) => run.env(name, value),
                None => run.env_remove(name),
            };
        }
        let out = run
            .current_dir(&fx.ws)
            .args(["build", "--workspace", "--offline", "--message-format=json"])
            .arg("--target-dir")
            .arg(fx.dir.join("cargo-target"))
            .env("PATH", format!("{bin}:/usr/bin:/bin"))
            .output()
            .expect("cargo");
        common::ok(&out, "cargo");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.matches("\"fresh\":false").count()
    };
    assert_eq!(cargo(), 5);
    fx.build();
    for n in 1..5 {
        fx.edit(&format!("word{n}"));
        if n % 2 == 0 {
            fx.put(
                "mid/src/lib.rs",
                &format!("// {n}\npub fn who() -> &'static str {{\n    base::who()\n}}\n"),
            );
        }
        let (ours, cargo) = (fx.build(), cargo());
        assert!(
            ours["executed"].as_u64() <= Some(cargo as u64),
            "{cargo}: {ours}"
        );
        fx.says(&format!("word{n} data"));
    }
}

/// A released program and this one on the same home, in turn.
#[test]
#[ignore = "needs XQUA_TEST_OLD_BIN, a released xqua"]
fn test_home_of_a_release_both_ways() {
    let old = std::env::var("XQUA_TEST_OLD_BIN").expect("XQUA_TEST_OLD_BIN");
    let fx = Fx::small("incr-release");
    let old = || {
        let mut cmd = Command::new(&old);
        let new = fx.command(&fx.ws, &BUILD);
        for (name, value) in new.get_envs() {
            match value {
                Some(value) => cmd.env(name, value),
                None => cmd.env_remove(name),
            };
        }
        data(cmd.current_dir(&fx.ws).args(BUILD))
    };
    old();
    let adopted = fx.build();
    assert_eq!(adopted["executed"], 0, "{adopted}");
    for n in 0..3 {
        for m in 0..3 {
            fx.edit(&format!("word{n}{m}"));
            fx.build();
            fx.says(&format!("word{n}{m} data"));
        }
        // Local slots are there. The release takes none of them.
        let built = old();
        for label in [BASE, MID, APP] {
            assert_eq!(unit(&built, label)["fresh"], false, "{built}");
        }
        fx.says(&format!("word{n}2 data"));
        fx.edit(&format!("old{n}"));
        old();
        fx.says(&format!("old{n} data"));
        assert_eq!(fx.build()["executed"], 0);
    }
}
