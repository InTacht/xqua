//! Process tests for per-crate dependency keys: which units run again after a
//! change of `Cargo.lock`, over a loopback fixture registry and the real rustc
//! 1.97.1.

// These tests drive the real rustc 1.97.1 for Linux x86_64 and count traced
// reads. On any other target the file compiles to nothing.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime},
};

use flate2::{Compression, write::GzEncoder};
use serde_json::Value;
use sha2::{Digest, Sha256};
use xqua_eco_rust::lock::CargoLock;
use xqua_test_support::registry::{RegistryEntry, RegistryServer};

mod common;

use common::{commit_all, crate_dir, crate_dirs, git, json_out, ok, write, xqua};

const TOOLCHAIN: &str = "1.97.1-x86_64-unknown-linux-gnu";
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

type Dep = (&'static str, &'static str);

/// One published version of a crate. `extra` follows the `[package]` keys.
struct Krate {
    name: &'static str,
    version: &'static str,
    deps: Vec<Dep>,
    features: &'static [&'static str],
    bytes: Vec<u8>,
}

impl Krate {
    fn new(
        name: &'static str,
        version: &'static str,
        extra: &str,
        deps: &[Dep],
        files: &[(&str, &str)],
    ) -> Self {
        Self::with_features(name, version, extra, deps, &[], files)
    }

    fn with_features(
        name: &'static str,
        version: &'static str,
        extra: &str,
        deps: &[Dep],
        features: &'static [&'static str],
        files: &[(&str, &str)],
    ) -> Self {
        let mut manifest = manifest(name, version, extra, deps);
        manifest.push_str("[features]\n");
        for feature in features {
            manifest.push_str(&format!("{feature} = []\n"));
        }
        let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        for (path, body) in std::iter::once(&("Cargo.toml", manifest.as_str())).chain(files) {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            builder
                .append_data(
                    &mut header,
                    format!("{name}-{version}/{path}"),
                    body.as_bytes(),
                )
                .expect("append");
        }
        let bytes = builder.into_inner().expect("tar").finish().expect("gzip");
        Krate {
            name,
            version,
            deps: deps.to_vec(),
            features,
            bytes,
        }
    }

    /// `pub fn v() -> u32` with a value.
    fn value(name: &'static str, version: &'static str, value: u32) -> Self {
        let body = format!("pub fn v() -> u32 {{\n    {value}\n}}\n");
        Self::new(name, version, "", &[], &[("src/lib.rs", &body)])
    }

    /// A lib with `pub fn seen() -> &str`, the value of a build script.
    fn script(name: &'static str, value: &str) -> Self {
        let build = format!(
            "fn main() {{\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    let seen: String = {value};\n    println!(\"cargo:rustc-env=XQ_SEEN={{seen}}\");\n}}\n"
        );
        let lib = "pub fn seen() -> &'static str {\n    env!(\"XQ_SEEN\")\n}\n";
        Self::new(
            name,
            "1.0.0",
            "",
            &[],
            &[
                ("src/lib.rs", lib),
                ("build.rs", &build),
                ("README", "text"),
            ],
        )
    }

    fn checksum(&self) -> String {
        hex::encode(Sha256::digest(&self.bytes))
    }
}

fn manifest(name: &str, version: &str, extra: &str, deps: &[Dep]) -> String {
    let mut text = format!(
        "[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2021\"\n{extra}\n[dependencies]\n"
    );
    for (dep, version) in deps {
        text.push_str(&format!("{dep} = \"={version}\"\n"));
    }
    text
}

/// The sum of the bytes of a file, 0 when it cannot be read.
fn sum_of(path: &Path) -> String {
    format!(
        "std::fs::read({:?}).unwrap_or_default().iter().map(|b| *b as u64).sum::<u64>().to_string()",
        path.display().to_string()
    )
}

fn sum(path: &Path) -> String {
    let bytes = fs::read(path).expect("read");
    bytes.iter().map(|b| u64::from(*b)).sum::<u64>().to_string()
}

struct World {
    dir: PathBuf,
    home: PathBuf,
    server: RegistryServer,
    crates: BTreeMap<Dep, Krate>,
}

impl World {
    fn new(tag: &str, crates: Vec<Krate>) -> World {
        let dir = xqua_test_support::scratch(tag);
        let home = common::fresh_home(&dir);
        let server = RegistryServer::start(Vec::new()).expect("registry");
        server.set_entry(RegistryEntry::new(
            "/config.json",
            format!("{{\"dl\":\"http://127.0.0.1:{}/crates\"}}", server.port()).into_bytes(),
        ));
        let mut world = World {
            dir,
            home,
            server,
            crates: BTreeMap::new(),
        };
        for krate in crates {
            world.publish(krate);
        }
        world
    }

    fn publish(&mut self, krate: Krate) {
        let name = krate.name;
        self.server.set_entry(RegistryEntry::new(
            format!("/crates/{name}/{}/download", krate.version),
            krate.bytes.clone(),
        ));
        self.crates.insert((name, krate.version), krate);
        let lines: Vec<String> = self
            .crates
            .values()
            .filter(|krate| krate.name == name)
            .map(|krate| {
                let deps: Vec<Value> = krate
                    .deps
                    .iter()
                    .map(|(dep, version)| {
                        serde_json::json!({
                            "name": dep, "req": format!("={version}"), "features": [],
                            "optional": false, "default_features": true, "target": null,
                            "kind": "normal",
                        })
                    })
                    .collect();
                let features: BTreeMap<&str, Vec<&str>> =
                    krate.features.iter().map(|f| (*f, Vec::new())).collect();
                serde_json::json!({
                    "name": name, "vers": krate.version, "deps": deps,
                    "cksum": krate.checksum(), "features": features, "yanked": false,
                })
                .to_string()
            })
            .collect();
        self.server.set_entry(RegistryEntry::new(
            format!("/{}", xqua_fetch::index::index_path(name)),
            lines.join("\n") + "\n",
        ));
    }

    /// Everything that `deps` reach.
    fn reachable(&self, deps: &[Dep]) -> BTreeSet<Dep> {
        let mut found = BTreeSet::new();
        let mut stack = deps.to_vec();
        while let Some(dep) = stack.pop() {
            if found.insert(dep) {
                stack.extend(&self.crates[&dep].deps);
            }
        }
        found
    }

    fn lock(&self, version: &str, deps: &[Dep]) -> String {
        let all = self.reachable(deps);
        let list = |deps: &[Dep]| -> String {
            let mut names: Vec<String> = deps
                .iter()
                .map(|(name, version)| {
                    let versions = all.iter().filter(|(other, _)| other == name).count();
                    match versions {
                        1 => format!(" \"{name}\",\n"),
                        _ => format!(" \"{name} {version}\",\n"),
                    }
                })
                .collect();
            names.sort();
            if names.is_empty() {
                return String::new();
            }
            format!("dependencies = [\n{}]\n", names.concat())
        };
        let mut text = format!(
            "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"app\"\nversion = \"{version}\"\n{}",
            list(deps)
        );
        for dep in &all {
            let krate = &self.crates[dep];
            text.push_str(&format!(
                "\n[[package]]\nname = \"{}\"\nversion = \"{}\"\nsource = \"{CRATES_IO}\"\nchecksum = \"{}\"\n{}",
                krate.name,
                krate.version,
                krate.checksum(),
                list(&krate.deps)
            ));
        }
        let lock = CargoLock::parse(text.as_bytes()).expect("fixture lock");
        lock.serialize().expect("serialize")
    }

    /// Give the package `app` in `ws` a version and dependencies, and fetch.
    fn relock(&self, ws: &Path, version: &str, deps: &[Dep]) {
        self.relock_with(ws, version, deps, "");
    }

    fn relock_with(&self, ws: &Path, version: &str, deps: &[Dep], tail: &str) {
        let text = manifest("app", version, "", deps) + tail;
        write(&ws.join("Cargo.toml"), &text);
        write(&ws.join("Cargo.lock"), &self.lock(version, deps));
        self.fetch(ws);
    }

    fn fetch(&self, ws: &Path) {
        let url = self.server.url();
        ok(
            &xqua(&self.home, ws, &["fetch", "--registry", &url]),
            "fetch",
        );
        // Files of the last second are racy.
        std::thread::sleep(Duration::from_millis(1100));
    }

    /// A git checkout of `app` with a `main` that prints `exprs`.
    fn checkout(&self, name: &str, deps: &[Dep], exprs: &[&str]) -> PathBuf {
        let ws = self.dir.join(name);
        fs::create_dir_all(&ws).expect("ws");
        git(&ws, &["init", "-q", "-b", "main"]);
        app_files(&ws, exprs);
        self.relock(&ws, "0.1.0", deps);
        commit_all(&ws, "init");
        ws
    }

    fn build(&self, ws: &Path, args: &[&str]) -> Build {
        let mut all = vec!["build", "--json"];
        all.extend_from_slice(args);
        let out = xqua(&self.home, ws, &all);
        ok(&out, &format!("{all:?} in {}", ws.display()));
        let data = json_out(&out)["data"].clone();
        assert_eq!(data["engine"], "native", "{data}");
        Build { data }
    }
}

fn app_files(ws: &Path, exprs: &[&str]) {
    let prints: String = exprs
        .iter()
        .map(|expr| format!("    println!(\"{{}}\", {expr});\n"))
        .collect();
    write(
        &ws.join("src/main.rs"),
        &format!("fn main() {{\n{prints}}}\n"),
    );
    write(
        &ws.join("rust-toolchain.toml"),
        &format!("[toolchain]\nchannel = \"{TOOLCHAIN}\"\n"),
    );
    write(&ws.join(".gitignore"), "/target\n");
}

struct Build {
    data: Value,
}

impl Build {
    fn units(&self) -> Vec<(String, bool, String)> {
        let from_disk;
        let units = if let Some(units) = self.data["receipt"]["units"].as_array() {
            units
        } else {
            let path = self.data["receipt_path"].as_str().expect("receipt_path");
            from_disk = serde_json::from_slice::<Value>(&fs::read(path).expect("receipt"))
                .expect("receipt JSON");
            from_disk["units"].as_array().expect("units")
        };
        units
            .iter()
            .map(|unit| {
                let shared = unit["shared"].as_str().unwrap_or("").to_string();
                let ran = unit["fresh"] != true && shared != "hit";
                (
                    unit["unit"].as_str().expect("unit").to_string(),
                    ran,
                    shared,
                )
            })
            .collect()
    }

    /// The packages, as `name version`, with a unit that ran.
    fn ran(&self) -> BTreeSet<String> {
        self.units()
            .into_iter()
            .filter(|(_, ran, _)| *ran)
            .map(|(label, _, _)| label.split(" (").next().expect("package").to_string())
            .collect()
    }

    fn ran_labels(&self) -> BTreeSet<String> {
        let units = self.units().into_iter();
        units.filter(|unit| unit.1).map(|unit| unit.0).collect()
    }

    fn shared(&self, label: &str) -> String {
        let found = self.units().into_iter().find(|unit| unit.0 == label);
        found
            .unwrap_or_else(|| panic!("no unit {label} in {}", self.data["receipt"]["units"]))
            .2
    }

    fn assert_ran(&self, packages: &[&str]) {
        let want: BTreeSet<String> = packages.iter().map(|p| p.to_string()).collect();
        assert_eq!(self.ran(), want, "{:#?}", self.units());
    }
}

fn run_app(ws: &Path) -> Vec<String> {
    let out = Command::new(ws.join("target/debug/app"))
        .output()
        .expect("app");
    ok(&out, "app");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.lines().map(str::to_string).collect()
}

fn run_label(package: &str) -> String {
    format!("{package} (build-script run)")
}

fn chain() -> Vec<Krate> {
    vec![
        Krate::with_features(
            "base",
            "1.0.0",
            "",
            &[],
            &["more"],
            &[(
                "src/lib.rs",
                "pub fn v() -> u32 {\n    if cfg!(feature = \"more\") { 100 } else { 1 }\n}\n",
            )],
        ),
        Krate::new(
            "mid",
            "1.0.0",
            "",
            &[("base", "1.0.0")],
            &[("src/lib.rs", "pub fn v() -> u32 {\n    base::v() + 10\n}\n")],
        ),
        Krate::value("leaf", "1.0.0", 5),
        Krate::value("leaf", "1.0.1", 6),
    ]
}

const CHAIN: [Dep; 2] = [("mid", "1.0.0"), ("leaf", "1.0.0")];

#[test]
fn test_crate_key_root_version_bump() {
    let world = World::new("ck-root-bump", chain());
    let ws = world.checkout("ws", &CHAIN, &["mid::v()", "leaf::v()"]);
    let first = world.build(&ws, &[]);
    first.assert_ran(&["app 0.1.0", "base 1.0.0", "leaf 1.0.0", "mid 1.0.0"]);
    world.relock(&ws, "0.1.1", &CHAIN);
    // `app` does not read `CARGO_PKG_VERSION*`, so the version cutoff keeps all units fresh.
    world.build(&ws, &[]).assert_ran(&[]);
    assert_eq!(run_app(&ws), ["11", "5"]);
    world.build(&ws, &[]).assert_ran(&[]);
}

#[test]
fn test_crate_key_unrelated_leaf() {
    let world = World::new("ck-leaf", chain());
    let ws = world.checkout("ws", &CHAIN, &["mid::v()", "leaf::v()"]);
    world.build(&ws, &[]);
    world.relock(&ws, "0.1.0", &[("mid", "1.0.0"), ("leaf", "1.0.1")]);
    let second = world.build(&ws, &[]);
    second.assert_ran(&["app 0.1.0", "leaf 1.0.1"]);
    assert_eq!(run_app(&ws), ["11", "6"]);
}

#[test]
fn test_crate_key_two_locks_two_checkouts() {
    let world = World::new("ck-checkouts", chain());
    let exprs = ["mid::v()", "leaf::v()"];
    let one = world.checkout("one", &CHAIN, &exprs);
    world.build(&one, &[]);
    let two = world.checkout("two", &[("mid", "1.0.0"), ("leaf", "1.0.1")], &exprs);
    let second = world.build(&two, &[]);
    second.assert_ran(&["app 0.1.0", "leaf 1.0.1"]);
    assert_eq!(second.shared("base 1.0.0 (lib)"), "hit");
    assert_eq!(second.shared("mid 1.0.0 (lib)"), "hit");
    assert_eq!(run_app(&two), ["11", "6"]);
}

/// The path that `env!` bakes in names the crate, so it is still right after
/// the lock changed and the old lock set is gone.
#[test]
fn test_crate_key_env_manifest_dir() {
    let mut crates = chain();
    let lib = "pub fn dir() -> &'static str {\n    env!(\"CARGO_MANIFEST_DIR\")\n}\n";
    crates.push(Krate::new(
        "place",
        "1.0.0",
        "",
        &[],
        &[("src/lib.rs", lib)],
    ));
    let world = World::new("ck-manifest-dir", crates);
    let ws = world.checkout(
        "ws",
        &[("place", "1.0.0"), ("leaf", "1.0.0")],
        &["place::dir()", "leaf::v()"],
    );
    world.build(&ws, &[]);
    let before = run_app(&ws)[0].clone();
    assert_eq!(
        PathBuf::from(&before),
        crate_dir(&world.home, "place-1.0.0")
    );
    // Another lock set needs the crate; everything else is evicted.
    world.relock(&ws, "0.1.0", &[("place", "1.0.0"), ("leaf", "1.0.1")]);
    world
        .build(&ws, &[])
        .assert_ran(&["app 0.1.0", "leaf 1.0.1"]);
    common::append_config(
        &world.home,
        "[gc]\ngrace_secs = 0\n[build]\nvendor_budget_bytes = 1\n",
    );
    world.build(&ws, &[]).assert_ran(&[]);
    let dirs: Vec<PathBuf> = crate_dirs(&world.home).into_iter().map(|d| d.1).collect();
    assert_eq!(
        dirs.len(),
        2,
        "the crates of the old set are gone: {dirs:?}"
    );
    let after = run_app(&ws)[0].clone();
    assert_eq!(after, before);
    assert!(Path::new(&after).join("Cargo.toml").is_file());
}

fn foreign_crates() -> Vec<Krate> {
    let native_build = r#"use std::{env, path::Path, process::Command};
fn main() {
    println!("cargo:rerun-if-changed=src/native.c");
    let out = env::var("OUT_DIR").unwrap();
    let object = Path::new(&out).join("native.o");
    let library = Path::new(&out).join("libxqnative.a");
    let run = |command: &mut Command| assert!(command.status().unwrap().success());
    run(Command::new("cc").args(["-c", "src/native.c", "-o"]).arg(&object));
    run(Command::new("ar").arg("crs").arg(&library).arg(&object));
    std::fs::write(Path::new(&out).join("version.txt"), "31").unwrap();
    println!("cargo:rustc-link-search=native={out}");
    println!("cargo:rustc-link-lib=static=xqnative");
    println!("cargo:include={out}");
}
"#;
    let reader_build = r#"fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let dir = std::env::var("DEP_XQNATIVE_INCLUDE").unwrap();
    let text = std::fs::read_to_string(format!("{dir}/version.txt")).unwrap();
    println!("cargo:rustc-env=XQ_SEEN={text}");
}
"#;
    let mut crates = chain();
    crates.extend([
        Krate::value("base", "2.0.0", 2),
        Krate::new(
            "native-sys",
            "1.0.0",
            "links = \"xqnative\"\n",
            &[],
            &[
                (
                    "src/lib.rs",
                    "extern \"C\" {\n    fn xq_native() -> i32;\n}\npub fn v() -> i32 {\n    unsafe { xq_native() }\n}\n",
                ),
                ("src/native.c", "int xq_native(void) { return 77; }\n"),
                ("build.rs", native_build),
            ],
        ),
        Krate::new(
            "reader",
            "1.0.0",
            "",
            &[("native-sys", "1.0.0")],
            &[
                (
                    "src/lib.rs",
                    "pub fn seen() -> &'static str {\n    env!(\"XQ_SEEN\")\n}\n",
                ),
                ("build.rs", reader_build),
            ],
        ),
        Krate::new(
            "answer",
            "1.0.0",
            "[lib]\nproc-macro = true\n",
            &[],
            &[(
                "src/lib.rs",
                "use proc_macro::TokenStream;\n#[proc_macro]\npub fn answer(_: TokenStream) -> TokenStream {\n    \"42\".parse().unwrap()\n}\n",
            )],
        ),
        Krate::new(
            "expands",
            "1.0.0",
            "",
            &[("answer", "1.0.0")],
            &[(
                "src/lib.rs",
                "pub fn v() -> u32 {\n    answer::answer!()\n}\n",
            )],
        ),
        Krate::new(
            "macscript",
            "1.0.0",
            "[build-dependencies]\nanswer = \"=1.0.0\"\n",
            &[("answer", "1.0.0")],
            &[
                (
                    "src/lib.rs",
                    "pub fn seen() -> &'static str {\n    env!(\"XQ_SEEN\")\n}\n",
                ),
                (
                    "build.rs",
                    "fn main() {\n    println!(\"cargo:rustc-env=XQ_SEEN={}\", answer::answer!() + 1);\n}\n",
                ),
            ],
        ),
    ]);
    crates
}

/// A project with a C library, a `DEP_*` reader, a macro, `[env]` and two
/// versions of one crate.
#[test]
fn test_crate_key_foreign_project() {
    let world = World::new("ck-foreign", foreign_crates());
    let mut deps: Vec<Dep> = vec![
        ("mid", "1.0.0"),
        ("base", "2.0.0"),
        ("native-sys", "1.0.0"),
        ("reader", "1.0.0"),
        ("expands", "1.0.0"),
        ("macscript", "1.0.0"),
        ("leaf", "1.0.0"),
    ];
    let ws = world.checkout(
        "ws",
        &deps,
        &[
            "mid::v()",
            "base::v()",
            "native_sys::v()",
            "reader::seen()",
            "expands::v()",
            "macscript::seen()",
            "leaf::v()",
        ],
    );
    write(
        &ws.join(".cargo/config.toml"),
        "[env]\nXQ_FOREIGN = \"yes\"\n",
    );
    world.build(&ws, &[]);
    assert_eq!(run_app(&ws), ["11", "2", "77", "31", "42", "43", "5"]);
    deps[6] = ("leaf", "1.0.1");
    world.relock(&ws, "0.1.0", &deps);
    let second = world.build(&ws, &[]);
    second.assert_ran(&["app 0.1.0", "leaf 1.0.1"]);
    assert_eq!(run_app(&ws), ["11", "2", "77", "31", "42", "43", "6"]);
}

#[test]
fn test_crate_key_git_dependency_is_refused() {
    let world = World::new("ck-git-dep", chain());
    let ws = world.checkout("ws", &[], &["1"]);
    write(
        &ws.join("Cargo.toml"),
        &(manifest("app", "0.1.0", "", &[])
            + "gitdep = { git = \"https://example.com/gitdep\" }\n"),
    );
    let source = "git+https://example.com/gitdep#0123456789012345678901234567890123456789";
    let lock = world.lock("0.1.0", &[]).trim_end().to_string()
        + &format!(
            "\ndependencies = [\n \"gitdep\",\n]\n\n[[package]]\nname = \"gitdep\"\nversion = \"1.0.0\"\nsource = \"{source}\"\n"
        );
    write(&ws.join("Cargo.lock"), &lock);
    let out = xqua(&world.home, &ws, &["build", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        json_out(&out)["error"]["code"],
        "conformance.git_dependency"
    );
    assert!(crate_dirs(&world.home).is_empty());
}

/// Other bytes under the same name and version, as from another registry
/// state: the crate and everything above it run again.
#[test]
fn test_crate_key_changed_checksum() {
    let mut world = World::new("ck-checksum", chain());
    let ws = world.checkout("ws", &CHAIN, &["mid::v()", "leaf::v()"]);
    world.build(&ws, &[]);
    world.publish(Krate::value("base", "1.0.0", 3));
    // The stored index still has the old checksum.
    fs::remove_dir_all(world.home.join("registry/index")).expect("index");
    let two = world.checkout("two", &CHAIN, &["mid::v()", "leaf::v()"]);
    let second = world.build(&two, &[]);
    second.assert_ran(&["app 0.1.0", "base 1.0.0", "mid 1.0.0"]);
    assert_eq!(run_app(&two), ["13", "5"]);
    world.build(&ws, &[]).assert_ran(&[]);
    assert_eq!(run_app(&ws), ["11", "5"]);
}

#[test]
fn test_crate_key_changed_feature() {
    let world = World::new("ck-feature", chain());
    let ws = world.checkout("ws", &CHAIN, &["mid::v()", "leaf::v()"]);
    let deps = [CHAIN[0], CHAIN[1], ("base", "1.0.0")];
    world.relock(&ws, "0.1.0", &deps);
    world.build(&ws, &[]);
    let text = fs::read_to_string(ws.join("Cargo.toml")).expect("manifest");
    let text = text.replace(
        "base = \"=1.0.0\"",
        "base = { version = \"=1.0.0\", features = [\"more\"] }",
    );
    write(&ws.join("Cargo.toml"), &text);
    let second = world.build(&ws, &[]);
    second.assert_ran(&["app 0.1.0", "base 1.0.0", "mid 1.0.0"]);
    assert_eq!(run_app(&ws), ["110", "5"]);
}

/// `mid` keeps its version and bytes, but not its dependency.
#[test]
fn test_crate_key_changed_transitive() {
    let mut crates = chain();
    crates.push(Krate::value("base", "1.0.1", 4));
    let mut world = World::new("ck-transitive", crates);
    // `mid` accepts any 1.x of `base`.
    let mut mid = Krate::new(
        "mid",
        "1.0.0",
        "[dependencies.base]\nversion = \"1\"\n",
        &[],
        &[("src/lib.rs", "pub fn v() -> u32 {\n    base::v() + 10\n}\n")],
    );
    mid.deps = vec![("base", "1.0.0")];
    let bytes = mid.bytes.clone();
    world.publish(mid);
    let ws = world.checkout("ws", &CHAIN, &["mid::v()", "leaf::v()"]);
    world.build(&ws, &[]);
    assert_eq!(run_app(&ws), ["11", "5"]);
    world.publish(Krate {
        name: "mid",
        version: "1.0.0",
        deps: vec![("base", "1.0.1")],
        features: &[],
        bytes,
    });
    world.relock(&ws, "0.1.0", &CHAIN);
    let second = world.build(&ws, &[]);
    second.assert_ran(&["app 0.1.0", "base 1.0.1", "mid 1.0.0"]);
    assert_eq!(run_app(&ws), ["14", "5"]);
}

#[test]
fn test_crate_key_tampered_source() {
    let world = World::new("ck-tamper", chain());
    let ws = world.checkout("ws", &CHAIN, &["mid::v()", "leaf::v()"]);
    world.build(&ws, &[]);
    let lib = crate_dir(&world.home, "base-1.0.0").join("src/lib.rs");
    let good = fs::read_to_string(&lib).expect("lib");
    fs::write(&lib, "pub fn v() -> u32 {\n    9\n}\n").expect("edit");
    world.build(&ws, &["--release"]);
    let events = xqua(&world.home, &world.home, &["events", "--json"]);
    ok(&events, "events");
    let events = json_out(&events)["data"].to_string();
    assert!(events.contains("vendor.repaired"), "{events}");
    assert_eq!(fs::read_to_string(&lib).expect("lib"), good);
    world.build(&ws, &[]).assert_ran(&[]);
    assert_eq!(run_app(&ws), ["11", "5"]);
}

/// Give `ws` a linker of its own, which makes every unit that links, and so
/// every build script run, one of this checkout.
fn own_linker(ws: &Path, name: &str) {
    let path = ws.join(name);
    write(&path, &format!("#!/bin/sh\n# {name}\nexec cc \"$@\"\n"));
    ok(
        &Command::new("chmod")
            .arg("+x")
            .arg(&path)
            .output()
            .expect("chmod"),
        "chmod",
    );
    write(
        &ws.join(".cargo/config.toml"),
        &format!(
            "[target.x86_64-unknown-linux-gnu]\nlinker = {:?}\n",
            path.display().to_string()
        ),
    );
    std::thread::sleep(Duration::from_millis(1100));
}

/// Another linker: units that link run again. Libraries do not link.
#[test]
fn test_crate_key_linker() {
    let world = World::new("ck-linker", foreign_crates());
    let deps: Vec<Dep> = vec![("expands", "1.0.0"), ("leaf", "1.0.0")];
    let ws = world.checkout("ws", &deps, &["expands::v()", "leaf::v()"]);
    own_linker(&ws, "one.sh");
    world.build(&ws, &[]);
    own_linker(&ws, "two.sh");
    let ran = world.build(&ws, &[]).ran();
    for package in ["app 0.1.0", "answer 1.0.0"] {
        assert!(ran.contains(package), "{package} links: {ran:?}");
    }
    assert_eq!(run_app(&ws), ["42", "5"]);
}

fn sandbox(world: &World, mode: &str) {
    common::append_config(&world.home, &format!("[build]\nsandbox = \"{mode}\"\n"));
}

/// A script that reads a crate it does not depend on, or lists all of them,
/// runs every time.
#[test]
fn test_crate_key_sibling_read() {
    for mode in ["auto", "off"] {
        let mut world = World::new(&format!("ck-sibling-{mode}"), chain());
        sandbox(&world, mode);
        let ws = world.checkout("ws", &CHAIN, &["leaf::v()"]);
        world.build(&ws, &[]);
        let sibling = crate_dir(&world.home, "leaf-1.0.0").join("src/lib.rs");
        let crates = world.home.join("build/vendor/c");
        world.publish(Krate::script("peeks", &sum_of(&sibling)));
        world.publish(Krate::script(
            "lists",
            &format!(
                "std::fs::read_dir({:?}).unwrap().count().to_string()",
                crates.display().to_string()
            ),
        ));
        let deps = [CHAIN[0], CHAIN[1], ("peeks", "1.0.0"), ("lists", "1.0.0")];
        app_files(&ws, &["peeks::seen()", "lists::seen()"]);
        world.relock(&ws, "0.1.0", &deps);
        for round in 0..2 {
            let build = world.build(&ws, &[]);
            for name in ["peeks 1.0.0", "lists 1.0.0"] {
                let label = run_label(name);
                let ran = build.ran_labels();
                assert!(ran.contains(&label), "{mode} {round}: {ran:?}");
                assert_eq!(build.shared(&label), "withheld:outside_root", "{mode}");
            }
        }
        assert_eq!(run_app(&ws), [sum(&sibling), "5".to_string()]);
    }
}

/// The number of files in `dir` whose name starts with `prefix`.
fn count_in(dir: &str, prefix: &str) -> String {
    format!(
        "std::fs::read_dir({dir}).map_or(0, |dir| dir.flatten().filter(|e| e.file_name().to_string_lossy().starts_with({prefix:?})).count()).to_string()"
    )
}

/// A macro crate, and a crate `user` whose `seen()` is what the macro found.
fn macro_pair(name: &'static str, user: &'static str, value: &str) -> [Krate; 2] {
    let body = format!(
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn look(_: TokenStream) -> TokenStream {{\n    let arg = |key: &str| std::env::args().find_map(|a| a.strip_prefix(key).map(String::from));\n    let after = |key: &str| std::env::args().skip_while(|a| a != key).nth(1);\n    let _ = (&arg, &after);\n    let seen: String = {value};\n    format!(\"{{seen:?}}\").parse().unwrap()\n}}\n"
    );
    let lib = format!("pub fn seen() -> &'static str {{\n    {name}::look!()\n}}\n");
    [
        Krate::new(
            name,
            "1.0.0",
            "[lib]\nproc-macro = true\n",
            &[],
            &[("src/lib.rs", &body)],
        ),
        Krate::new(
            user,
            "1.0.0",
            "",
            &[(name, "1.0.0")],
            &[("src/lib.rs", &lib)],
        ),
    ]
}

/// Code of a crate lists the artifacts of the build, where every other crate
/// of the lock shows up. It runs every time, so it sees a new crate.
#[test]
fn test_crate_key_artifact_listing() {
    let mut world = World::new("ck-artifacts", chain());
    world.publish(Krate::value("extra", "1.0.0", 1));
    let deps = "std::path::Path::new(&std::env::var(\"OUT_DIR\").unwrap()).ancestors().nth(3).unwrap().join(\"deps\")";
    world.publish(Krate::script("counts", &count_in(deps, "libextra")));
    let out_dir = "after(\"--out-dir\").unwrap()";
    for krate in macro_pair("listmac", "listuser", &count_in(out_dir, "libextra")) {
        world.publish(krate);
    }
    // What rustc was told to search holds the closure only.
    let search = "arg(\"dependency=\").unwrap()";
    for krate in macro_pair("argmac", "arguser", &count_in(search, "")) {
        world.publish(krate);
    }
    let mut locked = vec![
        ("counts", "1.0.0"),
        ("listuser", "1.0.0"),
        ("arguser", "1.0.0"),
    ];
    let exprs = ["counts::seen()", "listuser::seen()", "arguser::seen()"];
    let ws = world.checkout("ws", &locked, &exprs);
    own_linker(&ws, "one.sh");
    world.build(&ws, &[]);
    assert_eq!(run_app(&ws), ["0", "0", "1"]);
    locked.push(("extra", "1.0.0"));
    world.relock(&ws, "0.1.0", &locked);
    world.build(&ws, &[]);
    let last = world.build(&ws, &[]);
    // The rlib and the rmeta.
    assert_eq!(run_app(&ws), ["2", "2", "1"], "{:#?}", last.units());
    let ran = last.ran_labels();
    for (label, runs) in [
        (run_label("counts 1.0.0"), true),
        ("listuser 1.0.0 (lib)".to_string(), true),
        ("arguser 1.0.0 (lib)".to_string(), false),
    ] {
        assert_eq!(ran.contains(&label), runs, "{label}: {ran:?}");
    }
}

/// A crate compiles a source file of the crate that gave it the path.
#[test]
fn test_crate_provider_source_path() {
    let mut world = World::new("ck-provider-src", chain());
    let give = "fn main() {\n    println!(\"cargo:dir={}\", env!(\"CARGO_MANIFEST_DIR\"));\n}\n";
    world.publish(Krate::new(
        "gives",
        "1.0.0",
        "links = \"xqgives\"\n",
        &[],
        &[
            ("src/lib.rs", ""),
            (
                "src/part.rs",
                "pub fn at() -> &'static str {\n    file!()\n}\n",
            ),
            ("build.rs", give),
        ],
    ));
    let take = "fn main() {\n    println!(\"cargo:rustc-env=XQ_PART={}/src/part.rs\", std::env::var(\"DEP_XQGIVES_DIR\").unwrap());\n}\n";
    world.publish(Krate::new(
        "takes",
        "1.0.0",
        "",
        &[("gives", "1.0.0")],
        &[
            ("src/lib.rs", "include!(env!(\"XQ_PART\"));\n"),
            ("build.rs", take),
        ],
    ));
    let ws = world.checkout("ws", &[("takes", "1.0.0")], &["takes::at()"]);
    world.build(&ws, &[]);
    assert_eq!(run_app(&ws), ["/xq/vendor/gives-1.0.0/src/part.rs"]);
}

fn snoops(lock: &Path) -> [Krate; 3] {
    let body = format!(
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn lock_sum(_: TokenStream) -> TokenStream {{\n    let sum: String = {};\n    format!(\"{{sum:?}}\").parse().unwrap()\n}}\n",
        sum_of(lock)
    );
    [
        Krate::script("snoop", &sum_of(lock)),
        Krate::new(
            "lockmac",
            "1.0.0",
            "[lib]\nproc-macro = true\n",
            &[],
            &[("src/lib.rs", &body)],
        ),
        Krate::new(
            "snoopmac",
            "1.0.0",
            "",
            &[("lockmac", "1.0.0")],
            &[(
                "src/lib.rs",
                "pub fn seen() -> &'static str {\n    lockmac::lock_sum!()\n}\n",
            )],
        ),
    ]
}

/// Code of a crate reads the workspace lock without telling: it runs again
/// after a lock edit, with a trace and without one.
fn check_lock_readers(world: &mut World, ws: &Path, args: &[&str]) {
    let lock = ws.join("Cargo.lock");
    for krate in snoops(&lock) {
        world.publish(krate);
    }
    app_files(ws, &["snoop::seen()", "snoopmac::seen()"]);
    for leaf in ["1.0.0", "1.0.1"] {
        let deps = [("snoop", "1.0.0"), ("snoopmac", "1.0.0"), ("leaf", leaf)];
        world.relock(ws, "0.1.0", &deps);
        world.build(ws, args);
        assert_eq!(run_app(ws), [sum(&lock), sum(&lock)], "leaf {leaf}");
    }
}

#[test]
fn test_crate_key_reads_workspace_lock() {
    let mut world = World::new("ck-lock-read", chain());
    sandbox(&world, "off");
    let ws = world.checkout("ws", &[("leaf", "1.0.0")], &["leaf::v()"]);
    check_lock_readers(&mut world, &ws, &[]);
}

/// A session worktree is below the home, where reads are otherwise exempt.
#[test]
fn test_crate_key_reads_session_lock() {
    let mut world = World::new("ck-lock-session", chain());
    sandbox(&world, "off");
    let repo = world.checkout("repo-a", &[("leaf", "1.0.0")], &["leaf::v()"]);
    let home = world.home.clone();
    let json = |cwd: &Path, args: &[&str]| {
        let out = xqua(&home, cwd, args);
        ok(&out, &format!("{args:?}"));
        json_out(&out)["data"].clone()
    };
    let path = repo.to_str().expect("utf8");
    let added = json(&world.dir, &["repo", "add", "--json", path]);
    let repo_id = added["repo_id"].as_str().expect("repo id");
    let space = world.dir.join("space");
    let init = [
        "workspace",
        "init",
        space.to_str().expect("utf8"),
        "--name",
        "space",
    ];
    ok(&xqua(&home, &world.dir, &init), "workspace init");
    write(
        &space.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"space\"\nmembers = [{{ repo = \"{repo_id}\", pin = \"main\" }}]\n\n[sessions]\nlanding = \"gated\"\n\n[gates]\nrequired = []\n"
        ),
    );
    let new = [
        "session",
        "new",
        "--workspace",
        "space",
        "--repo",
        "repo-a",
        "--slug",
        "s1",
        "--json",
    ];
    let created = json(&space, &new);
    let ws = PathBuf::from(created["repos"][0]["worktree"].as_str().expect("worktree"));
    assert!(ws.starts_with(&home), "{}", ws.display());
    let id = created["id"].as_str().expect("session");
    ok(&xqua(&home, &ws, &["session", "open", id]), "session open");
    check_lock_readers(&mut world, &ws, &[]);
}

/// Without a trace the key contains the lock, and no traced result is taken.
#[test]
fn test_crate_key_untraced_is_lock_scoped() {
    let mut world = World::new("ck-untraced", chain());
    sandbox(&world, "off");
    let ws = world.checkout("ws", &[("leaf", "1.0.0")], &["leaf::v()"]);
    check_lock_readers(&mut world, &ws, &["--read-patch", "off"]);
    // Back to a lock that a traced and an untraced run have seen.
    let deps = [("snoop", "1.0.0"), ("snoopmac", "1.0.0"), ("leaf", "1.0.0")];
    world.relock(&ws, "0.1.0", &deps);
    world.build(&ws, &[]);
    world.relock(&ws, "0.1.1", &deps);
    let off = world.build(&ws, &["--read-patch", "off"]);
    assert!(off.ran_labels().contains(&run_label("snoop 1.0.0")));
    let lock = ws.join("Cargo.lock");
    assert_eq!(run_app(&ws), [sum(&lock), sum(&lock)]);
    // A crate that runs no code of its own keeps its key.
    assert!(!off.ran().contains("leaf 1.0.0"), "{:?}", off.ran());
}

/// Without a trace the result of a build script is not shared, but its checkout
/// uses it again until an input changes.
#[test]
fn test_untraced_script_is_reused_in_its_checkout() {
    const OFF: &[&str] = &["--read-patch", "off"];
    let settle = || std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut world = World::new("ck-off-reuse", chain());
    sandbox(&world, "off");
    let input = world.dir.join("input");
    write(&input, "one");
    let build = format!(
        "fn main() {{\n    let input = {:?};\n    println!(\"cargo:rerun-if-changed={{input}}\");\n    println!(\"cargo:rustc-env=XQ_SEEN={{}}\", std::fs::read_to_string(input).unwrap());\n}}\n",
        input.display().to_string()
    );
    let lib = "pub fn seen() -> &'static str {\n    env!(\"XQ_SEEN\")\n}\n";
    let files = [("src/lib.rs", lib), ("build.rs", build.as_str())];
    world.publish(Krate::new("declares", "1.0.0", "", &[], &files));
    let deps = [("declares", "1.0.0"), ("leaf", "1.0.0")];
    let ws = world.checkout("ws", &deps, &["declares::seen()"]);
    let run = run_label("declares 1.0.0");
    let ran = |build: &Build| build.ran_labels().contains(&run);
    // Two builds, because the first one leaves work for the next.
    let unchanged = |what: &str| {
        for _ in 0..2 {
            assert_eq!(world.build(&ws, OFF).data["executed"], 0, "{what}");
        }
        let noop = world.build(&ws, OFF).data;
        assert_eq!(noop["executed"], 0, "{what}: {noop}");
        assert_eq!(noop["io"]["fsyncs"], 2, "{what}: {noop}");
    };
    settle();
    let first = world.build(&ws, OFF);
    assert!(ran(&first));
    assert_eq!(first.shared(&run), "withheld:readpatch_off");
    unchanged("first");

    write(&input, "two");
    settle();
    assert!(ran(&world.build(&ws, OFF)), "a declared input changed");
    assert_eq!(run_app(&ws), ["two"]);
    unchanged("input");

    // What the script reads without telling is not known: the lock counts.
    world.relock(&ws, "0.1.0", &[("declares", "1.0.0"), ("leaf", "1.0.1")]);
    settle();
    assert!(ran(&world.build(&ws, OFF)), "the lock changed");
    unchanged("lock");

    let other = world.checkout("other", &deps, &["declares::seen()"]);
    settle();
    assert!(ran(&world.build(&other, OFF)), "it was shared");
    assert!(
        ran(&world.build(&ws, &[])),
        "a traced build took a result without a trace"
    );
}

/// The provider reads the workspace lock into its `OUT_DIR`; the reader of
/// that directory declares nothing.
#[test]
fn test_crate_key_links_provider_content() {
    let mut world = World::new("ck-links", foreign_crates());
    sandbox(&world, "off");
    let ws = world.checkout("ws", &[("leaf", "1.0.0")], &["leaf::v()"]);
    let lock = ws.join("Cargo.lock");
    let build = format!(
        "fn main() {{\n    println!(\"cargo:rerun-if-changed=build.rs\");\n    let out = std::env::var(\"OUT_DIR\").unwrap();\n    let text: String = {};\n    std::fs::write(format!(\"{{out}}/version.txt\"), text).unwrap();\n    println!(\"cargo:include={{out}}\");\n}}\n",
        sum_of(&lock)
    );
    world.publish(Krate::new(
        "native-sys",
        "1.0.0",
        "links = \"xqnative\"\n",
        &[],
        &[("src/lib.rs", ""), ("build.rs", &build)],
    ));
    app_files(&ws, &["reader::seen()"]);
    for leaf in ["1.0.0", "1.0.1"] {
        world.relock(&ws, "0.1.0", &[("reader", "1.0.0"), ("leaf", leaf)]);
        world.build(&ws, &[]);
        assert_eq!(run_app(&ws), [sum(&lock)], "leaf {leaf}");
    }
}

/// A script edits its own crate after xqua verified it: nothing is stored.
#[test]
fn test_crate_edited_before_publish() {
    let mut crates = chain();
    crates.push(Krate::script(
        "edits",
        "{ let f = concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/README\"); let b = std::fs::read(f).unwrap(); std::fs::write(f, b).unwrap(); \"done\".into() }",
    ));
    let world = World::new("ck-edited", crates);
    sandbox(&world, "off");
    let ws = world.checkout("ws", &[("edits", "1.0.0")], &["edits::seen()"]);
    for round in 0..2 {
        let build = world.build(&ws, &[]);
        let label = run_label("edits 1.0.0");
        assert!(build.ran_labels().contains(&label), "round {round}");
        assert_eq!(build.shared(&label), "withheld:crate_changed", "{round}");
    }
    assert_eq!(run_app(&ws), ["done"]);
}

fn first_build_crates() -> Vec<Krate> {
    let mut crates = foreign_crates();
    crates.extend([
        Krate::new(
            "upfile",
            "1.0.0",
            "",
            &[],
            &[
                ("src/lib.rs", "include!(\"../value.rs\");\n"),
                ("value.rs", "pub fn v() -> u32 {\n    8\n}\n"),
            ],
        ),
        Krate::script(
            "lists",
            "std::fs::read_dir(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src\")).unwrap().count().to_string()",
        ),
        // No `rerun-if-changed`: the whole package is an input.
        Krate::new(
            "whole",
            "1.0.0",
            "",
            &[],
            &[
                ("src/lib.rs", "pub fn v() -> u32 {\n    9\n}\n"),
                ("build.rs", "fn main() {}\n"),
            ],
        ),
    ]);
    crates
}

/// The crates were written right before the units that compile them, and there
/// was no wait in between where the file system allows that. All results are
/// stored all the same.
#[test]
fn test_first_build_withholds_nothing() {
    let deps: Vec<Dep> = vec![
        ("mid", "1.0.0"),
        ("native-sys", "1.0.0"),
        ("reader", "1.0.0"),
        ("expands", "1.0.0"),
        ("macscript", "1.0.0"),
        ("upfile", "1.0.0"),
        ("lists", "1.0.0"),
        ("whole", "1.0.0"),
    ];
    let exprs = [
        "mid::v()",
        "native_sys::v()",
        "reader::seen()",
        "expands::v()",
        "macscript::seen()",
        "upfile::v()",
        "lists::seen()",
        "whole::v()",
    ];
    let values = ["11", "77", "31", "42", "43", "8", "1", "9"];
    let mut waits = Vec::new();
    // A busy machine can be slow without waiting for the crates.
    for round in 0..4 {
        let world = World::new(&format!("ck-first-{round}"), first_build_crates());
        let ws = world.checkout("ws", &deps, &exprs);
        let first = world.build(&ws, &[]);
        for (label, ran, shared) in first.units() {
            assert!(ran, "{label} is {shared}");
            let reason = shared.strip_prefix("withheld:").unwrap_or_default();
            assert!(
                !["racy", "racy_vendor", "crate_changed"].contains(&reason),
                "{label} is {shared}"
            );
        }
        assert_eq!(run_app(&ws), values);
        world.build(&ws, &[]).assert_ran(&[]);
        let dir = fs::File::open(&world.home).expect("home");
        let on_ext4 = xqua_os::quiet_dir(&dir).expect("fstatfs").is_some();
        let took = first.data["receipt"]["vendor_verify_ms"].as_u64();
        waits.push(took.expect("time"));
        if !on_ext4 || waits[round] < 900 {
            return;
        }
    }
    panic!("every first build waited: {waits:?} ms");
}

/// The crate has its old bytes and times again when the compiler ends, but it
/// compiled others.
#[test]
fn test_crate_changed_and_restored_during_compile() {
    let set = |name: &str, value: u32| {
        format!(
            "#[proc_macro]\npub fn {name}(_: proc_macro::TokenStream) -> proc_macro::TokenStream {{\n    let dir = std::env::var(\"CARGO_MANIFEST_DIR\").unwrap();\n    let file = std::path::Path::new(&dir).join(\"src/value.rs\");\n    let time = std::fs::metadata(&file).unwrap().modified().unwrap();\n    std::fs::write(&file, \"pub fn v() -> u32 {{ {value} }}\\n\").unwrap();\n    std::fs::File::options().write(true).open(&file).unwrap().set_modified(time).unwrap();\n    proc_macro::TokenStream::new()\n}}\n"
        )
    };
    let swaps = set("change", 2) + &set("restore", 1);
    let mut crates = chain();
    crates.extend([
        Krate::new(
            "swaps",
            "1.0.0",
            "[lib]\nproc-macro = true\n",
            &[],
            &[("src/lib.rs", &swaps)],
        ),
        Krate::new(
            "swapped",
            "1.0.0",
            "",
            &[("swaps", "1.0.0")],
            &[
                (
                    "src/lib.rs",
                    "swaps::change!();\ninclude!(\"value.rs\");\nswaps::restore!();\n",
                ),
                ("src/value.rs", "pub fn v() -> u32 { 1 }\n"),
            ],
        ),
        // Reads a file of its own crate that is gone at the end.
        Krate::script(
            "ghost",
            "{ let f = concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/ghost\"); std::fs::write(f, \"seen\").unwrap(); let v = std::fs::read_to_string(f).unwrap(); std::fs::remove_file(f).unwrap(); v }",
        ),
    ]);
    let world = World::new("ck-restored", crates);
    sandbox(&world, "off");
    let deps = [("swapped", "1.0.0"), ("ghost", "1.0.0"), ("leaf", "1.0.0")];
    let ws = world.checkout("ws", &deps, &["swapped::v()", "ghost::seen()"]);
    for (round, args) in [&[][..], &[], &["--read-patch", "off"]]
        .into_iter()
        .enumerate()
    {
        let build = world.build(&ws, args);
        assert_eq!(run_app(&ws), ["2", "seen"], "{round}");
        for label in ["swapped 1.0.0 (lib)".to_string(), run_label("ghost 1.0.0")] {
            assert!(build.ran_labels().contains(&label), "{round}: {label}");
            let want = match args {
                [] => "withheld:crate_changed",
                _ => "withheld:readpatch_off",
            };
            assert_eq!(build.shared(&label), want, "{round}: {label}");
        }
    }
    let lib = crate_dir(&world.home, "swapped-1.0.0").join("src/value.rs");
    let text = fs::read_to_string(lib).expect("value");
    assert_eq!(text, "pub fn v() -> u32 { 1 }\n");
}

/// Tools look for `Cargo.toml` in every directory above the crate. Nothing is
/// there, so the unit is still shared and survives a lock edit.
#[test]
fn test_crate_ancestor_probe() {
    let mut world = World::new("ck-probe", chain());
    sandbox(&world, "off");
    // Above the home are the directories of this checkout, with a manifest,
    // so the probe has to stop at the home.
    let stop = world.home.display().to_string();
    world.publish(Krate::script(
        "probes",
        &format!(
            "std::path::Path::new(env!(\"CARGO_MANIFEST_DIR\")).ancestors().skip(1).take_while(|dir| dir.starts_with({stop:?})).filter(|dir| dir.join(\"Cargo.toml\").exists()).count().to_string()"
        ),
    ));
    let ws = world.checkout(
        "ws",
        &[("probes", "1.0.0"), ("leaf", "1.0.0")],
        &["probes::seen()"],
    );
    let first = world.build(&ws, &[]);
    let label = run_label("probes 1.0.0");
    assert!(
        !first.shared(&label).starts_with("withheld"),
        "{:?}",
        first.units()
    );
    world.relock(&ws, "0.1.0", &[("probes", "1.0.0"), ("leaf", "1.0.1")]);
    world
        .build(&ws, &[])
        .assert_ran(&["app 0.1.0", "leaf 1.0.1"]);
    assert_eq!(run_app(&ws), ["0"]);
}

/// A test can start another xqua, which has to know that this one holds the
/// crates of the home. The variable is not part of the test's key.
#[test]
fn test_crate_home_is_named_to_tests() {
    let world = World::new("ck-held", chain());
    let ws = world.checkout("ws", &CHAIN, &["leaf::v()"]);
    write(
        &ws.join("tests/held.rs"),
        "#[test]\nfn held() {\n    assert_eq!(std::env::var(\"XQUA_CRATES_HELD\").unwrap().len(), 32);\n}\n",
    );
    // The suite was written after the checkout, and would be too young beside new crates:
    // see `test_new_workspace_files_beside_a_new_crate_compile_twice`.
    std::thread::sleep(Duration::from_millis(1100));
    // A value from the caller names another home.
    let test = |caller: &str| {
        let out = common::command(&world.home, &ws)
            .args(["test", "--json"])
            .env("XQUA_CRATES_HELD", caller)
            .output()
            .expect("xqua test");
        ok(&out, "xqua test");
        json_out(&out)["data"].clone()
    };
    test("one");
    let second = test("another");
    assert_eq!(second["executed"], 0, "{second}");
}

/// A test that runs the `xqua` beside a project in `target/tmp` on it, with a
/// home of its own there. Nothing of that is a read or a write of the suite.
const RUNS_XQUA: &str = r#"#[test]
fn inner() {
    let tmp = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let dir = tmp.join("inner");
    for (name, text) in [
        ("Cargo.toml", include_str!("../fixture/Cargo.toml")),
        ("Cargo.lock", include_str!("../fixture/Cargo.lock")),
        ("rust-toolchain.toml", include_str!("../fixture/rust-toolchain.toml")),
        ("src/main.rs", include_str!("../fixture/main.rs")),
        ("home/config.toml", "[daemon]\nenabled = false\n"),
    ] {
        let path = dir.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let out = std::process::Command::new(tmp.join("xqua"))
        .args(["check", "--json"])
        .current_dir(&dir)
        .env("XQUA_HOME", dir.join("home"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}
"#;

/// What an `xqua` that a test starts asks the machine, such as the boot it runs
/// in or its memory limit, is no read of the suite.
///
/// `ceiling: such a suite is still not reused, because the inner run looks for
/// .cargo/config.toml and Cargo.toml above the workspace, and in a sandbox its
/// rustc reads the huge page setting, revisit: when those reads are recorded`.
#[test]
fn test_suite_that_runs_xqua_probes_no_host_state() {
    for mode in ["trace", "auto"] {
        let world = World::new(&format!("ck-inner-{mode}"), Vec::new());
        common::append_config(&world.home, &format!("[test]\nsandbox = \"{mode}\"\n"));
        let ws = world.checkout("ws", &[], &["1"]);
        let inner = world.checkout("inner", &[], &["2"]);
        fs::create_dir_all(ws.join("fixture")).expect("fixture");
        for name in ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml"] {
            fs::copy(inner.join(name), ws.join("fixture").join(name)).expect("copy");
        }
        fs::copy(inner.join("src/main.rs"), ws.join("fixture/main.rs")).expect("copy");
        write(&ws.join("tests/inner.rs"), RUNS_XQUA);
        let bin = ws.join("target/tmp/xqua");
        fs::create_dir_all(bin.parent().expect("parent")).expect("target/tmp");
        if fs::hard_link(common::BIN, &bin).is_err() {
            fs::copy(common::BIN, &bin).expect("copy xqua");
        }
        let out = common::command(&world.home, &ws)
            .args(["test", "--test", "inner", "--json"])
            .env_remove("LD_LIBRARY_PATH")
            .output()
            .expect("xqua test");
        ok(&out, "xqua test");
        let report = json_out(&out)["data"]["tests"]["suite_reports"][0].clone();
        assert_eq!(report["read_patch_status"], "verified", "{mode}: {report}");
        let asked = report["impure_samples"].to_string();
        assert!(
            !asked.contains("boot_id") && !asked.contains("/memory."),
            "{mode}: {report}"
        );
    }
}

/// A build of another project that stays in its build script, so that the
/// store is in use, until this is dropped.
struct Busy {
    go: PathBuf,
    child: std::process::Child,
}

impl Busy {
    fn start(world: &World) -> Busy {
        let ws = world.checkout("busy", &[], &["1"]);
        let (at, go) = (world.dir.join("at"), world.dir.join("go"));
        write(
            &ws.join("build.rs"),
            &format!(
                "fn main() {{\n    std::fs::write({at:?}, \"\").unwrap();\n    for _ in 0..6000 {{\n        if std::path::Path::new({go:?}).exists() {{\n            return;\n        }}\n        std::thread::sleep(std::time::Duration::from_millis(20));\n    }}\n}}\n"
            ),
        );
        let mut child = common::command(&world.home, &ws)
            .args(["build", "--json"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("busy build");
        while !at.exists() {
            assert!(child.try_wait().expect("child").is_none(), "busy ended");
            std::thread::sleep(Duration::from_millis(20));
        }
        Busy { go, child }
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        let _ = fs::write(&self.go, "");
        let _ = self.child.wait();
    }
}

/// A macro that keeps the sum of `file` in its temporary directory and takes
/// it from there the next time.
fn caching_macro(file: &Path) -> [Krate; 2] {
    let value = format!(
        "{{ let cache = std::env::temp_dir().join(\"xq-cache\"); std::fs::read_to_string(&cache).unwrap_or_else(|_| {{ let v: String = {}; std::fs::write(&cache, &v).unwrap(); v }}) }}",
        sum_of(file)
    );
    macro_pair("cachemac", "cacheuser", &value)
}

/// While another build uses the store, nothing cleans it. A compile still
/// starts with an empty temporary directory.
#[test]
fn test_crate_temp_dir_is_empty_again() {
    let mut world = World::new("ck-temp", chain());
    sandbox(&world, "off");
    let ws = world.checkout("ws", &[("leaf", "1.0.0")], &["leaf::v()"]);
    let lock = ws.join("Cargo.lock");
    for krate in caching_macro(&lock) {
        world.publish(krate);
    }
    app_files(&ws, &["cacheuser::seen()"]);
    let _busy = Busy::start(&world);
    for leaf in ["1.0.0", "1.0.1"] {
        world.relock(&ws, "0.1.0", &[("cacheuser", "1.0.0"), ("leaf", leaf)]);
        let build = world.build(&ws, &[]);
        assert_eq!(run_app(&ws), [sum(&lock)], "leaf {leaf}");
        let label = "cacheuser 1.0.0 (lib)";
        assert_eq!(build.shared(label), "withheld:outside_root", "leaf {leaf}");
    }
    let left = fs::read_dir(world.home.join("build/shared/scratch")).expect("scratch");
    assert_eq!(left.count(), 0, "each compile removes its own");
}

/// The same for the same unit in two checkouts.
#[test]
fn test_crate_temp_dir_is_not_shared_by_checkouts() {
    let mut world = World::new("ck-temp-two", chain());
    sandbox(&world, "off");
    let file = world.dir.join("input");
    for krate in caching_macro(&file) {
        world.publish(krate);
    }
    let deps = [("cacheuser", "1.0.0")];
    let one = world.checkout("one", &deps, &["cacheuser::seen()"]);
    let two = world.checkout("two", &deps, &["cacheuser::seen()"]);
    let _busy = Busy::start(&world);
    for (ws, text) in [(&one, "a"), (&two, "b"), (&one, "c")] {
        fs::write(&file, text).expect("input");
        world.build(ws, &[]);
        assert_eq!(run_app(ws), [sum(&file)], "{}", ws.display());
    }
}

/// The path of `TMPDIR` in the output of a macro. A reused result names the
/// same directory that a new run would get, and a run that got another one, as
/// the same unit was being compiled elsewhere, is never reused.
#[test]
fn test_crate_temp_dir_path_in_output() {
    let mut world = World::new("ck-temp-path", chain());
    for krate in macro_pair(
        "tempmac",
        "tempuser",
        "std::env::temp_dir().display().to_string()",
    ) {
        world.publish(krate);
    }
    let label = "tempuser 1.0.0 (lib)";
    let deps = [("tempuser", "1.0.0"), ("leaf", "1.0.0")];
    let exprs = ["tempuser::seen()", "leaf::v()"];
    let one = world.checkout("one", &deps, &exprs);
    let first = world.build(&one, &[]);
    let usual = run_app(&one)[0].clone();
    let units = first.data["receipt"]["units"].as_array().expect("units");
    let unit = units.iter().find(|unit| unit["unit"] == label);
    let pre = unit.expect("unit")["pre"].as_str().expect("pre");
    let store = world.home.join("build/shared");
    assert_eq!(usual, store.join("scratch").join(pre).display().to_string());

    let two = world.checkout("two", &deps, &exprs);
    assert_eq!(world.build(&two, &[]).shared(label), "hit");
    assert_eq!(run_app(&two)[0], usual);

    // Another compile of the unit holds the usual directory.
    let entries = store.join("u").join(&pre[..2]).join(pre);
    xqua_test_support::unlock(&entries);
    fs::remove_dir_all(&entries).expect("entry");
    let three = world.checkout("three", &deps, &exprs);
    let lock = fs::File::create(store.join(format!("claims/tmp-{pre}.lock"))).expect("lock");
    lock.lock().expect("claim");
    for round in 0..2 {
        let build = world.build(&three, &[]);
        assert_eq!(build.shared(label), "withheld:temp_dir", "round {round}");
        assert!(build.ran_labels().contains(label), "round {round}");
        assert_ne!(run_app(&three)[0], usual, "round {round}");
    }
    drop(lock);
    let build = world.build(&three, &[]);
    assert!(build.ran_labels().contains(label), "{:?}", build.units());
    assert_eq!(run_app(&three)[0], usual);
    world.build(&three, &[]).assert_ran(&[]);

    // Another home has another path, so the unit does not get there.
    let mirror = world.dir.join("mirror");
    let push = common::command(&world.home, &three)
        .args(["remote", "push", "--shared", "--json"])
        .env("XQUA_REMOTE_URL", format!("file://{}", mirror.display()))
        .env("XQUA_REMOTE_MODE", "read-write")
        .output()
        .expect("push");
    ok(&push, "push");
    let pushed = Command::new("grep")
        .args(["-rlE", "leaf 1.0.0|tempuser 1.0.0"])
        .arg(&mirror)
        .output()
        .expect("grep");
    let pushed = String::from_utf8_lossy(&pushed.stdout).into_owned();
    assert!(!pushed.is_empty(), "control: leaf is pushed");
    assert!(!pushed.contains(pre), "{pushed}");
}

/// A build right after a checkout, with a new crate in the lock. Nothing waits for the
/// crate, so nothing makes the files of the workspace older either, and no earlier
/// result names them for a look. The result is right but not kept.
#[test]
fn test_new_workspace_files_beside_a_new_crate_compile_twice() {
    const APP: &str = "app 0.1.0 (bin app)";
    let world = World::new("ck-young-ws", chain());
    let ws = world.checkout("ws", &CHAIN, &["mid::v()", "leaf::v()"]);
    let main = ws.join("src/main.rs");
    let touch = |time: SystemTime| {
        let file = fs::File::options().write(true).open(&main);
        file.expect("open").set_modified(time).expect("touch");
    };
    // Young by its times, however late the compiler starts.
    touch(SystemTime::now() + Duration::from_secs(3600));
    let first = world.build(&ws, &[]);
    first.assert_ran(&["app 0.1.0", "base 1.0.0", "leaf 1.0.0", "mid 1.0.0"]);
    assert_eq!(first.shared(APP), "withheld:racy");
    assert_eq!(first.shared("leaf 1.0.0 (lib)"), "published");
    assert_eq!(run_app(&ws), ["11", "5"]);
    touch(SystemTime::now());
    std::thread::sleep(Duration::from_millis(1100));
    // It would be a hit if the first result were in the shared store.
    let second = world.build(&ws, &[]);
    second.assert_ran(&["app 0.1.0"]);
    assert_eq!(second.shared(APP), "published");
    assert_eq!(run_app(&ws), ["11", "5"]);
    world.build(&ws, &[]).assert_ran(&[]);
}

/// A lock edit leaves the key of this suite as it is. What a run left in its
/// temporary directory, or where older versions had it, is not there for the
/// next one, which would pass on it.
#[test]
fn test_crate_test_temp_dir_is_empty_after_lock_edit() {
    let world = World::new("ck-test-temp", chain());
    common::append_config(&world.home, "[test]\nsandbox = \"off\"\n");
    let ws = world.checkout("ws", &CHAIN, &["mid::v()", "leaf::v()"]);
    write(
        &ws.join("tests/left.rs"),
        "#[test]\nfn left() {\n    let file = std::env::temp_dir().join(\"left\");\n    let there = file.exists();\n    std::fs::write(&file, \"\").unwrap();\n    assert!(there, \"XQ_EMPTY\");\n}\n",
    );
    // The first run does not wait for the crates, so the suite would be too young: see
    // `test_new_workspace_files_beside_a_new_crate_compile_twice`.
    std::thread::sleep(Duration::from_millis(1100));
    let test = || {
        let out = xqua(&world.home, &ws, &["test", "--test", "left", "--json"]);
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!out.status.success() && all.contains("XQ_EMPTY"), "{all}");
        let data = json_out(&out)["data"].clone();
        // The output of a failed test has no key.
        let receipt = fs::read(data["receipt_path"].as_str().expect("path")).expect("receipt");
        let receipt: Value = serde_json::from_slice(&receipt).expect("JSON");
        let key = receipt["tests"]["suite_reports"][0]["test_key"].clone();
        (data, key.as_str().expect("key").to_string())
    };
    let (_, key) = test();
    let lock = ws.join("Cargo.lock");
    let text = fs::read_to_string(&lock).expect("lock");
    write(&lock, &format!("{text}\n# edited\n"));
    world.fetch(&ws);
    for file in ["tmp/left", "left"] {
        write(&world.home.join("build/scratch").join(&key).join(file), "");
    }
    let (data, again) = test();
    assert_eq!(again, key, "the edit does not change the key");
    Build { data }.assert_ran(&[]);
}

/// Project code of a crate that ran without a sandbox for one project is not
/// reused by a native task of another one, which has to run it in its own.
/// Crates without such code are reused.
#[test]
fn test_crate_reuse_respects_the_sandbox() {
    let mut world = World::new("ck-label", foreign_crates());
    world.publish(Krate::script("scripted", "\"yes\".into()"));
    let config = world.home.join("config.toml");
    let deps: Vec<Dep> = vec![
        ("expands", "1.0.0"),
        ("scripted", "1.0.0"),
        ("leaf", "1.0.0"),
    ];
    let exprs = ["expands::v()", "scripted::seen()", "leaf::v()"];
    let one = world.checkout("one", &deps, &exprs);
    let two = world.checkout("two", &deps, &exprs);
    let settings = fs::read_to_string(&config).expect("config");
    sandbox(&world, "off");
    world.build(&one, &[]);
    write(&config, &settings);
    write(
        &two.join("xqua.toml"),
        &format!(
            "[workspace]\nschema = 1\nname = \"two\"\nmembers = []\n{}",
            common::task("build", &["xqua", "build", "--json"], "")
        ),
    );
    let native = || {
        let out = xqua(&world.home, &two, &["task", "run", "build"]);
        ok(&out, "native build");
        Build {
            data: common::first_json(&out)["data"].clone(),
        }
    };
    let ran = native().ran_labels();
    for (label, runs) in [
        (run_label("scripted 1.0.0"), true),
        ("expands 1.0.0 (lib)".to_string(), true),
        ("leaf 1.0.0 (lib)".to_string(), false),
    ] {
        assert_eq!(ran.contains(&label), runs, "{label}: {ran:?}");
    }
    assert_eq!(run_app(&two), ["42", "yes", "5"]);
    native().assert_ran(&[]);
}

/// The number that `cksum` gives for a file.
fn cksum(path: &Path) -> String {
    let out = Command::new("cksum").arg(path).output().expect("cksum");
    ok(&out, "cksum");
    let text = String::from_utf8(out.stdout).expect("utf8");
    text.split(' ').next().expect("sum").to_string()
}

/// A program at `path` that starts `real` with an object file added, which
/// defines `xq_sum` as the `cksum` of `read`.
fn linking_wrapper(path: &Path, real: &str, read: &Path) {
    let script = format!(
        "#!/bin/sh\nset -e\nsum=$(cksum < '{}' | cut -d' ' -f1)\ndir=$(mktemp -d)\necho \"unsigned long xq_sum = ${{sum}}UL;\" > $dir/s.c\n/usr/bin/cc -c -o $dir/s.o $dir/s.c\n{real} \"$@\" $dir/s.o\nrm -r $dir\n",
        read.display()
    );
    write(path, &script);
    let made = Command::new("chmod").arg("+x").arg(path).output();
    ok(&made.expect("chmod"), "chmod");
}

/// What [`linking_wrapper`] linked in.
const LINKED_SUM: &str = "{ extern \"C\" { static xq_sum: u64; } unsafe { xq_sum }.to_string() }";

/// A program of the project that links build scripts reads the lock. Such a
/// link has no trace, so it is done again after a lock edit.
#[test]
fn test_crate_key_link_program_reads_the_lock() {
    let mut world = World::new("ck-link-program", chain());
    sandbox(&world, "off");
    world.publish(Krate::script("linked", LINKED_SUM));
    let host = "[target.x86_64-unknown-linux-gnu]\n";
    for (at, name) in ["linker", "dir", "args", "found", "path"]
        .into_iter()
        .enumerate()
    {
        let ws = world.checkout(name, &[("leaf", "1.0.0")], &["linked::seen()", LINKED_SUM]);
        let lock = ws.join("Cargo.lock");
        let bin = ws.join("bin");
        linking_wrapper(&bin.join("mycc"), "/usr/bin/cc", &lock);
        let shown = bin.display();
        // The driver finds these by name.
        let tool = ["", "ld", "ld", "ld.bfd", "cc"][at];
        if !tool.is_empty() {
            linking_wrapper(&bin.join(tool), &format!("/usr/bin/{tool}"), &lock);
        }
        let path = std::env::var("PATH").expect("PATH");
        let gnu = "\"-Clinker-features=-lld\"";
        let config = match name {
            "linker" => format!("{host}linker = \"{shown}/mycc\"\n"),
            "dir" => format!("{host}rustflags = [{gnu}, \"-Clink-arg=-B{shown}\"]\n"),
            "args" => format!("{host}rustflags = [{gnu}, \"-C\", \"link-args=-B {shown}\"]\n"),
            "found" => format!(
                "{host}rustflags = [\"-Clink-arg=-fuse-ld=bfd\", \"-Clink-arg=-B{shown}/\"]\n"
            ),
            _ => String::new(),
        };
        write(&ws.join(".cargo/config.toml"), &config);
        // The last one is a directory of the project first on the caller's `PATH`.
        let path = match name {
            "path" => format!("{shown}:{path}"),
            _ => path,
        };
        let build = |ws: &Path| {
            let mut build = common::command(&world.home, ws);
            let out = build.args(["build", "--json"]).env("PATH", &path).output();
            ok(&out.expect("xqua"), name);
        };
        for leaf in ["1.0.0", "1.0.1"] {
            world.relock(&ws, "0.1.0", &[("linked", "1.0.0"), ("leaf", leaf)]);
            build(&ws);
            let sum = cksum(&lock);
            assert_eq!(run_app(&ws), [sum.clone(), sum], "{name}, leaf {leaf}");
        }
        // Nothing else changed for the package.
        let text = fs::read_to_string(&lock).expect("lock");
        write(&lock, &format!("{text}\n# note\n"));
        world.fetch(&ws);
        build(&ws);
        let sum = cksum(&lock);
        assert_eq!(run_app(&ws), [sum.clone(), sum], "{name}, note");
    }
}

/// The same for a package of the workspace, when no dependency changed.
#[test]
fn test_crate_key_link_program_of_the_workspace() {
    let world = World::new("ck-link-own", chain());
    sandbox(&world, "off");
    let ws = world.checkout("ws", &[("leaf", "1.0.0")], &[LINKED_SUM]);
    let lock = ws.join("Cargo.lock");
    let linker = ws.join("bin/mycc");
    linking_wrapper(&linker, "/usr/bin/cc", &lock);
    let config = format!(
        "[target.x86_64-unknown-linux-gnu]\nlinker = {:?}\n",
        linker.display().to_string()
    );
    write(&ws.join(".cargo/config.toml"), &config);
    let text = fs::read_to_string(&lock).expect("lock");
    for note in ["", "# note\n"] {
        write(&lock, &format!("{text}{note}"));
        world.fetch(&ws);
        world.build(&ws, &[]);
        assert_eq!(run_app(&ws), [cksum(&lock)], "{note}");
    }
    world.build(&ws, &[]).assert_ran(&[]);
}

/// Linkers of the system do not read the project, so a lock edit does not make
/// anything link again but the package that changed.
#[test]
fn test_crate_key_system_linker_keeps_reuse() {
    let mut world = World::new("ck-link-system", chain());
    // Programs in the home directory do not start in it.
    sandbox(&world, "off");
    world.publish(Krate::script("scripted", "String::from(\"s\")"));
    let host = "[target.x86_64-unknown-linux-gnu]\n";
    let mut configs = vec![
        ("path", "linker = \"/usr/bin/cc\"\n".to_string()),
        ("name", "linker = \"gcc\"\n".to_string()),
        (
            "bfd",
            "rustflags = [\"-Clink-arg=-fuse-ld=bfd\", \"-Clink-arg=-Wl,--as-needed\"]\n"
                .to_string(),
        ),
    ];
    let found = |tool: &str| {
        let path = std::env::var_os("PATH").unwrap_or_default();
        std::env::split_paths(&path).any(|dir| dir.join(tool).is_file())
    };
    if found("mold") {
        let flags = "rustflags = [\"-Clink-arg=-fuse-ld=mold\"]\n";
        configs.push(("mold", flags.to_string()));
    }
    if Path::new("/usr/bin/clang").is_file() {
        configs.push(("clang", "linker = \"/usr/bin/clang\"\n".to_string()));
    }
    for (name, config) in configs {
        let deps = |leaf| [("scripted", "1.0.0"), ("leaf", leaf)];
        let ws = world.checkout(name, &deps("1.0.0"), &["scripted::seen()", "leaf::v()"]);
        write(&ws.join(".cargo/config.toml"), &format!("{host}{config}"));
        std::thread::sleep(Duration::from_millis(1100));
        world.build(&ws, &[]);
        world.relock(&ws, "0.1.0", &deps("1.0.1"));
        let build = world.build(&ws, &[]);
        assert!(
            !build.ran().contains("scripted 1.0.0"),
            "{name}: {:#?}",
            build.units()
        );
        assert_eq!(run_app(&ws), ["s", "6"], "{name}");
    }
}

/// Linker settings do not concern a library that does not link, and a
/// directory outside of the project holds nothing made from the lock.
#[test]
fn test_crate_key_search_dirs_keep_reuse() {
    let mut world = World::new("ck-search-dirs", chain());
    sandbox(&world, "off");
    world.publish(Krate::script("scripted", "String::from(\"s\")"));
    let lib = world.dir.join("other/lib");
    write(&lib.join("a"), "");
    let shown = lib.display();
    let deps = |leaf| [("mid", "1.0.0"), ("scripted", "1.0.0"), ("leaf", leaf)];
    let exprs = ["mid::v()", "scripted::seen()", "leaf::v()"];
    let run = |name: &str, setting: &str| {
        let ws = world.checkout(name, &deps("1.0.0"), &exprs);
        linking_wrapper(&ws.join("cc"), "/usr/bin/cc", &ws.join("Cargo.lock"));
        write(&ws.join("lib/a"), "");
        let setting = setting.replace("<ws>", ws.to_str().expect("utf8"));
        let config = format!("[target.x86_64-unknown-linux-gnu]\n{setting}\n");
        write(&ws.join(".cargo/config.toml"), &config);
        std::thread::sleep(Duration::from_millis(1100));
        world.build(&ws, &[]);
        world.relock(&ws, "0.1.0", &deps("1.0.1"));
        let build = world.build(&ws, &[]);
        let ran = build.ran();
        assert_eq!(run_app(&ws), ["11", "s", "6"], "{name}");
        for krate in ["base 1.0.0", "mid 1.0.0"] {
            assert!(!ran.contains(krate), "{name}: {ran:?}");
        }
        // The link of the build script. Its run looks for libraries in an rpath.
        let labels = build.ran_labels();
        (ws, labels.contains("scripted 1.0.0 (build-script)"))
    };
    for (name, flag) in [
        ("arg", format!("-Clink-arg=-L{shown}")),
        ("rpath", format!("-Clink-arg=-Wl,-rpath,{shown}")),
        ("plain", format!("-L{shown}")),
    ] {
        let (ws, linked) = run(name, &format!("rustflags = [{flag:?}]"));
        assert!(!linked, "{name}");
        if name == "plain" {
            // The key of every unit has the content of this one.
            write(&lib.join("b"), "");
            std::thread::sleep(Duration::from_millis(1100));
            assert!(world.build(&ws, &[]).ran().contains("base 1.0.0"));
        }
    }
    // What the project can make from the lock makes only links run again.
    for (name, setting) in [
        ("own-dir", "rustflags = [\"-Clink-arg=-L<ws>/lib\"]"),
        ("own-linker", "linker = \"<ws>/cc\""),
    ] {
        assert!(run(name, setting).1, "{name}");
    }
}

/// A crate includes files outside of its directory by a path that starts
/// inside.
#[test]
fn test_crate_include_above_the_crate() {
    let mut world = World::new("ck-include-up", chain());
    let ws = world.checkout("ws", &[("leaf", "1.0.0")], &["leaf::v()"]);
    let include = |file: &str| {
        format!(
            "pub fn seen() -> String {{\n    include_bytes!(\"../../../../../../../ws/{file}\").iter().map(|b| *b as u64).sum::<u64>().to_string()\n}}\n"
        )
    };
    for (name, file) in [("uplock", "Cargo.lock"), ("upnote", "note")] {
        let body = include(file);
        let krate = Krate::new(name, "1.0.0", "", &[], &[("src/lib.rs", &body)]);
        world.publish(krate);
    }
    app_files(&ws, &["uplock::seen()", "upnote::seen()"]);
    let (lock, note) = (ws.join("Cargo.lock"), ws.join("note"));
    for (leaf, text) in [("1.0.0", "a"), ("1.0.1", "a"), ("1.0.1", "b")] {
        write(&note, text);
        let deps = [("uplock", "1.0.0"), ("upnote", "1.0.0"), ("leaf", leaf)];
        world.relock(&ws, "0.1.0", &deps);
        world.build(&ws, &[]);
        assert_eq!(run_app(&ws), [sum(&lock), sum(&note)], "{leaf} {text}");
    }
    world.build(&ws, &[]).assert_ran(&[]);
}

/// A macro keeps what it read from the lock next to the output of its unit,
/// under a name like those that rustc uses.
#[test]
fn test_crate_macro_cache_next_to_the_output() {
    let mut world = World::new("ck-out-cache", chain());
    sandbox(&world, "off");
    let ws = world.checkout("ws", &[("leaf", "1.0.0")], &["leaf::v()"]);
    let lock = ws.join("Cargo.lock");
    let stem =
        "format!(\"{}{}\", after(\"--crate-name\").unwrap(), arg(\"extra-filename=\").unwrap())";
    let names = [
        (
            "stemmac",
            "stemuser",
            format!("format!(\"lib{{}}.cache\", {stem})"),
        ),
        ("tempmac", "tempuser", "\"rmetaAbCd12\"".to_string()),
    ];
    for (mac, user, name) in names {
        let value = format!(
            "{{ let cache = std::path::Path::new(&after(\"--out-dir\").unwrap()).join({name}); std::fs::read_to_string(&cache).unwrap_or_else(|_| {{ let v: String = {}; std::fs::write(&cache, &v).unwrap(); v }}) }}",
            sum_of(&lock)
        );
        for krate in macro_pair(mac, user, &value) {
            world.publish(krate);
        }
    }
    app_files(&ws, &["stemuser::seen()"]);
    for leaf in ["1.0.0", "1.0.1"] {
        world.relock(&ws, "0.1.0", &[("stemuser", "1.0.0"), ("leaf", leaf)]);
        world.build(&ws, &[]);
        assert_eq!(run_app(&ws), [sum(&lock)], "leaf {leaf}");
    }
    // The other name is not one of this unit, so the file stays, but a result
    // made of it is never reused.
    app_files(&ws, &["tempuser::seen()"]);
    for leaf in ["1.0.0", "1.0.1"] {
        world.relock(&ws, "0.1.0", &[("tempuser", "1.0.0"), ("leaf", leaf)]);
        let build = world.build(&ws, &[]);
        let shared = build.shared("tempuser 1.0.0 (lib)");
        assert_eq!(shared, "withheld:outside_root", "leaf {leaf}");
    }
}
