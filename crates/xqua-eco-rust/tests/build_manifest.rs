//! The build view of manifests: inheritance, targets, features,
//! platform-gated edges, lints, profiles, and cfg evaluation.

use std::{
    fs,
    path::{Path, PathBuf},
};

use xqua_eco_rust::{
    build_manifest::{
        BuildDepKind, BuildScript, FeatureValue, Lto, parse_build_manifest, parse_root,
        parse_root_for_profile, validate_profile_name,
    },
    cfg::{Cfg, CfgExpr, Platform, parse_cfg, parse_cfg_list},
    manifest,
};
use xqua_os::Host;

fn write(dir: &Path, rel: &str, text: &str) -> PathBuf {
    let path = dir.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent");
    }
    fs::write(&path, text).expect("write");
    path
}

fn fixture() -> PathBuf {
    let ws = xqua_test_support::scratch("build-manifest").join("ws");
    write(
        &ws,
        "Cargo.toml",
        r#"[workspace]
resolver = "3"
members = ["crates/*"]
default-members = ["crates/app"]

[workspace.package]
version = "1.2.3"
edition = "2024"
authors = ["A <a@x>", "B <b@x>"]
license = "MIT"
readme = "README.md"
license-file = "LICENSE.txt"
rust-version = "1.97"

[workspace.dependencies]
lib-a = { path = "crates/lib-a", version = "1.2.3", features = ["one"], default-features = false }
plain = "1.0"

[workspace.lints.rust]
missing_docs = "warn"
unexpected_cfgs = { level = "warn", priority = -1, check-cfg = ['cfg(xq)', 'cfg(xr, values("a"))'] }

[workspace.lints.clippy]
pedantic = { level = "deny", priority = 2 }

[profile.dev]
debug = true
opt-level = 0

[profile.dev.package.sha2]
opt-level = 3

[profile.dev.package."*"]
debug = "line-tables-only"

[profile.dev.build-override]
opt-level = 1

[profile.release]
lto = "fat"
codegen-units = 1
strip = true
inherits = "release"

[profile.test]
opt-level = 1
"#,
    );
    write(&ws, "README.md", "root readme\n");
    write(
        &ws,
        "crates/lib-a/Cargo.toml",
        r#"[package]
name = "lib-a"
version.workspace = true
edition.workspace = true
authors.workspace = true
license.workspace = true
readme.workspace = true
license-file.workspace = true
rust-version.workspace = true
description = """two
lines"""

[lints]
workspace = true

[features]
default = ["one"]
one = []
two = ["dep:opt-x", "renamed/f1", "weak?/f2"]

[dependencies]
opt-x = { version = "0.1", optional = true }
renamed = { package = "real-name", version = "2", features = ["f0"] }
weak = { version = "3", optional = true, default_features = false }

[target.'cfg(unix)'.dependencies]
unix-only = "1"

[target.x86_64-pc-windows-msvc.build-dependencies]
win-build = "1"

[dev-dependencies]
dev-x = "1"
"#,
    );
    write(&ws, "crates/lib-a/src/lib.rs", "");
    write(&ws, "crates/lib-a/build.rs", "fn main() {}\n");
    write(
        &ws,
        "crates/app/Cargo.toml",
        r#"[package]
name = "app"
version = "0.1.0"
edition = "2021"
build = false

[[bin]]
name = "explicit"
path = "src/main.rs"

[dependencies]
lib-a = { workspace = true, features = ["two"], optional = true, default-features = true }
plain = { workspace = true }
"#,
    );
    write(&ws, "crates/app/README", "readme\n");
    write(&ws, "crates/app/build.rs", "fn main() {}\n");
    write(&ws, "crates/app/src/main.rs", "fn main() {}\n");
    write(&ws, "crates/app/src/bin/tool.rs", "fn main() {}\n");
    write(&ws, "crates/app/src/bin/multi/main.rs", "fn main() {}\n");
    write(
        &ws,
        "crates/pm/Cargo.toml",
        r#"[package]
name = "pm"
version = "0.1.0"
edition = "2018"
links = "pmlink"

[lib]
proc-macro = true
path = "src/macros.rs"

[dependencies]
opt-y = { version = "1", optional = true }
"#,
    );
    write(&ws, "crates/pm/src/macros.rs", "");
    ws
}

#[test]
fn test_build_manifest_parse() {
    let host = Host::real();
    let ws = fixture();
    let workspace = manifest::load_workspace(&host, &ws.join("Cargo.toml")).expect("workspace");

    let root = parse_root(&host, &ws.join("Cargo.toml")).expect("root");
    assert_eq!(root.resolver.as_deref(), Some("3"));
    assert_eq!(root.default_members, Some(vec![ws.join("crates/app")]));
    assert_eq!(root.profiles.dev.debug.as_deref(), Some("2"));
    assert_eq!(root.profiles.dev.opt_level.as_deref(), Some("0"));
    assert_eq!(
        root.profiles.dev.package["sha2"].opt_level.as_deref(),
        Some("3")
    );
    assert_eq!(
        root.profiles.dev.package["*"].debug.as_deref(),
        Some("line-tables-only")
    );
    assert_eq!(
        root.profiles
            .dev
            .build_override
            .as_ref()
            .and_then(|o| o.opt_level.as_deref()),
        Some("1")
    );
    assert_eq!(root.profiles.release.lto, Some(Lto::Fat));
    assert_eq!(root.profiles.release.codegen_units, Some(1));
    assert_eq!(root.profiles.release.strip.as_deref(), Some("symbols"));

    let lib_a = parse_build_manifest(&host, &ws.join("crates/lib-a/Cargo.toml"), Some(&workspace))
        .expect("lib-a");
    assert_eq!(lib_a.version.to_string(), "1.2.3");
    assert_eq!(lib_a.edition, "2024");
    assert_eq!(lib_a.package_fields["AUTHORS"], "A <a@x>:B <b@x>");
    assert_eq!(lib_a.package_fields["README"], "../../README.md");
    assert_eq!(lib_a.package_fields["LICENSE_FILE"], "../../LICENSE.txt");
    assert_eq!(lib_a.package_fields["DESCRIPTION"], "two\nlines");
    assert_eq!(lib_a.package_fields["HOMEPAGE"], "");
    assert_eq!(lib_a.package_fields["RUST_VERSION"], "1.97");
    assert_eq!(lib_a.build, BuildScript::Path(PathBuf::from("build.rs")));
    let lib = lib_a.lib.as_ref().expect("lib");
    assert_eq!(lib.name, "lib_a");
    assert_eq!(lib.crate_types, vec!["lib".to_string()]);
    assert!(lib_a.bins.is_empty());
    // Edition 2024: `opt-x` is suppressed by `dep:opt-x`; `weak` (named only via
    // `weak?/f2`, never `dep:weak`) still gets an implicit feature matching Cargo.
    assert!(!lib_a.features.contains_key("opt-x"));
    assert_eq!(
        lib_a.features["weak"],
        vec![FeatureValue::Dep("weak".to_string())]
    );
    assert_eq!(
        lib_a.features["two"],
        vec![
            FeatureValue::Dep("opt-x".to_string()),
            FeatureValue::DepFeature {
                dep: "renamed".to_string(),
                feature: "f1".to_string(),
                weak: false
            },
            FeatureValue::DepFeature {
                dep: "weak".to_string(),
                feature: "f2".to_string(),
                weak: true
            },
        ]
    );
    let renamed = lib_a.deps.iter().find(|d| d.name == "renamed").expect("rn");
    assert_eq!(renamed.package, "real-name");
    assert_eq!(renamed.features, vec!["f0".to_string()]);
    let weak = lib_a.deps.iter().find(|d| d.name == "weak").expect("weak");
    assert!(weak.optional && !weak.default_features);
    let unix = lib_a
        .deps
        .iter()
        .find(|d| d.name == "unix-only")
        .expect("unix");
    assert_eq!(unix.kind, BuildDepKind::Normal);
    assert!(matches!(unix.platform, Some(Platform::Cfg(_))));
    let win = lib_a
        .deps
        .iter()
        .find(|d| d.name == "win-build")
        .expect("win");
    assert_eq!(win.kind, BuildDepKind::Build);
    assert_eq!(
        win.platform,
        Some(Platform::Name("x86_64-pc-windows-msvc".to_string()))
    );
    assert_eq!(
        lib_a
            .deps
            .iter()
            .find(|d| d.name == "dev-x")
            .map(|d| d.kind),
        Some(BuildDepKind::Dev)
    );
    let lint_names: Vec<(&str, &str, i8)> = lib_a
        .lints
        .iter()
        .map(|l| (l.name.as_str(), l.level.as_str(), l.priority))
        .collect();
    assert!(lint_names.contains(&("missing_docs", "warn", 0)));
    assert!(lint_names.contains(&("unexpected_cfgs", "warn", -1)));
    assert!(lint_names.contains(&("clippy::pedantic", "deny", 2)));
    assert_eq!(
        lib_a.check_cfg,
        vec!["cfg(xq)".to_string(), "cfg(xr, values(\"a\"))".to_string()]
    );

    let app = parse_build_manifest(&host, &ws.join("crates/app/Cargo.toml"), Some(&workspace))
        .expect("app");
    assert_eq!(app.build, BuildScript::None);
    assert_eq!(app.package_fields["README"], "README");
    assert_eq!(app.package_fields["AUTHORS"], "");
    assert!(app.lib.is_none());
    let bins: Vec<(&str, String)> = app
        .bins
        .iter()
        .map(|b| (b.name.as_str(), b.path.to_string_lossy().into_owned()))
        .collect();
    // src/main.rs is taken by `explicit`, so no auto `app` bin.
    assert_eq!(
        bins,
        vec![
            ("explicit", "src/main.rs".to_string()),
            ("multi", "src/bin/multi/main.rs".to_string()),
            ("tool", "src/bin/tool.rs".to_string()),
        ]
    );
    let inherited = app
        .deps
        .iter()
        .find(|d| d.name == "lib-a")
        .expect("lib-a dep");
    assert_eq!(
        inherited.features,
        vec!["one".to_string(), "two".to_string()]
    );
    assert!(inherited.optional);
    assert!(
        inherited.default_features,
        "member true beats workspace false"
    );
    assert_eq!(inherited.path, Some(ws.join("crates/lib-a")));
    // Edition 2021: the optional dep gets an implicit feature.
    assert_eq!(
        app.features["lib-a"],
        vec![FeatureValue::Dep("lib-a".to_string())]
    );

    let pm = parse_build_manifest(&host, &ws.join("crates/pm/Cargo.toml"), Some(&workspace))
        .expect("pm");
    let lib = pm.lib.expect("pm lib");
    assert!(lib.proc_macro);
    assert_eq!(lib.crate_types, vec!["proc-macro".to_string()]);
    assert_eq!(lib.path, PathBuf::from("src/macros.rs"));
    assert_eq!(pm.links.as_deref(), Some("pmlink"));
    assert_eq!(pm.package_fields["README"], "");
    assert_eq!(
        pm.features["opt-y"],
        vec![FeatureValue::Dep("opt-y".to_string())]
    );

    // `lto = "thin"` parses cleanly as `Lto::Thin`.
    {
        let dir = xqua_test_support::scratch("profile-lto-thin");
        write(
            &dir,
            "Cargo.toml",
            "[workspace]\nmembers = []\n\n[profile.release]\nlto = \"thin\"\n",
        );
        let root = parse_root(&host, &dir.join("Cargo.toml")).expect("lto thin");
        assert_eq!(root.profiles.release.lto, Some(Lto::Thin));
    }

    // Profile refusals.
    for (body, needle) in [
        (
            "[profile.dev]\nsplit-debuginfo = \"packed\"\n",
            "split-debuginfo",
        ),
        ("[profile.dev]\nrpath = true\n", "rpath"),
        ("[profile.release]\nlto = \"bogus\"\n", "lto"),
        ("[profile.dev]\ntrim-paths = true\n", "trim-paths"),
        ("[profile.custom]\ninherits = \"release\"\n", "custom"),
        (
            "[profile.dev.package.\"foo@1.0\"]\nopt-level = 1\n",
            "foo@1.0",
        ),
        ("[profile.dev.package.foo]\nlto = true\n", "lto"),
        (
            "[profile.dev.build-override]\ninherits = \"dev\"\n",
            "inherits",
        ),
        ("[profile.dev]\nwhatever = 1\n", "whatever"),
    ] {
        let dir = xqua_test_support::scratch("profile-refusal");
        write(
            &dir,
            "Cargo.toml",
            &format!("[workspace]\nmembers = []\n\n{body}"),
        );
        let error = parse_root(&host, &dir.join("Cargo.toml")).expect_err(body);
        assert_eq!(error.code, "conformance.profile_key", "{body}");
        assert!(error.message.contains(needle), "{body}: {}", error.message);
    }

    // Every member of this repository.
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let repo = manifest::normalize(&repo);
    let repo_ws = manifest::load_workspace(&host, &repo.join("Cargo.toml")).expect("repo ws");
    parse_root(&host, &repo.join("Cargo.toml")).expect("repo root");
    let mut parsed = std::collections::BTreeMap::new();
    for member in &repo_ws.members {
        let built = parse_build_manifest(&host, &member.manifest_path, Some(&repo_ws))
            .unwrap_or_else(|e| panic!("{}: {e:?}", member.name));
        parsed.insert(member.name.clone(), built);
    }
    assert_eq!(
        parsed["xqua-test-support"].package_fields["README"],
        "../../README.md"
    );
    assert_eq!(parsed["xqua-rs"].package_fields["README"], "README.md");
    assert_eq!(parsed["xqua-os"].package_fields["README"], "");
    assert!(parsed["xqua-cli"].bins.iter().any(|b| b.name == "xqua"));
    assert_eq!(
        parsed["xqua-daemon"].lib.as_ref().map(|l| l.name.as_str()),
        Some("xqua_daemon")
    );
    assert!(parsed["xqua-daemon"].bins.iter().any(|b| b.name == "xquad"));
    assert!(matches!(
        parsed["xqua-eco-rust"].build,
        BuildScript::Path(_)
    ));
    // No member opts into `[workspace.lints]`, so no lint flags reach rustc.
    assert!(parsed.values().all(|built| built.lints.is_empty()));

    // Every vendored registry manifest from the probe dir, when configured.
    if let Some(probe_dir) = std::env::var_os("XQUA_PROBE_DIR") {
        let probe_dir = std::path::PathBuf::from(probe_dir);
        let registry = probe_dir.join("cargo-home/registry/src");
        if let Ok(indexes) = fs::read_dir(&registry) {
            let mut count = 0;
            for index in indexes.flatten() {
                let Ok(packages) = fs::read_dir(index.path()) else {
                    continue;
                };
                for package in packages.flatten() {
                    let manifest_path = package.path().join("Cargo.toml");
                    if manifest_path.exists() {
                        parse_build_manifest(&host, &manifest_path, None)
                            .unwrap_or_else(|e| panic!("{}: {e:?}", manifest_path.display()));
                        count += 1;
                    }
                }
            }
            assert!(count > 0, "registry dir present but no manifests");
        }

        // Cross-check CARGO_PKG_* against cargo's recorded environment, when the
        // probe log is present: every package, registry and member alike.
        let log = probe_dir.join("logs/build-dev.jsonl");
        if let Ok(text) = fs::read_to_string(&log) {
            let mut checked = 0;
            for line in text.lines() {
                let record: serde_json::Value = serde_json::from_str(line).expect("log line");
                let env = &record["env"];
                let Some(manifest_path) = env["CARGO_MANIFEST_PATH"].as_str() else {
                    continue;
                };
                let manifest_path = Path::new(manifest_path);
                let built = if manifest_path.starts_with(&registry) {
                    parse_build_manifest(&host, manifest_path, None)
                } else {
                    continue;
                }
                .unwrap_or_else(|e| panic!("{}: {e:?}", manifest_path.display()));
                for (key, value) in &built.package_fields {
                    assert_eq!(
                        env[format!("CARGO_PKG_{key}")].as_str(),
                        Some(value.as_str()),
                        "{} CARGO_PKG_{key}",
                        manifest_path.display()
                    );
                }
                checked += 1;
            }
            assert!(checked > 0);
        }
    }
}

const PRINT_CFG: &str = r#"debug_assertions
panic="unwind"
target_abi=""
target_arch="x86_64"
target_endian="little"
target_env="gnu"
target_family="unix"
target_feature="fxsr"
target_feature="sse"
target_feature="sse2"
target_has_atomic="16"
target_has_atomic="32"
target_has_atomic="64"
target_has_atomic="8"
target_has_atomic="ptr"
target_os="linux"
target_pointer_width="64"
target_vendor="unknown"
unix
"#;

#[test]
fn test_cfg_matches() {
    let cfgs = parse_cfg_list(PRINT_CFG).expect("cfg list");
    assert!(cfgs.contains(&Cfg::Name("unix".to_string())));
    assert!(cfgs.contains(&Cfg::KeyPair("target_os".to_string(), "linux".to_string())));
    assert!(cfgs.contains(&Cfg::KeyPair("target_abi".to_string(), String::new())));
    for cfg in &cfgs {
        let text = cfg.to_string();
        assert_eq!(
            parse_cfg_list(&text).expect("round trip"),
            vec![cfg.clone()]
        );
    }

    let host = "x86_64-unknown-linux-gnu";
    let yes = [
        "cfg(unix)",
        "cfg(target_os = \"linux\")",
        "cfg(not(windows))",
        "cfg(all(unix, target_pointer_width = \"64\"))",
        "cfg(any(windows, unix))",
        "cfg(all())",
        "cfg(all(unix, not(target_os = \"macos\"),))",
        "x86_64-unknown-linux-gnu",
    ];
    let no = [
        "cfg(windows)",
        "cfg(target_os = \"macos\")",
        "cfg(any())",
        "cfg(not(unix))",
        "cfg(all(unix, windows))",
        "x86_64-pc-windows-msvc",
    ];
    for text in yes {
        assert!(
            Platform::parse(text).expect(text).matches(host, &cfgs),
            "{text}"
        );
    }
    for text in no {
        assert!(
            !Platform::parse(text).expect(text).matches(host, &cfgs),
            "{text}"
        );
    }
    assert_eq!(
        parse_cfg("not(unix)").expect("not"),
        CfgExpr::Not(Box::new(CfgExpr::Value(Cfg::Name("unix".to_string()))))
    );
    for bad in [
        "cfg(unix",
        "cfg(not(unix, windows))",
        "cfg(target_os = linux)",
        "cfg()",
        "has space",
    ] {
        let error = Platform::parse(bad).expect_err(bad);
        assert_eq!(error.code, "manifest.cfg_invalid", "{bad}");
    }
}

#[test]
fn test_test_targets_and_profiles() {
    let host = Host::real();

    // 1. [lib].{test,doctest,harness}, [[bin]].{test,harness}, [[test]] in file
    // order, plus auto-discovery of tests/*.rs and tests/*/main.rs sorted by name.
    let dir = xqua_test_support::scratch("test-targets-2024");
    write(
        &dir,
        "Cargo.toml",
        r#"[package]
name = "sample"
version = "0.1.0"
edition = "2024"

[lib]
test = false
doctest = false
harness = false

[[bin]]
name = "cli"
path = "src/main.rs"
test = false
harness = false

[[test]]
name = "zeta"
path = "tests/custom_zeta.rs"
required-features = ["feat-a"]
edition = "2021"
harness = false

[[test]]
name = "alpha_explicit"
test = false
"#,
    );
    write(&dir, "src/lib.rs", "");
    write(&dir, "src/main.rs", "fn main() {}\n");
    write(&dir, "src/bin/auto_bin.rs", "fn main() {}\n");
    write(&dir, "tests/custom_zeta.rs", "fn main() {}\n");
    write(&dir, "tests/alpha_explicit/main.rs", "");
    write(&dir, "tests/beta.rs", "");
    write(&dir, "tests/gamma/main.rs", "");
    // Same name as explicit `zeta` (file tests/zeta.rs) vs explicit path tests/custom_zeta.rs:
    // skipped because name "zeta" is already explicit.
    write(&dir, "tests/zeta.rs", "");
    // Same path as explicit `zeta`: skipped by path check.
    write(&dir, "tests/not_a_dir/other.rs", "");

    let built = parse_build_manifest(&host, &dir.join("Cargo.toml"), None).expect("sample");
    let lib = built.lib.expect("lib");
    assert!(!lib.test);
    assert!(!lib.doctest);
    assert!(!lib.harness);

    assert_eq!(built.bins.len(), 2);
    assert_eq!(built.bins[0].name, "cli");
    assert!(!built.bins[0].test);
    assert!(!built.bins[0].harness);
    assert_eq!(built.bins[1].name, "auto_bin");
    assert!(built.bins[1].test);
    assert!(built.bins[1].harness);

    let disabled: Vec<&str> = built
        .tests
        .iter()
        .filter(|t| !t.test)
        .map(|t| t.name.as_str())
        .collect();
    assert_eq!(disabled, ["alpha_explicit"]);

    // Explicit targets come first in file order (`zeta`, `alpha_explicit`),
    // followed by discovered targets sorted by name (`beta`, `gamma`).
    let summary: Vec<(&str, &str, bool, &str, Vec<&str>)> = built
        .tests
        .iter()
        .map(|t| {
            (
                t.name.as_str(),
                t.path.to_str().expect("utf8"),
                t.harness,
                t.edition.as_str(),
                t.required_features.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            (
                "zeta",
                "tests/custom_zeta.rs",
                false,
                "2021",
                vec!["feat-a"]
            ),
            (
                "alpha_explicit",
                "tests/alpha_explicit/main.rs",
                true,
                "2024",
                vec![]
            ),
            ("beta", "tests/beta.rs", true, "2024", vec![]),
            ("gamma", "tests/gamma/main.rs", true, "2024", vec![]),
        ]
    );

    // 2. Default [lib] and [[bin]] flags are all true when omitted.
    let defaults_dir = xqua_test_support::scratch("test-targets-defaults");
    write(
        &defaults_dir,
        "Cargo.toml",
        "[package]\nname = \"defs\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&defaults_dir, "src/lib.rs", "");
    write(&defaults_dir, "src/main.rs", "fn main() {}\n");
    let defs = parse_build_manifest(&host, &defaults_dir.join("Cargo.toml"), None).expect("defs");
    let def_lib = defs.lib.expect("def lib");
    assert!(def_lib.test && def_lib.doctest && def_lib.harness);
    assert_eq!(defs.bins.len(), 1);
    assert!(defs.bins[0].test && defs.bins[0].harness);

    // 3. Edition 2015 `autotests`: enabled when no [[test]] is declared,
    // disabled automatically when any [[test]] is declared unless autotests = true.
    let ed15_no_explicit = xqua_test_support::scratch("test-ed15-auto");
    write(
        &ed15_no_explicit,
        "Cargo.toml",
        "[package]\nname = \"ed15\"\nversion = \"0.1.0\"\nedition = \"2015\"\n",
    );
    write(&ed15_no_explicit, "tests/auto_one.rs", "");
    let ed15_auto =
        parse_build_manifest(&host, &ed15_no_explicit.join("Cargo.toml"), None).expect("ed15 auto");
    assert_eq!(ed15_auto.tests.len(), 1);
    assert_eq!(ed15_auto.tests[0].name, "auto_one");

    let ed15_explicit = xqua_test_support::scratch("test-ed15-explicit");
    write(
        &ed15_explicit,
        "Cargo.toml",
        "[package]\nname = \"ed15exp\"\nversion = \"0.1.0\"\nedition = \"2015\"\n\n[[test]]\nname = \"only\"\n",
    );
    write(&ed15_explicit, "tests/only.rs", "");
    write(&ed15_explicit, "tests/ignored.rs", "");
    let ed15_off =
        parse_build_manifest(&host, &ed15_explicit.join("Cargo.toml"), None).expect("ed15 off");
    assert_eq!(
        ed15_off
            .tests
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        vec!["only"]
    );

    let ed15_forced = xqua_test_support::scratch("test-ed15-forced");
    write(
        &ed15_forced,
        "Cargo.toml",
        "[package]\nname = \"ed15on\"\nversion = \"0.1.0\"\nedition = \"2015\"\nautotests = true\n\n[[test]]\nname = \"only\"\n",
    );
    write(&ed15_forced, "tests/only.rs", "");
    write(&ed15_forced, "tests/included.rs", "");
    let ed15_on =
        parse_build_manifest(&host, &ed15_forced.join("Cargo.toml"), None).expect("ed15 on");
    assert_eq!(
        ed15_on
            .tests
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        vec!["only", "included"]
    );

    // 4. [profile.test] and [profile.bench] parsing + valid inheritance chains.
    let prof_ok = xqua_test_support::scratch("profiles-ok");
    write(
        &prof_ok,
        "Cargo.toml",
        r#"[workspace]
members = []

[profile.dev]
inherits = "dev"
opt-level = 0

[profile.release]
inherits = "release"
lto = "fat"

[profile.test]
inherits = "bench"
opt-level = 2
debug-assertions = true

[profile.bench]
lto = false
codegen-units = 2
"#,
    );
    let root = parse_root(&host, &prof_ok.join("Cargo.toml")).expect("profiles ok");
    assert_eq!(root.profiles.dev.inherits.as_deref(), Some("dev"));
    assert_eq!(root.profiles.release.inherits.as_deref(), Some("release"));
    assert_eq!(root.profiles.test.inherits.as_deref(), Some("bench"));
    assert_eq!(root.profiles.test.opt_level.as_deref(), Some("2"));
    assert_eq!(root.profiles.test.debug_assertions, Some(true));
    assert_eq!(root.profiles.bench.inherits, None);
    assert_eq!(root.profiles.bench.lto, Some(Lto::False));
    assert_eq!(root.profiles.bench.codegen_units, Some(2));

    // 5. Invalid and cyclic profile inheritance refusals (`conformance.profile_key`).
    for (body, needle) in [
        ("[profile.dev]\ninherits = \"release\"\n", "dev"),
        ("[profile.release]\ninherits = \"dev\"\n", "release"),
        ("[profile.test]\ninherits = \"test\"\n", "test"),
        ("[profile.bench]\ninherits = \"bench\"\n", "bench"),
        (
            "[profile.test]\ninherits = \"bench\"\n[profile.bench]\ninherits = \"test\"\n",
            "cycle",
        ),
        ("[profile.test]\ninherits = \"custom\"\n", "custom"),
        ("[profile.bench]\ninherits = 1\n", "inherits"),
    ] {
        let bad = xqua_test_support::scratch("profiles-bad");
        write(
            &bad,
            "Cargo.toml",
            &format!("[workspace]\nmembers = []\n\n{body}"),
        );
        let err = parse_root(&host, &bad.join("Cargo.toml")).expect_err(body);
        assert_eq!(err.code, "conformance.profile_key", "{body}");
        assert!(err.message.contains(needle), "{body}: {}", err.message);
    }
}

#[test]
fn test_parse_root_for_profile_ignores_unreachable_custom_profiles() {
    let host = Host::real();
    let dir = xqua_test_support::scratch("profiles-active-chain");
    let manifest = dir.join("Cargo.toml");
    write(
        &dir,
        "Cargo.toml",
        r#"[workspace]
members = []

[profile.dev]
opt-level = 0

[profile.dev.package.serde]
opt-level = 3

[profile.release]
opt-level = 3

[profile.web]
inherits = "release"
opt-level = "z"
strip = true
panic = "abort"
lto = "thin"

[profile.bad_web]
inherits = "release"
lto = "bogus"
"#,
    );

    // `parse_root` (`active == None`) keeps rejecting unknown `[profile.*]` tables.
    let err = parse_root(&host, &manifest).expect_err("parse_root must refuse custom profile");
    assert_eq!(err.code, "conformance.profile_key");
    assert!(err.message.contains("web"), "{}", err.message);

    // Every built-in active profile succeeds while ignoring unreachable `[profile.web]`.
    for active in ["dev", "release", "test", "bench"] {
        let root = parse_root_for_profile(&host, &manifest, Some(active)).expect(active);
        assert!(root.profiles.custom.is_empty(), "active={active}");
        if matches!(active, "dev" | "test") {
            assert_eq!(
                root.profiles
                    .dev
                    .package
                    .get("serde")
                    .and_then(|p| p.opt_level.as_deref()),
                Some("3"),
                "active={active}"
            );
        }
    }

    // Active `web` parses its `lto = "thin"` cleanly; active `bad_web` hits its
    // unsupported `lto = "bogus"` and is refused.
    let web = parse_root_for_profile(&host, &manifest, Some("web")).expect("active web");
    assert_eq!(web.profiles.custom["web"].lto, Some(Lto::Thin));
    let err =
        parse_root_for_profile(&host, &manifest, Some("bad_web")).expect_err("active bad_web");
    assert_eq!(err.code, "conformance.profile_key");

    // Active `test` inheriting a valid custom profile resolves it; `dev` still ignores both.
    let dir2 = xqua_test_support::scratch("profiles-active-inherits-custom");
    let manifest2 = dir2.join("Cargo.toml");
    write(
        &dir2,
        "Cargo.toml",
        r#"[workspace]
members = []

[profile.dev]
opt-level = 0

[profile.test]
inherits = "web"

[profile.web]
inherits = "release"
opt-level = "z"
"#,
    );
    let dev_root =
        parse_root_for_profile(&host, &manifest2, Some("dev")).expect("dev ignores test");
    assert!(dev_root.profiles.custom.is_empty());
    let test_root =
        parse_root_for_profile(&host, &manifest2, Some("test")).expect("test inherits custom web");
    assert_eq!(test_root.profiles.test.inherits.as_deref(), Some("web"));
    assert_eq!(
        test_root.profiles.custom["web"].opt_level.as_deref(),
        Some("z")
    );
    assert_eq!(
        test_root.profiles.custom["web"].inherits.as_deref(),
        Some("release")
    );

    // Active `test` inheriting a missing custom profile fails while `dev` ignores it.
    let dir2b = xqua_test_support::scratch("profiles-active-inherits-missing");
    let manifest2b = dir2b.join("Cargo.toml");
    write(
        &dir2b,
        "Cargo.toml",
        r#"[workspace]
members = []

[profile.dev]
opt-level = 0

[profile.test]
inherits = "missing"
"#,
    );
    parse_root_for_profile(&host, &manifest2b, Some("dev")).expect("dev ignores test");
    let err = parse_root_for_profile(&host, &manifest2b, Some("test"))
        .expect_err("test inherits missing");
    assert_eq!(err.code, "conformance.profile_key");
    assert!(err.message.contains("missing"), "{}", err.message);

    // Active `test` inheriting `bench` inheriting `test` fails with cycle.
    let dir3 = xqua_test_support::scratch("profiles-active-cycle");
    let manifest3 = dir3.join("Cargo.toml");
    write(
        &dir3,
        "Cargo.toml",
        r#"[workspace]
members = []

[profile.test]
inherits = "bench"

[profile.bench]
inherits = "test"
"#,
    );
    for active in ["test", "bench"] {
        let err = parse_root_for_profile(&host, &manifest3, Some(active)).expect_err("cycle");
        assert_eq!(err.code, "conformance.profile_key");
        assert!(err.message.contains("cycle"), "{}", err.message);
    }

    // Non-table `[profile.<name>]` still fails with `manifest.parse` regardless of active profile.
    let dir4 = xqua_test_support::scratch("profiles-non-table");
    let manifest4 = dir4.join("Cargo.toml");
    write(
        &dir4,
        "Cargo.toml",
        "[workspace]\nmembers = []\n\n[profile]\nweb = \"oops\"\n",
    );
    let err = parse_root_for_profile(&host, &manifest4, Some("dev")).expect_err("non-table");
    assert_eq!(err.code, "manifest.parse");
}

/// Names become parts of paths below the build directories.
#[test]
fn test_names_are_plain_file_names() {
    let dir = xqua_test_support::scratch("plain-names");
    for source in ["src/lib.rs", "src/main.rs", "tests/t.rs", "examples/e.rs"] {
        write(&dir, source, "");
    }
    let parse = |package: &str, lib: &str, bin: &str, test: &str, example: &str| {
        let text = format!(
            "[package]\nname = {package:?}\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [lib]\nname = {lib:?}\n[[bin]]\nname = {bin:?}\npath = \"src/main.rs\"\n\
             [[test]]\nname = {test:?}\npath = \"tests/t.rs\"\n\
             [[example]]\nname = {example:?}\npath = \"examples/e.rs\"\ntest = true\n"
        );
        let manifest = write(&dir, "Cargo.toml", &text);
        parse_build_manifest(&Host::real(), &manifest, None)
    };
    for ok in [
        "a",
        "a-b_c",
        "_a",
        "caf\u{00e9}",
        "a..b",
        "a b",
        "a.b",
        "...",
        "--",
    ] {
        parse(ok, ok, ok, ok, ok).unwrap_or_else(|error| panic!("{ok:?}: {error:?}"));
    }
    for bad in [
        "", " ", ".", "..", "/a", "../a", "a/b", "a/..", "a/", "a\\b",
    ] {
        for (place, what) in ["package", "lib", "bin", "test", "example"]
            .into_iter()
            .enumerate()
        {
            let mut names = ["a", "b", "c", "d", "e"];
            names[place] = bad;
            let [package, lib, bin, test, example] = names;
            let error = parse(package, lib, bin, test, example)
                .err()
                .unwrap_or_else(|| panic!("{what} {bad:?} was accepted"));
            assert_eq!(error.code, "manifest.parse", "{what} {bad:?}");
            let expected = format!("{what} name {bad:?}");
            assert!(error.message.contains(&expected), "{}", error.message);
        }
    }
}

/// cargo skips dot files, and any other name is accepted until its target is built.
#[test]
fn test_discovered_names() {
    let parse = |tag: &str, files: &[&str]| {
        let dir = xqua_test_support::scratch(tag);
        let text = "[package]\nname = \"p\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
        for file in files {
            write(&dir, file, "");
        }
        parse_build_manifest(&Host::real(), &write(&dir, "Cargo.toml", text), None)
    };
    let mut files = vec!["src/lib.rs".to_string()];
    for dir in ["src/bin", "tests"] {
        for name in [
            ".rs",
            "..rs",
            "...rs",
            ".hidden.rs",
            ".dir/main.rs",
            "a.b.rs",
            "ok.rs",
        ] {
            files.push(format!("{dir}/{name}"));
        }
    }
    let files: Vec<&str> = files.iter().map(String::as_str).collect();
    let parsed = parse("discovered-dots", &files).expect("dot files");
    let bins: Vec<&str> = parsed.bins.iter().map(|bin| bin.name.as_str()).collect();
    let tests: Vec<&str> = parsed.tests.iter().map(|test| test.name.as_str()).collect();
    assert_eq!((bins, tests), (vec!["a.b", "ok"], vec!["a.b", "ok"]));

    // Only Unix can have such a file. It matters when the target is built.
    #[cfg(unix)]
    parse(
        "discovered-paths",
        &["src/lib.rs", "src/bin/a\\b.rs", "tests/a\\b.rs"],
    )
    .expect("not refused at parsing");
}

#[test]
fn test_validate_profile_name() {
    for ok in [
        "dev",
        "release",
        "test",
        "bench",
        "web",
        "release-lto",
        "fast_dev",
        "A1_b-2",
        "_leading",
        "0num",
    ] {
        validate_profile_name(ok).unwrap_or_else(|e| panic!("expected {ok:?} ok: {e:?}"));
    }

    for bad in [
        "",
        "-",
        "-web",
        "web/wasm",
        "web.1",
        "web space",
        "web@1",
        "caf\u{00e9}",
        "debug",
        "doc",
        "build",
        "check",
        "rustc",
        "rustdoc",
        "deps",
        "examples",
        "incremental",
    ] {
        let err = validate_profile_name(bad).expect_err(bad);
        assert_eq!(err.code, "conformance.profile_key", "{bad:?}");
    }
}

#[test]
fn test_parse_root_for_profile_custom_profiles() {
    let host = Host::real();

    // 1. Valid custom profile inheriting release, chained custom profiles, and
    // unreachable broken custom profile ignored.
    let dir = xqua_test_support::scratch("profiles-custom-valid");
    let manifest = dir.join("Cargo.toml");
    write(
        &dir,
        "Cargo.toml",
        r#"[workspace]
members = []

[profile.release]
codegen-units = 1

[profile.web]
inherits = "release"
opt-level = "z"
lto = true
strip = true
panic = "abort"

[profile.web.package."*"]
opt-level = "s"

[profile.web.build-override]
opt-level = 1

[profile.web-min]
inherits = "web"
debug = false

[profile.broken]
opt-level = "z"
lto = "thin"
dir-name = "bad"
"#,
    );

    let web = parse_root_for_profile(&host, &manifest, Some("web")).expect("web");
    assert_eq!(web.profiles.release.codegen_units, Some(1));
    assert_eq!(web.profiles.custom.len(), 1);
    let web_toml = &web.profiles.custom["web"];
    assert_eq!(web_toml.inherits.as_deref(), Some("release"));
    assert_eq!(web_toml.opt_level.as_deref(), Some("z"));
    assert_eq!(web_toml.lto, Some(Lto::True));
    assert_eq!(web_toml.strip.as_deref(), Some("symbols"));
    assert_eq!(web_toml.panic.as_deref(), Some("abort"));
    assert_eq!(web_toml.package["*"].opt_level.as_deref(), Some("s"));
    assert_eq!(
        web_toml
            .build_override
            .as_ref()
            .and_then(|o| o.opt_level.as_deref()),
        Some("1")
    );
    assert!(!web.profiles.custom.contains_key("broken"));
    assert!(!web.profiles.custom.contains_key("web-min"));

    let web_min = parse_root_for_profile(&host, &manifest, Some("web-min")).expect("web-min");
    assert_eq!(web_min.profiles.custom.len(), 2);
    assert_eq!(
        web_min.profiles.custom["web-min"].inherits.as_deref(),
        Some("web")
    );
    assert_eq!(
        web_min.profiles.custom["web-min"].debug.as_deref(),
        Some("0")
    );
    assert_eq!(
        web_min.profiles.custom["web"].inherits.as_deref(),
        Some("release")
    );
    assert!(!web_min.profiles.custom.contains_key("broken"));

    // 2. Missing custom profile (active or intermediate parent).
    let err = parse_root_for_profile(&host, &manifest, Some("nope")).expect_err("missing active");
    assert_eq!(err.code, "conformance.profile_key");
    assert!(err.message.contains("nope"), "{}", err.message);

    let dir_missing = xqua_test_support::scratch("profiles-custom-missing-parent");
    write(
        &dir_missing,
        "Cargo.toml",
        "[workspace]\nmembers = []\n\n[profile.web]\ninherits = \"ghost\"\n",
    );
    let err = parse_root_for_profile(&host, &dir_missing.join("Cargo.toml"), Some("web"))
        .expect_err("missing parent");
    assert_eq!(err.code, "conformance.profile_key");
    assert!(err.message.contains("ghost"), "{}", err.message);

    // 3. Custom profile missing `inherits`.
    let dir_no_inherits = xqua_test_support::scratch("profiles-custom-no-inherits");
    write(
        &dir_no_inherits,
        "Cargo.toml",
        "[workspace]\nmembers = []\n\n[profile.web]\nopt-level = \"z\"\n",
    );
    let err = parse_root_for_profile(&host, &dir_no_inherits.join("Cargo.toml"), Some("web"))
        .expect_err("missing inherits");
    assert_eq!(err.code, "conformance.profile_key");
    assert!(err.message.contains("inherits"), "{}", err.message);

    // 4. Cycles: self, mutual, 3-node, and built-in/custom.
    for (body, active) in [
        ("[profile.a]\ninherits = \"a\"\n", "a"),
        (
            "[profile.a]\ninherits = \"b\"\n[profile.b]\ninherits = \"a\"\n",
            "a",
        ),
        (
            "[profile.a]\ninherits = \"b\"\n[profile.b]\ninherits = \"c\"\n[profile.c]\ninherits = \"a\"\n",
            "a",
        ),
        (
            "[profile.test]\ninherits = \"a\"\n[profile.a]\ninherits = \"test\"\n",
            "a",
        ),
    ] {
        let d = xqua_test_support::scratch("profiles-custom-cycle");
        write(
            &d,
            "Cargo.toml",
            &format!("[workspace]\nmembers = []\n\n{body}"),
        );
        let err =
            parse_root_for_profile(&host, &d.join("Cargo.toml"), Some(active)).expect_err(body);
        assert_eq!(err.code, "conformance.profile_key", "{body}");
        assert!(err.message.contains("cycle"), "{body}: {}", err.message);
    }

    // 5. Depth cap: 15 custom + release = 16 ok; 16 custom + release = 17 refused.
    let mut chain_ok = String::from("[workspace]\nmembers = []\n\n");
    for i in 1..=15 {
        let parent = if i == 15 {
            "release".to_string()
        } else {
            format!("p{}", i + 1)
        };
        chain_ok.push_str(&format!("[profile.p{i}]\ninherits = \"{parent}\"\n"));
    }
    let dir_depth_ok = xqua_test_support::scratch("profiles-custom-depth-16");
    write(&dir_depth_ok, "Cargo.toml", &chain_ok);
    let ok_root = parse_root_for_profile(&host, &dir_depth_ok.join("Cargo.toml"), Some("p1"))
        .expect("depth 16 ok");
    assert_eq!(ok_root.profiles.custom.len(), 15);

    let mut chain_too_deep = String::from("[workspace]\nmembers = []\n\n");
    for i in 1..=16 {
        let parent = if i == 16 {
            "release".to_string()
        } else {
            format!("p{}", i + 1)
        };
        chain_too_deep.push_str(&format!("[profile.p{i}]\ninherits = \"{parent}\"\n"));
    }
    let dir_depth_bad = xqua_test_support::scratch("profiles-custom-depth-17");
    write(&dir_depth_bad, "Cargo.toml", &chain_too_deep);
    let err = parse_root_for_profile(&host, &dir_depth_bad.join("Cargo.toml"), Some("p1"))
        .expect_err("depth > 16");
    assert_eq!(err.code, "conformance.profile_key");
    assert!(err.message.contains("depth"), "{}", err.message);

    // 6. Reserved names rejected as active profile and as `inherits` target.
    for reserved in [
        "debug",
        "doc",
        "build",
        "check",
        "rustc",
        "rustdoc",
        "deps",
        "examples",
        "incremental",
    ] {
        let err = parse_root_for_profile(&host, &manifest, Some(reserved)).expect_err(reserved);
        assert_eq!(err.code, "conformance.profile_key", "{reserved}");
    }
    let dir_res_parent = xqua_test_support::scratch("profiles-custom-reserved-parent");
    write(
        &dir_res_parent,
        "Cargo.toml",
        "[workspace]\nmembers = []\n\n[profile.web]\ninherits = \"debug\"\n",
    );
    let err = parse_root_for_profile(&host, &dir_res_parent.join("Cargo.toml"), Some("web"))
        .expect_err("reserved parent");
    assert_eq!(err.code, "conformance.profile_key");
}
