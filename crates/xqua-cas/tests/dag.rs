//! The dependency DAG guard: every production edge of every workspace crate
//! must be in the spec's allowlist, `xqua-rs` keeps zero dependencies, and
//! `xqua-os-sim` stays dev-only.

use std::{fs, path::Path};

fn package_name(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("name = \"") {
            return Some(rest.trim_end_matches('"').to_string());
        }
    }
    None
}

fn section_kind(section: &str) -> Option<bool> {
    let section = section.trim_start_matches('[').trim_end_matches(']');
    if section == "dependencies" || section.ends_with(".dependencies") {
        Some(true)
    } else if section == "dev-dependencies" || section.ends_with(".dev-dependencies") {
        Some(false)
    } else {
        None
    }
}

fn edges(text: &str) -> (Vec<String>, Vec<String>) {
    let mut mode = None;
    let mut normal = Vec::new();
    let mut dev = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') {
            mode = section_kind(line);
            continue;
        }
        let Some(is_normal) = mode else {
            continue;
        };
        let Some((key, _)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || key.contains(' ') || key.contains('"') {
            continue;
        }
        if is_normal {
            normal.push(key.to_string());
        } else {
            dev.push(key.to_string());
        }
    }
    (normal, dev)
}

/// The production edges the DAG allows, per crate. A crate absent from
/// this table fails the guard, so a new crate cannot enter the workspace
/// without being added here deliberately.
fn allowed_edges(name: &str) -> Option<&'static [&'static str]> {
    let edges: &'static [&'static str] = match name {
        "xqua-cli" => &[
            "anyhow",
            "clap",
            "flate2",
            "hex",
            "semver",
            "serde",
            "serde_json",
            "sha2",
            "tar",
            "ureq",
            "xqua-bridge",
            "xqua-build",
            "xqua-cas",
            "xqua-daemon",
            "xqua-eco-go",
            "xqua-eco-js",
            "xqua-eco-python",
            "xqua-eco-rust",
            "xqua-engine",
            "xqua-fetch",
            "xqua-git",
            "xqua-home",
            "xqua-intel",
            "xqua-loops",
            "xqua-machine",
            "xqua-mcp",
            "xqua-os",
            "xqua-prove",
            "xqua-record",
            "xqua-remote",
            "xqua-session",
            "xqua-sim",
            "xqua-workspace",
        ],
        "xqua-mcp" => &["serde", "serde_json"],
        "xqua-prove" => &[
            "serde",
            "serde_json",
            "xqua-build",
            "xqua-cas",
            "xqua-eco-rust",
            "xqua-home",
            "xqua-os",
            "xqua-workspace",
        ],
        "xqua-loops" => &[
            "hex",
            "serde",
            "serde_json",
            "sha2",
            "toml_edit",
            "xqua-cas",
            "xqua-home",
            "xqua-os",
        ],
        "xqua-machine" => &[
            "blake3",
            "flate2",
            "ring",
            "serde",
            "serde_json",
            "tar",
            "toml_edit",
            "ureq",
            "xqua-home",
            "xqua-os",
        ],
        "xqua-intel" => &[
            "proc-macro2",
            "quote",
            "serde",
            "serde_json",
            "syn",
            "xqua-cas",
            "xqua-eco-go",
            "xqua-eco-js",
            "xqua-eco-python",
            "xqua-eco-rust",
            "xqua-git",
            "xqua-home",
            "xqua-os",
        ],
        // The native engine. It is permanent and the bridge
        // temporary, so the engine uses the bridge's planning, vendor, config,
        // and GC API; all TOML parsing of config stays in the bridge, and
        // xqua-fetch serves only the `LockedTree` type.
        "xqua-engine" => &[
            "xqua-bridge",
            "xqua-build",
            "xqua-cas",
            "xqua-eco-go",
            "xqua-eco-js",
            "xqua-eco-python",
            "xqua-eco-rust",
            "xqua-fetch",
            "xqua-home",
            "xqua-os",
            "serde",
            "serde_json",
            "semver",
            "hex",
        ],
        // The `--via cargo` bridge. Session, workspace,
        // record, and git duties stay in xqua-cli; `sha2` and `hex` serve the
        // `.cargo-checksum.json` SHA-256 and the marker uses the xqua-cas hash.
        "xqua-bridge" => &[
            "xqua-build",
            "xqua-cas",
            "xqua-eco-js",
            "xqua-eco-rust",
            "xqua-fetch",
            "xqua-home",
            "xqua-os",
            "toml_edit",
            "serde",
            "serde_json",
            "sha2",
            "hex",
        ],
        // Go ecosystem manifests, go.sum h1 dirhash, and syntax outline.
        // Leaf: no ureq, fetch, remote, sim, session, workspace, eco-js, or eco-python.
        "xqua-eco-go" => &[
            "hex",
            "serde",
            "serde_json",
            "semver",
            "sha2",
            "toml_edit",
            "xqua-cas",
            "xqua-os",
        ],
        // JS/TS ecosystem manifests, package-lock.json, tsconfig.json, and syntax outline.
        "xqua-eco-js" => &[
            "hex",
            "serde",
            "serde_json",
            "semver",
            "sha2",
            "toml_edit",
            "xqua-cas",
            "xqua-os",
        ],
        // Python ecosystem manifests, uv.lock, pylock.toml, and syntax outline.
        // Leaf: no ureq, fetch, remote, sim, session, workspace, or eco-js.
        "xqua-eco-python" => &[
            "hex",
            "serde",
            "serde_json",
            "semver",
            "sha2",
            "toml_edit",
            "xqua-cas",
            "xqua-os",
        ],
        // Rust ecosystem manifests, lockfiles, and the registry client.
        "xqua-eco-rust" => &[
            "toml_edit",
            "semver",
            "serde",
            "serde_json",
            "xqua-cas",
            "xqua-os",
        ],
        "xqua-fetch" => &[
            "ureq",
            "flate2",
            "tar",
            "sha2",
            "hex",
            "serde",
            "serde_json",
            "xqua-eco-go",
            "xqua-eco-js",
            "xqua-eco-python",
            "xqua-eco-rust",
            "xqua-cas",
            "xqua-home",
            "xqua-os",
        ],
        // The scheduler and its optional daemon.
        "xqua-build" => &[
            "blake3",
            "serde",
            "serde_json",
            "xqua-cas",
            "xqua-home",
            "xqua-os",
        ],
        "xqua-daemon" => &[
            "serde",
            "serde_json",
            "xqua-build",
            "xqua-cas",
            "xqua-home",
            "xqua-intel",
            "xqua-os",
            "xqua-record",
        ],
        "xqua-session" => &[
            "serde_json",
            "toml_edit",
            "xqua-cas",
            "xqua-git",
            "xqua-home",
            "xqua-os",
            "xqua-record",
            "xqua-workspace",
        ],
        "xqua-workspace" => &[
            "serde",
            "toml_edit",
            "xqua-cas",
            "xqua-git",
            "xqua-home",
            "xqua-os",
        ],
        // xqua-git shares only the hash function with xqua-cas; AGENTS.md names
        // that as the one deliberate edge beyond the foundation DAG.
        "xqua-git" => &["toml_edit", "xqua-cas", "xqua-home", "xqua-os"],
        "xqua-record" => &[
            "ring",
            "serde",
            "serde_json",
            "xqua-cas",
            "xqua-home",
            "xqua-os",
        ],
        "xqua-cas" => &["blake3", "serde", "serde_json", "xqua-home", "xqua-os"],
        "xqua-remote" => &[
            "blake3",
            "hex",
            "ring",
            "serde",
            "serde_json",
            "sha2",
            "ureq",
            "xqua-cas",
            "xqua-os",
        ],
        "xqua-home" => &["toml_edit", "xqua-os"],
        "xqua-os" => &["libc", "windows-sys"],
        "xqua-rs" => &[],
        "xqua-sim" => &["clap", "serde", "serde_json", "xqua-rs"],
        "xqua-sim-packs" => &["xqua-rs"],
        "xqua-os-sim" => &["xqua-os", "xqua-rs"],
        // Test-only fixtures; the crate has no production dependency.
        "xqua-test-support" => &[],
        _ => return None,
    };
    Some(edges)
}

/// Check one crate's manifest text. Returns the first violation.
fn check_crate(name: &str, text: &str) -> Result<(), String> {
    let allowed = allowed_edges(name)
        .ok_or_else(|| format!("crate {name} is not in the dependency allowlist"))?;
    let (normal, _dev) = edges(text);
    if normal.iter().any(|dep| dep == "xqua-os-sim") {
        return Err(format!(
            "{name} lists xqua-os-sim as a normal dependency; it is dev-only"
        ));
    }
    for dep in &normal {
        if !allowed.contains(&dep.as_str()) {
            return Err(format!(
                "{name} has a production edge to {dep}, not in the allowlist"
            ));
        }
    }
    if name == "xqua-rs" && !normal.is_empty() {
        return Err(format!(
            "xqua-rs must keep zero dependencies, found {normal:?}"
        ));
    }
    Ok(())
}

#[test]
fn test_dag_no_sim_in_production() {
    let crates_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir");
    let mut saw_cas = false;
    let mut saw_os_sim = false;
    for entry in fs::read_dir(crates_dir).expect("read crates") {
        let path = entry.expect("entry").path();
        let manifest = path.join("Cargo.toml");
        if !manifest.is_file() {
            continue;
        }
        let text = fs::read_to_string(&manifest).expect("manifest");
        let name = package_name(&text).unwrap_or_else(|| "?".to_string());
        if name == "xqua-cas" {
            saw_cas = true;
        }
        if name == "xqua-os-sim" {
            saw_os_sim = true;
        }
        if let Err(error) = check_crate(&name, &text) {
            panic!("{error}");
        }
    }
    assert!(saw_cas, "the guard must see xqua-cas");
    assert!(saw_os_sim, "the guard must see xqua-os-sim");
}

#[test]
fn test_dag_allowlist_rejects_new_edges() {
    // A new production edge is refused.
    assert!(
        check_crate("xqua-home", "[dependencies]\nblake3 = \"=1.8.9\"\n").is_err(),
        "xqua-home -> blake3 is not allowed"
    );
    // A quoted or commented line must not smuggle an edge past the parser.
    assert!(
        check_crate(
            "xqua-home",
            "[dependencies]\nxqua-os = { workspace = true } # needed\ntoml_edit = { workspace = true }\n"
        )
        .is_ok(),
        "the allowed xqua-home manifest must pass"
    );
    // Target-specific normal dependencies are production edges too.
    assert!(
        check_crate(
            "xqua-os",
            "[target.'cfg(unix)'.dependencies]\nlibc = { workspace = true }\n"
        )
        .is_ok(),
        "libc under a target is allowed for xqua-os"
    );
    assert!(
        check_crate(
            "xqua-os",
            "[target.'cfg(unix)'.dependencies]\nblake3 = { workspace = true }\n"
        )
        .is_err(),
        "blake3 under a target is still a disallowed production edge"
    );
    // The one deliberate edge beyond the foundation DAG is allowed.
    assert!(
        check_crate(
            "xqua-git",
            "[dependencies]\nxqua-cas = { workspace = true }\n"
        )
        .is_ok(),
        "xqua-git -> xqua-cas is the named deliberate edge"
    );
    assert!(
        check_crate("xqua-git", "[dependencies]\nserde = { workspace = true }\n").is_err(),
        "xqua-git has no other production edge"
    );
    // An unknown crate is refused instead of silently unchecked.
    assert!(
        check_crate(
            "xqua-new",
            "[dependencies]\nxqua-os = { workspace = true }\n"
        )
        .is_err(),
        "a crate absent from the allowlist must fail"
    );
    // A new crate with no entry cannot smuggle in an edge.
    assert!(
        check_crate(
            "xqua-new-crate",
            "[dependencies]\nureq = { workspace = true }\n"
        )
        .is_err(),
        "a new crate without an allowlist entry must fail"
    );
    // The bridge receives a plain context; it never reaches the session crate.
    assert!(
        check_crate(
            "xqua-bridge",
            "[dependencies]\nxqua-session = { workspace = true }\n"
        )
        .is_err(),
        "xqua-bridge -> xqua-session is refused"
    );
    assert!(
        check_crate(
            "xqua-bridge",
            "[dependencies]\nxqua-fetch = { workspace = true }\ntoml_edit = { workspace = true }\n"
        )
        .is_ok(),
        "the allowed xqua-bridge edges pass"
    );
    // The engine never reaches the session crate or parses TOML itself.
    assert!(
        check_crate(
            "xqua-engine",
            "[dependencies]\nxqua-session = { workspace = true }\n"
        )
        .is_err(),
        "xqua-engine -> xqua-session is refused"
    );
    assert!(
        check_crate(
            "xqua-engine",
            "[dependencies]\ntoml_edit = { workspace = true }\n"
        )
        .is_err(),
        "xqua-engine -> toml_edit is refused"
    );
    assert!(
        check_crate(
            "xqua-engine",
            "[dependencies]\nxqua-bridge = { workspace = true }\nxqua-fetch = { workspace = true }\n"
        )
        .is_ok(),
        "the allowed xqua-engine edges pass"
    );
    // xqua-mcp stays a pure protocol/catalog crate with serde and serde_json only.
    assert!(
        check_crate(
            "xqua-mcp",
            "[dependencies]\nserde = { workspace = true }\nserde_json = { workspace = true }\n"
        )
        .is_ok(),
        "the allowed xqua-mcp edges pass"
    );
    assert!(
        check_crate(
            "xqua-mcp",
            "[dependencies]\nxqua-os = { workspace = true }\n"
        )
        .is_err(),
        "xqua-mcp -> xqua-os is refused"
    );
    assert!(
        check_crate("xqua-mcp", "[dependencies]\nureq = { workspace = true }\n").is_err(),
        "xqua-mcp -> ureq is refused"
    );
    // xqua-os-sim is never a normal dependency of anything.
    assert!(
        check_crate(
            "xqua-cas",
            "[dependencies]\nxqua-os-sim = { workspace = true }\n"
        )
        .is_err(),
        "xqua-os-sim must stay dev-only"
    );
    // xqua-loops stays offline, independent of xqua-workspace and xqua-os-sim.
    assert!(
        check_crate(
            "xqua-loops",
            "[dependencies]\nureq = { workspace = true }\n"
        )
        .is_err(),
        "xqua-loops -> ureq is refused"
    );
    assert!(
        check_crate(
            "xqua-loops",
            "[dependencies]\nxqua-workspace = { workspace = true }\n"
        )
        .is_err(),
        "xqua-loops -> xqua-workspace is refused"
    );
    assert!(
        check_crate(
            "xqua-loops",
            "[dependencies]\nxqua-os-sim = { workspace = true }\n"
        )
        .is_err(),
        "xqua-loops -> xqua-os-sim is refused"
    );
    // xqua-remote stays decoupled from home/workspace/sim, and network-free crates
    // never depend on xqua-remote or ureq.
    assert!(
        check_crate(
            "xqua-cas",
            "[dependencies]\nxqua-remote = { workspace = true }\n"
        )
        .is_err(),
        "xqua-cas -> xqua-remote is refused"
    );
    assert!(
        check_crate("xqua-cas", "[dependencies]\nureq = { workspace = true }\n").is_err(),
        "xqua-cas -> ureq is refused"
    );
    assert!(
        check_crate(
            "xqua-build",
            "[dependencies]\nxqua-remote = { workspace = true }\n"
        )
        .is_err(),
        "xqua-build -> xqua-remote is refused"
    );
    assert!(
        check_crate(
            "xqua-engine",
            "[dependencies]\nxqua-remote = { workspace = true }\n"
        )
        .is_err(),
        "xqua-engine -> xqua-remote is refused"
    );
    assert!(
        check_crate(
            "xqua-daemon",
            "[dependencies]\nxqua-remote = { workspace = true }\n"
        )
        .is_err(),
        "xqua-daemon -> xqua-remote is refused"
    );
    assert!(
        check_crate(
            "xqua-remote",
            "[dependencies]\nxqua-os-sim = { workspace = true }\n"
        )
        .is_err(),
        "xqua-remote -> xqua-os-sim is refused"
    );
    assert!(
        check_crate(
            "xqua-remote",
            "[dependencies]\nxqua-workspace = { workspace = true }\n"
        )
        .is_err(),
        "xqua-remote -> xqua-workspace is refused"
    );
    assert!(
        check_crate(
            "xqua-remote",
            "[dependencies]\nxqua-home = { workspace = true }\n"
        )
        .is_err(),
        "xqua-remote -> xqua-home is refused"
    );
    // xqua-prove stays decoupled from sim, remote, ureq, and session crates.
    assert!(
        check_crate(
            "xqua-prove",
            "[dependencies]\nserde = { workspace = true }\nserde_json = { workspace = true }\nxqua-build = { workspace = true }\nxqua-cas = { workspace = true }\nxqua-eco-rust = { workspace = true }\nxqua-home = { workspace = true }\nxqua-os = { workspace = true }\nxqua-workspace = { workspace = true }\n"
        )
        .is_ok(),
        "the allowed xqua-prove edges pass"
    );
    for forbidden in ["xqua-os-sim", "xqua-remote", "ureq", "xqua-session"] {
        assert!(
            check_crate(
                "xqua-prove",
                &format!("[dependencies]\n{forbidden} = {{ workspace = true }}\n")
            )
            .is_err(),
            "xqua-prove -> {forbidden} is refused"
        );
    }
    // xqua-eco-rust stays network-free and simulation-free (no ureq, xqua-fetch, remote, or sim).
    for forbidden in ["ureq", "xqua-fetch", "xqua-remote", "xqua-os-sim"] {
        assert!(
            check_crate(
                "xqua-eco-rust",
                &format!("[dependencies]\n{forbidden} = {{ workspace = true }}\n")
            )
            .is_err(),
            "xqua-eco-rust -> {forbidden} is refused"
        );
    }
    // xqua-eco-js stays network-free, simulation-free, and decoupled from session/workspace.
    for forbidden in [
        "ureq",
        "xqua-fetch",
        "xqua-remote",
        "xqua-os-sim",
        "xqua-session",
        "xqua-workspace",
    ] {
        assert!(
            check_crate(
                "xqua-eco-js",
                &format!("[dependencies]\n{forbidden} = {{ workspace = true }}\n")
            )
            .is_err(),
            "xqua-eco-js -> {forbidden} is refused"
        );
    }
    // xqua-eco-python is a leaf: network, fetch, session, workspace, and eco-js stay out.
    for forbidden in [
        "ureq",
        "xqua-fetch",
        "xqua-remote",
        "xqua-os-sim",
        "xqua-session",
        "xqua-workspace",
        "xqua-eco-js",
    ] {
        assert!(
            check_crate(
                "xqua-eco-python",
                &format!("[dependencies]\n{forbidden} = {{ workspace = true }}\n")
            )
            .is_err(),
            "xqua-eco-python -> {forbidden} is refused"
        );
    }
    assert!(
        check_crate(
            "xqua-eco-python",
            "[dependencies]\nhex = { workspace = true }\nserde = { workspace = true }\nserde_json = { workspace = true }\nsemver = { workspace = true }\nsha2 = { workspace = true }\ntoml_edit = { workspace = true }\nxqua-cas = { workspace = true }\nxqua-os = { workspace = true }\n"
        )
        .is_ok(),
        "the allowed xqua-eco-python edges pass"
    );
    // xqua-eco-go is a leaf at the same tier as eco-python.
    for forbidden in [
        "ureq",
        "xqua-fetch",
        "xqua-remote",
        "xqua-os-sim",
        "xqua-session",
        "xqua-workspace",
        "xqua-eco-js",
        "xqua-eco-python",
    ] {
        assert!(
            check_crate(
                "xqua-eco-go",
                &format!("[dependencies]\n{forbidden} = {{ workspace = true }}\n")
            )
            .is_err(),
            "xqua-eco-go -> {forbidden} is refused"
        );
    }
    assert!(
        check_crate(
            "xqua-eco-go",
            "[dependencies]\nhex = { workspace = true }\nserde = { workspace = true }\nserde_json = { workspace = true }\nsemver = { workspace = true }\nsha2 = { workspace = true }\ntoml_edit = { workspace = true }\nxqua-cas = { workspace = true }\nxqua-os = { workspace = true }\n"
        )
        .is_ok(),
        "the allowed xqua-eco-go edges pass"
    );
}
