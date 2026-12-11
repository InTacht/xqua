//! `[lints]` to rustc flags: `--<level>=<lint>` sorted by priority ascending,
//! ties by lint name with the tool prefix removed, descending (the
//! order is semantic, as rustc applies later flags last), then the `unexpected_cfgs` check-cfg values.

use xqua_eco_rust::build_manifest::BuildManifest;

/// The lint flags of one package.
pub(crate) fn lint_flags(manifest: &BuildManifest) -> Vec<String> {
    let mut lints: Vec<(i8, &str, String)> = manifest
        .lints
        .iter()
        // `[lints.cargo]` are Cargo-only lints (e.g. `cargo::unused_dependencies`)
        // that rustc rejects with E0602 (`unknown lint tool: cargo`).
        .filter(|lint| !lint.name.starts_with("cargo::"))
        .map(|lint| {
            let bare = lint.name.rsplit("::").next().unwrap_or(&lint.name);
            (
                lint.priority,
                bare,
                format!("--{}={}", lint.level, lint.name),
            )
        })
        .collect();
    lints.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(a.1)));
    let mut out: Vec<String> = lints.into_iter().map(|(_, _, flag)| flag).collect();
    for value in &manifest.check_cfg {
        out.push("--check-cfg".to_string());
        out.push(value.clone());
    }
    out
}

#[cfg(test)]
mod tests {
    use xqua_eco_rust::build_manifest::parse_build_manifest;
    use xqua_os::Host;

    use super::*;

    /// One lint set (fixture `a`), declared in two different orders.
    #[test]
    fn test_lint_order() {
        let host = Host::real();
        let expected = [
            "--warn=clippy::all",
            "--allow=unused",
            "--forbid=unsafe_code",
            "--deny=clippy::todo",
            "--warn=missing_docs",
            "--check-cfg",
            "cfg(foo)",
        ];
        for (tag, rust, clippy) in [
            (
                "a",
                "missing_docs = \"warn\"\nunsafe_code = \"forbid\"\nunused = { level = \"allow\", priority = 0 }\nunexpected_cfgs = { level = \"warn\", check-cfg = [\"cfg(foo)\"] }\n",
                "todo = \"deny\"\nall = { level = \"warn\", priority = -1 }\n",
            ),
            (
                "b",
                "unexpected_cfgs = { level = \"warn\", check-cfg = [\"cfg(foo)\"] }\nunused = \"allow\"\nunsafe_code = \"forbid\"\nmissing_docs = \"warn\"\n",
                "all = { level = \"warn\", priority = -1 }\ntodo = \"deny\"\n",
            ),
        ] {
            let dir = xqua_test_support::scratch(&format!("lints-{tag}"));
            std::fs::create_dir_all(dir.join("src")).unwrap();
            std::fs::write(dir.join("src/lib.rs"), "").unwrap();
            std::fs::write(
                dir.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lints.rust]\n{rust}\n[lints.clippy]\n{clippy}"
                ),
            )
            .unwrap();
            let manifest = parse_build_manifest(&host, &dir.join("Cargo.toml"), None).unwrap();
            let mut flags = lint_flags(&manifest);
            // unexpected_cfgs itself is a lint flag; keep the fixture's five plus check-cfg.
            flags.retain(|flag| flag != "--warn=unexpected_cfgs");
            assert_eq!(flags, expected, "declaration order {tag} never matters");
        }
    }

    #[test]
    fn test_lint_flags_skip_cargo_tool_lints() {
        let host = Host::real();
        let dir = xqua_test_support::scratch("lints-skip-cargo");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/lib.rs"), "").unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
             [lints.cargo]\nunused_dependencies = \"deny\"\n\n\
             [lints.clippy]\nall = \"warn\"\n\n\
             [lints.rustdoc]\nbroken_intra_doc_links = \"warn\"\n\n\
             [lints.rust]\nunused_qualifications = \"warn\"\n\n\
             [lints.rust.unexpected_cfgs]\nlevel = \"warn\"\npriority = 0\n\
             check-cfg = [\"cfg(windows_slim_errors)\"]\n",
        )
        .unwrap();
        let manifest = parse_build_manifest(&host, &dir.join("Cargo.toml"), None).unwrap();
        let flags = lint_flags(&manifest);
        assert!(
            !flags.iter().any(|f| f.contains("cargo::")),
            "cargo:: lints must not be passed to rustc: {flags:?}"
        );
        assert!(flags.contains(&"--warn=unused_qualifications".to_string()));
        assert!(flags.contains(&"--warn=clippy::all".to_string()));
        assert!(flags.contains(&"--warn=rustdoc::broken_intra_doc_links".to_string()));
        assert!(flags.contains(&"--check-cfg".to_string()));
        assert!(flags.contains(&"cfg(windows_slim_errors)".to_string()));
    }
}
