//! Key domains, path tokenization, and canonical field encoding.
//! Every key is `hash(domain, fields)` over the shared xqua hash;
//! structured fields are canonical JSON, so boundaries cannot be forged.

use std::{collections::BTreeMap, path::Path};

use serde::{Deserialize, Serialize};
use xqua_cas::hash::{hash, hex_encode, hex_trunc};

/// v2: results stored as v1 may rest on files that an earlier run left in
/// `TMPDIR`, so they are not used again.
pub(crate) const RUSTC_PRE: &str = "xqua/rustc-pre/v2";
pub(crate) const RUSTC_KEY: &str = "xqua/rustc/v1";
pub(crate) const CLIPPY_WRAPPER: &str = "xqua/clippy-wrapper/v1";
/// v2 for the same reason as [`RUSTC_PRE`].
pub(crate) const BS_PRE: &str = "xqua/bs-pre/v2";
pub(crate) const BS_KEY: &str = "xqua/bs/v1";
pub(crate) const LINKER: &str = "xqua/linker/v1";
pub(crate) const SCRIPT_OUT: &str = "xqua/script-out/v1";
pub(crate) const DIR_TREE: &str = "xqua/engine-tree/v1";
/// [`RUSTC_PRE`] of a unit that is compiled with `-C incremental`. Its scope is always
/// the checkout. Versions that do not know it compile such a unit again.
pub(crate) const RUSTC_PRE_INCR: &str = "xqua/rustc-pre-incr/v1";
/// [`RUSTC_PRE`] of a unit compiled with `--dev-codegen cranelift`. Its scope
/// is always the checkout.
pub(crate) const RUSTC_PRE_CRANELIFT: &str = "xqua/rustc-pre-cranelift/v1";
/// The key of a local result, see `Coordinator::seal_local`.
pub(crate) const LOCAL_KEY: &str = "xqua/local-key/v1";
pub(crate) const PRE_PART: &str = "xqua/pre-part/v1";

/// The marker for an absent file, directory, or environment value.
pub(crate) const ABSENT: &str = "ABSENT";
pub(crate) const UNSET: &str = "UNSET";

/// Canonical JSON bytes of a value (sorted maps, no whitespace).
pub(crate) fn canon<T: Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

/// 64 hex of `hash(domain, fields)`.
pub(crate) fn key(domain: &str, fields: &[&[u8]]) -> String {
    hex_encode(&hash(domain, fields))
}

/// Path tokens, longest prefix first, so a path below the engine dir never
/// matches a shorter workspace prefix.
#[derive(Clone, Debug)]
pub(crate) struct Tokens {
    pairs: Vec<(String, &'static str)>,
}

impl Tokens {
    pub(crate) fn new(pairs: &[(&Path, &'static str)]) -> Self {
        let mut pairs: Vec<(String, &'static str)> = pairs
            .iter()
            .filter(|(path, _)| !path.as_os_str().is_empty())
            .map(|(path, token)| (path.to_string_lossy().into_owned(), *token))
            .collect();
        pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.1.cmp(b.1)));
        Tokens { pairs }
    }

    /// These tokens plus one more pair, still longest first.
    pub(crate) fn with(&self, path: &Path, token: &'static str) -> Self {
        let mut pairs = self.pairs.clone();
        if !path.as_os_str().is_empty() {
            pairs.push((path.to_string_lossy().into_owned(), token));
        }
        pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.1.cmp(b.1)));
        Tokens { pairs }
    }

    /// Replace every token path in `text` at valid path boundaries.
    pub(crate) fn apply(&self, text: &str) -> String {
        let mut out = text.to_string();
        for (path, token) in &self.pairs {
            out = replace_path_bounded(&out, path, token);
        }
        out
    }

    /// argv_norm: tokenized, `--out-dir` value pinned to `<OUT>`, and the
    /// display-only `--color` and `--diagnostic-width` flags removed.
    pub(crate) fn argv(&self, argv: &[String]) -> Vec<String> {
        let mut out = Vec::with_capacity(argv.len());
        let mut index = 0;
        while index < argv.len() {
            let token = &argv[index];
            if token == "--color" || token == "--diagnostic-width" {
                index += 2;
                continue;
            }
            if token.starts_with("--color=") || token.starts_with("--diagnostic-width=") {
                index += 1;
                continue;
            }
            if token == "--out-dir" {
                out.push(token.clone());
                out.push("<OUT>".to_string());
                index += 2;
                continue;
            }
            if token == "--remap-path-prefix"
                && let Some(val) = argv.get(index + 1)
            {
                out.push(token.clone());
                let mut applied = self.apply(val);
                if applied == "<WS>=/xq/ws" {
                    applied = "<REMAP_WS>=/xq/ws".to_string();
                } else if applied == "<PKG>=/xq/pkg" {
                    applied = "<REMAP_PKG>=/xq/pkg".to_string();
                }
                out.push(applied);
                index += 2;
                continue;
            }
            out.push(self.apply(token));
            index += 1;
        }
        out
    }

    /// env_norm: tokenized values, minus the names outside every key.
    pub(crate) fn env(
        &self,
        env: &BTreeMap<String, String>,
        drop: &[&str],
    ) -> BTreeMap<String, String> {
        env.iter()
            .filter(|(name, _)| {
                if cfg!(windows) {
                    !drop.iter().any(|d| name.eq_ignore_ascii_case(d))
                } else {
                    !drop.contains(&name.as_str())
                }
            })
            .map(|(name, value)| (name.clone(), self.apply(value)))
            .collect()
    }
}

fn is_boundary_before(ch: Option<char>) -> bool {
    match ch {
        None => true,
        Some(c) => {
            matches!(
                c,
                '=' | ':' | ';' | ',' | '"' | '\'' | '(' | '[' | '{' | '<' | '>'
            ) || c.is_whitespace()
        }
    }
}

fn is_boundary_after(ch: Option<char>, path: &str) -> bool {
    if path.ends_with(['/', '\\']) {
        return true;
    }
    match ch {
        None => true,
        Some(c) => {
            matches!(
                c,
                '/' | '\\' | '=' | ':' | ';' | ',' | '"' | '\'' | ')' | ']' | '}' | '<' | '>'
            ) || c.is_whitespace()
        }
    }
}

fn replace_path_bounded(text: &str, path: &str, token: &str) -> String {
    if path.is_empty() || !text.contains(path) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest_start = 0;
    while let Some(rel_idx) = text[rest_start..].find(path) {
        let start = rest_start + rel_idx;
        let end = start + path.len();
        let prev = text[..start].chars().next_back();
        let next = text[end..].chars().next();
        if is_boundary_before(prev) && is_boundary_after(next, path) {
            out.push_str(&text[rest_start..start]);
            out.push_str(token);
            rest_start = end;
        } else {
            let step = text[start..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&text[rest_start..start + step]);
            rest_start = start + step;
        }
    }
    out.push_str(&text[rest_start..]);
    out
}

/// 16-hex sub-digests of individual `RustcPre` / `BsPre` components for `--why-rerun`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PreParts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) toolchain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) emit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) argv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) wrapper: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) closure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) scripts: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) linker: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) crate_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) vendor_pkg_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) caller_reads: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) script_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) portable_run: Option<String>,
}

fn part16(name: &str, value: &[u8]) -> String {
    hex_trunc(&hash(PRE_PART, &[name.as_bytes(), value]), 8)
}

impl PreParts {
    /// Return sorted names of parts whose 16-hex digest differs from `prev`,
    /// capped at `max_items`.
    pub(crate) fn diff(&self, prev: &PreParts, max_items: usize) -> Vec<String> {
        let pairs: [(&str, &Option<String>, &Option<String>); 15] = [
            ("argv", &self.argv, &prev.argv),
            ("caller_reads", &self.caller_reads, &prev.caller_reads),
            ("closure", &self.closure, &prev.closure),
            ("crate_root", &self.crate_root, &prev.crate_root),
            ("emit", &self.emit, &prev.emit),
            ("env", &self.env, &prev.env),
            ("linker", &self.linker, &prev.linker),
            ("portable_run", &self.portable_run, &prev.portable_run),
            ("scope", &self.scope, &prev.scope),
            ("script_digest", &self.script_digest, &prev.script_digest),
            ("scripts", &self.scripts, &prev.scripts),
            ("target", &self.target, &prev.target),
            ("toolchain", &self.toolchain, &prev.toolchain),
            ("vendor_pkg_dir", &self.vendor_pkg_dir, &prev.vendor_pkg_dir),
            ("wrapper", &self.wrapper, &prev.wrapper),
        ];
        pairs
            .into_iter()
            .filter(|(_, cur, old)| cur != old)
            .take(max_items)
            .map(|(name, _, _)| name.to_string())
            .collect()
    }
}

/// The fields of `rustc_pre`, hashed in this order.
pub(crate) struct RustcPre<'a> {
    pub(crate) toolchain_id: &'a str,
    pub(crate) target: &'a str,
    pub(crate) emit: &'a str,
    pub(crate) argv_norm: &'a [String],
    pub(crate) env_norm: &'a BTreeMap<String, String>,
    /// `b"none"` for `rustc` units; `CLIPPY_WRAPPER` digest bytes for `UnitMode::Clippy`.
    pub(crate) wrapper: &'a [u8],
    pub(crate) scope: &'a str,
    pub(crate) closure_digests: &'a BTreeMap<String, String>,
    pub(crate) script_digests: &'a BTreeMap<String, String>,
    pub(crate) linker_id: &'a str,
    pub(crate) crate_root: &'a str,
    /// The raw vendor package dir of a registry unit, else empty.
    pub(crate) vendor_pkg_dir: &'a str,
    /// Forwarded caller names rustc reads outside dep-info and the unit's
    /// own environment does not set, tokenized.
    pub(crate) caller_reads: &'a BTreeMap<String, String>,
}

impl RustcPre<'_> {
    /// `domain` is [`RUSTC_PRE`] or [`RUSTC_PRE_INCR`].
    pub(crate) fn key_in(&self, domain: &str) -> String {
        key(
            domain,
            &[
                self.toolchain_id.as_bytes(),
                self.target.as_bytes(),
                self.emit.as_bytes(),
                &canon(&self.argv_norm),
                &canon(self.env_norm),
                self.wrapper,
                self.scope.as_bytes(),
                &canon(self.closure_digests),
                &canon(self.script_digests),
                self.linker_id.as_bytes(),
                self.crate_root.as_bytes(),
                self.vendor_pkg_dir.as_bytes(),
                &canon(self.caller_reads),
            ],
        )
    }

    pub(crate) fn parts(&self) -> PreParts {
        PreParts {
            toolchain: Some(part16("toolchain", self.toolchain_id.as_bytes())),
            target: Some(part16("target", self.target.as_bytes())),
            emit: Some(part16("emit", self.emit.as_bytes())),
            argv: Some(part16("argv", &canon(&self.argv_norm))),
            env: Some(part16("env", &canon(self.env_norm))),
            wrapper: Some(part16("wrapper", self.wrapper)),
            scope: Some(part16("scope", self.scope.as_bytes())),
            closure: Some(part16("closure", &canon(self.closure_digests))),
            scripts: Some(part16("scripts", &canon(self.script_digests))),
            linker: Some(part16("linker", self.linker_id.as_bytes())),
            crate_root: Some(part16("crate_root", self.crate_root.as_bytes())),
            vendor_pkg_dir: Some(part16("vendor_pkg_dir", self.vendor_pkg_dir.as_bytes())),
            caller_reads: Some(part16("caller_reads", &canon(self.caller_reads))),
            script_digest: None,
            portable_run: None,
        }
    }
}

/// The fields of `bs_pre`, hashed in this order.
pub(crate) struct BsPre<'a> {
    pub(crate) script_digest: &'a str,
    pub(crate) env_norm: &'a BTreeMap<String, String>,
    pub(crate) scope: &'a str,
    pub(crate) vendor_pkg_dir: &'a str,
    /// A shared portable run: its run metadata16 and profile dir
    /// name, folded in place of `OUT_DIR`, which `env_norm` then omits.
    /// `None` keeps the checkout fields exactly.
    pub(crate) portable_run: Option<(&'a str, &'a str)>,
}

impl BsPre<'_> {
    pub(crate) fn key(&self) -> String {
        let env = canon(self.env_norm);
        let mut fields: Vec<&[u8]> = vec![
            self.script_digest.as_bytes(),
            &env,
            self.scope.as_bytes(),
            self.vendor_pkg_dir.as_bytes(),
        ];
        if let Some((meta16, profile_dir)) = self.portable_run {
            fields.push(meta16.as_bytes());
            fields.push(profile_dir.as_bytes());
        }
        key(BS_PRE, &fields)
    }

    pub(crate) fn parts(&self) -> PreParts {
        PreParts {
            script_digest: Some(part16("script_digest", self.script_digest.as_bytes())),
            env: Some(part16("env", &canon(self.env_norm))),
            scope: Some(part16("scope", self.scope.as_bytes())),
            vendor_pkg_dir: Some(part16("vendor_pkg_dir", self.vendor_pkg_dir.as_bytes())),
            portable_run: self.portable_run.map(|(meta16, profile_dir)| {
                hex_trunc(
                    &hash(
                        PRE_PART,
                        &[b"portable_run", meta16.as_bytes(), profile_dir.as_bytes()],
                    ),
                    8,
                )
            }),
            ..PreParts::default()
        }
    }
}

/// Package version environment variables omitted from `RustcPre.env_norm` for
/// workspace/path compile units whose compilation records actual `env!` /
/// `option_env!` reads via rustc dep-info (`slot.env_deps`).
pub(crate) const PKG_VERSION_UNKEYED: &[&str] = &[
    "CARGO_PKG_VERSION",
    "CARGO_PKG_VERSION_MAJOR",
    "CARGO_PKG_VERSION_MINOR",
    "CARGO_PKG_VERSION_PATCH",
    "CARGO_PKG_VERSION_PRE",
];

/// Names never keyed: the jobserver path, the scheduler's additions, and the
/// width.
pub(crate) const ENV_UNKEYED: &[&str] = &[
    "CARGO_MAKEFLAGS",
    "CARGO_PRIMARY_PACKAGE",
    "TEMP",
    "TMP",
    "TMPDIR",
    "XQUA_IN_ACTION",
];
pub(crate) const SCRIPT_ENV_UNKEYED: &[&str] = &[
    "CARGO_MAKEFLAGS",
    "NUM_JOBS",
    "TEMP",
    "TMP",
    "TMPDIR",
    "XQUA_CC_CACHE_DIR",
    "XQUA_CC_MACOS_SKIP_PROBE_DSYM",
    "XQUA_CC_REAL_CC",
    "XQUA_CC_REAL_CC_DIGEST",
    "XQUA_CC_REAL_CXX",
    "XQUA_CC_REAL_CXX_DIGEST",
    "XQUA_IN_ACTION",
];

#[cfg(test)]
mod tests {
    use std::{collections::BTreeSet, path::PathBuf};

    use super::*;

    #[test]
    fn test_tokens_longest_first() {
        let ws = PathBuf::from("/w");
        let engine = PathBuf::from("/w/target/e");
        let tokens = Tokens::new(&[(&ws, "<WS>"), (&engine, "<ENGINE>")]);
        assert_eq!(
            tokens.apply("/w/target/e/debug:/w/src"),
            "<ENGINE>/debug:<WS>/src"
        );
        let argv: Vec<String> = [
            "--out-dir",
            "/w/target/e/debug/deps",
            "--color",
            "always",
            "-L",
            "dependency=/w/target/e/debug/deps",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            tokens.argv(&argv),
            ["--out-dir", "<OUT>", "-L", "dependency=<ENGINE>/debug/deps"]
        );
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// Owned values of every `rustc_pre` field, so a test can vary one.
    #[derive(Clone)]
    struct Fields {
        toolchain_id: String,
        target: String,
        emit: String,
        argv_norm: Vec<String>,
        env_norm: BTreeMap<String, String>,
        wrapper: Vec<u8>,
        scope: String,
        closure: BTreeMap<String, String>,
        scripts: BTreeMap<String, String>,
        linker: String,
        crate_root: String,
        vendor: String,
        caller: BTreeMap<String, String>,
    }

    impl Fields {
        fn base() -> Self {
            Fields {
                toolchain_id: "tc".into(),
                target: "x86_64-unknown-linux-gnu".into(),
                emit: "dep-info,metadata".into(),
                argv_norm: strings(&["--crate-name", "a", "src/lib.rs"]),
                env_norm: map(&[("CARGO_PKG_NAME", "a")]),
                wrapper: b"none".to_vec(),
                scope: "checkout".into(),
                closure: map(&[("m1", "d1")]),
                scripts: map(&[("r1", "s1")]),
                linker: String::new(),
                crate_root: "src/lib.rs".into(),
                vendor: String::new(),
                caller: BTreeMap::new(),
            }
        }

        fn key(&self) -> String {
            RustcPre {
                toolchain_id: &self.toolchain_id,
                target: &self.target,
                emit: &self.emit,
                argv_norm: &self.argv_norm,
                env_norm: &self.env_norm,
                wrapper: &self.wrapper,
                scope: &self.scope,
                closure_digests: &self.closure,
                script_digests: &self.scripts,
                linker_id: &self.linker,
                crate_root: &self.crate_root,
                vendor_pkg_dir: &self.vendor,
                caller_reads: &self.caller,
            }
            .key_in(RUSTC_PRE)
        }

        fn parts(&self) -> PreParts {
            RustcPre {
                toolchain_id: &self.toolchain_id,
                target: &self.target,
                emit: &self.emit,
                argv_norm: &self.argv_norm,
                env_norm: &self.env_norm,
                wrapper: &self.wrapper,
                scope: &self.scope,
                closure_digests: &self.closure,
                script_digests: &self.scripts,
                linker_id: &self.linker,
                crate_root: &self.crate_root,
                vendor_pkg_dir: &self.vendor,
                caller_reads: &self.caller,
            }
            .parts()
        }
    }

    #[test]
    fn test_key_components() {
        let base = Fields::base();
        type Edit = (&'static str, fn(&mut Fields));
        let edits: Vec<Edit> = vec![
            ("toolchain_id", |f| f.toolchain_id.push('2')),
            ("target", |f| f.target = "aarch64-unknown-linux-gnu".into()),
            ("emit", |f| f.emit = "dep-info,metadata,link".into()),
            ("argv_norm", |f| f.argv_norm.push("--cfg=x".into())),
            ("env_norm", |f| {
                f.env_norm
                    .insert("CARGO_PKG_VERSION".into(), "1.0.0".into());
            }),
            ("wrapper", |f| {
                f.wrapper = key(CLIPPY_WRAPPER, &[b"clippy-v1"]).into_bytes();
            }),
            ("scope", |f| f.scope.push('2')),
            ("closure_digests", |f| {
                f.closure.insert("m1".into(), "d2".into());
            }),
            ("script_digests", |f| {
                f.scripts.insert("r1".into(), "s2".into());
            }),
            ("linker_id", |f| f.linker = "cc".into()),
            ("crate_root", |f| f.crate_root = "src/main.rs".into()),
            ("vendor_pkg_dir", |f| f.vendor = "/v/a-1.0.0".into()),
            ("caller_reads", |f| {
                f.caller.insert("RUSTC_BOOTSTRAP".into(), "1".into());
            }),
        ];
        let mut seen = BTreeSet::new();
        assert!(seen.insert(base.key()));
        for (name, edit) in edits {
            let mut changed = base.clone();
            edit(&mut changed);
            assert!(seen.insert(changed.key()), "{name} must change rustc_pre");
        }
        // Field boundaries are framed: moving bytes across a boundary changes
        // the key.
        let mut a = base.clone();
        a.toolchain_id = "tcx".into();
        a.target = "86_64-unknown-linux-gnu".into();
        assert_ne!(a.key(), base.key());

        // Not keyed: the jobserver path (CARGO_MAKEFLAGS), the scheduler's
        // TMPDIR and XQUA_IN_ACTION, --diagnostic-width, --color, and the
        // --out-dir value.
        let tokens = Tokens::new(&[(Path::new("/e"), "<ENGINE>")]);
        let argv_one = strings(&[
            "--crate-name",
            "a",
            "--diagnostic-width=80",
            "--out-dir",
            "/e/debug/deps",
        ]);
        let argv_two = strings(&[
            "--crate-name",
            "a",
            "--color",
            "always",
            "--out-dir",
            "/x/deps",
        ]);
        assert_eq!(tokens.argv(&argv_one), tokens.argv(&argv_two));
        let env_one = map(&[
            ("CARGO_PKG_NAME", "a"),
            ("CARGO_MAKEFLAGS", "-j --jobserver-auth=fifo:/e/one.fifo"),
            ("TMPDIR", "/t/1"),
            ("TEMP", "/t/1"),
            ("TMP", "/t/1"),
            ("XQUA_IN_ACTION", "1"),
        ]);
        let env_two = map(&[
            ("CARGO_PKG_NAME", "a"),
            ("CARGO_MAKEFLAGS", "-j --jobserver-auth=fifo:/e/two.fifo"),
            ("TMPDIR", "/t/2"),
            ("TEMP", "/t/2"),
            ("TMP", "/t/2"),
        ]);
        let mut one = base.clone();
        one.argv_norm = tokens.argv(&argv_one);
        one.env_norm = tokens.env(&env_one, ENV_UNKEYED);
        let mut two = base.clone();
        two.argv_norm = tokens.argv(&argv_two);
        two.env_norm = tokens.env(&env_two, ENV_UNKEYED);
        assert_eq!(one.key(), two.key());
        // An unkeyed name never hides a keyed one.
        let mut three = two.clone();
        three.env_norm = tokens.env(&map(&[("CARGO_PKG_NAME", "b")]), ENV_UNKEYED);
        assert_ne!(three.key(), two.key());

        // bs_pre: each component changes it; NUM_JOBS and the jobserver do not.
        let bs = |digest: &str, env: &BTreeMap<String, String>, scope: &str, vendor: &str| {
            BsPre {
                script_digest: digest,
                env_norm: &tokens.env(env, SCRIPT_ENV_UNKEYED),
                scope,
                vendor_pkg_dir: vendor,
                portable_run: None,
            }
            .key()
        };
        let env = map(&[
            ("OPT_LEVEL", "0"),
            ("NUM_JOBS", "6"),
            ("TEMP", "/t/1"),
            ("TMP", "/t/1"),
            ("CARGO_MAKEFLAGS", "-j --jobserver-auth=fifo:/a"),
        ]);
        let env_jobs = map(&[
            ("OPT_LEVEL", "0"),
            ("NUM_JOBS", "2"),
            ("TEMP", "/t/2"),
            ("TMP", "/t/2"),
            ("CARGO_MAKEFLAGS", "-j --jobserver-auth=fifo:/b"),
        ]);
        let base_bs = bs("d", &env, "s", "");
        assert_eq!(bs("d", &env_jobs, "s", ""), base_bs);
        let mut seen = BTreeSet::new();
        for key in [
            base_bs.clone(),
            bs("d2", &env, "s", ""),
            bs("d", &map(&[("OPT_LEVEL", "3")]), "s", ""),
            bs("d", &env, "s2", ""),
            bs("d", &env, "s", "/v/a-1.0.0"),
        ] {
            assert!(seen.insert(key), "every bs_pre component is keyed");
        }
    }

    #[test]
    fn test_vendor_key_in_pre() {
        // Another crate id is another registry unit, whether its rustc runs or
        // its script; a path unit has no such field.
        let compile = |vendor: &str| {
            let mut fields = Fields::base();
            fields.vendor = vendor.into();
            fields.key()
        };
        let script = |vendor: &str| {
            BsPre {
                script_digest: "d",
                env_norm: &BTreeMap::new(),
                scope: "s",
                vendor_pkg_dir: vendor,
                portable_run: None,
            }
            .key()
        };
        let keys = [
            "<VENDOR>/aaaa/dep-1.0.0",
            "<VENDOR>/bbbb/dep-1.0.0",
            "<VENDOR>/aaaa/dep-1.0.0#lock=cccc",
            "<VENDOR>/aaaa/dep-1.0.0#lock=dddd",
        ];
        assert_eq!(BTreeSet::from(keys.map(compile)).len(), keys.len());
        assert_eq!(BTreeSet::from(keys.map(script)).len(), keys.len());
    }

    fn portable(env: &BTreeMap<String, String>, run: Option<(&str, &str)>) -> String {
        BsPre {
            script_digest: "d",
            env_norm: env,
            scope: crate::shared::PORTABLE_SCOPE,
            vendor_pkg_dir: "<VENDOR>/aaaa/dep-1.0.0",
            portable_run: run,
        }
        .key()
    }

    #[test]
    fn test_shared_meta16_profile_split() {
        // One root holds one OUT_DIR: metadata16 and the profile dir are
        // folded in place of OUT_DIR, and None keeps the checkout fields.
        let env = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for run in [
            None,
            Some(("0123456789abcdef", "debug")),
            Some(("fedcba9876543210", "debug")),
            Some(("0123456789abcdef", "release")),
        ] {
            assert!(seen.insert(portable(&env, run)), "{run:?}");
        }
    }

    #[test]
    fn test_shared_keys() {
        // Two checkouts' OUT_DIRs, named in OUT_DIR and in CFLAGS: tokenized
        // as <OUT_DIR> and OUT_DIR dropped, the portable bs_pre is equal.
        let ws = |root: &str| PathBuf::from(root);
        let norm = |root: &str| {
            let out = ws(root).join("target/debug/build/dep-0123456789abcdef/out");
            let tokens = Tokens::new(&[(&ws(root), "<WS>")]).with(&out, "<OUT_DIR>");
            let env = map(&[
                ("OUT_DIR", &out.display().to_string()),
                (
                    "CFLAGS",
                    &format!("-ffile-prefix-map={}=/xq/out", out.display()),
                ),
                ("NUM_JOBS", "8"),
                ("TMPDIR", "/h/build/shared/scratch/x"),
            ]);
            let mut norm = tokens.env(&env, SCRIPT_ENV_UNKEYED);
            norm.remove("OUT_DIR");
            norm
        };
        let one = norm("/a/one");
        let two = norm("/b/copies/two");
        assert_eq!(one, two);
        assert_eq!(one["CFLAGS"], "-ffile-prefix-map=<OUT_DIR>=/xq/out");
        assert!(!one.contains_key("NUM_JOBS") && !one.contains_key("TMPDIR"));
        let run = Some(("0123456789abcdef", "debug"));
        assert_eq!(portable(&one, run), portable(&two, run));
        // The scope separates portable from checkout-scoped pres.
        let checkout = BsPre {
            script_digest: "d",
            env_norm: &one,
            scope: "checkout-1",
            vendor_pkg_dir: "<VENDOR>/aaaa/dep-1.0.0",
            portable_run: None,
        }
        .key();
        assert_ne!(portable(&one, None), checkout);
    }

    #[test]
    fn test_tokens_remap_ws_prefix_normalized() {
        let wt_a = PathBuf::from("/worktrees/alpha");
        let wt_b = PathBuf::from("/sessions/beta/repo");
        let norm = |root: &Path, val: &str| {
            let tokens = Tokens::new(&[(root, "<WS>")]);
            tokens.argv(&["--remap-path-prefix".to_string(), val.to_string()])
        };
        let a_norm = norm(&wt_a, "/worktrees/alpha=/xq/ws");
        let b_norm = norm(&wt_b, "/sessions/beta/repo=/xq/ws");
        assert_eq!(a_norm, ["--remap-path-prefix", "<REMAP_WS>=/xq/ws"]);
        assert_eq!(a_norm, b_norm);
        assert!(!a_norm.iter().any(|s| s.contains("<WS>")));
        // Strict equality: a subpath or custom destination keeps <WS> / raw prefix.
        let sub = norm(&wt_a, "/worktrees/alpha/sub=/xq/ws");
        assert_eq!(sub, ["--remap-path-prefix", "<WS>/sub=/xq/ws"]);
        let custom = norm(&wt_a, "/other=/custom");
        assert_eq!(custom, ["--remap-path-prefix", "/other=/custom"]);
    }

    #[test]
    fn test_tokens_path_boundary_matching() {
        let ws = PathBuf::from("/repo/crates/gpui");
        let tokens = Tokens::new(&[(&ws, "<WS>")]);
        assert_eq!(
            tokens.apply("/repo/crates/gpui_helper.rs"),
            "/repo/crates/gpui_helper.rs"
        );
        assert_eq!(
            tokens.apply("/repo/crates/gpui-ext/src/lib.rs"),
            "/repo/crates/gpui-ext/src/lib.rs"
        );
        assert_eq!(
            tokens.apply("/other/repo/crates/gpui/src/lib.rs"),
            "/other/repo/crates/gpui/src/lib.rs"
        );
        assert_eq!(
            tokens.apply("/repo/crates/gpui/src/lib.rs"),
            "<WS>/src/lib.rs"
        );
        assert_eq!(
            tokens.apply("dependency=/repo/crates/gpui/target:/repo/crates/gpui_helper/out"),
            "dependency=<WS>/target:/repo/crates/gpui_helper/out"
        );

        let root = PathBuf::from("/repo");
        let nested = Tokens::new(&[(&root, "<WS>"), (&ws, "<PKG>")]);
        assert_eq!(
            nested.apply("/repo/crates/gpui_helper.rs:/repo/crates/gpui/src/lib.rs"),
            "<WS>/crates/gpui_helper.rs:<PKG>/src/lib.rs"
        );
    }

    #[test]
    fn test_tokens_remap_pkg_prefix_normalized() {
        let ws = PathBuf::from("/worktrees/alpha/ws");
        let pkg_a = PathBuf::from("/worktrees/alpha/ext");
        let pkg_b = PathBuf::from("/sessions/beta/ext");
        let norm = |pkg: &Path, val: &str| {
            let tokens = Tokens::new(&[(&ws, "<WS>")]).with(pkg, "<PKG>");
            tokens.argv(&["--remap-path-prefix".to_string(), val.to_string()])
        };
        let a_norm = norm(&pkg_a, "/worktrees/alpha/ext=/xq/pkg");
        let b_norm = norm(&pkg_b, "/sessions/beta/ext=/xq/pkg");
        assert_eq!(a_norm, ["--remap-path-prefix", "<REMAP_PKG>=/xq/pkg"]);
        assert_eq!(a_norm, b_norm);
        assert!(!a_norm.iter().any(|s| s.contains("<PKG>")));
        let sub = norm(&pkg_a, "/worktrees/alpha/ext/sub=/xq/pkg");
        assert_eq!(sub, ["--remap-path-prefix", "<PKG>/sub=/xq/pkg"]);
    }

    #[test]
    fn test_tokens_remap_vendor_prefix_normalized() {
        // The remap of a registry unit names its crate, not the home.
        let norm = |home: &str| {
            let root = PathBuf::from(format!("{home}/build/vendor/c"));
            Tokens::new(&[(&root, "<VENDOR>")]).argv(&[
                "--remap-path-prefix".to_string(),
                format!("{home}/build/vendor/c/aaaa=/xq/vendor"),
            ])
        };
        let one = norm("/home/alice/.xqua");
        assert_eq!(one, ["--remap-path-prefix", "<VENDOR>/aaaa=/xq/vendor"]);
        assert_eq!(one, norm("/ci/.xqua"));
    }

    #[test]
    fn test_pre_parts_and_diff() {
        let base = Fields::base();
        let base_parts = base.parts();
        assert!(base_parts.diff(&base_parts, 4).is_empty());
        assert_eq!(base_parts.toolchain.as_ref().map(String::len), Some(16));
        assert!(base_parts.script_digest.is_none());
        assert!(base_parts.portable_run.is_none());

        let mut changed = base.clone();
        changed.wrapper = b"clippy-v1".to_vec();
        changed.toolchain_id.push('2');
        changed.argv_norm.push("--cfg=x".into());
        changed.env_norm.insert("K".into(), "V".into());
        changed.scope = "portable/v1".into();
        changed.linker = "lld".into();
        let diff_all = changed.parts().diff(&base_parts, 16);
        assert_eq!(
            diff_all,
            ["argv", "env", "linker", "scope", "toolchain", "wrapper"]
        );
        assert_eq!(
            changed.parts().diff(&base_parts, 4),
            ["argv", "env", "linker", "scope"]
        );
        assert!(changed.parts().diff(&base_parts, 0).is_empty());

        let bs_a = BsPre {
            script_digest: "d1",
            env_norm: &BTreeMap::new(),
            scope: "checkout",
            vendor_pkg_dir: "",
            portable_run: None,
        }
        .parts();
        let bs_b = BsPre {
            script_digest: "d2",
            env_norm: &BTreeMap::new(),
            scope: "portable/v1",
            vendor_pkg_dir: "",
            portable_run: Some(("meta16", "debug")),
        }
        .parts();
        assert_eq!(
            bs_b.diff(&bs_a, 4),
            ["portable_run", "scope", "script_digest"]
        );

        let legacy: PreParts = serde_json::from_str("{}").unwrap();
        assert_eq!(legacy, PreParts::default());
    }
}
