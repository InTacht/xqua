//! The settings of a gate that its evidence is bound to, and their digest.

use serde::Serialize;
use xqua_cas::{
    canonical_json,
    hash::{blob_key, gate_digest},
};
use xqua_os::{Error, Result};

use crate::model::{GateSpec, Workspace};

const NOT_APPLICABLE: &str = "n/a";
/// Unset in `xqua.toml`: the config of the user's own home decides.
const INHERIT: &str = "inherit";

/// Which `xqua` command a gate runs, as far as its settings depend on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateKind {
    /// `xqua test`, which also reads `[test]`.
    Test,
    /// `xqua task run`, which also reads `[[tasks]]`.
    Task,
    /// `xqua prove`, which also reads `[prove]`.
    Prove,
    /// Any other command.
    Other,
}

impl GateSpec {
    /// The kind of this gate. A path to `xqua` and `--lock-timeout` before the
    /// command make no difference.
    ///
    /// `ceiling: a script or task that calls xqua itself is not detected, revisit:
    /// nested-xqua slice`.
    pub fn kind(&self) -> GateKind {
        let mut words = self.argv.iter().map(String::as_str);
        let program = words.next().unwrap_or_default();
        if !matches!(
            program.rsplit(['/', '\\']).next(),
            Some("xqua" | "xqua.exe")
        ) {
            return GateKind::Other;
        }
        let mut verbs = [""; 2];
        let mut found = 0;
        while found < verbs.len()
            && let Some(word) = words.next()
        {
            if word == "--lock-timeout" {
                words.next();
            } else if !word.starts_with("--lock-timeout=") {
                verbs[found] = word;
                found += 1;
            }
        }
        match verbs {
            ["test", _] => GateKind::Test,
            ["task", "run"] => GateKind::Task,
            ["prove", _] => GateKind::Prove,
            _ => GateKind::Other,
        }
    }

    /// Whether `ro_paths` can reach the command of this gate and nothing else.
    /// Other `xqua` commands would hand them to build scripts and tests, or drop
    /// them, and so would an `xqua` that does not run in the process of the gate.
    pub(crate) fn can_have_path_grants(&self) -> bool {
        let program = self.argv.first().map_or("", String::as_str);
        let file = program.rsplit(['/', '\\']).next().unwrap_or_default();
        let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
        !stem.eq_ignore_ascii_case("xqua")
            || matches!(self.argv.as_slice(), [tool, verb, ..] if tool == "xqua" && verb == "exec")
    }
}

impl Workspace {
    /// The settings that evidence of gate `name` is bound to, by name, in the
    /// field order of `xqua/gate/v1`. A new, dropped, or reordered field needs a
    /// new domain version, and so does a changed serialization of a task or of
    /// `[prove]`.
    pub fn gate_settings(&self, name: &str) -> Result<Vec<(&'static str, String)>> {
        let gate = self.gate(name).ok_or_else(|| {
            Error::usage(
                "gate.undeclared",
                format!("the workspace does not declare gate {name}"),
            )
        })?;
        let kind = gate.kind();
        let test_only = |value: String| {
            if kind == GateKind::Test {
                value
            } else {
                NOT_APPLICABLE.to_string()
            }
        };
        let or_inherit = |value: Option<&str>| value.unwrap_or(INHERIT).to_string();
        let test = &self.test;
        let content = match kind {
            GateKind::Task => content_key(&self.tasks)?,
            GateKind::Prove => content_key(&self.prove)?,
            GateKind::Test | GateKind::Other => NOT_APPLICABLE.to_string(),
        };
        let mut settings = vec![
            ("argv", gate.argv_digest.clone()),
            ("sandbox", gate.sandbox.as_str().to_string()),
            ("network", gate.network.to_string()),
            (
                "read_patch",
                or_inherit(
                    gate.read_patch
                        .or(self.build.read_patch)
                        .map(|mode| mode.as_str()),
                ),
            ),
            (
                "test_cache",
                test_only(self.effective_test_cache(name).as_str().to_string()),
            ),
            (
                "allow_quarantined",
                test_only(gate.allow_quarantined.to_string()),
            ),
            (
                "test.strict_ro_workspace",
                test_only(
                    test.strict_ro_workspace
                        .map_or(INHERIT.to_string(), |value| value.to_string()),
                ),
            ),
            (
                "test.cache",
                test_only(or_inherit(test.cache.map(|mode| mode.as_str()))),
            ),
            (
                "test.confinement",
                test_only(or_inherit(test.confinement.map(|mode| mode.as_str()))),
            ),
            ("content", content),
            ("grants", gate.ro_paths.len().to_string()),
        ];
        for grant in &gate.ro_paths {
            settings.push(("grant.access", grant.access().as_str().to_string()));
            settings.push(("grant.path", grant.declared().to_string()));
        }
        if self.js != Default::default() {
            settings.push(("js", content_key(&self.js)?));
        }
        if self.python != Default::default() {
            settings.push(("python", content_key(&self.python)?));
        }
        if self.go != Default::default() {
            settings.push(("go", content_key(&self.go)?));
        }
        if self.laws != Default::default() {
            settings.push(("laws", content_key(&self.laws)?));
        }
        if self.capabilities != Default::default() {
            settings.push(("capabilities", content_key(&self.capabilities)?));
        }
        if let Some(profile) = &gate.capability_profile {
            settings.push(("capability_profile", profile.clone()));
        }
        Ok(settings)
    }

    /// The digest of [`Self::gate_settings`]. Sealing and checking both use it.
    pub fn gate_digest(&self, name: &str) -> Result<String> {
        let settings = self.gate_settings(name)?;
        let fields: Vec<&str> = settings.iter().map(|(_, value)| value.as_str()).collect();
        Ok(gate_digest(&fields))
    }

    /// The `argv_digest` in evidence of gate `name`. With path grants it is the gate
    /// digest, because 0.10 compares nothing else and must not take a pass with
    /// grants for one without. No record of 0.10 can match it either.
    pub fn gate_argv_digest(&self, name: &str) -> Result<String> {
        match self.gate(name) {
            Some(gate) if gate.ro_paths.is_empty() => Ok(gate.argv_digest.clone()),
            _ => self.gate_digest(name),
        }
    }
}

fn content_key<T: Serialize>(value: &T) -> Result<String> {
    Ok(blob_key(&canonical_json(value)?))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    const HEAD: &str = "[workspace]\nschema = 1\nname = \"w\"\nmembers = []\n";

    fn workspace(rest: &str) -> Workspace {
        crate::service::parse_workspace_bytes(format!("{HEAD}{rest}").as_bytes(), Path::new("/w"))
            .expect("workspace")
    }

    fn digest(argv: &str, gate: &str, rest: &str) -> String {
        workspace(&format!(
            "[[gates.checks]]\nname = \"g\"\nargv = {argv}\n{gate}{rest}"
        ))
        .gate_digest("g")
        .expect("digest")
    }

    const TEST: &str = "[\"xqua\", \"test\"]";
    const TASK: &str = "[\"xqua\", \"task\", \"run\", \"t\"]";
    const PROVE: &str = "[\"xqua\", \"prove\", \"sim\"]";
    const FMT: &str = "[\"xqua\", \"fmt\", \"--check\"]";
    const TASKS: &str = "[[tasks]]\nname = \"t\"\nargv = [\"true\"]\nenv = { A = \"1\" }\n\
         ro_paths = [\"/opt/data\"]\n";
    const PROVE_TABLE: &str = "[[prove.sim]]\nname = \"qa\"\nkind = \"builtin\"\nsuite = \"qa\"\n\
         [[prove.fuzz]]\nname = \"f\"\npackage = \"p\"\ntarget = \"t\"\n";

    /// Evidence of earlier versions stops counting if one of these changes: that
    /// needs `xqua/gate/v2` and an entry under Breaking Changes.
    #[test]
    fn gate_digest_golden_values() {
        assert_eq!(
            [
                digest(FMT, "", ""),
                digest(TEST, "sandbox = \"require\"\n", "[test]\ncache = \"off\"\n"),
                digest(TASK, "", TASKS),
                digest(PROVE, "", PROVE_TABLE),
            ],
            [
                "43124a1329569e928f49b9e160652419859ff77105e8f39f0c5e15da0ea7b44c",
                "e42ec1f9a8ea2bde0e6cf6acf38b7b7b09ff313e10e38027899ec6900dd3dd0a",
                "7f1d80df16c2d62096f2230cdd18d00a9b9203472137eceec6d45c9e034e6159",
                "4e1fc35d7a9f8b9136b4106752ccbbbd2fc4d312db6450dbc2a69ecc16024773"
            ]
        );
    }

    #[test]
    fn every_bound_setting_changes_the_digest() {
        for (argv, gate, rest) in [
            ("[\"xqua\", \"test\", \"--lib\"]", "", ""),
            (TEST, "sandbox = \"off\"\n", ""),
            (TEST, "network = true\n", ""),
            (TEST, "read_patch = \"require\"\n", ""),
            (TEST, "", "[build]\nread_patch = \"off\"\n"),
            (TEST, "test_cache = \"verified_only\"\n", ""),
            (TEST, "allow_quarantined = true\n", ""),
            (TEST, "", "[test]\nstrict_ro_workspace = true\n"),
            (TEST, "", "[test]\nstrict_ro_workspace = false\n"),
            (TEST, "", "[test]\ncache = \"require\"\n"),
            (TEST, "", "[test]\nconfinement = \"package\"\n"),
            (TEST, "", "[js]\ntest_runner = \"vitest\"\n"),
            (TEST, "", "[python]\ntest_runner = \"pytest\"\n"),
            (TEST, "", "[go]\ncgo = true\n"),
            (
                TEST,
                "",
                "[laws]\npaths = [\"specs/**\"]\ntaint = \"deny\"\n",
            ),
            (
                TEST,
                "",
                "[capabilities]\nenforce = \"warn\"\n[[capabilities.profiles]]\nname = \"pure\"\nallow = []\n",
            ),
            (
                TEST,
                "capability_profile = \"pure\"\n",
                "[[capabilities.profiles]]\nname = \"pure\"\nallow = []\n",
            ),
        ] {
            assert_ne!(
                digest(argv, gate, rest),
                digest(TEST, "", ""),
                "{argv} {gate} {rest}"
            );
        }
        for (argv, table, from, to) in [
            (TASK, TASKS, "[\"true\"]", "[\"false\"]"),
            (TASK, TASKS, "A = \"1\"", "A = \"2\""),
            (TASK, TASKS, "/opt/data", "/opt/other"),
            (PROVE, PROVE_TABLE, "suite = \"qa\"", "suite = \"all\""),
            (
                PROVE,
                PROVE_TABLE,
                "[[prove.fuzz]]",
                "[prove]\nfail_on_unverified = true\n[[prove.fuzz]]",
            ),
        ] {
            let edited = table.replace(from, to);
            assert_ne!(edited, table);
            assert_ne!(
                digest(argv, "", &edited),
                digest(argv, "", table),
                "{from} -> {to}"
            );
        }
        // The effective value counts, wherever it is set.
        assert_eq!(
            digest(
                TEST,
                "read_patch = \"off\"\n",
                "[build]\nread_patch = \"require\"\n"
            ),
            digest(TEST, "read_patch = \"off\"\n", "")
        );
    }

    #[test]
    fn prove_model_changes_gate_digest() {
        let base = digest(PROVE, "", PROVE_TABLE);
        let with_model = format!(
            "{PROVE_TABLE}[[prove.model]]\nname = \"m\"\nkind = \"spec\"\nspec = \"specs/m.json\"\n"
        );
        let d1 = digest(PROVE, "", &with_model);
        assert_ne!(d1, base);
        let with_bigger_bound = format!("{with_model}max_states = 20000\n");
        let d2 = digest(PROVE, "", &with_bigger_bound);
        assert_ne!(d2, d1);
    }

    #[test]
    fn path_grants_are_bound_in_order() {
        const PLAIN: &str = "[\"make\"]";
        let lists = [
            "",
            "ro_paths = [\"/a/b\"]\n",
            "ro_paths = [\"/a/c\"]\n",
            "ro_paths = [\"/a/b\", \"/a/c\"]\n",
            "ro_paths = [\"/a/c\", \"/a/b\"]\n",
        ];
        let digests: std::collections::BTreeSet<String> =
            lists.iter().map(|list| digest(PLAIN, list, "")).collect();
        assert_eq!(digests.len(), lists.len());
        assert_eq!(digest(PLAIN, "ro_paths = []\n", ""), digest(PLAIN, "", ""));
        // Like the golden values above: a change needs `xqua/gate/v2`.
        assert_eq!(
            digest(PLAIN, lists[1], ""),
            "c0df1bc951c8af48027e97fdeaa7bc619bb5b48e066ae30dc577d18d8ca8e387"
        );

        for (list, granted) in [(lists[0], false), (lists[1], true)] {
            let workspace = workspace(&format!(
                "[[gates.checks]]\nname = \"g\"\nargv = {PLAIN}\n{list}"
            ));
            let recorded = workspace.gate_argv_digest("g").expect("digest");
            let plain = &workspace.gates[0].argv_digest;
            assert_eq!(recorded != *plain, granted);
            assert_eq!(
                recorded == workspace.gate_digest("g").expect("digest"),
                granted
            );
        }
    }

    #[test]
    fn settings_a_gate_does_not_read_leave_its_digest_alone() {
        for rest in [
            "[test]\nstrict_ro_workspace = true\ncache = \"off\"\nconfinement = \"package\"\n",
            "[test]\nflake_detect = \"on\"\nflake_retries = 2\n",
            TASKS,
            PROVE_TABLE,
        ] {
            assert_eq!(digest(FMT, "", rest), digest(FMT, "", ""), "{rest}");
        }
        assert_eq!(
            digest(TEST, "", "[test]\nflake_retries = 2\n"),
            digest(TEST, "", "")
        );
        let fmt = workspace(&format!("[[gates.checks]]\nname = \"g\"\nargv = {FMT}\n"));
        assert_eq!(
            fmt.gate_settings("g").expect("settings")[0].1,
            fmt.gates[0].argv_digest
        );
        assert_eq!(fmt.gate_digest("x").unwrap_err().code, "gate.undeclared");
    }

    #[test]
    fn gate_kind_looks_past_paths_and_global_flags() {
        for (argv, kind) in [
            ("xqua test --workspace", GateKind::Test),
            ("xqua --lock-timeout 5 task run verify", GateKind::Task),
            ("xqua task --lock-timeout=5 run verify", GateKind::Task),
            ("./bin/xqua prove", GateKind::Prove),
            ("xqua task ls", GateKind::Other),
            ("xqua fmt", GateKind::Other),
            ("xqua", GateKind::Other),
            ("sh test", GateKind::Other),
        ] {
            let spec = GateSpec {
                name: "g".to_string(),
                argv: argv.split(' ').map(str::to_string).collect(),
                argv_digest: String::new(),
                network: false,
                sandbox: xqua_os::SandboxMode::Auto,
                read_patch: None,
                test_cache: None,
                allow_quarantined: false,
                capability_profile: None,
                ro_paths: Vec::new(),
            };
            assert_eq!(spec.kind(), kind, "{argv}");
        }
    }
}
