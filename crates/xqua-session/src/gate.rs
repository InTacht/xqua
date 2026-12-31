//! The gate evidence body shape used by the slice-C runner and checked here.

use serde_json::{Value, json};
use xqua_git::{Git, RepoId};
use xqua_home::TestCacheMode;
use xqua_os::{ReadPatchMode, Result};
use xqua_record::{LegacyGate, RepoSubject, Subject};
use xqua_workspace::{GateKind, GateSpec, GateTestCachePolicy, Workspace};

use crate::model::{EvidenceId, SessionRecord};

/// The kind-specific body of a sealed gate evidence record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateEvidenceBody {
    /// Declared gate name.
    pub gate_name: String,
    /// Declared argv digest.
    pub argv_digest: String,
    /// Digest of all settings the gate ran under
    /// ([`xqua_workspace::Workspace::gate_digest`]). Records of 0.10 and earlier
    /// have none.
    pub gate_digest: Option<String>,
    /// Tree the command read.
    pub input_tree: String,
    /// Tree of the committed HEAD.
    pub commit_tree: String,
    /// Command exit code, zero for a satisfied gate.
    pub exit: i32,
    /// The action result this gate is bound to.
    pub action_evidence: EvidenceId,
}

impl GateEvidenceBody {
    /// Render the `EvidenceBody.body` value.
    pub fn to_value(&self) -> Value {
        let mut body = json!({
            "gate_name": self.gate_name,
            "argv_digest": self.argv_digest,
            "input_tree": self.input_tree,
            "commit_tree": self.commit_tree,
            "exit": self.exit,
            "action_evidence": self.action_evidence.as_str(),
        });
        if let Some(digest) = &self.gate_digest {
            body["gate_digest"] = json!(digest);
        }
        body
    }
}

/// What a record without a gate digest has to prove to count for `gate` at
/// `commit`, or `None` if it cannot: for `xqua test`, no such record says how
/// the `[test]` settings were set; for `xqua task run`, none names the tasks
/// that ran; for `xqua prove`, `[prove]` is known only if the commit itself has
/// an `xqua.toml`, which then governs.
pub(crate) fn legacy_gate<'a>(
    git: &Git<'_>,
    workspace: &Workspace,
    gate: &'a GateSpec,
    repo_id: &str,
    commit: &str,
) -> Result<Option<LegacyGate<'a>>> {
    if workspace.laws != Default::default() || workspace.capabilities != Default::default() {
        return Ok(None);
    }
    let test = &workspace.test;
    let provable = match gate.kind() {
        GateKind::Test => {
            test.strict_ro_workspace != Some(true)
                && test.cache != Some(TestCacheMode::Require)
                && test.confinement.is_none()
        }
        GateKind::Task => false,
        GateKind::Prove => {
            let store = git.bare_path(&RepoId::parse(repo_id)?);
            git.tree_file(&store, commit, "xqua.toml")?.is_some()
        }
        GateKind::Other => true,
    };
    if !provable {
        return Ok(None);
    }
    let test_cache = workspace.effective_test_cache(&gate.name);
    Ok(Some(LegacyGate {
        sandbox: gate.sandbox.as_str(),
        network: gate.network,
        read_patch_required: gate.read_patch.or(workspace.build.read_patch)
            == Some(ReadPatchMode::Require)
            && !runs_without_tracing(&gate.argv),
        replays: test_cache != GateTestCachePolicy::Off,
        confined_replays: test_cache == GateTestCachePolicy::VerifiedOrConfined,
        quarantined: gate.allow_quarantined,
    }))
}

/// `--via cargo`, `xqua prove`, `xqua laws`, and `xqua capabilities` gates never applied `read_patch`.
fn runs_without_tracing(argv: &[String]) -> bool {
    let mut words = argv.iter().map(String::as_str);
    words.next() == Some("xqua")
        && (argv
            .get(1)
            .is_some_and(|verb| matches!(verb.as_str(), "prove" | "laws" | "capabilities"))
            || words
                .take_while(|word| *word != "--")
                .any(|word| word == "--via" || word.starts_with("--via=")))
}

/// The exact subject for one session repository.
pub fn repo_subject(record: &SessionRecord, repo_id: &str) -> Option<Subject> {
    record
        .repos
        .iter()
        .find(|repo| repo.repo_id == repo_id)
        .map(|repo| Subject {
            session: record.id.clone(),
            repos: vec![RepoSubject {
                repo_id: repo.repo_id.clone(),
                commit: repo.commit.clone(),
                tree: repo.tree.clone(),
            }],
        })
}
