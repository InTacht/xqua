//! The gate evidence body shape used by the slice-C runner and checked here.

use serde_json::{Value, json};
use xqua_record::{RepoSubject, Subject};

use crate::model::{EvidenceId, SessionRecord};

/// The kind-specific body of a sealed gate evidence record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateEvidenceBody {
    /// Declared gate name.
    pub gate_name: String,
    /// Declared argv digest.
    pub argv_digest: String,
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
        json!({
            "gate_name": self.gate_name,
            "argv_digest": self.argv_digest,
            "input_tree": self.input_tree,
            "commit_tree": self.commit_tree,
            "exit": self.exit,
            "action_evidence": self.action_evidence.as_str(),
        })
    }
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
