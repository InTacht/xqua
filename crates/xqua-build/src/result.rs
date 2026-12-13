//! Result records stored in a CAS pack keyed by the action key.
//!
//! An `exited` result (exit 0 or nonzero) is replayed on a repeat request. A
//! `signaled` or `cancelled` result is never replayed. Outputs are hashed into
//! a tree; no blob is ever linked into a worktree.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use xqua_cas::{Cas, canonical_json};
use xqua_os::{Error, Result};

use crate::action::{ProcessOutcome, ToolId};

/// The stored record of one finished or cancelled action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultRecord {
    /// The action key this record is stored under.
    pub key: String,
    /// Platform part of the key.
    pub platform_key: String,
    /// Task part of the key.
    pub task_key: String,
    /// The resolved tool.
    pub tool: ToolId,
    /// The full argument vector.
    pub argv: Vec<String>,
    /// Working directory relative to the action root.
    pub cwd: String,
    /// Declared environment.
    pub env: BTreeMap<String, String>,
    /// Input trees by mount.
    pub inputs: BTreeMap<String, String>,
    /// Declared output paths.
    pub outputs: Vec<String>,
    /// The tree of the declared outputs, or empty when none were declared.
    #[serde(default)]
    pub output_tree: String,
    /// How the process ended: exited, signaled, or cancelled.
    pub outcome: ProcessOutcome,
    /// Blob of the captured stdout.
    pub stdout_blob: String,
    /// Blob of the captured stderr.
    pub stderr_blob: String,
    /// True when stdout exceeded the configured ceiling and was truncated.
    #[serde(default)]
    pub stdout_truncated: bool,
    /// True when stderr exceeded the configured ceiling and was truncated.
    #[serde(default)]
    pub stderr_truncated: bool,
    /// Start time in Unix milliseconds.
    pub started_at: u64,
    /// End time in Unix milliseconds.
    pub ended_at: u64,
    /// Duration in milliseconds.
    pub duration_ms: u64,
    /// Session that requested the action.
    pub session: String,
    /// Checkout used.
    pub checkout: String,
    /// Host label.
    pub host: String,
    /// `landlock-vN`, `seatbelt-v1`, `windows-restricted-v1`, `unsupported`,
    /// `off`, or empty (`""`) for a record written before sandbox status existed.
    #[serde(default)]
    pub sandbox: String,
    /// True when the execution was allowed to bind and connect TCP.
    #[serde(default)]
    pub network: bool,
}

/// Store a result record under its action key, before the action lock is
/// released, so the next process always sees it.
pub fn store_result(cas: &Cas<'_>, record: &ResultRecord) -> Result<()> {
    let payload = canonical_json(record)?;
    cas.put_record(&record.key, &payload)
}

/// Load the result stored under `key`, if any.
pub fn load_result(cas: &Cas<'_>, key: &str) -> Result<Option<ResultRecord>> {
    match cas.get_record(key) {
        Ok(payload) => {
            let record: ResultRecord = serde_json::from_slice(&payload)
                .map_err(|e| Error::invariant("result.corrupt", e.to_string()))?;
            Ok(Some(record))
        }
        Err(error) if error.code == "cas.record_missing" => Ok(None),
        Err(error) => Err(error),
    }
}
