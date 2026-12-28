//! Result records stored in a CAS pack keyed by the action key.
//!
//! An `exited` result (exit 0 or nonzero) is replayed on a repeat request. A
//! `signaled` or `cancelled` result is never replayed. Outputs are hashed into
//! a tree; blobs are copied or reflinked by default and hardlinked into a
//! worktree only when opt-in read-only hardlinking is enabled (`0o444` on Unix).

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
    /// Milliseconds from the request until the process was started, without the
    /// wait for a job slot. Part of no stored record: 0 for one that is loaded.
    #[serde(skip)]
    pub setup_ms: u64,
    /// How often a trace stopped the process. Part of no stored record.
    #[serde(skip)]
    pub trace_stops: u64,
    /// Session that requested the action.
    pub session: String,
    /// Checkout used.
    pub checkout: String,
    /// Host label.
    pub host: String,
    /// `landlock-vN`, `seatbelt-v1`, `windows-restricted-v2` (or legacy
    /// `windows-restricted-v1`), `unsupported`, `off`, or empty (`""`) for a
    /// record written before sandbox status existed.
    #[serde(default)]
    pub sandbox: String,
    /// True when the execution was allowed to bind and connect TCP.
    #[serde(default)]
    pub network: bool,
    /// True when the execution had its own loopback while `network` was off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_loopback: bool,
    /// Read-patch verification status: `"verified"`, `"untraced"`, `"truncated"`,
    /// `"off"`, or `""` for records written before input tracing existed.
    #[serde(default)]
    pub read_patch_status: String,
    /// Read-patch backend label: `"seccomp-trace-v1"`, `"unsupported"`, `"off"`,
    /// or `""` for records written before input tracing existed.
    #[serde(default)]
    pub read_patch_backend: String,
    /// 64-hex CAS blob hash of the canonical `ReadPatch`, or `""` when none.
    #[serde(default)]
    pub read_patch_blob: String,
    /// Number of entries in the `ReadPatch` when `verified`, else `0`.
    #[serde(default)]
    pub read_patch_entries: u32,
    /// Optional 64-hex CAS blob hash of the canonical `WritePatch` manifest
    /// stored in `cas/blobs` under `DOMAIN_BLOB`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_patch_blob: Option<String>,
    /// Number of entries in the `WritePatch` manifest when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_patch_entries: Option<u32>,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_legacy_result_record_deserializes_with_defaults() {
        let json = serde_json::json!({
            "key": "k",
            "platform_key": "p",
            "task_key": "t",
            "tool": {
                "invoked": "true",
                "tool_path": "/usr/bin/true",
                "file_hash": "0",
                "version_hash": "0"
            },
            "argv": ["true"],
            "cwd": ".",
            "env": {},
            "inputs": {},
            "outputs": [],
            "outcome": {"state": "exited", "exit": 0},
            "stdout_blob": "",
            "stderr_blob": "",
            "started_at": 1,
            "ended_at": 2,
            "duration_ms": 1,
            "session": "s",
            "checkout": "c",
            "host": "h"
        });
        let record: ResultRecord = serde_json::from_value(json).expect("deserialize legacy");
        assert_eq!(record.read_patch_status, "");
        assert_eq!(record.read_patch_backend, "");
        assert_eq!(record.read_patch_blob, "");
        assert_eq!(record.read_patch_entries, 0);
        assert_eq!(record.write_patch_blob, None);
        assert_eq!(record.write_patch_entries, None);
    }
}
