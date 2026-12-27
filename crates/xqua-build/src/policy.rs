//! Replay and attach checks for sandbox policy.
//!
//! `sandbox` stays out of the action key so an ABI bump does not split the
//! cache. A hit is still refused when it is weaker than the request.

use xqua_os::{ReadPatchMode, SandboxMode, SandboxPolicy, SandboxStatus};

use crate::result::ResultRecord;

/// True when a stored result may satisfy `request`.
/// `None` keeps the historical behavior for callers that do not sandbox.
pub fn replay_ok(record: &ResultRecord, request: Option<&SandboxPolicy>) -> bool {
    let predicted = request.and_then(|req| xqua_os::predict_status(req).ok());
    replay_ok_for_status(record, request, predicted.as_ref())
}

pub(crate) fn replay_ok_for_status(
    record: &ResultRecord,
    request: Option<&SandboxPolicy>,
    predicted: Option<&SandboxStatus>,
) -> bool {
    request.is_none_or(|request| {
        label_ok_for_status(&record.sandbox, record.network, request, predicted)
    })
}

/// True when output made under the sandbox `label`, with or without `network`,
/// may stand in for a run under `request`. An empty label means no sandbox.
pub fn label_ok(label: &str, network: bool, request: &SandboxPolicy) -> bool {
    let predicted = xqua_os::predict_status(request).ok();
    label_ok_for_status(label, network, request, predicted.as_ref())
}

fn label_ok_for_status(
    label: &str,
    network: bool,
    request: &SandboxPolicy,
    predicted: Option<&SandboxStatus>,
) -> bool {
    if matches!(request.mode, SandboxMode::Auto | SandboxMode::Require) {
        if label.is_empty() || label == "off" {
            return false;
        }
        let enforced = xqua_os::is_enforced_sandbox_label(label);
        if request.mode == SandboxMode::Require && !enforced {
            return false;
        }
        if request.mode == SandboxMode::Auto && !enforced {
            match predicted {
                Some(SandboxStatus::Enforced { .. }) | None => return false,
                Some(SandboxStatus::Fallback { kind }) => {
                    if label != *kind {
                        return false;
                    }
                }
                Some(SandboxStatus::Unsupported | SandboxStatus::Off) => {}
            }
        }
    }
    !(!request.network && network)
}

/// True when an in-flight execution started under `running` may be attached
/// by `request`. A result produced under `running` must pass [`replay_ok`].
pub fn inflight_ok(running: Option<&SandboxPolicy>, request: Option<&SandboxPolicy>) -> bool {
    let Some(request) = request else {
        return true;
    };
    let Some(running) = running else {
        return false;
    };
    if matches!(request.mode, SandboxMode::Auto | SandboxMode::Require)
        && running.mode == SandboxMode::Off
    {
        return false;
    }
    if request.mode == SandboxMode::Require
        && running.mode == SandboxMode::Auto
        && !xqua_os::require_satisfiable(request.network)
    {
        return false;
    }
    !(running.network && !request.network)
}

/// True when an in-flight execution started under `running` may be attached
/// by a request with `request` read-patch mode.
pub fn inflight_read_patch_ok(running: ReadPatchMode, request: ReadPatchMode) -> bool {
    match request {
        ReadPatchMode::Off => true,
        ReadPatchMode::Auto => running != ReadPatchMode::Off,
        ReadPatchMode::Require => running == ReadPatchMode::Require,
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, path::PathBuf};

    use xqua_os::{SandboxBackend, WINDOWS_FALLBACK_LABEL};

    use super::*;
    use crate::action::{ProcessOutcome, ToolId};

    fn record_with(sandbox: &str, network: bool) -> ResultRecord {
        ResultRecord {
            key: "k".to_string(),
            platform_key: "p".to_string(),
            task_key: "t".to_string(),
            tool: ToolId {
                invoked: "true".to_string(),
                tool_path: PathBuf::from("/usr/bin/true"),
                file_hash: "0".repeat(64),
                version_hash: "0".repeat(64),
            },
            argv: vec!["true".to_string()],
            cwd: ".".to_string(),
            env: BTreeMap::new(),
            inputs: BTreeMap::new(),
            outputs: Vec::new(),
            output_tree: String::new(),
            outcome: ProcessOutcome::Exited { exit: 0 },
            stdout_blob: String::new(),
            stderr_blob: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            started_at: 1,
            ended_at: 1,
            duration_ms: 0,
            setup_ms: 0,
            trace_stops: 0,
            session: "s".to_string(),
            checkout: "c".to_string(),
            host: "h".to_string(),
            sandbox: sandbox.to_string(),
            network,
            read_patch_status: String::new(),
            read_patch_backend: String::new(),
            read_patch_blob: String::new(),
            read_patch_entries: 0,
            write_patch_blob: None,
            write_patch_entries: None,
        }
    }

    #[test]
    fn test_replay_ok_for_status_exhaustive_matrix() {
        let record_labels = [
            "landlock-v4",
            "seatbelt-v1",
            WINDOWS_FALLBACK_LABEL,
            "windows-restricted-v1",
            "unsupported",
            "off",
            "",
        ];
        let predicted_statuses = [
            Some(SandboxStatus::Enforced {
                backend: SandboxBackend::Landlock { abi: 4 },
                net_enforced: true,
            }),
            Some(SandboxStatus::Fallback {
                kind: WINDOWS_FALLBACK_LABEL,
            }),
            Some(SandboxStatus::Fallback {
                kind: "windows-restricted-v1",
            }),
            Some(SandboxStatus::Unsupported),
            Some(SandboxStatus::Off),
            None,
        ];
        let modes = [SandboxMode::Require, SandboxMode::Auto, SandboxMode::Off];

        for &rec_sandbox in &record_labels {
            for rec_net in [false, true] {
                let rec = record_with(rec_sandbox, rec_net);
                for predicted in &predicted_statuses {
                    assert!(
                        replay_ok_for_status(&rec, None, predicted.as_ref()),
                        "None request must always replay for {rec_sandbox:?} net={rec_net} predicted={predicted:?}"
                    );
                    for mode in modes {
                        for req_net in [false, true] {
                            let req = SandboxPolicy {
                                mode,
                                network: req_net,
                                ..SandboxPolicy::default()
                            };
                            let net_ok = !(!req_net && rec_net);
                            let is_enforced = xqua_os::is_enforced_sandbox_label(rec_sandbox);
                            let expected = net_ok
                                && match mode {
                                    SandboxMode::Off => true,
                                    SandboxMode::Require => is_enforced,
                                    SandboxMode::Auto => {
                                        if rec_sandbox.is_empty() || rec_sandbox == "off" {
                                            false
                                        } else if is_enforced {
                                            true
                                        } else {
                                            match predicted {
                                                Some(SandboxStatus::Enforced { .. }) | None => {
                                                    false
                                                }
                                                Some(SandboxStatus::Fallback { kind }) => {
                                                    rec_sandbox == *kind
                                                }
                                                Some(
                                                    SandboxStatus::Unsupported | SandboxStatus::Off,
                                                ) => true,
                                            }
                                        }
                                    }
                                };
                            assert_eq!(
                                replay_ok_for_status(&rec, Some(&req), predicted.as_ref()),
                                expected,
                                "mismatch for rec=({rec_sandbox:?}, net={rec_net}) req=({mode:?}, net={req_net}) predicted={predicted:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_replay_ok_v2_monotonic_and_fail_closed() {
        let auto = SandboxPolicy {
            mode: SandboxMode::Auto,
            network: false,
            ..SandboxPolicy::default()
        };
        let win_v2_predicted = SandboxStatus::Fallback {
            kind: WINDOWS_FALLBACK_LABEL,
        };
        assert_eq!(WINDOWS_FALLBACK_LABEL, "windows-restricted-v2");
        assert!(replay_ok_for_status(
            &record_with("landlock-v4", false),
            Some(&auto),
            Some(&win_v2_predicted)
        ));
        assert!(replay_ok_for_status(
            &record_with("seatbelt-v1", false),
            Some(&auto),
            Some(&win_v2_predicted)
        ));
        assert!(replay_ok_for_status(
            &record_with("windows-restricted-v2", false),
            Some(&auto),
            Some(&win_v2_predicted)
        ));
        assert!(!replay_ok_for_status(
            &record_with("windows-restricted-v1", false),
            Some(&auto),
            Some(&win_v2_predicted)
        ));
        assert!(!replay_ok_for_status(
            &record_with("unsupported", false),
            Some(&auto),
            Some(&win_v2_predicted)
        ));
        assert!(!replay_ok_for_status(
            &record_with("off", false),
            Some(&auto),
            Some(&win_v2_predicted)
        ));
        assert!(!replay_ok_for_status(
            &record_with("", false),
            Some(&auto),
            Some(&win_v2_predicted)
        ));

        // Ruling R7: predicted == None fails closed for unenforced records under Auto.
        assert!(!replay_ok_for_status(
            &record_with("windows-restricted-v2", false),
            Some(&auto),
            None
        ));
        assert!(!replay_ok_for_status(
            &record_with("windows-restricted-v1", false),
            Some(&auto),
            None
        ));
        assert!(!replay_ok_for_status(
            &record_with("unsupported", false),
            Some(&auto),
            None
        ));
        assert!(replay_ok_for_status(
            &record_with("landlock-v4", false),
            Some(&auto),
            None
        ));
    }

    #[test]
    fn test_inflight_read_patch_ok() {
        assert!(inflight_read_patch_ok(
            ReadPatchMode::Off,
            ReadPatchMode::Off
        ));
        assert!(inflight_read_patch_ok(
            ReadPatchMode::Auto,
            ReadPatchMode::Off
        ));
        assert!(inflight_read_patch_ok(
            ReadPatchMode::Require,
            ReadPatchMode::Off
        ));

        assert!(!inflight_read_patch_ok(
            ReadPatchMode::Off,
            ReadPatchMode::Auto
        ));
        assert!(inflight_read_patch_ok(
            ReadPatchMode::Auto,
            ReadPatchMode::Auto
        ));
        assert!(inflight_read_patch_ok(
            ReadPatchMode::Require,
            ReadPatchMode::Auto
        ));

        assert!(!inflight_read_patch_ok(
            ReadPatchMode::Off,
            ReadPatchMode::Require
        ));
        assert!(!inflight_read_patch_ok(
            ReadPatchMode::Auto,
            ReadPatchMode::Require
        ));
        assert!(inflight_read_patch_ok(
            ReadPatchMode::Require,
            ReadPatchMode::Require
        ));
    }
}
