//! Replay and attach checks for sandbox policy.
//!
//! `sandbox` stays out of the action key so an ABI bump does not split the
//! cache. A hit is still refused when it is weaker than the request.

use xqua_os::{ReadPatchMode, SandboxMode, SandboxPolicy, SandboxStatus};

use crate::result::ResultRecord;

/// True when a stored result may satisfy `request`.
/// `None` keeps the historical behavior for callers that do not sandbox.
pub fn replay_ok(record: &ResultRecord, request: Option<&SandboxPolicy>) -> bool {
    let predicted = request.and_then(|req| {
        // Only for such a record does it matter, and the answer can take a probe.
        let own_loopback = req.own_loopback && failed_without_loopback(record);
        let ask = SandboxPolicy {
            mode: req.mode,
            network: req.network,
            own_loopback,
            ..SandboxPolicy::default()
        };
        xqua_os::predict_status(&ask).ok()
    });
    replay_ok_for_status(record, request, predicted.as_ref())
}

pub(crate) fn replay_ok_for_status(
    record: &ResultRecord,
    request: Option<&SandboxPolicy>,
    predicted: Option<&SandboxStatus>,
) -> bool {
    request.is_none_or(|request| {
        // The run may have failed only because its own TCP was refused.
        if predicted.is_some_and(SandboxStatus::own_loopback) && failed_without_loopback(record) {
            return false;
        }
        label_ok_for_status(&record.sandbox, record.network, request, predicted)
    })
}

/// True for a failure with the network off and without an own loopback. Versions up
/// to 0.11.2 stored every such failure without the field.
fn failed_without_loopback(record: &ResultRecord) -> bool {
    record.outcome.exit_code() != 0 && !record.network && !record.own_loopback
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
    if request.wants_own_loopback() && !running.wants_own_loopback() {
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

    use xqua_os::{ClosedNet, NetState, SandboxBackend, WINDOWS_FALLBACK_LABEL};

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
            own_loopback: false,
            read_patch_status: String::new(),
            read_patch_backend: String::new(),
            read_patch_blob: String::new(),
            read_patch_entries: 0,
            write_patch_blob: None,
            write_patch_entries: None,
        }
    }

    fn own_loopback() -> SandboxStatus {
        SandboxStatus::Enforced {
            backend: SandboxBackend::Landlock { abi: 4 },
            net: NetState::Closed(ClosedNet::OwnLoopback),
        }
    }

    #[test]
    fn inflight_ok_needs_the_same_loopback() {
        let policy = |own_loopback, network| SandboxPolicy {
            own_loopback,
            network,
            ..SandboxPolicy::default()
        };
        let (plain, own) = (policy(false, false), policy(true, false));
        assert!(inflight_ok(Some(&own), Some(&own)));
        assert!(!inflight_ok(Some(&plain), Some(&own)));
        assert!(inflight_ok(Some(&own), Some(&plain)));
        // With an open network the wish means nothing.
        let open = policy(true, true);
        assert!(inflight_ok(Some(&policy(false, true)), Some(&open)));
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
                net: NetState::without_loopback(true),
            }),
            Some(own_loopback()),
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

        // Exit code, and whether the run had its own loopback.
        let ends = [(0, false), (0, true), (1, false), (1, true)];
        for (&rec_sandbox, (exit, own)) in record_labels
            .iter()
            .flat_map(|label| ends.map(|end| (label, end)))
        {
            for rec_net in [false, true] {
                let mut rec = record_with(rec_sandbox, rec_net);
                rec.outcome = ProcessOutcome::Exited { exit };
                rec.own_loopback = own;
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
                            // Loopback may have been what failed, and now there is one.
                            let loopback_ok =
                                *predicted != Some(own_loopback()) || exit == 0 || own || rec_net;
                            let expected = net_ok
                                && loopback_ok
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
                                "mismatch for rec=({rec_sandbox:?}, net={rec_net}) exit={exit} own={own} req=({mode:?}, net={req_net}) predicted={predicted:?}"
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
