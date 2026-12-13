//! Replay and attach checks for sandbox policy.
//!
//! `sandbox` stays out of the action key so an ABI bump does not split the
//! cache. A hit is still refused when it is weaker than the request.

use xqua_os::{SandboxMode, SandboxPolicy};

use crate::result::ResultRecord;

/// True when a stored result may satisfy `request`.
/// `None` keeps the historical behavior for callers that do not sandbox.
pub fn replay_ok(record: &ResultRecord, request: Option<&SandboxPolicy>) -> bool {
    let Some(request) = request else {
        return true;
    };
    if matches!(request.mode, SandboxMode::Auto | SandboxMode::Require) {
        let off = record.sandbox.is_empty() || record.sandbox == "off";
        if off {
            return false;
        }
        let enforced = xqua_os::is_enforced_sandbox_label(&record.sandbox);
        if request.mode == SandboxMode::Require && !enforced {
            return false;
        }
        if request.mode == SandboxMode::Auto
            && !enforced
            && xqua_os::predict_status(request).is_ok_and(|status| status.is_enforced())
        {
            return false;
        }
    }
    !(!request.network && record.network)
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
