//! Replay and attach checks for sandbox policy.
//!
//! `sandbox` stays out of the action key so an ABI bump does not split the
//! cache. A hit is still refused when it is weaker than the request.

use xqua_os::{ReadPatchMode, SandboxMode, SandboxPolicy};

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
    use super::*;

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
