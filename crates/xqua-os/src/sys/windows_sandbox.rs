//! Honest Windows Job Object restriction fallback (`windows-restricted-v1`).
//!
//! Windows has no filesystem path default-deny or TCP isolation without
//! AppContainer / restricted tokens (`ceiling:`), so `SandboxMode::Require`
//! fails closed with `sandbox.unsupported`, while `SandboxMode::Auto` applies
//! Job Object UI restrictions (`JOB_OBJECT_UILIMIT_ALL`) and
//! `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION` and reports
//! `SandboxStatus::Fallback { kind: "windows-restricted-v1" }`.

#![allow(unsafe_code)]

use std::io;

use windows_sys::Win32::{
    Foundation::HANDLE,
    System::JobObjects::{
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
        JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_UI_RESTRICTIONS,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    },
};

use super::landlock::{PreparedSandbox, unsupported};
use crate::sandbox::{SandboxMode, SandboxPolicy, SandboxStatus};

/// Fallback status label reported on Windows under `SandboxMode::Auto`.
pub const WINDOWS_FALLBACK_LABEL: &str = "windows-restricted-v1";

pub(crate) fn predict_status(policy: &SandboxPolicy) -> io::Result<SandboxStatus> {
    match policy.mode {
        SandboxMode::Off => Ok(SandboxStatus::Off),
        SandboxMode::Auto => Ok(SandboxStatus::Fallback {
            kind: WINDOWS_FALLBACK_LABEL,
        }),
        SandboxMode::Require => Err(unsupported()),
    }
}

pub(crate) fn prepare_sandbox(policy: &SandboxPolicy) -> io::Result<PreparedSandbox> {
    let status = predict_status(policy)?;
    let restrict_job = matches!(status, SandboxStatus::Fallback { .. });
    Ok(PreparedSandbox::with_windows(status, restrict_job))
}

pub(crate) fn apply_job_restrictions(job: HANDLE, restrict_job: bool) -> io::Result<()> {
    let wrap = |err: io::Error| -> io::Error {
        if restrict_job {
            io::Error::new(err.kind(), format!("sandbox.setup_failed: {err}"))
        } else {
            err
        }
    };

    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | if restrict_job {
            JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        } else {
            0
        };
    let size = std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;
    let ok = unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size,
        )
    };
    if ok == 0 {
        return Err(wrap(io::Error::last_os_error()));
    }

    if restrict_job {
        const UILIMIT_ALL: u32 = JOB_OBJECT_UILIMIT_HANDLES
            | JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_DESKTOP
            | JOB_OBJECT_UILIMIT_EXITWINDOWS;
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: UILIMIT_ALL,
        };
        let ui_size = std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32;
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JobObjectBasicUIRestrictions,
                (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
                ui_size,
            )
        };
        if ok == 0 {
            return Err(wrap(io::Error::last_os_error()));
        }
    }

    Ok(())
}
