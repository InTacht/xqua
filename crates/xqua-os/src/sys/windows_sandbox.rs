//! Hardened Windows restricted-token, mitigation, batch-escaping, and Job Object
//! fallback (`windows-restricted-v2`).
//!
//! Windows has no filesystem path default-deny or TCP isolation without
//! AppContainer / NTFS ACL mutations (`ceiling:`), so `SandboxMode::Require`
//! fails closed with `sandbox.unsupported`, while `SandboxMode::Auto` applies
//! a restricted primary token (`DISABLE_MAX_PRIVILEGE`, `LUA_TOKEN` when
//! elevated or admin, `<= Medium` integrity, normalized `TokenOwner` and
//! `TokenDefaultDacl`), suspended Job Object assignment (`KILL_ON_JOB_CLOSE`,
//! `DIE_ON_UNHANDLED_EXCEPTION`, `UILIMIT_ALL`, no breakaway), explicit
//! `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, and safe process mitigations, reporting
//! `SandboxStatus::Fallback { kind: "windows-restricted-v2" }`.

#![allow(unsafe_code)]
#![cfg_attr(not(windows), allow(dead_code))]

use std::{io, path::Path};

/// Fallback status label reported on Windows under `SandboxMode::Auto`.
pub const WINDOWS_FALLBACK_LABEL: &str = "windows-restricted-v2";

/// Terminate process on heap corruption (`WinBase.h`).
pub const PROCESS_CREATION_MITIGATION_POLICY_HEAP_TERMINATE_ALWAYS_ON: u64 = 1u64 << 12;
/// Enable bottom-up randomization (`WinBase.h`).
pub const PROCESS_CREATION_MITIGATION_POLICY_BOTTOM_UP_ASLR_ALWAYS_ON: u64 = 1u64 << 16;
/// Enable high-entropy 64-bit ASLR (`WinBase.h`).
pub const PROCESS_CREATION_MITIGATION_POLICY_HIGH_ENTROPY_ASLR_ALWAYS_ON: u64 = 1u64 << 20;
/// Disable legacy extension points such as AppInit DLLs (`WinBase.h`).
pub const PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON: u64 = 1u64 << 32;

/// Combined safe process creation mitigation bitmask (fits in a single 64-bit word).
///
/// Omitted policies (documented intentionally):
/// - `STRICT_HANDLE_CHECKS_ALWAYS_ON`: MSVC linkers, MSYS2/Cygwin runtimes, and
///   build scripts occasionally double-close handles and would crash with
///   `STATUS_INVALID_HANDLE`.
/// - `PROHIBIT_DYNAMIC_CODE_ALWAYS_ON` (ACG): breaks JIT runtimes (Node.js,
///   Python ctypes/cffi, Java, PowerShell/.NET, proc-macro/wasm JITs).
/// - `IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON`: breaks loading DLLs downloaded or
///   extracted into user workspaces with low mandatory labels.
/// - `BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON`: breaks `rustc.exe`, `cargo.exe`,
///   `lld`, proc-macro DLLs, and user test binaries.
pub const WINDOWS_MITIGATION_POLICY: u64 =
    PROCESS_CREATION_MITIGATION_POLICY_HEAP_TERMINATE_ALWAYS_ON
        | PROCESS_CREATION_MITIGATION_POLICY_BOTTOM_UP_ASLR_ALWAYS_ON
        | PROCESS_CREATION_MITIGATION_POLICY_HIGH_ENTROPY_ASLR_ALWAYS_ON
        | PROCESS_CREATION_MITIGATION_POLICY_EXTENSION_POINT_DISABLE_ALWAYS_ON;

/// Medium integrity level RID (`SECURITY_MANDATORY_MEDIUM_RID`, `S-1-16-8192`).
pub const MEDIUM_INTEGRITY_RID: u32 = 0x2000;

/// Pure helper: true only when `current_rid` exceeds Medium (`0x2000`).
/// Never raises Low or Untrusted integrity tokens.
pub(crate) fn should_clamp_integrity_rid(current_rid: u32) -> bool {
    current_rid > MEDIUM_INTEGRITY_RID
}

/// Pure helper: true when `path` resolves to a `.bat` or `.cmd` batch script
/// (ASCII case-insensitive, trimming trailing `.` and ` ` characters per Win32
/// path normalization).
pub(crate) fn is_batch_script(path: &Path) -> bool {
    let text = path.as_os_str().to_string_lossy();
    let file_name = text.rsplit(['/', '\\']).next().unwrap_or("");
    let trimmed = file_name.trim_end_matches(['.', ' ']);
    if let Some((_, ext)) = trimmed.rsplit_once('.') {
        ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd")
    } else {
        false
    }
}

fn push_bat_escaped_unit(cmd: &mut Vec<u16>, u: u16, in_quotes: bool) {
    if u == b'%' as u16 {
        // Post-CVE-2024-24576 Rust std escape: cmd.exe /e:ON /c emits the
        // first `%` literally (empty var lookup fails) and expands `%cd:~,%`
        // to an empty string, preventing env-var expansion even inside quotes.
        cmd.extend_from_slice(&[
            b'%' as u16,
            b'%' as u16,
            b'c' as u16,
            b'd' as u16,
            b':' as u16,
            b'~' as u16,
            b',' as u16,
            b'%' as u16,
        ]);
        return;
    }
    if !in_quotes
        && u <= 0x7f
        && matches!(
            u as u8,
            b'(' | b')' | b'!' | b'^' | b'&' | b'|' | b'<' | b'>'
        )
    {
        cmd.push(b'^' as u16);
    }
    cmd.push(u);
}

fn append_bat_arg(cmd: &mut Vec<u16>, arg: &[u16]) -> io::Result<()> {
    if arg
        .iter()
        .any(|&u| u == 0 || u == b'\r' as u16 || u == b'\n' as u16)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid control or nul character in Windows batch argument",
        ));
    }
    let quote = arg.is_empty()
        || arg.last() == Some(&(b'\\' as u16))
        || arg.iter().any(|&u| {
            u <= 0x7f
                && matches!(
                    u as u8,
                    b' ' | b'\t'
                        | b'"'
                        | b'('
                        | b')'
                        | b'!'
                        | b'^'
                        | b'&'
                        | b'|'
                        | b'<'
                        | b'>'
                        | b','
                        | b';'
                        | b'='
                )
        });
    if !quote {
        for &u in arg {
            push_bat_escaped_unit(cmd, u, false);
        }
        return Ok(());
    }

    cmd.push(b'"' as u16);
    let mut backslashes = 0usize;
    for &u in arg {
        if u == b'\\' as u16 {
            backslashes += 1;
            cmd.push(u);
        } else if u == b'"' as u16 {
            // Emit 2n preceding backslashes and double `""` so cmd.exe keeps
            // the inner characters quoted and CommandLineToArgvW decodes `"`.
            for _ in 0..backslashes {
                cmd.push(b'\\' as u16);
            }
            backslashes = 0;
            cmd.push(b'"' as u16);
            cmd.push(b'"' as u16);
        } else {
            backslashes = 0;
            push_bat_escaped_unit(cmd, u, true);
        }
    }
    for _ in 0..backslashes {
        cmd.push(b'\\' as u16);
    }
    cmd.push(b'"' as u16);
    Ok(())
}

/// Build a hardened `cmd.exe /e:ON /v:OFF /d /c "..."` command line for a
/// `.bat`/`.cmd` script (post-CVE-2024-24576 quoting and escaping).
pub(crate) fn make_bat_command_line(script: &[u16], args: &[Vec<u16>]) -> io::Result<Vec<u16>> {
    if script.is_empty()
        || script
            .iter()
            .any(|&u| u == 0 || u == b'\r' as u16 || u == b'\n' as u16 || u == b'"' as u16)
        || script.last() == Some(&(b'\\' as u16))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Windows batch script path",
        ));
    }

    let mut cmd: Vec<u16> = r#"cmd.exe /e:ON /v:OFF /d /c ""#.encode_utf16().collect();
    cmd.push(b'"' as u16);
    for &u in script {
        push_bat_escaped_unit(&mut cmd, u, true);
    }
    cmd.push(b'"' as u16);
    for arg in args {
        cmd.push(b' ' as u16);
        append_bat_arg(&mut cmd, arg)?;
    }
    cmd.push(b'"' as u16);
    cmd.push(0);
    Ok(cmd)
}

#[cfg(windows)]
mod win {
    use std::{io, path::PathBuf};

    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_ACCESS_DENIED, ERROR_BAD_LENGTH, ERROR_INSUFFICIENT_BUFFER,
            ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, GENERIC_ALL, HANDLE,
            INVALID_HANDLE_VALUE,
        },
        Security::{
            ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, CheckTokenMembership,
            CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE, EqualSid,
            GetLengthSid, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation,
            InitializeAcl, IsValidSid, LUA_TOKEN, PSID, SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES,
            SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL,
            TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL,
            TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, TokenDefaultDacl, TokenElevation,
            TokenIntegrityLevel, TokenOwner, TokenUser, WinBuiltinAdministratorsSid,
            WinLocalSystemSid, WinMediumLabelSid,
        },
        System::{
            JobObjects::{
                JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
                JOB_OBJECT_UILIMIT_DESKTOP, JOB_OBJECT_UILIMIT_DISPLAYSETTINGS,
                JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS,
                JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
                JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
                JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
                JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation,
                QueryInformationJobObject, SetInformationJobObject,
            },
            SystemInformation::GetSystemDirectoryW,
            SystemServices::SE_GROUP_INTEGRITY,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    };

    use super::{WINDOWS_FALLBACK_LABEL, should_clamp_integrity_rid};
    use crate::{
        sandbox::{SandboxMode, SandboxPolicy, SandboxStatus},
        sys::landlock::{PreparedSandbox, unsupported},
    };

    const MAX_TOKEN_INFO_BYTES: usize = 65_536;
    const MAX_SID_WORDS: usize =
        (SECURITY_MAX_SID_SIZE as usize).div_ceil(std::mem::size_of::<u32>());

    pub(crate) struct HandleGuard(pub(crate) HANDLE);

    impl HandleGuard {
        pub(crate) fn into_raw(self) -> HANDLE {
            let raw = self.0;
            std::mem::forget(self);
            raw
        }
    }

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub(crate) fn setup_failed(stage: &str, err: io::Error) -> io::Error {
        // Avoid ErrorKind::Unsupported so scheduler::map_spawn never misclassifies
        // a restricted-token or job setup error as `sandbox.unsupported`.
        let kind = match err.kind() {
            io::ErrorKind::Unsupported => io::ErrorKind::Other,
            other => other,
        };
        io::Error::new(kind, format!("sandbox.setup_failed: {stage}: {err}"))
    }

    pub(crate) fn predict_status(policy: &SandboxPolicy) -> io::Result<SandboxStatus> {
        match policy.mode {
            SandboxMode::Off => Ok(SandboxStatus::Off),
            SandboxMode::Auto => Ok(SandboxStatus::Fallback {
                kind: WINDOWS_FALLBACK_LABEL,
            }),
            SandboxMode::Require => Err(unsupported()),
        }
    }

    pub(crate) fn prepare_sandbox(
        policy: &SandboxPolicy,
        grants: Option<&crate::PathGrants>,
    ) -> io::Result<PreparedSandbox> {
        grants.map_or(Ok(()), crate::PathGrants::recheck)?;
        let status = predict_status(policy)?;
        let restrict_job = matches!(status, SandboxStatus::Fallback { .. });
        Ok(PreparedSandbox::with_windows(status, restrict_job))
    }

    pub(crate) fn apply_job_extended_limits(job: HANDLE, restrict_job: bool) -> io::Result<()> {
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
            let err = io::Error::last_os_error();
            return Err(if restrict_job {
                setup_failed("job_limits", err)
            } else {
                err
            });
        }
        Ok(())
    }

    pub(crate) fn apply_job_ui_restrictions(job: HANDLE) -> io::Result<()> {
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
        if ok != 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if matches!(
            err.raw_os_error().map(|c| c as u32),
            Some(ERROR_NOT_SUPPORTED | ERROR_ACCESS_DENIED)
        ) {
            let mut ambient = JOBOBJECT_BASIC_UI_RESTRICTIONS {
                UIRestrictionsClass: 0,
            };
            let q_ok = unsafe {
                QueryInformationJobObject(
                    std::ptr::null_mut(),
                    JobObjectBasicUIRestrictions,
                    (&mut ambient as *mut JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
                    ui_size,
                    std::ptr::null_mut(),
                )
            };
            if q_ok != 0 && (ambient.UIRestrictionsClass & UILIMIT_ALL) == UILIMIT_ALL {
                return Ok(());
            }
        }
        Err(setup_failed("job_ui_limits", err))
    }

    pub(crate) fn resolve_cmd_exe() -> io::Result<PathBuf> {
        use std::os::windows::ffi::OsStringExt;

        let mut buf = vec![0u16; 260];
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        let len = len as usize;
        if len >= buf.len() {
            buf.resize(len, 0);
            let len2 = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
            if len2 == 0 || (len2 as usize) >= buf.len() {
                return Err(io::Error::last_os_error());
            }
            buf.truncate(len2 as usize);
        } else {
            buf.truncate(len);
        }
        let sys_dir = PathBuf::from(std::ffi::OsString::from_wide(&buf));
        Ok(sys_dir.join("cmd.exe"))
    }

    pub(crate) fn query_token_info(
        token: HANDLE,
        class: TOKEN_INFORMATION_CLASS,
        stage: &str,
    ) -> io::Result<(Vec<usize>, usize)> {
        let mut needed: u32 = 0;
        let ok = unsafe { GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut needed) };
        if ok != 0 {
            return Err(setup_failed(
                stage,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "GetTokenInformation unexpectedly succeeded with zero buffer",
                ),
            ));
        }
        let err = io::Error::last_os_error();
        let code = err.raw_os_error();
        if code != Some(ERROR_INSUFFICIENT_BUFFER as i32)
            && !(code == Some(ERROR_BAD_LENGTH as i32) && needed > 0)
        {
            return Err(setup_failed(stage, err));
        }
        let byte_len = usize::try_from(needed).map_err(|_| {
            setup_failed(
                "token_info_cap",
                io::Error::new(io::ErrorKind::InvalidData, "token info size overflow"),
            )
        })?;
        if byte_len == 0 || byte_len > MAX_TOKEN_INFO_BYTES {
            return Err(setup_failed(
                "token_info_cap",
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("token info size {byte_len} outside 1..={MAX_TOKEN_INFO_BYTES}"),
                ),
            ));
        }
        let word_len = byte_len.div_ceil(std::mem::size_of::<usize>()).max(1);
        let mut buf = vec![0usize; word_len];
        let buf_bytes = (word_len * std::mem::size_of::<usize>()) as u32;
        let mut returned: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token,
                class,
                buf.as_mut_ptr().cast(),
                buf_bytes,
                &mut returned,
            )
        };
        if ok == 0 {
            return Err(setup_failed(stage, io::Error::last_os_error()));
        }
        let returned_len = returned as usize;
        if returned_len > buf.len() * std::mem::size_of::<usize>() {
            return Err(setup_failed(
                stage,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "token info length exceeded buffer",
                ),
            ));
        }
        Ok((buf, returned_len))
    }

    pub(crate) fn query_token_elevation(token: HANDLE, stage: &str) -> io::Result<TOKEN_ELEVATION> {
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned: u32 = 0;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elev as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )
        };
        if ok == 0 {
            return Err(setup_failed(stage, io::Error::last_os_error()));
        }
        if (returned as usize) < std::mem::size_of::<TOKEN_ELEVATION>() {
            return Err(setup_failed(
                stage,
                io::Error::new(io::ErrorKind::InvalidData, "short TokenElevation response"),
            ));
        }
        Ok(elev)
    }

    fn read_token_struct<T: Copy>(buf: &[usize], returned: usize, stage: &str) -> io::Result<T> {
        let size = std::mem::size_of::<T>();
        if returned < size || std::mem::size_of_val(buf) < size {
            return Err(setup_failed(
                stage,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short GetTokenInformation buffer",
                ),
            ));
        }
        Ok(unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<T>()) })
    }

    fn validate_sid(sid: PSID, stage: &str) -> io::Result<PSID> {
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return Err(setup_failed(
                stage,
                io::Error::new(io::ErrorKind::InvalidData, "invalid SID in token info"),
            ));
        }
        Ok(sid)
    }

    pub(crate) fn create_restricted_primary_token() -> io::Result<HandleGuard> {
        let mut base_token: HANDLE = std::ptr::null_mut();
        if unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
                &mut base_token,
            )
        } == 0
        {
            return Err(setup_failed(
                "open_process_token",
                io::Error::last_os_error(),
            ));
        }
        let base_guard = HandleGuard(base_token);

        let elev = query_token_elevation(base_guard.0, "token_elevation")?;
        let is_elevated = elev.TokenIsElevated != 0;

        let mut admin_sid = [0u32; MAX_SID_WORDS];
        let mut admin_sid_len = (admin_sid.len() * std::mem::size_of::<u32>()) as u32;
        if unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                std::ptr::null_mut(),
                admin_sid.as_mut_ptr().cast(),
                &mut admin_sid_len,
            )
        } == 0
        {
            return Err(setup_failed("admin_sid", io::Error::last_os_error()));
        }
        let mut is_admin: i32 = 0;
        if unsafe {
            CheckTokenMembership(
                std::ptr::null_mut(),
                admin_sid.as_mut_ptr().cast(),
                &mut is_admin,
            )
        } == 0
        {
            return Err(setup_failed(
                "check_admin_membership",
                io::Error::last_os_error(),
            ));
        }
        let caller_is_admin = is_admin != 0;
        let needs_lua = is_elevated || caller_is_admin;

        let mut restricted_token: HANDLE = std::ptr::null_mut();
        // Always try DISABLE_MAX_PRIVILEGE | LUA_TOKEN first; when `!needs_lua`
        // (non-elevated, non-admin nested child) and Windows returns
        // ERROR_INVALID_PARAMETER, retry below with DISABLE_MAX_PRIVILEGE only.
        let initial_flags = DISABLE_MAX_PRIVILEGE | LUA_TOKEN;
        let mut ok = unsafe {
            CreateRestrictedToken(
                base_guard.0,
                initial_flags,
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                &mut restricted_token,
            )
        };
        if ok == 0 {
            let err = io::Error::last_os_error();
            if !needs_lua && err.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
                restricted_token = std::ptr::null_mut();
                ok = unsafe {
                    CreateRestrictedToken(
                        base_guard.0,
                        DISABLE_MAX_PRIVILEGE,
                        0,
                        std::ptr::null(),
                        0,
                        std::ptr::null(),
                        0,
                        std::ptr::null(),
                        &mut restricted_token,
                    )
                };
                if ok == 0 {
                    return Err(setup_failed(
                        "create_restricted_token",
                        io::Error::last_os_error(),
                    ));
                }
            } else {
                return Err(setup_failed("create_restricted_token", err));
            }
        }
        let restricted_guard = HandleGuard(restricted_token);

        let (il_buf, il_len) = query_token_info(
            restricted_guard.0,
            TokenIntegrityLevel,
            "token_integrity_level",
        )?;
        let label: TOKEN_MANDATORY_LABEL =
            read_token_struct(&il_buf, il_len, "token_integrity_level")?;
        let il_sid = validate_sid(label.Label.Sid, "integrity_sid_invalid")?;
        let sub_count_ptr = unsafe { GetSidSubAuthorityCount(il_sid) };
        if sub_count_ptr.is_null() {
            return Err(setup_failed(
                "integrity_sid_count",
                io::Error::new(io::ErrorKind::InvalidData, "null SID sub-authority count"),
            ));
        }
        let sub_count = unsafe { *sub_count_ptr };
        if sub_count < 1 {
            return Err(setup_failed(
                "integrity_sid_count",
                io::Error::new(io::ErrorKind::InvalidData, "empty integrity SID"),
            ));
        }
        let rid_ptr = unsafe { GetSidSubAuthority(il_sid, u32::from(sub_count - 1)) };
        if rid_ptr.is_null() {
            return Err(setup_failed(
                "integrity_sid_rid",
                io::Error::new(io::ErrorKind::InvalidData, "null integrity RID pointer"),
            ));
        }
        let rid = unsafe { *rid_ptr };
        if should_clamp_integrity_rid(rid) {
            #[repr(C)]
            struct MandatoryLabelBuf {
                label: TOKEN_MANDATORY_LABEL,
                sid: [u32; MAX_SID_WORDS],
            }
            let mut ml = MandatoryLabelBuf {
                label: TOKEN_MANDATORY_LABEL {
                    Label: SID_AND_ATTRIBUTES::default(),
                },
                sid: [0u32; MAX_SID_WORDS],
            };
            let mut sid_len = (ml.sid.len() * std::mem::size_of::<u32>()) as u32;
            if unsafe {
                CreateWellKnownSid(
                    WinMediumLabelSid,
                    std::ptr::null_mut(),
                    ml.sid.as_mut_ptr().cast(),
                    &mut sid_len,
                )
            } == 0
            {
                return Err(setup_failed("medium_label_sid", io::Error::last_os_error()));
            }
            ml.label.Label.Sid = ml.sid.as_mut_ptr().cast();
            ml.label.Label.Attributes = SE_GROUP_INTEGRITY as u32;
            let info_len = (std::mem::size_of::<TOKEN_MANDATORY_LABEL>() + sid_len as usize) as u32;
            if unsafe {
                SetTokenInformation(
                    restricted_guard.0,
                    TokenIntegrityLevel,
                    (&ml as *const MandatoryLabelBuf).cast(),
                    info_len,
                )
            } == 0
            {
                return Err(setup_failed(
                    "clamp_integrity_level",
                    io::Error::last_os_error(),
                ));
            }
        }

        let (user_buf, user_len) = query_token_info(restricted_guard.0, TokenUser, "token_user")?;
        let token_user: TOKEN_USER = read_token_struct(&user_buf, user_len, "token_user")?;
        let user_sid = validate_sid(token_user.User.Sid, "token_user_sid")?;

        let (owner_buf, owner_len) =
            query_token_info(restricted_guard.0, TokenOwner, "token_owner")?;
        let token_owner: TOKEN_OWNER = read_token_struct(&owner_buf, owner_len, "token_owner")?;
        let owner_sid = validate_sid(token_owner.Owner, "token_owner_sid")?;

        if unsafe { EqualSid(owner_sid, user_sid) } == 0 {
            let owner = TOKEN_OWNER { Owner: user_sid };
            if unsafe {
                SetTokenInformation(
                    restricted_guard.0,
                    TokenOwner,
                    (&owner as *const TOKEN_OWNER).cast(),
                    std::mem::size_of::<TOKEN_OWNER>() as u32,
                )
            } == 0
            {
                return Err(setup_failed("set_token_owner", io::Error::last_os_error()));
            }
        }

        let mut system_sid = [0u32; MAX_SID_WORDS];
        let mut system_sid_len = (system_sid.len() * std::mem::size_of::<u32>()) as u32;
        if unsafe {
            CreateWellKnownSid(
                WinLocalSystemSid,
                std::ptr::null_mut(),
                system_sid.as_mut_ptr().cast(),
                &mut system_sid_len,
            )
        } == 0
        {
            return Err(setup_failed("local_system_sid", io::Error::last_os_error()));
        }

        let user_sid_len = unsafe { GetLengthSid(user_sid) } as usize;
        let acl_bytes = std::mem::size_of::<ACL>()
            + 2 * (std::mem::size_of::<ACCESS_ALLOWED_ACE>() - std::mem::size_of::<u32>())
            + user_sid_len
            + system_sid_len as usize;
        let word_count = acl_bytes.div_ceil(std::mem::size_of::<u32>());
        let mut acl_buf = vec![0u32; word_count];
        let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();
        let acl_size = (word_count * std::mem::size_of::<u32>()) as u32;
        if unsafe { InitializeAcl(acl_ptr, acl_size, ACL_REVISION) } == 0 {
            return Err(setup_failed(
                "init_default_dacl",
                io::Error::last_os_error(),
            ));
        }
        if unsafe { AddAccessAllowedAce(acl_ptr, ACL_REVISION, GENERIC_ALL, user_sid) } == 0 {
            return Err(setup_failed("add_user_ace", io::Error::last_os_error()));
        }
        if unsafe {
            AddAccessAllowedAce(
                acl_ptr,
                ACL_REVISION,
                GENERIC_ALL,
                system_sid.as_mut_ptr().cast(),
            )
        } == 0
        {
            return Err(setup_failed("add_system_ace", io::Error::last_os_error()));
        }
        let dacl = TOKEN_DEFAULT_DACL {
            DefaultDacl: acl_ptr,
        };
        if unsafe {
            SetTokenInformation(
                restricted_guard.0,
                TokenDefaultDacl,
                (&dacl as *const TOKEN_DEFAULT_DACL).cast(),
                std::mem::size_of::<TOKEN_DEFAULT_DACL>() as u32,
            )
        } == 0
        {
            return Err(setup_failed(
                "set_token_default_dacl",
                io::Error::last_os_error(),
            ));
        }

        Ok(restricted_guard)
    }
}

#[cfg(windows)]
pub(crate) use win::{
    HandleGuard, apply_job_extended_limits, apply_job_ui_restrictions,
    create_restricted_primary_token, predict_status, prepare_sandbox, resolve_cmd_exe,
    setup_failed,
};
#[cfg(all(windows, test))]
pub(crate) use win::{query_token_elevation, query_token_info};

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn from_utf16_nul(units: &[u16]) -> String {
        assert_eq!(units.last(), Some(&0));
        String::from_utf16_lossy(&units[..units.len() - 1])
    }

    #[test]
    fn windows_fallback_label_is_v2() {
        assert_eq!(WINDOWS_FALLBACK_LABEL, "windows-restricted-v2");
    }

    #[test]
    fn mitigation_policy_matches_expected_single_word_bits() {
        let expected = (1u64 << 12) | (1u64 << 16) | (1u64 << 20) | (1u64 << 32);
        assert_eq!(WINDOWS_MITIGATION_POLICY, expected);
        // Excluded policies: STRICT_HANDLE_CHECKS (1<<24), PROHIBIT_DYNAMIC_CODE (1<<36),
        // BLOCK_NON_MICROSOFT_BINARIES (1<<44), IMAGE_LOAD_NO_LOW_LABEL (1<<56).
        for excluded_shift in [24u32, 36, 44, 56] {
            assert_eq!(WINDOWS_MITIGATION_POLICY & (1u64 << excluded_shift), 0);
        }
    }

    #[test]
    fn integrity_rid_clamp_never_raises_low_or_untrusted() {
        assert!(!should_clamp_integrity_rid(0x0000));
        assert!(!should_clamp_integrity_rid(0x1000));
        assert!(!should_clamp_integrity_rid(0x2000));
        assert!(should_clamp_integrity_rid(0x2100));
        assert!(should_clamp_integrity_rid(0x3000));
        assert!(should_clamp_integrity_rid(0x4000));
    }

    #[test]
    fn is_batch_script_handles_case_and_trailing_dots_spaces() {
        assert!(is_batch_script(Path::new("script.bat")));
        assert!(is_batch_script(Path::new("SCRIPT.CMD")));
        assert!(is_batch_script(Path::new(r"C:\tools\foo.bat.")));
        assert!(is_batch_script(Path::new(r"C:\tools\foo.cmd . .")));
        assert!(is_batch_script(Path::new("dir/sub/run.Bat")));
        assert!(!is_batch_script(Path::new("tool.exe")));
        assert!(!is_batch_script(Path::new("foo.bat.exe")));
        assert!(!is_batch_script(Path::new("batch_dir.bat\\")));
        assert!(!is_batch_script(Path::new("plain")));
    }

    #[test]
    fn make_bat_command_line_escapes_and_rejects_injections() {
        let cmd = make_bat_command_line(
            &utf16(r"C:\tools\run.cmd"),
            &[
                utf16("\"&exit 99&\""),
                utf16("%USERNAME%"),
                utf16("a\\"),
                utf16("a&b"),
                utf16("a b\\"),
            ],
        )
        .expect("valid batch command line");
        assert_eq!(
            from_utf16_nul(&cmd),
            r#"cmd.exe /e:ON /v:OFF /d /c ""C:\tools\run.cmd" """&exit 99&""" %%cd:~,%USERNAME%%cd:~,% "a\\" "a&b" "a b\\"""#
        );

        assert_eq!(
            make_bat_command_line(&utf16(r"C:\tools\run.cmd"), &[utf16("bad\narg")])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            make_bat_command_line(&utf16(r"C:\tools\run.cmd"), &[utf16("bad\rarg")])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            make_bat_command_line(&utf16(r"C:\tools\run.cmd"), &[vec![b'a' as u16, 0]])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            make_bat_command_line(&utf16(r#"C:\tools\bad"name.cmd"#), &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            make_bat_command_line(&utf16(r"C:\tools\bad.cmd\"), &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
