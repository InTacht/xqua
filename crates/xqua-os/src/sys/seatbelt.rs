//! macOS Seatbelt (SBPL) profile generation, path normalization, and FFI.
//!
//! Profile generation and escaping are pure Rust and compiled on all targets so
//! portable unit tests cover path canonicalization, macOS firmlink aliasing,
//! and SBPL string escaping everywhere. Only `sandbox_init` /
//! `sandbox_free_error` FFI is gated to `target_os = "macos"`.

#![allow(unsafe_code)]
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::{
    collections::BTreeSet,
    fmt::Write as _,
    io,
    path::{Component, Path, PathBuf},
};

use crate::{grants::PathGrants, sandbox::SandboxPolicy};

/// Maximum rendered SBPL profile size accepted by the Seatbelt supervisor.
pub(crate) const MAX_SBPL_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum RuleKind {
    Dir,
    File,
}

impl RuleKind {
    fn sbpl_pred(self) -> &'static str {
        match self {
            RuleKind::Dir => "subpath",
            RuleKind::File => "literal",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PathRule {
    pub(crate) path: String,
    pub(crate) kind: RuleKind,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SbplSpec {
    pub(crate) ro: Vec<PathRule>,
    pub(crate) ro_override: Vec<PathRule>,
    pub(crate) deny_read: Vec<PathRule>,
    pub(crate) rw: Vec<PathRule>,
    pub(crate) rw_files: Vec<String>,
    pub(crate) exec_files: Vec<String>,
    pub(crate) network: bool,
    pub(crate) own_pty: bool,
}

fn setup(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("sandbox.setup_failed: {error}"))
}

fn setup_msg(msg: &str) -> io::Error {
    setup(io::Error::new(io::ErrorKind::InvalidInput, msg))
}

fn is_missing(error: &io::Error) -> bool {
    let by_kind = matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    );
    #[cfg(unix)]
    {
        by_kind
            || matches!(
                error.raw_os_error(),
                Some(code) if code == libc::ENOENT || code == libc::ENOTDIR
            )
    }
    #[cfg(not(unix))]
    {
        by_kind
    }
}

fn has_control_bytes(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub(crate) fn validate_path_str(path: &Path) -> io::Result<String> {
    let s = path
        .to_str()
        .ok_or_else(|| setup_msg("non-UTF-8 sandbox path"))?;
    if s.is_empty() {
        return Err(setup_msg("empty sandbox path"));
    }
    if has_control_bytes(s) {
        return Err(setup_msg("control character in sandbox path"));
    }
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir) | None
                ) {
                    out.pop();
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

pub(crate) fn absolutize_and_validate(path: &Path) -> io::Result<String> {
    let _ = validate_path_str(path)?;
    let abs = if path.is_absolute() {
        lexical_normalize(path)
    } else {
        let cwd = std::env::current_dir().map_err(setup)?;
        lexical_normalize(&cwd.join(path))
    };
    validate_path_str(&abs)
}

fn add_firmlink_aliases(out: &mut BTreeSet<String>, path: &str) {
    out.insert(path.to_string());
    const PAIRS: [(&str, &str); 3] = [
        ("/var", "/private/var"),
        ("/tmp", "/private/tmp"),
        ("/etc", "/private/etc"),
    ];
    for (short, private) in PAIRS {
        if path == short {
            out.insert(private.to_string());
        } else if let Some(rest) = path.strip_prefix(short)
            && rest.starts_with('/')
        {
            out.insert(format!("{private}{rest}"));
        } else if path == private {
            out.insert(short.to_string());
        } else if let Some(rest) = path.strip_prefix(private)
            && rest.starts_with('/')
        {
            out.insert(format!("{short}{rest}"));
        }
    }
}

pub(crate) fn expand_macos_variants(raw: &str, canonical: Option<&str>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    add_firmlink_aliases(&mut out, raw);
    if let Some(canon) = canonical {
        add_firmlink_aliases(&mut out, canon);
    }
    out
}

fn resolve_entry(
    path: &Path,
    optional: bool,
    allow_dir: bool,
) -> io::Result<Option<Vec<PathRule>>> {
    let raw = absolutize_and_validate(path)?;
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if optional && is_missing(&err) => return Ok(None),
        Err(err) => return Err(setup(err)),
    };
    let kind = if meta.is_dir() {
        if !allow_dir {
            return Err(setup_msg("file sandbox entry is a directory"));
        }
        RuleKind::Dir
    } else {
        RuleKind::File
    };
    let canonical = match std::fs::canonicalize(path) {
        Ok(c) => Some(validate_path_str(&c)?),
        Err(_) => None,
    };
    let rules = expand_macos_variants(&raw, canonical.as_deref())
        .into_iter()
        .map(|p| PathRule { path: p, kind })
        .collect();
    Ok(Some(rules))
}

fn resolve_deny_entry(path: &Path) -> io::Result<Vec<PathRule>> {
    let raw = absolutize_and_validate(path)?;
    // Fail closed if canonicalization or metadata fails for a deny entry.
    let canonical = std::fs::canonicalize(path).map_err(setup)?;
    let meta = std::fs::metadata(&canonical).map_err(setup)?;
    let canonical = validate_path_str(&canonical)?;
    let kind = if meta.is_dir() {
        RuleKind::Dir
    } else {
        RuleKind::File
    };
    let rules = expand_macos_variants(&raw, Some(&canonical))
        .into_iter()
        .map(|p| PathRule { path: p, kind })
        .collect();
    Ok(rules)
}

fn is_git_path(path: &str) -> bool {
    Path::new(path)
        .components()
        .any(|comp| matches!(comp, Component::Normal(name) if name == ".git"))
}

fn is_strict_ancestor(ancestor: &str, child: &str) -> bool {
    if ancestor == "/" {
        return child.starts_with('/') && child != "/";
    }
    child
        .strip_prefix(ancestor)
        .is_some_and(|rest| rest.starts_with('/'))
}

fn check_sbpl_len(out: &str) -> io::Result<()> {
    if out.len() > MAX_SBPL_BYTES {
        return Err(setup_msg("SBPL profile exceeds 4 MiB limit"));
    }
    Ok(())
}

fn write_ro_rule(out: &mut String, rule: &PathRule) -> io::Result<()> {
    let pred = rule.kind.sbpl_pred();
    let esc = escape_sbpl_str(&rule.path)?;
    let _ = writeln!(out, "(allow file-read* ({pred} \"{esc}\"))");
    let _ = writeln!(out, "(allow process-exec* ({pred} \"{esc}\"))");
    check_sbpl_len(out)
}

fn write_deny_rule(out: &mut String, rule: &PathRule) -> io::Result<()> {
    let pred = rule.kind.sbpl_pred();
    let esc = escape_sbpl_str(&rule.path)?;
    let _ = writeln!(out, "(deny file-read* ({pred} \"{esc}\"))");
    let _ = writeln!(out, "(deny process-exec* ({pred} \"{esc}\"))");
    check_sbpl_len(out)
}

pub(crate) fn collect_sbpl_spec(
    policy: &SandboxPolicy,
    grants: Option<&PathGrants>,
    tool_path: &Path,
    supervisor: Option<&Path>,
) -> io::Result<SbplSpec> {
    let mut ro = BTreeSet::new();
    let mut ro_override = BTreeSet::new();
    let mut deny_read = BTreeSet::new();
    let mut rw = BTreeSet::new();
    let mut rw_files = BTreeSet::new();
    let mut exec_files = BTreeSet::new();

    for path in &policy.ro_paths {
        if let Some(rules) = resolve_entry(path, false, true)? {
            ro.extend(rules);
        }
    }
    for path in &policy.optional_ro_paths {
        if let Some(rules) = resolve_entry(path, true, true)? {
            ro.extend(rules);
        }
    }
    for path in &policy.ro_override_paths {
        if let Some(rules) = resolve_entry(path, false, true)? {
            ro_override.extend(rules);
        }
    }
    for path in &policy.deny_ro_paths {
        deny_read.extend(resolve_deny_entry(path)?);
    }
    for path in &policy.rw_paths {
        if let Some(rules) = resolve_entry(path, false, true)? {
            rw.extend(rules);
        }
    }
    for path in &policy.rw_files {
        if let Some(rules) = resolve_entry(path, false, false)? {
            rw_files.extend(rules.into_iter().map(|rule| rule.path));
        }
    }
    // The checked path itself is granted. Resolving it again could follow a link that
    // was put there after the check.
    for (writable, is_dir, path) in grants.into_iter().flat_map(PathGrants::paths) {
        let kind = if is_dir {
            RuleKind::Dir
        } else {
            RuleKind::File
        };
        let names = expand_macos_variants(&validate_path_str(path)?, None);
        let rules = names.into_iter().map(|path| PathRule { path, kind });
        if writable {
            rw.extend(rules);
        } else {
            ro.extend(rules);
        }
    }
    if let Some(rules) = resolve_entry(tool_path, false, false)? {
        exec_files.extend(rules.into_iter().map(|rule| rule.path));
    }
    if let Some(sup) = supervisor
        && let Some(rules) = resolve_entry(sup, false, false)?
    {
        exec_files.extend(rules.into_iter().map(|rule| rule.path));
    }

    Ok(SbplSpec {
        ro: ro.into_iter().collect(),
        ro_override: ro_override.into_iter().collect(),
        deny_read: deny_read.into_iter().collect(),
        rw: rw.into_iter().collect(),
        rw_files: rw_files.into_iter().collect(),
        exec_files: exec_files.into_iter().collect(),
        network: policy.network,
        own_pty: policy.own_pty,
    })
}

pub(crate) fn escape_sbpl_str(s: &str) -> io::Result<String> {
    if has_control_bytes(s) {
        return Err(setup_msg("control character in SBPL string"));
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

pub(crate) fn render_sbpl(spec: &SbplSpec) -> io::Result<String> {
    let mut out = String::from(
        "(version 1)\n\
         (deny default)\n\
         (allow process-fork)\n\
         (allow signal (target same-sandbox))\n\
         (allow process-info* (target same-sandbox))\n\
         (allow sysctl-read)\n\
         (allow file-read-metadata)\n\
         (allow file-test-existence)\n\
         (allow file-map-executable)\n\
         (allow file-read-data (literal \"/\"))\n\
         (allow file-read-data (literal \"/dev\"))\n\
         (allow user-preference-read)\n\
         (allow pseudo-tty)\n\
         (allow ipc-posix-shm-read-data)\n\
         (allow ipc-posix-sem)\n\
         (allow system-fsctl)\n\
         (allow system-sched)\n\
         (allow mach-lookup \
         (global-name \"com.apple.system.logger\") \
         (global-name \"com.apple.system.notification_center\") \
         (global-name \"com.apple.system.opendirectoryd.libinfo\") \
         (global-name \"com.apple.system.opendirectoryd.api\") \
         (global-name \"com.apple.system.opendirectoryd.membership\") \
         (global-name \"com.apple.system.DirectoryService.libinfo_v1\") \
         (global-name \"com.apple.logd\") \
         (global-name \"com.apple.cfprefsd.daemon\") \
         (global-name \"com.apple.cfprefsd.agent\") \
         (global-name \"com.apple.distributed_notifications@1v3\") \
         (global-name \"com.apple.CoreServices.coreservicesd\") \
         (global-name \"com.apple.SecurityServer\") \
         (global-name \"com.apple.securityd.xpc\") \
         (global-name \"com.apple.bsd.dirhelper\") \
         (global-name \"com.apple.diagnosticd\") \
         (global-name \"com.apple.analyticsd\") \
         (global-name \"com.apple.coreservices.quarantine-resolver\"))\n\
         (allow file-ioctl \
         (literal \"/dev/null\") \
         (literal \"/dev/dtracehelper\") \
         (literal \"/dev/zero\") \
         (literal \"/dev/urandom\") \
         (literal \"/dev/random\") \
         (literal \"/dev/tty\"))\n\
         (allow file-read* file-write* (regex #\"^(/private)?/var/folders/[^/]+/[^/]+/T/xcrun_db(-[^/]+)?$\"))\n",
    );

    let ro: BTreeSet<&PathRule> = spec.ro.iter().collect();
    for rule in ro {
        write_ro_rule(&mut out, rule)?;
    }

    let ro_override: BTreeSet<&PathRule> = spec.ro_override.iter().collect();
    let deny_read: BTreeSet<&PathRule> = spec.deny_read.iter().collect();

    // Last-matching-rule-wins order:
    //   deny_before_override (enclosing non-.git denies such as target/)
    //   -> ro_override (engine allowlist inside target/)
    //   -> deny_after_override (equal or more specific non-.git denies)
    //   -> git_deny (.git is always denied last after ro_override)
    let mut deny_before_override = Vec::new();
    let mut deny_after_override = Vec::new();
    let mut git_deny = Vec::new();
    for rule in deny_read {
        if is_git_path(&rule.path) {
            git_deny.push(rule);
        } else if rule.kind == RuleKind::Dir
            && ro_override
                .iter()
                .any(|ov| is_strict_ancestor(&rule.path, &ov.path))
        {
            deny_before_override.push(rule);
        } else {
            deny_after_override.push(rule);
        }
    }

    for rule in deny_before_override {
        write_deny_rule(&mut out, rule)?;
    }
    for rule in ro_override {
        write_ro_rule(&mut out, rule)?;
    }
    for rule in deny_after_override {
        write_deny_rule(&mut out, rule)?;
    }
    for rule in git_deny {
        write_deny_rule(&mut out, rule)?;
    }

    let rw: BTreeSet<&PathRule> = spec.rw.iter().collect();
    for rule in rw {
        let pred = rule.kind.sbpl_pred();
        let esc = escape_sbpl_str(&rule.path)?;
        let _ = writeln!(out, "(allow file-read* file-write* ({pred} \"{esc}\"))");
        let _ = writeln!(out, "(allow process-exec* ({pred} \"{esc}\"))");
        check_sbpl_len(&out)?;
    }

    let rw_files: BTreeSet<&str> = spec.rw_files.iter().map(String::as_str).collect();
    for file in rw_files {
        let esc = escape_sbpl_str(file)?;
        let _ = writeln!(out, "(allow file-read* file-write* (literal \"{esc}\"))");
        check_sbpl_len(&out)?;
    }

    let exec_files: BTreeSet<&str> = spec.exec_files.iter().map(String::as_str).collect();
    for exe in exec_files {
        let esc = escape_sbpl_str(exe)?;
        let _ = writeln!(out, "(allow file-read* (literal \"{esc}\"))");
        let _ = writeln!(out, "(allow process-exec* (literal \"{esc}\"))");
        check_sbpl_len(&out)?;
    }

    if spec.own_pty {
        out.push_str(
            "(allow file-read* file-write* file-ioctl (literal \"/dev/ptmx\") (regex #\"^/dev/ttys[0-9]+$\"))\n",
        );
    }

    if spec.network {
        out.push_str(
            "(allow network*)\n\
             (allow system-socket)\n\
             (allow mach-lookup \
             (global-name \"com.apple.dnssd.service\") \
             (global-name \"com.apple.SystemConfiguration.configd\") \
             (global-name \"com.apple.SystemConfiguration.DNSConfiguration\") \
             (global-name \"com.apple.trustd\") \
             (global-name \"com.apple.trustd.agent\"))\n",
        );
        // Without network rights every socket is denied already. The last
        // matching rule wins. The daemon would run work outside this sandbox.
        out.push_str(
            "(deny network-outbound (remote unix-socket (path-regex #\"/xquad\\.sock$\")))\n",
        );
    }

    // A second layer behind `exposure`: these names stay closed below any path.
    // A name that also fits files of a project is closed only in its directory.
    for (dir, name) in crate::exposure::SECRET_FILES {
        let regex = name.replace('.', "\\.").replace('*', "[^/]*");
        let dir = if name.contains('*') {
            format!("/{dir}")
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "(deny file-read* file-write* (regex #\"{dir}/{regex}$\"))"
        );
    }

    check_sbpl_len(&out)?;
    Ok(out)
}

/// Whether a rule of `spec` lets the process read `path`, going by the same path
/// strings that the profile contains.
pub(crate) fn spec_covers(spec: &SbplSpec, path: &Path) -> bool {
    let Ok(raw) = absolutize_and_validate(path) else {
        return true;
    };
    let canonical = std::fs::canonicalize(path)
        .ok()
        .and_then(|path| validate_path_str(&path).ok());
    let names = expand_macos_variants(&raw, canonical.as_deref());
    let rules = spec.ro.iter().chain(&spec.ro_override).chain(&spec.rw);
    let files = spec.rw_files.iter().chain(&spec.exec_files);
    rules
        .map(|rule| (&rule.path, rule.kind))
        .chain(files.map(|file| (file, RuleKind::File)))
        .any(|(rule, kind)| {
            names.contains(rule)
                || kind == RuleKind::Dir && names.iter().any(|name| is_strict_ancestor(rule, name))
        })
}

pub(crate) fn prepare_sbpl(
    policy: &SandboxPolicy,
    grants: Option<&PathGrants>,
    tool_path: &Path,
    supervisor: Option<&Path>,
) -> io::Result<String> {
    grants.map_or(Ok(()), PathGrants::recheck)?;
    let spec = collect_sbpl_spec(policy, grants, tool_path, supervisor)?;
    crate::exposure::close_covered_homes(|secret| spec_covers(&spec, secret)).map_err(setup)?;
    render_sbpl(&spec)
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn sandbox_init(
        profile: *const libc::c_char,
        flags: u64,
        errorbuf: *mut *mut libc::c_char,
    ) -> libc::c_int;
    fn sandbox_free_error(errorbuf: *mut libc::c_char);
}

#[cfg(target_os = "macos")]
pub(crate) fn apply_seatbelt(profile: &std::ffi::CStr) -> io::Result<()> {
    let mut err_ptr: *mut libc::c_char = std::ptr::null_mut();
    let rc = unsafe { sandbox_init(profile.as_ptr(), 0, &mut err_ptr) };
    if rc == 0 {
        if !err_ptr.is_null() {
            unsafe { sandbox_free_error(err_ptr) };
        }
        return Ok(());
    }
    let msg = if err_ptr.is_null() {
        format!("sandbox_init returned {rc}")
    } else {
        let text = unsafe { std::ffi::CStr::from_ptr(err_ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { sandbox_free_error(err_ptr) };
        text
    };
    Err(io::Error::new(io::ErrorKind::PermissionDenied, msg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbpl_escaping_and_control_char_rejection() {
        assert_eq!(escape_sbpl_str("/tmp/plain").unwrap(), "/tmp/plain");
        assert_eq!(
            escape_sbpl_str(r#"/tmp/a") (allow default) ("b\c"#).unwrap(),
            r#"/tmp/a\") (allow default) (\"b\\c"#
        );
        for bad in [
            "/tmp/a\0b",
            "/tmp/a\nb",
            "/tmp/a\rb",
            "/tmp/a\x7fb",
            "/tmp/a\x01b",
        ] {
            let err = escape_sbpl_str(bad).unwrap_err();
            assert!(err.to_string().starts_with("sandbox.setup_failed:"));
        }
    }

    #[test]
    fn validate_and_expand_macos_firmlinks() {
        assert_eq!(validate_path_str(Path::new("/")).unwrap(), "/");
        assert_eq!(validate_path_str(Path::new("///")).unwrap(), "/");
        assert_eq!(
            validate_path_str(Path::new("/var/tmp/")).unwrap(),
            "/var/tmp"
        );
        assert!(validate_path_str(Path::new("")).is_err());
        assert!(validate_path_str(Path::new("/bad\npath")).is_err());

        let variants = expand_macos_variants("/var/folders/x", Some("/private/var/folders/x"));
        assert!(variants.contains("/var/folders/x"));
        assert!(variants.contains("/private/var/folders/x"));

        let tmp_variants = expand_macos_variants("/tmp", None);
        assert_eq!(
            tmp_variants,
            BTreeSet::from(["/private/tmp".to_string(), "/tmp".to_string()])
        );

        let etc_variants = expand_macos_variants("/private/etc/ssl", None);
        assert_eq!(
            etc_variants,
            BTreeSet::from(["/etc/ssl".to_string(), "/private/etc/ssl".to_string()])
        );

        // Must not rewrite unrelated prefixes like /varfoo.
        let non_match = expand_macos_variants("/varfoo/bar", None);
        assert_eq!(non_match, BTreeSet::from(["/varfoo/bar".to_string()]));
    }

    #[test]
    fn render_sbpl_emits_deny_default_and_sorted_rules() {
        let spec = SbplSpec {
            ro: vec![
                PathRule {
                    path: "/opt/ro".to_string(),
                    kind: RuleKind::Dir,
                },
                PathRule {
                    path: "/opt/ro".to_string(),
                    kind: RuleKind::Dir,
                },
            ],
            ro_override: Vec::new(),
            deny_read: Vec::new(),
            rw: vec![PathRule {
                path: r#"/tmp/a"b\c"#.to_string(),
                kind: RuleKind::Dir,
            }],
            rw_files: vec!["/dev/null".to_string()],
            exec_files: vec!["/usr/local/bin/tool".to_string()],
            network: false,
            own_pty: false,
        };
        let rendered = render_sbpl(&spec).unwrap();
        assert!(rendered.starts_with("(version 1)\n(deny default)\n"));
        assert!(rendered.contains("(allow file-map-executable)\n"));
        assert!(rendered.contains("(allow file-test-existence)\n"));
        assert!(rendered.contains("(allow file-read-data (literal \"/\"))\n"));
        assert!(rendered.contains("T/xcrun_db(-[^/]+)?$"));
        assert!(rendered.contains("(allow file-read* (subpath \"/opt/ro\"))"));
        assert_eq!(
            rendered
                .matches("(allow file-read* (subpath \"/opt/ro\"))")
                .count(),
            1
        );
        assert!(rendered.contains(r#"(allow file-read* file-write* (subpath "/tmp/a\"b\\c"))"#));
        assert!(rendered.contains("(allow file-read* file-write* (literal \"/dev/null\"))"));
        assert!(rendered.contains("(allow process-exec* (literal \"/usr/local/bin/tool\"))"));
        assert!(!rendered.contains("(allow network*)"));

        let mut net_spec = spec;
        net_spec.network = true;
        let net_rendered = render_sbpl(&net_spec).unwrap();
        let allow = net_rendered.find("(allow network*)").expect("network");
        let deny = net_rendered
            .find("(deny network-outbound (remote unix-socket (path-regex #\"/xquad\\.sock$\")))")
            .expect("daemon socket");
        assert!(allow < deny, "the last matching rule wins");
        assert!(net_rendered.contains("(allow system-socket)"));
        assert!(net_rendered.contains("com.apple.dnssd.service"));
    }

    #[test]
    fn collect_sbpl_spec_validates_required_and_optional_paths() {
        let dir = xqua_test_support::scratch("seatbelt-collect");
        let ro_dir = dir.join("ro");
        let rw_dir = dir.join("rw");
        let tool = dir.join("tool");
        let rw_file = dir.join("rw_file");
        std::fs::create_dir_all(&ro_dir).unwrap();
        std::fs::create_dir_all(&rw_dir).unwrap();
        std::fs::write(&tool, b"tool").unwrap();
        std::fs::write(&rw_file, b"").unwrap();

        let policy = SandboxPolicy {
            ro_paths: vec![ro_dir.clone()],
            rw_paths: vec![rw_dir.clone()],
            optional_ro_paths: vec![dir.join("missing-optional")],
            rw_files: vec![rw_file.clone()],
            ..SandboxPolicy::default()
        };
        let spec = collect_sbpl_spec(&policy, None, &tool, None).unwrap();
        assert!(!spec.ro.is_empty());
        assert!(!spec.rw.is_empty());
        assert!(!spec.rw_files.is_empty());
        assert!(!spec.exec_files.is_empty());

        let missing_rw = SandboxPolicy {
            rw_paths: vec![dir.join("missing-rw")],
            ..SandboxPolicy::default()
        };
        let err = collect_sbpl_spec(&missing_rw, None, &tool, None).unwrap_err();
        assert!(err.to_string().starts_with("sandbox.setup_failed:"));

        let dir_as_rw_file = SandboxPolicy {
            rw_files: vec![rw_dir],
            ..SandboxPolicy::default()
        };
        let err = collect_sbpl_spec(&dir_as_rw_file, None, &tool, None).unwrap_err();
        assert!(err.to_string().starts_with("sandbox.setup_failed:"));
    }

    #[test]
    fn deny_read_order_and_git_last_after_ro_override() {
        let spec = SbplSpec {
            ro: vec![PathRule {
                path: "/ws".to_string(),
                kind: RuleKind::Dir,
            }],
            ro_override: vec![
                PathRule {
                    path: "/ws/target/deps".to_string(),
                    kind: RuleKind::Dir,
                },
                PathRule {
                    path: "/ws/pkg".to_string(),
                    kind: RuleKind::Dir,
                },
                PathRule {
                    path: "/ws/.git/HEAD".to_string(),
                    kind: RuleKind::File,
                },
            ],
            deny_read: vec![
                PathRule {
                    path: "/ws/target".to_string(),
                    kind: RuleKind::Dir,
                },
                PathRule {
                    path: "/ws/target/deps/evil.rlib".to_string(),
                    kind: RuleKind::File,
                },
                PathRule {
                    path: "/ws/pkg/secret".to_string(),
                    kind: RuleKind::Dir,
                },
                PathRule {
                    path: "/ws/.git".to_string(),
                    kind: RuleKind::Dir,
                },
            ],
            rw: vec![PathRule {
                path: "/ws/scratch".to_string(),
                kind: RuleKind::Dir,
            }],
            rw_files: vec!["/dev/null".to_string()],
            exec_files: vec!["/ws/target/deps/test-bin".to_string()],
            network: false,
            own_pty: false,
        };
        let rendered = render_sbpl(&spec).unwrap();
        let pos = |needle: &str| rendered.find(needle).expect(needle);

        let allow_ws = pos("(allow file-read* (subpath \"/ws\"))");
        let deny_target_read = pos("(deny file-read* (subpath \"/ws/target\"))");
        let deny_target_exec = pos("(deny process-exec* (subpath \"/ws/target\"))");
        let allow_deps = pos("(allow file-read* (subpath \"/ws/target/deps\"))");
        let allow_pkg = pos("(allow file-read* (subpath \"/ws/pkg\"))");
        let allow_git_head = pos("(allow file-read* (literal \"/ws/.git/HEAD\"))");
        let deny_evil_read = pos("(deny file-read* (literal \"/ws/target/deps/evil.rlib\"))");
        let deny_evil_exec = pos("(deny process-exec* (literal \"/ws/target/deps/evil.rlib\"))");
        let deny_secret_read = pos("(deny file-read* (subpath \"/ws/pkg/secret\"))");
        let deny_secret_exec = pos("(deny process-exec* (subpath \"/ws/pkg/secret\"))");
        let deny_git_read = pos("(deny file-read* (subpath \"/ws/.git\"))");
        let deny_git_exec = pos("(deny process-exec* (subpath \"/ws/.git\"))");
        let allow_rw = pos("(allow file-read* file-write* (subpath \"/ws/scratch\"))");
        let allow_exec = pos("(allow process-exec* (literal \"/ws/target/deps/test-bin\"))");

        assert!(allow_ws < deny_target_read);
        assert!(deny_target_read < deny_target_exec);
        assert!(deny_target_exec < allow_deps);
        assert!(deny_target_exec < allow_pkg);
        assert!(deny_target_exec < allow_git_head);
        assert!(allow_deps < deny_evil_read);
        assert!(deny_evil_read < deny_evil_exec);
        assert!(allow_pkg < deny_secret_read);
        assert!(deny_secret_read < deny_secret_exec);
        assert!(allow_git_head < deny_git_read);
        assert!(deny_evil_exec < deny_git_read);
        assert!(deny_secret_exec < deny_git_read);
        assert!(deny_git_read < deny_git_exec);
        assert!(deny_git_exec < allow_rw);
        assert!(allow_rw < allow_exec);
    }

    #[test]
    fn deny_read_fails_closed_on_missing_or_dangling_canonicalize() {
        let dir = xqua_test_support::scratch("seatbelt-deny-fail-closed");
        let tool = dir.join("tool");
        let git_dir = dir.join(".git");
        let target_dir = dir.join("target");
        let deps_dir = target_dir.join("deps");
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::create_dir_all(&deps_dir).unwrap();
        std::fs::write(&tool, b"tool").unwrap();

        let ok_policy = SandboxPolicy {
            ro_paths: vec![dir.clone()],
            deny_ro_paths: vec![git_dir.clone(), target_dir.clone()],
            ro_override_paths: vec![deps_dir.clone()],
            ..SandboxPolicy::default()
        };
        let spec = collect_sbpl_spec(&ok_policy, None, &tool, None).unwrap();
        assert!(!spec.deny_read.is_empty());
        assert!(!spec.ro_override.is_empty());
        let rendered = render_sbpl(&spec).unwrap();
        assert!(rendered.contains("(deny file-read* (subpath \""));
        assert!(rendered.contains("(deny process-exec* (subpath \""));

        let missing_policy = SandboxPolicy {
            deny_ro_paths: vec![dir.join("does-not-exist")],
            ..SandboxPolicy::default()
        };
        let err = collect_sbpl_spec(&missing_policy, None, &tool, None).unwrap_err();
        assert!(err.to_string().starts_with("sandbox.setup_failed:"));

        #[cfg(unix)]
        {
            let dangling = dir.join("dangling-deny");
            std::os::unix::fs::symlink(dir.join("missing-target"), &dangling).unwrap();
            let dangling_policy = SandboxPolicy {
                deny_ro_paths: vec![dangling],
                ..SandboxPolicy::default()
            };
            let err = collect_sbpl_spec(&dangling_policy, None, &tool, None).unwrap_err();
            assert!(err.to_string().starts_with("sandbox.setup_failed:"));
        }
    }

    #[test]
    fn render_sbpl_rejects_oversized_profile() {
        let count = (MAX_SBPL_BYTES / 64) + 1024;
        let ro = (0..count)
            .map(|i| PathRule {
                path: format!("/opt/very-long-sandbox-entry-path-for-size-limit-{i:08}"),
                kind: RuleKind::Dir,
            })
            .collect();
        let spec = SbplSpec {
            ro,
            ..SbplSpec::default()
        };
        let err = render_sbpl(&spec).unwrap_err();
        assert!(err.to_string().starts_with("sandbox.setup_failed:"));
    }

    // Uses Unix paths; only macOS applies these rules.
    #[cfg(unix)]
    #[test]
    fn test_spec_covers_home_secrets() {
        let secret = Path::new("/h/u/.xqua/run/xquad.secret");
        let rule = |path: &str, kind| PathRule {
            path: path.to_string(),
            kind,
        };
        let covers = |ro: Vec<PathRule>, rw: Vec<PathRule>| {
            let spec = SbplSpec {
                ro,
                rw,
                ..SbplSpec::default()
            };
            spec_covers(&spec, secret)
        };
        for path in ["/", "/h/u", "/h/u/.xqua", "/h/u/.xqua/run"] {
            assert!(covers(vec![rule(path, RuleKind::Dir)], vec![]), "{path}");
            assert!(covers(vec![], vec![rule(path, RuleKind::Dir)]), "{path}");
        }
        assert!(covers(
            vec![rule("/h/u/.xqua/run/xquad.secret", RuleKind::File)],
            vec![]
        ));
        for path in ["/h/u/.xqua/build", "/h/u/.xq", "/h/u/ws"] {
            assert!(!covers(vec![rule(path, RuleKind::Dir)], vec![]), "{path}");
        }
        let text = render_sbpl(&SbplSpec::default()).expect("render");
        for name in [
            r"/xquad\.secret",
            r"/bridge\.state\.json",
            r"/state/bridge-[^/]*\.json",
        ] {
            let deny = format!("(deny file-read* file-write* (regex #\"{name}$\"))");
            assert!(text.contains(&deny), "{text}");
            assert!(text.rfind(&deny) > text.rfind("(allow "), "{text}");
        }
    }

    /// Loads the generated profile, so a rule that macOS refuses fails here.
    #[cfg(target_os = "macos")]
    #[test]
    fn live_profile_loads_and_closes_secret_names() {
        use std::os::unix::net::UnixListener;

        let dir = xqua_test_support::scratch("sb-live");
        for sub in ["run", "state"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        let closed = [
            "run/xquad.secret",
            "run/bridge.state.json",
            "state/bridge-a.json",
        ];
        let open = ["run/notes.txt", "run/bridge-a.json"];
        for name in closed.iter().chain(&open) {
            std::fs::write(dir.join(name), "x").unwrap();
        }
        for name in closed {
            let link = dir.join(name.replace('/', "-")).with_extension("link");
            std::os::unix::fs::symlink(dir.join(name), link).unwrap();
        }
        let sockets = ["xquad.sock", "plain.sock"].map(|name| dir.join("run").join(name));
        for socket in &sockets {
            let listener = UnixListener::bind(socket).unwrap();
            std::thread::spawn(move || listener.incoming().for_each(drop));
        }
        std::os::unix::fs::symlink(&sockets[0], dir.join("other.sock")).unwrap();
        for network in [false, true] {
            let run = |tool: &str, args: &[&str]| {
                let policy = SandboxPolicy {
                    mode: crate::SandboxMode::Require,
                    ro_paths: vec![dir.clone()],
                    optional_ro_paths: crate::sandbox::system_optional_ro(network),
                    rw_files: vec![crate::sandbox::dev_null()],
                    network,
                    ..SandboxPolicy::default()
                };
                let profile = prepare_sbpl(&policy, None, Path::new(tool), None).unwrap();
                let out = std::process::Command::new("/usr/bin/sandbox-exec")
                    .args(["-p", &profile, tool])
                    .args(args)
                    .stdin(std::process::Stdio::null())
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
                // What sandbox-exec prints when it cannot use a profile.
                assert!(!stderr.contains("sandbox-exec:"), "{network}: {stderr}");
                (out.status.success(), stderr)
            };
            let cat = |path: &Path| run("/bin/cat", &[path.to_str().unwrap()]);
            for name in open {
                let (ok, stderr) = cat(&dir.join(name));
                assert!(ok, "{network} {name}: {stderr}");
            }
            for name in closed {
                assert!(!cat(&dir.join(name)).0, "{network} {name}");
                let link = dir.join(name.replace('/', "-")).with_extension("link");
                assert!(!cat(&link).0, "{network} {}", link.display());
            }
            let connect =
                |path: &Path| run("/usr/bin/nc", &["-w", "5", "-U", path.to_str().unwrap()]);
            for path in [&sockets[0], &dir.join("other.sock")] {
                assert!(!connect(path).0, "{network} {}", path.display());
            }
            let (ok, stderr) = connect(&sockets[1]);
            assert_eq!(ok, network, "{stderr}");
        }
    }

    #[test]
    fn test_sbpl_gates_pty_devices_on_own_pty() {
        let without = render_sbpl(&SbplSpec::default()).unwrap();
        assert!(!without.contains("/dev/ptmx"));
        assert!(!without.contains("^/dev/ttys[0-9]+$"));

        let with = render_sbpl(&SbplSpec {
            own_pty: true,
            ..SbplSpec::default()
        })
        .unwrap();
        assert!(with.contains(
            "(allow file-read* file-write* file-ioctl (literal \"/dev/ptmx\") (regex #\"^/dev/ttys[0-9]+$\"))"
        ));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_seatbelt_allows_openpty() {
        let policy = SandboxPolicy {
            mode: crate::SandboxMode::Require,
            optional_ro_paths: crate::sandbox::system_optional_ro(false),
            rw_files: vec![crate::sandbox::dev_null()],
            own_pty: true,
            ..SandboxPolicy::default()
        };
        let profile = prepare_sbpl(&policy, None, Path::new("/usr/bin/python3"), None).unwrap();
        let out = std::process::Command::new("/usr/bin/sandbox-exec")
            .current_dir("/")
            .args([
                "-p",
                &profile,
                "/usr/bin/python3",
                "-I",
                "-S",
                "-c",
                "import os, pty; m, s = pty.openpty(); os.write(m, b'ok\\n'); assert os.read(s, 3) == b'ok\\n'; os.close(s); os.close(m)",
            ])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "seatbelt openpty failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
