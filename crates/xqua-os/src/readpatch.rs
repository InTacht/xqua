//! ReadPatch tracing primitives and `XQT1` trace-pipe decoder.
//!
//! `xqua-os` owns the raw OS-level tracing interface (`seccomp-trace-v1` on
//! Linux `x86_64`/`aarch64`, honest `Unsupported` elsewhere) while keeping
//! `xqua-os` free of `serde` and `blake3`.

use std::{
    fs::File,
    io::{self, Read},
    sync::OnceLock,
};

/// Maximum path byte length accepted in one `XQT1` trace frame.
pub const MAX_TRACE_PATH_BYTES: usize = 4_096;
/// Maximum unique `(kind, abs_path)` raw events accepted per trace.
pub const MAX_TRACE_EVENTS_RAW: usize = 131_072;
/// Maximum total bytes accepted on the `XQT1` trace pipe per run.
pub const MAX_TRACE_PIPE_BYTES: usize = 32 * 1024 * 1024;

pub(crate) const TRACE_MAGIC: &[u8; 4] = b"XQT1";
pub(crate) const TAG_PATH: u8 = 0x01;
pub(crate) const TAG_DIR: u8 = 0x02;
pub(crate) const TAG_WRITE_CREATE: u8 = 0x03;
pub(crate) const TAG_WRITE_MUTATION: u8 = 0x04;
pub(crate) const TAG_NET_ATTEMPT: u8 = 0x05;
pub(crate) const TAG_NONDET_PROBE: u8 = 0x06;
pub(crate) const TAG_VANISHED: u8 = 0x07;
pub(crate) const TAG_OPAQUE: u8 = 0x08;
pub(crate) const TAG_CONTENT: u8 = 0x09;
pub(crate) const FOOTER_OK: u8 = 0x80;
pub(crate) const FOOTER_TRUNCATED: u8 = 0x81;
pub(crate) const FOOTER_UNTRACED: u8 = 0x82;
pub(crate) const FOOTER_SETUP_ERROR: u8 = 0x83;

/// Requested ReadPatch input verification mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReadPatchMode {
    /// Trace when supported on the host; degrade honestly to `Untraced` otherwise.
    #[default]
    Auto,
    /// Fail closed if live ReadPatch tracing cannot run or fails/truncates.
    Require,
    /// Disable ReadPatch tracing and Phase-2 verification.
    Off,
}

impl ReadPatchMode {
    /// Parse a CLI or config spelling (`auto`, `require`, `off`).
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(Self::Auto),
            "require" => Some(Self::Require),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    /// Stable spelling (`auto`, `require`, or `off`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Require => "require",
            Self::Off => "off",
        }
    }
}

/// Active or probed ReadPatch tracing backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadPatchBackend {
    /// Unprivileged Linux `seccomp-RET_TRACE` + `ptrace` supervisor.
    SeccompTraceV1,
    /// macOS Seatbelt default-deny filesystem and network confinement.
    /// Never emits `ReadPatchStatus::Verified`.
    ConfinedSeatbeltV1,
    /// Host OS/architecture or container does not permit `seccomp-trace-v1`.
    Unsupported,
    /// Tracing disabled by policy (`ReadPatchMode::Off`).
    Off,
}

impl ReadPatchBackend {
    /// Receipt label (`seccomp-trace-v1`, `confined-seatbelt-v1`, `unsupported`, or `off`).
    pub fn label(self) -> &'static str {
        match self {
            Self::SeccompTraceV1 => "seccomp-trace-v1",
            Self::ConfinedSeatbeltV1 => "confined-seatbelt-v1",
            Self::Unsupported => "unsupported",
            Self::Off => "off",
        }
    }
}

/// Recorded ReadPatch verification status for an action or unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadPatchStatus {
    /// Trace completed without truncation, escape, or racy capture.
    Verified,
    /// Executed under enforced OS confinement without live syscall tracing.
    Confined,
    /// Executed without live syscall tracing (e.g. unsupported host under `Auto`).
    Untraced,
    /// Trace exceeded event, path, pipe, or entry limits (or non-UTF-8 path).
    Truncated,
    /// Tracing explicitly disabled (`ReadPatchMode::Off`).
    Off,
}

impl ReadPatchStatus {
    /// Stable serialized string (`verified`, `confined`, `untraced`, `truncated`, or `off`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Confined => "confined",
            Self::Untraced => "untraced",
            Self::Truncated => "truncated",
            Self::Off => "off",
        }
    }

    /// Parse a serialized status string.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "verified" => Some(Self::Verified),
            "confined" => Some(Self::Confined),
            "untraced" => Some(Self::Untraced),
            "truncated" => Some(Self::Truncated),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Result of probing host ReadPatch tracing support.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadPatchProbe {
    /// Supported backend on this host (`SeccompTraceV1` or `Unsupported`).
    pub backend: ReadPatchBackend,
    /// Human-readable probe detail.
    pub detail: String,
}

impl From<ReadPatchBackend> for ReadPatchProbe {
    fn from(backend: ReadPatchBackend) -> Self {
        Self {
            backend,
            detail: backend.label().to_string(),
        }
    }
}

/// Kind of raw filesystem observation recorded by the syscall tracer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RawTraceKind {
    /// Path lookup, metadata stat, open, readlink, execve, or chdir.
    Path,
    /// Directory enumeration (`getdents` / `getdents64`).
    Dir,
    /// Write-only create/truncate open (`O_WRONLY|O_CREAT|O_TRUNC` without
    /// `O_EXCL|O_APPEND|O_PATH|O_NOFOLLOW`), filtered against declared outputs
    /// in `materialize_read_patch` before falling back to parent existence.
    WriteCreate,
    /// Filesystem mutation syscall observed when `sense_impurities == true`
    /// (path bytes or `"fd:<n>"` for `ftruncate`).
    WriteMutation,
    /// Network socket/connect/bind/sendto/sendmsg attempt observed when
    /// `sense_impurities == true` (e.g. `"socket:af_inet"`, `"unix:abstract"`,
    /// or `"unix-path:<resolved>"`).
    NetAttempt,
    /// Nondeterministic escape probe observed when `sense_impurities == true`
    /// (e.g. `"io_uring"`).
    NondetProbe,
    /// Path that existed when the action first named it and was gone when the
    /// action ended, so its content at the time of the read is unknown.
    Vanished,
    /// A call that lets content reach the action unseen (`"mount"`,
    /// `"io_uring"`), so the run is never replayed.
    Opaque,
    /// A [`Path`](Self::Path) whose content from before the run the action took
    /// in: opened without truncation, executed, renamed, or linked. Also a path
    /// that was absent when named and at the end, except below `/sys`. When
    /// `sense_impurities == true`, opens are `Content` only there.
    Content,
}

/// One deduplicated raw filesystem event from the syscall tracer.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RawTraceEvent {
    /// Path observation vs directory listing.
    pub kind: RawTraceKind,
    /// Absolute path bytes resolved by the supervisor.
    pub abs_path: Vec<u8>,
}

/// Classification of a pre-exec trace or sandbox setup failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceSetupErrorKind {
    /// `ptrace` or `seccomp` is unsupported or blocked (`EPERM`/`ENOSYS`).
    Unsupported,
    /// Internal supervisor pipe, `fork`, or handshake error.
    SetupFailed,
    /// Landlock restriction inside the traced child failed.
    SandboxFailed,
}

impl TraceSetupErrorKind {
    #[cfg(any(
        all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ),
        test
    ))]
    pub(crate) fn to_wire(self) -> u8 {
        match self {
            Self::Unsupported => 1,
            Self::SetupFailed => 2,
            Self::SandboxFailed => 3,
        }
    }

    pub(crate) fn from_wire(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Unsupported),
            2 => Some(Self::SetupFailed),
            3 => Some(Self::SandboxFailed),
            _ => None,
        }
    }
}

/// Typed outcome of draining a [`TraceHandle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TraceOutcome {
    /// Tracing was not requested (`None` or `ReadPatchMode::Off`).
    Off,
    /// Trace completed cleanly with all observed events.
    Captured {
        /// Tracing backend used.
        backend: ReadPatchBackend,
        /// Deduplicated raw events in observation order.
        events: Vec<RawTraceEvent>,
        /// How often the kernel stopped a traced process.
        stops: u64,
    },
    /// Trace exceeded a cap (`MAX_TRACE_*`) and discarded completeness.
    Truncated {
        /// Tracing backend used.
        backend: ReadPatchBackend,
        /// Truncation reason tag.
        reason: String,
    },
    /// Target ran without active tracing (e.g. `Auto` fallback).
    Untraced {
        /// Backend (`Unsupported` or `SeccompTraceV1` on foreign ABI).
        backend: ReadPatchBackend,
        /// Human-readable reason.
        reason: String,
    },
    /// Supervisor failed before target execution under `Require` (or unexpected OS error).
    SetupError {
        /// Failure category.
        kind: TraceSetupErrorKind,
        /// OS errno (`0` when synthetic).
        errno: i32,
        /// Failure detail.
        reason: String,
    },
    /// Trace pipe closed prematurely without a terminal `XQT1` footer.
    Aborted {
        /// Abort detail.
        reason: String,
    },
}

/// Request attached to [`crate::SupervisedCommand`] to enable ReadPatch tracing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceRequest {
    /// Requested enforcement mode.
    pub mode: ReadPatchMode,
    /// When true (test suite execution), sense unexpected writes, network
    /// socket/connect/bind/sendto/sendmsg attempts, and nondeterministic host
    /// probes in addition to ReadPatch reads.
    pub sense_impurities: bool,
}

enum TraceSource {
    #[cfg_attr(
        not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )),
        allow(dead_code)
    )]
    Pipe(File),
    Immediate(TraceOutcome),
}

/// Owned handle to the parent's read end of a trace pipe (or an immediate outcome).
pub struct TraceHandle {
    source: TraceSource,
}

impl TraceHandle {
    /// A handle that immediately yields [`TraceOutcome::Off`].
    pub fn off() -> Self {
        Self {
            source: TraceSource::Immediate(TraceOutcome::Off),
        }
    }

    /// A handle that immediately yields `outcome`.
    pub fn immediate(outcome: TraceOutcome) -> Self {
        Self {
            source: TraceSource::Immediate(outcome),
        }
    }

    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn pipe(file: File) -> Self {
        Self {
            source: TraceSource::Pipe(file),
        }
    }

    /// Drain the trace pipe to EOF and decode `XQT1` frames into a [`TraceOutcome`].
    pub fn collect(self) -> TraceOutcome {
        match self.source {
            TraceSource::Immediate(outcome) => outcome,
            TraceSource::Pipe(file) => decode_trace_reader(file),
        }
    }
}

/// Probe runtime read-patch tracing support on this host (cached via `OnceLock`).
pub fn probe_read_patch() -> ReadPatchProbe {
    static PROBE: OnceLock<ReadPatchProbe> = OnceLock::new();
    PROBE.get_or_init(crate::sys::probe_read_patch).clone()
}

fn drain_to_eof<R: Read>(mut reader: R) {
    let _ = io::copy(&mut reader, &mut io::sink());
}

fn read_u16_le<R: Read>(reader: &mut R, total: &mut usize) -> io::Result<u16> {
    let mut buf = [0u8; 2];
    reader.read_exact(&mut buf)?;
    *total += 2;
    Ok(u16::from_le_bytes(buf))
}

fn read_u32_le<R: Read>(reader: &mut R, total: &mut usize) -> io::Result<u32> {
    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf)?;
    *total += 4;
    Ok(u32::from_le_bytes(buf))
}

fn read_i32_le<R: Read>(reader: &mut R, total: &mut usize) -> io::Result<i32> {
    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf)?;
    *total += 4;
    Ok(i32::from_le_bytes(buf))
}

fn read_reason<R: Read>(reader: &mut R, total: &mut usize) -> Result<String, TraceOutcome> {
    let len = read_u16_le(reader, total).map_err(|_| TraceOutcome::Aborted {
        reason: "truncated trace footer length".to_string(),
    })? as usize;
    if *total + len > MAX_TRACE_PIPE_BYTES {
        return Err(TraceOutcome::Truncated {
            backend: ReadPatchBackend::SeccompTraceV1,
            reason: "pipe_byte_cap".to_string(),
        });
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|_| TraceOutcome::Aborted {
            reason: "truncated trace footer payload".to_string(),
        })?;
    *total += len;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub(crate) fn decode_trace_reader<R: Read>(mut reader: R) -> TraceOutcome {
    let mut magic = [0u8; 4];
    match reader.read_exact(&mut magic) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
            return TraceOutcome::Aborted {
                reason: "trace stream closed before XQT1 magic".to_string(),
            };
        }
        Err(err) => {
            return TraceOutcome::Aborted {
                reason: format!("trace stream read error: {err}"),
            };
        }
    }
    if &magic != TRACE_MAGIC {
        drain_to_eof(reader);
        return TraceOutcome::Aborted {
            reason: "invalid trace stream magic".to_string(),
        };
    }

    let mut total_bytes = 4usize;
    let mut events = Vec::new();
    let mut local_truncated: Option<String> = None;

    loop {
        let mut tag_buf = [0u8; 1];
        match reader.read_exact(&mut tag_buf) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                return TraceOutcome::Aborted {
                    reason: "trace stream ended without terminal footer".to_string(),
                };
            }
            Err(err) => {
                return TraceOutcome::Aborted {
                    reason: format!("trace stream read error: {err}"),
                };
            }
        }
        total_bytes += 1;
        if total_bytes > MAX_TRACE_PIPE_BYTES {
            drain_to_eof(reader);
            return TraceOutcome::Truncated {
                backend: ReadPatchBackend::SeccompTraceV1,
                reason: "pipe_byte_cap".to_string(),
            };
        }

        let tag = tag_buf[0];
        match tag {
            TAG_PATH | TAG_DIR | TAG_WRITE_CREATE | TAG_WRITE_MUTATION | TAG_NET_ATTEMPT
            | TAG_NONDET_PROBE | TAG_VANISHED | TAG_OPAQUE | TAG_CONTENT => {
                let len = match read_u32_le(&mut reader, &mut total_bytes) {
                    Ok(len) => len as usize,
                    Err(_) => {
                        return TraceOutcome::Aborted {
                            reason: "truncated trace event length".to_string(),
                        };
                    }
                };
                if len == 0 || len > MAX_TRACE_PATH_BYTES {
                    drain_to_eof(reader);
                    return TraceOutcome::Aborted {
                        reason: format!("invalid trace event path length {len}"),
                    };
                }
                if total_bytes + len > MAX_TRACE_PIPE_BYTES {
                    drain_to_eof(reader);
                    return TraceOutcome::Truncated {
                        backend: ReadPatchBackend::SeccompTraceV1,
                        reason: "pipe_byte_cap".to_string(),
                    };
                }
                let mut abs_path = vec![0u8; len];
                if reader.read_exact(&mut abs_path).is_err() {
                    return TraceOutcome::Aborted {
                        reason: "truncated trace event payload".to_string(),
                    };
                }
                total_bytes += len;
                if local_truncated.is_none() {
                    if events.len() >= MAX_TRACE_EVENTS_RAW {
                        local_truncated = Some("raw_event_cap".to_string());
                        events.clear();
                    } else {
                        let kind = match tag {
                            TAG_PATH => RawTraceKind::Path,
                            TAG_DIR => RawTraceKind::Dir,
                            TAG_WRITE_CREATE => RawTraceKind::WriteCreate,
                            TAG_WRITE_MUTATION => RawTraceKind::WriteMutation,
                            TAG_NET_ATTEMPT => RawTraceKind::NetAttempt,
                            TAG_VANISHED => RawTraceKind::Vanished,
                            TAG_OPAQUE => RawTraceKind::Opaque,
                            TAG_CONTENT => RawTraceKind::Content,
                            _ => RawTraceKind::NondetProbe,
                        };
                        events.push(RawTraceEvent { kind, abs_path });
                    }
                }
            }
            FOOTER_OK => {
                let mut stops = [0u8; 8];
                let counted = reader.read_exact(&mut stops).is_ok();
                drain_to_eof(reader);
                if let Some(reason) = local_truncated {
                    return TraceOutcome::Truncated {
                        backend: ReadPatchBackend::SeccompTraceV1,
                        reason,
                    };
                }
                return TraceOutcome::Captured {
                    backend: ReadPatchBackend::SeccompTraceV1,
                    events,
                    stops: if counted {
                        u64::from_le_bytes(stops)
                    } else {
                        0
                    },
                };
            }
            FOOTER_TRUNCATED => {
                let outcome = match read_reason(&mut reader, &mut total_bytes) {
                    Ok(reason) => TraceOutcome::Truncated {
                        backend: ReadPatchBackend::SeccompTraceV1,
                        reason,
                    },
                    Err(err_outcome) => err_outcome,
                };
                drain_to_eof(reader);
                return outcome;
            }
            FOOTER_UNTRACED => {
                let errno = match read_i32_le(&mut reader, &mut total_bytes) {
                    Ok(e) => e,
                    Err(_) => {
                        drain_to_eof(reader);
                        return TraceOutcome::Aborted {
                            reason: "truncated untraced footer errno".to_string(),
                        };
                    }
                };
                let outcome = match read_reason(&mut reader, &mut total_bytes) {
                    Ok(reason) => {
                        let backend = if errno == 0 {
                            ReadPatchBackend::SeccompTraceV1
                        } else {
                            ReadPatchBackend::Unsupported
                        };
                        TraceOutcome::Untraced { backend, reason }
                    }
                    Err(err_outcome) => err_outcome,
                };
                drain_to_eof(reader);
                return outcome;
            }
            FOOTER_SETUP_ERROR => {
                let mut kind_buf = [0u8; 1];
                if reader.read_exact(&mut kind_buf).is_err() {
                    drain_to_eof(reader);
                    return TraceOutcome::Aborted {
                        reason: "truncated setup error footer kind".to_string(),
                    };
                }
                total_bytes += 1;
                let Some(kind) = TraceSetupErrorKind::from_wire(kind_buf[0]) else {
                    drain_to_eof(reader);
                    return TraceOutcome::Aborted {
                        reason: format!("unknown trace setup error kind {}", kind_buf[0]),
                    };
                };
                let errno = match read_i32_le(&mut reader, &mut total_bytes) {
                    Ok(e) => e,
                    Err(_) => {
                        drain_to_eof(reader);
                        return TraceOutcome::Aborted {
                            reason: "truncated setup error footer errno".to_string(),
                        };
                    }
                };
                let outcome = match read_reason(&mut reader, &mut total_bytes) {
                    Ok(reason) => TraceOutcome::SetupError {
                        kind,
                        errno,
                        reason,
                    },
                    Err(err_outcome) => err_outcome,
                };
                drain_to_eof(reader);
                return outcome;
            }
            other => {
                drain_to_eof(reader);
                return TraceOutcome::Aborted {
                    reason: format!("unknown XQT1 frame tag 0x{other:02x}"),
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn push_event(buf: &mut Vec<u8>, tag: u8, path: &[u8]) {
        buf.push(tag);
        buf.extend_from_slice(&(path.len() as u32).to_le_bytes());
        buf.extend_from_slice(path);
    }

    #[test]
    fn mode_and_status_roundtrip() {
        for (raw, mode) in [
            ("auto", ReadPatchMode::Auto),
            ("require", ReadPatchMode::Require),
            ("off", ReadPatchMode::Off),
        ] {
            assert_eq!(ReadPatchMode::parse(raw), Some(mode));
            assert_eq!(mode.as_str(), raw);
        }
        assert_eq!(ReadPatchMode::parse("invalid"), None);

        for (raw, status) in [
            ("verified", ReadPatchStatus::Verified),
            ("confined", ReadPatchStatus::Confined),
            ("untraced", ReadPatchStatus::Untraced),
            ("truncated", ReadPatchStatus::Truncated),
            ("off", ReadPatchStatus::Off),
        ] {
            assert_eq!(ReadPatchStatus::parse(raw), Some(status));
            assert_eq!(status.as_str(), raw);
        }
        assert_eq!(ReadPatchStatus::parse(""), None);

        for (raw, backend) in [
            ("seccomp-trace-v1", ReadPatchBackend::SeccompTraceV1),
            ("confined-seatbelt-v1", ReadPatchBackend::ConfinedSeatbeltV1),
            ("unsupported", ReadPatchBackend::Unsupported),
            ("off", ReadPatchBackend::Off),
        ] {
            assert_eq!(backend.label(), raw);
        }
    }

    #[test]
    fn xqt1_decode_captured_and_footers() {
        let mut stream = Vec::from(*TRACE_MAGIC);
        push_event(&mut stream, TAG_PATH, b"/work/a.txt");
        push_event(&mut stream, TAG_DIR, b"/work/dir");
        push_event(&mut stream, TAG_WRITE_CREATE, b"/work/out/res.txt");
        push_event(&mut stream, TAG_WRITE_MUTATION, b"/work/mut.txt");
        push_event(&mut stream, TAG_NET_ATTEMPT, b"socket:af_inet");
        push_event(&mut stream, TAG_NONDET_PROBE, b"io_uring");
        push_event(&mut stream, TAG_VANISHED, b"/work/gone.txt");
        push_event(&mut stream, TAG_OPAQUE, b"mount");
        push_event(&mut stream, TAG_CONTENT, b"/work/out/old.txt");
        stream.push(FOOTER_OK);
        stream.extend_from_slice(&7u64.to_le_bytes());
        assert_eq!(
            decode_trace_reader(Cursor::new(stream)),
            TraceOutcome::Captured {
                backend: ReadPatchBackend::SeccompTraceV1,
                stops: 7,
                events: vec![
                    RawTraceEvent {
                        kind: RawTraceKind::Path,
                        abs_path: b"/work/a.txt".to_vec(),
                    },
                    RawTraceEvent {
                        kind: RawTraceKind::Dir,
                        abs_path: b"/work/dir".to_vec(),
                    },
                    RawTraceEvent {
                        kind: RawTraceKind::WriteCreate,
                        abs_path: b"/work/out/res.txt".to_vec(),
                    },
                    RawTraceEvent {
                        kind: RawTraceKind::WriteMutation,
                        abs_path: b"/work/mut.txt".to_vec(),
                    },
                    RawTraceEvent {
                        kind: RawTraceKind::NetAttempt,
                        abs_path: b"socket:af_inet".to_vec(),
                    },
                    RawTraceEvent {
                        kind: RawTraceKind::NondetProbe,
                        abs_path: b"io_uring".to_vec(),
                    },
                    RawTraceEvent {
                        kind: RawTraceKind::Vanished,
                        abs_path: b"/work/gone.txt".to_vec(),
                    },
                    RawTraceEvent {
                        kind: RawTraceKind::Opaque,
                        abs_path: b"mount".to_vec(),
                    },
                    RawTraceEvent {
                        kind: RawTraceKind::Content,
                        abs_path: b"/work/out/old.txt".to_vec(),
                    },
                ],
            }
        );

        let mut trunc = Vec::from(*TRACE_MAGIC);
        push_event(&mut trunc, TAG_PATH, b"/work/a.txt");
        trunc.push(FOOTER_TRUNCATED);
        trunc.extend_from_slice(&(13u16).to_le_bytes());
        trunc.extend_from_slice(b"raw_event_cap");
        assert_eq!(
            decode_trace_reader(Cursor::new(trunc)),
            TraceOutcome::Truncated {
                backend: ReadPatchBackend::SeccompTraceV1,
                reason: "raw_event_cap".to_string(),
            }
        );

        let mut untraced_enosys = Vec::from(*TRACE_MAGIC);
        untraced_enosys.push(FOOTER_UNTRACED);
        untraced_enosys.extend_from_slice(&38i32.to_le_bytes());
        untraced_enosys.extend_from_slice(&(6u16).to_le_bytes());
        untraced_enosys.extend_from_slice(b"ptrace");
        assert_eq!(
            decode_trace_reader(Cursor::new(untraced_enosys)),
            TraceOutcome::Untraced {
                backend: ReadPatchBackend::Unsupported,
                reason: "ptrace".to_string(),
            }
        );

        let mut untraced_abi = Vec::from(*TRACE_MAGIC);
        untraced_abi.push(FOOTER_UNTRACED);
        untraced_abi.extend_from_slice(&0i32.to_le_bytes());
        untraced_abi.extend_from_slice(&(11u16).to_le_bytes());
        untraced_abi.extend_from_slice(b"foreign_abi");
        assert_eq!(
            decode_trace_reader(Cursor::new(untraced_abi)),
            TraceOutcome::Untraced {
                backend: ReadPatchBackend::SeccompTraceV1,
                reason: "foreign_abi".to_string(),
            }
        );

        let mut setup_err = Vec::from(*TRACE_MAGIC);
        setup_err.push(FOOTER_SETUP_ERROR);
        setup_err.push(TraceSetupErrorKind::SandboxFailed.to_wire());
        setup_err.extend_from_slice(&1i32.to_le_bytes());
        setup_err.extend_from_slice(&(8u16).to_le_bytes());
        setup_err.extend_from_slice(b"landlock");
        assert_eq!(
            decode_trace_reader(Cursor::new(setup_err)),
            TraceOutcome::SetupError {
                kind: TraceSetupErrorKind::SandboxFailed,
                errno: 1,
                reason: "landlock".to_string(),
            }
        );
    }

    #[test]
    fn xqt1_decode_aborts_on_missing_footer_or_bad_magic() {
        assert!(matches!(
            decode_trace_reader(Cursor::new(b"" as &[u8])),
            TraceOutcome::Aborted { .. }
        ));
        assert!(matches!(
            decode_trace_reader(Cursor::new(b"BAD!" as &[u8])),
            TraceOutcome::Aborted { .. }
        ));
        let mut partial = Vec::from(*TRACE_MAGIC);
        push_event(&mut partial, TAG_PATH, b"/work/a");
        assert!(matches!(
            decode_trace_reader(Cursor::new(partial)),
            TraceOutcome::Aborted { .. }
        ));
    }

    #[test]
    fn probe_read_patch_runs_in_libtest() {
        let probe = probe_read_patch();
        assert!(!probe.detail.is_empty());
        #[cfg(not(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        assert_eq!(probe.backend, ReadPatchBackend::Unsupported);
    }
}
