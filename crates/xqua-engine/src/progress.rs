//! Pure-ASCII, newline-delimited stderr progress reporting for fetch, vendor,
//! and native engine builds.
//!
//! Progress output is strictly non-fatal presentation on `stderr` only:
//! zero ANSI escape sequences, zero `\r` cursor manipulation, zero `stdout`
//! writes, and broken stderr pipes latch silently without affecting exit codes.

use std::{
    io::{self, Write},
    sync::Mutex,
};

use xqua_bridge::{VendorPhase, VendorProgress};
use xqua_fetch::FetchProgress;
use xqua_os::Clock;

use crate::graph::UnitMode;

/// Requested CLI progress mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProgressMode {
    /// Automatically emit progress on stderr unless `--json` is active.
    #[default]
    Auto,
    /// Always emit newline-delimited progress on stderr (unless `-q`/`--quiet`).
    Plain,
    /// Suppress all progress output.
    Off,
}

impl ProgressMode {
    /// Parse `auto`, `plain`, or `off`.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(Self::Auto),
            "plain" => Some(Self::Plain),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Resolved runtime progress behavior (zero illegal states).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgressLevel {
    /// Progress output completely disabled.
    Off,
    /// Pure-ASCII newline-delimited lines on stderr with a monotonic throttle.
    Line {
        /// Minimum nanoseconds between throttled phase progress lines.
        throttle_ns: u64,
    },
}

/// Default phase throttle when stderr is a terminal (250 ms).
pub const TTY_THROTTLE_NS: u64 = 250_000_000;
/// Default phase throttle for non-TTY stderr and `--progress=plain` (1000 ms).
pub const PLAIN_THROTTLE_NS: u64 = 1_000_000_000;

/// Total resolution function from CLI flags and terminal state.
pub fn resolve_progress_level(
    mode: ProgressMode,
    quiet: bool,
    json: bool,
    stderr_is_tty: bool,
) -> ProgressLevel {
    if quiet || mode == ProgressMode::Off {
        return ProgressLevel::Off;
    }
    match mode {
        ProgressMode::Off => ProgressLevel::Off,
        ProgressMode::Plain => ProgressLevel::Line {
            throttle_ns: PLAIN_THROTTLE_NS,
        },
        ProgressMode::Auto => {
            if json {
                ProgressLevel::Off
            } else if stderr_is_tty {
                ProgressLevel::Line {
                    throttle_ns: TTY_THROTTLE_NS,
                }
            } else {
                ProgressLevel::Line {
                    throttle_ns: PLAIN_THROTTLE_NS,
                }
            }
        }
    }
}

/// Display metadata for one build unit.
#[derive(Clone, Copy, Debug)]
pub(crate) struct UnitDisplay<'a> {
    pub(crate) name: &'a str,
    pub(crate) version: &'a str,
    pub(crate) target_kind: &'a str,
    pub(crate) host_only: bool,
    pub(crate) mode: UnitMode,
}

/// Terminal outcome of one dispatched build unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UnitOutcome<'a> {
    Ok,
    Cached,
    FailedExit(i32),
    FailedSignal(i32),
    FailedCode(&'a str),
    Cancelled,
}

fn format_duration_ms(ms: u64) -> String {
    let secs = ms / 1000;
    let hundredths = (ms % 1000) / 10;
    format!("{secs}.{hundredths:02}s")
}

/// Single-owner progress emitter writing pure ASCII lines to `W`.
pub struct ProgressReporter<'c, W: Write> {
    level: ProgressLevel,
    clock: &'c dyn Clock,
    writer: W,
    broken: bool,
    fetch_last_ns: u64,
    vendor_last_ns: u64,
    verify_last_ns: u64,
    verify_emitted: bool,
}

impl<'c> ProgressReporter<'c, io::Stderr> {
    /// Construct a reporter writing directly to `std::io::stderr()`.
    pub fn stderr(level: ProgressLevel, clock: &'c dyn Clock) -> Self {
        Self::with_writer(level, clock, io::stderr())
    }
}

impl<'c, W: Write> ProgressReporter<'c, W> {
    /// Construct a reporter writing to an arbitrary `Write` sink.
    pub fn with_writer(level: ProgressLevel, clock: &'c dyn Clock, writer: W) -> Self {
        Self {
            level,
            clock,
            writer,
            broken: false,
            fetch_last_ns: 0,
            vendor_last_ns: 0,
            verify_last_ns: 0,
            verify_emitted: false,
        }
    }

    fn throttle_ns(&self) -> Option<u64> {
        match self.level {
            ProgressLevel::Off => None,
            ProgressLevel::Line { throttle_ns } => Some(throttle_ns),
        }
    }

    fn write_line(&mut self, line: &str) {
        if self.broken || self.level == ProgressLevel::Off {
            return;
        }
        if let Err(err) = writeln!(self.writer, "{line}").and_then(|()| self.writer.flush())
            && err.kind() == io::ErrorKind::BrokenPipe
        {
            self.broken = true;
        }
    }

    /// Handle one `xqua fetch` progress snapshot.
    pub fn on_fetch(&mut self, ev: FetchProgress<'_>) {
        let Some(throttle_ns) = self.throttle_ns() else {
            return;
        };
        if ev.finished {
            let elapsed = format_duration_ms(ev.elapsed_ms);
            self.write_line(&format!(
                "{:>12} {} crates in {elapsed}",
                "Fetched", ev.total
            ));
            return;
        }
        let now = self.clock.mono_ns();
        if ev.done == 0 {
            self.fetch_last_ns = now;
            self.write_line(&format!("{:>12} [0/{}] crates", "Fetching", ev.total));
        } else if now.saturating_sub(self.fetch_last_ns) >= throttle_ns {
            self.fetch_last_ns = now;
            let label = ev.crate_label.unwrap_or("");
            self.write_line(&format!(
                "{:>12} [{}/{}] {label}",
                "Fetching", ev.done, ev.total
            ));
        }
    }

    /// Handle one vendor verification or materialization progress snapshot.
    pub fn on_vendor(&mut self, ev: VendorProgress<'_>) {
        let Some(throttle_ns) = self.throttle_ns() else {
            return;
        };
        let now = self.clock.mono_ns();
        match ev.phase {
            VendorPhase::Materializing => {
                self.verify_emitted = false;
                if ev.finished {
                    let elapsed = format_duration_ms(ev.elapsed_ms);
                    self.write_line(&format!(
                        "{:>12} {} crates in {elapsed}",
                        "Vendored", ev.total
                    ));
                } else if ev.done == 0 {
                    self.vendor_last_ns = now;
                    self.write_line(&format!("{:>12} [0/{}] crates", "Vendoring", ev.total));
                } else if now.saturating_sub(self.vendor_last_ns) >= throttle_ns {
                    self.vendor_last_ns = now;
                    let label = ev.crate_label.unwrap_or("");
                    self.write_line(&format!(
                        "{:>12} [{}/{}] {label}",
                        "Vendoring", ev.done, ev.total
                    ));
                }
            }
            VendorPhase::Verifying => {
                if ev.finished {
                    if self.verify_emitted {
                        self.verify_emitted = false;
                        let elapsed = format_duration_ms(ev.elapsed_ms);
                        self.write_line(&format!(
                            "{:>12} vendor ({} files) in {elapsed}",
                            "Verified", ev.total
                        ));
                    }
                } else if ev.elapsed_ms.saturating_mul(1_000_000) >= throttle_ns
                    && (!self.verify_emitted
                        || now.saturating_sub(self.verify_last_ns) >= throttle_ns)
                {
                    self.verify_emitted = true;
                    self.verify_last_ns = now;
                    self.write_line(&format!(
                        "{:>12} vendor [{}/{} files]",
                        "Verifying", ev.done, ev.total
                    ));
                }
            }
        }
    }

    /// Emit a unit start line right before dispatching a local execution job.
    pub(crate) fn on_unit_start(&mut self, done: usize, total: usize, u: UnitDisplay<'_>) {
        if self.level == ProgressLevel::Off {
            return;
        }
        let verb = match u.mode {
            UnitMode::Build => "Compiling",
            UnitMode::Check => "Checking",
            UnitMode::Clippy => "Clipping",
            UnitMode::Run => "Running",
        };
        let side = if u.host_only { "host" } else { "normal" };
        self.write_line(&format!(
            "{verb:>12} [{done}/{total}] {} {} ({}, {side})",
            u.name, u.version, u.target_kind
        ));
    }

    /// Emit a unit finish line after a terminal transition.
    pub(crate) fn on_unit_finish(
        &mut self,
        done: usize,
        total: usize,
        u: UnitDisplay<'_>,
        outcome: UnitOutcome<'_>,
        duration_ms: u64,
    ) {
        if self.level == ProgressLevel::Off {
            return;
        }
        let side = if u.host_only { "host" } else { "normal" };
        let elapsed = format_duration_ms(duration_ms);
        let line = match outcome {
            UnitOutcome::Ok => {
                let verb = match u.mode {
                    UnitMode::Build => "Compiled",
                    UnitMode::Check => "Checked",
                    UnitMode::Clippy => "Clipped",
                    UnitMode::Run => "Ran",
                };
                format!(
                    "{verb:>12} [{done}/{total}] {} {} ({}, {side}) {elapsed}",
                    u.name, u.version, u.target_kind
                )
            }
            UnitOutcome::Cached => format!(
                "{:>12} [{done}/{total}] {} {} ({}, {side}) {elapsed}",
                "Cached", u.name, u.version, u.target_kind
            ),
            UnitOutcome::FailedExit(code) => format!(
                "{:>12} [{done}/{total}] {} {} ({}, {side}) exit={code} {elapsed}",
                "Failed", u.name, u.version, u.target_kind
            ),
            UnitOutcome::FailedSignal(sig) => format!(
                "{:>12} [{done}/{total}] {} {} ({}, {side}) signal={sig} {elapsed}",
                "Failed", u.name, u.version, u.target_kind
            ),
            UnitOutcome::FailedCode(code) => format!(
                "{:>12} [{done}/{total}] {} {} ({}, {side}) error={code} {elapsed}",
                "Failed", u.name, u.version, u.target_kind
            ),
            UnitOutcome::Cancelled => format!(
                "{:>12} [{done}/{total}] {} {} ({}, {side}) {elapsed}",
                "Cancelled", u.name, u.version, u.target_kind
            ),
        };
        self.write_line(&line);
    }

    /// Emit the final build summary line after uplift and before test execution.
    pub(crate) fn on_build_finished(
        &mut self,
        profile: &str,
        compiled: usize,
        cached: usize,
        fresh: usize,
        elapsed_ms: u64,
    ) {
        if self.level == ProgressLevel::Off {
            return;
        }
        let elapsed = format_duration_ms(elapsed_ms);
        self.write_line(&format!(
            "{:>12} {profile} [{compiled} compiled, {cached} cached, {fresh} fresh] in {elapsed}",
            "Finished"
        ));
    }
}

/// Thread-safe wrapper around [`ProgressReporter`] for parallel fetch and
/// vendor callbacks. Never interacts with ranked file locks.
pub struct SyncProgressReporter<'c> {
    inner: Mutex<ProgressReporter<'c, io::Stderr>>,
}

impl<'c> SyncProgressReporter<'c> {
    /// Construct a thread-safe stderr reporter.
    pub fn stderr(level: ProgressLevel, clock: &'c dyn Clock) -> Self {
        Self {
            inner: Mutex::new(ProgressReporter::stderr(level, clock)),
        }
    }

    /// Forward a fetch progress event under the presentation mutex.
    pub fn on_fetch(&self, ev: FetchProgress<'_>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.on_fetch(ev);
        }
    }

    /// Forward a vendor progress event under the presentation mutex.
    pub fn on_vendor(&self, ev: VendorProgress<'_>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.on_vendor(ev);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    use super::*;

    struct MockClock {
        mono_ns: AtomicU64,
    }

    impl MockClock {
        fn new(ns: u64) -> Self {
            Self {
                mono_ns: AtomicU64::new(ns),
            }
        }

        fn set(&self, ns: u64) {
            self.mono_ns.store(ns, Ordering::SeqCst);
        }
    }

    impl Clock for MockClock {
        fn mono_ns(&self) -> u64 {
            self.mono_ns.load(Ordering::SeqCst)
        }

        fn wall_ms(&self) -> u64 {
            0
        }
    }

    #[test]
    fn test_resolve_progress_level_matrix() {
        let modes = [ProgressMode::Auto, ProgressMode::Plain, ProgressMode::Off];
        for mode in modes {
            for quiet in [false, true] {
                for json in [false, true] {
                    for tty in [false, true] {
                        let got = resolve_progress_level(mode, quiet, json, tty);
                        let want = if quiet || mode == ProgressMode::Off {
                            ProgressLevel::Off
                        } else if mode == ProgressMode::Plain {
                            ProgressLevel::Line {
                                throttle_ns: PLAIN_THROTTLE_NS,
                            }
                        } else if json {
                            ProgressLevel::Off
                        } else if tty {
                            ProgressLevel::Line {
                                throttle_ns: TTY_THROTTLE_NS,
                            }
                        } else {
                            ProgressLevel::Line {
                                throttle_ns: PLAIN_THROTTLE_NS,
                            }
                        };
                        assert_eq!(
                            got, want,
                            "mode={mode:?} quiet={quiet} json={json} tty={tty}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn test_progress_formatting_and_throttling() {
        let clock = MockClock::new(10_000_000_000);
        let level = ProgressLevel::Line {
            throttle_ns: PLAIN_THROTTLE_NS,
        };
        let mut reporter = ProgressReporter::with_writer(level, &clock, Vec::<u8>::new());

        // Fetch: start, suppressed intermediate (500ms), emitted intermediate (1000ms), finish.
        reporter.on_fetch(FetchProgress {
            done: 0,
            total: 3,
            crate_label: None,
            elapsed_ms: 0,
            finished: false,
        });
        clock.set(10_500_000_000);
        reporter.on_fetch(FetchProgress {
            done: 1,
            total: 3,
            crate_label: Some("alpha 1.0.0"),
            elapsed_ms: 500,
            finished: false,
        });
        clock.set(11_000_000_000);
        reporter.on_fetch(FetchProgress {
            done: 2,
            total: 3,
            crate_label: Some("beta 2.0.0"),
            elapsed_ms: 1000,
            finished: false,
        });
        reporter.on_fetch(FetchProgress {
            done: 3,
            total: 3,
            crate_label: None,
            elapsed_ms: 4210,
            finished: true,
        });

        // Vendor materialize: start, suppressed intermediate, emitted intermediate, finish.
        clock.set(20_000_000_000);
        reporter.on_vendor(VendorProgress {
            phase: VendorPhase::Materializing,
            done: 0,
            total: 2,
            crate_label: None,
            elapsed_ms: 0,
            finished: false,
        });
        clock.set(20_200_000_000);
        reporter.on_vendor(VendorProgress {
            phase: VendorPhase::Materializing,
            done: 1,
            total: 2,
            crate_label: Some("alpha-1.0.0"),
            elapsed_ms: 200,
            finished: false,
        });
        clock.set(21_000_000_000);
        reporter.on_vendor(VendorProgress {
            phase: VendorPhase::Materializing,
            done: 2,
            total: 2,
            crate_label: Some("beta-2.0.0"),
            elapsed_ms: 1000,
            finished: false,
        });
        reporter.on_vendor(VendorProgress {
            phase: VendorPhase::Materializing,
            done: 2,
            total: 2,
            crate_label: None,
            elapsed_ms: 1250,
            finished: true,
        });

        // Vendor verify under throttle emits zero lines (neither intermediate nor finish).
        clock.set(30_000_000_000);
        reporter.on_vendor(VendorProgress {
            phase: VendorPhase::Verifying,
            done: 64,
            total: 100,
            crate_label: None,
            elapsed_ms: 300,
            finished: false,
        });
        reporter.on_vendor(VendorProgress {
            phase: VendorPhase::Verifying,
            done: 100,
            total: 100,
            crate_label: None,
            elapsed_ms: 400,
            finished: true,
        });

        // Vendor verify exceeding throttle emits intermediate + finish.
        clock.set(40_000_000_000);
        reporter.on_vendor(VendorProgress {
            phase: VendorPhase::Verifying,
            done: 64,
            total: 128,
            crate_label: None,
            elapsed_ms: 1100,
            finished: false,
        });
        clock.set(40_500_000_000);
        reporter.on_vendor(VendorProgress {
            phase: VendorPhase::Verifying,
            done: 128,
            total: 128,
            crate_label: None,
            elapsed_ms: 1600,
            finished: false,
        });
        reporter.on_vendor(VendorProgress {
            phase: VendorPhase::Verifying,
            done: 128,
            total: 128,
            crate_label: None,
            elapsed_ms: 1750,
            finished: true,
        });

        // Unit start + finish across modes, sides, and outcomes.
        let lib_u = UnitDisplay {
            name: "core",
            version: "0.1.0",
            target_kind: "lib",
            host_only: false,
            mode: UnitMode::Build,
        };
        let proc_u = UnitDisplay {
            name: "macros",
            version: "0.2.0",
            target_kind: "proc-macro",
            host_only: true,
            mode: UnitMode::Check,
        };
        let clippy_u = UnitDisplay {
            name: "app",
            version: "0.3.0",
            target_kind: "bin app",
            host_only: false,
            mode: UnitMode::Clippy,
        };
        let run_u = UnitDisplay {
            name: "sys",
            version: "0.4.0",
            target_kind: "build-script run",
            host_only: true,
            mode: UnitMode::Run,
        };

        reporter.on_unit_start(0, 4, lib_u);
        reporter.on_unit_finish(1, 4, lib_u, UnitOutcome::Ok, 1230);
        reporter.on_unit_start(1, 4, proc_u);
        reporter.on_unit_finish(2, 4, proc_u, UnitOutcome::Ok, 45);
        reporter.on_unit_start(2, 4, clippy_u);
        reporter.on_unit_finish(3, 4, clippy_u, UnitOutcome::Ok, 500);
        reporter.on_unit_start(3, 4, run_u);
        reporter.on_unit_finish(4, 4, run_u, UnitOutcome::Ok, 90);
        reporter.on_unit_finish(4, 4, lib_u, UnitOutcome::Cached, 12);
        reporter.on_unit_finish(4, 4, lib_u, UnitOutcome::FailedExit(1), 80);
        reporter.on_unit_finish(4, 4, lib_u, UnitOutcome::FailedSignal(9), 20);
        reporter.on_unit_finish(4, 4, lib_u, UnitOutcome::FailedCode("sandbox.denied"), 5);
        reporter.on_unit_finish(4, 4, lib_u, UnitOutcome::Cancelled, 15);
        reporter.on_build_finished("dev", 3, 1, 2, 2345);

        let raw = reporter.writer;
        assert!(
            raw.iter().all(|&b| b <= 0x7f && b != b'\r' && b != 0x1b),
            "progress output must be pure ASCII without CR or ANSI escapes"
        );
        let text = String::from_utf8(raw).expect("utf8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines,
            vec![
                "    Fetching [0/3] crates",
                "    Fetching [2/3] beta 2.0.0",
                "     Fetched 3 crates in 4.21s",
                "   Vendoring [0/2] crates",
                "   Vendoring [2/2] beta-2.0.0",
                "    Vendored 2 crates in 1.25s",
                "   Verifying vendor [64/128 files]",
                "    Verified vendor (128 files) in 1.75s",
                "   Compiling [0/4] core 0.1.0 (lib, normal)",
                "    Compiled [1/4] core 0.1.0 (lib, normal) 1.23s",
                "    Checking [1/4] macros 0.2.0 (proc-macro, host)",
                "     Checked [2/4] macros 0.2.0 (proc-macro, host) 0.04s",
                "    Clipping [2/4] app 0.3.0 (bin app, normal)",
                "     Clipped [3/4] app 0.3.0 (bin app, normal) 0.50s",
                "     Running [3/4] sys 0.4.0 (build-script run, host)",
                "         Ran [4/4] sys 0.4.0 (build-script run, host) 0.09s",
                "      Cached [4/4] core 0.1.0 (lib, normal) 0.01s",
                "      Failed [4/4] core 0.1.0 (lib, normal) exit=1 0.08s",
                "      Failed [4/4] core 0.1.0 (lib, normal) signal=9 0.02s",
                "      Failed [4/4] core 0.1.0 (lib, normal) error=sandbox.denied 0.00s",
                "   Cancelled [4/4] core 0.1.0 (lib, normal) 0.01s",
                "    Finished dev [3 compiled, 1 cached, 2 fresh] in 2.34s",
            ]
        );
    }

    struct BrokenPipeWriter {
        writes: AtomicUsize,
    }

    impl Write for BrokenPipeWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            self.writes.fetch_add(1, Ordering::SeqCst);
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_progress_broken_pipe_latches_without_panic() {
        let clock = MockClock::new(0);
        let level = ProgressLevel::Line {
            throttle_ns: PLAIN_THROTTLE_NS,
        };
        let writer = BrokenPipeWriter {
            writes: AtomicUsize::new(0),
        };
        let mut reporter = ProgressReporter::with_writer(level, &clock, writer);
        let u = UnitDisplay {
            name: "core",
            version: "0.1.0",
            target_kind: "lib",
            host_only: false,
            mode: UnitMode::Build,
        };
        reporter.on_unit_start(0, 1, u);
        assert!(reporter.broken);
        assert_eq!(reporter.writer.writes.load(Ordering::SeqCst), 1);
        reporter.on_unit_finish(1, 1, u, UnitOutcome::Ok, 10);
        assert_eq!(reporter.writer.writes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_vendor_materialize_resets_verify_emitted() {
        let clock = MockClock::new(10_000_000_000);
        let level = ProgressLevel::Line {
            throttle_ns: PLAIN_THROTTLE_NS,
        };
        let mut reporter = ProgressReporter::with_writer(level, &clock, Vec::<u8>::new());

        // Failed verifying round emits a Verifying line without a terminal finished event.
        reporter.on_vendor(VendorProgress {
            phase: VendorPhase::Verifying,
            done: 64,
            total: 128,
            crate_label: None,
            elapsed_ms: 1100,
            finished: false,
        });

        // Fallback materialization resets verify_emitted.
        clock.set(12_000_000_000);
        reporter.on_vendor(VendorProgress {
            phase: VendorPhase::Materializing,
            done: 0,
            total: 2,
            crate_label: None,
            elapsed_ms: 0,
            finished: false,
        });
        reporter.on_vendor(VendorProgress {
            phase: VendorPhase::Materializing,
            done: 2,
            total: 2,
            crate_label: None,
            elapsed_ms: 500,
            finished: true,
        });

        // Subsequent fast verifying round under throttle must not emit a lone Verified line.
        clock.set(13_000_000_000);
        reporter.on_vendor(VendorProgress {
            phase: VendorPhase::Verifying,
            done: 128,
            total: 128,
            crate_label: None,
            elapsed_ms: 200,
            finished: true,
        });

        let text = String::from_utf8(reporter.writer).expect("utf8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines,
            vec![
                "   Verifying vendor [64/128 files]",
                "   Vendoring [0/2] crates",
                "    Vendored 2 crates in 0.50s",
            ]
        );
    }
}
