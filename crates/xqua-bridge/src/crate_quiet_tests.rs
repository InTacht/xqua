//! A dev run does not wait for new crates that provably stood still while it
//! compared them, and every change after that is seen.

use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant, SystemTime},
};

use xqua_cas::Cas;
use xqua_fetch::LockedTree;
use xqua_home::Home;

use crate::{
    Purpose, VendorPhase, VendorProgress, VendorVerify,
    crate_dir::{
        Checked, CrateDir, CrateHold, CrateSet, crates_root, enter_crates, hold_set, verify_crate,
    },
    crate_stat,
    crate_tests::{NO_GRACE, SET_A, boot, dirs, held},
    tests::{home_at, real_host, scratch, trees},
    vendor_stat::Clock,
};

/// The wait of 0.11.0 for crates that were just written.
const WAIT: Duration = Duration::from_millis(900);

struct Fx {
    home: Home,
    trees: Vec<LockedTree>,
    krate: CrateDir,
}

impl Fx {
    /// `None` where the tests do not run on ext4.
    fn new(tag: &str) -> Option<Self> {
        let dir = scratch(tag);
        let folder = File::open(&dir).expect("open");
        if xqua_os::quiet_dir(&folder).expect("fstatfs").is_none() {
            eprintln!("skipped: {} is not on ext4", dir.display());
            return None;
        }
        Some(Self::at(&dir))
    }

    /// One crate, so that the last file of a check is the last of all.
    fn at(dir: &Path) -> Self {
        let home = home_at(&dir.join("home"), NO_GRACE);
        let trees = trees(&Cas::new(&home, &real_host()))[..1].to_vec();
        let krate = dirs(&home, &trees).remove(0);
        Self { home, trees, krate }
    }

    fn file(&self) -> PathBuf {
        self.krate.pkg_dir.join("Cargo.toml")
    }

    /// Hold the crate, calling `during` once every file was compared.
    fn hold_with(&self, purpose: Purpose, during: &(dyn Fn() + Sync)) -> (CrateHold, Duration) {
        let host = real_host();
        let cas = Cas::new(&self.home, &host);
        let set = CrateSet::new(crates_root(&self.home), &self.trees).expect("names");
        let once = AtomicBool::new(false);
        let progress = |at: VendorProgress<'_>| {
            let last = at.phase == VendorPhase::Verifying && at.done == at.total;
            if last && !once.swap(true, Ordering::SeqCst) {
                during();
            }
        };
        let started = Instant::now();
        let outcome = hold_set(
            enter_crates(&host, &self.home).expect("enter"),
            &host,
            &self.home,
            &cas,
            (SET_A, &self.trees, &set),
            (purpose, Some(boot(1))),
            &mut Vec::new(),
            Some(&progress),
        );
        (held(outcome.expect("hold")), started.elapsed())
    }

    fn hold(&self, purpose: Purpose) -> (CrateHold, Duration) {
        self.hold_with(purpose, &|| ())
    }

    fn unchanged(&self, hold: &CrateHold) -> bool {
        hold.unchanged(&self.krate.id)
    }

    /// Other bytes, and the old ones with the old time again.
    fn change_and_undo(&self) {
        let file = self.file();
        let bytes = std::fs::read(&file).expect("read");
        let time = std::fs::metadata(&file).expect("stat").modified();
        std::fs::write(&file, vec![b'x'; bytes.len()]).expect("change");
        std::fs::write(&file, bytes).expect("undo");
        set_modified(&file, time.expect("mtime"));
    }
}

fn set_modified(path: &Path, time: SystemTime) {
    let file = OpenOptions::new().write(true).open(path).expect("open");
    file.set_modified(time).expect("touch");
}

/// A program that keeps a file mapped writable after it closed it.
struct Mapped {
    child: Child,
    to: ChildStdin,
    from: BufReader<ChildStdout>,
}

impl Mapped {
    /// `None` without Python.
    fn new(path: &Path) -> Option<Self> {
        const PROGRAM: &str = "import mmap, sys\nf = open(sys.argv[1], 'r+b')\nm = mmap.mmap(f.fileno(), 0)\nf.close()\nprint('ok', flush=True)\nfor line in sys.stdin:\n    m[0:1] = line[0:1].encode()\n    print('ok', flush=True)\n";
        let child = Command::new("python3")
            .args(["-S", "-c", PROGRAM])
            .arg(path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn();
        let Ok(mut child) = child else {
            eprintln!("skipped: no python3");
            return None;
        };
        let to = child.stdin.take().expect("stdin");
        let from = BufReader::new(child.stdout.take().expect("stdout"));
        let mut mapped = Self { child, to, from };
        mapped.answer();
        Some(mapped)
    }

    fn answer(&mut self) {
        let mut line = String::new();
        self.from.read_line(&mut line).expect("answer");
        assert_eq!(line, "ok\n");
    }

    fn store(&mut self, byte: char) {
        writeln!(self.to, "{byte}").expect("store");
        self.answer();
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The records keep their margin of one second, so the next run compares the
/// crates once more.
#[test]
fn test_new_crates_need_no_wait() {
    // A busy machine can be slow without waiting for the crates.
    for round in 0..5 {
        let Some(fx) = Fx::new("quiet-new") else {
            return;
        };
        let (hold, took) = fx.hold(Purpose::Dev);
        assert!(fx.unchanged(&hold));
        assert!(
            crate_stat::load(&fx.home, SET_A, boot(1)).crates.is_empty()
                || took >= Duration::from_secs(1),
            "a young crate was recorded"
        );
        drop(hold);
        if took >= WAIT {
            eprintln!("round {round}: {took:?}");
            continue;
        }
        std::thread::sleep(Duration::from_millis(1100));
        for want in [VendorVerify::Full, VendorVerify::Stat] {
            let (hold, _) = fx.hold(Purpose::Dev);
            assert_eq!(hold.verify(), want);
            assert!(fx.unchanged(&hold));
        }
        return;
    }
    panic!("the check waited for the crates");
}

/// Everything that is not proven waits as in 0.11.0.
#[test]
fn test_crate_settle_without_lease_sleeps() {
    let Some(fx) = Fx::new("quiet-refused") else {
        return;
    };
    let (hold, took) = fx.hold(Purpose::Gate);
    assert!(took >= WAIT, "a gate waited {took:?}");
    assert!(fx.unchanged(&hold));
    drop(hold);
    fx.change_and_undo();
    let writer = OpenOptions::new().write(true).open(fx.file());
    let (hold, took) = fx.hold(Purpose::Dev);
    assert!(took >= WAIT, "waited {took:?} next to a writer");
    assert!(fx.unchanged(&hold));
    drop((hold, writer));

    let shm = PathBuf::from(format!("/dev/shm/xqua-quiet-{}", std::process::id()));
    if std::fs::create_dir(&shm).is_err() {
        eprintln!("skipped: no tmpfs");
        return;
    }
    let result = std::panic::catch_unwind(|| {
        let fx = Fx::at(&shm);
        let (hold, took) = fx.hold(Purpose::Dev);
        assert!(took >= WAIT, "waited {took:?} on tmpfs");
        assert!(fx.unchanged(&hold));
    });
    std::fs::remove_dir_all(&shm).expect("remove");
    result.expect("tmpfs");
}

/// The clock counts against the times that the check itself takes, so an edit
/// right after the clock was written, also in the same tick, proves nothing.
#[test]
fn test_edit_in_the_tick_of_the_clock_proves_nothing() {
    let Some(fx) = Fx::new("quiet-tick") else {
        return;
    };
    drop(fx.hold(Purpose::Dev));
    let check = |clock: &Clock| {
        let host = real_host();
        let cas = Cas::new(&fx.home, &host);
        verify_crate(&host, &cas, &fx.krate, Some(clock), &|| ()).expect("check")
    };
    let clock = crate_stat::tick(&fx.home, &[&fx.krate]).expect("tick");
    assert!(matches!(check(&clock), Checked::Still(..)));
    let ctime = |path: &Path| {
        let stat = xqua_os::file_stat(path).expect("stat");
        stat.expect("entry").ctime_ns
    };
    for path in [fx.file(), fx.krate.top().join("new")] {
        if path.exists() {
            fx.change_and_undo();
        } else {
            std::fs::write(&path, "").expect("new");
            std::fs::remove_file(&path).expect("gone");
        }
        assert!(matches!(check(&clock), Checked::Unproven), "{path:?}");
        let changed = if path.exists() { &path } else { fx.krate.top() };
        for (later, still) in [(0, false), (1, true)] {
            // The smaller of the two times decides.
            let at = |mtime_ns, ctime_ns| Clock {
                mtime_ns,
                ctime_ns,
                ..clock
            };
            let (ns, far) = (ctime(changed) + later, i128::from(i64::MAX));
            for clock in [at(ns, far), at(far, ns)] {
                let proven = matches!(check(&clock), Checked::Still(..));
                assert_eq!(proven, still, "{later} ns after {path:?}");
            }
        }
    }
    let foreign = Clock {
        dev: clock.dev + 1,
        mtime_ns: i128::from(i64::MAX),
        ctime_ns: i128::from(i64::MAX),
    };
    assert!(matches!(check(&foreign), Checked::Unproven));
}

/// A writer that opens a file of the crate before, during, or after the check.
#[test]
fn test_crate_edited_right_after_publish() {
    let fx = |tag: &str| {
        let fx = Fx::new(tag)?;
        drop(fx.hold(Purpose::Dev));
        fx.change_and_undo();
        Some(fx)
    };
    let Some(before) = fx("quiet-write-before") else {
        return;
    };
    let mut writer = OpenOptions::new()
        .write(true)
        .open(before.file())
        .expect("open");
    let (hold, _) = before.hold(Purpose::Dev);
    writer.write_all(b"x").expect("write");
    assert!(!before.unchanged(&hold));
    drop(hold);

    let during = fx("quiet-write-during").expect("ext4");
    let (hold, _) = during.hold_with(Purpose::Dev, &|| during.change_and_undo());
    assert!(!during.unchanged(&hold));
    drop(hold);

    let after = fx("quiet-write-after").expect("ext4");
    let (hold, _) = after.hold(Purpose::Dev);
    after.change_and_undo();
    assert!(!after.unchanged(&hold));
    drop(hold);

    // A store into a page that is dirty already moves no time, so only the
    // refused lease tells of this one, and the check waits as before.
    let mapped = fx("quiet-map-before").expect("ext4");
    let Some(mut program) = Mapped::new(&mapped.file()) else {
        return;
    };
    program.store('[');
    let (hold, took) = mapped.hold(Purpose::Dev);
    assert!(took >= WAIT, "waited {took:?} next to a mapping");
    drop(hold);

    let mapped = fx("quiet-map-after").expect("ext4");
    let (hold, _) = mapped.hold(Purpose::Dev);
    let mut program = Mapped::new(&mapped.file()).expect("python3");
    assert!(mapped.unchanged(&hold));
    program.store('x');
    program.store('[');
    assert!(!mapped.unchanged(&hold));
}

/// A file that a build script reads can be gone at the end. The folder that
/// had it tells.
#[test]
fn test_file_that_came_and_went_is_seen() {
    let Some(fx) = Fx::new("quiet-gone") else {
        return;
    };
    for dir in [fx.krate.pkg_dir.clone(), fx.krate.top().to_path_buf()] {
        let (hold, _) = fx.hold(Purpose::Dev);
        assert!(fx.unchanged(&hold));
        let file = dir.join("helper");
        std::fs::write(&file, "text").expect("write");
        std::fs::remove_file(&file).expect("remove");
        assert!(!fx.unchanged(&hold), "{}", dir.display());
    }
}
