//! Looks at young inputs right before a unit starts.
//!
//! An input that changed less than a second before the unit started is racy: its
//! times cannot show whether it changed again while the unit ran. A look can. It is
//! taken after the clock file of the unit was written and before the unit starts,
//! and the input stood still if it is the same after the end:
//!
//! - Its `ctime` was older than the clock, and nobody had the file open for writing
//!   ([`xqua_os::quiet_file`]). So whoever changes it later has to open it first, and
//!   ext4 then stamps a `ctime` that is not older than the clock, or changes the size.
//! - The bytes, read again without any cache, and the times are those of the look.
//! - Nothing on its path was moved ([`Looks::path_moved`]), which would leave the
//!   input itself untouched.
//!
//! The crates of a `Cargo.lock` get their look when they are compared with the content
//! store, for all units at once: [`CrateLooks`].
//!
//! Not noticed, when the change is also undone before the end: a file system that is
//! mounted over the path, and a write through an NFS server that exports the folder
//! and gave its client a write delegation. A link or folder on the path that is not
//! on ext4 is compared in the same way, but without a proof that every move of it
//! leaves a stamp.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::File,
    io,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

use xqua_cas::hash::{DOMAIN_BLOB, hash_stream, hex_encode};
use xqua_os::{FileStat, file_stat};

use crate::readpatch::{
    CROSS_DEV_MARGIN_NS, DirDigestResult, MAX_SYMLINK_DEPTH, PathStep, hash_dir_listing,
    is_absent_io, step_from_component,
};

/// Folders whose times change without a move. What lies there is judged by its own
/// times alone.
const LIVE_TREES: [&str; 2] = ["/proc", "/sys"];

/// The time of a file system when a unit was about to start: the smaller of `mtime`
/// and `ctime` of a file that was just written there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsClock {
    /// Device of the file system.
    pub dev: u64,
    /// Nanoseconds since the Unix epoch.
    pub ns: i128,
}

/// An input as it was before the unit started.
#[derive(Debug)]
struct Before {
    stat: FileStat,
    /// The blob of a file, or the listing digest of a folder.
    digest: String,
}

/// A link or folder on the way to an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Part {
    dev: u64,
    ino: u64,
    ctime_ns: i128,
    is_link: bool,
}

/// The looks of one unit.
#[derive(Debug, Default)]
pub struct Looks {
    clocks: Vec<FsClock>,
    before: BTreeMap<PathBuf, Before>,
    /// Every link and folder on the way to the inputs in `before`.
    parts: BTreeMap<PathBuf, Part>,
    crates: Arc<CrateLooks>,
}

/// A file or folder of a registry crate as it was while nobody could write to it.
#[derive(Debug)]
pub struct CrateLook {
    /// Taken before the bytes were read.
    pub stat: FileStat,
    /// The blob of a file.
    pub blob: Option<String>,
}

/// The crates that stood still while every byte was compared with the content store.
/// It rests on two things alone: a read lease on each young file, and a `ctime` of
/// every file and folder that is older than a clock file written before.
#[derive(Debug, Default)]
pub struct CrateLooks {
    /// The folder of all crates, as it is named and without links.
    roots: Vec<PathBuf>,
    /// By the path below the folder of all crates, which starts with the crate id.
    seen: BTreeMap<PathBuf, CrateLook>,
}

impl CrateLooks {
    /// `seen` has every file and folder of each crate, and the folder with its id, by
    /// the path below `root`.
    pub fn new(root: &Path, seen: impl IntoIterator<Item = (PathBuf, CrateLook)>) -> Self {
        let mut roots = vec![root.to_path_buf()];
        roots.extend(std::fs::canonicalize(root).map(xqua_os::simplify_windows_verbatim));
        Self {
            roots,
            seen: seen.into_iter().collect(),
        }
    }

    /// Whether the file or folder at `path`, and every folder of its crate above it,
    /// is still as it was in the look, and `digest` is that of the file. `None` for
    /// everything else than an entry of these crates.
    pub fn stood_still(&self, path: &Path, digest: Option<&str>) -> Option<bool> {
        let below = self.below_root(path)?;
        let look = self.seen.get(&below)?;
        let same_blob = match (&look.blob, digest) {
            (Some(blob), Some(digest)) => blob == digest,
            _ => true,
        };
        let root = self.roots.first()?;
        let unchanged = |at: &Path| {
            let now = file_stat(&root.join(at)).ok().flatten();
            now.is_some() && now == self.seen.get(at).map(|look| look.stat)
        };
        let mut parts = below.ancestors().filter(|at| !at.as_os_str().is_empty());
        Some(same_blob && parts.all(unchanged))
    }

    fn below_root(&self, path: &Path) -> Option<PathBuf> {
        let below = |path: &Path| {
            let mut found = self.roots.iter().filter_map(|r| path.strip_prefix(r).ok());
            found.next().map(Path::to_path_buf)
        };
        let found = below(path)?;
        if !found.components().any(|part| part == Component::ParentDir) {
            return Some(found);
        }
        below(&std::fs::canonicalize(path).ok()?)
    }
}

impl Looks {
    /// Look at `inputs`. The clocks must have been read before, and the unit must
    /// start later. An input that cannot be proven to stand still gets no record.
    pub fn take(clocks: Vec<FsClock>, inputs: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut looks = Self {
            clocks,
            ..Self::default()
        };
        for path in inputs {
            looks.look(path);
        }
        looks
    }

    /// Also use the looks at the crates of the lock.
    pub fn with_crates(mut self, crates: Arc<CrateLooks>) -> Self {
        self.crates = crates;
        self
    }

    fn look(&mut self, path: PathBuf) -> Option<()> {
        let mut parts = Vec::new();
        walk(&path, &mut |at, part| parts.push((at.to_path_buf(), part))).ok()?;
        let kind = std::fs::metadata(&path).ok()?;
        if !kind.is_file() && !kind.is_dir() {
            return None;
        }
        let mut file = xqua_os::open_read_nonblocking(&path).ok()?;
        let (stat, digest) = if kind.is_dir() {
            let digest = listing(&path)?;
            (xqua_os::quiet_dir(&file).ok()??, digest)
        } else {
            let stat = xqua_os::quiet_file(&file).ok()??;
            (stat, blob(&mut file)?)
        };
        // A stamp of the same tick as the clock can belong to a later change.
        if stat.ctime_ns >= self.clock(stat.dev)?.ns {
            return None;
        }
        for (at, part) in parts {
            self.parts.entry(at).or_insert(part);
        }
        self.before.insert(path, Before { stat, digest });
        Some(())
    }

    fn clock(&self, dev: u64) -> Option<&FsClock> {
        self.clocks.iter().find(|clock| clock.dev == dev)
    }

    /// After the unit and all its children ended: whether the input at `path` is as it
    /// was in the look, and `digest`, what is recorded about it, is that of the look.
    /// `None` without a look: then its times decide.
    pub fn stood_still(&self, path: &Path, digest: Option<&str>) -> Option<bool> {
        let Some(before) = self.before.get(path) else {
            return self.crates.stood_still(path, digest);
        };
        let now = if before.stat.is_dir {
            listing(path)
        } else {
            xqua_os::open_read_nonblocking(path)
                .ok()
                .and_then(|mut file| blob(&mut file))
        };
        let stat = std::fs::canonicalize(path)
            .and_then(|path| file_stat(&path))
            .ok()
            .flatten();
        Some(
            now.as_ref() == Some(&before.digest)
                && digest.is_none_or(|digest| digest == before.digest)
                && stat == Some(before.stat),
        )
    }

    /// Whether something on the way to one of `inputs` was moved, or a link changed,
    /// since the unit started. Call it after the last of the inputs was hashed.
    ///
    /// A folder that is moved, and moved back, leaves its files untouched. But it and
    /// the folder above it are stamped each time. A new entry stamps only the folder
    /// that gets it.
    pub fn path_moved<P: AsRef<Path>>(&self, inputs: impl IntoIterator<Item = P>) -> bool {
        if !cfg!(target_os = "linux") {
            return false;
        }
        let mut unmoved = BTreeSet::new();
        for input in inputs {
            let input = input.as_ref();
            let Some(folder) = input.parent() else {
                continue;
            };
            let looked = self.before.contains_key(input);
            if !looked && unmoved.contains(folder) && !is_part(input) {
                continue;
            }
            if self.moved(input, looked).unwrap_or(true) {
                return true;
            }
            unmoved.insert(folder.to_path_buf());
        }
        false
    }

    fn moved(&self, input: &Path, looked: bool) -> io::Result<bool> {
        let mut moved = false;
        let mut changed_folders = BTreeSet::new();
        walk(input, &mut |at, part| {
            let before = self.parts.get(at);
            let changed = self.is_late(&part) || before.is_some_and(|before| *before != part);
            moved |= looked && before.is_none();
            if part.is_link {
                moved |= changed;
            } else if changed {
                moved |= at.parent().is_some_and(|up| changed_folders.contains(up));
                changed_folders.insert(at.to_path_buf());
            }
        })?;
        Ok(moved)
    }

    fn is_late(&self, part: &Part) -> bool {
        match self.clock(part.dev) {
            Some(clock) => part.ctime_ns >= clock.ns,
            None => self
                .clocks
                .iter()
                .any(|clock| part.ctime_ns >= clock.ns - CROSS_DEV_MARGIN_NS),
        }
    }
}

/// Whether `path` itself is a link or folder. Unknown counts as one.
fn is_part(path: &Path) -> bool {
    match file_stat(path) {
        Ok(stat) => stat.is_some_and(|stat| stat.is_dir || stat.is_symlink),
        Err(_) => true,
    }
}

fn blob(file: &mut File) -> Option<String> {
    let hash = hash_stream(DOMAIN_BLOB, file).ok()?;
    Some(hex_encode(&hash))
}

fn listing(dir: &Path) -> Option<String> {
    match hash_dir_listing(dir) {
        Ok(DirDigestResult::Digest(digest)) => Some(digest),
        Ok(DirDigestResult::Truncated) | Err(_) => None,
    }
}

/// Call `see` for every folder and link on the way to `path`, each folder after the
/// one above it, and for `path` itself if it is one. Ends at the first missing name.
fn walk(path: &Path, see: &mut dyn FnMut(&Path, Part)) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut left: VecDeque<PathStep> = path.components().map(step_from_component).collect();
    let mut at = PathBuf::new();
    let mut links = 0;
    while let Some(step) = left.pop_front() {
        match step {
            PathStep::Prefix(prefix) => {
                at.push(prefix);
                continue;
            }
            PathStep::Root => at.push(std::path::MAIN_SEPARATOR_STR),
            PathStep::Cur => continue,
            PathStep::Parent => {
                at.pop();
                continue;
            }
            PathStep::Normal(name) => at.push(name),
        }
        if LIVE_TREES.iter().any(|tree| at.starts_with(tree)) {
            return Ok(());
        }
        let stat = match file_stat(&at) {
            Ok(Some(stat)) => stat,
            Ok(None) => return Ok(()),
            Err(error) if is_absent_io(&error) => return Ok(()),
            Err(error) => return Err(error),
        };
        if stat.is_dir || stat.is_symlink {
            let part = Part {
                dev: stat.dev,
                ino: stat.ino,
                ctime_ns: stat.ctime_ns,
                is_link: stat.is_symlink,
            };
            see(&at, part);
        }
        if stat.is_symlink {
            links += 1;
            if links > MAX_SYMLINK_DEPTH {
                return Err(io::Error::other("too many links"));
            }
            let target = std::fs::read_link(&at)?;
            at.pop();
            for part in target.components().rev() {
                left.push_front(step_from_component(part));
            }
        }
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::{
        fs,
        os::unix::fs::symlink,
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, SystemTime},
    };

    use super::*;

    const HOUR_NS: i128 = 3_600_000_000_000;

    /// `src/a` and `src/b` next to a folder `other` with files of the same names.
    struct Fixture {
        dir: PathBuf,
        a: PathBuf,
        b: PathBuf,
    }

    impl Fixture {
        /// `None` where the tests do not run on ext4.
        fn new(tag: &str) -> Option<Self> {
            // Other tests create folders next to the scratch folder at any time.
            let dir = xqua_test_support::scratch(tag).join("project");
            fs::create_dir(&dir).expect("project");
            let dir = fs::canonicalize(dir).expect("canonical");
            let ext4 = xqua_os::quiet_dir(&File::open(&dir).expect("open")).expect("fstatfs");
            if ext4.is_none() {
                eprintln!("skipped: {} is not on ext4", dir.display());
                return None;
            }
            for (folder, text) in [("src", "one"), ("other", "two")] {
                fs::create_dir(dir.join(folder)).expect("folder");
                for name in ["a", "b"] {
                    fs::write(dir.join(folder).join(name), text).expect("file");
                }
            }
            symlink("src", dir.join("link")).expect("link");
            let (a, b) = (dir.join("src/a"), dir.join("src/b"));
            Some(Self { dir, a, b })
        }

        /// A clock that is newer than everything written so far.
        fn clock(&self) -> FsClock {
            let path = self.dir.join("clock");
            let stamp = || {
                fs::write(&path, "clock").expect("clock");
                let stat = file_stat(&path).expect("stat").expect("clock");
                (stat.dev, stat.mtime_ns.min(stat.ctime_ns))
            };
            let (_, start) = stamp();
            loop {
                std::thread::sleep(Duration::from_millis(1));
                let (dev, ns) = stamp();
                if ns > start {
                    return FsClock { dev, ns };
                }
            }
        }

        /// The clock of a unit after whose start the time was set back.
        fn clock_ahead(&self) -> FsClock {
            let clock = self.clock();
            FsClock {
                ns: clock.ns + HOUR_NS,
                ..clock
            }
        }

        fn looks(&self, clock: FsClock) -> Looks {
            let link = self.dir.join("link/a");
            let inputs = [&self.a, &self.b, &link].map(Clone::clone);
            let looks = Looks::take(vec![clock], inputs);
            assert_eq!(looks.before.len(), 3, "{looks:?}");
            looks
        }

        fn swap(&self) {
            let at = |name: &str| self.dir.join(name);
            fs::rename(at("src"), at("away")).expect("away");
            fs::rename(at("other"), at("src")).expect("in");
            fs::rename(at("away"), at("other")).expect("out");
        }
    }

    fn digest(path: &Path) -> String {
        blob(&mut File::open(path).expect("open")).expect("hash")
    }

    #[test]
    fn test_unchanged_input_stood_still() {
        let Some(fx) = Fixture::new("looks-same") else {
            return;
        };
        let src = fx.dir.join("src");
        let looks = Looks::take(vec![fx.clock()], [fx.a.clone(), src.clone()]);
        assert_eq!(looks.stood_still(&fx.a, Some(&digest(&fx.a))), Some(true));
        assert_eq!(looks.stood_still(&src, None), Some(true));
        let entries = listing(&src).expect("listing");
        assert_eq!(looks.stood_still(&src, Some(&entries)), Some(true));
        assert!(!looks.path_moved([&fx.a, &fx.b, &src]));
        // Nothing was known about it before the start.
        assert_eq!(looks.stood_still(&fx.b, Some(&digest(&fx.b))), None);
    }

    /// A crate with the id `c1` in the folder of all crates, which has a link to it.
    #[test]
    fn test_crate_looks_know_only_unchanged_entries() {
        let dir = fs::canonicalize(xqua_test_support::scratch("looks-crate")).expect("dir");
        let (root, link) = (dir.join("c"), dir.join("link"));
        fs::create_dir_all(root.join("c1/a-1/src")).expect("crate");
        symlink("c", &link).expect("link");
        for file in ["c1/a-1/x.rs", "c1/a-1/src/lib.rs"] {
            fs::write(root.join(file), file).expect("file");
        }
        let take = |root: &Path| {
            let names = [
                "c1",
                "c1/a-1",
                "c1/a-1/x.rs",
                "c1/a-1/src",
                "c1/a-1/src/lib.rs",
            ];
            let looks = names.map(|name| {
                let path = root.join(name);
                let stat = file_stat(&path).expect("stat").expect("entry");
                let blob = (!stat.is_dir).then(|| digest(&path));
                (PathBuf::from(name), CrateLook { stat, blob })
            });
            Looks::default().with_crates(Arc::new(CrateLooks::new(root, looks)))
        };
        for looks in [take(&root), take(&link)] {
            let still = |path: &str| looks.stood_still(&root.join(path), None);
            assert_eq!(still("c1/a-1/x.rs"), Some(true));
            assert_eq!(still("c1/a-1/src/../x.rs"), Some(true));
            assert_eq!(still("c1/a-1/src/."), Some(true));
            assert_eq!(still("c1/a-1/none.rs"), None);
            assert_eq!(still("c2/a-1/x.rs"), None);
            assert_eq!(still("."), None);
            assert_eq!(looks.stood_still(&dir.join("c1/a-1/x.rs"), None), None);
        }
        let x = root.join("c1/a-1/x.rs");
        let looks = take(&link);
        assert_eq!(
            looks.stood_still(&link.join("c1/a-1/x.rs"), None),
            Some(true)
        );
        assert_eq!(looks.stood_still(&x, Some(&digest(&x))), Some(true));
        let other = digest(&root.join("c1/a-1/src/lib.rs"));
        assert_eq!(looks.stood_still(&x, Some(&other)), Some(false));
        // A folder above changed: the file itself does not show it.
        let lib = root.join("c1/a-1/src/lib.rs");
        fs::write(root.join("c1/new"), "").expect("new");
        fs::remove_file(root.join("c1/new")).expect("gone");
        assert_eq!(looks.stood_still(&lib, None), Some(false));
        let looks = take(&root);
        fs::remove_file(&x).expect("remove");
        assert_eq!(looks.stood_still(&x, None), Some(false));
        assert_eq!(looks.stood_still(&lib, None), Some(false));
    }

    /// What a cache says about the input is not believed: it has to be the digest of
    /// the look, and the file has to have it too.
    #[test]
    fn test_hash_is_taken_after_the_end_uncached() {
        let Some(fx) = Fixture::new("looks-cache") else {
            return;
        };
        let looks = fx.looks(fx.clock());
        let old = digest(&fx.a);
        let planted = digest(&fx.dir.join("other/a"));
        assert_eq!(looks.stood_still(&fx.a, Some(&planted)), Some(false));
        // Other bytes under the same times.
        let mut other = fx.looks(fx.clock());
        other.before.get_mut(&fx.a).expect("look").digest = planted.clone();
        assert_eq!(other.stood_still(&fx.a, Some(&planted)), Some(false));
        fs::write(&fx.a, "two").expect("change");
        assert_eq!(looks.stood_still(&fx.a, Some(&old)), Some(false));
        assert_eq!(looks.stood_still(&fx.a, Some(&planted)), Some(false));
    }

    #[test]
    fn test_same_tick_is_racy() {
        let Some(fx) = Fixture::new("looks-tick") else {
            return;
        };
        let stat = file_stat(&fx.a).expect("stat").expect("file");
        let looked = |ns| {
            let clock = FsClock { dev: stat.dev, ns };
            let looks = Looks::take(vec![clock], [fx.a.clone()]);
            looks.stood_still(&fx.a, None)
        };
        assert_eq!(looked(stat.ctime_ns), None);
        assert_eq!(looked(stat.ctime_ns + 1), Some(true));
        // A file system without a clock.
        let foreign = FsClock {
            dev: stat.dev + 1,
            ns: stat.ctime_ns + 1,
        };
        let looks = Looks::take(vec![foreign], [fx.a.clone()]);
        assert_eq!(looks.stood_still(&fx.a, None), None);
    }

    #[test]
    fn test_written_and_restored_file_did_not_stand_still() {
        let Some(fx) = Fixture::new("looks-aba") else {
            return;
        };
        let looks = fx.looks(fx.clock());
        let old = digest(&fx.a);
        let before = file_stat(&fx.a).expect("stat").expect("file");
        fs::write(&fx.a, "two").expect("B");
        fs::write(&fx.a, "one").expect("A");
        let mtime = Duration::from_nanos(before.mtime_ns as u64);
        let file = File::options().write(true).open(&fx.a).expect("open");
        file.set_modified(SystemTime::UNIX_EPOCH + mtime)
            .expect("mtime");
        let after = file_stat(&fx.a).expect("stat").expect("file");
        assert_eq!((before.mtime_ns, before.ino), (after.mtime_ns, after.ino));
        assert_eq!(looks.stood_still(&fx.a, Some(&old)), Some(false));
        // Another file with the same content under the same name.
        fs::write(fx.dir.join("new"), "one").expect("new");
        fs::rename(fx.dir.join("new"), &fx.b).expect("rename");
        assert_eq!(looks.stood_still(&fx.b, Some(&old)), Some(false));
    }

    /// The kernel stamps a write before it copies the bytes, so the stamp of a long one
    /// can be older than the clock.
    #[test]
    fn test_long_write_across_the_clock_gets_no_look() {
        use std::os::unix::fs::FileExt;
        let Some(fx) = Fixture::new("looks-long-write") else {
            return;
        };
        let bytes = vec![b'x'; 64 << 20];
        for _ in 0..20 {
            let file = File::options().write(true).open(&fx.a).expect("open");
            let old = file_stat(&fx.a).expect("stat").expect("file").ctime_ns;
            let (started, done) = (AtomicBool::new(false), AtomicBool::new(false));
            let (looks, during) = std::thread::scope(|scope| {
                scope.spawn(|| {
                    started.store(true, Ordering::SeqCst);
                    file.write_at(&bytes, 0).expect("write");
                    done.store(true, Ordering::SeqCst);
                    drop(file);
                });
                while !started.load(Ordering::SeqCst)
                    || (!done.load(Ordering::SeqCst)
                        && file_stat(&fx.a).expect("stat").expect("file").ctime_ns == old)
                {
                    std::hint::spin_loop();
                }
                let looks = Looks::take(vec![fx.clock()], [fx.a.clone()]);
                (looks, !done.load(Ordering::SeqCst))
            });
            if during {
                assert_eq!(looks.stood_still(&fx.a, None), None);
                return;
            }
        }
        panic!("no write lasted long enough");
    }

    #[test]
    fn test_folder_swap_and_link_change_are_moves() {
        let Some(fx) = Fixture::new("looks-swap") else {
            return;
        };
        let link = fx.dir.join("link/a");
        // Old and young inputs, that is without and with a look.
        for looked in [false, true] {
            let looks = || match looked {
                true => fx.looks(fx.clock()),
                false => Looks::take(vec![fx.clock()], []),
            };
            let still = looks();
            assert!(!still.path_moved([&fx.a, &fx.b, &link]));

            let swapped = looks();
            fx.swap();
            assert!(swapped.path_moved([&fx.a]));
            fx.swap();
            assert!(swapped.path_moved([&fx.a]), "back again");
            assert!(swapped.path_moved([&fx.dir.join("src/missing")]));

            let retargeted = looks();
            let entry = fx.dir.join("link");
            fs::remove_file(&entry).expect("remove");
            symlink("other", &entry).expect("retarget");
            assert!(retargeted.path_moved([&link]));
            assert!(!retargeted.path_moved([&fx.a]), "not on its path");
            fs::remove_file(&entry).expect("remove");
            symlink("src", &entry).expect("restore");
            assert!(retargeted.path_moved([&link]), "back again");
        }
    }

    #[test]
    fn test_file_created_in_source_folder_is_no_move() {
        let Some(fx) = Fixture::new("looks-create") else {
            return;
        };
        let src = fx.dir.join("src");
        let looks = Looks::take(vec![fx.clock()], [fx.a.clone(), src.clone()]);
        fs::write(src.join("new"), "new").expect("create");
        assert_eq!(
            looks.stood_still(&src, None),
            Some(false),
            "a listed folder"
        );
        assert_eq!(looks.stood_still(&fx.a, None), Some(true));
        assert!(!looks.path_moved([&fx.a, &fx.b]));
    }

    /// `src/a` is hashed, then the folder is swapped while `src/b` is hashed. Only one
    /// check after the last hash finds it.
    #[test]
    fn test_swap_between_two_hashes_is_a_move() {
        let Some(fx) = Fixture::new("looks-between") else {
            return;
        };
        let looks = fx.looks(fx.clock());
        assert_eq!(looks.stood_still(&fx.a, None), Some(true));
        assert!(!looks.path_moved([&fx.a]));
        fx.swap();
        fx.swap();
        assert_eq!(looks.stood_still(&fx.b, None), Some(true));
        assert!(looks.path_moved([&fx.a, &fx.b]));
    }

    /// Stamps after the start are older than the clock, because the time was set back.
    #[test]
    fn test_clock_set_back_during_a_unit() {
        let Some(fx) = Fixture::new("looks-clock") else {
            return;
        };
        let link = fx.dir.join("link/a");
        let looks = fx.looks(fx.clock_ahead());
        assert!(!looks.path_moved([&fx.a, &link]));
        fs::write(&fx.b, "two").expect("change");
        assert_eq!(looks.stood_still(&fx.b, Some(&digest(&fx.b))), Some(false));
        fx.swap();
        fx.swap();
        assert_eq!(looks.stood_still(&fx.a, None), Some(true));
        assert!(looks.path_moved([&fx.a]), "folder swapped and swapped back");

        let looks = fx.looks(fx.clock_ahead());
        fs::remove_file(fx.dir.join("link")).expect("remove");
        symlink("src", fx.dir.join("link")).expect("restore");
        assert!(looks.path_moved([&link]), "link replaced by an equal one");
        assert!(!looks.path_moved([&fx.a]));
    }

    /// Folders there have the current time at every look.
    #[test]
    fn test_kernel_trees_are_no_moves() {
        let Some(fx) = Fixture::new("looks-proc") else {
            return;
        };
        let dev = fx.clock().dev;
        let looks = Looks::take(vec![FsClock { dev, ns: 0 }], []);
        assert!(!looks.path_moved([
            "/proc/self/stat",
            "/sys/kernel/mm",
            "/proc/sys/kernel/pid_max"
        ]));
        assert!(looks.path_moved([&fx.a]), "everything is later than 0");
    }

    #[test]
    fn test_other_kinds_get_no_look() {
        let Some(fx) = Fixture::new("looks-kinds") else {
            return;
        };
        let inputs = [
            fx.dir.join("missing"),
            PathBuf::from("/dev/null"),
            PathBuf::from("/proc/self/stat"),
            PathBuf::from("/dev/shm"),
            PathBuf::from("relative"),
        ];
        let looks = Looks::take(vec![fx.clock()], inputs);
        assert!(looks.before.is_empty(), "{looks:?}");
    }
}
