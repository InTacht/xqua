//! `xqua fetch` writes the crate directories, so the first build after it finds
//! them, and mostly also their stat records.
//!
//! Each crate is written right after its download, while others still arrive.
//! No root protects it then, so a collector may take it away again.
//! [`CrateWriter::finish`] sets the root, writes what is missing, and compares
//! the crates that are old enough with the CAS. It waits for no other crate: the
//! next build finds those older and compares them.

use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

use xqua_cas::Cas;
use xqua_fetch::LockedTree;
use xqua_home::Home;
use xqua_os::{Host, Result};

use crate::{
    Note,
    crate_dir::{
        CheckAs, CrateSet, Written, crates_root, enter_crates, hold_repairing, publish_missing,
    },
    crate_stat::Validity,
};

/// Writes the crate directories of one `Cargo.lock` while it is fetched.
pub struct CrateWriter<'a> {
    host: &'a Host<'a>,
    home: &'a Home,
    validity: Option<Validity>,
    written: Mutex<Written>,
    failed: AtomicBool,
}

impl<'a> CrateWriter<'a> {
    /// A writer that has written nothing.
    pub fn new(host: &'a Host<'a>, home: &'a Home) -> Self {
        Self::with_validity(host, home, Validity::of_this_run())
    }

    pub(crate) fn with_validity(
        host: &'a Host<'a>,
        home: &'a Home,
        validity: Option<Validity>,
    ) -> Self {
        CrateWriter {
            host,
            home,
            validity,
            written: Mutex::default(),
            failed: AtomicBool::new(false),
        }
    }

    /// Write the directory of a crate that is in the CAS, if it has none. The
    /// calling thread holds no lock. After an error it writes no more crates;
    /// [`CrateWriter::finish`] then tries again and reports it.
    pub fn write(&self, tree: &LockedTree) {
        if self.failed.load(Ordering::Relaxed) {
            return;
        }
        match self.try_write(tree) {
            Ok(one) => {
                let mut all = self.written.lock().unwrap_or_else(|e| e.into_inner());
                all.crates += one.crates;
                all.bytes += one.bytes;
            }
            Err(_) => self.failed.store(true, Ordering::Relaxed),
        }
    }

    fn try_write(&self, tree: &LockedTree) -> Result<Written> {
        let set = CrateSet::new(crates_root(self.home), std::slice::from_ref(tree))?;
        let crates: Vec<_> = set.iter().collect();
        let _guard = enter_crates(self.host, self.home)?;
        let cas = Cas::new(self.home, self.host);
        let durability = Validity::durability(self.validity);
        publish_missing(self.host, self.home, &cas, &crates, durability, None)
    }

    /// Protect all crates of the lock with these bytes, write the missing ones,
    /// and check those that need no wait. The calling thread holds no lock.
    pub fn finish(self, lock_bytes: &[u8], trees: &[LockedTree]) -> (Vec<Note>, Result<()>) {
        let vendor_id = crate::vendor_id(lock_bytes);
        let written = self.written.into_inner().unwrap_or_else(|e| e.into_inner());
        let mut notes: Vec<Note> = written.note(&vendor_id).into_iter().collect();
        let cas = Cas::new(self.home, self.host);
        let held = CrateSet::new(crates_root(self.home), trees).and_then(|set| {
            hold_repairing(
                self.host,
                self.home,
                &cas,
                (&vendor_id, trees, &set),
                (CheckAs::Fetch, self.validity),
                &mut notes,
            )
        });
        (notes, held.map(drop))
    }
}
