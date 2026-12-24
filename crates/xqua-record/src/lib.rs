#![forbid(unsafe_code)]
//! Sealed evidence records, durable event log, engine receipts, and v1->v2
//! journal migration.
//!
//! Evidence is a hash chain over legacy record files and `Kind::Evidence`
//! frames in the run journal. Approvals and verified approvals have private
//! constructors and never deserialize. Events and receipts live in the same
//! append-only segment journal.

mod events;
mod evidence;
mod keys;
mod receipts;
mod upgrade;

pub use events::{Event, EventLog, next_after_cursor};
pub use evidence::{
    Actor, Approval, ApprovalSignature, CarriedGate, CommandSpec, DOMAIN_APPROVAL_SIG, Evidence,
    EvidenceBody, EvidenceLog, EvidenceVerifyReport, Gate, GateExpectation, LegacyGate,
    RepoSubject, SelfApproval, Subject, TrustedPublicKey, VerificationSummary, VerifiedApprovals,
    approval_signing_payload, parse_record_signature, verify_approval_signature,
};
pub use keys::{KeyId, KeyMetadata, KeyStore};
pub use receipts::Receipts;
pub use upgrade::{JOURNAL_POISON, JournalUpgrade, legacy_after_base, repair_journal};

#[cfg(test)]
pub(crate) mod test_support {
    use std::{
        io::{self, Read, Write},
        path::Path,
    };

    use xqua_os::{DirEntry, FileMode, Fs, FsKind, LockHandle, Meta};
    use xqua_os_sim::SimFs;

    pub(crate) struct ReadOnlyFs<'a>(pub(crate) &'a SimFs);

    impl Fs for ReadOnlyFs<'_> {
        fn read(&self, p: &Path) -> io::Result<Vec<u8>> {
            self.0.read(p)
        }
        fn open_read(&self, p: &Path) -> io::Result<Box<dyn Read>> {
            self.0.open_read(p)
        }
        fn read_dir(&self, p: &Path) -> io::Result<Vec<DirEntry>> {
            self.0.read_dir(p)
        }
        fn metadata(&self, p: &Path) -> io::Result<Meta> {
            self.0.metadata(p)
        }
        fn create_dir_all(&self, _p: &Path) -> io::Result<()> {
            panic!("readonly reader must not create_dir_all")
        }
        fn write_new(&self, _p: &Path, _bytes: &[u8], _mode: FileMode) -> io::Result<()> {
            panic!("readonly reader must not write_new")
        }
        fn create_writer(&self, _p: &Path, _mode: FileMode) -> io::Result<Box<dyn Write>> {
            panic!("readonly reader must not create_writer")
        }
        fn append(&self, _p: &Path, _bytes: &[u8]) -> io::Result<()> {
            panic!("readonly reader must not append")
        }
        fn sync_file(&self, _p: &Path) -> io::Result<()> {
            panic!("readonly reader must not sync_file")
        }
        fn sync_dir(&self, _p: &Path) -> io::Result<()> {
            panic!("readonly reader must not sync_dir")
        }
        fn rename(&self, _from: &Path, _to: &Path) -> io::Result<()> {
            panic!("readonly reader must not rename")
        }
        fn remove_file(&self, _p: &Path) -> io::Result<()> {
            panic!("readonly reader must not remove_file")
        }
        fn hard_link(&self, _from: &Path, _to: &Path) -> io::Result<()> {
            panic!("readonly reader must not hard_link")
        }
        fn set_readonly(&self, _p: &Path, _on: bool) -> io::Result<()> {
            panic!("readonly reader must not set_readonly")
        }
        fn fs_kind(&self, p: &Path) -> io::Result<FsKind> {
            self.0.fs_kind(p)
        }
        fn open_lock(&self, _p: &Path) -> io::Result<Box<dyn LockHandle>> {
            panic!("readonly reader must not open_lock")
        }
    }
}
