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
    Actor, Approval, ApprovalSignature, CommandSpec, DOMAIN_APPROVAL_SIG, Evidence, EvidenceBody,
    EvidenceLog, EvidenceVerifyReport, Gate, GateExpectation, RepoSubject, SelfApproval, Subject,
    TrustedPublicKey, VerificationSummary, VerifiedApprovals, approval_signing_payload,
    parse_record_signature, verify_approval_signature,
};
pub use keys::{KeyId, KeyMetadata, KeyStore};
pub use receipts::Receipts;
pub use upgrade::{JOURNAL_POISON, JournalUpgrade, legacy_after_base, repair_journal};
