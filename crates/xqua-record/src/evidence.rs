//! Sealed evidence records: append-only hash chain over legacy record files
//! and `Kind::Evidence` frames in the run journal.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
    path::PathBuf,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use xqua_cas::{
    Journal, canonical_json,
    hash::{evidence_id, hex_decode_32, hex_encode, is_hex16, is_hex64, pubkey_id},
    journal::{self, Draft, Kind},
};
use xqua_home::Home;
use xqua_os::{Error, Host, LockMode, Result, lock_with, replace_unsynced};

/// Who performed a recorded action. `session` is self-declared.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    /// OS or declared user.
    pub user: String,
    /// Session id.
    pub session: String,
    /// Role name.
    pub role: String,
    /// Tool name.
    pub tool: String,
}

/// One repository pinned by a subject.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSubject {
    /// Repository id.
    pub repo_id: String,
    /// Commit id.
    pub commit: String,
    /// Tree id.
    pub tree: String,
}

/// The subject an evidence record is about.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subject {
    /// Session id.
    pub session: String,
    /// Repositories and their exact commits.
    pub repos: Vec<RepoSubject>,
}

/// The command that produced a record.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    /// Tool name.
    pub tool: String,
    /// Argument vector.
    pub argv: Vec<String>,
    /// Working directory.
    pub cwd: String,
}

/// Structured verification summary attached to an evidence record.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationSummary {
    /// Checks or steps executed directly.
    #[serde(default)]
    pub executed: Vec<String>,
    /// Cache, CAS, or shared-store replays verified by digest/receipt.
    #[serde(default)]
    pub replayed_verified: Vec<String>,
    /// Environmental or scope assumptions made during verification.
    #[serde(default)]
    pub assumptions: Vec<String>,
    /// Aspects that could not be verified or failed checks.
    #[serde(default)]
    pub unverified: Vec<String>,
    /// Content-addressed or cryptographic witness digests/keys.
    #[serde(default)]
    pub witnesses: BTreeMap<String, String>,
    /// Formally proved, DST-checked, or bounded-fuzz-verified obligations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proven: Vec<String>,
    /// Explicit axiomatic, bounded-horizon, or environmental trust assumptions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assumed: Vec<String>,
    /// Canonical 64-hex BLAKE3 digest of the proof witness bundle/tree in CAS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_digest: Option<String>,
    /// Pinned verifier toolchain identity (e.g. "lean:4.14.0+rust:1.97.1").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain: Option<String>,
}

/// Cryptographic signature over an approval record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalSignature {
    /// Signature algorithm (`"ed25519"`).
    pub alg: String,
    /// 16 lowercase hex key id (`pubkey_id(public)`).
    pub key_id: String,
    /// 64 lowercase hex raw Ed25519 public key.
    pub public: String,
    /// 128 lowercase hex raw Ed25519 signature.
    pub sig: String,
}

/// One trusted public key pinned by workspace or session signing policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedPublicKey {
    /// 16 lowercase hex key id (`pubkey_id(public)`).
    pub id: String,
    /// 64 lowercase hex raw Ed25519 public key.
    pub public: String,
}

/// Domain separator for approval signatures.
pub const DOMAIN_APPROVAL_SIG: &str = "xqua/approval-sig/v1";

/// Build the non-malleable domain-separated byte payload for an approval signature.
pub fn approval_signing_payload(
    gate_id: &str,
    approver_session: &str,
    subject: &Subject,
    key_id: &str,
) -> Result<Vec<u8>> {
    let subject_canon = canonical_json(subject)?;
    let fields: [&[u8]; 4] = [
        gate_id.as_bytes(),
        approver_session.as_bytes(),
        &subject_canon,
        key_id.as_bytes(),
    ];
    let total_len =
        DOMAIN_APPROVAL_SIG.len() + 1 + fields.iter().map(|f| 8 + f.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(DOMAIN_APPROVAL_SIG.as_bytes());
    out.push(0u8);
    for field in fields {
        out.extend_from_slice(&(field.len() as u64).to_le_bytes());
        out.extend_from_slice(field);
    }
    Ok(out)
}

fn decode_sig_hex(text: &str) -> Result<[u8; 64]> {
    if text.len() != 128 || !text.is_ascii() {
        return Err(Error::invariant(
            "record.signature_malformed",
            "approval signature must be 128 lowercase hex characters",
        ));
    }
    let hi = hex_decode_32(&text[..64]).map_err(|_| {
        Error::invariant(
            "record.signature_malformed",
            "approval signature must be 128 lowercase hex characters",
        )
    })?;
    let lo = hex_decode_32(&text[64..]).map_err(|_| {
        Error::invariant(
            "record.signature_malformed",
            "approval signature must be 128 lowercase hex characters",
        )
    })?;
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&hi);
    out[32..].copy_from_slice(&lo);
    Ok(out)
}

/// Cryptographically verify an approval signature against `(gate_id, approver_session, subject, key_id)`.
pub fn verify_approval_signature(
    gate_id: &str,
    approver_session: &str,
    subject: &Subject,
    sig: &ApprovalSignature,
) -> Result<()> {
    if sig.alg != "ed25519" {
        return Err(Error::invariant(
            "record.signature_malformed",
            format!("unsupported approval signature algorithm {}", sig.alg),
        ));
    }
    if !is_hex16(&sig.key_id) {
        return Err(Error::invariant(
            "record.signature_malformed",
            "approval signature key_id must be 16 lowercase hex characters",
        ));
    }
    let pub32 = hex_decode_32(&sig.public).map_err(|_| {
        Error::invariant(
            "record.signature_malformed",
            "approval signature public key must be 64 lowercase hex characters",
        )
    })?;
    let sig64 = decode_sig_hex(&sig.sig)?;
    if pubkey_id(&pub32) != sig.key_id {
        return Err(Error::invariant(
            "record.signature_key_mismatch",
            format!("public key does not match key_id {}", sig.key_id),
        ));
    }
    let payload = approval_signing_payload(gate_id, approver_session, subject, &sig.key_id)?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &pub32)
        .verify(&payload, &sig64)
        .map_err(|_| {
            Error::invariant(
                "record.signature_invalid",
                format!(
                    "approval signature failed verification for key {}",
                    sig.key_id
                ),
            )
        })?;
    Ok(())
}

/// Extract an optional approval signature from an evidence record's `body`.
pub fn parse_record_signature(record: &Evidence) -> Result<Option<(String, ApprovalSignature)>> {
    let Some(val) = record.body.body.get("signature") else {
        return Ok(None);
    };
    if record.body.kind != "approval" {
        return Err(Error::invariant(
            "record.signature_malformed",
            format!("signature present on non-approval record {}", record.id),
        ));
    }
    let sig: ApprovalSignature = serde_json::from_value(val.clone()).map_err(|e| {
        Error::invariant(
            "record.signature_malformed",
            format!("malformed approval signature: {e}"),
        )
    })?;
    let gate_id = body_field(&record.body.body, "gate").ok_or_else(|| {
        Error::invariant(
            "record.signature_malformed",
            "signed approval record is missing string `gate` field",
        )
    })?;
    Ok(Some((gate_id.to_string(), sig)))
}

/// The canonical body of an evidence record. The id is the hash of this.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct EvidenceBody {
    /// Record schema version.
    pub v: u32,
    /// One of action, gate, approval, land, abandon.
    pub kind: String,
    /// Who.
    pub actor: Actor,
    /// What.
    pub subject: Subject,
    /// How.
    pub command: CommandSpec,
    /// Input keys.
    pub inputs: Value,
    /// Output keys.
    pub outputs: Value,
    /// Process exit code.
    pub exit: i32,
    /// Start time in Unix milliseconds.
    pub started_at: u64,
    /// End time in Unix milliseconds.
    pub ended_at: u64,
    /// Kind-specific payload.
    pub body: Value,
    /// Optional structured verification summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<VerificationSummary>,
}

/// A stored evidence record.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Evidence {
    /// Canonical body hash.
    pub id: String,
    /// Chain position, starting at 1.
    pub seq: u64,
    /// Previous id, `0` for the first record.
    pub prev: String,
    /// The hashed content.
    pub body: EvidenceBody,
}

#[derive(Serialize, Deserialize)]
struct Stored {
    id: String,
    seq: u64,
    prev: String,
    #[serde(flatten)]
    body: EvidenceBody,
}

impl From<Stored> for Evidence {
    fn from(stored: Stored) -> Self {
        Self {
            id: stored.id,
            seq: stored.seq,
            prev: stored.prev,
            body: stored.body,
        }
    }
}

impl Evidence {
    /// The exact bytes whose hash is the id.
    pub fn canonical_body(&self) -> Result<Vec<u8>> {
        canonical_json(&self.body)
    }

    /// Recompute the id.
    pub fn compute_id(&self) -> Result<String> {
        Ok(evidence_id(&self.canonical_body()?))
    }
}

/// A gate a human can approve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gate {
    /// Gate name.
    pub id: String,
    /// The actor whose session ran the gate.
    pub actor: Actor,
    /// Exact subject approved.
    pub subject: Subject,
}

/// Returned when an approver is the gate author's own session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfApproval;

impl fmt::Display for SelfApproval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an actor cannot approve its own session's gate")
    }
}

impl std::error::Error for SelfApproval {}

/// A separated-duty approval. Private constructor; no deserialization.
#[derive(Clone, Debug)]
pub struct Approval {
    gate: String,
    approver: String,
}

impl Approval {
    /// Build an approval, refusing self approval.
    pub fn new(gate: &Gate, approver: &str) -> std::result::Result<Self, SelfApproval> {
        if approver == gate.actor.session {
            return Err(SelfApproval);
        }
        Ok(Self {
            gate: gate.id.clone(),
            approver: approver.to_string(),
        })
    }

    /// The gate name.
    pub fn gate(&self) -> &str {
        &self.gate
    }

    /// The approver id.
    pub fn approver(&self) -> &str {
        &self.approver
    }
}

/// Proof that the required gates have chain-present, differently-authored
/// approvals. Only `verify_appropriately` can build it.
#[derive(Debug)]
pub struct VerifiedApprovals {
    count: usize,
}

impl VerifiedApprovals {
    /// How many gates were verified.
    pub fn count(&self) -> usize {
        self.count
    }
}

/// One gate the slice-B land or gate step expects to be satisfied.
#[derive(Clone, Debug)]
pub struct GateExpectation<'a> {
    /// Declared gate name.
    pub gate_name: &'a str,
    /// Declared argv digest.
    pub argv_digest: &'a str,
    /// Digest of the gate's current settings.
    pub gate_digest: &'a str,
    /// The current settings for records without a digest.
    pub legacy: Option<LegacyGate<'a>>,
    /// The session repository's HEAD tree.
    pub commit_tree: &'a str,
    /// The session that must have authored the gate evidence.
    pub session: &'a str,
    /// Exact subject approved.
    pub subject: &'a Subject,
    /// An earlier subject whose approvals also count, when the caller has
    /// proved the current subject carries its reviewed content unchanged.
    pub carried: Option<CarriedGate<'a>>,
}

/// The current settings of a gate, as far as a record that an earlier version
/// sealed without a gate digest can prove them. `None` in place of this value
/// means that such a record proves too little and never counts.
#[derive(Clone, Copy, Debug)]
pub struct LegacyGate<'a> {
    /// Declared sandbox mode.
    pub sandbox: &'a str,
    /// Declared network access.
    pub network: bool,
    /// The gate or its workspace requires verified input tracing.
    pub read_patch_required: bool,
    /// Whether results of earlier test runs may stand in, verified or confined.
    pub replays: bool,
    /// Whether results replayed from confined runs may stand in.
    pub confined_replays: bool,
    /// Whether quarantined suites may be skipped over.
    pub quarantined: bool,
}

/// The origin side of a carried approval: a passing gate record by the same
/// session for the same gate and settings, at this subject and tree.
#[derive(Clone, Copy, Debug)]
pub struct CarriedGate<'a> {
    /// The subject the origin gate and its approvals were recorded over.
    pub subject: &'a Subject,
    /// The origin repository's HEAD tree.
    pub commit_tree: &'a str,
    /// As [`GateExpectation::legacy`], for records of the origin commit.
    pub legacy: Option<LegacyGate<'a>>,
}

/// Verify report for the evidence chain.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EvidenceVerifyReport {
    /// Records checked.
    pub checked: usize,
    /// Record files absent from the log.
    pub orphans: Vec<String>,
    /// Journal segments verified.
    pub journal_segments: usize,
    /// Declared repair gaps passed in the journal.
    pub journal_gaps: u64,
    /// Approval signatures cryptographically verified across the chain.
    pub signatures_verified: usize,
    /// Records with structured verification summaries checked for proof consistency.
    #[serde(default)]
    pub proof_checked: usize,
    /// Records asserting verified replay entries.
    #[serde(default)]
    pub replayed_verified_records: usize,
    /// Records asserting confined Seatbelt replay entries in `assumptions`.
    #[serde(default)]
    pub replayed_confined_records: usize,
    /// Records whose proof summary contains unverified entries.
    #[serde(default)]
    pub unverified_records: usize,
}

const DISALLOWED_TEST_REPLAY_ASSUMPTIONS: &[&str] = &[
    "readpatch:off",
    "readpatch:confined",
    "readpatch_backend:off",
    "readpatch_backend:unsupported",
    "readpatch_backend:confined-seatbelt-v1",
    "sandbox:off",
    "sandbox:windows-restricted-v1",
    "sandbox:windows-restricted-v2",
    "sandbox:unsupported",
    "sandbox:landlock-v1",
    "sandbox:landlock-v2",
    "sandbox:landlock-v3",
];

const REQUIRED_CONFINED_REPLAY_ASSUMPTIONS: &[&str] = &[
    "sandbox:seatbelt-v1",
    "network:false",
    "readpatch_backend:confined-seatbelt-v1",
    "readpatch:confined",
];

const DISALLOWED_CONFINED_REPLAY_ASSUMPTIONS: &[&str] = &[
    "readpatch:off",
    "readpatch:untraced",
    "readpatch_backend:off",
    "readpatch_backend:unsupported",
    "readpatch_backend:seccomp-trace-v1",
    "network:true",
    "sandbox:off",
    "sandbox:unsupported",
];

fn is_disallowed_confined_assumption(a: &str) -> bool {
    DISALLOWED_CONFINED_REPLAY_ASSUMPTIONS.contains(&a)
        || a.starts_with("sandbox:landlock-")
        || a.starts_with("sandbox:windows-restricted-")
}

fn check_action_test_cache_roots(record: &Evidence, label: &str) -> Result<()> {
    let valid_roots = record
        .body
        .body
        .get("test_cache_roots")
        .and_then(|roots| roots.get("records"))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            !arr.is_empty() && arr.iter().all(|item| item.as_str().is_some_and(is_hex64))
        });
    if !valid_roots {
        return Err(Error::invariant(
            "evidence.proof_inconsistent",
            format!(
                "action record {} asserts {label} without valid non-empty body.test_cache_roots.records",
                record.id
            ),
        ));
    }
    Ok(())
}

fn parse_replayed_confined_count(
    summary: &VerificationSummary,
) -> Option<std::result::Result<usize, String>> {
    let entries: Vec<&str> = summary
        .assumptions
        .iter()
        .filter_map(|a| a.strip_prefix("tests:replayed_confined="))
        .collect();
    if entries.is_empty() {
        return None;
    }
    if entries.len() > 1 {
        return Some(Err("multiple tests:replayed_confined entries".to_string()));
    }
    match entries[0].parse::<usize>() {
        Ok(n) if n > 0 => Some(Ok(n)),
        Ok(_) => Some(Err("tests:replayed_confined must be > 0".to_string())),
        Err(_) => Some(Err(format!(
            "invalid tests:replayed_confined count {:?}",
            entries[0]
        ))),
    }
}

const DISALLOWED_FORMAL_PROVEN_ASSUMPTIONS: &[&str] = &[
    "lean:sorry_allowed",
    "lean:unpinned",
    "network:true",
    "sandbox:off",
    "sandbox:unsupported",
    "sandbox:windows-restricted-v1",
    "sandbox:windows-restricted-v2",
    "sandbox:landlock-v1",
    "sandbox:landlock-v2",
    "sandbox:landlock-v3",
];

fn check_gate_replay_evidence(
    record: &Evidence,
    summary: &VerificationSummary,
    label: &str,
) -> Result<()> {
    if let Some(bad) = summary
        .unverified
        .iter()
        .find(|u| matches!(u.as_str(), "readpatch:unverified" | "sandbox:unenforced"))
    {
        return Err(Error::invariant(
            "evidence.proof_inconsistent",
            format!(
                "gate record {} asserts {label} while unverified contains {bad}",
                record.id
            ),
        ));
    }
    let valid_action_evidence = record
        .body
        .body
        .get("action_evidence")
        .and_then(Value::as_str)
        .is_some_and(is_hex64);
    if !valid_action_evidence {
        return Err(Error::invariant(
            "evidence.proof_inconsistent",
            format!(
                "gate record {} asserts {label} without valid body.action_evidence",
                record.id
            ),
        ));
    }
    Ok(())
}

/// Validate structured `proof` consistency on a single evidence record.
///
/// Legacy records (`proof == None`) and compile-only replays (`engine:fresh_slots=...`)
/// pass unchanged. Fails with `evidence.proof_inconsistent` (exit 4) when an
/// `action` or `gate` record claims `tests:replayed_verified:` or
/// `prove:formal:replayed_verified` alongside disallowed assumptions, unverified
/// gate posture, or missing witness bindings, or claims `proven` entries without
/// a valid 64-hex `witness_digest` or under disallowed formal assumptions.
pub fn verify_proof_consistency(record: &Evidence) -> Result<()> {
    let Some(summary) = &record.body.proof else {
        return Ok(());
    };
    let kind = record.body.kind.as_str();
    if !matches!(kind, "action" | "gate") {
        return Ok(());
    }
    if !summary.proven.is_empty() {
        if !summary.witness_digest.as_deref().is_some_and(is_hex64) {
            return Err(Error::invariant(
                "evidence.proof_inconsistent",
                format!(
                    "{kind} record {} asserts proven entries without valid 64-hex witness_digest",
                    record.id
                ),
            ));
        }
        if summary
            .proven
            .iter()
            .any(|entry| entry.starts_with("formal:"))
            && let Some(bad) = summary
                .assumptions
                .iter()
                .find(|a| DISALLOWED_FORMAL_PROVEN_ASSUMPTIONS.contains(&a.as_str()))
        {
            return Err(Error::invariant(
                "evidence.proof_inconsistent",
                format!(
                    "{kind} record {} asserts formal proven under disallowed assumption {bad}",
                    record.id
                ),
            ));
        }
    }
    let has_test_replay = summary
        .replayed_verified
        .iter()
        .any(|entry| entry.starts_with("tests:replayed_verified:"));
    if has_test_replay {
        if let Some(bad) = summary
            .assumptions
            .iter()
            .find(|a| DISALLOWED_TEST_REPLAY_ASSUMPTIONS.contains(&a.as_str()))
        {
            return Err(Error::invariant(
                "evidence.proof_inconsistent",
                format!(
                    "{kind} record {} asserts tests:replayed_verified under disallowed assumption {bad}",
                    record.id
                ),
            ));
        }
        match kind {
            "gate" => check_gate_replay_evidence(record, summary, "tests:replayed_verified")?,
            "action" => check_action_test_cache_roots(record, "tests:replayed_verified")?,
            _ => {}
        }
    }
    if let Some(count_res) = parse_replayed_confined_count(summary) {
        if let Err(reason) = count_res {
            return Err(Error::invariant(
                "evidence.proof_inconsistent",
                format!("{kind} record {} {reason}", record.id),
            ));
        }
        if let Some(missing) = REQUIRED_CONFINED_REPLAY_ASSUMPTIONS
            .iter()
            .find(|req| !summary.assumptions.iter().any(|a| a == **req))
        {
            return Err(Error::invariant(
                "evidence.proof_inconsistent",
                format!(
                    "{kind} record {} asserts tests:replayed_confined without required assumption {missing}",
                    record.id
                ),
            ));
        }
        if let Some(bad) = summary
            .assumptions
            .iter()
            .find(|a| is_disallowed_confined_assumption(a.as_str()))
        {
            return Err(Error::invariant(
                "evidence.proof_inconsistent",
                format!(
                    "{kind} record {} asserts tests:replayed_confined under disallowed assumption {bad}",
                    record.id
                ),
            ));
        }
        match kind {
            "gate" => check_gate_replay_evidence(record, summary, "tests:replayed_confined")?,
            "action" => check_action_test_cache_roots(record, "tests:replayed_confined")?,
            _ => {}
        }
    }
    let has_formal_replay = summary
        .replayed_verified
        .iter()
        .any(|entry| entry == "prove:formal:replayed_verified");
    if has_formal_replay {
        if let Some(bad) = summary.assumptions.iter().find(|a| {
            DISALLOWED_TEST_REPLAY_ASSUMPTIONS.contains(&a.as_str())
                || matches!(a.as_str(), "network:true" | "lean:sorry_allowed")
        }) {
            return Err(Error::invariant(
                "evidence.proof_inconsistent",
                format!(
                    "{kind} record {} asserts prove:formal:replayed_verified under disallowed assumption {bad}",
                    record.id
                ),
            ));
        }
        if kind == "gate" {
            check_gate_replay_evidence(record, summary, "prove:formal:replayed_verified")?;
        }
        if !summary
            .witnesses
            .get("formal_cert_record")
            .is_some_and(|v| is_hex64(v))
        {
            return Err(Error::invariant(
                "evidence.proof_inconsistent",
                format!(
                    "{kind} record {} asserts prove:formal:replayed_verified without valid 64-hex witnesses.formal_cert_record",
                    record.id
                ),
            ));
        }
    }
    Ok(())
}

/// The evidence chain for one home.
pub struct EvidenceLog<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
}

impl<'a> EvidenceLog<'a> {
    /// Bind the chain to a home and its seams.
    pub fn new(home: &'a Home, host: &'a Host<'a>) -> Self {
        Self { home, host }
    }

    fn log_path(&self) -> PathBuf {
        self.home.path("evidence/log.ndjson")
    }

    fn records_dir(&self) -> PathBuf {
        self.home.path("evidence/records")
    }

    fn lock_path(&self) -> PathBuf {
        self.home.path("evidence/log.lock")
    }

    fn step(&self, step: &str) -> Result<()> {
        self.host
            .fp
            .check(&format!("record.evidence.{step}"))
            .map_err(Error::from_fault)
    }

    pub(crate) fn read_complete_log(&self) -> Result<Vec<Line>> {
        let fs = self.host.raw_fs();
        let bytes = match fs.read(&self.log_path()) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(Error::from_io("record.log_read", e)),
        };
        let cut = bytes
            .iter()
            .rposition(|b| *b == b'\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        let text = String::from_utf8_lossy(&bytes[..cut]);
        let mut lines = Vec::new();
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let (Some(seq), Some(prev), Some(id)) = (parts.next(), parts.next(), parts.next())
            else {
                return Err(Error::invariant(
                    "record.log_corrupt",
                    "a log line is not `seq prev id`",
                ));
            };
            let seq = seq.parse::<u64>().map_err(|_| {
                Error::invariant("record.log_corrupt", "a log sequence is not a number")
            })?;
            lines.push(Line {
                seq,
                prev: prev.to_string(),
                id: id.to_string(),
            });
        }
        Ok(lines)
    }

    fn read_legacy_record(&self, id: &str) -> Result<Evidence> {
        let path = self.records_dir().join(format!("{id}.json"));
        let bytes = self
            .host
            .raw_fs()
            .read(&path)
            .map_err(|e| Error::from_io("record.read", e))?;
        let stored: Stored = serde_json::from_slice(&bytes)
            .map_err(|e| Error::invariant("record.corrupt", e.to_string()))?;
        Ok(stored.into())
    }

    fn legacy_dedup(&self, id: &str, journal: &Journal<'_>) -> Result<Option<Evidence>> {
        let path = self.records_dir().join(format!("{id}.json"));
        if self.host.raw_fs().metadata(&path).is_err() {
            return Ok(None);
        }
        let log = journal.read(None, &|_| false)?;
        let legacy_limit = if log.cursor.is_some() {
            log.base.vs
        } else {
            u64::MAX
        };
        let lines = self.read_complete_log()?;
        if !lines
            .iter()
            .any(|line| line.seq <= legacy_limit && line.id == id)
        {
            return Ok(None);
        }
        let record = self.read_legacy_record(id)?;
        if record.id != id || record.compute_id()? != id {
            return Err(Error::invariant(
                "record.chain_break",
                format!("record {id} was tampered with"),
            ));
        }
        Ok(Some(record))
    }

    /// Append one record under the rank-80 lock (then rank-90 inside the
    /// journal writer), commit it durably, and return it with its id.
    pub fn append(&self, body: EvidenceBody) -> Result<Evidence> {
        let raw_fs = self.host.raw_fs();
        self.step("1")?;
        let _lock = lock_with(
            raw_fs,
            &self.lock_path(),
            LockMode::Exclusive,
            self.home.lock_deadline_ns(),
            self.host.clock,
        )?;
        let id = Evidence {
            id: String::new(),
            seq: 0,
            prev: String::new(),
            body: body.clone(),
        }
        .compute_id()?;

        let journal = Journal::new(self.home, self.host);
        // Check dedup against legacy `evidence/records/<id>.json`.
        if let Some(existing) = self.legacy_dedup(&id, &journal)? {
            return Ok(existing);
        }
        // Check dedup against the journal evidence index; verify frame on hit.
        if let Some(frame) = journal.index_get(&id) {
            let stored: Stored = serde_json::from_value(frame.body).map_err(|e| {
                Error::invariant(
                    "journal.corrupt",
                    format!(
                        "evidence frame at s{:06}:{} is invalid: {e}",
                        frame.seg, frame.offset
                    ),
                )
            })?;
            let existing: Evidence = stored.into();
            if existing.id != id || existing.compute_id()? != id {
                return Err(Error::invariant(
                    "record.chain_break",
                    format!("record {id} was tampered with"),
                ));
            }
            return Ok(existing);
        }

        let writer = journal.writer()?;
        let mut created: Option<Evidence> = None;
        let appended = writer.append(&mut |tail| {
            if created.is_some() {
                return Ok(None);
            }
            let seq = tail.vs + 1;
            let prev = tail.vid.clone();
            let ev = Evidence {
                id: id.clone(),
                seq,
                prev: prev.clone(),
                body: body.clone(),
            };
            let stored = Stored {
                id: ev.id.clone(),
                seq: ev.seq,
                prev: ev.prev.clone(),
                body: ev.body.clone(),
            };
            let val = serde_json::to_value(&stored)
                .map_err(|e| Error::operational("record.encode", e.to_string()))?;
            created = Some(ev);
            Ok(Some(Draft::evidence(&id, val)))
        })?;
        drop(writer);

        let commit_appended = appended.clone();
        if let Some(deferred) = self.host.deferred() {
            deferred.wal().commit_now(
                deferred.raw(),
                Box::new(move |raw| journal::commit(raw, &commit_appended)),
            )?;
        } else {
            journal::commit(raw_fs, &commit_appended)?;
        }
        self.step("5")?;

        if let Some(loc) = appended.locs.first() {
            let _ = journal.index_put(&id, &appended, loc);
        }
        Ok(created.expect("one evidence frame drafted"))
    }

    /// One rank-80 then rank-90 append of a dev run's closing frames.
    /// Order is the receipt, then `events`, then the evidence record when
    /// `body` is `Some` and that id is new. An id already on the chain still
    /// appends the receipt and events, commits them, and returns that record.
    /// `body` is `None` only for the f4 crash split, which must observe
    /// `build.completed` and no evidence.
    pub fn append_dev_batch(
        &self,
        receipt_key: &str,
        receipt: &Value,
        events: Vec<(String, Actor, Subject, Value)>,
        body: Option<EvidenceBody>,
    ) -> Result<Option<Evidence>> {
        let raw_fs = self.host.raw_fs();
        self.step("1")?;
        let _lock = lock_with(
            raw_fs,
            &self.lock_path(),
            LockMode::Exclusive,
            self.home.lock_deadline_ns(),
            self.host.clock,
        )?;
        let journal = Journal::new(self.home, self.host);
        let mut preexisting = None;
        let id = if let Some(body) = &body {
            let id = Evidence {
                id: String::new(),
                seq: 0,
                prev: String::new(),
                body: body.clone(),
            }
            .compute_id()?;
            if let Some(existing) = self.legacy_dedup(&id, &journal)? {
                preexisting = Some(existing);
                None
            } else if let Some(frame) = journal.index_get(&id) {
                let stored: Stored = serde_json::from_value(frame.body).map_err(|e| {
                    Error::invariant(
                        "journal.corrupt",
                        format!(
                            "evidence frame at s{:06}:{} is invalid: {e}",
                            frame.seg, frame.offset
                        ),
                    )
                })?;
                let existing: Evidence = stored.into();
                if existing.id != id || existing.compute_id()? != id {
                    return Err(Error::invariant(
                        "record.chain_break",
                        format!("record {id} was tampered with"),
                    ));
                }
                preexisting = Some(existing);
                None
            } else {
                Some(id)
            }
        } else {
            None
        };

        let writer = journal.writer()?;
        let events_log = crate::EventLog::new(self.home, self.host);
        let mut receipt_left = Some((receipt_key.to_string(), receipt.clone()));
        let mut event_at = 0;
        let mut body_left = if preexisting.is_some() { None } else { body };
        let mut created: Option<Evidence> = None;
        let id_owned = id.clone();
        let appended = writer.append(&mut |tail| {
            if let Some((key, value)) = receipt_left.take() {
                return Ok(Some(Draft::receipt(&key, value)));
            }
            if event_at < events.len() {
                let (kind, actor, subject, data) = events[event_at].clone();
                event_at += 1;
                return Ok(Some(events_log.event_draft(
                    tail.es + 1,
                    &kind,
                    actor,
                    subject,
                    data,
                )?));
            }
            if let Some(body) = body_left.take() {
                let id = id_owned.clone().expect("evidence id");
                let seq = tail.vs + 1;
                let prev = tail.vid.clone();
                let ev = Evidence {
                    id: id.clone(),
                    seq,
                    prev: prev.clone(),
                    body,
                };
                let stored = Stored {
                    id: ev.id.clone(),
                    seq: ev.seq,
                    prev: ev.prev.clone(),
                    body: ev.body.clone(),
                };
                let val = serde_json::to_value(&stored)
                    .map_err(|e| Error::operational("record.encode", e.to_string()))?;
                created = Some(ev);
                return Ok(Some(Draft::evidence(&id, val)));
            }
            Ok(None)
        })?;
        drop(writer);

        let commit_appended = appended.clone();
        if let Some(deferred) = self.host.deferred() {
            deferred.wal().commit_now(
                deferred.raw(),
                Box::new(move |raw| journal::commit(raw, &commit_appended)),
            )?;
        } else {
            journal::commit(raw_fs, &commit_appended)?;
        }
        self.step("5")?;
        if let Some(id) = &id
            && let Some(loc) = appended.locs.last()
        {
            let _ = journal.index_put(id, &appended, loc);
        }
        Ok(created.or(preexisting))
    }

    fn walk_raw_records(&self) -> Result<(Vec<Evidence>, usize, u64, BTreeSet<String>)> {
        self.walk_raw_records_with(true)
    }

    fn walk_raw_records_with(
        &self,
        serve: bool,
    ) -> Result<(Vec<Evidence>, usize, u64, BTreeSet<String>)> {
        let journal = Journal::new(self.home, self.host);
        let segments = journal.segments()?.len();
        let log = if serve {
            journal.read(None, &|kind| kind == Kind::Evidence)?
        } else {
            journal.peek(None, &|kind| kind == Kind::Evidence)?
        };
        let legacy_limit = if log.cursor.is_some() {
            log.base.vs
        } else {
            u64::MAX
        };

        let mut raw = Vec::new();
        let mut known = BTreeSet::new();
        let mut expected_prev = "0".to_string();
        let mut last_seq = 0u64;

        for line in self.read_complete_log()? {
            if line.seq > legacy_limit {
                continue;
            }
            if line.seq <= last_seq {
                return Err(Error::invariant(
                    "record.chain_break",
                    "evidence sequence did not increase",
                ));
            }
            if line.prev != expected_prev {
                return Err(Error::invariant(
                    "record.chain_break",
                    format!("record {} does not follow the previous id", line.id),
                ));
            }
            let record = self.read_legacy_record(&line.id)?;
            if record.id != line.id
                || record.compute_id()? != line.id
                || record.seq != line.seq
                || record.prev != line.prev
            {
                return Err(Error::invariant(
                    "record.chain_break",
                    format!("record {} was tampered with", line.id),
                ));
            }
            last_seq = line.seq;
            expected_prev = line.id.clone();
            known.insert(line.id);
            raw.push(record);
        }

        let mut saw_gap = false;
        for frame in log.frames {
            if frame.after_gap {
                saw_gap = true;
            }
            if frame.kind != Kind::Evidence {
                continue;
            }
            let stored: Stored = serde_json::from_value(frame.body).map_err(|e| {
                Error::invariant(
                    "journal.corrupt",
                    format!(
                        "evidence frame at s{:06}:{} is invalid: {e}",
                        frame.seg, frame.offset
                    ),
                )
            })?;
            let record: Evidence = stored.into();
            if record.compute_id()? != record.id
                || record.id != frame.tail.vid
                || record.seq != frame.tail.vs
            {
                return Err(Error::invariant(
                    "record.chain_break",
                    format!("record {} was tampered with", record.id),
                ));
            }
            if record.seq <= last_seq {
                return Err(Error::invariant(
                    "record.chain_break",
                    "evidence sequence did not increase",
                ));
            }
            if !saw_gap && record.prev != expected_prev {
                return Err(Error::invariant(
                    "record.chain_break",
                    format!("record {} does not follow the previous id", record.id),
                ));
            }
            saw_gap = false;
            last_seq = record.seq;
            expected_prev = record.id.clone();
            known.insert(record.id.clone());
            raw.push(record);
        }

        Ok((raw, segments, log.gaps, known))
    }

    /// Chain-present record ids in chain order (collapsed by id, first wins).
    pub fn chain_ids(&self) -> Result<Vec<String>> {
        Ok(self.records()?.into_iter().map(|r| r.id).collect())
    }

    /// Read one chain-present record by id, returning the lowest sequence when
    /// duplicates exist. Checks legacy file, then `journal.index_get`, then
    /// scans the journal. Fails closed on `journal.corrupt`.
    pub fn read_record(&self, id: &str) -> Result<Evidence> {
        let journal = Journal::new(self.home, self.host);
        let base_log = journal.read(None, &|_| false)?;
        if let Some(record) = self.legacy_dedup(id, &journal)? {
            return Ok(record);
        }
        if let Some(frame) = journal.index_get(id)
            && frame.tail.vs <= base_log.base.vs + 1
        {
            let stored: Stored = serde_json::from_value(frame.body).map_err(|e| {
                Error::invariant(
                    "journal.corrupt",
                    format!(
                        "evidence frame at s{:06}:{} is invalid: {e}",
                        frame.seg, frame.offset
                    ),
                )
            })?;
            let record: Evidence = stored.into();
            if record.id != id || record.compute_id()? != id {
                return Err(Error::invariant(
                    "record.chain_break",
                    format!("record {id} was tampered with"),
                ));
            }
            return Ok(record);
        }
        let log = journal.read(None, &|kind| kind == Kind::Evidence)?;
        for frame in log.frames {
            if frame.kind != Kind::Evidence {
                continue;
            }
            if frame.tail.vid != id {
                continue;
            }
            let stored: Stored = serde_json::from_value(frame.body).map_err(|e| {
                Error::invariant(
                    "journal.corrupt",
                    format!(
                        "evidence frame at s{:06}:{} is invalid: {e}",
                        frame.seg, frame.offset
                    ),
                )
            })?;
            let record: Evidence = stored.into();
            if record.id != id || record.compute_id()? != id {
                return Err(Error::invariant(
                    "record.chain_break",
                    format!("record {id} was tampered with"),
                ));
            }
            return Ok(record);
        }
        Err(Error::from_io(
            "record.read",
            io::Error::new(io::ErrorKind::NotFound, format!("evidence {id} not found")),
        ))
    }

    /// Walk the chain over raw legacy lines and journal frames, verify linkage
    /// and hashes before deduplicating, and report orphan record files.
    pub fn verify(&self) -> Result<EvidenceVerifyReport> {
        let (raw, journal_segments, journal_gaps, known) = self.walk_raw_records()?;
        let mut signatures_verified = 0usize;
        let mut proof_checked = 0usize;
        let mut replayed_verified_records = 0usize;
        let mut replayed_confined_records = 0usize;
        let mut unverified_records = 0usize;
        for record in &raw {
            if let Some((gate_id, sig)) = parse_record_signature(record)? {
                verify_approval_signature(
                    &gate_id,
                    &record.body.actor.session,
                    &record.body.subject,
                    &sig,
                )?;
                signatures_verified += 1;
            }
            if let Some(summary) = &record.body.proof {
                verify_proof_consistency(record)?;
                proof_checked += 1;
                if !summary.replayed_verified.is_empty() {
                    replayed_verified_records += 1;
                }
                if summary
                    .assumptions
                    .iter()
                    .any(|a| a.starts_with("tests:replayed_confined="))
                {
                    replayed_confined_records += 1;
                }
                if !summary.unverified.is_empty() {
                    unverified_records += 1;
                }
            }
        }
        let mut report = EvidenceVerifyReport {
            checked: raw.len(),
            orphans: Vec::new(),
            journal_segments,
            journal_gaps,
            signatures_verified,
            proof_checked,
            replayed_verified_records,
            replayed_confined_records,
            unverified_records,
        };
        if let Ok(entries) = self.host.raw_fs().read_dir(&self.records_dir()) {
            for entry in entries {
                if entry.is_dir {
                    continue;
                }
                if let Some(id) = entry.name.strip_suffix(".json")
                    && !known.contains(id)
                {
                    report.orphans.push(id.to_string());
                }
            }
        }
        Ok(report)
    }

    /// Every chain-present record, in chain order, collapsing identical bodies
    /// by id (lowest sequence wins). Fails closed on
    /// `journal.corrupt` or `record.chain_break`.
    pub fn records(&self) -> Result<Vec<Evidence>> {
        let (raw, _, _, _) = self.walk_raw_records_with(true)?;
        Ok(collapse_records(raw))
    }

    /// Read-only equivalent of [`Self::records`] using [`Journal::peek`].
    /// Performs zero writes or fsyncs and fails closed on `journal.corrupt`
    /// or `record.chain_break`.
    pub fn records_readonly(&self) -> Result<Vec<Evidence>> {
        let (raw, _, _, _) = self.walk_raw_records_with(false)?;
        Ok(collapse_records(raw))
    }

    /// Rebuild missing evidence index lines from verified `Kind::Evidence`
    /// frames in the journal (repair step 6).
    pub fn rebuild_index(&self) -> Result<usize> {
        let journal = Journal::new(self.home, self.host);
        let log = journal.read(None, &|kind| kind == Kind::Evidence)?;
        let fs = self.host.raw_fs();
        let mut seen = BTreeSet::new();
        let mut rebuilt = 0usize;
        for frame in log.frames {
            if frame.kind != Kind::Evidence {
                continue;
            }
            let id = frame.tail.vid.clone();
            if !seen.insert(id.clone()) {
                continue;
            }
            if journal.index_get(&id).is_some() {
                continue;
            }
            let seg_path = self
                .home
                .path("journal")
                .join(format!("s{:06}.jnl", frame.seg));
            // Segment header is 68-byte frame head + "XQJ1"(4) + seg(4) + nonce(16):
            // nonce sits at byte offset 76..92.
            let nonce_bytes = fs
                .read_range(&seg_path, 76, 16)
                .map_err(|e| Error::from_io("journal.index", e))?;
            let len_bytes = fs
                .read_range(&seg_path, frame.offset, 4)
                .map_err(|e| Error::from_io("journal.index", e))?;
            let len = u32::from_be_bytes(len_bytes.try_into().expect("four bytes")) as usize;
            let line = format!(
                "{} {} {} {}",
                frame.seg,
                frame.offset,
                len,
                hex_encode(&nonce_bytes)
            );
            let index_path = self
                .home
                .path("journal/index/evidence")
                .join(&id[..2.min(id.len())])
                .join(&id);
            replace_unsynced(fs, &self.home.cas_tmp(), &index_path, line.as_bytes())
                .map_err(|e| Error::from_io("journal.index", e))?;
            rebuilt += 1;
        }
        Ok(rebuilt)
    }

    /// The first expected gate that passed on its subject, but never under the
    /// current settings: `xqua.toml` changed after the gate ran.
    pub fn superseded_gate<'e>(
        &self,
        expectations: &[GateExpectation<'e>],
    ) -> Result<Option<&'e str>> {
        let records = self.records()?;
        Ok(expectations
            .iter()
            .find(|expectation| {
                records
                    .iter()
                    .any(|record| gate_passed(record, expectation))
                    && !records
                        .iter()
                        .any(|record| gate_matches(record, expectation, &records))
            })
            .map(|expectation| expectation.gate_name))
    }

    /// Verify the slice-B gate binding with one distinct approval per expectation.
    ///
    /// Delegates to [`Self::verify_gate_bindings_min`] with `min_approvals = 1`.
    pub fn verify_gate_bindings(
        &self,
        expectations: &[GateExpectation<'_>],
    ) -> Result<VerifiedApprovals> {
        self.verify_gate_bindings_min(expectations, 1)
    }

    /// Verify each expectation has `min_approvals` distinct approver sessions.
    ///
    /// Zero counted approvers is `record.approval_missing`. When more than one
    /// approval is required and at least one distinct approver exists but the
    /// count is still short, the code is `record.approvals_insufficient`.
    /// Callers that know why a higher floor was requested map that code
    /// themselves. This crate does not name sessions or workspaces.
    pub fn verify_gate_bindings_min(
        &self,
        expectations: &[GateExpectation<'_>],
        min_approvals: usize,
    ) -> Result<VerifiedApprovals> {
        self.verify_gate_bindings_with_signing(expectations, min_approvals, None)
    }

    /// Verify each expectation has `min_approvals` distinct approver sessions,
    /// and when `trusted_keys` is `Some`, distinct trusted signing keys paired
    /// 1-to-1 with distinct sessions.
    ///
    /// A gate can have several passing records. One of them alone has to meet the
    /// floor: approvals of different records are never added up. Otherwise the
    /// error is that of the record with the most approvers, the oldest if equal.
    pub fn verify_gate_bindings_with_signing(
        &self,
        expectations: &[GateExpectation<'_>],
        min_approvals: usize,
        trusted_keys: Option<&[TrustedPublicKey]>,
    ) -> Result<VerifiedApprovals> {
        let records = self.records()?;
        let mut count = 0;
        for expectation in expectations {
            let gates: Vec<&Evidence> = records
                .iter()
                .filter(|record| gate_matches(record, expectation, &records))
                .collect();
            if gates.is_empty() {
                let reason = if records
                    .iter()
                    .any(|record| gate_passed(record, expectation))
                {
                    "; its earlier pass was made under other settings, so run it again"
                } else {
                    ""
                };
                return Err(Error::invariant(
                    "record.gate_missing",
                    format!(
                        "gate {} has no bound evidence in session {}{reason}",
                        expectation.gate_name, expectation.session
                    ),
                ));
            }
            let origin = expectation.carried.map(|carried| GateExpectation {
                subject: carried.subject,
                commit_tree: carried.commit_tree,
                legacy: carried.legacy,
                carried: None,
                ..*expectation
            });
            let origin_gates: Vec<&Evidence> = match &origin {
                Some(origin) => records
                    .iter()
                    .filter(|record| gate_matches(record, origin, &records))
                    .collect(),
                None => Vec::new(),
            };
            let mut closest: Option<(usize, Error)> = None;
            for gate in gates {
                let approvals: Vec<&Evidence> = records
                    .iter()
                    .filter(|record| {
                        approval_matches(record, gate, expectation)
                            || origin.as_ref().is_some_and(|origin| {
                                origin_gates.iter().any(|origin_gate| {
                                    approval_matches(record, origin_gate, origin)
                                })
                            })
                    })
                    .collect();
                match check_approvals(
                    expectation.gate_name,
                    &approvals,
                    min_approvals,
                    trusted_keys,
                ) {
                    Ok(()) => {
                        closest = None;
                        break;
                    }
                    Err(error) => {
                        let approvers = approvals
                            .iter()
                            .map(|record| record.body.actor.session.as_str())
                            .collect::<BTreeSet<_>>()
                            .len();
                        if closest.as_ref().is_none_or(|(most, _)| approvers > *most) {
                            closest = Some((approvers, error));
                        }
                    }
                }
            }
            if let Some((_, error)) = closest {
                return Err(error);
            }
            count += 1;
        }
        Ok(VerifiedApprovals { count })
    }

    /// Verified, chain-present, differently-authored approvals for `required`.
    pub fn verify_approvals(
        &self,
        author: &Actor,
        subject: &Subject,
        required: &[String],
    ) -> Result<VerifiedApprovals> {
        let records = self.records()?;
        let mut count = 0;
        for gate in required {
            let found = records.iter().any(|record| {
                record.body.kind == "gate"
                    && record.body.exit == 0
                    && record.body.body.get("gate").and_then(Value::as_str) == Some(gate.as_str())
                    && &record.body.subject == subject
                    && record.body.actor.session != author.session
            });
            if !found {
                return Err(Error::operational(
                    "record.approval_missing",
                    format!("gate {gate} has no verified approval"),
                ));
            }
            count += 1;
        }
        Ok(VerifiedApprovals { count })
    }
}

fn collapse_records(raw: Vec<Evidence>) -> Vec<Evidence> {
    let mut seen = BTreeSet::new();
    let mut collapsed = Vec::with_capacity(raw.len());
    for record in raw {
        if seen.insert(record.id.clone()) {
            collapsed.push(record);
        }
    }
    collapsed
}

fn body_field<'a>(body: &'a Value, name: &str) -> Option<&'a str> {
    body.get(name).and_then(Value::as_str)
}

fn body_exit(body: &Value) -> Option<i64> {
    body.get("exit").and_then(Value::as_i64)
}

/// A passing run of the expected gate on the expected subject, whatever its
/// command and settings were.
fn gate_passed(record: &Evidence, expectation: &GateExpectation<'_>) -> bool {
    let body = &record.body.body;
    record.body.kind == "gate"
        && record.body.exit == 0
        && body_exit(body).is_none_or(|exit| exit == 0)
        && &record.body.subject == expectation.subject
        && record.body.actor.session == expectation.session
        && body_field(body, "gate_name") == Some(expectation.gate_name)
}

fn gate_matches(
    record: &Evidence,
    expectation: &GateExpectation<'_>,
    records: &[Evidence],
) -> bool {
    let body = &record.body.body;
    gate_passed(record, expectation)
        && body_exit(body) == Some(0)
        && body_field(body, "argv_digest") == Some(expectation.argv_digest)
        && body_field(body, "commit_tree") == Some(expectation.commit_tree)
        && body_field(body, "input_tree") == Some(expectation.commit_tree)
        && match body.get("gate_digest") {
            Some(digest) => digest.as_str() == Some(expectation.gate_digest),
            None => expectation
                .legacy
                .is_some_and(|live| legacy_matches(record, &live, records)),
        }
}

/// Whether a record that has no gate digest proves the current settings.
fn legacy_matches(record: &Evidence, live: &LegacyGate<'_>, records: &[Evidence]) -> bool {
    let Some(proof) = &record.body.proof else {
        return false;
    };
    // The declared values come first; an engine run adds the ones it observed.
    let declared = |key: &str| {
        proof
            .assumptions
            .iter()
            .find_map(|entry| entry.strip_prefix(key))
    };
    let network = if live.network { "true" } else { "false" };
    let replayed = |prefix: &str| {
        proof
            .replayed_verified
            .iter()
            .chain(&proof.assumptions)
            .any(|entry| entry.starts_with(prefix))
    };
    declared("sandbox:") == Some(live.sandbox)
        && declared("network:") == Some(network)
        && (!live.read_patch_required || inputs_verified(record, proof, records))
        && (live.replays || !replayed("tests:replayed_"))
        && (live.confined_replays || !replayed("tests:replayed_confined"))
        && (live.quarantined
            || !proof
                .unverified
                .iter()
                .any(|entry| entry.starts_with("tests:quarantined")))
}

/// Whether the gate required verified inputs, or its action turned out to have
/// them.
fn inputs_verified(gate: &Evidence, proof: &VerificationSummary, records: &[Evidence]) -> bool {
    proof
        .assumptions
        .iter()
        .any(|entry| entry == "readpatch:require")
        || body_field(&gate.body.body, "action_evidence").is_some_and(|id| {
            records.iter().any(|record| {
                record.id == id
                    && record.body.kind == "action"
                    && body_field(&record.body.body, "read_patch_status") == Some("verified")
            })
        })
}

/// Whether `approvals` of one gate record meet the floor, with distinct trusted
/// keys when signing is required.
fn check_approvals(
    gate_name: &str,
    approvals: &[&Evidence],
    min_approvals: usize,
    trusted_keys: Option<&[TrustedPublicKey]>,
) -> Result<()> {
    match trusted_keys {
        None => {
            let mut approvers = BTreeSet::new();
            for record in approvals {
                if let Some((gate_id, sig)) = parse_record_signature(record)? {
                    verify_approval_signature(
                        &gate_id,
                        &record.body.actor.session,
                        &record.body.subject,
                        &sig,
                    )?;
                }
                approvers.insert(record.body.actor.session.as_str());
            }
            let distinct = approvers.len();
            if distinct == 0 {
                return Err(Error::invariant(
                    "record.approval_missing",
                    format!("gate {gate_name} has no verified approval"),
                ));
            }
            if distinct < min_approvals {
                return Err(Error::invariant(
                    "record.approvals_insufficient",
                    format!(
                        "gate {gate_name} has {distinct} distinct approval(s); {min_approvals} required"
                    ),
                ));
            }
        }
        Some(trusted) => {
            let mut total_matches = 0usize;
            let mut saw_unsigned = false;
            let mut saw_untrusted = false;
            let mut valid_pairs: Vec<(&str, String)> = Vec::new();
            let mut distinct_sessions = BTreeSet::new();
            let mut distinct_key_ids = BTreeSet::new();

            for record in approvals {
                total_matches += 1;
                let Some((gate_id, sig)) = parse_record_signature(record)? else {
                    saw_unsigned = true;
                    continue;
                };
                verify_approval_signature(
                    &gate_id,
                    &record.body.actor.session,
                    &record.body.subject,
                    &sig,
                )?;
                let Some(tk) = trusted.iter().find(|k| k.id == sig.key_id) else {
                    saw_untrusted = true;
                    continue;
                };
                if tk.public != sig.public {
                    return Err(Error::invariant(
                        "record.signature_key_mismatch",
                        format!("trusted key {} public key mismatch", sig.key_id),
                    ));
                }
                let session = record.body.actor.session.as_str();
                distinct_sessions.insert(session);
                distinct_key_ids.insert(sig.key_id.clone());
                valid_pairs.push((session, sig.key_id));
            }

            if total_matches == 0 {
                return Err(Error::invariant(
                    "record.approval_missing",
                    format!("gate {gate_name} has no verified approval"),
                ));
            }
            if valid_pairs.is_empty() {
                if saw_untrusted {
                    return Err(Error::invariant(
                        "record.signature_untrusted",
                        format!("gate {gate_name} approvals are signed only by untrusted keys"),
                    ));
                }
                return Err(Error::invariant(
                    "record.signature_missing",
                    format!("gate {gate_name} requires signed approvals"),
                ));
            }
            if distinct_sessions.len() >= min_approvals && distinct_key_ids.len() < min_approvals {
                return Err(Error::invariant(
                    "record.signature_duplicate_key",
                    format!(
                        "gate {gate_name} has {} distinct session(s) but only {} distinct trusted key(s); {min_approvals} required",
                        distinct_sessions.len(),
                        distinct_key_ids.len()
                    ),
                ));
            }
            let matched =
                max_disjoint_session_key_pairs(&distinct_sessions, &distinct_key_ids, &valid_pairs);
            if matched < min_approvals {
                if saw_untrusted && !saw_unsigned {
                    return Err(Error::invariant(
                        "record.signature_untrusted",
                        format!(
                            "gate {gate_name} needs {min_approvals} trusted signed approval(s); found untrusted signature(s)"
                        ),
                    ));
                }
                if saw_unsigned && total_matches >= min_approvals {
                    return Err(Error::invariant(
                        "record.signature_missing",
                        format!(
                            "gate {gate_name} needs {min_approvals} signed approval(s); found unsigned approval(s)"
                        ),
                    ));
                }
                return Err(Error::invariant(
                    "record.approvals_insufficient",
                    format!(
                        "gate {gate_name} has {matched} distinct trusted signed approval(s); {min_approvals} required"
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn approval_matches(record: &Evidence, gate: &Evidence, expectation: &GateExpectation<'_>) -> bool {
    if record.body.kind != "approval" {
        return false;
    }
    if &record.body.subject != expectation.subject {
        return false;
    }
    if record.body.actor.session == expectation.session {
        return false;
    }
    body_field(&record.body.body, "gate") == Some(gate.id.as_str())
}

fn max_disjoint_session_key_pairs(
    sessions: &BTreeSet<&str>,
    keys: &BTreeSet<String>,
    pairs: &[(&str, String)],
) -> usize {
    let session_list: Vec<&str> = sessions.iter().copied().collect();
    let key_list: Vec<&str> = keys.iter().map(String::as_str).collect();
    let mut adj = vec![Vec::new(); session_list.len()];
    for (session, key_id) in pairs {
        if let (Ok(u), Ok(v)) = (
            session_list.binary_search(session),
            key_list.binary_search(&key_id.as_str()),
        ) && !adj[u].contains(&v)
        {
            adj[u].push(v);
        }
    }
    max_bipartite_matching(session_list.len(), key_list.len(), &adj)
}

fn max_bipartite_matching(num_left: usize, num_right: usize, adj: &[Vec<usize>]) -> usize {
    fn dfs(
        u: usize,
        adj: &[Vec<usize>],
        seen: &mut [bool],
        match_right: &mut [Option<usize>],
    ) -> bool {
        for &v in &adj[u] {
            if seen[v] {
                continue;
            }
            seen[v] = true;
            if match_right[v].is_none_or(|prev| dfs(prev, adj, seen, match_right)) {
                match_right[v] = Some(u);
                return true;
            }
        }
        false
    }

    let mut match_right = vec![None; num_right];
    let mut matched = 0usize;
    for u in 0..num_left {
        let mut seen = vec![false; num_right];
        if dfs(u, adj, &mut seen, &mut match_right) {
            matched += 1;
        }
    }
    matched
}

pub(crate) struct Line {
    pub(crate) seq: u64,
    pub(crate) prev: String,
    pub(crate) id: String,
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use xqua_home::{Home, MapEnv};
    use xqua_os_sim::{SimClock, SimFaults, SimFs};

    use super::*;
    use crate::test_support::ReadOnlyFs;

    #[test]
    fn records_readonly_performs_zero_writes_or_fsyncs() {
        let fs = SimFs::new();
        let clock = SimClock::new();
        let fp = SimFaults::new();
        let host = Host {
            fs: &fs,
            clock: &clock,
            fp: &fp,
        };
        let home_path = if cfg!(windows) { r"C:\xqua" } else { "/xqua" };
        let env = MapEnv::new().with_var("XQUA_HOME", home_path);
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");

        let log = EvidenceLog::new(&home, &host);
        let body = EvidenceBody {
            v: 1,
            kind: "action".into(),
            actor: Actor {
                session: "s1".into(),
                ..Actor::default()
            },
            subject: Subject {
                session: "s1".into(),
                repos: Vec::new(),
            },
            body: json!({"ok": true}),
            ..EvidenceBody::default()
        };
        let ev = log.append(body).expect("append");

        let ro_fs = ReadOnlyFs(&fs);
        let ro_host = Host {
            fs: &ro_fs,
            clock: &clock,
            fp: &fp,
        };
        let records = EvidenceLog::new(&home, &ro_host)
            .records_readonly()
            .expect("records_readonly");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].id, ev.id);
    }

    fn setup_log<'a>(fs: &'a SimFs, clock: &'a SimClock, fp: &'a SimFaults) -> (Home, Host<'a>) {
        let host = Host { fs, clock, fp };
        let home_path = if cfg!(windows) { r"C:\xqua" } else { "/xqua" };
        let env = MapEnv::new().with_var("XQUA_HOME", home_path);
        let home = Home::resolve(&env, &host).expect("home");
        home.ensure(&host).expect("ensure");
        (home, host)
    }

    fn base_body(kind: &str, body: Value, proof: Option<VerificationSummary>) -> EvidenceBody {
        EvidenceBody {
            v: 1,
            kind: kind.into(),
            actor: Actor {
                session: "s1".into(),
                ..Actor::default()
            },
            subject: Subject {
                session: "s1".into(),
                repos: Vec::new(),
            },
            body,
            proof,
            ..EvidenceBody::default()
        }
    }

    #[test]
    fn verify_proof_consistency_accepts_legacy_and_valid_test_replays() {
        let fs = SimFs::new();
        let clock = SimClock::new();
        let fp = SimFaults::new();
        let (home, host) = setup_log(&fs, &clock, &fp);
        let log = EvidenceLog::new(&home, &host);

        // 1. Legacy record without proof.
        log.append(base_body("action", json!({"ok": true}), None))
            .expect("legacy");

        // 2. Legacy compile-only replay without test_cache_roots.
        log.append(base_body(
            "action",
            json!({"ok": true}),
            Some(VerificationSummary {
                replayed_verified: vec!["engine:fresh_slots=2".into()],
                assumptions: vec!["sandbox:off".into(), "readpatch:off".into()],
                ..VerificationSummary::default()
            }),
        ))
        .expect("compile replay");

        // 3. Valid action record with tests:replayed_verified and valid test_cache_roots.
        let rec_hex = "ab".repeat(32);
        let action_ev = log
            .append(base_body(
                "action",
                json!({
                    "test_cache_roots": {
                        "records": [rec_hex],
                        "blobs": ["cd".repeat(32)],
                    }
                }),
                Some(VerificationSummary {
                    replayed_verified: vec![
                        "tests:replayed_verified:suites=1,passed=2,doctests=0".into(),
                    ],
                    assumptions: vec![
                        "sandbox:landlock-v4".into(),
                        "readpatch:auto".into(),
                        "readpatch_backend:seccomp-trace-v1".into(),
                    ],
                    unverified: vec!["tests:ignored=1".into()],
                    ..VerificationSummary::default()
                }),
            ))
            .expect("valid action test replay");

        // 4. Valid gate record with tests:replayed_verified, valid action_evidence, and NO enginekey.
        log.append(base_body(
            "gate",
            json!({"action_evidence": action_ev.id}),
            Some(VerificationSummary {
                replayed_verified: vec![
                    "tests:replayed_verified:suites=1,passed=2,doctests=0".into(),
                ],
                assumptions: vec![
                    "sandbox:landlock-v4".into(),
                    "readpatch:require".into(),
                    "readpatch_backend:seccomp-trace-v1".into(),
                ],
                ..VerificationSummary::default()
            }),
        ))
        .expect("valid gate test replay");

        let report = log.verify().expect("verify consistent chain");
        assert_eq!(report.checked, 4);
        assert_eq!(report.proof_checked, 3);
        assert_eq!(report.replayed_verified_records, 3);
        assert_eq!(report.unverified_records, 1);
    }

    #[test]
    fn verify_proof_consistency_rejects_contradictions() {
        let valid_hex = "ef".repeat(32);
        let disallowed = [
            "readpatch:off",
            "readpatch:confined",
            "readpatch_backend:off",
            "readpatch_backend:unsupported",
            "readpatch_backend:confined-seatbelt-v1",
            "sandbox:off",
            "sandbox:windows-restricted-v1",
            "sandbox:windows-restricted-v2",
            "sandbox:unsupported",
            "sandbox:landlock-v1",
            "sandbox:landlock-v2",
            "sandbox:landlock-v3",
        ];

        for bad_assumption in disallowed {
            let fs = SimFs::new();
            let clock = SimClock::new();
            let fp = SimFaults::new();
            let (home, host) = setup_log(&fs, &clock, &fp);
            let log = EvidenceLog::new(&home, &host);
            log.append(base_body(
                "action",
                json!({"test_cache_roots": {"records": [valid_hex]}}),
                Some(VerificationSummary {
                    replayed_verified: vec![
                        "tests:replayed_verified:suites=1,passed=1,doctests=0".into(),
                    ],
                    assumptions: vec![bad_assumption.into()],
                    ..VerificationSummary::default()
                }),
            ))
            .expect("append");
            let err = log.verify().expect_err("must reject disallowed assumption");
            assert_eq!(
                (err.code.as_str(), err.exit),
                ("evidence.proof_inconsistent", 4)
            );
        }

        // Action missing/empty/non-hex64 test_cache_roots.records -> proof_inconsistent.
        for bad_body in [
            json!({}),
            json!({"test_cache_roots": {}}),
            json!({"test_cache_roots": {"records": []}}),
            json!({"test_cache_roots": {"records": ["not-hex64"]}}),
        ] {
            let fs = SimFs::new();
            let clock = SimClock::new();
            let fp = SimFaults::new();
            let (home, host) = setup_log(&fs, &clock, &fp);
            let log = EvidenceLog::new(&home, &host);
            log.append(base_body(
                "action",
                bad_body,
                Some(VerificationSummary {
                    replayed_verified: vec![
                        "tests:replayed_verified:suites=1,passed=1,doctests=0".into(),
                    ],
                    assumptions: vec!["sandbox:landlock-v4".into()],
                    ..VerificationSummary::default()
                }),
            ))
            .expect("append");
            let err = log.verify().expect_err("must reject bad test_cache_roots");
            assert_eq!(
                (err.code.as_str(), err.exit),
                ("evidence.proof_inconsistent", 4)
            );
        }

        // Gate with unverified readpatch/sandbox or missing/non-hex64 action_evidence -> proof_inconsistent.
        for (body, unverified) in [
            (
                json!({"action_evidence": valid_hex}),
                vec!["readpatch:unverified".to_string()],
            ),
            (
                json!({"action_evidence": valid_hex}),
                vec!["sandbox:unenforced".to_string()],
            ),
            (json!({}), Vec::new()),
            (json!({"action_evidence": "short"}), Vec::new()),
        ] {
            let fs = SimFs::new();
            let clock = SimClock::new();
            let fp = SimFaults::new();
            let (home, host) = setup_log(&fs, &clock, &fp);
            let log = EvidenceLog::new(&home, &host);
            log.append(base_body(
                "gate",
                body,
                Some(VerificationSummary {
                    replayed_verified: vec![
                        "tests:replayed_verified:suites=1,passed=1,doctests=0".into(),
                    ],
                    assumptions: vec!["sandbox:landlock-v4".into()],
                    unverified,
                    ..VerificationSummary::default()
                }),
            ))
            .expect("append");
            let err = log.verify().expect_err("must reject inconsistent gate");
            assert_eq!(
                (err.code.as_str(), err.exit),
                ("evidence.proof_inconsistent", 4)
            );
        }
    }

    #[test]
    fn verify_proof_consistency_confined_seatbelt_records() {
        let valid_hex = "ab".repeat(32);
        let valid_assumptions = || {
            vec![
                "sandbox:seatbelt-v1".to_string(),
                "network:false".to_string(),
                "readpatch:confined".to_string(),
                "readpatch_backend:confined-seatbelt-v1".to_string(),
                "tests:replayed_confined=2".to_string(),
            ]
        };

        // 1. Valid action + gate confined records increment replayed_confined_records only.
        let fs = SimFs::new();
        let clock = SimClock::new();
        let fp = SimFaults::new();
        let (home, host) = setup_log(&fs, &clock, &fp);
        let log = EvidenceLog::new(&home, &host);
        let action_ev = log
            .append(base_body(
                "action",
                json!({"test_cache_roots": {"records": [valid_hex]}}),
                Some(VerificationSummary {
                    assumptions: valid_assumptions(),
                    ..VerificationSummary::default()
                }),
            ))
            .expect("append confined action");
        log.append(base_body(
            "gate",
            json!({"action_evidence": action_ev.id}),
            Some(VerificationSummary {
                assumptions: valid_assumptions(),
                ..VerificationSummary::default()
            }),
        ))
        .expect("append confined gate");
        let report = log.verify().expect("verify valid confined chain");
        assert_eq!(report.replayed_verified_records, 0);
        assert_eq!(report.replayed_confined_records, 2);

        // 2. Missing any of the 4 required AND assumptions fails with evidence.proof_inconsistent.
        for missing in [
            "sandbox:seatbelt-v1",
            "network:false",
            "readpatch:confined",
            "readpatch_backend:confined-seatbelt-v1",
        ] {
            let assumptions: Vec<String> = valid_assumptions()
                .into_iter()
                .filter(|a| a != missing)
                .collect();
            let ev = Evidence {
                id: "test".into(),
                seq: 1,
                prev: "0".into(),
                body: base_body(
                    "action",
                    json!({"test_cache_roots": {"records": [valid_hex]}}),
                    Some(VerificationSummary {
                        assumptions,
                        ..VerificationSummary::default()
                    }),
                ),
            };
            let err = verify_proof_consistency(&ev).expect_err("missing required assumption");
            assert_eq!(
                (err.code.as_str(), err.exit),
                ("evidence.proof_inconsistent", 4)
            );
        }

        // 3. Disallowed assumptions alongside valid required ones fail.
        for bad in [
            "readpatch_backend:seccomp-trace-v1",
            "sandbox:landlock-v4",
            "sandbox:windows-restricted-v2",
            "network:true",
            "sandbox:off",
            "readpatch:untraced",
            "readpatch:off",
        ] {
            let mut assumptions = valid_assumptions();
            assumptions.push(bad.to_string());
            let ev = Evidence {
                id: "test".into(),
                seq: 1,
                prev: "0".into(),
                body: base_body(
                    "action",
                    json!({"test_cache_roots": {"records": [valid_hex]}}),
                    Some(VerificationSummary {
                        assumptions,
                        ..VerificationSummary::default()
                    }),
                ),
            };
            let err = verify_proof_consistency(&ev).expect_err("disallowed confined assumption");
            assert_eq!(
                (err.code.as_str(), err.exit),
                ("evidence.proof_inconsistent", 4)
            );
        }

        // 4. Zero count, malformed count, duplicate count, and missing witnesses fail.
        for bad_count in [
            vec!["tests:replayed_confined=0"],
            vec!["tests:replayed_confined=abc"],
            vec!["tests:replayed_confined=1", "tests:replayed_confined=2"],
        ] {
            let mut assumptions: Vec<String> = valid_assumptions()
                .into_iter()
                .filter(|a| !a.starts_with("tests:replayed_confined="))
                .collect();
            assumptions.extend(bad_count.into_iter().map(String::from));
            let ev = Evidence {
                id: "test".into(),
                seq: 1,
                prev: "0".into(),
                body: base_body(
                    "action",
                    json!({"test_cache_roots": {"records": [valid_hex]}}),
                    Some(VerificationSummary {
                        assumptions,
                        ..VerificationSummary::default()
                    }),
                ),
            };
            let err = verify_proof_consistency(&ev).expect_err("bad confined count");
            assert_eq!(
                (err.code.as_str(), err.exit),
                ("evidence.proof_inconsistent", 4)
            );
        }

        let no_witness_action = Evidence {
            id: "test".into(),
            seq: 1,
            prev: "0".into(),
            body: base_body(
                "action",
                json!({}),
                Some(VerificationSummary {
                    assumptions: valid_assumptions(),
                    ..VerificationSummary::default()
                }),
            ),
        };
        assert_eq!(
            verify_proof_consistency(&no_witness_action)
                .expect_err("missing action witness")
                .code,
            "evidence.proof_inconsistent"
        );

        let no_witness_gate = Evidence {
            id: "test".into(),
            seq: 1,
            prev: "0".into(),
            body: base_body(
                "gate",
                json!({}),
                Some(VerificationSummary {
                    assumptions: valid_assumptions(),
                    ..VerificationSummary::default()
                }),
            ),
        };
        assert_eq!(
            verify_proof_consistency(&no_witness_gate)
                .expect_err("missing gate witness")
                .code,
            "evidence.proof_inconsistent"
        );
    }
}
