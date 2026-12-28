//! The run journal: events, evidence records, and engine receipts as frames
//! in one append-only segment file per home.
//!
//! An append writes frames unsynced under rank 90; a commit is one fsync of
//! the segment and takes no ranked lock. A frame is cut only at or above a
//! floor proven by fsyncs that completed (the creation end, a `.synced` line
//! of this incarnation, or the synced end embedded in a frame that
//! verifies), never by the tail hint. All journal I/O uses the undecorated
//! seam, so the journal never fires the write-ahead barrier.

use std::{
    io,
    path::{Path, PathBuf},
};

use serde::Deserialize;
use serde_json::{Value, json};
use xqua_home::Home;
use xqua_os::{
    Error, FileMode, Fs, Host, LockHandle, LockMode, Result, atomic_write, lock_with,
    replace_unsynced,
};

use crate::hash::{canonical_json, hash, hex_encode};

const DOMAIN_FRAME: &str = "xqua/journal/v1";
const DOMAIN_KEY: &str = "xqua/journal-key/v1";
const DOMAIN_SYNCED: &str = "xqua/journal-synced/v1";
const DOMAIN_SEALED: &str = "xqua/journal-sealed/v1";
/// A legal length is below 2^24, so a frame starts with a NUL
/// byte, which canonical JSON never contains: no frame verifies at an offset
/// inside another frame's payload.
const MAX_FRAME: usize = 16 * 1024 * 1024 - 1;
const FRAME_HEAD: usize = 68;
const HEADER_BYTES: usize = FRAME_HEAD + 24;
const NONCE_BYTES: usize = 16;
/// A segment at or over this length takes no more appends.
pub const SEGMENT_ROLL_BYTES: u64 = 64 * 1024 * 1024;

type Nonce = [u8; NONCE_BYTES];

/// What a frame carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One durable event.
    Event,
    /// One evidence record.
    Evidence,
    /// One engine receipt.
    Receipt,
    /// The append state at a segment's start.
    Base,
    /// The journal's own record of a cut crash tail.
    Cut,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Event => "event",
            Kind::Evidence => "evidence",
            Kind::Receipt => "receipt",
            Kind::Base => "base",
            Kind::Cut => "cut",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "event" => Kind::Event,
            "evidence" => Kind::Evidence,
            "receipt" => Kind::Receipt,
            "base" => Kind::Base,
            "cut" => Kind::Cut,
            _ => return None,
        })
    }
}

/// The append state after a frame: event sequence, evidence sequence, and
/// the last evidence id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tail {
    /// Event sequence.
    pub es: u64,
    /// Evidence sequence.
    pub vs: u64,
    /// Last evidence id, `"0"` before the first.
    pub vid: String,
}

impl Tail {
    /// The state of a home with no history.
    pub fn zero() -> Self {
        Self {
            es: 0,
            vs: 0,
            vid: "0".to_string(),
        }
    }
}

/// One frame to append. The journal fills in the sequences.
pub struct Draft {
    kind: Kind,
    id: String,
    body: Value,
    set: Option<Tail>,
}

impl Draft {
    /// An event frame; `body` is the event with `seq` one past the tail's.
    pub fn event(seq: u64, body: Value) -> Self {
        Self {
            kind: Kind::Event,
            id: seq.to_string(),
            body,
            set: None,
        }
    }

    /// An evidence frame; `body` is the stored record `{id, seq, prev, ..}`.
    pub fn evidence(id: &str, body: Value) -> Self {
        Self {
            kind: Kind::Evidence,
            id: id.to_string(),
            body,
            set: None,
        }
    }

    /// A receipt frame `{path, receipt}`.
    pub fn receipt(path: &str, receipt: Value) -> Self {
        Self {
            kind: Kind::Receipt,
            id: path.to_string(),
            body: json!({"path": path, "receipt": receipt}),
            set: None,
        }
    }

    fn base(tail: &Tail) -> Self {
        Self {
            kind: Kind::Base,
            id: "base".to_string(),
            body: json!({}),
            set: Some(tail.clone()),
        }
    }
}

/// Where one appended frame sits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loc {
    /// Byte offset of the frame in its segment.
    pub offset: u64,
    /// Payload length.
    pub len: usize,
}

/// The result of an append: what a commit needs, and the new tail.
#[derive(Clone, Debug)]
pub struct Appended {
    /// The segment file the frames went into.
    pub seg: PathBuf,
    /// Its number.
    pub number: u32,
    /// Its incarnation.
    pub nonce: [u8; 16],
    /// The end of the last frame appended.
    pub end: u64,
    /// The append state after the last frame.
    pub tail: Tail,
    /// One locator per drafted frame, in order.
    pub locs: Vec<Loc>,
    synced: PathBuf,
    tmp: PathBuf,
}

/// One served frame.
#[derive(Clone, Debug)]
pub struct Frame {
    /// What it carries.
    pub kind: Kind,
    /// The append state after it.
    pub tail: Tail,
    /// Its segment number.
    pub seg: u32,
    /// Its byte offset.
    pub offset: u64,
    /// The body (`Null` for a kind the reader did not ask for).
    pub body: Value,
    /// True for the first base of a segment that follows a declared gap.
    pub after_gap: bool,
}

/// A resume position: everything before it was verified by this reader.
#[derive(Clone, Debug)]
pub struct Cursor {
    seg: u32,
    nonce: Nonce,
    offset: u64,
    tail: Tail,
    seen_non_base: bool,
    first: u32,
    base: Tail,
    gaps: u64,
    after_gap: bool,
}

/// What a read returned.
#[derive(Clone, Debug)]
pub struct Log {
    /// The effective base of the first segment: legacy entries with a
    /// sequence at or below it precede the frames.
    pub base: Tail,
    /// The frames, in append order.
    pub frames: Vec<Frame>,
    /// Declared discontinuities passed (repairs).
    pub gaps: u64,
    /// Where the next read resumes; `None` when the journal has no segment.
    pub cursor: Option<Cursor>,
}

/// One repaired segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repaired {
    /// Segment number.
    pub seg: u32,
    /// Where its verified prefix ends.
    pub at: u64,
    /// Bytes moved to quarantine.
    pub bytes: u64,
    /// Hash-valid frames found in the quarantined bytes.
    pub frames_seen: u64,
    /// The quarantine file.
    pub quarantine: PathBuf,
}

/// How a byte range of a segment scans against the floor.
#[derive(Debug, PartialEq, Eq)]
enum Scan {
    /// Every byte is a verified frame.
    Clean { end: u64 },
    /// Verified frames up to `end`, then a crash tail at or above the floor.
    Tail { end: u64 },
    /// A failure below the floor, or a hash-valid frame that breaks the
    /// semantic rule.
    Corrupt { at: u64 },
}

#[derive(Deserialize)]
struct Meta {
    j: u32,
    k: String,
    es: u64,
    vs: u64,
    vid: String,
    se: u64,
    #[allow(dead_code)]
    body: serde::de::IgnoredAny,
}

impl Meta {
    fn tail(&self) -> Tail {
        Tail {
            es: self.es,
            vs: self.vs,
            vid: self.vid.clone(),
        }
    }
}

#[derive(Clone, Debug, serde::Serialize, Deserialize)]
struct Gap {
    at: u64,
    quarantine: String,
    es_max: u64,
    vs_max: u64,
    vid: String,
    nonce: String,
}

enum Fail {
    Corrupt { seg: u32, at: u64 },
    Other(Error),
}

impl From<Error> for Fail {
    fn from(error: Error) -> Self {
        Fail::Other(error)
    }
}

impl From<Fail> for Error {
    fn from(fail: Fail) -> Self {
        match fail {
            Fail::Corrupt { seg, at } => Error::invariant(
                "journal.corrupt",
                format!(
                    "journal segment s{seg:06} is corrupt at byte {at}; run `xqua store verify --repair-journal`"
                ),
            ),
            Fail::Other(error) => error,
        }
    }
}

type Walk<T> = std::result::Result<T, Fail>;

fn frame_hash(nonce: &Nonce, offset: u64, key: &[u8], payload: &[u8]) -> [u8; 32] {
    // The nonce and the offset are in the hash, so bytes of
    // another incarnation or another position never verify here.
    hash(DOMAIN_FRAME, &[nonce, &offset.to_le_bytes(), key, payload])
}

fn encode_frame(nonce: &Nonce, offset: u64, key: &[u8; 32], payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(FRAME_HEAD + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(key);
    frame.extend_from_slice(&frame_hash(nonce, offset, key, payload));
    frame.extend_from_slice(payload);
    frame
}

fn encode_header(number: u32, nonce: &Nonce) -> Vec<u8> {
    let mut payload = Vec::with_capacity(24);
    payload.extend_from_slice(b"XQJ1");
    payload.extend_from_slice(&number.to_be_bytes());
    payload.extend_from_slice(nonce);
    encode_frame(nonce, 0, &[0u8; 32], &payload)
}

/// The segment number and nonce of a valid header frame.
fn parse_header(bytes: &[u8]) -> Option<(u32, Nonce)> {
    let head = bytes.get(..HEADER_BYTES)?;
    if head[..4] != 24u32.to_be_bytes() || head[4..36].iter().any(|&b| b != 0) {
        return None;
    }
    let payload = &head[FRAME_HEAD..];
    if &payload[..4] != b"XQJ1" {
        return None;
    }
    let number = u32::from_be_bytes(payload[4..8].try_into().ok()?);
    let nonce: Nonce = payload[8..24].try_into().ok()?;
    (head[36..68] == frame_hash(&nonce, 0, &head[4..36], payload)).then_some((number, nonce))
}

/// The payload of the frame at `pos` of `bytes` (which start at absolute
/// offset `base`), when it is complete and its hash verifies.
fn frame_at<'b>(bytes: &'b [u8], base: u64, pos: usize, nonce: &Nonce) -> Option<&'b [u8]> {
    let head = bytes.get(pos..pos.checked_add(FRAME_HEAD)?)?;
    let len = u32::from_be_bytes(head[..4].try_into().ok()?) as usize;
    if len > MAX_FRAME {
        return None;
    }
    let payload = bytes.get(pos + FRAME_HEAD..(pos + FRAME_HEAD).checked_add(len)?)?;
    (head[36..68] == frame_hash(nonce, base + pos as u64, &head[4..36], payload)).then_some(payload)
}

fn frame_key(kind: Kind, id: &str) -> [u8; 32] {
    hash(DOMAIN_KEY, &[kind.as_str().as_bytes(), id.as_bytes()])
}

fn payload(kind: Kind, tail: &Tail, se: u64, body: &Value) -> Result<Vec<u8>> {
    canonical_json(&json!({
        "j": 1,
        "k": kind.as_str(),
        "es": tail.es,
        "vs": tail.vs,
        "vid": tail.vid,
        "se": se,
        "body": body,
    }))
}

/// A frame continues its predecessor.
fn continues(prev: &Tail, meta: &Meta, kind: Kind) -> bool {
    match kind {
        Kind::Event => meta.es == prev.es + 1 && meta.vs == prev.vs && meta.vid == prev.vid,
        Kind::Evidence => meta.es == prev.es && meta.vs == prev.vs + 1,
        Kind::Receipt | Kind::Cut => {
            meta.es == prev.es && meta.vs == prev.vs && meta.vid == prev.vid
        }
        Kind::Base => true,
    }
}

struct Scanned {
    scan: Scan,
    /// The tail after the last verified frame, when one was passed.
    tail: Option<Tail>,
    /// Start of the last verified frame.
    last: Option<u64>,
    seen_non_base: bool,
}

/// Walk frames in `bytes` (absolute offset `base`) against `floor`. On the
/// first frame that fails (zero fill, short header, length overrun, hash) at
/// `x`: `Corrupt` when `x < floor`, else `Tail`. A hash-valid frame that is
/// not the journal's JSON shape or does not continue its predecessor is
/// `Corrupt` wherever it sits: a hash-valid frame is never a torn write.
fn scan(
    bytes: &[u8],
    base: u64,
    floor: u64,
    nonce: &Nonce,
    mut prev: Option<Tail>,
    mut seen_non_base: bool,
    each: &mut impl FnMut(Kind, &Meta, u64, &[u8]) -> Result<()>,
) -> Result<Scanned> {
    let mut pos = 0usize;
    let mut last = None;
    let done = |scan, tail, last, seen_non_base| {
        Ok(Scanned {
            scan,
            tail,
            last,
            seen_non_base,
        })
    };
    while pos < bytes.len() {
        let at = base + pos as u64;
        let Some(body) = frame_at(bytes, base, pos, nonce) else {
            // Guard (I4): strictly below the floor is corruption; at or
            // above it is the crash tail. There is no floor-0 heuristic and
            // no "a valid frame follows" rule.
            let scan = if at < floor {
                Scan::Corrupt { at }
            } else {
                Scan::Tail { end: at }
            };
            return done(scan, prev, last, seen_non_base);
        };
        let meta = serde_json::from_slice::<Meta>(body).ok();
        let kind = meta.as_ref().and_then(|m| Kind::parse(&m.k));
        let (Some(meta), Some(kind)) = (meta, kind) else {
            return done(Scan::Corrupt { at }, prev, last, seen_non_base);
        };
        let legal = meta.j == 1
            && prev.as_ref().is_none_or(|p| continues(p, &meta, kind))
            && !(kind == Kind::Base && seen_non_base);
        if !legal {
            return done(Scan::Corrupt { at }, prev, last, seen_non_base);
        }
        seen_non_base |= kind != Kind::Base;
        each(kind, &meta, at, body)?;
        prev = Some(meta.tail());
        last = Some(at);
        pos += FRAME_HEAD + body.len();
    }
    done(
        Scan::Clean {
            end: base + bytes.len() as u64,
        },
        prev,
        last,
        seen_non_base,
    )
}

fn marker_line(domain: &str, nonce: &Nonce, end: u64) -> String {
    let check = hash(domain, &[nonce, &end.to_le_bytes()]);
    format!(
        "v1 {} {end} {}\n",
        hex_encode(nonce),
        &hex_encode(&check)[..16]
    )
}

/// A `.synced` (or `.sealed`) line counts only when it parses,
/// its check matches, and it names this segment incarnation.
fn parse_marker(domain: &str, bytes: &[u8], nonce: &Nonce) -> Option<u64> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut fields = text.strip_suffix('\n')?.split(' ');
    let (v, hex, end, check) = (
        fields.next()?,
        fields.next()?,
        fields.next()?,
        fields.next()?,
    );
    if v != "v1" || fields.next().is_some() {
        return None;
    }
    let end = end.parse::<u64>().ok()?;
    // Guard (I5): a line of another incarnation proves nothing.
    if hex != hex_encode(nonce) {
        return None;
    }
    (marker_line(domain, nonce, end) == text && !check.is_empty()).then_some(end)
}

fn parse_hint(bytes: &[u8]) -> Option<(u64, u64)> {
    let (end, start) = std::str::from_utf8(bytes)
        .ok()?
        .strip_prefix("v2 ")?
        .strip_suffix('\n')?
        .split_once(' ')?;
    Some((end.parse().ok()?, start.parse().ok()?))
}

struct Head {
    nonce: Nonce,
    /// The creation end: the end of the first base frame.
    h: u64,
    base: Tail,
}

/// An opened active segment, ready for an append.
struct Active {
    number: u32,
    path: PathBuf,
    nonce: Nonce,
    len: u64,
    floor: u64,
    tail: Tail,
    cut: Option<Value>,
}

/// The journal of one home.
pub struct Journal<'a> {
    home: &'a Home,
    host: &'a Host<'a>,
    roll_bytes: u64,
}

/// Rank 90 held exclusive: the only way to append, cut, roll, or repair.
pub struct Writer<'j> {
    journal: &'j Journal<'j>,
    _lock: Box<dyn LockHandle>,
}

impl<'a> Journal<'a> {
    /// Bind the journal to a home and its seams.
    pub fn new(home: &'a Home, host: &'a Host<'a>) -> Self {
        Self {
            home,
            host,
            roll_bytes: SEGMENT_ROLL_BYTES,
        }
    }

    /// Roll at `bytes` instead of [`SEGMENT_ROLL_BYTES`] (tests).
    #[doc(hidden)]
    pub fn with_roll_bytes(mut self, bytes: u64) -> Self {
        self.roll_bytes = bytes;
        self
    }

    fn fs(&self) -> &dyn Fs {
        self.host.raw_fs()
    }

    fn dir(&self) -> PathBuf {
        self.home.path("journal")
    }

    fn seg_path(&self, number: u32) -> PathBuf {
        self.dir().join(format!("s{number:06}.jnl"))
    }

    fn marker(&self, number: u32, ext: &str) -> PathBuf {
        self.dir().join(format!("s{number:06}.{ext}"))
    }

    fn step(&self, name: &str) -> Result<()> {
        self.host
            .fp
            .check(&format!("journal.step.{name}"))
            .map_err(Error::from_fault)
    }

    fn io(code: &str) -> impl Fn(io::Error) -> Error + '_ {
        move |e| Error::from_io(code, e)
    }

    /// Segment numbers, ascending.
    pub fn segments(&self) -> Result<Vec<u32>> {
        let entries = match self.fs().read_dir(&self.dir()) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::from_io("journal.list", e)),
        };
        let mut out: Vec<u32> = entries
            .iter()
            .filter(|e| !e.is_dir)
            .filter_map(|e| {
                let digits = e.name.strip_prefix('s')?.strip_suffix(".jnl")?;
                (digits.len() == 6).then(|| digits.parse().ok())?
            })
            .collect();
        out.sort_unstable();
        Ok(out)
    }

    fn durable(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        atomic_write(
            self.fs(),
            &self.home.cas_tmp(),
            path,
            bytes,
            FileMode::Private,
        )
        .map_err(Self::io("journal.marker"))
    }

    fn write_synced(&self, number: u32, nonce: &Nonce, end: u64) -> Result<()> {
        self.durable(
            &self.marker(number, "synced"),
            marker_line(DOMAIN_SYNCED, nonce, end).as_bytes(),
        )
    }

    fn read_marker(&self, number: u32, ext: &str, domain: &str, nonce: &Nonce) -> Option<u64> {
        let bytes = self.fs().read(&self.marker(number, ext)).ok()?;
        parse_marker(domain, &bytes, nonce)
    }

    fn read_gap(&self, number: u32) -> Walk<Option<Gap>> {
        match self.fs().read(&self.marker(number, "gap")) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|_| Fail::Corrupt { seg: number, at: 0 }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::from_io("journal.gap_read", e).into()),
        }
    }

    fn write_hint(&self, number: u32, end: u64, start: u64) {
        // Best effort and never a proof: a lost hint costs one scan.
        if let Ok(mut writer) = self
            .fs()
            .create_writer(&self.marker(number, "end"), FileMode::Private)
        {
            let _ = io::Write::write_all(&mut writer, format!("v2 {end} {start}\n").as_bytes());
        }
    }

    fn seg_len(&self, number: u32) -> Result<u64> {
        self.fs()
            .metadata(&self.seg_path(number))
            .map(|m| m.len)
            .map_err(Self::io("journal.meta"))
    }

    /// Header and first base frame of a segment of length `len`. A failed
    /// header or base is corruption: creation made both durable together.
    fn load_head(&self, number: u32, len: u64) -> Walk<Head> {
        let path = self.seg_path(number);
        let fs = self.fs();
        let read = |n: u64| {
            fs.read_range(&path, 0, n.min(len) as usize)
                .map_err(|e| Fail::Other(Error::from_io("journal.read", e)))
        };
        let mut chunk = read(4096)?;
        let Some((stored, nonce)) = parse_header(&chunk) else {
            return Err(Fail::Corrupt { seg: number, at: 0 });
        };
        let bad_base = Fail::Corrupt {
            seg: number,
            at: HEADER_BYTES as u64,
        };
        if stored != number {
            return Err(Fail::Corrupt { seg: number, at: 0 });
        }
        if let Some(head) = chunk.get(HEADER_BYTES..HEADER_BYTES + 4) {
            let total = (HEADER_BYTES + FRAME_HEAD) as u64
                + u64::from(u32::from_be_bytes(head.try_into().expect("four bytes")));
            if total > chunk.len() as u64 && total <= len {
                chunk = read(total)?;
            }
        }
        let Some(body) = frame_at(&chunk, 0, HEADER_BYTES, &nonce) else {
            return Err(bad_base);
        };
        match serde_json::from_slice::<Meta>(body) {
            Ok(meta) if meta.k == "base" && meta.j == 1 => Ok(Head {
                nonce,
                h: (HEADER_BYTES + FRAME_HEAD + body.len()) as u64,
                base: meta.tail(),
            }),
            _ => Err(bad_base),
        }
    }

    /// The frame the hint names, when the hint names exactly the segment's
    /// length and that one frame verifies. The hint's own numbers prove
    /// nothing: it only locates the frame.
    fn hint_frame(&self, number: u32, head: &Head, len: u64) -> Option<(u64, Meta)> {
        let fs = self.fs();
        let (end, start) = parse_hint(&fs.read(&self.marker(number, "end")).ok()?)?;
        if end != len || start < HEADER_BYTES as u64 || start >= end {
            return None;
        }
        if end - start > (MAX_FRAME + FRAME_HEAD) as u64 {
            return None;
        }
        let frame = fs
            .read_range(&self.seg_path(number), start, (end - start) as usize)
            .ok()?;
        let body = frame_at(&frame, start, 0, &head.nonce)?;
        (FRAME_HEAD + body.len() == frame.len()).then_some(())?;
        Some((start, serde_json::from_slice(body).ok()?))
    }

    // Writer.

    /// Take rank 90 (`events/log.lock`) exclusive.
    pub fn writer(&self) -> Result<Writer<'_>> {
        let lock = lock_with(
            self.fs(),
            &self.home.path("events/log.lock"),
            LockMode::Exclusive,
            self.home.lock_deadline_ns(),
            self.host.clock,
        )?;
        Ok(Writer {
            journal: self,
            _lock: lock,
        })
    }

    /// Append the frames `next` drafts (called with the tail before each
    /// frame until it returns `None`) under rank 90, unsynced. The frames are
    /// durable only after [`commit`].
    pub fn append(&self, next: &mut dyn FnMut(&Tail) -> Result<Option<Draft>>) -> Result<Appended> {
        self.writer()?.append(next)
    }

    fn legacy_empty(&self) -> bool {
        let fs = self.fs();
        let events = fs
            .read_dir(&self.home.path("events"))
            .unwrap_or_default()
            .iter()
            .any(|e| e.name.ends_with(".ndjson"));
        let evidence = fs
            .metadata(&self.home.path("evidence/log.ndjson"))
            .is_ok_and(|m| m.len > 0);
        !events && !evidence
    }

    /// Header plus base to a temp file, fsync, rename, fsync
    /// `journal/`, then a durable `.synced` at the creation end, all before
    /// any frame is appended to the segment.
    fn create_segment(&self, number: u32, base: &Tail) -> Result<Active> {
        let fs = self.fs();
        let nonce = xqua_os::random_16().map_err(Self::io("journal.nonce"))?;
        let mut bytes = encode_header(number, &nonce);
        let body = payload(Kind::Base, base, 0, &json!({}))?;
        bytes.extend_from_slice(&encode_frame(
            &nonce,
            HEADER_BYTES as u64,
            &frame_key(Kind::Base, "base"),
            &body,
        ));
        let h = bytes.len() as u64;
        let first = self.segments()?.is_empty();
        fs.create_dir_all(&self.dir())
            .map_err(Self::io("journal.dir"))?;
        fs.create_dir_all(&self.home.cas_tmp())
            .map_err(Self::io("journal.dir"))?;
        let temp = self.home.cas_tmp().join(format!(
            "{}.part",
            xqua_os::random_16_hex().map_err(Self::io("journal.nonce"))?
        ));
        fs.write_new(&temp, &bytes, FileMode::Private)
            .map_err(Self::io("journal.create"))?;
        fs.sync_file(&temp).map_err(Self::io("journal.create"))?;
        self.step("create.temp")?;
        let path = self.seg_path(number);
        fs.rename(&temp, &path)
            .map_err(Self::io("journal.create"))?;
        self.step("create.rename")?;
        // Guard: the directory fsync precedes the first commit
        // of the new segment.
        fs.sync_dir(&self.dir())
            .map_err(Self::io("journal.create"))?;
        if first {
            fs.sync_dir(self.home.root())
                .map_err(Self::io("journal.create"))?;
        }
        self.step("create.dir")?;
        self.write_synced(number, &nonce, h)?;
        self.step("create.synced")?;
        self.write_hint(number, h, HEADER_BYTES as u64);
        Ok(Active {
            number,
            path,
            nonce,
            len: h,
            floor: h,
            tail: base.clone(),
            cut: None,
        })
    }

    /// The tail after the last verified frame below `upto` (one
    /// scan from the creation end when the hint cannot name it).
    fn tail_before(&self, number: u32, head: &Head, upto: u64) -> Walk<(Tail, u64)> {
        let start = HEADER_BYTES as u64;
        let bytes = self
            .fs()
            .read_range(&self.seg_path(number), start, (upto - start) as usize)
            .map_err(|e| Fail::Other(Error::from_io("journal.read", e)))?;
        let scanned = scan(
            &bytes,
            start,
            upto,
            &head.nonce,
            None,
            false,
            &mut |_, _, _, _| Ok(()),
        )?;
        match (scanned.scan, scanned.tail, scanned.last) {
            (Scan::Clean { .. }, Some(tail), Some(last)) => Ok((tail, last)),
            (Scan::Corrupt { at }, _, _) | (Scan::Tail { end: at }, _, _) => {
                Err(Fail::Corrupt { seg: number, at })
            }
            _ => Err(Fail::Corrupt {
                seg: number,
                at: start,
            }),
        }
    }

    fn seal(&self, number: u32, nonce: &Nonce, len: u64) -> Result<()> {
        self.durable(
            &self.marker(number, "sealed"),
            marker_line(DOMAIN_SEALED, nonce, len).as_bytes(),
        )
    }

    /// Find the active segment, compute the floor,
    /// always scan `floor..len`, cut a crash tail, prove an unproven entry,
    /// and roll a full segment.
    fn open_active(&self) -> Walk<Active> {
        let fs = self.fs();
        let Some(&number) = self.segments()?.last() else {
            if !self.legacy_empty() {
                return Err(Error::invariant(
                    "journal.missing_base",
                    "this home has legacy logs and no journal base; run `xqua store verify --repair-journal`",
                )
                .into());
            }
            return Ok(self.create_segment(1, &Tail::zero())?);
        };
        let gap = self.read_gap(number)?;
        if let Some(gap) = &gap {
            let nonce = parse_gap_nonce(&gap.nonce);
            let sealed = self.read_marker(number, "sealed", DOMAIN_SEALED, &nonce);
            if sealed.is_none() {
                // A repair stopped after its gap marker and before its seal.
                return Err(Fail::Corrupt {
                    seg: number,
                    at: gap.at,
                });
            }
            // Repair step 5 after a crash: the successor comes from the marker.
            let base = Tail {
                es: gap.es_max,
                vs: gap.vs_max,
                vid: gap.vid.clone(),
            };
            return Ok(self.create_segment(number + 1, &base)?);
        }
        let path = self.seg_path(number);
        let mut len = self.seg_len(number)?;
        let head = self.load_head(number, len)?;
        if self
            .read_marker(number, "sealed", DOMAIN_SEALED, &head.nonce)
            .is_some()
        {
            // A roll stopped after the seal: create the successor.
            let (tail, _) = match self.hint_frame(number, &head, len) {
                Some((start, meta)) => (meta.tail(), start),
                None if len == head.h => (head.base.clone(), HEADER_BYTES as u64),
                None => self.tail_before(number, &head, len)?,
            };
            return Ok(self.create_segment(number + 1, &tail)?);
        }
        let synced = self.read_marker(number, "synced", DOMAIN_SYNCED, &head.nonce);
        let hint = self.hint_frame(number, &head, len);
        // The floor: F = max(H, S, se of the frame the hint locates).
        let mut floor = head
            .h
            .max(synced.unwrap_or(0))
            .max(hint.as_ref().map_or(0, |(_, meta)| meta.se));
        if len < floor {
            return Err(Fail::Corrupt {
                seg: number,
                at: len,
            });
        }
        let bytes = if len > floor {
            fs.read_range(&path, floor, (len - floor) as usize)
                .map_err(Self::io("journal.read"))?
        } else {
            Vec::new()
        };
        let scanned = scan(
            &bytes,
            floor,
            floor,
            &head.nonce,
            None,
            false,
            &mut |_, _, _, _| Ok(()),
        )?;
        let end = match scanned.scan {
            Scan::Clean { end } | Scan::Tail { end } => end,
            Scan::Corrupt { at } => return Err(Fail::Corrupt { seg: number, at }),
        };
        let (tail, last) = match (scanned.tail, scanned.last) {
            (Some(tail), Some(last)) => (tail, last),
            _ => match &hint {
                Some((start, meta)) if end == len => (meta.tail(), *start),
                _ if end == head.h => {
                    if hint.is_none() {
                        self.write_hint(number, end, HEADER_BYTES as u64);
                    }
                    (head.base.clone(), HEADER_BYTES as u64)
                }
                _ => {
                    let (tail, last) = self.tail_before(number, &head, end)?;
                    self.write_hint(number, end, last);
                    (tail, last)
                }
            },
        };
        let mut cut = None;
        if end < len {
            // The tail cut is in place (same inode),
            // then fsynced. Everything below `end` is verified, so the
            // `.synced` line written next is a proof.
            self.step("cut.before")?;
            fs.truncate(&path, end).map_err(Self::io("journal.cut"))?;
            self.step("cut.truncated")?;
            cut = Some(json!({
                "seg": number,
                "offset": end,
                "dropped_bytes": len - end,
            }));
            len = end;
        }
        if cut.is_some() || synced.is_none() {
            // Without an accepted `.synced` the segment's
            // directory entry is unproven (its creator may have died between
            // the rename and the directory fsync): fsync the file and the
            // directory, then write the proof, before any commit.
            fs.sync_file(&path).map_err(Self::io("journal.sync"))?;
            if synced.is_none() {
                fs.sync_dir(&self.dir()).map_err(Self::io("journal.sync"))?;
            }
            self.step("prove.synced")?;
            self.write_synced(number, &head.nonce, len)?;
            self.step("cut.synced")?;
            floor = len;
            self.write_hint(number, len, last);
        }
        let mut active = Active {
            number,
            path,
            nonce: head.nonce,
            len,
            floor,
            tail,
            cut,
        };
        if len >= self.roll_bytes {
            // Roll: the old segment is fsynced, proven at its
            // full length, and sealed before its successor exists, so every
            // unsynced frame of every process lives in the active segment.
            fs.sync_file(&active.path)
                .map_err(Self::io("journal.sync"))?;
            self.step("roll.synced_file")?;
            self.write_synced(number, &active.nonce, len)?;
            self.step("roll.synced")?;
            self.seal(number, &active.nonce, len)?;
            self.step("roll.sealed")?;
            let cut = active.cut.take();
            active = self.create_segment(number + 1, &active.tail)?;
            active.cut = cut;
        }
        Ok(active)
    }

    // Reader.

    /// Read frames for serving: every frame returned is durable (a frame
    /// above the floor is fsynced first). `want` picks the kinds whose
    /// bodies are parsed. Takes no lock. Fails closed with `journal.corrupt`.
    pub fn read(&self, from: Option<Cursor>, want: &dyn Fn(Kind) -> bool) -> Result<Log> {
        Ok(self.walk(from, want, true)?)
    }

    /// Like [`Journal::read`] without the fsync: frames may be unsynced.
    /// For GC marking and verification, never for serving.
    pub fn peek(&self, from: Option<Cursor>, want: &dyn Fn(Kind) -> bool) -> Result<Log> {
        Ok(self.walk(from, want, false)?)
    }

    /// Read only the tail segment to obtain a resume [`Cursor`] at the current
    /// end of the journal and the latest event sequence (`tail.es`).
    pub fn tail_cursor(&self) -> Result<(Option<Cursor>, u64)> {
        Ok(self.tail_cursor_walk()?)
    }

    fn tail_cursor_walk(&self) -> Walk<(Option<Cursor>, u64)> {
        let mut cursor: Option<Cursor> = None;
        let mut frames = Vec::new();
        let mut start_from: Option<u32> = None;
        loop {
            let segments = self.segments()?;
            let Some(&last) = segments.last() else {
                return Ok((None, 0));
            };
            let from = start_from.unwrap_or(last);
            for &number in &segments {
                if number < from || cursor.as_ref().is_some_and(|c| number < c.seg) {
                    continue;
                }
                self.read_segment(
                    number,
                    number != last,
                    &mut cursor,
                    &|_| false,
                    false,
                    &mut frames,
                )?;
            }
            if self.segments()?.last() == Some(&last) {
                break;
            }
            start_from = Some(last);
        }
        let tail_es = cursor.as_ref().map_or(0, |c| c.tail.es);
        Ok((cursor, tail_es))
    }

    /// The first corrupt segment and offset, if any (`xqua store verify`).
    pub fn verify(&self) -> Result<Option<(u32, u64)>> {
        match self.walk(None, &|_| false, false) {
            Ok(_) => Ok(None),
            Err(Fail::Corrupt { seg, at }) => Ok(Some((seg, at))),
            Err(Fail::Other(error)) => Err(error),
        }
    }

    fn walk(&self, from: Option<Cursor>, want: &dyn Fn(Kind) -> bool, serve: bool) -> Walk<Log> {
        let mut cursor = from;
        let mut frames = Vec::new();
        loop {
            let segments = self.segments()?;
            let Some(&last) = segments.last() else {
                break;
            };
            for &number in &segments {
                if cursor.as_ref().is_some_and(|c| number < c.seg) {
                    continue;
                }
                self.read_segment(
                    number,
                    number != last,
                    &mut cursor,
                    want,
                    serve,
                    &mut frames,
                )?;
            }
            // A roll may have sealed the last segment and created
            // a successor after it was read; read again from the cursor.
            if self.segments()?.last() == Some(&last) {
                break;
            }
        }
        Ok(Log {
            base: cursor.as_ref().map_or_else(Tail::zero, |c| c.base.clone()),
            gaps: cursor.as_ref().map_or(0, |c| c.gaps),
            frames,
            cursor,
        })
    }

    fn read_segment(
        &self,
        number: u32,
        has_successor: bool,
        cursor: &mut Option<Cursor>,
        want: &dyn Fn(Kind) -> bool,
        serve: bool,
        out: &mut Vec<Frame>,
    ) -> Walk<()> {
        let fs = self.fs();
        let path = self.seg_path(number);
        let corrupt = |at| Fail::Corrupt { seg: number, at };
        let gap = self.read_gap(number)?;
        let resume = cursor.as_ref().filter(|c| c.seg == number).cloned();
        if resume
            .as_ref()
            .is_some_and(|c| c.after_gap && c.offset == 0)
        {
            // A segment repaired to nothing: already passed.
            return Ok(());
        }
        let carried = cursor.clone();
        let first = carried.as_ref().map_or(number, |c| c.first);
        let skip = |cursor: &mut Option<Cursor>, tail: Tail, nonce, offset| {
            *cursor = Some(Cursor {
                seg: number,
                nonce,
                offset,
                seen_non_base: carried.as_ref().is_some_and(|c| c.seen_non_base),
                first,
                base: carried.as_ref().map_or_else(Tail::zero, |c| c.base.clone()),
                gaps: carried.as_ref().map_or(0, |c| c.gaps)
                    + u64::from(resume.as_ref().is_none_or(|c| !c.after_gap)),
                after_gap: true,
                tail,
            });
        };
        if gap.as_ref().is_some_and(|g| g.at == 0) {
            let tail = carried.as_ref().map_or_else(Tail::zero, |c| c.tail.clone());
            skip(cursor, tail, [0; NONCE_BYTES], 0);
            return Ok(());
        }
        let file_len = self.seg_len(number)?;
        let head = self.load_head(number, file_len)?;
        let sealed = self.read_marker(number, "sealed", DOMAIN_SEALED, &head.nonce);
        if has_successor && gap.is_none() && sealed.is_none() {
            // The seal is durable before a successor is created. Nothing of
            // the segment is suspect, so a repair declares the gap at its end.
            return Err(corrupt(file_len));
        }
        let len = gap.as_ref().map_or(file_len, |g| g.at.min(file_len));
        // A sealed segment's synced end is its sealed length.
        let synced =
            sealed.or_else(|| self.read_marker(number, "synced", DOMAIN_SYNCED, &head.nonce));
        let hint_se = self
            .hint_frame(number, &head, file_len)
            .map_or(0, |(_, meta)| meta.se);
        let mut floor = head.h.max(synced.unwrap_or(0)).max(hint_se);
        if gap.is_some() {
            // Everything at or past a declared gap is quarantined, ignored.
            floor = floor.min(len);
        }
        if len < floor {
            return Err(corrupt(len));
        }
        let (start, prev, seen) = match &resume {
            Some(c) if c.nonce == head.nonce && c.offset <= len => {
                (c.offset, Some(c.tail.clone()), c.seen_non_base)
            }
            Some(_) if gap.is_some() => return Ok(()),
            Some(_) => return Err(corrupt(len)),
            None => (HEADER_BYTES as u64, None, false),
        };
        if resume.is_none()
            && let Some(before) = &carried
        {
            // The first base continues the previous segment, except across a
            // declared gap, where sequences may only jump forward.
            let ok = if before.after_gap {
                head.base.es >= before.tail.es && head.base.vs >= before.tail.vs
            } else {
                head.base == before.tail
            };
            if !ok {
                return Err(corrupt(HEADER_BYTES as u64));
            }
        }
        let bytes = fs
            .read_range(&path, start, (len - start) as usize)
            .map_err(Self::io("journal.read"))?;
        let mut local = Vec::new();
        let mut base = carried.as_ref().map(|c| c.base.clone());
        let mut leading = !seen;
        let after_gap = resume.is_none() && carried.as_ref().is_some_and(|c| c.after_gap);
        let scanned = scan(
            &bytes,
            start,
            floor,
            &head.nonce,
            prev,
            seen,
            &mut |kind, meta, at, body| {
                if kind == Kind::Base {
                    if number == first && leading {
                        base = Some(meta.tail());
                    }
                } else {
                    leading = false;
                }
                let body = if want(kind) {
                    #[derive(Deserialize)]
                    struct Full {
                        body: Value,
                    }
                    serde_json::from_slice::<Full>(body)
                        .map(|full| full.body)
                        .map_err(|e| Error::invariant("journal.corrupt", e.to_string()))?
                } else {
                    Value::Null
                };
                local.push(Frame {
                    kind,
                    tail: meta.tail(),
                    seg: number,
                    offset: at,
                    body,
                    after_gap: after_gap && at == HEADER_BYTES as u64,
                });
                Ok(())
            },
        )?;
        let end = match scanned.scan {
            Scan::Clean { end } | Scan::Tail { end } => end,
            Scan::Corrupt { at } => return Err(corrupt(at)),
        };
        if serve && gap.is_none() && (end > floor || synced.is_none()) {
            // Guard (I1): a frame above the floor is fsynced before it is
            // served; a failed fsync serves nothing above the floor.
            fs.sync_file(&path).map_err(Self::io("journal.sync"))?;
            if synced.is_none() {
                // Prove the directory entry first.
                fs.sync_dir(&self.dir()).map_err(Self::io("journal.sync"))?;
                self.write_synced(number, &head.nonce, end)?;
            } else {
                let _ = replace_unsynced(
                    fs,
                    &self.home.cas_tmp(),
                    &self.marker(number, "synced"),
                    marker_line(DOMAIN_SYNCED, &head.nonce, end).as_bytes(),
                );
            }
        }
        out.append(&mut local);
        let tail = scanned.tail.unwrap_or_else(|| head.base.clone());
        if gap.is_some() {
            skip(cursor, tail, head.nonce, end);
            if let Some(c) = cursor {
                c.base = base.unwrap_or_else(|| head.base.clone());
                c.seen_non_base = scanned.seen_non_base;
            }
            return Ok(());
        }
        *cursor = Some(Cursor {
            seg: number,
            nonce: head.nonce,
            offset: end,
            tail,
            seen_non_base: scanned.seen_non_base,
            first,
            base: base.unwrap_or_else(|| head.base.clone()),
            gaps: carried.as_ref().map_or(0, |c| c.gaps),
            after_gap: false,
        });
        Ok(())
    }

    // The evidence index: locators, never proofs of content.

    fn index_path(&self, id: &str) -> PathBuf {
        self.dir()
            .join("index/evidence")
            .join(&id[..2.min(id.len())])
            .join(id)
    }

    /// Record where an evidence frame sits. Called only after the commit
    /// that covers the frame, without fsync: a lost line is a miss.
    pub fn index_put(&self, id: &str, appended: &Appended, loc: &Loc) -> Result<()> {
        let line = format!(
            "{} {} {} {}",
            appended.number,
            loc.offset,
            loc.len,
            hex_encode(&appended.nonce)
        );
        replace_unsynced(
            self.fs(),
            &self.home.cas_tmp(),
            &self.index_path(id),
            line.as_bytes(),
        )
        .map_err(Self::io("journal.index"))
    }

    /// The evidence frame an index line names: the line must parse, name the
    /// segment's incarnation, and the frame there must verify.
    pub fn index_get(&self, id: &str) -> Option<Frame> {
        let fs = self.fs();
        let line = fs.read(&self.index_path(id)).ok()?;
        let text = std::str::from_utf8(&line).ok()?;
        let mut fields = text.split(' ');
        let number: u32 = fields.next()?.parse().ok()?;
        let offset: u64 = fields.next()?.parse().ok()?;
        let len: usize = fields.next()?.parse().ok()?;
        let nonce_hex = fields.next()?;
        if fields.next().is_some() || len > MAX_FRAME {
            return None;
        }
        let path = self.seg_path(number);
        let (_, nonce) = parse_header(&fs.read_range(&path, 0, HEADER_BYTES).ok()?)?;
        // Guard (I5): a line of another incarnation is a miss.
        if hex_encode(&nonce) != nonce_hex {
            return None;
        }
        let frame = fs.read_range(&path, offset, FRAME_HEAD + len).ok()?;
        let body = frame_at(&frame, offset, 0, &nonce)?;
        if body.len() != len {
            return None;
        }
        let meta: Meta = serde_json::from_slice(body).ok()?;
        #[derive(Deserialize)]
        struct Full {
            body: Value,
        }
        let full: Full = serde_json::from_slice(body).ok()?;
        (meta.k == "evidence").then(|| Frame {
            kind: Kind::Evidence,
            tail: meta.tail(),
            seg: number,
            offset,
            body: full.body,
            after_gap: false,
        })
    }
}

/// One fsync of the segment the frames went into, no ranked
/// lock. The `.synced` line is raised only when the file still
/// holds the frames (its length covers `end` and its header names the
/// incarnation appended to); otherwise a repair replaced them and the commit
/// is lost.
pub fn commit(fs: &dyn Fs, appended: &Appended) -> Result<()> {
    fs.sync_file(&appended.seg)
        .map_err(|e| Error::from_io("journal.sync", e))?;
    let held = fs
        .metadata(&appended.seg)
        .is_ok_and(|m| m.len >= appended.end)
        && fs
            .read_range(&appended.seg, 0, HEADER_BYTES)
            .ok()
            .and_then(|head| parse_header(&head))
            .is_some_and(|(_, nonce)| nonce == appended.nonce);
    if !held {
        return Err(Error::invariant(
            "journal.commit_lost",
            "the journal segment was repaired or replaced under this commit",
        ));
    }
    let current = fs
        .read(&appended.synced)
        .ok()
        .and_then(|bytes| parse_marker(DOMAIN_SYNCED, &bytes, &appended.nonce))
        .unwrap_or(0);
    if appended.end > current {
        // Unsynced: a lost or lowered line only lowers the floor.
        let _ = replace_unsynced(
            fs,
            &appended.tmp,
            &appended.synced,
            marker_line(DOMAIN_SYNCED, &appended.nonce, appended.end).as_bytes(),
        );
    }
    Ok(())
}

impl Writer<'_> {
    /// See [`Journal::append`].
    pub fn append(&self, next: &mut dyn FnMut(&Tail) -> Result<Option<Draft>>) -> Result<Appended> {
        let journal = self.journal;
        let fs = journal.fs();
        let mut active = journal.open_active().map_err(Error::from)?;
        let mut locs = Vec::new();
        let mut last = None;
        let mut pending_cut = active.cut.take().map(|body| Draft {
            kind: Kind::Cut,
            id: format!("{}-{}", active.number, active.len),
            body,
            set: None,
        });
        loop {
            let (draft, internal) = match pending_cut.take() {
                Some(cut) => (cut, true),
                None => match next(&active.tail)? {
                    Some(draft) => (draft, false),
                    None => break,
                },
            };
            let mut tail = active.tail.clone();
            match draft.kind {
                Kind::Event => tail.es += 1,
                Kind::Evidence => {
                    tail.vs += 1;
                    tail.vid = draft.id.clone();
                }
                Kind::Base => tail = draft.set.clone().unwrap_or(tail),
                Kind::Receipt | Kind::Cut => {}
            }
            let body = payload(draft.kind, &tail, active.floor, &draft.body)?;
            if body.len() > MAX_FRAME {
                return Err(Error::usage(
                    "journal.frame_too_large",
                    format!("a journal frame payload is at most {MAX_FRAME} bytes"),
                ));
            }
            let frame = encode_frame(
                &active.nonce,
                active.len,
                &frame_key(draft.kind, &draft.id),
                &body,
            );
            // A fault at byte `n` leaves exactly bytes `0..n` appended;
            // otherwise the frame goes out in one write.
            let chunk = if frame.len() <= 4096 { 1 } else { 4096 };
            let mut faulted = None;
            for at in (0..frame.len()).step_by(chunk) {
                if let Err(fault) = journal.host.fp.check(&format!("journal.append.byte.{at}")) {
                    faulted = Some((at, fault));
                    break;
                }
            }
            let written = faulted.as_ref().map_or(frame.len(), |(at, _)| *at);
            if written > 0 {
                fs.append(&active.path, &frame[..written])
                    .map_err(Journal::io("journal.append"))?;
            }
            if let Some((_, fault)) = faulted {
                return Err(Error::from_fault(fault));
            }
            journal.step("append.frame")?;
            if !internal {
                locs.push(Loc {
                    offset: active.len,
                    len: body.len(),
                });
            }
            last = Some(active.len);
            active.len += frame.len() as u64;
            active.tail = tail;
        }
        if let Some(start) = last {
            journal.write_hint(active.number, active.len, start);
        }
        journal.step("append.hint")?;
        Ok(Appended {
            synced: journal.marker(active.number, "synced"),
            tmp: journal.home.cas_tmp(),
            seg: active.path,
            number: active.number,
            nonce: active.nonce,
            end: active.len,
            tail: active.tail,
            locs,
        })
    }

    /// Migration step M4, durable after M3: make `base` the effective base.
    /// No segment: create the first one with it. Only base frames so far: a
    /// different last base is superseded by a new, committed one (last base
    /// wins). Later frames: accepted when the effective base equals `base`,
    /// else `home.migrate_inconsistent`.
    pub fn rebase(&self, base: &Tail) -> Result<()> {
        let journal = self.journal;
        let Some(&first) = journal.segments()?.first() else {
            journal.create_segment(1, base)?;
            return Ok(());
        };
        let log = journal.peek(None, &|_| false)?;
        if log.base == *base {
            return Ok(());
        }
        if log.frames.iter().any(|f| f.kind != Kind::Base) || journal.segments()?.len() > 1 {
            return Err(Error::invariant(
                "home.migrate_inconsistent",
                format!(
                    "journal segment s{first:06} already holds frames after a base that contradicts the legacy logs"
                ),
            ));
        }
        let mut draft = Some(Draft::base(base));
        let appended = self.append(&mut |_| Ok(draft.take()))?;
        commit(journal.fs(), &appended)
    }

    /// Repair steps 1 to 5 for every segment that scans corrupt and
    /// every repair a crash interrupted. The caller holds rank 80 and
    /// performs step 6 (the event and the rebuilt views) afterwards.
    pub fn repair(&self) -> Result<Vec<Repaired>> {
        let journal = self.journal;
        let mut done = Vec::new();
        for _ in 0..=journal.segments()?.len() + 1 {
            let segments = journal.segments()?;
            for &number in &segments {
                if let Some(gap) = journal.read_gap(number).map_err(Error::from)? {
                    let nonce = parse_gap_nonce(&gap.nonce);
                    let already_finished = segments.iter().any(|&n| n > number)
                        && journal
                            .read_marker(number, "sealed", DOMAIN_SEALED, &nonce)
                            .is_some();
                    if !already_finished {
                        self.finish_repair(number, &gap)?;
                    }
                }
            }
            match journal.walk(None, &|_| false, false) {
                Ok(_) => return Ok(done),
                Err(Fail::Other(error)) => return Err(error),
                Err(Fail::Corrupt { seg, at }) => done.push(self.start_repair(seg, at)?),
            }
        }
        Err(Error::invariant(
            "journal.corrupt",
            "the journal is still corrupt after repair",
        ))
    }

    /// Quarantine the bytes from `at` and record the intent.
    fn start_repair(&self, number: u32, at: u64) -> Result<Repaired> {
        let journal = self.journal;
        let fs = journal.fs();
        let bytes = fs
            .read(&journal.seg_path(number))
            .map_err(Journal::io("journal.read"))?;
        let at = at.min(bytes.len() as u64);
        let nonce = parse_header(&bytes).map(|(_, nonce)| nonce);
        // The verified prefix, and the state before this segment when the
        // prefix is empty.
        let mut tail = match journal.segments()?.iter().rev().find(|&&n| n < number) {
            Some(_) => journal
                .walk_until(number)
                .map_err(Error::from)?
                .unwrap_or_else(Tail::zero),
            None => Tail::zero(),
        };
        // A segment whose header or base fails keeps an empty prefix.
        let at = match journal.load_head(number, bytes.len() as u64) {
            Ok(head) => at.max(head.h),
            Err(_) => 0,
        };
        if let Some(nonce) = &nonce
            && at > HEADER_BYTES as u64
        {
            let prefix = &bytes[HEADER_BYTES..at as usize];
            let scanned = scan(
                prefix,
                HEADER_BYTES as u64,
                0,
                nonce,
                None,
                false,
                &mut |_, _, _, _| Ok(()),
            )?;
            if let Some(found) = scanned.tail {
                tail = found;
            }
        }
        let quarantined = &bytes[at as usize..];
        let (mut es_max, mut vs_max) = (tail.es, tail.vs);
        let (mut frames_seen, mut covered) = (0u64, 0usize);
        if let Some(nonce) = &nonce {
            let mut pos = at as usize;
            while pos < bytes.len() {
                match frame_at(&bytes, 0, pos, nonce) {
                    Some(body) => {
                        if let Ok(meta) = serde_json::from_slice::<Meta>(body) {
                            es_max = es_max.max(meta.es);
                            vs_max = vs_max.max(meta.vs);
                        }
                        frames_seen += 1;
                        covered += FRAME_HEAD + body.len();
                        pos += FRAME_HEAD + body.len();
                    }
                    None => pos += 1,
                }
            }
        }
        // Every unverified byte could hide a frame whose sequence
        // a reader served; a frame is at least 68 bytes, so skip that many
        // sequences and never reuse one.
        // The count runs to the highest end a completed fsync recorded for
        // this incarnation, not to the file's length: a segment cut short
        // below its `.synced` or `.sealed` line lost frames that were
        // served, and their bytes are no longer here to be counted.
        let recorded_end = nonce.as_ref().map_or(0, |nonce| {
            [("synced", DOMAIN_SYNCED), ("sealed", DOMAIN_SEALED)]
                .into_iter()
                .filter_map(|(ext, domain)| journal.read_marker(number, ext, domain, nonce))
                .max()
                .unwrap_or(0)
        });
        let unverified = recorded_end.max(bytes.len() as u64) - at - covered as u64;
        let skipped = unverified.div_ceil(FRAME_HEAD as u64);
        es_max += skipped;
        vs_max += skipped;
        let nonce_hex = hex_encode(&nonce.unwrap_or([0; NONCE_BYTES]));
        let quarantine = journal.home.path("state/quarantine").join(format!(
            "journal-s{number:06}-{nonce_hex}-{at}.{}",
            journal.host.clock.wall_ms()
        ));
        // Step 1: quarantine the unverified bytes.
        atomic_write(
            fs,
            &journal.home.cas_tmp(),
            &quarantine,
            quarantined,
            FileMode::Private,
        )
        .map_err(Journal::io("journal.quarantine"))?;
        journal.step("repair.r1")?;
        // Step 2: record the intent in a durable gap marker.
        let gap = Gap {
            at,
            quarantine: quarantine.to_string_lossy().into_owned(),
            es_max,
            vs_max,
            vid: tail.vid,
            nonce: nonce_hex,
        };
        journal.durable(&journal.marker(number, "gap"), &canonical_json(&gap)?)?;
        journal.step("repair.r2")?;
        self.finish_repair(number, &gap)?;
        Ok(Repaired {
            seg: number,
            at,
            bytes: quarantined.len() as u64,
            frames_seen,
            quarantine,
        })
    }

    /// Repair steps 3 to 5, resumable from the gap marker.
    fn finish_repair(&self, number: u32, gap: &Gap) -> Result<()> {
        let journal = self.journal;
        let fs = journal.fs();
        let path = journal.seg_path(number);
        // Step 3: the verified prefix stays readable in place.
        if journal.seg_len(number)? > gap.at {
            fs.truncate(&path, gap.at)
                .map_err(Journal::io("journal.repair"))?;
        }
        fs.sync_file(&path).map_err(Journal::io("journal.repair"))?;
        journal.step("repair.r3")?;
        // Step 4: prove the cut and seal the segment.
        let nonce = parse_gap_nonce(&gap.nonce);
        journal.write_synced(number, &nonce, gap.at)?;
        journal.seal(number, &nonce, gap.at)?;
        journal.step("repair.r4")?;
        // Step 5: the successor's base carries the maxima, so no sequence a
        // reader may have been served is reused.
        if journal.segments()?.last() == Some(&number) {
            let base = Tail {
                es: gap.es_max,
                vs: gap.vs_max,
                vid: gap.vid.clone(),
            };
            journal.create_segment(number + 1, &base)?;
        }
        journal.step("repair.r5")?;
        Ok(())
    }
}

fn parse_gap_nonce(hex: &str) -> Nonce {
    let mut nonce = [0u8; NONCE_BYTES];
    for (i, byte) in nonce.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(2 * i..2 * i + 2).unwrap_or("00"), 16).unwrap_or(0);
    }
    nonce
}

impl Journal<'_> {
    /// The tail after every segment below `number` (peek, no fsync).
    fn walk_until(&self, number: u32) -> Walk<Option<Tail>> {
        let mut cursor = None;
        let mut frames = Vec::new();
        let segments = self.segments()?;
        for &n in segments.iter().filter(|&&n| n < number) {
            self.read_segment(n, true, &mut cursor, &|_| false, false, &mut frames)?;
        }
        Ok(cursor.map(|c| c.tail))
    }
}
