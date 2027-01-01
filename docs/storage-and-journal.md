# Storage and Run Journal

`xqua` persists all content-addressed objects, build caches, session metadata, and audit logs under one resolved home directory (`XQUA_HOME`, else `$HOME/.xqua`, else `%USERPROFILE%\.xqua`). Relative paths, empty paths, temporary directories, and network filesystems are refused at home resolution (`EXIT_HOME = 3`).

## Home Directory Layout (Version 2)

```text
<home>/
├── version                  # "2\n"
├── config.toml              # [jobs], [gc], [daemon], [registry], [build], [[grants]]
├── cas/
│   ├── blobs/<k[0..2]>/<k>  # Immutable BLAKE3 blobs (0444)
│   ├── trees/<k[0..2]>/<k>  # Canonical tree manifests (0444)
│   ├── packs/<id>.pack      # Append-only record packs
│   ├── packs/<id>.end       # "v2 <end> <start>\n" tail hint
│   ├── packs/index/<k[0..2]>/<k> # "<pack> <offset> <len> <nonce_hex>"
│   ├── locks/<k[0..2]>/<k>  # Rank 50 CAS object locks
│   ├── notices/             # Outbox for pack-cut notices
│   ├── tmp/                 # Staging for atomic CAS writes
│   └── gc.lock              # Rank 30 CAS GC lock
├── journal/
│   ├── s<6 digits>.jnl      # Append-only 64 MiB journal segments
│   ├── s<6 digits>.synced   # "v1 <nonce_hex> <end> <check>\n"
│   ├── s<6 digits>.end      # Tail locator hint (non-authoritative)
│   ├── s<6 digits>.sealed   # Written when a segment is sealed
│   ├── s<6 digits>.gap      # Discontinuity marker created by repair
│   └── index/evidence/      # Unsynced evidence locators (<id[..2]>/<id>)
├── evidence/                # Legacy v1 dir (head poisoned, records/ 0555 after migration)
├── events/                  # Legacy v1 dir (0555 after migration)
├── git/<repo_id>.git        # Per-repository bare git stores
├── workspaces/<name>.toml   # Workspace registrations
├── checkouts/<id>.toml      # Checkout records
├── sessions/<id>/           # Session state, pending.json, alloc.json, worktrees/, optional queue.lock
├── keys/<key_id>.key        # Ed25519 signing seeds (0700 dir, 0600 files; lazy on keygen)
├── pkgs/<k[0..2]>/<k>       # Fetched crate package records
├── registry/                # Sparse index cache, config.json, tmp, locks (crate/, index/, root/)
├── toolchains/              # rust/, js/, python/, go/ adopted toolchain metadata and probe caches
├── build/                   # Actions, vendor, cargo, engine, shared, js/, py/, go/, receipts
├── intel/                   # commits/, locks/, used/
├── loops/                   # packs/, staging/, locks/
├── prove/                   # corpus/, formal/, locks/
├── bridge-workspaces/       # locks/ and per-workspace materialize trees
├── state/                   # roots/, trash/, quarantine/, test-quarantine/, leases/<repo_id>.json (lazy), registry.lock, roots.lock, roots-publish.lock, xqua-lock.lock
└── run/                     # slots/, xquad.sock, xquad.lock, xquad.instance.lock
```

Registry sources are unpacked below `build/vendor/`:

- `c/<crate_id>/<name>-<version>/`: one directory per crate for the native engine, shared by every `Cargo.lock` that contains the crate. `.xqua-crate.json` beside it names the crate. 0.10.3 and earlier ignore `c/`. On Linux and macOS these files are normally not synced, because their content is in `cas/`; see [Registry Crates](build-engine.md#registry-crates) for the check after a restart.
- `dirs/<vendor_id>/`: one directory per `Cargo.lock`, only for `--via cargo`.
- `used/`, `locks/`, `statcache/`: last use, lock, and check records per `Cargo.lock`. `crates.lock` guards all of `c/`; `crates.measured` holds its last measured size.
- `staging/`: directories that are being written. Leftovers of a killed run are removed later.

A crate directory is removed when no `Cargo.lock` that the home still keeps needs it. Do not delete parts of `c/` by hand while `xqua` runs. A missing crate is written again from the store.

`HOME_VERSION` remains `2` across `v0.4.0+` releases. Pre-existing `~/.xqua` homes without `<home>/keys/` open on the `Home::ensure_with` fast path without migration: `xqua key ls` treats an absent `keys/` directory as empty, `xqua key show` and `approve --sign-key` return `key.not_found`, and `xqua key keygen` creates `<home>/keys/` lazily (`0o700` on Unix) and publishes each 32-byte Ed25519 seed locklessly via `cas/tmp/<rand>.part` (`0o600`) and `hard_link`, refusing symlinks or group/world permissions (`key.insecure_perms`, exit `4`).

## Content-Addressed Store (`xqua-cas`)

### Blobs and Trees

- **Blobs** are addressed by `BLAKE3("xqua/blob/v1" || 0x00 || bytes)` (64 lowercase hex).
- **Trees** are canonical sorted manifests of entries (path, blob key, executable flag) addressed by `BLAKE3("xqua/tree/v1" || 0x00 || manifest)`.
- **Publishing**: `put_blob` and `put_tree` write into `cas/tmp`, take the rank-50 lock `cas/locks/<k[0..2]>/<k>`, check if the target already exists (returning early with zero writes if present, or rehashing and quarantining to `state/quarantine/` on mismatch), and rename into `cas/blobs/` or `cas/trees/`.
- **Roots and GC**: Key-returning operations register roots under `state/roots/` (written via `Cas::retain` or `Cas::retain_deferred`). `xqua store gc` acquires `(20x, 29x, 30x, 50, 60)` in order (`state/roots.lock`, `state/roots-publish.lock`, `cas/gc.lock`, CAS object locks, and pack locks), marks frozen roots and reachable tree manifests once under Exclusive ranks 20 and 29 (closing the fetch turnstile while draining in-flight parallel fetch publishers) and incrementally checks newly appended `evidence/records/*` and `Kind::Evidence` journal frames (resuming via `Journal::peek(cursor, ...)`) under candidate locks, and moves aged unreachable objects (past `[gc].grace_secs`, default 3600 s) into `state/trash/`.

### Record Packs and Durable Floor

Small structured records (such as action `ResultRecord`s up to 1 MiB) are packed into `cas/packs/<id>.pack` rather than stored as individual files. Packs roll at 64 MiB.

- **Frame layout**:
  ```text
  u32_be(payload_len) || key (32 bytes) || hash (32 bytes) || payload
  ```
- **Pack incarnation header**: Every newly created pack begins with an 84-byte header frame (`PACK_HEADER_BYTES = 84`) using the all-zero key (rejected for normal `put_record` calls) and a 16-byte random incarnation nonce as its payload. Its hash field covers `(len, key, nonce)` under `xqua/pack-header/v1`, so a damaged header slot is never mistaken for a pre-header legacy pack. The header and the first record frame are written in one append and covered by one pack fsync.
- **Pack index and end hint**:
  - After the covering pack fsync succeeds, `put_record` updates `cas/packs/index/<k[0..2]>/<k>` (one file per record key) unsynced (`replace_unsynced`) with `<pack> <offset> <len> <nonce_hex>`. An index line proves a durable frame and locates a record only when its `<nonce_hex>` matches the pack header's current incarnation nonce.
  - End hint `<id>.end` stores `v2 <end> <start>\n`, trusted only when `<end>` equals the pack file length and the single frame in `start..end` parses and verifies completely.
- **Durable floor**:
  - The durable floor of a pack is the maximum frame end proven durable by an on-disk index entry of the same pack incarnation or by a verified `v2` end hint.
  - Any corrupt frame (zero fill, short header, length overrun, or hash mismatch) below the floor returns `cas.corrupt` (exit `4`) and removes the end hint so subsequent appends refuse until `xqua store verify` quarantines the pack.
  - A corrupt frame at or above a nonzero floor (or at floor `0` when at most one frame's bytes follow and no valid frame follows) is treated as an incomplete crash tail: the appender truncates the pack to the failing offset under rank 60, rewrites the end hint, and records an outbox notice at `cas/notices/pack-cut-<pack>-<offset>.json`.
  - Readers encountering an unindexed frame via scan fsync the pack before serving it and write repair index entries only inside the verified prefix.
  - If a range read (`read_range`) returns a real OS I/O error (other than EOF/NotFound), it retries once as a full read and propagates `cas.pack_read` without falsely flagging `cas.corrupt`.
- **Notice outbox**: Because `xqua-cas` sits below `xqua-record`, it cannot append directly to the event log. `EventLog::append` drains `cas/notices/` into `cas.pack_cut` journal frames (`role: "store"`) before removing the notice files, guaranteeing at-least-once event delivery without ever failing an append if notice draining hits a permission error (emitting `warning[events.notice_drain]`).

## Append-Only Run Journal (`<home>/journal/`)

`crates/xqua-cas/src/journal.rs` stores events, evidence records, and build receipts as frames in a unified append-only journal under `<home>/journal/`. `xqua-record` exposes typed wrappers (`EventLog`, `EvidenceLog`, `Receipts`); no other crate writes directly under `journal/`.

### Segment and Frame Format

- **Files**:
  - `s<6 digits>.jnl`: segment data, rolling at `64 MiB` (`SEGMENT_ROLL_BYTES`).
  - `s<n>.synced`: `v1 <nonce_hex> <end> <check>\n` where `check` is 16 hex of `xqua/journal-synced/v1` over `(nonce, end)`.
  - `s<n>.end`: non-authoritative tail locator (`v2 <end> <start>\n`).
  - `s<n>.sealed`: `xqua/journal-sealed/v1` checksum written when sealing a segment.
  - `s<n>.gap`: JSON discontinuity record written only by repair.
  - `index/evidence/<id[..2]>/<id>`: unsynced locator `<seg> <offset> <len> <nonce_hex>`.
- **Frame encoding**:
  ```text
  u32_be(len) || key (32 bytes) || BLAKE3("xqua/journal/v1", nonce, offset, key, payload) (32 bytes) || payload
  ```
  `len` is bounded below `16 MiB` (`MAX_FRAME = 16 MiB - 1`), ensuring the leading byte of `u32_be(len)` is always `0x00` (which canonical JSON never contains, preventing false frame alignments inside payloads).
  Payloads are canonical JSON:
  `{"j":1,"k":"event|evidence|receipt|base|cut","es":<u64>,"vs":<u64>,"vid":"<id>","se":<u64>,"body":{...}}`.
  On `"evidence"` frames, `EvidenceBody.proof` (`Option<VerificationSummary>`) is omitted when `None`, preserving byte-identical canonical JSON and BLAKE3 `evidence_id` hashes for all existing `v0.4.0` and earlier records.
- **Segment header and durable floor**:
  - Every segment starts with two frames written durably together: a header frame (`"XQJ1" || u32_be(seg) || nonce[16]`, all-zero key) and a `base` frame recording `(es, vs, vid)`, ending at `H > 0`.
  - On scan, the durable floor `F` is `max(H, S, max se)` across verified frames (including a verified `.end`-located final frame), where `S` is the `.synced` end when its check and header nonce match.
  - Any frame failure below `F`, file length `< F`, or sequence discontinuity fails closed with `journal.corrupt`.
  - Any incomplete write at `x >= F` is treated as `Tail { x }`: readers ignore it, and the next appender truncates in place under rank 90, fsyncs, writes a durable `.synced`, and appends a `cut` frame.
  - If `.synced` is missing or invalid, both appenders and readers treat the directory entry as unproven and run `sync_file`, `sync_dir(journal/)`, and durable `.synced` before serving or committing.
  - `Journal::commit` takes no ranked lock, verifies the segment length is `>= end` with matching header nonce (`journal.commit_lost` otherwise), fsyncs the segment once, and updates `.synced` unsynced upward.

## Write-Ahead Barrier and 2-Fsync Warm No-Op

During interactive dev builds (`xqua build`, `xqua check`, `xqua test`), `xqua-cli` wraps `RealFs` in `WalFs` backed by a command-local `WriteAhead` state machine (`crates/xqua-os/src/wal.rs`):

```text
Unarmed ──(defer)──► Pending(Commit) ──(barrier)──► Running ──(Ok)──► Done
                                                       │
                                                     (Err/panic)──► Failed(Error) [sticky]
```

1. **Deferred appends**: `build.toolchain_unpinned`, `build.requested` (which arms the barrier), GC/prepare notes, the engine receipt (`Receipts::append_deferred`), and `build.completed` are appended to the active journal segment without an immediate fsync, registering a `Commit` closure in `WriteAhead`. Calling `append_deferred` requires a `Deferred<'_>` witness returned only by `Host::deferred()`, which is `None` in gate runs (`journal.deferred_gate` if misused).
2. **Barrier enforcement**: Any run side effect, including every sync call of `WalFs` (`sync_file`, `sync_dir`, `sync_file_ordered`, `sync_file_written`, and `sync_dir_ordered`), non-fresh unit dispatch, `Scheduler::execute`, `Scheduler::run_ephemeral`, binary uplift, trash/GC moves, and engine owner eviction, invokes `host.barrier()?` first. `WriteAhead::barrier` executes the pending `Commit` once, making all buffered journal frames durable before the side effect executes. Read-only tool probes bypass the barrier through `xqua_os::spawn_probe`.
3. **Overlapped root confirmation**: `Cas::retain_deferred` returns a `RootConfirm` handle. When `state/roots/<id>` already has identical bytes, `Fs::confirm_dir` (fsyncing `state/roots`) runs concurrently on a background thread (`xqua-root-confirm`) during planning/execution, rather than blocking inline. `PreparedEngine::run` joins `RootConfirm::join()` to obtain a `Confirmed` witness before `Receipts::append_deferred` seals the run.
4. **2-fsync warm no-op budget**: On a warm no-op `xqua check`, `build`, or `test --no-run` (0 units executed), the entire process performs exactly 2 fsyncs: 1 identical-root directory confirm on `xqua-root-confirm` and 1 journal commit at the seal.

## Written, Ordered, Durable

A durable write stages a file, syncs it, renames it, and syncs the folder. Only the last sync has to wait for the medium of the drive. The one before the rename only has to make sure that no crash leaves the new name with incomplete bytes. The file system seam (`Fs`) has a call for each:

| State | Calls | After a loss of power |
|---|---|---|
| Written | `sync_file_written` | Nothing is promised yet. `sync_dir_ordered` of the folder orders all files that were written this way. |
| Ordered | `sync_file_ordered`, `sync_dir_ordered` | If the drive holds anything that followed, it also holds this. |
| Durable | `sync_file`, `sync_dir` | It is there, with everything on the same device that was ordered or written before. |

- **APFS**: written is `fsync`, ordered is `F_BARRIERFSYNC`, and durable is `F_FULLFSYNC`. A record, a blob, and a finished shared entry therefore need one flush of the drive each instead of two or more. The file system is asked by name, because others can accept a barrier and do less. If a barrier fails, a full flush takes its place; after an I/O error the write fails instead.
- **All other file systems**: all three states are a full sync, as before.
- **One device**: a successful rename proves that the file and its folder are on the same device, so the flush of the folder covers both. Where source and target can be on two devices, each gets its own flush.
- **Unchanged full flushes**: journal commits, pack records, and the confirmation of roots.
- **Tests**: `xqua-os-sim` keeps the three states apart and can lose the power after every step, with every set of changes that the drive may then hold (`crash_everywhere`). The content store, the shared store, and `atomic_write` run in it.

## Crash Recovery and Journal Repair

When a disk fault or power loss corrupts a durable journal frame below the floor, readers fail closed (`journal.corrupt`) rather than silently dropping audit history. Recovery runs through:

```sh
xqua store verify --repair-journal
```

Under exclusive ranks 80 and 90, repair performs six steps:

1. **Quarantine corrupt suffix**: Copies `bytes[at..]` to `state/quarantine/journal-s<n>-<nonce>-<at>.<ms>`.
2. **Write gap marker**: Scans the quarantined suffix to find the highest observed `es_max` and `vs_max`, adds `ceil(unverified_bytes / 68)` to both sequence counters so no previously served sequence number can ever collide with future appends, and writes a durable `s<n>.gap` marker. Unverified bytes are counted up to the highest end recorded by the segment's `.synced` or `.sealed` line, so a segment truncated below that end still skips the sequences of the frames it lost. A truncation that also removes those lines can only be bounded by the bytes still present.
3. **Preserve verified prefix**: Rewrites `bytes[..at]` atomically (`atomic_write`) so the intact prefix stays readable in place.
4. **Seal segment**: Writes durable `.synced` at `at` and `.sealed`.
5. **Open successor segment**: Creates `s<n+1>.jnl` with a rotated random nonce and a `base` frame starting at `(es_max, vs_max, vid)`.
6. **Emit event and rebuild indexes**: Appends `journal.repaired` and rebuilds missing receipt views and `journal/index/evidence/` locators.

Readers recognize `.gap` as an explicit, audited discontinuity (`xqua evidence verify` reports `journal_gaps`).

## Home Version 1 to Version 2 Migration

Opening any home (`Home::ensure_with(..., Some(&JournalUpgrade))`, skipped only by `xqua daemon stop|status`) automatically upgrades version-1 homes:

1. Acquires rank `10` (`home/.migrate.lock`) exclusive and checks `run/xquad.lock` with a shared `try_lock` (refusing `home.migrate_daemon_running` if an old daemon is active).
2. Acquires ranks `80` and `90` exclusive.
3. Scans legacy `evidence/log.ndjson` and `events/*.ndjson` to compute `(es0, vs0, vid0)`.
4. **Fails closed on legacy writers**: Durably writes `xqua-journal-v2` into `evidence/head` and sets `events/` and `evidence/records/` to mode `0555` before creating `s000001.jnl`.
5. Creates `journal/s000001.jnl` with base `(es0, vs0, vid0)` (refusing `home.migrate_inconsistent` if a conflicting journal already exists).
6. Durably writes `version` = `2` and releases locks `90`, `80`, `10`.

Readers merge legacy files up to the first segment's effective base `(es, vs)` and ignore any legacy entries beyond the base (`xqua doctor` surfaces `journal.legacy_after_base` if any exist; pass `xqua doctor --verify-cas` or `--deep` to run full CAS verification and receipt view rebuilding). After unsynced evidence index loss, duplicate identical evidence bodies collapse deterministically (lowest sequence wins).
