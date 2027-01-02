# xqua JSON Output Contract (`--json`)

This document defines the stable machine-readable `--json` output contract for `xqua` CLI commands, the backward-compatibility guarantees for external orchestrators and IDEs, and the optional `--label` metadata field on sessions and runs.

## Stability and Backward-Compatibility Promise

Every command that accepts `--json` emits a single JSON object (or newline-delimited JSON objects for `xqua events --follow --json`) following schema version `"v": 1`.

Across releases within schema `"v": 1`:

- **Envelope shape is frozen:** Top-level keys (`v`, `ok`, `command`, and either `data` or `error`) will not be renamed, removed, or change type.
- **Documented fields are stable:** Every field listed in the per-command tables below keeps its key name, JSON type, and semantic meaning.
- **Evolution is additive-only:** New releases may add new optional keys to `data` objects or new `command` values, and callers MUST ignore unknown keys.
- **Optional fields:** Fields marked *optional* are omitted when unset (rather than emitted as `null`) unless explicitly documented as nullable.
- **Breaking changes:** Any unavoidable removal, rename, or type change to a documented field requires bumping `"v"` or documenting **Impact**, **Mitigation / Migration**, and **Rollback** under `### Breaking Changes` in `CHANGELOG.md` and the release notes.

## Top-Level Envelope

### Data Response

```json
{
  "v": 1,
  "ok": true,
  "command": "session.new",
  "data": { ... }
}
```

- `v` (`integer`): Envelope schema version, currently `1`.
- `ok` (`boolean`): `true` when the command (and any child process) succeeded with exit `0`; `false` when a command such as `run`, `test`, `exec`, `task.run`, or `session.exec` completed with a non-zero child exit code while still returning structured `data`.
- `command` (`string`): Stable dotted command identifier (for example `"session.new"`, `"session.ls"`, `"session.status"`, `"session.exec"`, `"run"`, `"events"`, `"test"`).
- `data` (`object`): Command-specific payload.

### Error Response

When `xqua` fails before producing a command payload (usage error, operational failure, home refusal, or invariant violation), it prints:

```json
{
  "v": 1,
  "ok": false,
  "command": "session.new",
  "error": {
    "code": "session.bad_label",
    "message": "a session label must be 1..=256 bytes without control characters",
    "detail": {}
  }
}
```

- `error.code` (`string`): Stable dotted error code.
- `error.message` (`string`): Human-readable diagnostic message (prose may be refined; match on `error.code`, not `error.message`).
- `error.detail` (`object`): Map of string keys to arrays of strings carrying structured failure context.

### Process Exit Codes

| Exit code | Meaning |
| --- | --- |
| `0` | Success (`ok: true`) |
| `1` | Usage or argument error |
| `2` | Operational failure |
| `3` | Home refusal (corrupt or incompatible `~/.xqua`) |
| `4` | Invariant violation |
| Child exit | Forwarded directly by `run`, `exec`, `task run`, and `session exec` (signal deaths map to `128 + signal`, cancellation to `130`) |

## Labels on Sessions and Runs (`--label`)

Both `xqua session new --label <name>` and `xqua run --label <name>` accept an optional human-readable label (1 to 256 UTF-8 bytes, no ASCII control characters `0x00..0x1f` or `0x7f`).

- On `xqua session new --label <name>`, the label is persisted in the session record (`session.toml`) and surfaced as `label` in:
  - `xqua session new --json` (`data.label`)
  - `xqua session ls --json` / `xqua session list --json` (`data.sessions[].label`)
  - `xqua session status --json` (`data.record.label`)
  - `xqua session exec --json` (`data.label`)
  - `xqua events --json` (`session.new.requested`, `session.new.completed`, and `session.exec` event `data.label`)
- On `xqua run --label <name>`, the label is recorded on the action evidence body and event stream, and surfaced as `label` in:
  - `xqua run --json` (`data.label`)
  - `xqua events --json` (`run.requested`, `run.completed`, and `run.failed` event `data.label`)
- When `--label` is not supplied, the `label` key is omitted.

## Stable Per-Command Fields

### `session.new`, `session.open`, `session.gate`, `session.land`, `session.abandon`

`data` is a session record object:

| Field | Type | Notes |
| --- | --- | --- |
| `id` | `string` | 32 lowercase hex characters |
| `slug` | `string` | Session slug |
| `kind` | `string` | `"work"` or `"review"` |
| `state` | `string` | `"created"`, `"active"`, `"gated"`, `"landed"`, `"abandoned"`, or `"interrupted"` |
| `created_at` | `string` | Unix epoch milliseconds (decimal string) |
| `updated_at` | `string` | Unix epoch milliseconds (decimal string) |
| `workspace` | `string` | Workspace name (empty for unbound review sessions) |
| `namespace` | `string` | Session namespace (defaults to `"default"`) |
| `label` | `string` | *Optional.* Human-readable label set via `--label` |
| `required_gates` | `string[]` | Gate names required before landing |
| `landed_repos` | `string[]` | Repository IDs whose landing ref has moved |
| `repos` | `object[]` | Per-repository entries: `repo_id`, `checkout_id`, `base_ref`, `base_commit`, `commit`, `branch`, `worktree`, `tree`, `high_risk_paths` |
| `forked_from` | `object` | *Optional.* `{ session_id, snapshot_id }` when created via `session fork` |

### `session.ls` (`xqua session ls --json` / `xqua session list --json`)

| Field | Type | Notes |
| --- | --- | --- |
| `sessions` | `object[]` | Array of session summaries |
| `sessions[].id` | `string` | Session ID |
| `sessions[].slug` | `string` | Session slug |
| `sessions[].kind` | `string` | `"work"` or `"review"` |
| `sessions[].state` | `string` | Session state, `"pending-new"`, or `"alloc-orphan"` |
| `sessions[].pending` | `string \| null` | Pending target state when a transition is in progress |
| `sessions[].workspace` | `string` | Workspace name |
| `sessions[].namespace` | `string` | Session namespace |
| `sessions[].repos` | `integer` | Count of member repositories in the session |
| `sessions[].label` | `string` | *Optional.* Human-readable label set via `--label` |

### `session.status`

| Field | Type | Notes |
| --- | --- | --- |
| `record` | `object` | Full session record object (same fields as `session.new`, including optional `record.label`) |
| `pending` | `string \| null` | Pending target state if a transition is in progress |
| `repos` | `object[]` | Live worktree status: `{ repo_id, worktree, clean }` |
| `cleanup_pending` | `boolean` | `true` if terminal cleanup is still outstanding |
| `leases` | `object[]` | Path leases held by this session |
| `queue` | `object \| null` | Merge queue view if enqueued |

### `session.exec`

| Field | Type | Notes |
| --- | --- | --- |
| `session` | `string` | Session ID |
| `repo_id` | `string` | Target repository ID |
| `worktree` | `string` | Absolute path of the confined worktree |
| `argv` | `string[]` | Executed program and arguments |
| `exit` | `integer` | Child exit code (`0` on success) |
| `state` | `string` | `"exited"`, `"signaled"`, or `"cancelled"` |
| `sandbox` | `string` | Enforced sandbox label or `"off"` |
| `network` | `boolean` | Whether network access was enabled |
| `own_loopback` | `boolean` | Whether an isolated loopback namespace was active |
| `duration_ms` | `integer` | Execution duration in milliseconds |
| `stdout` | `string` | Captured stdout (UTF-8 lossy) |
| `stderr` | `string` | Captured stderr (UTF-8 lossy) |
| `stdout_truncated` | `boolean` | `true` if captured stdout hit the buffer cap |
| `stderr_truncated` | `boolean` | `true` if captured stderr hit the buffer cap |
| `label` | `string` | *Optional.* Owning session label if set |
| `path_grants` | `object` | *Optional.* Present when `--ro-path` or `--rw-path` was passed |

### `run`

| Field | Type | Notes |
| --- | --- | --- |
| `key` | `string` | Content-addressed action key |
| `replayed` | `boolean` | `true` when replayed from cache |
| `state` | `string` | `"exited"`, `"signaled"`, or `"cancelled"` |
| `exit` | `integer` | Process exit code |
| `stdout_blob` | `string` | CAS blob hash of stdout |
| `stderr_blob` | `string` | CAS blob hash of stderr |
| `stdout_truncated` | `boolean` | `true` if stdout was truncated |
| `stderr_truncated` | `boolean` | `true` if stderr was truncated |
| `session` | `string` | Session ID or `"cli"` |
| `checkout` | `string` | Checkout ID |
| `sandbox` | `string` | Enforced sandbox label or `"off"` |
| `network` | `boolean` | Whether network access was enabled |
| `own_loopback` | `boolean` | Whether an isolated loopback namespace was active |
| `read_patch_status` | `string` | ReadPatch verification status |
| `read_patch_backend` | `string` | ReadPatch backend label |
| `label` | `string` | *Optional.* Human-readable label set via `--label` |

### `events`

In one-shot mode (`xqua events --json`), `data.events` is an array of event objects. In streaming mode (`xqua events --follow --json`), each line printed to stdout is a bare event object (NDJSON).

Each event object has:

| Field | Type | Notes |
| --- | --- | --- |
| `v` | `integer` | Event schema version (`1`) |
| `seq` | `integer` | Monotonic sequence number starting at `1` (pass `v1:<seq>` to `--since`) |
| `ts` | `integer` | Wall time in Unix milliseconds |
| `kind` | `string` | Dotted event kind (for example `"session.new.completed"`, `"run.completed"`, `"session.exec"`) |
| `actor` | `object` | `{ user, session, role, tool }` |
| `subject` | `object` | `{ session, repos }` |
| `data` | `object` | Kind-specific payload; includes `label` when `--label` was set on the session or run |

### `repo.add` and `repo.ls`

- `repo.add`: `repo_id`, `kind`, `provisional`, `primary_source`, `sources`, `checkout`, `diverged`.
- `repo.ls`: `repos[]` with `repo_id`, `kind`, `provisional`, `primary_source`, `branches`, `checkouts`.

### `workspace.init`, `workspace.add`, and `workspace.ls`

- `workspace.init` / `workspace.add`: `name`, `root`, `members[]`.
- `workspace.ls`: `workspaces[]` with `name`, `root`, `members`.

### Native Engine Commands (`build`, `check`, `test`, `clippy`, `fmt`)

All native engine commands use the standard `"v": 1` envelope (`ok`, `command`, `data`).

- `build`, `check`, `clippy`: `data.exit` (`integer`), `data.diagnostics` (`object[]`, structured compiler diagnostics), `data.units_total` / `data.units_executed` / `data.units_fresh` (`integer`).
- `test`: `data.exit` (`integer`), `data.diagnostics` (`object[]`), `data.tests` (`object` with `passed`, `failed`, `ignored`, `suites` counts).
- `fmt`: `data.exit` (`integer`), `data.checked` (`boolean`).
