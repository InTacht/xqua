# Workspaces, Git Stores, Sessions, and Evidence

`xqua` manages multi-repository workspaces, isolated bare git stores, crash-recoverable work and review sessions, fast-forward gated landing, and a tamper-evident evidence chain and event log.

## One-Shot Project Initialization (`xqua init`)

Run `xqua init [DIR]` to bootstrap `xqua` and configure coding agents in one idempotent step:

- **Non-destructive `xqua.toml` creation**: When `xqua.toml` does not exist, `xqua init` inspects repository markers (`Cargo.toml`, `[workspace]`, `Cargo.lock`, `package.json`, `package-lock.json`, `tsconfig.json`, `pyproject.toml`, `uv.lock`, `pylock.toml`, `go.mod`, `go.work`, `go.sum`, `.github/workflows`) and generates a schema-1 config with `[scope]`, Rust `[gates]`, and starter `--affected` `[[tasks]]`, then registers the workspace in the home. JS/TS, Python, Go, and polyglot workspaces warm `xqua intel` instead of failing as "not a Cargo workspace". Existing `xqua.toml` files are validated and left completely untouched.
- **Auto-detected agentic wiring**: Without inspecting `$HOME`, `xqua init` always configures baseline `.mcp.json`, `.agents/rules/xqua.md`, `.agents/skills/xqua/SKILL.md`, and `AGENTS.md`, and automatically configures detected workspace editors (`.cursor/`, `CLAUDE.md`/`.claude/`, `.vscode/`, `.github/copilot-instructions.md`, `.windsurf`/`.windsurfrules`). Existing MCP servers and Markdown guidance outside `<!-- xqua:start -->` .. `<!-- xqua:end -->` markers are preserved verbatim.
- **Flags & coexistence**:
  - `--name <NAME>`: explicit workspace name override when creating `xqua.toml`.
  - `--agents <LIST>` (`all`, `mcp`, `antigravity`, `agents-md`, `cursor`, `claude`, `vscode`, `copilot`, `windsurf`) or `--no-agents` / `--skip-agents`.
  - `--no-index`: skip warming the offline `xqua intel` symbol index.
  - `--check`: verify workspace config and agentic files without writing or mutating indexes (exits `0` in sync, `2` on drift).
  - Workspaces pinning `[loops].sha256` keep `xqua agents sync`-managed files untouched while updating `.mcp.json` and `.agents/rules/xqua.md`.
- **Fail-closed safety & readiness checks**: Refuses symlinks (`init.symlink_refused`), invalid JSON (`init.invalid_json`), and malformed markers (`init.malformed_markers`) before any disk writes. `xqua doctor` reports read-only `agent_mcp`, `agent_rules`, and `intel_index` readiness checks whenever invoked inside a workspace.

## Workspace Configuration (`xqua.toml`)

Projects operated by `xqua` store their shareable configuration in `xqua.toml` (`crates/xqua-workspace`).

```toml
[workspace]
schema = 1
name = "example"
members = [] # `xqua workspace add . --pin main` adds { repo = "<id>", pin = "main" }

[sessions]
landing = "gated"

[gates]
required = ["check"]

[[gates.checks]]
name = "check"
argv = ["xqua", "check", "--workspace", "--all-targets"]
```

- **Defined tables**:
  - `[workspace]`: requires `schema = 1`, non-empty `name`, and `members[{repo, pin}]`. `repo` is a repository id of 32 hex characters, not a path or URL (`repo.bad_id`). Do not write it by hand: start with `members = []`, register the workspace with `xqua workspace init` or `xqua init`, and run `xqua workspace add <path or URL> [--pin <branch>]` in it, which writes the entry.
  - **Clone with an `xqua.toml`**: `xqua workspace init` registers the existing file under the name in it and does not change it (`existing_file: true` with `--json`); a different `--name` is refused with `workspace.already_initialized`. Running it again in the same directory changes nothing. The home does not have the member repositories yet, so `xqua session new` stops with `repo.not_found` until you run `xqua workspace add` for each. The id is the same when you add the same kind of source: by URL it comes from the URL, by path from the root commits, which a shallow clone does not have.
  - `[sessions]`: `landing` must be `"gated"`. Optional `queue_approvals` is `"fresh"` (default) or `"carry-disjoint"` (anything else is `workspace.invalid_schema`); work sessions freeze it at creation, and editing it afterward is refused with `land.queue_policy_changed` (exit `1`). See [Session Merge Queue](#session-merge-queue).
  - `[gates]`: `required` names a list of gate checks; each required gate must match exactly one `[[gates.checks]]` entry with a unique `name` and non-empty `argv` (hashed into `argv_digest` via `xqua/argv/v1`). Optional `network` (bool, default false) and `sandbox` (`auto`, `require`, or `off`, default `auto`) are part of the gate, as are `read_patch`, `test_cache`, `allow_quarantined`, and `ro_paths` ([Gates with path grants](#gates-with-path-grants)). `xqua run --gate` refuses `--sandbox` and `--network`. Editing any setting that a gate is bound to makes its earlier passes stop counting ([Gate settings](#gate-settings)).
  - `[gates.signing]` (optional): configures cryptographic Ed25519 approval enforcement via `required` (bool, default `false`) and `trusted_keys` (array of `{ id, public, label? }` tables, where `id` is the 16-hex `BLAKE3("xqua/pubkey/v1", pub32)` fingerprint of the 64-hex Ed25519 `public` key and `label` defaults to `""`). Setting `required = true` with an empty `trusted_keys` list fails with `workspace.signing_no_trusted_keys` (exit `2`); duplicate `id`s or `id`/`public` mismatches fail with `workspace.invalid_schema` (exit `2`). Existing `xqua.toml` files without `[gates.signing]` default to `required = false` and `trusted_keys = []`. Work sessions freeze `[gates.signing]` into `session.toml` at creation; editing it afterward fails `session gate|land|reconcile` with `land.signing_changed` (exit `1`).
  - `[scope]` (optional): `protected` and `high_risk` are arrays of repo-relative globs. `*` and `?` stay inside one path segment. `**` is only valid as a whole segment and matches zero or more segments. A trailing slash (`dir/`) matches `dir` itself and every path under `dir/`. Patterns must not start with `/`, contain `\`, `//`, `.`, or `..`, or mix `**` into a larger segment. `protected` paths are refused at `session gate` and `session land` (`session.protected_path_modified`, exit `4`, `detail.paths`) and cannot be approved. `high_risk` paths still gate with one review approval, then `session land` requires two distinct review sessions per required gate and repository (`session.high_risk_approval_missing`, exit `4`). `high_risk` with an empty `required` list is refused at parse time (`workspace.high_risk_needs_gate`). Work sessions freeze both lists into `session.toml` at creation; editing `xqua.toml` afterward is `land.scope_changed` (exit `1`) and does not weaken the frozen globs. Workspaces without `[scope]` behave as before.
  - `[[tasks]]` and `[[tasks.params]]` (optional): declarative task pipelines with typed parameters, `WAIT` dependency waves, CAS-restored outputs, and ephemeral secret isolation (see [Typed Tasks](#typed-tasks-tasks-and-xqua-task)). Existing `xqua.toml` files without `[[tasks]]` parse identically. Cross-language task outputs feed `xqua intel` impact for TS consumers.
  - `[js]` (optional): `JsWorkspaceConfig` with `package_manager`, `projects`, `test_runner`, `linter`, and `formatter`. Absent `[js]` keeps Rust workspaces unchanged.
- **Reserved tables**: `[toolchains]`, `[build]`, `[packages]`, `[loops]`, `[intel]`, and `[sim]` are accepted and preserved verbatim through `toml_edit` without modifying comments or formatting.
- **Strict validation**: Unknown top-level tables (`workspace.unknown_table`) and unknown keys inside defined tables are refused. If `xqua.toml` is absent, `xqua.config.json` is read for simulation defaults with a deprecation warning.
- **Home registrations**: `xqua workspace init|add|ls|status|remove` writes registrations to `<home>/workspaces/<name>.toml` and checkout records to `<home>/checkouts/<checkout_id>.toml` under lock rank `25` (`state/registry.lock`). `checkout_id` is 32 hex of `hash("xqua/checkout/v1", repo_id, canonical_path)`. Registrations are idempotent, so multiple workspaces referencing the same repository share one bare store and one checkout record.

## Typed Tasks (`[[tasks]]` and `xqua task`)

`xqua.toml` supports declarative multi-step task pipelines via `[[tasks]]` and typed `[[tasks.params]]`, exposed through `xqua task ls|run` and the `xqua_workspace` MCP tool (`op = "task_ls"` and `op = "task_run"`). `xqua task` runs local/session workflows and does not seal gate evidence (`[[gates.checks]]` via `xqua run --gate` remains separate).

```toml
[[tasks]]
name = "codegen"
description = "Generate bindings"
argv = ["codegen-tool", "--mode", "{{target}}"]
inputs = ["proto/**"]
outputs = ["gen/"]

[[tasks.params]]
name = "target"
type = "enum"
values = ["dev", "prod"]
default = "dev"

[[tasks]]
name = "deploy"
depends_on = ["codegen"]
argv = ["deploy-tool", "--cfg", '{"env":"{{target}}"}']
secrets = ["DEPLOY_TOKEN"]
side_effect = true
```

### Task Schema, Typed Parameters, and Templates

- **Fields on `[[tasks]]`**:
  - `name`: required unique ASCII identifier matching `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}` (`workspace.task_duplicate` on duplicate).
  - `argv`: required non-empty array of strings (`!argv[0].is_empty()`); executes directly with zero shell interpolation.
  - `description` (optional string), `depends_on` (optional list of declared task names, deduplicated preserving order; `workspace.task_unknown_dep`, `workspace.task_cycle`), `cwd` (optional repo-relative path without leading `/`, `\`, `..`, or ASCII control characters), `env` (optional string map), `network` (bool, default `false`), and `sandbox` (`"auto"`, `"require"`, or `"off"`, default `"auto"`). `network = true` and `sandbox = "off"` need [your approval](#approval-for-sandbox-off-and-network-access).
  - `inputs`: optional array of repo-relative globs (`workspace.invalid_glob`).
  - `outputs`: optional array of concrete `RelPath`-safe file or directory paths (trailing `/` allowed; `*`, `?`, and `**` are refused at parse time with `workspace.invalid_schema` so `build_key` can hash declared outputs pre-execution). Overlapping segment-prefix `outputs` across DAG-unordered tasks are rejected statically (`workspace.task_output_conflict`).
  - `secrets` and `cache`: `secrets` lists environment variable names (unique, disjoint from `env`, and disallowed from colliding with `default_env` keys `HOME`, `PATH`, `TERM`, `LANG`, `LC_ALL`, `TZ`, `CARGO_HOME`, `RUSTUP_HOME`). When `cache` is omitted, it defaults to `secrets.is_empty() && !side_effect`. Explicit `cache = true` fails statically with `workspace.task_secret_cache_forbidden` when `secrets` is non-empty or `workspace.task_side_effect_cache_forbidden` when `side_effect = true`.
  - `ro_paths` and `rw_paths`: optional arrays of paths outside the workspace that the sandboxed command may use. The user must allow each one; see [Path grants](#path-grants).
- **`xqua` commands**: a task whose `argv` starts with `"xqua"` runs natively; see [Tasks and gates that run xqua](#tasks-and-gates-that-run-xqua).
- **Typed `[[tasks.params]]`**:
  - Each parameter declares `name` (`[A-Za-z0-9_-]+`, unique per task via `workspace.task_param_duplicate`), `type` (`"string"`, `"bool"`, `"int"`, or `"enum"`), `values` (required non-empty deduplicated array for `enum`, forbidden for other types), `default` (optional TOML string, bool, or `i64` integer validated against `type`), and `required` (optional bool defaulting to `default.is_none()`; `required = false` requires `default`, and `required = true` forbids `default`).
- **Single-pass `{{param}}` templates**:
  - `argv[*]`, `env` values, and `cwd` expand `{{param}}` in a single pass without re-scanning substituted values.
  - Single `{`, single `}`, and unmatched `}}` are treated as literals so JSON CLI flags pass through cleanly; unclosed `{{`, empty `{{}}`, nested `{{{`, malformed identifiers, or undeclared `{{param}}` fail at parse time (`workspace.task_unknown_param`).
  - CLI `--param K=V` (or MCP `params` object values of `string | bool | int`) are validated before wave `0` (`task.missing_param`, `task.bad_param`, `task.unknown_param`, `task.duplicate_param`), rejecting empty rendered `argv[0]` or invalid rendered `cwd`.

### Path grants

A path grant opens one path outside the workspace to one sandboxed command, so that the command does not need `sandbox = "off"`:

```bash
xqua exec -p tool --ro-path ~/Android/Sdk --rw-path ~/.cache/tool -- build
```

```toml
[[tasks]]
name = "package"
argv = ["./package.sh"]
ro_paths = ["~/Android/Sdk"]
rw_paths = ["~/.cache/tool"]
```

- **Access**: `ro` allows reading and executing; `rw` also allows writing, creating, and deleting. A grant on a directory covers everything below it, but not what a symbolic link in it points to outside. With `xqua exec` the grants apply to the run of the binary, never to its build.
- **Paths**: absolute, or starting with `~/`, `$NAME`, or `${NAME}`. `xqua` expands them from the environment of the user who runs it, never from the task's `env`. `{{param}}` templates, wildcards, `.`, and `..` are refused. No component may be a symbolic link; the error prints the path to use. The path must exist. A command can have at most 32 grants.
- **Consent**: a path in `xqua.toml` is only a request. It counts when you list it in the `config.toml` of your xqua home (`~/.xqua`, or `XQUA_HOME`) for the directory that holds that `xqua.toml`:

  ```toml
  [[grants]]
  workspace = "/home/me/src/app"
  ro_paths = ["~/Android/Sdk"]
  rw_paths = ["~/.cache/tool"]
  ```

  - `workspace` is the canonical path of that directory. In a session it is the registered workspace, not the session worktree. A nested workspace and another git worktree each need their own entry.
  - An entry also covers paths below it, and `rw_paths` also covers requests to read. The paths may start with `~/` but not with a variable.
  - Without an entry the command exits `2` with `grant.not_allowed` before any task starts. The message contains the entry to add. There is no prompt, so CI writes its own entry.
  - The entry follows the path, not the repository. Remove it when you remove the checkout.
  - The entry in the message covers every path of that command that is missing. A dry run (`--dry-run`) needs the entry too.
  - `grant.consent_invalid` means that a matching entry is wrong. `grant.consent_untrusted` means that a repository could have written the file: the xqua home lies in a workspace or below a directory with an `xqua.toml`, or `config.toml` is a link or has a second hard link.
  - `--ro-path` and `--rw-path` that you type yourself need no entry. In the `argv` of a task they are text from the repository: a task that runs `xqua exec` with these flags needs the same entry, and `cache = false`. Such a flag must not start with `~/` when the task's `env` sets `HOME` or `USERPROFILE`, or with a variable that `env` sets (`grant.task_env`), because the inner `xqua` would then use another path than the one that was checked. Other ways to start `xqua` from a task, such as a script, are not recognized.
- **Never allowed**: `/`, other paths with one component (on macOS also `/private/<name>`), a user home or a directory above one; the xqua home, also where a link or mount in it leads; the workspace, its other checkouts, and its git directory; the target directory; most hidden directories below your home, including `~/.ssh` and `~/.config`; `/proc`, `/sys`, `/dev`, `/run`, `/boot`, and `/root` (the root user cannot grant `/root` itself either, because it is a home; for paths below it, the rules for paths below a home apply); and for `rw`, system directories, directories on `PATH`, and files directly in your home. Below your home, `~/.cache/<name>` can be granted for writing, and `~/.cargo/registry`, `~/.cargo/git`, `~/.rustup/toolchains`, `~/.nvm/versions`, and `~/.local/share/<name>` for reading, except directories of browsers and key stores. A bind mount does not get around these rules (`grant.mount_alias`).
- **Never cached**: a command with grants always runs. For a task, `cache` defaults to `false`, and `cache = true` or `stage_inputs = true` is refused with `workspace.task_path_grant_cache_forbidden`. `read_patch` has no effect on it.
- **Sandbox**: grants with `sandbox = "off"` are refused (`workspace.task_path_grant_sandbox_off`, `grant.sandbox_off`). On Windows, and on Linux without Landlock, no path is limited; the grants are still checked, and a warning says that they changed nothing.
- **Output**: `xqua task ls` shows the requests. `xqua task run --json` and `xqua exec --json` report `path_grants` with `access`, `declared`, `path`, and `enforced`; a dry run reports `enforced_predicted`. The `task.requested` event lists the requests.
- **Errors**: a wrong flag exits `1`, a wrong entry in `xqua.toml` or `config.toml` exits `2`. All grants of a task and its dependencies are checked before the first task starts, and again just before the command starts. `grant.unverifiable` means that something the check needs cannot be read, such as the mount table, an xqua home, or a directory of yours below the path; the message names it, and nothing runs.
- **Gates**: a `[[gates.checks]]` entry can have `ro_paths`; see [Gates with path grants](#gates-with-path-grants).
- `xqua` 0.10.3 and earlier refuse an `xqua.toml` with these keys. Upgrade everyone who uses the workspace before you commit them.
- `ceiling: grants are refused only one action level deep, revisit: when a cached task records the commands it starts`. A cached task cannot use a grant through an `xqua` that it starts (`grant.nested_action`), but an uncached task in between hides that. This needs an outer task without an enforced sandbox, which can read those files anyway.
- `ceiling: tasks with path grants are never cached, revisit: when ReadPatch can record external entries by content`.

#### Gates with path grants

```toml
[[gates.checks]]
name = "typecheck"
argv = ["./typecheck.sh"]
ro_paths = ["~/.cache/tool/compiler-7.0.2"]
```

The gate can read and execute what is below the path. The rules above for paths, consent, and never allowed places apply, with these differences:

- **Read only**: `rw_paths` is refused (`workspace.gate_path_grant_rw`), because one commit could leave a file there that decides the gate for another. Let a task with `rw_paths` fill the directory first.
- **Paths**: absolute or starting with `~/`. Variables are refused (`workspace.gate_path_grant_variable`), because evidence names the path only as written.
- **Commands**: any command that is not `xqua`, and `["xqua", "exec", ...]`, where the grant reaches the run of the binary but never its build. Other `xqua` commands are refused (`workspace.gate_path_grant_unsupported`), and so is `sandbox = "off"` (`workspace.gate_path_grant_sandbox_off`). The flags `--ro-path` and `--rw-path` in the `argv` are refused (`gate.override_forbidden`).
- **Consent**: list the path in `ro_paths` of the `[[grants]]` entry for the workspace. A gate with `network = true` also needs its `gate:<name>` item. Both are checked before anything runs, and the paths again just before the command starts. If that fails, the gate gets no evidence. The build of an `xqua exec` gate may already have its own record.
- **Always runs**: such a gate never replays a result, stores none for reuse, and uses no daemon and no remote cache for its command. `--remote-require` is refused (`grant.remote_require`), and so is `read_patch = "require"` (`readpatch.unsupported`). The environment variable `XQUA_REMOTE_REQUIRE` is not refused, but has no effect on the command, which never opens the remote. For an `xqua exec` gate it applies to the build only.
- **Evidence**: the records of the run and of the gate contain `path_grant:ro:<path as written>` for each path, and `inputs:path_grants_unrecorded`. A pass says that the command succeeded on this commit, on this machine, at this time. The content of the path is not recorded, and a later change of it does not invalidate the pass. Run `xqua evidence show <id>` before you approve, and grant only directories that rarely change, such as one with a version in its name.
- **Binding**: adding, removing, changing, or reordering paths makes earlier passes stop counting ([Gate settings](#gate-settings)). In the record of such a gate, `argv_digest` holds the gate digest, so that `xqua` 0.10 never takes it for a pass without grants.
- **Output**: `xqua workspace ls --json` lists `ro_paths`, `xqua run --gate --json` reports `path_grants`, and the `run.requested` event lists the requests.

### Tasks and gates that run xqua

```toml
[[tasks]]
name = "check"
argv = ["xqua", "check", "--workspace"]   # sandbox = "auto" is the default
```

`xqua` needs its home, which a sandbox closes. So a task whose `argv` is `["xqua", <verb>, ...]` starts the same `xqua` program again without a sandbox around it, and `sandbox` and `network` of the task limit everything the project runs: build scripts, proc macros, linkers, tests, doctests, binaries, and tools such as rustfmt. This applies when all of these hold:

- The first word is exactly `xqua`, not a path, a template, or a shell. The second is `fmt`, `lint`, `clippy`, `check`, `build`, `test`, `sim`, or `exec`. For gates this section covers `fmt` and `sim`; gates with the other verbs run in the calling process.
- `sandbox` is `"auto"` or `"require"`. With `"off"` the task runs the `xqua` on `PATH`, as before.
- The entry sets no `env`, `secrets`, `stage_inputs`, `ro_paths`, or `rw_paths`. Otherwise the command stays inside its sandbox, where it cannot use the home, and a note names the key.

**Limits**: the settings of the entry are the least that applies. Nothing in the repository, the environment, or your `config.toml` makes a run weaker:

| Code | Runs with |
| --- | --- |
| Build scripts, macros, linkers, tools | the stronger of `sandbox` and `[build] sandbox` |
| Tests and doctests | the stronger of `sandbox` and [`[test] sandbox`](build-engine.md#sandbox-of-rust-tests), and network only if the task sets `network = true` and `[test]` does not deny it |
| The binary of `xqua exec` | the stronger of `sandbox` and `[build] sandbox`, and network only with `network = true` and `--network` |

**Refused before the first task starts** (exit `2`):

| Code | Cause |
| --- | --- |
| `native.flag_refused` | A flag before `--` that is not on the list of the verb, such as `--in`, `--via`, or `--lock-timeout`, or a joined short flag such as `-pname`. |
| `native.sandbox_conflict`, `native.network_conflict`, `native.read_patch_conflict` | `--sandbox`, `--network`, or `--read-patch` in the `argv` asks for less protection than the entry. |
| `native.path_refused` | `--manifest-path`, `--target-dir`, or the Cargo workspace lies outside the workspace; `.cargo/config.toml` in the repository names a target directory outside; the workspace contains the xqua home; or, on macOS and Windows, it contains the running `xqua`. |
| `native.in_action` | The command would run inside another `xqua` action, such as an `xqua task run` gate. |
| `readpatch.unsupported` | `read_patch = "require"` on `fmt` or `sim`, which trace no inputs. |

`native.exe_changed` means that the `xqua` file was replaced during the run (macOS and Windows). Run the command again.

- **Consent** does not change: `network = true` and `--ro-path` or `--rw-path` in the `argv` of `xqua exec` need the same `[[grants]]` entry as before.
- **Caching**: such a task runs every time, also with `cache = true`; the caches of `xqua` keep it fast. `outputs` still feed cached tasks that depend on it. `xqua task ls --json` shows `"native": true`, and runs report `"mode": "native"`.
- **First run**: results of build scripts, macros, linkers, and units with `rustflags` that an older version stored have no record of their sandbox. A native task runs those units once more (`sandbox_unenforced`).
- **Environment**: the command gets the default variables, the xqua home of the caller, `CARGO_HOME`, `RUSTUP_HOME`, `XQUA_TRUSTED_TOOLCHAINS`, `XQUA_DAEMON`, and `XQUA_NO_DAEMON`, and `CI=true` on a CI system. Without `network = true`, rustup installs no toolchain. The remote cache is the one configured when `xqua task run` started, and code of the project never sees its settings. `fmt` and `sim` use no remote cache.
- **Gates**: `fmt` and `sim` gates always run. Their action evidence contains the assumption `native:<verb>`; `sim` runs no project code and has the sandbox label `not_applicable`.
- **Systems**: on Windows, and on Linux without Landlock, `auto` limits neither paths nor the network, so code of the project can change the xqua home. With a Landlock ABI below 4 it does not limit the network. A warning says so before the command starts, and `require` is refused where the system cannot enforce it.
- **Windows and macOS**: a native task that builds (every verb except `fmt` and `sim`) runs alone, after the other tasks of its wave.
- **Killed parent**: on Linux the `xqua` of a native task ends when the `xqua` that started it is killed. On macOS it can keep running until it is done.
- Code of the project can still write the workspace, including `xqua.toml`.
- `ceiling: native tasks take no env or secrets, revisit: a way to give them only to the binary of xqua exec`.
- `ceiling: ssh:// remotes get no agent socket in native tasks, revisit: first user who needs it`.

### Approval for sandbox off and network access

A repository can ask to run a task or gate with `sandbox = "off"` or `network = true`. It runs only when you list it by name in the `config.toml` of your xqua home, in the same table as path grants:

```toml
[[grants]]
workspace = "/home/me/src/app"
sandbox_off = ["build-cli", "gate:fmt"]
network = ["site-deploy"]
```

- **Names**: a plain item is a task, and `gate:<name>` is a gate from `[[gates.checks]]`. Every task that `depends_on` reaches needs its own item. There is no wildcard: `"*"` is refused, because a repository could add a task later. Names that do not exist are ignored, so one entry can serve several branches.
- **Two lists**: `sandbox_off` also covers `network`, because nothing limits the network without a sandbox. `network` never covers `sandbox = "off"`.
- **Workspace**: the rules for `workspace`, sessions, nested workspaces, other worktrees, and untrusted files are those of [path grants](#path-grants). Several entries for one workspace add up.
- **Errors**: without the approval, the command exits `2` with `grant.not_allowed` before any task or gate starts and before a stored result is looked up. The message contains the entry to add for everything that is missing. A dry run needs the approval too, so `xqua task run <name> --dry-run` tests it. A bad entry is `grant.consent_invalid`.
- **What you approve**: the name, not the command. The approval also covers whatever that name runs in later versions of the repository. See [SECURITY.md](../SECURITY.md) for the limits.
- **No entry needed**: for flags that you type yourself, such as `xqua run --sandbox off --network`. `xqua task run` has no such flags.
- **Where it applies**: `xqua task run`, `xqua run --gate`, the merge queue, and the MCP operations `task_run` and `run`. A gate that runs `xqua task run` needs the approval of its tasks too. A queue step that has to run an unapproved gate again returns the error and keeps the queue entry; run the step again after you added the approval. Landing itself runs nothing and needs none.
- **Output**: `xqua task ls` marks such tasks with `sandbox=off` and `network=true`. The tasks that `xqua init` creates need no approval.
- `ceiling: with a custom XQUA_HOME, an xqua task run inside a task or gate reads ~/.xqua instead, revisit: when xqua task run is a native command`. Tasks and gates forward `HOME`, not `XQUA_HOME`. The inner `xqua` then finds no session in `~/.xqua` and uses the nearest `xqua.toml`, so its workspace is the session worktree, and one entry no longer serves all sessions. Use the default home for such gates.

**In CI**, write the entry before the first `xqua` command that needs it, in the directory of the `xqua.toml`. The home does not have to exist yet. There is no flag or variable for this, because a repository could set it.

```sh
mkdir -p "${XQUA_HOME:-$HOME/.xqua}"
cat >> "${XQUA_HOME:-$HOME/.xqua}/config.toml" <<EOF

[[grants]]
workspace = "$(pwd -P)"
sandbox_off = ["build-cli"]
EOF
```

On Windows, take the `workspace` line from the error message. If the job caches its xqua home, write the entry only when it is not there yet. The workflow file is part of the repository, so in CI the entry only records the intent; the runner is the boundary.

`[test]` `sandbox`, `network`, and `strict_ro_workspace`, and `[prove] sandbox` in `xqua.toml` need no approval, because they can only tighten: the stricter of `xqua.toml` and your `config.toml` applies, in the order `off`, `trace` (`[test]` only), `auto`, `require`. A looser value is ignored, and `xqua test` and `xqua prove` say so in a note. Use `--sandbox` or your `config.toml` to loosen them, except in a [task that runs `xqua test`](#tasks-and-gates-that-run-xqua), whose own settings are the least that applies. `xqua prove` as a gate is not affected; its table is bound to the evidence. See [Sandbox of Rust tests](build-engine.md#sandbox-of-rust-tests).

### Approval for remote caches

A repository can name a remote cache under `[remote]` in its `xqua.toml`. `xqua` uses it only when you list it in the `config.toml` of your xqua home, in the same table as path grants:

```toml
[[grants]]
workspace = "/home/me/src/app"
remote = { url = "https://cache.example.com/team", token_env = "TEAM_CACHE_TOKEN", mode = "read" }
```

- **Match**: the URL and `token_env` must be those of the `xqua.toml`. Without `token_env` there, the entry has none either. There are no wildcards or prefixes. The rules for `workspace`, sessions, nested workspaces, other worktrees, and untrusted files are those of [path grants](#path-grants).
- **Mode**: `read` (default) or `read-write`. The lower one of the entry and the `xqua.toml` counts, and `read` where the `xqua.toml` names none. Several entries for one workspace add up. `XQUA_REMOTE_MODE` still decides over both.
- **What you approve**: `xqua` uses results of this cache without running the command, and stores them in your home, where other workspaces can use them too. The cache receives `XQUA_REMOTE_TOKEN` if that is set, else the variable in the entry, but not the `token_env` of your own `[remote]`. `s3://` uses your AWS variables and `ssh://` your ssh identity. With `read-write` it also receives your results.
- **Without an entry**: the command goes on as if the repository named no cache, so your own `[remote]` applies. A note on stderr contains the entry to add, once per workspace and URL. `--json` and MCP results have it as `remote_unapproved` with `workspace`, `url`, `why`, `entry`, and `config`. When something else has to be solved first, `entry` is `null` and `why` says what.
- **When you ask for the remote**: `--remote-require`, `XQUA_REMOTE_REQUIRE=1`, and `xqua remote test`, `push`, `pull`, and `exec` exit `2` with `grant.not_allowed`. They do not use your own remote instead. `xqua remote status` and `xqua doctor` show `not approved` and do not contact it.
- **No entry needed**: for `XQUA_REMOTE_URL` and for `[remote]` in your own `config.toml`. With these, `token_env` of the `xqua.toml` is ignored (a note says so when the cache refuses a request without a token, or when you ask for the remote), and its `mode` can lower yours but not raise it. No entry is read when the remote is off, for example with `--no-remote`.
- **Errors**: a malformed `[[grants]]` entry, such as one with an unknown key, is `grant.consent_invalid` (exit `2`), also when it is for another workspace. It stops commands in every workspace whose `[remote]` URL needs your approval. A `url` that is not valid stops only those of its own workspace. When the file cannot be trusted or checked, the remote counts as not approved, and the note says why.
- **Attestation**: `require_attestation` and `trusted_keys` of the `xqua.toml` still apply. Keys that a repository chose prove nothing against that repository.

See [SECURITY.md](../SECURITY.md) for the limits.

**In CI**, a job that sets `XQUA_REMOTE_URL` needs no entry. A job that relies on `[remote]` in `xqua.toml` writes one by the same rule as [above](#approval-for-sandbox-off-and-network-access): before the first `xqua` command that needs it, in the directory of the `xqua.toml`. Use `mode = "read-write"` in a job that uploads results. On Windows, take the `workspace` line from the note.

```sh
mkdir -p "${XQUA_HOME:-$HOME/.xqua}"
cat >> "${XQUA_HOME:-$HOME/.xqua}/config.toml" <<EOF

[[grants]]
workspace = "$(pwd -P)"
remote = { url = "https://cache.example.com/team", token_env = "TEAM_CACHE_TOKEN", mode = "read" }
EOF
```

### `WAIT` Wave Barriers, CAS Outputs, and Ephemeral Secrets

- **CLI and MCP**:
  - `xqua task ls [--in <session>] [--json]` lists tasks from the enclosing `xqua.toml` or `--in <session>` workspace.
  - `xqua task run <NAME> [--in <session>] [--param K=V]... [--no-cache] [--dry-run] [-j|--jobs <N>] [--json]` resolves the reachable `depends_on` closure of `<NAME>`, bounded by `1 <= jobs <= 256` (`task.bad_jobs`).
  - `xqua mcp` provides matching operations on `xqua_workspace`: `op = "task_ls"` (`session`, `cwd`, `detail`) and `op = "task_run"` (required `task`, optional `params`, `dry_run`, `no_cache`, `session`, `cwd`, `jobs`, `detail`) within the fixed 7-tool, `8_192`-byte `tools/list` budget, preserving stdout purity and session/symlink `cwd` containment.
- **Topological `WAIT` barriers**:
  - The reachable closure is partitioned into topological waves (`wave 0` leaves through `wave k` root `<NAME>`). Tasks within a wave run in parallel up to `jobs`; wave `w + 1` starts only after every task in wave `w` exits `0`.
  - **Tasks that run `xqua`**: `xqua build`, `check`, `clippy`, `exec`, and `fix` hold the build lock of the checkout while they build, `xqua test` for its whole run. In a task that is not cached, an `xqua` waits for that lock for up to one hour instead of 120 seconds, also when a script or the `cargo` shim starts it. For JS, Python, and Go this includes the lock of the `node_modules`, the environment, or the module cache. Other locks, and `--via cargo`, keep 120 seconds. A task has no time limit of its own, so the hour is the bound if the holder never ends.
    - An explicit `--lock-timeout` wins, on the inner command or on `xqua task run`.
    - The task runner hands the wait down in `XQUA_LOCK_WAIT` (seconds, at most 3600). The `env` of the task can set another value. It is part of no key. What `xqua` builds and tests does not get it; the program of `xqua exec` does, because the lock is free then. The `cargo` shim passes it on to the real `cargo`, but not to commands with which `cargo` builds, such as `cargo bench`.
    - The wait prints one note. On Linux it names the command and process that holds the lock, if that runs in the same PID namespace. Tasks that run side by side show their output when they end, so the note appears then.
    - On Linux, a command that would wait for a process that started it, such as `xqua check` inside a test of `xqua test` in the same checkout, fails at once with `engine.busy`, if both run in the same PID namespace. Elsewhere it fails after 120 seconds.
    - `ceiling: a cached task keeps 120 seconds, because it holds a job slot while it waits, revisit: when one that builds JS, Python, or Go has to wait longer`. The Rust engine never runs in a cached task.
  - Any task failure cancels active siblings in the same wave, joins worker threads, preserves the primary failing exit code over sibling cancellation (`130`), and skips waves `w + 1..`. `SIGINT`/`SIGTERM` propagates cleanly through `CancelToken`.
- **CAS caching, output restoration, and `[scope].protected`**:
  - Pre-run `[scope].protected` checks (using `session.protected_globs` inside a session, or `xqua.toml` `[scope].protected` outside) fail closed before wave `0` if any declared output matches (`task.protected_output`, exit `4`).
  - Cached tasks (`cache`, without `secrets`, `side_effect`, or path grants) run via `Scheduler::execute`, mounting `"worktree"` inputs plus upstream `dep.<name>` `output_tree` hashes, and seal `action` evidence in `EvidenceLog`.
  - On a cache hit (`replayed = true`) with exit `0` and non-empty `output_tree`, every entry and destination path is validated against `validate_tree_entry_path` (`task.output_escape`), non-symlink containment under the workspace root (`task.output_symlink_forbidden`, exit `4`), and `[scope].protected` before atomic restoration via `xqua_os::atomic_write_mode` with `0o755`/`0o644` modes.
  - `--no-cache` bypasses cache replay for the run; if an upstream uncached or secret task produces no `output_tree`, downstream cached tasks automatically skip cache replay.
- **Ephemeral secret isolation**:
  - Tasks with non-empty `secrets`, `side_effect = true`, path grants, or `cache = false` run via `Scheduler::run_ephemeral` with an ephemeral `TMPDIR` (reclaimed on drop) and configured sandbox/network policy.
  - Required secret environment variables are verified in the caller process environment before wave `0` (including `--dry-run`, failing with `task.missing_secret` without printing values), injected only into the child process environment, never persisted to `ActionSpec`, `~/.xqua/cas`, `~/.xqua/events`, `~/.xqua/evidence`, or `~/.xqua/journal`, and scrubbed to `"[REDACTED]"` in a streaming sliding-tail sink before truncation or `--json`/MCP emission.
  - Run lifecycle events (`task.requested`, `task.completed`, `task.failed`) are recorded in `EventLog` (skipped on `--dry-run`).

## Git Bare Stores and Canonical Identity (`xqua-git`)

`xqua-git` (`#![forbid(unsafe_code)]`) maintains one bare git store per repository at `<home>/git/<repo_id>.git` and never writes to a user's `.git` directory.

- **Canonical repository identity**:
  - Remote URLs (`https`, `ssh`, `git`, and SCP `git@host:path`) fold into one canonical origin key: host and path are ASCII case-folded, repeated slashes collapse, and default ports are stripped.
  - `repo_id` = first 32 hex of `hash("xqua/repo/v1", "origin", canonical_origin_key)`.
  - A local repository without an `origin` remote receives a provisional ID from its lexicographically smallest root commit (or its canonical git common directory if empty). A second distinct local path colliding on a provisional ID is refused (`repo.provisional_conflict`).
- **Source namespaces and landing branches**:
  - `xqua repo add` fetches each source into `refs/xqua/sources/<source_id>/heads/*` and `.../tags/*`, leaving `refs/heads/*` untouched.
  - On first add, an absent local landing branch is created create-only (`update-ref`); an existing local branch at a different tip is preserved and reported as `repo.diverged`. Nothing is ever force-updated.
  - Bare-store config sets `remote.origin.url` create-only (with no `remote.origin.fetch` refspec so `refs/remotes/*` stays empty) and propagates `user.name`/`user.email` create-only (from `--user-name`/`--user-email`, local source config, matching-origin `cwd`, or ambient global gitconfig when `GIT_CONFIG_GLOBAL` is not null) so linked worktrees can commit and push directly without touching adopted clones.
  - Branch pins resolve to the primary source tip when present, else `refs/heads/<pin>`, and landing always targets `refs/heads/<pin>`.
- **Hardened plumbing execution**:
  - Every `git` invocation sets `GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, a null global config (`GIT_CONFIG_GLOBAL=/dev/null`), `GIT_ALLOW_PROTOCOL=https:ssh:git:file`, `-c protocol.ext.allow=never`, and `-c uploadpack.packObjectsHook=`.
  - `http:` and `ext::` transports are refused. Local path fetches route through `upload-pack`.
  - Merge-queue rebases run `git -C <worktree> rebase --no-autosquash --no-rerere-autoupdate --onto <onto> <upstream> <branch>` with `core.hooksPath=<home>/git/.no-hooks` (which must not exist, else `repo.hooks_path_exists`, exit `4`), signing, rerere, autostash, `rebase.updateRefs`, and fsmonitor off, committer `xqua-queue <queue@xqua.invalid>`, and non-interactive editors. A replay that stops on a conflict is aborted (`rebase --abort`) and the branch is left at its original commit.

## Session Lifecycle and Crash Recovery (`xqua-session`)

Sessions are managed via `xqua session new|ls|open|status|gate|land|reconcile|abandon|recover|lease|queue` and persisted under `<home>/sessions/<id>/session.toml` (`schema = 1`, `id` = 32 random hex, slug `[a-z0-9][a-z0-9-]{0,39}`).

### Work vs. Review Sessions

- **`work` sessions** (`--kind work --workspace <name> [--repo <label>]... [--base <branch|commit:<hex>>]`): materialize per-repo linked worktrees and `session/<id>/<slug>` branches, recording `required_gates`, `protected_globs`, `high_risk_globs`, `signing_required`, and `trusted_keys` from `xqua.toml` at creation time (omitting default signing fields from `session.toml` for backward compatibility).
- **`review` sessions** (`--kind review --workspace <name> --base commit:<hex>` or `--repo`): record reviewed commits without materializing worktrees, used to independently approve gates.

### Total State Machine

```text
           ┌─────────┐
  new ───► │ created │ ──────────────────────────┐
           └────┬────┘                           │
                │ open                           │
                ▼                                │ abandon
           ┌─────────┐    gate    ┌───────┐      │
     ┌───► │ active  │ ─────────► │ gated │ ─────┼──► ┌───────────┐
     │     └────┬────┘            └───┬───┘      │    │ abandoned │
     │          │                     │          │    └───────────┘
     │          │ (stale commit)      │ land     │
     └──────────┼─────────────────────┘          │
                │                     ▼          │
                │                 ┌────────┐     │
                └─────────────────│ landed │     │
                  (via crash ->   └────────┘     │
                   interrupted)                  │
```

Valid states are strictly `created`, `active`, `gated`, `landed`, `abandoned`, and `interrupted`; any invalid transition exits `4` (`session.invalid_transition`).

### Write-Ahead Transition Protocol and Recovery

Every transition follows a strict lock-free git execution order:

1. Under lock rank `70` (`sessions/<id>/.lock`), write `pending.json {target, effects, started_at}` durably.
2. Perform git worktree/branch/ref operations outside any `xqua` lock.
3. Acquire ranks `80`, `20`, `25`, `80`, and `90` individually as needed for CAS roots, checkout registry, evidence sealing, and event emission.
4. Rewrite `session.toml` with the new state and remove `pending.json` only after the written state matches `target`.

`xqua session recover <id>` never invents a target:

- It reads `pending.json` (or the current `session.toml` state if `pending.json` is absent) and re-runs the idempotent effects (`record`, `alloc`, `worktrees`, `verify-worktrees`, `check-approvals`, `fast-forward`, `reconcile`, `cleanup`).
- Terminal states (`landed`, `abandoned`) are never resurrected.
- A session directory left with `pending.json` and no `session.toml` appears in `session ls` as `pending-new` and is cleaned up by `recover`.

### Session Namespaces

- `xqua session new ... --namespace <ns>` labels a session for a swarm (grammar `[a-z0-9][a-z0-9-]{0,39}`, `session.bad_namespace`, exit `1`; default `default`). `session.toml` stores a top-level `namespace` key only when it is not `default`, so legacy records parse and re-render byte-identically. An invalid stored value is `session.record_corrupt` (exit `4`).
- `xqua session ls [--namespace <ns>]` filters by namespace, and `ls`, `status`, and lease views report it. `fork` copies the parent namespace and never copies leases.
- A namespace is a labeling and MCP confinement boundary only. It never weakens lease safety: sessions in different namespaces conflict exactly like sessions in the same namespace.
- `xqua mcp [--namespace <ns>] [--session <id>]` pins a server. Every tool except `xqua_discover` admits only calls that resolve (through the `session` argument or a `cwd` inside a session worktree) to the pinned session or namespace; anything else, including a call that resolves to no session, fails with `session.namespace_denied` (exit `1`). A bad pin (bad grammar, unknown session, or a session outside the pinned namespace) fails at startup with `mcp.bad_pin` (exit `1`).

### Path Leases (`OwnedPaths`)

A `work` session in `created` or `active` claims repo-relative paths in one repository so parallel agents cannot overlap silently.

- **CLI**: `xqua session lease claim <id> --path <P>... [--repo <repo_id|label>]`, `xqua session lease release <id> [--path <P>...] [--repo <sel>]` (no paths releases everything the session holds), and `xqua session lease ls [--namespace <ns>] [--repo <repo_id>] [--session <id>]`, all with `--json`. `xqua session status` lists the session's leases. MCP `xqua_session` exposes `lease_claim`, `lease_release`, and `lease_ls`.
- **Paths**: `a/b.rs` (exact file), `a/b/**` (directory prefix), or `**` (whole repository). Paths are printable ASCII without glob metacharacters, `.`/`..`/`.git` components, or leading/trailing `/`, at most `1024` bytes (`lease.bad_path`). Overlap is compared on ASCII-lowercased components so case-insensitive filesystems fail closed.
- **Registry**: `<home>/state/leases/<repo_id>.json` (`schema = 1`, monotonic `epoch`, entries sorted by path and session), written atomically under lock rank `75` (`state/leases/<repo_id>.lock`) taken after the session's rank `70`. The directory is created lazily on the first claim only. A bad registry is `lease.registry_corrupt` (exit `4`) and is never auto-reset.
- **Claim semantics**: all-or-nothing. Overlap with a live lease of another session fails with `lease.conflict` (exit `2`) and writes nothing. Own paths already covered are reported as `already_held`, and own leases covered by a wider claim are `subsumed`. Caps (`256` paths per claim, `256` leases per session and repo, `4096` leases per repo) fail with `lease.cap_exceeded`. A claim on a session with a transition in flight fails with `lease.session_busy`.
- **Lifetime**: there is no TTL. Leases are released explicitly, by cleanup on `land`, `reconcile`, `abandon`, or `recover`, or reaped on the next claim in that repo when the holder session is terminal or missing. A holder whose `session.toml` fails to parse stays live. Cleanup never creates `state/leases/` on a home that has never made a claim.
- **Gate and land enforcement**: `session gate`, `session land`, and `session recover` (toward `gated` or `landed`) reject a diff that touches another session's lease (`foreign`) or, when the session holds any lease in that repo, a path outside its own leases (`uncovered`), with `session.lease_violation` (exit `2`). The session state is unchanged at gate and land; `recover` demotes `gated` to `active` and moves no landing ref. Sessions without leases in a repo with no foreign leases behave exactly as before. `reconcile` does not re-check leases.
- **Forks**: a fork inherits the parent's `base_commit`, so every path the parent has leased is foreign to the child until the parent releases, lands, or abandons.
- **Landing intents**: when a repository already has a registry, every non-reconcile land writes a landing intent (`{session_id, seq, paths}`, or `all` past `4096` paths or `262144` path bytes) under rank `75` after re-checking leases there, then drops `75` before `update_ref`. A claim overlapping a live intent fails with `lease.landing_in_flight` (exit `2`) and writes nothing. The first claim that creates a registry scans in-flight lands (a `pending.json` targeting `landed` that names this repo) and records an `all` intent for each, so a claim can never slip between a land's lease check and its ref move. Intents end at cleanup or are reaped once their land is no longer in flight.
- **Ceilings**: the lease domain is `repo_id`, not `(repo_id, landing pin)`. Non-ASCII files are leased through a parent `dir/**`. `reconcile` writes no intent and does not re-check leases. Intent exclusion assumes coherent rename and `stat` ordering plus working `flock` on the home filesystem (`ceiling: network homes, revisit: network-home support`). Deleting `state/leases/` while no `xqua` process runs drops every lease, queue entry, and intent, and resets `epoch` to `0`.

### Session Merge Queue

A `gated` `work` session spanning `1..=16` repositories can join a per-landing-branch queue instead of racing other sessions to fast-forward.

- **CLI and MCP**: `xqua session queue enter <id>`, `xqua session queue step <id> [--wait <dur>]` (default `0s`, at most `3600s`, polling every `500` ms; the deadline is `queue.wait_timeout`, exit `2`), `xqua session queue leave <id>`, and `xqua session queue ls [--repo <repo_id>] [--namespace <ns>]`, all with `--json`. `xqua session status` reports the session's queue entry. MCP `xqua_session` exposes `queue_enter`, `queue_step` (one step, never waits), `queue_leave`, and `queue_ls`.
- **Lanes**: one FIFO lane per `(repo_id, pin)`, ordered by `seq`, shared across namespaces. Entries live in the repository's `state/leases/<repo_id>.json` registry (`schema = 2` once a queue entry or landing intent exists; `schema = 1` bytes are unchanged otherwise), capped at `64` entries per repository including ejected tombstones (`queue.full`). Multi-repo sessions (`2..=16` repos; over `16` is `queue.group_too_large`) attach a `group: {ticket, repos}` object allocated monotonically under rank `74` (`state/leases/queue-multi.lock`, `state/leases/queue-multi.json`) so every shared lane agrees on ticket order; single-repo entries omit `group`, never take rank `74`, and keep `v0.8.0` bytes. Zero-repo sessions (`queue.multi_repo_unsupported`), states other than `gated` (`queue.bad_state`), and `commit:` pins (`land.pin_not_branch`) are refused.
- **Stepping**: `queue step` takes the session's drive lock (`sessions/<id>/queue.lock`, try-only; busy is `queue.busy`). Only the lane head lands, and only when the landing tip equals the base it was gated on. Single-repo entries up to `4` deep rebase speculatively onto their predecessor's rebased head; the rest wait. Multi-repo group entries do not speculate: they rebase and land only at live position `0` in every active lane. A step that finds a ready head of another session at the tip lands it first ("help-land"), checking all active lanes for a group head and skipping if its own driver is busy.
- **Rebases**: path-disjoint only. If the session's changed paths and the upstream's changed paths intersect (ASCII case-folded) in any repo, the entry (or entire group) ejects with `queue.overlap` and the worktrees are untouched. After the rebase, the session's base and every changed path entry are proven identical to the pre-rebase subject; otherwise the worktree is reset and the entry (or group) ejects with `queue.rebase_unverified` (exit `4`). A git conflict aborts and ejects with `queue.rebase_conflict`. A rebased session moves to `active` and the queue re-runs its required gates on every active repo worktree in ascending `repo_id` order (`queue.gate_failed` on the first non-zero exit).
- **Interrupts**: Ctrl-C or `SIGTERM` during a gate is not a failure of the gate. The entry keeps its place in the queue, and the next `queue step` runs the gates again. A gate that exits `130` by itself has failed. When the step can still report, it ends with `run.cancelled` (exit `2`).
- **Approvals**: with `queue_approvals = "fresh"`, a rebased subject waits in `approval` for new review approvals. With `"carry-disjoint"`, approvals of the pre-rebase subject also count when the rebase is proven path-disjoint, the origin base is an ancestor of the new base, and the rebased subject has its own passing gate record; distinct approvers are counted over both subjects, self-approval is excluded on both, and each signature verifies against the subject it was signed over.
- **Base-landed rule**: a session the queue has rebased lands only if its `base_commit` is an ancestor of the landing tip (`land.base_not_landed`), so a predecessor's unlanded commits are never landed by its successor.
- **Ejection and consistency**: an ejected entry stays as a tombstone with its reason until `leave` or a re-`enter` (which joins the back of the lane). Partial multi-repo lane disagreement (missing non-landed sibling or sibling `ejected`) ejects remaining live lanes with `queue.group_inconsistent`. Already-landed repos from a partial multi-repo land are released from their lanes and skipped by `verify_leases` on retry. Ejection never changes the session state. While a live entry exists, plain `land`, `restore`, and `lease claim|release` fail with `queue.enqueued`, and `abandon` holds the drive lock through cleanup (busy is `queue.busy`).
- **Ceilings**: `ceiling: group entries do not speculate; they wait to head every lane, revisit: measured group lane latency on real swarms`. There is no background driver: an entry waiting on gates or approvals stalls its lane until some caller runs `queue step` on it. Overlapping rebases eject and never auto-resolve.

## Gated Landing

Landing (`xqua session land <id>`) enforces cryptographic and git preconditions:

1. **Branch target**: Fast-forward only (`git merge-base --is-ancestor`, followed by compare-and-swap `git update-ref refs/heads/<pin> <session_commit> <expected_old>`). A `commit:` pin refuses with `land.pin_not_branch` (exit `4`).
2. **Gate evidence**: Every gate in `required_gates` (frozen at session creation) must have chain-present evidence authored by the session with matching `argv_digest` and `gate_digest` ([Gate settings](#gate-settings)), `input_tree == commit_tree == HEAD tree`, and `exit == 0`. Any such record can satisfy the gate, not only the first.
   - `xqua run --gate <name>` (or `xqua run --gate <name> -- xqua <build|check|test> ...`) runs the declared `argv`; a typed command must match it exactly (`gate.argv_mismatch`). It refuses `--input`, `--cwd`, `--env`, and `--out` (`gate.override_forbidden`), computes `input_tree` from committed `HEAD` blobs, verifies the worktree bytes match (`gate.tree_mismatch`), verifies `target/` is git-ignored (`gate.dirty_worktree`), and re-checks `HEAD` under rank `70` before sealing (`gate.head_changed` / `gate.tree_changed`). Non-zero exits or signals never seal gate evidence.
   - **`xqua exec` gates** (`argv = ["xqua", "exec", "-p", P, "--bin", B, "--", args...]`): the binary is built by the in-process gate engine, exactly as an `xqua build` gate, and then run from the worktree root as the gate's own command.
     - The binary sees the same caller variables as any plain gate, and no others: `PATH`, `HOME`, `TERM`, `LANG`, `LC_ALL`, and `TZ`; on Windows also `SYSTEMROOT`, `WINDIR`, `COMSPEC`, `PATHEXT`, `USERPROFILE`, `SYSTEMDRIVE`, `PROGRAMFILES`, `PROGRAMFILES(X86)`, `PROGRAMDATA`, `PROCESSOR_ARCHITECTURE`, `VCINSTALLDIR`, `VCTOOLSINSTALLDIR`, `VSINSTALLDIR`, `WINDOWSSDKDIR`, `WINDOWSSDKVER`, `LIB`, `LIBPATH`, `INCLUDE`, `VSCMD_ARG_TGT_ARCH`, and `VSCMD_ARG_HOST_ARCH`. xqua adds `XQUA_IN_ACTION`, `CARGO_MANIFEST_DIR`, `CARGO_PKG_NAME`, `CARGO_BIN_NAME`, and, when sandboxed, a scratch `TMPDIR`.
     - The run's key is `exec-` plus the action key of the forwarded variables, the arguments, the committed inputs, and the digest of the binary, so a run under a different `PATH` has a different key. Evidence holds the key, never the values of the variables.
     - The gate's `sandbox` and `network` apply to the build and to the run. `off` runs the binary unsandboxed, `auto` uses what the OS supports and records it, and `require` refuses with `sandbox.unsupported` when it cannot be enforced. The workspace, the target directory, and a scratch `TMPDIR` are writable; the rest of `$XQUA_HOME` is not.
     - A gate argv refuses `--in`, `--sandbox`, `--network`, `--read-patch`, `--ro-path`, and `--rw-path` before `--` (`gate.override_forbidden`). `read_patch = "require"` refuses with `readpatch.unsupported`, because the run of the binary is not traced.
     - Two action records are sealed: the build, then the run. The gate record names the run, and its proof carries the witnesses `binary_blob` (the digest of the built binary) and `build_evidence`. `sandbox:`, `network:`, and `readpatch:` assumptions describe the run; the same facts about the build are prefixed `build:`.
     - The binary must match the digest the engine recorded, before and after the run, and keep the same device, inode, and change time, so a binary swapped and restored during the run is also refused (`gate.binary_changed`). On Windows these are the volume serial, file index, and change time; a program that sets the change time itself is not detected there.
     - When the binary exits, whatever it left running in its process group (its Job Object on Windows) is killed before the binary, the tree, and `HEAD` are checked again. `ceiling: on Unix a child that moved to another process group (setsid, setpgid) survives, revisit: cgroup or subreaper containment`.
     - A failed build, a non-zero exit, a signal, or a changed tree or `HEAD` seals no gate evidence.
     - The run never replays from the action cache or a remote cache, because its reads outside the committed tree are not recorded. The build still reuses units as any build gate does.
     - `XQUA_IN_ACTION` stays set for the binary, so a gate command that starts another native engine run is refused with `conformance.nested_engine`.
   - `xqua fmt` and `xqua sim` gates run natively ([Tasks and gates that run xqua](#tasks-and-gates-that-run-xqua)) and refuse `read_patch = "require"` (`readpatch.unsupported`), also when it comes from `[build]`.
3. **Separate review approval**: Each required gate evidence ID must have a chain-present `approval` record authored by a different `review` session (`created` or `active`) scoped to the same workspace and containing the gate subject's commit (`evidence.workspace_mismatch`, `evidence.review_subject`). Self-approval fails with `evidence.self_approval` (exit `4`). Reviewers may attach an Ed25519 signature (`ApprovalSignature` over domain `"xqua/approval-sig/v1"` binding `(gate_id, approver_session, canonical_json(subject), key_id)`) via `xqua evidence approve <gate_id> --session <review_id> --sign-key <key_id>` or `xqua_gate(op="evidence_approve", sign_key="<key_id>")`. When frozen `signing_required == false`, unsigned approvals (`body: {"gate": "<gate_id>"}`) continue to satisfy gates and landing, while any present `"signature"` is still cryptographically verified. When frozen `signing_required == true`, `xqua evidence approve` without `--sign-key` remains permitted (producing an unsigned record), and `session gate|land|reconcile` enforces that each required gate and repository has `min_approvals` approvals with distinct `approver_session`s, valid signatures, `key_id` membership in frozen `trusted_keys` with matching `public` key, and `min_approvals` distinct trusted `key_id`s (`record.signature_missing`, `record.signature_untrusted`, `record.signature_duplicate_key`, `record.signature_key_mismatch`, `record.signature_invalid`, exit `4`). Approvals are counted per gate record: when a gate passed more than once, one record alone needs enough approvals, with distinct signing keys if signing is required. Approve the record that is meant to land. Approvals carried from before a queue rebase (`carry-disjoint`) are added to it, whichever pre-rebase pass of the gate they approved.
4. **Freshness checks**: Adding a commit after gating returns the session to `active` (`land.stale_gate`); changing the required gates, or any setting that a gate is bound to, in `xqua.toml` refuses (`land.gates_changed`, exit `1`): the session stays gated, and a queue entry is ejected. Restore the settings, or run the gate again on the same commit, approve the new record, and land or queue again; no new commit is needed. Before gating, the same change reports `record.gate_missing` (exit `4`). Changing `[scope]` after session creation refuses with `land.scope_changed`, and changing `[gates.signing]` refuses with `land.signing_changed` (exit `1`). A diff that touches a frozen `protected` glob refuses with `session.protected_path_modified` and moves no ref. A diff that touches a frozen `high_risk` glob stays gated until two distinct review sessions (and two distinct trusted `key_id`s when `signing_required == true`) have approved every required gate.
5. **Gate completion payload**: `session.gate.completed` records `high_risk_paths` and `extra_approval_required`. `session recover` toward `gated` clears `high_risk_paths` when it settles back to `active`.
6. **Queue-rebased sessions**: A session the merge queue has rebased records its pre-rebase subject (`origin_base`, `origin_commit`, `origin_tree` in `session.toml`; forks copy it) and lands only when its `base_commit` is an ancestor of the landing tip (`land.base_not_landed`, exit `2`, no ref moved). Under `queue_approvals = "carry-disjoint"`, approvals of that origin subject count as described in [Session Merge Queue](#session-merge-queue).
7. **Partial multi-repo landing**: If landing fails partway across multiple repositories, `landed_repos` records completed refs, `session.land_partial` is emitted, the command exits `4`, and re-running `land` resumes from remaining repos while staying `gated`.
8. **Post-PR-merge reconciliation (`xqua session reconcile <id> [--fetch] [--json]`)**: For protected branches merged through pull requests (including rebase-merges where commit SHAs change), `reconcile` verifies all frozen gates, `[scope]` (`protected` / `high_risk` 2-reviewer floor), and clean gated worktree `HEAD`, optionally fetches each repo's primary source outside all locks (`--fetch`), confirms `base_commit` is an ancestor of target tip $T$ (`reconcile.base_not_ancestor`) and local `refs/heads/<pin>` did not diverge (`reconcile.local_diverged`), and requires either exact commit ancestry (`ancestry`) or an exact gated root tree OID match on the first-parent range `base_commit..T` capped at 256 commits (`rebased-tree`). Loose patch-ID or diff similarity is never accepted (`reconcile.unverified`, exit `4`). Verified sessions advance local `refs/heads/<pin>` via CAS, seal `land` evidence with `mode = "reconcile"` and per-repo proof metadata, clean up worktrees/roots, and transition `gated -> landed`.

### Gate settings

A gate record counts only under the settings it was made with. `xqua run --gate` seals a `gate_digest` over them (domain `xqua/gate/v1`), and `session gate`, `land`, `reconcile`, `recover`, and the merge queue compare it with the live `xqua.toml`. A looser setting also needs a new run. `xqua workspace ls --json` prints the current `gate_digest` of every gate, and the proof of a gate record lists the values as `gate:<setting>=<value>`.

| Gates | Bound settings |
|---|---|
| all | `argv`, `sandbox`, `network`, `ro_paths` in order, and `read_patch` of the gate, else of `[build]` |
| `xqua test` | also `test_cache` of the gate, else of `[gates]`; `allow_quarantined`; `[test]` `strict_ro_workspace`, `cache`, and `confinement` |
| `xqua task run` | also every `[[tasks]]` entry |
| `xqua prove` | also the registered `[prove]` table |

- A setting that `xqua.toml` leaves to the config of your own home counts as `inherit`: editing that config does not invalidate evidence. The toolchain, `[remote]`, `[test].inputs`, and the flake and quarantine keys are not bound either.
- An `xqua task run` gate always executes, with every task in it, also those with `cache = true`. It never replays a stored result and never takes over a run in progress. The same holds for an `xqua prove` gate that names `xqua` by a path or puts `--lock-timeout` before the command. An `xqua test` gate written that way is refused for Rust, as before (`conformance.nested_engine`). For other languages its command runs again, but may reuse its own stored test results. Other gates replay as before. `ceiling: no limit on the wait, only a steady stream of competing runs of the same command can starve a gate, revisit: a no-attach mode in the scheduler`.
- An `xqua prove` gate takes `[prove]` from the `xqua.toml` in the gated commit. If the commit has none, the registered table governs, even if the worktree has an `xqua.toml` that git ignores.
- A gate run applies the `xqua.toml` it read at the start. If a bound setting is different when the run ends, nothing is sealed for the gate and the command exits `1` with `gate.settings_changed`; the record of the run itself remains.
- `ceiling: a script or task of a gate that itself calls xqua task, xqua test, or xqua prove is treated as a plain command, revisit: when xqua task run is a native command`. For example, a task whose `argv` is `xqua task run sub` executes again, but `sub` can replay. Name the `xqua` command in the gate's `argv`.
- `xqua run --gate` tells such a command that it runs for a gate through `XQUA_GATE_COMMAND=1`. If your shell exports it, `xqua task run` stops using cached results and `xqua prove` ignores an `xqua.toml` that is not committed. It only makes runs stricter.
- The `[js]`, `[python]`, and `[go]` settings are not bound to gate evidence. `[go]` and the `projects` lists come from the `xqua.toml` in the worktree, even if git ignores that file.
- `ceiling: a setting that is changed and restored between the two readings is not noticed, revisit: sandboxed materialized inputs`.

**Records of 0.10 and earlier** have no `gate_digest`. They are never rewritten, stay readable, and count only if they prove the current settings by themselves:

- The declared `sandbox` and `network` are the same. A record without a proof never counts.
- If `read_patch` is now `require`, the record or its action says that inputs were verified. This does not apply to `--via cargo` and `xqua prove`.
- If `test_cache` is now `off`, no test result was replayed; if it is `verified_only`, none was replayed from a confined run.
- If `allow_quarantined` is now false, no suite was quarantined.
- For `xqua test`: `[test]` does not set `strict_ro_workspace = true`, `cache = "require"`, or any `confinement`.
- For `xqua task run`: never. For `xqua prove`: only if the gated commit has an `xqua.toml` at its top, whose `[prove]` then governs.

## Sealed Evidence Chain and Event Log (`xqua-record`)

- **Evidence chain (`EvidenceLog`)**:
  - Each `Evidence` record (`{id, seq, prev, body}`) links linearly from `prev = "0"` at `seq = 1`, where `id = BLAKE3("xqua/evidence/v1" || 0x00 || canonical_json(body))`.
  - `EvidenceBody` carries an optional `proof: Option<VerificationSummary>` (`executed`, `replayed_verified`, `assumptions`, `unverified`, and `witnesses` `BTreeMap<String, String>`), skipped during serialization when `None` so legacy records preserve byte-identical canonical JSON and `evidence_id` hashes. Structured `proof` receipts are sealed across `xqua run --gate` (both action and gate records), native `xqua check|build|clippy|test` (recording executed units, test summaries, `fresh_slots`/`shared_store_hits` replays, `--affected` scope assumptions, and `enginekey`/`receipt_path`/`worktree_tree` witnesses), and `xqua sim --check-determinism` (sealing an `"action"` record with `root_seed` and per-seed `rng_trace` witnesses while preserving `--json` stdout purity).
  - `Approval` and `VerifiedApprovals` types have private constructors and never deserialize directly; only `EvidenceLog` verification produces them. Separation of duty is enforced between self-declared sessions.
  - CLI: `xqua evidence ls [--session <id>] [--kind <k>]` (projects `gate_name` in JSON and `gate=<name>` in human output for `gate` records), `show <id>`, `verify [--from <id>]` (verifies both the BLAKE3 chain and every embedded `"signature"`, reporting `signatures_verified`), and `approve <gate_id> --session <review_id> [--sign-key <key_id>]`.
- **Signing keys (`xqua key`)**:
  - CLI-only key management (`xqua key keygen [--json]`, `xqua key ls [--json]`, `xqua key show <id> [--json]`) stores 32 raw Ed25519 seed bytes per key at `<home>/keys/<key_id>.key` (`0o700` directory, `0o600` file, symlink-refused with `key.insecure_perms`, locklessly published via `cas/tmp/` and `hard_link`, zeroized in memory on drop, and never printed or written to logs). MCP (`xqua_gate`) accepts `sign_key` only on `op = "evidence_approve"` and never exposes private key generation or inspection.
- **Event log (`EventLog`)**:
  - Each `Event` carries `{v: 1, seq, ts, kind, actor, subject, data}` in the run journal.
  - Mutating CLI operations emit dotted events (`repo.*`, `workspace.*`, `session.*`, `task.*`, `key.*`, `fetch.*`, `build.*`, `vendor.*`, `store.*`, `journal.*`).
  - CLI: `xqua events [--since v1:<seq>] [--follow] [--kind <k>]` replays events deterministically from the `v1:<seq>` cursor.
