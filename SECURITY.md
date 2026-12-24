# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately through GitHub Security Advisories for `InTacht/xqua`:

<https://github.com/InTacht/xqua/security/advisories/new>

Do not open public issues or pull requests for undisclosed security issues. Include reproduction steps, the affected `xqua` version (`xqua version`), and platform details.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.10.x` | Yes |

## Key Security and Trust Boundaries

- **Release integrity and self-upgrade**:
  - `scripts/install/install.sh` and `scripts/install/install.ps1` verify downloaded release archives against the release `SHA256SUMS`.
  - `xqua upgrade` installs only a compatible production release (SemVer caret rule: same major from 1.0, same 0.y below it, nothing automatic for 0.0.z, never a prerelease) unless `--major` is explicitly passed.
  - Release binaries compile out all `test-hooks` (`XQUA_TEST_*` variables); the release workflow (`.github/workflows/release.yml`), `scripts/release.sh`, and `test_release_build_ignores_result_window_hook` reject any release binary containing a test hook name.
- **Registry fetch and tar extraction (`xqua-fetch`)**:
  - Two crates open network connections: `xqua-fetch` for the crate registry, and `xqua-cli` for `xqua upgrade` only (`crates/xqua-cli/src/releases.rs`, which reads the GitHub Releases of `InTacht/xqua` and verifies the archive against that release's `SHA256SUMS`). No other crate depends on an HTTP client. `xqua-fetch` enforces HTTPS (except literal loopback test registries), restricts download hosts to the registry host or `static.crates.io`, and refuses credentials, proxies, `file:`, `ext::`, and HTTP redirects.
  - Downloaded `.crate` archives are size-capped (100 MiB) and verified against both the sparse index SHA-256 and the `Cargo.lock` checksum before extraction.
  - Tar extraction accepts regular files and directories only, refusing symlinks, hardlinks, devices, FIFOs, GNU sparse entries, path traversals, Windows reserved device names, setuid/setgid/sticky modes, case collisions, and oversized files or entry counts.
- **Repository configuration is untrusted**:
  - Version probes and git run outside the OS sandbox, so a program that only the repository names is never started there. Rust `path` toolchains need `XQUA_TRUSTED_TOOLCHAINS` in the user's environment, and a linker chosen by a build script or `[env]` is hashed, not probed. The result of a task that uses a tool of such an untrusted toolchain is reused only while a recorded trace of its inputs still matches.
  - The action supervisor runs before the sandbox applies on some paths, so it gets an empty environment and is always the `xqua` program already running. Declared variables reach only the confined tool.
  - A sandboxed tool gets only stdin, stdout, stderr, and the lock descriptors of its own work. Other files that the caller of `xqua` left open are not passed on (Linux and macOS). Tools that run without a sandbox still get them.
  - Tool pins in `xqua.lock` and install paths in JavaScript lock files are refused when they would lead to a parent directory.
  - Sandboxed build steps read build artifacts, not the engine's stat cache, unit records, or shared-store entries.
- **Git isolation (`xqua-git`)**:
  - Git plumbing invocations run with `GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, a null global config, `-c protocol.ext.allow=never`, and `-c uploadpack.packObjectsHook=`. Only `fetch` gets `GIT_ALLOW_PROTOCOL=https:ssh:git:file`; every other command gets no transport and `GIT_NO_LAZY_FETCH=1`. The file monitor, hooks, signing, submodule recursion, content filters, and merge drivers from repository config are disabled. The programs that `.git/config` names are looked up right before each command, so a process that rewrites that file between the lookup and the command can still get one started. `http:` and `ext::` transports are refused, and nothing is written into user `.git` directories.
- **Build, gate, and daemon boundaries**:
  - Vendored registry sources are materialized read-only (`0555` directories, `0444`/`0555` files) and verified before use (`conformance.vendor_write` on tampering).
  - Gate runs (`xqua run --gate`) compute input trees from committed `HEAD` blobs, fail if worktree bytes differ (`gate.tree_mismatch`), verify `HEAD` under session lock before sealing (`gate.head_changed`), forward only `PATH`, `HOME`, `TERM`, `LANG`, `LC_ALL`, and `TZ` from the caller (plus system and MSVC variables on Windows), and require approval by a separate review session before landing.
  - The optional `xquad` Unix socket uses permissions `0600` inside a `0700` `run/` directory.
  - The daemon serves only clients that prove they run outside an `xqua` sandbox, because a request names its own sandbox policy. At each start the daemon writes a new 256-bit random secret to `run/xquad.secret` (`0600`), and a client sends it in its first message. No sandbox policy grants that file on Linux or macOS, so a sandboxed client is refused with `daemon.peer_mismatch` before any request is read. macOS also denies connections to the socket itself. The secret is not written to arguments, environments, logs, receipts, or evidence, and it is deleted when the daemon stops.
  - When a sandbox policy covers the xqua home in use or the default home `~/.xqua` (for example a home inside the workspace), or when one of its secret files has another hard link, `xqua` first empties and deletes the daemon secret and the bridge nonces and writes `run/sandbox-readable`. On Linux and macOS this check runs before each sandboxed process starts; the one for hard links also runs at the start of each command, before workspace files are read. No daemon or bridge runs in that home until you move it or remove the link, and then delete that file; work runs without them. A file at one of these paths that does not have the owner, mode, and format of an xqua secret is not emptied: only its name in the home is deleted.
  - An `xqua` started inside a sandboxed task works without the daemon, and only with an `XQUA_HOME` that the task may write. With the outer home it exits `2` with `home.create_dir`.
  - Compiler units, build scripts, and proc-macros run in the OS sandbox by default (`[build] sandbox = "auto"`): Landlock on Linux and Seatbelt on macOS limit which paths they can read and write, and `--sandbox require` fails when that cannot be enforced. An explicit `--sandbox` replaces the setting for that run, and `require` never reuses results of runs without it. `xqua test` runs suites without this confinement unless `[test] sandbox` or `--sandbox` is `auto` or `require`; `xqua test --sandbox off` leaves the build confined as configured. A native Rust gate uses its own `sandbox` and does not share compile results with plain builds when exactly one of that and `[build] sandbox` is `off`. Stored compile results carry no record of how they were confined. Changing `[build] sandbox` from `off` therefore does not rebuild earlier unconfined results; run `xqua clean --all` once. For the same reason a remote store can serve results from a machine whose `[build] sandbox` is `off`, or whose OS cannot enforce `auto`: use the same setting on every machine that writes to a shared remote.
  - **Known boundary limits**: Windows has no enforced file or network sandbox. `auto` runs tools there with a restricted token, `require` is refused, and tools there can read the daemon secret. With `auto`, a Linux kernel without Landlock runs tools unconfined. The Linux sandbox does not restrict connections to Unix sockets of other services of the same user. Only the home in use and `~/.xqua` are protected in this way: another xqua home inside a workspace, or one created there while a sandboxed process runs, can be read by that process. A hard link or copy of a secret file that a process outside the sandbox makes after the check is not covered: a link is noticed only by the next check, a copy never. A sandboxed process that may write the xqua home, because the home is inside a writable workspace, can change its configuration and is not contained by it. The file lock of an action, and for shared build units also the claim lock of their store entry, is inherited by its processes on purpose, so that it stays held until the last of them has exited; a tool can release these locks of its own work early. Separation of duty in `xqua evidence approve` is enforced between self-declared local sessions, not cryptographic user identities.
