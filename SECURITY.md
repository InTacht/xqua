# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately through GitHub Security Advisories for `InTacht/xqua`:

<https://github.com/InTacht/xqua/security/advisories/new>

Do not open public issues or pull requests for undisclosed security issues. Include reproduction steps, the affected `xqua` version (`xqua version`), and platform details.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Key Security and Trust Boundaries

- **Release integrity and self-upgrade**:
  - `scripts/install/install.sh` and `scripts/install/install.ps1` verify downloaded release archives against the release `SHA256SUMS`.
  - `xqua upgrade` installs only a compatible production release (SemVer caret rule: same major from 1.0, same 0.y below it, nothing automatic for 0.0.z, never a prerelease) unless `--major` is explicitly passed.
  - Release binaries compile out all `test-hooks` (`XQUA_TEST_*` variables); the release workflow (`.github/workflows/release.yml`), `scripts/release.sh`, and `test_release_build_ignores_result_window_hook` reject any release binary containing a test hook name.
- **Registry fetch and tar extraction (`xqua-fetch`)**:
  - Two crates open network connections: `xqua-fetch` for the crate registry, and `xqua-cli` for `xqua upgrade` only (`crates/xqua-cli/src/releases.rs`, which reads the GitHub Releases of `InTacht/xqua` and verifies the archive against that release's `SHA256SUMS`). No other crate depends on an HTTP client. `xqua-fetch` enforces HTTPS (except literal loopback test registries), restricts download hosts to the registry host or `static.crates.io`, and refuses credentials, proxies, `file:`, `ext::`, and HTTP redirects.
  - Downloaded `.crate` archives are size-capped (100 MiB) and verified against both the sparse index SHA-256 and the `Cargo.lock` checksum before extraction.
  - Tar extraction accepts regular files and directories only, refusing symlinks, hardlinks, devices, FIFOs, GNU sparse entries, path traversals, Windows reserved device names, setuid/setgid/sticky modes, case collisions, and oversized files or entry counts.
- **Git isolation (`xqua-git`)**:
  - Git plumbing invocations run with `GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, a null global config, `GIT_ALLOW_PROTOCOL=https:ssh:git:file`, `-c protocol.ext.allow=never`, and `-c uploadpack.packObjectsHook=`. `http:` and `ext::` transports are refused, and nothing is written into user `.git` directories.
- **Build, gate, and daemon boundaries**:
  - Vendored registry sources are materialized read-only (`0555` directories, `0444`/`0555` files) and verified before use (`conformance.vendor_write` on tampering).
  - Gate runs (`xqua run --gate`) compute input trees from committed `HEAD` blobs, fail if worktree bytes differ (`gate.tree_mismatch`), verify `HEAD` under session lock before sealing (`gate.head_changed`), forward zero caller environment variables, and require approval by a separate review session before landing.
  - The optional `xquad` Unix socket uses permissions `0600` inside a `0700` `run/` directory.
  - **Known boundary limits**: Build scripts and proc-macros execute with an allowlisted environment and read-only vendor sources, not an OS filesystem/network sandbox; undeclared reads by proc-macros or build scripts are not trapped by the native engine. Separation of duty in `xqua evidence approve` is enforced between self-declared local sessions, not cryptographic user identities.
