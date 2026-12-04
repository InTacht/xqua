# Third-Party Notices

`xqua` crates depend on packages from crates.io; each dependency keeps its own license, recorded in its package manifest and source tree. This repository vendors no third-party code.

## Original Workspace Crates

The following 19 crates under `crates/` are original `xqua` code licensed under [Apache-2.0](LICENSE):

- `xqua-bridge`
- `xqua-build`
- `xqua-cas`
- `xqua-cli`
- `xqua-daemon`
- `xqua-eco-rust`
- `xqua-engine`
- `xqua-fetch`
- `xqua-git`
- `xqua-home`
- `xqua-os`
- `xqua-os-sim`
- `xqua-record`
- `xqua-rs`
- `xqua-session`
- `xqua-sim`
- `xqua-sim-packs`
- `xqua-test-support`
- `xqua-workspace`

`xqua-rs` has zero external dependencies by default (`std` only).

## Direct Crates.io Dependencies

Pinned versions declared across `Cargo.toml` and `crates/*/Cargo.toml`:

| Crate | Version | Used by |
| --- | --- | --- |
| `anyhow` | `1.0.104` | `xqua-cli` |
| `blake3` | `1.8.9` | `xqua-build`, `xqua-cas` |
| `clap` | `4.6.7` | `xqua-cli`, `xqua-sim` |
| `flate2` | `1.1.10` | `xqua-cli`, `xqua-fetch` |
| `hex` | `0.4.3` | `xqua-bridge`, `xqua-cli`, `xqua-engine`, `xqua-fetch` |
| `libc` | `0.2.190` | `xqua-os` (Unix targets) |
| `semver` | `1.0.28` | `xqua-cli`, `xqua-eco-rust`, `xqua-engine` |
| `serde` | `1.0.229` | `xqua-bridge`, `xqua-build`, `xqua-cas`, `xqua-cli`, `xqua-daemon`, `xqua-eco-rust`, `xqua-engine`, `xqua-fetch`, `xqua-record`, `xqua-sim`, `xqua-workspace` |
| `serde_json` | `1.0.154` | `xqua-bridge`, `xqua-build`, `xqua-cas`, `xqua-cli`, `xqua-daemon`, `xqua-eco-rust`, `xqua-engine`, `xqua-fetch`, `xqua-record`, `xqua-session`, `xqua-sim` |
| `sha2` | `0.10.9` | `xqua-bridge`, `xqua-cli`, `xqua-fetch` |
| `tar` | `0.4.46` | `xqua-cli`, `xqua-fetch` |
| `toml_edit` | `0.25.21` | `xqua-bridge`, `xqua-eco-rust`, `xqua-git`, `xqua-home`, `xqua-session`, `xqua-workspace` |
| `ureq` | `2.12.1` | `xqua-cli`, `xqua-fetch` (`tls`, default features off) |
| `windows-sys` | `0.101.0` | `xqua-os` (Windows targets) |

Transitive dependencies and exact resolved metadata are recorded in `Cargo.lock`.
