# xqua-rs

Standalone std-first deterministic simulation and testing primitives. No async runtime. No `madsim`.

No external checkout is needed: `cargo check` and `cargo test` resolve inside the workspace.

## Modules

| Module | Role |
| --- | --- |
| `clock` | `MonoNanos`, `SimClock`, `SimClusterClock`, `Deadline`, `SimInterval` |
| `entropy` | `SimSeed`, `SimRng` (SplitMix64 + Xoroshiro256++), `CampaignSeeds` |
| `net` | Framed `SimNetwork`, link policy, node clog, `NetStat`, `SimDns` |
| `sched` | `SimScheduler` task queue, node pause / purge, `SimMetrics` |
| `node` | `NodeId`, `NodeRegistry`, lifecycle hooks, ctrl-c flag |
| `buggify` | Float-free per-site fault probe (`ppm`) |
| `fault` | `FaultKind` and `FaultSchedule` |
| `assert` | `AssertionCatalog` |
| `backend` | `ExecutionBackend` |
| `banner` | `ReproBanner` |
| `tokio_shim` | Optional marker config. Feature `tokio_shim`, off by default. |

## Neighbors

This crate is a member of the `xqua` workspace. `crates/xqua-sim` (campaign runner) and `crates/xqua-sim-packs` depend on it through the workspace dependency `xqua-rs = { path = "crates/xqua-rs", version = "0.2.0" }`. It has no dependencies of its own, so it also builds standalone.
