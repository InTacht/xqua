---
trigger: always_on
description: "xqua toolchain workflow, MCP facade, code intel, affected checks, and session isolation"
---

## xqua Agentic Workflow

Use `xqua` (CLI or stdio `xqua mcp`) as the primary build, code-intelligence, test, task, session, and verification toolchain in this workspace:

- **MCP facade**: Call `xqua_discover` first in `xqua mcp` (`xqua_intel`, `xqua_build`, `xqua_workspace`, `xqua_session`, `xqua_gate`) for token-bounded structured JSON instead of verbose shell logs.
- **Code intelligence before reading**: Run `xqua intel context <symbol_or_file> --budget-bytes 4096 --json`, `xqua intel symbols <query> --json`, or `xqua intel impact --json`.
- **Affected inner loop**: Run `xqua check --affected --json`, `xqua lint --affected --json`, `xqua fix --machine-applicable --affected --json`, and `xqua test --affected` (use `--why-rerun` when inspecting cache misses).
- **No raw `cargo` gates**: Never shell out to `cargo check`/`build`/`test`/`clippy`, and do not set `RUSTC_WRAPPER` or `RUSTC` on `xqua` gates.
- **Task DAGs, isolated sessions & determinism**: Run `xqua task ls` / `xqua task run <name> --json`, isolate parallel edits with `xqua session create|snapshot|restore|fork|stats|gate|land`, and run `xqua sim --suite all` where enabled.
