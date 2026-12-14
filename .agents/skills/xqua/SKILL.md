---
name: xqua
description: "Run xqua MCP tools, offline code intelligence, affected checks/tests, transactional fix, tasks, sessions, and simulation."
---

# xqua Workflow

1. Start via `xqua mcp` (`xqua_discover` -> `xqua_intel` / `xqua_build` / `xqua_workspace` / `xqua_session` / `xqua_gate`) or CLI `--json` commands.
2. For Rust edits, prefer `--affected --json` on `check`, `lint`, `fix`, and `test`, and query `xqua intel context` before opening large files.
3. Check `xqua task ls` for declared `xqua.toml` pipelines.
4. Use `xqua session create|snapshot|restore|fork|stats|gate|land` for isolated agent work.
5. Inspect `xqua doctor --json` if home, sandbox, daemon, or index health is unclear.
