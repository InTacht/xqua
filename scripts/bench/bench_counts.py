#!/usr/bin/env python3
"""Deterministic machine-independent count benchmark suite.

Covers:
  - Standing Agent Context Tax (Roadmap Phase 3 / Release 1 Agent Context):
    exact UTF-8 byte, line, and token count of `xqua mcp` `tools/list` (or
    static 7-tool catalog + 8192-byte cap) plus `.agents/rules/xqua.md`, with
    per-event savings and break-even failure counts.
  - Part A (`failures`, Catalogue #2 Tokens per Failed Build):
    synthetic 3-crate Rust workspace with 10 fixed planted failure scenarios
    comparing `xqua` structured `--json` diagnostics/failure_context, `xqua`
    plain terminal output, `cargo` default terminal output, and
    `cargo --message-format=short`.
  - Part B (`lookup`, Catalogue #5 Code Lookup Cost):
    deterministic codebase navigation and impact queries on `--repo` using
    `xqua intel symbols --json`, `xqua intel context <target> --budget-bytes N --json`,
    and `xqua intel impact --files <path> --json` against reading full defining
    source files and `git grep` matches, plus `selected_targets / total_targets`.

Pure Python 3 standard library only (optional `tiktoken` degrades cleanly when
absent or offline). Zero em dashes anywhere.
"""

import argparse
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import bench_common as bc  # noqa: E402
import time

SUITE_VERSION = 1
MAX_TOOLS_LIST_BYTES = 8192
MIN_BUDGET_BYTES = 1024
MAX_BUDGET_BYTES = 65536
DEFAULT_BUDGET_BYTES = 4096
VALID_MODES = ("all", "failures", "lookup")
TOKENIZER_ID = "xqua_code_bpe_v1"

REPO_ROOT = Path(__file__).resolve().parents[2]
RULES_REL_PATH = ".agents/rules/xqua.md"

Q_RATIO = Decimal("0.001")
Q_BREAK_EVEN = Decimal("0.01")
Q_USD = Decimal("0.000001")

# Dated default reference input-token pricing table (USD per 1,000,000 input tokens).
DEFAULT_PRICE_TABLE = {
    "as_of": "2026-12-01",
    "unit": "usd_per_1m_input_tokens",
    "models": {
        "claude_sonnet_4": "3.00",
        "claude_opus_4": "15.00",
        "gpt_4_1": "2.00",
        "gemini_2_5_pro": "1.25",
    },
}

# Exact 7-tool static MCP catalog matching crates/xqua-mcp/src/catalog.rs.
_DETAIL_ENUM = ["compact", "full"]
_ECO_ENUM = ["rust", "js", "python", "go", "all"]
_LANG_ENUM = ["rust", "js", "ts", "py", "go"]
_READ_PATCH_ENUM = ["auto", "require", "off"]

STATIC_MCP_TOOLS_SPEC = [
    (
        "xqua_discover",
        "Load full parameter docs, error codes, and CLI equivalents for any xqua tool or op.",
        [
            (
                "tool",
                {
                    "type": "string",
                    "enum": [
                        "xqua_discover",
                        "xqua_intel",
                        "xqua_build",
                        "xqua_fmt",
                        "xqua_session",
                        "xqua_gate",
                        "xqua_workspace",
                    ],
                },
                False,
            ),
            ("op", {"type": "string"}, False),
            ("detail", {"type": "string", "enum": _DETAIL_ENUM}, False),
        ],
    ),
    (
        "xqua_intel",
        "Offline Rust symbol index, symbol search, and affected-target impact analysis.",
        [
            ("op", {"type": "string", "enum": ["index", "symbols", "impact", "context"]}, True),
            ("session", {"type": "string"}, False),
            ("cwd", {"type": "string"}, False),
            ("query", {"type": "string"}, False),
            ("packages", {"type": "array", "items": {"type": "string"}}, False),
            ("kinds", {"type": "array", "items": {"type": "string"}}, False),
            ("file", {"type": "string"}, False),
            ("public_only", {"type": "boolean"}, False),
            ("limit", {"type": "integer", "minimum": 1, "maximum": 500}, False),
            ("base", {"type": "string"}, False),
            ("files", {"type": "array", "items": {"type": "string"}}, False),
            ("rev", {"type": "string"}, False),
            ("rebuild", {"type": "boolean"}, False),
            ("affected", {"type": "boolean"}, False),
            ("budget_bytes", {"type": "integer", "minimum": 1024, "maximum": 65536}, False),
            ("hops", {"type": "integer", "minimum": 0, "maximum": 2}, False),
            ("include_tests", {"type": "boolean"}, False),
            ("detail", {"type": "string", "enum": _DETAIL_ENUM}, False),
            ("eco", {"type": "string", "enum": _ECO_ENUM}, False),
            ("language", {"type": "string", "enum": _LANG_ENUM}, False),
        ],
    ),
    (
        "xqua_build",
        "Run native or --via cargo check, build, lint, clippy, test, fix, prove, or prove_promote (with optional affected=true).",
        [
            (
                "op",
                {
                    "type": "string",
                    "enum": [
                        "check",
                        "build",
                        "lint",
                        "clippy",
                        "test",
                        "fix",
                        "prove",
                        "prove_promote",
                    ],
                },
                True,
            ),
            ("session", {"type": "string"}, False),
            ("cwd", {"type": "string"}, False),
            ("manifest_path", {"type": "string"}, False),
            ("eco", {"type": "string", "enum": _ECO_ENUM}, False),
            ("language", {"type": "string", "enum": _LANG_ENUM}, False),
            ("packages", {"type": "array", "items": {"type": "string"}}, False),
            ("exclude", {"type": "array", "items": {"type": "string"}}, False),
            ("workspace", {"type": "boolean"}, False),
            ("release", {"type": "boolean"}, False),
            ("affected", {"type": "boolean"}, False),
            ("base", {"type": "string"}, False),
            ("lint", {"type": "boolean"}, False),
            ("clippy", {"type": "boolean"}, False),
            ("dry_run", {"type": "boolean"}, False),
            ("no_run", {"type": "boolean"}, False),
            ("no_test_cache", {"type": "boolean"}, False),
            ("rerun_flaky", {"type": "boolean"}, False),
            ("failure_context", {"type": "boolean"}, False),
            ("context_budget_bytes", {"type": "integer", "minimum": 1024, "maximum": 32768}, False),
            ("via", {"type": "string", "enum": ["native", "cargo"]}, False),
            ("read_patch", {"type": "string", "enum": _READ_PATCH_ENUM}, False),
            ("why_rerun", {"type": "boolean"}, False),
            ("extra_args", {"type": "array", "items": {"type": "string"}}, False),
            ("prove_lane", {"type": "string", "enum": ["all", "fuzz", "sim", "formal"]}, False),
            ("target", {"type": "string"}, False),
            ("seed", {"type": "string"}, False),
            ("require", {"type": "boolean"}, False),
            ("crash_id", {"type": "string"}, False),
            ("detail", {"type": "string", "enum": _DETAIL_ENUM}, False),
        ],
    ),
    (
        "xqua_fmt",
        "Check or apply Rust formatting via rustfmt (check=true read-only by default).",
        [
            ("check", {"type": "boolean"}, False),
            ("all", {"type": "boolean"}, False),
            ("session", {"type": "string"}, False),
            ("cwd", {"type": "string"}, False),
            ("toolchain", {"type": "string"}, False),
            ("detail", {"type": "string", "enum": _DETAIL_ENUM}, False),
            ("eco", {"type": "string", "enum": _ECO_ENUM}, False),
        ],
    ),
    (
        "xqua_session",
        "Manage xqua sessions, path leases, and merge queues: ls, status, new, open, snapshot, snapshots, restore, fork, stats, gate, land, reconcile, abandon, recover, lease_*, queue_*.",
        [
            (
                "op",
                {
                    "type": "string",
                    "enum": [
                        "ls",
                        "status",
                        "new",
                        "open",
                        "snapshot",
                        "snapshots",
                        "restore",
                        "fork",
                        "stats",
                        "gate",
                        "land",
                        "reconcile",
                        "abandon",
                        "recover",
                        "lease_claim",
                        "lease_release",
                        "lease_ls",
                        "queue_enter",
                        "queue_step",
                        "queue_leave",
                        "queue_ls",
                    ],
                },
                True,
            ),
            ("id", {"type": "string"}, False),
            ("workspace", {"type": "string"}, False),
            ("slug", {"type": "string"}, False),
            ("repos", {"type": "array", "items": {"type": "string"}}, False),
            ("kind", {"type": "string", "enum": ["work", "review"]}, False),
            ("base", {"type": "string"}, False),
            ("fetch", {"type": "boolean"}, False),
            ("snapshot_id", {"type": "string"}, False),
            ("label", {"type": "string"}, False),
            ("open", {"type": "boolean"}, False),
            ("namespace", {"type": "string"}, False),
            ("paths", {"type": "array", "items": {"type": "string"}}, False),
            ("detail", {"type": "string", "enum": _DETAIL_ENUM}, False),
        ],
    ),
    (
        "xqua_gate",
        "Run workspace-declared gates and inspect, verify, or approve sealed evidence.",
        [
            (
                "op",
                {
                    "type": "string",
                    "enum": [
                        "run",
                        "evidence_ls",
                        "evidence_show",
                        "evidence_verify",
                        "evidence_approve",
                    ],
                },
                True,
            ),
            ("session", {"type": "string"}, False),
            ("sign_key", {"type": "string"}, False),
            ("cwd", {"type": "string"}, False),
            ("gate", {"type": "string"}, False),
            ("evidence_id", {"type": "string"}, False),
            ("kind", {"type": "string"}, False),
            ("from", {"type": "string"}, False),
            ("reviewer_session", {"type": "string"}, False),
            ("no_cache", {"type": "boolean"}, False),
            ("detail", {"type": "string", "enum": _DETAIL_ENUM}, False),
        ],
    ),
    (
        "xqua_workspace",
        "Inspect registered workspaces, status, doctor health checks, and list or run typed tasks.",
        [
            (
                "op",
                {"type": "string", "enum": ["ls", "status", "doctor", "task_ls", "task_run"]},
                True,
            ),
            ("task", {"type": "string"}, False),
            ("params", {"type": "object"}, False),
            ("dry_run", {"type": "boolean"}, False),
            ("no_cache", {"type": "boolean"}, False),
            ("session", {"type": "string"}, False),
            ("cwd", {"type": "string"}, False),
            ("jobs", {"type": "integer", "minimum": 1, "maximum": 256}, False),
            ("read_patch", {"type": "string", "enum": _READ_PATCH_ENUM}, False),
            ("detail", {"type": "string", "enum": _DETAIL_ENUM}, False),
        ],
    ),
]

FAILURE_SCENARIO_SPECS = (
    {
        "id": "01_type_mismatch",
        "index": 1,
        "title": "Single type mismatch in leaf crate",
        "kind": "check",
        "target_file": "crates/app_top/src/lib.rs",
        "expected_code": "E0308",
        "expected_raw_errors": 1,
    },
    {
        "id": "02_signature_cascade_70",
        "index": 2,
        "title": "70-error cascade from one signature change in base crate",
        "kind": "check",
        "target_file": "crates/core_types/src/lib.rs",
        "expected_code": "E0061",
        "expected_raw_errors": 70,
    },
    {
        "id": "03_unused_import_lint",
        "index": 3,
        "title": "Unused import under clippy -D warnings",
        "kind": "clippy",
        "target_file": "crates/engine_mid/src/lib.rs",
        "expected_code": "unused_imports",
        "expected_raw_errors": 1,
    },
    {
        "id": "04_missing_trait_bound",
        "index": 4,
        "title": "Missing Ord trait bound on generic call",
        "kind": "check",
        "target_file": "crates/engine_mid/src/lib.rs",
        "expected_code": "E0277",
        "expected_raw_errors": 1,
    },
    {
        "id": "05_lifetime_borrow_error",
        "index": 5,
        "title": "Simultaneous immutable and mutable borrow error",
        "kind": "check",
        "target_file": "crates/core_types/src/lib.rs",
        "expected_code": "E0502",
        "expected_raw_errors": 1,
    },
    {
        "id": "06_unit_test_assert_diff",
        "index": 6,
        "title": "Failing unit test assert_eq! struct diff",
        "kind": "test",
        "target_file": "crates/engine_mid/src/lib.rs",
        "expected_code": "test_failure",
        "expected_raw_errors": 1,
    },
    {
        "id": "07_integration_test_failure",
        "index": 7,
        "title": "Failing integration test suite",
        "kind": "test",
        "target_file": "crates/app_top/tests/pipeline_integration.rs",
        "expected_code": "test_failure",
        "expected_raw_errors": 1,
    },
    {
        "id": "08_doctest_failure",
        "index": 8,
        "title": "Failing rustdoc doctest assertion",
        "kind": "test",
        "target_file": "crates/core_types/src/lib.rs",
        "expected_code": "doctest_failure",
        "expected_raw_errors": 1,
    },
    {
        "id": "09_build_rs_failure",
        "index": 9,
        "title": "Custom build.rs non-zero exit failure",
        "kind": "check",
        "target_file": "crates/app_top/build.rs",
        "expected_code": "custom_build_failed",
        "expected_raw_errors": 1,
    },
    {
        "id": "10_stale_cargo_lock",
        "index": 10,
        "title": "Stale / mismatched Cargo.lock against bumped Cargo.toml version",
        "kind": "lock_check",
        "target_file": "crates/app_top/Cargo.toml",
        "expected_code": "lock.workspace_missing",
        "expected_raw_errors": 1,
    },
)

CANONICAL_XQUA_SYMBOL_QUERIES = (
    {
        "id": "sym_compute_impact",
        "query": "compute_impact",
        "defining_files": [
            "crates/xqua-cli/src/intel.rs",
        ],
    },
    {
        "id": "sym_tools_list_value",
        "query": "tools_list_value",
        "defining_files": [
            "crates/xqua-mcp/src/catalog.rs",
        ],
    },
    {
        "id": "sym_frame_reader",
        "query": "FrameReader",
        "defining_files": [
            "crates/xqua-mcp/src/framing.rs",
        ],
    },
    {
        "id": "sym_split_argv",
        "query": "split_argv",
        "defining_files": [
            "crates/xqua-cli/src/build.rs",
        ],
    },
)

CANONICAL_XQUA_IMPACT_FILES = (
    "crates/xqua-sim-packs/src/wire.rs",
    "crates/xqua-mcp/src/framing.rs",
    "crates/xqua-os/src/lock.rs",
)


class BenchCountsError(Exception):
    """Usage, schema, or I/O error mapped to exit code 2."""


def utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def write_exclusive_text(path, content):
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(out_path, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    except FileExistsError as exc:
        raise BenchCountsError(f"output file already exists (O_EXCL): {out_path}") from exc
    except OSError as exc:
        raise BenchCountsError(f"cannot write output file {out_path}: {exc}") from exc


def _force_writable(func, path, _exc_info):
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
    except OSError:
        pass
    try:
        func(path)
    except OSError:
        pass


def remove_tree_force(path):
    p = Path(path)
    if p.exists():
        shutil.rmtree(str(p), onerror=_force_writable)


_BPE_CHUNK_RE = re.compile(
    r" ?[A-Za-z]+| ?[0-9]{1,3}| ?(.)\1+| ?[^\sA-Za-z0-9]+|\n+|\s+"
)


def bpe_approx_tokens(text):
    """Deterministic pure-stdlib code/JSON BPE token estimator (`xqua_code_bpe_v1`).

    Models modern code BPE behavior fairly across Rust diagnostics and JSON:
    - 1..3 digit chunks count as 1 token each.
    - Short ASCII words (<= 4 letters) count as 1 token; longer identifiers split
      every 4 characters.
    - Repeated identical characters (such as rustc `^^^^^^^^` underline bars or
      `--------` banners or indentation runs) coalesce up to 8 chars per token so
      cargo's ASCII underlines are never artificially inflated.
    - Mixed punctuation delimiters (`{"`, `":`, `::`, `->`) split every 2 chars.
    """
    if not text:
        return 0
    norm = text.replace("\r\n", "\n")
    total = 0
    for match in _BPE_CHUNK_RE.finditer(norm):
        tok = match.group(0)
        core = tok[1:] if tok.startswith(" ") and len(tok) > 1 else tok
        if not core:
            total += 1
            continue
        first = core[0]
        if first.isalpha():
            n = len(core)
            total += 1 if n <= 4 else (n + 3) // 4
        elif first.isdigit():
            total += 1
        elif core[0] == "\n":
            total += (len(core) + 1) // 2
        elif core.isspace():
            total += (len(core) + 3) // 4
        elif len(set(core)) == 1:
            # Repeated identical char run (e.g., `^^^^^^^^`, `--------`).
            total += (len(core) + 7) // 8
        else:
            total += (len(core) + 1) // 2
    return total


_TIKTOKEN_STATE = {"checked": False, "enc": None, "name": None}


def optional_tiktoken_count(text):
    """Optional tiktoken token count; returns (tokens_or_None, encoding_name_or_None)."""
    if not _TIKTOKEN_STATE["checked"]:
        _TIKTOKEN_STATE["checked"] = True
        try:
            import tiktoken  # type: ignore

            for enc_name in ("o200k_base", "cl100k_base"):
                try:
                    _TIKTOKEN_STATE["enc"] = tiktoken.get_encoding(enc_name)
                    _TIKTOKEN_STATE["name"] = enc_name
                    break
                except Exception:
                    continue
        except Exception:
            _TIKTOKEN_STATE["enc"] = None
            _TIKTOKEN_STATE["name"] = None

    enc = _TIKTOKEN_STATE["enc"]
    if enc is None:
        return None, None
    try:
        return len(enc.encode(text.replace("\r\n", "\n"))), _TIKTOKEN_STATE["name"]
    except Exception:
        return None, None


def normalize_output_text(text, ws_root=None):
    """Normalize host-specific paths, CRLF, thread IDs, exit text, and rustc target hashes."""
    norm = (text or "").replace("\r\n", "\n")
    if ws_root is not None:
        ws_real = os.path.realpath(str(ws_root))
        ws_raw = str(ws_root)
        for candidate in sorted(
            {
                ws_real,
                ws_raw,
                ws_real.replace("\\", "/"),
                ws_raw.replace("\\", "/"),
            },
            key=len,
            reverse=True,
        ):
            if candidate:
                norm = norm.replace(candidate, "<WS>")
    norm = re.sub(
        r"thread '([^']+)' \(\d+\) panicked",
        r"thread '\1' (<TID>) panicked",
        norm,
    )
    norm = norm.replace("exit code:", "exit status:")
    norm = re.sub(
        r"\b((?:crates|src|tests|benches|examples)(?:\\[A-Za-z0-9_.-]+)+)",
        lambda m: m.group(1).replace("\\", "/"),
        norm,
    )
    norm = re.sub(r"deps/([A-Za-z0-9_]+)-[0-9a-f]{16}(\.exe)?", r"deps/\1-<HASH>", norm)
    norm = re.sub(r"finished in [0-9]+\.[0-9]+s", "finished in <TIME>s", norm)
    return norm


def measure_text(text, *, ws_root=None):
    lf_text = (text or "").replace("\r\n", "\n")
    raw_bytes = len(lf_text.encode("utf-8"))
    raw_lines = 0 if not lf_text else len(lf_text.splitlines())
    raw_bpe = bpe_approx_tokens(lf_text)

    norm_text = normalize_output_text(lf_text, ws_root=ws_root)
    norm_bytes = len(norm_text.encode("utf-8"))
    norm_lines = 0 if not norm_text else len(norm_text.splitlines())
    norm_bpe = bpe_approx_tokens(norm_text)

    tk_tokens, tk_name = optional_tiktoken_count(norm_text)
    result = {
        "utf8_bytes": raw_bytes,
        "lines": raw_lines,
        "bpe_approx_tokens": raw_bpe,
        "tokenizer_id": TOKENIZER_ID,
        "normalized_counts": {
            "utf8_bytes": norm_bytes,
            "lines": norm_lines,
            "bpe_approx_tokens": norm_bpe,
        },
        "tiktoken_encoding": tk_name,
        "tiktoken_tokens": tk_tokens,
    }
    return result


def static_mcp_tools_list_value():
    tools = []
    for name, description, prop_specs in STATIC_MCP_TOOLS_SPEC:
        props = {}
        required = []
        for p_name, p_schema, is_req in prop_specs:
            props[p_name] = dict(p_schema)
            if is_req:
                required.append(p_name)
        tools.append(
            {
                "description": description,
                "inputSchema": {
                    "additionalProperties": False,
                    "properties": props,
                    "required": required,
                    "type": "object",
                },
                "name": name,
            }
        )
    return {"tools": tools}


def query_live_mcp_tools_list(xqua_bin, repo_dir, xqua_home):
    init_req = canonical_json(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "bench_counts", "version": "1.0.0"},
            },
        }
    )
    list_req = canonical_json(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {},
        }
    )
    env = dict(os.environ)
    for k in bc.SANITIZE_ENV_VARS:
        env.pop(k, None)
    env["XQUA_HOME"] = str(xqua_home)
    env["XQUA_NO_DAEMON"] = "1"
    proc = subprocess.run(
        [str(xqua_bin), "mcp", "--cwd", str(repo_dir)],
        input=f"{init_req}\n{list_req}\n",
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0:
        raise BenchCountsError(f"xqua mcp tools/list failed: {proc.stderr.strip()}")
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if msg.get("id") == 2 and "result" in msg:
            return msg["result"]
    raise BenchCountsError("xqua mcp did not return tools/list response for id=2")


def measure_standing_context(repo_dir, *, dry_run=False, xqua_bin=None, xqua_home=None):
    repo_path = Path(repo_dir).resolve()
    rules_path = repo_path / RULES_REL_PATH
    if not rules_path.is_file():
        fallback = REPO_ROOT / RULES_REL_PATH
        if fallback.is_file():
            rules_path = fallback
        else:
            raise BenchCountsError(f"missing standing agent rules file: {rules_path}")

    rules_text = rules_path.read_text(encoding="utf-8").replace("\r\n", "\n")
    rules_counts = measure_text(rules_text)

    if not dry_run and xqua_bin is not None and xqua_home is not None:
        tools_payload = query_live_mcp_tools_list(xqua_bin, repo_path, xqua_home)
        mcp_source = "live_xqua_mcp"
    else:
        tools_payload = static_mcp_tools_list_value()
        mcp_source = "static_7_tool_catalog"

    tools_json = canonical_json(tools_payload)
    tools_counts = measure_text(tools_json)
    if tools_counts["utf8_bytes"] > MAX_TOOLS_LIST_BYTES:
        raise BenchCountsError(
            f"MCP tools/list exceeded {MAX_TOOLS_LIST_BYTES} byte cap: {tools_counts['utf8_bytes']}"
        )

    tool_names = [t.get("name") for t in tools_payload.get("tools", [])]
    combined_bytes = rules_counts["utf8_bytes"] + tools_counts["utf8_bytes"]
    combined_lines = rules_counts["lines"] + tools_counts["lines"]
    combined_bpe = rules_counts["bpe_approx_tokens"] + tools_counts["bpe_approx_tokens"]

    return {
        "rules_file": {
            "rel_path": RULES_REL_PATH,
            "utf8_bytes": rules_counts["utf8_bytes"],
            "lines": rules_counts["lines"],
            "bpe_approx_tokens": rules_counts["bpe_approx_tokens"],
            "tiktoken_tokens": rules_counts["tiktoken_tokens"],
        },
        "mcp_tools_list": {
            "source": mcp_source,
            "tool_count": len(tool_names),
            "tool_names": tool_names,
            "max_cap_bytes": MAX_TOOLS_LIST_BYTES,
            "utf8_bytes": tools_counts["utf8_bytes"],
            "lines": tools_counts["lines"],
            "bpe_approx_tokens": tools_counts["bpe_approx_tokens"],
            "tiktoken_tokens": tools_counts["tiktoken_tokens"],
        },
        "combined_standing_tax": {
            "utf8_bytes": combined_bytes,
            "cap_ceiling_utf8_bytes": rules_counts["utf8_bytes"] + MAX_TOOLS_LIST_BYTES,
            "lines": combined_lines,
            "bpe_approx_tokens": combined_bpe,
        },
    }


def _baseline_workspace_files():
    """Clean deterministic 3-crate Rust workspace with 35 + 35 = 70 base call sites."""
    mid_calls = "\n".join(
        f"    acc = acc.wrapping_add(core_types::encode_slot({i}));" for i in range(1, 36)
    )
    top_calls = "\n".join(
        f"    acc = acc.wrapping_add(core_types::encode_slot({100 + i}));"
        for i in range(1, 36)
    )

    return {
        "Cargo.toml": (
            "[workspace]\n"
            'resolver = "2"\n'
            'members = ["crates/core_types", "crates/engine_mid", "crates/app_top"]\n'
        ),
        "Cargo.lock": (
            "# This file is automatically @generated by Cargo.\n"
            "# It is not intended for manual editing.\n"
            "version = 3\n\n"
            "[[package]]\n"
            'name = "app_top"\n'
            'version = "0.1.0"\n'
            "dependencies = [\n"
            ' "core_types",\n'
            ' "engine_mid",\n'
            "]\n\n"
            "[[package]]\n"
            'name = "core_types"\n'
            'version = "0.1.0"\n\n'
            "[[package]]\n"
            'name = "engine_mid"\n'
            'version = "0.1.0"\n'
            "dependencies = [\n"
            ' "core_types",\n'
            "]\n"
        ),
        "crates/core_types/Cargo.toml": (
            "[package]\n"
            'name = "core_types"\n'
            'version = "0.1.0"\n'
            'edition = "2021"\n'
        ),
        "crates/core_types/src/lib.rs": (
            "//! Base types and slot encoding primitives.\n\n"
            "#[derive(Debug, Clone, PartialEq, Eq)]\n"
            "pub struct FrameHeader {\n"
            "    pub magic: u32,\n"
            "    pub slots: u32,\n"
            "}\n\n"
            "/// Return the canonical frame magic constant.\n"
            "///\n"
            "/// ```\n"
            "/// assert_eq!(core_types::frame_magic(), 0x5851_5541);\n"
            "/// ```\n"
            "pub fn frame_magic() -> u32 {\n"
            "    0x5851_5541\n"
            "}\n\n"
            "pub fn encode_slot(slot: u32) -> u64 {\n"
            "    (u64::from(slot) * 31) + 7\n"
            "}\n\n"
            "pub fn first_slot_or_zero(items: &[u32]) -> u32 {\n"
            "    items.first().copied().unwrap_or(0)\n"
            "}\n"
        ),
        "crates/engine_mid/Cargo.toml": (
            "[package]\n"
            'name = "engine_mid"\n'
            'version = "0.1.0"\n'
            'edition = "2021"\n\n'
            "[dependencies]\n"
            'core_types = { path = "../core_types" }\n'
        ),
        "crates/engine_mid/src/lib.rs": (
            "//! Middle aggregation engine over core_types.\n\n"
            "use core_types::FrameHeader;\n\n"
            "#[derive(Debug, Clone)]\n"
            "pub struct UnorderedTag(pub u32);\n\n"
            "#[derive(Debug, Clone, PartialEq, Eq)]\n"
            "pub struct FrameSummary {\n"
            "    pub magic: u32,\n"
            "    pub checksum: u64,\n"
            "}\n\n"
            "pub fn require_ord<T: Ord>(left: &T, right: &T) -> bool {\n"
            "    left <= right\n"
            "}\n\n"
            "pub fn compute_mid_checksum() -> u64 {\n"
            "    let mut acc: u64 = 0;\n"
            f"{mid_calls}\n"
            "    acc\n"
            "}\n\n"
            "pub fn summarize_frame(header: &FrameHeader) -> FrameSummary {\n"
            "    FrameSummary {\n"
            "        magic: header.magic,\n"
            "        checksum: u64::from(header.slots) + compute_mid_checksum(),\n"
            "    }\n"
            "}\n\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    use super::*;\n\n"
            "    #[test]\n"
            "    fn unit_frame_summary_matches() {\n"
            "        let hdr = FrameHeader { magic: core_types::frame_magic(), slots: 4 };\n"
            "        let got = summarize_frame(&hdr);\n"
            "        let expected = FrameSummary {\n"
            "            magic: 0x5851_5541,\n"
            "            checksum: 4 + compute_mid_checksum(),\n"
            "        };\n"
            "        assert_eq!(got, expected);\n"
            "    }\n"
            "}\n"
        ),
        "crates/app_top/Cargo.toml": (
            "[package]\n"
            'name = "app_top"\n'
            'version = "0.1.0"\n'
            'edition = "2021"\n\n'
            "[dependencies]\n"
            'core_types = { path = "../core_types" }\n'
            'engine_mid = { path = "../engine_mid" }\n'
        ),
        "crates/app_top/build.rs": (
            "fn main() {\n"
            '    println!("cargo:rerun-if-changed=build.rs");\n'
            "}\n"
        ),
        "crates/app_top/src/lib.rs": (
            "//! Top-level application pipeline.\n\n"
            "use core_types::FrameHeader;\n"
            "use engine_mid::summarize_frame;\n\n"
            "pub fn compute_top_checksum() -> u64 {\n"
            "    let mut acc: u64 = 0;\n"
            f"{top_calls}\n"
            "    acc\n"
            "}\n\n"
            "pub fn run_pipeline(slots: u32) -> u64 {\n"
            "    let hdr = FrameHeader {\n"
            "        magic: core_types::frame_magic(),\n"
            "        slots,\n"
            "    };\n"
            "    summarize_frame(&hdr).checksum.wrapping_add(compute_top_checksum())\n"
            "}\n"
        ),
        "crates/app_top/tests/pipeline_integration.rs": (
            "use app_top::{compute_top_checksum, run_pipeline};\n"
            "use engine_mid::compute_mid_checksum;\n\n"
            "#[test]\n"
            "fn integration_pipeline_total() {\n"
            "    let expected = 4_u64\n"
            "        .wrapping_add(compute_mid_checksum())\n"
            "        .wrapping_add(compute_top_checksum());\n"
            "    assert_eq!(run_pipeline(4), expected);\n"
            "}\n"
        ),
    }


def materialize_synthetic_workspace(dest_dir):
    ws = Path(dest_dir)
    files = _baseline_workspace_files()
    for rel_path, content in files.items():
        full = ws / rel_path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(content, encoding="utf-8", newline="\n")
    return files


def apply_planted_failure(ws_dir, scenario_id):
    """Apply one of the 10 fixed planted failures to a clean synthetic workspace."""
    ws = Path(ws_dir)
    baseline = _baseline_workspace_files()
    for rel_path, content in baseline.items():
        full = ws / rel_path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(content, encoding="utf-8", newline="\n")

    if scenario_id == "01_type_mismatch":
        target = ws / "crates/app_top/src/lib.rs"
        mutated = baseline["crates/app_top/src/lib.rs"].replace(
            "    summarize_frame(&hdr).checksum.wrapping_add(compute_top_checksum())\n",
            '    "invalid_return_type_for_u64"\n',
        )
        target.write_text(mutated, encoding="utf-8", newline="\n")
        return "crates/app_top/src/lib.rs"

    if scenario_id == "02_signature_cascade_70":
        target = ws / "crates/core_types/src/lib.rs"
        mutated = baseline["crates/core_types/src/lib.rs"].replace(
            "pub fn encode_slot(slot: u32) -> u64 {\n    (u64::from(slot) * 31) + 7\n}",
            "pub fn encode_slot(slot: u32, epoch: u32) -> u64 {\n    (u64::from(slot) * 31) + u64::from(epoch)\n}",
        )
        target.write_text(mutated, encoding="utf-8", newline="\n")
        return "crates/core_types/src/lib.rs"

    if scenario_id == "03_unused_import_lint":
        target = ws / "crates/engine_mid/src/lib.rs"
        mutated = baseline["crates/engine_mid/src/lib.rs"].replace(
            "use core_types::FrameHeader;\n",
            "use std::collections::BTreeSet;\nuse core_types::FrameHeader;\n",
        )
        target.write_text(mutated, encoding="utf-8", newline="\n")
        return "crates/engine_mid/src/lib.rs"

    if scenario_id == "04_missing_trait_bound":
        target = ws / "crates/engine_mid/src/lib.rs"
        mutated = (
            baseline["crates/engine_mid/src/lib.rs"]
            + "\npub fn check_tag_order(a: &UnorderedTag, b: &UnorderedTag) -> bool {\n"
            + "    require_ord(a, b)\n"
            + "}\n"
        )
        target.write_text(mutated, encoding="utf-8", newline="\n")
        return "crates/engine_mid/src/lib.rs"

    if scenario_id == "05_lifetime_borrow_error":
        target = ws / "crates/core_types/src/lib.rs"
        mutated = (
            baseline["crates/core_types/src/lib.rs"]
            + "\npub fn conflicting_slot_borrow() -> u32 {\n"
            + "    let mut slots = vec![10_u32, 20_u32];\n"
            + "    let head_ref = &slots[0];\n"
            + "    slots.push(30_u32);\n"
            + "    *head_ref\n"
            + "}\n"
        )
        target.write_text(mutated, encoding="utf-8", newline="\n")
        return "crates/core_types/src/lib.rs"

    if scenario_id == "06_unit_test_assert_diff":
        target = ws / "crates/engine_mid/src/lib.rs"
        mutated = baseline["crates/engine_mid/src/lib.rs"].replace(
            "            checksum: 4 + compute_mid_checksum(),\n",
            "            checksum: 9_999_999,\n",
        )
        target.write_text(mutated, encoding="utf-8", newline="\n")
        return "crates/engine_mid/src/lib.rs"

    if scenario_id == "07_integration_test_failure":
        target = ws / "crates/app_top/tests/pipeline_integration.rs"
        mutated = baseline["crates/app_top/tests/pipeline_integration.rs"].replace(
            "    assert_eq!(run_pipeline(4), expected);\n",
            "    assert_eq!(run_pipeline(4), expected + 777);\n",
        )
        target.write_text(mutated, encoding="utf-8", newline="\n")
        return "crates/app_top/tests/pipeline_integration.rs"

    if scenario_id == "08_doctest_failure":
        target = ws / "crates/core_types/src/lib.rs"
        mutated = baseline["crates/core_types/src/lib.rs"].replace(
            "/// assert_eq!(core_types::frame_magic(), 0x5851_5541);\n",
            "/// assert_eq!(core_types::frame_magic(), 0x0000_0000);\n",
        )
        target.write_text(mutated, encoding="utf-8", newline="\n")
        return "crates/core_types/src/lib.rs"

    if scenario_id == "09_build_rs_failure":
        target = ws / "crates/app_top/build.rs"
        mutated = (
            "fn main() {\n"
            '    eprintln!("build-script-error: missing embedded schema manifest v2");\n'
            "    std::process::exit(1);\n"
            "}\n"
        )
        target.write_text(mutated, encoding="utf-8", newline="\n")
        return "crates/app_top/build.rs"

    if scenario_id == "10_stale_cargo_lock":
        target = ws / "crates/app_top/Cargo.toml"
        mutated = baseline["crates/app_top/Cargo.toml"].replace(
            'version = "0.1.0"',
            'version = "0.2.0"',
        )
        target.write_text(mutated, encoding="utf-8", newline="\n")
        return "crates/app_top/Cargo.toml"

    raise BenchCountsError(f"unknown planted failure scenario: {scenario_id}")


def simulate_dry_run_failure_outputs(spec):
    """Deterministic representative outputs for --dry-run schema and math validation."""
    sid = spec["id"]
    tfile = spec["target_file"]
    code = spec["expected_code"]

    if sid == "02_signature_cascade_70":
        # 70 full rustc E0061 error blocks in cargo_default vs 70 short lines vs compressed xqua_json.
        default_blocks = []
        short_lines = []
        for idx in range(1, 36):
            line_no = 19 + idx
            default_blocks.append(
                f"error[E0061]: this function takes 2 arguments but 1 argument was supplied\n"
                f"  --> crates/engine_mid/src/lib.rs:{line_no}:28\n"
                f"   |\n"
                f"{line_no:2d} |     acc = acc.wrapping_add(core_types::encode_slot({idx}));\n"
                f"   |                            ^^^^^^^^^^^^^^^^^^^^^^^---- argument #2 of type `u32` is missing\n"
                f"   |\n"
                f"note: function defined here\n"
                f"  --> crates/core_types/src/lib.rs:17:8\n"
                f"   |\n"
                f"17 | pub fn encode_slot(slot: u32, epoch: u32) -> u64 {{\n"
                f"   |        ^^^^^^^^^^^            ----------\n"
            )
            short_lines.append(
                f"crates/engine_mid/src/lib.rs:{line_no}:28: error[E0061]: this function takes 2 arguments but 1 argument was supplied"
            )
        for idx in range(1, 36):
            line_no = 7 + idx
            default_blocks.append(
                f"error[E0061]: this function takes 2 arguments but 1 argument was supplied\n"
                f"  --> crates/app_top/src/lib.rs:{line_no}:28\n"
                f"   |\n"
                f"{line_no:2d} |     acc = acc.wrapping_add(core_types::encode_slot({100 + idx}));\n"
                f"   |                            ^^^^^^^^^^^^^^^^^^^^^^^------ argument #2 of type `u32` is missing\n"
                f"   |\n"
                f"note: function defined here\n"
                f"  --> crates/core_types/src/lib.rs:17:8\n"
                f"   |\n"
                f"17 | pub fn encode_slot(slot: u32, epoch: u32) -> u64 {{\n"
                f"   |        ^^^^^^^^^^^            ----------\n"
            )
            short_lines.append(
                f"crates/app_top/src/lib.rs:{line_no}:28: error[E0061]: this function takes 2 arguments but 1 argument was supplied"
            )
        cargo_default = (
            "\n".join(default_blocks)
            + "\nFor more information about this error, try `rustc --explain E0061`.\n"
            + "error: could not compile `engine_mid` (lib) due to 35 previous errors\n"
            + "error: could not compile `app_top` (lib) due to 35 previous errors\n"
        )
        cargo_short = "\n".join(short_lines) + "\n"
        xqua_plain = cargo_default
        xqua_json = canonical_json(
            {
                "command": "check",
                "ok": False,
                "exit": 101,
                "diagnostics": {
                    "total_raw": 140,
                    "errors": 70,
                    "warnings": 0,
                    "deduplicated": 70,
                    "suppressed_cascade": 64,
                    "items": [
                        {
                            "code": "E0061",
                            "level": "error",
                            "primary_message": "this function takes 2 arguments but 1 argument was supplied",
                            "primary_span": {
                                "file": "crates/engine_mid/src/lib.rs",
                                "line_start": 20,
                                "col_start": 28,
                            },
                            "duplicate_count": 2,
                        },
                        {
                            "code": "E0061",
                            "level": "error",
                            "primary_message": "this function takes 2 arguments but 1 argument was supplied (+64 cascade occurrences across engine_mid, app_top)",
                            "primary_span": {
                                "file": "crates/app_top/src/lib.rs",
                                "line_start": 8,
                                "col_start": 28,
                            },
                            "duplicate_count": 2,
                        },
                    ],
                },
            }
        )
        return {
            "xqua_json": xqua_json,
            "xqua_plain": xqua_plain,
            "cargo_default": cargo_default,
            "cargo_short": cargo_short,
        }

    if spec["kind"] == "test":
        cargo_default = (
            f"   Compiling core_types v0.1.0 (<WS>/crates/core_types)\n"
            f"   Compiling engine_mid v0.1.0 (<WS>/crates/engine_mid)\n"
            f"   Compiling app_top v0.1.0 (<WS>/crates/app_top)\n"
            f"    Finished `test` profile [unoptimized + debuginfo] target(s) in 0.42s\n"
            f"     Running unittests src/lib.rs (target/debug/deps/engine_mid-<HASH>)\n"
            f"running 1 test\n"
            f"test fail_case ... FAILED\n\n"
            f"failures:\n\n"
            f"---- {sid} stdout ----\n"
            f"thread '{sid}' panicked at {tfile}:71:9:\n"
            f"assertion `left == right` failed\n"
            f"  left: FrameSummary {{ magic: 1481725249, checksum: 19784 }}\n"
            f" right: FrameSummary {{ magic: 1481725249, checksum: 9999999 }}\n"
            f"note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n\n"
            f"failures:\n    {sid}\n\n"
            f"test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in <TIME>s\n"
            f"error: test failed, to rerun pass `--lib`\n"
        )
        cargo_short = cargo_default
        xqua_plain = (
            f"FAIL {sid} ({tfile}:71:9)\n"
            f"  left:  FrameSummary {{ magic: 1481725249, checksum: 19784 }}\n"
            f"  right: FrameSummary {{ magic: 1481725249, checksum: 9999999 }}\n"
            f"tests: 0 passed, 1 failed\n"
        )
        xqua_json = canonical_json(
            {
                "command": "test",
                "ok": False,
                "exit": 101,
                "tests": {"passed": 0, "failed": 1},
                "diagnostics": {
                    "errors": 1,
                    "warnings": 0,
                    "items": [
                        {
                            "level": "error",
                            "primary_message": "assertion `left == right` failed",
                            "test_diff": {
                                "suite": sid,
                                "test": sid,
                                "panic_location": f"{tfile}:71:9",
                                "left": "19784",
                                "right": "9999999",
                            },
                        }
                    ],
                },
                "failure_context": {
                    "status": "ok",
                    "used_bytes": 248,
                    "budget_bytes": 4096,
                    "items": [{"file": tfile, "role": "primary"}],
                },
            }
        )
        return {
            "xqua_json": xqua_json,
            "xqua_plain": xqua_plain,
            "cargo_default": cargo_default,
            "cargo_short": cargo_short,
        }

    cargo_default = (
        f"   Checking core_types v0.1.0 (<WS>/crates/core_types)\n"
        f"   Checking engine_mid v0.1.0 (<WS>/crates/engine_mid)\n"
        f"   Checking app_top v0.1.0 (<WS>/crates/app_top)\n"
        f"error[{code}]: planted failure {sid} in {tfile}\n"
        f"  --> {tfile}:14:5\n"
        f"   |\n"
        f"14 |     planted_error_site();\n"
        f"   |     ^^^^^^^^^^^^^^^^^^^^ diagnostic detail for {code}\n"
        f"   |\n"
        f"For more information about this error, try `rustc --explain {code}`.\n"
        f"error: could not compile workspace target due to 1 previous error\n"
    )
    cargo_short = f"{tfile}:14:5: error[{code}]: planted failure {sid} in {tfile}\n"
    xqua_plain = (
        f"error[{code}]: planted failure {sid} in {tfile}\n"
        f"  --> {tfile}:14:5\n"
    )
    xqua_json = canonical_json(
        {
            "command": spec["kind"],
            "ok": False,
            "exit": 101,
            "diagnostics": {
                "total_raw": 1,
                "errors": 1,
                "warnings": 0,
                "deduplicated": 0,
                "suppressed_cascade": 0,
                "items": [
                    {
                        "code": code,
                        "level": "error",
                        "primary_message": f"planted failure {sid} in {tfile}",
                        "primary_span": {"file": tfile, "line_start": 14, "col_start": 5},
                    }
                ],
            },
        }
    )
    return {
        "xqua_json": xqua_json,
        "xqua_plain": xqua_plain,
        "cargo_default": cargo_default,
        "cargo_short": cargo_short,
    }


def compact_xqua_failure_json(raw_stdout):
    """Project xqua --json stdout to the structured diagnostics / failure_context payload."""
    text = (raw_stdout or "").strip()
    if not text:
        return canonical_json({"ok": False, "error": "empty_json_stdout"})
    env = json.loads(text)
    if "error" in env and "data" not in env:
        return canonical_json(
            {
                "command": env.get("command"),
                "ok": False,
                "error": env.get("error"),
            }
        )
    data = env.get("data") or {}
    projected = {
        "command": env.get("command"),
        "ok": bool(env.get("ok", False)),
        "exit": data.get("exit"),
    }
    for key in ("diagnostics", "tests", "failure_context", "fallback_stderr"):
        val = data.get(key)
        if val is not None:
            projected[key] = val
    return canonical_json(projected)


def run_live_failure_scenario(spec, ws_dir, xqua_bin, xqua_home, cargo_home):
    x_env = dict(os.environ)
    for k in bc.SANITIZE_ENV_VARS:
        x_env.pop(k, None)
    x_env["XQUA_HOME"] = str(xqua_home)
    x_env["XQUA_NO_DAEMON"] = "1"
    x_env["NO_COLOR"] = "1"
    x_env["CARGO_TERM_COLOR"] = "never"

    c_env = dict(os.environ)
    for k in bc.SANITIZE_ENV_VARS:
        c_env.pop(k, None)
    c_env.pop("XQUA_HOME", None)
    c_env["CARGO_HOME"] = str(cargo_home)
    c_env["CARGO_TERM_COLOR"] = "never"
    c_env["NO_COLOR"] = "1"

    kind = spec["kind"]
    if kind == "check":
        x_json_cmd = [str(xqua_bin), "check", "--workspace", "--all-targets", "--json"]
        x_plain_cmd = [str(xqua_bin), "check", "--workspace", "--all-targets"]
        c_def_cmd = ["cargo", "check", "--workspace", "--all-targets", "--offline", "--locked"]
        c_short_cmd = [
            "cargo",
            "check",
            "--workspace",
            "--all-targets",
            "--offline",
            "--locked",
            "--message-format=short",
        ]
    elif kind == "clippy":
        x_json_cmd = [
            str(xqua_bin),
            "clippy",
            "--workspace",
            "--all-targets",
            "--json",
            "--",
            "-D",
            "warnings",
        ]
        x_plain_cmd = [
            str(xqua_bin),
            "clippy",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ]
        c_def_cmd = [
            "cargo",
            "clippy",
            "--workspace",
            "--all-targets",
            "--offline",
            "--locked",
            "--",
            "-D",
            "warnings",
        ]
        c_short_cmd = [
            "cargo",
            "clippy",
            "--workspace",
            "--all-targets",
            "--offline",
            "--locked",
            "--message-format=short",
            "--",
            "-D",
            "warnings",
        ]
    elif kind == "test":
        x_json_cmd = [str(xqua_bin), "test", "--workspace", "--json"]
        x_plain_cmd = [str(xqua_bin), "test", "--workspace"]
        c_def_cmd = ["cargo", "test", "--workspace", "--offline", "--locked"]
        c_short_cmd = [
            "cargo",
            "test",
            "--workspace",
            "--offline",
            "--locked",
            "--message-format=short",
        ]
    elif kind == "lock_check":
        x_json_cmd = [str(xqua_bin), "check", "--workspace", "--json"]
        x_plain_cmd = [str(xqua_bin), "check", "--workspace"]
        c_def_cmd = ["cargo", "check", "--workspace", "--offline", "--locked"]
        c_short_cmd = [
            "cargo",
            "check",
            "--workspace",
            "--offline",
            "--locked",
            "--message-format=short",
        ]
    else:
        raise BenchCountsError(f"unsupported scenario kind: {kind}")

    p_xj = subprocess.run(x_json_cmd, cwd=str(ws_dir), env=x_env, capture_output=True, text=True)
    p_xp = subprocess.run(x_plain_cmd, cwd=str(ws_dir), env=x_env, capture_output=True, text=True)
    p_cd = subprocess.run(c_def_cmd, cwd=str(ws_dir), env=c_env, capture_output=True, text=True)
    p_cs = subprocess.run(c_short_cmd, cwd=str(ws_dir), env=c_env, capture_output=True, text=True)

    for label, proc in (
        ("xqua_json", p_xj),
        ("xqua_plain", p_xp),
        ("cargo_default", p_cd),
        ("cargo_short", p_cs),
    ):
        if proc.returncode == 0:
            raise BenchCountsError(
                f"planted failure {spec['id']} unexpectedly succeeded under {label}"
            )

    return {
        "xqua_json": compact_xqua_failure_json(p_xj.stdout),
        "xqua_plain": (p_xp.stdout or "") + (p_xp.stderr or ""),
        "cargo_default": (p_cd.stdout or "") + (p_cd.stderr or ""),
        "cargo_short": (p_cs.stdout or "") + (p_cs.stderr or ""),
    }


def compute_break_even(standing_tax_tokens, mean_saved_tokens):
    if mean_saved_tokens <= 0:
        return {
            "standing_tax_tokens": standing_tax_tokens,
            "mean_saved_tokens_per_failure": round(float(mean_saved_tokens), 2),
            "break_even_failures_ceil": None,
            "break_even_failures_exact": None,
        }
    exact = (Decimal(str(standing_tax_tokens)) / Decimal(str(mean_saved_tokens))).quantize(
        Q_BREAK_EVEN, rounding=ROUND_HALF_UP
    )
    return {
        "standing_tax_tokens": standing_tax_tokens,
        "mean_saved_tokens_per_failure": round(float(mean_saved_tokens), 2),
        "break_even_failures_ceil": int(math.ceil(standing_tax_tokens / float(mean_saved_tokens))),
        "break_even_failures_exact": f"{exact:.2f}",
    }


DEFAULT_TOOLCHAIN_VERSION = "1.97.1"


def resolve_default_toolchain(os_name=None, arch=None):
    """Return pinned 1.97.1-<host_triple> matching bench_portable.py and bench_oss.py."""
    sys_os = os_name if os_name is not None else platform.system()
    m_low = (arch if arch is not None else platform.machine()).lower()
    if sys_os == "Darwin":
        return f"{DEFAULT_TOOLCHAIN_VERSION}-aarch64-apple-darwin"
    if sys_os == "Windows":
        return f"{DEFAULT_TOOLCHAIN_VERSION}-x86_64-pc-windows-msvc"
    if m_low in ("aarch64", "arm64"):
        return f"{DEFAULT_TOOLCHAIN_VERSION}-aarch64-unknown-linux-gnu"
    return f"{DEFAULT_TOOLCHAIN_VERSION}-x86_64-unknown-linux-gnu"


def _ensure_synthetic_toolchain_pin(ws_dir, channel):
    """Write rust-toolchain.toml into synthetic_ws so xqua does not fail toolchain.no_channel."""
    ws = Path(ws_dir)
    pin_path = ws / "rust-toolchain.toml"
    if not pin_path.is_file() and not (ws / "rust-toolchain").is_file():
        pin_path.write_text(f'[toolchain]\nchannel = "{channel}"\n', encoding="utf-8")


def run_failures_part(
    standing_ctx,
    *,
    dry_run=False,
    xqua_bin=None,
    scratch_root=None,
    toolchain_channel=None,
):
    scenarios_out = []
    effective_toolchain = toolchain_channel or resolve_default_toolchain()
    with tempfile.TemporaryDirectory(prefix="xqua-counts-ws-") as tmp_ws:
        ws_dir = Path(tmp_ws) / "synthetic_ws"
        materialize_synthetic_workspace(ws_dir)
        _ensure_synthetic_toolchain_pin(ws_dir, effective_toolchain)

        xqua_home = None
        cargo_home = None
        if not dry_run:
            if scratch_root is None or xqua_bin is None:
                raise BenchCountsError("live failures mode requires xqua_bin and scratch_root")
            xqua_home = Path(scratch_root) / "xqua_home"
            cargo_home = Path(scratch_root) / "cargo_home"
            xqua_home.mkdir(parents=True, exist_ok=True)
            cargo_home.mkdir(parents=True, exist_ok=True)
            # Warm baseline build and symbol index before planting failures.
            x_env = dict(os.environ)
            for k in bc.SANITIZE_ENV_VARS:
                x_env.pop(k, None)
            x_env.pop("XQUA_NO_DAEMON", None)
            x_env["XQUA_HOME"] = str(xqua_home)
            x_env["RUSTUP_TOOLCHAIN"] = effective_toolchain
            bc.configure_home_daemon(xqua_home, "off")
            c_env = dict(os.environ)
            for k in bc.SANITIZE_ENV_VARS:
                c_env.pop(k, None)
            c_env.pop("XQUA_HOME", None)
            c_env["CARGO_HOME"] = str(cargo_home)
            c_env["RUSTUP_TOOLCHAIN"] = effective_toolchain
            subprocess.run(
                ["git", "init", "-q"],
                cwd=str(ws_dir),
                capture_output=True,
                text=True,
            )
            subprocess.run(
                [str(xqua_bin), "intel", "index", "--json"],
                cwd=str(ws_dir),
                env=x_env,
                capture_output=True,
                text=True,
            )
            warm_x = subprocess.run(
                [str(xqua_bin), "check", "--workspace", "--all-targets", "--json"],
                cwd=str(ws_dir),
                env=x_env,
                capture_output=True,
                text=True,
            )
            if warm_x.returncode != 0:
                raise BenchCountsError(
                    f"baseline 3-crate synthetic workspace failed clean xqua check: {warm_x.stderr or warm_x.stdout}"
                )
            warm_c = subprocess.run(
                ["cargo", "check", "--workspace", "--all-targets", "--offline", "--locked"],
                cwd=str(ws_dir),
                env=c_env,
                capture_output=True,
                text=True,
            )
            if warm_c.returncode != 0:
                raise BenchCountsError(
                    f"baseline 3-crate synthetic workspace failed clean cargo check: {warm_c.stderr}"
                )

        for spec in FAILURE_SCENARIO_SPECS:
            mutated_rel = apply_planted_failure(ws_dir, spec["id"])
            if dry_run:
                outputs = simulate_dry_run_failure_outputs(spec)
            else:
                time.sleep(1.1)
                outputs = run_live_failure_scenario(
                    spec, ws_dir, xqua_bin, xqua_home, cargo_home
                )

            formats = {
                fmt_key: measure_text(raw_text, ws_root=ws_dir)
                for fmt_key, raw_text in outputs.items()
            }
            xj_tok = formats["xqua_json"]["normalized_counts"]["bpe_approx_tokens"]
            cd_tok = formats["cargo_default"]["normalized_counts"]["bpe_approx_tokens"]
            cs_tok = formats["cargo_short"]["normalized_counts"]["bpe_approx_tokens"]
            xp_tok = formats["xqua_plain"]["normalized_counts"]["bpe_approx_tokens"]

            xj_bytes = formats["xqua_json"]["normalized_counts"]["utf8_bytes"]
            cd_bytes = formats["cargo_default"]["normalized_counts"]["utf8_bytes"]
            cs_bytes = formats["cargo_short"]["normalized_counts"]["utf8_bytes"]

            scenarios_out.append(
                {
                    "id": spec["id"],
                    "index": spec["index"],
                    "title": spec["title"],
                    "kind": spec["kind"],
                    "mutated_file": mutated_rel,
                    "expected_code": spec["expected_code"],
                    "expected_raw_errors": spec["expected_raw_errors"],
                    "formats": formats,
                    "per_event_savings": {
                        "xqua_json_vs_cargo_default_tokens": cd_tok - xj_tok,
                        "xqua_json_vs_cargo_short_tokens": cs_tok - xj_tok,
                        "xqua_json_vs_xqua_plain_tokens": xp_tok - xj_tok,
                        "xqua_json_vs_cargo_default_bytes": cd_bytes - xj_bytes,
                        "xqua_json_vs_cargo_short_bytes": cs_bytes - xj_bytes,
                    },
                }
            )

    totals = {}
    for fmt_key in ("xqua_json", "xqua_plain", "cargo_default", "cargo_short"):
        tot_bytes = sum(
            s["formats"][fmt_key]["normalized_counts"]["utf8_bytes"] for s in scenarios_out
        )
        tot_tokens = sum(
            s["formats"][fmt_key]["normalized_counts"]["bpe_approx_tokens"]
            for s in scenarios_out
        )
        totals[fmt_key] = {
            "total_utf8_bytes": tot_bytes,
            "total_bpe_approx_tokens": tot_tokens,
            "mean_bpe_approx_tokens": round(tot_tokens / float(len(scenarios_out)), 2),
        }

    standing_tax_tok = standing_ctx["combined_standing_tax"]["bpe_approx_tokens"]
    mean_save_default = (
        totals["cargo_default"]["total_bpe_approx_tokens"]
        - totals["xqua_json"]["total_bpe_approx_tokens"]
    ) / float(len(scenarios_out))
    mean_save_short = (
        totals["cargo_short"]["total_bpe_approx_tokens"]
        - totals["xqua_json"]["total_bpe_approx_tokens"]
    ) / float(len(scenarios_out))

    return {
        "scenario_count": len(scenarios_out),
        "workspace_crates": ["core_types", "engine_mid", "app_top"],
        "scenarios": scenarios_out,
        "totals": totals,
        "break_even": {
            "vs_cargo_default": compute_break_even(standing_tax_tok, mean_save_default),
            "vs_cargo_short": compute_break_even(standing_tax_tok, mean_save_short),
        },
    }


def _discover_repo_queries(repo_root):
    """Select deterministic lookup and impact queries for --repo."""
    all_canon_exist = all(
        all((repo_root / f).is_file() for f in q["defining_files"])
        for q in CANONICAL_XQUA_SYMBOL_QUERIES
    ) and all((repo_root / f).is_file() for f in CANONICAL_XQUA_IMPACT_FILES)

    if all_canon_exist:
        return list(CANONICAL_XQUA_SYMBOL_QUERIES), list(CANONICAL_XQUA_IMPACT_FILES)

    rs_files = sorted(
        p.relative_to(repo_root).as_posix()
        for p in repo_root.rglob("*.rs")
        if "target" not in p.parts and ".git" not in p.parts
    )
    if not rs_files:
        raise BenchCountsError(f"no .rs files found in --repo {repo_root}")

    sym_queries = []
    fn_re = re.compile(r"(?m)^\s*pub(?:\([^)]*\))?\s+(?:fn|struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)")
    for rel in rs_files:
        text = (repo_root / rel).read_text(encoding="utf-8", errors="replace")
        m = fn_re.search(text)
        if m:
            name = m.group(1)
            sym_queries.append(
                {
                    "id": f"sym_{name.lower()}",
                    "query": name,
                    "defining_files": [rel],
                }
            )
        if len(sym_queries) >= 4:
            break

    if not sym_queries:
        sym_queries.append(
            {"id": "sym_main", "query": "main", "defining_files": [rs_files[0]]}
        )
    impact_files = rs_files[: min(3, len(rs_files))]
    return sym_queries, impact_files


def _deterministic_grep_rs(repo_root, needle):
    """Deterministic sorted UTF-8 line grep across *.rs files (identical across OSes)."""
    matches = []
    matched_files = set()
    rs_files = sorted(
        p
        for p in repo_root.rglob("*.rs")
        if "target" not in p.parts and ".git" not in p.parts
    )
    for path in rs_files:
        rel = path.relative_to(repo_root).as_posix()
        try:
            content = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        except OSError:
            continue
        for lineno, line in enumerate(content.splitlines(), start=1):
            if needle in line:
                matches.append(f"{rel}:{lineno}:{line}")
                matched_files.add(rel)
    return "\n".join(matches) + ("\n" if matches else ""), sorted(matched_files)


def _extract_symbol_excerpt(file_text, needle, budget_bytes):
    lines = file_text.splitlines()
    hit_line = 1
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            hit_line = idx
            break
    start_idx = max(0, hit_line - 3)
    end_idx = min(len(lines), hit_line + 25)
    snippet = "\n".join(lines[start_idx:end_idx])
    encoded = snippet.encode("utf-8")
    max_body = max(256, budget_bytes - 256)
    if len(encoded) > max_body:
        snippet = encoded[:max_body].decode("utf-8", errors="ignore")
    return hit_line, min(end_idx, start_idx + len(snippet.splitlines())), snippet


def run_lookup_part(repo_dir, budget_bytes, *, dry_run=False, xqua_bin=None, xqua_home=None):
    repo_root = Path(repo_dir).resolve()
    if not repo_root.is_dir():
        raise BenchCountsError(f"--repo is not a directory: {repo_dir}")

    repo_commit = None
    rev_proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
    )
    if rev_proc.returncode == 0 and rev_proc.stdout.strip():
        repo_commit = rev_proc.stdout.strip()

    sym_queries, impact_files = _discover_repo_queries(repo_root)

    x_env = dict(os.environ)
    if not dry_run:
        for k in bc.SANITIZE_ENV_VARS:
            x_env.pop(k, None)
        x_env["XQUA_HOME"] = str(xqua_home)
        x_env["XQUA_NO_DAEMON"] = "1"
        idx_proc = subprocess.run(
            [str(xqua_bin), "intel", "index", "--json"],
            cwd=str(repo_root),
            env=x_env,
            capture_output=True,
            text=True,
        )
        if idx_proc.returncode != 0:
            raise BenchCountsError(f"xqua intel index failed: {idx_proc.stderr.strip()}")

    navigation_cases = []
    for q in sym_queries:
        query_str = q["query"]
        def_files = list(q["defining_files"])
        full_file_texts = []
        for rel in def_files:
            txt = (repo_root / rel).read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
            full_file_texts.append(txt)
        joined_full = "\n".join(full_file_texts)
        full_counts = measure_text(joined_full)

        grep_out, grep_files = _deterministic_grep_rs(repo_root, query_str)
        grep_counts = measure_text(grep_out)

        if dry_run:
            start_ln, end_ln, snippet = _extract_symbol_excerpt(
                full_file_texts[0], query_str, budget_bytes
            )
            sym_json = canonical_json(
                {
                    "command": "intel.symbols",
                    "ok": True,
                    "data": {
                        "total_matched": 1,
                        "truncated": False,
                        "symbols": [
                            {
                                "file": def_files[0],
                                "kind": "fn",
                                "name": query_str,
                                "qualified_name": query_str,
                                "start_line": start_ln,
                                "end_line": end_ln,
                            }
                        ],
                    },
                }
            )
            ctx_json = canonical_json(
                {
                    "command": "intel.context",
                    "ok": True,
                    "data": {
                        "budget_bytes": budget_bytes,
                        "used_bytes": len(snippet.encode("utf-8")),
                        "hops": 1,
                        "truncated": False,
                        "omitted_items": 0,
                        "items": [
                            {
                                "file": def_files[0],
                                "qualified_name": query_str,
                                "role": "primary",
                                "representation": "full",
                                "start_line": start_ln,
                                "end_line": end_ln,
                                "content_bytes": len(snippet.encode("utf-8")),
                                "content": snippet,
                            }
                        ],
                    },
                }
            )
        else:
            p_sym = subprocess.run(
                [str(xqua_bin), "intel", "symbols", query_str, "--limit", "20", "--json"],
                cwd=str(repo_root),
                env=x_env,
                capture_output=True,
                text=True,
            )
            if p_sym.returncode != 0:
                raise BenchCountsError(f"xqua intel symbols {query_str} failed: {p_sym.stderr}")
            p_ctx = subprocess.run(
                [
                    str(xqua_bin),
                    "intel",
                    "context",
                    query_str,
                    "--budget-bytes",
                    str(budget_bytes),
                    "--json",
                ],
                cwd=str(repo_root),
                env=x_env,
                capture_output=True,
                text=True,
            )
            if p_ctx.returncode != 0:
                raise BenchCountsError(f"xqua intel context {query_str} failed: {p_ctx.stderr}")
            sym_json = canonical_json(json.loads(p_sym.stdout))
            ctx_json = canonical_json(json.loads(p_ctx.stdout))

        sym_counts = measure_text(sym_json)
        ctx_counts = measure_text(ctx_json)
        intel_combined_tokens = (
            sym_counts["normalized_counts"]["bpe_approx_tokens"]
            + ctx_counts["normalized_counts"]["bpe_approx_tokens"]
        )
        full_only_tokens = full_counts["normalized_counts"]["bpe_approx_tokens"]
        grep_only_tokens = grep_counts["normalized_counts"]["bpe_approx_tokens"]
        baseline_combined_tokens = full_only_tokens + grep_only_tokens
        ratio_over_full_only = (
            f"{(Decimal(intel_combined_tokens) / Decimal(max(1, full_only_tokens))).quantize(Q_RATIO, rounding=ROUND_HALF_UP):.3f}"
        )
        ratio_over_grep_plus_full = (
            f"{(Decimal(intel_combined_tokens) / Decimal(max(1, baseline_combined_tokens))).quantize(Q_RATIO, rounding=ROUND_HALF_UP):.3f}"
        )

        navigation_cases.append(
            {
                "id": q["id"],
                "query": query_str,
                "defining_files": def_files,
                "grep_matched_file_count": len(grep_files),
                "full_defining_files": full_counts,
                "git_grep_matches": grep_counts,
                "xqua_intel_symbols": sym_counts,
                "xqua_intel_context": ctx_counts,
                "comparison": {
                    "xqua_intel_total_tokens": intel_combined_tokens,
                    "full_files_only_tokens": full_only_tokens,
                    "git_grep_only_tokens": grep_only_tokens,
                    "grep_plus_full_files_tokens": baseline_combined_tokens,
                    "full_files_plus_grep_tokens": baseline_combined_tokens,
                    "saved_vs_full_files_only_tokens": full_only_tokens - intel_combined_tokens,
                    "saved_vs_grep_plus_full_files_tokens": baseline_combined_tokens - intel_combined_tokens,
                    "saved_tokens": baseline_combined_tokens - intel_combined_tokens,
                    "ratio_intel_over_full_files_only": ratio_over_full_only,
                    "ratio_intel_over_grep_plus_full_files": ratio_over_grep_plus_full,
                    "ratio_intel_over_full_files": ratio_over_grep_plus_full,
                },
            }
        )

    # Impact analysis queries + selected_targets / total_targets.
    if dry_run:
        crate_tomls = sorted(
            p
            for p in repo_root.rglob("Cargo.toml")
            if "target" not in p.parts and ".git" not in p.parts and p != (repo_root / "Cargo.toml")
        )
        total_targets = max(len(crate_tomls) * 2, 4)
    else:
        tot_proc = subprocess.run(
            [str(xqua_bin), "intel", "impact", "--files", "Cargo.toml", "--json"],
            cwd=str(repo_root),
            env=x_env,
            capture_output=True,
            text=True,
        )
        if tot_proc.returncode != 0:
            raise BenchCountsError(f"xqua intel impact Cargo.toml failed: {tot_proc.stderr}")
        tot_data = json.loads(tot_proc.stdout).get("data") or {}
        total_targets = max(len(tot_data.get("affected_targets") or []), 1)

    impact_cases = []
    for idx, rel_file in enumerate(impact_files, start=1):
        if dry_run:
            # Leaf crate touches few targets; deeper core crate touches a broader cone.
            est_selected = min(total_targets, 2 if idx == 1 else (6 if idx == 2 else max(8, total_targets // 2)))
            imp_payload = {
                "command": "intel.impact",
                "ok": True,
                "data": {
                    "widened": "none",
                    "changed_files": [rel_file],
                    "affected_targets": [f"target_{k}" for k in range(1, est_selected + 1)],
                },
            }
            imp_json = canonical_json(imp_payload)
            selected_targets = est_selected
            widened = "none"
        else:
            p_imp = subprocess.run(
                [str(xqua_bin), "intel", "impact", "--files", rel_file, "--json"],
                cwd=str(repo_root),
                env=x_env,
                capture_output=True,
                text=True,
            )
            if p_imp.returncode != 0:
                raise BenchCountsError(f"xqua intel impact {rel_file} failed: {p_imp.stderr}")
            parsed_imp = json.loads(p_imp.stdout)
            imp_json = canonical_json(parsed_imp)
            imp_data = parsed_imp.get("data") or {}
            selected_targets = len(imp_data.get("affected_targets") or [])
            widened = imp_data.get("widened")

        imp_counts = measure_text(imp_json)
        ratio_targets = (
            f"{(Decimal(selected_targets) / Decimal(max(1, total_targets))).quantize(Q_RATIO, rounding=ROUND_HALF_UP):.3f}"
        )
        impact_cases.append(
            {
                "file": rel_file,
                "widened": widened,
                "selected_targets": selected_targets,
                "total_targets": total_targets,
                "selected_over_total_ratio": ratio_targets,
                "xqua_intel_impact": imp_counts,
            }
        )

    tot_intel_tok = sum(c["comparison"]["xqua_intel_total_tokens"] for c in navigation_cases)
    tot_full_only_tok = sum(c["comparison"]["full_files_only_tokens"] for c in navigation_cases)
    tot_grep_only_tok = sum(c["comparison"]["git_grep_only_tokens"] for c in navigation_cases)
    tot_base_tok = sum(c["comparison"]["grep_plus_full_files_tokens"] for c in navigation_cases)
    return {
        "repo_commit": repo_commit,
        "budget_bytes": budget_bytes,
        "intel_source": "dry_run_model" if dry_run else "live_xqua_intel",
        "navigation_queries": navigation_cases,
        "impact_queries": impact_cases,
        "totals": {
            "navigation_query_count": len(navigation_cases),
            "impact_query_count": len(impact_cases),
            "xqua_intel_navigation_tokens": tot_intel_tok,
            "full_files_only_tokens": tot_full_only_tok,
            "git_grep_only_tokens": tot_grep_only_tok,
            "grep_plus_full_files_tokens": tot_base_tok,
            "full_files_plus_grep_tokens": tot_base_tok,
            "saved_vs_full_files_only_tokens": tot_full_only_tok - tot_intel_tok,
            "saved_vs_grep_plus_full_files_tokens": tot_base_tok - tot_intel_tok,
            "saved_navigation_tokens": tot_base_tok - tot_intel_tok,
            "ratio_intel_over_full_files_only": (
                f"{(Decimal(tot_intel_tok) / Decimal(max(1, tot_full_only_tok))).quantize(Q_RATIO, rounding=ROUND_HALF_UP):.3f}"
            ),
            "ratio_intel_over_grep_plus_full_files": (
                f"{(Decimal(tot_intel_tok) / Decimal(max(1, tot_base_tok))).quantize(Q_RATIO, rounding=ROUND_HALF_UP):.3f}"
            ),
        },
    }


def load_price_table(price_table_path=None):
    if price_table_path is None:
        table = dict(DEFAULT_PRICE_TABLE)
    else:
        try:
            with open(price_table_path, "r", encoding="utf-8") as handle:
                table = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise BenchCountsError(f"cannot read --price-table-json {price_table_path}: {exc}") from exc

    if not isinstance(table, dict) or not isinstance(table.get("models"), dict) or not table["models"]:
        raise BenchCountsError("price table JSON must contain a non-empty 'models' object")

    parsed_models = {}
    for model_name, raw_rate in sorted(table["models"].items()):
        try:
            rate = Decimal(str(raw_rate))
        except InvalidOperation as exc:
            raise BenchCountsError(f"invalid USD rate for model {model_name}: {raw_rate}") from exc
        if not rate.is_finite() or rate < Decimal("0"):
            raise BenchCountsError(f"USD rate for model {model_name} must be >= 0: {raw_rate}")
        parsed_models[model_name] = rate
    return {
        "as_of": str(table.get("as_of", "custom")),
        "unit": "usd_per_1m_input_tokens",
        "models": parsed_models,
    }


def compute_pricing_report(price_table, standing_ctx, failures_part, lookup_part):
    one_million = Decimal("1000000")
    standing_tok = Decimal(standing_ctx["combined_standing_tax"]["bpe_approx_tokens"])
    by_model = {}

    for model_name, rate in sorted(price_table["models"].items()):
        standing_usd = (standing_tok * rate / one_million).quantize(Q_USD, rounding=ROUND_HALF_UP)
        entry = {
            "usd_per_1m_input_tokens": str(rate),
            "standing_context_usd": f"{standing_usd:.6f}",
        }
        if failures_part is not None:
            n_scen = Decimal(max(1, failures_part["scenario_count"]))
            # Scale 10-scenario mean to 100 failed builds + 1 session standing context load.
            scale = Decimal("100") / n_scen
            xj_100 = Decimal(failures_part["totals"]["xqua_json"]["total_bpe_approx_tokens"]) * scale
            cd_100 = Decimal(failures_part["totals"]["cargo_default"]["total_bpe_approx_tokens"]) * scale
            cs_100 = Decimal(failures_part["totals"]["cargo_short"]["total_bpe_approx_tokens"]) * scale

            xj_with_tax_usd = ((xj_100 + standing_tok) * rate / one_million).quantize(
                Q_USD, rounding=ROUND_HALF_UP
            )
            cd_usd = (cd_100 * rate / one_million).quantize(Q_USD, rounding=ROUND_HALF_UP)
            cs_usd = (cs_100 * rate / one_million).quantize(Q_USD, rounding=ROUND_HALF_UP)
            entry["per_100_failures"] = {
                "xqua_json_plus_standing_usd": f"{xj_with_tax_usd:.6f}",
                "cargo_default_usd": f"{cd_usd:.6f}",
                "cargo_short_usd": f"{cs_usd:.6f}",
                "net_saved_vs_cargo_default_usd": f"{(cd_usd - xj_with_tax_usd):.6f}",
                "net_saved_vs_cargo_short_usd": f"{(cs_usd - xj_with_tax_usd):.6f}",
            }
        if lookup_part is not None:
            intel_tok = Decimal(lookup_part["totals"]["xqua_intel_navigation_tokens"])
            base_tok = Decimal(lookup_part["totals"]["full_files_plus_grep_tokens"])
            intel_usd = (intel_tok * rate / one_million).quantize(Q_USD, rounding=ROUND_HALF_UP)
            base_usd = (base_tok * rate / one_million).quantize(Q_USD, rounding=ROUND_HALF_UP)
            entry["lookup_suite"] = {
                "xqua_intel_usd": f"{intel_usd:.6f}",
                "full_files_plus_grep_usd": f"{base_usd:.6f}",
                "saved_usd": f"{(base_usd - intel_usd):.6f}",
            }
        by_model[model_name] = entry

    return {
        "as_of": price_table["as_of"],
        "unit": price_table["unit"],
        "models": by_model,
    }


def extract_deterministic_counts(doc):
    """Extract strictly machine-independent count projection for --verify-match."""
    if not isinstance(doc, dict):
        raise BenchCountsError("verify-match document root must be a JSON object")

    def strip_optional_tiktoken(counts_obj):
        norm = (counts_obj or {}).get("normalized_counts") or {}
        return {
            "utf8_bytes": norm.get("utf8_bytes", (counts_obj or {}).get("utf8_bytes")),
            "lines": norm.get("lines", (counts_obj or {}).get("lines")),
            "bpe_approx_tokens": norm.get(
                "bpe_approx_tokens", (counts_obj or {}).get("bpe_approx_tokens")
            ),
        }

    sc = doc.get("standing_context") or {}
    proj = {
        "v": doc.get("v"),
        "suite": doc.get("suite"),
        "mode": doc.get("mode"),
        "dry_run": doc.get("dry_run"),
        "budget_bytes": doc.get("budget_bytes"),
        "standing_context": {
            "rules_file": {
                "rel_path": (sc.get("rules_file") or {}).get("rel_path"),
                "utf8_bytes": (sc.get("rules_file") or {}).get("utf8_bytes"),
                "lines": (sc.get("rules_file") or {}).get("lines"),
                "bpe_approx_tokens": (sc.get("rules_file") or {}).get("bpe_approx_tokens"),
            },
            "mcp_tools_list": {
                "tool_count": (sc.get("mcp_tools_list") or {}).get("tool_count"),
                "tool_names": (sc.get("mcp_tools_list") or {}).get("tool_names"),
                "max_cap_bytes": (sc.get("mcp_tools_list") or {}).get("max_cap_bytes"),
                "utf8_bytes": (sc.get("mcp_tools_list") or {}).get("utf8_bytes"),
                "lines": (sc.get("mcp_tools_list") or {}).get("lines"),
                "bpe_approx_tokens": (sc.get("mcp_tools_list") or {}).get("bpe_approx_tokens"),
            },
            "combined_standing_tax": sc.get("combined_standing_tax"),
        },
        "failures": None,
        "lookup": None,
    }

    failures = doc.get("failures")
    if isinstance(failures, dict):
        proj_scenarios = []
        for item in failures.get("scenarios", []):
            fmts = item.get("formats") or {}
            proj_scenarios.append(
                {
                    "id": item.get("id"),
                    "kind": item.get("kind"),
                    "mutated_file": item.get("mutated_file"),
                    "expected_code": item.get("expected_code"),
                    "formats": {
                        k: strip_optional_tiktoken(fmts.get(k))
                        for k in ("xqua_json", "xqua_plain", "cargo_default", "cargo_short")
                    },
                    "per_event_savings": item.get("per_event_savings"),
                }
            )
        proj["failures"] = {
            "scenario_count": failures.get("scenario_count"),
            "scenarios": proj_scenarios,
            "totals": failures.get("totals"),
            "break_even": failures.get("break_even"),
        }

    lookup = doc.get("lookup")
    if isinstance(lookup, dict):
        nav = []
        for item in lookup.get("navigation_queries", []):
            nav.append(
                {
                    "id": item.get("id"),
                    "query": item.get("query"),
                    "defining_files": item.get("defining_files"),
                    "grep_matched_file_count": item.get("grep_matched_file_count"),
                    "full_defining_files": strip_optional_tiktoken(item.get("full_defining_files")),
                    "git_grep_matches": strip_optional_tiktoken(item.get("git_grep_matches")),
                    "xqua_intel_symbols": strip_optional_tiktoken(item.get("xqua_intel_symbols")),
                    "xqua_intel_context": strip_optional_tiktoken(item.get("xqua_intel_context")),
                    "comparison": item.get("comparison"),
                }
            )
        imp = []
        for item in lookup.get("impact_queries", []):
            imp.append(
                {
                    "file": item.get("file"),
                    "widened": item.get("widened"),
                    "selected_targets": item.get("selected_targets"),
                    "total_targets": item.get("total_targets"),
                    "selected_over_total_ratio": item.get("selected_over_total_ratio"),
                    "xqua_intel_impact": strip_optional_tiktoken(item.get("xqua_intel_impact")),
                }
            )
        proj["lookup"] = {
            "repo_commit": lookup.get("repo_commit"),
            "budget_bytes": lookup.get("budget_bytes"),
            "navigation_queries": nav,
            "impact_queries": imp,
            "totals": lookup.get("totals"),
        }

    return proj


def diff_json_values(left, right, path="root"):
    diffs = []
    if type(left) is not type(right):
        diffs.append(f"{path}: type {type(left).__name__} != {type(right).__name__} ({left!r} vs {right!r})")
        return diffs
    if isinstance(left, dict):
        all_keys = sorted(set(left.keys()) | set(right.keys()))
        for k in all_keys:
            if k not in left:
                diffs.append(f"{path}.{k}: missing on current run (other={right[k]!r})")
            elif k not in right:
                diffs.append(f"{path}.{k}: missing on other run (current={left[k]!r})")
            else:
                diffs.extend(diff_json_values(left[k], right[k], f"{path}.{k}"))
        return diffs
    if isinstance(left, list):
        if len(left) != len(right):
            diffs.append(f"{path}: len {len(left)} != {len(right)}")
            return diffs
        for idx, (lv, rv) in enumerate(zip(left, right)):
            diffs.extend(diff_json_values(lv, rv, f"{path}[{idx}]"))
        return diffs
    if left != right:
        diffs.append(f"{path}: {left!r} != {right!r}")
    return diffs


def verify_counts_match(current_doc, other_json_path):
    try:
        with open(other_json_path, "r", encoding="utf-8") as handle:
            other_doc = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise BenchCountsError(f"cannot read --verify-match file {other_json_path}: {exc}") from exc

    cur_proj = extract_deterministic_counts(current_doc)
    oth_proj = extract_deterministic_counts(other_doc)
    diffs = diff_json_values(cur_proj, oth_proj)
    return (len(diffs) == 0, diffs)


def render_markdown_report(doc):
    sc = doc["standing_context"]
    rules = sc["rules_file"]
    mcp = sc["mcp_tools_list"]
    comb = sc["combined_standing_tax"]

    lines = [
        "# Deterministic Agent Context and Count Benchmark Report",
        "",
        f"- Mode: `{doc['mode']}` (`{'dry-run' if doc['dry_run'] else 'measured'}`)",
        f"- Tokenizer: `{TOKENIZER_ID}`"
        + (
            f" (plus `tiktoken` `{rules.get('tiktoken_tokens') is not None}`)"
            if rules.get("tiktoken_tokens") is not None
            else " (pure-stdlib offline mode)"
        ),
        f"- Context budget: `{doc['budget_bytes']} bytes`",
        f"- Host recorded (excluded from `--verify-match`): `{doc['host']['os']} {doc['host']['arch']}`",
        "",
        "## Standing Agent Context Tax (Release 1 / Roadmap Phase 3)",
        "",
        "| Component | Source | UTF-8 Bytes | Lines | BPE Approx Tokens |",
        "| --- | --- | --- | --- | --- |",
        f"| `{rules['rel_path']}` | repository rule | {rules['utf8_bytes']} | {rules['lines']} | {rules['bpe_approx_tokens']} |",
        f"| `xqua mcp` `tools/list` ({mcp['tool_count']} tools, cap {mcp['max_cap_bytes']} B) | `{mcp['source']}` | {mcp['utf8_bytes']} | {mcp['lines']} | {mcp['bpe_approx_tokens']} |",
        f"| **Combined Standing Tax** | rules + MCP catalog | **{comb['utf8_bytes']}** | **{comb['lines']}** | **{comb['bpe_approx_tokens']}** |",
        "",
    ]

    failures = doc.get("failures")
    if isinstance(failures, dict):
        lines.extend(
            [
                "## Part A: Planted Failure Diagnostics (Catalogue #2)",
                "",
                "| Scenario | Kind | `xqua --json` (B / tok) | `xqua` plain (B / tok) | `cargo` default (B / tok) | `cargo` short (B / tok) | Saved vs `cargo` default (tok) | Saved vs `cargo` short (tok) |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for item in failures["scenarios"]:
            f_xj = item["formats"]["xqua_json"]["normalized_counts"]
            f_xp = item["formats"]["xqua_plain"]["normalized_counts"]
            f_cd = item["formats"]["cargo_default"]["normalized_counts"]
            f_cs = item["formats"]["cargo_short"]["normalized_counts"]
            sav = item["per_event_savings"]
            lines.append(
                f"| `{item['id']}` | `{item['kind']}` | "
                f"{f_xj['utf8_bytes']} / {f_xj['bpe_approx_tokens']} | "
                f"{f_xp['utf8_bytes']} / {f_xp['bpe_approx_tokens']} | "
                f"{f_cd['utf8_bytes']} / {f_cd['bpe_approx_tokens']} | "
                f"{f_cs['utf8_bytes']} / {f_cs['bpe_approx_tokens']} | "
                f"{sav['xqua_json_vs_cargo_default_tokens']} | "
                f"{sav['xqua_json_vs_cargo_short_tokens']} |"
            )
        be_def = failures["break_even"]["vs_cargo_default"]
        be_sh = failures["break_even"]["vs_cargo_short"]
        lines.extend(
            [
                "",
                f"- Break-even vs `cargo` default: `{be_def['break_even_failures_ceil']}` failures "
                f"(exact `{be_def['break_even_failures_exact']}`, mean saved `{be_def['mean_saved_tokens_per_failure']}` tok/failure against `{be_def['standing_tax_tokens']}` standing tok).",
                f"- Break-even vs `cargo --message-format=short`: `{be_sh['break_even_failures_ceil']}` failures "
                f"(exact `{be_sh['break_even_failures_exact']}`, mean saved `{be_sh['mean_saved_tokens_per_failure']}` tok/failure).",
                "",
            ]
        )

    lookup = doc.get("lookup")
    if isinstance(lookup, dict):
        lines.extend(
            [
                "## Part B: Code Lookup and Impact Cost (Catalogue #5)",
                "",
                "### Symbol and Context Queries",
                "",
                "| Query | Full Files Only (B / tok) | `git grep` Only (B / tok) | Full Files + `git grep` (tok) | `xqua intel` symbols+context (tok) | Saved vs Full Files Only (tok) | Saved vs Full + `git grep` (tok) | Ratio vs Full Only | Ratio vs Full + `git grep` |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for nav in lookup["navigation_queries"]:
            ff = nav["full_defining_files"]["normalized_counts"]
            gg = nav["git_grep_matches"]["normalized_counts"]
            cmp_info = nav["comparison"]
            full_only_tok = cmp_info.get("full_files_only_tokens", ff["bpe_approx_tokens"])
            grep_plus_full_tok = cmp_info.get(
                "grep_plus_full_files_tokens",
                cmp_info["full_files_plus_grep_tokens"],
            )
            saved_full_only = cmp_info.get(
                "saved_vs_full_files_only_tokens",
                full_only_tok - cmp_info["xqua_intel_total_tokens"],
            )
            saved_grep_plus_full = cmp_info.get(
                "saved_vs_grep_plus_full_files_tokens",
                cmp_info["saved_tokens"],
            )
            ratio_full_only = cmp_info.get("ratio_intel_over_full_files_only", "n/a")
            ratio_grep_plus_full = cmp_info.get(
                "ratio_intel_over_grep_plus_full_files",
                cmp_info["ratio_intel_over_full_files"],
            )
            lines.append(
                f"| `{nav['query']}` | {ff['utf8_bytes']} / {full_only_tok} | "
                f"{gg['utf8_bytes']} / {gg['bpe_approx_tokens']} | "
                f"{grep_plus_full_tok} | "
                f"{cmp_info['xqua_intel_total_tokens']} | "
                f"{saved_full_only} | {saved_grep_plus_full} | "
                f"{ratio_full_only} | {ratio_grep_plus_full} |"
            )
        lines.extend(
            [
                "",
                "- Note: `Full Files Only` compares `xqua intel` against reading the known defining file(s) directly; `Full Files + git grep` adds the `git grep` discovery output required when locating the symbol without an index.",
            ]
        )
        lines.extend(
            [
                "",
                "### Conservative Affected-Target Impact Queries",
                "",
                "| Changed File | Widened | Selected / Total Targets | Ratio | Impact JSON (B / tok) |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for imp in lookup["impact_queries"]:
            ic = imp["xqua_intel_impact"]["normalized_counts"]
            lines.append(
                f"| `{imp['file']}` | `{imp['widened']}` | "
                f"{imp['selected_targets']} / {imp['total_targets']} | "
                f"{imp['selected_over_total_ratio']} | "
                f"{ic['utf8_bytes']} / {ic['bpe_approx_tokens']} |"
            )
        lines.append("")

    pricing = doc.get("pricing") or {}
    if pricing.get("models"):
        lines.extend(
            [
                f"## Reference Input-Token Cost Projection (as of `{pricing['as_of']}`)",
                "",
                "| Model | USD / 1M Input Tok | Standing Context USD | Net Saved / 100 Failures vs `cargo` default (USD) | Lookup Suite Saved (USD) |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for m_name, m_info in sorted(pricing["models"].items()):
            f100 = (m_info.get("per_100_failures") or {}).get(
                "net_saved_vs_cargo_default_usd", "n/a"
            )
            lsav = (m_info.get("lookup_suite") or {}).get("saved_usd", "n/a")
            lines.append(
                f"| `{m_name}` | ${m_info['usd_per_1m_input_tokens']} | "
                f"${m_info['standing_context_usd']} | ${f100} | ${lsav} |"
            )
        lines.append("")

    rendered = "\n".join(lines).rstrip() + "\n"
    if chr(0x2014) in rendered:
        raise BenchCountsError("invariant violation: generated Markdown contains an em dash")
    return rendered


def resolve_live_xqua_bin():
    raw = os.environ.get("XQUA_BIN")
    exe_name = "xqua.exe" if platform.system() == "Windows" else "xqua"
    candidates = []
    if raw:
        candidates.append(Path(raw))
    candidates.append(REPO_ROOT / "target" / "release" / exe_name)
    which_hit = shutil.which("xqua")
    if which_hit:
        candidates.append(Path(which_hit))
    for cand in candidates:
        if cand.is_file() and os.access(str(cand), os.X_OK):
            return cand.resolve()
    return None


def build_arg_parser():
    parser = argparse.ArgumentParser(
        description="Deterministic machine-independent count benchmark suite (agent context, failures, code lookup)."
    )
    parser.add_argument(
        "--mode",
        choices=VALID_MODES,
        default="all",
        help="Suite slice to run: all (default), failures, or lookup",
    )
    parser.add_argument(
        "--repo",
        default=str(REPO_ROOT),
        help="Target repository path for code lookup and rules measurement (default: current repo root)",
    )
    parser.add_argument(
        "--budget-bytes",
        type=int,
        default=DEFAULT_BUDGET_BYTES,
        help=f"Context byte budget for xqua intel context (default: {DEFAULT_BUDGET_BYTES})",
    )
    parser.add_argument(
        "--out-json",
        default=None,
        help="Write O_EXCL JSON report to PATH",
    )
    parser.add_argument(
        "--out-md",
        default=None,
        help="Write O_EXCL zero-em-dash Markdown report to PATH",
    )
    parser.add_argument(
        "--verify-match",
        default=None,
        help="Compare deterministic count fields against OTHER_JSON and exit 0 on match, 1 on mismatch",
    )
    parser.add_argument(
        "--price-table-json",
        default=None,
        help="Optional JSON override for dated model USD / 1M input token pricing table",
    )
    parser.add_argument(
        "--toolchain",
        default=None,
        help="Rustup toolchain channel pinned into synthetic workspace (default: 1.97.1-<host_triple>)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Materialize and validate fixtures, standing context, pricing math, and report schema without requiring an installed xqua binary",
    )
    return parser


def run_bench_counts(argv=None, *, emit_stdout=True):
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if not (MIN_BUDGET_BYTES <= args.budget_bytes <= MAX_BUDGET_BYTES):
        raise BenchCountsError(
            f"--budget-bytes must be in {MIN_BUDGET_BYTES}..={MAX_BUDGET_BYTES}: {args.budget_bytes}"
        )

    price_table = load_price_table(args.price_table_json)
    started_at = utc_now_iso()

    xqua_bin = None
    xqua_has_hooks = False
    scratch_root = None
    if not args.dry_run:
        xqua_bin = resolve_live_xqua_bin()
        if xqua_bin is None:
            raise BenchCountsError(
                "xqua binary not found; set XQUA_BIN=/path/to/target/release/xqua or pass --dry-run"
            )
        try:
            xqua_has_hooks = bc.has_test_hooks(xqua_bin)
        except bc.BenchCommonError as exc:
            raise BenchCountsError(str(exc)) from exc
        if xqua_has_hooks:
            raise BenchCountsError(
                f"refusing benchmark binary containing XQUA_TEST_* hooks: {xqua_bin}"
            )
        if args.mode in ("all", "failures") and not shutil.which("cargo"):
            raise BenchCountsError("cargo binary not found on PATH for Part A failures")
        stamp = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')}-{os.getpid()}"
        scratch_root = Path.home().resolve() / ".cache" / f"xqua-counts-{stamp}"
        scratch_root.mkdir(parents=True, exist_ok=True)

    try:
        xqua_home = (scratch_root / "xqua_home") if scratch_root is not None else None
        if xqua_home is not None:
            xqua_home.mkdir(parents=True, exist_ok=True)

        standing_ctx = measure_standing_context(
            args.repo,
            dry_run=args.dry_run,
            xqua_bin=xqua_bin,
            xqua_home=xqua_home,
        )

        failures_part = None
        if args.mode in ("all", "failures"):
            failures_part = run_failures_part(
                standing_ctx,
                dry_run=args.dry_run,
                xqua_bin=xqua_bin,
                scratch_root=scratch_root,
                toolchain_channel=args.toolchain,
            )

        lookup_part = None
        if args.mode in ("all", "lookup"):
            lookup_part = run_lookup_part(
                args.repo,
                args.budget_bytes,
                dry_run=args.dry_run,
                xqua_bin=xqua_bin,
                xqua_home=xqua_home,
            )

        pricing = compute_pricing_report(
            price_table, standing_ctx, failures_part, lookup_part
        )
    finally:
        if scratch_root is not None:
            remove_tree_force(scratch_root)

    ended_at = utc_now_iso()
    doc = {
        "v": SUITE_VERSION,
        "suite": "bench-counts",
        "mode": args.mode,
        "dry_run": bool(args.dry_run),
        "budget_bytes": args.budget_bytes,
        "repo_path": str(Path(args.repo).resolve()),
        "started_at": started_at,
        "ended_at": ended_at,
        "host": {
            "os": platform.system(),
            "arch": platform.machine(),
            "python_version": platform.python_version(),
        },
        "xqua": {
            "bin": str(xqua_bin) if xqua_bin is not None else None,
            "has_test_hooks": xqua_has_hooks,
        },
        "standing_context": standing_ctx,
        "failures": failures_part,
        "lookup": lookup_part,
        "pricing": pricing,
    }
    md_text = render_markdown_report(doc)

    if args.out_json:
        write_exclusive_text(args.out_json, json.dumps(doc, sort_keys=True, indent=2) + "\n")
        if emit_stdout:
            print(f"bench_counts: results_json {args.out_json}")
    if args.out_md:
        write_exclusive_text(args.out_md, md_text)
        if emit_stdout:
            print(f"bench_counts: results_md {args.out_md}")
    if emit_stdout and not args.out_json and not args.out_md and not args.verify_match:
        print(json.dumps(doc, sort_keys=True, indent=2))

    if args.verify_match:
        matched, diffs = verify_counts_match(doc, args.verify_match)
        if matched:
            print(f"bench_counts: verify-match PASS ({args.verify_match})")
            return 0, doc
        print(
            f"bench_counts: verify-match MISMATCH ({len(diffs)} field differences vs {args.verify_match}):",
            file=sys.stderr,
        )
        for line in diffs[:25]:
            print(f"  - {line}", file=sys.stderr)
        return 1, doc

    return 0, doc


def main(argv=None):
    try:
        code, _ = run_bench_counts(argv if argv is not None else sys.argv[1:])
        return code
    except SystemExit as exc:
        if isinstance(exc.code, int):
            return 0 if exc.code == 0 else 2
        return 2
    except BenchCountsError as exc:
        print(f"bench_counts: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
