#!/usr/bin/env python3
"""Deterministic unit tests for scripts/bench/bench_oss.py and scripts/bench/bench_counts.py."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import bench_counts as bc  # noqa: E402
import bench_oss as bo  # noqa: E402

EM_DASH = chr(0x2014)


def run_python_script(script_name, args):
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    # Unset XQUA_HOME so subprocesses test default scratch path resolution cleanly.
    env.pop("XQUA_HOME", None)
    cmd = [
        sys.executable,
        "-B",
        "-I",
        str(SCRIPT_DIR / script_name),
        *args,
    ]
    return subprocess.run(cmd, env=env, capture_output=True, text=True)


class TestBenchOss(unittest.TestCase):
    def test_cli_defaults_and_smoke_reps(self):
        parser = bo.build_arg_parser()
        args_default = parser.parse_args(["--dry-run"])
        self.assertIsNone(args_default.projects)
        self.assertEqual(args_default.tools, "cargo,sccache,xqua")
        self.assertIsNone(args_default.reps)
        self.assertEqual(args_default.min_free_gb, 15.0)
        self.assertEqual(args_default.daemon, "off")
        self.assertFalse(args_default.no_tests)
        self.assertFalse(args_default.smoke)
        self.assertTrue(args_default.dry_run)

        doc_default, _, _ = bo.run_bench_oss(
            ["--dry-run"], free_disk_gb_override=80.0, emit_stdout=False
        )
        self.assertEqual(doc_default["reps"], 5)
        self.assertEqual(
            [p["name"] for p in doc_default["projects"]],
            ["hexyl", "ripgrep", "mdbook"],
        )
        self.assertEqual(len(doc_default["cases"]), 11)
        self.assertIn("test_cold", doc_default["cases"])
        self.assertIn("test_replay", doc_default["cases"])

        doc_smoke, _, _ = bo.run_bench_oss(
            ["--dry-run", "--smoke", "--no-tests", "--tools", "cargo,xqua,xqua-plain"],
            free_disk_gb_override=80.0,
            emit_stdout=False,
        )
        self.assertEqual(doc_smoke["reps"], 1)
        self.assertTrue(doc_smoke["smoke"])
        self.assertEqual(len(doc_smoke["cases"]), 9)
        self.assertNotIn("test_cold", doc_smoke["cases"])
        self.assertIn("xqua-plain", doc_smoke["tools"])

    def test_flow_60gb_free_disk_skip_rule(self):
        # Simulate a 30 GiB macOS Cloud VM: hexyl/ripgrep/mdbook run, flow skips cleanly.
        doc_30gb, _, _ = bo.run_bench_oss(
            ["--dry-run", "--projects", "hexyl,ripgrep,mdbook,flow", "--flow-rev", "v1.2.3"],
            free_disk_gb_override=30.0,
            emit_stdout=False,
        )
        by_name = {p["name"]: p for p in doc_30gb["projects"]}
        for allowed_name in ("hexyl", "ripgrep", "mdbook"):
            self.assertFalse(by_name[allowed_name]["skipped"])
            self.assertIsNone(by_name[allowed_name]["skipped_reason"])
            self.assertEqual(by_name[allowed_name]["required_free_gb"], 15.0)

        flow_entry = by_name["flow"]
        self.assertTrue(flow_entry["skipped"])
        self.assertEqual(flow_entry["skipped_reason"], "insufficient_free_disk")
        self.assertEqual(flow_entry["required_free_gb"], 60.0)
        self.assertEqual(flow_entry["available_free_gb"], 30.0)
        self.assertEqual(flow_entry["requested_rev"], "v1.2.3")

        # Simulate >= 65 GiB free disk: flow is allowed.
        doc_70gb, _, _ = bo.run_bench_oss(
            ["--dry-run", "--projects", "flow"],
            free_disk_gb_override=70.0,
            emit_stdout=False,
        )
        self.assertFalse(doc_70gb["projects"][0]["skipped"])

        # Simulate < 15 GiB free disk: even hexyl skips cleanly.
        doc_8gb, _, _ = bo.run_bench_oss(
            ["--dry-run", "--projects", "hexyl"],
            free_disk_gb_override=8.5,
            emit_stdout=False,
        )
        self.assertTrue(doc_8gb["projects"][0]["skipped"])
        self.assertEqual(doc_8gb["projects"][0]["skipped_reason"], "insufficient_free_disk")

    def test_sccache_xqua_and_cargo_env_fairness(self):
        noisy_base = {
            "PATH": "/usr/bin:/bin",
            "XQUA_HOME": "/bad/xqua",
            "RUSTC_WRAPPER": "/bad/wrapper",
            "RUSTC": "/bad/rustc",
            "SCCACHE_DIR": "/bad/sccache",
            "CARGO_INCREMENTAL": "1",
            "CARGO_TARGET_DIR": "/bad/target",
            "CARGO_BUILD_JOBS": "99",
            "CARGO_HOME": "/bad/cargo",
        }

        c_env = bo.build_cargo_env(noisy_base, "/iso/cargo")
        self.assertEqual(c_env["CARGO_HOME"], "/iso/cargo")
        self.assertEqual(c_env["CARGO_TERM_COLOR"], "never")
        for banned in (
            "XQUA_HOME",
            "RUSTC_WRAPPER",
            "RUSTC",
            "SCCACHE_DIR",
            "CARGO_INCREMENTAL",
            "CARGO_TARGET_DIR",
            "CARGO_BUILD_JOBS",
        ):
            self.assertNotIn(banned, c_env)

        sc_env = bo.build_sccache_env(noisy_base, "/iso/cargo", "/iso/sccache")
        self.assertEqual(sc_env["RUSTC_WRAPPER"], "sccache")
        self.assertEqual(sc_env["CARGO_INCREMENTAL"], "0")
        self.assertEqual(sc_env["SCCACHE_DIR"], "/iso/sccache")
        self.assertEqual(sc_env["SCCACHE_CACHE_SIZE"], "20G")
        self.assertEqual(sc_env["CARGO_HOME"], "/iso/cargo")
        self.assertNotIn("XQUA_HOME", sc_env)
        self.assertNotIn("RUSTC", sc_env)

        xq_off = bo.build_xqua_env(noisy_base, "/iso/xqua", daemon_mode="off")
        self.assertEqual(xq_off["XQUA_HOME"], "/iso/xqua")
        # Harness v2 disables xquad via [daemon] enabled = false in config.toml
        # so XQUA_NO_DAEMON=1 never leaks into child integration tests.
        self.assertNotIn("XQUA_NO_DAEMON", xq_off)
        for banned in ("RUSTC_WRAPPER", "RUSTC", "SCCACHE_DIR", "CARGO_HOME"):
            self.assertNotIn(banned, xq_off)

        xq_auto = bo.build_xqua_env(noisy_base, "/iso/xqua", daemon_mode="auto")
        self.assertNotIn("XQUA_NO_DAEMON", xq_auto)

    def test_fair_disk_accounting_with_hardlink_dedup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Cargo: two independent target directories (1000 + 1000 = 2000 bytes).
            c_t1 = root / "cargo_ws1" / "target"
            c_t2 = root / "cargo_ws2" / "target"
            c_t1.mkdir(parents=True)
            c_t2.mkdir(parents=True)
            (c_t1 / "liba.rlib").write_bytes(b"a" * 1000)
            (c_t2 / "liba.rlib").write_bytes(b"a" * 1000)
            c_disk = bo.compute_fair_disk_bytes("cargo", [c_t1, c_t2])
            self.assertEqual(c_disk["scope"], "target_dirs")
            self.assertEqual(c_disk["total_bytes"], 2000)

            # sccache: SCCACHE_DIR (1500) + two target dirs (800 + 800) = 3100 bytes.
            sc_dir = root / "sccache_dir"
            sc_t1 = root / "sc_ws1" / "target"
            sc_t2 = root / "sc_ws2" / "target"
            for d in (sc_dir, sc_t1, sc_t2):
                d.mkdir(parents=True)
            (sc_dir / "obj.cache").write_bytes(b"c" * 1500)
            (sc_t1 / "bin").write_bytes(b"b" * 800)
            (sc_t2 / "bin").write_bytes(b"b" * 800)
            sc_disk = bo.compute_fair_disk_bytes(
                "sccache", [sc_t1, sc_t2], sccache_dir=sc_dir
            )
            self.assertEqual(sc_disk["scope"], "sccache_dir_plus_target_dirs")
            self.assertEqual(sc_disk["total_bytes"], 3100)
            self.assertEqual(sc_disk["sccache_dir_bytes"], 1500)

            # xqua: XQUA_HOME/build (shared=900 + vendor=400) + uplifted hardlinks in ws1/ws2 target.
            xh = root / "xqua_home"
            (xh / "build" / "shared" / "u").mkdir(parents=True)
            (xh / "build" / "vendor" / "c").mkdir(parents=True)
            shared_art = xh / "build" / "shared" / "u" / "shared.rmeta"
            shared_art.write_bytes(b"s" * 900)
            (xh / "build" / "vendor" / "c" / "dep.rs").write_bytes(b"v" * 400)

            x_t1 = root / "x_ws1" / "target"
            x_t2 = root / "x_ws2" / "target"
            x_t1.mkdir(parents=True)
            x_t2.mkdir(parents=True)
            os.link(shared_art, x_t1 / "shared.rmeta")
            os.link(shared_art, x_t2 / "shared.rmeta")
            (x_t1 / "leaf.d").write_bytes(b"d" * 100)
            (x_t2 / "leaf.d").write_bytes(b"d" * 100)

            x_disk = bo.compute_fair_disk_bytes(
                "xqua", [x_t1, x_t2], xqua_home=xh
            )
            self.assertEqual(x_disk["scope"], "xqua_home_build_plus_target_dirs")
            # Physical unique bytes: 900 (shared once) + 400 (vendor) + 100 + 100 = 1500.
            self.assertEqual(x_disk["total_bytes"], 1500)
            self.assertEqual(x_disk["logical_bytes"], 900 * 3 + 400 + 200)
            self.assertEqual(x_disk["xqua_shared_bytes"], 900)
            self.assertEqual(x_disk["xqua_vendor_bytes"], 400)

    def test_cold_virgin_vs_cold_warm_vendor_split(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fetch_snap = root / "fetch_snap"
            (fetch_snap / "cas" / "blobs").mkdir(parents=True)
            (fetch_snap / "cas" / "blobs" / "b1").write_bytes(b"blob")
            (fetch_snap / "build" / "vendor" / "c").mkdir(parents=True)
            (fetch_snap / "build" / "vendor" / "c" / "stale").write_bytes(b"stale")

            xh = root / "xqua_home"
            bo.prepare_cold_virgin_xqua_home(xh, fetch_snap)
            self.assertTrue((xh / "cas" / "blobs" / "b1").is_file())
            self.assertFalse((xh / "build").exists())

            # Materialize post-fetch vendor crates + engine/shared artifacts, then reset warm-vendor.
            (xh / "build" / "vendor" / "c" / "serde-1").mkdir(parents=True)
            (xh / "build" / "vendor" / "c" / "serde-1" / "lib.rs").write_text("pub struct S;", encoding="utf-8")
            (xh / "build" / "shared" / "u").mkdir(parents=True)
            (xh / "build" / "shared" / "u" / "art").write_bytes(b"123")
            (xh / "build" / "shared" / "ledger").write_text("x", encoding="utf-8")
            (xh / "build" / "engine" / "dirs" / "ek1").mkdir(parents=True)
            (xh / "build" / "engine" / "owners").mkdir(parents=True)
            (xh / "build" / "engine" / "owners" / "ek1.json").write_text("{}", encoding="utf-8")

            bo.prepare_cold_warm_vendor_xqua_home(xh)
            self.assertTrue((xh / "build" / "vendor" / "c" / "serde-1" / "lib.rs").is_file())
            self.assertFalse((xh / "build" / "shared" / "u" / "art").exists())
            self.assertFalse((xh / "build" / "shared" / "ledger").exists())
            self.assertFalse((xh / "build" / "engine" / "dirs").exists())
            self.assertEqual(list((xh / "build" / "engine" / "owners").glob("*.json")), [])

            # Cargo virgin resets registry/src while keeping registry/cache tarballs.
            c_snap = root / "cargo_snap"
            (c_snap / "registry" / "cache").mkdir(parents=True)
            (c_snap / "registry" / "cache" / "a.crate").write_bytes(b"tar")
            (c_snap / "registry" / "src" / "unpacked").mkdir(parents=True)
            ch = root / "cargo_home"
            bo.prepare_cold_virgin_cargo_home(ch, c_snap)
            self.assertTrue((ch / "registry" / "cache" / "a.crate").is_file())
            self.assertFalse((ch / "registry" / "src").exists())

    def test_discover_edit_targets_and_causal_telemetry(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "rg_like"
            (ws / "crates" / "core").mkdir(parents=True)
            (ws / "crates" / "matcher" / "src").mkdir(parents=True)
            (ws / "crates" / "printer" / "src").mkdir(parents=True)
            (ws / "Cargo.toml").write_text(
                '[package]\nname = "rg"\nversion = "0.1.0"\n'
                '[[bin]]\nname = "rg"\npath = "crates/core/main.rs"\n'
                '[dependencies]\nmatcher = { path = "crates/matcher" }\n'
                'printer = { path = "crates/printer" }\n',
                encoding="utf-8",
            )
            (ws / "crates" / "core" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
            (ws / "crates" / "matcher" / "Cargo.toml").write_text(
                '[package]\nname = "matcher"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (ws / "crates" / "matcher" / "src" / "lib.rs").write_text("pub fn m() {}\n", encoding="utf-8")
            (ws / "crates" / "printer" / "Cargo.toml").write_text(
                '[package]\nname = "printer"\nversion = "0.1.0"\n'
                '[dependencies]\nmatcher = { path = "../matcher" }\n',
                encoding="utf-8",
            )
            (ws / "crates" / "printer" / "src" / "lib.rs").write_text("pub fn p() {}\n", encoding="utf-8")

            targets = bo.discover_edit_targets(ws)
            self.assertEqual(targets["top_file"], "crates/core/main.rs")
            self.assertEqual(targets["base_file"], "crates/matcher/src/lib.rs")

            # Also verify --local-dir + --name resolution with this workspace.
            specs = bo.resolve_project_specs(
                "hexyl",
                projects_explicit=False,
                local_dir=str(ws),
                local_name="rg-local",
            )
            self.assertEqual(len(specs), 1)
            self.assertEqual(specs[0]["name"], "rg-local")
            self.assertEqual(specs[0]["kind"], "local")

        sample_json = json.dumps(
            {
                "v": 1,
                "ok": True,
                "command": "build",
                "data": {
                    "executed": 2,
                    "fresh": 14,
                    "racy": 1,
                    "shared_hits": 12,
                    "executed_portable": 0,
                    "read_patch_mode": "off",
                    "read_patch_backend": "off",
                    "why_rerun": [{"unit": "rg", "reason": "input_changed"}],
                    "io": {"fsyncs": 3, "dirs_read": 9},
                    "receipt": {"vendor_verify_ms": 4, "io": {"fsyncs": 1}},
                },
            }
        )
        tel = bo.extract_causal_telemetry("xqua-plain", "edit_top_immediate", sample_json)
        self.assertTrue(tel["parse_ok"])
        self.assertEqual(tel["vendor_verify_ms"], 4)
        self.assertEqual(tel["io_fsyncs"], 3)
        self.assertEqual(tel["io"]["fsyncs"], 3)
        self.assertEqual(tel["executed"], 2)
        self.assertEqual(tel["racy"], 1)
        self.assertEqual(tel["shared_hits"], 12)
        self.assertEqual(len(tel["why_rerun"]), 1)

        cmd_plain = bo.tool_command_for_case("xqua-plain", "noop", 4, "/bin/xqua", causal_json=True)
        self.assertIn("--read-patch", cmd_plain)
        self.assertIn("off", cmd_plain)
        self.assertIn("--why-rerun", cmd_plain)

    def test_platform_and_scratch_path_guards(self):
        with self.assertRaises(bo.BenchOssError):
            bo.check_supported_platform("Darwin", "x86_64")
        bo.check_supported_platform("Darwin", "arm64")
        bo.check_supported_platform("Linux", "x86_64")
        bo.check_supported_platform("Windows", "AMD64")

        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            (fake_home / ".cache").mkdir(parents=True)
            (fake_home / ".xqua").mkdir(parents=True)

            ok_path = bo.validate_scratch_root(fake_home / ".cache" / "xqua-oss-1", home_dir=fake_home)
            self.assertEqual(ok_path.name, "xqua-oss-1")

            with self.assertRaises(bo.BenchOssError):
                bo.validate_scratch_root(fake_home / ".xqua", home_dir=fake_home)
            with self.assertRaises(bo.BenchOssError):
                bo.validate_scratch_root("/tmp/xqua-bad", home_dir=fake_home)
            with self.assertRaises(bo.BenchOssError):
                bo.validate_scratch_root(str(fake_home / ".cache" / ".." / ".xqua"), home_dir=fake_home)

    def test_cli_subprocess_dry_run_and_o_excl(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "oss-out"
            proc = run_python_script(
                "bench_oss.py",
                [
                    "--dry-run",
                    "--smoke",
                    "--projects",
                    "hexyl,flow",
                    "--tools",
                    "cargo,sccache,xqua,xqua-plain",
                    "--out-dir",
                    str(out_dir),
                ],
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            json_files = list(out_dir.glob("oss-bench-*.json"))
            md_files = list(out_dir.glob("oss-bench-*.md"))
            self.assertEqual(len(json_files), 1)
            self.assertEqual(len(md_files), 1)

            md_text = md_files[0].read_text(encoding="utf-8")
            json_text = json_files[0].read_text(encoding="utf-8")
            self.assertNotIn(EM_DASH, md_text)
            self.assertNotIn(EM_DASH, json_text)

            # Missing --out-dir without --dry-run must exit 2.
            proc_bad = run_python_script("bench_oss.py", ["--projects", "hexyl"])
            self.assertEqual(proc_bad.returncode, 2)

            # Invalid flag combinations (--local-dir without --name, unknown tool) must exit 2.
            proc_no_name = run_python_script(
                "bench_oss.py", ["--dry-run", "--local-dir", str(out_dir)]
            )
            self.assertEqual(proc_no_name.returncode, 2)
            proc_bad_tool = run_python_script(
                "bench_oss.py", ["--dry-run", "--tools", "cargo,unknown_tool"]
            )
            self.assertEqual(proc_bad_tool.returncode, 2)


class TestBenchCounts(unittest.TestCase):
    def test_all_10_planted_failure_generators(self):
        self.assertEqual(len(bc.FAILURE_SCENARIO_SPECS), 10)
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            baseline = bc.materialize_synthetic_workspace(ws)
            self.assertIn("Cargo.toml", baseline)
            self.assertIn("Cargo.lock", baseline)

            # Verify baseline has exact 35 + 35 = 70 downstream call sites to encode_slot.
            mid_src = (ws / "crates/engine_mid/src/lib.rs").read_text(encoding="utf-8")
            top_src = (ws / "crates/app_top/src/lib.rs").read_text(encoding="utf-8")
            self.assertEqual(mid_src.count("core_types::encode_slot("), 35)
            self.assertEqual(top_src.count("core_types::encode_slot("), 35)

            seen_ids = set()
            for spec in bc.FAILURE_SCENARIO_SPECS:
                sid = spec["id"]
                seen_ids.add(sid)
                rel_target = bc.apply_planted_failure(ws, sid)
                self.assertEqual(rel_target, spec["target_file"])
                mutated_text = (ws / rel_target).read_text(encoding="utf-8")
                self.assertNotEqual(
                    mutated_text,
                    baseline[rel_target],
                    f"scenario {sid} did not mutate {rel_target}",
                )

                if sid == "02_signature_cascade_70":
                    self.assertIn("pub fn encode_slot(slot: u32, epoch: u32) -> u64", mutated_text)
                    # Downstream crates retain all 70 single-arg calls.
                    self.assertEqual(
                        (ws / "crates/engine_mid/src/lib.rs").read_text(encoding="utf-8").count("core_types::encode_slot("),
                        35,
                    )
                    self.assertEqual(
                        (ws / "crates/app_top/src/lib.rs").read_text(encoding="utf-8").count("core_types::encode_slot("),
                        35,
                    )
                elif sid == "09_build_rs_failure":
                    self.assertIn("std::process::exit(1)", mutated_text)
                elif sid == "10_stale_cargo_lock":
                    self.assertIn('version = "0.2.0"', mutated_text)
                    self.assertIn('version = "0.1.0"', (ws / "Cargo.lock").read_text(encoding="utf-8"))

            self.assertEqual(len(seen_ids), 10)

    def test_standing_context_tax_and_break_even_math(self):
        sc = bc.measure_standing_context(bc.REPO_ROOT, dry_run=True)
        mcp = sc["mcp_tools_list"]
        rules = sc["rules_file"]
        comb = sc["combined_standing_tax"]

        self.assertEqual(mcp["tool_count"], 7)
        self.assertEqual(
            mcp["tool_names"],
            [
                "xqua_discover",
                "xqua_intel",
                "xqua_build",
                "xqua_fmt",
                "xqua_session",
                "xqua_gate",
                "xqua_workspace",
            ],
        )
        self.assertLessEqual(mcp["utf8_bytes"], bc.MAX_TOOLS_LIST_BYTES)
        self.assertGreater(mcp["utf8_bytes"], 2000)
        self.assertGreater(rules["utf8_bytes"], 200)
        self.assertEqual(comb["utf8_bytes"], rules["utf8_bytes"] + mcp["utf8_bytes"])
        self.assertEqual(
            comb["bpe_approx_tokens"],
            rules["bpe_approx_tokens"] + mcp["bpe_approx_tokens"],
        )

        # Positive savings break-even math.
        be_pos = bc.compute_break_even(1500, 300)
        self.assertEqual(be_pos["break_even_failures_ceil"], 5)
        self.assertEqual(be_pos["break_even_failures_exact"], "5.00")

        be_frac = bc.compute_break_even(1501, 300)
        self.assertEqual(be_frac["break_even_failures_ceil"], 6)
        self.assertEqual(be_frac["break_even_failures_exact"], "5.00")

        # Non-positive savings reported honestly as None.
        be_neg = bc.compute_break_even(1500, -12.5)
        self.assertIsNone(be_neg["break_even_failures_ceil"])
        self.assertIsNone(be_neg["break_even_failures_exact"])

    def test_verify_match_pass_and_mismatch_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_a_json = tmp_path / "machine_a.json"
            out_a_md = tmp_path / "machine_a.md"
            price_override = tmp_path / "prices.json"
            price_override.write_text(
                json.dumps(
                    {
                        "as_of": "2026-12-26",
                        "models": {"test_frontier_model": "4.50"},
                    }
                ),
                encoding="utf-8",
            )

            proc_a = run_python_script(
                "bench_counts.py",
                [
                    "--dry-run",
                    "--mode",
                    "all",
                    "--budget-bytes",
                    "4096",
                    "--price-table-json",
                    str(price_override),
                    "--out-json",
                    str(out_a_json),
                    "--out-md",
                    str(out_a_md),
                ],
            )
            self.assertEqual(proc_a.returncode, 0, proc_a.stderr)
            doc_a = json.loads(out_a_json.read_text(encoding="utf-8"))
            self.assertIn("test_frontier_model", doc_a["pricing"]["models"])
            self.assertEqual(doc_a["failures"]["scenario_count"], 10)
            self.assertGreaterEqual(len(doc_a["lookup"]["navigation_queries"]), 4)
            self.assertGreaterEqual(len(doc_a["lookup"]["impact_queries"]), 3)

            md_text = out_a_md.read_text(encoding="utf-8")
            self.assertNotIn(EM_DASH, md_text)

            # O_EXCL must refuse overwriting existing --out-json (exit code 2).
            proc_dup = run_python_script(
                "bench_counts.py",
                ["--dry-run", "--out-json", str(out_a_json)],
            )
            self.assertEqual(proc_dup.returncode, 2)

            # Mutate host/timestamp/path metadata to simulate a distinct OS/machine.
            simulated_other_machine = tmp_path / "machine_linux.json"
            doc_linux = json.loads(out_a_json.read_text(encoding="utf-8"))
            doc_linux["host"] = {
                "os": "Linux",
                "arch": "x86_64",
                "python_version": "3.11.9",
            }
            doc_linux["started_at"] = "2026-01-01T00:00:00Z"
            doc_linux["ended_at"] = "2026-01-01T00:01:00Z"
            doc_linux["repo_path"] = "/home/ubuntu/work/xqua"
            doc_linux["xqua"]["bin"] = "/home/ubuntu/work/xqua/target/release/xqua"
            simulated_other_machine.write_text(
                json.dumps(doc_linux, sort_keys=True, indent=2),
                encoding="utf-8",
            )

            proc_match = run_python_script(
                "bench_counts.py",
                [
                    "--dry-run",
                    "--mode",
                    "all",
                    "--budget-bytes",
                    "4096",
                    "--verify-match",
                    str(simulated_other_machine),
                ],
            )
            self.assertEqual(proc_match.returncode, 0, proc_match.stderr)
            self.assertIn("verify-match PASS", proc_match.stdout)

            # Mutate one deterministic count field -> must exit 1 on mismatch.
            tampered_path = tmp_path / "machine_tampered.json"
            doc_tampered = json.loads(simulated_other_machine.read_text(encoding="utf-8"))
            doc_tampered["standing_context"]["rules_file"]["utf8_bytes"] += 1
            tampered_path.write_text(
                json.dumps(doc_tampered, sort_keys=True, indent=2),
                encoding="utf-8",
            )

            proc_mismatch = run_python_script(
                "bench_counts.py",
                [
                    "--dry-run",
                    "--mode",
                    "all",
                    "--budget-bytes",
                    "4096",
                    "--verify-match",
                    str(tampered_path),
                ],
            )
            self.assertEqual(proc_mismatch.returncode, 1)
            self.assertIn("verify-match MISMATCH", proc_mismatch.stderr)

    def test_modes_custom_repo_and_bpe_tokenizer(self):
        self.assertEqual(bc.bpe_approx_tokens(""), 0)
        lf_sample = "error[E0308]: mismatched types\n  --> src/lib.rs:10:5\n   |     ^^^^^^^^^^^^^^^^\n"
        crlf_sample = lf_sample.replace("\n", "\r\n")
        self.assertEqual(
            bc.bpe_approx_tokens(lf_sample),
            bc.bpe_approx_tokens(crlf_sample),
        )
        # Coalesced underline bars should not explode into 1 token per caret.
        self.assertLessEqual(bc.bpe_approx_tokens("^" * 24), 4)

        with tempfile.TemporaryDirectory() as tmp:
            custom_repo = Path(tmp) / "mini_repo"
            (custom_repo / "src").mkdir(parents=True)
            (custom_repo / "Cargo.toml").write_text(
                '[package]\nname = "mini_repo"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (custom_repo / "src" / "lib.rs").write_text(
                "pub struct MiniState {\n    pub count: u32,\n}\n\n"
                "pub fn compute_mini(state: &MiniState) -> u32 {\n    state.count + 1\n}\n",
                encoding="utf-8",
            )
            out_lookup = Path(tmp) / "lookup_only.json"
            proc_lookup = run_python_script(
                "bench_counts.py",
                [
                    "--dry-run",
                    "--mode",
                    "lookup",
                    "--repo",
                    str(custom_repo),
                    "--budget-bytes",
                    "2048",
                    "--out-json",
                    str(out_lookup),
                ],
            )
            self.assertEqual(proc_lookup.returncode, 0, proc_lookup.stderr)
            doc_lookup = json.loads(out_lookup.read_text(encoding="utf-8"))
            self.assertIsNone(doc_lookup["failures"])
            self.assertIsNotNone(doc_lookup["lookup"])
            self.assertGreaterEqual(len(doc_lookup["lookup"]["navigation_queries"]), 1)

            out_fail = Path(tmp) / "failures_only.json"
            proc_fail = run_python_script(
                "bench_counts.py",
                [
                    "--dry-run",
                    "--mode",
                    "failures",
                    "--out-json",
                    str(out_fail),
                ],
            )
            self.assertEqual(proc_fail.returncode, 0, proc_fail.stderr)
            doc_fail = json.loads(out_fail.read_text(encoding="utf-8"))
            self.assertIsNotNone(doc_fail["failures"])
            self.assertIsNone(doc_fail["lookup"])

            # Out-of-bounds --budget-bytes must exit 2.
            proc_bad_budget = run_python_script(
                "bench_counts.py",
                ["--dry-run", "--budget-bytes", "512"],
            )
            self.assertEqual(proc_bad_budget.returncode, 2)


class TestWave0HarnessBugFixes(unittest.TestCase):
    def test_oss_ensure_toolchain_pin_and_color_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "proj"
            ws.mkdir()
            self.assertTrue(bo.ensure_toolchain_pin(ws, "1.97.1-aarch64-apple-darwin"))
            pin_text = (ws / "rust-toolchain.toml").read_text(encoding="utf-8")
            self.assertIn('channel = "1.97.1-aarch64-apple-darwin"', pin_text)
            # Existing pin must not be overwritten.
            self.assertFalse(bo.ensure_toolchain_pin(ws, "nightly"))
            self.assertIn('1.97.1-aarch64-apple-darwin', (ws / "rust-toolchain.toml").read_text(encoding="utf-8"))

            base = {"NO_COLOR": "1", "FORCE_COLOR": "0", "TERM": "dumb", "PATH": "/usr/bin"}
            c_env = bo.build_cargo_env(base, Path(tmp) / "ch", toolchain_channel="1.97.1-test")
            s_env = bo.build_sccache_env(
                base, Path(tmp) / "ch", Path(tmp) / "sc", toolchain_channel="1.97.1-test"
            )
            x_env = bo.build_xqua_env(base, Path(tmp) / "xh", toolchain_channel="1.97.1-test")
            for env in (c_env, s_env, x_env):
                self.assertNotIn("NO_COLOR", env)
                self.assertNotIn("FORCE_COLOR", env)
                self.assertEqual(env.get("RUSTUP_TOOLCHAIN"), "1.97.1-test")
                if os.name != "nt":
                    self.assertEqual(env.get("TERM"), "xterm-256color")

    def test_oss_failure_excerpt_preserves_failed_line_before_long_tail(self):
        long_tail = "\n".join(f"test ok_case_{i} ... ok" for i in range(150))
        combined = f"test regression_target ... FAILED\nthread 'main' panicked at src/lib.rs:9:1\n{long_tail}"
        excerpt = bo.extract_failure_excerpt(combined, max_tail_chars=800)
        self.assertIn("test regression_target ... FAILED", excerpt)
        self.assertIn("panicked at src/lib.rs:9:1", excerpt)
        self.assertIn("[tail]", excerpt)

    def test_oss_injected_edits_allow_missing_docs(self):
        src = (SCRIPT_DIR / "bench_oss.py").read_text(encoding="utf-8")
        self.assertNotIn("#[allow(dead_code)]\n", src)
        self.assertIn("#[allow(dead_code, missing_docs)]", src)

    def test_counts_synthetic_workspace_pins_toolchain(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "synthetic_ws"
            bc.materialize_synthetic_workspace(ws)
            bc._ensure_synthetic_toolchain_pin(ws, "1.97.1-x86_64-pc-windows-msvc")
            pin = ws / "rust-toolchain.toml"
            self.assertTrue(pin.is_file())
            self.assertIn('channel = "1.97.1-x86_64-pc-windows-msvc"', pin.read_text(encoding="utf-8"))


    def test_oss_v2_no_daemon_leak_and_noisy_markdown(self):
        env = bo.build_xqua_env({"XQUA_NO_DAEMON": "1"}, Path("/tmp/xh"), daemon_mode="off")
        self.assertNotIn("XQUA_NO_DAEMON", env)

        doc = {
            "v": 1,
            "suite": "oss-bench",
            "profile": "cloud-diagnostic",
            "dry_run": False,
            "smoke": False,
            "has_failures": True,
            "reps": 5,
            "jobs": 4,
            "daemon_mode": "off",
            "tools": ["cargo", "xqua"],
            "cases": ["test_cold", "test_replay"],
            "started_at": "2026-12-28T00:00:00Z",
            "ended_at": "2026-12-28T00:01:00Z",
            "host": {"os": "Windows", "arch": "AMD64", "nproc": 4},
            "projects": [
                {
                    "name": "ripgrep",
                    "kind": "preset",
                    "url": "https://example.invalid/rg",
                    "requested_rev": "14.1.1",
                    "resolved_commit": "abc",
                    "skipped": False,
                    "cases": {
                        "test_cold": {
                            "cargo": {"status": "ok", "median_ms": 900, "quiet_reps": 2, "total_reps": 5, "conclusive": False},
                            "xqua": {"status": "failed", "median_ms": None, "ratio_over_cargo": None},
                        },
                        "test_replay": {
                            "cargo": {"status": "ok", "median_ms": 300, "quiet_reps": 5, "total_reps": 5, "conclusive": True},
                            "xqua": {"status": "skipped", "reason": "depends_on_failed:test_cold", "median_ms": None, "ratio_over_cargo": None},
                        },
                    },
                }
            ],
        }
        md = bo.render_markdown_report(doc)
        self.assertIn("900 (noisy: 2/5)", md)
        self.assertIn("| FAIL |", md)
        self.assertIn("| SKIP |", md)
        self.assertNotIn(EM_DASH, md)


class TestZeroEmDashes(unittest.TestCase):
    def test_owned_files_contain_zero_em_dashes(self):
        owned = (
            SCRIPT_DIR / "bench_oss.py",
            SCRIPT_DIR / "bench_counts.py",
            SCRIPT_DIR / "test_oss_and_counts.py",
        )
        for path in owned:
            self.assertTrue(path.is_file(), f"missing file: {path}")
            content = path.read_text(encoding="utf-8")
            self.assertNotIn(EM_DASH, content, f"em dash found in {path}")


if __name__ == "__main__":
    unittest.main()
