#!/usr/bin/env python3
"""Unit tests for shared Harness v2 helpers in scripts/bench/bench_common.py."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import bench_common as bc  # noqa: E402

EM_DASH = chr(0x2014)


class TestBenchCommon(unittest.TestCase):
    def test_unified_quiet_gate_thresholds_and_sleep(self):
        # Linux vmstat: idle=84 is NOT quiet; idle=85 with bo=100 IS quiet.
        busy_out = "procs\n 1 0 0 0 0 0 0 0 0 100 0 0 10 6 84 0\n"
        quiet_out = "procs\n 0 0 0 0 0 0 0 0 0 100 0 0 5 5 85 0\n"
        seq = [(0, busy_out), (0, quiet_out)]
        calls = []
        sleeps = []

        def fake_runner(argv):
            calls.append(argv)
            return seq[min(len(calls) - 1, len(seq) - 1)]

        sample = bc.wait_for_quiet_gate(
            os_name="Linux",
            max_attempts=5,
            sleep_secs=0.5,
            runner=fake_runner,
            sleep_fn=sleeps.append,
        )
        self.assertTrue(sample["quiet"])
        self.assertEqual(sample["idle"], 85)
        self.assertEqual(sample["attempts"], 2)
        self.assertEqual(sleeps, [0.5])

        # Windows CIM: idle=80 must NOT be quiet under unified threshold 85.
        win_busy = bc.check_quiet_once(
            os_name="Windows",
            runner=lambda _argv: (0, "80\n"),
        )
        self.assertFalse(win_busy["quiet"])
        self.assertEqual(win_busy["idle"], 80)

        win_quiet = bc.check_quiet_once(
            os_name="Windows",
            runner=lambda _argv: (0, "85\n"),
        )
        self.assertTrue(win_quiet["quiet"])

    def test_configure_home_daemon_fresh_and_existing(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "xh"
            cfg_path = Path(bc.configure_home_daemon(home, "off"))
            self.assertEqual(cfg_path.read_text(encoding="utf-8"), "[daemon]\nenabled = false\n")

            # Preserve unrelated sections when toggling daemon enabled.
            cfg_path.write_text(
                '[build]\nincremental = "auto"\n\n[daemon]\nidle_timeout_secs = 300\nenabled = true\n',
                encoding="utf-8",
            )
            bc.configure_home_daemon(home, "off")
            updated = cfg_path.read_text(encoding="utf-8")
            self.assertIn('[build]', updated)
            self.assertIn('incremental = "auto"', updated)
            self.assertIn('idle_timeout_secs = 300', updated)
            self.assertIn('enabled = false', updated)

    def test_validate_archive_dir_rejects_repo_and_home(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            home = Path(tmp) / "home"
            ext = Path(tmp) / "archive"
            repo.mkdir()
            home.mkdir()
            with self.assertRaises(bc.BenchCommonError):
                bc.validate_archive_dir(repo / "out", repo, xqua_home=home)
            with self.assertRaises(bc.BenchCommonError):
                bc.validate_archive_dir(home / "out", repo, xqua_home=home)
            self.assertEqual(
                bc.validate_archive_dir(ext, repo, xqua_home=home),
                os.path.abspath(str(ext)),
            )

    def test_write_failure_log_and_zero_em_dashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            lp = bc.write_failure_log(
                tmp, "ripgrep test_cold", ["xqua", "test"], 101, "ok tail", "FAILED: util"
            )
            self.assertTrue(lp and Path(lp).is_file())
            txt = Path(lp).read_text(encoding="utf-8")
            self.assertIn("exit_code: 101", txt)
            self.assertIn("FAILED: util", txt)
            self.assertNotIn(EM_DASH, (SCRIPT_DIR / "bench_common.py").read_text(encoding="utf-8"))

    def test_sanitize_env_vars_and_has_test_hooks(self):
        for required_var in (
            "RUSTC_WRAPPER",
            "RUSTC",
            "CI",
            "GITHUB_ACTIONS",
            "BUILDKITE",
            "GITLAB_CI",
            "CIRCLECI",
            "JENKINS_URL",
            "TF_BUILD",
        ):
            self.assertIn(required_var, bc.SANITIZE_ENV_VARS)
        self.assertEqual(bc.VALID_INCREMENTAL_MODES, ("off", "auto"))

        with tempfile.TemporaryDirectory() as tmp:
            clean_bin = Path(tmp) / "xqua-clean"
            hook_bin = Path(tmp) / "xqua-hooked"
            clean_bin.write_bytes(b"\x7fELF\x02release-binary-no-hooks\x00")
            hook_bin.write_bytes(b"\x7fELF\x02XQUA_TEST_FUTURE_NEW_HOOK\x00")
            self.assertFalse(bc.has_test_hooks(clean_bin))
            self.assertTrue(bc.has_test_hooks(hook_bin))

    def test_stats_and_compute_sample_spread(self):
        self.assertEqual(
            bc.compute_sample_spread([]),
            {
                "count": 0,
                "min_ms": None,
                "max_ms": None,
                "iqr_ms": None,
                "first_sample_ms": None,
                "first_over_median_ratio": None,
            },
        )
        # First sample (300) is preserved before sorting; median of [100,110,120,130,300] is 120.
        spread = bc.compute_sample_spread([300, 110, 100, 130, 120])
        self.assertEqual(spread["count"], 5)
        self.assertEqual(spread["min_ms"], 100)
        self.assertEqual(spread["max_ms"], 300)
        self.assertEqual(spread["first_sample_ms"], 300)
        self.assertEqual(spread["first_over_median_ratio"], "2.500")
        self.assertEqual(spread["iqr_ms"], 20)

    def test_extract_receipt_timings_v012(self):
        envelope = {
            "ok": True,
            "data": {
                "units": 4,
                "executed": 3,
                "io": {"fsyncs": 5, "dirs_read": 19},
                "receipt": {
                    "noop_ms": 14,
                    "coordinator_ms": 11,
                    "crates_check_ms": 2,
                    "crates_write_ms": 6,
                    "crates_wait_ms": 1,
                    "vendor_verify_ms": 9,
                    "io": {
                        "fsyncs": 3,
                        "flushes": 2,
                        "flush_ms": 4,
                        "dirs_read": 18,
                    },
                    "units": [
                        {
                            "unit": "fresh-lib 0.1.0 (lib)",
                            "kind": "lib",
                            "fresh": True,
                            "duration_ms": 0,
                        },
                        {
                            "unit": "slow-macro 0.1.0 (proc-macro)",
                            "kind": "proc-macro",
                            "fresh": False,
                            "duration_ms": 820,
                            "setup_ms": 12,
                            "finish_ms": 7,
                            "publish_ms": 5,
                        },
                        {
                            "unit": "core-lib 0.1.0 (lib)",
                            "kind": "lib",
                            "fresh": False,
                            "duration_ms": 410,
                            "setup_ms": 8,
                            "finish_ms": 3,
                        },
                        {
                            "unit": "app-bin 0.1.0 (bin)",
                            "kind": "bin",
                            "fresh": False,
                            "duration_ms": 190,
                            "setup_ms": 5,
                            "finish_ms": 2,
                            "publish_ms": 1,
                        },
                        {
                            "unit": "tiny-helper 0.1.0 (lib)",
                            "kind": "lib",
                            "fresh": False,
                            "duration_ms": 45,
                            "setup_ms": 2,
                        },
                    ],
                },
            },
        }
        timings = bc.extract_receipt_timings(envelope)
        self.assertEqual(timings["coordinator_ms"], 11)
        self.assertEqual(timings["crates_check_ms"], 2)
        self.assertEqual(timings["crates_write_ms"], 6)
        self.assertEqual(timings["crates_wait_ms"], 1)
        self.assertEqual(timings["vendor_verify_ms"], 9)
        self.assertEqual(timings["io_fsyncs"], 5)
        self.assertEqual(timings["receipt_io_fsyncs"], 3)
        self.assertEqual(timings["io_flushes"], 2)
        self.assertEqual(timings["io_flush_ms"], 4)
        self.assertEqual(timings["io_dirs_read"], 19)
        self.assertEqual(timings["unit_setup_ms_sum"], 27)
        self.assertEqual(timings["unit_finish_ms_sum"], 12)
        self.assertEqual(timings["unit_publish_ms_sum"], 6)
        self.assertEqual(len(timings["top_units"]), 3)
        self.assertEqual(
            [u["unit"] for u in timings["top_units"]],
            [
                "slow-macro 0.1.0 (proc-macro)",
                "core-lib 0.1.0 (lib)",
                "app-bin 0.1.0 (bin)",
            ],
        )

        # Also accepts inner `data` dict directly and handles warm no-op (0 executed).
        warm_data = {
            "io": {"fsyncs": 2, "dirs_read": 4},
            "receipt": {
                "noop_ms": 9,
                "coordinator_ms": 6,
                "io": {"fsyncs": 0, "flushes": 0, "flush_ms": 0, "dirs_read": 4},
                "units": [{"unit": "a 0.1.0 (lib)", "kind": "lib", "fresh": True, "duration_ms": 0}],
            },
        }
        warm_t = bc.extract_receipt_timings(warm_data)
        self.assertEqual(warm_t["unit_setup_ms_sum"], 0)
        self.assertEqual(warm_t["top_units"], [])

    def test_collect_host_metadata_fsync_probe_git_and_exclusive_writes(self):
        # Mocked AWS Nitro .metal Linux host metadata.
        files = {
            "/proc/cpuinfo": "model name\t: Intel Xeon Platinum 8488C\nflags\t\t: fpu sse4_2 avx2\n",
            "/proc/meminfo": "MemTotal:       131941396 kB\n",
            "/proc/version": "Linux version 6.8.0-aws\n",
            "/sys/class/dmi/id/sys_vendor": "Amazon EC2\n",
            "/sys/class/dmi/id/product_name": "c7i.metal-24xl\n",
            "/sys/class/dmi/id/board_vendor": "Amazon EC2\n",
            "/sys/class/dmi/id/bios_vendor": "Amazon EC2\n",
        }

        def fake_runner(argv):
            if argv[0] == "uname":
                return 0, "Linux ip-10-0-0-5 6.8.0-aws x86_64\n"
            if argv[0] == "stat":
                return 0, "ext2/ext3\n"
            if argv[:2] == ["systemd-detect-virt", "--container"]:
                return 1, "none\n"
            if argv[:2] == ["systemd-detect-virt", "--vm"]:
                return 1, "none\n"
            return 1, ""

        host = bc.collect_host_metadata(
            "/mnt/nvme/cache",
            os_name="Linux",
            arch="x86_64",
            nproc=96,
            runner=fake_runner,
            file_reader=lambda p: files.get(p, ""),
            path_exists_fn=lambda p: p == "/mnt/nvme/cache",
            env={},
        )
        self.assertTrue(host["bare_metal_linux"])
        self.assertEqual(host["virt_kind"], "none")
        self.assertEqual(host["dmi_product_name"], "c7i.metal-24xl")
        self.assertIn("release", host)
        self.assertIn("platform", host)
        self.assertIn("python_version", host)

        with tempfile.TemporaryDirectory() as tmp:
            probe = bc.fsync_probe(Path(tmp) / "probe.bin", samples=3)
            self.assertEqual(probe["n"], 3)
            self.assertGreaterEqual(probe["max_us"], probe["median_us"])
            self.assertFalse((Path(tmp) / "probe.bin").exists())

            out_json = Path(tmp) / "nested" / "artifact.json"
            bc.write_exclusive_json(out_json, {"ok": True, "v": 2}, indent=2)
            self.assertTrue(out_json.is_file())
            with self.assertRaises(bc.BenchCommonError):
                bc.write_exclusive_json(out_json, {"ok": False})

            repo_root = SCRIPT_DIR.parent.parent
            commit, dirty, diff_sha = bc.git_repo_state(repo_root)
            self.assertEqual(len(commit), 40)
            self.assertIsInstance(dirty, bool)
            self.assertEqual(len(diff_sha), 64)


if __name__ == "__main__":
    unittest.main()
