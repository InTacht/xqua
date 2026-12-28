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


if __name__ == "__main__":
    unittest.main()
