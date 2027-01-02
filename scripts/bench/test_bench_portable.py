#!/usr/bin/env python3
"""Deterministic unit tests for bench_portable.py and compare_os.py."""

import sys

sys.dont_write_bytecode = True

import json  # noqa: E402
import os  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402
import unittest  # noqa: E402

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import bench_portable as bp  # noqa: E402
import compare_os as co  # noqa: E402

EM_DASH = chr(0x2014)


def _non_tmp_tempdir():
    """Return a TemporaryDirectory outside /tmp so validate_xqua_home accepts it on Linux."""
    cache_root = os.path.join(os.path.expanduser("~"), ".cache")
    os.makedirs(cache_root, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="xqua-portable-test-", dir=cache_root)


def _sample_v2_artifact(
    *,
    os_name="Linux",
    arch="x86_64",
    cpu_model="AMD EPYC 9654",
    nproc=16,
    mem_bytes=68719476736,
    fs_type="ext4",
    virt_kind="none",
    bare_metal_linux=True,
    publishable=True,
    publishable_reasons=None,
    s0_xqua=11000,
    s0_cargo=10800,
    include_extra=False,
    extra_windows_skip=False,
    extra_host_fields=None,
):
    reasons = list(publishable_reasons) if publishable_reasons is not None else []
    host = {
        "os": os_name,
        "arch": arch,
        "uname": f"{os_name} host {arch}",
        "cpu_model": cpu_model,
        "nproc": nproc,
        "mem_bytes": mem_bytes,
        "fs_type": fs_type,
        "wsl": False,
        "container": False,
        "virt_kind": virt_kind,
        "bare_metal_linux": bare_metal_linux,
    }
    if extra_host_fields:
        host.update(extra_host_fields)

    s0_verdict = "PASS" if s0_xqua * 100 <= s0_cargo * 115 else "FAIL"
    doc = {
        "v": 2,
        "suite": "promote-bench",
        "daemon_mode": "off",
        "commit": "a" * 40,
        "dirty": False,
        "diff_sha256": "b" * 64,
        "corpus_commit": "c" * 40,
        "runs": 10,
        "min_quiet": 8,
        "worktrees": 3,
        "jobs": 4,
        "smoke": False,
        "started_at": "2026-12-26T18:00:00Z",
        "ended_at": "2026-12-26T18:20:00Z",
        "host": host,
        "toolchain": {
            "channel": f"1.97.1-{arch}-unknown",
            "rustc_vv": "rustc 1.97.1",
            "cargo_v": "cargo 1.97.1",
            "clippy_driver_v": "clippy 0.1.97",
        },
        "xqua": {
            "bin": "/opt/xqua/target/release/xqua",
            "version": "xqua 0.11.0",
            "sha256": "d" * 64,
            "is_release_path": True,
            "has_test_hooks": False,
        },
        "disk_gate_us": 5000,
        "fsync_probe": {
            "before": {"n": 50, "median_us": 380, "p90_us": 540, "max_us": 980},
            "after": {"n": 50, "median_us": 395, "p90_us": 560, "max_us": 1020},
        },
        "publishable": publishable,
        "publishable_reasons": reasons,
        "scenarios": {
            "S0": {
                "kind": "measured",
                "judged_on": "quiet",
                "bar": "xqua <= 1.15 x cargo",
                "verdict": s0_verdict,
                "conclusive": True,
                "quiet_pairs": 10,
                "total_pairs": 10,
                "xqua_median_ms": s0_xqua,
                "cargo_median_ms": s0_cargo,
                "xqua_p90_ms": s0_xqua + 250,
                "cargo_p90_ms": s0_cargo + 300,
                "ratio_xqua_over_cargo": bp.fmt_ratio(s0_xqua, s0_cargo),
                "speedup_x": bp.fmt_ratio(s0_cargo, s0_xqua),
                "semantic_checks": {"passed": 10, "failed": 0, "failures": []},
                "pairs": [],
            },
            "S1": {
                "kind": "measured",
                "judged_on": "quiet",
                "bar": "reported",
                "verdict": "REPORTED",
                "conclusive": True,
                "quiet_pairs": 10,
                "total_pairs": 10,
                "xqua_median_ms": 4800,
                "cargo_median_ms": 21600,
                "xqua_p90_ms": 5100,
                "cargo_p90_ms": 22300,
                "ratio_xqua_over_cargo": "0.222",
                "speedup_x": "4.500",
                "worktrees": 3,
                "disk_bytes": {
                    "scope": "W_built_worktrees",
                    "xqua_total": 420000000,
                    "cargo_total": 1260000000,
                    "ratio_xqua_over_cargo": "0.333",
                },
                "semantic_checks": {"passed": 10, "failed": 0, "failures": []},
                "pairs": [],
            },
            "S5": {
                "kind": "derived_proxy",
                "verdict": "DERIVED",
                "conclusive": True,
                "xqua_ci_minutes_per_100_prs": "12.500",
                "cargo_ci_minutes_per_100_prs": "66.500",
                "saved_ci_minutes_per_100_prs": "54.000",
                "xqua_usd_per_100_prs": "0.1000",
                "cargo_usd_per_100_prs": "0.5320",
                "saved_usd_per_100_prs": "0.4320",
                "speedup_x": "5.320",
            },
        },
        "store_bytes": 210000000,
        "pack_bytes": 45000000,
        "raw_dir": "/home/runner/.cache/xqua-bench/promote/runs/1",
    }

    if include_extra:
        s6_pairs = [
            {
                "scenario": "S6",
                "pair_index": i,
                "xqua_ms": 420,
                "cargo_ms": 8400,
                "first": "xqua" if i % 2 == 1 else "cargo",
                "quiet": True,
                "idle": 94,
                "bo": 50,
                "semantic_ok": True,
                "semantic_detail": {
                    "suites": 24,
                    "suites_executed": 0 if not extra_windows_skip else 24,
                    "suites_replayed_verified": 24 if os_name == "Linux" else 0,
                    "suites_replayed_confined": 24 if os_name == "Darwin" else 0,
                    "replayed_suites": 0 if extra_windows_skip else 24,
                    "replay_supported": not extra_windows_skip,
                    "io_fsyncs": 2,
                },
            }
            for i in range(1, 9)
        ]
        s7_pairs = [
            {
                "scenario": "S7",
                "pair_index": i,
                "xqua_ms": 7900,
                "cargo_ms": 8300,
                "first": "xqua" if i % 2 == 1 else "cargo",
                "quiet": True,
                "idle": 93,
                "bo": 80,
                "semantic_ok": True,
                "semantic_detail": {
                    "suites": 24,
                    "suites_executed": 24,
                    "replayed_suites": 0,
                    "io_fsyncs": 6,
                },
            }
            for i in range(1, 9)
        ]
        s9_records = {}
        for sb in ("off", "auto", "require"):
            if extra_windows_skip and sb == "require":
                continue
            for rp in ("off", "auto"):
                ckey = bp.s9_cell_key(sb, rp)
                base_c = 10000 + (300 if sb != "off" else 0) + (200 if rp != "off" else 0)
                base_w = 55 + (5 if sb != "off" else 0) + (4 if rp != "off" else 0)
                s9_records[ckey] = {
                    "cold": [
                        {
                            "xqua_ms": base_c,
                            "quiet": True,
                            "io_fsyncs": 12,
                            "read_patch_backend": "unsupported" if extra_windows_skip else "seccomp-trace-v1",
                            "semantic_ok": True,
                            "semantic_detail": {"executed": 27},
                        }
                        for _ in range(8)
                    ],
                    "warm": [
                        {
                            "xqua_ms": base_w,
                            "quiet": True,
                            "io_fsyncs": 2,
                            "read_patch_backend": "unsupported" if extra_windows_skip else "seccomp-trace-v1",
                            "semantic_ok": True,
                            "semantic_detail": {"executed": 0},
                        }
                        for _ in range(8)
                    ],
                }
        doc["extra_scenarios"] = {
            "S6": bp.summarize_s6(s6_pairs, 8),
            "S7": bp.summarize_s7(s7_pairs, 8),
            "S9": bp.summarize_s9(
                s9_records, 8, os_name="Windows" if extra_windows_skip else os_name
            ),
        }
    return doc


class TestBenchPortableCliAndGuards(unittest.TestCase):
    def test_cli_defaults_and_flags(self):
        parser = bp.build_arg_parser()
        args = parser.parse_args([])
        opts = bp.resolve_and_validate_options(args, nproc=8)
        self.assertEqual(opts["suite"], "promote")
        self.assertEqual(opts["scenarios"], ["S0", "S1", "S2", "S3", "S4a", "S4b", "S5"])
        self.assertEqual(opts["runs"], 10)
        self.assertEqual(opts["min_quiet"], 8)
        self.assertEqual(opts["worktrees"], 3)
        self.assertEqual(opts["daemon"], "off")
        self.assertEqual(str(opts["ci_rate"]), "0.008")
        self.assertFalse(opts["setup_only"])
        self.assertFalse(opts["smoke"])
        self.assertFalse(opts["dry_run"])
        self.assertFalse(opts["require_publishable"])
        self.assertFalse(opts["allow_target_loss"])

        # Smoke mode lowers floors and defaults cleanly, and accepts S6,S7,S9.
        args_smoke = parser.parse_args(
            [
                "--suite",
                "promote",
                "--scenarios",
                "S0,S6,S7,S9",
                "--smoke",
                "--daemon",
                "auto",
                "--toolchain",
                "1.97.1-aarch64-apple-darwin",
                "--require-publishable",
                "--allow-target-loss",
                "--jobs",
                "2",
            ]
        )
        opts_smoke = bp.resolve_and_validate_options(args_smoke, nproc=8)
        self.assertEqual(opts_smoke["scenarios"], ["S0", "S6", "S7", "S9"])
        self.assertEqual(opts_smoke["runs"], 2)
        self.assertEqual(opts_smoke["min_quiet"], 1)
        self.assertEqual(opts_smoke["worktrees"], 2)
        self.assertEqual(opts_smoke["daemon"], "auto")
        self.assertEqual(opts_smoke["toolchain"], "1.97.1-aarch64-apple-darwin")
        self.assertTrue(opts_smoke["require_publishable"])
        self.assertTrue(opts_smoke["allow_target_loss"])

        # Invalid scenario, workload, or worktree range rejected.
        with self.assertRaises(bp.PortableBenchError):
            bp.resolve_and_validate_options(parser.parse_args(["--scenarios", "S0,S99"]), nproc=8)
        with self.assertRaises(bp.PortableBenchError):
            bp.resolve_and_validate_options(
                parser.parse_args(["--suite", "bench", "--workloads", "bad-workload"]), nproc=8
            )
        with self.assertRaises(bp.PortableBenchError):
            bp.resolve_and_validate_options(parser.parse_args(["--worktrees", "9"]), nproc=8)
        with self.assertRaises(bp.PortableBenchError):
            bp.resolve_and_validate_options(
                parser.parse_args(["--runs", "10", "--min-quiet", "11"]), nproc=8
            )

    def test_intel_macos_refused_with_exit_2(self):
        with self.assertRaises(bp.PortableBenchError) as ctx:
            bp.check_platform("Darwin", "x86_64")
        self.assertIn(
            "conformance.platform_unsupported: xqua supports macOS arm64 only",
            str(ctx.exception),
        )

        # Supported platforms pass.
        self.assertEqual(bp.check_platform("Darwin", "arm64"), ("Darwin", "arm64"))
        self.assertEqual(bp.check_platform("Linux", "x86_64"), ("Linux", "x86_64"))
        self.assertEqual(bp.check_platform("Linux", "aarch64"), ("Linux", "aarch64"))
        self.assertEqual(bp.check_platform("Windows", "AMD64"), ("Windows", "AMD64"))

    def test_xqua_home_guards_unix_and_windows(self):
        # Unix valid paths
        u_home = "/Users/alice"
        u_env = {"HOME": u_home, "TMPDIR": "/var/folders/zz/tmp"}
        self.assertEqual(
            bp.validate_xqua_home(
                "/Users/alice/.cache/xqua-bench-01",
                home_dir=u_home,
                os_name="Darwin",
                env=u_env,
            ),
            "/Users/alice/.cache/xqua-bench-01",
        )
        self.assertEqual(
            bp.validate_xqua_home(
                "/Users/alice/.xqua-e2e/promote-run",
                home_dir=u_home,
                os_name="Linux",
                env=u_env,
            ),
            "/Users/alice/.xqua-e2e/promote-run",
        )

        # Unix rejected paths (/tmp, TMPDIR, ~/.xqua, bare .cache/xqua-, ..)
        for bad_unix in (
            "",
            "/tmp/xqua-bench",
            "/private/tmp/xqua-bench",
            "/var/folders/zz/tmp/xqua-bench",
            "/Users/alice/.xqua",
            "/Users/alice/.xqua/cas",
            "/Users/alice/.cache/xqua-",
            "/Users/alice/.cache/other",
            "/Users/alice/.xqua-e2e",
            "/Users/alice/.cache/xqua-bench/../xqua",
            "relative/.cache/xqua-bench",
        ):
            with self.assertRaises(bp.PortableBenchError, msg=f"expected rejection for {bad_unix!r}"):
                bp.validate_xqua_home(
                    bad_unix, home_dir=u_home, os_name="Linux", env=u_env
                )

        # Windows valid paths
        w_home = r"C:\Users\Runner"
        w_env = {
            "USERPROFILE": w_home,
            "TEMP": r"C:\Users\Runner\AppData\Local\Temp",
            "TMP": r"C:\Users\Runner\AppData\Local\Temp",
        }
        self.assertEqual(
            bp.validate_xqua_home(
                r"c:\users\runner\.cache\xqua-bench",
                home_dir=w_home,
                os_name="Windows",
                env=w_env,
            ).lower(),
            r"c:\users\runner\.cache\xqua-bench",
        )
        self.assertEqual(
            bp.validate_xqua_home(
                r"C:\Users\Runner\.xqua-e2e\run1",
                home_dir=w_home,
                os_name="Windows",
                env=w_env,
            ),
            r"C:\Users\Runner\.xqua-e2e\run1",
        )

        # Windows rejected paths (%TEMP%, ~/.xqua, .., /tmp)
        for bad_win in (
            r"C:\Users\Runner\AppData\Local\Temp\xqua-bench",
            r"C:\Windows\Temp\xqua-bench",
            r"C:\Temp\xqua-bench",
            r"C:\Users\Runner\.xqua",
            r"C:\Users\Runner\.xqua\build",
            r"C:\Users\Runner\.cache\xqua-",
            r"C:\Users\Runner\.xqua-e2e",
            r"C:\Users\Runner\.cache\xqua-bench\..\bad",
        ):
            with self.assertRaises(bp.PortableBenchError, msg=f"expected rejection for {bad_win!r}"):
                bp.validate_xqua_home(
                    bad_win, home_dir=w_home, os_name="Windows", env=w_env
                )

    def test_xqua_bin_release_and_test_hook_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            rel_dir = os.path.join(tmp, "target", "release")
            dbg_dir = os.path.join(tmp, "target", "debug")
            os.makedirs(rel_dir)
            os.makedirs(dbg_dir)

            clean_bin = os.path.join(rel_dir, "xqua")
            with open(clean_bin, "wb") as f:
                f.write(b"\x7fELF-clean-release-binary\n")
            os.chmod(clean_bin, stat.S_IRWXU)
            resolved = bp.validate_xqua_bin(clean_bin, os_name="Linux", check_exists=True)
            self.assertEqual(resolved, os.path.realpath(clean_bin))

            # Debug path rejected.
            dbg_bin = os.path.join(dbg_dir, "xqua")
            with open(dbg_bin, "wb") as f:
                f.write(b"\x7fELF-debug\n")
            os.chmod(dbg_bin, stat.S_IRWXU)
            with self.assertRaises(bp.PortableBenchError):
                bp.validate_xqua_bin(dbg_bin, os_name="Linux", check_exists=True)

            # Tainted release binary containing XQUA_TEST_* hook rejected.
            tainted_bin = os.path.join(rel_dir, "xqua")
            with open(tainted_bin, "wb") as f:
                f.write(b"header\x00XQUA_TEST_RESULT_WINDOW_MS\x00footer")
            os.chmod(tainted_bin, stat.S_IRWXU)
            with self.assertRaises(bp.PortableBenchError) as ctx:
                bp.validate_xqua_bin(tainted_bin, os_name="Linux", check_exists=True)
            self.assertIn("XQUA_TEST_RESULT_WINDOW_MS", str(ctx.exception))

            # Windows path shape check (check_exists=False).
            win_ok = bp.validate_xqua_bin(
                r"C:\repo\xqua\target\release\xqua.exe",
                os_name="Windows",
                check_exists=False,
            )
            self.assertTrue(win_ok.endswith("xqua.exe"))


class TestCrossOsMetadataProbesAndQuietGate(unittest.TestCase):
    def test_mocked_host_metadata_linux_metal_vs_ec2_vm(self):
        files_metal = {
            "/proc/cpuinfo": "model name\t: Intel(R) Xeon(R) Platinum 8488C\nflags\t\t: fpu sse4_2 avx2\n",
            "/proc/meminfo": "MemTotal:       196608000 kB\n",
            "/proc/version": "Linux version 6.8.0-aws (gcc)\n",
            "/sys/class/dmi/id/sys_vendor": "Amazon EC2\n",
            "/sys/class/dmi/id/product_name": "c7i.metal-24xl\n",
            "/sys/class/dmi/id/board_vendor": "Amazon EC2\n",
            "/sys/class/dmi/id/bios_vendor": "Amazon EC2\n",
        }

        def runner_metal(args, **_kw):
            if args[:2] == ["uname", "-a"]:
                return 0, "Linux ip-10-0-0-5 6.8.0-aws x86_64"
            if args[:3] == ["stat", "-f", "-c"]:
                return 0, "ext2/ext3"
            if args == ["systemd-detect-virt", "--container"]:
                return 1, "none"
            if args == ["systemd-detect-virt", "--vm"]:
                return 1, "none"
            return 1, ""

        host_metal = bp.collect_host_metadata(
            "/home/ubuntu/.cache/xqua-bench",
            os_name="Linux",
            arch="x86_64",
            nproc=96,
            runner=runner_metal,
            file_reader=lambda p: files_metal.get(p, ""),
            path_exists_fn=lambda _p: False,
            env={},
        )
        self.assertEqual(host_metal["virt_kind"], "none")
        self.assertTrue(host_metal["bare_metal_linux"])
        self.assertEqual(host_metal["dmi_product_name"], "c7i.metal-24xl")
        self.assertEqual(host_metal["mem_bytes"], 196608000 * 1024)

        # Non-.metal EC2 instance is classified as amazon_ec2 (virtualized).
        files_vm = dict(files_metal)
        files_vm["/sys/class/dmi/id/product_name"] = "c7i.2xlarge\n"
        host_vm = bp.collect_host_metadata(
            "/home/ubuntu/.cache/xqua-bench",
            os_name="Linux",
            arch="x86_64",
            nproc=8,
            runner=runner_metal,
            file_reader=lambda p: files_vm.get(p, ""),
            path_exists_fn=lambda _p: False,
            env={},
        )
        self.assertEqual(host_vm["virt_kind"], "amazon_ec2")
        self.assertFalse(host_vm["bare_metal_linux"])

    def test_mocked_host_metadata_macos_arm64_apfs(self):
        def runner_mac(args, **_kw):
            cmd = " ".join(args)
            if cmd == "uname -a":
                return 0, "Darwin mac-mini 24.1.0 arm64"
            if cmd == "sysctl -n machdep.cpu.brand_string":
                return 0, "Apple M4"
            if cmd == "sysctl -n hw.memsize":
                return 0, str(16 * 1024 ** 3)
            if cmd == "mount":
                return 0, (
                    "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)\n"
                    "/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse)\n"
                )
            if cmd == "sysctl -n kern.hv_vmm_present":
                return 0, "1"
            return 1, ""

        host_mac = bp.collect_host_metadata(
            "/Users/ec2-user/.cache/xqua-bench",
            os_name="Darwin",
            arch="arm64",
            nproc=10,
            runner=runner_mac,
            env={},
        )
        self.assertEqual(host_mac["os"], "Darwin")
        self.assertEqual(host_mac["arch"], "arm64")
        self.assertEqual(host_mac["cpu_model"], "Apple M4")
        self.assertEqual(host_mac["fs_type"], "apfs")
        self.assertTrue(host_mac["apfs"])
        self.assertEqual(host_mac["virt_kind"], "apple_hv")
        self.assertFalse(host_mac["bare_metal_linux"])
        self.assertEqual(host_mac["sandbox_backend"], "seatbelt")

    def test_mocked_host_metadata_windows_ntfs_defender_and_atlmfc(self):
        def runner_win(args, **_kw):
            joined = " ".join(args)
            if "Win32_Processor" in joined:
                return 0, json.dumps(
                    {
                        "cpu": "AMD EPYC 7R13 Processor",
                        "mem": 34359738368,
                        "model": "c6a.2xlarge",
                        "mfg": "Amazon EC2",
                        "hv": True,
                        "fs": "NTFS",
                        "ver": "Microsoft Windows NT 10.0.20348.0",
                    }
                )
            if "Get-MpPreference" in joined:
                return 0, json.dumps(
                    {
                        "DisableRealtimeMonitoring": False,
                        "ExclusionPath": [r"C:\Users\Administrator\.cache"],
                    }
                )
            return 1, ""

        host_win = bp.collect_host_metadata(
            r"C:\Users\Administrator\.cache\xqua-bench",
            os_name="Windows",
            arch="AMD64",
            nproc=8,
            runner=runner_win,
            path_exists_fn=lambda _p: False,
            glob_fn=lambda _pat: [],
            env={},
        )
        self.assertEqual(host_win["os"], "Windows")
        self.assertEqual(host_win["fs_type"], "NTFS")
        self.assertTrue(host_win["ntfs"])
        self.assertEqual(host_win["virt_kind"], "amazon_ec2")
        self.assertEqual(host_win["sandbox_backend"], "windows-restricted-v2")
        self.assertEqual(host_win["windows_defender"]["status"], "probed")
        self.assertTrue(host_win["windows_defender"]["realtime_protection_enabled"])
        self.assertTrue(host_win["windows_defender"]["xqua_home_excluded"])
        self.assertFalse(host_win["windows_atlmfc"]["present"])

    def test_quiet_gates_and_toolchain_resolution(self):
        vmstat_txt = (
            "procs -----------memory---------- ---swap-- -----io---- -system-- ------cpu-----\n"
            " r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st\n"
            " 0  0      0 123456   2000  90000    0    0     4   120  100  200  3  1 96  0  0\n"
        )
        q_lin = bp.check_quiet_once(
            os_name="Linux", runner=lambda _a, **_k: (0, vmstat_txt)
        )
        self.assertTrue(q_lin["quiet"])
        self.assertEqual(q_lin["idle"], 96)
        self.assertEqual(q_lin["bo"], 120)
        self.assertEqual(q_lin["quiet_source"], "linux_vmstat")

        iostat_txt = (
            "              disk0               cpu    load average\n"
            "    KB/t  tps  MB/s     us sy id   1m   5m   15m\n"
            "   18.42   12  0.22      4  2 94  0.42 0.38 0.35\n"
            "    4.00    2  0.01      2  1 97  0.40 0.38 0.35\n"
        )
        q_mac = bp.check_quiet_once(
            os_name="Darwin", runner=lambda _a, **_k: (0, iostat_txt)
        )
        self.assertTrue(q_mac["quiet"])
        self.assertEqual(q_mac["idle"], 97)
        self.assertEqual(q_mac["quiet_source"], "macos_iostat")

        q_win = bp.check_quiet_once(
            os_name="Windows", runner=lambda _a, **_k: (0, "91\n")
        )
        self.assertTrue(q_win["quiet"])
        self.assertEqual(q_win["idle"], 91)
        self.assertEqual(q_win["quiet_source"], "windows_cim_processor")

        q_fallback = bp.check_quiet_once(
            os_name="Windows", runner=lambda _a, **_k: (127, "")
        )
        self.assertEqual(q_fallback["quiet_source"], "unavailable")

        tc = bp.resolve_toolchain(
            None,
            os_name="Darwin",
            arch="arm64",
            runner=lambda _a, **_k: (0, "rustc 1.97.1\nhost: aarch64-apple-darwin\n"),
        )
        self.assertEqual(tc, "1.97.1-aarch64-apple-darwin")


class TestExtraScenariosDryRunAndCompareOs(unittest.TestCase):
    def test_s6_s7_s9_summarization_and_allow_target_loss(self):
        doc = _sample_v2_artifact(
            os_name="Windows",
            arch="AMD64",
            fs_type="NTFS",
            virt_kind="amazon_ec2",
            bare_metal_linux=False,
            publishable=False,
            publishable_reasons=["host_not_linux", "host_virtualized"],
            include_extra=True,
            extra_windows_skip=True,
        )
        s6 = doc["extra_scenarios"]["S6"]
        s7 = doc["extra_scenarios"]["S7"]
        s9 = doc["extra_scenarios"]["S9"]
        self.assertEqual(s6["verdict"], "REPORTED")
        self.assertFalse(s6["replay_supported"])
        self.assertEqual(s6["io_fsyncs_median"], 2)
        self.assertEqual(s7["verdict"], "REPORTED")
        self.assertEqual(s7["executed_suites_median"], 24)
        self.assertEqual(s7["replayed_suites_median"], 0)
        self.assertEqual(s9["verdict"], "REPORTED")
        self.assertEqual(len(s9["cells"]), 4)
        self.assertEqual(len(s9["skipped_cells"]), 2)
        self.assertIn("sandbox=require,read_patch=auto", s9["skipped_cells"])

        # Test pure S0 target loss with --allow-target-loss on otherwise valid Linux run.
        linux_loss = _sample_v2_artifact(
            s0_xqua=13000,
            s0_cargo=10000,
            publishable=False,
            publishable_reasons=["s0_failed", "scenario_failed:S0"],
        )
        bp.enrich_validity_fields(linux_loss)
        self.assertTrue(linux_loss["measurement_valid"])
        self.assertFalse(linux_loss["targets_met"])
        self.assertEqual(
            bp.compute_promote_exit_code(
                linux_loss, require_publishable=True, allow_target_loss=False
            ),
            1,
        )
        self.assertEqual(
            bp.compute_promote_exit_code(
                linux_loss, require_publishable=True, allow_target_loss=True
            ),
            0,
        )

    def test_dry_run_subprocess_writes_schema_compatible_v2_json(self):
        with _non_tmp_tempdir() as tmp:
            fake_home = os.path.join(tmp, "userhome")
            xqua_home = os.path.join(fake_home, ".cache", "xqua-dryrun-test")
            os.makedirs(fake_home)
            env = dict(os.environ)
            env["HOME"] = fake_home
            env["USERPROFILE"] = fake_home
            env["XQUA_HOME"] = xqua_home
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env.pop("XQUA_BIN", None)

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-I",
                    os.path.join(SCRIPT_DIR, "bench_portable.py"),
                    "--dry-run",
                    "--smoke",
                    "--scenarios",
                    "S0,S1,S2,S3,S4a,S4b,S5,S6,S7,S9",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            results_dir = os.path.join(xqua_home, "results")
            files = os.listdir(results_dir)
            self.assertEqual(len(files), 1)
            out_file = os.path.join(results_dir, files[0])
            with open(out_file, "r", encoding="utf-8") as handle:
                raw_json = handle.read()
            self.assertNotIn(EM_DASH, raw_json)
            doc = json.loads(raw_json)
            self.assertEqual(doc["v"], 2)
            self.assertTrue(doc["dry_run"])
            self.assertFalse(doc["publishable"])
            self.assertIn("dry_run", doc["publishable_reasons"])
            self.assertIn("S6", doc["extra_scenarios"])
            self.assertIn("S7", doc["extra_scenarios"])
            self.assertIn("S9", doc["extra_scenarios"])

            # Standalone extra-only dry-run (S6,S7,S9 without S0..S5) and bench suite dry-run.
            proc_extra = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-I",
                    os.path.join(SCRIPT_DIR, "bench_portable.py"),
                    "--dry-run",
                    "--smoke",
                    "--scenarios",
                    "S6,S7,S9",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_extra.returncode, 0, proc_extra.stderr)

            proc_bench = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-I",
                    os.path.join(SCRIPT_DIR, "bench_portable.py"),
                    "--suite",
                    "bench",
                    "--dry-run",
                    "--smoke",
                    "--workloads",
                    "noop-tiny,cold-check",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_bench.returncode, 0, proc_bench.stderr)

    def test_fsync_probe_dir_bytes_and_readonly_rmtree(self):
        with tempfile.TemporaryDirectory() as tmp:
            probe_file = os.path.join(tmp, "probe.bin")
            res50 = bp.fsync_probe(probe_file, samples=50)
            self.assertEqual(res50["n"], 50)
            self.assertGreaterEqual(res50["median_us"], 0)
            self.assertGreaterEqual(res50["p90_us"], res50["median_us"])
            self.assertGreaterEqual(res50["max_us"], res50["p90_us"])
            self.assertFalse(os.path.exists(probe_file))

            d5 = bp.disk_probe(probe_file, samples=5)
            self.assertGreaterEqual(d5, 0)
            self.assertFalse(os.path.exists(probe_file))

            sub = os.path.join(tmp, "ro_tree", "nested")
            os.makedirs(sub)
            f1 = os.path.join(sub, "a.bin")
            f2 = os.path.join(sub, "b_hardlink.bin")
            with open(f1, "wb") as handle:
                handle.write(b"x" * 2048)
            os.link(f1, f2)
            self.assertEqual(bp.dir_bytes(os.path.join(tmp, "ro_tree")), 2048)

            os.chmod(f1, stat.S_IREAD)
            bp.rmtree_force(os.path.join(tmp, "ro_tree"))
            self.assertFalse(os.path.exists(os.path.join(tmp, "ro_tree")))

    def test_compare_os_three_platforms_markdown_json_and_zero_em_dashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            ubuntu_path = os.path.join(tmp, "ubuntu.json")
            macos_path = os.path.join(tmp, "macos.json")
            windows_path = os.path.join(tmp, "windows.json")

            ubuntu_doc = _sample_v2_artifact(
                os_name="Linux",
                arch="x86_64",
                cpu_model="Intel Xeon Platinum 8488C",
                fs_type="ext4",
                virt_kind="none",
                bare_metal_linux=True,
                publishable=True,
                publishable_reasons=[],
                include_extra=True,
            )
            macos_doc = _sample_v2_artifact(
                os_name="Darwin",
                arch="arm64",
                cpu_model="Apple M4",
                fs_type="apfs",
                virt_kind="apple_hv",
                bare_metal_linux=False,
                publishable=False,
                publishable_reasons=["host_not_linux", "host_virtualized"],
                s0_xqua=10400,
                s0_cargo=10900,
                include_extra=True,
            )
            windows_doc = _sample_v2_artifact(
                os_name="Windows",
                arch="AMD64",
                cpu_model="AMD EPYC 7R13",
                fs_type="NTFS",
                virt_kind="amazon_ec2",
                bare_metal_linux=False,
                publishable=False,
                publishable_reasons=["host_not_linux", "host_virtualized"],
                s0_xqua=15200,
                s0_cargo=14100,
                include_extra=True,
                extra_windows_skip=True,
                extra_host_fields={
                    "windows_defender": {
                        "status": "probed",
                        "realtime_protection_enabled": True,
                        "xqua_home_excluded": True,
                    },
                    "windows_atlmfc": {
                        "present": False,
                        "note": "MSVC atlmfc headers not detected",
                    },
                },
            )

            for path, doc in (
                (ubuntu_path, ubuntu_doc),
                (macos_path, macos_doc),
                (windows_path, windows_doc),
            ):
                with open(path, "w", encoding="utf-8") as handle:
                    json.dump(doc, handle)

            out_md = os.path.join(tmp, "compare-3os.md")
            out_json = os.path.join(tmp, "compare-3os.json")
            env = dict(os.environ)
            env["PYTHONDONTWRITEBYTECODE"] = "1"

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-I",
                    os.path.join(SCRIPT_DIR, "compare_os.py"),
                    "--inputs",
                    f"ubuntu={ubuntu_path}",
                    f"macos={macos_path}",
                    f"windows={windows_path}",
                    "--out-md",
                    out_md,
                    "--out-json",
                    out_json,
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            with open(out_md, "r", encoding="utf-8") as f_md:
                md_text = f_md.read()
            with open(out_json, "r", encoding="utf-8") as f_js:
                json_text = f_js.read()

            self.assertNotIn(EM_DASH, md_text)
            self.assertNotIn(EM_DASH, json_text)
            self.assertIn("STATUS: NON-PUBLISHABLE", md_text)
            self.assertIn("S1 Multi-Worktree Disk Footprint Ratio", md_text)
            self.assertIn("Extra v0.11.0 Test Scenarios (S6 Replay and S7 Full Test)", md_text)
            self.assertIn("Extra v0.11.0 Scenario S9: Cost of Safety Matrix", md_text)
            self.assertIn("SKIPPED (sandbox.unsupported_on_windows)", md_text)
            self.assertIn("-500", md_text)  # macOS S0 delta_ms: 10400 - 10900 = -500
            self.assertIn("+1100", md_text)  # Windows S0 delta_ms: 15200 - 14100 = +1100

            summary = json.loads(json_text)
            self.assertFalse(summary["overall_publishable"])
            self.assertEqual(summary["labels"], ["ubuntu", "macos", "windows"])
            self.assertEqual(summary["scenarios"]["S0"]["macos"]["delta_ms"], -500)
            self.assertEqual(summary["scenarios"]["S0"]["windows"]["delta_ms"], 1100)
            self.assertEqual(summary["s1_disk"]["ubuntu"]["ratio_xqua_over_cargo"], "0.333")
            self.assertIn("S9", summary["extra_scenarios"])

            # O_EXCL refusal when output already exists.
            proc_dup = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-I",
                    os.path.join(SCRIPT_DIR, "compare_os.py"),
                    "--inputs",
                    f"ubuntu={ubuntu_path}",
                    "--out-md",
                    out_md,
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_dup.returncode, 2)
            self.assertIn("already exists", proc_dup.stderr)

            # Single bare-metal publishable Linux artifact emits PUBLISHABLE banner.
            pub_md = os.path.join(tmp, "ubuntu-only.md")
            proc_pub = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-I",
                    os.path.join(SCRIPT_DIR, "compare_os.py"),
                    "--inputs",
                    f"ubuntu={ubuntu_path}",
                    "--out-md",
                    pub_md,
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_pub.returncode, 0, proc_pub.stderr)
            with open(pub_md, "r", encoding="utf-8") as f_pub:
                pub_text = f_pub.read()
            self.assertNotIn(EM_DASH, pub_text)
            self.assertIn("STATUS: PUBLISHABLE", pub_text)

    def test_owned_source_files_contain_zero_em_dashes(self):
        for fn in ("bench_portable.py", "compare_os.py", "test_bench_portable.py"):
            fp = os.path.join(SCRIPT_DIR, fn)
            with open(fp, "r", encoding="utf-8") as handle:
                content = handle.read()
            self.assertNotIn(EM_DASH, content, f"found forbidden U+2014 em dash in {fn}")


class TestWave0HarnessBugFixes(unittest.TestCase):
    def test_resolve_work_dir_is_outside_xqua_home(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "xqua-home")
            os.makedirs(home)
            ws = bp.resolve_work_dir(home, suite_sub="promote")
            self.assertTrue(ws.endswith("xqua-home-promote-ws"))
            self.assertNotEqual(
                os.path.commonpath([os.path.realpath(home), os.path.realpath(ws)]),
                os.path.realpath(home),
            )
            # Explicit inside-home --work-dir must be rejected.
            with self.assertRaises(bp.PortableBenchError):
                bp.resolve_work_dir(home, os.path.join(home, "promote"), suite_sub="promote")
            # Explicit sibling outside home is accepted.
            sibling = os.path.join(tmp, "sibling-ws")
            self.assertEqual(bp.resolve_work_dir(home, sibling), os.path.abspath(sibling))

    def test_rmtree_force_handles_readonly_0555_dirs_and_0444_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "ro_tree")
            nested = os.path.join(root, "sub", "deep")
            os.makedirs(nested)
            f_path = os.path.join(nested, "artifact.rlib")
            with open(f_path, "wb") as handle:
                handle.write(b"readonly-bytes")
            os.chmod(f_path, 0o444)
            os.chmod(nested, 0o555)
            os.chmod(os.path.join(root, "sub"), 0o555)
            os.chmod(root, 0o555)
            bp.rmtree_force(root)
            self.assertFalse(os.path.exists(root))


    def test_harness_v2_daemon_config_and_archive_dir_and_compare_os(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "xqua-home")
            arch = os.path.join(tmp, "external-archive")
            os.makedirs(home)
            parser = bp.build_arg_parser()
            args = parser.parse_args(
                ["--profile", "cloud-diagnostic", "--archive-dir", arch, "--daemon", "off"]
            )
            opts = bp.resolve_and_validate_options(args, nproc=4)
            self.assertEqual(opts["profile"], "cloud-diagnostic")
            self.assertEqual(opts["quiet_wait_s"], 15)
            runner = bp.PortableRunner(
                opts, "Linux", "x86_64", home, "/fake/target/release/xqua", "1.97.1-x86_64-unknown-linux-gnu"
            )
            # XQUA_NO_DAEMON must NOT leak into child test envs; config.toml disables xquad.
            self.assertNotIn("XQUA_NO_DAEMON", runner.xqua_env())
            with open(os.path.join(home, "config.toml"), "r", encoding="utf-8") as cf:
                cfg_text = cf.read()
            self.assertIn("[daemon]", cfg_text)
            self.assertIn("enabled = false", cfg_text)
            self.assertEqual(runner.results_dir, os.path.abspath(arch))
            self.assertTrue(os.path.isdir(runner.logs_dir))
            self.assertTrue(os.path.isdir(runner.checkpoints_dir))

        # Fault-isolation check: S2 failure must be recorded without aborting S3+.
        doc = {
            "v": 2,
            "suite": "promote-bench",
            "profile": "cloud-diagnostic",
            "commit": "abc",
            "dirty": False,
            "corpus_commit": "abc",
            "runs": 10,
            "min_quiet": 8,
            "worktrees": 3,
            "jobs": 4,
            "smoke": False,
            "daemon_mode": "off",
            "started_at": "2026-12-28T00:00:00Z",
            "ended_at": "2026-12-28T00:01:00Z",
            "host": {
                "os": "Darwin",
                "arch": "arm64",
                "nproc": 6,
                "mem_bytes": 10737418240,
                "fs_type": "apfs",
                "virt_kind": "apple_hv",
                "wsl": False,
                "container": False,
                "bare_metal_linux": False,
            },
            "toolchain": {"channel": "1.97.1-aarch64-apple-darwin"},
            "xqua": {"bin": "/x", "version": "xqua 0.12.0", "sha256": "0" * 64, "is_release_path": True, "has_test_hooks": False},
            "fsync_probe": {"before": {}, "after": {}},
            "publishable": False,
            "publishable_reasons": ["host_not_linux"],
            "measurement_valid": False,
            "measurement_invalid_reasons": ["host_not_linux"],
            "targets_met": False,
            "scenarios": {
                "S2": {
                    "kind": "failed",
                    "verdict": "FAIL",
                    "conclusive": False,
                    "failure_actor": "baseline_failed",
                    "quiet_pairs": 0,
                    "total_pairs": 0,
                    "semantic_checks": {"passed": 0, "failed": 1},
                },
                "S5": {
                    "kind": "derived_proxy",
                    "verdict": "PARTIAL",
                    "conclusive": False,
                    "missing_sources": ["S2", "S3"],
                    "partial_proxy": {
                        "xqua_ci_minutes_per_100_prs": "10.000",
                        "cargo_ci_minutes_per_100_prs": "15.000",
                        "saved_ci_minutes_per_100_prs": "5.000",
                        "saved_usd_per_100_prs": "0.0400",
                        "speedup_x": "1.500",
                    },
                },
            },
        }
        summary = co.build_comparison_summary([("macos", "promote-macos.json", doc)])
        md = co.render_markdown(summary)
        self.assertIn("FAIL [baseline_failed]", md)
        self.assertIn("PARTIAL (missing: S2,S3)", md)
        self.assertNotIn(EM_DASH, md)


def _sample_oss_bench_artifact(
    *,
    commit="a" * 40,
    xqua_sha="d" * 64,
    dmi_product_name="c7i.metal-24xl",
    has_failures=False,
    all_cases_conclusive=True,
    measurement_valid=True,
    cold_xqua_ms=4200,
    cold_cargo_ms=4000,
    noop_xqua_ms=48,
    noop_cargo_ms=140,
):
    return {
        "v": 1,
        "suite": "oss-bench",
        "profile": "promote",
        "incremental_mode": "off",
        "dry_run": False,
        "smoke": False,
        "commit": commit,
        "dirty": False,
        "has_failures": has_failures,
        "measurement_valid": measurement_valid,
        "measurement_invalid_reasons": [] if measurement_valid else ["measurement_invalid"],
        "reps": 5,
        "jobs": 4,
        "daemon_mode": "off",
        "tools": ["cargo", "xqua"],
        "cases": ["cold_warm_vendor", "noop"],
        "host": {
            "os": "Linux",
            "arch": "x86_64",
            "virt_kind": "none",
            "dmi_product_name": dmi_product_name,
            "bare_metal_linux": True,
        },
        "toolchain": {"channel": "1.97.1-x86_64-unknown-linux-gnu"},
        "xqua": {
            "bin": "/opt/xqua/target/release/xqua",
            "version": "xqua 0.12.0",
            "sha256": xqua_sha,
            "is_release_path": True,
            "has_test_hooks": False,
        },
        "projects": [
            {
                "name": "ripgrep",
                "skipped": False,
                "status": "ok",
                "all_cases_conclusive": all_cases_conclusive,
                "failures": [],
                "cases": {
                    "cold_warm_vendor": {
                        "cargo": {
                            "status": "ok",
                            "conclusive": True,
                            "median_ms": cold_cargo_ms,
                            "p90_ms": cold_cargo_ms + 100,
                            "ratio_over_cargo": "1.000",
                        },
                        "xqua": {
                            "status": "ok",
                            "conclusive": True,
                            "median_ms": cold_xqua_ms,
                            "p90_ms": cold_xqua_ms + 100,
                            "ratio_over_cargo": bp.fmt_ratio(cold_xqua_ms, cold_cargo_ms),
                        },
                    },
                    "noop": {
                        "cargo": {
                            "status": "ok",
                            "conclusive": True,
                            "median_ms": noop_cargo_ms,
                            "p90_ms": noop_cargo_ms + 5,
                            "ratio_over_cargo": "1.000",
                        },
                        "xqua": {
                            "status": "ok",
                            "conclusive": True,
                            "median_ms": noop_xqua_ms,
                            "p90_ms": noop_xqua_ms + 3,
                            "ratio_over_cargo": bp.fmt_ratio(noop_xqua_ms, noop_cargo_ms),
                        },
                    },
                },
            }
        ],
    }


class TestHarnessV21Upgrades(unittest.TestCase):
    def test_prefix_test_hook_scan_and_ci_env_sanitization(self):
        with tempfile.TemporaryDirectory() as tmp:
            rel_dir = os.path.join(tmp, "target", "release")
            os.makedirs(rel_dir)
            # Hook outside the old 7-item tuple (e.g. XQUA_TEST_INCR_KILL or future hook).
            hook_bin = os.path.join(rel_dir, "xqua")
            with open(hook_bin, "wb") as handle:
                handle.write(b"\x7fELF\x00XQUA_TEST_INCR_KILL\x00")
            os.chmod(hook_bin, stat.S_IRWXU)
            self.assertTrue(bp.has_test_hooks(hook_bin))
            with self.assertRaises(bp.PortableBenchError) as ctx:
                bp.validate_xqua_bin(hook_bin, os_name="Linux", check_exists=True)
            self.assertIn("XQUA_TEST_INCR_KILL", str(ctx.exception))

            home = os.path.join(tmp, "xqua-home")
            os.makedirs(home)
            parser = bp.build_arg_parser()
            opts = bp.resolve_and_validate_options(parser.parse_args(["--smoke"]), nproc=4)
            old_ci = os.environ.get("CI")
            old_gha = os.environ.get("GITHUB_ACTIONS")
            os.environ["CI"] = "true"
            os.environ["GITHUB_ACTIONS"] = "true"
            try:
                runner = bp.PortableRunner(
                    opts,
                    "Linux",
                    "x86_64",
                    home,
                    "/fake/target/release/xqua",
                    "1.97.1-x86_64-unknown-linux-gnu",
                )
                x_env = runner.xqua_env()
                c_env = runner.cargo_env()
                for ci_key in (
                    "CI",
                    "GITHUB_ACTIONS",
                    "BUILDKITE",
                    "GITLAB_CI",
                    "CIRCLECI",
                    "JENKINS_URL",
                    "TF_BUILD",
                ):
                    self.assertNotIn(ci_key, x_env)
                    self.assertNotIn(ci_key, c_env)
            finally:
                if old_ci is None:
                    os.environ.pop("CI", None)
                else:
                    os.environ["CI"] = old_ci
                if old_gha is None:
                    os.environ.pop("GITHUB_ACTIONS", None)
                else:
                    os.environ["GITHUB_ACTIONS"] = old_gha

    def test_receipt_timings_and_spread_in_s6_s7_s9(self):
        doc = _sample_v2_artifact(include_extra=True)
        for sid in ("S6", "S7"):
            sc = doc["extra_scenarios"][sid]
            self.assertIn("spread", sc)
            self.assertIn("cargo_spread", sc)
            self.assertEqual(sc["spread"]["count"], 8)
            self.assertIsNotNone(sc["spread"]["first_over_median_ratio"])
        s9 = doc["extra_scenarios"]["S9"]
        self.assertIn("spread", s9)
        self.assertIn("warm_spread", s9)
        auto_cell = s9["cells"]["sandbox=auto,read_patch=auto"]
        self.assertEqual(auto_cell["cold_spread"]["count"], 8)
        self.assertEqual(auto_cell["warm_spread"]["count"], 8)

        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "xqua-home")
            os.makedirs(home)
            opts = bp.resolve_and_validate_options(
                bp.build_arg_parser().parse_args(["--smoke"]), nproc=4
            )
            runner = bp.PortableRunner(
                opts,
                "Linux",
                "x86_64",
                home,
                "/fake/target/release/xqua",
                "1.97.1-x86_64-unknown-linux-gnu",
            )
            sample_data = {
                "executed": 2,
                "io": {"fsyncs": 3, "flushes": 4, "flush_ms": 11, "dirs_read": 9},
                "receipt": {
                    "coordinator_ms": 17,
                    "crates_check_ms": 5,
                    "vendor_verify_ms": 2,
                    "units": [
                        {
                            "unit": "xqua-rs",
                            "kind": "lib",
                            "duration_ms": 120,
                            "setup_ms": 4,
                            "finish_ms": 3,
                            "publish_ms": 2,
                        }
                    ],
                },
            }
            rt = bp.bc.extract_receipt_timings(sample_data)
            pair = runner._make_pair_record(
                "S0",
                1,
                150,
                160,
                "xqua",
                {"quiet": True, "idle": 95, "bo": 10},
                True,
                {"executed": 2},
                disk_probes=(300, 320),
                receipt_timings=rt,
            )
            self.assertEqual(pair["receipt_timings"]["coordinator_ms"], 17)
            self.assertEqual(pair["receipt_timings"]["io_flushes"], 4)
            self.assertEqual(pair["receipt_timings"]["unit_setup_ms_sum"], 4)
            self.assertEqual(
                pair["semantic_detail"]["receipt_timings"]["top_units"][0]["unit"],
                "xqua-rs",
            )

    def test_incremental_flag_argv_and_s4a_warm_seed(self):
        with _non_tmp_tempdir() as tmp:
            fake_home = os.path.join(tmp, "userhome")
            xqua_home = os.path.join(fake_home, ".cache", "xqua-incr-test")
            os.makedirs(fake_home)
            parser = bp.build_arg_parser()
            opts_auto = bp.resolve_and_validate_options(
                parser.parse_args(["--smoke", "--incremental", "auto"]), nproc=4
            )
            self.assertEqual(opts_auto["incremental"], "auto")

            runner = bp.PortableRunner(
                opts_auto,
                "Linux",
                "x86_64",
                xqua_home,
                "/fake/target/release/xqua",
                "1.97.1-x86_64-unknown-linux-gnu",
            )
            # Native check/build/clippy/test receive --incremental auto before extra args.
            self.assertEqual(
                runner._build_xqua_argv("check", ["-j", 4]),
                ["/fake/target/release/xqua", "check", "--json", "--incremental", "auto", "-j", "4"],
            )
            clippy_argv = runner._build_xqua_argv(
                "clippy", ["--workspace", "-j", 4, "--", "-D", "warnings"]
            )
            self.assertLess(clippy_argv.index("--incremental"), clippy_argv.index("--"))
            # --via cargo MUST NOT receive --incremental.
            via_cargo_argv = runner._build_xqua_argv("check", ["--via", "cargo"])
            self.assertNotIn("--incremental", via_cargo_argv)

            # Dry-run records incremental_mode in output JSON.
            env = dict(os.environ)
            env["HOME"] = fake_home
            env["USERPROFILE"] = fake_home
            env["XQUA_HOME"] = xqua_home
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env.pop("XQUA_BIN", None)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-I",
                    os.path.join(SCRIPT_DIR, "bench_portable.py"),
                    "--dry-run",
                    "--smoke",
                    "--incremental",
                    "auto",
                    "--scenarios",
                    "S0,S4a",
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out_files = [
                f for f in os.listdir(os.path.join(xqua_home, "results")) if f.endswith(".json")
            ]
            with open(os.path.join(xqua_home, "results", out_files[0]), "r", encoding="utf-8") as hf:
                dry_doc = json.load(hf)
            self.assertEqual(dry_doc["incremental_mode"], "auto")

            # Verify run_s4a executes 1 untimed warm seed edit before timed pairs when incremental=auto.
            os.makedirs(runner.originals_dir, exist_ok=True)
            with open(os.path.join(runner.originals_dir, "wire.rs"), "w", encoding="utf-8") as wf:
                wf.write("pub fn seed() {}\n")
            seen_labels = []

            def fake_extract(_repo, _commit, dest, _tc):
                os.makedirs(os.path.join(dest, os.path.dirname(bp.WIRE_REL)), exist_ok=True)
                with open(os.path.join(dest, bp.WIRE_REL), "w", encoding="utf-8") as f:
                    f.write("pub fn seed() {}\n")

            def fake_run_xqua(_cwd, out_json_path, _subcmd, _extra=()):
                seen_labels.append(os.path.basename(out_json_path))
                with open(out_json_path, "w", encoding="utf-8") as f:
                    json.dump({"data": {"executed": 1, "units": 27, "io": {"fsyncs": 3}}}, f)
                return 0, 110

            orig_extract = bp.extract_git_tree
            orig_sleep = bp.time.sleep
            bp.extract_git_tree = fake_extract
            bp.time.sleep = lambda _s: None
            runner.run_xqua = fake_run_xqua
            runner.run_plain_cargo = lambda *_a, **_k: (0, 220)
            runner._quiet_sample = lambda: {"quiet": True, "idle": 96, "bo": 10}
            try:
                s4a_pairs = []
                runner.run_s4a("deadbeef", s4a_pairs)
                self.assertIn("s4a-warm.json", seen_labels)
                self.assertIn("s4a-warm-seed.json", seen_labels)
                self.assertLess(
                    seen_labels.index("s4a-warm-seed.json"),
                    seen_labels.index("s4a-pair-1.json"),
                )
                self.assertEqual(len(s4a_pairs), 2)
            finally:
                bp.extract_git_tree = orig_extract
                bp.time.sleep = orig_sleep

    def test_decoupled_s4a_s4b_checkpoints_and_timed_pair_failure_attribution(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "xqua-home")
            os.makedirs(home)
            opts = bp.resolve_and_validate_options(
                bp.build_arg_parser().parse_args(["--smoke", "--scenarios", "S4a,S4b"]),
                nproc=4,
            )
            runner = bp.PortableRunner(
                opts,
                "Linux",
                "x86_64",
                home,
                "/fake/target/release/xqua",
                "1.97.1-x86_64-unknown-linux-gnu",
            )
            os.makedirs(runner.originals_dir, exist_ok=True)
            with open(os.path.join(runner.originals_dir, "wire.rs"), "w", encoding="utf-8") as wf:
                wf.write("pub fn w() {}\n")
            with open(os.path.join(runner.originals_dir, "build.rs"), "w", encoding="utf-8") as bf:
                bf.write("fn main() {}\n")

            def fake_extract(_repo, _commit, dest, _tc):
                os.makedirs(os.path.join(dest, os.path.dirname(bp.WIRE_REL)), exist_ok=True)
                os.makedirs(os.path.join(dest, os.path.dirname(bp.BUILD_RS_REL)), exist_ok=True)
                with open(os.path.join(dest, bp.WIRE_REL), "w", encoding="utf-8") as f:
                    f.write("pub fn w() {}\n")
                with open(os.path.join(dest, bp.BUILD_RS_REL), "w", encoding="utf-8") as f:
                    f.write("fn main() {}\n")

            # Case 1: S4a fails on timed pair 1 (xqua_failed), S4b still runs and writes its own checkpoint.
            def s4a_fail_xqua(_cwd, out_json_path, _sub, _extra=()):
                bname = os.path.basename(out_json_path)
                if bname == "s4a-pair-1.json":
                    runner.last_xqua_failure = {
                        "command": "xqua check --json -j 4",
                        "exit_code": 101,
                        "excerpt": "error[E0425]: planted S4a failure",
                        "log_file": "/tmp/fail-s4a.log",
                    }
                    return 101, 50
                with open(out_json_path, "w", encoding="utf-8") as f:
                    json.dump({"data": {"executed": 2, "units": 27, "io": {"fsyncs": 3}}}, f)
                runner.last_xqua_failure = None
                return 0, 95

            orig_extract = bp.extract_git_tree
            orig_sleep = bp.time.sleep
            bp.extract_git_tree = fake_extract
            bp.time.sleep = lambda _s: None
            runner.run_xqua = s4a_fail_xqua
            runner.run_plain_cargo = lambda *_a, **_k: (0, 210)
            runner._quiet_sample = lambda: {"quiet": True, "idle": 95, "bo": 5}
            try:
                pairs = []
                scenario_failures = {}
                extra_results = {}
                runner._run_scenario_isolated(
                    "S4a",
                    lambda: runner.run_s4a("deadbeef", pairs),
                    pairs,
                    scenario_failures,
                    extra_results,
                )
                s4b_audit = runner._run_scenario_isolated(
                    "S4b",
                    lambda: runner.run_s4b("deadbeef", pairs),
                    pairs,
                    scenario_failures,
                    extra_results,
                )
                self.assertIn("S4a", scenario_failures)
                self.assertNotIn("S4b", scenario_failures)
                self.assertEqual(scenario_failures["S4a"]["actor"], "xqua_failed")
                self.assertEqual(scenario_failures["S4a"]["phase"], "timed_pair")
                self.assertEqual(scenario_failures["S4a"]["exit_code"], 101)
                self.assertIn("planted S4a failure", scenario_failures["S4a"]["excerpt"])
                self.assertEqual(scenario_failures["S4a"]["log_file"], "/tmp/fail-s4a.log")
                self.assertIsNotNone(s4b_audit)
                self.assertEqual(len([p for p in pairs if p["scenario"] == "S4b"]), 2)

                ckpt_a = os.path.join(runner.checkpoints_dir, "scenario-S4a.json")
                ckpt_b = os.path.join(runner.checkpoints_dir, "scenario-S4b.json")
                self.assertTrue(os.path.isfile(ckpt_a))
                self.assertTrue(os.path.isfile(ckpt_b))
                with open(ckpt_a, "r", encoding="utf-8") as fa, open(
                    ckpt_b, "r", encoding="utf-8"
                ) as fb:
                    self.assertEqual(json.load(fa)["status"], "failed")
                    self.assertEqual(json.load(fb)["status"], "completed")
            finally:
                bp.extract_git_tree = orig_extract
                bp.time.sleep = orig_sleep

    def test_compare_os_verify_repro_promote_and_oss_bench(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["PYTHONDONTWRITEBYTECODE"] = "1"

            # 1. Promote v2 Day-1 vs Day-2 PASS (including sub-300ms warm S6 jitter <= 15 ms).
            d1_prom = _sample_v2_artifact(
                s0_xqua=11000,
                s0_cargo=10800,
                include_extra=True,
                extra_host_fields={"dmi_product_name": "c7i.metal-24xl"},
            )
            d2_prom = _sample_v2_artifact(
                s0_xqua=11300,  # ratio 1.046 vs 1.019 -> ~2.65% <= 5.0%
                s0_cargo=10800,
                include_extra=True,
                extra_host_fields={"dmi_product_name": "c7i.metal-24xl"},
            )
            # Sub-300ms warm fallback check on S6: 120 ms vs 131 ms (ratio 0.014 vs 0.016 = +14.3%,
            # but both medians <= 300 ms and |120 - 131| = 11 ms <= 15 ms -> PASS via warm_ms).
            d1_prom["extra_scenarios"]["S6"]["xqua_median_ms"] = 120
            d1_prom["extra_scenarios"]["S6"]["ratio_xqua_over_cargo"] = "0.014"
            d2_prom["extra_scenarios"]["S6"]["xqua_median_ms"] = 131
            d2_prom["extra_scenarios"]["S6"]["ratio_xqua_over_cargo"] = "0.016"

            p1_path = os.path.join(tmp, "promote-day1.json")
            p2_path = os.path.join(tmp, "promote-day2.json")
            with open(p1_path, "w", encoding="utf-8") as f1, open(
                p2_path, "w", encoding="utf-8"
            ) as f2:
                json.dump(d1_prom, f1)
                json.dump(d2_prom, f2)

            repro_md = os.path.join(tmp, "repro-promote.md")
            repro_json = os.path.join(tmp, "repro-promote.json")
            proc_ok = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-I",
                    os.path.join(SCRIPT_DIR, "compare_os.py"),
                    "--verify-repro",
                    p1_path,
                    p2_path,
                    "--max-delta-pct",
                    "5.0",
                    "--max-warm-delta-ms",
                    "15",
                    "--out-md",
                    repro_md,
                    "--out-json",
                    repro_json,
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            with open(repro_md, "r", encoding="utf-8") as mf, open(
                repro_json, "r", encoding="utf-8"
            ) as jf:
                md_txt = mf.read()
                rep_obj = json.load(jf)
            self.assertNotIn(EM_DASH, md_txt)
            self.assertIn("REPRODUCIBILITY: PASS", md_txt)
            self.assertTrue(rep_obj["reproducible"])

            # 2. Host DMI mismatch fails with exit 1 unless --allow-host-mismatch is passed.
            d2_diff_host = _sample_v2_artifact(
                s0_xqua=11100,
                s0_cargo=10800,
                extra_host_fields={"dmi_product_name": "m7i.metal-24xl"},
            )
            p2_host_path = os.path.join(tmp, "promote-day2-host.json")
            with open(p2_host_path, "w", encoding="utf-8") as fh:
                json.dump(d2_diff_host, fh)

            proc_host_fail = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-I",
                    os.path.join(SCRIPT_DIR, "compare_os.py"),
                    "--verify-repro",
                    p1_path,
                    p2_host_path,
                    "--out-md",
                    os.path.join(tmp, "repro-host-fail.md"),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_host_fail.returncode, 1)

            proc_host_allow = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-I",
                    os.path.join(SCRIPT_DIR, "compare_os.py"),
                    "--verify-repro",
                    p1_path,
                    p2_host_path,
                    "--allow-host-mismatch",
                    "--out-md",
                    os.path.join(tmp, "repro-host-allow.md"),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_host_allow.returncode, 0, proc_host_allow.stderr)

            # 3. oss-bench-*.json Day-1 vs Day-2 PASS and delta-exceeded FAIL.
            oss1 = _sample_oss_bench_artifact(cold_xqua_ms=4200, noop_xqua_ms=48)
            oss2_ok = _sample_oss_bench_artifact(cold_xqua_ms=4320, noop_xqua_ms=57)
            oss2_bad = _sample_oss_bench_artifact(cold_xqua_ms=4900, noop_xqua_ms=48)
            o1_path = os.path.join(tmp, "oss-day1.json")
            o2_ok_path = os.path.join(tmp, "oss-day2-ok.json")
            o2_bad_path = os.path.join(tmp, "oss-day2-bad.json")
            for pth, obj in ((o1_path, oss1), (o2_ok_path, oss2_ok), (o2_bad_path, oss2_bad)):
                with open(pth, "w", encoding="utf-8") as fo:
                    json.dump(obj, fo)

            proc_oss_ok = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-I",
                    os.path.join(SCRIPT_DIR, "compare_os.py"),
                    "--verify-repro",
                    o1_path,
                    o2_ok_path,
                    "--out-md",
                    os.path.join(tmp, "repro-oss-ok.md"),
                    "--out-json",
                    os.path.join(tmp, "repro-oss-ok.json"),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_oss_ok.returncode, 0, proc_oss_ok.stderr)

            proc_oss_bad = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-I",
                    os.path.join(SCRIPT_DIR, "compare_os.py"),
                    "--verify-repro",
                    o1_path,
                    o2_bad_path,
                    "--out-md",
                    os.path.join(tmp, "repro-oss-bad.md"),
                ],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc_oss_bad.returncode, 1)

    def test_s4b_synthetic_build_rs_fallback_when_corpus_omits_build_rs(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = os.path.join(tmp, "xqua-home")
            os.makedirs(home)
            opts = bp.resolve_and_validate_options(
                bp.build_arg_parser().parse_args(["--smoke", "--scenarios", "S0,S4b"]),
                nproc=4,
            )
            runner = bp.PortableRunner(
                opts,
                "Linux",
                "x86_64",
                home,
                "/fake/target/release/xqua",
                "1.97.1-x86_64-unknown-linux-gnu",
            )

            # Extract tree WITHOUT crates/xqua-eco-rust/build.rs (matching v0.13.0+ after #235).
            def fake_extract_no_build_rs(_repo, _commit, dest, _tc):
                os.makedirs(os.path.join(dest, os.path.dirname(bp.WIRE_REL)), exist_ok=True)
                os.makedirs(os.path.join(dest, os.path.dirname(bp.BUILD_RS_REL)), exist_ok=True)
                with open(os.path.join(dest, "Cargo.toml"), "w", encoding="utf-8") as cf:
                    cf.write("[workspace]\n")
                with open(os.path.join(dest, bp.WIRE_REL), "w", encoding="utf-8") as wf:
                    wf.write("pub fn w() {}\n")

            def fake_run_xqua(cwd, out_json_path, _sub, _extra=()):
                bname = os.path.basename(out_json_path)
                if bname.startswith("s4b-"):
                    self.assertTrue(os.path.isfile(os.path.join(cwd, bp.BUILD_RS_REL)))
                with open(out_json_path, "w", encoding="utf-8") as jf:
                    json.dump(
                        {
                            "data": {
                                "executed": 2,
                                "units": 27,
                                "enginekey": "ek123",
                                "io": {"fsyncs": 3},
                                "receipt": {"vendor_id": "vid123"},
                            }
                        },
                        jf,
                    )
                return 0, 90

            orig_resolve = bp.resolve_corpus_commit
            orig_extract = bp.extract_git_tree
            orig_sleep = bp.time.sleep
            bp.resolve_corpus_commit = lambda _r, _rev: "deadbeef0200"
            bp.extract_git_tree = fake_extract_no_build_rs
            bp.time.sleep = lambda _s: None
            runner.run_xqua = fake_run_xqua
            runner.run_plain_cargo = lambda *_a, **_k: (0, 200)
            runner._quiet_sample = lambda: {"quiet": True, "idle": 98, "bo": 0}
            os.makedirs(os.path.join(runner.base_dir), exist_ok=True)
            with open(os.path.join(runner.base_dir, "fetched"), "w", encoding="utf-8") as fm:
                fm.write("deadbeef0200\n")
            try:
                commit = runner.setup_promote_base()
                self.assertEqual(commit, "deadbeef0200")
                orig_b = os.path.join(runner.originals_dir, "build.rs")
                self.assertTrue(os.path.isfile(orig_b))
                with open(orig_b, "r", encoding="utf-8") as bf:
                    self.assertIn("cargo:rerun-if-changed=build.rs", bf.read())
                pairs = []
                audit = runner.run_s4b(commit, pairs)
                self.assertEqual(len(pairs), 2)
                self.assertEqual(audit["xqua_executed"], 2)
            finally:
                bp.resolve_corpus_commit = orig_resolve
                bp.extract_git_tree = orig_extract
                bp.time.sleep = orig_sleep


if __name__ == "__main__":
    unittest.main()
