#!/usr/bin/env python3
"""Deterministic unit tests for scripts/bench/promote_report.py."""

from decimal import Decimal
import json
import os
import subprocess
import sys
import tempfile
import unittest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import promote_report as pr  # noqa: E402

ALL_SCENARIOS = "S0,S1,S2,S3,S4a,S4b,S5"


def make_meta(**overrides):
    meta = {
        "commit": "a" * 40,
        "dirty": False,
        "diff_sha256": "b" * 64,
        "corpus_commit": "c" * 40,
        "runs": 10,
        "worktrees": 3,
        "jobs": 4,
        "smoke": False,
        "started_at": "2026-12-11T10:00:00Z",
        "ended_at": "2026-12-11T10:25:00Z",
        "host": {
            "os": "Linux",
            "arch": "x86_64",
            "uname": "Linux baremetal 6.8.0 #1 SMP x86_64 GNU/Linux",
            "cpu_model": "AMD EPYC 9654",
            "nproc": 16,
            "mem_bytes": 68719476736,
            "fs_type": "ext4",
            "wsl": False,
            "container": False,
            "virt_kind": "none",
            "bare_metal_linux": True,
        },
        "toolchain": {
            "channel": "1.97.1-x86_64-unknown-linux-gnu",
            "rustc_vv": "rustc 1.97.1",
            "cargo_v": "cargo 1.97.1",
            "clippy_driver_v": "clippy 0.1.97",
        },
        "xqua": {
            "bin": "/home/utt/xqua/target/release/xqua",
            "version": "xqua 0.3.0",
            "sha256": "d" * 64,
            "is_release_path": True,
            "has_test_hooks": False,
        },
        "disk_gate_us": 5000,
        "fsync_probe": {
            "before": {"n": 50, "median_us": 420, "p90_us": 610, "max_us": 1200},
            "after": {"n": 50, "median_us": 430, "p90_us": 620, "max_us": 1150},
        },
        "s1_disk_bytes": {"xqua_total": 400000000, "cargo_total": 1200000000},
        "s4b_audit_units": {"xqua_executed": 3, "cargo_executed": 18},
        "store_bytes": 200000000,
        "pack_bytes": 50000000,
        "raw_dir": "/home/utt/.xqua-e2e/promote/promote/runs/20261211",
    }
    for key, value in overrides.items():
        if isinstance(value, dict) and isinstance(meta.get(key), dict):
            merged = dict(meta[key])
            merged.update(value)
            meta[key] = merged
        else:
            meta[key] = value
    return meta


def make_pair(
    scenario,
    pair_index,
    xqua_ms,
    cargo_ms,
    *,
    quiet=True,
    semantic_ok=True,
    disk_ok=True,
    disk_after_ok=True,
    detail=None,
):
    pair = {
        "scenario": scenario,
        "pair_index": pair_index,
        "xqua_ms": xqua_ms,
        "cargo_ms": cargo_ms,
        "first": "xqua" if pair_index % 2 == 1 else "cargo",
        "quiet": quiet,
        "idle": 95 if quiet else 40,
        "bo": 100 if quiet else 4000,
        "semantic_ok": semantic_ok,
        "semantic_detail": detail if detail is not None else {"executed": 1},
    }
    if scenario in ("S0", "S1"):
        pair.update(
            {
                "fsync_before_us": 400 if disk_ok else 9000,
                "fsync_after_us": 450 if disk_after_ok else 9500,
                "disk_ok": disk_ok,
                "disk_after_ok": disk_after_ok,
            }
        )
    return pair


def make_full_pairs(count=10, timings=None):
    default_timings = {
        "S0": (12900, 12300),
        "S1": (6000, 24000),
        "S2": (1500, 18000),
        "S3": (600, 3000),
        "S4a": (500, 1200),
        "S4b": (1000, 9000),
    }
    if timings:
        default_timings.update(timings)
    pairs = []
    for sid, (x_ms, c_ms) in default_timings.items():
        for i in range(1, count + 1):
            pairs.append(make_pair(sid, i, x_ms, c_ms))
    return pairs


def run_cli(pairs, meta, scenarios=ALL_SCENARIOS, extra_args=None, precreate_out=False):
    with tempfile.TemporaryDirectory() as tmp:
        pairs_path = os.path.join(tmp, "pairs.ndjson")
        meta_path = os.path.join(tmp, "meta.json")
        out_path = os.path.join(tmp, "promote-out.json")
        with open(pairs_path, "w", encoding="utf-8") as handle:
            for item in pairs:
                handle.write(json.dumps(item) + "\n")
        with open(meta_path, "w", encoding="utf-8") as handle:
            json.dump(meta, handle)
        if precreate_out:
            with open(out_path, "w", encoding="utf-8") as handle:
                handle.write("original-content\n")

        cmd = [
            sys.executable,
            "-B",
            "-I",
            os.path.join(SCRIPT_DIR, "promote_report.py"),
            "--pairs",
            pairs_path,
            "--meta",
            meta_path,
            "--scenarios",
            scenarios,
            "--out",
            out_path,
        ]
        if extra_args:
            cmd.extend(extra_args)

        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env)
        out_doc = None
        out_raw = None
        if os.path.exists(out_path):
            with open(out_path, "r", encoding="utf-8") as handle:
                out_raw = handle.read()
            if not precreate_out:
                out_doc = json.loads(out_raw)
        return proc, out_doc, out_raw


class TestPromoteReport(unittest.TestCase):
    def test_bare_metal_linux_full_suite_publishable(self):
        proc, doc, _ = run_cli(
            make_full_pairs(10),
            make_meta(),
            extra_args=["--min-quiet", "8", "--require-publishable"],
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(doc["v"], 2)
        self.assertEqual(doc["suite"], "promote-bench")
        self.assertTrue(doc["host"]["bare_metal_linux"])
        self.assertTrue(doc["publishable"])
        self.assertEqual(doc["publishable_reasons"], [])
        self.assertEqual(doc["scenarios"]["S0"]["verdict"], "PASS")
        self.assertEqual(doc["scenarios"]["S0"]["ratio_xqua_over_cargo"], "1.049")
        self.assertEqual(doc["scenarios"]["S0"]["speedup_x"], "0.953")
        self.assertEqual(doc["scenarios"]["S1"]["disk_bytes"]["ratio_xqua_over_cargo"], "0.333")
        self.assertEqual(doc["scenarios"]["S4b"]["audit_units"]["cargo_executed"], 18)
        self.assertEqual(doc["scenarios"]["S5"]["kind"], "derived_proxy")
        self.assertEqual(doc["scenarios"]["S5"]["verdict"], "DERIVED")

    def test_wsl_rejected_not_publishable(self):
        meta = make_meta(host={"wsl": True})
        proc_ok, doc, _ = run_cli(make_full_pairs(10), meta)
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
        self.assertFalse(doc["host"]["bare_metal_linux"])
        self.assertFalse(doc["publishable"])
        self.assertIn("host_wsl", doc["publishable_reasons"])

        proc_req, doc_req, _ = run_cli(
            make_full_pairs(10), meta, extra_args=["--require-publishable"]
        )
        self.assertEqual(proc_req.returncode, 4)
        self.assertFalse(doc_req["publishable"])
        self.assertIn("NOT_PUBLISHABLE", proc_req.stderr)
        self.assertIn("host_wsl", proc_req.stderr)

    def test_vm_and_container_rejected(self):
        proc_vm, doc_vm, _ = run_cli(
            make_full_pairs(10),
            make_meta(host={"virt_kind": "kvm"}),
            extra_args=["--require-publishable"],
        )
        self.assertEqual(proc_vm.returncode, 4)
        self.assertFalse(doc_vm["publishable"])
        self.assertFalse(doc_vm["host"]["bare_metal_linux"])
        self.assertIn("host_virtualized", doc_vm["publishable_reasons"])

        proc_ct, doc_ct, _ = run_cli(
            make_full_pairs(10),
            make_meta(host={"container": True}),
            extra_args=["--require-publishable"],
        )
        self.assertEqual(proc_ct.returncode, 4)
        self.assertFalse(doc_ct["publishable"])
        self.assertIn("host_container", doc_ct["publishable_reasons"])

    def test_missing_or_failed_s0_anchor_rejected(self):
        proc_missing, doc_missing, _ = run_cli(
            make_full_pairs(10),
            make_meta(),
            scenarios="S1,S2",
            extra_args=["--require-publishable"],
        )
        self.assertEqual(proc_missing.returncode, 4)
        self.assertFalse(doc_missing["publishable"])
        self.assertIn("missing_s0_anchor", doc_missing["publishable_reasons"])

        # Exact cross-multiplication boundary: 11501 / 10000 > 1.15 -> FAIL.
        pairs_slow = [make_pair("S0", i, 11501, 10000) for i in range(1, 11)]
        proc_fail, doc_fail, _ = run_cli(
            pairs_slow, make_meta(), scenarios="S0", extra_args=["--require-publishable"]
        )
        self.assertEqual(proc_fail.returncode, 1)
        self.assertEqual(doc_fail["scenarios"]["S0"]["verdict"], "FAIL")
        self.assertFalse(doc_fail["publishable"])
        self.assertIn("s0_failed", doc_fail["publishable_reasons"])

        # Exact boundary 11500 / 10000 == 1.15 -> PASS.
        pairs_edge = [make_pair("S0", i, 11500, 10000) for i in range(1, 11)]
        proc_pass, doc_pass, _ = run_cli(
            pairs_edge, make_meta(), scenarios="S0", extra_args=["--require-publishable"]
        )
        self.assertEqual(proc_pass.returncode, 0, proc_pass.stderr)
        self.assertEqual(doc_pass["scenarios"]["S0"]["verdict"], "PASS")
        self.assertTrue(doc_pass["publishable"])

    def test_dirty_repo_and_test_hooks_binary_rejected(self):
        # Also mark S0 disk_ok=False so disk_gate_inconclusive:S0 is triggered
        # from both the S0 anchor check and the measured loop, proving dedup.
        pairs = [make_pair("S0", i, 10000, 10000, disk_ok=False) for i in range(1, 11)]
        meta = make_meta(
            dirty=True,
            xqua={"is_release_path": False, "has_test_hooks": True},
        )
        proc, doc, _ = run_cli(
            pairs, meta, scenarios="S0", extra_args=["--require-publishable"]
        )
        self.assertEqual(proc.returncode, 4)
        self.assertFalse(doc["publishable"])
        reasons = doc["publishable_reasons"]
        self.assertEqual(reasons, sorted(set(reasons)))
        self.assertEqual(reasons.count("disk_gate_inconclusive:S0"), 1)
        self.assertIn("repo_dirty", reasons)
        self.assertIn("binary_not_release", reasons)
        self.assertIn("binary_has_test_hooks", reasons)

    def test_s5_derived_proxy_exact_decimal_math(self):
        # W = 3 -> S1 per-worktree divisor is W - 1 = 2.
        # xqua total ms:
        #   10*12000 + 90*(6000/2) + 100*1500 + 100*600 + 200*500 + 50*1000
        #   = 120000 + 270000 + 150000 + 60000 + 100000 + 50000 = 750000 ms
        #   = 12.500 min -> * 0.008 = $0.1000
        # cargo total ms:
        #   10*12000 + 90*(24000/2) + 100*18000 + 100*3000 + 200*1200 + 50*9000
        #   = 120000 + 1080000 + 1800000 + 300000 + 240000 + 450000 = 3990000 ms
        #   = 66.500 min -> * 0.008 = $0.5320
        # saved: 54.000 min, $0.4320, speedup = 3990000 / 750000 = 5.320x
        timings = {
            "S0": (12000, 12000),
            "S1": (6000, 24000),
            "S2": (1500, 18000),
            "S3": (600, 3000),
            "S4a": (500, 1200),
            "S4b": (1000, 9000),
        }
        proc, doc, _ = run_cli(
            make_full_pairs(10, timings=timings),
            make_meta(worktrees=3),
            extra_args=["--ci-rate-usd-per-min", "0.008"],
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        s5 = doc["scenarios"]["S5"]
        self.assertEqual(s5["kind"], "derived_proxy")
        self.assertEqual(s5["verdict"], "DERIVED")
        self.assertNotIn("pairs", s5)
        self.assertEqual(s5["xqua_ci_minutes_per_100_prs"], "12.500")
        self.assertEqual(s5["cargo_ci_minutes_per_100_prs"], "66.500")
        self.assertEqual(s5["saved_ci_minutes_per_100_prs"], "54.000")
        self.assertEqual(s5["xqua_usd_per_100_prs"], "0.1000")
        self.assertEqual(s5["cargo_usd_per_100_prs"], "0.5320")
        self.assertEqual(s5["saved_usd_per_100_prs"], "0.4320")
        self.assertEqual(s5["speedup_x"], "5.320")

        # Missing some source scenarios -> PARTIAL (exit 3) and s5_missing_inputs.
        proc_miss, doc_miss, _ = run_cli(
            make_full_pairs(10, timings=timings),
            make_meta(worktrees=3),
            scenarios="S0,S1,S5",
        )
        self.assertEqual(proc_miss.returncode, 3)
        self.assertEqual(doc_miss["scenarios"]["S5"]["verdict"], "PARTIAL")
        self.assertFalse(doc_miss["scenarios"]["S5"]["conclusive"])
        self.assertEqual(doc_miss["scenarios"]["S5"]["missing_sources"], ["S2", "S3", "S4a", "S4b"])
        self.assertIsNotNone(doc_miss["scenarios"]["S5"]["partial_proxy"])
        self.assertFalse(doc_miss["publishable"])
        self.assertIn("s5_missing_inputs", doc_miss["publishable_reasons"])

    def test_semantic_failure_turns_scenario_fail(self):
        pairs = make_full_pairs(10)
        # Flip semantic_ok=False on one S4a pair.
        for p in pairs:
            if p["scenario"] == "S4a" and p["pair_index"] == 3:
                p["semantic_ok"] = False
                p["semantic_detail"] = {"executed": 9, "reason": "exceeded leaf bound"}
        proc, doc, _ = run_cli(pairs, make_meta())
        self.assertEqual(proc.returncode, 1)
        self.assertEqual(doc["scenarios"]["S4a"]["verdict"], "FAIL")
        self.assertEqual(doc["scenarios"]["S4a"]["semantic_checks"]["failed"], 1)
        self.assertFalse(doc["publishable"])
        self.assertIn("semantic_check_failed:S4a", doc["publishable_reasons"])
        self.assertIn("scenario_failed:S4a", doc["publishable_reasons"])

    def test_inconclusive_under_min_quiet(self):
        pairs = [make_pair("S0", i, 10000, 10000, quiet=(i <= 7)) for i in range(1, 11)]
        proc, doc, _ = run_cli(
            pairs, make_meta(), scenarios="S0", extra_args=["--min-quiet", "8"]
        )
        self.assertEqual(proc.returncode, 3)
        self.assertEqual(doc["scenarios"]["S0"]["verdict"], "INCONCLUSIVE")
        self.assertFalse(doc["scenarios"]["S0"]["conclusive"])
        self.assertFalse(doc["publishable"])
        self.assertIn("s0_not_conclusive", doc["publishable_reasons"])
        self.assertIn("scenario_inconclusive:S0", doc["publishable_reasons"])

    def test_output_file_never_clobbered(self):
        proc, _, out_raw = run_cli(
            make_full_pairs(10),
            make_meta(),
            precreate_out=True,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(out_raw, "original-content\n")
        self.assertIn("already exists", proc.stderr)

    def test_smoke_mode_forces_not_publishable(self):
        pairs = [make_pair("S0", i, 10000, 10000) for i in range(1, 3)]
        proc, doc, _ = run_cli(
            pairs,
            make_meta(runs=2, smoke=True),
            scenarios="S0",
            extra_args=["--min-quiet", "1", "--require-publishable"],
        )
        self.assertEqual(proc.returncode, 4)
        self.assertFalse(doc["publishable"])
        self.assertIn("smoke_run", doc["publishable_reasons"])
        self.assertIn("min_quiet_below_8", doc["publishable_reasons"])

    def test_measurement_valid_and_targets_met_decoupled(self):
        # Full passing bare-metal suite: both measurement_valid and targets_met True.
        proc_ok, doc_ok, _ = run_cli(make_full_pairs(10), make_meta())
        self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
        self.assertTrue(doc_ok["measurement_valid"])
        self.assertEqual(doc_ok["measurement_invalid_reasons"], [])
        self.assertTrue(doc_ok["targets_met"])
        self.assertTrue(doc_ok["publishable"])
        self.assertIsNone(doc_ok["daemon_mode"])

        # Passing S0 on WSL: targets_met True, measurement_valid False.
        proc_wsl, doc_wsl, _ = run_cli(
            make_full_pairs(10), make_meta(host={"wsl": True})
        )
        self.assertEqual(proc_wsl.returncode, 0, proc_wsl.stderr)
        self.assertTrue(doc_wsl["targets_met"])
        self.assertFalse(doc_wsl["measurement_valid"])
        self.assertEqual(doc_wsl["measurement_invalid_reasons"], ["host_wsl"])
        self.assertFalse(doc_wsl["publishable"])

        # Missing S0 anchor: both targets_met and measurement_valid False.
        proc_no_s0, doc_no_s0, _ = run_cli(
            make_full_pairs(10), make_meta(), scenarios="S1,S2"
        )
        self.assertEqual(proc_no_s0.returncode, 0, proc_no_s0.stderr)
        self.assertFalse(doc_no_s0["targets_met"])
        self.assertFalse(doc_no_s0["measurement_valid"])
        self.assertIn("missing_s0_anchor", doc_no_s0["measurement_invalid_reasons"])

    def test_allow_target_loss_on_pure_s0_ratio_miss(self):
        # Pure S0 ratio loss (12000 / 10000 = 1.200x > 1.15x) with 0 semantic failures.
        pairs_loss = make_full_pairs(10, timings={"S0": (12000, 10000)})

        # Default (without --allow-target-loss): exits 1 and publishable is False,
        # while measurement_valid is True and S5 is still honestly DERIVED.
        proc_def, doc_def, _ = run_cli(pairs_loss, make_meta())
        self.assertEqual(proc_def.returncode, 1)
        self.assertEqual(doc_def["scenarios"]["S0"]["verdict"], "FAIL")
        self.assertEqual(doc_def["scenarios"]["S5"]["verdict"], "DERIVED")
        self.assertFalse(doc_def["targets_met"])
        self.assertTrue(doc_def["measurement_valid"])
        self.assertEqual(doc_def["measurement_invalid_reasons"], [])
        self.assertFalse(doc_def["publishable"])
        self.assertEqual(
            doc_def["publishable_reasons"], ["s0_failed", "scenario_failed:S0"]
        )

        # With --allow-target-loss (and --require-publishable) on valid bare-metal run:
        # S0 verdict remains FAIL and targets_met remains False, but exits 0.
        proc_allow, doc_allow, _ = run_cli(
            pairs_loss,
            make_meta(),
            extra_args=["--allow-target-loss", "--require-publishable"],
        )
        self.assertEqual(proc_allow.returncode, 0, proc_allow.stderr)
        self.assertEqual(doc_allow["scenarios"]["S0"]["verdict"], "FAIL")
        self.assertFalse(doc_allow["targets_met"])
        self.assertTrue(doc_allow["measurement_valid"])
        self.assertEqual(doc_allow["measurement_invalid_reasons"], [])
        self.assertFalse(doc_allow["publishable"])
        self.assertIn("TARGET_LOSS S0 bar_exceeded", proc_allow.stdout)

        # With --allow-target-loss + --require-publishable on an invalid run (dirty repo):
        # gates on measurement_valid and exits 4 with repo_dirty (not s0_failed).
        proc_dirty, doc_dirty, _ = run_cli(
            pairs_loss,
            make_meta(dirty=True),
            extra_args=["--allow-target-loss", "--require-publishable"],
        )
        self.assertEqual(proc_dirty.returncode, 4)
        self.assertFalse(doc_dirty["measurement_valid"])
        self.assertEqual(doc_dirty["measurement_invalid_reasons"], ["repo_dirty"])
        self.assertIn("NOT_PUBLISHABLE repo_dirty", proc_dirty.stderr)

    def test_allow_target_loss_never_masks_semantic_failures(self):
        # S0 semantic failure even with fast timing and --allow-target-loss -> exit 1.
        s0_sem_fail = [
            make_pair("S0", i, 9000, 10000, semantic_ok=(i != 2))
            for i in range(1, 11)
        ]
        proc_s0, doc_s0, _ = run_cli(
            s0_sem_fail,
            make_meta(),
            scenarios="S0",
            extra_args=["--allow-target-loss", "--require-publishable"],
        )
        self.assertEqual(proc_s0.returncode, 1)
        self.assertEqual(doc_s0["scenarios"]["S0"]["verdict"], "FAIL")
        self.assertFalse(doc_s0["targets_met"])
        self.assertFalse(doc_s0["measurement_valid"])
        self.assertIn("semantic_check_failed:S0", doc_s0["measurement_invalid_reasons"])
        self.assertIn("s0_failed", doc_s0["measurement_invalid_reasons"])

        # S0 slow AND semantic failure -> still exit 1 and measurement_valid False.
        s0_both_fail = [
            make_pair("S0", i, 13000, 10000, semantic_ok=(i != 1))
            for i in range(1, 11)
        ]
        proc_both, doc_both, _ = run_cli(
            s0_both_fail,
            make_meta(),
            scenarios="S0",
            extra_args=["--allow-target-loss"],
        )
        self.assertEqual(proc_both.returncode, 1)
        self.assertFalse(doc_both["measurement_valid"])
        self.assertIn(
            "semantic_check_failed:S0", doc_both["measurement_invalid_reasons"]
        )

        # Non-S0 semantic failure under --allow-target-loss -> exit 1.
        pairs_s2 = make_full_pairs(10)
        for p in pairs_s2:
            if p["scenario"] == "S2" and p["pair_index"] == 1:
                p["semantic_ok"] = False
        proc_s2, doc_s2, _ = run_cli(
            pairs_s2, make_meta(), extra_args=["--allow-target-loss"]
        )
        self.assertEqual(proc_s2.returncode, 1)
        self.assertFalse(doc_s2["measurement_valid"])
        self.assertFalse(doc_s2["targets_met"])
        self.assertIn("semantic_check_failed:S2", doc_s2["measurement_invalid_reasons"])

    def test_optional_daemon_mode_validation(self):
        pairs = [make_pair("S0", i, 10000, 10000) for i in range(1, 11)]

        for mode in ("off", "auto"):
            proc, doc, _ = run_cli(
                pairs, make_meta(daemon_mode=mode), scenarios="S0"
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(doc["daemon_mode"], mode)

        proc_bad, _, _ = run_cli(
            pairs, make_meta(daemon_mode="bogus"), scenarios="S0"
        )
        self.assertEqual(proc_bad.returncode, 2)
        self.assertIn("daemon_mode", proc_bad.stderr)

    def test_aws_nitro_bare_metal_dmi_classification(self):
        # Real AWS Nitro .metal instances have Amazon EC2 vendor strings,
        # *.metal or *.metal-<size> product_name, no CPU hypervisor flag,
        # and systemd-detect-virt --vm reporting none (rc 1 or 0).
        for prod in ("c7i.metal", "c7i.metal-24xl", "M7G.METAL", "i4i.Metal-48xl\n"):
            dmi = {
                "sys_vendor": "Amazon EC2\n",
                "product_name": prod,
                "board_vendor": "Amazon EC2\n",
                "bios_vendor": "Amazon EC2\n",
            }
            self.assertTrue(pr.is_aws_bare_metal_product(prod))
            self.assertEqual(pr.classify_virt_kind(1, "none", dmi, False), "none")
            self.assertEqual(pr.classify_virt_kind(0, "none", dmi, False), "none")

            meta = pr.validate_meta(
                make_meta(
                    host={
                        "virt_kind": pr.classify_virt_kind(1, "none", dmi, False),
                        "dmi_product_name": prod.strip(),
                    }
                )
            )
            self.assertTrue(meta["host"]["bare_metal_linux"])
            self.assertEqual(meta["host"]["dmi_product_name"], prod.strip())

        # Non-.metal EC2 instances stay virtualized (amazon_ec2).
        for prod in ("c7i.4xlarge", "m6i.large", "Amazon EC2", ""):
            dmi = {
                "sys_vendor": "Amazon EC2\n",
                "product_name": prod,
                "board_vendor": "Amazon EC2\n",
                "bios_vendor": "Amazon EC2\n",
            }
            self.assertFalse(pr.is_aws_bare_metal_product(prod))
            self.assertEqual(
                pr.classify_virt_kind(1, "none", dmi, False), "amazon_ec2"
            )

        # .metal product_name with CPU hypervisor flag True MUST remain virtualized.
        dmi_metal = {
            "sys_vendor": "Amazon EC2",
            "product_name": "c7i.metal",
            "board_vendor": "Amazon EC2",
            "bios_vendor": "Amazon EC2",
        }
        self.assertEqual(
            pr.classify_virt_kind(1, "none", dmi_metal, True), "amazon_ec2"
        )
        self.assertEqual(
            pr.classify_virt_kind(1, "none", {"product_name": "c7i.metal"}, True),
            "hypervisor",
        )

        # .metal product_name when systemd-detect-virt --vm reports a VM -> virtualized.
        self.assertEqual(
            pr.classify_virt_kind(0, "kvm", dmi_metal, False), "kvm"
        )

        # .metal product_name combined with QEMU/Bochs BIOS -> virtualized.
        dmi_spoof = dict(dmi_metal, bios_vendor="QEMU")
        self.assertEqual(
            pr.classify_virt_kind(1, "none", dmi_spoof, False), "qemu"
        )

        # All other hypervisors remain marked virtualized.
        hypervisors = {
            "KVM": "kvm",
            "QEMU": "qemu",
            "Google Compute Engine": "google_compute_engine",
            "VMware, Inc.": "vmware",
            "innotek GmbH VirtualBox": "virtualbox",
            "Xen": "xen",
            "Microsoft Corporation Hyper-V": "hyper-v",
            "Bochs": "bochs",
        }
        for vendor_str, expected in hypervisors.items():
            self.assertEqual(
                pr.classify_virt_kind(
                    1, "none", {"sys_vendor": vendor_str, "product_name": "Standard"}, False
                ),
                expected,
            )


class TestHarnessV2Features(unittest.TestCase):
    def test_scenario_failure_record_and_partial_s5_and_profile(self):
        meta = make_meta()
        meta["profile"] = "cloud-diagnostic"
        meta["scenario_failures"] = {
            "S2": {
                "actor": "baseline_failed",
                "phase": "timed_pair",
                "command": "cargo test --workspace",
                "exit_code": 101,
                "message": "S2 cargo nonzero on pair 1",
                "excerpt": "FAILED: lock test",
                "log_file": "/tmp/fail-cargo.log",
                "xqua_observed": {"xqua_ms": 9500, "tests_passed": 11, "tests_failed": 0},
            }
        }
        pairs = [
            p
            for p in make_full_pairs(10)
            if p["scenario"] in ("S0", "S1", "S4a", "S4b")
        ]
        doc = pr.build_report(
            pairs,
            meta,
            ["S0", "S1", "S2", "S3", "S4a", "S4b", "S5"],
            min_quiet=8,
            ci_rate=Decimal("0.008"),
        )
        self.assertEqual(doc["profile"], "cloud-diagnostic")
        self.assertFalse(doc["measurement_valid"])
        self.assertFalse(doc["publishable"])
        self.assertIn("profile_not_promote", doc["measurement_invalid_reasons"])
        self.assertIn("scenario_failed:S2", doc["measurement_invalid_reasons"])

        s2 = doc["scenarios"]["S2"]
        self.assertEqual(s2["kind"], "failed")
        self.assertEqual(s2["verdict"], "FAIL")
        self.assertEqual(s2["failure_actor"], "baseline_failed")
        self.assertEqual(s2["xqua_observed"]["tests_passed"], 11)

        s5 = doc["scenarios"]["S5"]
        self.assertEqual(s5["verdict"], "PARTIAL")
        self.assertFalse(s5["conclusive"])
        self.assertEqual(s5["missing_sources"], ["S2", "S3"])
        self.assertEqual(s5["present_sources"], ["S0", "S1", "S4a", "S4b"])
        self.assertIsNone(s5["saved_usd_per_100_prs"])
        self.assertIsNotNone(s5["partial_proxy"]["saved_ci_minutes_per_100_prs"])
        self.assertIn("s5_missing_source:S2", doc["publishable_reasons"])
        self.assertIn("s5_missing_source:S3", doc["publishable_reasons"])

    def test_optional_incremental_mode_and_measured_spread(self):
        # Default make_meta() omits incremental_mode -> None in report, 100% compatible.
        pairs = [
            make_pair("S0", i, 10000 + (500 if i == 1 else i * 10), 10000 + i * 5)
            for i in range(1, 11)
        ]
        proc_def, doc_def, _ = run_cli(pairs, make_meta(), scenarios="S0")
        self.assertEqual(proc_def.returncode, 0, proc_def.stderr)
        self.assertIsNone(doc_def["incremental_mode"])
        s0_spread = doc_def["scenarios"]["S0"]["spread"]
        c_spread = doc_def["scenarios"]["S0"]["cargo_spread"]
        self.assertEqual(s0_spread["count"], 10)
        self.assertEqual(s0_spread["first_sample_ms"], 10500)
        self.assertEqual(s0_spread["min_ms"], 10020)
        self.assertEqual(s0_spread["max_ms"], 10500)
        self.assertIsNotNone(s0_spread["iqr_ms"])
        self.assertIsNotNone(s0_spread["first_over_median_ratio"])
        self.assertEqual(c_spread["count"], 10)

        for mode in ("off", "auto"):
            proc_m, doc_m, _ = run_cli(
                pairs, make_meta(incremental_mode=mode), scenarios="S0"
            )
            self.assertEqual(proc_m.returncode, 0, proc_m.stderr)
            self.assertEqual(doc_m["incremental_mode"], mode)

        proc_bad, _, _ = run_cli(
            pairs, make_meta(incremental_mode="always"), scenarios="S0"
        )
        self.assertEqual(proc_bad.returncode, 2)
        self.assertIn("incremental_mode", proc_bad.stderr)


if __name__ == "__main__":
    unittest.main()
