#!/usr/bin/env python3
"""Side-by-side cross-OS benchmark comparator and Day-1/Day-2 reproducibility verifier.

    python3 -B -I scripts/bench/compare_os.py \
      --inputs ubuntu=ubuntu.json macos=macos.json windows=windows.json \
      --out-md cross-os.md \
      [--out-json cross-os.json]

    python3 -B -I scripts/bench/compare_os.py \
      --verify-repro day1.json day2.json \
      [--max-delta-pct 5.0] \
      [--max-warm-delta-ms 15] \
      [--allow-host-mismatch] \
      [--out-md repro.md] \
      [--out-json repro.json]

Pure Python 3 standard library. Writes outputs exclusively with O_EXCL ("x")
and enforces zero em dashes (U+2014).
"""

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP  # noqa: E402
import json  # noqa: E402
import math  # noqa: E402
import os  # noqa: E402

CANONICAL_MEASURED_ORDER = ("S0", "S1", "S2", "S3", "S4a", "S4b")
CANONICAL_EXTRA_ORDER = ("S6", "S7", "S9")
S9_CELL_ORDER = (
    "sandbox=off,read_patch=off",
    "sandbox=off,read_patch=auto",
    "sandbox=auto,read_patch=off",
    "sandbox=auto,read_patch=auto",
    "sandbox=require,read_patch=off",
    "sandbox=require,read_patch=auto",
)
Q_GIB = Decimal("0.1")
Q_PCT = Decimal("0.001")
WARM_FALLBACK_THRESHOLD_MS = 300
EM_DASH = chr(0x2014)


class CompareError(Exception):
    """Raised on CLI usage, validation, or O_EXCL file errors (exit code 2)."""


def parse_label_inputs(raw_inputs):
    if not raw_inputs:
        raise CompareError("--inputs requires at least one LABEL=PATH entry")
    parsed = []
    seen = set()
    for item in raw_inputs:
        if "=" not in item:
            raise CompareError(f"invalid --inputs entry (expected LABEL=PATH): {item}")
        label, path = item.split("=", 1)
        label = label.strip()
        path = path.strip()
        if not label or not path:
            raise CompareError(f"invalid --inputs entry (empty label or path): {item}")
        if label in seen:
            raise CompareError(f"duplicate input label: {label}")
        seen.add(label)
        parsed.append((label, path))
    return parsed


def validate_v2_artifact(label, doc):
    if not isinstance(doc, dict):
        raise CompareError(f"{label}: artifact root must be a JSON object")
    if doc.get("v") != 2:
        raise CompareError(f"{label}: expected JSON v2 artifact (got v={doc.get('v')!r})")
    for req_dict in ("host", "toolchain", "xqua", "fsync_probe", "scenarios"):
        if not isinstance(doc.get(req_dict), dict):
            raise CompareError(f"{label}: missing or non-object '{req_dict}'")
    if not isinstance(doc.get("publishable"), bool):
        raise CompareError(f"{label}: 'publishable' must be a boolean")
    if not isinstance(doc.get("publishable_reasons"), list):
        raise CompareError(f"{label}: 'publishable_reasons' must be a list")
    return doc


def load_artifacts(labeled_paths):
    loaded = []
    for label, path in labeled_paths:
        try:
            with open(path, "r", encoding="utf-8") as handle:
                doc = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise CompareError(f"cannot read artifact for {label} ({path}): {exc}") from exc
        loaded.append((label, path, validate_v2_artifact(label, doc)))
    return loaded


def _infer_sandbox_backend(host):
    if host.get("sandbox_backend"):
        return str(host["sandbox_backend"])
    os_name = host.get("os", "")
    if os_name == "Linux":
        return "landlock"
    if os_name == "Darwin":
        return "seatbelt"
    if os_name == "Windows":
        return "windows-restricted-v2"
    return "unknown"


def _derive_validity(doc):
    scenarios = doc.get("scenarios") or {}
    extra = doc.get("extra_scenarios") or {}
    reasons = list(doc.get("publishable_reasons") or [])
    if "measurement_valid" in doc and isinstance(doc["measurement_valid"], bool):
        m_valid = doc["measurement_valid"]
        m_reasons = list(doc.get("measurement_invalid_reasons") or [])
    else:
        s0 = scenarios.get("S0")
        s0_sem_failed = (
            (s0.get("semantic_checks") or {}).get("failed", 0)
            if isinstance(s0, dict)
            else 0
        )
        pure_loss = {"s0_failed", "scenario_failed:S0"} if s0_sem_failed == 0 else set()
        m_reasons = sorted(r for r in reasons if r not in pure_loss)
        m_valid = len(m_reasons) == 0

    if "targets_met" in doc and isinstance(doc["targets_met"], bool):
        t_met = doc["targets_met"]
    else:
        any_fail = any(
            sc.get("verdict") == "FAIL"
            for sc in list(scenarios.values()) + list(extra.values())
            if isinstance(sc, dict)
        )
        s0 = scenarios.get("S0")
        t_met = bool(isinstance(s0, dict) and s0.get("verdict") == "PASS" and not any_fail)

    return m_valid, m_reasons, t_met


def _fmt_gib(mem_bytes):
    if not isinstance(mem_bytes, int) or mem_bytes <= 0:
        return "n/a"
    gib = (Decimal(mem_bytes) / Decimal(1024 ** 3)).quantize(Q_GIB, rounding=ROUND_HALF_UP)
    return f"{gib} GiB"


def _fmt_val(val, suffix=""):
    if val is None:
        return "n/a"
    return f"{val}{suffix}"


def _fmt_delta_ms(delta):
    if delta is None:
        return "n/a"
    sign = "+" if delta > 0 else ""
    return f"{sign}{delta}"


def _md_cell(text):
    clean = str(text).replace(EM_DASH, "-").replace("|", "\\|").replace("\n", " ")
    return clean


def build_comparison_summary(artifacts):
    labels = [lbl for lbl, _path, _doc in artifacts]
    overall_publishable = all(doc["publishable"] for _lbl, _p, doc in artifacts)
    banner_status = "PUBLISHABLE" if overall_publishable else "NON-PUBLISHABLE"

    hosts_summary = {}
    scenario_ids = []
    extra_ids = []

    for label, path, doc in artifacts:
        host = doc["host"]
        fp_before = (doc["fsync_probe"] or {}).get("before") or {}
        fp_after = (doc["fsync_probe"] or {}).get("after") or {}
        m_valid, m_reasons, t_met = _derive_validity(doc)

        hosts_summary[label] = {
            "artifact_path": path,
            "commit": doc.get("commit"),
            "dirty": doc.get("dirty"),
            "dry_run": bool(doc.get("dry_run", False)),
            "smoke": bool(doc.get("smoke", False)),
            "runs": doc.get("runs"),
            "min_quiet": doc.get("min_quiet"),
            "worktrees": doc.get("worktrees"),
            "jobs": doc.get("jobs"),
            "daemon_mode": doc.get("daemon_mode", "auto"),
            "incremental_mode": doc.get("incremental_mode", "off"),
            "os": host.get("os"),
            "arch": host.get("arch"),
            "cpu_model": host.get("cpu_model"),
            "nproc": host.get("nproc"),
            "mem_bytes": host.get("mem_bytes"),
            "mem_gib": _fmt_gib(host.get("mem_bytes")),
            "fs_type": host.get("fs_type"),
            "virt_kind": host.get("virt_kind"),
            "bare_metal_linux": bool(host.get("bare_metal_linux", False)),
            "sandbox_backend": _infer_sandbox_backend(host),
            "toolchain_channel": doc["toolchain"].get("channel"),
            "xqua_version": doc["xqua"].get("version"),
            "fsync_before_median_us": fp_before.get("median_us"),
            "fsync_before_p90_us": fp_before.get("p90_us"),
            "fsync_after_median_us": fp_after.get("median_us"),
            "fsync_after_p90_us": fp_after.get("p90_us"),
            "publishable": doc["publishable"],
            "publishable_reasons": list(doc["publishable_reasons"]),
            "measurement_valid": m_valid,
            "measurement_invalid_reasons": m_reasons,
            "targets_met": t_met,
            "windows_defender": host.get("windows_defender"),
            "windows_atlmfc": host.get("windows_atlmfc"),
        }

        for sid in doc["scenarios"]:
            if sid not in scenario_ids:
                scenario_ids.append(sid)
        for sid in doc.get("extra_scenarios") or {}:
            if sid not in extra_ids:
                extra_ids.append(sid)

    ordered_scenarios = [s for s in CANONICAL_MEASURED_ORDER + ("S5",) if s in scenario_ids]
    for s in scenario_ids:
        if s not in ordered_scenarios:
            ordered_scenarios.append(s)

    ordered_extra = [s for s in CANONICAL_EXTRA_ORDER if s in extra_ids]
    for s in extra_ids:
        if s not in ordered_extra:
            ordered_extra.append(s)

    scenarios_out = {}
    s1_disk_out = {}
    for sid in ordered_scenarios:
        per_label = {}
        for label, _path, doc in artifacts:
            sc = doc["scenarios"].get(sid)
            if sc is None:
                per_label[label] = None
                continue
            if sc.get("kind") == "derived_proxy":
                partial_p = sc.get("partial_proxy") or {}
                per_label[label] = {
                    "kind": "derived_proxy",
                    "verdict": sc.get("verdict"),
                    "conclusive": sc.get("conclusive"),
                    "missing_sources": sc.get("missing_sources") or [],
                    "xqua_ci_minutes_per_100_prs": sc.get("xqua_ci_minutes_per_100_prs")
                    if sc.get("xqua_ci_minutes_per_100_prs") is not None
                    else partial_p.get("xqua_ci_minutes_per_100_prs"),
                    "cargo_ci_minutes_per_100_prs": sc.get("cargo_ci_minutes_per_100_prs")
                    if sc.get("cargo_ci_minutes_per_100_prs") is not None
                    else partial_p.get("cargo_ci_minutes_per_100_prs"),
                    "saved_ci_minutes_per_100_prs": sc.get("saved_ci_minutes_per_100_prs")
                    if sc.get("saved_ci_minutes_per_100_prs") is not None
                    else partial_p.get("saved_ci_minutes_per_100_prs"),
                    "xqua_usd_per_100_prs": sc.get("xqua_usd_per_100_prs")
                    if sc.get("xqua_usd_per_100_prs") is not None
                    else partial_p.get("xqua_usd_per_100_prs"),
                    "cargo_usd_per_100_prs": sc.get("cargo_usd_per_100_prs")
                    if sc.get("cargo_usd_per_100_prs") is not None
                    else partial_p.get("cargo_usd_per_100_prs"),
                    "saved_usd_per_100_prs": sc.get("saved_usd_per_100_prs")
                    if sc.get("saved_usd_per_100_prs") is not None
                    else partial_p.get("saved_usd_per_100_prs"),
                    "speedup_x": sc.get("speedup_x")
                    if sc.get("speedup_x") is not None
                    else partial_p.get("speedup_x"),
                }
            else:
                xm = sc.get("xqua_median_ms")
                cm = sc.get("cargo_median_ms")
                delta = (xm - cm) if (isinstance(xm, int) and isinstance(cm, int)) else None
                sem = sc.get("semantic_checks") or {}
                entry = {
                    "kind": sc.get("kind", "measured"),
                    "verdict": sc.get("verdict"),
                    "conclusive": sc.get("conclusive"),
                    "failure_actor": sc.get("failure_actor"),
                    "quiet_pairs": sc.get("quiet_pairs"),
                    "total_pairs": sc.get("total_pairs"),
                    "xqua_median_ms": xm,
                    "cargo_median_ms": cm,
                    "xqua_p90_ms": sc.get("xqua_p90_ms"),
                    "cargo_p90_ms": sc.get("cargo_p90_ms"),
                    "delta_ms": delta,
                    "ratio_xqua_over_cargo": sc.get("ratio_xqua_over_cargo"),
                    "speedup_x": sc.get("speedup_x"),
                    "semantic_passed": sem.get("passed", 0),
                    "semantic_failed": sem.get("failed", 0),
                }
                if sid == "S1" and isinstance(sc.get("disk_bytes"), dict):
                    db = sc["disk_bytes"]
                    s1_disk_out[label] = {
                        "xqua_total": db.get("xqua_total"),
                        "cargo_total": db.get("cargo_total"),
                        "ratio_xqua_over_cargo": db.get("ratio_xqua_over_cargo"),
                    }
                    entry["disk_bytes"] = dict(s1_disk_out[label])
                if sid == "S4b" and isinstance(sc.get("audit_units"), dict):
                    entry["audit_units"] = dict(sc["audit_units"])
                per_label[label] = entry
        scenarios_out[sid] = per_label

    extra_out = {}
    for sid in ordered_extra:
        per_label = {}
        for label, _path, doc in artifacts:
            esc = (doc.get("extra_scenarios") or {}).get(sid)
            if esc is None:
                per_label[label] = None
                continue
            if esc.get("kind") == "safety_matrix":
                per_label[label] = {
                    "kind": "safety_matrix",
                    "verdict": esc.get("verdict"),
                    "conclusive": esc.get("conclusive"),
                    "baseline_off_off_cold_median_ms": esc.get("baseline_off_off_cold_median_ms"),
                    "baseline_off_off_warm_median_ms": esc.get("baseline_off_off_warm_median_ms"),
                    "default_auto_auto_cold_median_ms": esc.get("default_auto_auto_cold_median_ms"),
                    "default_auto_auto_warm_median_ms": esc.get("default_auto_auto_warm_median_ms"),
                    "default_cold_ratio_over_off_off": esc.get("default_cold_ratio_over_off_off"),
                    "default_warm_ratio_over_off_off": esc.get("default_warm_ratio_over_off_off"),
                    "cells": esc.get("cells") or {},
                    "skipped_cells": esc.get("skipped_cells") or {},
                    "semantic_passed": (esc.get("semantic_checks") or {}).get("passed", 0),
                    "semantic_failed": (esc.get("semantic_checks") or {}).get("failed", 0),
                }
            else:
                xm = esc.get("xqua_median_ms")
                cm = esc.get("cargo_median_ms")
                delta = (xm - cm) if (isinstance(xm, int) and isinstance(cm, int)) else None
                sem = esc.get("semantic_checks") or {}
                per_label[label] = {
                    "kind": "measured",
                    "verdict": esc.get("verdict"),
                    "conclusive": esc.get("conclusive"),
                    "quiet_pairs": esc.get("quiet_pairs"),
                    "total_pairs": esc.get("total_pairs"),
                    "xqua_median_ms": xm,
                    "cargo_median_ms": cm,
                    "xqua_p90_ms": esc.get("xqua_p90_ms"),
                    "cargo_p90_ms": esc.get("cargo_p90_ms"),
                    "delta_ms": delta,
                    "ratio_xqua_over_cargo": esc.get("ratio_xqua_over_cargo"),
                    "speedup_x": esc.get("speedup_x"),
                    "replayed_suites_median": esc.get("replayed_suites_median"),
                    "executed_suites_median": esc.get("executed_suites_median"),
                    "io_fsyncs_median": esc.get("io_fsyncs_median"),
                    "replay_supported": esc.get("replay_supported"),
                    "semantic_passed": sem.get("passed", 0),
                    "semantic_failed": sem.get("failed", 0),
                }
        extra_out[sid] = per_label

    return {
        "v": 1,
        "kind": "cross_os_comparison",
        "overall_publishable": overall_publishable,
        "banner_status": banner_status,
        "labels": labels,
        "hosts": hosts_summary,
        "scenarios": scenarios_out,
        "s1_disk": s1_disk_out,
        "extra_scenarios": extra_out,
    }


def render_markdown(summary):
    labels = summary["labels"]
    lines = ["# xqua Cross-OS Benchmark Comparison", ""]

    if summary["overall_publishable"]:
        lines.append(
            "> **STATUS: PUBLISHABLE** - All compared artifacts passed fail-closed "
            "bare-metal Linux publishability gates."
        )
    else:
        non_pub = [
            f"{lbl} ({','.join(summary['hosts'][lbl]['publishable_reasons']) or 'non_publishable'})"
            for lbl in labels
            if not summary["hosts"][lbl]["publishable"]
        ]
        lines.append(
            "> **STATUS: NON-PUBLISHABLE (DIAGNOSTIC / CROSS-OS COMPARISON)** - "
            f"Non-publishable inputs: {'; '.join(non_pub)}. "
            "Only unvirtualized bare-metal Linux runs with publishable=true qualify for "
            "external promotional citations."
        )
    lines.append("")

    # Host fingerprint & publishability table
    lines.append("## Host Hardware, OS, Sandbox, and fsync Fingerprint")
    lines.append("")
    lines.append(
        "| Label | OS / Arch | CPU (Cores) | RAM | FS | Virt / Bare Metal | "
        "Sandbox / Daemon | fsync Before/After med (p90) us | Publishable (Validity) |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    win_notes = []
    for lbl in labels:
        h = summary["hosts"][lbl]
        os_arch = f"{h['os']} / {h['arch']}"
        cpu_str = f"{h['cpu_model']} ({h['nproc']})"
        virt_str = f"{h['virt_kind']} (bare_metal_linux={str(h['bare_metal_linux']).lower()})"
        sb_str = f"{h['sandbox_backend']} / daemon={h['daemon_mode']}"
        fsync_str = (
            f"{_fmt_val(h['fsync_before_median_us'])} ({_fmt_val(h['fsync_before_p90_us'])}) / "
            f"{_fmt_val(h['fsync_after_median_us'])} ({_fmt_val(h['fsync_after_p90_us'])})"
        )
        reasons = ",".join(h["publishable_reasons"]) if h["publishable_reasons"] else "none"
        pub_str = (
            f"pub={str(h['publishable']).lower()}, "
            f"valid={str(h['measurement_valid']).lower()}, "
            f"targets={str(h['targets_met']).lower()} [{reasons}]"
        )
        row = [
            lbl,
            os_arch,
            cpu_str,
            h["mem_gib"],
            h["fs_type"],
            virt_str,
            sb_str,
            fsync_str,
            pub_str,
        ]
        lines.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
        if isinstance(h.get("windows_defender"), dict) or isinstance(h.get("windows_atlmfc"), dict):
            wd = h.get("windows_defender") or {}
            atl = h.get("windows_atlmfc") or {}
            win_notes.append(
                f"- `{lbl}` Windows environment: Defender status={wd.get('status', 'n/a')} "
                f"(realtime={wd.get('realtime_protection_enabled')}, "
                f"excluded={wd.get('xqua_home_excluded')}); "
                f"atlmfc present={atl.get('present')} ({atl.get('note', 'n/a')})."
            )
    if win_notes:
        lines.append("")
        lines.extend(_md_cell(n) for n in win_notes)
    lines.append("")

    # Measured core scenarios table (S0..S4b)
    measured_sids = [
        sid
        for sid, per_lbl in summary["scenarios"].items()
        if any((v or {}).get("kind") in ("measured", "failed") for v in per_lbl.values())
    ]
    if measured_sids:
        lines.append("## Core Promotion Scenarios (Measured)")
        lines.append("")
        lines.append(
            "| Scenario | Label | Verdict (Quiet) | xqua med (p90) ms | cargo med (p90) ms | "
            "delta_ms (xqua - cargo) | ratio (xqua/cargo) | speedup_x | Semantic Checks |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for sid in measured_sids:
            for lbl in labels:
                sc = summary["scenarios"][sid].get(lbl)
                if sc is None:
                    lines.append(
                        f"| {_md_cell(sid)} | {_md_cell(lbl)} | n/a | n/a | n/a | n/a | n/a | n/a | n/a |"
                    )
                    continue
                actor = sc.get("failure_actor")
                verdict_tag = f"{sc['verdict']} [{actor}]" if actor else str(sc["verdict"])
                verdict_q = f"{verdict_tag} ({sc['quiet_pairs']}/{sc['total_pairs']})"
                x_str = f"{_fmt_val(sc['xqua_median_ms'])} ({_fmt_val(sc['xqua_p90_ms'])})"
                c_str = f"{_fmt_val(sc['cargo_median_ms'])} ({_fmt_val(sc['cargo_p90_ms'])})"
                d_str = _fmt_delta_ms(sc["delta_ms"])
                r_str = _fmt_val(sc["ratio_xqua_over_cargo"])
                sp_str = _fmt_val(sc["speedup_x"], "x")
                sem_tot = int(sc["semantic_passed"] or 0) + int(sc["semantic_failed"] or 0)
                sem_str = f"{sc['semantic_passed']}/{sem_tot} passed (failed={sc['semantic_failed']})"
                row = [sid, lbl, verdict_q, x_str, c_str, d_str, r_str, sp_str, sem_str]
                lines.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
        lines.append("")

    # S1 disk footprint ratio table
    if summary["s1_disk"]:
        lines.append("## S1 Multi-Worktree Disk Footprint Ratio")
        lines.append("")
        lines.append("| Label | xqua Total Bytes | cargo Total Bytes | Disk Ratio (xqua/cargo) |")
        lines.append("| --- | --- | --- | --- |")
        for lbl in labels:
            db = summary["s1_disk"].get(lbl)
            if db is None:
                lines.append(f"| {_md_cell(lbl)} | n/a | n/a | n/a |")
            else:
                lines.append(
                    f"| {_md_cell(lbl)} | {_md_cell(_fmt_val(db['xqua_total']))} | "
                    f"{_md_cell(_fmt_val(db['cargo_total']))} | "
                    f"{_md_cell(_fmt_val(db['ratio_xqua_over_cargo']))} |"
                )
        lines.append("")

    # S5 derived 100-PR proxy
    if "S5" in summary["scenarios"]:
        lines.append("## S5 Derived 100-PR CI Minutes and Cost Proxy")
        lines.append("")
        lines.append(
            "| Label | Verdict | xqua CI min / 100 PRs | cargo CI min / 100 PRs | "
            "Saved min | Saved USD | Speedup |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for lbl in labels:
            s5 = summary["scenarios"]["S5"].get(lbl)
            if s5 is None:
                lines.append(f"| {_md_cell(lbl)} | n/a | n/a | n/a | n/a | n/a | n/a |")
            else:
                saved_usd = (
                    f"${s5['saved_usd_per_100_prs']}"
                    if s5.get("saved_usd_per_100_prs") is not None
                    else "n/a"
                )
                s5_verdict = s5.get("verdict", "n/a")
                missing = s5.get("missing_sources") or []
                if s5_verdict == "PARTIAL" and missing:
                    s5_verdict = f"PARTIAL (missing: {','.join(missing)})"
                row = [
                    lbl,
                    s5_verdict,
                    _fmt_val(s5.get("xqua_ci_minutes_per_100_prs")),
                    _fmt_val(s5.get("cargo_ci_minutes_per_100_prs")),
                    _fmt_val(s5.get("saved_ci_minutes_per_100_prs")),
                    saved_usd,
                    _fmt_val(s5.get("speedup_x"), "x"),
                ]
                lines.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
        lines.append("")

    # Extra scenarios (S6, S7, S9)
    extra = summary["extra_scenarios"]
    s6_s7 = [sid for sid in ("S6", "S7") if sid in extra]
    if s6_s7:
        lines.append("## Extra v0.11.0 Test Scenarios (S6 Replay and S7 Full Test)")
        lines.append("")
        lines.append(
            "| Scenario | Label | Verdict (Quiet) | xqua med (p90) ms | cargo med (p90) ms | "
            "delta_ms | ratio (xqua/cargo) | speedup_x | Replayed / Executed Suites | "
            "io.fsyncs med | Semantic Checks |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for sid in s6_s7:
            for lbl in labels:
                esc = extra[sid].get(lbl)
                if esc is None:
                    lines.append(
                        f"| {_md_cell(sid)} | {_md_cell(lbl)} | n/a | n/a | n/a | "
                        "n/a | n/a | n/a | n/a | n/a | n/a |"
                    )
                    continue
                verdict_q = f"{esc['verdict']} ({esc['quiet_pairs']}/{esc['total_pairs']})"
                x_str = f"{_fmt_val(esc['xqua_median_ms'])} ({_fmt_val(esc['xqua_p90_ms'])})"
                c_str = f"{_fmt_val(esc['cargo_median_ms'])} ({_fmt_val(esc['cargo_p90_ms'])})"
                suites_str = (
                    f"replayed={_fmt_val(esc['replayed_suites_median'])}, "
                    f"executed={_fmt_val(esc['executed_suites_median'])}"
                )
                sem_tot = int(esc["semantic_passed"] or 0) + int(esc["semantic_failed"] or 0)
                sem_str = f"{esc['semantic_passed']}/{sem_tot} passed"
                row = [
                    sid,
                    lbl,
                    verdict_q,
                    x_str,
                    c_str,
                    _fmt_delta_ms(esc["delta_ms"]),
                    _fmt_val(esc["ratio_xqua_over_cargo"]),
                    _fmt_val(esc["speedup_x"], "x"),
                    suites_str,
                    _fmt_val(esc["io_fsyncs_median"]),
                    sem_str,
                ]
                lines.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
        lines.append("")

    if "S9" in extra:
        lines.append("## Extra v0.11.0 Scenario S9: Cost of Safety Matrix")
        lines.append("")
        lines.append(
            "| Label | Cell (sandbox, read_patch) | Cold med (p90) ms | "
            "Cold Ratio / Delta vs off,off | Warm med (p90) ms | "
            "Warm Ratio / Delta vs off,off | Warm io.fsyncs |"
        )
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for lbl in labels:
            s9 = extra["S9"].get(lbl)
            if s9 is None:
                lines.append(f"| {_md_cell(lbl)} | n/a | n/a | n/a | n/a | n/a | n/a |")
                continue
            cells = s9.get("cells") or {}
            skipped = s9.get("skipped_cells") or {}
            for ckey in S9_CELL_ORDER:
                if ckey in skipped:
                    reason = skipped[ckey].get("reason", "skipped")
                    lines.append(
                        f"| {_md_cell(lbl)} | {_md_cell(ckey)} | SKIPPED ({_md_cell(reason)}) | "
                        "n/a | SKIPPED | n/a | n/a |"
                    )
                elif ckey in cells:
                    cell = cells[ckey]
                    c_med_p90 = (
                        f"{_fmt_val(cell.get('cold_median_ms'))} "
                        f"({_fmt_val(cell.get('cold_p90_ms'))})"
                    )
                    c_rel = (
                        f"{_fmt_val(cell.get('cold_ratio_over_off_off'))} "
                        f"({_fmt_delta_ms(cell.get('cold_delta_ms_over_off_off'))} ms)"
                    )
                    w_med_p90 = (
                        f"{_fmt_val(cell.get('warm_median_ms'))} "
                        f"({_fmt_val(cell.get('warm_p90_ms'))})"
                    )
                    w_rel = (
                        f"{_fmt_val(cell.get('warm_ratio_over_off_off'))} "
                        f"({_fmt_delta_ms(cell.get('warm_delta_ms_over_off_off'))} ms)"
                    )
                    row = [
                        lbl,
                        ckey,
                        c_med_p90,
                        c_rel,
                        w_med_p90,
                        w_rel,
                        _fmt_val(cell.get("warm_io_fsyncs_median")),
                    ]
                    lines.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
        lines.append("")

    md = "\n".join(lines).replace(EM_DASH, "-")
    if not md.endswith("\n"):
        md += "\n"
    return md


def write_text_exclusive(path, content):
    if EM_DASH in content:
        raise CompareError(f"refusing to write content containing em dash to {path}")
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    try:
        with open(path, "x", encoding="utf-8") as handle:
            handle.write(content)
    except FileExistsError as exc:
        raise CompareError(f"output file already exists: {path}") from exc
    except OSError as exc:
        raise CompareError(f"cannot write output file {path}: {exc}") from exc


# --- Day-1 vs Day-2 reproducibility verification (--verify-repro) ------------


def _load_raw_json(label, path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise CompareError(f"cannot read {label} ({path}): {exc}") from exc
    if not isinstance(data, dict):
        raise CompareError(f"{label} ({path}): root must be a JSON object")
    return data


def _detect_repro_kind(label, doc):
    if doc.get("v") == 2 and isinstance(doc.get("scenarios"), dict):
        validate_v2_artifact(label, doc)
        return "promote-bench"
    if doc.get("suite") == "oss-bench":
        for req_key, expected_type in (
            ("host", dict),
            ("xqua", dict),
            ("projects", list),
        ):
            if not isinstance(doc.get(req_key), expected_type):
                raise CompareError(
                    f"{label}: oss-bench artifact missing or invalid '{req_key}'"
                )
        return "oss-bench"
    raise CompareError(
        f"{label}: unsupported artifact format (expected promote JSON v2 or suite='oss-bench')"
    )


def _extract_toolchain_channel(doc):
    tc = doc.get("toolchain")
    if isinstance(tc, dict) and tc.get("channel"):
        return str(tc["channel"]).strip()
    if doc.get("toolchain_channel"):
        return str(doc["toolchain_channel"]).strip()
    return None


def _derive_oss_validity(doc):
    projects = [p for p in (doc.get("projects") or []) if isinstance(p, dict)]
    non_skipped = [p for p in projects if not p.get("skipped")]
    all_conclusive = bool(non_skipped) and all(
        p.get("all_cases_conclusive") is True for p in non_skipped
    )
    has_failures = bool(doc.get("has_failures"))
    dry_run = bool(doc.get("dry_run"))

    reasons = list(doc.get("measurement_invalid_reasons") or [])
    if dry_run and "dry_run" not in reasons:
        reasons.append("dry_run")
    if has_failures and "has_failures" not in reasons:
        reasons.append("has_failures")
    if not all_conclusive and "cases_not_conclusive" not in reasons:
        reasons.append("cases_not_conclusive")

    if isinstance(doc.get("measurement_valid"), bool):
        valid = bool(
            doc["measurement_valid"]
            and not has_failures
            and all_conclusive
            and not dry_run
        )
        if not valid and not reasons:
            reasons.append("measurement_invalid")
    else:
        valid = (not has_failures) and all_conclusive and (not dry_run)
    return valid, sorted(set(reasons))


def _parse_dec(raw):
    if raw is None or isinstance(raw, bool):
        return None
    try:
        d = Decimal(str(raw))
    except InvalidOperation:
        return None
    return d if d.is_finite() else None


def _is_plain_int(val):
    return isinstance(val, int) and not isinstance(val, bool)


def _evaluate_repro_metric(
    item_id,
    r1_raw,
    r2_raw,
    x1_ms,
    x2_ms,
    max_delta_pct_dec,
    max_warm_delta_ms,
    *,
    status_ok=True,
):
    r1 = _parse_dec(r1_raw)
    r2 = _parse_dec(r2_raw)
    rel_pct = None
    ratio_ok = False

    if status_ok and r1 is not None and r2 is not None:
        if r1 == 0 and r2 == 0:
            rel_pct = Decimal("0.000")
            ratio_ok = True
        elif r1 > 0:
            rel_pct = (abs(r2 - r1) * Decimal(100)) / r1
            ratio_ok = rel_pct <= max_delta_pct_dec

    both_sub_300 = (
        status_ok
        and _is_plain_int(x1_ms)
        and _is_plain_int(x2_ms)
        and x1_ms <= WARM_FALLBACK_THRESHOLD_MS
        and x2_ms <= WARM_FALLBACK_THRESHOLD_MS
    )
    abs_delta_ms = (
        abs(x1_ms - x2_ms) if (_is_plain_int(x1_ms) and _is_plain_int(x2_ms)) else None
    )
    warm_ok = bool(
        both_sub_300
        and abs_delta_ms is not None
        and abs_delta_ms <= max_warm_delta_ms
    )

    passed = bool(status_ok and (ratio_ok or warm_ok))
    if not status_ok:
        gate_used = "status_failed"
    elif ratio_ok:
        gate_used = "ratio_pct"
    elif warm_ok:
        gate_used = "warm_ms"
    else:
        gate_used = "exceeded"

    return {
        "id": item_id,
        "day1_ratio": str(r1_raw) if r1_raw is not None else None,
        "day2_ratio": str(r2_raw) if r2_raw is not None else None,
        "rel_delta_pct": (
            f"{rel_pct.quantize(Q_PCT, rounding=ROUND_HALF_UP):.3f}"
            if rel_pct is not None
            else None
        ),
        "day1_xqua_ms": x1_ms if _is_plain_int(x1_ms) else None,
        "day2_xqua_ms": x2_ms if _is_plain_int(x2_ms) else None,
        "abs_delta_ms": abs_delta_ms,
        "passed": passed,
        "gate_used": gate_used,
    }


def verify_reproducibility(
    day1_doc,
    day2_doc,
    *,
    day1_path="day1.json",
    day2_path="day2.json",
    max_delta_pct=5.0,
    max_warm_delta_ms=15,
    allow_host_mismatch=False,
):
    """Compare Day-1 vs Day-2 promote-bench or oss-bench artifacts for reproducibility."""
    if not math.isfinite(max_delta_pct) or max_delta_pct < 0.0:
        raise CompareError(f"--max-delta-pct must be finite and >= 0 (got {max_delta_pct})")
    if not _is_plain_int(max_warm_delta_ms) or max_warm_delta_ms < 0:
        raise CompareError(
            f"--max-warm-delta-ms must be an integer >= 0 (got {max_warm_delta_ms})"
        )

    kind1 = _detect_repro_kind("day1", day1_doc)
    kind2 = _detect_repro_kind("day2", day2_doc)
    if kind1 != kind2:
        raise CompareError(
            f"cannot compare mismatched artifact types: day1 is {kind1}, day2 is {kind2}"
        )

    max_pct_dec = Decimal(str(max_delta_pct))

    # 1. Provenance checks
    prov_checks = []
    c1 = day1_doc.get("commit")
    c2 = day2_doc.get("commit")
    if c1 is not None or c2 is not None:
        c_ok = bool(c1 and c2 and str(c1) == str(c2))
        prov_checks.append(
            {"field": "commit", "day1": c1, "day2": c2, "passed": c_ok, "skipped": False}
        )

    sha1 = (day1_doc.get("xqua") or {}).get("sha256")
    sha2 = (day2_doc.get("xqua") or {}).get("sha256")
    sha_ok = bool(sha1 and sha2 and str(sha1) == str(sha2))
    prov_checks.append(
        {"field": "xqua.sha256", "day1": sha1, "day2": sha2, "passed": sha_ok, "skipped": False}
    )

    tc1 = _extract_toolchain_channel(day1_doc)
    tc2 = _extract_toolchain_channel(day2_doc)
    if tc1 is not None or tc2 is not None:
        tc_ok = bool(tc1 and tc2 and tc1 == tc2)
        prov_checks.append(
            {
                "field": "toolchain.channel",
                "day1": tc1,
                "day2": tc2,
                "passed": tc_ok,
                "skipped": False,
            }
        )

    dmi1 = str((day1_doc.get("host") or {}).get("dmi_product_name") or "").strip()
    dmi2 = str((day2_doc.get("host") or {}).get("dmi_product_name") or "").strip()
    dmi_ok = True if allow_host_mismatch else (dmi1 == dmi2)
    prov_checks.append(
        {
            "field": "host.dmi_product_name",
            "day1": dmi1,
            "day2": dmi2,
            "passed": dmi_ok,
            "skipped": bool(allow_host_mismatch),
        }
    )
    provenance_passed = all(item["passed"] for item in prov_checks)

    # 2. Validity checks
    if kind1 == "promote-bench":
        v1_ok, v1_reasons, _ = _derive_validity(day1_doc)
        v2_ok, v2_reasons, _ = _derive_validity(day2_doc)
    else:
        v1_ok, v1_reasons = _derive_oss_validity(day1_doc)
        v2_ok, v2_reasons = _derive_oss_validity(day2_doc)
    validity = {
        "day1_valid": v1_ok,
        "day1_reasons": v1_reasons,
        "day2_valid": v2_ok,
        "day2_reasons": v2_reasons,
        "passed": bool(v1_ok and v2_ok),
    }

    # 3. Metric checks across shared scenarios / cases
    metrics = []
    if kind1 == "promote-bench":
        sc1_map = day1_doc.get("scenarios") or {}
        sc2_map = day2_doc.get("scenarios") or {}
        for sid in CANONICAL_MEASURED_ORDER:
            if sid in sc1_map and sid in sc2_map:
                s1 = sc1_map[sid]
                s2 = sc2_map[sid]
                st_ok = (
                    s1.get("kind") == "measured"
                    and s2.get("kind") == "measured"
                    and s1.get("conclusive") is True
                    and s2.get("conclusive") is True
                )
                metrics.append(
                    _evaluate_repro_metric(
                        sid,
                        s1.get("ratio_xqua_over_cargo"),
                        s2.get("ratio_xqua_over_cargo"),
                        s1.get("xqua_median_ms"),
                        s2.get("xqua_median_ms"),
                        max_pct_dec,
                        max_warm_delta_ms,
                        status_ok=st_ok,
                    )
                )

        ex1_map = day1_doc.get("extra_scenarios") or {}
        ex2_map = day2_doc.get("extra_scenarios") or {}
        for sid in ("S6", "S7"):
            if sid in ex1_map and sid in ex2_map:
                e1 = ex1_map[sid]
                e2 = ex2_map[sid]
                st_ok = (
                    e1.get("kind") == "measured"
                    and e2.get("kind") == "measured"
                    and e1.get("conclusive") is True
                    and e2.get("conclusive") is True
                )
                metrics.append(
                    _evaluate_repro_metric(
                        sid,
                        e1.get("ratio_xqua_over_cargo"),
                        e2.get("ratio_xqua_over_cargo"),
                        e1.get("xqua_median_ms"),
                        e2.get("xqua_median_ms"),
                        max_pct_dec,
                        max_warm_delta_ms,
                        status_ok=st_ok,
                    )
                )
        if "S9" in ex1_map and "S9" in ex2_map:
            s9_1 = ex1_map["S9"]
            s9_2 = ex2_map["S9"]
            cells1 = s9_1.get("cells") or {}
            cells2 = s9_2.get("cells") or {}
            for ckey in S9_CELL_ORDER:
                if ckey in cells1 and ckey in cells2:
                    c1_obj = cells1[ckey]
                    c2_obj = cells2[ckey]
                    c_ok = bool(c1_obj.get("conclusive") and c2_obj.get("conclusive"))
                    metrics.append(
                        _evaluate_repro_metric(
                            f"S9:{ckey}:cold",
                            c1_obj.get("cold_ratio_over_off_off"),
                            c2_obj.get("cold_ratio_over_off_off"),
                            c1_obj.get("cold_median_ms"),
                            c2_obj.get("cold_median_ms"),
                            max_pct_dec,
                            max_warm_delta_ms,
                            status_ok=c_ok,
                        )
                    )
                    metrics.append(
                        _evaluate_repro_metric(
                            f"S9:{ckey}:warm",
                            c1_obj.get("warm_ratio_over_off_off"),
                            c2_obj.get("warm_ratio_over_off_off"),
                            c1_obj.get("warm_median_ms"),
                            c2_obj.get("warm_median_ms"),
                            max_pct_dec,
                            max_warm_delta_ms,
                            status_ok=c_ok,
                        )
                    )
    else:
        p1_by_name = {
            p["name"]: p
            for p in (day1_doc.get("projects") or [])
            if isinstance(p, dict) and p.get("name") and not p.get("skipped")
        }
        p2_by_name = {
            p["name"]: p
            for p in (day2_doc.get("projects") or [])
            if isinstance(p, dict) and p.get("name") and not p.get("skipped")
        }
        for pname, p1 in p1_by_name.items():
            p2 = p2_by_name.get(pname)
            if p2 is None:
                continue
            cases1 = p1.get("cases") or {}
            cases2 = p2.get("cases") or {}
            for cname, c1_tools in cases1.items():
                c2_tools = cases2.get(cname)
                if not isinstance(c1_tools, dict) or not isinstance(c2_tools, dict):
                    continue
                shared_xqua_tools = [
                    t
                    for t in c1_tools
                    if t in c2_tools and t not in ("cargo", "sccache")
                ]
                for tool in shared_xqua_tools:
                    t1 = c1_tools[tool]
                    t2 = c2_tools[tool]
                    if not isinstance(t1, dict) or not isinstance(t2, dict):
                        continue
                    st_ok = (
                        t1.get("status") == "ok"
                        and t2.get("status") == "ok"
                        and t1.get("conclusive") is True
                        and t2.get("conclusive") is True
                    )
                    metrics.append(
                        _evaluate_repro_metric(
                            f"{pname}:{cname}:{tool}",
                            t1.get("ratio_over_cargo"),
                            t2.get("ratio_over_cargo"),
                            t1.get("median_ms"),
                            t2.get("median_ms"),
                            max_pct_dec,
                            max_warm_delta_ms,
                            status_ok=st_ok,
                        )
                    )

    metrics_passed = bool(metrics) and all(m["passed"] for m in metrics)
    failure_reasons = []
    if not provenance_passed:
        for p in prov_checks:
            if not p["passed"]:
                failure_reasons.append(f"provenance_mismatch:{p['field']}")
    if not validity["passed"]:
        if not validity["day1_valid"]:
            failure_reasons.append("day1_measurement_invalid")
        if not validity["day2_valid"]:
            failure_reasons.append("day2_measurement_invalid")
    if not metrics:
        failure_reasons.append("no_shared_measured_items")
    else:
        for m in metrics:
            if not m["passed"]:
                failure_reasons.append(f"delta_exceeded:{m['id']}")

    reproducible = bool(provenance_passed and validity["passed"] and metrics_passed)
    return {
        "v": 1,
        "kind": "reproducibility_verification",
        "artifact_suite": kind1,
        "day1_path": day1_path,
        "day2_path": day2_path,
        "max_delta_pct": float(max_delta_pct),
        "max_warm_delta_ms": int(max_warm_delta_ms),
        "allow_host_mismatch": bool(allow_host_mismatch),
        "reproducible": reproducible,
        "failure_reasons": failure_reasons,
        "provenance": {
            "passed": provenance_passed,
            "checks": prov_checks,
        },
        "validity": validity,
        "metrics": {
            "passed": metrics_passed,
            "total_checked": len(metrics),
            "passed_count": sum(1 for m in metrics if m["passed"]),
            "failed_count": sum(1 for m in metrics if not m["passed"]),
            "items": metrics,
        },
    }


def render_repro_markdown(report):
    lines = ["# xqua Day-1 vs Day-2 Reproducibility Report", ""]
    if report["reproducible"]:
        lines.append(
            f"> **REPRODUCIBILITY: PASS** - Suite `{report['artifact_suite']}` passed all "
            f"provenance, measurement validity, and delta gates "
            f"(max_delta_pct={report['max_delta_pct']}%, "
            f"max_warm_delta_ms={report['max_warm_delta_ms']} ms)."
        )
    else:
        reasons = ", ".join(report["failure_reasons"]) or "failed"
        lines.append(
            f"> **REPRODUCIBILITY: FAIL** - Suite `{report['artifact_suite']}` failed "
            f"reproducibility sign-off ({reasons})."
        )
    lines.append("")

    lines.append("## Provenance Gate")
    lines.append("")
    lines.append("| Field | Day 1 | Day 2 | Status |")
    lines.append("| --- | --- | --- | --- |")
    for item in report["provenance"]["checks"]:
        status = "SKIPPED (allowed)" if item["skipped"] else ("PASS" if item["passed"] else "FAIL")
        lines.append(
            f"| `{_md_cell(item['field'])}` | `{_md_cell(_fmt_val(item['day1']))}` | "
            f"`{_md_cell(_fmt_val(item['day2']))}` | {_md_cell(status)} |"
        )
    lines.append("")

    lines.append("## Measurement Validity Gate")
    lines.append("")
    lines.append("| Run | Path | Valid | Invalid Reasons |")
    lines.append("| --- | --- | --- | --- |")
    val = report["validity"]
    r1_s = ",".join(val["day1_reasons"]) if val["day1_reasons"] else "none"
    r2_s = ",".join(val["day2_reasons"]) if val["day2_reasons"] else "none"
    lines.append(
        f"| Day 1 | `{_md_cell(report['day1_path'])}` | "
        f"{str(val['day1_valid']).lower()} | `{_md_cell(r1_s)}` |"
    )
    lines.append(
        f"| Day 2 | `{_md_cell(report['day2_path'])}` | "
        f"{str(val['day2_valid']).lower()} | `{_md_cell(r2_s)}` |"
    )
    lines.append("")

    lines.append("## Scenario and Case Ratio Stability")
    lines.append("")
    lines.append(
        "| Item | Day 1 Ratio | Day 2 Ratio | Rel Delta % | "
        "Day 1 xqua ms | Day 2 xqua ms | Abs Delta ms | Gate | Verdict |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for m in report["metrics"]["items"]:
        verdict = "PASS" if m["passed"] else "FAIL"
        pct_s = f"{m['rel_delta_pct']}%" if m["rel_delta_pct"] is not None else "n/a"
        row = [
            m["id"],
            _fmt_val(m["day1_ratio"]),
            _fmt_val(m["day2_ratio"]),
            pct_s,
            _fmt_val(m["day1_xqua_ms"]),
            _fmt_val(m["day2_xqua_ms"]),
            _fmt_val(m["abs_delta_ms"]),
            m["gate_used"],
            verdict,
        ]
        lines.append("| " + " | ".join(_md_cell(c) for c in row) + " |")
    lines.append("")

    md = "\n".join(lines).replace(EM_DASH, "-")
    if not md.endswith("\n"):
        md += "\n"
    return md


def build_arg_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Compare 1..N JSON v2 benchmark artifacts across operating systems, "
            "or verify Day-1 vs Day-2 reproducibility (--verify-repro)."
        )
    )
    parser.add_argument(
        "--inputs",
        nargs="+",
        default=None,
        metavar="LABEL=PATH",
        help="One or more LABEL=PATH benchmark JSON v2 artifacts",
    )
    parser.add_argument(
        "--verify-repro",
        nargs=2,
        default=None,
        metavar=("DAY1_JSON", "DAY2_JSON"),
        help="Verify Day-1 vs Day-2 reproducibility across two promote or oss-bench JSON artifacts",
    )
    parser.add_argument(
        "--max-delta-pct",
        type=float,
        default=5.0,
        help="Maximum allowed relative ratio delta percentage for --verify-repro (default: 5.0)",
    )
    parser.add_argument(
        "--max-warm-delta-ms",
        type=int,
        default=15,
        help="Allowed absolute ms delta when both medians are <= 300 ms (default: 15)",
    )
    parser.add_argument(
        "--allow-host-mismatch",
        action="store_true",
        help="Allow host.dmi_product_name to differ during --verify-repro",
    )
    parser.add_argument(
        "--out-md",
        default=None,
        metavar="PATH",
        help="Output Markdown path (required with --inputs; opened with O_EXCL)",
    )
    parser.add_argument(
        "--out-json",
        default=None,
        metavar="PATH",
        help="Optional output JSON summary path (opened with O_EXCL)",
    )
    return parser


def main(argv=None):
    parser = build_arg_parser()
    try:
        args = parser.parse_args(argv if argv is not None else sys.argv[1:])
        if args.inputs and args.verify_repro:
            raise CompareError("--inputs and --verify-repro are mutually exclusive")
        if not args.inputs and not args.verify_repro:
            raise CompareError("either --inputs or --verify-repro must be provided")

        if args.verify_repro:
            day1_path, day2_path = args.verify_repro
            day1_doc = _load_raw_json("day1", day1_path)
            day2_doc = _load_raw_json("day2", day2_path)
            report = verify_reproducibility(
                day1_doc,
                day2_doc,
                day1_path=day1_path,
                day2_path=day2_path,
                max_delta_pct=args.max_delta_pct,
                max_warm_delta_ms=args.max_warm_delta_ms,
                allow_host_mismatch=args.allow_host_mismatch,
            )
            md_text = render_repro_markdown(report)
            if args.out_md:
                write_text_exclusive(args.out_md, md_text)
            else:
                sys.stdout.write(md_text)
            if args.out_json:
                json_text = (
                    json.dumps(report, sort_keys=True, indent=2).replace(EM_DASH, "-") + "\n"
                )
                write_text_exclusive(args.out_json, json_text)
            return 0 if report["reproducible"] else 1

        if not args.out_md:
            raise CompareError("--out-md is required with --inputs")
        labeled_paths = parse_label_inputs(args.inputs)
        artifacts = load_artifacts(labeled_paths)
        summary = build_comparison_summary(artifacts)
        md_text = render_markdown(summary)
        write_text_exclusive(args.out_md, md_text)
        if args.out_json:
            json_text = json.dumps(summary, sort_keys=True, indent=2).replace(EM_DASH, "-") + "\n"
            write_text_exclusive(args.out_json, json_text)
        return 0
    except SystemExit as exc:
        if isinstance(exc.code, int) and exc.code != 0:
            return 2
        return 0
    except CompareError as exc:
        print(f"compare_os: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
