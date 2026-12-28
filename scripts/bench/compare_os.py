#!/usr/bin/env python3
"""Side-by-side cross-OS benchmark comparator for JSON v2 promote artifacts.

    python3 -B -I scripts/bench/compare_os.py \
      --inputs ubuntu=ubuntu.json macos=macos.json windows=windows.json \
      --out-md cross-os.md \
      [--out-json cross-os.json]

Pure Python 3 standard library. Writes outputs exclusively with O_EXCL ("x")
and enforces zero em dashes (U+2014).
"""

import sys

sys.dont_write_bytecode = True

import argparse  # noqa: E402
from decimal import Decimal, ROUND_HALF_UP  # noqa: E402
import json  # noqa: E402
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


def build_arg_parser():
    parser = argparse.ArgumentParser(
        description="Compare 1..N JSON v2 benchmark artifacts across operating systems."
    )
    parser.add_argument(
        "--inputs",
        nargs="+",
        required=True,
        metavar="LABEL=PATH",
        help="One or more LABEL=PATH benchmark JSON v2 artifacts",
    )
    parser.add_argument(
        "--out-md",
        required=True,
        metavar="PATH",
        help="Output Markdown comparison path (opened with O_EXCL)",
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
