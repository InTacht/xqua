#!/usr/bin/env python3
"""Promotion benchmark aggregator, JSON v2 serializer, S5 proxy, and publishability gate.

    python3 -I scripts/bench/promote_report.py \
      --pairs <pairs.ndjson> \
      --meta <meta.json> \
      --scenarios <S0,S1,...> \
      --out <promote-<stamp>.json> \
      [--min-quiet 8] \
      [--ci-rate-usd-per-min 0.008] \
      [--require-publishable] \
      [--allow-target-loss]

Pure Python 3 standard library. Opens --out with O_EXCL ("x") so result
artifacts are never overwritten.
"""

import argparse
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import json
import re
import sys

VALID_SCENARIOS = ("S0", "S1", "S2", "S3", "S4a", "S4b", "S5")
MEASURED_SCENARIOS = ("S0", "S1", "S2", "S3", "S4a", "S4b")
DISK_GATED_SCENARIOS = ("S0", "S1")
S5_SOURCE_SCENARIOS = ("S0", "S1", "S2", "S3", "S4a", "S4b")
S5_EVENTS_PER_100_PRS = {
    "S0": 10,
    "S1": 90,
    "S2": 100,
    "S3": 100,
    "S4a": 200,
    "S4b": 50,
}
S0_BAR_PCT = 115
MIN_PUBLISHABLE_QUIET = 8
MAX_CI_RATE = Decimal("10.0")
Q_RATIO = Decimal("0.001")
Q_MINUTES = Decimal("0.001")
Q_USD = Decimal("0.0001")

REQUIRED_META_KEYS = (
    "commit",
    "dirty",
    "diff_sha256",
    "corpus_commit",
    "runs",
    "worktrees",
    "jobs",
    "started_at",
    "ended_at",
    "host",
    "toolchain",
    "xqua",
    "disk_gate_us",
    "fsync_probe",
    "store_bytes",
    "pack_bytes",
    "raw_dir",
)
REQUIRED_HOST_KEYS = (
    "os",
    "arch",
    "uname",
    "cpu_model",
    "nproc",
    "mem_bytes",
    "fs_type",
    "wsl",
    "container",
    "virt_kind",
)
REQUIRED_TOOLCHAIN_KEYS = (
    "channel",
    "rustc_vv",
    "cargo_v",
    "clippy_driver_v",
)
REQUIRED_XQUA_KEYS = (
    "bin",
    "version",
    "sha256",
    "is_release_path",
    "has_test_hooks",
)
REQUIRED_PAIR_KEYS = (
    "scenario",
    "pair_index",
    "xqua_ms",
    "cargo_ms",
    "first",
    "quiet",
    "idle",
    "bo",
    "semantic_ok",
    "semantic_detail",
)
REQUIRED_DISK_PAIR_KEYS = (
    "fsync_before_us",
    "fsync_after_us",
    "disk_ok",
    "disk_after_ok",
)
VALID_DAEMON_MODES = ("off", "auto")
DMI_SCAN_KEYS = ("sys_vendor", "product_name", "board_vendor", "bios_vendor")
_DMI_VIRT_ALL_RE = re.compile(
    r"QEMU|KVM|VMware|VirtualBox|Xen|Hyper-V|Amazon EC2|Google Compute Engine|Bochs",
    re.IGNORECASE,
)
_DMI_VIRT_NON_EC2_RE = re.compile(
    r"QEMU|KVM|VMware|VirtualBox|Xen|Hyper-V|Google Compute Engine|Bochs",
    re.IGNORECASE,
)


class ReportError(Exception):
    """Raised on usage, schema, or I/O errors (maps to exit code 2)."""


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def parse_ci_rate(raw):
    try:
        rate = Decimal(str(raw))
    except InvalidOperation as exc:
        raise ReportError(f"invalid --ci-rate-usd-per-min: {raw}") from exc
    if not rate.is_finite() or rate <= Decimal(0) or rate > MAX_CI_RATE:
        raise ReportError(
            f"--ci-rate-usd-per-min must be finite, > 0, and <= {MAX_CI_RATE}: {raw}"
        )
    return rate


def parse_scenarios(raw):
    items = [s.strip() for s in raw.split(",") if s.strip()]
    if not items:
        raise ReportError("--scenarios must name at least one scenario")
    seen = set()
    ordered = []
    for item in items:
        if item not in VALID_SCENARIOS:
            raise ReportError(f"unknown scenario: {item}")
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def med(values):
    if not values:
        return None
    s = sorted(values)
    return s[(len(s) + 1) // 2 - 1]


def p90(values):
    if not values:
        return None
    s = sorted(values)
    idx = (90 * len(s) + 99) // 100 - 1
    return s[min(max(idx, 0), len(s) - 1)]


def fmt_ratio(num, den):
    if num is None or den is None or den <= 0:
        return None
    q = (Decimal(num) / Decimal(den)).quantize(Q_RATIO, rounding=ROUND_HALF_UP)
    return f"{q:.3f}"


def is_aws_bare_metal_product(product_name):
    """Return True when DMI product_name identifies an AWS Nitro .metal host."""
    if not isinstance(product_name, str):
        return False
    prod = product_name.strip().lower()
    return prod.endswith(".metal") or ".metal-" in prod


def classify_virt_kind(vm_detect_rc, vm_detect_out, dmi_texts, has_hypervisor_flag):
    """Classify Linux VM virtualization kind from systemd-detect-virt, DMI, and CPU flags.

    AWS Nitro bare-metal instances populate DMI vendor strings with 'Amazon EC2'
    while setting product_name to '<family>.metal' or '<family>.metal-<size>',
    exposing no CPU 'hypervisor' flag, and reporting 'none' from
    'systemd-detect-virt --vm'. Those hosts return 'none' (bare metal).
    Non-.metal EC2 instances, hosts with CPU 'hypervisor' flag, and hosts matching
    any VM hypervisor signature remain marked virtualized.
    """
    vm_clean = (vm_detect_out or "").strip().lower()
    if vm_detect_rc == 0 and vm_clean not in ("", "none"):
        return vm_clean

    dmi = dmi_texts or {}
    product_name = (dmi.get("product_name") or "").strip()
    aws_metal = is_aws_bare_metal_product(product_name) and not bool(has_hypervisor_flag)
    pattern = _DMI_VIRT_NON_EC2_RE if aws_metal else _DMI_VIRT_ALL_RE

    for key in DMI_SCAN_KEYS:
        match = pattern.search(dmi.get(key) or "")
        if match:
            return match.group(0).lower().replace(" ", "_")

    if has_hypervisor_flag:
        return "hypervisor"
    return "none"


def validate_meta(meta):
    if not isinstance(meta, dict):
        raise ReportError("meta.json root must be a JSON object")
    for key in REQUIRED_META_KEYS:
        if key not in meta:
            raise ReportError(f"meta.json missing required key: {key}")
    if not isinstance(meta["dirty"], bool):
        raise ReportError("meta.dirty must be a boolean")
    if not _is_int(meta["runs"]) or meta["runs"] < 1:
        raise ReportError("meta.runs must be a positive integer")
    if not _is_int(meta["worktrees"]) or not (2 <= meta["worktrees"] <= 8):
        raise ReportError("meta.worktrees must be an integer in 2..=8")
    if not _is_int(meta["jobs"]) or meta["jobs"] < 1:
        raise ReportError("meta.jobs must be a positive integer")
    if not _is_int(meta["disk_gate_us"]) or meta["disk_gate_us"] < 1:
        raise ReportError("meta.disk_gate_us must be a positive integer")
    if not _is_int(meta["store_bytes"]) or meta["store_bytes"] < 0:
        raise ReportError("meta.store_bytes must be a non-negative integer")
    if not _is_int(meta["pack_bytes"]) or meta["pack_bytes"] < 0:
        raise ReportError("meta.pack_bytes must be a non-negative integer")

    host = meta["host"]
    if not isinstance(host, dict):
        raise ReportError("meta.host must be a JSON object")
    for key in REQUIRED_HOST_KEYS:
        if key not in host:
            raise ReportError(f"meta.host missing required key: {key}")
    for key in ("wsl", "container"):
        if not isinstance(host[key], bool):
            raise ReportError(f"meta.host.{key} must be a boolean")
    if "dmi_product_name" in host and host["dmi_product_name"] is not None:
        if not isinstance(host["dmi_product_name"], str):
            raise ReportError("meta.host.dmi_product_name must be a string")
    host = dict(host)
    host["bare_metal_linux"] = (
        host["os"] == "Linux"
        and not host["wsl"]
        and not host["container"]
        and host["virt_kind"] == "none"
    )

    daemon_mode = meta.get("daemon_mode")
    if daemon_mode is not None and daemon_mode not in VALID_DAEMON_MODES:
        raise ReportError(
            f"meta.daemon_mode must be one of {VALID_DAEMON_MODES}: {daemon_mode}"
        )

    profile = meta.get("profile", "promote")
    if profile not in ("promote", "cloud-diagnostic"):
        raise ReportError(
            f"meta.profile must be 'promote' or 'cloud-diagnostic': {profile}"
        )

    scenario_failures = meta.get("scenario_failures")
    if scenario_failures is None:
        scenario_failures = {}
    elif not isinstance(scenario_failures, dict):
        raise ReportError("meta.scenario_failures must be a JSON object")

    toolchain = meta["toolchain"]
    if not isinstance(toolchain, dict):
        raise ReportError("meta.toolchain must be a JSON object")
    for key in REQUIRED_TOOLCHAIN_KEYS:
        if key not in toolchain:
            raise ReportError(f"meta.toolchain missing required key: {key}")

    xqua = meta["xqua"]
    if not isinstance(xqua, dict):
        raise ReportError("meta.xqua must be a JSON object")
    for key in REQUIRED_XQUA_KEYS:
        if key not in xqua:
            raise ReportError(f"meta.xqua missing required key: {key}")
    for key in ("is_release_path", "has_test_hooks"):
        if not isinstance(xqua[key], bool):
            raise ReportError(f"meta.xqua.{key} must be a boolean")

    normalized = dict(meta)
    normalized["host"] = host
    normalized["daemon_mode"] = daemon_mode
    normalized["profile"] = profile
    normalized["scenario_failures"] = scenario_failures
    return normalized


def validate_pair(pair, lineno):
    if not isinstance(pair, dict):
        raise ReportError(f"pairs.ndjson line {lineno}: entry must be a JSON object")
    for key in REQUIRED_PAIR_KEYS:
        if key not in pair:
            raise ReportError(f"pairs.ndjson line {lineno}: missing required key {key}")
    sid = pair["scenario"]
    if sid not in MEASURED_SCENARIOS:
        raise ReportError(f"pairs.ndjson line {lineno}: unknown measured scenario {sid}")
    if not _is_int(pair["pair_index"]) or pair["pair_index"] < 1:
        raise ReportError(f"pairs.ndjson line {lineno}: pair_index must be >= 1")
    for key in ("xqua_ms", "cargo_ms"):
        if not _is_int(pair[key]) or pair[key] < 0:
            raise ReportError(f"pairs.ndjson line {lineno}: {key} must be a non-negative integer")
    if pair["first"] not in ("xqua", "cargo"):
        raise ReportError(f"pairs.ndjson line {lineno}: first must be 'xqua' or 'cargo'")
    if not isinstance(pair["quiet"], bool):
        raise ReportError(f"pairs.ndjson line {lineno}: quiet must be a boolean")
    for key in ("idle", "bo"):
        if not _is_int(pair[key]) or pair[key] < 0:
            raise ReportError(f"pairs.ndjson line {lineno}: {key} must be a non-negative integer")
    if not isinstance(pair["semantic_ok"], bool):
        raise ReportError(f"pairs.ndjson line {lineno}: semantic_ok must be a boolean")
    if not isinstance(pair["semantic_detail"], dict):
        raise ReportError(f"pairs.ndjson line {lineno}: semantic_detail must be a JSON object")
    if sid in DISK_GATED_SCENARIOS:
        for key in REQUIRED_DISK_PAIR_KEYS:
            if key not in pair:
                raise ReportError(f"pairs.ndjson line {lineno}: disk-gated {sid} missing {key}")
        for key in ("fsync_before_us", "fsync_after_us"):
            if not _is_int(pair[key]) or pair[key] < 0:
                raise ReportError(
                    f"pairs.ndjson line {lineno}: {key} must be a non-negative integer"
                )
        for key in ("disk_ok", "disk_after_ok"):
            if not isinstance(pair[key], bool):
                raise ReportError(f"pairs.ndjson line {lineno}: {key} must be a boolean")
    return pair


def load_pairs(path):
    pairs = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for lineno, raw in enumerate(handle, start=1):
                line = raw.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ReportError(
                        f"pairs.ndjson line {lineno}: malformed JSON ({exc})"
                    ) from exc
                pairs.append(validate_pair(item, lineno))
    except OSError as exc:
        raise ReportError(f"cannot read pairs file {path}: {exc}") from exc
    return pairs


def load_meta(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise ReportError(f"cannot read meta file {path}: {exc}") from exc
    return validate_meta(data)


def population(pairs, min_quiet):
    xm = med([p["xqua_ms"] for p in pairs])
    cm = med([p["cargo_ms"] for p in pairs])
    return {
        "pairs": len(pairs),
        "xqua_median_ms": xm,
        "cargo_median_ms": cm,
        "ratio_xqua_over_cargo": fmt_ratio(xm, cm),
        "conclusive": len(pairs) >= min_quiet,
    }


def summarize_measured(pairs, sid, min_quiet, meta):
    ps = [{k: v for k, v in p.items() if k != "scenario"} for p in pairs if p["scenario"] == sid]
    quiet = [p for p in ps if p["quiet"]]
    xm = med([p["xqua_ms"] for p in quiet])
    cm = med([p["cargo_ms"] for p in quiet])
    xp90 = p90([p["xqua_ms"] for p in quiet])
    cp90 = p90([p["cargo_ms"] for p in quiet])

    sem_passed = sum(1 for p in ps if p["semantic_ok"])
    sem_failed = len(ps) - sem_passed
    sem_failures = [
        {"pair_index": p["pair_index"], "detail": p["semantic_detail"]}
        for p in ps
        if not p["semantic_ok"]
    ]
    conclusive = len(quiet) >= min_quiet
    bar = "xqua <= 1.15 x cargo" if sid == "S0" else "reported"

    if sem_failed > 0:
        verdict = "FAIL"
    elif not conclusive:
        verdict = "INCONCLUSIVE"
    elif sid == "S0":
        if xm is not None and cm is not None and cm > 0 and xm * 100 <= cm * S0_BAR_PCT:
            verdict = "PASS"
        else:
            verdict = "FAIL"
    else:
        verdict = "REPORTED"

    out = {
        "kind": "measured",
        "judged_on": "quiet",
        "bar": bar,
        "verdict": verdict,
        "conclusive": conclusive,
        "quiet_pairs": len(quiet),
        "total_pairs": len(ps),
        "xqua_median_ms": xm,
        "cargo_median_ms": cm,
        "xqua_p90_ms": xp90,
        "cargo_p90_ms": cp90,
        "ratio_xqua_over_cargo": fmt_ratio(xm, cm),
        "speedup_x": fmt_ratio(cm, xm),
        "semantic_checks": {
            "passed": sem_passed,
            "failed": sem_failed,
            "failures": sem_failures,
        },
        "pairs": ps,
    }

    if sid in DISK_GATED_SCENARIOS:
        gated = [p for p in quiet if p["disk_ok"]]
        out["disk_gated"] = population(gated, min_quiet)
        out["ungated"] = population(ps, min_quiet)
        out["excluded"] = {
            "not_quiet": len(ps) - len(quiet),
            "disk_before": len(quiet) - len(gated),
        }
        out["disk_after_slow"] = sum(1 for p in ps if p.get("disk_after_ok") is False)

    if sid == "S1":
        out["worktrees"] = meta["worktrees"]
        raw_disk = meta.get("s1_disk_bytes") or {}
        x_total = int(raw_disk.get("xqua_total", 0))
        c_total = int(raw_disk.get("cargo_total", 0))
        out["disk_bytes"] = {
            "scope": "W_built_worktrees",
            "xqua_total": x_total,
            "cargo_total": c_total,
            "ratio_xqua_over_cargo": fmt_ratio(x_total, c_total) or "0.000",
        }

    if sid == "S4b":
        raw_audit = meta.get("s4b_audit_units")
        if isinstance(raw_audit, dict):
            x_exec = raw_audit.get("xqua_executed")
            c_exec = raw_audit.get("cargo_executed")
            out["audit_units"] = {
                "xqua_executed": int(x_exec) if x_exec is not None else None,
                "cargo_executed": int(c_exec) if c_exec is not None else None,
            }
        else:
            x_vals = [
                p["semantic_detail"]["executed"]
                for p in quiet
                if _is_int(p["semantic_detail"].get("executed"))
            ]
            out["audit_units"] = {
                "xqua_executed": med(x_vals),
                "cargo_executed": None,
            }

    return out


def compute_s5(scenarios, worktrees, ci_rate):
    present = []
    missing = []
    for src in S5_SOURCE_SCENARIOS:
        sc = scenarios.get(src)
        if (
            sc is None
            or sc.get("kind") != "measured"
            or sc.get("conclusive") is not True
            or (sc.get("semantic_checks") or {}).get("failed", 0) > 0
            or sc.get("xqua_median_ms") is None
            or sc.get("cargo_median_ms") is None
        ):
            missing.append(src)
        else:
            present.append(src)

    assumptions = {
        "worktrees": worktrees,
        "ci_rate_usd_per_min": str(ci_rate),
        "rate_label": "reference_linux_standard_runner",
        "events_per_100_prs": dict(S5_EVENTS_PER_100_PRS),
    }

    wt_denom = Decimal(worktrees - 1)
    ms_per_min = Decimal(60000)

    def _sum_ms(sources, tool_key):
        total = Decimal(0)
        for src in sources:
            count = S5_EVENTS_PER_100_PRS[src]
            val = Decimal(scenarios[src][tool_key])
            if src == "S1":
                val = val / wt_denom
            total += Decimal(count) * val
        return total

    if missing:
        partial_proxy = None
        if present:
            px_ms = _sum_ms(present, "xqua_median_ms")
            pc_ms = _sum_ms(present, "cargo_median_ms")
            px_min = px_ms / ms_per_min
            pc_min = pc_ms / ms_per_min
            psaved_min = pc_min - px_min
            px_usd = px_min * ci_rate
            pc_usd = pc_min * ci_rate
            psaved_usd = pc_usd - px_usd
            pspeedup = (
                f"{(pc_ms / px_ms).quantize(Q_RATIO, rounding=ROUND_HALF_UP):.3f}"
                if px_ms > 0
                else None
            )
            partial_proxy = {
                "included_events_per_100_prs": {
                    src: S5_EVENTS_PER_100_PRS[src] for src in present
                },
                "xqua_ci_minutes_per_100_prs": f"{px_min.quantize(Q_MINUTES, rounding=ROUND_HALF_UP):.3f}",
                "cargo_ci_minutes_per_100_prs": f"{pc_min.quantize(Q_MINUTES, rounding=ROUND_HALF_UP):.3f}",
                "saved_ci_minutes_per_100_prs": f"{psaved_min.quantize(Q_MINUTES, rounding=ROUND_HALF_UP):.3f}",
                "xqua_usd_per_100_prs": f"{px_usd.quantize(Q_USD, rounding=ROUND_HALF_UP):.4f}",
                "cargo_usd_per_100_prs": f"{pc_usd.quantize(Q_USD, rounding=ROUND_HALF_UP):.4f}",
                "saved_usd_per_100_prs": f"{psaved_usd.quantize(Q_USD, rounding=ROUND_HALF_UP):.4f}",
                "speedup_x": pspeedup,
            }
        return {
            "kind": "derived_proxy",
            "verdict": "PARTIAL" if present else "INCONCLUSIVE",
            "conclusive": False,
            "source_scenarios": list(S5_SOURCE_SCENARIOS),
            "present_sources": present,
            "missing_sources": missing,
            "assumptions": assumptions,
            "xqua_ci_minutes_per_100_prs": None,
            "cargo_ci_minutes_per_100_prs": None,
            "saved_ci_minutes_per_100_prs": None,
            "xqua_usd_per_100_prs": None,
            "cargo_usd_per_100_prs": None,
            "saved_usd_per_100_prs": None,
            "speedup_x": None,
            "partial_proxy": partial_proxy,
        }

    xqua_ms = _sum_ms(S5_SOURCE_SCENARIOS, "xqua_median_ms")
    cargo_ms = _sum_ms(S5_SOURCE_SCENARIOS, "cargo_median_ms")
    xqua_min = xqua_ms / ms_per_min
    cargo_min = cargo_ms / ms_per_min
    saved_min = cargo_min - xqua_min
    xqua_usd = xqua_min * ci_rate
    cargo_usd = cargo_min * ci_rate
    saved_usd = cargo_usd - xqua_usd
    speedup = (
        f"{(cargo_ms / xqua_ms).quantize(Q_RATIO, rounding=ROUND_HALF_UP):.3f}"
        if xqua_ms > 0
        else None
    )

    return {
        "kind": "derived_proxy",
        "verdict": "DERIVED",
        "conclusive": True,
        "source_scenarios": list(S5_SOURCE_SCENARIOS),
        "present_sources": list(S5_SOURCE_SCENARIOS),
        "missing_sources": [],
        "assumptions": assumptions,
        "xqua_ci_minutes_per_100_prs": f"{xqua_min.quantize(Q_MINUTES, rounding=ROUND_HALF_UP):.3f}",
        "cargo_ci_minutes_per_100_prs": f"{cargo_min.quantize(Q_MINUTES, rounding=ROUND_HALF_UP):.3f}",
        "saved_ci_minutes_per_100_prs": f"{saved_min.quantize(Q_MINUTES, rounding=ROUND_HALF_UP):.3f}",
        "xqua_usd_per_100_prs": f"{xqua_usd.quantize(Q_USD, rounding=ROUND_HALF_UP):.4f}",
        "cargo_usd_per_100_prs": f"{cargo_usd.quantize(Q_USD, rounding=ROUND_HALF_UP):.4f}",
        "saved_usd_per_100_prs": f"{saved_usd.quantize(Q_USD, rounding=ROUND_HALF_UP):.4f}",
        "speedup_x": speedup,
    }


def evaluate_publishability(meta, scenarios, min_quiet):
    """Pure fail-closed publishability predicate.

    Returns (publishable: bool, reasons: list[str]) with deterministic sorted
    deduplicated reason codes. publishable is True iff reasons is empty.
    """
    reasons = []
    host = meta["host"]
    if host["os"] != "Linux":
        reasons.append("host_not_linux")
    if host["wsl"] is True:
        reasons.append("host_wsl")
    if host["container"] is True:
        reasons.append("host_container")
    if host["virt_kind"] != "none":
        reasons.append("host_virtualized")

    if meta["dirty"] is True:
        reasons.append("repo_dirty")
    if meta.get("smoke") is True:
        reasons.append("smoke_run")
    if meta.get("profile", "promote") != "promote":
        reasons.append("profile_not_promote")
    if min_quiet < MIN_PUBLISHABLE_QUIET:
        reasons.append("min_quiet_below_8")

    xqua = meta["xqua"]
    if xqua["is_release_path"] is not True:
        reasons.append("binary_not_release")
    if xqua["has_test_hooks"] is True:
        reasons.append("binary_has_test_hooks")

    if "S0" not in scenarios:
        reasons.append("missing_s0_anchor")
    else:
        s0 = scenarios["S0"]
        if s0.get("conclusive") is not True:
            reasons.append("s0_not_conclusive")
        if s0.get("verdict") != "PASS":
            reasons.append("s0_failed")
        if (s0.get("disk_gated") or {}).get("conclusive") is not True:
            reasons.append("disk_gate_inconclusive:S0")

    for sid, sc in scenarios.items():
        kind = sc.get("kind")
        if kind not in ("measured", "failed"):
            continue
        if kind == "failed":
            reasons.append(f"scenario_failed:{sid}")
            reasons.append(f"scenario_inconclusive:{sid}")
            reasons.append(f"semantic_check_failed:{sid}")
            if sid in DISK_GATED_SCENARIOS:
                reasons.append(f"disk_gate_inconclusive:{sid}")
            continue
        if sc.get("conclusive") is not True:
            reasons.append(f"scenario_inconclusive:{sid}")
        if sc.get("verdict") == "FAIL":
            reasons.append(f"scenario_failed:{sid}")
        if (sc.get("semantic_checks") or {}).get("failed", 0) > 0:
            reasons.append(f"semantic_check_failed:{sid}")
        if sid in DISK_GATED_SCENARIOS and (sc.get("disk_gated") or {}).get("conclusive") is not True:
            reasons.append(f"disk_gate_inconclusive:{sid}")

    if "S5" in scenarios:
        s5 = scenarios["S5"]
        if s5.get("verdict") != "DERIVED" or s5.get("conclusive") is not True:
            reasons.append("s5_missing_inputs")
            for src in s5.get("missing_sources") or ():
                reasons.append(f"s5_missing_source:{src}")
        else:
            for src in S5_SOURCE_SCENARIOS:
                if src not in scenarios or scenarios[src].get("conclusive") is not True:
                    reasons.append("s5_missing_inputs")
                    break

    deduped = sorted(set(reasons))
    return (len(deduped) == 0, deduped)


def evaluate_measurement_validity(meta, scenarios, min_quiet):
    """Decouple measurement validity from target-bar attainment.

    Returns (measurement_valid: bool, invalid_reasons: list[str], targets_met: bool).
    Pure S0 target-bar losses (s0_failed and scenario_failed:S0 when S0 is
    conclusive and semantic_checks.failed == 0) leave measurement_valid True
    while setting targets_met False. Semantic check failures always invalidate
    measurement_valid.
    """
    _, reasons = evaluate_publishability(meta, scenarios, min_quiet)
    s0 = scenarios.get("S0")
    s0_pure_target_loss = (
        s0 is not None
        and s0.get("conclusive") is True
        and s0.get("verdict") == "FAIL"
        and (s0.get("semantic_checks") or {}).get("failed", 0) == 0
        and s0.get("xqua_median_ms") is not None
        and (s0.get("cargo_median_ms") or 0) > 0
    )
    excluded = {"s0_failed", "scenario_failed:S0"} if s0_pure_target_loss else set()
    invalid_reasons = [r for r in reasons if r not in excluded]
    measurement_valid = len(invalid_reasons) == 0

    s0_pass = s0 is not None and s0.get("verdict") == "PASS"
    any_measured_fail = any(
        sc.get("verdict") == "FAIL"
        for sc in scenarios.values()
        if sc.get("kind") in ("measured", "failed")
    )
    targets_met = bool(s0_pass and not any_measured_fail)
    return (measurement_valid, invalid_reasons, targets_met)


def build_failed_scenario_record(sid, failure_info, pairs):
    """Build a structured non-discarded record for a failed measured scenario."""
    sc_pairs = [p for p in pairs if p.get("scenario") == sid]
    quiet_count = sum(1 for p in sc_pairs if p.get("quiet") is True)
    sem_passed = sum(1 for p in sc_pairs if p.get("semantic_ok") is True)
    sem_failed = sum(1 for p in sc_pairs if p.get("semantic_ok") is False)
    if sem_failed == 0:
        sem_failed = 1
    record = {
        "kind": "failed",
        "verdict": "FAIL",
        "conclusive": False,
        "total_pairs": len(sc_pairs),
        "quiet_pairs": quiet_count,
        "xqua_median_ms": None,
        "cargo_median_ms": None,
        "xqua_p90_ms": None,
        "cargo_p90_ms": None,
        "ratio_xqua_over_cargo": None,
        "speedup_x": None,
        "failure_actor": failure_info.get("actor", "setup_failed"),
        "phase": failure_info.get("phase", "unknown"),
        "command": failure_info.get("command", ""),
        "exit_code": failure_info.get("exit_code"),
        "message": failure_info.get("message", ""),
        "excerpt": failure_info.get("excerpt", ""),
        "log_file": failure_info.get("log_file"),
        "semantic_checks": {
            "passed": sem_passed,
            "failed": sem_failed,
        },
        "pairs": sc_pairs,
    }
    if failure_info.get("xqua_observed") is not None:
        record["xqua_observed"] = failure_info["xqua_observed"]
    if sid in DISK_GATED_SCENARIOS:
        record["disk_gated"] = {"conclusive": False, "passed_pairs": 0}
    return record


def build_report(pairs, meta, scenario_ids, min_quiet, ci_rate):
    meta = validate_meta(meta)
    if not _is_int(min_quiet) or min_quiet < 1:
        raise ReportError(f"--min-quiet must be a positive integer: {min_quiet}")

    scenario_failures = meta.get("scenario_failures") or {}
    scenarios = {}
    for sid in scenario_ids:
        if sid in MEASURED_SCENARIOS:
            if sid in scenario_failures:
                scenarios[sid] = build_failed_scenario_record(
                    sid, scenario_failures[sid], pairs
                )
            else:
                scenarios[sid] = summarize_measured(pairs, sid, min_quiet, meta)
    if "S5" in scenario_ids:
        scenarios["S5"] = compute_s5(scenarios, meta["worktrees"], ci_rate)

    publishable, reasons = evaluate_publishability(meta, scenarios, min_quiet)
    measurement_valid, invalid_reasons, targets_met = evaluate_measurement_validity(
        meta, scenarios, min_quiet
    )

    return {
        "v": 2,
        "suite": "promote-bench",
        "profile": meta.get("profile", "promote"),
        "commit": meta["commit"],
        "dirty": meta["dirty"],
        "diff_sha256": meta["diff_sha256"],
        "corpus_commit": meta["corpus_commit"],
        "runs": meta["runs"],
        "min_quiet": min_quiet,
        "worktrees": meta["worktrees"],
        "jobs": meta["jobs"],
        "smoke": bool(meta.get("smoke", False)),
        "daemon_mode": meta["daemon_mode"],
        "started_at": meta["started_at"],
        "ended_at": meta["ended_at"],
        "host": meta["host"],
        "toolchain": meta["toolchain"],
        "xqua": meta["xqua"],
        "disk_gate_us": meta["disk_gate_us"],
        "fsync_probe": meta["fsync_probe"],
        "publishable": publishable,
        "publishable_reasons": reasons,
        "measurement_valid": measurement_valid,
        "measurement_invalid_reasons": invalid_reasons,
        "targets_met": targets_met,
        "scenarios": scenarios,
        "store_bytes": meta["store_bytes"],
        "pack_bytes": meta["pack_bytes"],
        "raw_dir": meta["raw_dir"],
    }


def write_exclusive(path, doc):
    try:
        with open(path, "x", encoding="utf-8") as handle:
            handle.write(json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n")
    except FileExistsError as exc:
        raise ReportError(f"output file already exists: {path}") from exc
    except OSError as exc:
        raise ReportError(f"cannot write output file {path}: {exc}") from exc


def print_summary_and_exit_code(
    doc, out_path, require_publishable, allow_target_loss=False
):
    failed = []
    inconclusive = []

    for sid, sc in doc["scenarios"].items():
        if sc["kind"] == "measured":
            print(
                f"promote: {sid} quiet={sc['quiet_pairs']}/{sc['total_pairs']} "
                f"xqua={sc['xqua_median_ms']}ms cargo={sc['cargo_median_ms']}ms "
                f"ratio={sc['ratio_xqua_over_cargo']} speedup={sc['speedup_x']}x "
                f"sem={sc['semantic_checks']['passed']}/{sc['total_pairs']} "
                f"bar=[{sc['bar']}] {sc['verdict']}"
            )
            if "disk_gated" in sc:
                g = sc["disk_gated"]
                u = sc["ungated"]
                print(
                    f"promote: {sid} disk_gated={g['pairs']} ratio={g['ratio_xqua_over_cargo']} "
                    f"ungated={u['pairs']} ratio={u['ratio_xqua_over_cargo']} "
                    f"disk_after_slow={sc['disk_after_slow']}"
                )
        elif sc["kind"] == "failed":
            print(
                f"promote: {sid} [{sc.get('failure_actor', 'setup_failed')}/{sc.get('phase', 'unknown')}] "
                f"exit={sc.get('exit_code')} FAIL"
            )
        else:
            print(
                f"promote: {sid} [derived_proxy] "
                f"xqua_min={sc['xqua_ci_minutes_per_100_prs']} "
                f"cargo_min={sc['cargo_ci_minutes_per_100_prs']} "
                f"saved_min={sc['saved_ci_minutes_per_100_prs']} "
                f"saved_usd=${sc['saved_usd_per_100_prs']} "
                f"speedup={sc['speedup_x']}x {sc['verdict']}"
            )

        if sc["verdict"] == "FAIL":
            reason = (
                "semantic_check_failed"
                if sc.get("semantic_checks", {}).get("failed", 0) > 0
                else "bar_exceeded"
            )
            if allow_target_loss and sid == "S0" and reason == "bar_exceeded":
                print(
                    f"promote: TARGET_LOSS {sid} {reason} (allowed by --allow-target-loss)"
                )
            else:
                failed.append((sid, reason))
        elif sc["verdict"] in ("INCONCLUSIVE", "PARTIAL"):
            inconclusive.append(sid)

    reasons_s = ",".join(doc["publishable_reasons"]) if doc["publishable_reasons"] else "none"
    inv_s = (
        ",".join(doc["measurement_invalid_reasons"])
        if doc["measurement_invalid_reasons"]
        else "none"
    )
    print(
        f"promote: measurement_valid={'true' if doc['measurement_valid'] else 'false'} "
        f"invalid_reasons={inv_s} "
        f"targets_met={'true' if doc['targets_met'] else 'false'}"
    )
    print(
        f"promote: publishable={'true' if doc['publishable'] else 'false'} "
        f"reasons={reasons_s}"
    )
    print(f"promote: results {out_path}")

    if failed:
        for sid, reason in failed:
            print(f"promote: FAIL {sid} {reason}", file=sys.stderr)
        return 1
    if inconclusive:
        for sid in inconclusive:
            print(f"promote: INCONCLUSIVE {sid}", file=sys.stderr)
        return 3
    if require_publishable:
        if allow_target_loss:
            if not doc["measurement_valid"]:
                print(f"promote: NOT_PUBLISHABLE {inv_s}", file=sys.stderr)
                return 4
        elif not doc["publishable"]:
            print(f"promote: NOT_PUBLISHABLE {reasons_s}", file=sys.stderr)
            return 4
    return 0


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Aggregate promote.sh benchmark results.")
    parser.add_argument("--pairs", required=True, help="Path to pairs.ndjson")
    parser.add_argument("--meta", required=True, help="Path to meta.json")
    parser.add_argument("--scenarios", required=True, help="Comma-separated scenario IDs")
    parser.add_argument("--out", required=True, help="Output JSON v2 path (O_EXCL)")
    parser.add_argument("--min-quiet", type=int, default=8, help="Minimum quiet pairs")
    parser.add_argument(
        "--ci-rate-usd-per-min",
        default="0.008",
        help="CI runner cost in USD per minute (for S5 derived proxy)",
    )
    parser.add_argument(
        "--require-publishable",
        action="store_true",
        help="Exit 4 if publishable is false (or measurement_valid is false with --allow-target-loss)",
    )
    parser.add_argument(
        "--allow-target-loss",
        action="store_true",
        help="Allow pure S0 target-bar misses (> 1.15x cargo with zero semantic failures) to exit 0",
    )
    return parser.parse_args(argv)


def main(argv=None):
    try:
        args = parse_args(argv if argv is not None else sys.argv[1:])
        scenarios = parse_scenarios(args.scenarios)
        ci_rate = parse_ci_rate(args.ci_rate_usd_per_min)
        meta = load_meta(args.meta)
        pairs = load_pairs(args.pairs)
        doc = build_report(pairs, meta, scenarios, args.min_quiet, ci_rate)
        write_exclusive(args.out, doc)
        return print_summary_and_exit_code(
            doc,
            args.out,
            args.require_publishable,
            allow_target_loss=args.allow_target_loss,
        )
    except SystemExit as exc:
        if isinstance(exc.code, int) and exc.code != 0:
            return 2
        return 0
    except ReportError as exc:
        print(f"promote: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
