#!/usr/bin/env python3
"""Per-workload summary of bench-phase2p pairs.

    python3 -I scripts/bench/report.py <pairs.ndjson> <workload,workload,...>

Prints one JSON object keyed by workload. A verdict is always judged on the
quiet pairs (the vmstat gate), fewer than 8 being INCONCLUSIVE. For a cold
workload the fsync probe taken before and after each pair is reported and
never filters the verdict (phase 2Q rulings V3 and V6): `disk_gated` is the
median over quiet pairs whose pre-pair probe was under 5 ms, `ungated` the
median over every attempted pair, both for diagnosis only.
"""
import json
import sys

BARS = {
    "noop-check": ("ratio", 125),
    "noop-build": ("ratio", 125),
    "copy2-check": ("ratio", 125),
    "copy2-build": ("ratio", 125),
    "cold-check": ("ratio", 115),
    "noop-tiny": ("plus_ms", 40),
    "noop-tiny-check": ("plus_ms", 40),
    "cold-check-emptycas": None,
}
MIN_PAIRS = 8


def med(values):
    values = sorted(values)
    return values[(len(values) + 1) // 2 - 1] if values else None


def medians(pairs):
    em = med([p["engine_ms"] for p in pairs])
    cm = med([p["cargo_ms"] for p in pairs])
    ratio = "%.3f" % (em / cm) if em is not None and cm else None
    return em, cm, ratio


def population(pairs):
    em, cm, ratio = medians(pairs)
    return {"pairs": len(pairs), "engine_median": em, "cargo_median": cm, "ratio": ratio,
            "conclusive": len(pairs) >= MIN_PAIRS}


def summarize(pairs, workload):
    ps = [{k: v for k, v in p.items() if k != "workload"} for p in pairs if p["workload"] == workload]
    quiet = [p for p in ps if p["quiet"]]
    em, cm, ratio = medians(quiet)
    bar = BARS[workload]
    if bar is None:
        bar_s, verdict = "reported", "REPORTED"
    else:
        kind, val = bar
        if kind == "ratio":
            bar_s = "engine <= %d.%02d x cargo" % (val // 100, val % 100)
        else:
            bar_s = "engine <= cargo + %d ms" % val
        if len(quiet) < MIN_PAIRS:
            verdict = "INCONCLUSIVE"
        elif kind == "ratio":
            verdict = "PASS" if em * 100 <= cm * val else "FAIL"
        else:
            verdict = "PASS" if em <= cm + val else "FAIL"
    out = {"pairs": ps, "quiet_pairs": len(quiet), "total_pairs": len(ps), "engine_median": em,
           "cargo_median": cm, "ratio": ratio, "bar": bar_s, "verdict": verdict, "judged_on": "quiet"}
    if workload.startswith("cold-"):
        gated = [p for p in quiet if p.get("disk_ok")]
        out["disk_gated"] = population(gated)
        out["ungated"] = population(ps)
        out["excluded"] = {"not_quiet": len(ps) - len(quiet), "disk_before": len(quiet) - len(gated)}
        out["disk_after_slow"] = len([p for p in ps if p.get("disk_after_ok") is False])
    return out


def main():
    pairs_path, names = sys.argv[1:3]
    with open(pairs_path) as f:
        pairs = [json.loads(line) for line in f if line.strip()]
    doc = {w: summarize(pairs, w) for w in names.split(",") if w}
    print(json.dumps(doc, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
