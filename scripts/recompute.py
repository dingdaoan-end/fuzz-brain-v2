#!/usr/bin/env python3
"""Recompute an evaluation JSON's aggregate fields from its own per-run records.

The aggregation in `evaluate.py` is a pure function of the per-target results, so a
results file written by an older version of the harness (missing a newly added
column) can be brought up to date without re-running the scans — and without
letting the numbers drift from the measurements that actually happened.

    python scripts/recompute.py runs/ablation.json
"""
from __future__ import annotations

import json
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)
sys.path.insert(0, os.path.join(REPO_ROOT, "scripts"))

from evaluate import TargetResult, summarise  # noqa: E402


def to_result(payload: dict) -> TargetResult:
    return TargetResult(
        target=payload["target"],
        mode=payload["mode"],
        config=payload.get("config", ""),
        bugs_total=payload.get("bugs_total", 0),
        bugs_found=payload.get("bugs_found", 0),
        typed_found=payload.get("typed_found", 0),
        reports=payload.get("reports", []),
        missed=payload.get("missed", []),
        false_reports=payload.get("false_reports", []),
        elapsed_seconds=payload.get("elapsed_seconds", 0.0),
        cost_usd=payload.get("cost_usd", 0.0),
        error=payload.get("error", ""),
    )


def main(argv: list) -> int:
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    path = argv[1]
    with open(path, "r", encoding="utf-8") as f:
        payload = json.load(f)

    summaries = []
    for config, runs in payload["runs"].items():
        results = [to_result(r) for r in runs]
        # typed_found was not recorded by the harness that produced older files;
        # recompute it from the per-report `type_match` flags it did record.
        for result, raw in zip(results, runs):
            if "typed_found" not in raw:
                typed = {
                    e["matched_bug"]
                    for e in raw.get("reports", [])
                    if e.get("matched_bug") and e.get("type_match")
                }
                result.typed_found = len(typed)
        summaries.append(summarise(results, config))

    payload["summaries"] = summaries
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    print(f"{'configuration':<22} {'located':>10} {'typed':>9} {'by G/S':>10} {'seconds':>9}")
    for row in summaries:
        by = row.get("by_discovery", {})
        print(
            f"{row['config']:<22} {row['found']:>4}/{row['total']:<5} "
            f"{row['typed_found']:>4}/{row['total']:<4} "
            f"{by.get('G', 0):>4}/{by.get('S', 0):<4} {row['seconds']:>9.1f}"
        )
    print(f"\nrewrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
