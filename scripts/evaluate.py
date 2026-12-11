#!/usr/bin/env python3
"""The evaluation harness: run FuzzingBrain V2 over a corpus and score it.

This is the AFC-L counterpart of the paper's §5.1 setup. It differs from the paper
in one unavoidable way: the AIxCC Final Challenge dataset is not public, so the
targets are the ones in ``benchmarks/`` and the numbers are not comparable to
Table 3. What *is* reproduced is the measurement: which ground-truth bugs a run
confirms, how long each takes, and how the configurations rank under ablation.

Usage
    python scripts/evaluate.py                       # every target, full config
    python scripts/evaluate.py --ablate               # all six RQ3 configurations
    python scripts/evaluate.py --targets chunkimg,tlsleap
    python scripts/evaluate.py --jobs 2 --json runs/eval.json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from fb2.config import Ablation, Settings, normalise_vuln_type  # noqa: E402
from fb2.controller import Controller  # noqa: E402
from fb2.fuzz import Project, discover_projects  # noqa: E402
from fb2.models import ScanMode  # noqa: E402


@dataclass
class TargetResult:
    target: str
    mode: str
    config: str
    bugs_total: int = 0
    bugs_found: int = 0
    typed_found: int = 0
    reports: List[Dict] = field(default_factory=list)
    missed: List[str] = field(default_factory=list)
    false_reports: List[str] = field(default_factory=list)
    elapsed_seconds: float = 0.0
    cost_usd: float = 0.0
    error: str = ""

    def to_dict(self) -> Dict:
        return {
            "target": self.target,
            "mode": self.mode,
            "config": self.config,
            "bugs_total": self.bugs_total,
            "bugs_found": self.bugs_found,
            "typed_found": self.typed_found,
            "reports": self.reports,
            "missed": self.missed,
            "false_reports": self.false_reports,
            "elapsed_seconds": round(self.elapsed_seconds, 1),
            "cost_usd": round(self.cost_usd, 4),
            "error": self.error,
        }


def score(project: Project, summary_reports, mode: str) -> TargetResult:
    """Match confirmed reports against the ground truth.

    A bug counts as found when some report blames the ground-truth *function*.
    Matching on location rather than on the sanitizer's label is deliberate: the
    same defect is reported as out-of-bounds-index by UBSan and
    stack-buffer-overflow by ASan, and a crash in the right function that the
    report mislabels is still a reproduced vulnerability. 	ype_match records
    whether the labels also agreed, so the distinction stays visible.
    A report that matches no ground-truth bug is recorded as a false report — in a benchmark with seeded bugs, an unmatched
    crash is either a bug the corpus author did not declare or a PoV that crashed
    for the wrong reason. Both are worth seeing.
    """
    result = TargetResult(target=project.name, mode=mode, config="")
    expected = [b for b in project.bugs if not b.delta_only or mode == ScanMode.DELTA.value]
    result.bugs_total = len(expected)

    matched = set()
    for report in summary_reports:
        hit = None
        for bug in expected:
            if report.function != bug.function:
                continue
            hit = bug
            break
        if hit is not None and hit.id not in matched:
            matched.add(hit.id)
        entry = {
            "vuln_type": report.vuln_type,
            "function": report.function,
            "discovered_by": report.discovered_by,
            "poc": os.path.basename(report.poc_path or ""),
            "matched_bug": hit.id if hit else None,
            "type_match": bool(hit and report.vuln_type
                                and normalise_vuln_type(report.vuln_type)
                                == normalise_vuln_type(hit.vuln_type)),
        }
        result.reports.append(entry)
        if hit is None:
            result.false_reports.append(f"{report.vuln_type} in {report.function}")

    result.bugs_found = len(matched)
    # 	yped_found is the stricter count: the same location *and* the same
    # sanitizer class. The gap between the two numbers is where a crash happened in
    # the right function for a different reason, which is worth seeing.
    typed = {
        e["matched_bug"] for e in result.reports if e["matched_bug"] and e.get("type_match")
    }
    result.typed_found = len(typed)
    result.missed = [b.id for b in expected if b.id not in matched]
    return result


def run_corpus(
    projects: List[Project],
    settings: Settings,
    jobs: int,
    verbose: bool,
) -> List[TargetResult]:
    results: List[TargetResult] = []
    for project in projects:
        mode = ScanMode.DELTA.value if project.kind == "delta" else ScanMode.FULL.value
        label = f"{project.name} [{mode}]"
        started = time.time()
        controller = Controller(settings, log=(lambda *a: None) if not verbose else None)
        try:
            summary = controller.run(project, mode=mode, jobs=jobs)
            outcome = score(project, summary.reports, mode)
            outcome.elapsed_seconds = time.time() - started
            outcome.cost_usd = float(summary.usage.get("cost_usd", 0.0))
            outcome.config = settings.ablation.name
            if summary.warnings:
                outcome.error = "; ".join(w[:160] for w in summary.warnings[:3])
        except Exception as exc:  # one broken target must not stop the sweep
            outcome = TargetResult(
                target=project.name,
                mode=mode,
                config=settings.ablation.name,
                elapsed_seconds=time.time() - started,
                error=f"{type(exc).__name__}: {exc}",
            )
        results.append(outcome)
        print(
            f"  {label:<26} {outcome.bugs_found}/{outcome.bugs_total} "
            f"{outcome.elapsed_seconds:7.1f}s"
            + (f"  missed={','.join(outcome.missed)}" if outcome.missed else "")
            + (f"  ERR={outcome.error[:80]}" if outcome.error else ""),
            flush=True,
        )
    return results


def summarise(results: List[TargetResult], config: str) -> Dict:
    total = sum(r.bugs_total for r in results)
    found = sum(r.bugs_found for r in results)
    elapsed = sum(r.elapsed_seconds for r in results)
    per_mode: Dict[str, Dict[str, float]] = {}
    by_discovery = {"G": 0, "S": 0}
    for r in results:
        bucket = per_mode.setdefault(r.mode, {"found": 0, "total": 0, "seconds": 0.0})
        bucket["found"] += r.bugs_found
        bucket["total"] += r.bugs_total
        bucket["seconds"] += r.elapsed_seconds
        # Which layer produced each *matched* finding: §5.2's By column.
        seen = set()
        for entry in r.reports:
            bug = entry.get("matched_bug")
            if not bug or bug in seen:
                continue
            seen.add(bug)
            by_discovery[entry.get("discovered_by", "?")] = (
                by_discovery.get(entry.get("discovered_by", "?"), 0) + 1
            )
    return {
        "config": config,
        "found": found,
        "typed_found": sum(r.typed_found for r in results),
        "total": total,
        "rate": round(found / total, 3) if total else 0.0,
        "seconds": round(elapsed, 1),
        "per_mode": per_mode,
        "by_discovery": by_discovery,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bench-root", default=os.path.join(REPO_ROOT, "benchmarks"))
    parser.add_argument("--targets", default="", help="comma-separated subset")
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument("--ablate", action="store_true", help="run the six RQ3 configurations")
    parser.add_argument("--configs", default="", help="comma-separated ablation subset")
    parser.add_argument("--backend", default=os.environ.get("FB2_BACKEND", "wsl"))
    parser.add_argument("--llm", default=os.environ.get("FB2_LLM_PROVIDER", "mock"))
    parser.add_argument("--work-root", default=os.path.join(REPO_ROOT, ".fb2work"))
    parser.add_argument("--json", default=os.path.join(REPO_ROOT, "runs", "eval.json"))
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    projects = discover_projects(args.bench_root, exclude=("ossfuzz",))
    if args.targets:
        wanted = {t.strip() for t in args.targets.split(",") if t.strip()}
        projects = [p for p in projects if p.name in wanted]
    if not projects:
        print("no targets selected", file=sys.stderr)
        return 2

    settings = Settings.from_env()
    settings.backend = args.backend
    settings.llm_provider = args.llm
    settings.work_root = args.work_root

    configs = (
        [c.strip() for c in args.configs.split(",") if c.strip()]
        if args.configs
        else (list(Ablation.ALL) if args.ablate else ["full"])
    )

    print(
        f"FuzzingBrain V2 evaluation — {len(projects)} target(s), "
        f"backend={settings.backend}, llm={settings.llm_provider}"
    )
    all_runs: Dict[str, List[TargetResult]] = {}
    summaries: List[Dict] = []
    for name in configs:
        config = settings.with_ablation(name)
        print(f"\n### configuration: {config.ablation.name}")
        results = run_corpus(projects, config, args.jobs, args.verbose)
        all_runs[config.ablation.name] = results
        summaries.append(summarise(results, config.ablation.name))

    print("\n=== summary ===")
    print(f"{'configuration':<22} {'located':>10} {'typed':>9} {'rate':>7} {'seconds':>9}")
    for row in summaries:
        print(
            f"{row['config']:<22} {row['found']:>4}/{row['total']:<5} "
            f"{row['typed_found']:>4}/{row['total']:<4} "
            f"{row['rate']*100:>6.1f}% {row['seconds']:>9.1f}"
        )

    payload = {
        "generated_at": time.time(),
        "backend": settings.backend,
        "llm": settings.llm_provider,
        "corpus": [p.name for p in projects],
        "summaries": summaries,
        "runs": {k: [r.to_dict() for r in v] for k, v in all_runs.items()},
        "note": (
            "AFC-L substitute corpus. Not comparable to the paper's AFC numbers: the "
            "AIxCC Final Challenge dataset is not public. The mock LLM provider is in "
            "use unless --llm selects a real one."
        ),
    }
    os.makedirs(os.path.dirname(os.path.abspath(args.json)), exist_ok=True)
    with open(args.json, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print(f"\nwrote {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
