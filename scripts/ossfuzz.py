#!/usr/bin/env python3
"""在真实 OSS-Fuzz 项目上跑一轮测试。

与 `scripts/evaluate.py` 的区别：evaluate 用**有 ground truth 的合成语料**给系统打分；
本脚本用**真实上游项目**做探索性测试，因此没有答案可对，只报告实测事实——
构建是否成功、种子是否干净、fuzz 跑了多少次、覆盖率涨到多少、有没有崩溃。

    python scripts/ossfuzz.py                       # 默认项目，各跑 120 秒
    python scripts/ossfuzz.py --seconds 600         # 跑久一点
    python scripts/ossfuzz.py --projects libyaml
    python scripts/ossfuzz.py --scan                # 另外跑一遍完整 agent 管线

结果写入 runs/ossfuzz/<project>.json，便于对比不同时长/版本。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Dict, List, Optional

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from fb2.config import Settings  # noqa: E402
from fb2.fuzz import (  # noqa: E402
    FuzzEngine,
    Project,
    TargetBuilder,
    TargetRunner,
    discover_projects,
    make_runner,
)

OSS_ROOT = os.path.join(REPO_ROOT, "benchmarks", "ossfuzz")


def oss_projects(names: List[str]) -> List[Project]:
    projects = discover_projects(OSS_ROOT)
    if names:
        wanted = {n.strip() for n in names}
        projects = [p for p in projects if p.name in wanted]
    return projects


def run_one(
    project: Project,
    settings: Settings,
    seconds: int,
    split: int,
    do_scan: bool,
) -> Dict:
    result: Dict = {
        "project": project.name,
        "source": project.description,
        "seconds_requested": seconds,
        "ok": False,
    }
    runner = make_runner(settings)
    fuzzer = project.fuzzers[0]
    sanitizer = project.sanitizers[0]

    started = time.time()
    artifacts = TargetBuilder(settings, runner).build(project, fuzzer, sanitizer)
    result["build_seconds"] = round(time.time() - started, 1)
    result["engine_kind"] = artifacts.engine_kind
    result["built"] = {
        "driver": bool(artifacts.driver),
        "engine": bool(artifacts.engine),
        "trace": bool(artifacts.trace),
    }
    if not artifacts.ok:
        result["error"] = (artifacts.error or "")[:2000]
        result["log_tail"] = (artifacts.log or "")[-1500:]
        return result

    target = TargetRunner(settings, runner)
    target.source_files = [project.abs(p) for p in project.sources]

    # 1. 种子必须是干净的，否则"覆盖率"是垃圾输入带来的假象。
    seed_dir = project.abs(fuzzer.seed_corpus) if fuzzer.seed_corpus else ""
    seed_results = []
    corpus = os.path.join(artifacts.build_dir, "ossfuzz_corpus")
    os.makedirs(corpus, exist_ok=True)
    if seed_dir and os.path.isdir(seed_dir):
        for name in sorted(os.listdir(seed_dir)):
            src = os.path.join(seed_dir, name)
            report = target.run_input(artifacts, src, timeout=30)
            seed_results.append({"seed": name, "crashed": report.crashed})
            if not report.crashed:
                with open(src, "rb") as f, open(os.path.join(corpus, name), "wb") as g:
                    g.write(f.read())
    result["seeds"] = seed_results
    result["seeds_clean"] = all(not s["crashed"] for s in seed_results)

    # 2. 分轮的 fuzz：每轮重新开始，能把中途发现的崩溃摊到不同的 artifact 目录。
    dict_path = ""
    for candidate in ("harness/json.dict", "harness/yaml.dict"):
        path = project.abs(candidate)
        if os.path.exists(path):
            dict_path = path
            break
    if not dict_path:
        upstream_dict = os.path.join(project.root, "harness")
        if os.path.isdir(upstream_dict):
            for name in sorted(os.listdir(upstream_dict)):
                if name.endswith(".dict"):
                    dict_path = os.path.join(upstream_dict, name)
                    break

    engine = FuzzEngine(settings, runner)
    rounds = []
    crashes: List[Dict] = []
    budget = max(1, seconds)
    per_round = max(10, budget // max(1, split))
    for index in range(max(1, split)):
        res = engine.run(
            artifacts,
            corpus,
            seconds=per_round,
            max_len=8192,
            dict_path=dict_path or None,
        )
        rounds.append(
            {
                "round": index + 1,
                "seconds": round(res.seconds, 1),
                "iterations": res.iterations,
                "coverage": res.coverage,
                "crashes": len(res.crashes),
                "ok": res.ok,
            }
        )
        for path in res.crashes:
            report = target.run_input(artifacts, path)
            if report.crashed:
                crashes.append(
                    {
                        "artifact": os.path.basename(path),
                        "summary": report.summary(),
                        "function": report.top_function,
                        "line": report.top_line,
                    }
                )
        print(
            f"    round {index+1}: iters={res.iterations} cov={res.coverage} "
            f"crashes={len(res.crashes)}",
            flush=True,
        )

    result["rounds"] = rounds
    result["total_iterations"] = sum(r["iterations"] for r in rounds)
    result["peak_coverage"] = max((r["coverage"] for r in rounds), default=0)
    result["crashes"] = crashes
    result["dict"] = os.path.basename(dict_path) if dict_path else ""

    # 3. 可选：完整 agent 管线（静态分析 + Direction/SP/Verifier/PoV）。
    if do_scan:
        from fb2.controller import Controller

        controller = Controller(settings)
        summary = controller.run(project, mode="full", jobs=1)
        result["scan"] = {
            "confirmed": summary.confirmed,
            "elapsed_seconds": round(summary.elapsed_seconds, 1),
            "reports": [
                {
                    "vuln_type": r.vuln_type,
                    "function": r.function,
                    "by": r.discovered_by,
                }
                for r in summary.reports
            ],
            "warnings": summary.warnings[:5],
        }

    result["ok"] = True
    return result


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--projects", default="", help="逗号分隔；默认全部")
    parser.add_argument("--seconds", type=int, default=120)
    parser.add_argument("--split", type=int, default=3, help="分成几轮跑")
    parser.add_argument("--scan", action="store_true", help="另外跑完整 agent 管线")
    parser.add_argument("--backend", default=os.environ.get("FB2_BACKEND", "wsl"))
    parser.add_argument("--llm", default=os.environ.get("FB2_LLM_PROVIDER", "mock"))
    parser.add_argument("--work-root", default=os.path.join(REPO_ROOT, ".fb2work"))
    parser.add_argument("--out", default=os.path.join(REPO_ROOT, "runs", "ossfuzz"))
    args = parser.parse_args(argv)

    projects = oss_projects([p for p in args.projects.split(",") if p.strip()])
    if not projects:
        print(f"{OSS_ROOT} 下没有匹配的 OSS-Fuzz 项目", file=sys.stderr)
        return 2

    settings = Settings.from_env()
    settings.backend = args.backend
    settings.llm_provider = args.llm
    settings.work_root = args.work_root

    print(
        f"OSS-Fuzz 实测 —— {len(projects)} 个项目，每个 {args.seconds}s "
        f"（分 {args.split} 轮），backend={settings.backend}，llm={settings.llm_provider}"
    )
    os.makedirs(args.out, exist_ok=True)
    results = []
    for project in projects:
        print(f"\n### {project.name}")
        print(f"    {project.description}")
        try:
            result = run_one(project, settings, args.seconds, args.split, args.scan)
        except Exception as exc:
            result = {"project": project.name, "ok": False, "error": f"{type(exc).__name__}: {exc}"}
        results.append(result)
        if result.get("ok"):
            print(
                f"    -> engine={result['engine_kind']} iters={result['total_iterations']} "
                f"peak_cov={result['peak_coverage']} crashes={len(result['crashes'])}"
            )
        else:
            print(f"    -> FAILED: {str(result.get('error'))[:300]}")
        path = os.path.join(args.out, f"{project.name}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=2)
        print(f"    写入 {path}")

    summary_path = os.path.join(args.out, "summary.json")
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "generated_at": time.time(),
                "seconds_per_project": args.seconds,
                "backend": settings.backend,
                "llm": settings.llm_provider,
                "results": results,
                "note": (
                    "真实 OSS-Fuzz 上游项目，无 ground truth。这些项目已被 OSS-Fuzz "
                    "持续 fuzz 多年，短时测试未发现崩溃是预期结果，不构成对系统能力的"
                    "否定，也不构成对项目安全性的结论。"
                ),
            },
            f,
            ensure_ascii=False,
            indent=2,
        )
    print(f"\n写入 {summary_path}")

    total = sum(r.get("total_iterations", 0) for r in results if r.get("ok"))
    crashes = sum(len(r.get("crashes", [])) for r in results if r.get("ok"))
    print(f"合计执行 {total:,} 次，崩溃 {crashes} 处")
    return 0


if __name__ == "__main__":
    sys.exit(main())
