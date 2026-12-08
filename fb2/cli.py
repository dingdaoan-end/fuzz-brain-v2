"""Command line entry point: ``fb2 <command>``.

    fb2 analyze <project>          static analysis report only
    fb2 scan <project> [...]       run the pipeline, write reports
    fb2 ablate <project>           run the six RQ3 configurations
    fb2 list [root]                list available benchmark targets
    fb2 selftest                   exercise the runtime end to end
    fb2 serve-mcp                  expose FuzzingBrain V2 as an MCP tool
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import List, Optional

from .analysis import CallGraphBuilder
from .config import Ablation, SANITIZERS, Settings, sanitizer_info
from .controller import Controller
from .fuzz import Project, discover_projects, make_runner
from .models import ScanMode

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_BENCH = os.path.join(REPO_ROOT, "benchmarks")


def _print(worker_id: str, kind: str, message: str) -> None:
    stamp = time.strftime("%H:%M:%S")
    prefix = f"[{stamp}]"
    if worker_id:
        short = worker_id.split("::")[-1] if "::" in worker_id else worker_id
        prefix += f" [{short}]"
    line = f"{prefix} {kind}: {message}"
    try:
        print(line, flush=True)
    except UnicodeEncodeError:
        # Windows consoles are often GBK; never let logging kill a worker.
        encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
        sys.stdout.write(line.encode(encoding, "replace").decode(encoding, "replace") + "\n")
        sys.stdout.flush()


def _settings_from_args(args: argparse.Namespace) -> Settings:
    settings = Settings.from_env()
    if getattr(args, "llm", None):
        settings.llm_provider = args.llm
    if getattr(args, "llm_model", None):
        settings.llm_model_override = args.llm_model
    if getattr(args, "backend", None):
        settings.backend = args.backend
    if getattr(args, "work_root", None):
        settings.work_root = args.work_root
    if getattr(args, "fuzz_engine", None):
        settings.fuzz_engine = args.fuzz_engine
    if getattr(args, "seed", None) is not None:
        settings.seed = args.seed
    if getattr(args, "ablation", None):
        settings = settings.with_ablation(args.ablation)
    if getattr(args, "db", None):
        settings.db_path = args.db
    settings.verbose = bool(getattr(args, "verbose", False))
    return settings


def _load_project(target: str, root: str) -> Project:
    """Accept a path to target.json, a target directory, or a bare target name."""
    if os.path.exists(target):
        return Project.load(target)
    candidate = os.path.join(root, target)
    if os.path.exists(candidate):
        return Project.load(candidate)
    raise SystemExit(f"no such project: {target}")


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------


def cmd_list(args: argparse.Namespace) -> int:
    root = args.root or DEFAULT_BENCH
    projects = discover_projects(root)
    if not projects:
        print(f"no targets found under {root}")
        return 1
    total_bugs = 0
    print(f"{'target':<16} {'kind':<7} {'fuzzers':<8} {'bugs':<5} {'hard':<5} sanitizers")
    print("-" * 72)
    for p in projects:
        hard = sum(1 for b in p.bugs if b.hard)
        total_bugs += len(p.bugs)
        print(
            f"{p.name:<16} {p.kind:<7} {len(p.fuzzers):<8} {len(p.bugs):<5} {hard:<5} "
            + ",".join(p.sanitizers)
        )
    print("-" * 72)
    print(f"{len(projects)} target(s), {total_bugs} ground-truth bug(s)")
    return 0


def cmd_analyze(args: argparse.Namespace) -> int:
    settings = _settings_from_args(args)
    project = _load_project(args.project, args.bench_root)
    controller = Controller(settings, log=_print if args.verbose else None)
    result = CallGraphBuilder(project.root).build(
        {f.name: project.abs(f.harness) for f in project.fuzzers}
    )
    cg = result.callgraph
    print(f"project       : {project.name}")
    print(f"files parsed  : {result.files_parsed}")
    print(f"functions     : {result.functions_found}")
    for fuzzer, entries in cg.entry_points.items():
        n = sum(1 for f in cg.functions.values() if fuzzer in f.reached_by_fuzzers)
        print(f"fuzzer        : {fuzzer} -> {n} reachable, entry {entries}")
    if result.warnings:
        print("warnings      :")
        for w in result.warnings:
            print(f"  - {w}")
    print()
    print(f"{'depth':<6} {'function':<28} {'file':<28} loc")
    print("-" * 80)
    for fn in sorted(cg.functions.values(), key=lambda f: (f.call_depth, f.name)):
        if fn.name.startswith("LLVMFuzzer"):
            continue
        print(f"{fn.call_depth:<6} {fn.name:<28} {fn.file:<28} {fn.loc}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(cg.to_dict(), f, indent=2, default=str)
        print(f"\nwrote {args.json}")
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    settings = _settings_from_args(args)
    project = _load_project(args.project, args.bench_root)
    controller = Controller(settings, log=_print if not args.quiet else None)
    print(f"FuzzingBrain V2 — {project.name} ({args.mode}-scan), ablation={settings.ablation.name}")
    print(f"  backend     : {controller.runner.name}")
    print(f"  llm         : {settings.llm_provider}")
    print(f"  fuzz engine : {settings.fuzz_engine}")
    summary = controller.run(
        project,
        mode=args.mode,
        jobs=args.jobs,
        delta_patch=args.delta_patch,
        only_fuzzer=args.fuzzer or "",
        only_sanitizer=args.sanitizer or "",
    )
    outdir = args.out or os.path.join(REPO_ROOT, "runs", project.name)
    written = controller.write_reports(summary, outdir)
    elapsed = summary.elapsed_seconds
    print()
    print(f"confirmed : {summary.confirmed}")
    for report in summary.reports:
        print(f"  - {report.vuln_type} in {report.function} [{report.discovered_by}]")
    print(f"elapsed   : {elapsed:.1f}s")
    print(f"usage     : {summary.usage}")
    for warning in summary.warnings:
        print(f"warning   : {warning}")
    print(f"artifacts : {outdir} ({len(written)} file(s))")
    return 0 if summary.confirmed else 2


def cmd_ablate(args: argparse.Namespace) -> int:
    settings = _settings_from_args(args)
    project = _load_project(args.project, args.bench_root)
    names = args.configs.split(",") if args.configs else list(Ablation.ALL)
    rows: List[dict] = []
    for name in names:
        config = settings.with_ablation(name.strip())
        controller = Controller(config, log=_print if args.verbose else None)
        started = time.time()
        summary = controller.run(project, mode=args.mode, jobs=args.jobs)
        found = len(summary.reports)
        elapsed = time.time() - started
        rows.append(
            {
                "configuration": config.ablation.name,
                "detected": found,
                "elapsed_seconds": round(elapsed, 1),
                "usage": summary.usage,
                "functions": [r.function for r in summary.reports],
            }
        )
        print(
            f"{config.ablation.name:<20} detected={found:<3} "
            f"elapsed={elapsed:6.1f}s"
        )
    outdir = args.out or os.path.join(REPO_ROOT, "runs", f"ablation-{project.name}")
    os.makedirs(outdir, exist_ok=True)
    path = os.path.join(outdir, "ablation.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2)
    print(f"\nwrote {path}")
    return 0


def _verify_version(controller, project, label: str, expect_crash: bool = True):
    """Build one project version and check it against its ground truth.

    With `expect_crash=True` every PoV must crash the named function — the check
    for a normal target. With `expect_crash=False` (the old side of a delta pair)
    every PoV must be *harmless*, which is what makes the pair differential.

    Returns (ok, {bug_id: CrashReport}).
    """
    verdict = 'OK' if expect_crash else 'MUST-NOT-CRASH'
    okay = (lambda cond: cond) if expect_crash else (lambda cond: not cond)
    runner = controller.target_runner
    # Tell the DAST layer which files belong to this version, otherwise a sanitizer
    # report blames its own interceptor and the function check below is meaningless.
    controller.use_project_sources(project)
    fuzzer = project.fuzzers[0]
    builds = {}
    reports = {}
    ok = True

    needed = {b.sanitizer for b in project.bugs if b.poc} or set(project.sanitizers)
    for sanitizer in sorted(needed):
        artifacts = controller.builder.build(project, fuzzer, sanitizer)
        builds[sanitizer] = artifacts
        if not artifacts.ok:
            print(
                f"  [{label}] BUILD FAILED for {sanitizer}: "
                f"{(artifacts.error or '').splitlines()[0][:160]}"
            )
            ok = False

    for bug in project.bugs:
        if not bug.poc:
            continue
        artifacts = builds.get(bug.sanitizer)
        if artifacts is None or not artifacts.ok:
            continue
        poc = project.at_base(bug.poc) if project.kind == "delta" else project.abs(bug.poc)
        if not os.path.exists(poc):
            print(f"  [{label}] {bug.id:<22} MISSING PoV {poc}")
            ok = False
            continue
        report = runner.run_input(artifacts, poc)
        reports[bug.id] = report
        if expect_crash:
            good = report.crashed and report.top_function == bug.function
            detail = f"top={(report.top_function or '-'):<20}"
        else:
            good = not report.crashed
            detail = f"top={(report.top_function or '-'):<20}"
        print(
            f"  [{label}] {bug.id:<22} crashed={str(report.crashed):<5} "
            f"type={(report.bug_type or '-'):<24} {detail}"
            f"{'OK' if good else 'FAIL (' + verdict + ')'}"
        )
        ok = ok and good

    # Seeds must be clean: a seed that crashes means the corpus is polluted.
    for fuzzer_spec in project.fuzzers:
        if not fuzzer_spec.seed_corpus:
            continue
        seed_dir = project.abs(fuzzer_spec.seed_corpus)
        if not os.path.isdir(seed_dir):
            continue
        artifacts = builds.get(sorted(builds)[0]) if builds else None
        if artifacts is None or not artifacts.ok:
            continue
        for name in sorted(os.listdir(seed_dir)):
            report = runner.run_input(artifacts, os.path.join(seed_dir, name))
            if report.crashed:
                print(f"  [{label}] SEED CRASHES: {name} -> {report.summary()}")
                ok = False
    return ok, reports


def cmd_selftest(args: argparse.Namespace) -> int:
    """Exercise the runtime without the agent pipeline: build, run, trace."""
    settings = _settings_from_args(args)
    project = _load_project(args.project, args.bench_root)
    from .controller import Controller

    controller = Controller(settings)
    print(f"backend: {controller.runner.name}")

    if project.kind == "delta":
        # A delta pair is only a valid benchmark if the patch is what makes the
        # difference: the PoV must crash the new version and be harmless on the old.
        old_name = project.versions.get("old", "old")
        new_name = project.versions.get("new", "new")
        print(f"project: {project.name} (delta pair {old_name} -> {new_name})")
        ok_new, new_reports = _verify_version(
            controller, project.with_version("new"), new_name
        )
        ok_old, old_reports = _verify_version(
            controller, project.with_version("old"), old_name, expect_crash=False
        )
        ok = ok_new
        for bug in project.bugs:
            new_r = new_reports.get(bug.id)
            old_r = old_reports.get(bug.id)
            if new_r is None or old_r is None:
                continue
            if old_r.crashed:
                print(f"  DIFFERENTIAL FAIL: {bug.id} also crashes on {old_name}")
                ok = False
            else:
                print(
                    f"  differential {bug.id:<22} {old_name}=clean "
                    f"{new_name}={new_r.crashed} OK"
                )
        ok = ok and ok_old
        print("selftest:", "PASS" if ok else "FAIL")
        return 0 if ok else 1

    fuzzer = project.fuzzers[0]
    sanitizer = project.sanitizers[0]
    artifacts = controller.builder.build(project, fuzzer, sanitizer)
    print(
        f"build  : ok={artifacts.ok} driver={bool(artifacts.driver)} "
        f"engine={bool(artifacts.engine)} trace={bool(artifacts.trace)}"
    )
    if not artifacts.ok:
        print(artifacts.error)
        return 1

    controller.use_project_sources(project)
    ok, _reports = _verify_version(controller, project, "full")
    print("selftest:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def cmd_serve_mcp(args: argparse.Namespace) -> int:
    from .mcp_servers import serve

    settings = _settings_from_args(args)
    return serve(settings, args.bench_root)


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fb2",
        description="FuzzingBrain V2 — multi-agent vulnerability discovery and reproduction",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--llm", choices=["mock", "anthropic", "openai"], default=None,
                       help="model provider (default: mock, offline)")
        p.add_argument("--llm-model", default=None, help="force one model, skipping the tier chain")
        p.add_argument("--backend", choices=["wsl", "local", "docker"], default=None)
        p.add_argument("--fuzz-engine", choices=["auto", "builtin", "libfuzzer", "none"], default=None)
        p.add_argument("--work-root", default=None, help="build/output directory")
        p.add_argument("--db", default=None, help="SQLite path (default: in-memory)")
        p.add_argument("--seed", type=lambda s: int(s, 0), default=None)
        p.add_argument("--ablation", default=None, help="RQ3 configuration name")
        p.add_argument("--bench-root", default=DEFAULT_BENCH)
        p.add_argument("--verbose", action="store_true")

    p_list = sub.add_parser("list", help="list benchmark targets")
    p_list.add_argument("root", nargs="?", default=None)
    p_list.set_defaults(func=cmd_list)

    p_an = sub.add_parser("analyze", help="static analysis only")
    p_an.add_argument("project")
    p_an.add_argument("--json", default=None)
    common(p_an)
    p_an.set_defaults(func=cmd_analyze)

    p_scan = sub.add_parser("scan", help="run the full pipeline")
    p_scan.add_argument("project")
    p_scan.add_argument("--mode", choices=["full", "delta"], default="full")
    p_scan.add_argument("--jobs", type=int, default=1)
    p_scan.add_argument("--delta-patch", default="")
    p_scan.add_argument("--fuzzer", default="")
    p_scan.add_argument("--sanitizer", default="")
    p_scan.add_argument("--out", default=None)
    p_scan.add_argument("--quiet", action="store_true")
    common(p_scan)
    p_scan.set_defaults(func=cmd_scan)

    p_ab = sub.add_parser("ablate", help="run the RQ3 ablation configurations")
    p_ab.add_argument("project")
    p_ab.add_argument("--mode", choices=["full", "delta"], default="full")
    p_ab.add_argument("--jobs", type=int, default=1)
    p_ab.add_argument("--configs", default=None, help="comma-separated subset")
    p_ab.add_argument("--out", default=None)
    common(p_ab)
    p_ab.set_defaults(func=cmd_ablate)

    p_st = sub.add_parser("selftest", help="verify the build/run/trace runtime")
    p_st.add_argument("project")
    common(p_st)
    p_st.set_defaults(func=cmd_selftest)

    p_mcp = sub.add_parser("serve-mcp", help="expose the system as an MCP tool")
    common(p_mcp)
    p_mcp.set_defaults(func=cmd_serve_mcp)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    # Windows consoles default to the ANSI code page (often GBK), which cannot
    # encode report text or paths containing characters outside it. Reconfigure once
    # here instead of guarding every print() in the codebase.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
