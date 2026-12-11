"""The Controller: static analysis, worker distribution, aggregation (§3.1, §3.3.2).

Takes a project (OSS-Fuzz target stand-in) plus a scan mode and produces
vulnerability reports with reproducible crash-triggering inputs.
"""
from __future__ import annotations

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .analysis import (
    CallGraphBuilder,
    functions_touched_by_patch,
    load_introspector,
    parse_unified_diff,
)
from .config import SANITIZERS, Settings, normalise_vuln_type, sanitizer_info
from .fuzz import (
    FuzzEngine,
    Project,
    TargetBuilder,
    TargetRunner,
    make_runner,
)
from .llm import TierRouter
from .models import (
    CallGraph,
    FunctionInfo,
    ScanMode,
    VulnerabilityReport,
    WorkerResult,
    WorkerSpec,
)
from .store import Store
from .worker import Worker


@dataclass
class RunSummary:
    project: str
    mode: str
    started_at: float = field(default_factory=time.time)
    finished_at: float = 0.0
    workers: List[WorkerResult] = field(default_factory=list)
    reports: List[VulnerabilityReport] = field(default_factory=list)
    functions: int = 0
    reachable: int = 0
    warnings: List[str] = field(default_factory=list)
    usage: Dict[str, float] = field(default_factory=dict)
    ablation: str = "full"

    @property
    def confirmed(self) -> int:
        return len(self.reports)

    def dedupe_reports(self) -> int:
        """Collapse reports that describe the same crash.

        Several SPs routinely converge on one bug — a mismatched PoV confirms a
        sibling defect, and the SP whose claim matched confirms the same line again.
        The store keeps every report for auditability; what a reader sees must be one
        entry per (bug class, function, blamed line). Returns how many were dropped.
        """
        unique: Dict[tuple, VulnerabilityReport] = {}
        for report in self.reports:
            key = (
                normalise_vuln_type(report.vuln_type),
                report.function,
                report.crash_line,
            )
            unique.setdefault(key, report)
        dropped = len(self.reports) - len(unique)
        self.reports = list(unique.values())
        return dropped

    @property
    def elapsed_seconds(self) -> float:
        """Never negative: an early return leaves `finished_at` unset."""
        end = self.finished_at or time.time()
        return max(0.0, end - self.started_at)

    def finish(self) -> "RunSummary":
        if not self.finished_at:
            self.finished_at = time.time()
        return self
    def to_dict(self) -> Dict:
        return {
            "project": self.project,
            "mode": self.mode,
            "ablation": self.ablation,
            "started_at": self.started_at,
            "finished_at": self.finished_at or time.time(),
            "elapsed_seconds": round(self.elapsed_seconds, 2),
            "functions": self.functions,
            "reachable": self.reachable,
            "confirmed": self.confirmed,
            "warnings": self.warnings,
            "usage": self.usage,
            "workers": [w.to_dict() for w in self.workers],
            "reports": [r.to_dict() for r in self.reports],
        }


class Controller:
    def __init__(self, settings: Optional[Settings] = None, log=None):
        self.settings = settings or Settings.from_env()
        self.runner = make_runner(self.settings)
        self.builder = TargetBuilder(self.settings, self.runner)
        self.target_runner = TargetRunner(self.settings, self.runner)
        self.fuzz_engine = FuzzEngine(self.settings, self.runner)
        self.store = Store(self.settings.db_path)
        self.router = TierRouter(self.settings)
        self._log_fn = log
    def log(self, worker_id: str, kind: str, message: str) -> None:
        if self._log_fn:
            self._log_fn(worker_id, kind, message)

    # -- static analysis ----------------------------------------------------
    def _worker_reports(self, worker_ids: set) -> set:
        """Ids of reports produced by the given workers."""
        return {
            report.id
            for worker_id in worker_ids
            for report in self.store.list_reports(worker_id)
        }

    def use_project_sources(self, project: Project) -> None:
        """Tell the DAST runner which files belong to the target.

        Without this, a sanitizer report blames its own interceptor (`memcpy`,
        `free`, `printf_common`) instead of the project function that called it.
        """
        self.target_runner.source_files = [project.abs(s) for s in project.sources]
        cg = self.analyse(project)
        if cg is not None:
            self.target_runner.callgraph = cg

    def analyse(self, project: Project) -> CallGraph:
        cache_key = f"{project.name}:{os.path.basename(project.root)}"
        cached = self.store.load_callgraph(cache_key)
        if cached is not None:
            return cached
        harnesses = {f.name: project.abs(f.harness) for f in project.fuzzers}
        introspector = os.path.join(project.root, "introspector.json")
        if os.path.exists(introspector):
            result = load_introspector(introspector, project.root)
        else:
            result = CallGraphBuilder(project.root).build(harnesses)
        self.store.save_callgraph(cache_key, result.callgraph)
        for warning in result.warnings:
            self.store.log("analysis_warning", warning)
        return result.callgraph

    # -- worker distribution ------------------------------------------------
    def worker_specs(self, project: Project, mode: str) -> List[WorkerSpec]:
        """F x S workers (§3.3.2), restricted to pairs the project supports."""
        specs: List[WorkerSpec] = []
        for fuzzer in project.fuzzers:
            for sanitizer in project.sanitizers:
                specs.append(
                    WorkerSpec(
                        project=project.name,
                        fuzzer=fuzzer.name,
                        sanitizer=sanitizer,
                        mode=mode,
                    )
                )
        return specs

    # -- delta scope --------------------------------------------------------
    def delta_scope(
        self, project: Project, callgraph: CallGraph, patch_path: str
    ) -> Tuple[List[FunctionInfo], str]:
        with open(patch_path, "r", encoding="utf-8", errors="replace") as f:
            patch = parse_unified_diff(f.read())
        touched = functions_touched_by_patch(callgraph, patch)
        functions = []
        seen = set()
        for fn, _fd in touched:
            if fn.key() in seen:
                continue
            seen.add(fn.key())
            functions.append(fn)
        from .analysis import format_diff_context

        return functions, format_diff_context(patch)

    # -- run ----------------------------------------------------------------
    def run(
        self,
        project: Project,
        mode: str = ScanMode.FULL.value,
        jobs: int = 1,
        delta_patch: str = "",
        only_fuzzer: str = "",
        only_sanitizer: str = "",
    ) -> RunSummary:
        summary = RunSummary(
            project=project.name, mode=mode, ablation=self.settings.ablation.name
        )
        if mode == ScanMode.DELTA.value:
            # Delta-Scan analyses the new version; the patch defines the scope (§3.5).
            project = project.with_version("new")

        # A real OSS-Fuzz project materialises its sources during the build (the
        # build script clones them), so the build has to happen before static
        # analysis can see any code. `TargetBuilder` caches by source hash, so the
        # per-worker builds below reuse this one.
        if project.build is not None:
            self.builder.build(project, project.fuzzers[0], project.sanitizers[0])

        callgraph = self.analyse(project)
        summary.functions = len(callgraph.functions)

        specs = self.worker_specs(project, mode)
        if only_fuzzer:
            specs = [s for s in specs if s.fuzzer == only_fuzzer]
        if only_sanitizer:
            specs = [s for s in specs if s.sanitizer == only_sanitizer]
        if not specs:
            summary.warnings.append("no (fuzzer, sanitizer) pairs selected")
            return summary.finish()

        # Drop sanitizers this toolchain cannot build instead of failing per worker
        # with a compiler error nobody can act on. The reason is reported once.
        usable, unsupported = self.builder.supported_sanitizers(project)
        for sanitizer, reason in sorted(unsupported.items()):
            summary.warnings.append(f"sanitizer {sanitizer!r} unavailable: {reason}")
            self.store.log("sanitizer_unavailable", reason)
        specs = [s for s in specs if s.sanitizer in usable]
        if not specs:
            summary.warnings.append(
                "no usable sanitizer for this target on this backend; "
                "try --backend docker"
            )
            return summary.finish()

        reachable = {
            k for k, f in callgraph.functions.items() if f.reached_by_fuzzers
        }
        summary.reachable = len(reachable)
        if not reachable:
            summary.warnings.append(
                "static analysis found no fuzzer-reachable functions; check the harness path"
            )

        scan_functions: List[FunctionInfo] = []
        diff_context = ""
        patch = delta_patch or ""
        if mode == ScanMode.DELTA.value:
            if not patch:
                candidate = project.delta_patch_path()
                if os.path.exists(candidate):
                    patch = candidate
            if not patch:
                summary.warnings.append("delta mode without a patch; falling back to full scope")
            else:
                scan_functions, diff_context = self.delta_scope(project, callgraph, patch)
                self.store.log(
                    "delta_scope", f"{len(scan_functions)} functions touched by {patch}"
                )

        # Build every (fuzzer, sanitizer) target up front so a broken build is
        # reported rather than silently producing an empty scan.
        self.target_runner.source_files = [project.abs(s) for s in project.sources]
        cg = self.analyse(project)
        if cg is not None:
            self.target_runner.callgraph = cg
        built: Dict[Tuple[str, str], object] = {}
        for spec in specs:
            fuzzer = project.fuzzer(spec.fuzzer)
            artifacts = self.builder.build(project, fuzzer, spec.sanitizer)
            built[(spec.fuzzer, spec.sanitizer)] = artifacts
            if not artifacts.ok:
                summary.warnings.append(
                    f"{spec.fuzzer}/{spec.sanitizer}: {artifacts.error.splitlines()[0][:200]}"
                )
            self.store.put_worker(spec)

        def run_one(spec: WorkerSpec) -> WorkerResult:
            artifacts = built[(spec.fuzzer, spec.sanitizer)]
            worker = Worker(
                spec=spec,
                project=project,
                callgraph=callgraph,
                store=self.store,
                router=self.router,
                settings=self.settings,
                artifacts=artifacts,
                target_runner=self.target_runner,
                fuzz_engine=self.fuzz_engine,
                log=self.log,
                scan_functions=scan_functions,
                diff_context=diff_context,
            )
            return worker.run()

        if jobs <= 1 or len(specs) == 1:
            for spec in specs:
                summary.workers.append(run_one(spec))
        else:
            with ThreadPoolExecutor(max_workers=min(jobs, len(specs))) as pool:
                futures = {pool.submit(run_one, spec): spec for spec in specs}
                for future in as_completed(futures):
                    spec = futures[future]
                    try:
                        summary.workers.append(future.result())
                    except Exception as exc:
                        summary.workers.append(
                            WorkerResult(worker_id=spec.id, status="error",
                                         error=f"{type(exc).__name__}: {exc}")
                        )

        # Reports are scoped to this run's workers. A shared store could otherwise
        # attribute another project's findings to this one.
        run_worker_ids = {spec.id for spec in specs}
        summary.reports = [
            report
            for report in self.store.list_reports()
            if any(report.id in ids for ids in (self._worker_reports(run_worker_ids),))
        ]
        # One entry per distinct crash, whatever converged on it.
        dropped = summary.dedupe_reports()
        if dropped:
            self.store.log("report_dedupe", f"collapsed {dropped} duplicate report(s)")
        summary.finish()
        summary.usage = self.router.usage.to_dict()
        self.store.set_meta(
            f"summary:{project.name}:{mode}:{self.settings.ablation.name}", summary.to_dict()
        )
        return summary

    # -- output -------------------------------------------------------------
    def write_reports(self, summary: RunSummary, outdir: str) -> List[str]:
        import hashlib
        import shutil

        os.makedirs(outdir, exist_ok=True)
        written: List[str] = []

        # Remove per-finding reports from a previous run so a directory always
        # describes exactly one run; ids are random, so stale files would otherwise
        # accumulate and contradict the current summary.
        for name in os.listdir(outdir):
            if name.endswith(".md") and "-vuln_" in name:
                try:
                    os.remove(os.path.join(outdir, name))
                except OSError:
                    pass

        # PoVs live in a content-addressed build directory that is disposable.
        # Copy them next to the reports so a report is self-contained evidence.
        pov_dir = os.path.join(outdir, "pov")
        for report in summary.reports:
            source = report.poc_path
            if not source or not os.path.exists(source):
                continue
            os.makedirs(pov_dir, exist_ok=True)
            with open(source, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
            name = f"{report.function or 'crash'}-{digest[:12]}.bin"
            target = os.path.join(pov_dir, name)
            if not os.path.exists(target):
                shutil.copyfile(source, target)
            report.poc_path = target
            report.poc_sha256 = digest

        summary_path = os.path.join(outdir, "summary.json")
        with open(summary_path, "w", encoding="utf-8") as f:
            json.dump(summary.to_dict(), f, indent=2)
        written.append(summary_path)

        for report in summary.reports:
            name = f"{report.function or 'unknown'}-{report.id}.md"
            path = os.path.join(outdir, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(report.to_markdown())
            written.append(path)

        if summary.reports:
            table = os.path.join(outdir, "reports.md")
            with open(table, "w", encoding="utf-8") as f:
                f.write(f"# FuzzingBrain V2 检出结果 —— {summary.project}\n\n")
                f.write(
                    f"配置 `{summary.ablation}`，模式 `{summary.mode}`，共确认 "
                    f"{summary.confirmed} 个漏洞，耗时 {summary.elapsed_seconds:.1f} 秒。\n\n"
                )
                f.write("| # | 缺陷类型 | 所在函数 | 发现路径 | PoV | sha256 |\n")
                f.write("|---|---|---|---|---|---|\n")
                for i, r in enumerate(summary.reports, 1):
                    f.write(
                        f"| {i} | `{r.vuln_type}` | `{r.function}` | {r.discovered_by} | "
                        f"`{os.path.basename(r.poc_path)}` | `{r.poc_sha256[:16]}` |\n"
                    )
                f.write(
                    "\n`发现路径` 一列：**G** 表示由 Global Fuzzer 找到，**S** 表示由 SP 管线"
                    "产出 PoV。表中的每个 PoV 都经系统实际执行并触发过 sanitizer 报告，"
                    "可用 `pov/` 目录下的文件直接复现。\n"
                )
            written.append(table)
        return written
