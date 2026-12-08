"""One worker per (fuzzer, sanitizer) pair (§3.3.2), and its pipeline.

Full-Scan  (§3.4):  directions -> priority scheduling -> SP gen -> dedup ->
                    verify -> PoV -> report
Delta-Scan (§3.5):  changed functions replace directions; the SP tail is identical

The worker owns two fuzzer layers (§3.6): a ``GlobalFuzzer`` running in the
background from the moment directions exist, and an ``SPFuzzer`` in the toolbox
used during PoV generation.
"""
from __future__ import annotations

import itertools
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .agents import (
    DirectionAgent,
    PoCAgent,
    ReportAgent,
    SPDeduplicatorAgent,
    SPGeneratorAgent,
    SeedGeneratorAgent,
    VerifierAgent,
)
from .config import Settings, sanitizer_info
from .fuzz import (
    BuildArtifacts,
    Corpus,
    FuzzEngine,
    GlobalFuzzer,
    Project,
    SPFuzzer,
    TargetBuilder,
    TargetRunner,
)
from .llm import TierRouter
from .models import (
    CallGraph,
    Direction,
    FunctionInfo,
    ScanMode,
    SuspiciousPoint,
    VulnerabilityReport,
    WorkerResult,
    WorkerSpec,
)
from .store import Store
from .tools import Toolbox


# --------------------------------------------------------------------------
# Priority scheduling (§3.4.2, Table 2)
# --------------------------------------------------------------------------

#: Table 2, verbatim: pool membership x global analysis status.
P_CORE_UNANALYZED = 1
P_CORE_ANALYZED = 2
P_GENERAL_UNANALYZED = 3
P_GENERAL_ANALYZED = 4


@dataclass
class ScheduledFunction:
    key: str
    name: str
    pool: str  # core | general
    priority: int
    direction_id: str
    direction_name: str
    risk: str = "medium"
    call_depth: int = 0
    claim_index: int = 0  # 0 = first claim on this function

    @property
    def risk_rank(self) -> int:
        return {"high": 0, "medium": 1, "low": 2}.get(self.risk, 1)


class PriorityScheduler:
    """Builds the function queue from directions and analysis state.

    Table 2's footnote matters: a function already examined by one direction can
    still be worth a second look from another direction's point of view. Those
    second claims become Priority 2 (core) and Priority 4 (general) entries, so a
    re-examination only happens after every first look has been taken.
    """

    def __init__(self, callgraph: CallGraph, reachable: Set[str], analyzed: Dict[str, Dict]):
        self.callgraph = callgraph
        self.reachable = reachable
        self.analyzed = analyzed

    def build(self, directions: Sequence[Direction]) -> List[ScheduledFunction]:
        claims: Dict[str, List[Tuple[Direction, str]]] = {}
        core_keys: Set[str] = set()

        for direction in sorted(directions, key=lambda d: d.risk_rank):
            for pool_functions, pool in (
                (list(direction.entry_functions) + list(direction.core_functions), "core"),
            ):
                for ref in pool_functions:
                    fn = self.callgraph.resolve(ref)
                    if fn is None or fn.key() not in self.reachable:
                        continue
                    core_keys.add(fn.key())
                    claims.setdefault(fn.key(), []).append((direction, pool))

        scheduled: List[ScheduledFunction] = []
        for key in sorted(self.reachable):
            fn = self.callgraph.functions.get(key)
            if fn is None:
                continue
            fn_claims = claims.get(key, [])
            already = key in self.analyzed
            if fn_claims:
                for idx, (direction, _pool) in enumerate(fn_claims):
                    if idx == 0:
                        priority = P_CORE_ANALYZED if already else P_CORE_UNANALYZED
                    else:
                        # Second and later claims are the footnote's case.
                        priority = P_CORE_ANALYZED
                    scheduled.append(
                        ScheduledFunction(
                            key=key,
                            name=fn.name,
                            pool="core",
                            priority=priority,
                            direction_id=direction.id,
                            direction_name=direction.name,
                            risk=direction.risk_level,
                            call_depth=fn.call_depth,
                            claim_index=idx,
                        )
                    )
            else:
                direction = directions[0] if directions else None
                scheduled.append(
                    ScheduledFunction(
                        key=key,
                        name=fn.name,
                        pool="general",
                        priority=P_GENERAL_ANALYZED if already else P_GENERAL_UNANALYZED,
                        direction_id=direction.id if direction else "",
                        direction_name=direction.name if direction else "",
                        risk="low",
                        call_depth=fn.call_depth,
                    )
                )

        # Highest priority first; within a priority, riskier and shallower first
        # (a shallow function's bug is cheaper to reach with a PoC).
        scheduled.sort(
            key=lambda s: (s.priority, s.risk_rank, s.claim_index, s.call_depth, s.name)
        )
        return scheduled


# --------------------------------------------------------------------------
# Worker
# --------------------------------------------------------------------------


class Worker:
    """Executes the agent pipeline for one (fuzzer, sanitizer) pair."""

    def __init__(
        self,
        spec: WorkerSpec,
        project: Project,
        callgraph: CallGraph,
        store: Store,
        router: TierRouter,
        settings: Settings,
        artifacts: BuildArtifacts,
        target_runner: TargetRunner,
        fuzz_engine: FuzzEngine,
        log=None,
        scan_functions: Optional[Sequence[FunctionInfo]] = None,
        diff_context: str = "",
    ):
        self.spec = spec
        self.project = project
        self.callgraph = callgraph
        self.store = store
        self.router = router
        self.settings = settings
        self.artifacts = artifacts
        self.target_runner = target_runner
        self.fuzz_engine = fuzz_engine
        self._log_fn = log

        self.entry_key = self._entry_key()
        self.scope = self._scope()
        self.scan_functions = list(scan_functions) if scan_functions else []
        self.diff_context = diff_context

        self.toolbox = Toolbox(
            project=project,
            callgraph=callgraph,
            store=store,
            artifacts=artifacts,
            target_runner=target_runner,
            fuzz_engine=fuzz_engine,
            settings=settings,
            worker_id=spec.id,
            fuzzer=spec.fuzzer,
            sanitizer=spec.sanitizer,
            scope=self.scope,
            entry_key=self.entry_key,
            log=self.log,
            max_tool_calls=settings.limits.max_tool_calls_per_agent * 4,
        )
        self._deadline: float = 0.0
        self.global_fuzzer: Optional[GlobalFuzzer] = None
        self._global_thread: Optional[threading.Thread] = None
        self._stop_global = threading.Event()
        self._pending_crashes: List[str] = []
        self._seen_global_crashes: set = set()
        self._packaged_crashes: set = set()
        self._packaged_signatures: set = set()
        self.result = WorkerResult(worker_id=spec.id)

    # -- logging ------------------------------------------------------------
    def log(self, kind: str, message: str = "", **_: object) -> None:
        self.store.log(kind, message, self.spec.id)
        if self._log_fn:
            self._log_fn(self.spec.id, kind, message)

    # -- scope --------------------------------------------------------------
    def _entry_key(self) -> str:
        for ref in self.callgraph.entry_points.get(self.spec.fuzzer, []):
            fn = self.callgraph.resolve(ref)
            if fn is not None:
                return fn.key()
        return ""

    def _scope(self) -> Set[str]:
        return {
            key
            for key, fn in self.callgraph.functions.items()
            if self.spec.fuzzer in fn.reached_by_fuzzers
        }

    # -- dual-layer fuzzing --------------------------------------------------
    def start_global_fuzzer(self) -> None:
        if not self.settings.ablation.use_global_fuzzer:
            self.log("global_fuzzer", "disabled by ablation")
            return
        corpus = Corpus(
            self.project_seed_corpus(), max_entries=512
        )
        self.global_fuzzer = GlobalFuzzer(
            self.fuzz_engine, self.artifacts, corpus, self.settings, log=self.log
        )
        self.global_fuzzer.add_direction_seeds(self._seed_blobs_from_disk())
        deadline_at = [self._deadline]

        def loop() -> None:
            while not self._stop_global.is_set():
                # Never let a background round outlive the worker's own budget.
                remaining = max(2.0, deadline_at[0] - time.time())
                self.global_fuzzer.run(
                    seconds=int(min(self.settings.limits.global_fuzz_seconds, remaining))
                )
                for crash in self.global_fuzzer.crashes:
                    if crash not in self._seen_global_crashes:
                        self._seen_global_crashes.add(crash)
                        self._pending_crashes.append(crash)
                if self._stop_global.wait(0.05):
                    break

        self._global_thread = threading.Thread(target=loop, daemon=True, name=f"gf-{self.spec.id}")
        self._global_thread.start()
        self.log("global_fuzzer", "background fuzzer started")

    def project_seed_corpus(self) -> str:
        path = self.artifacts.build_dir and f"{self.artifacts.build_dir}/global_corpus"
        import os

        os.makedirs(path, exist_ok=True)
        return path

    def _seed_blobs_from_disk(self) -> List[bytes]:
        import os

        blobs: List[bytes] = []
        for fuzzer in self.project.fuzzers:
            if fuzzer.name != self.spec.fuzzer or not fuzzer.seed_corpus:
                continue
            seed_dir = self.project.abs(fuzzer.seed_corpus)
            if not os.path.isdir(seed_dir):
                continue
            for name in sorted(os.listdir(seed_dir))[:32]:
                path = os.path.join(seed_dir, name)
                try:
                    with open(path, "rb") as f:
                        blobs.append(f.read())
                except OSError:
                    continue
        return blobs

    def _record_global_crash(self, blob: str, report) -> None:
        """Section 3.6: a crash found by background fuzzing is packaged directly."""
        # One report per distinct defect. The fuzzer rediscovers the same bug from
        # dozens of artifacts; packaging each one would inflate the count.
        signature = (report.bug_type, report.top_function, report.top_line)
        if signature in self._packaged_signatures:
            return
        for existing in self.store.list_reports(self.spec.id):
            if (existing.vuln_type, existing.function, existing.crash_line) == signature:
                return
        self._packaged_signatures.add(signature)
        self.log("global_crash", f"{report.summary()} from {blob}")
        sp = SuspiciousPoint(
            function=report.top_function or "unknown",
            file=report.top_file,
            sources=[f"{self.spec.fuzzer} + {sanitizer_info(self.spec.sanitizer)['short']}"],
            description=(
                f"Background fuzzing reached `{report.top_function}` and the sanitizer "
                f"reported {report.bug_type}."
            ),
            vuln_type=report.bug_type or "crash",
            score=0.9,
            is_verified=True,
            verdict="tp",
            is_real=True,
            poc_ids=[blob],
            poc_attempted_by=[self.spec.fuzzer],
            worker_id=self.spec.id,
            fuzzer=self.spec.fuzzer,
            sanitizer=self.spec.sanitizer,
        )
        self.store.save_sp(sp)
        report_obj = VulnerabilityReport(
            title=f"{report.bug_type} in {report.top_function}",
            sp_id=sp.id,
            fuzzer=self.spec.fuzzer,
            sanitizer=self.spec.sanitizer,
            vuln_type=report.bug_type,
            function=report.top_function,
            file=report.top_file,
            description=sp.description,
            poc_path=blob,
            crash_summary=report.summary(),
            crash_line=report.top_line,
            crash_frames=report.frames[:16],
            discovered_by="G",
        )
        self.store.save_report(report_obj, self.spec.id)

    def stop_global_fuzzer(self) -> None:
        self._stop_global.set()
        if self._global_thread is not None:
            self._global_thread.join(timeout=5)
        # Package every crash the background layer found (§3.6: "Crashes discovered
        # by background fuzzer execution are directly packaged as vulnerability
        # reports"). Done here, synchronously, so a fast worker cannot race past it.
        if self._pending_crashes:
            for crash in self._pending_crashes:
                if crash in self._packaged_crashes:
                    continue
                report = self.target_runner.run_input(self.artifacts, crash)
                if report.crashed:
                    self._packaged_crashes.add(crash)
                    self._record_global_crash(crash, report)
            self._pending_crashes.clear()

    # -- pipeline -----------------------------------------------------------
    def run(self) -> WorkerResult:
        start = time.time()
        budget_minutes = (
            self.settings.limits.delta_budget_minutes
            if self.spec.mode == ScanMode.DELTA.value
            else self.settings.limits.full_budget_minutes
        )
        deadline = start + budget_minutes * 60
        self._deadline = deadline
        self.store.set_worker_state(self.spec.id, "running")
        self.log("worker_start", f"{self.spec.fuzzer}/{self.spec.sanitizer} mode={self.spec.mode}")

        try:
            if not self.artifacts.ok:
                self.result.status = "error"
                self.result.error = self.artifacts.error[:2000]
                self.log("build_failed", self.artifacts.error[:400])
                return self._finish(start)

            self.start_global_fuzzer()

            # ---- scope: directions (full) or changed functions (delta) -------
            if self.spec.mode == ScanMode.DELTA.value:
                functions = [sf for sf in self.scan_functions]
                self.result.direction_count = 0
                self.log("delta_scope", f"{len(functions)} changed function(s)")
            else:
                directions = self._generate_directions()
                self.result.direction_count = len(directions)
                functions = self._schedule(directions)

            self.log("schedule", f"{len(functions)} function analysis slot(s)")

            # ---- SP generation ----------------------------------------------
            sps = self._generate_suspicious_points(functions, deadline)
            self.result.sps_total = len(sps)
            self.result.functions_analyzed = len({s.function for s in sps})

            # ---- verification ----------------------------------------------
            queue = self._verify(sps, deadline)
            self.result.tps = sum(1 for s in self.store.list_sps(self.spec.id) if s.verdict == "tp")
            self.result.fps = sum(1 for s in self.store.list_sps(self.spec.id) if s.verdict == "fp")

            # ---- PoV generation --------------------------------------------
            self._generate_povs(queue, deadline)

            confirmed = [s for s in self.store.list_sps(self.spec.id) if s.is_real]
            self.result.confirmed = len(confirmed)
            self.result.reports = [r.id for r in self.store.list_reports(self.spec.id)]
            self.result.status = "ok" if confirmed else "no_bugs"

        except Exception as exc:  # a worker failure must not take down the run
            self.result.status = "error"
            self.result.error = f"{type(exc).__name__}: {exc}"
            self.log("worker_error", self.result.error)
        finally:
            self.stop_global_fuzzer()
        return self._finish(start)

    def _finish(self, start: float) -> WorkerResult:
        self.result.elapsed_seconds = time.time() - start
        self.result.sps_deduped = len(self.store.list_sps(self.spec.id))
        # Recount after the background layer has flushed its crashes: those are
        # confirmed findings too (§3.6), even though they never entered the SP queue.
        confirmed = [s for s in self.store.list_sps(self.spec.id) if s.is_real]
        self.result.confirmed = len(confirmed)
        self.result.reports = [r.id for r in self.store.list_reports(self.spec.id)]
        if self.result.status == "no_bugs" and self.result.confirmed:
            self.result.status = "ok"
        self.store.set_worker_state(self.spec.id, self.result.status, self.result)
        self.log(
            "worker_done",
            f"status={self.result.status} sps={self.result.sps_total} "
            f"confirmed={self.result.confirmed} {self.result.elapsed_seconds:.0f}s",
        )
        return self.result

    # -- phases -------------------------------------------------------------
    def _generate_directions(self) -> List[Direction]:
        if not self.settings.ablation.use_direction:
            # RQ3 "w/o Direction": no priority scheduling; every reachable function
            # is analysed in call-depth order.
            self.log("direction", "disabled by ablation; using a flat scope")
            pseudo = Direction(
                name="all reachable code",
                entry_functions=[self.callgraph.functions[k].name for k in sorted(self.scope)][:1],
                core_functions=[
                    self.callgraph.functions[k].name for k in sorted(self.scope)
                ],
                risk_level="medium",
                risk_reason="ablation: no business-logic grouping",
                worker_id=self.spec.id,
                fuzzer=self.spec.fuzzer,
                sanitizer=self.spec.sanitizer,
            )
            self.store.save_direction(pseudo)
            self.toolbox.created_directions.append(pseudo)
            return [pseudo]

        agent = DirectionAgent(self.router, self.toolbox, self.settings, log=self.log)
        result = agent.run()
        directions = agent.directions
        self.log(
            "direction_done",
            f"{len(directions)} direction(s) from {result.turns} turn(s)",
        )
        if directions and self.global_fuzzer is not None:
            seed_agent = SeedGeneratorAgent(self.router, self.toolbox, self.settings, log=self.log)
            for direction in directions[:2]:
                try:
                    blobs = seed_agent.run(
                        f"direction {direction.name!r}: "
                        + ", ".join(direction.core_functions[:6])
                    )
                    self.global_fuzzer.add_direction_seeds(blobs)
                except Exception as exc:  # seeding is best-effort
                    self.log("seed_error", str(exc))
        return directions

    def _schedule(self, directions: Sequence[Direction]) -> List[ScheduledFunction]:
        analyzed = self.store.analyzed_functions(self.spec.id)
        scheduler = PriorityScheduler(self.callgraph, self.scope, analyzed)
        return scheduler.build(directions)

    def _generate_suspicious_points(
        self, functions: Sequence[Any], deadline: float
    ) -> List[SuspiciousPoint]:
        agent = SPGeneratorAgent(self.router, self.toolbox, self.settings, log=self.log)
        deduper = SPDeduplicatorAgent(self.router, self.toolbox, self.settings, log=self.log)
        produced: List[SuspiciousPoint] = []
        seen_claims: Dict[str, int] = {}
        cap = self.settings.limits.max_sps_per_worker

        for slot in functions:
            if time.time() > deadline:
                self.log("sp_gen", "time budget reached; stopping SP generation")
                break
            name = getattr(slot, "name", None) or str(slot)
            direction_id = getattr(slot, "direction_id", "")
            direction_name = getattr(slot, "direction_name", "")
            try:
                result = agent.run(name, [direction_name] if direction_name else [])
            except Exception as exc:
                self.log("sp_gen_error", f"{name}: {exc}")
                continue

            created = agent.created
            self.store.mark_analyzed(
                self.spec.id, name, direction_id, getattr(slot, "pool", "general")
            )
            for sp in created:
                if len(produced) >= cap:
                    self.log("sp_gen", f"SP cap {cap} reached")
                    break
                duplicate, reason = deduper.run(
                    sp,
                    [
                        c
                        for c in self.store.find_duplicate_candidates(self.spec.id, sp.function)
                        if c.id != sp.id
                    ],
                )
                if duplicate is not None:
                    duplicate.merge(sp)
                    self.store.save_sp(duplicate)
                    self.log("sp_dedup", f"{sp.id} merged into {duplicate.id}: {reason[:80]}")
                    produced.append(duplicate)
                else:
                    sp.dedup_key = sp.identity()
                    self.store.save_sp(sp)
                    produced.append(sp)
            seen_claims[name] = seen_claims.get(name, 0) + len(created)

        # Count distinct SPs, not merge events.
        distinct: Dict[str, SuspiciousPoint] = {}
        for sp in produced:
            distinct[sp.id] = sp
        self.log("sp_gen_done", f"{len(distinct)} distinct SP(s)")
        return list(distinct.values())

    def _verify(self, sps: Sequence[SuspiciousPoint], deadline: float) -> List[SuspiciousPoint]:
        """Verify SPs and return the TP priority queue (§3.4.4)."""
        pending = [s for s in sps if s.verdict == "pending"]
        if not self.settings.ablation.use_verifier:
            # RQ3 "w/o Verifier": everything goes straight to PoV generation.
            self.log("verify", "disabled by ablation; every SP enters the PoV queue")
            for sp in pending:
                sp.verdict = "tp"
                sp.is_verified = True
                sp.verifier_reason = "verifier disabled by ablation"
                self.store.save_sp(sp)
            return sorted(pending, key=lambda s: -s.score)

        agent = VerifierAgent(self.router, self.toolbox, self.settings, log=self.log)
        # Priority queue: importance first. The paper does not define "importance"
        # numerically; we use the Verifier's score, then call depth (a deeper bug is
        # more valuable), then the SP's own score.
        ordered = sorted(pending, key=lambda s: (-(s.score), -s.call_depth, s.created_at))
        queue: List[SuspiciousPoint] = []
        for sp in ordered:
            if time.time() > deadline:
                self.log("verify", "time budget reached; leaving remaining SPs pending")
                break
            try:
                updated = agent.run(sp)
            except Exception as exc:
                self.log("verify_error", f"{sp.id}: {exc}")
                continue
            if updated.verdict == "tp":
                queue.append(updated)
            elif updated.verdict == "fp":
                # §3.6: false positives still seed the Global Fuzzer -- the LLM saw
                # something there, so the region is worth exploring.
                self._seed_from_fp(updated)

        queue.sort(key=lambda s: (-s.score, -s.call_depth))
        self.log(
            "verify_done",
            f"{len(queue)} TP / {sum(1 for s in sps if s.verdict == 'fp')} FP",
        )
        return queue

    def _seed_from_fp(self, sp: SuspiciousPoint) -> None:
        if self.global_fuzzer is None:
            return
        fn = self.callgraph.resolve(sp.function)
        if fn is None:
            return
        # Near misses become seeds so the background fuzzer explores that region.
        blobs = self._seed_blobs_from_disk()
        if blobs:
            self.global_fuzzer.add_fp_seeds(blobs[:2])

    def _generate_povs(self, queue: Sequence[SuspiciousPoint], deadline: float) -> None:
        agent = PoCAgent(self.router, self.toolbox, self.settings, log=self.log)
        reporter = ReportAgent(self.router, self.toolbox, self.settings, log=self.log)
        max_povs = max(1, self.settings.limits.max_poc_calls // 4)

        for sp in queue[:max_povs]:
            if time.time() > deadline:
                self.log("poc", "time budget reached; stopping PoV generation")
                break
            if sp.is_real:
                continue
            try:
                pov = agent.run(sp)
            except Exception as exc:
                self.log("poc_error", f"{sp.id}: {exc}")
                continue

            current = self.store.get_sp(sp.id) or sp
            current.poc_attempted_by = list(
                dict.fromkeys([*current.poc_attempted_by, self.spec.fuzzer])
            )
            if pov is None:
                current.touch()
                self.store.save_sp(current)
                self.log("poc_failed", f"{sp.id} {sp.function}")
                continue

            # A crash proves *a* vulnerability, not necessarily the one this SP
            # claimed. §3.4.5 has the Report Agent compare the trace with the SP and
            # use the trace as truth; the same discipline applies here, otherwise a
            # single bug discovered from six SPs would count as six confirmations.
            crash_function = (pov.crash.top_function if pov.crash else "") or ""
            matches_claim = bool(crash_function) and crash_function == current.function

            if matches_claim:
                current.is_real = True
                current.is_verified = True
                current.score = max(current.score, 0.99)
            else:
                current.verdict = "fp"
                current.verifier_reason = (
                    f"PoC crashed in `{crash_function or '?'}`, not in the claimed "
                    f"`{current.function}`; the SP as stated is refuted, but the crash is real "
                    f"and is reported from this attempt."
                )
            current.poc_ids = list(dict.fromkeys([*current.poc_ids, pov.crashed_blob or ""]))
            current.touch()
            self.store.save_sp(current)
            self.log(
                "poc_confirmed" if matches_claim else "poc_mismatch",
                f"{sp.id} {pov.crash.summary() if pov.crash else ''} (claimed {sp.function})",
            )
            try:
                report = reporter.run(current, pov, discovered_by="S")
                # Dedup on the blamed location, not on the whole report: two SPs that
                # converge on the same line are one bug, while two bugs in the same
                # function at different lines are two.
                signature = (report.vuln_type, report.function, report.crash_line)
                if signature in self._packaged_signatures:
                    self.log("report_dup", f"{report.title} already reported")
                else:
                    self._packaged_signatures.add(signature)
                    self.log("report", f"{report.id} {report.title}")
            except Exception as exc:
                self.log("report_error", f"{sp.id}: {exc}")
