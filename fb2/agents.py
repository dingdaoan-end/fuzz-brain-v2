"""The eight specialised agents (§3.4, Table 1) and the shared MCP loop (§4).

``BaseAgent`` implements exactly the loop the paper describes: send a request to
the model, receive tool calls, execute them over MCP, feed the results back, until
the model stops asking for tools.

Each agent gets its own ``Toolbox`` (isolated MCP server) and its own prompt from
``fb2.prompts``. Tier assignment comes from ``AGENT_TIERS`` and is never
hard-coded in the agent classes.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .config import Settings, sanitizer_info
from .llm import LLMResponse, Message, TierRouter
from .models import (
    CrashReport,
    Direction,
    PoV,
    SuspiciousPoint,
    VulnerabilityReport,
    now,
)
from .prompts import (
    CONTEXT_COMPRESSOR_PROMPT,
    DIRECTION_PROMPT,
    POC_GENERATOR_PROMPT,
    REPORT_PROMPT,
    SEED_GENERATOR_PROMPT,
    SP_DEDUP_PROMPT,
    SP_GENERATOR_PROMPT,
    SP_VERIFIER_PROMPT,
)
from .store import Store
from .tools import (
    TOOLS_DIRECTION,
    TOOLS_POC_GENERATOR,
    TOOLS_REPORT,
    TOOLS_SEED,
    TOOLS_SP_GENERATOR,
    TOOLS_SP_VERIFIER,
    Toolbox,
    tool_list_text,
)


@dataclass
class AgentResult:
    text: str = ""
    turns: int = 0
    tool_calls: List[str] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    error: str = ""
    stopped_reason: str = "final"

    @property
    def ok(self) -> bool:
        return not self.error


class BaseAgent:
    """One agent: a prompt, a tool subset, and the MCP tool-calling loop."""

    role: str = "base"
    tool_names: Sequence[str] = ()

    def __init__(
        self,
        router: TierRouter,
        toolbox: Toolbox,
        settings: Settings,
        log=None,
    ):
        self.router = router
        self.toolbox = toolbox
        self.settings = settings
        self._log = log or (lambda *a, **k: None)

    # -- prompt assembly ----------------------------------------------------
    def system_prompt(self) -> str:
        return "You are a specialised agent in FuzzingBrain V2."

    def render(self, template, **kwargs: Any) -> str:
        data = dict(kwargs)
        data.setdefault("tool_list", tool_list_text(self.tool_names))
        data.setdefault("project", self.toolbox.project.name)
        data.setdefault("fuzzer", self.toolbox.fuzzer)
        data.setdefault(
            "sanitizer_name", str(sanitizer_info(self.toolbox.sanitizer)["name"])
        )
        data.setdefault(
            "sanitizer_desc", str(sanitizer_info(self.toolbox.sanitizer)["description"])
        )
        data.setdefault(
            "sanitizer_bullets",
            "\n".join(
                f"  - {c}" for c in sanitizer_info(self.toolbox.sanitizer)["bug_classes"]
            ),
        )
        return template.safe_substitute(**data)

    # -- loop ---------------------------------------------------------------
    def run(self, user_prompt: str) -> AgentResult:
        messages: List[Message] = [
            Message("system", self.system_prompt()),
            Message("user", user_prompt),
        ]
        result = AgentResult()
        schemas = self.toolbox.schemas(self.tool_names)
        max_turns = self.settings.limits.max_agent_turns
        trace = os.environ.get("FB2_TRACE_AGENTS") == "1"

        for turn in range(max_turns):
            result.turns = turn + 1
            resp: LLMResponse = self.router.chat(messages, schemas, self.role)
            result.input_tokens += resp.input_tokens
            result.output_tokens += resp.output_tokens
            result.cost_usd += resp.cost_usd
            if trace:
                print(
                    f"    [{self.role} turn {turn+1}] "
                    + (
                        "tools: " + ", ".join(c.name for c in resp.tool_calls)
                        if resp.tool_calls
                        else f"final: {resp.text[:120]}"
                    ),
                    flush=True,
                )
            if resp.error:
                result.error = resp.error
                result.stopped_reason = "error"
                self._log("agent_error", f"{self.role}: {resp.error}")
                return result

            if not resp.tool_calls:
                messages.append(Message("assistant", resp.text))
                result.text = resp.text
                result.stopped_reason = "final"
                return result

            messages.append(
                Message("assistant", resp.text, tool_calls=list(resp.tool_calls))
            )
            for call in resp.tool_calls:
                if self.tool_names and call.name not in self.tool_names:
                    payload = {
                        "ok": False,
                        "error": f"tool {call.name!r} is not available to {self.role}",
                    }
                else:
                    payload = self.toolbox.call(call.name, call.arguments)
                if trace:
                    ok = payload.get("ok")
                    detail = payload.get("error", "")
                    if not ok:
                        print(f"      -> {call.name}: FAILED {detail[:160]}", flush=True)
                    else:
                        extra = ""
                        for key in ("crashed", "sp_id", "blobs", "top_function", "summary"):
                            if key in payload:
                                extra += f" {key}={payload[key]}"
                        print(f"      -> {call.name}: ok{extra}"[:300], flush=True)
                result.tool_calls.append(call.name)
                messages.append(
                    Message(
                        "tool",
                        json.dumps(payload, default=str)[:24000],
                        tool_call_id=call.id,
                        name=call.name,
                    )
                )

        result.stopped_reason = "turn_limit"
        result.text = "Agent stopped: turn limit reached."
        return result


# --------------------------------------------------------------------------
# 1. Direction Generator —T1 (§3.4.1)
# --------------------------------------------------------------------------


class DirectionAgent(BaseAgent):
    role = "direction"
    tool_names = TOOLS_DIRECTION

    def system_prompt(self) -> str:
        return self.render(
            DIRECTION_PROMPT,
            fuzzer_purpose=self._purpose(),
            n_reachable=len(self.toolbox.scope),
            n_total=len(self.toolbox.callgraph.functions),
            max_directions=self.settings.limits.max_directions_per_worker,
        )

    def _purpose(self) -> str:
        for f in self.toolbox.project.fuzzers:
            if f.name == self.toolbox.fuzzer:
                return f.purpose or "parses the whole input as a file image"
        return "parses the fuzzer input"

    def run(self, user_prompt: str = "") -> AgentResult:
        prompt = user_prompt or (
            "Analyse the fuzzer and the reachable codebase, then call "
            "`create_direction` for each business feature. Start by listing the fuzzers."
        )
        return super().run(prompt)

    @property
    def directions(self) -> List[Direction]:
        return self.toolbox.created_directions


# --------------------------------------------------------------------------
# 2. SP Generator —T2 (§3.4.3)
# --------------------------------------------------------------------------


class SPGeneratorAgent(BaseAgent):
    role = "sp_generator"
    tool_names = TOOLS_SP_GENERATOR

    def system_prompt(self) -> str:
        return self.render(SP_GENERATOR_PROMPT)

    def run(self, function: str, direction_names: Sequence[str] = ()) -> AgentResult:
        fn = self.toolbox.callgraph.resolve(function)
        info = {
            "function_name": fn.name if fn else function,
            "function_file": fn.file if fn else "",
            "start_line": fn.start_line if fn else 0,
            "end_line": fn.end_line if fn else 0,
            "callers": ", ".join(
                self.toolbox.callgraph.functions[k].name
                for k in (self.toolbox.callgraph.callers_of(fn.key()) if fn else [])
            )
            or "none",
            "callees": ", ".join(
                self.toolbox.callgraph.functions[k].name
                for k in (self.toolbox.callgraph.callees_of(fn.key()) if fn else [])
            )
            or "none",
            "direction_names": ", ".join(direction_names) or "none",
        }
        prompt = self.render(SP_GENERATOR_PROMPT, **info)
        self.toolbox.begin_function()
        before = len(self.toolbox.created_sps)
        result = super().run(prompt)
        result.stopped_reason = result.stopped_reason
        self._new = self.toolbox.created_sps[before:]
        return result

    @property
    def created(self) -> List[SuspiciousPoint]:
        return getattr(self, "_new", [])


# --------------------------------------------------------------------------
# 3. SP Deduplicator —T3 (§3.4.3)
# --------------------------------------------------------------------------


class SPDeduplicatorAgent(BaseAgent):
    role = "sp_deduplicator"
    tool_names = ()

    def run(
        self, sp: SuspiciousPoint, existing: Sequence[SuspiciousPoint]
    ) -> Tuple[Optional[SuspiciousPoint], str]:
        """Return (duplicate target or None, reason)."""
        if not existing:
            return None, "no existing SPs on this function"
        listing = "\n".join(
            f"[{i}] function={e.function} vuln_type={e.vuln_type} description={e.description}"
            for i, e in enumerate(existing)
        )
        prompt = SP_DEDUP_PROMPT.safe_substitute(
            function=sp.function,
            vuln_type=sp.vuln_type,
            description=sp.description,
            existing=listing,
        )
        result = super().run(prompt)
        payload = _parse_json(result.text) or {}
        if payload.get("duplicate") and 0 <= int(payload.get("target_index", -1)) < len(existing):
            return existing[int(payload["target_index"])], str(payload.get("reason", ""))
        return None, str(payload.get("reason", result.text[:200]))


# --------------------------------------------------------------------------
# 4. SP Verifier —T1 (§3.4.4)
# --------------------------------------------------------------------------


class VerifierAgent(BaseAgent):
    role = "sp_verifier"
    tool_names = TOOLS_SP_VERIFIER

    def run(self, sp: SuspiciousPoint) -> SuspiciousPoint:
        prompt = self.render(
            SP_VERIFIER_PROMPT,
            sp_id=sp.id,
            function=sp.function,
            function_file=sp.file,
            vuln_type=sp.vuln_type,
            score=f"{sp.score:.2f}",
            description=sp.description,
            call_depth=sp.call_depth,
            poc_guidance=sp.poc_guidance or "none",
            reachable=self._reachable(sp),
        )
        self.toolbox.current_target_function = sp.function
        super().run(prompt)
        updated = self.toolbox.store.get_sp(sp.id)
        if updated is None:
            sp.is_verified = True
            sp.verdict = "tp"
            return sp
        if updated.verdict == "pending":
            # The agent never called update_suspicious_point; keep it alive (§3.4.4
            # is explicitly conservative: an unverified SP is not a rejected one).
            updated.verdict = "tp"
            updated.is_verified = True
            updated.verifier_reason = updated.verifier_reason or "verifier returned no verdict"
            self.toolbox.store.save_sp(updated)
        return updated

    def _reachable(self, sp: SuspiciousPoint) -> str:
        fn = self.toolbox.callgraph.resolve(sp.function)
        if fn is None:
            return "unknown"
        return "yes" if fn.reached_by_fuzzers else "no (not reached statically)"


# --------------------------------------------------------------------------
# 5. PoC Generator —T2 (§3.4.5)
# --------------------------------------------------------------------------


class PoCAgent(BaseAgent):
    role = "poc_generator"
    tool_names = TOOLS_POC_GENERATOR

    def run(self, sp: SuspiciousPoint) -> Optional[PoV]:
        """Drive the PoV loop; return a successful PoV or None."""
        self.toolbox.current_target_function = sp.function
        self.toolbox.begin_pov_task()
        before_crashes = len(self.toolbox.crashes_seen)
        harness_path = ""
        for fuzzer in self.toolbox.project.fuzzers:
            if fuzzer.name == self.toolbox.fuzzer:
                harness_path = fuzzer.harness
                break
        prompt = self.render(
            POC_GENERATOR_PROMPT,
            harness_path=harness_path or "(unknown)",
            function=sp.function,
            function_file=sp.file,
            vuln_type=sp.vuln_type,
            description=sp.description,
            poc_guidance=sp.poc_guidance or "none",
            call_path=self._call_path(sp),
            n_variants=self.settings.limits.poc_variants_per_attempt,
            max_calls=self.settings.limits.max_poc_calls,
            trace_after=self.settings.limits.trace_after_attempts,
            attempt=1,
            history="No attempts yet.",
        )
        result = super().run(prompt)
        self._log_text = result.text

        new_crashes = self.toolbox.crashes_seen[before_crashes:]
        if not new_crashes:
            return None
        blob = new_crashes[0]
        report = self.toolbox.target_runner.run_input(self.toolbox.artifacts, blob)
        if not report.crashed:
            return None
        pov = PoV(
            sp_id=sp.id,
            fuzzer=self.toolbox.fuzzer,
            sanitizer=self.toolbox.sanitizer,
            generator_source="",
            blobs=self.toolbox.crashes_seen,
            crashed_blob=blob,
            crash=report,
            attempts=self.toolbox.pov_attempts,
            worker_id=self.toolbox.worker_id,
        )
        self.toolbox.store.save_pov(pov)
        return pov

    def _call_path(self, sp: SuspiciousPoint) -> str:
        cg = self.toolbox.callgraph
        target = cg.resolve(sp.function)
        if target is None or not self.toolbox.entry_key:
            return f"  {sp.function} (no static path)"
        keys = cg.path_between(self.toolbox.entry_key, target.key())
        if not keys:
            return f"  {sp.function} (no static path from the entry point)"
        return "\n".join(
            f"  {'  ' * i}{cg.functions[k].name}  ({cg.functions[k].file}:{cg.functions[k].start_line})"
            for i, k in enumerate(keys)
        )


# --------------------------------------------------------------------------
# 6. Report Agent —T2 (§3.4.5)
# --------------------------------------------------------------------------


class ReportAgent(BaseAgent):
    role = "report"
    tool_names = TOOLS_REPORT

    def run(self, sp: SuspiciousPoint, pov: PoV, discovered_by: str = "S") -> VulnerabilityReport:
        crash = pov.crash or CrashReport()
        frames = "\n".join(
            f"  #{f['index']} {f['function']} {f['file']}:{f['line']}"
            for f in crash.frames[:12]
        )
        prompt = self.render(
            REPORT_PROMPT,
            bug_type=crash.bug_type or sp.vuln_type,
            top_function=crash.top_function or sp.function,
            frames=frames or "  (no frames parsed)",
            function=sp.function,
            description=sp.description,
            vuln_type=sp.vuln_type,
            score=f"{sp.score:.2f}",
        )
        result = super().run(prompt)
        payload = _parse_json(result.text) or {}
        title = payload.get("title") or f"{crash.bug_type or sp.vuln_type} in {sp.function}"
        description = payload.get("description") or sp.description
        severity = payload.get("severity") or "medium"
        poc_hash = ""
        if pov.crashed_blob:
            import hashlib
            import os

            if os.path.exists(pov.crashed_blob):
                with open(pov.crashed_blob, "rb") as f:
                    poc_hash = hashlib.sha256(f.read()).hexdigest()
        report = VulnerabilityReport(
            title=title,
            sp_id=sp.id,
            fuzzer=pov.fuzzer,
            sanitizer=pov.sanitizer,
            vuln_type=crash.bug_type or sp.vuln_type,
            function=crash.top_function or sp.function,
            file=crash.top_file or sp.file,
            description=description,
            poc_path=pov.crashed_blob or "",
            poc_sha256=poc_hash,
            crash_summary=crash.summary(),
            crash_line=crash.top_line,
            crash_frames=crash.frames[:16],
            severity=severity,
            discovered_by=discovered_by,
        )
        self.toolbox.store.save_report(report, self.toolbox.worker_id)
        return report


# --------------------------------------------------------------------------
# 7. Seed Generator —T2 (§3.6)
# --------------------------------------------------------------------------


class SeedGeneratorAgent(BaseAgent):
    role = "seed_generator"
    tool_names = TOOLS_SEED

    def run(self, region_description: str, guidance: str = "") -> List[bytes]:
        harness = ""
        for f in self.toolbox.project.fuzzers:
            if f.name == self.toolbox.fuzzer:
                harness = f.harness
                break
        harness_source = ""
        if harness:
            try:
                with open(self.toolbox.project.abs(harness), "r", encoding="utf-8",
                          errors="replace") as f:
                    harness_source = f.read()[:6000]
            except OSError:
                harness_source = "(unreadable)"

        prompt = self.render(
            SEED_GENERATOR_PROMPT,
            region_description=region_description,
            guidance=guidance,
            n_variants=self.settings.limits.poc_variants_per_attempt,
            harness_source=harness_source,
        )
        before = set(self.toolbox.povs)
        super().run(prompt)
        blobs: List[bytes] = []
        for pov_id, record in self.toolbox.povs.items():
            if pov_id in before:
                continue
            for path in record.blob_paths:
                try:
                    with open(path, "rb") as f:
                        blobs.append(f.read())
                except OSError:
                    continue
        return blobs


# --------------------------------------------------------------------------
# 8. Context Compressor —T3 (§3.4.4)
# --------------------------------------------------------------------------


class ContextCompressorAgent(BaseAgent):
    role = "context_compressor"
    tool_names = ("compress_context",)

    def run(self, context: str, reason: str = "", max_lines: int = 60) -> str:
        result = self.toolbox.call(
            "compress_context",
            {"context": context, "reason": reason, "max_lines": max_lines},
        )
        return result.get("compressed", context[:2000])


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def _parse_json(text: str) -> Optional[Dict[str, Any]]:
    """Pull the first JSON object out of a model reply."""
    if not text:
        return None
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    candidates = []
    if fenced:
        candidates.append(fenced.group(1))
    brace = re.search(r"\{.*\}", text, re.DOTALL)
    if brace:
        candidates.append(brace.group(0))
    for candidate in candidates:
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue
    return None
