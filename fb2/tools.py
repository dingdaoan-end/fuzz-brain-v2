"""MCP tool servers: SAST, DAST and Utils (§3.1, contribution 4).

Tool names are taken verbatim from the Appendix A prompts so that the agents in
this reproduction call the same surface the paper describes.

Two transports expose the identical tools:

* in-process, used by ``BaseAgent`` (the paper's agents run inside the system);
* FastMCP over stdio (``fb2.mcp_servers``), which is what makes FuzzingBrain V2
  itself "an MCP-callable tool" for an external LLM application.

Every agent gets its own ``Toolbox`` instance (a factory per §4) so that parallel
workers cannot interfere; the shared database is the only channel between them.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
import textwrap
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .config import Settings, normalise_vuln_type, sanitizer_info
from .fuzz import (
    BuildArtifacts,
    Corpus,
    FuzzEngine,
    GlobalFuzzer,
    Project,
    SPFuzzer,
    TargetRunner,
)
from .models import (
    CallGraph,
    Direction,
    FunctionInfo,
    PoV,
    SuspiciousPoint,
    new_id,
)
from .store import Store


# --------------------------------------------------------------------------
# Tool schemas (OpenAI/Anthropic "function" shape; FastMCP derives its own from
# the signatures below, this is for the in-process loop).
# --------------------------------------------------------------------------


def _fn(name: str, description: str, props: Dict[str, Any], required: Sequence[str] = ()) -> Dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "parameters": {
            "type": "object",
            "properties": props,
            "required": list(required),
            "additionalProperties": False,
        },
    }


_STR = {"type": "string"}
_INT = {"type": "integer"}
_BOOL = {"type": "boolean"}
_STRLIST = {"type": "array", "items": {"type": "string"}}

TOOL_SCHEMAS: Dict[str, Dict[str, Any]] = {
    # ---- SAST ---------------------------------------------------------
    "get_function_source": _fn(
        "get_function_source",
        "Return the full source of one function, with its file and line span.",
        {"name": dict(_STR, description="function name, or 'file:name'")},
        ["name"],
    ),
    "get_file_content": _fn(
        "get_file_content",
        "Read a source file from the project (path relative to the project root).",
        {
            "path": _STR,
            "offset": dict(_INT, description="1-based first line, default 1"),
            "limit": dict(_INT, description="max lines, default 400"),
        },
        ["path"],
    ),
    "get_callers": _fn(
        "get_callers",
        "List the functions that call the given function.",
        {"name": _STR},
        ["name"],
    ),
    "get_callees": _fn(
        "get_callees",
        "List the functions the given function calls.",
        {"name": _STR},
        ["name"],
    ),
    "get_call_graph": _fn(
        "get_call_graph",
        "Return the call neighbourhood of a function out to a given depth.",
        {"name": _STR, "depth": dict(_INT, description="default 2")},
        ["name"],
    ),
    "get_reachable_functions": _fn(
        "get_reachable_functions",
        "List the functions reachable from this worker's fuzzer, with call depth.",
        {},
    ),
    "get_unreached_functions": _fn(
        "get_unreached_functions",
        "List functions in the codebase that the static analysis believes the "
        "fuzzer cannot reach. Check these for function-pointer reachability.",
        {},
    ),
    "search_code": _fn(
        "search_code",
        "Search project sources for a pattern. Use this to find magic values, "
        "checks, or where a function's address is taken.",
        {
            "pattern": _STR,
            "regex": dict(_BOOL, description="default false (literal search)"),
            "max_results": dict(_INT, description="default 40"),
        },
        ["pattern"],
    ),
    "create_direction": _fn(
        "create_direction",
        "Register a business-logic direction to analyze.",
        {
            "name": _STR,
            "entry_functions": _STRLIST,
            "core_functions": _STRLIST,
            "risk_level": {"type": "string", "enum": ["high", "medium", "low"]},
            "risk_reason": _STR,
        },
        ["name", "core_functions"],
    ),
    "create_suspicious_point": _fn(
        "create_suspicious_point",
        "Report one suspicious code location. Describe it with control-flow "
        "landmarks, never line numbers.",
        {
            "function": _STR,
            "description": _STR,
            "vuln_type": _STR,
            "score": {"type": "number", "description": "0.0 - 1.0"},
            "poc_guidance": _STR,
        },
        ["function", "description", "vuln_type", "score"],
    ),
    "update_suspicious_point": _fn(
        "update_suspicious_point",
        "Update a suspicious point after verification.",
        {
            "sp_id": _STR,
            "verdict": {"type": "string", "enum": ["tp", "fp"]},
            "reason": _STR,
            "score": {"type": "number"},
            "description": _STR,
            "poc_guidance": _STR,
        },
        ["sp_id", "verdict"],
    ),
    # ---- DAST ---------------------------------------------------------
    "build_target": _fn(
        "build_target",
        "Compile the target with the worker's sanitizer. Returns build status and "
        "any compiler diagnostics.",
        {},
    ),
    "create_pov": _fn(
        "create_pov",
        "Submit PoV generator code. It must define generate(variant: int) -> bytes "
        "and return a different blob for each variant. The system runs it and "
        "returns the blob paths.",
        {"generator_code": _STR, "hypothesis": _STR},
        ["generator_code"],
    ),
    "verify_pov": _fn(
        "verify_pov",
        "Run one blob against the built target and report whether it crashed.",
        {"blob": _STR},
        ["blob"],
    ),
    "trace_pov": _fn(
        "trace_pov",
        "Execute a blob with function-level tracing. Reports which functions ran "
        "and where execution diverged from the expected call path.",
        {"blob": _STR},
        ["blob"],
    ),
    "get_coverage": _fn(
        "get_coverage",
        "Return the set of functions executed by a blob.",
        {"blob": _STR},
        ["blob"],
    ),
    "fuzz_corpus": _fn(
        "fuzz_corpus",
        "Run the coverage-guided fuzzer for a bounded time using the given blobs "
        "as seeds. Returns any crashing inputs.",
        {"blob_paths": _STRLIST, "seconds": _INT},
        ["blob_paths"],
    ),
    # ---- Utils --------------------------------------------------------
    "compress_context": _fn(
        "compress_context",
        "Compress a body of source context down to what matters for the bug.",
        {"context": _STR, "reason": _STR, "max_lines": _INT},
        ["context"],
    ),
    "list_fuzzers": _fn(
        "list_fuzzers",
        "List the fuzzers in this project with their harness paths and purposes.",
        {},
    ),
    "project_info": _fn(
        "project_info",
        "Project metadata: name, language, sanitizer, entry points, file count.",
        {},
    ),
}


# --------------------------------------------------------------------------
# Toolbox
# --------------------------------------------------------------------------


@dataclass
class PovRecord:
    id: str
    blob_paths: List[str] = field(default_factory=list)
    hypothesis: str = ""
    generator_code: str = ""
    attempts: int = 0


#: Tools that require a live target: they execute code and report what happened.
DAST_TOOLS = frozenset(
    {"build_target", "verify_pov", "trace_pov", "get_coverage", "fuzz_corpus"}
)


class Toolbox:
    """One agent's isolated tool surface (§4: "an isolated MCP server per agent").

    The toolbox never mutates another agent's state: `created_directions` and
    `created_sps` belong to this instance. Everything durable goes through
    `Store`, which is the shared database the paper describes.
    """

    def __init__(
        self,
        *,
        project: Project,
        callgraph: CallGraph,
        store: Store,
        artifacts: BuildArtifacts,
        target_runner: TargetRunner,
        fuzz_engine: FuzzEngine,
        settings: Settings,
        worker_id: str,
        fuzzer: str,
        sanitizer: str,
        scope: Optional[set] = None,
        entry_key: str = "",
        log: Optional[Callable[..., None]] = None,
        max_tool_calls: int = 60,
    ):
        self.project = project
        self.callgraph = callgraph
        self.store = store
        self.artifacts = artifacts
        self.target_runner = target_runner
        self.fuzz_engine = fuzz_engine
        self.settings = settings
        self.worker_id = worker_id
        self.fuzzer = fuzzer
        self.sanitizer = sanitizer
        self.scope = scope or set()
        self.entry_key = entry_key
        self._log = log or (lambda *a, **k: None)
        self.max_tool_calls = max_tool_calls

        self.created_directions: List[Direction] = []
        self.created_sps: List[SuspiciousPoint] = []
        self.povs: Dict[str, PovRecord] = {}
        self.call_count = 0
        self.trace_calls = 0
        self.pov_attempts = 0
        self.pov_attempts_total = 0
        self.crashes_seen: List[str] = []
        self._sps_created_this_function = 0

    # -- dispatch -----------------------------------------------------------
    def available(self, name: str) -> bool:
        """Is this tool enabled under the current ablation configuration?

        The RQ3 configurations are not cosmetic: "w/o DAST" must mean the agent has
        no execution feedback at all, and "w/o SP Fuzzer" must mean it cannot hand
        blob construction to a coverage-guided fuzzer.
        """
        ablation = self.settings.ablation
        if name in DAST_TOOLS and not ablation.use_dast:
            return False
        if name == "fuzz_corpus" and not ablation.use_sp_fuzzer:
            return False
        return True

    def schemas(self, names: Optional[Sequence[str]] = None) -> List[Dict[str, Any]]:
        keys = list(names) if names else list(TOOL_SCHEMAS)
        return [TOOL_SCHEMAS[k] for k in keys if k in TOOL_SCHEMAS and self.available(k)]

    def call(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if not self.available(name):
            if name in DAST_TOOLS and not self.settings.ablation.use_dast:
                reason = "DAST tools are disabled by the current ablation configuration"
            else:
                reason = "the SP fuzzer is disabled by the current ablation configuration"
            return {"ok": False, "error": f"{name}: {reason}"}
        handler = getattr(self, f"_tool_{name}", None)
        if handler is None:
            return {"ok": False, "error": f"unknown tool {name!r}"}
        self.call_count += 1
        if self.call_count > self.max_tool_calls:
            return {
                "ok": False,
                "error": f"tool-call budget exhausted ({self.max_tool_calls})",
            }
        try:
            result = handler(**args)
        except TypeError as exc:
            return {"ok": False, "error": f"bad arguments for {name}: {exc}"}
        except Exception as exc:  # a tool must never kill the agent loop
            self._log("tool_error", f"{name}: {exc}")
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        if not isinstance(result, dict):
            result = {"ok": True, "result": result}
        result.setdefault("ok", True)
        return result

    # -- SAST ---------------------------------------------------------------
    def _resolve(self, name: str) -> Optional[FunctionInfo]:
        fn = self.callgraph.resolve(name)
        if fn is not None:
            return fn
        # Fall back to a suffix match, which is what a user means by "png_read_row".
        for candidate in self.callgraph.functions.values():
            if candidate.name.endswith(":" + name) or candidate.name == name:
                return candidate
        return None

    def _tool_get_function_source(self, name: str) -> Dict[str, Any]:
        fn = self._resolve(name)
        if fn is None:
            return {"ok": False, "error": f"function {name!r} not found"}
        return {
            "ok": True,
            "function": fn.name,
            "file": fn.file,
            "start_line": fn.start_line,
            "end_line": fn.end_line,
            "signature": fn.signature,
            "call_depth": fn.call_depth,
            "reached_by_fuzzers": fn.reached_by_fuzzers,
            "source": fn.source,
            "lines": fn.loc,
        }

    def _tool_get_file_content(self, path: str, offset: int = 1, limit: int = 400) -> Dict[str, Any]:
        abs_path = self.project.abs(path) if not os.path.isabs(path) else path
        if not os.path.exists(abs_path):
            # Try a suffix match so agents can pass just a basename.
            base = os.path.basename(path)
            for fn in self.callgraph.functions.values():
                if os.path.basename(fn.file) == base:
                    abs_path = self.project.abs(fn.file)
                    break
            else:
                return {"ok": False, "error": f"file {path!r} not found"}
        with open(abs_path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        start = max(1, int(offset))
        end = min(len(lines), start + max(1, int(limit)) - 1)
        body = "\n".join(f"{i:>5}  {lines[i-1]}" for i in range(start, end + 1))
        return {
            "ok": True,
            "path": path,
            "offset": start,
            "total_lines": len(lines),
            "content": body,
        }

    def _tool_get_callers(self, name: str) -> Dict[str, Any]:
        fn = self._resolve(name)
        if fn is None:
            return {"ok": False, "error": f"function {name!r} not found"}
        callers = []
        for key in self.callgraph.callers_of(fn.key()):
            c = self.callgraph.functions[key]
            callers.append(
                {
                    "function": c.name,
                    "file": c.file,
                    "line": c.start_line,
                    "reached_by_fuzzers": c.reached_by_fuzzers,
                }
            )
        return {"ok": True, "function": fn.name, "callers": callers, "count": len(callers)}

    def _tool_get_callees(self, name: str) -> Dict[str, Any]:
        fn = self._resolve(name)
        if fn is None:
            return {"ok": False, "error": f"function {name!r} not found"}
        callees = []
        for key in self.callgraph.callees_of(fn.key()):
            c = self.callgraph.functions[key]
            callees.append({"function": c.name, "file": c.file, "line": c.start_line})
        return {"ok": True, "function": fn.name, "callees": callees, "count": len(callees)}

    def _tool_get_call_graph(self, name: str, depth: int = 2) -> Dict[str, Any]:
        fn = self._resolve(name)
        if fn is None:
            return {"ok": False, "error": f"function {name!r} not found"}
        depth = max(0, min(int(depth), 4))
        seen = {fn.key()}
        tree: Dict[str, Any] = {"function": fn.name, "file": fn.file, "depth": fn.call_depth}

        def expand(node: Dict[str, Any], key: str, level: int) -> None:
            if level >= depth:
                return
            children = []
            for callee_key in self.callgraph.callees_of(key):
                c = self.callgraph.functions[callee_key]
                child = {"function": c.name, "file": c.file}
                children.append(child)
                if callee_key not in seen:
                    seen.add(callee_key)
                    expand(child, callee_key, level + 1)
            if children:
                node["callees"] = children

        expand(tree, fn.key(), 0)
        return {"ok": True, "graph": tree}

    def _tool_get_reachable_functions(self) -> Dict[str, Any]:
        items = []
        for key in sorted(self.scope):
            fn = self.callgraph.functions.get(key)
            if fn is None:
                continue
            items.append(
                {
                    "function": fn.name,
                    "file": fn.file,
                    "start_line": fn.start_line,
                    "call_depth": fn.call_depth,
                    "loc": fn.loc,
                }
            )
        items.sort(key=lambda i: (i["call_depth"], i["function"]))
        return {"ok": True, "fuzzer": self.fuzzer, "count": len(items), "functions": items}

    def _tool_get_unreached_functions(self) -> Dict[str, Any]:
        items = []
        for key, fn in sorted(self.callgraph.functions.items()):
            if self.fuzzer in fn.reached_by_fuzzers:
                continue
            if fn.name.startswith("LLVMFuzzer"):
                continue
            items.append({"function": fn.name, "file": fn.file, "start_line": fn.start_line})
        return {"ok": True, "fuzzer": self.fuzzer, "count": len(items), "functions": items[:400]}

    def _tool_search_code(self, pattern: str, regex: bool = False, max_results: int = 40) -> Dict[str, Any]:
        max_results = max(1, min(int(max_results), 200))
        if regex:
            try:
                rx = re.compile(pattern)
            except re.error as exc:
                return {"ok": False, "error": f"bad regex: {exc}"}
            match = lambda line: rx.search(line) is not None  # noqa: E731
        else:
            match = lambda line: pattern in line  # noqa: E731

        results: List[Dict[str, Any]] = []
        roots = [self.project.abs(d) for d in self.project.include_dirs] + [self.project.root]
        seen_files: set = set()
        for root in roots:
            if not os.path.exists(root):
                continue
            candidates: List[str] = []
            if os.path.isfile(root):
                candidates.append(root)
            else:
                for dirpath, dirnames, filenames in os.walk(root):
                    dirnames[:] = sorted(
                        d for d in dirnames if not d.startswith(".") and d not in
                        {"seeds", "poc", "crashes", "corpus"}
                    )
                    for fname in sorted(filenames):
                        if fname.endswith((".c", ".h", ".cc", ".cpp", ".hpp", ".py", ".json", ".md")):
                            candidates.append(os.path.join(dirpath, fname))
            for path in candidates:
                if path in seen_files:
                    continue
                seen_files.add(path)
                try:
                    with open(path, "r", encoding="utf-8", errors="replace") as f:
                        for lineno, line in enumerate(f, 1):
                            if match(line):
                                results.append(
                                    {
                                        "file": os.path.relpath(path, self.project.root).replace("\\", "/"),
                                        "line": lineno,
                                        "text": line.rstrip()[:400],
                                    }
                                )
                                if len(results) >= max_results:
                                    return {"ok": True, "pattern": pattern,
                                            "matches": results, "truncated": True}
                except OSError:
                    continue
        return {"ok": True, "pattern": pattern, "matches": results, "truncated": False}

    def _tool_create_direction(
        self,
        name: str,
        core_functions: List[str],
        entry_functions: Optional[List[str]] = None,
        risk_level: str = "medium",
        risk_reason: str = "",
    ) -> Dict[str, Any]:
        limit = self.settings.limits.max_directions_per_worker
        if len(self.created_directions) >= limit:
            return {
                "ok": False,
                "error": f"direction limit reached ({limit}); merge into an existing direction",
            }
        if risk_level not in ("high", "medium", "low"):
            risk_level = "medium"
        direction = Direction(
            name=name.strip()[:120],
            entry_functions=[str(x) for x in (entry_functions or [])],
            core_functions=[str(x) for x in core_functions],
            risk_level=risk_level,
            risk_reason=risk_reason,
            worker_id=self.worker_id,
            fuzzer=self.fuzzer,
            sanitizer=self.sanitizer,
        )
        self.created_directions.append(direction)
        self.store.save_direction(direction)
        self._log("create_direction", f"{direction.name} ({risk_level})")
        return {
            "ok": True,
            "direction_id": direction.id,
            "name": direction.name,
            "index": len(self.created_directions),
            "remaining": limit - len(self.created_directions),
        }

    def begin_function(self) -> None:
        """Called by the SP agent before it analyzes a new function."""
        self._sps_created_this_function = 0

    def begin_pov_task(self) -> None:
        """Reset the per-SP `create_pov` budget.

        Appendix A's "Max 40 create_pov calls" bounds one PoC attempt sequence,
        not a worker's lifetime: each SP gets its own budget.
        """
        self.pov_attempts_total += self.pov_attempts
        self.pov_attempts = 0

    def _tool_create_suspicious_point(
        self,
        function: str,
        description: str,
        vuln_type: str,
        score: float,
        poc_guidance: str = "",
    ) -> Dict[str, Any]:
        fn = self._resolve(function)
        if fn is None:
            return {"ok": False, "error": f"function {function!r} not found"}
        cap = self.settings.limits.max_sps_per_function
        if self._sps_created_this_function >= cap:
            return {"ok": False, "error": f"per-function SP cap reached ({cap})"}
        if score < self.settings.limits.min_sp_score:
            return {"ok": False, "error": f"score {score} below the reporting floor"}
        allowed = sanitizer_info(self.sanitizer)["bug_classes"]
        canonical = normalise_vuln_type(vuln_type)
        if canonical not in allowed and vuln_type not in allowed:
            return {
                "ok": False,
                "error": f"{self.sanitizer} cannot detect {vuln_type!r}; expected one of {allowed}",
            }
        vuln_type = canonical

        sp = SuspiciousPoint(
            function=fn.name,
            file=fn.file,
            sources=[f"{self.fuzzer} + {sanitizer_info(self.sanitizer)['short']}"],
            description=description.strip(),
            vuln_type=vuln_type,
            score=float(score),
            poc_guidance=poc_guidance,
            worker_id=self.worker_id,
            fuzzer=self.fuzzer,
            sanitizer=self.sanitizer,
            direction_id=(self.created_directions[-1].id if self.created_directions else ""),
            call_depth=fn.call_depth,
        )
        self._sps_created_this_function += 1
        self.created_sps.append(sp)
        self.store.save_sp(sp)
        self._log("create_sp", f"{sp.id} {fn.name} {vuln_type} score={score}")
        return {
            "ok": True,
            "sp_id": sp.id,
            "function": sp.function,
            "message": "SP recorded; the Verifier will review it",
        }

    def _tool_update_suspicious_point(
        self,
        sp_id: str,
        verdict: str,
        reason: str = "",
        score: Optional[float] = None,
        description: Optional[str] = None,
        poc_guidance: Optional[str] = None,
    ) -> Dict[str, Any]:
        sp = self.store.get_sp(sp_id)
        if sp is None:
            return {"ok": False, "error": f"no suspicious point {sp_id!r}"}
        if verdict not in ("tp", "fp"):
            return {"ok": False, "error": "verdict must be 'tp' or 'fp'"}
        sp.verdict = verdict
        sp.verifier_reason = reason or ""
        sp.is_verified = True
        if score is not None:
            sp.score = float(score)
        if description:
            sp.description = description.strip()
        if poc_guidance:
            sp.poc_guidance = poc_guidance.strip()
        sp.touch()
        self.store.save_sp(sp)
        self._log("update_sp", f"{sp.id} -> {verdict}")
        return {"ok": True, "sp_id": sp.id, "verdict": verdict}

    # -- DAST ---------------------------------------------------------------
    def _tool_build_target(self) -> Dict[str, Any]:
        if not self.artifacts.ok:
            return {"ok": False, "error": self.artifacts.error or "build failed",
                    "log": self.artifacts.log[-4000:]}
        return {
            "ok": True,
            "driver": bool(self.artifacts.driver),
            "engine": bool(self.artifacts.engine),
            "trace": bool(self.artifacts.trace),
            "sanitizer": self.sanitizer,
            "log": (self.artifacts.log or "")[-2000:],
        }

    def _pov_dir(self) -> str:
        path = os.path.join(self.artifacts.build_dir, "pov")
        os.makedirs(path, exist_ok=True)
        return path

    def _tool_create_pov(self, generator_code: str, hypothesis: str = "") -> Dict[str, Any]:
        """Run the agent's generator and materialise its blobs (§3.4.5)."""
        limit = self.settings.limits.max_poc_calls
        if self.pov_attempts >= limit:
            return {"ok": False, "error": f"create_pov limit reached ({limit})"}

        pov_id = new_id("pov")
        workdir = os.path.join(self._pov_dir(), pov_id)
        os.makedirs(workdir, exist_ok=True)
        gen_path = os.path.join(workdir, "gen.py")
        source = textwrap.dedent(generator_code)
        with open(gen_path, "w", encoding="utf-8") as f:
            f.write(source)

        n_variants = self.settings.limits.poc_variants_per_attempt
        runner_path = os.path.join(workdir, "_run.py")
        with open(runner_path, "w", encoding="utf-8") as f:
            f.write(
                textwrap.dedent(
                    """
                    import importlib.util, os, sys
                    gen_path, outdir, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
                    spec = importlib.util.spec_from_file_location("fbgen", gen_path)
                    mod = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod)  # type: ignore[union-attr]
                    limit = 1 << 20
                    for variant in range(1, n + 1):
                        try:
                            blob = mod.generate(variant)
                        except Exception as exc:
                            print(f"variant {variant}: generate() raised {type(exc).__name__}: {exc}")
                            continue
                        if not isinstance(blob, (bytes, bytearray)):
                            print(f"variant {variant}: generate() returned "
                                  f"{type(blob).__name__}, expected bytes")
                            continue
                        data = bytes(blob)
                        if len(data) > limit:
                            print(f"variant {variant}: blob too large ({len(data)} bytes)")
                            continue
                        path = os.path.join(outdir, f"v{variant}.bin")
                        with open(path, "wb") as fh:
                            fh.write(data)
                        print(f"variant {variant}: wrote {len(data)} bytes")
                    """
                )
            )

        try:
            proc = subprocess.run(
                [sys.executable, "-I", runner_path, gen_path, workdir, str(n_variants)],
                capture_output=True,
                timeout=20,
                cwd=workdir,
            )
            out = proc.stdout.decode("utf-8", "replace")
            err = proc.stderr.decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "generator code timed out (20s)"}

        blob_paths = [
            os.path.join(workdir, f"v{i}.bin")
            for i in range(1, n_variants + 1)
            if os.path.exists(os.path.join(workdir, f"v{i}.bin"))
        ]
        self.pov_attempts += 1
        record = PovRecord(
            id=pov_id,
            blob_paths=blob_paths,
            hypothesis=hypothesis,
            generator_code=source,
            attempts=self.pov_attempts,
        )
        self.povs[pov_id] = record

        # Keep every attempt on the SP for the report, and register failed ones as
        # SP-fuzzer seeds (§3.6).
        if not blob_paths:
            return {
                "ok": False,
                "error": "the generator produced no usable blobs",
                "stdout": out[-2000:],
                "stderr": err[-2000:],
            }
        return {
            "ok": True,
            "pov_id": pov_id,
            "attempt": self.pov_attempts,
            "remaining": limit - self.pov_attempts,
            "blobs": blob_paths,
            "stdout": out[-1000:],
            "note": "call verify_pov on each blob",
        }

    def _tool_verify_pov(self, blob: str) -> Dict[str, Any]:
        if not os.path.exists(blob):
            return {"ok": False, "error": f"no such blob {blob!r}"}
        report = self.target_runner.run_input(self.artifacts, blob)
        if report.crashed:
            self.crashes_seen.append(blob)
        return {
            "ok": True,
            "crashed": report.crashed,
            "exit_code": report.exit_code,
            "sanitizer": report.sanitizer,
            "bug_type": report.bug_type,
            "top_function": report.top_function,
            "summary": report.summary(),
            "output": self.target_runner.explain_failure(report),
            "crash": report.to_dict(),
        }

    def _tool_trace_pov(self, blob: str) -> Dict[str, Any]:
        if not self.artifacts.trace:
            return {"ok": False, "error": "tracing binary unavailable (no -no-pie support?)"}
        if not os.path.exists(blob):
            return {"ok": False, "error": f"no such blob {blob!r}"}
        self.trace_calls += 1
        events = self.target_runner.trace_functions(self.artifacts, blob)
        executed: List[str] = []
        for event in events:
            name = event["function"]
            if name not in executed:
                executed.append(name)

        expected, divergence = self._expected_path_and_divergence(executed)
        return {
            "ok": True,
            "executed_count": len(executed),
            "executed": executed[:120],
            "expected_path": expected,
            "diverged_at": divergence,
            "hint": (
                f"execution never reached {divergence!r}; an earlier gate rejects this input"
                if divergence
                else "the expected path was reached"
            ),
        }

    def _expected_path_and_divergence(self, executed: List[str]) -> Tuple[List[str], str]:
        """Compare the executed set with the expected call path to this worker's SP."""
        target = getattr(self, "current_target_function", "") or ""
        if not target or not self.entry_key:
            return [], ""
        target_fn = self._resolve(target)
        if target_fn is None:
            return [], ""
        path_keys = self.callgraph.path_between(self.entry_key, target_fn.key()) or []
        if not path_keys:
            return [], ""
        names = [self.callgraph.functions[k].name for k in path_keys]
        executed_set = set(executed)
        for name in names:
            if name not in executed_set:
                return names, name
        return names, ""

    def _tool_get_coverage(self, blob: str) -> Dict[str, Any]:
        if not self.artifacts.trace:
            return {"ok": False, "error": "tracing binary unavailable"}
        events = self.target_runner.trace_functions(self.artifacts, blob)
        names: List[str] = []
        for event in events:
            if event["function"] not in names:
                names.append(event["function"])
        return {"ok": True, "functions": names[:200], "count": len(names)}

    def seed_corpus_blobs(self) -> List[str]:
        """Files from the project's own seed corpus, if any.

        An OSS-Fuzz target ships a corpus; a PoV attempt that ignores it throws away
        the only inputs known to be format-valid. Both fuzzer layers start here.
        """
        paths: List[str] = []
        for fuzzer in self.project.fuzzers:
            if fuzzer.name != self.fuzzer or not fuzzer.seed_corpus:
                continue
            seed_dir = self.project.abs(fuzzer.seed_corpus)
            if not os.path.isdir(seed_dir):
                continue
            for name in sorted(os.listdir(seed_dir))[:64]:
                path = os.path.join(seed_dir, name)
                if os.path.isfile(path):
                    paths.append(path)
        return paths

    def _tool_fuzz_corpus(self, blob_paths: List[str], seconds: int = 10) -> Dict[str, Any]:
        if not self.artifacts.engine:
            return {"ok": False, "error": "fuzz engine unavailable for this build"}
        corpus_dir = os.path.join(self.artifacts.build_dir, "tool_corpus")
        corpus = Corpus(corpus_dir, max_entries=256)
        for blob in blob_paths:
            if os.path.exists(blob):
                corpus.add_file(blob)
        for blob in self.seed_corpus_blobs():
            corpus.add_file(blob)
        if corpus.size() == 0:
            return {"ok": False, "error": "no usable seeds"}
        result = self.fuzz_engine.run(
            self.artifacts, corpus.root, seconds=max(1, min(int(seconds), 120))
        )
        crashes = []
        for path in result.crashes:
            report = self.target_runner.run_input(self.artifacts, path)
            if report.crashed:
                self.crashes_seen.append(path)
                crashes.append({"blob": path, "summary": report.summary(),
                                "top_function": report.top_function,
                                "crash": report.to_dict()})
        return {
            "ok": True,
            "iterations": result.iterations,
            "coverage": result.coverage,
            "corpus": corpus.size(),
            "crashes": crashes,
        }

    # -- Utils --------------------------------------------------------------
    def _tool_compress_context(self, context: str, reason: str = "", max_lines: int = 60) -> Dict[str, Any]:
        """Compress source context. With a real model this calls T3; the mock does
        a deterministic structural reduction so the result is reproducible."""
        max_lines = max(5, min(int(max_lines), 400))
        lines = context.splitlines()
        keep: List[str] = []
        interesting = re.compile(
            r"\b(memcpy|memmove|strcpy|strncpy|strcat|sprintf|snprintf|malloc|calloc|realloc|"
            r"free|if|else|for|while|return|sizeof|strlen|atoi|strtol|read|write)\b|"
            r"->|\*|\[|\]|[<>=!]=?"
        )
        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            if interesting.search(stripped):
                keep.append(line[:240])
            if len(keep) >= max_lines:
                keep.append("... (elided)")
                break
        return {
            "ok": True,
            "reason": reason,
            "compressed": "\n".join(keep),
            "kept": len(keep),
            "original_lines": len(lines),
        }

    def _tool_list_fuzzers(self) -> Dict[str, Any]:
        return {
            "ok": True,
            "fuzzers": [
                {"name": f.name, "harness": f.harness, "purpose": f.purpose}
                for f in self.project.fuzzers
            ],
        }

    def _tool_project_info(self) -> Dict[str, Any]:
        return {
            "ok": True,
            "project": self.project.name,
            "language": self.project.language,
            "sanitizer": self.sanitizer,
            "fuzzer": self.fuzzer,
            "entry_points": self.callgraph.entry_points.get(self.fuzzer, []),
            "functions": len(self.callgraph.functions),
            "reachable": len(self.scope),
        }


# --------------------------------------------------------------------------
# Tool surface presets, matched to each agent's "Available Tools" list
# --------------------------------------------------------------------------

TOOLS_DIRECTION = [
    "get_function_source", "get_callers", "get_callees", "get_call_graph",
    "get_reachable_functions", "get_unreached_functions", "search_code",
    "create_direction", "get_file_content", "list_fuzzers",
]
TOOLS_SP_GENERATOR = [
    "get_function_source", "get_callers", "get_callees", "search_code",
    "create_suspicious_point", "get_file_content",
]
TOOLS_SP_VERIFIER = [
    "get_function_source", "get_callers", "get_callees", "search_code",
    "update_suspicious_point", "compress_context", "get_file_content",
]
TOOLS_POC_GENERATOR = [
    "get_function_source", "get_callees", "get_callers", "search_code",
    "get_file_content", "create_pov", "verify_pov", "trace_pov", "get_coverage",
    "fuzz_corpus",
]
TOOLS_REPORT = ["get_function_source", "get_file_content", "search_code"]
TOOLS_SEED = ["get_function_source", "get_file_content", "search_code", "create_pov"]
TOOLS_COMPRESS = ["compress_context"]


def tool_list_text(names: Sequence[str]) -> str:
    """Render the `$tool_list` block the Appendix A prompts refer to."""
    lines = []
    for name in names:
        spec = TOOL_SCHEMAS.get(name)
        if spec is None:
            continue
        params = ", ".join(
            f"{p}{'' if p in spec['parameters']['required'] else '?'}"
            for p in spec["parameters"]["properties"]
        )
        lines.append(f"- `{name}({params})` — {spec['description']}")
    return "\n".join(lines)
