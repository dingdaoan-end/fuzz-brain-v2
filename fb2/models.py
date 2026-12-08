"""Domain model of FuzzingBrain V2.

The Suspicious Point is the paper's central abstraction (§3.2): a structured
claim about one suspicious code region, described by control-flow landmarks
rather than line numbers, that is progressively enriched by three agents.

These are plain dataclasses serialised to JSON; no third-party dependency, so the
model layer is importable anywhere (including a bare Windows Python for tests).
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from dataclasses import asdict, dataclass, field, fields
from enum import Enum
from typing import Any, Dict, List, Optional


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def now() -> float:
    return time.time()


class _JsonMixin:
    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)  # type: ignore[arg-type]

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]):
        known = {f.name for f in fields(cls)}  # type: ignore[arg-type]
        return cls(**{k: v for k, v in data.items() if k in known})


# --------------------------------------------------------------------------
# Static analysis products (§3.3.1)
# --------------------------------------------------------------------------


@dataclass
class FunctionInfo(_JsonMixin):
    name: str
    file: str
    start_line: int
    end_line: int
    source: str
    signature: str = ""
    calls: List[str] = field(default_factory=list)  # callee names, best effort
    is_static: bool = False
    # Filled in by the call-graph stage.
    call_depth: int = -1
    reached_by_fuzzers: List[str] = field(default_factory=list)

    @property
    def loc(self) -> int:
        return self.end_line - self.start_line + 1

    def key(self) -> str:
        return f"{self.file}:{self.name}"


@dataclass
class CallGraph(_JsonMixin):
    """Global call graph built from static analysis (§3.3.1)."""

    functions: Dict[str, FunctionInfo] = field(default_factory=dict)
    edges: Dict[str, List[str]] = field(default_factory=dict)  # caller -> callees
    reverse_edges: Dict[str, List[str]] = field(default_factory=dict)
    entry_points: Dict[str, List[str]] = field(default_factory=dict)  # fuzzer -> roots
    fuzzers: List[str] = field(default_factory=list)

    def add_function(self, fn: FunctionInfo) -> None:
        self.functions[fn.key()] = fn
        self.edges.setdefault(fn.key(), [])
        if fn.calls:
            # `calls` holds fully-qualified keys once resolved.
            self.edges[fn.key()] = list(fn.calls)

    def function_by_name(self, name: str) -> Optional[FunctionInfo]:
        """Look a function up by bare name; ambiguity resolved by shortest path."""
        matches = [f for f in self.functions.values() if f.name == name]
        if not matches:
            return None
        matches.sort(key=lambda f: (f.file, f.start_line))
        return matches[0]

    def resolve(self, ref: str) -> Optional[FunctionInfo]:
        """Accept `name`, `file:name`, or a full key."""
        if ref in self.functions:
            return self.functions[ref]
        if ":" in ref:
            file_part, _, name_part = ref.rpartition(":")
            for fn in self.functions.values():
                if fn.name == name_part and fn.file.endswith(file_part):
                    return fn
        return self.function_by_name(ref)

    def callees_of(self, key: str) -> List[str]:
        return self.edges.get(key, [])

    def callers_of(self, key: str) -> List[str]:
        return self.reverse_edges.get(key, [])

    def reachable_from(self, entry_keys: List[str]) -> set:
        seen: set = set()
        stack = [k for k in entry_keys if k in self.functions]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            for nxt in self.edges.get(cur, []):
                if nxt in self.functions and nxt not in seen:
                    stack.append(nxt)
        return seen

    def function_at(self, file: str, line: int) -> Optional[FunctionInfo]:
        """Innermost function whose span covers `line` in `file`.

        Used to name the culprit when a sanitizer reports a `file:line` but dies
        before printing a stack trace (common for UBSan with halt_on_error).
        """
        if not file or line <= 0:
            return None
        base = re.split(r"[\\/]", file)[-1]
        best: Optional[FunctionInfo] = None
        for fn in self.functions.values():
            if re.split(r"[\\/]", fn.file)[-1] != base:
                continue
            if fn.start_line <= line <= fn.end_line:
                if best is None or fn.loc < best.loc:
                    best = fn
        return best

    def path_between(self, src_key: str, dst_key: str, max_len: int = 12) -> List[str]:
        """Shortest caller->callee path, used by PoV guidance and divergence."""
        if src_key == dst_key:
            return [src_key]
        prev: Dict[str, str] = {src_key: src_key}
        frontier = [src_key]
        depth = 0
        while frontier and depth < max_len:
            depth += 1
            nxt_frontier: List[str] = []
            for cur in frontier:
                for nxt in self.edges.get(cur, []):
                    if nxt in prev or nxt not in self.functions:
                        continue
                    prev[nxt] = cur
                    if nxt == dst_key:
                        path = [nxt]
                        while path[-1] != src_key:
                            path.append(prev[path[-1]])
                        return list(reversed(path))
                    nxt_frontier.append(nxt)
            frontier = nxt_frontier
        return []


# --------------------------------------------------------------------------
# Direction (§3.4.1, Figure 6)
# --------------------------------------------------------------------------


@dataclass
class Direction(_JsonMixin):
    name: str
    entry_functions: List[str] = field(default_factory=list)
    core_functions: List[str] = field(default_factory=list)
    risk_level: str = "medium"  # high | medium | low
    risk_reason: str = ""
    id: str = field(default_factory=lambda: new_id("dir"))
    worker_id: str = ""
    fuzzer: str = ""
    sanitizer: str = ""
    created_at: float = field(default_factory=now)

    @property
    def risk_rank(self) -> int:
        return {"high": 0, "medium": 1, "low": 2}.get(self.risk_level.lower(), 1)


# --------------------------------------------------------------------------
# Suspicious Point (§3.2.1, Figure 3)
# --------------------------------------------------------------------------

SP_LIFECYCLE = ("created", "verified", "poc", "confirmed", "refuted")


@dataclass
class SuspiciousPoint(_JsonMixin):
    """Exactly the fields of Figure 3, plus bookkeeping the paper implies."""

    # --- Figure 3 fields -------------------------------------------------
    function: str
    sources: List[str] = field(default_factory=list)  # ["<fuzzer> + <SAN>"]
    description: str = ""  # control-flow landmarks, never line numbers
    vuln_type: str = ""
    score: float = 0.0
    is_verified: bool = False
    poc_guidance: str = ""
    is_real: bool = False
    poc_attempted_by: List[str] = field(default_factory=list)
    poc_ids: List[str] = field(default_factory=list)

    # --- bookkeeping -----------------------------------------------------
    id: str = field(default_factory=lambda: new_id("sp"))
    file: str = ""
    worker_id: str = ""
    fuzzer: str = ""
    sanitizer: str = ""
    direction_id: str = ""
    call_depth: int = -1
    # pending | tp | fp ; set by the Verifier (§3.4.4)
    verdict: str = "pending"
    verifier_reason: str = ""
    # Deduplicator provenance (§3.4.3)
    merged_from: List[str] = field(default_factory=list)
    dedup_key: str = ""
    created_at: float = field(default_factory=now)
    updated_at: float = field(default_factory=now)

    # --- derived ---------------------------------------------------------
    def identity(self) -> str:
        """Stable identity used by the Deduplicator to find candidates."""
        if self.dedup_key:
            return self.dedup_key
        basis = f"{self.function}|{self.vuln_type}|{self.description[:120]}"
        return hashlib.sha1(basis.encode("utf-8", "replace")).hexdigest()

    def touch(self) -> None:
        self.updated_at = now()

    def merge(self, other: "SuspiciousPoint") -> None:
        """§3.4.3: duplicates are *merged*; sources combine, the higher score wins."""
        for src in other.sources:
            if src not in self.sources:
                self.sources.append(src)
        if other.score > self.score:
            self.score = other.score
        if other.is_verified and not self.is_verified:
            self.is_verified = True
            self.poc_guidance = self.poc_guidance or other.poc_guidance
        if other.verdict != "pending" and self.verdict == "pending":
            self.verdict = other.verdict
            self.verifier_reason = other.verifier_reason
        for guide in (other.poc_guidance,):
            if guide and guide not in self.poc_guidance:
                self.poc_guidance = (self.poc_guidance + " " + guide).strip()
        for pid in other.merged_from:
            if pid not in self.merged_from:
                self.merged_from.append(pid)
        if other.id not in self.merged_from:
            self.merged_from.append(other.id)
        self.touch()

    @property
    def is_actionable(self) -> bool:
        return self.verdict == "tp" and not self.is_real


# --------------------------------------------------------------------------
# PoV / crash artefacts (§3.4.5)
# --------------------------------------------------------------------------


@dataclass
class CrashReport(_JsonMixin):
    crashed: bool = False
    exit_code: int = 0
    sanitizer: str = ""
    bug_type: str = ""
    #: Function that the sanitizer blamed (top frame), as reported by the tool.
    top_function: str = ""
    top_file: str = ""
    top_line: int = 0
    frames: List[Dict[str, Any]] = field(default_factory=list)
    report_text: str = ""
    wall_seconds: float = 0.0
    timed_out: bool = False

    def summary(self) -> str:
        if not self.crashed:
            return "no crash"
        where = self.top_function or "?"
        return f"{self.bug_type or self.sanitizer} in {where}"


@dataclass
class PoV(_JsonMixin):
    """A proof-of-vulnerability attempt: generator source plus the blobs it made."""

    sp_id: str
    fuzzer: str
    sanitizer: str
    generator_source: str = ""
    blobs: List[str] = field(default_factory=list)  # file paths
    crashed_blob: Optional[str] = None
    crash: Optional[CrashReport] = None
    attempts: int = 0
    variant: int = 0
    worker_id: str = ""
    id: str = field(default_factory=lambda: new_id("pov"))
    created_at: float = field(default_factory=now)

    @property
    def success(self) -> bool:
        return bool(self.crashed_blob) and bool(self.crash and self.crash.crashed)


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------


@dataclass
class VulnerabilityReport(_JsonMixin):
    """Structured output handed to a tracker (§3.4.5)."""

    title: str
    sp_id: str
    fuzzer: str
    sanitizer: str
    vuln_type: str
    function: str
    file: str
    description: str
    poc_path: str = ""
    poc_sha256: str = ""
    crash_summary: str = ""
    #: Line in the project source that the sanitizer blamed. Part of the dedup key,
    #: so two genuinely different bugs in one function stay separate.
    crash_line: int = 0
    crash_frames: List[Dict[str, Any]] = field(default_factory=list)
    severity: str = "medium"
    discovered_by: str = "S"  # G = Global Fuzzer, S = SP Fuzzer (§5.2)
    id: str = field(default_factory=lambda: new_id("vuln"))
    created_at: float = field(default_factory=now)

    def to_markdown(self) -> str:
        lines = [
            f"# {self.title}",
            "",
            f"- **缺陷类型**：`{self.vuln_type}`",
            f"- **所在函数**：`{self.function}`（{self.file}）",
            f"- **Fuzzer / Sanitizer**：`{self.fuzzer}` / `{self.sanitizer}`",
            f"- **发现路径**：{'Global Fuzzer（后台覆盖引导）' if self.discovered_by == 'G' else 'SP 管线（SP Fuzzer 定向）'}",
            f"- **PoV**：`{self.poc_path}`（sha256 `{self.poc_sha256[:16]}…`）",
            f"- **崩溃摘要**：{self.crash_summary}",
            f"- **严重程度**：{self.severity}",
            "",
            "## 分析",
            "",
            self.description,
            "",
            "## 复现方式",
            "",
            "```",
            f"{self.fuzzer} {self.poc_path}",
            "```",
            "",
            "> 该 PoV 已由系统实际执行并触发 sanitizer 报告，不是静态推断的结论。",
        ]
        return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# Work units
# --------------------------------------------------------------------------


class ScanMode(str, Enum):
    FULL = "full"
    DELTA = "delta"


@dataclass
class WorkerSpec(_JsonMixin):
    """One (fuzzer, sanitizer) pair — the unit of parallelism (§3.3.2)."""

    project: str
    fuzzer: str
    sanitizer: str
    mode: str = ScanMode.FULL.value
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = f"{self.project}::{self.fuzzer}::{self.sanitizer}"

    @property
    def source_tag(self) -> str:
        from .config import sanitizer_info

        return f"{self.fuzzer} + {sanitizer_info(self.sanitizer)['short']}"


@dataclass
class WorkerResult(_JsonMixin):
    worker_id: str
    status: str = "ok"  # ok | timeout | error | no_bugs
    sps_total: int = 0
    sps_deduped: int = 0
    tps: int = 0
    fps: int = 0
    confirmed: int = 0
    direction_count: int = 0
    functions_analyzed: int = 0
    elapsed_seconds: float = 0.0
    reports: List[str] = field(default_factory=list)  # report ids
    error: str = ""
