"""MCP exposure (contribution 4: "wrapped as an MCP-callable tool").

``create_project_server`` builds a FastMCP server whose tools are the same SAST /
DAST / Utils surface the internal agents use, bound to one project. An external
LLM application can therefore drive FuzzingBrain V2 over MCP, which is exactly the
paper's §2.3 claim.

The internal agent loop calls tools in-process through ``Toolbox`` — same
functions, no IPC — because the agents run inside the system rather than outside
it. Both transports are generated from the same ``Toolbox`` methods, so they
cannot drift apart.

Requires ``fastmcp``; the rest of the package does not.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

from .config import Settings
from .controller import Controller
from .fuzz import Project, discover_projects


def _require_fastmcp():
    try:
        from fastmcp import FastMCP  # noqa: F401
    except ImportError as exc:  # pragma: no cover - optional dependency
        raise SystemExit(
            "fastmcp is required for `fb2 serve-mcp`.\n"
            "  pip install fastmcp\n"
            f"({exc})"
        ) from exc
    from fastmcp import FastMCP

    return FastMCP


def create_project_server(project: Project, settings: Optional[Settings] = None, bench_root: str = "benchmarks"):
    """A FastMCP server bound to one target: SAST + DAST + Utils tools."""
    FastMCP = _require_fastmcp()

    settings = settings or Settings.from_env()
    controller = Controller(settings)
    callgraph = controller.analyse(project)
    fuzzer = project.fuzzers[0]
    sanitizer = project.sanitizers[0]
    artifacts = controller.builder.build(project, fuzzer, sanitizer)

    from .tools import Toolbox

    scope = {k for k, f in callgraph.functions.items() if fuzzer.name in f.reached_by_fuzzers}
    entry = ""
    for ref in callgraph.entry_points.get(fuzzer.name, []):
        fn = callgraph.resolve(ref)
        if fn is not None:
            entry = fn.key()
            break

    toolbox = Toolbox(
        project=project,
        callgraph=callgraph,
        store=controller.store,
        artifacts=artifacts,
        target_runner=controller.target_runner,
        fuzz_engine=controller.fuzz_engine,
        settings=settings,
        worker_id=f"{project.name}::mcp",
        fuzzer=fuzzer.name,
        sanitizer=sanitizer,
        scope=scope,
        entry_key=entry,
        log=lambda *a, **k: None,
        max_tool_calls=10_000,
    )

    mcp = FastMCP(f"FuzzingBrainV2:{project.name}")

    # Each tool is a thin typed wrapper: FastMCP derives the schema from the
    # signature, so the MCP surface stays identical to the in-process surface.
    @mcp.tool
    def get_function_source(name: str) -> Dict[str, Any]:
        """Return the full source of one function."""
        return toolbox.call("get_function_source", {"name": name})

    @mcp.tool
    def get_file_content(path: str, offset: int = 1, limit: int = 400) -> Dict[str, Any]:
        """Read a project source file."""
        return toolbox.call("get_file_content", {"path": path, "offset": offset, "limit": limit})

    @mcp.tool
    def get_callers(name: str) -> Dict[str, Any]:
        """Functions that call the given function."""
        return toolbox.call("get_callers", {"name": name})

    @mcp.tool
    def get_callees(name: str) -> Dict[str, Any]:
        """Functions the given function calls."""
        return toolbox.call("get_callees", {"name": name})

    @mcp.tool
    def get_call_graph(name: str, depth: int = 2) -> Dict[str, Any]:
        """Call neighbourhood out to `depth`."""
        return toolbox.call("get_call_graph", {"name": name, "depth": depth})

    @mcp.tool
    def get_reachable_functions() -> Dict[str, Any]:
        """Functions reachable from this project's fuzzer."""
        return toolbox.call("get_reachable_functions", {})

    @mcp.tool
    def get_unreached_functions() -> Dict[str, Any]:
        """Functions static analysis believes are unreachable."""
        return toolbox.call("get_unreached_functions", {})

    @mcp.tool
    def search_code(pattern: str, regex: bool = False, max_results: int = 40) -> Dict[str, Any]:
        """Search project sources."""
        return toolbox.call(
            "search_code", {"pattern": pattern, "regex": regex, "max_results": max_results}
        )

    @mcp.tool
    def verify_pov(blob_path: str) -> Dict[str, Any]:
        """Run a blob against the instrumented target and report whether it crashed."""
        return toolbox.call("verify_pov", {"blob": blob_path})

    @mcp.tool
    def trace_pov(blob_path: str) -> Dict[str, Any]:
        """Function-level execution trace plus the point of divergence."""
        return toolbox.call("trace_pov", {"blob": blob_path})

    @mcp.tool
    def get_coverage(blob_path: str) -> Dict[str, Any]:
        """The set of functions a blob executes."""
        return toolbox.call("get_coverage", {"blob": blob_path})

    @mcp.tool
    def project_info() -> Dict[str, Any]:
        """Metadata about this project."""
        return toolbox.call("project_info", {})

    return mcp


def create_scan_server(settings: Optional[Settings] = None, bench_root: str = "benchmarks"):
    """A top-level server that runs whole scans — the "detection as a service" entry."""
    FastMCP = _require_fastmcp()

    settings = settings or Settings.from_env()
    mcp = FastMCP("FuzzingBrainV2")

    @mcp.tool
    def list_projects() -> Dict[str, Any]:
        """Benchmark targets available on this host."""
        projects = discover_projects(bench_root)
        return {
            "ok": True,
            "projects": [
                {
                    "name": p.name,
                    "kind": p.kind,
                    "fuzzers": [f.name for f in p.fuzzers],
                    "sanitizers": p.sanitizers,
                    "root": p.root,
                }
                for p in projects
            ],
        }

    @mcp.tool
    def scan(project: str, mode: str = "full", jobs: int = 1) -> Dict[str, Any]:
        """Run a full vulnerability-discovery scan and return its findings."""
        target = None
        for candidate in discover_projects(bench_root):
            if candidate.name == project:
                target = candidate
                break
        if target is None:
            return {"ok": False, "error": f"no project {project!r}"}
        controller = Controller(settings)
        summary = controller.run(target, mode=mode, jobs=jobs)
        return {
            "ok": True,
            "confirmed": summary.confirmed,
            "elapsed_seconds": round(summary.elapsed_seconds, 1),
            "reports": [r.to_dict() for r in summary.reports],
            "warnings": summary.warnings,
        }

    return mcp


def serve(settings: Settings, bench_root: str) -> int:
    mcp = create_scan_server(settings, bench_root)
    mcp.run()
    return 0
