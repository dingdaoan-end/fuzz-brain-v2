"""Tests for the MCP surface (contribution 4).

The paper wraps FuzzingBrain V2 itself as an MCP-callable tool. These tests check
that the external surface exists and matches the internal one — a drifting MCP
schema would make the "callable as a service" claim decoration.
"""
from __future__ import annotations

import asyncio
import os

import pytest

fastmcp = pytest.importorskip("fastmcp")

from fb2.config import Settings  # noqa: E402
from fb2.fuzz import Project  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(REPO, "benchmarks")


def _tool_names(server) -> set:
    """Registered tool names, tolerating FastMCP's version differences."""
    manager = getattr(server, "_tool_manager", None)
    if manager is not None and hasattr(manager, "_tools"):
        return set(manager._tools)
    tools = asyncio.run(server.list_tools())
    return {t.name if hasattr(t, "name") else str(t) for t in tools}


@pytest.fixture(scope="module")
def settings():
    s = Settings.from_env()
    s.backend = os.environ.get("FB2_TEST_BACKEND", "wsl")
    s.work_root = os.path.join(REPO, ".fb2work")
    return s


def test_project_server_exposes_the_sast_and_dast_surface(settings):
    root = os.path.join(BENCH, "chunkimg")
    if not os.path.isdir(root):
        pytest.skip("chunkimg missing")
    from fb2.mcp_servers import create_project_server

    server = create_project_server(Project.load(root), settings)
    names = _tool_names(server)
    for expected in (
        "get_function_source",
        "get_callers",
        "get_callees",
        "get_call_graph",
        "get_reachable_functions",
        "get_unreached_functions",
        "search_code",
        "get_file_content",
        "verify_pov",
        "trace_pov",
        "project_info",
    ):
        assert expected in names, f"{expected} missing from the MCP surface"


def test_scan_server_is_the_front_door(settings):
    from fb2.mcp_servers import create_scan_server

    names = _tool_names(create_scan_server(settings, BENCH))
    assert {"list_projects", "scan"} <= names


def test_mcp_surface_and_internal_surface_agree(settings):
    """Every MCP tool must exist as a Toolbox method, and vice versa for the
    project-scoped subset. Otherwise the two transports drift apart."""
    from fb2.mcp_servers import create_project_server
    from fb2.tools import TOOL_SCHEMAS

    root = os.path.join(BENCH, "chunkimg")
    if not os.path.isdir(root):
        pytest.skip("chunkimg missing")
    names = _tool_names(create_project_server(Project.load(root), settings))
    # Names the MCP server deliberately does not expose (they need a full worker).
    internal_only = {"create_direction", "create_suspicious_point", "update_suspicious_point",
                     "build_target", "create_pov", "fuzz_corpus", "compress_context",
                     "list_fuzzers"}
    assert names <= set(TOOL_SCHEMAS)
    assert names == set(TOOL_SCHEMAS) - internal_only


def test_tool_schemas_are_wellformed():
    from fb2.tools import TOOL_SCHEMAS

    for name, schema in TOOL_SCHEMAS.items():
        assert schema["name"] == name
        assert schema["description"], f"{name} has no description"
        params = schema["parameters"]
        assert params["type"] == "object"
        assert params["additionalProperties"] is False
        assert set(params["required"]) <= set(params["properties"])
