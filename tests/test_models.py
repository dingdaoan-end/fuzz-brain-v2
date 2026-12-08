"""Unit tests for the domain model and the Suspicious Point lifecycle (§3.2)."""
from __future__ import annotations

import pytest

from fb2.models import (
    CallGraph,
    Direction,
    FunctionInfo,
    PoV,
    ScanMode,
    SuspiciousPoint,
    WorkerSpec,
    CrashReport,
    VulnerabilityReport,
)


class TestSuspiciousPoint:
    def test_figure3_fields_exist(self):
        sp = SuspiciousPoint(function="png_read_row")
        assert sp.sources == []
        assert sp.description == ""
        assert sp.vuln_type == ""
        assert sp.score == 0.0
        assert sp.is_verified is False
        assert sp.poc_guidance == ""
        assert sp.is_real is False
        assert sp.poc_attempted_by == []
        assert sp.poc_ids == []

    def test_identity_is_stable_and_type_sensitive(self):
        a = SuspiciousPoint(function="f", vuln_type="heap-buffer-overflow", description="x")
        b = SuspiciousPoint(function="f", vuln_type="heap-buffer-overflow", description="x")
        c = SuspiciousPoint(function="f", vuln_type="use-after-free", description="x")
        assert a.identity() == b.identity()
        assert a.identity() != c.identity()

    def test_merge_keeps_higher_score_and_combines_sources(self):
        """§3.4.3: duplicates are merged; the higher confidence is retained."""
        a = SuspiciousPoint(
            function="f",
            vuln_type="heap-buffer-overflow",
            description="d",
            sources=["fz1 + ASan"],
            score=0.4,
        )
        b = SuspiciousPoint(
            function="f",
            vuln_type="heap-buffer-overflow",
            description="d",
            sources=["fz2 + ASan", "fz1 + ASan"],
            score=0.8,
            is_verified=True,
            verdict="tp",
        )
        a.merge(b)
        assert a.score == 0.8
        assert a.sources == ["fz1 + ASan", "fz2 + ASan"]
        assert a.is_verified is True
        assert a.verdict == "tp"
        assert b.id in a.merged_from

    def test_merge_never_lowers_score(self):
        a = SuspiciousPoint(function="f", description="d", score=0.9)
        b = SuspiciousPoint(function="f", description="d", score=0.2)
        a.merge(b)
        assert a.score == 0.9

    def test_is_actionable_only_for_verified_tp(self):
        sp = SuspiciousPoint(function="f")
        assert not sp.is_actionable
        sp.verdict, sp.is_verified = "tp", True
        assert sp.is_actionable
        sp.is_real = True
        assert not sp.is_actionable


class TestDirection:
    def test_risk_rank_orders_high_first(self):
        names = ["low", "high", "medium"]
        ordered = sorted(names, key=lambda n: Direction(name="x", risk_level=n).risk_rank)
        assert ordered == ["high", "medium", "low"]

    def test_unknown_risk_defaults_to_medium_rank(self):
        assert Direction(name="x", risk_level="???").risk_rank == 1


class TestCallGraph:
    def _graph(self):
        cg = CallGraph()
        for name, line in (("entry", 1), ("a", 10), ("b", 20), ("c", 30)):
            cg.add_function(
                FunctionInfo(name=name, file="x.c", start_line=line, end_line=line + 5, source="")
            )
        cg.edges["x.c:entry"] = ["x.c:a"]
        cg.edges["x.c:a"] = ["x.c:b"]
        cg.edges["x.c:b"] = ["x.c:c"]
        for caller, callees in cg.edges.items():
            for callee in callees:
                cg.reverse_edges.setdefault(callee, []).append(caller)
        return cg

    def test_reachable_from_entry(self):
        cg = self._graph()
        assert cg.reachable_from(["x.c:entry"]) == {"x.c:entry", "x.c:a", "x.c:b", "x.c:c"}

    def test_path_between(self):
        cg = self._graph()
        path = cg.path_between("x.c:entry", "x.c:c")
        assert [cg.functions[k].name for k in path] == ["entry", "a", "b", "c"]

    def test_path_between_unreachable_is_empty(self):
        cg = self._graph()
        assert cg.path_between("x.c:c", "x.c:entry") == []

    def test_path_between_is_breadth_first(self):
        cg = self._graph()
        # Add a shortcut; BFS must prefer the shorter route.
        cg.edges["x.c:entry"].append("x.c:c")
        path = cg.path_between("x.c:entry", "x.c:c")
        assert [cg.functions[k].name for k in path] == ["entry", "c"]

    def test_function_at_line(self):
        cg = self._graph()
        assert cg.function_at("x.c", 12).name == "a"
        assert cg.function_at("/mnt/d/x.c", 31).name == "c"
        assert cg.function_at("x.c", 999) is None

    def test_resolve_by_name_and_qualified(self):
        cg = self._graph()
        assert cg.resolve("a").name == "a"
        assert cg.resolve("x.c:a").name == "a"
        assert cg.resolve("nope") is None


class TestMisc:
    def test_worker_spec_source_tag(self):
        spec = WorkerSpec(project="p", fuzzer="f", sanitizer="asan")
        assert spec.source_tag == "f + ASan"

    def test_worker_spec_id_is_stable(self):
        a = WorkerSpec(project="p", fuzzer="f", sanitizer="asan")
        b = WorkerSpec(project="p", fuzzer="f", sanitizer="asan")
        assert a.id == b.id == "p::f::asan"

    def test_scan_mode_values(self):
        assert ScanMode.FULL.value == "full"
        assert ScanMode.DELTA.value == "delta"

    def test_crash_summary(self):
        assert CrashReport().summary() == "no crash"
        assert "heap-buffer-overflow" in CrashReport(
            crashed=True, bug_type="heap-buffer-overflow", top_function="f"
        ).summary()

    def test_report_markdown_contains_essentials(self):
        report = VulnerabilityReport(
            title="t",
            sp_id="sp_1",
            fuzzer="fz",
            sanitizer="asan",
            vuln_type="heap-buffer-overflow",
            function="f",
            file="x.c",
            description="d",
            poc_path="/tmp/poc.bin",
            poc_sha256="a" * 64,
        )
        text = report.to_markdown()
        assert "heap-buffer-overflow" in text
        assert "x.c" in text
        assert "/tmp/poc.bin" in text
        assert "a" * 16 in text

    def test_report_markdown_says_which_layer_found_it(self):
        for by, expected in (("G", "Global Fuzzer"), ("S", "SP 管线")):
            report = VulnerabilityReport(
                title="t", sp_id="s", fuzzer="f", sanitizer="asan",
                vuln_type="heap-buffer-overflow", function="f", file="x.c",
                description="d", discovered_by=by,
            )
            assert expected in report.to_markdown()

    def test_report_markdown_is_chinese(self):
        """The report is a delivered artefact, not an internal note: it must be in
        Chinese like the rest of the documentation."""
        import re

        report = VulnerabilityReport(
            title="t", sp_id="s", fuzzer="f", sanitizer="asan",
            vuln_type="heap-buffer-overflow", function="f", file="x.c", description="d",
        )
        text = report.to_markdown()
        assert re.search(r"[\u4e00-\u9fff]", text), "report has no Chinese text"
        for heading in ("## 分析", "## 复现方式", "**缺陷类型**", "**所在函数**"):
            assert heading in text, f"missing {heading}"
