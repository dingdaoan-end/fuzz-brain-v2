"""Tests for the evaluation harness: matching, typing, and aggregation.

The ablation table in `docs/RESULTS.md` is only as trustworthy as this code. The
subtlety worth pinning is that `located` and `typed` are different questions, and
that `By G/S` counts *matched bugs*, not reports — otherwise one bug confirmed from
three SPs would be counted three times.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "scripts"))

from evaluate import TargetResult, score, summarise  # noqa: E402

from fb2.fuzz import BugSpec, Project  # noqa: E402
from fb2.models import VulnerabilityReport  # noqa: E402


def _project(bugs):
    return Project(
        root=".",
        name="t",
        bugs=[
            BugSpec(id=i, fuzzer="f", sanitizer=s, vuln_type=v, function=fn)
            for i, fn, s, v in bugs
        ],
    )


def _report(vuln_type: str, function: str, by: str = "S") -> VulnerabilityReport:
    return VulnerabilityReport(
        title="t",
        sp_id="sp",
        fuzzer="f",
        sanitizer="asan",
        vuln_type=vuln_type,
        function=function,
        file="x.c",
        description="d",
        discovered_by=by,
    )


class TestScore:
    def test_matching_is_by_function(self):
        project = _project([("b1", "f1", "asan", "heap-buffer-overflow")])
        result = score(project, [_report("heap-buffer-overflow", "f1")], "full")
        assert result.bugs_found == 1
        assert result.typed_found == 1
        assert result.reports[0]["type_match"] is True

    def test_wrong_type_still_locates_but_is_not_typed(self):
        """A crash in the right function for a different reason is a real finding,
        but it must not be reported as the seeded one."""
        project = _project([("b1", "fmtlog_render", "asan", "format-string")])
        result = score(project, [_report("null-pointer-dereference", "fmtlog_render")], "full")
        assert result.bugs_found == 1
        assert result.typed_found == 0
        assert result.reports[0]["type_match"] is False

    def test_type_aliases_are_folded(self):
        project = _project([("b1", "f", "ubsan", "integer-divide-by-zero")])
        result = score(project, [_report("divide-by-zero", "f")], "full")
        assert result.typed_found == 1

    def test_wrong_function_is_a_false_report(self):
        project = _project([("b1", "f1", "asan", "heap-buffer-overflow")])
        result = score(project, [_report("heap-buffer-overflow", "other")], "full")
        assert result.bugs_found == 0
        assert result.missed == ["b1"]
        assert result.false_reports

    def test_two_reports_for_one_bug_count_once(self):
        project = _project([("b1", "f1", "asan", "heap-buffer-overflow")])
        result = score(
            project,
            [_report("heap-buffer-overflow", "f1"), _report("heap-buffer-overflow", "f1")],
            "full",
        )
        assert result.bugs_found == 1

    def test_delta_only_bug_is_hidden_in_full_scan(self):
        project = Project(
            root=".",
            name="d",
            kind="delta",
            bugs=[BugSpec(id="b1", fuzzer="f", sanitizer="asan",
                          vuln_type="heap-buffer-overflow", function="f1", delta_only=True)],
        )
        assert score(project, [], "full").bugs_total == 0
        assert score(project, [], "delta").bugs_total == 1


class TestSummarise:
    def _run(self, by: str, matched: str, type_match: bool = True) -> TargetResult:
        return TargetResult(
            target="t",
            mode="full",
            config="full",
            bugs_total=1,
            bugs_found=1,
            typed_found=1 if type_match else 0,
            reports=[{"matched_bug": matched, "discovered_by": by, "type_match": type_match}],
        )

    def test_by_discovery_counts_matched_bugs(self):
        summary = summarise([self._run("S", "b1"), self._run("G", "b2")], "full")
        assert summary["by_discovery"] == {"G": 1, "S": 1}

    def test_duplicate_reports_for_one_bug_are_not_double_counted(self):
        run = TargetResult(
            target="t", mode="full", config="full", bugs_total=1, bugs_found=1,
            reports=[
                {"matched_bug": "b1", "discovered_by": "S", "type_match": True},
                {"matched_bug": "b1", "discovered_by": "S", "type_match": True},
            ],
        )
        assert summarise([run], "full")["by_discovery"] == {"G": 0, "S": 1}

    def test_unmatched_reports_do_not_enter_the_by_column(self):
        run = TargetResult(
            target="t", mode="full", config="full", bugs_total=1, bugs_found=0,
            reports=[{"matched_bug": None, "discovered_by": "G", "type_match": False}],
        )
        assert summarise([run], "full")["by_discovery"] == {"G": 0, "S": 0}


class TestRecompute:
    def test_older_result_files_gain_the_new_columns(self, tmp_path):
        """A results file written before `typed_found` existed must be upgradable
        from its own per-report flags, without re-running the scans."""
        payload = {
            "runs": {
                "full": [
                    {
                        "target": "t",
                        "mode": "full",
                        "config": "full",
                        "bugs_total": 1,
                        "bugs_found": 1,
                        "reports": [
                            {"matched_bug": "b1", "discovered_by": "S", "type_match": True}
                        ],
                        "missed": [],
                        "false_reports": [],
                        "elapsed_seconds": 1.0,
                    }
                ]
            }
        }
        path = tmp_path / "ablation.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        result = subprocess.run(
            [sys.executable, os.path.join(REPO, "scripts", "recompute.py"), str(path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        assert result.returncode == 0, result.stderr
        updated = json.loads(path.read_text(encoding="utf-8"))
        summary = updated["summaries"][0]
        assert summary["typed_found"] == 1
        assert summary["by_discovery"] == {"G": 0, "S": 1}


class TestCorpusTable:
    def test_documented_corpus_table_matches_the_manifests(self):
        """`docs/RESULTS.md` publishes a corpus table. Prose drifts from data, so the
        table is generated and this test fails when it goes stale."""
        doc = os.path.join(REPO, "docs", "RESULTS.md")
        if not os.path.exists(doc):
            pytest.skip("RESULTS.md absent")
        result = subprocess.run(
            [sys.executable, os.path.join(REPO, "scripts", "corpus_table.py"), "--check"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        assert result.returncode == 0, result.stdout + result.stderr
