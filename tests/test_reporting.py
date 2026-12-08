"""Tests for report packaging: a report must be self-contained evidence.

A report whose PoV path points into a disposable build directory is not evidence —
the next `rm -rf .fb2work` destroys it. These tests pin the packaging contract.
"""
from __future__ import annotations

import hashlib
import json
import os

from fb2.config import Settings
from fb2.controller import Controller, RunSummary
from fb2.models import VulnerabilityReport


def _controller(tmp_path):
    settings = Settings()
    settings.backend = "local"
    settings.work_root = str(tmp_path / "work")
    settings.db_path = str(tmp_path / "db.sqlite")
    return Controller(settings)


def _report(poc_path: str, function: str = "palette_store") -> VulnerabilityReport:
    return VulnerabilityReport(
        title=f"heap-buffer-overflow in {function}",
        sp_id="sp_test",
        fuzzer="chunkimg_read_fuzzer",
        sanitizer="asan",
        vuln_type="heap-buffer-overflow",
        function=function,
        file="src/chunkimg.c",
        description="the memcpy writes past the palette array",
        poc_path=poc_path,
        discovered_by="S",
    )


def test_pov_is_copied_next_to_the_reports_and_hashed(tmp_path):
    build_dir = tmp_path / "work" / "build" / "x"
    build_dir.mkdir(parents=True)
    poc = build_dir / "crash-1.bin"
    payload = b"CIMG\x01\x00\x01\x00" + b"\x00" * 8
    poc.write_bytes(payload)

    controller = _controller(tmp_path)
    summary = RunSummary(project="chunkimg", mode="full")
    summary.reports = [_report(str(poc))]
    outdir = tmp_path / "out"
    written = controller.write_reports(summary, str(outdir))

    report = summary.reports[0]
    assert report.poc_sha256 == hashlib.sha256(payload).hexdigest()
    assert report.poc_path.startswith(str(outdir))
    assert os.path.exists(report.poc_path)
    with open(report.poc_path, "rb") as f:
        assert f.read() == payload

    summary_json = json.loads((outdir / "summary.json").read_text(encoding="utf-8"))
    assert summary_json["reports"][0]["poc_sha256"] == report.poc_sha256
    assert any(path.endswith("summary.json") for path in written)
    assert any(path.endswith("reports.md") for path in written)


def test_missing_pov_does_not_crash_packaging(tmp_path):
    controller = _controller(tmp_path)
    summary = RunSummary(project="p", mode="full")
    summary.reports = [_report(str(tmp_path / "gone.bin"))]
    outdir = tmp_path / "out"
    controller.write_reports(summary, str(outdir))
    assert summary.reports[0].poc_sha256 == ""
    assert (outdir / "summary.json").exists()


def test_reports_markdown_names_the_discovery_path(tmp_path):
    build = tmp_path / "b"
    build.mkdir()
    poc = build / "p.bin"
    poc.write_bytes(b"\x01\x02")
    controller = _controller(tmp_path)
    summary = RunSummary(project="p", mode="delta")
    summary.reports = [_report(str(poc))]
    outdir = tmp_path / "out"
    controller.write_reports(summary, str(outdir))
    table = (outdir / "reports.md").read_text(encoding="utf-8")
    assert "| S |" in table
    assert "delta" in table
    assert "sha256" in table
    # The summary is a delivered artefact: it must be Chinese, like the docs.
    assert "检出结果" in table
    assert "发现路径" in table


class TestDedupe:
    """Several SPs routinely converge on one crash; the reader must see one line."""

    def _r(self, vuln_type, function, line, by="S", poc=""):
        report = _report(poc, function)
        report.vuln_type = vuln_type
        report.crash_line = line
        report.discovered_by = by
        return report

    def test_same_crash_collapses(self):
        summary = RunSummary(project="p", mode="full")
        summary.reports = [
            self._r("heap-buffer-overflow", "palette_store", 50, "S"),
            self._r("heap-buffer-overflow", "palette_store", 50, "S"),
        ]
        dropped = summary.dedupe_reports()
        assert dropped == 1
        assert summary.confirmed == 1

    def test_different_lines_in_one_function_stay_separate(self):
        summary = RunSummary(project="p", mode="full")
        summary.reports = [
            self._r("heap-buffer-overflow", "f", 50),
            self._r("heap-buffer-overflow", "f", 77),
        ]
        assert summary.dedupe_reports() == 0
        assert summary.confirmed == 2

    def test_different_types_at_one_line_stay_separate(self):
        summary = RunSummary(project="p", mode="full")
        summary.reports = [
            self._r("heap-buffer-overflow", "f", 50),
            self._r("use-after-free", "f", 50),
        ]
        assert summary.dedupe_reports() == 0

    def test_aliased_types_collapse(self):
        summary = RunSummary(project="p", mode="full")
        summary.reports = [
            self._r("integer-divide-by-zero", "f", 10),
            self._r("divide-by-zero", "f", 10),
        ]
        assert summary.dedupe_reports() == 1

    def test_first_report_wins_so_the_earliest_evidence_is_kept(self):
        summary = RunSummary(project="p", mode="full")
        first = self._r("heap-buffer-overflow", "f", 50, "G")
        second = self._r("heap-buffer-overflow", "f", 50, "S")
        summary.reports = [first, second]
        summary.dedupe_reports()
        assert summary.reports[0].discovered_by == "G"


class TestElapsed:
    def test_early_returns_do_not_produce_negative_elapsed(self):
        """A run that returns before setting `finished_at` used to report a
        negative duration; `elapsed_seconds` must clamp."""
        summary = RunSummary(project="p", mode="full")
        assert summary.elapsed_seconds >= 0.0
        assert summary.finish().finished_at > 0
        assert summary.elapsed_seconds >= 0.0
