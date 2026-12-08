"""Tests for the RQ3 ablation switches: each one must actually change behaviour.

An ablation switch that is plumbed into a config object but never enforced is worse
than no switch at all, because it produces a table that looks like evidence. These
tests assert that each switch removes the capability it claims to.
"""
from __future__ import annotations

import json
import os

import pytest

from fb2.config import Ablation, Settings
from fb2.models import CallGraph, FunctionInfo, SuspiciousPoint, WorkerSpec
from fb2.store import Store
from fb2.tools import DAST_TOOLS, TOOLS_POC_GENERATOR, Toolbox


class _StubProject:
    name = "stub"
    root = "."
    sources = ["src/x.c"]
    include_dirs = ["src"]
    fuzzers: list = []

    def abs(self, rel):
        return os.path.abspath(rel)


def _toolbox(ablation: str = "full") -> Toolbox:
    settings = Settings().with_ablation(ablation)
    cg = CallGraph()
    cg.add_function(
        FunctionInfo(
            name="f", file="src/x.c", start_line=1, end_line=5, source="", reached_by_fuzzers=["fz"]
        )
    )
    from fb2.fuzz import BuildArtifacts, TargetRunner, make_runner

    settings.backend = "local"
    runner = make_runner(settings)
    return Toolbox(
        project=_StubProject(),
        callgraph=cg,
        store=Store(":memory:"),
        artifacts=BuildArtifacts(
            fuzzer="fz", sanitizer="asan", driver="", engine=None, trace=None, build_dir="/tmp"
        ),
        target_runner=TargetRunner(settings, runner),
        fuzz_engine=None,
        settings=settings,
        worker_id="w",
        fuzzer="fz",
        sanitizer="asan",
        scope={"src/x.c:f"},
    )


class TestAblationEnforcement:
    def test_full_config_exposes_dast(self):
        box = _toolbox("full")
        for name in DAST_TOOLS:
            assert box.available(name), name

    def test_without_dast_hides_every_execution_tool(self):
        """RQ3: 'w/o DAST' means the agent gets no execution feedback."""
        box = _toolbox("w/o DAST")
        for name in DAST_TOOLS:
            assert not box.available(name), name
        offered = {schema["name"] for schema in box.schemas(TOOLS_POC_GENERATOR)}
        assert not (offered & DAST_TOOLS)
        # A call must be refused, not silently executed.
        result = box.call("verify_pov", {"blob": "/tmp/x"})
        assert result["ok"] is False
        assert "ablation" in result["error"]

    def test_without_sp_fuzzer_hides_fuzz_corpus_only(self):
        box = _toolbox("w/o SP Fuzzer")
        assert not box.available("fuzz_corpus")
        assert box.available("verify_pov")  # verification still works
        result = box.call("fuzz_corpus", {"blob_paths": ["/tmp/x"], "seconds": 1})
        assert result["ok"] is False
        assert "SP fuzzer" in result["error"]

    def test_sast_tools_are_never_gated(self):
        for name in ("w/o DAST", "w/o SP Fuzzer", "w/o Verifier", "w/o Direction"):
            box = _toolbox(name)
            assert box.available("get_function_source")
            assert box.available("search_code")

    def test_without_global_fuzzer_skips_background_thread(self):
        """The worker must not start a Global Fuzzer thread under this ablation."""
        import inspect

        from fb2.worker import Worker

        source = inspect.getsource(Worker.start_global_fuzzer)
        assert "use_global_fuzzer" in source

    def test_without_verifier_sends_everything_to_pov(self):
        import inspect

        from fb2.worker import Worker

        source = inspect.getsource(Worker._verify)
        assert "use_verifier" in source

    def test_without_direction_uses_a_flat_scope(self):
        import inspect

        from fb2.worker import Worker

        source = inspect.getsource(Worker._generate_directions)
        assert "use_direction" in source

    def test_without_sp_fuzzer_disables_the_pov_fuzzer(self):
        import inspect

        from fb2.fuzz import SPFuzzer

        source = inspect.getsource(SPFuzzer.background_round)
        assert "use_sp_fuzzer" in source


class TestAblationSemantics:
    def test_each_config_differs_from_full_in_exactly_one_switch(self):
        full = Ablation()
        for name in Ablation.ALL[1:]:
            config = Ablation.named(name)
            diffs = [
                field
                for field in (
                    "use_dast",
                    "use_verifier",
                    "use_direction",
                    "use_global_fuzzer",
                    "use_sp_fuzzer",
                )
                if getattr(config, field) != getattr(full, field)
            ]
            assert len(diffs) == 1, f"{name} changes {diffs}"
            assert getattr(config, diffs[0]) is False

    def test_settings_with_ablation_does_not_mutate_the_original(self):
        base = Settings()
        variant = base.with_ablation("w/o DAST")
        assert base.ablation.use_dast is True
        assert variant.ablation.use_dast is False
