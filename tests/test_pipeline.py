"""Tests for the priority matrix (§3.4.2), the store, and the mock analyst."""
from __future__ import annotations

import pytest

from fb2.config import Ablation, Limits, Settings, Tiers, sanitizer_info
from fb2.mock_brain import analyze_function, extract_constants, synthesise_templates
from fb2.models import CallGraph, Direction, FunctionInfo, SuspiciousPoint, WorkerSpec
from fb2.store import Store
from fb2.worker import (
    P_CORE_ANALYZED,
    P_CORE_UNANALYZED,
    P_GENERAL_ANALYZED,
    P_GENERAL_UNANALYZED,
    PriorityScheduler,
)


def _graph(names_and_depth):
    cg = CallGraph()
    for name, depth in names_and_depth:
        cg.add_function(
            FunctionInfo(
                name=name,
                file="x.c",
                start_line=1,
                end_line=10,
                source="",
                call_depth=depth,
                reached_by_fuzzers=["fz"],
            )
        )
    return cg


class TestPriorityMatrix:
    def test_core_unanalyzed_is_priority_one(self):
        cg = _graph([("a", 1), ("b", 2)])
        direction = Direction(name="d", core_functions=["a"], entry_functions=["a"], risk_level="high")
        queue = PriorityScheduler(cg, set(cg.functions), {}).build([direction])
        assert queue[0].name == "a"
        assert queue[0].priority == P_CORE_UNANALYZED

    def test_already_analyzed_core_moves_to_priority_two(self):
        cg = _graph([("a", 1)])
        direction = Direction(name="d", core_functions=["a"], risk_level="high")
        analyzed = {"x.c:a": {"direction": "other", "pool": "core", "analyzed_at": 0}}
        queue = PriorityScheduler(cg, set(cg.functions), analyzed).build([direction])
        assert queue[0].priority == P_CORE_ANALYZED

    def test_general_pool(self):
        cg = _graph([("core", 1), ("stray", 3)])
        direction = Direction(name="d", core_functions=["core"], risk_level="high")
        queue = PriorityScheduler(cg, set(cg.functions), {}).build([direction])
        by_name = {s.name: s for s in queue}
        assert by_name["stray"].pool == "general"
        assert by_name["stray"].priority == P_GENERAL_UNANALYZED

    def test_general_and_analyzed(self):
        cg = _graph([("core", 1), ("stray", 3)])
        direction = Direction(name="d", core_functions=["core"], risk_level="high")
        analyzed = {"x.c:stray": {"direction": "d", "pool": "general", "analyzed_at": 0}}
        queue = PriorityScheduler(cg, set(cg.functions), analyzed).build([direction])
        by_name = {s.name: s for s in queue}
        assert by_name["stray"].priority == P_GENERAL_ANALYZED

    def test_ordering_is_priority_then_risk_then_depth(self):
        cg = _graph([("deepcore", 5), ("shallowcore", 1), ("other1", 2), ("other2", 2)])
        d1 = Direction(name="risky", core_functions=["deepcore"], risk_level="high")
        d2 = Direction(name="mild", core_functions=["shallowcore"], risk_level="low")
        queue = PriorityScheduler(cg, set(cg.functions), {}).build([d1, d2])
        core = [s.name for s in queue if s.pool == "core"]
        assert core[0] == "deepcore"  # higher risk wins even though deeper
        assert core[1] == "shallowcore"

    def test_second_claim_on_same_function_is_priority_two(self):
        """Table 2's footnote: a function can be re-examined from another direction."""
        cg = _graph([("shared", 1)])
        d1 = Direction(name="a", core_functions=["shared"], risk_level="high")
        d2 = Direction(name="b", core_functions=["shared"], risk_level="medium")
        queue = PriorityScheduler(cg, set(cg.functions), {}).build([d1, d2])
        priorities = sorted(s.priority for s in queue)
        assert priorities == [P_CORE_UNANALYZED, P_CORE_ANALYZED]

    def test_unreachable_functions_are_never_scheduled(self):
        cg = _graph([("a", 1), ("ghost", 1)])
        direction = Direction(name="d", core_functions=["a", "ghost"], risk_level="high")
        queue = PriorityScheduler(cg, {"x.c:a"}, {}).build([direction])
        assert [s.name for s in queue] == ["a"]

    def test_no_directions_still_schedules_general_pool(self):
        cg = _graph([("a", 1), ("b", 2)])
        queue = PriorityScheduler(cg, set(cg.functions), {}).build([])
        assert {s.name for s in queue} == {"a", "b"}
        assert all(s.pool == "general" for s in queue)


class TestStore:
    def _store(self):
        return Store(":memory:")

    def test_task_queue_claim_is_exclusive(self):
        store = self._store()
        store.enqueue("scan", {"a": 1}, priority=10)
        store.enqueue("scan", {"a": 2}, priority=5)
        first = store.claim("w1")
        second = store.claim("w2")
        assert first["payload"]["a"] == 2  # lower priority number first
        assert second["payload"]["a"] == 1
        assert store.claim("w3") is None

    def test_complete_marks_finished(self):
        store = self._store()
        tid = store.enqueue("scan", {})
        store.claim("w1")
        store.complete(tid, {"ok": True})
        assert store.task_states()["done"] == 1

    def test_sp_roundtrip_and_verdict_index(self):
        store = self._store()
        sp = SuspiciousPoint(function="f", vuln_type="heap-buffer-overflow", description="d", worker_id="w")
        store.save_sp(sp)
        loaded = store.get_sp(sp.id)
        assert loaded.function == "f"
        sp.verdict = "tp"
        store.save_sp(sp)
        assert [s.id for s in store.list_sps(worker_id="w", verdict="tp")] == [sp.id]

    def test_duplicate_candidates_are_per_worker_and_function(self):
        store = self._store()
        a = SuspiciousPoint(function="f", description="d1", worker_id="w1")
        b = SuspiciousPoint(function="f", description="d2", worker_id="w2")
        c = SuspiciousPoint(function="g", description="d3", worker_id="w1")
        for sp in (a, b, c):
            store.save_sp(sp)
        found = store.find_duplicate_candidates("w1", "f")
        assert [sp.id for sp in found] == [a.id]

    def test_callgraph_roundtrip(self):
        store = self._store()
        cg = _graph([("a", 0)])
        store.save_callgraph("p", cg)
        loaded = store.load_callgraph("p")
        assert "x.c:a" in loaded.functions

    def test_analyzed_tracking(self):
        store = self._store()
        assert store.analyzed_functions("w") == {}
        store.mark_analyzed("w", "f", "dir1", "core")
        assert "f" in store.analyzed_functions("w")


class TestMockAnalyst:
    VULN = """
    static int palette_store(struct img *im, uint16_t index, const uint8_t *rgb) {
        memcpy(im->palette[index], rgb, 3);
        return 0;
    }
    """

    SAFE = """
    static int copy_row(uint8_t *dst, size_t cap, const uint8_t *src, size_t n) {
        if (n > cap) return -1;
        memcpy(dst, src, n);
        return 0;
    }
    """

    LOOP = """
    static int format_name(const char *raw, uint16_t len, char *out) {
        char buf[32];
        uint16_t i;
        for (i = 0; i < len; i++) buf[i] = raw[i];
        return 0;
    }
    """

    INT = """
    static int decode(struct img *im) {
        int bytes = im->width * im->height;
        return bytes;
    }
    """

    def test_detects_indexed_write(self):
        findings = analyze_function(
            "palette_store", "x.c", self.VULN, "int palette_store(struct img*, uint16_t, const uint8_t*)",
            "asan", 3, True,
        )
        assert any(f.vuln_type == "heap-buffer-overflow" for f in findings)

    def test_does_not_flag_the_guarded_copy(self):
        """The false-positive trap must stay quiet: n is checked before the copy."""
        findings = analyze_function(
            "copy_row", "x.c", self.SAFE, "int copy_row(uint8_t*, size_t, const uint8_t*, size_t)",
            "asan", 3, True,
        )
        assert findings == []

    def test_detects_stack_loop_overflow(self):
        findings = analyze_function(
            "format_name", "x.c", self.LOOP, "int format_name(const char*, uint16_t, char*)",
            "asan", 3, True,
        )
        assert any(f.vuln_type == "stack-buffer-overflow" for f in findings)

    def test_integer_overflow_only_visible_to_ubsan(self):
        ubsan = analyze_function(
            "decode", "x.c", self.INT, "int decode(struct img*)", "ubsan", 3, True
        )
        asan = analyze_function(
            "decode", "x.c", self.INT, "int decode(struct img*)", "asan", 3, True
        )
        assert any(f.vuln_type == "integer-overflow" for f in ubsan)
        assert not any(f.vuln_type == "integer-overflow" for f in asan)

    def test_free_then_use_requires_one_path(self):
        two_paths = """
        int f(void *p, int bad) {
            if (bad) { free(p); return -1; }
            free(p);
            return 0;
        }
        """
        findings = analyze_function("f", "x.c", two_paths, "int f(void*, int)", "asan", 1, True)
        assert not any(f.vuln_type == "double-free" for f in findings)

    def test_real_double_free_detected(self):
        twice = "int f(void *p) { free(p); free(p); return 0; }"
        findings = analyze_function("f", "x.c", twice, "int f(void*)", "asan", 1, True)
        assert any(f.vuln_type == "double-free" for f in findings)

    def test_harvests_magic_constants(self):
        src = 'if (memcmp(data, "CIMG", 4) != 0) return -1;'
        constants = extract_constants([src])
        assert b"CIMG" in constants["magic"]

    def test_templates_are_variant_specific(self):
        constants = extract_constants(['memcmp(data, "MAGIC", 5)'])
        one = synthesise_templates(constants, 1)
        two = synthesise_templates(constants, 2)
        assert one != two
        assert one.startswith(b"MAGIC")


class TestConfig:
    def test_tier_assignment_matches_table1(self):
        from fb2.config import AGENT_TIERS

        assert AGENT_TIERS["direction"] == "T1"
        assert AGENT_TIERS["sp_generator"] == "T2"
        assert AGENT_TIERS["sp_deduplicator"] == "T3"
        assert AGENT_TIERS["sp_verifier"] == "T1"
        assert AGENT_TIERS["poc_generator"] == "T2"
        assert AGENT_TIERS["report"] == "T2"
        assert AGENT_TIERS["seed_generator"] == "T2"
        assert AGENT_TIERS["context_compressor"] == "T3"

    def test_temperature_is_near_deterministic(self):
        assert Settings().temperature == 0.1

    def test_limits_come_from_appendix_a(self):
        limits = Limits()
        assert limits.max_directions_per_worker == 5
        assert limits.max_poc_calls == 40
        assert limits.poc_variants_per_attempt == 3
        assert limits.trace_after_attempts == 15

    def test_ablation_names_round_trip(self):
        for name in Ablation.ALL:
            config = Ablation.named(name)
            assert isinstance(config, Ablation)
        assert Ablation.named("w/o DAST").use_dast is False
        assert Ablation.named("w/o Verifier").use_verifier is False
        assert Ablation.named("w/o Direction").use_direction is False
        assert Ablation.named("w/o Global Fuzzer").use_global_fuzzer is False
        assert Ablation.named("w/o SP Fuzzer").use_sp_fuzzer is False
        assert Ablation.named("full").use_dast is True

    def test_fallback_chains_are_non_empty(self):
        tiers = Tiers()
        for tier in ("T1", "T2", "T3"):
            assert tiers.get(tier).chain()

    def test_sanitizer_info_unknown_raises(self):
        with pytest.raises(ValueError):
            sanitizer_info("nope")
