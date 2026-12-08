"""End-to-end integration test: build a real target, run a real PoV.

These tests need the compiler/sanitizer backend, so they are skipped unless one is
reachable. They are the tests that actually prove the system works: they assert a
genuine AddressSanitizer report blaming the right function, not a mock.
"""
from __future__ import annotations

import os
import subprocess

import pytest

from fb2.config import Settings
from fb2.fuzz import Project, TargetBuilder, TargetRunner, make_runner

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(REPO, "benchmarks")


def _backend_available(settings: Settings) -> bool:
    runner = make_runner(settings)
    probe = runner.run(["gcc", "--version"], timeout=90)
    if not probe.ok:
        return False
    # The sanitizer must actually exist, not just the compiler.
    fixture = os.path.join(REPO, "_probe", ".asan_probe.c")
    os.makedirs(os.path.dirname(fixture), exist_ok=True)
    with open(fixture, "w", encoding="utf-8") as f:
        f.write("int main(void){volatile int i=5;int a[2];a[i]=1;return 0;}\n")
    out = os.path.join(REPO, "_probe", ".asan_probe")
    build = runner.run(
        ["gcc", "-fsanitize=address", "-g", runner.translate(fixture), "-o", runner.translate(out)],
        timeout=120,
    )
    if not build.ok:
        return False
    run = runner.run([runner.translate(out)], timeout=60)
    return run.returncode != 0


@pytest.fixture(scope="module")
def settings():
    s = Settings.from_env()
    s.backend = os.environ.get("FB2_TEST_BACKEND", "wsl")
    s.work_root = os.path.join(REPO, ".fb2work")
    if not _backend_available(s):
        pytest.skip(f"no working ASan toolchain via backend={s.backend}")
    return s


@pytest.fixture(scope="module")
def chunkimg():
    root = os.path.join(BENCH, "chunkimg")
    if not os.path.isdir(root):
        pytest.skip("chunkimg target missing")
    return Project.load(root)


def test_build_produces_driver_engine_and_trace(settings, chunkimg):
    builder = TargetBuilder(settings)
    artifacts = builder.build(chunkimg, chunkimg.fuzzers[0], "asan")
    assert artifacts.ok, artifacts.error
    assert artifacts.driver
    assert artifacts.engine, "coverage-guided engine failed to build"
    assert artifacts.trace, "tracing build failed"


def test_ground_truth_pov_crashes_the_named_function(settings, chunkimg):
    builder = TargetBuilder(settings)
    artifacts = builder.build(chunkimg, chunkimg.fuzzers[0], "asan")
    runner = TargetRunner(settings, make_runner(settings))
    runner.source_files = [chunkimg.abs(s) for s in chunkimg.sources]
    bug = next(b for b in chunkimg.bugs if b.id == "heap-palette-window")
    report = runner.run_input(artifacts, chunkimg.abs(bug.poc))
    assert report.crashed
    assert report.bug_type == "heap-buffer-overflow"
    assert report.top_function == bug.function
    assert report.frames, "a report without frames is not reproducible evidence"


def test_seed_input_does_not_crash(settings, chunkimg):
    builder = TargetBuilder(settings)
    artifacts = builder.build(chunkimg, chunkimg.fuzzers[0], "asan")
    runner = TargetRunner(settings, make_runner(settings))
    seed_dir = chunkimg.abs(chunkimg.fuzzers[0].seed_corpus)
    for name in sorted(os.listdir(seed_dir)):
        report = runner.run_input(artifacts, os.path.join(seed_dir, name))
        assert not report.crashed, f"seed {name} crashes: {report.summary()}"


def test_trace_reports_functions(settings, chunkimg):
    builder = TargetBuilder(settings)
    artifacts = builder.build(chunkimg, chunkimg.fuzzers[0], "asan")
    runner = TargetRunner(settings, make_runner(settings))
    seed_dir = chunkimg.abs(chunkimg.fuzzers[0].seed_corpus)
    blob = os.path.join(seed_dir, sorted(os.listdir(seed_dir))[0])
    events = runner.trace_functions(artifacts, blob)
    names = {e["function"] for e in events}
    assert "LLVMFuzzerTestOneInput" in names or "cimg_parse" in names


def test_fuzz_engine_finds_something(settings, chunkimg):
    """The engine must actually make progress: coverage, or a crashing input."""
    from fb2.fuzz import FuzzEngine

    builder = TargetBuilder(settings)
    artifacts = builder.build(chunkimg, chunkimg.fuzzers[0], "asan")
    engine = FuzzEngine(settings, make_runner(settings))
    corpus = os.path.join(artifacts.build_dir, "itest_corpus")
    os.makedirs(corpus, exist_ok=True)
    seed_dir = chunkimg.abs(chunkimg.fuzzers[0].seed_corpus)
    for name in sorted(os.listdir(seed_dir)):
        with open(os.path.join(seed_dir, name), "rb") as src:
            with open(os.path.join(corpus, name), "wb") as dst:
                dst.write(src.read())
    result = engine.run(artifacts, corpus, seconds=8, max_len=512)
    # Reaching new coverage or finding a crash are both proof the loop ran; the
    # engine aborts the process on purpose when it finds one.
    assert result.ok, f"engine round failed: {result.log[-800:]}"
    assert result.coverage > 0 or result.crashes, (
        f"engine made no progress: {result.log[-800:]}"
    )


def test_delta_pairs_are_actually_differential(settings):
    """Every delta target must crash on v2 and stay silent on v1."""
    deltas = os.path.join(BENCH, "deltas")
    if not os.path.isdir(deltas):
        pytest.skip("no delta targets")
    builder = TargetBuilder(settings)
    runner = TargetRunner(settings, make_runner(settings))
    checked = 0
    for name in sorted(os.listdir(deltas)):
        root = os.path.join(deltas, name)
        manifest = os.path.join(root, "target.json")
        if not os.path.isfile(manifest):
            continue
        project = Project.load(manifest)
        old = project.with_version("old")
        new = project.with_version("new")
        bug = project.bugs[0]
        poc = project.at_base(bug.poc)
        if not os.path.exists(poc):
            continue
        new_art = builder.build(new, new.fuzzers[0], bug.sanitizer)
        old_art = builder.build(old, old.fuzzers[0], bug.sanitizer)
        assert new_art.ok, new_art.error
        assert old_art.ok, old_art.error
        new_report = runner.run_input(new_art, poc)
        old_report = runner.run_input(old_art, poc)
        assert new_report.crashed, f"{name}: v2 does not crash on {bug.poc}"
        assert not old_report.crashed, f"{name}: v1 also crashes on {bug.poc}"
        checked += 1
    assert checked >= 1, "no delta target was exercised"
