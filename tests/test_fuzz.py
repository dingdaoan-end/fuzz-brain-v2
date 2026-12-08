"""Tests for the DAST layer: path translation, crash parsing, project loading."""
from __future__ import annotations

import os

import pytest

from fb2.fuzz import Project, discover_projects, parse_crash, win_to_wsl


ASAN_HEAP = """
==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010
WRITE of size 3 at 0x602000000010 thread T0
    #0 0x7f8bc4328d2c in memcpy ../../../../src/libsanitizer/sanitizer_common/sanitizer_common_interceptors_memintrinsics.inc:117
    #1 0x63393e4e09f9 in palette_store /mnt/d/some dir/benchmarks/chunkimg/src/chunkimg.c:50
    #2 0x63393e4e10e2 in decode_palette /mnt/d/some dir/benchmarks/chunkimg/src/chunkimg.c:77
    #3 0x63393e4e096b in LLVMFuzzerTestOneInput /mnt/d/some dir/benchmarks/chunkimg/harness/f.c:14
SUMMARY: AddressSanitizer: heap-buffer-overflow /mnt/d/x/chunkimg.c:50 in palette_store
"""

UBSAN_NODEREF = """
/mnt/d/a b/src/x.c:140:9: runtime error: member access within null pointer of type 'struct ev'
    #0 0x55d0 in render_field /mnt/d/a b/src/x.c:140
    #1 0x55d1 in main /mnt/d/a b/runtime/fb_fuzz_driver.c:97
"""

UBSAN_NO_FRAMES = """
/mnt/d/a b/src/x.c:136:19: runtime error: division by zero
"""

DOUBLE_FREE = """
==7==ERROR: AddressSanitizer: attempting double-free on 0x602000000010 in thread T0:
    #0 0x7f79 in free ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:51
    #1 0x5555 in bufpack_release /mnt/d/x/bufpack.c:228
"""

SEGV_NULL = """
==9==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000 (pc 0x1 bp 0x2 sp 0x3 T0)
    #0 0x4000 in deref_field /mnt/d/x/metaread.c:140
"""


class TestPathTranslation:
    def test_drive_letter(self):
        assert win_to_wsl(r"D:\clone\x") == "/mnt/d/clone/x"

    def test_spaces_survive(self):
        assert win_to_wsl(r"D:\clone\fuzzing brain\a.c") == "/mnt/d/clone/fuzzing brain/a.c"

    def test_lowercase_drive(self):
        assert win_to_wsl(r"C:\Users\a") == "/mnt/c/Users/a"

    def test_posix_path_is_idempotent(self):
        assert win_to_wsl("/mnt/d/x") == "/mnt/d/x"


class TestCrashParsing:
    def test_no_output_is_not_a_crash(self):
        report = parse_crash("", 0)
        assert not report.crashed

    def test_asan_type_and_interceptor_skipping(self):
        # The report's #0 is the sanitizer's own memcpy interceptor; the frame to
        # blame is the first project frame, which must be resolution-driven.
        report = parse_crash(ASAN_HEAP, 1, source_files=["/mnt/d/x/src/chunkimg.c"])
        assert report.crashed
        assert report.sanitizer == "asan"
        assert report.bug_type == "heap-buffer-overflow"
        assert report.top_function == "palette_store"
        assert report.top_line == 50

    def test_paths_with_spaces_are_parsed_whole(self):
        report = parse_crash(ASAN_HEAP, 1, source_files=["/mnt/d/x/src/chunkimg.c"])
        assert report.frames[1]["file"].endswith("chunkimg.c")
        assert "some dir" in report.frames[1]["file"]

    def test_without_source_hint_falls_back_to_first_non_runtime_frame(self):
        report = parse_crash(ASAN_HEAP, 1)
        assert report.top_function in ("palette_store", "memcpy")

    def test_ubsan_null_deref(self):
        report = parse_crash(UBSAN_NODEREF, 1)
        assert report.sanitizer == "ubsan"
        assert report.bug_type == "null-pointer-dereference"
        assert report.top_function == "render_field"

    def test_ubsan_without_frames_keeps_file_and_line(self):
        report = parse_crash(UBSAN_NO_FRAMES, 1)
        assert report.sanitizer == "ubsan"
        assert report.bug_type == "divide-by-zero"
        assert report.top_line == 136
        assert report.top_file.endswith("x.c")

    def test_double_free_normalised(self):
        report = parse_crash(DOUBLE_FREE, 1, source_files=["/mnt/d/x/bufpack.c"])
        assert report.bug_type == "double-free"
        assert report.top_function == "bufpack_release"

    def test_null_segv_normalised(self):
        report = parse_crash(SEGV_NULL, 1)
        assert report.bug_type == "null-pointer-dereference"
        assert report.top_function == "deref_field"

    def test_timed_out_is_reported_but_not_a_crash(self):
        report = parse_crash("", 124)
        assert report.timed_out
        assert not report.crashed


class TestProjectManifest:
    def test_chunkimg_manifest_loads(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        root = os.path.join(here, "benchmarks", "chunkimg")
        if not os.path.isdir(root):
            pytest.skip("chunkimg not present")
        project = Project.load(root)
        assert project.name == "chunkimg"
        assert project.fuzzers[0].harness.endswith("chunkimg_read_fuzzer.c")
        assert {b.sanitizer for b in project.bugs} <= set(project.sanitizers)

    def test_missing_manifest_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            Project.load(str(tmp_path))

    def test_discover_finds_every_target(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        projects = discover_projects(os.path.join(here, "benchmarks"))
        names = {p.name for p in projects}
        assert "chunkimg" in names
        assert len(projects) >= 9

    def test_delta_project_version_switch(self, tmp_path):
        import json

        (tmp_path / "v1").mkdir()
        (tmp_path / "v2").mkdir()
        (tmp_path / "target.json").write_text(
            json.dumps(
                {
                    "name": "d",
                    "kind": "delta",
                    "versions": {"old": "v1", "new": "v2"},
                    "sources": ["src/x.c"],
                    "fuzzers": [{"name": "f", "harness": "harness/f.c"}],
                    "bugs": [],
                }
            ),
            encoding="utf-8",
        )
        project = Project.load(str(tmp_path))
        assert project.root == str(tmp_path)
        assert project.with_version("new").root == str(tmp_path / "v2")
        assert project.delta_patch_path().endswith("delta.patch")
