"""Tests for the C static analysis layer (§3.3.1) and diff parsing (§3.5)."""
from __future__ import annotations

import os
import textwrap

import pytest

from fb2.analysis import (
    CallGraphBuilder,
    address_taken_targets,
    extract_calls,
    format_diff_context,
    functions_touched_by_patch,
    iter_source_files,
    parse_functions,
    parse_unified_diff,
    strip_comments_and_strings,
    tokenize,
)


SAMPLE = textwrap.dedent(
    """
    #include <string.h>

    /* a comment with a brace { that must not count */
    static int helper(int n) {
        char buf[4];
        for (int i = 0; i < n; i++) buf[i] = 0;   // brace } in a comment
        return n;
    }

    int target(const char *data, int len) {
        if (!data) return -1;
        helper(len);
        return (int)strlen(data);
    }
    """
)


class TestMasking:
    def test_comments_and_strings_are_blanked_preserving_offsets(self):
        src = 'a /* x */ b "s" c // y\n'
        masked = strip_comments_and_strings(src)
        assert len(masked) == len(src)
        assert "x" not in masked
        assert "s" not in masked
        assert masked.count("\n") == src.count("\n")

    def test_escaped_quotes_do_not_end_the_literal(self):
        src = r'x = "a\"b"; y = 1;'
        masked = strip_comments_and_strings(src)
        assert "y = 1;" in masked


class TestParsing:
    def test_finds_both_functions(self):
        funcs = parse_functions("x.c", "x.c", SAMPLE)
        names = {f.name for f in funcs}
        assert names == {"helper", "target"}

    def test_line_spans_are_sane(self):
        funcs = {f.name: f for f in parse_functions("x.c", "x.c", SAMPLE)}
        helper = funcs["helper"]
        assert helper.start_line < helper.end_line
        assert "char buf[4]" in helper.source

    def test_static_is_detected(self):
        funcs = {f.name: f for f in parse_functions("x.c", "x.c", SAMPLE)}
        assert funcs["helper"].is_static is True
        assert funcs["target"].is_static is False

    def test_struct_definitions_are_not_functions(self):
        src = "struct point { int x; int y; };\nint f(void) { return 0; }\n"
        funcs = parse_functions("x.c", "x.c", src)
        assert [f.name for f in funcs] == ["f"]

    def test_initialiser_blocks_are_not_functions(self):
        src = "int table[] = {1, 2, 3};\nint g(void) { return table[0]; }\n"
        assert [f.name for f in parse_functions("x.c", "x.c", src)] == ["g"]

    def test_signature_has_no_body(self):
        funcs = {f.name: f for f in parse_functions("x.c", "x.c", SAMPLE)}
        assert "{" not in funcs["target"].signature
        assert "target" in funcs["target"].signature

    def test_typedef_function_pointer_is_not_a_definition(self):
        src = "typedef int (*cb)(int);\nint h(void) { return 1; }\n"
        assert [f.name for f in parse_functions("x.c", "x.c", src)] == ["h"]

    def test_extern_c_block_does_not_hide_functions(self):
        """C++-compatible headers wrap everything in `extern "C" { }`.

        Left in place, the wrapper puts every definition at brace depth 1 and a
        depth-0 parser finds nothing — which silently made the cJSON harness
        unreachable (1129 functions found, 0 reachable).
        """
        src = textwrap.dedent(
            """
            #ifdef __cplusplus
            extern "C" {
            #endif

            int inner(int x) { return x + 1; }
            static int helper(int y) { return inner(y); }

            #ifdef __cplusplus
            }
            #endif
            """
        )
        names = {f.name for f in parse_functions("x.c", "x.c", src)}
        assert names == {"inner", "helper"}

    def test_extern_declaration_without_a_block_is_untouched(self):
        src = "extern int g(void);\nint h(void) { return g(); }\n"
        assert [f.name for f in parse_functions("x.c", "x.c", src)] == ["h"]


class TestCalls:
    def test_direct_calls_exclude_keywords(self):
        funcs = {f.name: f for f in parse_functions("x.c", "x.c", SAMPLE)}
        direct, _ = extract_calls(funcs["target"].body_tokens)
        assert "helper" in direct
        assert "strlen" in direct
        assert "if" not in direct
        assert "return" not in direct

    def test_indirect_calls_are_separated(self):
        src = "int f(struct ops *o, int v) { return o->read(v); }\n"
        funcs = parse_functions("x.c", "x.c", src)
        direct, indirect = extract_calls(funcs[0].body_tokens)
        assert "read" in indirect
        assert "read" not in direct

    def test_address_taken_targets(self):
        src = """
        int handler_a(int x) { return x; }
        struct ops { int (*fn)(int); };
        struct ops table = { .fn = handler_a };
        int run(struct ops *o, int v) { o->fn = handler_a; return o->fn(v); }
        """
        funcs = {f.name: f for f in parse_functions("x.c", "x.c", src)}
        known = {"handler_a", "run"}
        taken = address_taken_targets(funcs["run"].body_tokens, known)
        assert "handler_a" in taken


class TestCallGraphBuilder:
    def _project(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "lib.c").write_text(SAMPLE, encoding="utf-8")
        (tmp_path / "harness").mkdir()
        (tmp_path / "harness" / "f.c").write_text(
            textwrap.dedent(
                """
                int target(const char *data, int len);
                int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) {
                    return target((const char *)d, (int)n);
                }
                """
            ),
            encoding="utf-8",
        )
        return tmp_path

    def test_reachability_and_depth(self, tmp_path):
        root = self._project(tmp_path)
        result = CallGraphBuilder(str(root)).build(
            {"fz": str(root / "harness" / "f.c")}
        )
        cg = result.callgraph
        harness = cg.function_by_name("LLVMFuzzerTestOneInput")
        target = cg.function_by_name("target")
        helper = cg.function_by_name("helper")
        assert harness.call_depth == 0
        assert target.call_depth == 0  # also listed as an entry root
        assert helper.call_depth == 1
        assert "fz" in helper.reached_by_fuzzers

    def test_no_warnings_for_a_clean_project(self, tmp_path):
        root = self._project(tmp_path)
        result = CallGraphBuilder(str(root)).build({"fz": str(root / "harness" / "f.c")})
        assert result.warnings == []

    def test_missing_harness_entry_warns(self, tmp_path):
        root = self._project(tmp_path)
        (root / "harness" / "f.c").write_text("int other(void){return 0;}\n", encoding="utf-8")
        result = CallGraphBuilder(str(root)).build({"fz": str(root / "harness" / "f.c")})
        assert any("LLVMFuzzerTestOneInput" in w for w in result.warnings)

    def test_chunkimg_benchmark_reachability(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        root = os.path.join(here, "benchmarks", "chunkimg")
        if not os.path.isdir(root):
            pytest.skip("chunkimg benchmark not present")
        result = CallGraphBuilder(root).build(
            {"chunkimg_read_fuzzer": os.path.join(root, "harness", "chunkimg_read_fuzzer.c")}
        )
        cg = result.callgraph
        store = cg.function_by_name("palette_store")
        assert store is not None
        assert store.call_depth >= 4
        path = cg.path_between(
            cg.function_by_name("LLVMFuzzerTestOneInput").key(), store.key()
        )
        names = [cg.functions[k].name for k in path]
        assert names[0] == "LLVMFuzzerTestOneInput"
        assert names[-1] == "palette_store"
        assert "decode_palette" in names


class TestDiff:
    PATCH = textwrap.dedent(
        """\
        Subject: [PATCH] widen the header length field

        --- a/src/x.c
        +++ b/src/x.c
        @@ -10,7 +10,7 @@ int decode(void) {
             total = hdr->len;
        -    copy(dst, src, total);
        +    copy(dst, src, total + 3);
             return 0;
        }
        """
    )

    def test_commit_message_preserved(self):
        patch = parse_unified_diff(self.PATCH)
        assert "widen the header length field" in patch.commit_message

    def test_hunk_lines_captured(self):
        patch = parse_unified_diff(self.PATCH)
        assert len(patch.files) == 1
        fd = patch.files[0]
        assert fd.path == "src/x.c"
        assert len(fd.hunks) == 1
        assert "+    copy(dst, src, total + 3);" in fd.hunks[0].lines

    def test_added_and_removed(self):
        fd = parse_unified_diff(self.PATCH).files[0]
        assert fd.hunks[0].added == ["    copy(dst, src, total + 3);"]
        assert fd.hunks[0].removed == ["    copy(dst, src, total);"]

    def test_functions_touched(self):
        cg = CallGraphBuilder.__new__(CallGraphBuilder)
        from fb2.models import CallGraph, FunctionInfo

        graph = CallGraph()
        graph.add_function(
            FunctionInfo(name="decode", file="src/x.c", start_line=8, end_line=20, source="")
        )
        graph.add_function(
            FunctionInfo(name="other", file="src/x.c", start_line=40, end_line=60, source="")
        )
        patch = parse_unified_diff(self.PATCH)
        touched = functions_touched_by_patch(graph, patch)
        assert [t[0].name for t in touched] == ["decode"]

    def test_format_context_mentions_commit_and_hunk(self):
        text = format_diff_context(parse_unified_diff(self.PATCH))
        assert "widen the header length field" in text
        assert "@@" in text


class TestSourceWalk:
    def test_skips_build_and_seed_dirs(self, tmp_path):
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "a.c").write_text("int a(void){return 0;}")
        (tmp_path / "build").mkdir()
        (tmp_path / "build" / "b.c").write_text("int b(void){return 0;}")
        (tmp_path / "seeds").mkdir()
        (tmp_path / "seeds" / "c.c").write_text("int c(void){return 0;}")
        files = [os.path.basename(p) for p in iter_source_files(str(tmp_path))]
        assert "a.c" in files
        assert "b.c" not in files
        assert "c.c" not in files
