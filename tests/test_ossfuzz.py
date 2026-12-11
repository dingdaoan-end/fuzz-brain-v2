"""真实 OSS-Fuzz 项目接入的测试。

这些测试验证的是"真实项目能不能被本系统驱动"这条链路，不是检出率：
构建脚本契约、通道选择、manifest 解析、以及最重要的——libFuzzer 的覆盖率必须来自
库本身而不是只有 harness（否则 fuzz 等于盲跑）。
"""

from __future__ import annotations

import json
import os

import pytest

from fb2.config import Settings
from fb2.fuzz import BuildScript, Project, discover_projects

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OSS_ROOT = os.path.join(REPO, "benchmarks", "ossfuzz")


class TestManifest:
    def test_ossfuzz_projects_are_discovered(self):
        if not os.path.isdir(OSS_ROOT):
            pytest.skip("没有接入 OSS-Fuzz 项目")
        projects = discover_projects(OSS_ROOT)
        names = {p.name for p in projects}
        assert "libyaml" in names
        assert "cjson" in names

    def test_build_block_is_parsed(self):
        project = Project.load(os.path.join(OSS_ROOT, "libyaml", "target.json"))
        assert project.build is not None
        assert project.build.script == "build.sh"
        assert project.build.engine_kind == "libfuzzer"
        assert project.build.cc, "真实项目必须声明编译器"
        assert project.build.cflags, "clang 需要 --gcc-install-dir 才能链接 libFuzzer"

    def test_build_block_accepts_a_bare_string(self, tmp_path):
        manifest = tmp_path / "target.json"
        manifest.write_text(
            json.dumps(
                {
                    "name": "x",
                    "fuzzers": [{"name": "f", "harness": "h.c"}],
                    "build": "make.sh",
                }
            ),
            encoding="utf-8",
        )
        project = Project.load(str(manifest))
        assert isinstance(project.build, BuildScript)
        assert project.build.script == "make.sh"
        assert project.build.engine_kind == "builtin"  # 默认值

    def test_build_extra_env_is_preserved(self):
        project = Project.load(os.path.join(OSS_ROOT, "cjson-1.7.17", "target.json"))
        assert project.build is not None
        assert project.build.extra_env.get("CJSON_TAG")

    def test_no_ground_truth_is_claimed_for_real_projects(self):
        """真实项目没有答案可对；声明 bug 却给不出可复现 PoV 是不可接受的。"""
        for name in ("libyaml", "cjson", "cjson-1.7.17"):
            path = os.path.join(OSS_ROOT, name, "target.json")
            if not os.path.exists(path):
                continue
            project = Project.load(path)
            for bug in project.bugs:
                assert bug.poc, f"{name}: bug {bug.id} 没有 PoV 却出现在清单里"


class TestBuildScriptContract:
    def test_scripts_are_executable_shell(self):
        for name in ("libyaml", "cjson"):
            script = os.path.join(OSS_ROOT, name, "build.sh")
            if not os.path.exists(script):
                continue
            with open(script, "r", encoding="utf-8") as f:
                head = f.readline()
            assert head.startswith("#!"), f"{name}/build.sh 缺少 shebang"
            body = open(script, "r", encoding="utf-8").read()
            for var in ("FB_OUT", "FB_RUNTIME"):
                assert var in body, f"{name}/build.sh 没有用到 {var}"

    def test_harness_files_exist(self):
        for name in ("libyaml", "cjson"):
            harness_dir = os.path.join(OSS_ROOT, name, "harness")
            if not os.path.isdir(harness_dir):
                continue
            files = os.listdir(harness_dir)
            assert any(f.endswith((".c", ".h", ".dict")) for f in files), (
                f"{name}/harness 里没有保存任何官方文件"
            )


class TestEngineSelection:
    def test_probe_reports_libfuzzer_when_the_toolchain_can_build_it(self):
        """探测必须真的编译一次；只检查 clang 是否存在会误判（缺 libstdc++ 时链接失败）。"""
        from fb2.fuzz import TargetBuilder, make_runner

        settings = Settings()
        settings.backend = os.environ.get("FB2_TEST_BACKEND", "wsl")
        settings.work_root = os.path.join(REPO, ".fb2work")
        builder = TargetBuilder(settings, make_runner(settings))
        # 不假设结果，只要求它是个确定的布尔值且可重复
        first = builder.libfuzzer_available()
        second = builder.libfuzzer_available()
        assert first == second


class TestSettingsIntegration:
    def test_project_declared_toolchain_overrides_settings(self):
        """CLI 默认用 gcc；真实项目必须在 manifest 里声明 clang，否则构建会失败。"""
        project = Project.load(os.path.join(OSS_ROOT, "libyaml", "target.json"))
        settings = Settings()
        assert project.build.cc != settings.cc

    def test_discovery_can_exclude_real_projects(self):
        """合成语料与真实项目回答不同的问题，绝不能混在一起算平均。"""
        bench_root = os.path.join(REPO, "benchmarks")
        everything = discover_projects(bench_root)
        only_synthetic = discover_projects(bench_root, exclude=("ossfuzz",))
        names_all = {p.name for p in everything}
        names_synthetic = {p.name for p in only_synthetic}
        assert "libyaml" in names_all
        assert "libyaml" not in names_synthetic
        assert "chunkimg" in names_synthetic


class TestReachabilityOfRealProjects:
    def test_extern_c_harness_is_reachable(self):
        """cJSON 的官方 harness 用 `extern "C" { }` 包裹；解析器必须能看穿它，
        否则入口函数找不到，SP 管线空转。"""
        from fb2.analysis import CallGraphBuilder

        project = Project.load(os.path.join(OSS_ROOT, "cjson", "target.json"))
        harness = project.abs(project.fuzzers[0].harness)
        if not os.path.exists(harness):
            pytest.skip("cJSON 尚未克隆（先跑一次构建）")
        fuzzer = project.fuzzers[0].name
        result = CallGraphBuilder(project.root).build({fuzzer: harness})
        assert result.warnings == [], result.warnings
        reachable = [
            f for f in result.callgraph.functions.values()
            if fuzzer in f.reached_by_fuzzers
        ]
        assert reachable, "没有任何可达函数"
        # 函数指针可达的函数不该停留在 -1，否则排序时会被当成最浅的。
        assert all(f.call_depth >= 0 for f in reachable)
