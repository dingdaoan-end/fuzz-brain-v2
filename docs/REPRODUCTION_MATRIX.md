# 复现对照矩阵

论文声称的每一个机制，映射到实现它的代码，以及证明它可用的证据。"证据"是一处
文件:行号、一个测试名，或一条命令及其输出。没有证据的一律不标"已复现"。

图例：**R** = 已复现，**R\*** = 已复现但有记录的替代，**N/A** = 未尝试（注明原因）。

---

## 1. 问题界定（Gap 1–3）

| 主张 | 状态 | 位置 | 证据 |
|---|---|---|---|
| Gap 1：没有可执行 PoC，LLM 报告无法验证 | R | `worker.py::_generate_povs`、`fuzz.py::TargetRunner.run_input` | `tests/test_integration.py::test_ground_truth_pov_crashes_the_named_function`；只有 `report.crashed` 为真才写报告 |
| Gap 2：SP 位于行级与函数级之间 | R | `models.py::SuspiciousPoint` | §3.2 字段逐项落地，`tests/test_models.py::test_figure3_fields_exist` |
| Gap 3：多 agent 协作处理跨函数上下文 | R | `agents.py`（8 个 agent）、`tools.py` | `tests/test_pipeline.py`；`runs/` 下的追踪日志 |

## 2. 系统设计（§3）

| 论文要素 | 小节 | 实现 | 证据 |
|---|---|---|---|
| 三阶段管线：静态分析 → agent 管线 → PoC 生成 | §3.1 | `controller.py::Controller.run` | `fb2 scan` 日志顺序为 `worker_start → direction_done → sp_gen_done → verify_done → poc_confirmed → report` |
| worker = 一个 (fuzzer, sanitizer) 对；最多 F×S 个 | §3.3.2 | `controller.py::worker_specs`、`worker.py::Worker` | `--sanitizer`/`--fuzzer` 过滤；chunkimg 起两个 worker（asan、ubsan） |
| worker 只在一个过滤后的调用子图上工作 | §3.3.2 | `worker.py::_scope` | `Toolbox.scope`；`get_reachable_functions` 只返回 `reached_by_fuzzers` 命中的函数 |
| Figure 3 的 SP 字段 | §3.2.1 | `models.py::SuspiciousPoint` | `tests/test_models.py` |
| SP 用控制流地标描述，不用行号 | §3.2.1 | `prompts.py::SP_GENERATOR_PROMPT`（"Never cite a line number"） | prompt 原文；`runs/*/summary.json` 中的 SP 描述 |
| SP 生命周期：创建 → 验证 → PoC，字段渐进填充 | §3.2.1 | `worker.py::_generate_suspicious_points`/`_verify`/`_generate_povs` | `store.py` 的 `sps.state` 列按 `created → verified → poc → confirmed` 迁移 |
| 函数元数据 + 调用边 + 每 fuzzer 可达性 | §3.3.1 | `analysis.py::CallGraphBuilder` | `fb2 analyze chunkimg` 输出；`tests/test_analysis.py` |
| `call_depth` 由入口点 BFS 得出 | §3.3.1 | `analysis.py::CallGraphBuilder._annotate_reachability` | `test_reachability_and_depth` |
| 默认用 Fuzz Introspector，接受任何等价工具 | §3.3.1 | `analysis.py::load_introspector` | 有 `introspector.json` 时读取，否则回退到词法分析器 |
| 函数指针可达性不被静态分析覆盖 | §3.3.1、§3.4.4 | `analysis.py::address_taken_targets` + `_annotate_reachability` 里的不动点迭代；`get_unreached_functions` 工具 | `test_address_taken_targets` |
| Direction = 业务功能，不是缺陷类别 | §3.4.1 | `prompts.py::DIRECTION_PROMPT`；`mock_brain.py::_cluster` | 方向名形如 "header parsing"、"chunk dispatch"，从不是 "buffer overflow" |
| 每 worker 最多 5 个方向 | §3.4.1 | `config.py::Limits.max_directions_per_worker`，在 `tools.py::_tool_create_direction` 强制 | 超出上限时工具返回错误 |
| Direction 字段：名称、入口/核心函数、风险等级与理由 | §3.4.1 | `models.py::Direction` | `test_pipeline.py::TestPriorityMatrix` 的构造数据 |
| Core Pool 与 General Pool | §3.4.2 | `worker.py::PriorityScheduler.build` | `TestPriorityMatrix::test_general_pool` |
| 以函数为中心分析（一次一个函数） | §3.4.2 | `worker.py::_generate_suspicious_points` 对每个 `ScheduledFunction` 循环 | 追踪日志里每个函数一次 `sp_generator` 运行 |
| 优先级矩阵 P1..P4（Table 2） | §3.4.2 | `worker.py::P_CORE_UNANALYZED` … `P_GENERAL_ANALYZED` | `TestPriorityMatrix`——四个格子全覆盖，另加脚注所述的二次认领情形 |
| SP Generator：高召回、感知 sanitizer、置信度区间 | §3.4.3 | `prompts.py::SP_GENERATOR_PROMPT`；`tools.py::_tool_create_suspicious_point` 拒绝 `score < 0.3` 与不匹配的类别 | `test_integer_overflow_only_visible_to_ubsan` |
| Deduplicator（T3）比对函数、类型、描述；合并来源并保留更高分 | §3.4.3 | `agents.py::SPDeduplicatorAgent`、`models.py::SuspiciousPoint.merge` | `test_merge_keeps_higher_score_and_combines_sources` |
| Verifier（T1）检查可达性、安全边界、准确性 | §3.4.4 | `prompts.py::SP_VERIFIER_PROMPT`、`agents.py::VerifierAgent` | prompt 与 §3.4.4 逐条对应 |
| Verifier 只在 100% 确定时判否；能修正就不否决 | §3.4.4 | prompt + `VerifierAgent.run` 的兜底（`pending` → `tp`） | Verifier 未给出结论时，SP 绝不被静默丢弃 |
| TP 优先队列按重要性/分数排序 | §3.4.4 | `worker.py::_verify` 按 `(-score, -call_depth)` 排序 | 代码 |
| 判为 FP 的 SP 仍作为种子喂给 Global Fuzzer | §3.6 | `worker.py::_seed_from_fp`、`fuzz.py::GlobalFuzzer.add_fp_seeds` | 日志行 `seeded N inputs from false positives` |
| PoV Generator 写的是**生成器代码**，产出 3 个变体 | §3.4.5 | `prompts.py::POC_GENERATOR_PROMPT`；`tools.py::_tool_create_pov` 在子进程里执行 `generate(variant)` | `tests/test_fuzz.py`；blob 目录位于 `.fb2work/.../pov/` |
| 每个 blob 单独验证；失败者进入 SP 语料 | §3.4.5 | `tools.py::_tool_verify_pov`、`_tool_fuzz_corpus` | 追踪日志先逐 blob `verify_pov`，再 `fuzz_corpus` |
| 最多 40 次 `create_pov`，第 15 次后可用追踪 | §3.4.5 | `config.py::Limits`，在 `_tool_create_pov` 强制；`begin_pov_task` 让预算按 SP 计 | `test_limits_come_from_appendix_a` |
| 同一 SP 被多个 fuzzer 触达时各自独立尝试 | §3.4.5 | 每个 worker 有自己的 `Toolbox` 与 PoV 预算 | 每个 fuzzer 一个 `WorkerSpec` |
| Report Agent 依据崩溃轨迹修正 SP，输出结构化 JSON + Markdown | §3.4.5 | `agents.py::ReportAgent`、`models.py::VulnerabilityReport.to_markdown` | `runs/*/[function]-[id].md` |
| Delta-Scan：改动函数取代方向；保留 commit message | §3.5 | `controller.py::delta_scope`、`analysis.py::parse_unified_diff`、`format_diff_context` | `fb2 scan benchmarks/deltas/rowlen --mode delta` → `delta_scope: 2 changed function(s)`；`test_commit_message_preserved` |
| 双层 fuzzing：Global（广度）+ SP（深度） | §3.6 | `fuzz.py::GlobalFuzzer`、`fuzz.py::SPFuzzer`、`worker.py::start_global_fuzzer` | 两者都出现在运行日志；"后台 fuzzing 发现的崩溃直接打包为报告"在 `_record_global_crash` 实现 |
| "fuzzer 变异的同时 LLM 在思考"（后台模式） | §3.6 | Global fuzzer 独立线程运行，SP 管线同时工作 | `worker.py` 中的线程 `gf-<worker>` |

## 3. 实现（§4）

| 主张 | 状态 | 位置 | 证据 |
|---|---|---|---|
| Python 实现，分布式 worker | R | `worker.py`、`controller.py --jobs` | `Controller.run` 里的 `ThreadPoolExecutor` |
| Redis 队列做任务分发 | R\* | `store.py::Store.enqueue/claim/complete` | SQLite 支撑的队列，原子领任务；接缝相同，传输介质不同 |
| MongoDB 存任务状态、SP、报告 | R\* | `store.py` 的 `sps`/`reports`/`tasks`/`directions` 表 | 文档形状相同，存储换成 SQLite |
| 独立 Analyzer Server 通过 RPC 提供调用图 | R\* | `analysis.py` 由控制器在同进程调用，并经 `mcp_servers.py` 暴露为 MCP | `create_project_server` 导出 `get_function_source`/`get_callers`/… |
| 所有 agent 继承同一个实现 MCP 工具循环的 `BaseAgent` | R | `agents.py::BaseAgent.run` | 循环：请求 → 工具调用 → 执行 → 回灌 → 直至模型停止 |
| 每个 agent 实例拿到隔离的 MCP server（工厂模式） | R | `Worker` 各建一个 `Toolbox`；`Toolbox` 只持有自身实例的 `created_sps` | 同一次运行的两个 worker 从不共享 toolbox |
| 三档模型 T1/T2/T3，带回退链 | R | `config.py::Tiers`、`llm.py::TierRouter.chat` | `test_tier_assignment_matches_table1`；对 `tier.chain()` 的循环 |
| 温度 0.1 | R | `config.py::Settings.temperature` | `test_temperature_is_near_deterministic` |
| libFuzzer + sanitizer 插桩 | R\* | `runtime/fb_fuzz_engine.c`、`fuzz.py::FuzzEngine` | 自研覆盖引导引擎，使用 `-fsanitize-coverage=trace-pc,trace-cmp`；有 clang 时自动改用 libFuzzer。`TargetBuilder.check_sanitizer` 会探测工具链并报告 GCC 没有 MSan，而不是让 gcc 深处报错 |
| 实时监控 token、时间、工具调用 | R | `llm.py::Usage`、`store.py::events`、`WorkerResult` | `summary.json` 的 `usage`、`workers[].elapsed_seconds` |
| 系统本身可作为 MCP 工具被调用 | R | `mcp_servers.py::create_scan_server` | `fb2 serve-mcp` |

## 4. Agent prompt（附录 A）

| 图 | 状态 | 位置 |
|---|---|---|
| 12 — Direction Generator | R | `prompts.py::DIRECTION_PROMPT`（节选中的每一句保留原文；扩写处已标注） |
| 13 — SP Generator | R | `prompts.py::SP_GENERATOR_PROMPT` |
| 14 — SP Verifier | R | `prompts.py::SP_VERIFIER_PROMPT` |
| 15 — PoV Generator | R | `prompts.py::POC_GENERATOR_PROMPT` |
| Report / Seed / Dedup / Compressor 四个 prompt | R\* | 依 §3.4.3、§3.4.5、§3.6 重建——论文并未印出 |

## 5. 评估（§5）

| 主张 | 状态 | 说明 |
|---|---|---|
| AFC 数据集：40 个 C/C++ 题目，20 full + 20 delta | **N/A** | AIxCC Final Challenge 数据未公开；替代语料（`AFC-L`，`benchmarks/`）覆盖了同样的缺陷类别与难度轴 |
| 36/40 检出、29 个零日、$1,785.60、526M token | **N/A** | 无数据集无法复现；本仓库报告 AFC-L 数字并明确标注 |
| 基线：六支 AIxCC 队伍 + Claude Code | **N/A** | 无法获得这些队伍的系统 |
| RQ1 方法（逐题检出、耗时） | R | `scripts/evaluate.py` |
| RQ2 困难案例分析（深调用链、掩盖、多字段 PoV） | R\* | `benchmarks/tlsleap`、`bitconf`、`stmask` 分别实现论文点名的三条难度轴 |
| RQ3 消融：full / w/o DAST / w/o Verifier / w/o Direction / w/o Global / w/o SP | R | `config.py::Ablation`、`fb2 ablate`、`scripts/evaluate.py --ablate` |
| §5.2 的 `By` 列：每个缺陷由哪一层发现（G=Global，S=SP Fuzzer） | R | `scripts/evaluate.py::summarise` → `by_discovery` | full 运行：**3 个由 G、5 个由 S**；`w/o DAST` 与 `w/o SP Fuzzer` 各为 7 个由 G、**0 个由 S**——见 `docs/RESULTS.md` |
| RQ4 在 OSS-Fuzz 项目上挖零日 | **R\*（接入并实测，未复现零日）** | 两个真实上游项目（libyaml、cJSON）已接入并用官方 harness 跑通完整管线，引擎为真实 libFuzzer。**没有发现新漏洞**，且不声称有——见 `DEVIATIONS.md` D11 与 `benchmarks/ossfuzz/README.md` |
| 用真实上游代码 + 官方 harness 构建（而非散文件） | R | `fuzz.py::BuildScript`、`benchmarks/ossfuzz/*/build.sh`、`scripts/ossfuzz.py` | `tests/test_ossfuzz.py`；libyaml 覆盖从 4 涨到 1486（库插桩前后） |
| 真实 libFuzzer（`-fsanitize=fuzzer`） | R | `TargetBuilder.libfuzzer_available` + `FuzzEngine.run` 的 libFuzzer 参数分支 | `runs/ossfuzz/*.json` 的 `engine_kind: libfuzzer` 与 `iters`/`peak_cov` |

## 6. 刻意不做的主张

* 不与 Table 3、Figure 7、Figure 9、Figure 10 做任何数值比较。
* 不声称 `mock` 提供方是 LLM。它是确定性分析器，见 `DEVIATIONS.md`。
* 不声称与真实模型结果一致。只有**接口**一致，因此真模型可以零改动接入管线。
