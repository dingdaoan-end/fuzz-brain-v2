# 架构

本复现如何组装，以及为什么每个接缝在现在这个位置。

```
                 ┌──────────────────────── Controller ────────────────────────┐
   target.json ──▶│  静态分析（调用图）──▶ worker 规格（F × S）──▶ worker 执行  │──▶ 报告
   delta.patch    │        │                        │                        │
                  │        └─▶ 共享 Store（SQLite：任务、SP、PoV、报告）◀────┘
                  └───────────────────────────────────────────────────────────┘
                                          │  一个 worker =
                                          ▼
        ┌────────────────── (fuzzer, sanitizer) ──────────────────┐
        │ GlobalFuzzer（线程，广度）  ‖  SP 管线（深度）            │
        │                                                         │
        │ Full-Scan : DirectionGen ─▶ PriorityScheduler(P1..P4)    │
        │                            ─▶ SPGen ─▶ Dedup ─▶ Verify   │
        │ Delta-Scan: 补丁 ▸ 改动函数 ─────────────────▶ SPGen     │
        │                                        │                │
        │                              Dedup ─▶ Verifier ─▶ PoV队列 │
        │                                          │              │
        │                              SPFuzzer ◀──┘              │
        │                                   Report Agent          │
        └─────────────────────────────────────────────────────────┘
                     │ MCP 工具面（sast / dast / utils）
                     ▼
        ┌──────── Toolbox（每个 agent 一个隔离实例）────────┐
        │ SAST:  get_function_source, get_callers, get_callees, │
        │        get_call_graph, get_reachable_functions,       │
        │        get_unreached_functions, search_code,          │
        │        get_file_content                               │
        │ DAST:  build_target, create_pov, verify_pov,          │
        │        trace_pov, get_coverage, fuzz_corpus           │
        │ Utils: compress_context, list_fuzzers, project_info   │
        └───────────────────────────────────────────────────────┘
                     │
                     ▼
        后端 runner：WSL2（gcc + ASan） | local | Docker（OSS-Fuzz 镜像）
```

## 模块地图

| 模块 | 职责 | 关键类型 |
|---|---|---|
| `config.py` | 论文的全部常量集中在一处：模型档位、限额、sanitizer、消融开关 | `Tiers`、`Limits`、`Ablation`、`Settings` |
| `models.py` | 领域模型：SP、Direction、PoV、CrashReport、报告、工作单元 | `SuspiciousPoint`、`CallGraph` |
| `store.py` | 共享状态 + 任务队列 | `Store` |
| `analysis.py` | 词法分析、函数/调用抽取、调用图、可达性、调用深度、函数指针不动点、unified diff 解析 | `CallGraphBuilder`、`Patch` |
| `fuzz.py` | runner（WSL/local/Docker）、目标构建、崩溃解析、fuzz 引擎、两层 fuzzer | `TargetBuilder`、`parse_crash`、`GlobalFuzzer`、`SPFuzzer` |
| `tools.py` | MCP 工具实现，每个 agent 一个 `Toolbox` | `Toolbox` |
| `mcp_servers.py` | 用 FastMCP 暴露同一套工具，外加一个扫描服务 | `create_project_server` |
| `llm.py` | 提供方适配、档位路由、回退链、用量统计 | `TierRouter`、`Message`、`ToolCall` |
| `prompts.py` | 附录 A 的 prompt | — |
| `agents.py` | `BaseAgent` 的 MCP 循环 + 八个 agent | `DirectionAgent` … `ContextCompressorAgent` |
| `worker.py` | 单个 (fuzzer, sanitizer) 管线；`PriorityScheduler` | `Worker` |
| `controller.py` | worker 分发、full-scan、delta-scan、结果汇总 | `Controller`、`RunSummary` |
| `cli.py` | `fb2` 入口 | — |
| `runtime/*.c` | C 侧：单输入驱动、覆盖引导引擎、函数追踪器 | — |

## 一次发现的完整数据流

1. **静态分析**抽取函数与调用，从 harness 解析出入口点，计算 `reached_by_fuzzers` 与
   `call_depth`。
2. 每个 (fuzzer, sanitizer) 创建一个 **worker**，持有过滤后的子图。
3. **Direction Generator** 把可达函数归并成业务功能。
4. **Priority Scheduler** 依 Table 2 的矩阵，把方向展开成有顺序的函数队列。
5. **SP Generator** 一次分析一个函数，调用 `create_suspicious_point`。该工具强制检查
   sanitizer 可检出的类别，以及 0.3 的分数下限。
6. **Deduplicator** 把新 SP 与同函数上已有 SP 比对，重复项走 `merge()`（合并来源、保留
   更高分）。
7. **Verifier** 判 TP 或 FP。只有可以确定的 FP 才被否决；不确定的一律放行，因为
   "PoC 失败很便宜"。
8. 通过验证的 TP 进入优先队列；每个 TP 得到一次 **PoV** 尝试：生成器代码、三个变体、
   逐 blob 验证、然后交给 SP Fuzzer。
9. 崩溃被确认后产出 **Report**：崩溃轨迹用来修正 SP 描述，写出结构化 JSON 与 Markdown
   报告。
10. 与此同时 **Global Fuzzer** 持续运行；它发现的任何崩溃都直接打包成报告（按缺陷类别、
   函数、崩溃行号去重）。

## 论文里的抽象落在哪里

| 论文抽象 | 代码 |
|---|---|
| Suspicious Point | `models.SuspiciousPoint`——严格照 Figure 3 的字段，`merge()` 实现 §3.4.3 |
| Direction | `models.Direction`——名称/入口/核心/风险，`risk_rank` 用于排序 |
| 优先级矩阵 | `worker.PriorityScheduler`——P1..P4 常量按 Table 2 命名 |
| 双层 fuzzing | `fuzz.GlobalFuzzer`（后台线程）与 `fuzz.SPFuzzer`（每个 SP） |
| MCP 工具 | `tools.Toolbox` 是实现，`mcp_servers` 是传输 |
| 三档模型 | `config.AGENT_TIERS` + `llm.TierRouter.route` |

## 为什么 Toolbox 是按 agent 隔离的

§4："Each agent instance receives an isolated MCP server (via a factory pattern) to
prevent state interference during parallel execution."

`Toolbox` 持有该 agent 的可变状态：`created_directions`、`created_sps`、`povs`、
工具调用预算、PoV 预算、`current_target_function`。两个 agent 共用一个 toolbox 会互相
污染预算与溯源信息。持久状态走 `Store`，这正是论文所说的"组件之间唯一通道"。

## 为什么引擎是 C、编排是 Python

论文的后端是 OSS-Fuzz 里的 libFuzzer；覆盖引导 fuzzer 必须与目标同进程，并且要挂
sanitizer 回调。Python 两件事都做不到。于是分工是：Python 决定**探什么**（方向、SP、
假设、预算），C 负责执行与观测的循环。

C 侧刻意做小、零依赖：

| 文件 | 职责 | 契约 |
|---|---|---|
| `fb_fuzz_driver.c` | 跑单个输入 | 提供 `main`，读文件，调用 `LLVMFuzzerTestOneInput`，报告崩溃 |
| `fb_fuzz_engine.c` | 覆盖引导 fuzzing | 提供 sanitizer 覆盖回调，变异、维护语料、写崩溃 artifact |
| `fb_trace.c` | 函数级追踪 | 提供 `__cyg_profile_func_*`，写 `E <addr>` 行供 `addr2line` 解析 |

三者都不知道 SP 或 agent 的存在，全部可替换。

## 确定性

可复现的主张要求管线不是老虎机：

* fuzz 引擎使用固定 `-seed`（默认 `0xC0FFEE`）；
* 所有影响顺序的集合都排序；
* id 是随机的，但从不参与决策；
* mock 大脑完全没有随机数——它是工具输出的纯函数；
* SQLite 通过显式 `ORDER BY` 给出稳定迭代顺序。

**但这个确定性不延伸到时间预算**：`wall clock` 决定一个 worker 跑多少轮 fuzzing，因此
同一配置多次运行仍会有差异。`docs/RESULTS.md` 的「运行间方差」一节说明了这一点，以及
它为什么使"少一个缺陷"不能当结论。
