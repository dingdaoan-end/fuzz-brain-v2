# 复现规划 —— FuzzingBrain V2

目标论文：**FuzzingBrain V2: A Multi-Agent LLM System for Automated Vulnerability
Discovery and Reproduction** —— arXiv:2605.21779v1（2026 年 5 月 20 日），Sheng、Chen、
Xu、Zhu、Huang（Texas A&M）。本地副本：`paper/fuzzingbrain-v2.pdf`，抽出的文本
`paper/fuzzingbrain-v2.txt`。

---

## 1. 这里说的"复现"是什么意思

论文没有附带 artifact、没有开源代码，AIxCC 2025 Final Challenge（AFC）数据集属于赛事
内部资料。因此逐字重跑 Table 3（36/40、$1,785.60）是不可能达到的目标。复现被界定为：

| 层级 | 含义 | 本仓库的目标 |
|---|---|---|
| **L1 — 机制** | §3/§4 的每个架构机制都存在，且按描述接线 | 8 个 agent、SP 生命周期、四级优先矩阵、双层 fuzzing、worker 分发、full/delta 两种扫描、MCP 工具 |
| **L2 — 可执行** | 系统能端到端跑起来，并产出 fuzzer 可复现的崩溃 | 在 WSL2 里用真实的 `gcc -fsanitize=address` 构建并真实回放崩溃 |
| **L3 — 行为** | 实测行为复现论文的**定性**结论 | 在替代语料上做 RQ1/RQ3 式消融（DAST、Verifier、Direction、Global/SP Fuzzer） |
| **L4 — 数值** | 论文的确切数字 | **不做此主张**；AFC 不可得。数字在 `AFC-L`（本地替代语料）上报告并如此标注 |

无法复现的部分写进 `docs/DEVIATIONS.md`，而不是粉饰过去。

## 2. 环境探测结果（实测，不是假设）

| 事实 | 值 | 影响 |
|---|---|---|
| 主机 | Windows 11，DSH harness | — |
| **WSL2 Ubuntu 26.04** | 存在 | **主运行时** |
| WSL gcc | 15.2.0，`-fsanitize=address` **可用**（已验证：堆/栈越界会 abort） | 真实 ASan 崩溃检测 |
| WSL clang / libFuzzer | **不存在**，`apt` 需要 sudo 密码，WSL 出网不稳定 | 自研覆盖引导引擎 |
| WSL gcc 覆盖插桩 | `-fsanitize-coverage=trace-pc` + `trace-cmp` **可用**（已验证） | 无需 clang 即可做 AFL 式边覆盖 |
| Docker daemon | **未运行**（没有 Linux engine） | OSS-Fuzz-in-Docker 路径只写文档，不作为默认 |
| FastMCP | 4.2.7，WSL venv 与 DSH 自带 Python 里都有 | 忠实 MCP，另带一个用于测试的内存传输 |
| LLM API key | 环境里**没有** | 提供方抽象 + 确定性离线大脑 |
| Windows gcc 8.1 | 无 ASan（链接期 `cannot find -lasan`） | 绝不用它构建目标；`check_sanitizer` 会提前拦住并给出清晰提示 |

一个接口下有两个引擎：`builtin`（gcc `trace-pc` + 自研变异器，默认）与 `libfuzzer`
（检测到 clang 时自动启用，例如在 Docker 镜像里）。因此同一份代码在 Linux/OSS-Fuzz
主机上仍是忠实的。

## 3. 架构 → 实现映射

```
                       ┌─────────────── Controller ───────────────┐
  OSS-Fuzz 项目 ──────▶ │ 静态分析 ─▶ 任务队列 ─▶ N 个 worker      │ ──▶ 报告 + PoV
                       └──────────────────────────────────────────┘
                                                     │
      worker = (fuzzer, sanitizer)  ── 过滤后的调用子图
        ├─ full-scan : DirectionGen ─▶ 优先矩阵 ─▶ SPGen ─▶ 去重 ─▶ Verifier ─▶ PoVGen ─▶ Report
        └─ delta-scan: 改动函数 ───────────────────▶ (同一条 SP 尾部)
        后台：GlobalFuzzer（种子来自方向 + 误报）  ‖  SPFuzzer（每个 SP）
        工具：MCP servers sast / dast / utils
```

| 论文要素 | 模块 | 说明 |
|---|---|---|
| §3.1 三阶段管线 | `controller.py` | 静态 → agent → PoC |
| §3.2 SP 结构与三阶段生命周期 | `models.py::SuspiciousPoint` | 严格照 Fig. 3 字段，渐进填充 |
| §3.3.1 调用图、`reached_by_fuzzers`、BFS `call_depth` | `analysis.py` | 另加函数指针模式识别 |
| §3.3.2 F×S worker 分发 | `controller.py`、`worker.py` | 每 worker 一个过滤子图 |
| §3.4.1 Direction（每 worker ≤5） | `agents.py::DirectionAgent` | 按业务逻辑分组，不按缺陷类别 |
| §3.4.2 优先矩阵 P1–P4 | `worker.py::PriorityScheduler` | Core/General × 未分析/已分析 |
| §3.4.3 SP 生成 + 去重（合并、保留更高分） | `agents.py`、`models.py` | T2 生成、T3 去重 |
| §3.4.4 Verifier：可达性 / 边界 / 准确性；只在 100% 确定时判 FP | `agents.py::VerifierAgent` | 产出 TP 优先队列 |
| §3.4.5 PoV 生成：Python 生成器 → 3 个变体；15 次后可 trace；最多 40 次 | `agents.py::PoCAgent` | 契约是生成器代码，不是裸字节 |
| §3.4.5 报告 + 结构化 JSON | `report.py` 职责在 `agents.py::ReportAgent` + `models.py` | 用崩溃轨迹修正 SP |
| §3.5 Delta-scan | `controller.py::delta_scope` | 保留 commit message 以传达意图 |
| §3.6 双层 fuzzing | `fuzz.py` | Global（广度）‖ SP（深度） |
| §4 Redis 队列 / Mongo 存储 / analyzer RPC / BaseAgent 循环 / 每 agent 隔离 MCP / 三档模型 + 回退 / T=0.1 | `store.py`、`agents.py`、`llm.py`、`mcp_servers.py`、`config.py` | 本地等价实现，接缝相同 |
| 附录 A 的 prompt（Fig. 12–15） | `prompts.py` | **完整展开**，节选处已补全 |

模型档位严格照 Table 1（T1 推理 / T2 主力 / T3 工具），带每档回退链与 `temperature=0.1`。

## 4. `mock` 大脑（以及它为什么不算作弊）

本环境没有任何模型凭据。与其交付一个跑不起来的系统，`llm.py` 定义了单一
`LLMClient` 协议与四个提供方：

* `anthropic` / `openai_compat`（覆盖 OpenAI、DeepSeek、vLLM、Ollama）——真实路径；
* `mock` —— 一个**确定性的规则分析器**，使用**完全相同**的工具调用协议：它通过 SAST
  MCP 工具查询，按同一 schema 产出 SP，并按同一契约编写 PoV 生成器代码。

mock 不是"预期答案的固定装置"：它从收到的工具结果里推理（解析取回的函数体以寻找未加
约束的长度流，读取 harness 以了解输入文法）。它存在的理由是让管线可执行、可测试、
在 CI 里稳定，并证明**架构**才是承载检出能力的东西。`--llm anthropic` 换入真实模型，
其余不动。`docs/DEVIATIONS.md` 记录：本仓库所有头条数字都是 `mock` 大脑的数字。

## 5. 基准：`AFC-L`（替代数据集）

`benchmarks/` 下每个目标一个目录，是 AFC 的结构性替身：

```jsonc
// benchmarks/<target>/target.json
{ "name": "...", "language": "c",
  "fuzzers": [{ "name": "...", "harness": "harness/x_fuzzer.c", "seed_corpus": "seeds" }],
  "sanitizers": ["asan","ubsan"],
  "bugs": [{ "id":"...", "fuzzer":"...", "sanitizer":"asan",
             "vuln_type":"heap-buffer-overflow", "file":"src/x.c", "function":"decode_body",
             "hard": true, "difficulty_reason":"...", "depth": 6,
             "delta_only": false }] }
```

语料的设计目标，对齐 AFC 的难度画像：

* 缺陷类别：堆/栈/全局越界、UAF、double-free、NPD、格式化字符串（ASan）；整数溢出、
  除零（UBSan）；未初始化读（MSan，本工具链不可用，见 DEVIATIONS D10）；
* **困难**目标的缺陷被 magic 值、校验和/长度表、多字段头、或 ≥5 的调用深度挡住，使得纯
  覆盖引导 fuzzing 很可能卡住，而 SP 管线有机会；
* 每个目标至少有一处**误报陷阱**（看着危险、其实有保护的写法），用来检验 Verifier
  "只在 100% 确定时判否"的纪律；
* `delta/` 下有成对补丁，供 Delta-scan 使用真实输入。

最初计划 12 个目标 / 约 20 道题；实际建成并验证的是 **11 个目标 / 13 处缺陷**——9 个
full-scan 加 2 组 delta 配对。这个差额是刻意的：九个目标里有三个是困难题，各自需要特定
条件组合才能触发（`tlsleap` 五个字段、`bitconf` 位碰撞加校验和、`stmask` 掩盖诱饵），
再堆同类难度对消融没有新增信息。每个目标必须 (a) 在 ASan+UBSan 下零警告编译，
(b) 有能证明崩溃在指定函数的 ground truth PoV——两者都由 `fb2 selftest` 检查，且现在
还会断言每对 delta 的 PoV 崩 `v2`、对 `v1` 无害。

## 6. 构建阶段

1. **P0 规划 + 骨架** —— 本文档、目录布局、`pyproject`。
2. **P1 基础设施** —— `config`、`models`、`store`（SQLite 状态 + 任务队列）、`analysis`
   （C 词法器、函数/调用抽取、调用图、可达性、深度、函数指针启发式）。
3. **P2 工具** —— SAST/DAST/Utils 三个 MCP server，工具名严格取自附录 A；工具注册表与
   JSON schema；FastMCP stdio 传输 + 内存传输。
4. **P3 大脑** —— `llm.py` 档位路由/回退 + 提供方；`prompts.py` 完整附录 A prompt；
   `BaseAgent` 的 MCP 工具循环；8 个 agent。
5. **P4 Fuzzing** —— sanitizer 构建、崩溃解析、覆盖引导引擎、语料管理、GlobalFuzzer、
   SPFuzzer（验证 + 后台模式）。
6. **P5 管线** —— 优先级调度器、worker、controller（worker 分发、full-scan、delta-scan）、
   报告生成。
7. **P6 基准** —— `AFC-L` 语料 + ground truth PoV。
8. **P7 验证** —— 单元测试、复现真实 ASan 崩溃的端到端扫描、消融运行器（`full`、
   `w/o DAST`、`w/o Verifier`、`w/o Direction`、`w/o Global`、`w/o SP`）。
9. **P8 文档** —— `ARCHITECTURE.md`、`REPRODUCTION_MATRIX.md`（论文主张 → 代码 → 证据）、
   `DEVIATIONS.md`、`RESULTS.md`、`README.md`。

## 7. 验收门禁

一个阶段不算完成，除非下面这些通过——不接受"看起来对"：

| 门禁 | 检查 |
|---|---|
| G1 | `pytest` 全绿：模型、解析器、调用图、优先矩阵、去重合并、崩溃解析、PoV 生成器沙箱、队列、小目标上的端到端 |
| G2 | 每个基准目标在 `-fsanitize=address` 下零警告编译 |
| G3 | 每个 ground truth PoV 崩溃在**正确**的函数上（对 sanitizer 栈轨迹断言），而不只是"某处崩溃" |
| G4 | 用 mock 大脑跑一次完整 `fb2 scan`，至少有 1 个缺陷达到 `is_real=true`，且产出的 PoV 可确定性回放 |
| G5 | 消融跑出六种配置的对照表，且排序与论文的结论一致（无 DAST、无 SP Fuzzer 退化最重） |
| G6 | `is_real=false` 的路径也要被走到——一个假 SP 必须死在 PoV 生成阶段，证明没有确认捷径 |

## 8. 已知风险

| 风险 | 缓解 |
|---|---|
| WSL 路径含空格 | 从不把路径字符串拼进 shell；一律用 `shlex.quote` / 列表式 argv |
| gcc `trace-pc` 在 64K 映射里碰撞 | 用 `pc>>4` × 2654435761 哈希，与已验证的探测一致 |
| mock 大脑的非确定性 | 固定随机种子、所有遍历排序、id 稳定 |
| SP 爆炸（论文自己的 `sd1-fu-05` 就有 487 个 SP） | 去重 + 每 worker/每函数 SP 上限 + PoV 队列上限，均可配置 |
| PoV 沙箱逃逸 | 生成器代码在子进程执行，限制体积与墙钟，无网络 |
| 过拟合基准 | 目标先于 agent 编写；分析器从不见 `target.json` 的缺陷清单 |

## 9. 验证日志

构建完成后填写。每道门禁都写成"通过或没通过"，不靠目视判断。

| 门禁 | 结果 | 证据 |
|---|---|---|
| G1 单元测试 | **通过** —— 140 项 | `python -m pytest tests -q` → `140 passed` |
| G2 每个目标在 `-Wall -Wextra` 下零警告编译 | **通过** —— 11/11，含 2 组 delta 配对 | `python -m fb2 selftest <t>` 内联构建，另有 `_probe/bench_a_check.sh`、`_probe/bench_b_check.sh` |
| G3 每个 ground truth PoV 崩在**指定**函数 | **通过** —— 13/13，且两组 delta 的 PoV 崩 `v2`、对 `v1` 无害 | `fb2 selftest` 打印 `crashed=True … top=<预设函数> OK` / `differential … v1=clean v2=True OK`；`tests/test_integration.py` 断言同一件事 |
| G4 一次完整端到端扫描达到 `is_real=true` | **通过** | `fb2 scan chunkimg`；关闭 Global Fuzzer 后同样能做到，证明 SP 管线可独力确认缺陷 |
| G5 消融表产出且排序合理 | **在 AFC-L 上通过** | `docs/RESULTS.md`——`By G/S` 列显示 DAST 与 SP Fuzzer 各自是承重件：移除任一个都把 SP 管线检出打到精确的 0 |
| G6 假 SP 死在 PoV 生成阶段 | **通过** | `cimg_parse` 上一个并不存在的 `divide-by-zero` SP，得到的是 `poc_mismatch` / 失败，而不是确认 |
| G7 delta 配对确实是差分 | **通过** | `tests/test_integration.py::test_delta_pairs_are_actually_differential` —— PoV 崩 `v2`，在 `v1` 上退出码 0 |
| G8 真实 OSS-Fuzz 项目能被端到端驱动 | **通过** | `scripts/ossfuzz.py`：libyaml 与 cJSON 用官方 harness + 真实 libFuzzer 构建并 fuzz；`tests/test_ossfuzz.py` 固化构建契约与可达性 |
| G9 覆盖率来自库本身而非只有 harness | **通过** | 修正前 `cov=4`（盲跑），修正后 1408→1591；`benchmarks/ossfuzz/README.md` 记录了对比 |

这些门禁查出（而不是靠人眼发现）八个缺陷，每一个都会静默污染评估，记录在
`DEVIATIONS.md` D9：误把拦截器帧当归因、Windows 下对 POSIX 路径用 `os.path.basename`、
进程级共享内存 SQLite 让结果串台、崩溃与 SP 声称不符却被计成确认、消融开关从未被强制、
控制台编码导致中途崩溃、提前返回导致耗时为负、去重只写日志未真正生效。

## 10. 明确不做的部分

* 复现 36/40、$1,785.60、526M token，或那 41 个零日。
* Java/Jazzer（§5.5 顺带提及；超出范围，已记录）。
* 真正的 MongoDB/Redis 集群——`store.py` 暴露相同接缝，单进程 SQLite 实现，可替换。
* OSS-Fuzz 上游集成——提供了 Dockerfile 与适配器，但因 daemon 未运行，本环境未验证。
