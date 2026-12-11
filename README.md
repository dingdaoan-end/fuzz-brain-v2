# FuzzingBrain V2 — 复现

对 **FuzzingBrain V2: A Multi-Agent LLM System for Automated Vulnerability Discovery
and Reproduction**（Sheng, Chen, Xu, Zhu, Huang — Texas A&M，
[arXiv:2605.21779v1](https://arxiv.org/abs/2605.21779)，2026 年 5 月 20 日）从零开始的复现。

论文的核心主张是：一条以**真实执行反馈**为依据的 LLM agent 管线，能找出静态分析和
普通 fuzzing 都找不到的内存安全缺陷，并为每一个给出可复现的崩溃输入。本仓库重建了这条
管线并把它跑起来：用 AddressSanitizer 编译真实的 C 目标，让 LLM agent 通过 MCP 工具界面
去攻击它们，最后写出有可复现崩溃输入支撑的漏洞报告。

```
论文 §3 机制  →  fb2/ + runtime/  →  140 项测试，含真实 ASan 崩溃
```

> **看数字之前请先读这段。** AIxCC Final Challenge 数据集未公开，构建环境里也没有任何
> 模型凭据。所以：语料是替代品，默认的"大脑"是一套确定性的规则分析器。被复现的是
> **架构**；论文的**数字**没有复现，也不做此主张。`docs/DEVIATIONS.md` 对此直言不讳。

---

## 快速开始

需要 Python 3.9+ 以及一套 sanitizer 工具链。Windows 上工具链来自 WSL2，Linux 上则是原生的。

```bash
git clone <本仓库> && cd "fuzzing brain"

# 1. 单元测试（不需要工具链）
python -m pytest tests -q

# 2. 验证运行时确实能编译并让真实代码崩溃
python -m fb2 selftest chunkimg --backend wsl

# 3. 在单个目标上跑完整管线
python -m fb2 scan chunkimg --backend wsl

# 4. 在整个语料上复现 RQ3 消融
python scripts/evaluate.py --ablate
```

产物写入 `runs/<target>/`：`summary.json`、每个已确认漏洞一份 Markdown 报告、
`reports.md`，以及 `pov/` 下与报告一一对应的 PoV 文件。

改用真实模型：

```bash
export ANTHROPIC_API_KEY=…            # 或 OPENAI_API_KEY / DEEPSEEK_API_KEY
python -m fb2 scan tlsleap --llm anthropic --backend wsl
```

## 实际能跑出什么

默认后端是 WSL2 Ubuntu（GCC 15），因为这是本机上能用到 AddressSanitizer 的地方。
`--backend local` 与 `--backend docker` 分别为 Linux 原生和 OSS-Fuzz 准备。

```console
$ python -m fb2 selftest chunkimg --backend wsl
backend: wsl
build  : ok=True driver=True engine=True trace=True
  [full] heap-palette-window    crashed=True  type=heap-buffer-overflow   top=palette_store  OK
  [full] stack-name-copy        crashed=True  type=stack-buffer-overflow  top=format_name    OK
  [full] int-dim-overflow       crashed=True  type=integer-overflow       top=decode_meta    OK
selftest: PASS
```

上面每一行都是一份真实的 sanitizer 报告，且归因函数与预置缺陷一致。
`tests/test_integration.py` 断言了同一件事，另外还断言每个 delta 目标在 `v2` 上崩溃、
在 `v1` 上**不**崩溃。

## 管线的论文对照表

| 论文 | 本仓库 |
|---|---|
| Suspicious Point（§3.2） | `fb2/models.py::SuspiciousPoint`——严格照 Figure 3 的字段，三阶段渐进填充 |
| 逻辑驱动搜索（§3.4） | `DirectionAgent` → `PriorityScheduler`（Table 2 的 P1–P4）→ `SPGeneratorAgent` |
| 去重（§3.4.3） | `SPDeduplicatorAgent` + `SuspiciousPoint.merge`（合并来源、保留更高分） |
| 验证（§3.4.4） | `VerifierAgent`——只在 100% 确定时判否 |
| PoV 生成（§3.4.5） | `PoCAgent` → 生成器代码 → 3 个变体 → `verify_pov` → SP Fuzzer |
| 双层 fuzzing（§3.6） | `GlobalFuzzer`（后台）‖ `SPFuzzer`（每个 SP） |
| worker 分发（§3.3.2） | 每个 (fuzzer, sanitizer) 配对一个 `Worker` |
| Delta-Scan（§3.5） | `--mode delta`，保留 commit message 以传达意图 |
| MCP 工具面（贡献 4） | `fb2/tools.py` 实现，`fb2/mcp_servers.py` 提供 FastMCP 传输 |
| 三档模型（§4、Table 1） | `config.AGENT_TIERS` + `llm.TierRouter`，带回退链，T=0.1 |

## 目录结构

```
fb2/                 系统本体（16 个模块，无必需第三方依赖）
runtime/             C 侧：输入驱动、覆盖引导引擎、函数追踪
benchmarks/          11 个目标 / 13 处预置缺陷，含 2 组 delta 配对
tests/               140 项测试：单元、解析器、调度器、崩溃解析、端到端
scripts/             evaluate.py（RQ1/RQ3）、recompute.py、corpus_table.py
docs/                PLAN、ARCHITECTURE、REPRODUCTION_MATRIX、DEVIATIONS、RESULTS、PAPER_NOTES
paper/               论文原件与抽取出的文本
runs/                生成的产物
```

## 复现进度

| 层级 | 目标 | 状态 |
|---|---|---|
| L1 机制 | §3/§4 的每个机制都存在且按描述接线 | **完成**——见 `docs/REPRODUCTION_MATRIX.md` |
| L2 可执行 | 端到端能跑，产出经 sanitizer 验证的崩溃 | **完成**——140 项测试、真实 ASan 报告 |
| L3 行为 | 消融排序与论文的结论一致 | **在 AFC-L 上完成**——见下表 |
| L4 数值 | 论文 Table 3 / Figure 7 的具体数字 | **不做此主张**——数据集不可得 |

## 在真实 OSS-Fuzz 项目上测试

`benchmarks/ossfuzz/` 接入了两个真实上游项目，用**官方 fuzz harness** 与**真实 libFuzzer** 构建：

| 项目 | 上游 | harness |
|---|---|---|
| `libyaml` | yaml/libyaml | `libyaml_parser_fuzzer.c`（论文 §3.2 的 SP 示例正是 libpng/libyaml 这一类解析器） |
| `cJSON` | DaveGamble/cJSON | `cjson_read_fuzzer.c`（cJSON 出现在论文 §5.5 的零日表格里） |

```bash
python scripts/ossfuzz.py --seconds 300 --scan     # 构建 + fuzz + 完整 agent 管线
```

实测（单核，每个项目 5 分钟、分 5 轮）：

| 项目 | 引擎 | 总执行次数 | 峰值覆盖 | 崩溃 |
|---|---|---|---|---|
| `cjson` | libFuzzer | 4,306,272 | 329 | 0 |
| `cjson-1.7.17` | libFuzzer | 4,030,855 | 327 | 0 |
| `libyaml` | libFuzzer | 764,909 | 1591 | 0 |
| **合计** | | **9,102,036** | | **0** |

**没有发现新漏洞，也不声称有。** 这两个项目被 OSS-Fuzz 持续 fuzz 多年，Google 每天在上面跑
数十亿次执行；单核几分钟得到"没有崩溃"是预期结果。这里能证明的是**管线能在真实项目上工作**
（克隆、按 sanitizer 构建、静态分析出真实函数、Direction/SP/Verifier/PoV 全跑），
不是**检出能力**——后者由下面的合成语料承担，那里有答案可对。

接入真实项目时踩到一个必须修对的问题：如果静态库只用 `-fsanitize=address` 构建，
libFuzzer 只能看到 harness 一个编译单元的覆盖，实测 `cov=4`，**等于盲跑**；给整个项目加上
`-fsanitize=fuzzer-no-link` 后同一目标涨到 **1400+**。细节见
[`benchmarks/ossfuzz/README.md`](benchmarks/ossfuzz/README.md)。

## 消融实验（RQ3）

`python scripts/evaluate.py --ablate`：11 个目标、13 处预置缺陷、`mock` 提供方、
`--jobs 1`。**located** = 崩溃发生在正确答案函数；**typed** = 且 sanitizer 类别一致；
**By G/S** = 由哪一层发现（Global Fuzzer / SP 管线）。完整细节（含运行间方差）见
[`docs/RESULTS.md`](docs/RESULTS.md)。

| 配置 | located | typed | By G/S | 墙钟耗时 | 相对 full 丢失 |
|---|---|---|---|---|---|
| full | **8/13** | 7/13 | **3 / 5** | 334 s | — |
| w/o DAST | 7/13 | 7/13 | **7 / 0** | 114 s | `fmtlog` |
| w/o Verifier | 8/13 | 7/13 | 3 / 5 | 343 s | — |
| w/o Direction | 7/13 | 6/13 | 2 / 5 | 362 s | `rowlen`（噪声，见下文） |
| w/o Global Fuzzer | 5/13 | 5/13 | **0 / 5** | 339 s | `fmtlog`、`hdrlen`、`rowlen` |
| w/o SP Fuzzer | 6/13 | 6/13 | **6 / 0** | 158 s | `fmtlog`、`rowlen` |

`By` 列是这里最有力的结果，比总体命中率更有力：

* 完整系统中 **8 个检出里有 5 个来自 SP 管线**——主要贡献者，正是论文的核心主张。
* 拿掉 **DAST** 或 **SP Fuzzer**，S 列都精确归零，而系统仍在找到缺陷——只不过全部来自
  后台 fuzzer。这种塌陷是结构性的，不是运气：它源于被移除的那项能力。
* 拿掉 **Global Fuzzer** 仍有 5 个检出，且全部由 S 产出：SP 管线是自足的，只是丢掉了
  三个只有后台 fuzzing 才覆盖到的缺陷。
* **Verifier** 不影响检出；**Direction** 那一个缺陷的差异是噪声——丢掉的目标属于
  Delta-scan，而 Delta-scan 从不调用 Direction Generator。单轮扫掠无法把"少一个缺陷"
  与运气分开，`docs/RESULTS.md` 里如实写明了这一点，而不是把它包装成结论。

总体命中率远低于论文的 90%，主要原因是：PoV 合成正是真实模型发挥作用的地方，也正是
规则集做不到的地方。`docs/DEVIATIONS.md` 的 D2 把这一点说透了。

## 如实的局限

1. **默认的大脑不是 LLM。** `mock_brain.py` 是一套确定性规则，但使用与真实模型相同的
   工具调用协议。它既是没有凭据时整条管线仍可测试的原因，也是命中率远低于论文的原因。
   它最弱的一环正是 PoV 合成——而这恰恰是论文从模型那里获得的能力。
2. **语料是替代品。** 11 个目标、13 处缺陷，为本次复现专门编写。难度是刻意设计的
   （深调用链、magic/校验和闸门、掩盖型缺陷），不是从真实软件中采样的。
3. **没有 libFuzzer。** 本机 GCC 有 ASan 但没有 `-fsanitize=fuzzer`；由一套自研的
   覆盖引导引擎顶替。若检测到 clang，会自动改用 libFuzzer。
4. **用 SQLite 而非 Redis + MongoDB。** 接缝相同，单进程。见 `DEVIATIONS.md` D4。
5. **Prompt 是重建的。** 论文附录 A 本身是节选，完整 prompt 并未公开。

## 建议的阅读顺序

* `docs/PLAN.md`——本复现据以构建的计划，含验收门禁。
* `docs/REPRODUCTION_MATRIX.md`——论文每一条主张 → 代码 → 证据。
* `docs/DEVIATIONS.md`——每一处替代及其代价，含 8 个在复现过程中查出的自身缺陷。
* `docs/ARCHITECTURE.md`——为什么接缝在现在这个位置。
* `docs/RESULTS.md`——实测数字、`By G/S` 分布，以及运行间方差的说明。

## 许可与来源

本复现代码采用 MIT 许可。论文为 CC BY 4.0，`paper/` 按其条款分发。这是一份独立的
重新实现：不包含原作者的任何代码——他们并未发布 artifact。
