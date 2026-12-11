# 与论文的偏差

本复现每一处"不是论文"的地方，以及原因。这里没有"待办事项"：每条都写明替代了什么、
替代品保留了什么、代价是什么。

---

## D1. 没有 AIxCC Final Challenge 数据集

**论文**（§5.1）：12 个项目上的 40 个 C/C++ 漏洞，20 个 full-scan、20 个 delta-scan，
每个漏洞都以 sanitizer 崩溃验证过 ground truth。

**本复现**：AFC 数据属于赛事内部资料、从未公开，因此语料是 `benchmarks/`——为本次复现
编写的 11 个目标、13 处预置缺陷。

**保留了什么**：测量形状（逐题检出、每个缺陷的函数与 sanitizer 类别、full/delta 分组、
一个"困难"子集），以及论文 RQ2 明确列出的难度轴——深调用链、被更浅缺陷掩盖的漏洞
（`stmask`）、需要多字段/顺序构造的 PoV（`tlsleap` 需要五个字段同时成立，`bitconf`
需要一次位碰撞加一个校验和）。

**代价**：本仓库没有任何数字可以与 Table 3、Figure 7 或 Figure 10 相比。这里的命中率
是 `AFC-L` 的命中率，并在所有出现处如此标注。

**防止过拟合的措施**：目标在管线针对它们调优**之前**就已经写好；分析器从不读
`target.json`、缺陷清单或 ground truth PoV。只有 `scripts/evaluate.py` 知道答案。

## D2. `mock` 提供方不是 LLM

**论文**（Table 1、§4）：三档模型，Opus/Sonnet/Haiku 级别的模型，带回退链。

**本复现**：构建环境中没有任何模型凭据。`llm.py` 提供三个提供方——`anthropic`、
`openai`（任何 OpenAI 兼容端点，含 DeepSeek/vLLM/Ollama）以及 `mock`。默认是 `mock`。

`mock_brain.py` 是一套确定性的规则分析器。它驱动**完全相同**的 `BaseAgent` 工具调用
循环：通过 SAST 工具取函数源码、按论文 schema 产出 SP、依据可达性与保护性检查给出结论，
并把它的 blob 假设交给 SP Fuzzer。

**保留了什么**：协议、工具面、SP schema、agent 管线、成本/消融开关。`LLMClient.chat`
之上的所有代码都与提供方无关，因此 `--llm anthropic` 可在不改动任何一行管线代码的情况下
替换大脑。

**代价——这一点很重要**：mock 的**检出**能力是一套规则，不是推理。它只能找到它的模式
覆盖到的缺陷。它最弱的阶段是 PoV 合成：把一段控制流描述变成格式正确的生成器，正是真实
模型才能提供、而规则集无法泛化的能力。因此 mock 只从代码里读出的常量推导种子模板，并把
blob 构造交给 SP Fuzzer 兜底。

**对结果的影响**：`AFC-L` 上的命中率远低于论文的 90%，因为论文的多数增益来自模型对约束
的推理。被复现的是**架构**，不是**智能**。想要论文的数字，必须接一个真模型。

## D3. 引擎：自研覆盖引导引擎 + 真实 libFuzzer（已部分闭合）

**论文**（§2.1、§3.6、§4）：libFuzzer 配合 ASan/MSan/UBSan 插桩，通过 OSS-Fuzz 驱动。

**本复现**：两套引擎并存，由目标类型选择。

* **合成基准**（`benchmarks/<target>`）用 `runtime/fb_fuzz_engine.c`——因为它们是散文件，
  由 TargetBuilder 直接调用编译器构建，而最初的工具链只有 GCC（无 `-fsanitize=fuzzer`）。
* **真实 OSS-Fuzz 项目**（`benchmarks/ossfuzz/<project>`）用**真正的 libFuzzer**。后来发现
  本机 WSL2 里其实装了 clang 21，只需补 `libstdc++` 链接路径即可
  （`--gcc-install-dir=/usr/lib/gcc/x86_64-linux-gnu/15`，否则报 `cannot find -lstdc++`）。
  从 `clang-21` 起 `-fsanitize=fuzzer` 可用，`TargetBuilder.libfuzzer_available()` 会实际编译
  一次探测，而不是假定。

自研引擎实现的是 AFL 风格：`-fsanitize-coverage=trace-pc` 做边覆盖（AFL 的
`cur ^ (prev>>1)` 哈希）、`trace-cmp` 收集比较操作数作为字典（libFuzzer 的 RedQueen 等价物）、
语料只保留能增加覆盖的输入、并在 `__asan_on_error` 里写出崩溃 artifact。

**保留了什么**：契约一致——链接一个 `LLVMFuzzerTestOneInput` harness、保留增加覆盖的输入、
写出崩溃 artifact、崩溃后重启。

**代价**：合成基准仍用自研引擎，因此它们的 fuzz 参数（`-artifact_dir`/`-seed`）与真实项目的
libFuzzer（`-artifact_prefix`）不同。`FuzzEngine.run` 依据 `BuildArtifacts.engine_kind` 分派，
两条路径都有测试覆盖。

**接入真实项目时发现的一个必须踩对的坑**：如果静态库只用 `-fsanitize=address` 构建，
libFuzzer 只能看到 harness 那一个编译单元的覆盖，实测 `cov=4`——**等于盲跑**。必须给整个
项目加 `-fsanitize=fuzzer-no-link`。修正后同一目标的覆盖从 4 涨到 1400+。详见
`benchmarks/ossfuzz/README.md`。

## D4. 用 SQLite 取代真实的 MongoDB/Redis

**论文**（§4）：Redis 消息队列、MongoDB 存任务状态/SP/报告、独立的 Analyzer Server
通过 RPC 提供分析。

**本复现**：`store.py` 提供一个 SQLite 数据库，接缝相同——一个原子的 `claim()` 用于
任务分发、文档形状的表、以及"共享数据库是 agent 之间唯一通道"这一约束。

**保留了什么**：真正要紧的并发语义（`claim` 是原子的，两个 worker 不可能领到同一个
任务；SP 与报告对所有 worker 可见）。

**代价**：仅限单机，没有持久性保证；§4 所说的"分布式 worker"在这里是线程，不是不同
机器上的进程。`controller.py --jobs` 可以扩展到进程池并让 `Store` 指向共享文件，但这条
路径在本仓库中并未实际运行过。

## D5. 用 `-finstrument-functions` 实现函数级追踪

**论文**（§3.4.5、附录 A）：`trace_pov` "揭示哪些函数被执行了、以及路径在何处偏离目标"。

**本复现**：trace 构建用 `-finstrument-functions` 编译目标并链接 `runtime/fb_trace.c`，
记录每一次函数进入，事后用 `addr2line` 对 `-no-pie` 二进制解析成函数名。偏离点由"实际
执行的函数集合"与"静态调用图上的期望路径"比对得出。

**代价**：约 10 倍变慢，所以追踪是独立二进制、只在 PoV agent 多次失败后按需调用——与
论文为控制 token 成本而采用的渐进策略相同。

## D6. Prompt 是重建的，不是全文引用

**论文**（附录 A）："abridged; full prompt available in supplementary material"。
该补充材料并未公开。

**本复现**：`prompts.py` 保留了 Figure 12–15 的每一句原文，并据 §3.4 的叙述与节选里出现
的工具名恢复了周边结构。为让工具调用型 agent 真正跑起来而新增的内容（显式的
`$tool_list` 区块、PoV prompt 里的 harness 路径）属于**新增**，不是还原。Report、Seed
Generator、Deduplicator、Context Compressor 四个 prompt 论文完全没印，是按 §3.4.3、
§3.4.5、§3.6 重建的。

**代价**：prompt 层面的保真度只能算"尽力而为"。若与真实的补充材料对比，措辞差异属预期。

## D7. 论文留白处的具体取舍

| 论文未明确 | 本复现的选择 | 位置 |
|---|---|---|
| TP 优先队列里的 "importance" 指什么 | `(-score, -call_depth)`：先看置信度，深缺陷作次级排序 | `worker.py::_verify` |
| 40 次 `create_pov` 是 per worker 还是 per SP | per SP；一个 worker 可以跑多个 | `tools.py::begin_pov_task` |
| SP 数量上限（论文自己的 `sd1-fu-05` 爆到 487 个 SP 并超时） | 每 worker 400、每函数 8，均可配置 | `config.py::Limits` |
| 运行时如何识别"困难"题目 | 不识别；难度只是评估侧的元数据 | `scripts/evaluate.py` |
| Global Fuzzer 的崩溃是否去重 | 是，按 `(缺陷类别, 函数, 崩溃行号)` | `worker.py::_record_global_crash` |
| `bounds` 检查是否属于 UBSan | 不属于——已禁用，让内存类缺陷留在 ASan，保持 (fuzzer,sanitizer) 分离 | `config.py::SANITIZERS` |

## D8. 明确不做的部分

* **在 OSS-Fuzz 项目上挖零日。** 已接入两个真实项目（libyaml、cJSON）并能端到端跑通，
  但零日发现不是短时测试能做到的事，见 D11。Docker daemon 未运行，因此走的是
  WSL2 + 本机 clang，而不是 OSS-Fuzz 官方镜像。
* **Java / Jazzer**（§5.5 只是顺带提及）。
* **对任何表格或图表的数值复现。**

## D9. 在复现过程中查出的自身缺陷（保留作为证据）

验证阶段共暴露了八个缺陷，每一个都会在无人察觉的情况下污染结果或浪费读者时间：

1. 崩溃报告的 `#0` 帧常常是 sanitizer 自己的拦截器（`memcpy`、`free`、
   `printf_common`）。照它归因会指错函数，并把不同缺陷压成同一个去重键。修复：优先选择
   落在项目编译单元里的帧（`fuzz.py::parse_crash`）。
2. 在 Windows 上对 Linux 风格的帧路径调用 `os.path.basename` 会返回整条路径，因此只要
   仓库路径含空格，就永远匹配不到项目帧。修复：同时按两种分隔符切分。
3. 使用 `cache=shared` 的内存 SQLite 是**进程全局**的。在同一进程里评估两个项目会共用
   一个 store，于是每个目标看上去都找到了上一个目标的缺陷。修复：每个实例一个独立库名。
4. 一次崩溃只能证明**存在**一个漏洞，不能证明就是某个 SP 声称的那个。若不加核对，一个
   由六个 SP 共同发现的缺陷会被计成六次确认。修复：不匹配的崩溃照常报告（它是真的），
   但把该 SP 标为 `fp` 并记录理由（`worker.py::_generate_povs`，日志行 `poc_mismatch`）。
5. `w/o DAST` 与 `w/o SP Fuzzer` 两个开关只写进了配置对象，工具层从未检查——第一版消融
   表里六种配置得分完全相同。修复：`tools.py::Toolbox.available`，
   并由 `tests/test_ablation.py` 断言每个开关恰好移除它声明的那项能力。
6. Windows 控制台按 ANSI 代码页解码，报告中任何非 GBK 字符或含中文的路径都会在运行中途
   抛 `UnicodeEncodeError`。修复：在 `cli.main` 里统一重配 `stdout`/`stderr`，并给捕获
   自身输出的子进程调用固定 UTF-8。
7. 提前返回的路径（没有可用 sanitizer、没有 worker 配对）没有设置 `finished_at`，于是
   `elapsed` 打印成 **-1,796,652,938 秒**。修复：把 `elapsed_seconds` 做成带下限的属性，
   并在每条返回路径上显式调用 `finish()`，三处调用点全部改走它。
8. 报告去重只写了日志：重复项早已写入 store，导致 2 个缺陷被计成 4 个 confirmed。修复：
   在汇总层按 `(缺陷类别, 函数, 崩溃行号)` 折叠——store 保留全部报告以便审计，读者只看到
   每个不同崩溃一条。

## D10. 本工具链上 MemorySanitizer 不可用
**论文**（§2.1）：ASan、MSan、UBSan 三者都用。

**本复现**：GCC 没有 `-fsanitize=memory`，MSan 是 clang 的特性。WSL 工具链是 GCC 15，
安装 clang 需要本环境没有的交互式 sudo 密码。

`config.py` 仍然保留 `msan` 条目，因为 schema 是论文的；但
`TargetBuilder.check_sanitizer` 会在构建前探测工具链，控制器带着明确告警丢弃不可用的
sanitizer（"MemorySanitizer 需要 clang；GCC 没有 -fsanitize=memory …… 请使用
`--backend docker`"），而不是让 gcc 在深处报 `unrecognized argument to '-fsanitize='`。
没有基准目标使用 MSan，因此 `docs/RESULTS.md` 中没有任何结论依赖它。

## D11. 在 OSS-Fuzz 项目上测试，但没有复现零日

**论文**（§5.5）：在 19 个 OSS-Fuzz 项目上发现 41 个此前未知的漏洞，26 个获确认、23 个已修复。

**本复现**：接入两个真实上游项目并用官方 harness 跑通了完整管线——

| 项目 | 上游 | harness | 引擎 |
|---|---|---|---|
| libyaml | yaml/libyaml | libyaml_parser_fuzzer.c | 真实 libFuzzer |
| cJSON | DaveGamble/cJSON | cjson_read_fuzzer.c | 真实 libFuzzer |

**没有找到任何新漏洞**，这既不是失败也不是回避：

* 两个项目都被 OSS-Fuzz **持续 fuzz 多年**，Google 的基础设施每天在上面跑数十亿次执行。
  本环境用单核、几分钟、几百个种子去跑，得到没有崩溃是预期结果。
* 曾试图用已知 CVE 验证检出能力，也失败了，原因记录在此：cjson-1.7.17 是为
  CVE-2023-50471 建的，但 60 秒 fuzz 未触发；转而试 CVE-2019-1010239（深层嵌套栈溢出），
  手工构造 80 万层输入仍不崩——**因为 cJSON v1.7.10 已经有 NESTING_LIMIT**，我最初的
  版本假设是错的。相应的 ground truth 声明已撤回，	arget.json 里如实写明。
* 一个诚实的负面结果比一个编造的正例有用。

**因此本目录的实测只能证明管线能在真实项目上工作，不能证明检出能力。** 后者由
docs/RESULTS.md 的合成语料承担——那里有答案可对。要复现 41 个零日，需要的是论文那样
的预算与运行时间，不是几分钟。

**保留了什么**：真实的上游代码、真实的 OSS-Fuzz harness、真实的 libFuzzer、真实的覆盖率增长。
scripts/ossfuzz.py 是可复现入口，加项目只需一个目录 + uild.sh + 	arget.json。

