# 论文笔记 —— 抽取出的规格

把论文真正说了什么压缩重述一遍，这样核查代码时不必重读 19 页。小节号沿用论文原编号。
全文见 `paper/fuzzingbrain-v2.txt`。

## 问题（§1）

三个 gap：

* **Gap 1** —— 没有可执行的 PoV，LLM 给出的漏洞报告无法验证，团队分不清真漏洞与幻觉。
* **Gap 2** —— 函数级分析太粗（LLM 会偏向熟悉的模式而漏掉其他）；行级太细（缺少上下文，
  误报高）。
* **Gap 3** —— 跨函数数据流、间接调用、有状态操作，单次 LLM 理解吃不下。

## 漏洞定义（§2.2，式 1）

`v ∈ V(P) ⟺ ∃i : ∀run, loc(crash(exec(P,i))) = v`

一个位置可称为漏洞，当且仅当存在某个输入**稳定地**在该处触发 sanitizer 检测到的崩溃。
这正是为什么每个确认结论都需要 PoV，而不只是一份报告。

## Suspicious Point（§3.2，Fig. 3）

字段：`function`、`sources`、`description`、`vuln_type`、`score`、`is_verified`、
`poc_guidance`、`is_real`、`poc_attempted_by`、`poc_ids`。

* 描述使用**控制流地标，绝不用行号**——"LLMs frequently hallucinate exact line numbers"。
* 字段分三阶段渐进填充：创建（function、sources、description、vuln_type、score）、
  验证（is_verified、score、poc_guidance）、PoC 生成（is_real、poc_attempted_by、poc_ids）。
* 这一抽象的意义：SP 是**独立**对象，因此验证与 PoC 生成可以并行。

## 静态分析（§3.3.1）

抽取 (1) 函数元数据（名称、文件、源码）、(2) 调用边、(3) fuzzer 可达性。建立一张包含
"至少一个 fuzzer 可达"的全部函数的全局调用图，每个函数带 `reached_by_fuzzers` 字段，
并由入口点 BFS 计算 `call_depth`。默认用 Fuzz Introspector，且"the system accepts any
tool that provides function metadata and call relationships"。

## Worker 分发（§3.3.2）

每个 (fuzzer, sanitizer) 对一个 worker，最多 F×S 个。理由：不同 fuzzer 触达不同代码路径，
不同 sanitizer 检出不同缺陷类别。每个 worker 拿到该 fuzzer 可达的子图。

## 逻辑驱动搜索（full-scan，§3.4）

1. **Direction** —— 一条业务功能，不是缺陷类别。字段：名称、entry_functions、
   core_functions、risk_level、risk_reason。每 worker 至多 5 条。理由："fuzzers are
   designed to test features, not to find specific bug types"。
2. **优先级调度** —— Core Pool（入口 + 核心函数）与 General Pool（其余可达函数），再与
   已分析/未分析状态交叉：

   | Pool | 未分析 | 已分析 |
   |---|---|---|
   | Core | P1 | P2 |
   | General | P3 | P4 |

   同一个函数若出现在多条方向的 core pool 中，不应在短时间内被反复分析——所以 P2/P4 存在，
   但排在最后。
3. **以函数为中心分析** —— 一次一个函数。"When given multiple functions at once, LLMs
   tend to selectively focus on some while overlooking others."
4. **SP 生成与去重** —— 高召回、感知 sanitizer。置信度区间：0.6–1.0 模式清楚，
   0.4–0.6 可疑，0.3–0.4 值得一查，低于 0.3 跳过。重复项是**合并而非丢弃**（合并来源、
   保留更高分）。
5. **验证** —— 检查可达性（fuzzer 输入能否到达该**路径**，而不只是该函数）、安全边界
   （现有检查往往有微妙错误）、准确性（描述错了就修正，而不是否决 SP）。只在 100% 确定时
   判否："PoC failure is cheap, but missing a real bug is expensive." 判为 TP 者进入按
   重要性与分数排序的优先队列。
6. **PoV 生成** —— agent 编写 **Python 生成器代码**产出多个 blob 变体，"rather than direct
   byte output"，以保持格式正确并结构化地探索输入空间。每个 blob 单独验证；失败者成为
   SP-Fuzzer 语料。多次失败后开放动态追踪（"progressive strategy balances token cost"）。
   限额：最多 40 次 create_pov、每次 3 个变体、第 15 次后可用 trace。
7. **报告** —— Report Agent 重新读取崩溃轨迹、修正 SP 描述，输出结构化 JSON 与可直接提交
   GitHub issue 的可读报告。

## Delta-scan（§3.5）

分析两个版本间的 diff。可达的改动函数取代方向成为分析范围。commit message 与注释被保留，
因为它们传达意图；若无关，Context Compressor 会自动丢弃。

## 双层 fuzzing（§3.6）

* **Global Fuzzer** —— 常驻运行，负责广度。种子来自两处：(a) 方向，由 Seed Generator
  读取 fuzzer 入口点与核心函数后产出；(b) 误报，被 Verifier 否掉的 SP 仍是"接近命中"，
  值得探索。它发现的崩溃直接打包为报告。
* **SP Fuzzer** —— 每个 SP 一个，负责深度。两种模式：验证模式（执行 PoV agent 产出的
  blob）与后台模式（LLM 思考时持续变异失败的 blob）。"The fuzzer mutates while the LLM
  thinks."

## 实现（§4）

Python；Redis 队列做任务分发；MongoDB 存任务状态、SP、报告；独立 Analyzer Server 通过
RPC 提供代码分析。所有 agent 继承 `BaseAgent`，实现 MCP 工具调用循环。每个 agent 实例
通过工厂模式拿到隔离的 MCP server，"to prevent state interference during parallel
execution"。三档模型带回退链；温度 0.1。

## 论文报告的数值（§5）

| 指标 | 数值 |
|---|---|
| AFC 检出 | 36/40（90%） |
| 困难题 | 9/12 |
| Team Atlanta（第 1） | 29 |
| Claude Code | 26 |
| FuzzingBrain V1 | 14 |
| Δ-scan 平均成功 | 12 分钟，$19.4 |
| Full-scan 平均成功 | 18 分钟，$35.2 |
| 合计 | $1,785.60，526M token |
| 过程数据 | 1,277 个 SP → 去重后 1,030 → 96 TP / 938 FP |
| 零日 | 19 个项目 41 个，26 个获确认，23 个已修复 |

消融（§5.4）：w/o DAST 36→28（困难题 9/12→1/12）；w/o Verifier 36→30（Δ 耗时 3 倍）；
w/o Direction 36→29（Full 耗时约 3 倍）；w/o Global Fuzzer 35/40；w/o SP Fuzzer 19/40 且
困难题零命中。

## 作者自己承认的局限（§6.1）

多输入漏洞（SP 模型无法表达时序依赖）；隐式状态机；浅层缺陷掩盖导致提前终止；构建与
环境复杂度；上下文压缩过于简单导致重复分析。
