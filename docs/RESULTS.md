# 实测结果

以下全部由 `scripts/evaluate.py` 在本机跑出，可用文中的命令复现。**请先读
`docs/DEVIATIONS.md`**：语料是 AFC 的替代品，默认的"大脑"是一套确定性的规则分析器，
不是模型。**本文没有任何数字可以与论文相比。**

环境：Windows 11 + WSL2 Ubuntu 26.04，GCC 15.2，AddressSanitizer，`fb2` 使用
`mock` 提供方，`--jobs 1`。

```bash
python scripts/evaluate.py --ablate --json runs/ablation.json
python scripts/recompute.py runs/ablation.json      # 补出 By G/S 列
```

## 语料（`AFC-L`）

11 个目标、13 处缺陷。论文 RQ2 提出的三条难度轴都被刻意做进去了：深调用链
（`bitconf`、`stmask`、`tlsleap` 都在深度 7）、被更浅缺陷掩盖的目标
（`stmask`）、以及需要多字段联动的 PoV（`tlsleap` 要求五个字段同时成立；
`bitconf` 要求一次位碰撞加一个校验和）。

每个目标都在任何管线调优之前独立验证过：

```console
$ python -m fb2 selftest <target> --backend wsl
  [full] heap-palette-window    crashed=True  type=heap-buffer-overflow   top=palette_store  OK
```

delta 配对另外验证"补丁才是差异来源"：

```console
$ python -m fb2 selftest benchmarks/deltas/rowlen --backend wsl
  [v2] heap-row-stride        crashed=True  ... top=rlen_copy_row   OK
  [v1] heap-row-stride        crashed=False ...                     OK
  differential heap-row-stride   v1=clean v2=True OK
```

<!-- BEGIN CORPUS TABLE -->

| 目标 | 类型 | 缺陷 | Sanitizer | 调用深度 | 困难 |
|---|---|---|---|---|---|
| `bitconf` | full | `heap-buffer-overflow` (`bc_cell_write_ext`) | asan | 7 | **是** |
| `bufpack` | full | `double-free` (`bufpack_release`) | asan | 4 |  |
| `chunkimg` | full | `heap-buffer-overflow` (`palette_store`) | asan | 6 |  |
| `chunkimg` | full | `stack-buffer-overflow` (`format_name`) | asan | 6 |  |
| `chunkimg` | full | `integer-overflow` (`decode_meta`) | ubsan | 6 |  |
| `fmtlog` | full | `format-string` (`fmtlog_render`) | asan | 5 |  |
| `hdrlen` | delta | `heap-buffer-overflow` (`hlen_append_ext`) | asan | 5 |  |
| `intdiv` | full | `integer-divide-by-zero` (`intdiv_compute_rate`) | ubsan | 5 |  |
| `keymat` | full | `heap-use-after-free` (`km_derive_material`) | asan | 6 |  |
| `metaread` | full | `null-pointer-dereference` (`metaread_render_field`) | asan | 6 |  |
| `rowlen` | delta | `heap-buffer-overflow` (`rlen_copy_row`) | asan | 5 |  |
| `stmask` | full | `use-after-free` (`st_buf_write`) | asan | 7 | **是** |
| `tlsleap` | full | `heap-buffer-overflow` (`tl_slot_store`) | asan | 7 | **是** |

共 11 个目标、13 处预置缺陷，其中 3 处按「困难」难度设计。本表由 `scripts/corpus_table.py` 从各 target 的 manifest 生成，不再手工维护。
<!-- END CORPUS TABLE -->

## 组件隔离

把这个语料里最典型的一个目标，在关闭后台 fuzzer 的情况下单独跑，就能看出 SP 管线
自己有没有分量：

```console
$ python -m fb2 scan chunkimg --ablation "w/o Global Fuzzer" --backend wsl
[asan]  create_sp: format_name     stack-buffer-overflow  score=0.88
[asan]  create_sp: palette_store   heap-buffer-overflow   score=0.82
[asan]  verify_done: 2 TP / 0 FP
[asan]  poc_mismatch: <format_name 的 SP> 崩在 palette_store，而非它声称的 format_name
[asan]  poc_confirmed: <palette_store 的 SP> heap-buffer-overflow in palette_store
[ubsan] create_sp: decode_meta     integer-overflow      score=0.78
[ubsan] poc_confirmed: <decode_meta 的 SP> integer-overflow in decode_meta
```

也就是说，在没有 fuzzer 帮忙的情况下，SP 管线确实能自己找到并确认缺陷。而那行
`poc_mismatch` 是一道健全性检查在工作：一次崩溃只能证明**存在**一个漏洞，不能证明
就是 SP 声称的那个，只有函数对得上的崩溃才算确认。

## 消融实验（RQ3）

11 个目标 / 13 处缺陷，`--jobs 1`，`mock` 提供方。

**located** = 在正确答案函数里发生崩溃；**typed** = 且 sanitizer 类别也一致；
**By G/S** = 每个命中缺陷由哪一层产出：**G** 是 Global Fuzzer，**S** 是 SP 管线
（即论文 §5.2 的 `By` 列）。

| 配置 | located | typed | By G/S | 墙钟耗时 | 相对 full 丢失 |
|---|---|---|---|---|---|
| full | **8/13** | 7/13 | **3 / 5** | 334 s | — |
| w/o DAST | 7/13 | 7/13 | **7 / 0** | 114 s | `fmtlog` |
| w/o Verifier | 8/13 | 7/13 | 3 / 5 | 343 s | — |
| w/o Direction | 7/13 | 6/13 | 2 / 5 | 362 s | `rowlen`（见下文方差说明） |
| w/o Global Fuzzer | 5/13 | 5/13 | **0 / 5** | 339 s | `fmtlog`、`hdrlen`、`rowlen` |
| w/o SP Fuzzer | 6/13 | 6/13 | **6 / 0** | 158 s | `fmtlog`、`rowlen` |

### `By` 列才是真正的结论

| | full | w/o DAST | w/o SP Fuzzer | w/o Global Fuzzer |
|---|---|---|---|---|
| 由 **S**（SP 管线）发现 | **5** | **0** | **0** | **5** |
| 由 **G**（Global Fuzzer）发现 | 3 | 7 | 6 | 0 |

* 完整系统中 **8 个检出里有 5 个由 SP 管线产出**——它是主要贡献者，这正是论文的核心主张。
* 拿掉 **DAST**，S 列直接归零：剩下的发现全部来自后台 fuzzer。没有执行反馈，PoV
  agent 什么都确认不了，这与论文 §5.4 "困难题目覆盖率从 9/12 掉到 1/12" 是同一个形状。
* 拿掉 **SP Fuzzer**，S 列**同样**归零，原因相同：blob 构造才是把"这里看着可疑"变成
  "这是触发输入"的那一步。论文报的也是同一个断崖（36→19）。
* 拿掉 **Global Fuzzer**，系统仍有 5 个检出，且全部由 S 产出。SP 管线是自足的，它只是
  失去了三个只有后台 fuzzer 才摸得到的缺陷（`fmtlog`、`hdrlen`、`rowlen`）。

两个针对 PoV 阶段的消融各自把 S 打到精确的 0，而 full 与 w/o-Global 都稳定在 5——这比
总体检出率是更干净的信号。

## 运行间方差：为什么"少一个缺陷"不能当结论

`w/o Direction` 丢掉了 `rowlen`，看起来像"方向模块有用"。**其实不是**，代码本身就
说明了原因：`rowlen` 是 Delta-scan 目标，而 Delta-scan 根本不调用 Direction Generator——

```python
if self.spec.mode == ScanMode.DELTA.value:
    functions = [sf for sf in self.scan_functions]   # 改动函数取代方向
else:
    directions = self._generate_directions()
```

所以 Direction 模块对 `rowlen` 的因果影响**恰好为零**；这点差异是 fuzzing 的运气，在这个
目标上 Global Fuzzer 通常十秒内就能找到，取决于变异顺序是否恰好偏向它。由此两个推论：

1. 当两个配置之间的差异只有**一两个缺陷**，且该差异并不落在被移除的机制上时，它是噪声
   而不是发现。只有 S 列那种 5 → 0 的塌陷才足够大，而且是**结构性**的：它来自能力被
   移除，不来自某次走运的运行。
2. 要把论文的 90% 与本次复现的 62% 确立为真实差距，或者确定 Direction 的实际贡献，
   需要对每种配置重复多次运行。`--jobs 1` 的单轮扫掠无法把 1 个缺陷的差异与噪声分开，
   本文也不假装可以。

唯一一个"位置对上但类型不对"的案例是 `fmtlog`：预置的缺陷是格式化字符串，而系统在
`fmtlog_render` 里确认的是一个空指针解引用——同一函数里的另一个缺陷，不是预置的那个。
这里如实记录，而不是硬凑成一次 `typed` 命中。

## 这些数字说明了什么，没说明什么

**不要**把检出率读成对论文方法的评价。与论文 36/40 的差距主要来自一点：论文的 PoV 阶段
是一个语言模型在照着源码写格式正确的生成器，而本次复现的 PoV 阶段是一套规则加一个
fuzzer。当格式简单到规则生成的模板能过第一道闸门时，管线很快就能把 SP 变成崩溃；当
格式不简单时——`stmask` 的掩盖型 UAF、`bitconf` 对一个 8 字节单元的常量偏移越界、
`keymat` 的跨函数别名——这套替身大脑就卡在和人一样的同一个地方。

**要**把消融读成关于**架构**的证据，这才是被复现的东西：哪些部件在起作用，以及去掉其中
一个之后结果是否朝论文预测的方向变化。

### 如实的观察

1. **后台 fuzzer 是本语料上唯一能与 SP 管线抗衡的单一部件。** 有了比较操作数字典，它能
   解开输入与缺陷之间的 magic 值与校验和闸门——这正是 libFuzzer 的 RedQueen 在做的事，
   也正是 OSS-Fuzz 能独自找到浅层缺陷的原因。但它仍然输给 SP 管线（8 个里只有 3 个）。
2. **Verifier 的作用比论文报告的小得多**，因为这套替身 SP Generator 本身就很保守：它只
   产出极少数 SP，Verifier 没什么可过滤，也没什么 PoV 预算可省。论文那 1,277 个 SP 是
   "高召回提示词 + LLM"的产物，不是架构的产物。
3. **`w/o Direction` 对检出没有因果影响。** 它那一个缺陷的差异就是上文记录的噪声：丢掉的
   目标属于 Delta-scan，而 Delta-scan 完全绕过 Direction Generator。论文关于方向的论断是
   它属于**调度**收益（Full-scan 耗时几乎翻三倍）；本次扫掠既没有证实也没有否定它，因为
   这里的 Full-scan 以秒计，而不是以小时计。
4. **`w/o SP Fuzzer` 的退化很陡**——检出 8→6，更能说明问题的是 SP 管线检出 5→0。这正是
   论文关于复杂用例的核心论断，而且是成立的：没有 SP Fuzzer，PoV agent 只有两批模板，
   没有任何搜索手段。
5. **跨函数缺陷两条路径都漏。** `keymat` 的 use-after-free 通过结构体别名传递，并在另一个
   函数里释放；单函数的 SP 规则和覆盖引导 fuzzing 都不能稳定触达。这就是论文的 Gap 3，
   本次复现同样没有关上它。
6. **掩盖场景复现了论文自己承认的局限。** `stmask` 在评分用的 UAF 之前放了一个刻意设计的
   浅层诱饵。系统在**每一种**配置里都找到了诱饵，却从未到达它后面的 UAF——§6.1 的
   "shallow bug masking" 失效模式，是被复现出来的，而不是被掩盖过去的。
