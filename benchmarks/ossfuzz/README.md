# 在 OSS-Fuzz 项目上实测

论文 §5.5（RQ4）把系统部署在 OSS-Fuzz 项目上挖零日。本目录提供那条路径的最小可用版本：
拿**真实上游项目**、用**官方 fuzz harness**、用**真实 libFuzzer** 构建，然后跑本复现的管线。

这与 `benchmarks/` 下的合成目标有本质区别：

| | `benchmarks/<target>` | `benchmarks/ossfuzz/<project>` |
|---|---|---|
| 代码 | 为本复现编写 | 真实上游项目，从 GitHub 克隆 |
| harness | 自己写 | OSS-Fuzz 官方 harness |
| 缺陷 | 预置，有 ground truth | 没有 ground truth |
| 用途 | 给系统**打分** | **探索性**测试 |

因此 `scripts/ossfuzz.py` 只报告事实（构建是否成功、跑了多少次、覆盖率多少、有没有崩溃），
不做检出率统计——真实项目没有答案可对。

## 已接入的项目

| 项目 | 上游 | harness | 说明 |
|---|---|---|---|
| `libyaml` | [yaml/libyaml](https://github.com/yaml/libyaml) | `libyaml_parser_fuzzer.c` | YAML 解析器，autotools，静态库。带项目官方 `yaml.dict` |
| `cjson` | [DaveGamble/cJSON](https://github.com/DaveGamble/cJSON) | `cjson_read_fuzzer.c` | 单文件 JSON 库，cmake/手编。输入前 4 字节是开关位 |
| `cjson-1.7.17` | 同上，旧 tag | 同上 | 用于验证同一管线能在不同上游版本上构建并 fuzz |

`libyaml` 在论文 §3.2 里正是 Suspicious Point 示例所用的库；`cjson` 出现在论文 §5.5 的
零日表格里。选它们不是随机的。

## 运行

```bash
# 构建 + 种子校验 + fuzz（默认每项目 120 秒，分 3 轮）
python scripts/ossfuzz.py

# 每个项目 5 分钟，并额外跑一遍完整 agent 管线
python scripts/ossfuzz.py --seconds 300 --split 5 --scan

# 只测一个项目
python scripts/ossfuzz.py --projects libyaml --seconds 60
```

结果写入 `runs/ossfuzz/<project>.json` 与 `runs/ossfuzz/summary.json`。

## 构建是怎么做的

真实项目不能像合成目标那样"把源文件丢给编译器"。每个项目带一个 `build.sh`，
fb2 通过 `Project.build`（见 `fb2/fuzz.py::BuildScript`）调用它，传入：

```
FB_SRC  FB_OUT  FB_CC  FB_CXX  FB_SANITIZER  FB_ENGINE  FB_RUNTIME  FB_HARNESS  FB_MANIFEST_DIR
```

脚本必须产出 `$FB_OUT/driver`（单输入驱动，用于验证 PoV）和 `$FB_OUT/engine`（fuzz 引擎）。

### 三个必须踩对的坑

1. **覆盖率必须来自库本身，不只是 harness。** 如果静态库用普通 `-fsanitize=address`
   构建，libFuzzer 只能看到 harness 那一个编译单元的覆盖——实测 `cov=4`，等于盲跑。
   必须给**整个项目**加 `-fsanitize=fuzzer-no-link`（OSS-Fuzz 的 `$CFLAGS` 就是这么做的）。
   加上之后同一目标 `cov` 从 4 涨到 **1400+**。
2. **单输入驱动不能用带 coverage 的库。** 它会引用 `__sanitizer_cov_*`，而单输入进程里没有
   libFuzzer 提供这些符号，链接失败。所以需要构建两份库：带 coverage 的给引擎，不带的给
   driver 与追踪二进制。
3. **路径含空格。** 本仓库路径是 `fuzzing brain`，`build.sh` 里任何未加引号的
   `$INC` 都会被壳层按空格拆开，表现为 clang 报
   `no such file or directory: 'brain/...'`。一律用 bash 数组 + `"${INC[@]}"`。

另外 clang 21 在本机找不到 gcc 的 `libstdc++` 符号链接，链接 libFuzzer 需要显式
`--gcc-install-dir=/usr/lib/gcc/x86_64-linux-gnu/15`，否则报 `cannot find -lstdc++`。

## 结果

`python scripts/ossfuzz.py --seconds 300 --split 5 --scan`，单核，每个项目 5 分钟、分 5 轮：

| 项目 | 引擎 | 总执行次数 | 峰值覆盖 | 崩溃 | 构建耗时 |
|---|---|---|---|---|---|
| `cjson` | libFuzzer | 4,306,272 | 329 | 0 | ~12 s |
| `cjson-1.7.17` | libFuzzer | 4,030,855 | 327 | 0 | ~12 s |
| `libyaml` | libFuzzer | 764,909 | 1591 | 0 | ~129 s（构建两份库） |
| **合计** | | **9,102,036** | | **0** | |

`libyaml` 的执行次数远低于 cJSON，因为 YAML 解析器被 ASan 插桩后每次执行的开销大得多
（约 2 kruns/s vs 约 800 kruns/s），覆盖的边却多得多（1591 vs 329）——两者不可直接比较。

原始数据：`runs/ossfuzz/<project>.json` 与 `runs/ossfuzz/summary.json`。

### 一次修对覆盖率前后的对比

这是接入真实项目时最有价值的一条实测：

| 库的构建方式 | 峰值覆盖 | 含义 |
|---|---|---|
| `-fsanitize=address`（只有 harness 被插桩） | **4** | libFuzzer 在盲跑，只看得到 harness 一个编译单元 |
| `-fsanitize=address -fsanitize=fuzzer-no-link`（整个库插桩） | **1408 → 1591** | 真正的覆盖引导 |

如果不做这个对比，就会得到"跑了 300 万次执行、覆盖 4 条边"这种看着很忙、实际上什么也没探索的
结果。`tests/test_ossfuzz.py` 把这条性质固化进了测试。

## 怎么读这些数字

**短时 fuzz 成熟项目找不到崩溃是预期结果，不是系统缺陷。** libyaml 与 cJSON 都是被
OSS-Fuzz 持续 fuzz 多年的项目，Google 的基础设施每天在上面跑数十亿次执行。本环境
用几分钟、单核、单种子集去跑，得到"没有崩溃"完全正常。

因此这些数字能说明的是：

* ✅ 管线能在**真实上游项目**上端到端跑通：克隆、按 sanitizer 构建、静态分析出真实函数、
  Direction/SP/Verifier/PoV 全部执行。
* ✅ 真实 libFuzzer 在跑，覆盖率真实增长（不是盲跑）。
* ❌ **不能**说明系统检出能力——真实项目没有 ground truth，没找到不等于没有。
* ❌ **不能**与论文的 41 个零日相比——那是数月、多机、大量预算的结果。

要验证**检出能力**，用合成语料（`docs/RESULTS.md`），那里有答案可对。要复现**零日发现**，
需要的不是几分钟，而是论文那样规模的预算与运行时间。

## 已知限制

* 只有两个项目接入。加更多项目只需复制一个目录、写 `build.sh`、填 `target.json`。
* 没有用 Docker 后端。本机 Docker daemon 未运行，因此用的是 WSL2 + 本机 clang，
  而不是 OSS-Fuzz 官方镜像。
* `cjson-1.7.17` 原本是为了验证 CVE-2023-50471 而建，但 60 秒 fuzz 与手工深层嵌套输入
  都未触发，故已撤回其 ground truth 声明（见该目录 `target.json` 的 description）。
  一个诚实的负面结果比一个编造的正例更有用。
