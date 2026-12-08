# OSS-Fuzz 集成路径

论文的后端是 Google OSS-Fuzz（§2.1、§3.1）：一个目标就是在 `oss-fuzz` 仓库里登记的项目，
在自带 clang、libFuzzer 与各 sanitizer 的镜像里构建。本目录提供这条路径，好让复现不只
在笔记本的等价物上成立，而是能跑在论文用的基础设施上。

**状态：已提供，未验证。** 构建环境中 Docker daemon 没有运行（`docker info` 报
`cannot find the file npipe:////./pipe/dockerDesktopLinuxEngine`），拉取镜像所需的网络
在本环境中也不可用。默认 WSL2 后端跑的是**同一份 Python 代码**，只是 `Runner` 与编译器
不同。下面的命令应当理解为"预期的集成方式"，而不是已被验证的主张。

## 为什么容器有用

| 需求 | WSL2 后端（默认） | Docker 后端 |
|---|---|---|
| AddressSanitizer | 有（GCC 15） | 有 |
| libFuzzer | **没有**（GCC 无 `-fsanitize=fuzzer`） | 有（clang） |
| 构建 OSS-Fuzz 项目 | 不能 | 能 |
| MemorySanitizer | 不能 | 能 |
| 工具链可复现 | 依赖主机 | 镜像固定 |

使用 Docker 后端时，`FuzzEngine` 会自动选择 libFuzzer
（`settings.fuzz_engine == "auto"` 且存在 clang 构建），因此
`runtime/fb_fuzz_engine.c` 这套替身不再参与 fuzzing。`docs/DEVIATIONS.md` 里的 D3 就此
闭合。

## 使用方法

```bash
python -m fb2 scan <target> --backend docker
```

`DockerRunner` 把工作根目录挂载到 `/src`，并重写指向其中的参数。默认镜像是
`gcr.io/oss-fuzz-base/base-builder`。

## 构建真实的 OSS-Fuzz 项目

预期流程与 OSS-Fuzz 自身一致：

```bash
# 1. 克隆
git clone --depth 1 https://github.com/google/oss-fuzz.git
cd oss-fuzz && python infra/helper.py build_image libpng

# 2. 带 sanitizer 与覆盖插桩构建
python infra/helper.py build_fuzzers --sanitizer address libpng

# 3. 让 Fuzz Introspector 产出函数/调用图报告
python infra/helper.py introspector libpng

# 4. 把报告交给 FuzzingBrain V2
cp build/out/libpng/introspector-report.json <target>/introspector.json
python -m fb2 scan <target> --backend docker
```

第 3 步是把论文 §3.3.1 落地成具体动作的地方：`fb2/analysis.py::load_introspector` 会读取
该 JSON，构建出与词法分析器从源码构建的完全相同的 `CallGraph`，因此其他模块无需知道
两者差别。

## 本仓库的最小镜像

```dockerfile
FROM gcr.io/oss-fuzz-base/base-builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip python3-venv \
    && rm -rf /var/lib/apt/lists/*

RUN python3 -m venv /opt/fb2 && /opt/fb2/bin/pip install --no-cache-dir fastmcp pytest
ENV PATH="/opt/fb2/bin:${PATH}"

WORKDIR /src
# 仓库由 DockerRunner 挂载到 /src，因此不需要 COPY 进来。
CMD ["bash"]
```

构建与使用：

```bash
docker build -t fb2-builder -f docker/Dockerfile .
FB2_BACKEND=docker python -m fb2 selftest chunkimg
```

## 换到真实主机后先查什么

1. `python -m fb2 selftest chunkimg --backend docker` —— 构建、运行、追踪，以及三个
   ground truth PoV 全部通过。
2. `python -m pytest tests -q` —— 集成测试从 `FB2_TEST_BACKEND` 读取后端。
3. `python -m fb2 scan chunkimg --backend docker` —— 确认引擎日志里的 `fuzz_engine`
   是 `libfuzzer` 而不是 `builtin`。
