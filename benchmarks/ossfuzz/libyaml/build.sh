#!/bin/bash
# 构建 libyaml 的 OSS-Fuzz 官方 parser fuzzer。
#
# 由 fb2 的 TargetBuilder 调用，环境变量约定见 fb2/fuzz.py::BuildScript：
#   FB_SRC      项目源码根（本目录）
#   FB_OUT      输出目录
#   FB_CC       C 编译器
#   FB_CXX      C++ 编译器
#   FB_SANITIZER asan | ubsan | msan
#   FB_ENGINE   libfuzzer | builtin | none
#   FB_RUNTIME  本仓库的 runtime/ 目录
#   FB_HARNESS  harness 源文件绝对路径
#
# 必须产出：$FB_OUT/driver（必需）、$FB_OUT/engine（可选）、$FB_OUT/trace（可选）。
#
# 幂等：上游源码克隆到 upstream/，已存在则复用；harness 已存在则不覆盖。
#
# 注意：所有含路径的变量都必须走数组并加引号。本仓库的路径里有一个空格
# （"fuzzing brain"），未加引号的 `$INC` 会被壳层按空格拆成多个参数，
# 表现为 clang 报 `no such file or directory: 'brain/...'`。
set -eu

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UPSTREAM="$PROJECT_DIR/upstream/libyaml"
HARNESS_DIR="$PROJECT_DIR/harness"
BUILD="$FB_OUT/build"
mkdir -p "$BUILD"

# ---- 1. 取上游源码（幂等） ------------------------------------------------
if [ ! -d "$UPSTREAM" ]; then
  echo "[build] cloning libyaml"
  mkdir -p "$(dirname "$UPSTREAM")"
  git clone --depth 1 https://github.com/yaml/libyaml.git "$UPSTREAM"
fi
echo "[build] libyaml at $(git -C "$UPSTREAM" log --oneline -1)"

# ---- 2. 保证 harness 存在（首次运行会下载 OSS-Fuzz 的定义文件） ----------
mkdir -p "$HARNESS_DIR"
OSS_FUZZ_RAW="https://raw.githubusercontent.com/google/oss-fuzz/master/projects/libyaml"
for f in libyaml_parser_fuzzer.c yaml_write_handler.h yaml.dict; do
  if [ ! -s "$HARNESS_DIR/$f" ]; then
    echo "[build] fetching $f from oss-fuzz"
    curl -sS -o "$HARNESS_DIR/$f" "$OSS_FUZZ_RAW/$f"
  fi
done

# ---- 3. sanitizer 与编译标志 ----------------------------------------------
case "${FB_SANITIZER:-asan}" in
  asan)  SAN=(-fsanitize=address) ;;
  ubsan) SAN=(-fsanitize=undefined -fno-sanitize=bounds,object-size) ;;
  msan)  SAN=(-fsanitize=memory) ;;
  *)     echo "[build] unsupported sanitizer: $FB_SANITIZER" >&2; exit 2 ;;
esac
CC="${FB_CC:-clang}"
CXX="${FB_CXX:-clang++}"
# clang 21 在这里找不到 gcc 的 libstdc++ 符号链接，必须显式指定 gcc 安装目录。
GCC_DIR="$(dirname "$(gcc -print-file-name=libstdc++.so)")"
CFLAGS_COMMON=(-g -O1 -fno-omit-frame-pointer "${SAN[@]}" "--gcc-install-dir=$GCC_DIR")

# ---- 4. 构建两份静态库 ----------------------------------------------------
# 覆盖引导要生效，**库本身**必须带 coverage 插桩，而不只是 harness。OSS-Fuzz 靠
# 给整个项目套 $CFLAGS 做到这一点。这里构建两份：
#   cov   —— 带 -fsanitize=fuzzer-no-link，给 libFuzzer 引擎用
#   plain —— 不带 coverage，给单输入 driver 与追踪二进制用（否则会出现未定义的
#            __sanitizer_cov_* 符号，因为单输入进程没有 libFuzzer 提供它们）
COVERAGE=(-fsanitize=fuzzer-no-link)

build_lib() {
  local dir="$1"; shift
  local cflags="$1"
  (
    cd "$dir"
    make distclean >/dev/null 2>&1 || true
    ./bootstrap >/dev/null 2>&1 || true
    # shellcheck disable=SC2086
    CC="$CC" CFLAGS="$cflags" ./configure --disable-shared --enable-static >/dev/null
    make -j"$(nproc)" >/dev/null
  )
}

PLAIN_SRC="$UPSTREAM"
COV_SRC="$BUILD/cov-src"

echo "[build] plain library (for the driver)"
if [ ! -f "$PLAIN_SRC/src/.libs/libyaml.a" ]; then
  build_lib "$PLAIN_SRC" "${CFLAGS_COMMON[*]}"
fi
LIBYAML_PLAIN="$PLAIN_SRC/src/.libs/libyaml.a"

if [ "${FB_ENGINE:-none}" = "libfuzzer" ] || [ "${FB_ENGINE:-none}" = "builtin" ]; then
  echo "[build] coverage library (for the engine)"
  if [ ! -f "$COV_SRC/src/.libs/libyaml.a" ]; then
    rm -rf "$COV_SRC"
    cp -r "$UPSTREAM" "$COV_SRC"
    build_lib "$COV_SRC" "${CFLAGS_COMMON[*]} ${COVERAGE[*]}"
  fi
  LIBYAML_COV="$COV_SRC/src/.libs/libyaml.a"
fi

for lib in "$LIBYAML_PLAIN" "${LIBYAML_COV:-/dev/null}"; do
  [ -f "$lib" ] && echo "[build]   $lib ($(stat -c%s "$lib") bytes)"
done

INC=(-I"$UPSTREAM/include" -I"$UPSTREAM/src" -I"$HARNESS_DIR")
HARNESS="${FB_HARNESS:-$HARNESS_DIR/libyaml_parser_fuzzer.c}"

# ---- 5. fuzz 引擎 ----------------------------------------------------------
case "${FB_ENGINE:-none}" in
  libfuzzer)
    echo "[build] engine: libFuzzer"
    "$CC" "${CFLAGS_COMMON[@]}" -fsanitize=fuzzer "${INC[@]}" \
      "$HARNESS" "$LIBYAML_COV" -o "$FB_OUT/engine"
    ;;
  builtin)
    # 自研引擎自带 coverage 回调，用同一份插桩库即可。
    echo "[build] engine: builtin"
    "$CC" -O2 -g "${SAN[@]}" "--gcc-install-dir=$GCC_DIR" \
      -c "$FB_RUNTIME/fb_fuzz_engine.c" -o "$BUILD/engine.o"
    "$CC" "${CFLAGS_COMMON[@]}" "${INC[@]}" \
      "$HARNESS" "$BUILD/engine.o" "$LIBYAML_COV" -o "$FB_OUT/engine"
    ;;
  none) echo "[build] engine: none" ;;
  *) echo "[build] unknown FB_ENGINE=$FB_ENGINE" >&2; exit 4 ;;
esac

# ---- 6. 单输入驱动（验证 PoV 用，用 plain 库） ----------------------------
echo "[build] driver"
"$CC" "${CFLAGS_COMMON[@]}" -c "$FB_RUNTIME/fb_fuzz_driver.c" -o "$BUILD/driver_main.o"
"$CC" "${CFLAGS_COMMON[@]}" "${INC[@]}" -c "$HARNESS" -o "$BUILD/harness.o"
"$CC" "${SAN[@]}" "--gcc-install-dir=$GCC_DIR" \
  "$BUILD/driver_main.o" "$BUILD/harness.o" "$LIBYAML_PLAIN" -o "$FB_OUT/driver"

# ---- 7. 追踪版驱动（用 -finstrument-functions 重建库） --------------------
if [ "${FB_TRACE:-0}" = "1" ]; then
  echo "[build] trace build"
  TRACE_SRC="$BUILD/trace-src"
  rm -rf "$TRACE_SRC"
  cp -r "$UPSTREAM" "$TRACE_SRC"
  (
    cd "$TRACE_SRC"
    make distclean >/dev/null 2>&1 || true
    # shellcheck disable=SC2086
    CC="$CC" CFLAGS="${CFLAGS_COMMON[*]} -finstrument-functions -O0" \
      ./configure --disable-shared --enable-static >/dev/null
    make -j"$(nproc)" >/dev/null
  )
  "$CC" -O0 -g "${SAN[@]}" -finstrument-functions -no-pie "--gcc-install-dir=$GCC_DIR" \
    -c "$FB_RUNTIME/fb_trace.c" -o "$BUILD/trace_hook.o"
  "$CC" -O0 -g "${SAN[@]}" -no-pie "--gcc-install-dir=$GCC_DIR" \
    -c "$FB_RUNTIME/fb_fuzz_driver.c" -o "$BUILD/trace_driver.o"
  "$CC" "${CFLAGS_COMMON[@]}" -finstrument-functions -O0 -no-pie "${INC[@]}" \
    -c "$HARNESS" -o "$BUILD/trace_harness.o"
  "$CC" -no-pie "${SAN[@]}" "--gcc-install-dir=$GCC_DIR" \
    "$BUILD/trace_driver.o" "$BUILD/trace_hook.o" "$BUILD/trace_harness.o" \
    "$TRACE_SRC/src/.libs/libyaml.a" -o "$FB_OUT/trace"
fi

echo "[build] done; outputs:"
ls -l "$FB_OUT" | sed 's/^/[build]   /'
