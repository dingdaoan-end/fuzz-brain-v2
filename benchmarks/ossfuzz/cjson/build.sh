#!/bin/bash
# 构建 cJSON 的 OSS-Fuzz 官方 read fuzzer。
#
# 与 libyaml 共用同一套环境变量约定（见 fb2/fuzz.py::BuildScript），另加：
#   CJSON_TAG  要构建的上游 tag（默认 master）。用于对比有漏洞/已修复的版本。
#
# 幂等：源码按 tag 克隆到 upstream/cjson-<tag>/，可共存多个版本。
set -eu

# 用 fb2 传入的项目根，而不是脚本自身位置——这样 cjson-1.7.17 这种
# “旧版本 manifest，共用一个 build.sh” 的布局也能正确定位。
PROJECT_DIR="${FB_SRC:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
TAG="${CJSON_TAG:-master}"
UPSTREAM="$PROJECT_DIR/upstream/cjson-$TAG"
BUILD="$FB_OUT/build"
mkdir -p "$BUILD"

# ---- 1. 取上游源码（按 tag） ----------------------------------------------
if [ ! -d "$UPSTREAM" ]; then
  echo "[build] cloning cJSON @ $TAG"
  mkdir -p "$(dirname "$UPSTREAM")"
  git clone --quiet https://github.com/DaveGamble/cJSON.git "$UPSTREAM"
  if [ "$TAG" != "master" ]; then
    git -C "$UPSTREAM" checkout --quiet "$TAG"
  fi
fi
echo "[build] cJSON at $(git -C "$UPSTREAM" describe --tags --always 2>/dev/null || echo "$TAG")"

# ---- 2. sanitizer 与标志 ---------------------------------------------------
case "${FB_SANITIZER:-asan}" in
  asan)  SAN=(-fsanitize=address) ;;
  ubsan) SAN=(-fsanitize=undefined -fno-sanitize=bounds,object-size) ;;
  msan)  SAN=(-fsanitize=memory) ;;
  *)     echo "[build] unsupported sanitizer: $FB_SANITIZER" >&2; exit 2 ;;
esac
CC="${FB_CC:-clang}"
GCC_DIR="$(dirname "$(gcc -print-file-name=libstdc++.so)")"
CFLAGS_COMMON=(-g -O1 -fno-omit-frame-pointer "${SAN[@]}" "--gcc-install-dir=$GCC_DIR")
COVERAGE=(-fsanitize=fuzzer-no-link)

INC=(-I"$UPSTREAM")
# The official harness lives inside the upstream tree and includes "../cJSON.h".
# Older tags (e.g. v1.7.10) predate the fuzzing/ directory, so fall back to the
# copy kept in this repository and adapt that one relative include — otherwise the
# harness cannot be built against an old release at all.
HARNESS="$UPSTREAM/fuzzing/cjson_read_fuzzer.c"
if [ ! -f "$HARNESS" ]; then
  SAVED="${FB_HARNESS:-$PROJECT_DIR/../cjson/harness/cjson_read_fuzzer.c}"
  if [ -f "$SAVED" ]; then
    HARNESS="$BUILD/cjson_read_fuzzer_adapted.c"
    sed 's|#include "../cJSON.h"|#include "cJSON.h"|' "$SAVED" > "$HARNESS"
    echo "[build] upstream has no fuzzing/ harness; adapted the saved copy"
  fi
fi
[ -f "$HARNESS" ] || { echo "[build] harness missing: $HARNESS" >&2; exit 3; }
echo "[build] harness: $HARNESS"

# cJSON 是单文件库（cJSON.c），所以“带覆盖的库”只需再编译一个目标文件。
cov_obj() {
  local out="$1"
  "$CC" "${CFLAGS_COMMON[@]}" "${COVERAGE[@]}" "${INC[@]}" \
    -c "$UPSTREAM/cJSON.c" -o "$out"
}
plain_obj() {
  local out="$1"
  "$CC" "${CFLAGS_COMMON[@]}" "${INC[@]}" -c "$UPSTREAM/cJSON.c" -o "$out"
}

# ---- 3. fuzz 引擎 ----------------------------------------------------------
case "${FB_ENGINE:-none}" in
  libfuzzer)
    echo "[build] engine: libFuzzer"
    cov_obj "$BUILD/cjson_cov.o"
    "$CC" "${CFLAGS_COMMON[@]}" "${COVERAGE[@]}" "${INC[@]}" \
      -c "$HARNESS" -o "$BUILD/harness_cov.o"
    "$CC" "${SAN[@]}" "--gcc-install-dir=$GCC_DIR" -fsanitize=fuzzer \
      "$BUILD/harness_cov.o" "$BUILD/cjson_cov.o" -o "$FB_OUT/engine"
    ;;
  builtin)
    echo "[build] engine: builtin"
    cov_obj "$BUILD/cjson_cov.o"
    "$CC" "${CFLAGS_COMMON[@]}" "${COVERAGE[@]}" "${INC[@]}" \
      -c "$HARNESS" -o "$BUILD/harness_cov.o"
    "$CC" -O2 -g "${SAN[@]}" "--gcc-install-dir=$GCC_DIR" \
      -c "$FB_RUNTIME/fb_fuzz_engine.c" -o "$BUILD/engine.o"
    "$CC" "${SAN[@]}" "--gcc-install-dir=$GCC_DIR" \
      "$BUILD/harness_cov.o" "$BUILD/cjson_cov.o" "$BUILD/engine.o" -o "$FB_OUT/engine"
    ;;
  none) echo "[build] engine: none" ;;
  *) echo "[build] unknown FB_ENGINE=$FB_ENGINE" >&2; exit 4 ;;
esac

# ---- 4. 单输入驱动（plain 库，避免未定义的 __sanitizer_cov_*）------------
echo "[build] driver"
plain_obj "$BUILD/cjson_plain.o"
"$CC" "${CFLAGS_COMMON[@]}" -c "$FB_RUNTIME/fb_fuzz_driver.c" -o "$BUILD/driver_main.o"
"$CC" "${CFLAGS_COMMON[@]}" "${INC[@]}" -c "$HARNESS" -o "$BUILD/harness.o"
"$CC" "${SAN[@]}" "--gcc-install-dir=$GCC_DIR" \
  "$BUILD/driver_main.o" "$BUILD/harness.o" "$BUILD/cjson_plain.o" -o "$FB_OUT/driver"

# ---- 5. 追踪版驱动 ---------------------------------------------------------
if [ "${FB_TRACE:-0}" = "1" ]; then
  echo "[build] trace build"
  "$CC" -O0 -g "${SAN[@]}" -finstrument-functions -no-pie "--gcc-install-dir=$GCC_DIR" \
    -c "$FB_RUNTIME/fb_trace.c" -o "$BUILD/trace_hook.o"
  "$CC" -O0 -g "${SAN[@]}" -no-pie "--gcc-install-dir=$GCC_DIR" \
    -c "$FB_RUNTIME/fb_fuzz_driver.c" -o "$BUILD/trace_driver.o"
  "$CC" -O0 -g "${SAN[@]}" -finstrument-functions -no-pie "--gcc-install-dir=$GCC_DIR" \
    "${INC[@]}" -c "$UPSTREAM/cJSON.c" -o "$BUILD/trace_cjson.o"
  "$CC" -O0 -g "${SAN[@]}" -finstrument-functions -no-pie "--gcc-install-dir=$GCC_DIR" \
    "${INC[@]}" -c "$HARNESS" -o "$BUILD/trace_harness.o"
  "$CC" -no-pie "${SAN[@]}" "--gcc-install-dir=$GCC_DIR" \
    "$BUILD/trace_driver.o" "$BUILD/trace_hook.o" "$BUILD/trace_cjson.o" \
    "$BUILD/trace_harness.o" -o "$FB_OUT/trace"
fi

echo "[build] done; outputs:"
ls -l "$FB_OUT" | sed 's/^/[build]   /'
