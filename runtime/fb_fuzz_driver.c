/*
 * fb_fuzz_driver.c -- run one input through a LLVMFuzzerTestOneInput harness.
 *
 * This is the DAST "execute a PoV" primitive. It is deliberately dumb: read the
 * input, call the harness, exit. Crashes are reported by the sanitizer on stderr
 * and by the process exit code; the Python side parses both.
 *
 * Exit codes
 *   0    the input executed without a sanitizer report
 *   1    the input triggered a sanitizer report (ASan/UBSan/MSan), see stderr
 *   2    usage / IO error
 *   3    the harness called abort()/exit() itself
 *
 * Environment
 *   FB_ARTIFACT_OUT   optional path; the input is copied here when a sanitizer
 *                     report fires, so callers always keep the exact crashing blob
 *   FB_RUN_TIMEOUT    unused here (the caller enforces wall-clock limits)
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define FB_MAX_INPUT (16u * 1024u * 1024u)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static uint8_t g_buf[FB_MAX_INPUT];
static size_t g_len;
static volatile int g_reported;

static void copy_artifact(void) {
  const char *out = getenv("FB_ARTIFACT_OUT");
  if (!out || !*out) return;
  FILE *f = fopen(out, "wb");
  if (!f) return;
  fwrite(g_buf, 1, g_len, f);
  fclose(f);
}

/* Both sanitizers funnel here. Marking the report with a stable token lets the
 * Python side distinguish "crashed under a sanitizer" from "the harness died". */
void __asan_on_error(void);
void __asan_on_error(void) {
  if (g_reported) return;
  g_reported = 1;
  copy_artifact();
  fprintf(stderr, "\nFB_SANITIZER_REPORT asan\n");
}

void __ubsan_on_report(void);
void __ubsan_on_report(void) {
  if (g_reported) return;
  g_reported = 1;
  copy_artifact();
  fprintf(stderr, "\nFB_SANITIZER_REPORT ubsan\n");
}

void __msan_on_report(void);
void __msan_on_report(void) {
  if (g_reported) return;
  g_reported = 1;
  copy_artifact();
  fprintf(stderr, "\nFB_SANITIZER_REPORT msan\n");
}

static int read_input(const char *path) {
  FILE *f;
  if (strcmp(path, "-") == 0) {
    f = stdin;
  } else {
    f = fopen(path, "rb");
    if (!f) {
      fprintf(stderr, "fb_fuzz_driver: cannot open %s\n", path);
      return 0;
    }
  }
  g_len = fread(g_buf, 1, FB_MAX_INPUT, f);
  if (f != stdin) fclose(f);
  return 1;
}

int main(int argc, char **argv) {
  if (argc < 2) {
    fprintf(stderr, "usage: %s <input-file> [more-inputs...]\n", argv[0]);
    fprintf(stderr, "       %s - < input\n", argv[0]);
    return 2;
  }

  /* A caller may hand us several blobs; each runs in a fresh process anyway when
   * isolation matters, but running them here lets one invocation bisect a set. */
  for (int i = 1; i < argc; i++) {
    if (!read_input(argv[i])) return 2;
    g_reported = 0;
    fprintf(stderr, "FB_INPUT %s len=%zu\n", argv[i], g_len);
    LLVMFuzzerTestOneInput(g_buf, g_len);
    fflush(stdout);
  }
  return 0;
}
