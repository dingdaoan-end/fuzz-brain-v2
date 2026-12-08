/*
 * fb_trace.c -- function-level execution tracing.
 *
 * The paper's `trace_pov` DAST tool reports "which functions were executed and
 * where the path diverged from the target". GCC/Clang's -finstrument-functions
 * gives exactly that: a callback on every function entry/exit with the function's
 * address. The binary must be linked -no-pie so the addresses are absolute and a
 * separate process can resolve them with addr2line against the same binary.
 *
 * IMPORTANT: do not compile this file with -finstrument-functions, or the hooks
 * instrument themselves and recurse forever.
 *
 * Output (FB_TRACE_OUT, default "fb_trace.out"), one event per line:
 *   E <hexaddr>     function entered
 *   X <hexaddr>     function exited
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define FB_TRACE_MAX_EVENTS 200000u

static FILE *g_out;
static unsigned long g_events;
static int g_depth;
static int g_disabled;

static void open_out(void) {
  if (g_out || g_disabled) return;
  const char *path = getenv("FB_TRACE_OUT");
  if (!path || !*path) path = "fb_trace.out";
  g_out = fopen(path, "w");
  if (!g_out) g_disabled = 1;
}

void __cyg_profile_func_enter(void *fn, void *caller);
void __cyg_profile_func_enter(void *fn, void *caller) {
  (void)caller;
  if (g_disabled) return;
  open_out();
  if (!g_out) return;
  if (g_events >= FB_TRACE_MAX_EVENTS) {
    g_disabled = 1;
    fprintf(g_out, "# truncated at %u events\n", FB_TRACE_MAX_EVENTS);
    return;
  }
  /* Record everything. Only translation units compiled with
   * -finstrument-functions call this hook, and the driver's main deliberately is
   * not, so the first event is already the fuzz entry point. Skipping a fixed
   * number of frames here would silently hide the two most important ones. */
  g_depth++;
  fprintf(g_out, "E %p\n", fn);
  g_events++;
}

void __cyg_profile_func_exit(void *fn, void *caller);
void __cyg_profile_func_exit(void *fn, void *caller) {
  (void)caller;
  if (g_disabled || !g_out) return;
  if (g_depth > 0) g_depth--;
  if (g_events >= FB_TRACE_MAX_EVENTS) return;
  fprintf(g_out, "X %p\n", fn);
  g_events++;
}

__attribute__((destructor)) static void fb_trace_close(void) {
  if (g_out) {
    fflush(g_out);
    fclose(g_out);
    g_out = NULL;
    fprintf(stderr, "[fb] trace events=%lu\n", g_events);
  }
}
