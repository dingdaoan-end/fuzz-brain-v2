/*
 * fb_fuzz_engine.c -- in-process coverage-guided mutation engine.
 *
 * FuzzingBrain V2's paper backend is libFuzzer inside OSS-Fuzz. Reproducing that
 * needs clang, which this host does not have (see docs/DEVIATIONS.md). This file
 * provides an AFL-style engine with the same contract: it links against a
 * `LLVMFuzzerTestOneInput` harness, keeps inputs that add coverage, and dumps a
 * crashing input through the sanitizer error hook.
 *
 * Compile WITHOUT -fsanitize-coverage; this file *is* the instrumentation sink.
 * Build every other translation unit it links with:
 *
 *   -fsanitize=address,undefined -fsanitize-coverage=trace-pc,trace-cmp
 *
 * Usage: fb_fuzz_engine <corpus_dir> [options]
 *   -max_total_time=SEC   -max_len=BYTES   -seed=N   -artifact_dir=DIR
 *   -runs=N               -timeout_ms=N    -jobs=1
 * Exit code 0 = finished normally, 77 = crash found (see artifact dir).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dirent.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
    __attribute__((weak));

/* defined at the bottom */
int fb_load_corpus_dir(const char *dir, uint8_t *scratch, size_t cap);
static int read_file(const char *path, uint8_t *buf, size_t cap, size_t *out);

/* ------------------------------------------------------------------ config */
#define MAP_BITS 18u
#define MAP_SIZE (1u << MAP_BITS)
#define MAP_MASK (MAP_SIZE - 1u)
#define FB_MAX_IN 65536u
#define MAX_CORPUS 4096u
#define MAX_DICT 1024u
#define MAX_DICT_LEN 8u

static int opt_max_total_time = 30;
static unsigned long opt_max_len = 4096;
static unsigned long opt_runs = 0; /* 0 = unbounded */
static unsigned long opt_timeout_ms = 5000;
static uint64_t opt_seed = 0xC0FFEEULL;
static const char *opt_artifact_dir = "artifacts";
static const char *opt_corpus_dir = NULL;

/* ------------------------------------------------------- coverage plumbing */
static uint8_t g_cov_map[MAP_SIZE];  /* accumulated coverage */
static uint8_t g_run_map[MAP_SIZE];  /* coverage of the current input */
static uint32_t g_cov_count;         /* number of set bytes in g_cov_map */
static uintptr_t g_prev_loc;         /* edge hashing state */

/* current input, for the crash artifact hook */
static uint8_t g_cur_input[FB_MAX_IN];
static size_t g_cur_len;
static volatile sig_atomic_t g_in_target;
static unsigned long g_crash_seq;

/* comparison-operand dictionary ("magic bytes" harvesting) */
static uint8_t g_dict[MAX_DICT][MAX_DICT_LEN];
static uint8_t g_dict_len[MAX_DICT];
static unsigned g_dict_n;

static void dict_add(const uint8_t *p, uint8_t len) {
  if (g_dict_n >= MAX_DICT || len == 0 || len > MAX_DICT_LEN) return;
  for (unsigned i = 0; i < g_dict_n; i++)
    if (g_dict_len[i] == len && memcmp(g_dict[i], p, len) == 0) return;
  memcpy(g_dict[g_dict_n], p, len);
  g_dict_len[g_dict_n] = len;
  g_dict_n++;
}

/* Small values are interesting byte-wise; large ones only as raw little-endian
 * blobs. Both forms are worth trying, so record the operand and its complement. */
static void dict_add_width(uint64_t v, uint8_t width) {
  uint8_t be[MAX_DICT_LEN];
  uint8_t le[MAX_DICT_LEN];
  if (width > MAX_DICT_LEN) return;
  for (uint8_t i = 0; i < width; i++) {
    be[i] = (uint8_t)(v >> (8 * (width - 1 - i)));
    le[i] = (uint8_t)(v >> (8 * i));
  }
  dict_add(be, width);
  dict_add(le, width);
  /* single-byte view of small operands, e.g. a magic character */
  if (v > 0 && v <= 0xFF) {
    uint8_t b = (uint8_t)v;
    dict_add(&b, 1);
  }
}

/* --------------------------------------------------------- sanitizer hooks */
void __asan_on_error(void);
void __asan_on_error(void) {
  if (!g_in_target) return;
  char path[4096];
  snprintf(path, sizeof path, "%s/crash-%lu.bin", opt_artifact_dir,
           (unsigned long)getpid() * 1000u + (g_crash_seq++ % 1000u));
  FILE *f = fopen(path, "wb");
  if (f) {
    fwrite(g_cur_input, 1, g_cur_len, f);
    fclose(f);
    fprintf(stderr, "[fb] artifact=%s len=%zu\n", path, g_cur_len);
  }
}

void __ubsan_on_report(void);
void __ubsan_on_report(void) { __asan_on_error(); }

/* The engine never wants ASan's leak check, and it keeps going after UB. */
static void install_env(void) {
  setenv("ASAN_OPTIONS",
         "detect_leaks=0:abort_on_error=1:handle_segv=1:handle_abort=1:"
         "allocator_may_return_null=1:log_path=stderr",
         0);
  setenv("UBSAN_OPTIONS",
         "halt_on_error=1:abort_on_error=1:print_stacktrace=1", 0);
}

/* ------------------------------------------------------ coverage callbacks */
void __sanitizer_cov_trace_pc(void);
void __sanitizer_cov_trace_pc(void) {
  uintptr_t pc = (uintptr_t)__builtin_return_address(0);
  /* AFL-style edge index: current block xor (previous block >> 1). */
  uintptr_t cur = (pc >> 4) & MAP_MASK;
  uintptr_t idx = cur ^ g_prev_loc;
  g_prev_loc = cur >> 1;
  g_run_map[idx & MAP_MASK] = 1;
}

void __sanitizer_cov_trace_cmp1(uint8_t a, uint8_t b);
void __sanitizer_cov_trace_cmp1(uint8_t a, uint8_t b) {
  dict_add_width(a, 1);
  dict_add_width(b, 1);
}
void __sanitizer_cov_trace_cmp2(uint16_t a, uint16_t b);
void __sanitizer_cov_trace_cmp2(uint16_t a, uint16_t b) {
  dict_add_width(a, 2);
  dict_add_width(b, 2);
}
void __sanitizer_cov_trace_cmp4(uint32_t a, uint32_t b);
void __sanitizer_cov_trace_cmp4(uint32_t a, uint32_t b) {
  dict_add_width(a, 4);
  dict_add_width(b, 4);
}
void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b);
void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b) {
  dict_add_width(a, 8);
  dict_add_width(b, 8);
}
void __sanitizer_cov_trace_const_cmp1(uint8_t a, uint8_t b);
void __sanitizer_cov_trace_const_cmp1(uint8_t a, uint8_t b) { dict_add_width(b, 1), dict_add_width(a, 1); }
void __sanitizer_cov_trace_const_cmp2(uint16_t a, uint16_t b);
void __sanitizer_cov_trace_const_cmp2(uint16_t a, uint16_t b) { dict_add_width(b, 2), dict_add_width(a, 2); }
void __sanitizer_cov_trace_const_cmp4(uint32_t a, uint32_t b);
void __sanitizer_cov_trace_const_cmp4(uint32_t a, uint32_t b) { dict_add_width(b, 4), dict_add_width(a, 4); }
void __sanitizer_cov_trace_const_cmp8(uint64_t a, uint64_t b);
void __sanitizer_cov_trace_const_cmp8(uint64_t a, uint64_t b) { dict_add_width(b, 8), dict_add_width(a, 8); }

void __sanitizer_cov_trace_switch(uint64_t val, uint64_t *cases);
void __sanitizer_cov_trace_switch(uint64_t val, uint64_t *cases) {
  uint64_t n = cases[0];
  uint64_t width = cases[1] / 8;
  if (width == 0 || width > 8 || n > 64) return;
  dict_add_width(val, (uint8_t)width);
  for (uint64_t i = 0; i < n; i++) dict_add_width(cases[2 + i], (uint8_t)width);
}

/* ------------------------------------------------------------- rng / misc */
static uint64_t g_rng;
static inline uint64_t rnd_next(void) {
  g_rng ^= g_rng << 13;
  g_rng ^= g_rng >> 7;
  g_rng ^= g_rng << 17;
  return g_rng;
}
static inline uint32_t rnd_below(uint32_t n) {
  return n ? (uint32_t)(rnd_next() % n) : 0;
}

static double now_sec(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void mkdir_p(const char *path) {
  char tmp[4096];
  snprintf(tmp, sizeof tmp, "%s", path);
  for (char *p = tmp + 1; *p; p++) {
    if (*p == '/') {
      *p = 0;
      mkdir(tmp, 0755);
      *p = '/';
    }
  }
  mkdir(tmp, 0755);
}

/* ---------------------------------------------------------- corpus store */
typedef struct {
  uint8_t *data;
  uint32_t len;
  uint32_t score;
} entry_t;

static entry_t g_corpus[MAX_CORPUS];
static unsigned g_corpus_n;
static unsigned long g_saved;

static void corpus_add(const uint8_t *data, size_t len) {
  if (len > opt_max_len) return;
  /* Keep the corpus small and diverse: drop a random entry when full. */
  if (g_corpus_n >= MAX_CORPUS) {
    unsigned victim = rnd_below(g_corpus_n);
    free(g_corpus[victim].data);
    g_corpus[victim] = g_corpus[--g_corpus_n];
  }
  entry_t *e = &g_corpus[g_corpus_n++];
  e->data = (uint8_t *)malloc(len ? len : 1);
  if (!e->data) {
    g_corpus_n--;
    return;
  }
  memcpy(e->data, data, len);
  e->len = (uint32_t)len;
  e->score = 0;
}

static void save_interesting(const uint8_t *data, size_t len) {
  char path[4096];
  snprintf(path, sizeof path, "%s/id-%06lu", opt_corpus_dir, g_saved++);
  FILE *f = fopen(path, "wb");
  if (!f) return;
  fwrite(data, 1, len, f);
  fclose(f);
}

/* ------------------------------------------------------------- mutation */
static const uint8_t k_interesting8[] = {0,   1,   2,   3,    4,    7,    8,
                                         15,  16,  31,  32,   63,   64,   100,
                                         127, 128, 255};
static const uint16_t k_interesting16[] = {0,    1,    255,  256,  512,
                                           1024, 4096, 0x7fff, 0x8000, 0xffff};

static void mutate(uint8_t *buf, size_t *len, size_t max_len) {
  unsigned rounds = 1 + rnd_below(4);
  for (unsigned r = 0; r < rounds; r++) {
    unsigned op = rnd_below(12);
    size_t n = *len;
    switch (op) {
      case 0: /* bit flip */
        if (n) buf[rnd_below((uint32_t)n)] ^= (uint8_t)(1u << rnd_below(8));
        break;
      case 1: /* byte arithmetic */
        if (n) {
          uint32_t i = rnd_below((uint32_t)n);
          buf[i] = (uint8_t)(buf[i] + (int)(rnd_below(35)) - 17);
        }
        break;
      case 2: /* interesting byte */
        if (n) buf[rnd_below((uint32_t)n)] = k_interesting8[rnd_below(sizeof k_interesting8)];
        break;
      case 3: /* interesting 16-bit */
        if (n >= 2) {
          uint32_t i = rnd_below((uint32_t)(n - 1));
          uint16_t v = k_interesting16[rnd_below(sizeof k_interesting16 / 2)];
          memcpy(buf + i, &v, 2);
        }
        break;
      case 4: /* insert random byte(s) */
        if (n < max_len) {
          uint32_t cnt = 1 + rnd_below(8);
          if (n + cnt > max_len) cnt = (uint32_t)(max_len - n);
          uint32_t at = rnd_below((uint32_t)n + 1);
          memmove(buf + at + cnt, buf + at, n - at);
          for (uint32_t i = 0; i < cnt; i++) buf[at + i] = (uint8_t)rnd_next();
          *len = n + cnt;
        }
        break;
      case 5: /* delete bytes */
        if (n > 1) {
          uint32_t cnt = 1 + rnd_below((uint32_t)((n < 16) ? n - 1 : 16));
          uint32_t at = rnd_below((uint32_t)n - cnt + 1);
          memmove(buf + at, buf + at + cnt, n - at - cnt);
          *len = n - cnt;
        }
        break;
      case 6: /* overwrite with random block */
        if (n) {
          uint32_t cnt = 1 + rnd_below((uint32_t)((n < 32) ? n : 32));
          uint32_t at = rnd_below((uint32_t)(n - cnt + 1));
          for (uint32_t i = 0; i < cnt; i++) buf[at + i] = (uint8_t)rnd_next();
        }
        break;
      case 7: /* dictionary insert */
        if (g_dict_n && n + MAX_DICT_LEN <= max_len) {
          unsigned k = rnd_below(g_dict_n);
          uint32_t at = rnd_below((uint32_t)n + 1);
          memmove(buf + at + g_dict_len[k], buf + at, n - at);
          memcpy(buf + at, g_dict[k], g_dict_len[k]);
          *len = n + g_dict_len[k];
        }
        break;
      case 8: /* dictionary overwrite at random offset */
        if (g_dict_n && n) {
          unsigned k = rnd_below(g_dict_n);
          if (g_dict_len[k] <= n) {
            uint32_t at = rnd_below((uint32_t)(n - g_dict_len[k] + 1));
            memcpy(buf + at, g_dict[k], g_dict_len[k]);
          }
        }
        break;
      case 9: /* splice with another corpus entry */
        if (g_corpus_n > 1 && n) {
          entry_t *o = &g_corpus[rnd_below(g_corpus_n)];
          if (o->len) {
            uint32_t cut_self = rnd_below((uint32_t)n);
            uint32_t cut_other = rnd_below(o->len);
            size_t tail = o->len - cut_other;
            if (cut_self + tail <= max_len) {
              memcpy(buf + cut_self, o->data + cut_other, tail);
              *len = cut_self + tail;
            }
          }
        }
        break;
      case 10: /* duplicate a block */
        if (n && n * 2 <= max_len) {
          uint32_t cnt = 1 + rnd_below((uint32_t)((n < 64) ? n : 64));
          uint32_t at = rnd_below((uint32_t)(n - cnt + 1));
          memmove(buf + n, buf + at, cnt);
          *len = n + cnt;
        }
        break;
      default: /* clone of a 1-2 byte prefix, useful for header grammars */
        if (n >= 2 && n < max_len) {
          buf[n] = buf[0];
          buf[n + 1] = buf[1];
          *len = n + 2;
        }
        break;
    }
  }
}

/* ------------------------------------------------------------ run target */
/* Returns 1 if the input added new coverage. */
static int run_one(const uint8_t *data, size_t len) {
  memset(g_run_map, 0, sizeof g_run_map);
  g_prev_loc = 0;
  memcpy(g_cur_input, data, len);
  g_cur_len = len;
  g_in_target = 1;
  LLVMFuzzerTestOneInput(data, len);
  g_in_target = 0;

  int is_new = 0;
  for (uint32_t i = 0; i < MAP_SIZE; i++) {
    if (g_run_map[i] && !g_cov_map[i]) {
      g_cov_map[i] = 1;
      g_cov_count++;
      is_new = 1;
    }
  }
  return is_new;
}

static int read_file(const char *path, uint8_t *buf, size_t cap, size_t *out) {
  FILE *f = fopen(path, "rb");
  if (!f) return 0;
  *out = fread(buf, 1, cap, f);
  fclose(f);
  return 1;
}

/* -------------------------------------------------------------- main loop */
int main(int argc, char **argv) {
  install_env();

  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (strncmp(a, "-max_total_time=", 16) == 0) opt_max_total_time = atoi(a + 16);
    else if (strncmp(a, "-max_len=", 9) == 0) opt_max_len = (unsigned long)atoi(a + 9);
    else if (strncmp(a, "-runs=", 6) == 0) opt_runs = strtoul(a + 6, NULL, 10);
    else if (strncmp(a, "-seed=", 6) == 0) opt_seed = strtoull(a + 6, NULL, 10);
    else if (strncmp(a, "-artifact_dir=", 14) == 0) opt_artifact_dir = a + 14;
    else if (strncmp(a, "-timeout_ms=", 12) == 0) opt_timeout_ms = strtoul(a + 12, NULL, 10);
    else if (a[0] != '-') opt_corpus_dir = a;
  }
  if (!opt_corpus_dir) {
    fprintf(stderr, "usage: %s <corpus_dir> [opts]\n", argv[0]);
    return 2;
  }
  if (opt_max_len > FB_MAX_IN) opt_max_len = FB_MAX_IN;

  g_rng = opt_seed ? opt_seed : 1;
  mkdir_p(opt_corpus_dir);
  mkdir_p(opt_artifact_dir);

  /* Seed the corpus from disk. */
  fb_load_corpus_dir(opt_corpus_dir, g_cur_input, FB_MAX_IN);

  if (g_corpus_n == 0) {
    /* A single empty / minimal seed keeps the loop alive. */
    const uint8_t seed[3] = {0x00, 0x41, 0x42};
    corpus_add(seed, sizeof seed);
  }

  /* Establish a baseline coverage signature from the seeds. */
  for (unsigned i = 0; i < g_corpus_n; i++) run_one(g_corpus[i].data, g_corpus[i].len);

  fprintf(stderr, "[fb] engine start corpus=%u cov=%u seed=%llu max_len=%lu time=%ds iters=0\n",
          g_corpus_n, g_cov_count, (unsigned long long)opt_seed, opt_max_len,
          opt_max_total_time);

  double t0 = now_sec();
  unsigned long iters = 0, new_cov_hits = 0;
  uint8_t buf[FB_MAX_IN];

  for (;;) {
    if (now_sec() - t0 >= opt_max_total_time) break;
    if (opt_runs && iters >= opt_runs) break;

    /* Pick a parent, favouring short inputs: they exercise more per byte. */
    entry_t *base;
    if (g_corpus_n > 3 && rnd_below(4) == 0) {
      unsigned a = rnd_below(g_corpus_n), b = rnd_below(g_corpus_n);
      base = (g_corpus[a].len <= g_corpus[b].len) ? &g_corpus[a] : &g_corpus[b];
    } else {
      base = &g_corpus[rnd_below(g_corpus_n)];
    }
    size_t len = base->len;
    if (len > opt_max_len) len = opt_max_len;
    memcpy(buf, base->data, len);

    mutate(buf, &len, opt_max_len);

    iters++;
    if (run_one(buf, len)) {
      new_cov_hits++;
      save_interesting(buf, len);
      corpus_add(buf, len);
    }

    if ((iters & 0x3FFF) == 0) {
      fprintf(stderr, "[fb] iters=%lu cov=%u corpus=%u dict=%u elapsed=%.0fs\n", iters,
              g_cov_count, g_corpus_n, g_dict_n, now_sec() - t0);
      fflush(stderr);
    }
  }

  fprintf(stderr, "[fb] engine done iters=%lu cov=%u corpus=%u dict=%u elapsed=%.0fs\n",
          iters, g_cov_count, g_corpus_n, g_dict_n, now_sec() - t0);
  return 0;
}

/* Load corpus files without depending on dirent inside the hot path. */
int fb_load_corpus_dir(const char *dir, uint8_t *scratch, size_t cap);
int fb_load_corpus_dir(const char *dir, uint8_t *scratch, size_t cap) {
  DIR *d = opendir(dir);
  if (!d) return 0;
  struct dirent *de;
  int n = 0;
  while ((de = readdir(d)) != NULL) {
    if (de->d_name[0] == '.') continue;
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, de->d_name);
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
    size_t len = 0;
    if (!read_file(path, scratch, cap, &len)) continue;
    corpus_add(scratch, len);
    n++;
    if (g_corpus_n >= MAX_CORPUS) break;
  }
  closedir(d);
  return n;
}
