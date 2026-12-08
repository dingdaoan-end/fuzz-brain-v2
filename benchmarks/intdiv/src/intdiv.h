/*
 * intdiv.h -- a small throughput/rate calculator.
 *
 * AFC-L benchmark target. A metrics bundle is a header plus a list of samples
 * (byte count, elapsed milliseconds). The calculator folds the samples into a
 * window, keeps a size histogram and a duration classification, and derives a
 * bits-per-second rate plus a compact text summary from it.
 */
#ifndef INTDIV_H
#define INTDIV_H

#include <stddef.h>
#include <stdint.h>

#define RD_MAGIC "RTCL"
#define RD_MAGIC_LEN 4
#define RD_HEADER_LEN 12

#define RD_VERSION_MAX 2
#define RD_MAX_SAMPLES 64
#define RD_MAX_BYTES 1000000000u
#define RD_MAX_DURATION_MS 60000u

#define RD_BUCKET_COUNT 8
#define RD_CLASS_COUNT 3
#define RD_REPORT_MAX 96

typedef struct {
  uint8_t version;
  uint8_t flags;
  uint16_t sample_count;
  uint32_t checksum;
} rd_header;

typedef struct {
  uint32_t bytes;
  uint32_t duration_ms;
} rd_sample;

typedef struct {
  uint32_t sample_count;
  uint64_t total_bytes;
  uint32_t total_ms;
  uint32_t peak_bytes;
  uint32_t rate_bps;
  /* Size histogram and duration classes, kept for the exporter's summary. */
  uint32_t buckets[RD_BUCKET_COUNT];
  uint32_t classes[RD_CLASS_COUNT];
} rd_window;

typedef struct {
  rd_header hdr;
  rd_window win;
  rd_sample samples[RD_MAX_SAMPLES];
  uint16_t count;
  uint32_t score;
  char report[RD_REPORT_MAX];
} rd_calc;

/* Parses a whole metrics bundle and computes its rate. Returns 0 on success
 * and a negative format error otherwise. */
int intdiv_run(const uint8_t *data, size_t size);

/* Computes bits per second for a sealed window. Exposed because the exporter
 * recomputes rates for windows it assembles from live counters. */
uint32_t intdiv_compute_rate(const rd_window *win);

#endif /* INTDIV_H */
