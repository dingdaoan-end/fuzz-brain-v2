/*
 * intdiv.c -- throughput/rate calculator (AFC-L benchmark target).
 *
 * Bundle layout:
 *
 *   header : magic "RTCL" | version | flags | sample_count | crc
 *   sample : bytes u32 | duration_ms u32
 *
 * Samples are validated one by one: a zero byte count is rejected, an
 * oversized byte count is rejected, and a duration above the per-sample cap is
 * rejected. A zero duration is legal: it marks an instantaneous counter read.
 *
 * Seeded defect (see target.json):
 *   integer-divide-by-zero  intdiv_compute_rate()  -- the window's total
 *   duration is the sum of per-sample durations, and a bundle made only of
 *   zero-duration samples leaves the divisor at zero.
 */
#include "intdiv.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------ primitives */

static uint16_t rd_rd_u16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static uint32_t rd_rd_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static uint32_t rd_checksum(const uint8_t *hdr) {
  uint32_t sum = 0x5254434cu; /* "RTCL" */
  int i;
  for (i = 0; i < 8; i++) {
    sum = (sum * 33u) ^ (uint32_t)hdr[i];
  }
  return sum;
}

static int rd_parse_header(const uint8_t *data, size_t size, rd_header *out) {
  if (size < RD_HEADER_LEN) return -1;
  if (memcmp(data, RD_MAGIC, RD_MAGIC_LEN) != 0) return -2;
  out->version = data[4];
  out->flags = data[5];
  out->sample_count = rd_rd_u16(data + 6);
  out->checksum = rd_rd_u32(data + 8);
  if (out->checksum != rd_checksum(data)) return -3;
  if (out->version == 0 || out->version > RD_VERSION_MAX) return -4;
  if (out->sample_count == 0 || out->sample_count > RD_MAX_SAMPLES) return -5;
  if (out->flags != 0) return -6;
  return 0;
}

/* Confirms the file is long enough to hold the declared sample table; the
 * per-sample parse below still checks every read, this is the cheap early
 * rejection for truncated uploads. */
static int rd_validate_bundle(const rd_header *hdr, size_t size) {
  size_t needed = (size_t)RD_HEADER_LEN + (size_t)hdr->sample_count * 8u;
  if (size < needed) return -1;
  return 0;
}

/* --------------------------------------------------------------- sampling */

/* The histogram is bucketed by magnitude: bucket 0 holds samples below 1 KiB,
 * then each further bucket covers a 4x larger range. */
static uint8_t rd_bucket_index(uint32_t bytes) {
  uint8_t idx = 0;
  uint32_t limit = 1024u;
  while ((uint32_t)(idx + 1u) < (uint32_t)RD_BUCKET_COUNT) {
    if (bytes < limit) break;
    limit *= 4u;
    idx++;
  }
  return idx;
}

static uint8_t rd_duration_class(uint32_t duration_ms) {
  if (duration_ms == 0) return 0; /* instantaneous counter read */
  if (duration_ms < 1000u) return 1;
  return 2;
}

static int rd_validate_sample(const rd_sample *s) {
  if (s->bytes == 0) return -1;
  if (s->bytes > RD_MAX_BYTES) return -2;
  if (s->duration_ms > RD_MAX_DURATION_MS) return -3;
  /* A zero duration is allowed: it marks an instantaneous counter read. */
  return 0;
}

static int rd_accumulate(rd_calc *calc, const rd_sample *s) {
  int rc = rd_validate_sample(s);
  if (rc != 0) return rc;
  calc->win.total_bytes += (uint64_t)s->bytes;
  calc->win.total_ms += s->duration_ms;
  if (s->bytes > calc->win.peak_bytes) {
    calc->win.peak_bytes = s->bytes;
  }
  calc->win.buckets[rd_bucket_index(s->bytes)]++;
  calc->win.classes[rd_duration_class(s->duration_ms)]++;
  calc->win.sample_count++;
  return 0;
}

static int rd_read_sample(rd_calc *calc, const uint8_t *data, size_t size,
                          size_t *off) {
  rd_sample s;
  int rc;
  if (*off + 8u > size) return -1;
  s.bytes = rd_rd_u32(data + *off);
  s.duration_ms = rd_rd_u32(data + *off + 4);
  *off += 8;
  rc = rd_accumulate(calc, &s);
  if (rc != 0) return rc;
  if (calc->count >= RD_MAX_SAMPLES) return -1;
  calc->samples[calc->count] = s;
  calc->count++;
  return 0;
}

/* ---------------------------------------------------------------- window */

uint32_t intdiv_compute_rate(const rd_window *win) {
  uint64_t scaled;
  if (win == NULL) return 0;
  if (win->sample_count == 0) return 0;
  scaled = win->total_bytes * 1000u;
  /* BUG (integer-divide-by-zero, UBSan): total_ms is the sum of per-sample
   * durations. Each duration passed validation on its own, but every sample may
   * legally be zero, so the divisor here can be zero as well. */
  return (uint32_t)(scaled / win->total_ms);
}

static uint32_t rd_mean_bytes(const rd_window *win) {
  if (win->sample_count == 0) return 0;
  return (uint32_t)(win->total_bytes / (uint64_t)win->sample_count);
}

static uint32_t rd_dominant_bucket(const rd_window *win) {
  uint32_t best = 0;
  uint8_t i;
  for (i = 0; i < RD_BUCKET_COUNT; i++) {
    if (win->buckets[i] > best) best = win->buckets[i];
  }
  return best;
}

static void rd_format_report(rd_calc *calc) {
  int n = snprintf(calc->report, sizeof calc->report,
                   "rate=%u peak=%u mean=%u n=%u inst=%u",
                   (unsigned)calc->win.rate_bps,
                   (unsigned)calc->win.peak_bytes,
                   (unsigned)rd_mean_bytes(&calc->win),
                   (unsigned)calc->win.sample_count,
                   (unsigned)calc->win.classes[0]);
  if (n < 0) calc->report[0] = '\0';
}

static int rd_seal_window(rd_calc *calc) {
  if (calc->count == 0) return -1;
  if (calc->win.total_bytes == 0) return -1;
  if (calc->win.total_ms >
      (uint32_t)(RD_MAX_DURATION_MS * (uint32_t)RD_MAX_SAMPLES)) {
    return -1;
  }
  calc->win.rate_bps = intdiv_compute_rate(&calc->win);
  rd_format_report(calc);
  calc->score = calc->win.rate_bps / 8u + calc->win.peak_bytes;
  calc->score ^= rd_dominant_bucket(&calc->win) & 0xffu;
  calc->score += (uint32_t)(uint8_t)calc->report[0];
  return 0;
}

/* --------------------------------------------------------------- framing */

static int rd_parse_samples(rd_calc *calc, const uint8_t *data, size_t size,
                            size_t *off) {
  uint16_t i;
  for (i = 0; i < calc->hdr.sample_count; i++) {
    int rc = rd_read_sample(calc, data, size, off);
    if (rc != 0) return rc;
  }
  return rd_seal_window(calc);
}

static int rd_parse_bundle(rd_calc *calc, const uint8_t *data, size_t size) {
  size_t off = RD_HEADER_LEN;
  int rc;
  rc = rd_parse_header(data, size, &calc->hdr);
  if (rc != 0) return rc;
  rc = rd_validate_bundle(&calc->hdr, size);
  if (rc != 0) return rc;
  return rd_parse_samples(calc, data, size, &off);
}

/* ------------------------------------------------------------------ entry */

int intdiv_run(const uint8_t *data, size_t size) {
  rd_calc *calc;
  int rc;
  calc = (rd_calc *)calloc(1, sizeof *calc);
  if (calc == NULL) return -1;
  rc = rd_parse_bundle(calc, data, size);
  free(calc);
  return rc;
}
