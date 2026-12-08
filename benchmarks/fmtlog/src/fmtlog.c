/*
 * fmtlog.c -- configurable log formatter (AFC-L benchmark target).
 *
 * Bundle layout:
 *
 *   header  : magic "FLOG" | version | flags | event_count | crc
 *   profile : level_count | [level_id | name_len | name]... | tmpl_len | tmpl
 *             | line_cap
 *   events  : [level | seq u16 | msg_len u16 | msg]...
 *
 * Seeded defect (see target.json):
 *   format-string vulnerability  fmtlog_render()  -- the profile's line
 *   template is attacker-controlled input and is handed to snprintf() as the
 *   format string, with the event message as its only argument.
 *
 * Plus a false-positive trap in fl_copy_text().
 */
#include "fmtlog.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------ primitives */

static uint16_t fl_rd_u16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static uint32_t fl_rd_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static uint32_t fl_checksum(const uint8_t *hdr) {
  uint32_t sum = 0x464c4f47u; /* "FLOG" */
  int i;
  for (i = 0; i < 8; i++) {
    sum = (sum * 33u) ^ (uint32_t)hdr[i];
  }
  return sum;
}

static int fl_parse_header(const uint8_t *data, size_t size, fl_header *out) {
  if (size < FL_HEADER_LEN) return -1;
  if (memcmp(data, FL_MAGIC, FL_MAGIC_LEN) != 0) return -2;
  out->version = data[4];
  out->flags = data[5];
  out->event_count = fl_rd_u16(data + 6);
  out->checksum = fl_rd_u32(data + 8);
  if (out->checksum != fl_checksum(data)) return -3;
  if (out->version == 0 || out->version > FL_VERSION_MAX) return -4;
  if (out->event_count == 0 || out->event_count > FL_MAX_EVENTS) return -5;
  if (out->flags != 0) return -6;
  return 0;
}

/* ---------------------------------------------------------------- profile */

/*
 * FALSE-POSITIVE TRAP: this memcpy looks like the classic unchecked text copy,
 * but n is rejected when it reaches the destination capacity and when it
 * exceeds the format's own text limit, and the caller checks that the input
 * still holds n bytes. A Verifier that rejects on sight loses coverage.
 */
static int fl_copy_text(char *dst, size_t cap, const uint8_t *src, uint16_t n) {
  if (n == 0) return -1;
  if ((size_t)n >= cap) return -1;
  if (n > FL_MAX_TMPL) return -1;
  memcpy(dst, src, (size_t)n);
  dst[n] = '\0';
  return 0;
}

static const char *fl_level_name(const fl_profile *pf, uint8_t level) {
  uint8_t i;
  for (i = 0; i < pf->level_count; i++) {
    if (pf->levels[i].id == level) return pf->levels[i].name;
  }
  return NULL;
}

static int fl_parse_levels(fl_profile *pf, const uint8_t *data, size_t size,
                           size_t *off) {
  uint8_t count;
  uint8_t i;
  if (*off + 1u > size) return -1;
  count = data[*off];
  *off += 1;
  if (count == 0 || count > FL_MAX_LEVELS) return -2;
  for (i = 0; i < count; i++) {
    uint8_t name_len;
    if (*off + 2u > size) return -3;
    pf->levels[i].id = data[*off];
    name_len = data[*off + 1];
    *off += 2;
    if (name_len == 0 || name_len >= FL_MAX_NAME) return -4;
    if (*off + (size_t)name_len > size) return -5;
    if (fl_copy_text(pf->levels[i].name, sizeof pf->levels[i].name,
                     data + *off, name_len) != 0) {
      return -6;
    }
    *off += (size_t)name_len;
  }
  pf->level_count = count;
  return 0;
}

static int fl_parse_profile(fl_ctx *ctx, const uint8_t *data, size_t size,
                            size_t *off) {
  fl_profile *pf = &ctx->profile;
  uint16_t tmpl_len;
  uint16_t line_cap;
  int rc;
  rc = fl_parse_levels(pf, data, size, off);
  if (rc != 0) return rc;
  if (*off + 2u > size) return -7;
  tmpl_len = fl_rd_u16(data + *off);
  *off += 2;
  if (tmpl_len == 0 || tmpl_len >= FL_MAX_TMPL) return -8;
  if (*off + (size_t)tmpl_len > size) return -9;
  if (fl_copy_text(pf->tmpl, sizeof pf->tmpl, data + *off, tmpl_len) != 0) {
    return -10;
  }
  *off += (size_t)tmpl_len;
  if (*off + 2u > size) return -11;
  line_cap = fl_rd_u16(data + *off);
  *off += 2;
  if (line_cap < FL_LINE_MIN || line_cap > FL_LINE_MAX) return -12;
  pf->line_cap = line_cap;
  return 0;
}

/* -------------------------------------------------------------- rendering */

int fmtlog_render(fl_ctx *ctx, const char *tmpl, ...) {
  va_list ap;
  size_t cap;
  int n;
  if (ctx == NULL || tmpl == NULL) return -1;
  cap = (size_t)ctx->profile.line_cap;
  if (cap < FL_LINE_MIN || cap > FL_LINE_MAX) return -1;
  /* BUG (format-string vulnerability): `tmpl` comes straight from the bundle's
   * formatting profile and is used as the printf format string. Conversion
   * specifiers other than the documented %s are still honoured, so a template
   * such as "%n" writes through the message pointer as if it were an int*. */
  va_start(ap, tmpl);
  n = vsnprintf(ctx->line, cap, tmpl, ap);
  va_end(ap);
  if (n < 0) return -1;
  if ((size_t)n >= cap) return -2;
  return 0;
}

static int fl_emit_event(fl_ctx *ctx, const fl_event *ev) {
  const char *name;
  const char *p;
  name = fl_level_name(&ctx->profile, ev->level);
  if (name == NULL) return -1;
  ctx->digest = (ctx->digest * 31u) + (uint32_t)(uint8_t)name[0];
  if (fmtlog_render(ctx, ctx->profile.tmpl, ev->msg) != 0) return -1;
  for (p = ctx->line; *p != '\0'; p++) {
    ctx->digest = (ctx->digest * 31u) + (uint32_t)(uint8_t)*p;
  }
  return 0;
}

/* ----------------------------------------------------------------- events */

static int fl_parse_event(fl_ctx *ctx, const uint8_t *data, size_t size,
                          size_t *off) {
  fl_event *ev;
  uint8_t level;
  uint16_t seq;
  uint16_t msg_len;
  if (ctx->event_count >= FL_MAX_EVENTS) return -1;
  if (*off + 5u > size) return -2;
  level = data[*off];
  seq = fl_rd_u16(data + *off + 1);
  msg_len = fl_rd_u16(data + *off + 3);
  *off += 5;
  if (msg_len > FL_MAX_MSG) return -3;
  if (*off + (size_t)msg_len > size) return -4;
  ev = &ctx->events[ctx->event_count];
  ev->msg = (char *)malloc((size_t)msg_len + 1u);
  if (ev->msg == NULL) return -5;
  if (msg_len != 0) {
    memcpy(ev->msg, data + *off, (size_t)msg_len);
  }
  ev->msg[msg_len] = '\0';
  ev->level = level;
  ev->seq = seq;
  ev->msg_len = msg_len;
  ctx->event_count++;
  *off += (size_t)msg_len;
  return fl_emit_event(ctx, ev);
}

static int fl_parse_events(fl_ctx *ctx, const uint8_t *data, size_t size,
                           size_t *off) {
  uint16_t i;
  for (i = 0; i < ctx->hdr.event_count; i++) {
    int rc = fl_parse_event(ctx, data, size, off);
    if (rc != 0) return rc;
  }
  return 0;
}

static int fl_parse_bundle(fl_ctx *ctx, const uint8_t *data, size_t size) {
  size_t off = FL_HEADER_LEN;
  int rc;
  rc = fl_parse_header(data, size, &ctx->hdr);
  if (rc != 0) return rc;
  rc = fl_parse_profile(ctx, data, size, &off);
  if (rc != 0) return rc;
  return fl_parse_events(ctx, data, size, &off);
}

/* ------------------------------------------------------------------ entry */

int fmtlog_run(const uint8_t *data, size_t size) {
  fl_ctx *ctx;
  int rc;
  uint16_t i;
  ctx = (fl_ctx *)calloc(1, sizeof *ctx);
  if (ctx == NULL) return -1;
  rc = fl_parse_bundle(ctx, data, size);
  for (i = 0; i < ctx->event_count; i++) {
    free(ctx->events[i].msg);
  }
  free(ctx);
  return rc;
}
