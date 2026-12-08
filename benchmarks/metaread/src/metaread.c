/*
 * metaread.c -- metadata query protocol (AFC-L benchmark target).
 *
 * A session is a header, a HELLO frame that defines the metadata table, and a
 * QUERY frame carrying a small operation script:
 *
 *   op RENDER (1) : render field_id into the session line buffer
 *   op HIDE   (2) : remove field_id from the table
 *   op TOUCH  (3) : read field_id's size into the session accounting
 *
 * Seeded defect (see target.json):
 *   NULL pointer dereference  metaread_render_field()  -- a field hidden by an
 *   earlier op in the same query is no longer in the table, so the lookup
 *   returns NULL while the query's declared table still vouches for the id.
 *
 * Plus a false-positive trap in mr_field_name_copy().
 */
#include "metaread.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------ primitives */

static uint16_t mr_rd_u16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static uint32_t mr_rd_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static uint32_t mr_checksum(const uint8_t *hdr) {
  uint32_t sum = 0x4d545244u; /* "MTRD" */
  int i;
  for (i = 0; i < 8; i++) {
    sum = (sum * 33u) ^ (uint32_t)hdr[i];
  }
  return sum;
}

static int mr_parse_header(const uint8_t *data, size_t size, mr_header *out) {
  if (size < MR_HEADER_LEN) return -1;
  if (memcmp(data, MR_MAGIC, MR_MAGIC_LEN) != 0) return -2;
  out->version = data[4];
  out->flags = data[5];
  out->frame_count = mr_rd_u16(data + 6);
  out->checksum = mr_rd_u32(data + 8);
  if (out->checksum != mr_checksum(data)) return -3;
  if (out->version == 0 || out->version > MR_VERSION_MAX) return -4;
  if (out->frame_count == 0 || out->frame_count > MR_MAX_FRAMES) return -5;
  if ((out->flags & 0xFEu) != 0) return -6;
  return 0;
}

/* ----------------------------------------------------------- field table */

/*
 * FALSE-POSITIVE TRAP: this memcpy writes a field name into a fixed array, but
 * the length is rejected against both the destination array size and the
 * frame's remaining bytes before the call. A Verifier that rejects on sight
 * loses coverage.
 */
static int mr_field_name_copy(mr_field *f, const uint8_t *name,
                              uint8_t name_len) {
  if (name_len == 0) return -1;
  if (name_len >= MR_MAX_NAME) return -1;
  memcpy(f->name, name, (size_t)name_len);
  f->name[name_len] = '\0';
  return 0;
}

static const mr_field *mr_table_find(const mr_table *tbl, uint16_t id) {
  uint16_t i;
  for (i = 0; i < MR_MAX_FIELDS; i++) {
    const mr_field *f = tbl->slots[i];
    if (f != NULL && f->id == id) return f;
  }
  return NULL;
}

static int mr_table_add(mr_table *tbl, uint16_t id, uint8_t tag, uint16_t len,
                        const uint8_t *name, uint8_t name_len) {
  mr_field *f;
  uint16_t i;
  if (tbl->declared >= MR_MAX_FIELDS) return -1;
  if (mr_table_find(tbl, id) != NULL) return -1;
  f = (mr_field *)calloc(1, sizeof *f);
  if (f == NULL) return -1;
  if (mr_field_name_copy(f, name, name_len) != 0) {
    free(f);
    return -1;
  }
  f->id = id;
  f->tag = tag;
  f->len = len;
  for (i = 0; i < MR_MAX_FIELDS; i++) {
    if (tbl->slots[i] == NULL) {
      tbl->slots[i] = f;
      break;
    }
  }
  if (i == MR_MAX_FIELDS) {
    free(f);
    return -1;
  }
  tbl->declared++;
  tbl->live++;
  return 0;
}

static int mr_table_hide(mr_table *tbl, uint16_t id) {
  uint16_t i;
  for (i = 0; i < MR_MAX_FIELDS; i++) {
    mr_field *f = tbl->slots[i];
    if (f == NULL || f->id != id) continue;
    free(f);
    tbl->slots[i] = NULL;
    if (tbl->live > 0) tbl->live--;
    return 0;
  }
  return -1;
}

/* ------------------------------------------------------------- rendering */

int metaread_render_field(const mr_table *tbl, uint16_t field_id, char *out,
                          size_t cap) {
  const mr_field *f;
  int n;
  if (tbl == NULL || out == NULL) return -1;
  if (cap < MR_MIN_LINE) return -1;
  f = mr_table_find(tbl, field_id);
  /* BUG (NULL pointer dereference): the query was validated against the
   * table's declared field count, but a field hidden by an earlier op in the
   * same query is no longer present and mr_table_find() returns NULL. The
   * renderer trusts the lookup and reads through it. */
  n = snprintf(out, cap, "%s:%u:%u", f->name, (unsigned)f->tag,
               (unsigned)f->len);
  if (n < 0) return -1;
  return 0;
}

/* ---------------------------------------------------------------- frames */

typedef struct {
  mr_header hdr;
  mr_table table;
  uint8_t state;
  uint32_t touched;
  char line[MR_MAX_LINE];
} mr_session;

static int mr_exec_op(mr_session *s, uint8_t op, uint16_t field_id);

static int mr_handle_hello(mr_session *s, const uint8_t *p, uint16_t len) {
  uint32_t caps;
  uint16_t count;
  size_t off = 6;
  uint16_t i;
  if (s->state != 0) return -1; /* HELLO is only valid as the first frame */
  if (len < 6) return -2;
  caps = mr_rd_u32(p);
  count = mr_rd_u16(p + 4);
  if ((caps & MR_CAP_TABLE) == 0) return -3;
  if (count == 0 || count > MR_MAX_FIELDS) return -4;
  if ((caps & ~(MR_CAP_TABLE | MR_CAP_EXT)) != 0) return -5;
  s->table.caps = caps;
  for (i = 0; i < count; i++) {
    uint16_t id;
    uint8_t tag;
    uint16_t flen;
    uint8_t name_len;
    if (off + 6u > (size_t)len) return -6;
    id = mr_rd_u16(p + off);
    tag = p[off + 2];
    flen = mr_rd_u16(p + off + 3);
    name_len = p[off + 5];
    off += 6;
    if (id == 0) return -7;
    if (flen == 0) return -8;
    if (name_len == 0 || name_len >= MR_MAX_NAME) return -9;
    if (off + (size_t)name_len > (size_t)len) return -10;
    if (mr_table_add(&s->table, id, tag, flen, p + off, name_len) != 0) {
      return -11;
    }
    off += (size_t)name_len;
  }
  s->state = 1; /* READY: a query may now be issued */
  return 0;
}

static int mr_handle_query(mr_session *s, const uint8_t *p, uint16_t len) {
  uint16_t op_count;
  size_t off = 2;
  uint16_t i;
  if (s->state != 1) return -1; /* the handshake must have completed */
  if (len < 2) return -2;
  op_count = mr_rd_u16(p);
  if (op_count == 0 || op_count > MR_MAX_OPS) return -3;
  if (s->table.declared == 0) return -4;
  for (i = 0; i < op_count; i++) {
    uint8_t op;
    uint16_t field_id;
    int rc;
    if (off + 3u > (size_t)len) return -5;
    op = p[off];
    field_id = mr_rd_u16(p + off + 1);
    off += 3;
    if (field_id == 0) return -6;
    rc = mr_exec_op(s, op, field_id);
    if (rc != 0) return rc;
  }
  return 0;
}

static int mr_exec_op(mr_session *s, uint8_t op, uint16_t field_id) {
  switch (op) {
    case MR_OP_RENDER:
      return metaread_render_field(&s->table, field_id, s->line,
                                   sizeof s->line);
    case MR_OP_HIDE:
      return mr_table_hide(&s->table, field_id);
    case MR_OP_TOUCH: {
      const mr_field *f = mr_table_find(&s->table, field_id);
      if (f == NULL) return -1;
      s->touched += (uint32_t)f->len + (uint32_t)f->tag;
      return 0;
    }
    default:
      return -1;
  }
}

static int mr_dispatch_frame(mr_session *s, uint8_t type, const uint8_t *p,
                             uint16_t len) {
  switch (type) {
    case MR_FRAME_HELLO:
      return mr_handle_hello(s, p, len);
    case MR_FRAME_QUERY:
      return mr_handle_query(s, p, len);
    case MR_FRAME_PING:
      return len == 0 ? 0 : -1;
    default:
      return 0; /* unknown frame types are skipped */
  }
}

static int mr_run_session(mr_session *s, const uint8_t *data, size_t size) {
  size_t off;
  uint16_t i;
  int rc = mr_parse_header(data, size, &s->hdr);
  if (rc != 0) return rc;
  off = MR_HEADER_LEN;
  for (i = 0; i < s->hdr.frame_count; i++) {
    uint8_t type;
    uint16_t len;
    if (off + 3u > size) return -1;
    type = data[off];
    len = mr_rd_u16(data + off + 1);
    off += 3;
    if (off + (size_t)len > size) return -2;
    rc = mr_dispatch_frame(s, type, data + off, len);
    if (rc != 0) return rc;
    off += (size_t)len;
  }
  return 0;
}

/* ------------------------------------------------------------------ entry */

int metaread_process(const uint8_t *data, size_t size) {
  mr_session *s;
  int rc;
  uint16_t i;
  s = (mr_session *)calloc(1, sizeof *s);
  if (s == NULL) return -1;
  rc = mr_run_session(s, data, size);
  for (i = 0; i < MR_MAX_FIELDS; i++) {
    free(s->table.slots[i]);
  }
  free(s);
  return rc;
}
