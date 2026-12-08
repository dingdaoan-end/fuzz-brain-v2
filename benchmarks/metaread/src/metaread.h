/*
 * metaread.h -- a small metadata query protocol.
 *
 * AFC-L benchmark target. A session file is a handshake plus a query:
 *
 *   header : magic "MTRD" | version | flags | frame_count | crc
 *   frame  : type | length | payload
 *
 * The first frame must be a HELLO that advertises the table capability and
 * defines the session's metadata fields; only then is a QUERY accepted. A
 * QUERY is a list of operations over those fields (render, hide, touch).
 */
#ifndef METAREAD_H
#define METAREAD_H

#include <stddef.h>
#include <stdint.h>

#define MR_MAGIC "MTRD"
#define MR_MAGIC_LEN 4
#define MR_HEADER_LEN 12

#define MR_VERSION_MAX 2
#define MR_MAX_FRAMES 32
#define MR_MAX_FIELDS 8
#define MR_MAX_OPS 16
#define MR_MAX_NAME 16
#define MR_MAX_LINE 128

#define MR_MIN_LINE 8

#define MR_CAP_TABLE 0x00000001u
#define MR_CAP_EXT 0x00000002u

#define MR_FRAME_HELLO 0x01
#define MR_FRAME_QUERY 0x02
#define MR_FRAME_PING 0x03

#define MR_OP_RENDER 0x01
#define MR_OP_HIDE 0x02
#define MR_OP_TOUCH 0x03

typedef struct {
  uint8_t version;
  uint8_t flags;
  uint16_t frame_count;
  uint32_t checksum;
} mr_header;

/* One metadata field. Fields are individually heap-allocated so that a hidden
 * field can be released without disturbing its neighbours, and so that a
 * stale pointer is a real heap reference rather than an intra-object offset. */
typedef struct mr_field {
  uint16_t id;
  uint8_t tag;
  uint16_t len;
  char name[MR_MAX_NAME];
} mr_field;

typedef struct mr_table {
  mr_field *slots[MR_MAX_FIELDS];
  uint16_t declared;
  uint16_t live;
  uint32_t caps;
} mr_table;

/* Parses and runs one metadata session file. Returns 0 on success and a
 * negative protocol error otherwise. */
int metaread_process(const uint8_t *data, size_t size);

/* Renders a field as "name:tag:len" into out. Exposed for the console tooling
 * that renders a field without opening a session. */
int metaread_render_field(const mr_table *tbl, uint16_t field_id, char *out,
                          size_t cap);

#endif /* METAREAD_H */
