/*
 * bufpack.h -- a small packed-buffer codec.
 *
 * AFC-L benchmark target. A pack is a header plus a table of compressed
 * sections. Every section carries a codec id, the number of decoded bytes it
 * declares and the number of bytes actually stored on the wire. Decoded bytes
 * live in per-section heap buffers that the pack owns.
 */
#ifndef BUFPACK_H
#define BUFPACK_H

#include <stddef.h>
#include <stdint.h>

#define BP_MAGIC "BPK1"
#define BP_MAGIC_LEN 4
#define BP_HEADER_LEN 16

#define BP_VERSION_MAX 2
#define BP_MAX_SECTIONS 8
#define BP_MAX_DECLARED 512
#define BP_MAX_STORED 512
#define BP_MAX_CODEC 2

typedef enum {
  BP_CODEC_RAW = 0,
  BP_CODEC_RLE = 1,
  BP_CODEC_DELTA = 2
} bp_codec;

typedef struct {
  uint8_t version;
  uint8_t flags;
  uint16_t section_count;
  uint32_t stream_id;
  uint32_t checksum;
} bp_header;

typedef struct {
  uint8_t codec;
  uint8_t flags;
  uint16_t out_len;
  uint16_t stored_len;
  /* Decoded bytes. Allocated per section (never inside the pack struct) so an
   * overrun is a real heap redzone, not an intra-object write. */
  uint8_t *out;
} bp_section;

typedef struct {
  bp_header hdr;
  bp_section sections[BP_MAX_SECTIONS];
  /* Reserved slots. A section that fails to expand still occupies its slot so
   * that the destructor can reclaim it; `count` therefore includes failures. */
  uint16_t count;
  uint32_t total_out;
} bp_pack;

/* Decodes one pack. Returns 0 on success and a negative format error. */
int bufpack_decode(const uint8_t *data, size_t size);

/* Expands one section payload into the section's output buffer. On failure the
 * decoded bytes are released and -1 is returned. */
int bufpack_expand_section(bp_section *sec, const uint8_t *src, uint16_t n);

/* Releases every buffer the pack owns. Safe to call once per pack. */
void bufpack_release(bp_pack *pack);

#endif /* BUFPACK_H */
