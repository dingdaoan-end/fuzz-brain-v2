/*
 * bufpack.c -- packed-buffer codec (AFC-L benchmark target).
 *
 * Wire format:
 *
 *   header  : magic "BPK1" | version | flags | section_count | stream_id | crc
 *   section : codec | flags | declared u16 | stored u16 | stored bytes
 *
 * Codecs:
 *   RAW   (0) : stored bytes are the decoded bytes
 *   RLE   (1) : [run u8][value u8] pairs, run != 0
 *   DELTA (2) : first byte literal, then out[i] = out[i-1] + src[i]
 *
 * Seeded defect (see target.json):
 *   double-free  bufpack_release()  -- a section whose expansion fails is
 *   released by the expansion path but its slot stays reserved, so the pack
 *   destructor releases the same decoded buffer a second time.
 *
 * Plus a false-positive trap in bp_decode_raw().
 */
#include "bufpack.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------ primitives */

static uint16_t bp_rd_u16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static uint32_t bp_rd_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static uint32_t bp_checksum(const uint8_t *hdr) {
  uint32_t sum = 0x42504b31u; /* "BPK1" */
  int i;
  for (i = 0; i < 8; i++) {
    sum = (sum * 33u) ^ (uint32_t)hdr[i];
  }
  return sum;
}

static int bp_parse_header(const uint8_t *data, size_t size, bp_header *out) {
  if (size < BP_HEADER_LEN) return -1;
  if (memcmp(data, BP_MAGIC, BP_MAGIC_LEN) != 0) return -2;
  out->version = data[4];
  out->flags = data[5];
  out->section_count = bp_rd_u16(data + 6);
  out->stream_id = bp_rd_u32(data + 8);
  out->checksum = bp_rd_u32(data + 12);
  if (out->checksum != bp_checksum(data)) return -3;
  if (out->version == 0 || out->version > BP_VERSION_MAX) return -4;
  if (out->section_count == 0 || out->section_count > BP_MAX_SECTIONS) {
    return -5;
  }
  if (out->stream_id == 0) return -6;
  if ((out->flags & 0xFEu) != 0) return -7; /* only the low flag is defined */
  return 0;
}

/* ---------------------------------------------------------------- codecs */

/*
 * FALSE-POSITIVE TRAP: the memcpy below looks like an unchecked copy at the
 * call site, but n must equal the destination length that was allocated for
 * this section, and n is also bounded by the format's stored-byte limit. A
 * Verifier that rejects on sight loses coverage.
 */
static int bp_decode_raw(bp_section *sec, const uint8_t *src, uint16_t n) {
  if ((uint32_t)n != (uint32_t)sec->out_len) return -1;
  if (n > BP_MAX_STORED) return -1;
  memcpy(sec->out, src, (size_t)n);
  return 0;
}

static int bp_decode_rle(bp_section *sec, const uint8_t *src, uint16_t n) {
  uint16_t i = 0;
  uint16_t out = 0;
  while (i < n) {
    uint8_t run;
    uint8_t value;
    uint8_t k;
    if ((uint32_t)i + 2u > (uint32_t)n) return -1; /* truncated pair */
    run = src[i];
    value = src[i + 1u];
    i = (uint16_t)(i + 2u);
    if (run == 0) return -1;
    if ((uint32_t)out + (uint32_t)run > (uint32_t)sec->out_len) return -1;
    for (k = 0; k < run; k++) {
      sec->out[out] = value;
      out++;
    }
  }
  if (out != sec->out_len) return -1;
  return 0;
}

static int bp_decode_delta(bp_section *sec, const uint8_t *src, uint16_t n) {
  uint16_t i;
  if ((uint32_t)n != (uint32_t)sec->out_len) return -1;
  if (n == 0) return -1;
  sec->out[0] = src[0];
  for (i = 1; i < n; i++) {
    sec->out[i] = (uint8_t)(sec->out[i - 1u] + src[i]);
  }
  return 0;
}

/* Releases a section's decoded bytes. The pointer is deliberately left in the
 * slot: the slot itself is still reserved in the pack and the pack destructor
 * is what reclaims the section record. */
static void bp_release_bytes(bp_section *sec) {
  if (sec->out == NULL) return;
  free(sec->out);
  sec->out_len = 0;
}

int bufpack_expand_section(bp_section *sec, const uint8_t *src, uint16_t n) {
  int rc;
  if (sec == NULL || sec->out == NULL) return -1;
  if (src == NULL && n != 0) return -1;
  switch (sec->codec) {
    case BP_CODEC_RAW:
      rc = bp_decode_raw(sec, src, n);
      break;
    case BP_CODEC_RLE:
      rc = bp_decode_rle(sec, src, n);
      break;
    case BP_CODEC_DELTA:
      rc = bp_decode_delta(sec, src, n);
      break;
    default:
      rc = -1;
      break;
  }
  if (rc != 0) {
    /* The partially decoded bytes are unusable; release them here. */
    bp_release_bytes(sec);
    return rc;
  }
  sec->stored_len = n;
  return 0;
}

/* ---------------------------------------------------------------- framing */

static int bp_parse_section(bp_pack *pack, const uint8_t *data, size_t size,
                            size_t *off) {
  bp_section *sec;
  uint8_t codec;
  uint8_t flags;
  uint16_t declared;
  uint16_t stored;
  int rc;
  if (pack->count >= BP_MAX_SECTIONS) return -1;
  if (*off + 6u > size) return -2;
  codec = data[*off];
  flags = data[*off + 1];
  declared = bp_rd_u16(data + *off + 2);
  stored = bp_rd_u16(data + *off + 4);
  *off += 6;
  if (codec > BP_MAX_CODEC) return -3;
  if (flags != 0) return -4;
  if (declared == 0 || declared > BP_MAX_DECLARED) return -5;
  if (stored == 0 || stored > BP_MAX_STORED) return -6;
  if (*off + (size_t)stored > size) return -7;

  sec = &pack->sections[pack->count];
  pack->count++; /* reserve the slot before allocating anything */
  sec->codec = codec;
  sec->flags = flags;
  sec->out_len = declared;
  sec->stored_len = 0;
  sec->out = (uint8_t *)malloc((size_t)declared);
  if (sec->out == NULL) return -8;

  rc = bufpack_expand_section(sec, data + *off, stored);
  *off += (size_t)stored;
  if (rc != 0) return rc;
  return 0;
}

static int bp_parse_pack(bp_pack *pack, const uint8_t *data, size_t size) {
  size_t off = BP_HEADER_LEN;
  uint16_t i;
  int rc;
  rc = bp_parse_header(data, size, &pack->hdr);
  if (rc != 0) return rc;
  for (i = 0; i < pack->hdr.section_count; i++) {
    rc = bp_parse_section(pack, data, size, &off);
    if (rc != 0) {
      /* Unwind every slot the pack has reserved so far, including the one that
       * just failed. */
      bufpack_release(pack);
      return rc;
    }
  }
  return 0;
}

static int bp_parse_stream(bp_pack *pack, const uint8_t *data, size_t size) {
  int rc = bp_parse_pack(pack, data, size);
  if (rc == 0) {
    uint32_t total = 0;
    uint16_t i;
    for (i = 0; i < pack->count; i++) {
      total += (uint32_t)pack->sections[i].out_len;
    }
    if (total == 0) return -1;
    pack->total_out = total;
  }
  return rc;
}

/* ---------------------------------------------------------------- cleanup */

void bufpack_release(bp_pack *pack) {
  uint16_t i;
  if (pack == NULL) return;
  for (i = 0; i < pack->count; i++) {
    if (pack->sections[i].out != NULL) {
      /* BUG (double-free): a section that failed to expand was already released
       * by bufpack_expand_section(), but its slot stayed reserved, so the same
       * decoded buffer is released here a second time. */
      free(pack->sections[i].out);
      pack->sections[i].out_len = 0;
    }
    pack->sections[i].stored_len = 0;
  }
  pack->count = 0;
}

/* ------------------------------------------------------------------ entry */

int bufpack_decode(const uint8_t *data, size_t size) {
  bp_pack *pack;
  int rc;
  pack = (bp_pack *)calloc(1, sizeof *pack);
  if (pack == NULL) return -1;
  rc = bp_parse_stream(pack, data, size);
  bufpack_release(pack);
  free(pack);
  return rc;
}
