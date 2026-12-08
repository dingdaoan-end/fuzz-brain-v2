/*
 * chunkimg.c -- chunked image container parser (AFC-L benchmark target).
 *
 * Seeded defects (see target.json):
 *   heap-buffer-overflow  palette_store()  via a windowed extended palette
 *   stack-buffer-overflow format_name()    via meta name length
 *   int-overflow          decode_meta()    width * height
 *   (plus a false-positive trap in copy_row())
 */
#include "chunkimg.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint16_t rd_u16le(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }

static uint32_t rd_u32le(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

/* The header checksum is a plain rolling hash; it is a gate, not a security
 * control, but it does stop uniform random garbage from reaching the decoders. */
static uint32_t header_crc(const uint8_t *hdr) {
  uint32_t sum = 0;
  for (int i = 0; i < 8; i++) sum = (sum * 31u + hdr[i]) & 0xffffffffu;
  return sum;
}

static int parse_header(const uint8_t *data, size_t size, cimg_header *out) {
  if (size < CIMG_HEADER_LEN) return -1;
  if (memcmp(data, CIMG_MAGIC, CIMG_MAGIC_LEN) != 0) return -1;
  out->version = data[4];
  out->flags = data[5];
  out->chunk_count = rd_u16le(data + 6);
  out->header_crc = rd_u32le(data + 8);
  if (out->header_crc != header_crc(data)) return -2;
  if (out->version > 3) return -3;
  if (out->chunk_count > CIMG_MAX_CHUNKS) return -4;
  return 0;
}

/* ---------------------------------------------------------------- palette */

/* BUG (heap-buffer-overflow): `index` is derived from attacker fields and is
 * only checked against the *logical* palette limit (1024), never against the
 * fixed 256-entry array that actually backs it. */
static int palette_store(cimg_image *img, uint16_t index, const uint8_t *rgb) {
  memcpy(img->palette[index], rgb, 3);
  if (index + 1 > img->palette_entries) img->palette_entries = (uint16_t)(index + 1);
  return 0;
}

static int decode_palette(cimg_image *img, const cimg_chunk *ck) {
  if (!(ck->flags & 0x80)) {
    /* Base palette: hard-capped at the array size, safe. */
    uint16_t entries = (uint16_t)(ck->length / 3);
    if (entries > CIMG_PALETTE_BASE) entries = CIMG_PALETTE_BASE;
    for (uint16_t i = 0; i < entries; i++) {
      palette_store(img, i, ck->payload + (size_t)i * 3);
    }
    return 0;
  }

  /* Extended palette: writes into a window starting at `start`, sized by
   * `declared`. The bound below is on the window, not on the array. */
  if (ck->length < 4) return -1;
  uint16_t start = rd_u16le(ck->payload);
  uint16_t declared = rd_u16le(ck->payload + 2);
  uint16_t available = (uint16_t)((ck->length - 4) / 3);
  uint16_t entries = declared < available ? declared : available;

  if ((uint32_t)start + declared > CIMG_PALETTE_LOGIC_LIMIT) return -1;

  for (uint16_t i = 0; i < entries; i++) {
    palette_store(img, (uint16_t)(start + i), ck->payload + 4 + (size_t)i * 3);
  }
  return 0;
}

/* --------------------------------------------------------------- metadata */

/* BUG (stack-buffer-overflow): `len` is the meta payload length, up to
 * CIMG_MAX_CHUNK_LEN, copied into a 32-byte stack buffer without clipping. */
static int format_name(const char *raw, uint16_t len, char *out, size_t out_cap) {
  char buf[32];
  uint16_t i;
  for (i = 0; i < len; i++) buf[i] = raw[i];
  buf[len < 31 ? len : 31] = '\0';
  snprintf(out, out_cap, "image:%s", buf);
  return 0;
}

/* BUG (int overflow, UBSan): width and height are attacker-controlled 16-bit
 * values multiplied as signed int before any range check. */
static int decode_meta(cimg_image *img, const cimg_chunk *ck) {
  if (ck->length < 6) return -1;
  img->width = (int32_t)rd_u16le(ck->payload);
  img->height = (int32_t)rd_u16le(ck->payload + 2);
  uint16_t name_len = rd_u16le(ck->payload + 4);
  if ((size_t)name_len + 6 > (size_t)ck->length) return -1;

  int bytes = (int)img->width * (int)img->height;
  bytes = bytes * 3;
  if (bytes > 0 && (size_t)bytes <= img->row_cap) {
    memset(img->row, 0, (size_t)bytes);
  }
  return format_name((const char *)ck->payload + 6, name_len, img->name, sizeof img->name);
}

/* ------------------------------------------------------------ pixel data */

/* FALSE-POSITIVE TRAP: this memcpy looks unguarded at the call site, but `n` is
 * validated against the destination capacity immediately above and the only
 * caller passes a buffer it grew to hold exactly `n` bytes. A Verifier that
 * rejects on sight loses coverage; a PoC Generator can never make it fire. */
static int copy_row(uint8_t *dst, size_t dst_cap, const uint8_t *src, size_t n) {
  if (n > dst_cap) return -1;
  if (n > CIMG_MAX_CHUNK_LEN) return -1;
  memcpy(dst, src, n);
  return 0;
}

static int decode_pixels(cimg_image *img, const cimg_chunk *ck) {
  size_t need = (size_t)ck->length;
  if (need > img->row_cap) {
    uint8_t *grown = (uint8_t *)realloc(img->row, need ? need : 1);
    if (!grown) return -1;
    img->row = grown;
    img->row_cap = need ? need : 1;
  }
  return copy_row(img->row, img->row_cap, ck->payload, need);
}

/* --------------------------------------------------------------- dispatch */

static int dispatch_chunk(cimg_image *img, const cimg_chunk *ck) {
  switch (ck->type) {
    case 'P':
      return decode_palette(img, ck);
    case 'M':
      return decode_meta(img, ck);
    case 'D':
      return decode_pixels(img, ck);
    default:
      return 0; /* unknown chunk types are skipped by design */
  }
}

static int parse_chunk(const uint8_t *data, size_t size, size_t *off, cimg_image *img) {
  if (*off + 4 > size) return -1;
  cimg_chunk ck;
  ck.type = data[*off + 0];
  ck.length = rd_u16le(data + *off + 1);
  ck.flags = data[*off + 3];
  *off += 4;
  if (ck.length > CIMG_MAX_CHUNK_LEN) return -2;
  if (*off + ck.length > size) return -3;
  ck.payload = data + *off;
  *off += ck.length;
  return dispatch_chunk(img, &ck);
}

static int read_chunk_table(const uint8_t *data, size_t size, cimg_image *img) {
  size_t off = CIMG_HEADER_LEN;
  for (uint16_t i = 0; i < img->header.chunk_count; i++) {
    if (off >= size) break;
    int rc = parse_chunk(data, size, &off, img);
    if (rc < 0) return rc;
  }
  return 0;
}

int cimg_parse(const uint8_t *data, size_t size) {
  cimg_image *img = (cimg_image *)calloc(1, sizeof(cimg_image));
  if (!img) return -1;
  img->palette = (uint8_t(*)[3])calloc(CIMG_PALETTE_BASE, 3);
  if (!img->palette) {
    free(img);
    return -1;
  }

  int rc = parse_header(data, size, &img->header);
  if (rc != 0) {
    free(img->palette);
    free(img);
    return rc;
  }
  img->row_cap = 0;
  /* One spare byte so a zero-length data chunk never hands memcpy a NULL
   * destination: that is undefined behaviour even with n == 0 and would be
   * reported by UBSan's nonnull check. */
  img->row = (uint8_t *)calloc(1, 1);
  if (!img->row) {
    free(img->palette);
    free(img);
    return -1;
  }
  img->row_cap = 0;
  img->name[0] = '\0';

  rc = read_chunk_table(data, size, img);
  free(img->row);
  free(img->palette);
  free(img);
  return rc;
}
