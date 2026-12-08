/*
 * chunkimg.h -- a small chunked image container parser.
 *
 * AFC-L benchmark target. The container is intentionally written the way real
 * format parsers are written (length-prefixed chunks, a header checksum, an
 * optional extended palette), so that the bugs below sit behind realistic
 * validation rather than out in the open.
 */
#ifndef CHUNKIMG_H
#define CHUNKIMG_H

#include <stddef.h>
#include <stdint.h>

#define CIMG_MAGIC "CIMG"
#define CIMG_MAGIC_LEN 4
#define CIMG_HEADER_LEN 12
#define CIMG_PALETTE_BASE 256
/* The documented *logical* palette limit. The array above is only 256 entries;
 * this constant is what the decoder validates against. */
#define CIMG_PALETTE_LOGIC_LIMIT 1024
#define CIMG_MAX_CHUNKS 64
#define CIMG_MAX_CHUNK_LEN 8192

typedef struct {
  uint8_t version;
  uint8_t flags;
  uint16_t chunk_count;
  uint32_t header_crc;
} cimg_header;

typedef struct {
  uint8_t type;
  uint8_t flags;
  uint16_t length;
  const uint8_t *payload;
} cimg_chunk;

typedef struct {
  cimg_header header;
  /* The base palette is 256 entries, heap-allocated on its own so that an
   * overrun is a true heap-buffer-overflow rather than an intra-object write. */
  uint8_t(*palette)[3];
  uint16_t palette_entries;
  char name[64];
  int32_t width;
  int32_t height;
  uint8_t *row;
  size_t row_cap;
} cimg_image;

/* Parses one container. Returns 0 on success, negative on a format error.
 * Any crash is the caller's signal that the input was interesting. */
int cimg_parse(const uint8_t *data, size_t size);

#endif /* CHUNKIMG_H */
