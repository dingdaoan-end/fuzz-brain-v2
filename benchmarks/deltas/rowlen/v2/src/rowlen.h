/*
 * rowlen.h -- RLEN raster plane decoder.
 *
 * AFC-L delta-scan target (safe side). An RLEN image is a small header followed
 * by the packed rows of one plane. `row_len` lets an encoder declare the stride
 * it used instead of relying on width * bpp; the decoder rejects a declared
 * stride that does not match the pixel width.
 */
#ifndef ROWLEN_H
#define ROWLEN_H

#include <stddef.h>
#include <stdint.h>

#define RLEN_MAGIC "RLEN"
#define RLEN_MAGIC_LEN 4
#define RLEN_HDR_LEN 12
#define RLEN_VERSION 1
#define RLEN_MAX_DIM 512
/* Encoders pad a row out to the next 32-bit boundary, so a declared stride may
 * exceed the packed pixel width by at most this many bytes. */
#define RLEN_PAD_MAX 3u

typedef struct {
  uint8_t version;
  uint8_t bpp;
  uint16_t width;
  uint16_t height;
  uint8_t row_len; /* declared stride, 0 means "derive from width * bpp" */
  uint8_t flags;
} rlen_header;

typedef struct {
  rlen_header hdr;
  /* The raster is allocated on its own so that a write past the last row lands
   * in a redzone instead of inside the image object. */
  uint8_t *pixels;
  size_t pixel_cap;
  size_t written;
  uint32_t digest;
} rlen_image;

/* The image under construction is process-wide: the decoder hands the raster to
 * the blitter from the same thread that parsed the header. */
extern rlen_image g_rlen_image;

/* Decodes one RLEN image. Returns 0 on success, a negative format error. */
int rowlen_run(const uint8_t *data, size_t size);

#endif /* ROWLEN_H */
