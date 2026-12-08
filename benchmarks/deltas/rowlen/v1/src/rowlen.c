/*
 * rowlen.c -- RLEN raster plane decoder.
 *
 * Header decode, stride resolution, raster allocation, row copy. A row is
 * copied whole so that the blitter can consume the plane without knowing the
 * declared stride.
 */
#include "rowlen.h"

#include <stdlib.h>
#include <string.h>

rlen_image g_rlen_image;

static uint16_t rlen_rd_u16be(const uint8_t *p)
{
  return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

/* Bytes one row of pixels actually needs. */
static size_t rlen_pixel_bytes(const rlen_header *h)
{
  return (size_t)h->width * (size_t)h->bpp;
}

/* Stride the encoder used: its declared row length when it set one, otherwise
 * the packed pixel width. */
static size_t rlen_stride(const rlen_header *h)
{
  size_t pixels = rlen_pixel_bytes(h);

  if (h->row_len != 0u) return (size_t)h->row_len;
  return pixels;
}

static int rlen_parse_header(const uint8_t *data, size_t size, rlen_header *h)
{
  if (size < RLEN_HDR_LEN) return -1;
  if (memcmp(data, RLEN_MAGIC, RLEN_MAGIC_LEN) != 0) return -2;

  h->version = data[4];
  h->bpp = data[5];
  h->width = rlen_rd_u16be(data + 6);
  h->height = rlen_rd_u16be(data + 8);
  h->row_len = data[10];
  h->flags = data[11];

  if (h->version != RLEN_VERSION) return -3;
  if (h->bpp < 1u || h->bpp > 4u) return -4;
  if (h->width == 0u || h->height == 0u) return -5;
  if (h->width > RLEN_MAX_DIM || h->height > RLEN_MAX_DIM) return -6;
  if ((h->flags & 0xf8u) != 0u) return -7;
  return 0;
}

/* The declared row length is advisory, but it must not claim more bytes per row
 * than the pixels themselves need: the raster is sized from the pixel width.
 * An encoder that wants a wider stride has to say so with row_len == 0 and let
 * the decoder derive the packed width. */
static int rlen_validate(const rlen_header *h, size_t avail)
{
  size_t pixels = rlen_pixel_bytes(h);
  size_t stride = rlen_stride(h);

  if (h->row_len != 0u && (size_t)h->row_len > pixels) return -1;
  if (stride > RLEN_MAX_DIM * 4u) return -2;
  if (stride * (size_t)h->height > avail) return -3;
  return 0;
}

static int rlen_alloc(rlen_image *img)
{
  size_t total = rlen_pixel_bytes(&img->hdr) * (size_t)img->hdr.height;

  img->pixels = (uint8_t *)calloc(total, 1);
  if (img->pixels == NULL) return -1;
  img->pixel_cap = total;
  return 0;
}

/* Copy one decoded row into the raster and fold it into the plane digest, so a
 * caller can tell two decodes of the same image apart. */
static void rlen_copy_row(rlen_image *img, size_t off, const uint8_t *src,
                          size_t n)
{
  size_t i;

  for (i = 0; i < n; i++) {
    img->pixels[off + i] = src[i];
    img->digest = (img->digest * 31u) ^ (uint32_t)src[i];
  }
  img->digest = (img->digest + (uint32_t)n) * 16777619u;
}

static int rlen_decode_planes(rlen_image *img, const uint8_t *src)
{
  size_t stride = rlen_stride(&img->hdr);

  for (uint16_t y = 0; y < img->hdr.height; y++) {
    size_t off = (size_t)y * stride;
    rlen_copy_row(img, off, src + off, stride);
  }
  img->written = stride * (size_t)img->hdr.height;
  return 0;
}

static int rlen_decode(rlen_image *img, const uint8_t *data, size_t size)
{
  const uint8_t *src = data + RLEN_HDR_LEN;
  size_t avail = size - RLEN_HDR_LEN;
  int rc;

  rc = rlen_validate(&img->hdr, avail);
  if (rc != 0) return -10 + rc;
  rc = rlen_alloc(img);
  if (rc != 0) return -20;
  return rlen_decode_planes(img, src);
}

static int rlen_load(const uint8_t *data, size_t size)
{
  int rc = rlen_parse_header(data, size, &g_rlen_image.hdr);

  if (rc != 0) return rc;
  return rlen_decode(&g_rlen_image, data, size);
}

int rowlen_run(const uint8_t *data, size_t size)
{
  int rc;

  memset(&g_rlen_image, 0, sizeof g_rlen_image);
  g_rlen_image.digest = 2166136261u;

  rc = rlen_load(data, size);

  free(g_rlen_image.pixels);
  g_rlen_image.pixels = NULL;
  g_rlen_image.pixel_cap = 0;
  return rc;
}
