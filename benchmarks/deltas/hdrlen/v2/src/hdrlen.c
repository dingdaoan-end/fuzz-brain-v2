/*
 * hdrlen.c -- HLEN extension-header chain decoder.
 *
 * Base header, extension chain, body. The chain is mirrored into a heap array
 * sized for the protocol maximum, and every extension is folded into the chain
 * digest so the upper layer can compare two decodes of the same message.
 *
 * Path the chain takes:
 *
 *   hdrlen_run
 *     hlen_parse_message
 *       hlen_decode_chain
 *         hlen_walk_ext
 *           hlen_append_ext
 */
#include "hdrlen.h"

#include <stdlib.h>
#include <string.h>

hlen_chain g_hlen_chain;

static uint16_t hlen_rd_u16be(const uint8_t *p)
{
  return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static int hlen_parse_header(const uint8_t *data, size_t size, hlen_header *h)
{
  if (size < HLEN_HDR_LEN) return -1;
  if (memcmp(data, HLEN_MAGIC, HLEN_MAGIC_LEN) != 0) return -2;

  h->version = data[4];
  h->flags = data[5];
  h->body_len = hlen_rd_u16be(data + 6);
  h->ext_count = data[8];
  h->reserved = data[9];

  if (h->version != HLEN_VERSION) return -3;
  if ((h->flags & 0xf0u) != 0u) return -4;
  if (h->reserved != 0u) return -5;
  if (h->body_len > HLEN_MAX_BODY) return -6;
  if (h->ext_count > HLEN_MAX_EXT) return -7;
  if (HLEN_HDR_LEN + (size_t)h->ext_count * HLEN_EXT_LEN > size) return -8;
  return 0;
}

/* Mirror one wire extension into the chain. The chain digest folds the entry in
 * as it is stored so that a chain that was rebuilt from a different message is
 * detectable without a byte comparison. */
static int hlen_append_ext(hlen_chain *ch, size_t index, const uint8_t *p)
{
  hlen_ext *slot = &ch->ext[index];
  uint16_t value = hlen_rd_u16be(p + 2);

  slot->id = p[0];
  slot->kind = p[1];
  slot->value = value;
  ch->count = index + 1u;
  ch->digest = (ch->digest * 31u) ^ ((uint32_t)slot->kind << 8) ^ (uint32_t)value;
  if (slot->kind == HLEN_KIND_RESERVED) {
    ch->reserved_seen = (uint16_t)(ch->reserved_seen + 1u);
  }
  return 0;
}

static int hlen_walk_ext(hlen_chain *ch, const uint8_t *p, size_t n, uint8_t cnt)
{
  size_t i;

  if ((size_t)cnt * HLEN_EXT_LEN > n) return -1;
  /* ext_count counts the chain's links, and the chain is walked inclusive of
   * the terminator link: the encoder sets ext_count to the index of the last
   * header it wrote, so the loop has to reach it. */
  for (i = 0; i <= (size_t)cnt; i++) {
    if (hlen_append_ext(ch, i, p + i * HLEN_EXT_LEN) != 0) return -2;
  }
  return 0;
}

static int hlen_decode_body(hlen_chain *ch, const uint8_t *p, size_t n)
{
  size_t i;

  for (i = 0; i < n; i++) {
    ch->digest = (ch->digest + (uint32_t)p[i]) * 16777619u;
  }
  return 0;
}

static int hlen_decode_chain(hlen_chain *ch, const uint8_t *data, size_t size,
                             const hlen_header *h)
{
  const uint8_t *ext = data + HLEN_HDR_LEN;
  const uint8_t *body;
  size_t avail = size - HLEN_HDR_LEN;
  int rc;

  if ((size_t)h->ext_count * HLEN_EXT_LEN + (size_t)h->body_len > avail) return -1;

  ch->ext = (hlen_ext *)calloc(HLEN_MAX_EXT, sizeof *ch->ext);
  if (ch->ext == NULL) return -1;
  ch->cap = HLEN_MAX_EXT;

  rc = hlen_walk_ext(ch, ext, avail, h->ext_count);
  if (rc != 0) return rc;

  body = ext + (size_t)h->ext_count * HLEN_EXT_LEN;
  return hlen_decode_body(ch, body, h->body_len);
}

static int hlen_parse_message(hlen_chain *ch, const uint8_t *data, size_t size)
{
  hlen_header h;
  int rc = hlen_parse_header(data, size, &h);

  if (rc != 0) return rc;
  ch->digest = (ch->digest ^ (uint32_t)h.flags) * 31u;
  return hlen_decode_chain(ch, data, size, &h);
}

int hdrlen_run(const uint8_t *data, size_t size)
{
  int rc;

  memset(&g_hlen_chain, 0, sizeof g_hlen_chain);
  g_hlen_chain.digest = 2166136261u;

  rc = hlen_parse_message(&g_hlen_chain, data, size);

  free(g_hlen_chain.ext);
  g_hlen_chain.ext = NULL;
  g_hlen_chain.cap = 0;
  return rc;
}
