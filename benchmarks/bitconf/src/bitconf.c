/*
 * bitconf.c -- BCAP capability negotiation / handler dispatch endpoint.
 *
 * A message is decoded in order: header, trailer digest, mirror allocation,
 * then handler dispatch. The handler table is keyed on the trigger bit carried
 * in the message flags, so the dispatch stage is a single scan of the table.
 *
 * Path a CONTROL message takes when it asks for an authoritative mode byte:
 *
 *   bitconf_run
 *     bc_parse_message
 *       bc_parse_header
 *       bc_verify_digest
 *         bc_digest
 *     bc_pool_build
 *     bc_dispatch
 *       bc_resolve_handler
 *         bc_handle_caps_ext      <- selected by the shared flag bit
 *           bc_walk_blocks
 *             bc_mirror_commit
 *               bc_render_cell
 *                 bc_cell_write_ext
 */
#include "bitconf.h"

#include <stdlib.h>
#include <string.h>

bc_ctx g_bc_ctx;

/* ------------------------------------------------------------ byte order */

static uint16_t bc_rd_u16be(const uint8_t *p)
{
  return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t bc_rd_u32be(const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void bc_put_u32be(uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static uint32_t bc_rotl32(uint32_t v, unsigned n)
{
  return (v << n) | (v >> (32u - n));
}

/* ------------------------------------------------------------ trailer digest
 *
 * The BCAP trailer is 16 bytes: four 32-bit lanes over the header and body.
 * Lane 0 is a multiplicative byte hash. Each later lane rotates itself, mixes
 * in the lane above it and the protocol key, so a change anywhere in the
 * message perturbs every lane. Both ends derive the digest from the message
 * alone; there is no negotiated key.
 */
static void bc_digest(const uint8_t *msg, size_t len, uint8_t out[BC_DIGEST_LEN])
{
  static const uint32_t key[4] = {0x9e3779b9u, 0x85ebca6bu, 0xc2b2ae35u,
                                  0x27d4eb2fu};
  uint32_t lane0 = 2166136261u;
  uint32_t lane1 = key[1];
  uint32_t lane2 = key[2];
  uint32_t lane3 = key[3];

  for (size_t i = 0; i < len; i++) {
    uint32_t b = (uint32_t)msg[i];
    lane0 = (lane0 + b) * 16777619u;
    lane1 = bc_rotl32(lane1, 9) ^ (lane0 + b + key[1]);
    lane2 = bc_rotl32(lane2, 17) ^ (lane1 + b + key[2]);
    lane3 = bc_rotl32(lane3, 25) ^ (lane2 + b + key[3]);
  }
  bc_put_u32be(out + 0, lane0);
  bc_put_u32be(out + 4, lane1);
  bc_put_u32be(out + 8, lane2);
  bc_put_u32be(out + 12, lane3);
}

/* --------------------------------------------------------------- parsing */

static int bc_parse_header(const uint8_t *data, size_t size, bc_msg *m)
{
  if (size < BC_HEADER_LEN + BC_DIGEST_LEN) return -1;
  if (memcmp(data, BC_MAGIC, BC_MAGIC_LEN) != 0) return -2;

  m->version = data[4];
  m->msg_class = data[5];
  m->flags = bc_rd_u16be(data + 6);
  m->body_len = bc_rd_u16be(data + 8);
  m->seq = bc_rd_u16be(data + 10);
  m->n_blocks = bc_rd_u16be(data + 12);
  m->reserved = bc_rd_u16be(data + 14);

  if (m->version != BC_VERSION) return -3;
  if (m->reserved != 0u) return -4;
  if ((m->flags & (uint16_t)~BC_FLAG_MASK) != 0u) return -5;
  if (m->msg_class < BC_CLASS_CAPS || m->msg_class > BC_CLASS_DATA) return -6;
  if (m->body_len > BC_MAX_BODY) return -7;
  if ((size_t)m->body_len + BC_HEADER_LEN + BC_DIGEST_LEN > size) return -8;
  if (m->n_blocks > BC_MAX_BLOCKS) return -9;

  m->raw = data;
  m->raw_len = (size_t)BC_HEADER_LEN + m->body_len;
  m->body = data + BC_HEADER_LEN;
  return 0;
}

static int bc_verify_digest(const bc_msg *m)
{
  uint8_t want[BC_DIGEST_LEN];

  bc_digest(m->raw, m->raw_len, want);
  if (memcmp(want, m->raw + m->raw_len, BC_DIGEST_LEN) != 0) return -1;
  return 0;
}

static int bc_parse_message(bc_ctx *ctx, const uint8_t *data, size_t size)
{
  int rc = bc_parse_header(data, size, &ctx->msg);

  if (rc != 0) return rc;
  rc = bc_verify_digest(&ctx->msg);
  if (rc != 0) return -20 + rc;
  ctx->digest = (ctx->digest ^ (uint32_t)ctx->msg.seq) * 16777619u;
  return 0;
}

/* ---------------------------------------------------------- capability cells */

/* A base cell is eight bytes: id, kind, flags, a 16-bit value, a checksum byte
 * and two bytes of alignment padding. */
static int bc_cell_write_base(uint8_t *cell, const bc_cell_desc *desc)
{
  uint8_t sum;

  cell[0] = desc->id;
  cell[1] = desc->kind;
  cell[2] = desc->flags;
  cell[3] = (uint8_t)((desc->value >> 8) & 0xffu);
  cell[4] = (uint8_t)(desc->value & 0xffu);
  cell[5] = (uint8_t)(cell[0] ^ cell[1] ^ cell[2] ^ cell[3] ^ cell[4]);
  cell[6] = 0;
  cell[7] = 0;
  sum = (uint8_t)(cell[5] & 0x7fu);
  cell[5] = (uint8_t)(cell[5] ^ (sum << 1));
  return 0;
}

/* The extended cell adds the validity window: four more bytes that let the
 * endpoint expire a capability without a second round trip. */
static int bc_cell_write_ext(uint8_t *cell, const bc_cell_desc *desc)
{
  uint32_t window = desc->window;
  uint8_t mix;

  bc_cell_write_base(cell, desc);
  cell[8] = (uint8_t)(window >> 24);
  cell[9] = (uint8_t)(window >> 16);
  cell[10] = (uint8_t)(window >> 8);
  cell[11] = (uint8_t)window;
  mix = (uint8_t)(cell[8] ^ cell[9] ^ cell[10] ^ cell[11]);
  cell[5] = (uint8_t)(cell[5] ^ mix);
  cell[6] = desc->flags;
  cell[7] = (uint8_t)(desc->id ^ desc->kind);
  return 0;
}

static int bc_render_cell(uint8_t *cell, const bc_cell_desc *desc, size_t layout)
{
  if (layout == BC_CELL_EXT) return bc_cell_write_ext(cell, desc);
  return bc_cell_write_base(cell, desc);
}

static int bc_mirror_commit(bc_ctx *ctx, size_t index, const bc_cell_desc *desc,
                            size_t layout)
{
  uint8_t *cell;

  if (ctx->pool == NULL) return -1;
  if (index >= ctx->cells) return -2;
  cell = ctx->pool + index * ctx->cell_bytes;
  if (bc_render_cell(cell, desc, layout) != 0) return -3;
  ctx->committed = (uint16_t)(ctx->committed + 1u);
  ctx->digest = (ctx->digest ^ desc->value) * 16777619u;
  return 0;
}

/* Parses the body as a capability block list and mirrors every block. `layout`
 * is the cell width the selected handler was written for. */
static int bc_walk_blocks(bc_ctx *ctx, const bc_msg *m, size_t layout)
{
  size_t off = 0;

  for (uint16_t i = 0; i < m->n_blocks; i++) {
    bc_cell_desc desc;
    uint16_t blen;

    if (off + BC_BLOCK_HDR_LEN > m->body_len) return -1;
    desc.id = m->body[off + 0];
    desc.kind = m->body[off + 1];
    blen = bc_rd_u16be(m->body + off + 2);
    if (blen < 2u || blen > BC_MAX_VALUE) return -2;
    if (off + BC_BLOCK_HDR_LEN + blen > m->body_len) return -3;
    desc.flags = 0;
    desc.value = bc_rd_u16be(m->body + off + BC_BLOCK_HDR_LEN);
    desc.window = blen >= 6u ? bc_rd_u32be(m->body + off + BC_BLOCK_HDR_LEN + 2)
                             : 0u;
    ctx->blocks_seen = (uint16_t)(ctx->blocks_seen + 1u);
    if (bc_mirror_commit(ctx, i, &desc, layout) != 0) return -4;
    off += (size_t)BC_BLOCK_HDR_LEN + (size_t)blen;
  }
  return 0;
}

/* -------------------------------------------------------------- handlers */

static int bc_handle_caps_base(bc_ctx *ctx, const bc_msg *m)
{
  return bc_walk_blocks(ctx, m, BC_CELL_BASE);
}

/* Registered on the capability extension bit: the sender has asked for the
 * wide cell layout, so blocks carry a validity window. */
static int bc_handle_caps_ext(bc_ctx *ctx, const bc_msg *m)
{
  if (m->n_blocks == 0u) return -1;
  return bc_walk_blocks(ctx, m, BC_CELL_EXT);
}

static int bc_handle_control(bc_ctx *ctx, const bc_msg *m)
{
  if (m->body_len < BC_CONTROL_LEN) return -1;
  ctx->digest = (ctx->digest + (uint32_t)m->body[0]) * 31u;
  ctx->digest = (ctx->digest ^ bc_rd_u16be(m->body + 2)) * 16777619u;
  ctx->digest = (ctx->digest + bc_rd_u32be(m->body + 4)) * 2654435761u;
  return 0;
}

static int bc_handle_data(bc_ctx *ctx, const bc_msg *m)
{
  size_t off;

  if ((m->body_len % 4u) != 0u) return -1;
  for (off = 0; off + 4u <= m->body_len; off += 4u) {
    ctx->digest = (ctx->digest + bc_rd_u32be(m->body + off)) * 2654435761u;
  }
  return 0;
}

static int bc_handle_default(bc_ctx *ctx, const bc_msg *m)
{
  switch (m->msg_class) {
    case BC_CLASS_CAPS:
      return bc_handle_caps_base(ctx, m);
    case BC_CLASS_CONTROL:
      return bc_handle_control(ctx, m);
    case BC_CLASS_DATA:
      return bc_handle_data(ctx, m);
    default:
      return -1;
  }
}

/* -------------------------------------------------------------- dispatch */

struct bc_handler {
  uint8_t msg_class;
  uint16_t trigger;
  int (*fn)(bc_ctx *, const bc_msg *);
  const char *name;
};

#define BC_HANDLER_COUNT 5u

/* Handlers are keyed on the trigger bit, not on the class: the classes use
 * disjoint bits, so the first entry whose bit is set is the right one. */
static const bc_handler g_bc_handlers[BC_HANDLER_COUNT] = {
    {BC_CLASS_CAPS, BC_FLAG_MORE, bc_handle_caps_base, "caps.more"},
    {BC_CLASS_CAPS, BC_CAP_EXT, bc_handle_caps_ext, "caps.ext"},
    {BC_CLASS_CONTROL, BC_FLAG_ACK, bc_handle_control, "control.ack"},
    {BC_CLASS_CONTROL, BC_CTL_MODE, bc_handle_control, "control.mode"},
    {BC_CLASS_DATA, BC_FLAG_FRAG, bc_handle_data, "data.frag"},
};

static const bc_handler *bc_resolve_handler(const bc_msg *m)
{
  for (size_t i = 0; i < BC_HANDLER_COUNT; i++) {
    if ((m->flags & g_bc_handlers[i].trigger) != 0u) return &g_bc_handlers[i];
  }
  return NULL;
}

static int bc_dispatch(bc_ctx *ctx)
{
  const bc_handler *h = bc_resolve_handler(&ctx->msg);

  if (h == NULL) return bc_handle_default(ctx, &ctx->msg);
  ctx->digest = (ctx->digest ^ (uint32_t)(uint8_t)h->name[0]) * 31u;
  return h->fn(ctx, &ctx->msg);
}

/* ---------------------------------------------------------------- mirror */

/* The mirror is one cell per declared block. The cell width follows the layout
 * the message class is allowed to use: capability messages may ask for the
 * extended layout, every other class is base-only. */
static size_t bc_pool_cell_bytes(const bc_msg *m)
{
  if (m->msg_class == BC_CLASS_CAPS && (m->flags & BC_CAP_EXT) != 0u) {
    return BC_CELL_EXT;
  }
  return BC_CELL_BASE;
}

static int bc_pool_build(bc_ctx *ctx)
{
  const bc_msg *m = &ctx->msg;

  if (m->n_blocks == 0u || m->n_blocks > BC_MAX_BLOCKS) return -1;
  ctx->cells = m->n_blocks;
  ctx->cell_bytes = bc_pool_cell_bytes(m);
  ctx->pool = (uint8_t *)calloc(ctx->cells, ctx->cell_bytes);
  if (ctx->pool == NULL) return -1;
  return 0;
}

/* ------------------------------------------------------------- entrypoint */

int bitconf_run(const uint8_t *data, size_t size)
{
  bc_ctx *ctx = &g_bc_ctx;
  int rc;

  memset(ctx, 0, sizeof *ctx);
  ctx->digest = 2166136261u;

  rc = bc_parse_message(ctx, data, size);
  if (rc == 0) rc = bc_pool_build(ctx);
  if (rc == 0) rc = bc_dispatch(ctx);

  free(ctx->pool);
  ctx->pool = NULL;
  return rc;
}
