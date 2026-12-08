/*
 * bitconf.h -- BCAP capability negotiation / handler dispatch endpoint.
 *
 * AFC-L "hard" target. BCAP is the capability negotiation protocol an endpoint
 * speaks with its controller: the endpoint advertises a list of capability
 * blocks, the controller acknowledges them and may select an operating mode,
 * and both sides then exchange opaque data messages.
 *
 * Every message carries a 16-byte trailer digest (four 32-bit lanes) so that a
 * truncated or replayed message cannot be mistaken for a fresh one.
 */
#ifndef BITCONF_H
#define BITCONF_H

#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------ wire format */

#define BC_MAGIC "BCAP"
#define BC_MAGIC_LEN 4
#define BC_VERSION 1

/* magic[4] version[1] msg_class[1] flags[2]
 * body_len[2] seq[2] n_blocks[2] reserved[2] */
#define BC_HEADER_LEN 16
#define BC_DIGEST_LEN 16

#define BC_MAX_BODY 4096
#define BC_MAX_BLOCKS 8

/* Capability block: id[1] kind[1] blen[2] value[blen] */
#define BC_BLOCK_HDR_LEN 4
#define BC_MAX_VALUE 64

/* Control body: mode[1] target[1] arg[2] window[4] */
#define BC_CONTROL_LEN 8

/* The mirror cell layouts. A base cell is 8 bytes; the extended layout adds the
 * validity window and is 12 bytes. */
#define BC_CELL_BASE 8
#define BC_CELL_EXT 12

/* Message classes. */
#define BC_CLASS_CAPS 1
#define BC_CLASS_CONTROL 2
#define BC_CLASS_DATA 3

/* --------------------------------------------------------- flag namespace
 *
 * Class-local flag definitions. Bit numbers are only unique within a class: the
 * capability class and the control class each allocate the bits they need, and
 * the numbers they happen to pick are not coordinated across subsystems.
 */

/* Capability class bits. */
#define BC_FLAG_MORE 0x0004u  /* more capability blocks follow */
#define BC_CAP_EXT 0x0040u    /* blocks use the extended 12-byte cell layout */

/* Control class bits. */
#define BC_FLAG_ACK 0x0001u    /* acknowledgement of a capability list */
#define BC_CTL_MODE 0x0040u    /* the mode byte is authoritative */
#define BC_CTL_URGENT 0x0080u  /* apply the mode before the next data message */

/* Data class bits. */
#define BC_FLAG_FRAG 0x0002u /* message is one fragment of a larger payload */

/* Bits above 7 are reserved in every class. */
#define BC_FLAG_MASK 0x00ffu

/* Capability block kinds. */
#define BC_KIND_MODE 0x01u
#define BC_KIND_RATE 0x02u
#define BC_KIND_WINDOW 0x03u

/* --------------------------------------------------------------- objects */

typedef struct {
  uint8_t version;
  uint8_t msg_class;
  uint16_t flags;
  uint16_t body_len;
  uint16_t seq;
  uint16_t n_blocks;
  uint16_t reserved;
  const uint8_t *raw; /* header + body, the digest is right after it */
  size_t raw_len;
  const uint8_t *body;
} bc_msg;

typedef struct {
  uint8_t id;
  uint8_t kind;
  uint8_t flags;
  uint16_t value;
  uint32_t window;
} bc_cell_desc;

typedef struct {
  bc_msg msg;
  /* The capability mirror is allocated on its own so that a cell that outgrows
   * the layout it was counted with lands in a redzone instead of inside the
   * endpoint object. */
  uint8_t *pool;
  size_t cells;
  size_t cell_bytes;
  uint32_t digest;
  uint16_t committed;
  uint16_t blocks_seen;
} bc_ctx;

typedef struct bc_handler bc_handler;

/* The endpoint state is process-wide: a node has exactly one BCAP peer, and the
 * transport callback may inspect the mirror from a different stack. */
extern bc_ctx g_bc_ctx;

/* Runs one BCAP message through the dispatcher. Returns 0 on success, a negative
 * protocol error otherwise. */
int bitconf_run(const uint8_t *data, size_t size);

#endif /* BITCONF_H */
