/*
 * hdrlen.h -- HLEN extension-header chain decoder.
 *
 * AFC-L delta-scan target (safe side). An HLEN message is a base header, a chain
 * of up to HLEN_MAX_EXT extension headers and an opaque body. The chain is
 * mirrored into a heap array so that later stages of the stack can walk it
 * without re-parsing the wire bytes.
 */
#ifndef HDRLEN_H
#define HDRLEN_H

#include <stddef.h>
#include <stdint.h>

#define HLEN_MAGIC "HLEN"
#define HLEN_MAGIC_LEN 4
#define HLEN_VERSION 3

/* magic[4] version[1] flags[1] body_len[2] ext_count[1] reserved[1] */
#define HLEN_HDR_LEN 10
/* ext header: id[1] kind[1] value[2] */
#define HLEN_EXT_LEN 4
#define HLEN_MAX_EXT 8
#define HLEN_MAX_BODY 4096

/* Extension kinds. */
#define HLEN_KIND_PAD 0x00u
#define HLEN_KIND_ROUTE 0x01u
#define HLEN_KIND_TRACE 0x02u
#define HLEN_KIND_RESERVED 0x7fu

typedef struct {
  uint8_t version;
  uint8_t flags;
  uint16_t body_len;
  uint8_t ext_count;
  uint8_t reserved;
} hlen_header;

typedef struct {
  uint8_t id;
  uint8_t kind;
  uint16_t value;
} hlen_ext;

typedef struct {
  /* The chain is allocated on its own so that an entry written past the last
   * slot lands in a redzone instead of inside the chain object. */
  hlen_ext *ext;
  size_t cap;
  size_t count;
  uint32_t digest;
  uint16_t reserved_seen;
} hlen_chain;

/* The chain being decoded is process-wide: the transport installs one chain per
 * message and the upper layer reads it back from the same thread. */
extern hlen_chain g_hlen_chain;

/* Decodes one HLEN message. Returns 0 on success, a negative format error. */
int hdrlen_run(const uint8_t *data, size_t size);

#endif /* HDRLEN_H */
