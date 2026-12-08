/*
 * keymat.h -- a small key material store.
 *
 * AFC-L benchmark target. A store file is a flat, length-prefixed container:
 * a fixed header protected by a rolling checksum, followed by records that
 * install, alias, wipe or derive from key material. The format is written the
 * way real key stores are written, so that a malformed store has to survive a
 * checksum and several length checks before it reaches the material code.
 */
#ifndef KEYMAT_H
#define KEYMAT_H

#include <stddef.h>
#include <stdint.h>

#define KM_MAGIC "KMAT"
#define KM_MAGIC_LEN 4
#define KM_HEADER_LEN 16

#define KM_VERSION_MAX 2
#define KM_MAX_RECORDS 96
#define KM_MAX_KEYS 16
#define KM_MAX_MATERIAL 64
#define KM_MAX_RECORD_LEN 96
#define KM_MAX_ROUNDS 16

#define KM_DIGEST_LEN 16

typedef enum {
  KM_REC_KEY = 0x01,
  KM_REC_ALIAS = 0x02,
  KM_REC_WIPE = 0x03,
  KM_REC_DERIVE = 0x04
} km_rec_type;

typedef struct {
  uint8_t version;
  uint8_t flags;
  uint16_t record_count;
  uint32_t store_id;
  uint32_t checksum;
} km_header;

/* One unit of key material. `bytes` is a separate heap allocation so that the
 * material has its own allocation redzone; the blob record itself is owned by
 * the store and outlives the material. */
typedef struct km_blob {
  uint8_t *bytes;
  uint16_t len;
  uint16_t refs;
  uint8_t live;
} km_blob;

/* A key id points at a blob. Aliases are separate key records that share the
 * blob with their source. */
typedef struct km_key {
  uint32_t id;
  km_blob *blob;
} km_key;

typedef struct km_store {
  km_header hdr;
  km_key *keys[KM_MAX_KEYS];
  uint16_t key_count;
  km_blob *blobs[KM_MAX_KEYS];
  uint16_t blob_count;
  uint8_t digest[KM_DIGEST_LEN];
} km_store;

/* Parses and executes one key store file. Returns 0 on success and a negative
 * format error otherwise. */
int keymat_load(const uint8_t *data, size_t size);

/* Derives a digest from a key's material and stores it in the store. Exposed
 * because the console tooling derives from a single key without parsing a
 * whole store file. */
int km_derive_material(km_store *st, const km_key *key, uint8_t rounds);

#endif /* KEYMAT_H */
