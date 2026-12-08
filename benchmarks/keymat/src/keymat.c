/*
 * keymat.c -- key material store (AFC-L benchmark target).
 *
 * A store is a 16-byte header followed by length-prefixed records:
 *
 *   header : magic "KMAT" | version | flags | record_count | store_id | crc
 *   record : type | flags | length | payload
 *
 * Record payloads:
 *   KEY    : key_id u32 | material_len u16 | material bytes
 *   ALIAS  : source_id u32 | alias_id u32
 *   WIPE   : key_id u32
 *   DERIVE : key_id u32 | rounds u8
 *
 * Seeded defect (see target.json):
 *   heap-use-after-free  km_derive_material()  -- an alias shares a blob with
 *   its source but does not take a reference, so wiping the source releases
 *   the material while the alias still points at it.
 *
 * Plus a false-positive trap in km_copy_material().
 */
#include "keymat.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------ primitives */

static uint16_t km_rd_u16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8));
}

static uint32_t km_rd_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

/* A plain rolling checksum; it is a gate, not a security control, but it keeps
 * uniform random garbage away from the record decoders. */
static uint32_t km_checksum(const uint8_t *hdr) {
  uint32_t sum = 0x4b4d4154u; /* "KMAT" */
  int i;
  for (i = 0; i < 8; i++) {
    sum = (sum * 33u) ^ (uint32_t)hdr[i];
  }
  return sum;
}

static int km_parse_header(const uint8_t *data, size_t size, km_header *out) {
  if (size < KM_HEADER_LEN) return -1;
  if (memcmp(data, KM_MAGIC, KM_MAGIC_LEN) != 0) return -2;
  out->version = data[4];
  out->flags = data[5];
  out->record_count = km_rd_u16(data + 6);
  out->store_id = km_rd_u32(data + 8);
  out->checksum = km_rd_u32(data + 12);
  if (out->checksum != km_checksum(data)) return -3;
  if (out->version == 0 || out->version > KM_VERSION_MAX) return -4;
  if (out->record_count > KM_MAX_RECORDS) return -5;
  if (out->store_id == 0) return -6;
  if ((out->flags & 0x80u) != 0) return -7; /* reserved flag */
  return 0;
}

/* ---------------------------------------------------------- key material */

/*
 * FALSE-POSITIVE TRAP: this memcpy looks like the classic unchecked copy, but
 * n is rejected above the destination capacity and above the format's own
 * material limit, and the destination is allocated with exactly that size by
 * the only caller. A Verifier that rejects on sight loses coverage.
 */
static int km_copy_material(const uint8_t *src, uint16_t n, uint8_t *dst,
                            size_t dst_cap) {
  if (n == 0) return -1;
  if ((size_t)n > dst_cap) return -1;
  if (n > KM_MAX_MATERIAL) return -1;
  memcpy(dst, src, (size_t)n);
  return 0;
}

static km_blob *km_blob_new(const uint8_t *material, uint16_t len) {
  km_blob *blob = (km_blob *)calloc(1, sizeof *blob);
  if (blob == NULL) return NULL;
  blob->bytes = (uint8_t *)malloc(len != 0 ? (size_t)len : 1u);
  if (blob->bytes == NULL) {
    free(blob);
    return NULL;
  }
  if (km_copy_material(material, len, blob->bytes, (size_t)len) != 0) {
    free(blob->bytes);
    free(blob);
    return NULL;
  }
  blob->len = len;
  blob->refs = 1;
  blob->live = 1;
  return blob;
}

/* Drops one reference. When the last reference goes away the material is
 * released; the blob record itself is kept by the store so that the key entry
 * that pointed at it can still be inspected (and wiped) afterwards. */
static void km_blob_drop(km_blob *blob) {
  if (blob == NULL) return;
  if (blob->refs == 0) return;
  blob->refs--;
  if (blob->refs != 0) return;
  if (blob->live != 0) {
    free(blob->bytes);
    blob->live = 0;
    /* NOTE: blob->bytes and blob->len are intentionally left describing the
     * released material; only the liveness flag records that it is gone. */
  }
}

static km_key *km_lookup(const km_store *st, uint32_t id) {
  uint16_t i;
  for (i = 0; i < st->key_count; i++) {
    if (st->keys[i] != NULL && st->keys[i]->id == id) {
      return st->keys[i];
    }
  }
  return NULL;
}

static int km_install_key(km_store *st, uint32_t id, const uint8_t *material,
                          uint16_t len) {
  km_key *key;
  km_blob *blob;
  if (id == 0) return -1;
  if (len == 0 || len > KM_MAX_MATERIAL) return -1;
  if (st->key_count >= KM_MAX_KEYS) return -1;
  if (st->blob_count >= KM_MAX_KEYS) return -1;
  if (km_lookup(st, id) != NULL) return -1;
  key = (km_key *)calloc(1, sizeof *key);
  if (key == NULL) return -1;
  blob = km_blob_new(material, len);
  if (blob == NULL) {
    free(key);
    return -1;
  }
  key->id = id;
  key->blob = blob;
  st->blobs[st->blob_count++] = blob;
  st->keys[st->key_count++] = key;
  return 0;
}

/* An alias is a second key id over the same material. */
static int km_alias_key(km_store *st, uint32_t src_id, uint32_t dst_id) {
  km_key *src;
  km_key *alias;
  if (src_id == 0 || dst_id == 0 || src_id == dst_id) return -1;
  if (st->key_count >= KM_MAX_KEYS) return -1;
  src = km_lookup(st, src_id);
  if (src == NULL || src->blob == NULL) return -1;
  if (km_lookup(st, dst_id) != NULL) return -1;
  alias = (km_key *)calloc(1, sizeof *alias);
  if (alias == NULL) return -1;
  alias->id = dst_id;
  alias->blob = src->blob;
  /* BUG (heap-use-after-free): the material now has a second owner, but the
   * blob reference count is not incremented. Wiping the source therefore frees
   * the material from under the alias. */
  st->keys[st->key_count++] = alias;
  return 0;
}

static int km_wipe_key(km_store *st, uint32_t id) {
  uint16_t i;
  for (i = 0; i < st->key_count; i++) {
    km_key *key = st->keys[i];
    if (key == NULL || key->id != id) continue;
    km_blob_drop(key->blob);
    free(key);
    st->keys[i] = NULL;
    return 0;
  }
  return -1;
}

/* ------------------------------------------------------------- operations */

/* Reads the material and folds it into the store digest. The blob is assumed
 * to be live because a key id in the store used to imply live material; the
 * alias path above breaks that assumption. */
int km_derive_material(km_store *st, const km_key *key, uint8_t rounds) {
  uint8_t acc[KM_DIGEST_LEN];
  const km_blob *blob;
  uint16_t len;
  uint8_t r;
  uint16_t i;
  if (st == NULL || key == NULL || key->blob == NULL) return -1;
  blob = key->blob;
  len = blob->len;
  if (len == 0 || len > KM_MAX_MATERIAL) return -1;
  if (rounds == 0 || rounds > KM_MAX_ROUNDS) return -1;
  memset(acc, 0, sizeof acc);
  for (r = 0; r < rounds; r++) {
    for (i = 0; i < len; i++) {
      acc[i % KM_DIGEST_LEN] = (uint8_t)(acc[i % KM_DIGEST_LEN] +
                                         blob->bytes[i] + r);
    }
  }
  memcpy(st->digest, acc, sizeof acc);
  return 0;
}

static int km_op_key(km_store *st, const uint8_t *p, uint16_t len) {
  uint16_t material_len;
  if (len < 6) return -1;
  material_len = km_rd_u16(p + 4);
  if (material_len == 0 || material_len > KM_MAX_MATERIAL) return -1;
  if ((uint32_t)material_len + 6u != (uint32_t)len) return -1;
  return km_install_key(st, km_rd_u32(p), p + 6, material_len);
}

static int km_op_alias(km_store *st, const uint8_t *p, uint16_t len) {
  if (len != 8) return -1;
  return km_alias_key(st, km_rd_u32(p), km_rd_u32(p + 4));
}

static int km_op_wipe(km_store *st, const uint8_t *p, uint16_t len) {
  if (len != 4) return -1;
  return km_wipe_key(st, km_rd_u32(p));
}

static int km_op_derive(km_store *st, const uint8_t *p, uint16_t len) {
  km_key *key;
  uint32_t id;
  uint8_t rounds;
  if (len != 5) return -1;
  id = km_rd_u32(p);
  rounds = p[4];
  if (id == 0 || rounds == 0 || rounds > KM_MAX_ROUNDS) return -1;
  key = km_lookup(st, id);
  if (key == NULL) return -1;
  return km_derive_material(st, key, rounds);
}

/* ---------------------------------------------------------------- framing */

typedef struct {
  uint8_t type;
  uint8_t flags;
  uint16_t len;
  const uint8_t *payload;
} km_record;

static int km_apply_record(km_store *st, const km_record *rec) {
  switch (rec->type) {
    case KM_REC_KEY:
      return km_op_key(st, rec->payload, rec->len);
    case KM_REC_ALIAS:
      return km_op_alias(st, rec->payload, rec->len);
    case KM_REC_WIPE:
      return km_op_wipe(st, rec->payload, rec->len);
    case KM_REC_DERIVE:
      return km_op_derive(st, rec->payload, rec->len);
    default:
      return 0; /* unknown record types are skipped by design */
  }
}

static int km_parse_record(const uint8_t *data, size_t size, size_t *off,
                           km_store *st) {
  km_record rec;
  if (*off + 4u > size) return -1;
  rec.type = data[*off];
  rec.flags = data[*off + 1];
  rec.len = km_rd_u16(data + *off + 2);
  *off += 4;
  if (rec.len > KM_MAX_RECORD_LEN) return -2;
  if (*off + (size_t)rec.len > size) return -3;
  if (rec.flags != 0) return -4;
  rec.payload = data + *off;
  *off += (size_t)rec.len;
  return km_apply_record(st, &rec);
}

static int km_parse_records(const uint8_t *data, size_t size, km_store *st) {
  size_t off = KM_HEADER_LEN;
  uint16_t i;
  for (i = 0; i < st->hdr.record_count; i++) {
    int rc;
    if (off >= size) break;
    rc = km_parse_record(data, size, &off, st);
    if (rc < 0) return rc;
  }
  return 0;
}

/* ------------------------------------------------------------------ entry */

int keymat_load(const uint8_t *data, size_t size) {
  km_store *st;
  int rc;
  uint16_t i;
  st = (km_store *)calloc(1, sizeof *st);
  if (st == NULL) return -1;
  rc = km_parse_header(data, size, &st->hdr);
  if (rc != 0) {
    free(st);
    return rc;
  }
  rc = km_parse_records(data, size, st);
  for (i = 0; i < st->blob_count; i++) {
    km_blob *blob = st->blobs[i];
    if (blob == NULL) continue;
    if (blob->live != 0) free(blob->bytes);
    free(blob);
  }
  for (i = 0; i < st->key_count; i++) {
    free(st->keys[i]);
  }
  free(st);
  return rc;
}
