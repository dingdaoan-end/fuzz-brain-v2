/*
 * tlsleap.c -- TLSP time-leap sync response parser.
 *
 * The parser runs a response frame through the usual firmware stages: header
 * decode, frame validation, leap-epoch resolution against the program-memory
 * leap table, then dispatch into the per-class handlers. The SYNC handler walks
 * the response records and commits each one into the receiver's slot bank.
 *
 * Layout of the path a SYNC frame takes (see target.json for the depth):
 *
 *   tlsleap_run
 *     tl_parse_frame
 *       tl_parse_header
 *       tl_validate_epoch
 *         tl_leap_lookup
 *     tl_dispatch_frame
 *       tl_handle_sync
 *         tl_sync_records
 *           tl_apply_leap
 *             tl_commit_record
 *               tl_slot_store
 */
#include "tlsleap.h"

#include <stdlib.h>
#include <string.h>

tl_session g_tl_session;

/* ------------------------------------------------------------ byte order */

static uint16_t tl_rd_u16be(const uint8_t *p)
{
  return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t tl_rd_u32be(const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int32_t tl_rd_i32be(const uint8_t *p)
{
  return (int32_t)tl_rd_u32be(p);
}

/* ------------------------------------------------------------ leap table */

/* Program-memory leap table, sorted by UTC second. The entries are the steps
 * the fleet has been told about; a response may only pin an epoch whose step
 * has actually been applied. `era` groups steps that share a slot layout. */
static const tl_leap_record g_tl_leaps[TL_LEAP_TABLE_LEN] = {
    {78796800u, 1, 0, TL_LEAP_APPLIED},   /* 1972-07-01 */
    {94694400u, 1, 0, TL_LEAP_APPLIED},   /* 1973-01-01 */
    {567993600u, 1, 1, TL_LEAP_APPLIED},  /* 1988-01-01 */
    {820454400u, 1, 2, TL_LEAP_APPLIED},  /* 1996-01-01 */
    {1136073600u, 1, 2, TL_LEAP_APPLIED}, /* 2006-01-01 */
    {1341100800u, 1, 4, TL_LEAP_PENDING}, /* 2012-07-01: announced only */
    {1435708800u, 1, 4, TL_LEAP_APPLIED}, /* 2015-07-01 */
    {1483228800u, 1, 5, TL_LEAP_APPLIED}, /* 2017-01-01 */
};

/* Binary search over the sorted table. A response names exactly one epoch, so
 * a miss is a protocol error rather than something to round to. */
static const tl_leap_record *tl_leap_lookup(uint32_t epoch)
{
  size_t lo = 0;
  size_t hi = TL_LEAP_TABLE_LEN;

  while (lo < hi) {
    size_t mid = lo + (hi - lo) / 2;
    if (g_tl_leaps[mid].utc_second == epoch) return &g_tl_leaps[mid];
    if (g_tl_leaps[mid].utc_second < epoch) {
      lo = mid + 1;
    } else {
      hi = mid;
    }
  }
  return NULL;
}

/* A frame may only name a step the fleet has already applied. Announced and
 * withdrawn steps are rejected here: a sensor that has not stepped yet must not
 * be able to pin a slot, and a withdrawn step must not resurrect one. Epoch 0
 * is the "no step" sentinel and is never a valid binding. */
static int tl_validate_epoch(uint32_t epoch, const tl_leap_record **out)
{
  const tl_leap_record *rec;

  if (epoch == 0u) return -1;
  rec = tl_leap_lookup(epoch);
  if (rec == NULL) return -2;
  if (rec->delta != 1 && rec->delta != -1) return -3;
  if (rec->state != TL_LEAP_APPLIED) return -4;
  *out = rec;
  return 0;
}

/* ---------------------------------------------------------------- header */

static int tl_parse_header(const uint8_t *data, size_t size, tl_frame_header *h)
{
  if (size < TL_HEADER_LEN) return -1;
  if (memcmp(data, TL_MAGIC, TL_MAGIC_LEN) != 0) return -2;

  h->version = data[4];
  h->msg_type = data[5];
  h->flags = data[6];
  h->reserved = data[7];
  h->payload_len = tl_rd_u16be(data + 8);
  h->sequence = tl_rd_u16be(data + 10);
  h->leap_epoch = tl_rd_u32be(data + 12);
  h->drift_ppb = tl_rd_i32be(data + 16);

  if (h->version != TL_VERSION) return -3;
  if (h->reserved != 0u) return -4;
  if ((h->flags & (uint8_t)~TL_FLAG_MASK) != 0u) return -5;
  if (h->msg_type < TL_MSG_SYNC || h->msg_type > TL_MSG_BULK) return -6;
  if (h->payload_len > TL_MAX_PAYLOAD) return -7;
  if ((size_t)h->payload_len + TL_HEADER_LEN > size) return -8;
  return 0;
}

static int tl_parse_frame(tl_session *s, const uint8_t *data, size_t size)
{
  int rc = tl_parse_header(data, size, &s->hdr);

  if (rc != 0) return rc;
  s->payload = data + TL_HEADER_LEN;
  s->payload_len = s->hdr.payload_len;
  s->leap = NULL;
  if ((s->hdr.flags & TL_FLAG_HAS_LEAP) != 0u) {
    rc = tl_validate_epoch(s->hdr.leap_epoch, &s->leap);
    if (rc != 0) return -16 + rc;
  }
  s->digest = (s->digest ^ (uint32_t)s->hdr.sequence) * 16777619u;
  s->digest = (s->digest + (uint32_t)s->hdr.drift_ppb) * 31u;
  return 0;
}

/* ----------------------------------------------------------- slot commit */

/* One slot per (era, smear class) pair, era-major so that a STATUS dump can
 * walk an era's three smear classes contiguously. */
static size_t tl_compute_slot(uint8_t era, uint8_t bank)
{
  return (size_t)era * (size_t)TL_SMEAR_BANKS + (size_t)bank;
}

/* Commit one record into the slot bank. The slot keeps the stamp the sensor
 * reported for that (era, smear class) pair plus the direction of the step, so
 * a later STATUS dump can replay exactly what the sensor did.
 *
 * The bank covers the eras this receiver build can express: era * TL_SMEAR_BANKS
 * for every era up to TL_ERA_MAX, which is what TL_SLOT_COUNT was sized from. */
static int tl_slot_store(tl_session *s, size_t slot, const tl_sync_record *rec)
{
  tl_slot *cell = &s->slots[slot];

  cell->stamp = rec->tstamp;
  cell->delta = (int8_t)(rec->delta_code == TL_DELTA_STEP_UP ? 1 : -1);
  cell->bank = rec->bank;
  cell->era = s->leap->era;
  if (slot >= s->slots_used) s->slots_used = slot + 1;
  s->digest = (s->digest ^ cell->stamp) * 16777619u;
  s->digest = (s->digest + (uint32_t)cell->bank) * 31u;
  return 0;
}

static int tl_commit_record(tl_session *s, const tl_sync_record *rec)
{
  size_t slot = tl_compute_slot(s->leap->era, rec->bank);
  int rc = tl_slot_store(s, slot, rec);

  if (rc == 0) s->applied = (uint16_t)(s->applied + 1u);
  return rc;
}

/* Bind a single response record to the frame's leap binding. A record is only
 * meaningful when it names the bound era, agrees on the direction of the step,
 * and was taken on the leap second itself (the step is inserted at 23:59:60,
 * which the sensor reports as either the last second of the old era or the
 * first second of the new one). */
static int tl_apply_leap(tl_session *s, const tl_sync_record *rec)
{
  const tl_leap_record *leap = s->leap;

  if (leap == NULL) return -1;
  if (rec->era_hint != leap->era) return -2;
  if (rec->delta_code == TL_DELTA_HOLD) return -3;
  if (rec->tstamp != leap->utc_second && rec->tstamp != leap->utc_second + 1u) {
    return -4;
  }
  if (rec->bank > TL_SMEAR_BANK_MAX) return -5;
  return tl_commit_record(s, rec);
}

/* -------------------------------------------------------------- handlers */

static int tl_sync_records(tl_session *s, size_t count)
{
  int last = 0;

  for (size_t i = 0; i < count; i++) {
    const uint8_t *p = s->payload + i * TL_SYNC_RECORD_LEN;
    tl_sync_record rec;

    rec.bank = p[0];
    rec.era_hint = p[1];
    rec.delta_code = p[2];
    rec.rec_flags = p[3];
    rec.tstamp = tl_rd_u32be(p + 4);

    if ((rec.rec_flags & (uint8_t)~TL_REC_FLAG_MASK) != 0u) continue;
    last = tl_apply_leap(s, &rec);
    if (last < 0 && (rec.rec_flags & TL_REC_FLAG_CRITICAL) != 0u) return last;
  }
  return last;
}

static int tl_handle_sync(tl_session *s)
{
  size_t count;

  if (s->payload_len < TL_SYNC_RECORD_LEN) return -1;
  if ((s->payload_len % TL_SYNC_RECORD_LEN) != 0u) return -2;
  count = s->payload_len / TL_SYNC_RECORD_LEN;
  if (count > TL_MAX_RECORDS) return -3;
  /* A SYNC frame without a leap binding is a keepalive: nothing to commit. */
  if (s->leap == NULL) return 0;
  return tl_sync_records(s, count);
}

static int tl_handle_status(tl_session *s)
{
  uint32_t last_epoch;

  if (s->payload_len < TL_STATUS_LEN) return -1;
  s->peer_id = tl_rd_u16be(s->payload);
  s->uptime = tl_rd_u16be(s->payload + 2);
  last_epoch = tl_rd_u32be(s->payload + 4);

  /* The peer echoes the epoch it last applied. It may lag the binding (the
   * response is a snapshot) but it must never run ahead of it. */
  if (last_epoch != 0u && s->leap != NULL && last_epoch > s->leap->utc_second) {
    return -2;
  }
  s->digest = (s->digest + (uint32_t)s->peer_id) * 16777619u;
  s->digest = (s->digest ^ last_epoch) * 31u;
  return 0;
}

static int tl_handle_bulk(tl_session *s)
{
  size_t off;

  if (s->payload_len == 0u) return -1;
  if ((s->payload_len % 4u) != 0u) return -2;
  for (off = 0; off < s->payload_len; off += 4) {
    uint32_t word = tl_rd_u32be(s->payload + off);
    s->digest = (s->digest + word) * 2654435761u;
    s->bulk_words = (uint16_t)(s->bulk_words + 1u);
  }
  return 0;
}

static int tl_dispatch_frame(tl_session *s)
{
  switch (s->hdr.msg_type) {
    case TL_MSG_SYNC:
      return tl_handle_sync(s);
    case TL_MSG_STATUS:
      return tl_handle_status(s);
    case TL_MSG_BULK:
      return tl_handle_bulk(s);
    default:
      return -1;
  }
}

/* ------------------------------------------------------------- entrypoint */

int tlsleap_run(const uint8_t *data, size_t size)
{
  tl_session *s = &g_tl_session;
  int rc;

  memset(s, 0, sizeof *s);
  s->digest = 2166136261u;
  s->slots = (tl_slot *)calloc(TL_SLOT_COUNT, sizeof *s->slots);
  if (s->slots == NULL) return -1;

  rc = tl_parse_frame(s, data, size);
  if (rc == 0) rc = tl_dispatch_frame(s);

  free(s->slots);
  s->slots = NULL;
  return rc;
}
