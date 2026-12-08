/*
 * tlsleap.h -- TLSP time-leap sync response parser.
 *
 * AFC-L "hard" target. TLSP is the time distribution protocol the telemetry
 * gateways speak: a sensor that has stepped its clock publishes a response
 * naming the UTC second at which the step happened, and the collector records
 * the step in a per-era slot bank so that a later STATUS dump can replay it.
 *
 * The protocol is deliberately written the way firmware protocol tables are
 * written: a program-memory table of leap events, a state machine over the
 * response, and an era-indexed slot bank.
 */
#ifndef TLSLEAP_H
#define TLSLEAP_H

#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------ wire format */

#define TL_MAGIC "TLSP"
#define TL_MAGIC_LEN 4
#define TL_VERSION 2

/* magic[4] version[1] msg_type[1] flags[1] reserved[1]
 * payload_len[2] sequence[2] leap_epoch[4] drift_ppb[4] */
#define TL_HEADER_LEN 20

/* SYNC record: bank[1] era_hint[1] delta_code[1] rec_flags[1] tstamp[4] */
#define TL_SYNC_RECORD_LEN 8
/* STATUS payload: peer_id[2] uptime[2] last_epoch[4] */
#define TL_STATUS_LEN 8

#define TL_MAX_PAYLOAD 4096
#define TL_MAX_RECORDS 32

/* Message classes. */
#define TL_MSG_SYNC 1
#define TL_MSG_STATUS 2
#define TL_MSG_BULK 3

/* Frame flags. */
#define TL_FLAG_HAS_LEAP 0x01u /* the frame binds a leap epoch */
#define TL_FLAG_ERA_STRICT 0x02u /* reject records from a superseded era */
#define TL_FLAG_EXT 0x04u
#define TL_FLAG_MASK 0x07u

/* Per-record flags. */
#define TL_REC_FLAG_CRITICAL 0x01u
#define TL_REC_FLAG_MIRROR 0x02u
#define TL_REC_FLAG_MASK 0x03u

/* delta_code as it appears on the wire. */
#define TL_DELTA_STEP_UP 0u
#define TL_DELTA_STEP_DOWN 1u
#define TL_DELTA_HOLD 2u

/* --------------------------------------------------------- slot geometry */

/* A receiver keeps one slot per (era, smear class) pair. The three smear
 * classes are: straight step, linear smear, cosine smear. */
#define TL_SMEAR_BANKS 3
#define TL_SMEAR_BANK_MAX (TL_SMEAR_BANKS - 1)

/* Highest era this receiver build models. The firmware only has room for the
 * five eras that were current when the slot bank was sized. */
#define TL_ERA_MAX 4
#define TL_SLOT_COUNT ((TL_ERA_MAX + 1) * TL_SMEAR_BANKS)

#define TL_LEAP_TABLE_LEN 8

/* --------------------------------------------------------------- objects */

typedef enum {
  TL_LEAP_APPLIED = 0, /* the step has happened, the epoch can be pinned */
  TL_LEAP_PENDING = 1, /* announced but not yet stepped */
  TL_LEAP_REVOKED = 2  /* withdrawn before it took effect */
} tl_leap_state;

typedef struct {
  uint32_t utc_second; /* UTC second of the step */
  int8_t delta;        /* +1 or -1 */
  uint8_t era;         /* era the step belongs to */
  uint8_t state;       /* tl_leap_state */
} tl_leap_record;

typedef struct {
  uint8_t bank;       /* smear class 0..TL_SMEAR_BANK_MAX */
  uint8_t era_hint;   /* era the sensor believes it is in */
  uint8_t delta_code; /* TL_DELTA_* */
  uint8_t rec_flags;  /* TL_REC_FLAG_* */
  uint32_t tstamp;    /* UTC second the record was taken at */
} tl_sync_record;

typedef struct {
  uint32_t stamp; /* tstamp reported for this slot */
  int8_t delta;   /* direction of the step */
  uint8_t bank;   /* smear class */
  uint8_t era;    /* era the slot belongs to */
} tl_slot;

typedef struct {
  uint8_t version;
  uint8_t msg_type;
  uint8_t flags;
  uint8_t reserved;
  uint16_t payload_len;
  uint16_t sequence;
  uint32_t leap_epoch;
  int32_t drift_ppb;
} tl_frame_header;

typedef struct {
  tl_frame_header hdr;
  const uint8_t *payload;
  size_t payload_len;
  const tl_leap_record *leap; /* resolved leap binding, NULL when absent */
  /* The slot bank is allocated on its own so that an overrun past the last
   * slot lands in a redzone instead of inside the receiver object. */
  tl_slot *slots;
  size_t slots_used;
  uint32_t digest;
  uint16_t applied;
  uint16_t peer_id;
  uint16_t uptime;
  uint16_t bulk_words;
} tl_session;

/* The collector instance is process-wide: one TLSP uplink per node, and the
 * timer path may inspect it from an interrupt context, so it is a plain
 * global rather than a heap object owned by the caller. */
extern tl_session g_tl_session;

/* Runs one response frame through the parser. Returns 0 on success, a negative
 * protocol error otherwise. */
int tlsleap_run(const uint8_t *data, size_t size);

#endif /* TLSLEAP_H */
