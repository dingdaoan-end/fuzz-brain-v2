/*
 * stmask.h -- STMS stream multiplexer / session reassembly.
 *
 * AFC-L "hard" target. STMS is the framing a telemetry gateway uses to carry
 * many logical streams over one transport. A stream is a sequence of frames;
 * the multiplexer keeps one session slot per stream id, and each slot owns a
 * reassembly window that is grown as the stream outruns it.
 *
 * Sessions are resumable: a DETACH frame gives up the transport but leaves the
 * slot in the table so the peer can come back on the same slot later.
 */
#ifndef STMASK_H
#define STMASK_H

#include <stddef.h>
#include <stdint.h>

/* ------------------------------------------------------------ wire format */

/* magic[1]='S' type[1] slot[1] flags[1] payload_len[2] payload[payload_len] */
#define ST_MAGIC 0x53u
#define ST_FRAME_HDR_LEN 6

#define ST_MAX_FRAME_PAYLOAD 512
#define ST_MAX_SESSIONS 8
#define ST_MAX_WINDOW 4096

/* The first four bytes of every reassembly window are the stream stamp. */
#define ST_STAMP_LEN 4

/* Frame types. */
#define ST_FRAME_OPEN 1
#define ST_FRAME_DATA 2
#define ST_FRAME_DETACH 3
#define ST_FRAME_STATUS 4
#define ST_FRAME_PING 5
#define ST_FRAME_CLOSE 6

/* Frame flags. */
#define ST_FLAG_FATAL 0x01u
#define ST_FLAG_MIRROR 0x02u
#define ST_FLAG_MASK 0x03u

/* Session states. */
#define ST_FREE 0u   /* slot is unused */
#define ST_ACTIVE 1u /* slot owns a live window */
#define ST_RESET 2u  /* transport detached, slot resumable */

/* --------------------------------------------------------------- objects */

typedef struct {
  uint8_t type;
  uint8_t slot;
  uint8_t flags;
  uint16_t payload_len;
  const uint8_t *payload;
} st_frame;

typedef struct {
  uint16_t stream_id;
  uint8_t state;
  uint8_t flags;
  /* The reassembly window is allocated on its own so that a write past the end
   * of the window lands in a redzone rather than inside the session table. */
  uint8_t *buf;
  size_t cap;
  size_t len;
  uint16_t frames;
  uint32_t digest; /* stream digest over the bytes this session carried */
} st_session;

typedef struct {
  /* The session table is a separate allocation as well: the slots are handed
   * out to the transport callbacks, so it cannot live inside the mux object. */
  st_session *sessions;
  uint32_t digest;
  uint16_t frames;
  uint16_t opens;
  uint16_t drops;
} st_mux;

/* The multiplexer instance is process-wide: a gateway has exactly one transport
 * and the stream callbacks run on the transport's stack. */
extern st_mux g_st_mux;

/* Feeds a whole stream of frames through the multiplexer. Returns 0 when the
 * stream was consumed, a negative protocol error otherwise. */
int stmask_run(const uint8_t *data, size_t size);

#endif /* STMASK_H */
