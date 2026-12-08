/*
 * stmask.c -- STMS stream multiplexer / session reassembly.
 *
 * A stream of frames is walked by st_stream_feed(); each frame is decoded by
 * st_parse_frame() and handed to the per-type handler. The OPEN handler brings a
 * session up, DATA appends to its reassembly window, DETACH gives the transport
 * back, CLOSE tears the slot down for good.
 *
 * Path a DATA frame takes for a session that was detached earlier:
 *
 *   stmask_run
 *     st_stream_feed
 *       st_frame_dispatch
 *         st_handle_data
 *           st_session_append
 *             st_buf_append
 *               st_buf_write
 */
#include "stmask.h"

#include <stdlib.h>
#include <string.h>

st_mux g_st_mux;

/* ------------------------------------------------------------ byte order */

static uint16_t st_rd_u16be(const uint8_t *p)
{
  return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

/* ------------------------------------------------------------- framing */

static int st_parse_frame(const uint8_t *data, size_t size, size_t *off,
                          st_frame *f)
{
  if (*off + ST_FRAME_HDR_LEN > size) return -1;
  if (data[*off] != (uint8_t)ST_MAGIC) return -2;

  f->type = data[*off + 1];
  f->slot = data[*off + 2];
  f->flags = data[*off + 3];
  f->payload_len = st_rd_u16be(data + *off + 4);
  *off += ST_FRAME_HDR_LEN;

  if (f->type < ST_FRAME_OPEN || f->type > ST_FRAME_CLOSE) return -3;
  if ((f->flags & (uint8_t)~ST_FLAG_MASK) != 0u) return -4;
  if (f->slot >= ST_MAX_SESSIONS) return -5;
  if (f->payload_len > ST_MAX_FRAME_PAYLOAD) return -6;
  if (*off + f->payload_len > size) return -7;

  f->payload = data + *off;
  *off += f->payload_len;
  return 0;
}

static st_session *st_slot(st_mux *mux, uint8_t slot)
{
  if (slot >= ST_MAX_SESSIONS) return NULL;
  return &mux->sessions[slot];
}

/* ---------------------------------------------------------- window access */

/* Grow the reassembly window when the stream outruns it. The negotiated window
 * is an upper bound, not a target: a stream that fits never grows. */
static int st_buf_reserve(st_session *s, size_t need)
{
  uint8_t *grown;

  if (need <= s->cap) return 0;
  if (need > ST_MAX_WINDOW) return -1;
  grown = (uint8_t *)realloc(s->buf, need);
  if (grown == NULL) return -1;
  s->buf = grown;
  s->cap = need;
  return 0;
}

/* Copy one run of stream bytes into the window and fold it into the session
 * digest so a resumed stream can be verified against the one it replaced. */
static void st_buf_write(st_session *s, const uint8_t *src, size_t n)
{
  size_t i;

  for (i = 0; i < n; i++) {
    s->buf[s->len + i] = src[i];
    s->digest = (s->digest * 31u) ^ (uint32_t)src[i];
  }
  s->digest = (s->digest + (uint32_t)s->len) * 16777619u;
}

static int st_buf_append(st_session *s, const uint8_t *src, size_t n)
{
  if (st_buf_reserve(s, s->len + n) != 0) return -1;
  st_buf_write(s, src, n);
  return 0;
}

/* Release the window without touching the slot. The slot keeps its capacity so
 * a resume does not have to re-negotiate it. */
static void st_buf_release(st_session *s)
{
  free(s->buf);
  s->len = 0;
  s->state = ST_RESET;
}

/* Stamp a fresh window with its stream id so a resumed stream can be told apart
 * from the one it replaced. */
static void st_buf_stamp(st_session *s)
{
  uint32_t stamp = ((uint32_t)s->stream_id << 16) | (uint32_t)s->frames;

  s->buf[0] = (uint8_t)(stamp >> 24);
  s->buf[1] = (uint8_t)(stamp >> 16);
  s->buf[2] = (uint8_t)(stamp >> 8);
  s->buf[3] = (uint8_t)stamp;
  s->len = ST_STAMP_LEN;
  s->digest = (s->digest ^ stamp) * 16777619u;
}

/* -------------------------------------------------------------- sessions */

static int st_session_open(st_session *s, uint16_t stream_id, uint16_t win)
{
  /* A slot that still owns a window is re-opened on top of it. */
  if (s->state == ST_ACTIVE && s->buf != NULL) {
    free(s->buf);
    s->buf = NULL;
  }
  s->buf = (uint8_t *)malloc(win);
  if (s->buf == NULL) return -1;
  s->cap = win;
  s->len = 0;
  s->stream_id = stream_id;
  s->frames = 0;
  s->state = ST_ACTIVE;
  st_buf_stamp(s);
  return 0;
}

static int st_session_append(st_mux *mux, st_session *s, const st_frame *f)
{
  if (f->payload_len == 0u) return -1;
  if (st_buf_append(s, f->payload, f->payload_len) != 0) return -2;
  s->len += f->payload_len;
  s->frames = (uint16_t)(s->frames + 1u);
  mux->digest = (mux->digest ^ (uint32_t)s->len) * 31u;
  return 0;
}

/* -------------------------------------------------------------- handlers */

static int st_handle_open(st_mux *mux, const st_frame *f)
{
  st_session *s = st_slot(mux, f->slot);
  uint16_t win = 0;
  uint16_t stream_id = 0;

  if (s == NULL) return -1;
  /* The window and the stream id are optional: a transport that does not
   * pre-negotiate a window opens the session with whatever the peer sends. */
  if (f->payload_len >= 2u) win = st_rd_u16be(f->payload);
  if (f->payload_len >= 4u) stream_id = st_rd_u16be(f->payload + 2);
  if (win > ST_MAX_WINDOW) return -2;
  if (st_session_open(s, stream_id, win) != 0) return -3;
  mux->opens = (uint16_t)(mux->opens + 1u);
  return 0;
}

static int st_handle_data(st_mux *mux, const st_frame *f)
{
  st_session *s = st_slot(mux, f->slot);

  if (s == NULL) return -1;
  /* A detached session is resumable: the peer may keep sending without a full
   * re-open, so DATA is accepted in both the active and the reset state. */
  if (s->state != ST_ACTIVE && s->state != ST_RESET) return -2;
  return st_session_append(mux, s, f);
}

static int st_handle_detach(st_mux *mux, const st_frame *f)
{
  st_session *s = st_slot(mux, f->slot);

  if (s == NULL) return -1;
  if (s->state != ST_ACTIVE) return -2;
  st_buf_release(s);
  mux->digest = (mux->digest + (uint32_t)s->stream_id) * 2654435761u;
  return 0;
}

static int st_handle_close(st_mux *mux, const st_frame *f)
{
  st_session *s = st_slot(mux, f->slot);

  if (s == NULL) return -1;
  if (s->state == ST_ACTIVE) free(s->buf);
  s->buf = NULL;
  s->cap = 0;
  s->len = 0;
  s->state = ST_FREE;
  mux->digest = (mux->digest ^ 0x5bd1e995u) * 31u;
  return 0;
}

static int st_handle_status(st_mux *mux, const st_frame *f)
{
  size_t i;

  (void)f;
  for (i = 0; i < ST_MAX_SESSIONS; i++) {
    const st_session *s = &mux->sessions[i];
    mux->digest = (mux->digest + (uint32_t)s->state) * 31u;
    mux->digest = (mux->digest ^ (uint32_t)s->len) * 16777619u;
    mux->digest = (mux->digest + (uint32_t)s->cap) * 2654435761u;
  }
  return 0;
}

static int st_handle_ping(st_mux *mux, const st_frame *f)
{
  if (f->payload_len != 0u) return -1;
  mux->digest = (mux->digest ^ 0x9e3779b9u) * 31u;
  return 0;
}

static int st_frame_dispatch(st_mux *mux, const st_frame *f)
{
  mux->frames = (uint16_t)(mux->frames + 1u);
  mux->digest = (mux->digest + (uint32_t)f->type) * 16777619u;

  switch (f->type) {
    case ST_FRAME_OPEN:
      return st_handle_open(mux, f);
    case ST_FRAME_DATA:
      return st_handle_data(mux, f);
    case ST_FRAME_DETACH:
      return st_handle_detach(mux, f);
    case ST_FRAME_STATUS:
      return st_handle_status(mux, f);
    case ST_FRAME_PING:
      return st_handle_ping(mux, f);
    case ST_FRAME_CLOSE:
      return st_handle_close(mux, f);
    default:
      return -1;
  }
}

/* ------------------------------------------------------------- stream loop */

static int st_stream_feed(st_mux *mux, const uint8_t *data, size_t size)
{
  size_t off = 0;
  int last = 0;

  while (off < size) {
    st_frame f;
    int rc = st_parse_frame(data, size, &off, &f);

    if (rc != 0) {
      mux->drops = (uint16_t)(mux->drops + 1u);
      return rc;
    }
    last = st_frame_dispatch(mux, &f);
    if (last < 0 && (f.flags & ST_FLAG_FATAL) != 0u) return last;
  }
  return last;
}

/* ------------------------------------------------------------- entrypoint */

/* Release every window the table still owns. Slots in the reset state no longer
 * own their window, so they are skipped. */
static void st_mux_teardown(st_mux *mux)
{
  size_t i;

  for (i = 0; i < ST_MAX_SESSIONS; i++) {
    if (mux->sessions[i].state == ST_ACTIVE) free(mux->sessions[i].buf);
    mux->sessions[i].buf = NULL;
    mux->sessions[i].cap = 0;
    mux->sessions[i].len = 0;
    mux->sessions[i].state = ST_FREE;
  }
  free(mux->sessions);
  mux->sessions = NULL;
}

int stmask_run(const uint8_t *data, size_t size)
{
  st_mux *mux = &g_st_mux;
  int rc;

  memset(mux, 0, sizeof *mux);
  mux->digest = 2166136261u;
  mux->sessions = (st_session *)calloc(ST_MAX_SESSIONS, sizeof *mux->sessions);
  if (mux->sessions == NULL) return -1;

  rc = st_stream_feed(mux, data, size);
  st_mux_teardown(mux);
  return rc;
}
