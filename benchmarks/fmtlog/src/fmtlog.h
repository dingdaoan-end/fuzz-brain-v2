/*
 * fmtlog.h -- a small configurable log formatter.
 *
 * AFC-L benchmark target. A bundle is a header, a formatting profile (severity
 * names plus a line template) and a batch of log events. The formatter renders
 * each event through the profile's template so that deployments can choose
 * their own field order without rebuilding the daemon.
 */
#ifndef FMTLOG_H
#define FMTLOG_H

#include <stddef.h>
#include <stdint.h>

#define FL_MAGIC "FLOG"
#define FL_MAGIC_LEN 4
#define FL_HEADER_LEN 12

#define FL_VERSION_MAX 2
#define FL_MAX_LEVELS 8
#define FL_MAX_NAME 24
#define FL_MAX_TMPL 64
#define FL_LINE_MIN 8
#define FL_LINE_MAX 256
#define FL_MAX_EVENTS 16
#define FL_MAX_MSG 128

typedef struct {
  uint8_t version;
  uint8_t flags;
  uint16_t event_count;
  uint32_t checksum;
} fl_header;

typedef struct {
  uint8_t id;
  char name[FL_MAX_NAME];
} fl_level;

typedef struct {
  fl_level levels[FL_MAX_LEVELS];
  uint8_t level_count;
  char tmpl[FL_MAX_TMPL];
  uint16_t line_cap;
} fl_profile;

typedef struct {
  uint8_t level;
  uint16_t seq;
  uint16_t msg_len;
  /* Message bytes. Allocated separately per event with msg_len + 1 bytes so
   * the payload has its own allocation redzone. */
  char *msg;
} fl_event;

typedef struct {
  fl_header hdr;
  fl_profile profile;
  fl_event events[FL_MAX_EVENTS];
  uint16_t event_count;
  uint32_t digest;
  char line[FL_LINE_MAX];
} fl_ctx;

/* Parses a whole .flog bundle and renders every event. Returns 0 on success
 * and a negative format error otherwise. */
int fmtlog_run(const uint8_t *data, size_t size);

/* Renders one line through the profile template. Exposed so that a daemon can
 * reuse the formatter for records it builds itself. */
int fmtlog_render(fl_ctx *ctx, const char *tmpl, ...);

#endif /* FMTLOG_H */
