/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Per-allocation egress byte metering, attributed to cameras by an RTP CSRC mark.
 */

#ifndef TURN_METERING_H_
#define TURN_METERING_H_

#include "ns_turn_defs.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Distinct cameras and SSRCs seen over an allocation's whole life (channels are rebound across many
 * cameras over hours). They also bound the memory a client forging marks can claim. */
#define TURN_METERING_MAX_CAMERAS (512)
#define TURN_METERING_MAX_SSRCS (512)
/* Bytes of an SSRC seen before its first mark wait this long for one, then count at device level. */
#define TURN_METERING_PENDING_TIMEOUT (30)

#define TURN_METERING_DEVICE_SIZE (64)
#define TURN_METERING_REASON_SIZE (64)
/* "aabbccddeeff-255" */
#define TURN_METERING_CAMERA_LABEL_SIZE (17)

/* Attribution targets: a camera index (>= 0), device level, a pending SSRC slot, or excluded bytes. */
#define TURN_METERING_TARGET_DEVICE (-1)
#define TURN_METERING_TARGET_EXCLUDED (-3)
#define TURN_METERING_TARGET_PENDING_BASE (1 << 16)

typedef enum {
  TURN_METERING_TO_CLIENT = 0,
  TURN_METERING_TO_PEER = 1,
} turn_metering_dir;

typedef struct {
  uint64_t to_client;
  uint64_t to_peer;
} turn_metering_bytes;

/* Mark layout, two CSRCs in network order: MAC (6 bytes), remote_index (1), reserved zero (1). */
typedef struct {
  uint8_t mac[6];
  uint8_t remote_index;
} turn_metering_camera_id;

typedef struct {
  turn_metering_camera_id id;
  turn_metering_bytes total;
  turn_metering_bytes reported;
} turn_metering_camera;

typedef struct {
  uint32_t ssrc;
  /* Camera index, TURN_METERING_TARGET_DEVICE, or TURN_METERING_SSRC_PENDING. */
  int32_t camera;
  turn_time_t first_seen;
  turn_metering_bytes pending;
} turn_metering_ssrc;

#define TURN_METERING_SSRC_PENDING (-2)

typedef struct turn_metering {
  turn_metering_camera *cameras;
  size_t cameras_count;
  size_t cameras_capacity;
  turn_metering_ssrc *ssrcs;
  size_t ssrcs_count;
  size_t ssrcs_capacity;
  /* Open-addressing index into ssrcs: slot holds index + 1, 0 is empty. */
  uint16_t *ssrc_slots;
  size_t ssrc_slots_count;
  size_t last_ssrc;
  turn_metering_bytes device_total;
  turn_metering_bytes device_reported;
  /* Bytes relayed to another allocation on this server; they never leave the host. */
  uint64_t excluded_total;
  uint64_t excluded_reported;
  /* Target of the next message written to the client; set from the peer payload being relayed. */
  int32_t tx_target;
  uint64_t start_ms;
  char device[TURN_METERING_DEVICE_SIZE];
  char close_reason[TURN_METERING_REASON_SIZE];
} turn_metering;

turn_metering *turn_metering_new(const char *username, uint64_t start_ms);
void turn_metering_free(turn_metering *m);

/* Finds the target of one relayed UDP payload, learning SSRC -> camera from marked RTP packets. */
int32_t turn_metering_classify(turn_metering *m, const uint8_t *payload, size_t len, turn_time_t now);
/* No-op on a NULL meter, so call sites need no guard. */
void turn_metering_add(turn_metering *m, int32_t target, turn_metering_dir dir, uint64_t bytes);

/* Moves pending SSRC bytes older than the timeout (or all of them) to device level. */
void turn_metering_expire_pending(turn_metering *m, turn_time_t now, bool all);

/* Rows are one per camera plus the device-level row (camera == NULL). */
typedef void (*turn_metering_row_fn)(void *ctx, const turn_metering_camera_id *camera, const turn_metering_bytes *total,
                                     const turn_metering_bytes *delta);

/* Visits rows changed since the last commit, or every row when all is set; returns the number visited. */
size_t turn_metering_collect(const turn_metering *m, bool all, turn_metering_row_fn fn, void *ctx);
uint64_t turn_metering_excluded_delta(const turn_metering *m);
void turn_metering_commit(turn_metering *m);

void turn_metering_set_reason(turn_metering *m, const char *reason);

/* Device id from the dev__ token of "<expiry>:user__U--dev__D--conn__C"; "none" if absent, "invalid" if malformed. */
void turn_metering_parse_device(const char *username, char *out, size_t out_size);
/* "aabbccddeeff-1", or "none" for the device-level row. */
void turn_metering_camera_label(const turn_metering_camera_id *camera, char *out, size_t out_size);

/* Formats one newline-terminated JSON line; returns its length, or 0 if it does not fit. */
size_t turn_metering_format_line(char *buf, size_t cap, const char *ts, const char *host, uint64_t session_id,
                                 uint64_t start_ms, const char *username, const turn_metering_camera_id *camera,
                                 const turn_metering_bytes *total, bool final, const char *reason);

#ifdef __cplusplus
}
#endif

#endif /* TURN_METERING_H_ */
