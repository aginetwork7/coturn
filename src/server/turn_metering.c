/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Per-allocation egress byte metering, attributed to cameras by an RTP CSRC mark.
 */

#include "turn_metering.h"

#include "ns_turn_utils.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TURN_METERING_RTP_HEADER_SIZE (12)
/* Two CSRCs follow the fixed header. */
#define TURN_METERING_MARKED_HEADER_SIZE (TURN_METERING_RTP_HEADER_SIZE + 8)
#define TURN_METERING_INITIAL_CAPACITY (8)

turn_metering *turn_metering_new(const char *username, uint64_t start_ms) {
  turn_metering *m = (turn_metering *)turn_calloc(1, sizeof(turn_metering));
  m->tx_target = TURN_METERING_TARGET_DEVICE;
  m->start_ms = start_ms;
  turn_metering_parse_device(username, m->device, sizeof(m->device));
  return m;
}

void turn_metering_free(turn_metering *m) {
  if (m) {
    free(m->cameras);
    free(m->ssrcs);
    free(m->ssrc_slots);
    free(m);
  }
}

static turn_metering_bytes *turn_metering_bytes_of(turn_metering *m, int32_t camera) {
  if (camera >= 0 && (size_t)camera < m->cameras_count) {
    return &(m->cameras[camera].total);
  }
  return &(m->device_total);
}

static void turn_metering_bytes_move(turn_metering_bytes *to, turn_metering_bytes *from) {
  to->to_client += from->to_client;
  to->to_peer += from->to_peer;
  from->to_client = 0;
  from->to_peer = 0;
}

static bool turn_metering_parse_mark(const uint8_t *p, size_t len, turn_metering_camera_id *id) {
  /* Exactly two CSRCs with a zero reserved byte; anything else is a real contributing-source list. */
  if ((p[0] & 0x0f) != 2 || len < TURN_METERING_MARKED_HEADER_SIZE || p[19] != 0) {
    return false;
  }
  memcpy(id->mac, p + 12, sizeof(id->mac));
  id->remote_index = p[18];
  return true;
}

static int32_t turn_metering_camera_index(turn_metering *m, const turn_metering_camera_id *id) {
  for (size_t i = 0; i < m->cameras_count; ++i) {
    if (m->cameras[i].id.remote_index == id->remote_index && !memcmp(m->cameras[i].id.mac, id->mac, sizeof(id->mac))) {
      return (int32_t)i;
    }
  }
  if (m->cameras_count >= TURN_METERING_MAX_CAMERAS) {
    return TURN_METERING_TARGET_DEVICE;
  }
  if (m->cameras_count == m->cameras_capacity) {
    size_t cap = m->cameras_capacity ? m->cameras_capacity * 2 : TURN_METERING_INITIAL_CAPACITY;
    if (cap > TURN_METERING_MAX_CAMERAS) {
      cap = TURN_METERING_MAX_CAMERAS;
    }
    m->cameras = (turn_metering_camera *)turn_realloc(m->cameras, cap * sizeof(turn_metering_camera));
    m->cameras_capacity = cap;
  }
  turn_metering_camera *c = &(m->cameras[m->cameras_count]);
  memset(c, 0, sizeof(*c));
  c->id = *id;
  return (int32_t)(m->cameras_count++);
}

static size_t turn_metering_slot_of(uint32_t ssrc, size_t slots) {
  /* Fibonacci hashing spreads sequential SSRCs; slots is a power of two. */
  return (size_t)((ssrc * 2654435761u) >> 7) & (slots - 1);
}

static void turn_metering_slots_put(uint16_t *slots, size_t slots_count, uint32_t ssrc, size_t idx) {
  size_t i = turn_metering_slot_of(ssrc, slots_count);
  while (slots[i]) {
    i = (i + 1) & (slots_count - 1);
  }
  slots[i] = (uint16_t)(idx + 1);
}

/* Keeps the index at most half full, so probes stay short. */
static void turn_metering_slots_grow(turn_metering *m) {
  if (m->ssrc_slots && (m->ssrcs_count + 1) * 2 <= m->ssrc_slots_count) {
    return;
  }
  const size_t count = m->ssrc_slots_count ? m->ssrc_slots_count * 2 : TURN_METERING_INITIAL_CAPACITY * 2;
  free(m->ssrc_slots);
  m->ssrc_slots = (uint16_t *)turn_calloc(count, sizeof(uint16_t));
  m->ssrc_slots_count = count;
  for (size_t i = 0; i < m->ssrcs_count; ++i) {
    turn_metering_slots_put(m->ssrc_slots, count, m->ssrcs[i].ssrc, i);
  }
}

static long turn_metering_ssrc_index(turn_metering *m, uint32_t ssrc) {
  if (m->last_ssrc < m->ssrcs_count && m->ssrcs[m->last_ssrc].ssrc == ssrc) {
    return (long)m->last_ssrc;
  }
  if (!m->ssrc_slots) {
    return -1;
  }
  for (size_t i = turn_metering_slot_of(ssrc, m->ssrc_slots_count); m->ssrc_slots[i];
       i = (i + 1) & (m->ssrc_slots_count - 1)) {
    const size_t idx = (size_t)m->ssrc_slots[i] - 1;
    if (m->ssrcs[idx].ssrc == ssrc) {
      m->last_ssrc = idx;
      return (long)idx;
    }
  }
  return -1;
}

static long turn_metering_ssrc_add(turn_metering *m, uint32_t ssrc, int32_t camera, turn_time_t now) {
  if (m->ssrcs_count >= TURN_METERING_MAX_SSRCS) {
    return -1;
  }
  if (m->ssrcs_count == m->ssrcs_capacity) {
    size_t cap = m->ssrcs_capacity ? m->ssrcs_capacity * 2 : TURN_METERING_INITIAL_CAPACITY;
    if (cap > TURN_METERING_MAX_SSRCS) {
      cap = TURN_METERING_MAX_SSRCS;
    }
    m->ssrcs = (turn_metering_ssrc *)turn_realloc(m->ssrcs, cap * sizeof(turn_metering_ssrc));
    m->ssrcs_capacity = cap;
  }
  turn_metering_slots_grow(m);
  turn_metering_ssrc *s = &(m->ssrcs[m->ssrcs_count]);
  memset(s, 0, sizeof(*s));
  s->ssrc = ssrc;
  s->camera = camera;
  s->first_seen = now;
  turn_metering_slots_put(m->ssrc_slots, m->ssrc_slots_count, ssrc, m->ssrcs_count);
  m->last_ssrc = m->ssrcs_count;
  return (long)(m->ssrcs_count++);
}

int32_t turn_metering_classify(turn_metering *m, const uint8_t *payload, size_t len, turn_time_t now) {
  if (!m || !payload || len < TURN_METERING_RTP_HEADER_SIZE) {
    return TURN_METERING_TARGET_DEVICE;
  }
  /* RFC 7983 Section 7: a first byte of 128-191 is RTP or RTCP; STUN, DTLS and the rest stay at device level. */
  if (payload[0] < 128 || payload[0] > 191) {
    return TURN_METERING_TARGET_DEVICE;
  }
  /* RFC 5761 Section 4: RTCP packet types 192-223 are never RTP marker-bit + payload-type values. */
  if (payload[1] >= 192 && payload[1] <= 223) {
    return TURN_METERING_TARGET_DEVICE;
  }

  const uint32_t ssrc = turn_read_u32(payload + 8);
  long idx = turn_metering_ssrc_index(m, ssrc);
  turn_metering_camera_id id;

  if (turn_metering_parse_mark(payload, len, &id)) {
    if (idx >= 0) {
      const int32_t current = m->ssrcs[idx].camera;
      /* Most marks repeat the SSRC's current camera; skip the camera search for them. */
      if (current >= 0 && m->cameras[current].id.remote_index == id.remote_index &&
          !memcmp(m->cameras[current].id.mac, id.mac, sizeof(id.mac))) {
        return current;
      }
    }
    const int32_t camera = turn_metering_camera_index(m, &id);
    if (idx < 0) {
      turn_metering_ssrc_add(m, ssrc, camera, now);
    } else {
      turn_metering_ssrc *s = &(m->ssrcs[idx]);
      if (s->camera == TURN_METERING_SSRC_PENDING) {
        /* Bytes before the first mark belong to the first marked camera. */
        turn_metering_bytes_move(turn_metering_bytes_of(m, camera), &(s->pending));
      }
      s->camera = camera;
    }
    return camera;
  }

  if (idx < 0) {
    idx = turn_metering_ssrc_add(m, ssrc, TURN_METERING_SSRC_PENDING, now);
    if (idx < 0) {
      return TURN_METERING_TARGET_DEVICE;
    }
  }
  const int32_t camera = m->ssrcs[idx].camera;
  if (camera == TURN_METERING_SSRC_PENDING) {
    return TURN_METERING_TARGET_PENDING_BASE + (int32_t)idx;
  }
  return camera;
}

void turn_metering_add(turn_metering *m, int32_t target, turn_metering_dir dir, uint64_t bytes) {
  if (!m || !bytes) {
    return;
  }
  if (target == TURN_METERING_TARGET_EXCLUDED) {
    m->excluded_total += bytes;
    return;
  }
  turn_metering_bytes *b = NULL;
  if (target >= TURN_METERING_TARGET_PENDING_BASE) {
    const size_t idx = (size_t)(target - TURN_METERING_TARGET_PENDING_BASE);
    if (idx < m->ssrcs_count) {
      turn_metering_ssrc *s = &(m->ssrcs[idx]);
      b = (s->camera == TURN_METERING_SSRC_PENDING) ? &(s->pending) : turn_metering_bytes_of(m, s->camera);
    }
  }
  if (!b) {
    b = turn_metering_bytes_of(m, target);
  }
  if (dir == TURN_METERING_TO_CLIENT) {
    b->to_client += bytes;
  } else {
    b->to_peer += bytes;
  }
}

void turn_metering_expire_pending(turn_metering *m, turn_time_t now, bool all) {
  if (!m) {
    return;
  }
  for (size_t i = 0; i < m->ssrcs_count; ++i) {
    turn_metering_ssrc *s = &(m->ssrcs[i]);
    if (s->camera == TURN_METERING_SSRC_PENDING &&
        (all || (turn_time_t)(now - s->first_seen) >= TURN_METERING_PENDING_TIMEOUT)) {
      turn_metering_bytes_move(&(m->device_total), &(s->pending));
      s->camera = TURN_METERING_TARGET_DEVICE;
    }
  }
}

static bool turn_metering_visit(const turn_metering_camera_id *camera, const turn_metering_bytes *total,
                                const turn_metering_bytes *reported, bool all, turn_metering_row_fn fn, void *ctx) {
  const turn_metering_bytes delta = {total->to_client - reported->to_client, total->to_peer - reported->to_peer};
  if (!all && !delta.to_client && !delta.to_peer) {
    return false;
  }
  if (fn) {
    fn(ctx, camera, total, &delta);
  }
  return true;
}

size_t turn_metering_collect(const turn_metering *m, bool all, turn_metering_row_fn fn, void *ctx) {
  if (!m) {
    return 0;
  }
  size_t rows = 0;
  if (turn_metering_visit(NULL, &(m->device_total), &(m->device_reported), all, fn, ctx)) {
    ++rows;
  }
  for (size_t i = 0; i < m->cameras_count; ++i) {
    const turn_metering_camera *c = &(m->cameras[i]);
    if (turn_metering_visit(&(c->id), &(c->total), &(c->reported), all, fn, ctx)) {
      ++rows;
    }
  }
  return rows;
}

uint64_t turn_metering_excluded_delta(const turn_metering *m) {
  return m ? m->excluded_total - m->excluded_reported : 0;
}

void turn_metering_commit(turn_metering *m) {
  if (!m) {
    return;
  }
  m->device_reported = m->device_total;
  for (size_t i = 0; i < m->cameras_count; ++i) {
    m->cameras[i].reported = m->cameras[i].total;
  }
  m->excluded_reported = m->excluded_total;
}

void turn_metering_set_reason(turn_metering *m, const char *reason) {
  if (m && reason) {
    snprintf(m->close_reason, sizeof(m->close_reason), "%s", reason);
  }
}

static bool turn_metering_device_char(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
}

void turn_metering_parse_device(const char *username, char *out, size_t out_size) {
  static const char prefix[] = "dev__";
  const size_t prefix_len = sizeof(prefix) - 1;

  if (!out || !out_size) {
    return;
  }
  snprintf(out, out_size, "none");
  if (!username) {
    return;
  }
  /* TURN REST API usernames carry "<expiry>:" in front of the tokens. */
  const char *p = strchr(username, ':');
  p = p ? p + 1 : username;

  while (*p) {
    const char *end = strstr(p, "--");
    const size_t token_len = end ? (size_t)(end - p) : strlen(p);
    if (token_len > prefix_len && !strncmp(p, prefix, prefix_len)) {
      const char *value = p + prefix_len;
      const size_t value_len = token_len - prefix_len;
      if (value_len >= out_size) {
        snprintf(out, out_size, "invalid");
        return;
      }
      for (size_t i = 0; i < value_len; ++i) {
        if (!turn_metering_device_char(value[i])) {
          snprintf(out, out_size, "invalid");
          return;
        }
      }
      memcpy(out, value, value_len);
      out[value_len] = 0;
      return;
    }
    if (!end) {
      break;
    }
    p = end + 2;
  }
}

void turn_metering_camera_label(const turn_metering_camera_id *camera, char *out, size_t out_size) {
  if (!out || !out_size) {
    return;
  }
  if (!camera) {
    snprintf(out, out_size, "none");
    return;
  }
  snprintf(out, out_size, "%02x%02x%02x%02x%02x%02x-%u", camera->mac[0], camera->mac[1], camera->mac[2], camera->mac[3],
           camera->mac[4], camera->mac[5], (unsigned)camera->remote_index);
}

typedef struct {
  char *buf;
  size_t cap;
  size_t len;
  bool overflow;
} turn_metering_writer;

static void turn_metering_put(turn_metering_writer *w, const char *s, size_t n) {
  if (w->overflow || w->len + n >= w->cap) {
    w->overflow = true;
    return;
  }
  memcpy(w->buf + w->len, s, n);
  w->len += n;
}

static void turn_metering_putf(turn_metering_writer *w, const char *format, unsigned long long v) {
  char tmp[32] = {0};
  const int n = snprintf(tmp, sizeof(tmp), format, v);
  if (n < 0 || (size_t)n >= sizeof(tmp)) {
    w->overflow = true;
    return;
  }
  turn_metering_put(w, tmp, (size_t)n);
}

/* RFC 8259 Section 7: escape quote, backslash and control characters. */
static void turn_metering_put_json_string(turn_metering_writer *w, const char *s) {
  turn_metering_put(w, "\"", 1);
  for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; ++p) {
    if (*p == '"' || *p == '\\') {
      const char esc[2] = {'\\', (char)*p};
      turn_metering_put(w, esc, 2);
    } else if (*p < 0x20) {
      char esc[8] = {0};
      snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)*p);
      turn_metering_put(w, esc, 6);
    } else {
      turn_metering_put(w, (const char *)p, 1);
    }
  }
  turn_metering_put(w, "\"", 1);
}

static void turn_metering_put_key(turn_metering_writer *w, const char *key) {
  turn_metering_put(w, ",\"", 2);
  turn_metering_put(w, key, strlen(key));
  turn_metering_put(w, "\":", 2);
}

size_t turn_metering_format_line(char *buf, size_t cap, const char *ts, const char *host, uint64_t session_id,
                                 uint64_t start_ms, const char *username, const turn_metering_camera_id *camera,
                                 const turn_metering_bytes *total, bool final, const char *reason) {
  if (!buf || !cap || !total) {
    return 0;
  }
  turn_metering_writer w = {buf, cap, 0, false};
  char mac[13] = {0};
  if (camera) {
    snprintf(mac, sizeof(mac), "%02x%02x%02x%02x%02x%02x", camera->mac[0], camera->mac[1], camera->mac[2],
             camera->mac[3], camera->mac[4], camera->mac[5]);
  }

  turn_metering_put(&w, "{\"ts\":", 6);
  turn_metering_put_json_string(&w, ts);
  turn_metering_put_key(&w, "host");
  turn_metering_put_json_string(&w, host);
  turn_metering_put_key(&w, "session");
  turn_metering_putf(&w, "\"%018llu\"", (unsigned long long)session_id);
  turn_metering_put_key(&w, "session_start");
  turn_metering_putf(&w, "%llu", (unsigned long long)start_ms);
  turn_metering_put_key(&w, "username");
  turn_metering_put_json_string(&w, username);
  turn_metering_put_key(&w, "mac");
  turn_metering_put_json_string(&w, mac);
  turn_metering_put_key(&w, "remote_index");
  turn_metering_putf(&w, "%llu", (unsigned long long)(camera ? camera->remote_index : 0));
  turn_metering_put_key(&w, "to_client_bytes");
  turn_metering_putf(&w, "%llu", (unsigned long long)total->to_client);
  turn_metering_put_key(&w, "to_peer_bytes");
  turn_metering_putf(&w, "%llu", (unsigned long long)total->to_peer);
  turn_metering_put_key(&w, "final");
  if (final) {
    turn_metering_put(&w, "true", 4);
    turn_metering_put_key(&w, "reason");
    turn_metering_put_json_string(&w, reason);
  } else {
    turn_metering_put(&w, "false", 5);
  }
  turn_metering_put(&w, "}\n", 2);

  if (w.overflow) {
    return 0;
  }
  buf[w.len] = 0;
  return w.len;
}
