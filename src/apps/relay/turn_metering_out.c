/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Periodic output of allocation metering: metering log lines and Prometheus counters.
 */

#include "turn_metering_out.h"

#include "mainrelay.h"
#include "ns_turn_server.h"
#include "ns_turn_utils.h"
#include "prom_server.h"
#include "turn_metering.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if !defined(WINDOWS)
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

/* Upper bound of one formatted line: escaped username plus the fixed fields. */
#define TURN_METERING_LINE_MAX (STUN_MAX_USERNAME_SIZE * 6 + 512)
#define TURN_METERING_ERROR_LOG_INTERVAL (60)
#define TURN_METERING_SECONDS_PER_DAY (86400)

static struct {
  bool log_enabled;
  char host[256];
  turn_mutex mutex;
  int fd;
  int day;
  time_t last_error_log;
} turn_metering_out = {false, "", {0, NULL}, -1, 0, 0};

static void turn_metering_wall_clock(time_t *secs, unsigned *msec) {
#if defined(WINDOWS)
  *secs = time(NULL);
  *msec = 0;
#else
  struct timespec tp = {0, 0};
  clock_gettime(CLOCK_REALTIME, &tp);
  *secs = tp.tv_sec;
  *msec = (unsigned)(tp.tv_nsec / 1000000);
#endif
}

static bool turn_metering_utc(time_t t, struct tm *tm) {
#if defined(WINDOWS)
  return gmtime_s(tm, &t) == 0;
#else
  return gmtime_r(&t, tm) != NULL;
#endif
}

static int turn_metering_utc_day(time_t t) {
  struct tm tm = {0};
  if (!turn_metering_utc(t, &tm)) {
    return 0;
  }
  return (tm.tm_year + 1900) * 10000 + (tm.tm_mon + 1) * 100 + tm.tm_mday;
}

bool turn_metering_out_enabled(void) { return turn_params.prometheus || turn_params.metering_log_dir[0]; }

void turn_metering_out_init(void) {
  if (!turn_metering_out_enabled()) {
    return;
  }
  TURN_MUTEX_INIT(&turn_metering_out.mutex);

  if (turn_params.metering_host[0]) {
    STRCPY(turn_metering_out.host, turn_params.metering_host);
  } else if (gethostname(turn_metering_out.host, sizeof(turn_metering_out.host) - 1) != 0) {
    snprintf(turn_metering_out.host, sizeof(turn_metering_out.host), "unknown");
  }

  if (!turn_params.metering_log_dir[0]) {
    TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "metering: Prometheus counters only, no metering log directory set\n");
    return;
  }
#if defined(WINDOWS)
  TURN_LOG_FUNC(TURN_LOG_LEVEL_WARNING, "metering: the metering log is not supported on this platform\n");
#else
  /* The directory is created on first write, after privileges are dropped, so the server user owns it. */
  turn_metering_out.log_enabled = true;
  TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "metering: writing %s/metering-YYYYMMDD.log every %d s, host %s\n",
                turn_params.metering_log_dir, turn_params.metering_interval, turn_metering_out.host);
#endif
}

#if !defined(WINDOWS)

static void turn_metering_prune(time_t now) {
  const int cutoff =
      turn_metering_utc_day(now - (time_t)turn_params.metering_retention_days * TURN_METERING_SECONDS_PER_DAY);
  DIR *dir = opendir(turn_params.metering_log_dir);
  if (!dir) {
    return;
  }
  struct dirent *entry = NULL;
  while ((entry = readdir(dir)) != NULL) {
    int day = 0;
    char tail[8] = {0};
    if (sscanf(entry->d_name, "metering-%8d.%7s", &day, tail) == 2 && !strcmp(tail, "log") && day < cutoff) {
      char path[sizeof(turn_params.metering_log_dir) + sizeof(entry->d_name) + 1] = {0};
      snprintf(path, sizeof(path), "%s/%s", turn_params.metering_log_dir, entry->d_name);
      if (unlink(path) == 0) {
        TURN_LOG_FUNC(TURN_LOG_LEVEL_INFO, "metering: removed expired %s\n", path);
      }
    }
  }
  closedir(dir);
}

static bool turn_metering_write_all(int fd, const char *buf, size_t len) {
  while (len) {
    const ssize_t n = write(fd, buf, len);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    buf += n;
    len -= (size_t)n;
  }
  return true;
}

/* One write per batch on an O_APPEND descriptor keeps lines from different relay threads whole. */
static bool turn_metering_log_write(const char *buf, size_t len, time_t now) {
  const int day = turn_metering_utc_day(now);
  bool ok = false;

  TURN_MUTEX_LOCK(&turn_metering_out.mutex);
  if (turn_metering_out.fd < 0 || day != turn_metering_out.day) {
    if (turn_metering_out.fd >= 0) {
      close(turn_metering_out.fd);
      turn_metering_out.fd = -1;
    }
    char path[sizeof(turn_params.metering_log_dir) + 32] = {0};
    snprintf(path, sizeof(path), "%s/metering-%08d.log", turn_params.metering_log_dir, day);
    int flags = O_WRONLY | O_CREAT | O_APPEND;
#if defined(O_CLOEXEC)
    flags |= O_CLOEXEC;
#endif
    turn_metering_out.fd = open(path, flags, 0644);
    if (turn_metering_out.fd < 0 && errno == ENOENT && mkdir(turn_params.metering_log_dir, 0755) == 0) {
      turn_metering_out.fd = open(path, flags, 0644);
    }
    if (turn_metering_out.fd >= 0 && day != turn_metering_out.day) {
      turn_metering_out.day = day;
      turn_metering_prune(now);
    }
  }
  if (turn_metering_out.fd >= 0) {
    ok = turn_metering_write_all(turn_metering_out.fd, buf, len);
    if (!ok) {
      /* Terminate a torn line so the next batch starts on a fresh one, then reopen next time. */
      (void)!write(turn_metering_out.fd, "\n", 1);
      close(turn_metering_out.fd);
      turn_metering_out.fd = -1;
    }
  }
  if (!ok && now - turn_metering_out.last_error_log >= TURN_METERING_ERROR_LOG_INTERVAL) {
    turn_metering_out.last_error_log = now;
    TURN_LOG_FUNC(TURN_LOG_LEVEL_ERROR, "metering: cannot write to %s: %s\n", turn_params.metering_log_dir,
                  strerror(errno));
  }
  TURN_MUTEX_UNLOCK(&turn_metering_out.mutex);
  return ok;
}

#else

static bool turn_metering_log_write(const char *buf, size_t len, time_t now) {
  UNUSED_ARG(buf);
  UNUSED_ARG(len);
  UNUSED_ARG(now);
  return false;
}

#endif

typedef struct {
  const ts_ur_super_session *ss;
  const char *ts;
  bool final;
  const char *reason;
  char *buf;
  size_t cap;
  size_t len;
} turn_metering_batch;

static void turn_metering_append_row(void *ctx, const turn_metering_camera_id *camera, const turn_metering_bytes *total,
                                     const turn_metering_bytes *delta) {
  UNUSED_ARG(delta);
  turn_metering_batch *b = (turn_metering_batch *)ctx;
  const turn_metering *m = b->ss->metering;
  const size_t n =
      turn_metering_format_line(b->buf + b->len, b->cap - b->len, b->ts, turn_metering_out.host, (uint64_t)b->ss->id,
                                m->start_ms, (const char *)b->ss->username, camera, total, b->final, b->reason);
  b->len += n;
}

static void turn_metering_prom_row(void *ctx, const turn_metering_camera_id *camera, const turn_metering_bytes *total,
                                   const turn_metering_bytes *delta) {
  UNUSED_ARG(total);
  const turn_metering *m = (const turn_metering *)ctx;
  char label[TURN_METERING_CAMERA_LABEL_SIZE] = {0};
  turn_metering_camera_label(camera, label, sizeof(label));
  prom_add_metering_bytes(m->device, label, "to_client", delta->to_client);
  prom_add_metering_bytes(m->device, label, "to_peer", delta->to_peer);
}

static void turn_metering_flush(ts_ur_super_session *ss, bool final) {
  turn_metering *m = ss->metering;
  if (!m) {
    return;
  }
  time_t now = 0;
  unsigned msec = 0;
  turn_metering_wall_clock(&now, &msec);
  turn_metering_expire_pending(m, get_turn_server_time((turn_turnserver *)ss->server), final);

  const size_t rows = turn_metering_collect(m, final, NULL, NULL);
  if (rows && turn_metering_out.log_enabled) {
    char ts[32] = {0};
    struct tm tm = {0};
    if (turn_metering_utc(now, &tm)) {
      const size_t n = strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tm);
      snprintf(ts + n, sizeof(ts) - n, ".%03uZ", msec);
    }
    turn_metering_batch batch = {
        ss, ts, final, m->close_reason[0] ? m->close_reason : "allocation deleted", NULL, rows * TURN_METERING_LINE_MAX,
        0};
    batch.buf = (char *)turn_malloc(batch.cap);
    turn_metering_collect(m, final, turn_metering_append_row, &batch);
    const bool written = turn_metering_log_write(batch.buf, batch.len, now);
    free(batch.buf);
    if (!written) {
      /* Uncommitted totals are written again by the next flush. */
      return;
    }
  }

  /* Prometheus follows the log: both see the same committed deltas. */
  turn_metering_collect(m, false, turn_metering_prom_row, m);
  prom_add_metering_excluded_bytes(m->device, turn_metering_excluded_delta(m));
  turn_metering_commit(m);
}

static void turn_metering_timer_handler(ioa_engine_handle e, void *ctx) {
  UNUSED_ARG(e);
  if (ctx) {
    turn_metering_flush((ts_ur_super_session *)ctx, false);
  }
}

void turn_metering_session_start(ts_ur_super_session *ss, ioa_engine_handle e) {
  if (!ss || !e || ss->metering || !turn_metering_out_enabled()) {
    return;
  }
  time_t now = 0;
  unsigned msec = 0;
  turn_metering_wall_clock(&now, &msec);
  ss->metering = turn_metering_new((const char *)ss->username, (uint64_t)now * 1000 + msec);
  ss->metering_timer =
      set_ioa_timer(e, turn_params.metering_interval, 0, turn_metering_timer_handler, ss, 1, "turn_metering_flush");
}

void turn_metering_session_end(ts_ur_super_session *ss) {
  if (!ss || !ss->metering) {
    return;
  }
  IOA_EVENT_DEL(ss->metering_timer);
  turn_metering_flush(ss, true);
  turn_metering_free(ss->metering);
  ss->metering = NULL;
}

static void turn_metering_shutdown_session(ts_ur_super_session *ss, void *arg) {
  UNUSED_ARG(arg);
  if (ss->metering) {
    turn_metering_set_reason(ss->metering, "server shutdown");
    turn_metering_session_end(ss);
  }
}

void turn_metering_out_shutdown(turn_turnserver *server) {
  if (turn_metering_out_enabled()) {
    turn_server_foreach_session(server, turn_metering_shutdown_session, NULL);
  }
}
