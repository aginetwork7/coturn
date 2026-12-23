/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Periodic output of allocation metering: metering log lines and Prometheus counters.
 */

#ifndef TURN_METERING_OUT_H_
#define TURN_METERING_OUT_H_

#include "ns_turn_ioalib.h"
#include "ns_turn_server.h"
#include "ns_turn_session.h"

#include <stdbool.h>

#define TURN_METERING_DEFAULT_INTERVAL (10)
#define TURN_METERING_DEFAULT_RETENTION_DAYS (7)

#ifdef __cplusplus
extern "C" {
#endif

/* Call once options are parsed, before relay threads start. */
void turn_metering_out_init(void);
bool turn_metering_out_enabled(void);

/* Starts metering a newly created allocation, flushed every --metering-interval seconds. */
void turn_metering_session_start(ts_ur_super_session *ss, ioa_engine_handle e);
/* Writes the final rows and releases the meter. */
void turn_metering_session_end(ts_ur_super_session *ss);
/* Writes final rows for every metered allocation of a relay server whose thread has stopped. */
void turn_metering_out_shutdown(turn_turnserver *server);

#ifdef __cplusplus
}
#endif

#endif /* TURN_METERING_OUT_H_ */
