/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * https://opensource.org/license/bsd-3-clause
 *
 * Unit tests for the allocation metering core (src/server/turn_metering.c).
 */

#include "turn_metering.h"

#include <unity.h>

#include <stdlib.h>
#include <string.h>

static const uint8_t mac_a[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
static const uint8_t mac_b[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};

static turn_metering *m;

void setUp(void) { m = turn_metering_new("1798594771:user__181--dev__nvr_11758--conn__yfH5Zp", 1000); }
void tearDown(void) {
  turn_metering_free(m);
  m = NULL;
}

/* RTP header, optionally with the two-CSRC camera mark, followed by payload_len zero bytes. */
static size_t make_rtp(uint8_t *buf, uint32_t ssrc, const uint8_t *mac, uint8_t remote_index, uint8_t reserved,
                       size_t payload_len) {
  size_t len = 12;
  memset(buf, 0, 12 + 8 + payload_len);
  buf[0] = mac ? 0x82 : 0x80;
  buf[1] = 96;
  buf[8] = (uint8_t)(ssrc >> 24);
  buf[9] = (uint8_t)(ssrc >> 16);
  buf[10] = (uint8_t)(ssrc >> 8);
  buf[11] = (uint8_t)ssrc;
  if (mac) {
    memcpy(buf + 12, mac, 6);
    buf[18] = remote_index;
    buf[19] = reserved;
    len += 8;
  }
  return len + payload_len;
}

typedef struct {
  size_t rows;
  bool device_seen;
  turn_metering_bytes device_total;
  turn_metering_bytes device_delta;
  turn_metering_camera_id cameras[TURN_METERING_MAX_CAMERAS + 1];
  turn_metering_bytes camera_total[TURN_METERING_MAX_CAMERAS + 1];
  turn_metering_bytes camera_delta[TURN_METERING_MAX_CAMERAS + 1];
  size_t camera_rows;
} collected;

static void collect_row(void *ctx, const turn_metering_camera_id *camera, const turn_metering_bytes *total,
                        const turn_metering_bytes *delta) {
  collected *c = (collected *)ctx;
  ++c->rows;
  if (!camera) {
    c->device_seen = true;
    c->device_total = *total;
    c->device_delta = *delta;
  } else {
    c->cameras[c->camera_rows] = *camera;
    c->camera_total[c->camera_rows] = *total;
    c->camera_delta[c->camera_rows] = *delta;
    ++c->camera_rows;
  }
}

static collected collect(bool all) {
  collected c;
  memset(&c, 0, sizeof(c));
  turn_metering_collect(m, all, collect_row, &c);
  return c;
}

static void test_non_rtp_payloads_count_at_device_level(void) {
  const uint8_t stun[20] = {0x00, 0x01};
  const uint8_t dtls[20] = {0x17, 0xfe, 0xfd};
  const uint8_t rtcp_sr[28] = {0x80, 200};
  const uint8_t rtcp_bye[8] = {0x81, 203};
  const uint8_t short_rtp[11] = {0x80, 96};

  TEST_ASSERT_EQUAL_INT32(TURN_METERING_TARGET_DEVICE, turn_metering_classify(m, stun, sizeof(stun), 1));
  TEST_ASSERT_EQUAL_INT32(TURN_METERING_TARGET_DEVICE, turn_metering_classify(m, dtls, sizeof(dtls), 1));
  TEST_ASSERT_EQUAL_INT32(TURN_METERING_TARGET_DEVICE, turn_metering_classify(m, rtcp_sr, sizeof(rtcp_sr), 1));
  TEST_ASSERT_EQUAL_INT32(TURN_METERING_TARGET_DEVICE, turn_metering_classify(m, rtcp_bye, sizeof(rtcp_bye), 1));
  TEST_ASSERT_EQUAL_INT32(TURN_METERING_TARGET_DEVICE, turn_metering_classify(m, short_rtp, sizeof(short_rtp), 1));
  TEST_ASSERT_EQUAL_INT32(TURN_METERING_TARGET_DEVICE, turn_metering_classify(NULL, stun, sizeof(stun), 1));
  TEST_ASSERT_EQUAL_size_t(0, m->ssrcs_count);
}

static void test_mark_attributes_ssrc_to_camera(void) {
  uint8_t pkt[1300];
  size_t len = make_rtp(pkt, 0x1234, mac_a, 1, 0, 1000);
  int32_t t = turn_metering_classify(m, pkt, len, 1);
  TEST_ASSERT_EQUAL_INT32(0, t);
  turn_metering_add(m, t, TURN_METERING_TO_CLIENT, len);

  len = make_rtp(pkt, 0x1234, NULL, 0, 0, 1000);
  t = turn_metering_classify(m, pkt, len, 2);
  TEST_ASSERT_EQUAL_INT32(0, t);
  turn_metering_add(m, t, TURN_METERING_TO_PEER, len);

  collected c = collect(false);
  TEST_ASSERT_EQUAL_size_t(1, c.camera_rows);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(mac_a, c.cameras[0].mac, 6);
  TEST_ASSERT_EQUAL_UINT8(1, c.cameras[0].remote_index);
  TEST_ASSERT_EQUAL_UINT64(1020, c.camera_total[0].to_client);
  TEST_ASSERT_EQUAL_UINT64(1012, c.camera_total[0].to_peer);
  TEST_ASSERT_FALSE(c.device_seen);
}

static void test_bytes_before_first_mark_go_to_that_camera(void) {
  uint8_t pkt[1300];
  size_t len = make_rtp(pkt, 0x42, NULL, 0, 0, 500);
  int32_t t = turn_metering_classify(m, pkt, len, 10);
  TEST_ASSERT_TRUE(t >= TURN_METERING_TARGET_PENDING_BASE);
  turn_metering_add(m, t, TURN_METERING_TO_CLIENT, 100);
  turn_metering_add(m, t, TURN_METERING_TO_PEER, 50);
  TEST_ASSERT_EQUAL_size_t(0, turn_metering_collect(m, false, NULL, NULL));

  len = make_rtp(pkt, 0x42, mac_b, 2, 0, 500);
  t = turn_metering_classify(m, pkt, len, 12);
  TEST_ASSERT_EQUAL_INT32(0, t);
  turn_metering_add(m, t, TURN_METERING_TO_CLIENT, 7);

  collected c = collect(false);
  TEST_ASSERT_EQUAL_size_t(1, c.camera_rows);
  TEST_ASSERT_EQUAL_UINT8_ARRAY(mac_b, c.cameras[0].mac, 6);
  TEST_ASSERT_EQUAL_UINT64(107, c.camera_total[0].to_client);
  TEST_ASSERT_EQUAL_UINT64(50, c.camera_total[0].to_peer);
  TEST_ASSERT_FALSE(c.device_seen);
}

static void test_unmarked_ssrc_falls_back_to_device_after_timeout(void) {
  uint8_t pkt[200];
  const size_t len = make_rtp(pkt, 0x99, NULL, 0, 0, 100);
  const int32_t t = turn_metering_classify(m, pkt, len, 100);
  turn_metering_add(m, t, TURN_METERING_TO_CLIENT, 300);

  turn_metering_expire_pending(m, 100 + TURN_METERING_PENDING_TIMEOUT - 1, false);
  TEST_ASSERT_EQUAL_size_t(0, turn_metering_collect(m, false, NULL, NULL));

  turn_metering_expire_pending(m, 100 + TURN_METERING_PENDING_TIMEOUT, false);
  collected c = collect(false);
  TEST_ASSERT_TRUE(c.device_seen);
  TEST_ASSERT_EQUAL_UINT64(300, c.device_total.to_client);

  /* Later bytes of the expired SSRC go straight to device level. */
  TEST_ASSERT_EQUAL_INT32(TURN_METERING_TARGET_DEVICE, turn_metering_classify(m, pkt, len, 200));
}

static void test_final_expiry_moves_all_pending(void) {
  uint8_t pkt[200];
  const size_t len = make_rtp(pkt, 0x77, NULL, 0, 0, 100);
  turn_metering_add(m, turn_metering_classify(m, pkt, len, 5), TURN_METERING_TO_PEER, 40);
  turn_metering_expire_pending(m, 6, true);
  collected c = collect(false);
  TEST_ASSERT_EQUAL_UINT64(40, c.device_total.to_peer);
}

static void test_new_mark_switches_camera(void) {
  uint8_t pkt[200];
  size_t len = make_rtp(pkt, 0x5, mac_a, 1, 0, 10);
  turn_metering_add(m, turn_metering_classify(m, pkt, len, 1), TURN_METERING_TO_CLIENT, 10);
  len = make_rtp(pkt, 0x5, mac_a, 2, 0, 10);
  turn_metering_add(m, turn_metering_classify(m, pkt, len, 2), TURN_METERING_TO_CLIENT, 20);
  len = make_rtp(pkt, 0x5, NULL, 0, 0, 10);
  turn_metering_add(m, turn_metering_classify(m, pkt, len, 3), TURN_METERING_TO_CLIENT, 30);

  collected c = collect(false);
  TEST_ASSERT_EQUAL_size_t(2, c.camera_rows);
  TEST_ASSERT_EQUAL_UINT8(1, c.cameras[0].remote_index);
  TEST_ASSERT_EQUAL_UINT64(10, c.camera_total[0].to_client);
  TEST_ASSERT_EQUAL_UINT8(2, c.cameras[1].remote_index);
  TEST_ASSERT_EQUAL_UINT64(50, c.camera_total[1].to_client);
}

static void test_other_csrc_lists_are_not_marks(void) {
  uint8_t pkt[200];
  size_t len = make_rtp(pkt, 0x10, mac_a, 1, 1, 10); /* reserved byte set */
  TEST_ASSERT_TRUE(turn_metering_classify(m, pkt, len, 1) >= TURN_METERING_TARGET_PENDING_BASE);

  len = make_rtp(pkt, 0x11, mac_a, 1, 0, 10);
  pkt[0] = 0x81; /* one CSRC */
  TEST_ASSERT_TRUE(turn_metering_classify(m, pkt, len, 1) >= TURN_METERING_TARGET_PENDING_BASE);

  len = make_rtp(pkt, 0x12, mac_a, 1, 0, 0);
  TEST_ASSERT_TRUE(turn_metering_classify(m, pkt, 19, 1) >= TURN_METERING_TARGET_PENDING_BASE);
  TEST_ASSERT_EQUAL_size_t(0, m->cameras_count);
}

static void test_camera_cap_counts_overflow_at_device_level(void) {
  uint8_t pkt[100];
  for (int i = 0; i < TURN_METERING_MAX_CAMERAS; ++i) {
    uint8_t mac[6] = {1, 2, 3, 4, (uint8_t)(i >> 8), (uint8_t)i};
    const size_t len = make_rtp(pkt, 1000 + (uint32_t)i, mac, 0, 0, 10);
    TEST_ASSERT_EQUAL_INT32(i, turn_metering_classify(m, pkt, len, 1));
  }
  const uint8_t extra[6] = {9, 9, 9, 9, 9, 9};
  size_t len = make_rtp(pkt, 5000, extra, 0, 0, 10);
  TEST_ASSERT_EQUAL_INT32(TURN_METERING_TARGET_DEVICE, turn_metering_classify(m, pkt, len, 1));
  len = make_rtp(pkt, 5000, NULL, 0, 0, 10);
  TEST_ASSERT_EQUAL_INT32(TURN_METERING_TARGET_DEVICE, turn_metering_classify(m, pkt, len, 1));
  TEST_ASSERT_EQUAL_size_t(TURN_METERING_MAX_CAMERAS, m->cameras_count);
}

static void test_ssrc_cap_counts_overflow_at_device_level(void) {
  uint8_t pkt[100];
  for (uint32_t i = 0; i < TURN_METERING_MAX_SSRCS; ++i) {
    const size_t len = make_rtp(pkt, i + 1, mac_a, 0, 0, 10);
    TEST_ASSERT_EQUAL_INT32(0, turn_metering_classify(m, pkt, len, 1));
  }
  size_t len = make_rtp(pkt, 100000, mac_a, 0, 0, 10);
  TEST_ASSERT_EQUAL_INT32(0, turn_metering_classify(m, pkt, len, 1));
  len = make_rtp(pkt, 100001, NULL, 0, 0, 10);
  TEST_ASSERT_EQUAL_INT32(TURN_METERING_TARGET_DEVICE, turn_metering_classify(m, pkt, len, 1));
  TEST_ASSERT_EQUAL_size_t(TURN_METERING_MAX_SSRCS, m->ssrcs_count);
}

static void test_many_ssrcs_keep_their_camera(void) {
  uint8_t pkt[100];
  for (uint32_t i = 0; i < 500; ++i) {
    uint8_t mac[6] = {7, 7, 7, 7, 0, (uint8_t)(i % 50)};
    const size_t len = make_rtp(pkt, 0x10000 + i * 7919, mac, 0, 0, 10);
    TEST_ASSERT_EQUAL_INT32((int32_t)(i % 50), turn_metering_classify(m, pkt, len, 1));
  }
  /* Unmarked packets, in a different order than the marks, find their SSRC's camera. */
  for (uint32_t i = 500; i-- > 0;) {
    const size_t len = make_rtp(pkt, 0x10000 + i * 7919, NULL, 0, 0, 10);
    TEST_ASSERT_EQUAL_INT32((int32_t)(i % 50), turn_metering_classify(m, pkt, len, 2));
  }
  TEST_ASSERT_EQUAL_size_t(500, m->ssrcs_count);
  TEST_ASSERT_EQUAL_size_t(50, m->cameras_count);
}

static void test_collect_reports_changed_rows_until_commit(void) {
  uint8_t pkt[100];
  const size_t len = make_rtp(pkt, 0x1, mac_a, 3, 0, 10);
  const int32_t cam = turn_metering_classify(m, pkt, len, 1);
  turn_metering_add(m, cam, TURN_METERING_TO_CLIENT, 1000);
  turn_metering_add(m, TURN_METERING_TARGET_DEVICE, TURN_METERING_TO_PEER, 20);

  collected c = collect(false);
  TEST_ASSERT_EQUAL_size_t(2, c.rows);
  turn_metering_commit(m);
  TEST_ASSERT_EQUAL_size_t(0, turn_metering_collect(m, false, NULL, NULL));

  turn_metering_add(m, cam, TURN_METERING_TO_CLIENT, 5);
  c = collect(false);
  TEST_ASSERT_EQUAL_size_t(1, c.rows);
  TEST_ASSERT_EQUAL_UINT64(1005, c.camera_total[0].to_client);
  TEST_ASSERT_EQUAL_UINT64(5, c.camera_delta[0].to_client);
  TEST_ASSERT_EQUAL_UINT64(0, c.camera_delta[0].to_peer);

  /* Final output lists every row, changed or not. */
  turn_metering_commit(m);
  c = collect(true);
  TEST_ASSERT_EQUAL_size_t(2, c.rows);
  TEST_ASSERT_TRUE(c.device_seen);
  TEST_ASSERT_EQUAL_UINT64(20, c.device_total.to_peer);
}

static void test_excluded_bytes_stay_out_of_rows(void) {
  turn_metering_add(m, TURN_METERING_TARGET_EXCLUDED, TURN_METERING_TO_PEER, 1234);
  TEST_ASSERT_EQUAL_size_t(0, turn_metering_collect(m, false, NULL, NULL));
  TEST_ASSERT_EQUAL_UINT64(1234, turn_metering_excluded_delta(m));
  turn_metering_commit(m);
  TEST_ASSERT_EQUAL_UINT64(0, turn_metering_excluded_delta(m));
  turn_metering_add(NULL, TURN_METERING_TARGET_DEVICE, TURN_METERING_TO_PEER, 1);
}

static void test_parse_device(void) {
  char out[TURN_METERING_DEVICE_SIZE] = {0};
  TEST_ASSERT_EQUAL_STRING("nvr_11758", m->device);

  turn_metering_parse_device("1798594771:dev__cam_11273--user__1--conn__ab12CD", out, sizeof(out));
  TEST_ASSERT_EQUAL_STRING("cam_11273", out);
  turn_metering_parse_device("dev__nvr_0", out, sizeof(out));
  TEST_ASSERT_EQUAL_STRING("nvr_0", out);
  turn_metering_parse_device("1798594771:user__1--conn__x", out, sizeof(out));
  TEST_ASSERT_EQUAL_STRING("none", out);
  turn_metering_parse_device("1798594771:dev__--user__1", out, sizeof(out));
  TEST_ASSERT_EQUAL_STRING("none", out);
  turn_metering_parse_device("1798594771:dev__a\"b--user__1", out, sizeof(out));
  TEST_ASSERT_EQUAL_STRING("invalid", out);
  turn_metering_parse_device(NULL, out, sizeof(out));
  TEST_ASSERT_EQUAL_STRING("none", out);

  char longname[200] = "1:dev__";
  memset(longname + 7, 'x', 100);
  turn_metering_parse_device(longname, out, sizeof(out));
  TEST_ASSERT_EQUAL_STRING("invalid", out);
}

static void test_camera_label(void) {
  char out[TURN_METERING_CAMERA_LABEL_SIZE] = {0};
  turn_metering_camera_id id = {{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, 255};
  turn_metering_camera_label(&id, out, sizeof(out));
  TEST_ASSERT_EQUAL_STRING("aabbccddeeff-255", out);
  turn_metering_camera_label(NULL, out, sizeof(out));
  TEST_ASSERT_EQUAL_STRING("none", out);
}

static void test_format_line(void) {
  char buf[1024] = {0};
  const turn_metering_camera_id id = {{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, 1};
  const turn_metering_bytes total = {123456, 7};

  size_t n =
      turn_metering_format_line(buf, sizeof(buf), "2026-12-23T03:29:31.123Z", "webrtc-turn", 4733475, 1798594771123ULL,
                                "1798594771:user__181--dev__nvr_11758--conn__yfH5Zp", &id, &total, false, NULL);
  TEST_ASSERT_EQUAL_STRING(
      "{\"ts\":\"2026-12-23T03:29:31.123Z\",\"host\":\"webrtc-turn\",\"session\":"
      "\"000000000004733475\",\"session_start\":1798594771123,\"username\":\"1798594771:user__181--"
      "dev__nvr_11758--conn__yfH5Zp\",\"mac\":\"aabbccddeeff\",\"remote_index\":1,"
      "\"to_client_bytes\":123456,\"to_peer_bytes\":7,\"final\":false}\n",
      buf);
  TEST_ASSERT_EQUAL_size_t(strlen(buf), n);

  n = turn_metering_format_line(buf, sizeof(buf), "t", "h", 1, 2, "a\"b\\c\x01", NULL, &total, true, "timeout");
  TEST_ASSERT_EQUAL_STRING("{\"ts\":\"t\",\"host\":\"h\",\"session\":\"000000000000000001\",\"session_start\":2,"
                           "\"username\":\"a\\\"b\\\\c\\u0001\",\"mac\":\"\",\"remote_index\":0,"
                           "\"to_client_bytes\":123456,\"to_peer_bytes\":7,\"final\":true,\"reason\":\"timeout\"}\n",
                           buf);
  TEST_ASSERT_EQUAL_size_t(strlen(buf), n);

  TEST_ASSERT_EQUAL_size_t(0, turn_metering_format_line(buf, 40, "t", "h", 1, 2, "u", NULL, &total, false, NULL));
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_non_rtp_payloads_count_at_device_level);
  RUN_TEST(test_mark_attributes_ssrc_to_camera);
  RUN_TEST(test_bytes_before_first_mark_go_to_that_camera);
  RUN_TEST(test_unmarked_ssrc_falls_back_to_device_after_timeout);
  RUN_TEST(test_final_expiry_moves_all_pending);
  RUN_TEST(test_new_mark_switches_camera);
  RUN_TEST(test_other_csrc_lists_are_not_marks);
  RUN_TEST(test_camera_cap_counts_overflow_at_device_level);
  RUN_TEST(test_ssrc_cap_counts_overflow_at_device_level);
  RUN_TEST(test_many_ssrcs_keep_their_camera);
  RUN_TEST(test_collect_reports_changed_rows_until_commit);
  RUN_TEST(test_excluded_bytes_stay_out_of_rows);
  RUN_TEST(test_parse_device);
  RUN_TEST(test_camera_label);
  RUN_TEST(test_format_line);
  return UNITY_END();
}
