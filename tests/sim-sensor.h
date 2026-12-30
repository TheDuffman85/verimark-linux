/*
 * Simulated VeriMark sensor for the offline tests: answers on EP0 like the
 * real one, including the TLS session, the template database, enroll and
 * identify. Hooks let a test damage any reply before or after encryption.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#pragma once

#include "vmk-private.h"

#define SIM_MAX_TEMPLATES 9
#define SIM_MATCH_LEN     0x42   /* identify reply without extra data */

typedef struct sim_sensor sim_sensor;

/* may change @rep and *@len; the buffer holds SIM_REPLY_MAX bytes */
#define SIM_REPLY_MAX 0x3000
typedef void (*sim_hook) (sim_sensor *s, uint8_t cmd, uint8_t *rep, size_t *len);

typedef struct
{
  vmk_tuid tuid;
  uint8_t  payload[256];
  size_t   payload_len;
} sim_template;

struct sim_sensor
{
  vmk_pairing pair;             /* what a host paired with this sensor stores */
  uint8_t     sensor_priv[32];
  uint8_t     serial[6];
  uint8_t     provision;        /* reply[0x25] of GET_VERSION */

  sim_template tmpl[SIM_MAX_TEMPLATES];
  size_t       n_tmpl;
  int          finger;          /* template matching the finger, -1 = unknown finger */
  bool         finger_absent;   /* never image a finger */
  uint32_t     score;

  /* enroll: replies to the UPDATE sub-command, one per scan */
  const struct sim_scan { uint8_t progress; bool rejected, failed; } *scans;
  size_t       n_scans, scan;
  bool         committed;

  /* test hooks */
  sim_hook     plain_hook;      /* reply before encryption */
  sim_hook     wire_hook;       /* reply as sent on the bus */
  int          fail_cmd;        /* command whose reply is not delivered... */
  int          fail_error;      /* ...and the transport error to return */
  bool         reject_pairing;  /* answer the handshake with alert 42 */
  bool         impostor;        /* wrong private key: finish the handshake regardless */
  void        *user;

  /* statistics */
  unsigned     n_identify, n_pair, n_sessions, n_clear_cmds;

  /* internal state */
  bool         in_session;
  int          hs_step;
  uint8_t      randoms[64], transcript[2048];
  size_t       transcript_len;
  uint8_t      keys[128];
  uint64_t     rseq, wseq;
  uint32_t     event_mask;
  uint8_t      out[0x3000], in[SIM_REPLY_MAX + 64];
  size_t       out_len, in_len, in_off;
  uint8_t      last_cmd;
  int          pending_error;
};

void sim_init (sim_sensor *s);
/* adds a template carrying the libfprint payload for @user_id (NULL: a foreign
 * payload such as Windows writes) and returns its index */
int  sim_add_template (sim_sensor *s, const char *user_id);

int  sim_control (void *user, uint8_t rt, uint8_t req, uint16_t value, uint16_t index,
                  uint8_t *data, uint16_t len, size_t *actual, unsigned timeout_ms);
int  sim_intr (void *user, uint8_t *data, size_t len, size_t *actual, unsigned timeout_ms);
vmk_transport sim_transport (sim_sensor *s);
