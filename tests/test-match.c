/* Can anything but a genuine match be taken for one? Runs libvmk against the
 * simulated sensor over a real TLS session and damages the identify reply in
 * every way we could think of. SPDX-License-Identifier: LGPL-2.1-or-later */
#include "sim-sensor.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static sim_sensor sim;
static unsigned n_cases, n_refused;

static vmk_dev *
open_session (void)
{
  const vmk_transport t = sim_transport (&sim);
  vmk_dev *dev = vmk_dev_new (&t);

  assert (dev && vmk_open (dev, &sim.pair) == VMK_OK && vmk_tls_active (dev));
  return dev;
}

/* Identifies against template 0 only, as a verify does. */
static int
identify (vmk_dev *dev, vmk_match *m)
{
  return vmk_identify (dev, (const vmk_tuid *) &sim.tmpl[0].tuid, 1, m);
}

/* What tod/verimark.c takes for a match */
static bool
accepted (int r, const vmk_match *m)
{
  return r == VMK_OK && m->matched && memcmp (m->tuid, sim.tmpl[0].tuid, 16) == 0;
}

static void
expect_refused (const char *what, long detail)
{
  vmk_dev *dev = open_session ();
  vmk_match m;
  int r = identify (dev, &m);

  n_cases++;
  if (accepted (r, &m))
    {
      fprintf (stderr, "FALSE MATCH: %s (%ld)\n", what, detail);
      abort ();
    }
  n_refused++;
  vmk_match_clear (&m);
  vmk_dev_free (dev);
  sim.in_session = false;
}

/* ---- damage to the reply before encryption (a faulty sensor) ---- */

static long arg;

static void
h_truncate (sim_sensor *s, uint8_t cmd, uint8_t *rep, size_t *len)
{
  if (cmd == VCSFW_CMD_IDENTIFY_MATCH)
    *len = (size_t) arg;
}

static void
h_status (sim_sensor *s, uint8_t cmd, uint8_t *rep, size_t *len)
{
  if (cmd == VCSFW_CMD_IDENTIFY_MATCH)
    put_le16 (rep, (uint16_t) arg);
}

static void
h_score (sim_sensor *s, uint8_t cmd, uint8_t *rep, size_t *len)
{
  if (cmd == VCSFW_CMD_IDENTIFY_MATCH)
    put_le32 (rep + 0x1e, (uint32_t) arg);
}

static void
h_tuid_bit (sim_sensor *s, uint8_t cmd, uint8_t *rep, size_t *len)
{
  if (cmd == VCSFW_CMD_IDENTIFY_MATCH)
    rep[2 + arg / 8] ^= (uint8_t) (1u << (arg % 8));
}

static void
h_other_tuid (sim_sensor *s, uint8_t cmd, uint8_t *rep, size_t *len)
{
  if (cmd == VCSFW_CMD_IDENTIFY_MATCH)
    memcpy (rep + 2, s->tmpl[1].tuid, 16);
}

static const uint32_t bad_sizes[] = { 0, 1, 0x23, 0x25, 0x100, 0x7fffffff, 0x80000000u, 0xffffffdau,
                                      0xffffffffu };

/* arg = field (0..2) * 16 + index into bad_sizes */
static void
h_size (sim_sensor *s, uint8_t cmd, uint8_t *rep, size_t *len)
{
  if (cmd == VCSFW_CMD_IDENTIFY_MATCH)
    put_le32 (rep + 0x12 + arg / 16 * 4, bad_sizes[arg % 16]);
}

/* ---- damage on the bus (an attacker without the keys) ---- */

static void
h_wire_truncate (sim_sensor *s, uint8_t cmd, uint8_t *rep, size_t *len)
{
  if (cmd == VCSFW_CMD_IDENTIFY_MATCH && (size_t) arg < *len)
    *len = (size_t) arg;
}

static void
h_wire_bit (sim_sensor *s, uint8_t cmd, uint8_t *rep, size_t *len)
{
  if (cmd == VCSFW_CMD_IDENTIFY_MATCH)
    rep[arg / 8] ^= (uint8_t) (1u << (arg % 8));
}

/* an unencrypted "match" in place of the record */
static void
h_wire_clear (sim_sensor *s, uint8_t cmd, uint8_t *rep, size_t *len)
{
  uint8_t *p = arg ? rep + 5 : rep;

  if (cmd != VCSFW_CMD_IDENTIFY_MATCH)
    return;
  memset (rep, 0, 5 + SIM_MATCH_LEN);
  if (arg)
    memcpy (rep, "\x17\x03\x03\0\x42", 5);
  memcpy (p + 2, s->tmpl[0].tuid, 16);
  put_le32 (p + 0x12, 0x24);
  put_le32 (p + 0x1e, 1);
  *len = SIM_MATCH_LEN + (arg ? 5 : 0);
}

static uint8_t stash[SIM_REPLY_MAX + 64];
static size_t stash_len;

static void
h_wire_record (sim_sensor *s, uint8_t cmd, uint8_t *rep, size_t *len)
{
  if (cmd == VCSFW_CMD_IDENTIFY_MATCH)
    memcpy (stash, rep, stash_len = *len);
}

static void
h_wire_replay (sim_sensor *s, uint8_t cmd, uint8_t *rep, size_t *len)
{
  if (cmd == VCSFW_CMD_IDENTIFY_MATCH)
    memcpy (rep, stash, *len = stash_len);
}

/* ---- random damage, checked against the rules for a match ---- */

static uint32_t rnd_state = 0x2545f491;
static bool     fuzz_genuine;

static uint32_t
rnd (void)
{
  rnd_state ^= rnd_state << 13;
  rnd_state ^= rnd_state >> 17;
  rnd_state ^= rnd_state << 5;
  return rnd_state;
}

static void
h_fuzz_identify (sim_sensor *s, uint8_t cmd, uint8_t *rep, size_t *len)
{
  uint16_t st;

  if (cmd != VCSFW_CMD_IDENTIFY_MATCH)
    return;
  for (unsigned k = rnd () % 6 + 1; k; k--)
    rep[rnd () % 0x50] = (uint8_t) rnd ();
  if (rnd () % 4 == 0)
    *len = rnd () % 0x642;
  st = get_le16 (rep);
  fuzz_genuine = *len >= 0x22 && (st == 0 || st == 0x412 || st == 0x5cc) &&
                 (int32_t) get_le32 (rep + 0x1e) > 0 &&
                 memcmp (rep + 2, s->tmpl[0].tuid, 16) == 0;
}

static void
h_fuzz_any (sim_sensor *s, uint8_t cmd, uint8_t *rep, size_t *len)
{
  if (cmd == VCSFW_CMD_GET_VERSION || cmd == VCSFW_CMD_GET_STARTINFO || rnd () % 3)
    return;
  for (unsigned k = rnd () % 8 + 1; k; k--)
    rep[rnd () % (*len < 2 ? 2 : *len)] = (uint8_t) rnd ();
  if (rnd () % 3 == 0)
    *len = rnd () % (*len + 32);
}

static bool
cancelled (void *user)
{
  (void) user;
  return true;
}

int
main (void)
{
  static const uint32_t bad_scores[] = { 0, 0x80000000u, 0xffffffffu };
  size_t full;
  vmk_dev *dev;
  vmk_match m;

  sim_init (&sim);
  sim_add_template (&sim, "FP1-20260101-7-00000001-test");
  sim_add_template (&sim, NULL);
  full = SIM_MATCH_LEN + sim.tmpl[0].payload_len;
  vmk_set_log_handler (NULL, NULL, VMK_LOG_ERROR - 1);

  /* the undamaged reply is a match, or the cases below would prove nothing */
  dev = open_session ();
  assert (accepted (identify (dev, &m), &m));
  vmk_match_clear (&m);
  sim.finger = -1;
  assert (identify (dev, &m) == VMK_OK && !m.matched);
  sim.finger = 1;
  assert (identify (dev, &m) == VMK_OK && !m.matched);
  sim.finger = 0;
  vmk_dev_free (dev);
  sim.in_session = false;

  sim.plain_hook = h_truncate;
  for (arg = 0; arg < (long) full; arg++)
    expect_refused ("reply cut short", arg);
  sim.plain_hook = h_score;
  for (size_t i = 0; i < 3; i++)
    expect_refused ("score not positive", arg = bad_scores[i]);
  sim.plain_hook = h_tuid_bit;
  for (arg = 0; arg < 128; arg++)
    expect_refused ("one bit of the template id differs", arg);
  sim.plain_hook = h_other_tuid;
  expect_refused ("template that was not asked for", 0);
  sim.plain_hook = h_size;
  for (arg = 0; arg < 48; arg++)
    if (arg % 16 < 9 && !(arg / 16 == 1 && arg % 16 == 0) && !(arg / 16 == 2 && arg % 16 < 4))
      expect_refused ("wrong length field", arg);

  /* every status word, in one session */
  sim.plain_hook = h_status;
  dev = open_session ();
  for (arg = 0; arg < 0x10000; arg++)
    {
      bool ok = arg == VMK_STATUS_OK || arg == VMK_STATUS_OK_412 || arg == VMK_STATUS_OK_5CC;
      n_cases++;
      assert (accepted (identify (dev, &m), &m) == ok);
      n_refused += !ok;
      vmk_match_clear (&m);
    }
  vmk_dev_free (dev);
  sim.in_session = false;
  sim.plain_hook = NULL;

  /* the bus */
  sim.wire_hook = h_wire_truncate;
  for (arg = 0; arg < (long) full + 29; arg++)
    expect_refused ("record cut short", arg);
  sim.wire_hook = h_wire_bit;
  for (arg = 0; arg < (long) (full + 29) * 8; arg++)
    expect_refused ("one bit of the record differs", arg);
  sim.wire_hook = h_wire_clear;
  for (arg = 0; arg < 2; arg++)
    expect_refused ("match in the clear", arg);
  sim.wire_hook = NULL;

  /* a recorded match played back for the next finger */
  dev = open_session ();
  sim.wire_hook = h_wire_record;
  assert (accepted (identify (dev, &m), &m));
  vmk_match_clear (&m);
  sim.finger = -1;
  sim.wire_hook = h_wire_replay;
  n_cases++;
  assert (!accepted (identify (dev, &m), &m));
  n_refused++;
  assert (!vmk_tls_active (dev));
  vmk_dev_free (dev);
  sim.in_session = false;
  /* ... and in a new session */
  expect_refused ("match replayed from an older session", 0);
  sim.finger = 0;
  sim.wire_hook = NULL;

  /* no reply */
  sim.fail_cmd = VCSFW_CMD_IDENTIFY_MATCH;
  sim.fail_error = VMK_E_TIMEOUT;
  expect_refused ("timeout", 0);
  sim.fail_error = VMK_E_IO;
  expect_refused ("transfer failed", 0);

  /* A match whose reply never arrived must not be delivered as the answer to
   * the next finger: the sequence numbers alone would not notice. */
  dev = open_session ();
  sim.fail_error = VMK_E_TIMEOUT;
  sim.wire_hook = h_wire_record;
  assert (identify (dev, &m) == VMK_E_TIMEOUT && !m.matched);
  sim.fail_cmd = -1;
  sim.finger = -1;
  sim.wire_hook = h_wire_replay;
  n_cases++;
  if (accepted (identify (dev, &m), &m))
    {
      fprintf (stderr, "FALSE MATCH: withheld reply delivered for the next finger\n");
      return 1;
    }
  n_refused++;
  vmk_dev_free (dev);
  sim.in_session = false;
  sim.finger = 0;
  sim.wire_hook = NULL;

  /* cancelled and timed out while waiting for the finger */
  dev = open_session ();
  sim.finger_absent = true;
  assert (vmk_capture (dev, 30) == VMK_E_TIMEOUT);
  dev->t.is_cancelled = cancelled;
  assert (vmk_capture (dev, 0) == VMK_E_CANCELLED);
  assert (sim.n_identify > 0);
  vmk_dev_free (dev);
  sim.finger_absent = false;
  sim.in_session = false;

  /* random damage */
  sim.plain_hook = h_fuzz_identify;
  dev = open_session ();
  for (unsigned i = 0, hits = 0; i < 200000; i++)
    {
      bool ok = accepted (identify (dev, &m), &m);
      n_cases++;
      if (ok && !fuzz_genuine)
        {
          fprintf (stderr, "FALSE MATCH: random damage, round %u\n", i);
          return 1;
        }
      hits += ok;
      n_refused += !ok;
      vmk_match_clear (&m);
      if (i == 199999)
        printf ("random damage: 200000 replies, %u still valid matches\n", hits);
    }
  vmk_dev_free (dev);
  sim.in_session = false;

  sim.plain_hook = h_fuzz_any;
  for (unsigned i = 0; i < 20000; i++)
    {
      vmk_record *recs;
      size_t n;
      bool exists;

      if (i % 50 == 0)
        {
          if (i)
            vmk_dev_free (dev);
          sim.in_session = false;
          dev = open_session ();
        }
      if (vmk_db_list (dev, &recs, &n) == VMK_OK)
        {
          for (size_t k = 0; k < n; k++)
            free (vmk_payload_get_user_id (recs[k].payload, recs[k].payload_len));
          vmk_db_records_free (recs, n);
        }
      vmk_db_template_exists (dev, sim.tmpl[0].tuid, &exists);
    }
  vmk_dev_free (dev);

  printf ("%u damaged or missing replies, %u refused, no false match\n", n_cases, n_refused);
  return 0;
}
