/* Simulated VeriMark sensor, see sim-sensor.h.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
#include "sim-sensor.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

void
sim_init (sim_sensor *s)
{
  static const uint8_t serial[6] = { 0xde, 0xad, 0xbe, 0xef, 0x00, 0x01 };
  uint8_t x[32], y[32];

  memset (s, 0, sizeof *s);
  memcpy (s->serial, serial, 6);
  s->provision = 3;
  s->score = 0x1234;
  s->fail_cmd = -1;

  s->pair.type = VMK_PAIR_ECC;
  memcpy (s->pair.serial, serial, 6);
  assert (vmk_ec_generate (s->pair.host_priv, x, y) == VMK_OK);
  assert (vmk_cert_build_host (x, y, s->pair.host_cert) == VMK_OK);
  assert (vmk_ec_generate (s->sensor_priv, x, y) == VMK_OK);
  put_le16 (s->pair.sensor_cert, VMK_CERT_MAGIC);
  vmk_reverse (s->pair.sensor_cert + 4, x, 32);
  vmk_reverse (s->pair.sensor_cert + 0x48, y, 32);
}

int
sim_add_template (sim_sensor *s, const char *user_id)
{
  sim_template *t = &s->tmpl[s->n_tmpl];

  assert (s->n_tmpl < SIM_MAX_TEMPLATES);
  assert (vmk_random (t->tuid, sizeof t->tuid) == VMK_OK);
  if (user_id)
    {
      uint8_t *p;
      size_t n;

      assert (vmk_payload_build (user_id, &p, &n) == VMK_OK && n <= sizeof t->payload);
      memcpy (t->payload, p, n);
      t->payload_len = n;
      free (p);
    }
  else
    {
      static const uint8_t foreign[] = { 0, 0, 4, 0, 0, 0, 'W', 'B', 'I', 'O' };
      memcpy (t->payload, foreign, sizeof foreign);
      t->payload_len = sizeof foreign;
    }
  return (int) s->n_tmpl++;
}

/* ---- commands ------------------------------------------------------------- */

static sim_template *
find_template (sim_sensor *s, const uint8_t id[16])
{
  for (size_t i = 0; i < s->n_tmpl; i++)
    if (memcmp (s->tmpl[i].tuid, id, 16) == 0)
      return &s->tmpl[i];
  return NULL;
}

/* user and payload ids are derived from the template id */
static void
derived_id (const uint8_t tuid[16], uint8_t type, uint8_t out[16])
{
  memcpy (out, tuid, 16);
  out[0] ^= 0x5a;
  out[1] ^= type;
}

static sim_template *
find_object (sim_sensor *s, uint8_t type, const uint8_t id[16])
{
  uint8_t t[16];

  if (type == DB2_TYPE_TEMPLATE)
    return find_template (s, id);
  derived_id (id, type, t);
  return find_template (s, t);
}

static size_t
identify (sim_sensor *s, const uint8_t *cmd, size_t len, uint8_t *rep)
{
  const sim_template *t;

  s->n_identify++;
  if (s->finger < 0 || (size_t) s->finger >= s->n_tmpl)
    goto no_match;
  t = &s->tmpl[s->finger];
  if (len > 0xd)
    {
      bool asked = false;
      for (size_t off = 0xd; off + 16 <= len; off += 16)
        asked |= memcmp (cmd + off, t->tuid, 16) == 0;
      if (!asked)
        goto no_match;
    }
  memcpy (rep + 2, t->tuid, 16);
  put_le32 (rep + 0x12, 0x24);
  put_le32 (rep + 0x16, 0);
  put_le32 (rep + 0x1a, (uint32_t) t->payload_len);
  put_le32 (rep + 0x1e, s->score);
  memcpy (rep + 0x42, t->payload, t->payload_len);
  return SIM_MATCH_LEN + t->payload_len;

no_match:
  put_le16 (rep, VMK_STATUS_NO_MATCH);
  return 2;
}

static size_t
enroll (sim_sensor *s, const uint8_t *cmd, size_t len, uint8_t *rep)
{
  switch (get_le32 (cmd + 1))
    {
    case ENROLL_SUB_START:
      s->scan = 0;
      s->committed = false;
      return 6;
    case ENROLL_SUB_UPDATE:
      {
        const struct sim_scan *sc = &s->scans[s->scan];
        assert (s->scan < s->n_scans);
        s->scan++;
        memset (rep + 2, 0xc3, 16);
        put_le32 (rep + 0x12, 0x3c);
        rep[0x16 + 2] = sc->progress;
        put_le32 (rep + 0x16 + 0x1c, sc->rejected);
        put_le32 (rep + 0x16 + 0x30, sc->failed);
        return 0x52;
      }
    case ENROLL_SUB_COMMIT:
      {
        sim_template *t = &s->tmpl[s->n_tmpl++];
        assert (s->n_tmpl <= SIM_MAX_TEMPLATES);
        memset (t->tuid, 0xc3, 16);
        t->payload_len = get_le32 (cmd + 9);
        assert (t->payload_len <= sizeof t->payload && 0xd + t->payload_len == len);
        memcpy (t->payload, cmd + 0xd, t->payload_len);
        s->committed = true;
      }
    }
  return 2;
}

static size_t
command (sim_sensor *s, const uint8_t *cmd, size_t len, uint8_t *rep)
{
  sim_template *t;
  size_t n = 0;

  switch (cmd[0])
    {
    case VCSFW_CMD_GET_VERSION:
      rep[10] = 10;
      rep[11] = 1;
      rep[13] = 'A';
      memcpy (rep + 0x12, s->serial, 6);
      rep[0x18] = 1;                     /* ECC pairing */
      rep[0x25] = s->provision;
      return 0x26;

    case VCSFW_CMD_GET_STARTINFO:
      return 0x44;

    case VCSFW_CMD_PAIR:
      /* well-formed, but nobody without the vendor's key can sign the sensor
       * certificate: a host must refuse this */
      s->n_pair++;
      assert (len == 1 + VMK_CERT_SIZE);
      memcpy (rep + 2, cmd + 1, VMK_CERT_SIZE);
      memcpy (rep + 2 + VMK_CERT_SIZE, s->pair.sensor_cert, VMK_CERT_SIZE);
      return 2 + 2 * VMK_CERT_SIZE;

    case VCSFW_CMD_EVENT_CONFIG:
      s->event_mask = get_le32 (cmd + 1);
      return 0x42;

    case VCSFW_CMD_EVENT_READ:
      if (s->event_mask & (1u << VMK_EVENT_FINGER_REMOVED))
        rep[6] = VMK_EVENT_FINGER_REMOVED, n = 1;
      else if ((s->event_mask & (1u << VMK_EVENT_FRAME_READY)) && !s->finger_absent)
        rep[6] = VMK_EVENT_FRAME_READY, n = 1;
      put_le16 (rep + 2, (uint16_t) n);
      return 6 + n * 12;

    case VCSFW_CMD_IDENTIFY_MATCH:
      return identify (s, cmd, len, rep);

    case VCSFW_CMD_ENROLL:
      return enroll (s, cmd, len, rep);

    case VCSFW_CMD_DB2_GET_DB_INFO:
      for (unsigned i = 0; i < 3; i++)   /* users, templates, payloads */
        {
          put_le16 (rep + 2 + 0x14 + i * 6, (uint16_t) s->n_tmpl);
          put_le16 (rep + 2 + 0x18 + i * 6, (uint16_t) (SIM_MAX_TEMPLATES - s->n_tmpl));
        }
      return 0x28;

    case VCSFW_CMD_DB2_GET_OBJECT_LIST:
      if (cmd[1] == DB2_TYPE_PAYLOAD)
        {
          if ((t = find_template (s, cmd + 5)))
            derived_id (t->tuid, DB2_TYPE_PAYLOAD, rep + 4), n = 1;
        }
      else
        for (; n < s->n_tmpl; n++)
          memcpy (rep + 4 + n * 16, s->tmpl[n].tuid, 16);
      put_le16 (rep + 2, (uint16_t) n);
      return 4 + n * 16;

    case VCSFW_CMD_DB2_GET_OBJECT_INFO:
      if (!(t = find_object (s, cmd[1], cmd + 5)))
        break;
      derived_id (t->tuid, DB2_TYPE_USER, rep + 0x14);
      put_le32 (rep + 0x30, (uint32_t) t->payload_len);
      return 0x34;

    case VCSFW_CMD_DB2_GET_OBJECT_DATA:
      if (!(t = find_object (s, cmd[1], cmd + 5)))
        break;
      put_le32 (rep + 4, (uint32_t) t->payload_len);
      memcpy (rep + 8, t->payload, t->payload_len);
      return 8 + t->payload_len;

    case VCSFW_CMD_DB2_DELETE_OBJECT:
      if (!(t = find_object (s, cmd[1], cmd + 5)))
        break;
      memmove (t, t + 1, (size_t) (s->tmpl + --s->n_tmpl - t) * sizeof *t);
      return 4;

    case VCSFW_CMD_DB2_CLEANUP:
      return 8;

    default:                             /* LED, FRAME_ACQ, FRAME_FINISH */
      return 2;
    }
  put_le16 (rep, 0x0301);
  return 2;
}

/* ---- TLS server ------------------------------------------------------------- */

static void
transcript_add (sim_sensor *s, const uint8_t *p, size_t n)
{
  assert (s->transcript_len + n <= sizeof s->transcript);
  memcpy (s->transcript + s->transcript_len, p, n);
  s->transcript_len += n;
}

static void
gcm_aad (uint64_t seq, uint8_t type, size_t len, uint8_t aad[13])
{
  for (int i = 7; i >= 0; i--, seq >>= 8)
    aad[i] = (uint8_t) seq;
  aad[8] = type;
  aad[9] = aad[10] = 0x03;
  put_be16 (aad + 11, (uint16_t) len);
}

static size_t
seal (sim_sensor *s, uint8_t type, const uint8_t *plain, size_t len, uint8_t *out)
{
  uint8_t nonce[12], aad[13];

  out[0] = type;
  out[1] = out[2] = 0x03;
  put_be16 (out + 3, (uint16_t) (len + 24));
  assert (vmk_random (out + 5, 8) == VMK_OK);
  memcpy (nonce, s->keys + 68, 4);
  memcpy (nonce + 4, out + 5, 8);
  gcm_aad (s->wseq++, type, len, aad);
  assert (vmk_aes_gcm_encrypt (s->keys + 32, 32, nonce, aad, 13, plain, len, out + 13,
                               out + 13 + len) == VMK_OK);
  return len + 29;
}

static size_t
unseal (sim_sensor *s, const uint8_t *rec, size_t len, uint8_t *plain)
{
  uint8_t nonce[12], aad[13];
  size_t pl = len - 29;

  assert (len >= 29 && get_be16 (rec + 3) == len - 5);
  memcpy (nonce, s->keys + 64, 4);
  memcpy (nonce + 4, rec + 5, 8);
  gcm_aad (s->rseq++, rec[0], pl, aad);
  assert (vmk_aes_gcm_decrypt (s->keys, 32, nonce, aad, 13, rec + 13, pl, plain,
                               rec + 13 + pl) == VMK_OK);
  return pl;
}

static void
handshake (sim_sensor *s, const uint8_t *p, size_t len)
{
  size_t rl = get_be16 (p + 3);

  assert (rl + 5 <= len);
  if (p[5] == 0x01)                      /* ClientHello */
    {
      uint8_t *o = s->in;

      if (s->reject_pairing)
        {
          memcpy (s->in, "\x15\x03\x03\0\x02\x02\x2a", 7);
          s->in_len = 7;
          return;
        }
      s->transcript_len = 0;
      memcpy (s->randoms, p + 11, 32);
      transcript_add (s, p + 5, rl);
      memcpy (o, "\x16\x03\x03\0\x3d\x02\0\0\x2d\x03\x83", 11);
      assert (vmk_random (s->randoms + 32, 32) == VMK_OK);
      memcpy (o + 11, s->randoms + 32, 32);
      memcpy (o + 43, "\x07TLSpeer\xc0\x2e\0\x0d\0\0\x04\x01\x40\0\0\x0e\0\0\0", 23);
      transcript_add (s, o + 5, 61);
      s->in_len = 66;
      return;
    }

  /* Certificate, ClientKeyExchange, CertificateVerify; CCS; Finished */
  {
    const uint8_t *cke = p + 5 + 412, *fin = p + 5 + rl + 6;
    uint8_t z[32], master[48], hash[32], msg[16], expect[12];

    transcript_add (s, p + 5, rl);
    assert (vmk_ecdh (s->sensor_priv, cke + 5, cke + 37, z) == VMK_OK);
    assert (vmk_prf (true, z, 32, "master secret", s->randoms, 64, master, 48) == VMK_OK);
    assert (vmk_prf (true, master, 48, "key expansion", s->randoms, 64, s->keys, 128) == VMK_OK);
    s->rseq = s->wseq = 0;
    vmk_sha256 (s->transcript, s->transcript_len, hash);
    if (s->impostor)                     /* cannot read it, has to guess */
      memcpy (msg, "\x14\0\0\x0c", 4), s->rseq++;
    else
      assert (unseal (s, fin, 45, msg) == 16);
    assert (vmk_prf (true, master, 48, "client finished", hash, 32, expect, 12) == VMK_OK);
    assert (s->impostor || memcmp (msg + 4, expect, 12) == 0);
    assert (vmk_prf (true, master, 48, "server finished", hash, 32, msg + 4, 12) == VMK_OK);
    memcpy (s->in, "\x14\x03\x03\0\x01\x01", 6);
    s->in_len = 6 + seal (s, 0x16, msg, 16, s->in + 6);
    s->in_session = true;
    s->n_sessions++;
  }
}

/* ---- EP0 transport ------------------------------------------------------------ */

static void
request (sim_sensor *s)
{
  static uint8_t cmd[0x3000], rep[SIM_REPLY_MAX];
  const uint8_t *p = s->out;
  size_t len = s->out_len, rl;

  s->in_len = s->in_off = 0;
  s->pending_error = 0;
  if (len > 4 && memcmp (p, "\x44\0\0\0\x16", 5) == 0)
    {
      s->last_cmd = 0;
      handshake (s, p + 4, len - 4);
      return;
    }
  if (s->in_session && p[0] == 0x15)
    {
      s->in_session = false;
      return;
    }
  if (s->in_session && p[0] != 0x17)
    {
      memcpy (s->in, "\x15\x03\x03\0\x02\x02\x0a", 7);
      s->in_len = 7;
      s->in_session = false;
      return;
    }
  if (s->in_session)
    len = unseal (s, p, len, cmd);
  else
    {
      memcpy (cmd, p, len);
      s->n_clear_cmds++;
    }

  memset (rep, 0, sizeof rep);
  s->last_cmd = cmd[0];
  rl = command (s, cmd, len, rep);
  if (s->plain_hook)
    s->plain_hook (s, cmd[0], rep, &rl);
  if (s->in_session)
    s->in_len = seal (s, 0x17, rep, rl, s->in);
  else
    memcpy (s->in, rep, s->in_len = rl);
  if (s->wire_hook)
    s->wire_hook (s, cmd[0], s->in, &s->in_len);
  if (s->fail_cmd == cmd[0])
    s->pending_error = s->fail_error;
}

int
sim_control (void *user, uint8_t rt, uint8_t req, uint16_t value, uint16_t index,
             uint8_t *data, uint16_t len, size_t *actual, unsigned timeout_ms)
{
  sim_sensor *s = user;
  size_t n;

  (void) index;
  (void) timeout_ms;
  if (rt == 0x40 && req == 0x16)
    {
      if (!(value & 0x4000))
        s->out_len = 0;
      n = len - ((value & 7) ? 8 - (value & 7) : 0);
      assert (s->out_len + n <= sizeof s->out);
      memcpy (s->out + s->out_len, data, n);
      s->out_len += n;
      *actual = len;
      if (!(value & 0x8000))
        request (s);
      return VMK_OK;
    }
  if (rt == 0xc0 && req == 0x17)
    {
      if (s->pending_error)
        {
          /* a timeout is retried three times, keep failing until then */
          int e = s->pending_error;
          if (e != VMK_E_TIMEOUT)
            s->pending_error = 0;
          return e;
        }
      n = s->in_len - s->in_off;
      n = n < len ? n : len;
      memcpy (data, s->in + s->in_off, n);
      s->in_off += n;
      *actual = n;
      return VMK_OK;
    }
  if (rt == 0xc0 && req == VMK_REQ_GET_TLS_STATE)
    {
      s->pending_error = 0;
      data[0] = s->in_session;
      data[1] = 0;
      *actual = 2;
      return VMK_OK;
    }
  return VMK_E_IO;
}

int
sim_intr (void *user, uint8_t *data, size_t len, size_t *actual, unsigned timeout_ms)
{
  sim_sensor *s = user;

  *actual = 0;
  (void) timeout_ms;
  if (s->finger_absent && !(s->event_mask & (1u << VMK_EVENT_FINGER_REMOVED)))
    return VMK_E_TIMEOUT;
  assert (len >= 7);
  memset (data, 0, 7);
  *actual = 7;
  return VMK_OK;
}

vmk_transport
sim_transport (sim_sensor *s)
{
  return (vmk_transport) { .user = s, .control = sim_control, .intr_in = sim_intr };
}
