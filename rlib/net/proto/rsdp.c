/* RLIB - Convenience library for useful things
 * Copyright (C) 2017 Haakon Sporsheim <haakon.sporsheim@gmail.com>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3.0 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library.
 * See the COPYING file at the root of the source repository.
 */

#include "config.h"
#include "../../rstr-private.h"
#include "../../ruri-private.h"
#include "rsdp-private.h"
#include "../rnet-private.h"

#include <rlib/charset/rascii.h>
#include <rlib/data/rptrarray.h>
#include <rlib/data/rstring.h>

#include <rlib/rassert.h>
#include <rlib/rmem.h>

typedef struct {
  rchar * nettype;
  rchar * addrtype;
  rchar * addr;
  ruint ttl;
  ruint addrcount;
} RSdpConn;

typedef struct {
  ruint64 start, stop;
  RPtrArray repeat;   /* Owned rchar* strings (post "r=" content). */
} RSdpTime;

typedef struct {
  ruint64 time;
  rint64 offset;
} RSdpZone;

typedef struct {
  RStrKV kv;
  rchar data[0];
} RSdpAttrib;

struct RSdpMedia {
  RRef ref;

  rchar * type;
  ruint port;
  ruint portcount;
  rchar * proto;

  RPtrArray fmt;

  rchar * info;
  RPtrArray conn;
  RPtrArray bw;
  RSdpAttrib * key;
  RPtrArray attrib;
};

struct RSdpMsg {
  RRef ref;

  rboolean jsep;
  RSdpAttrib * bundle;

  rchar * ver;
  rchar * username;
  rchar * sid;
  rchar * sver;
  rchar * origin_nt;
  rchar * origin_at;
  rchar * origin_addr;
  rchar * name;
  rchar * info;
  RUri * uri;
  RPtrArray email;
  RPtrArray phone;
  RSdpConn conn;
  RPtrArray bw;
  RPtrArray time;
  RPtrArray zone;
  RSdpAttrib * key;
  RPtrArray attrib;
  RPtrArray media;
};

static RSdpResult
r_sdp_set_strs (const RStrReplace * strs, rsize count)
{
  return r_str_replace_all (strs, count) ? R_SDP_OK : R_SDP_OOM;
}

static RSdpResult
r_sdp_set_str (rchar ** dst, const rchar * src, rssize size)
{
  const RStrReplace str = { dst, src, size };
  return r_sdp_set_strs (&str, 1);
}

/* Takes the data, also when there is no memory to keep it. */
static RSdpResult
r_sdp_array_take (RPtrArray * array, rpointer data, RDestroyNotify notify)
{
  if (R_UNLIKELY (r_ptr_array_add (array, data, notify) == R_PTR_ARRAY_INVALID_IDX)) {
    notify (data);
    return R_SDP_OOM;
  }

  return R_SDP_OK;
}

static RSdpResult
r_sdp_conn_set (RSdpConn * conn,
    const rchar * nettype, rssize ntsize,
    const rchar * addrtype, rssize atsize, const rchar * addr, rssize asize,
    ruint ttl, ruint addrcount)
{
  const RStrReplace strs[] = {
    { &conn->nettype,   nettype,  ntsize },
    { &conn->addrtype,  addrtype, atsize },
    { &conn->addr,      addr,     asize  },
  };
  RSdpResult ret;

  if ((ret = r_sdp_set_strs (strs, R_N_ELEMENTS (strs))) == R_SDP_OK) {
    conn->ttl = ttl;
    conn->addrcount = addrcount;
  }

  return ret;
}

static RSdpResult
r_sdp_socket_address_to_str (const RSocketAddress * addr, const rchar ** addrtype, rchar ** str)
{
  if (R_UNLIKELY (addr == NULL)) return R_SDP_INVAL;

  switch (r_socket_address_get_family (addr)) {
    case R_SOCKET_FAMILY_IPV4:
      *addrtype = "IP4";
      *str = r_socket_address_ipv4_to_str (addr, FALSE);
      break;
    case R_SOCKET_FAMILY_IPV6:
      *addrtype = "IP6";
      *str = r_socket_address_ipv6_to_str (addr, FALSE);
      break;
    default:
      return R_SDP_INVAL;
  }

  return *str != NULL ? R_SDP_OK : R_SDP_OOM;
}

static void
r_sdp_msg_free (RSdpMsg * msg)
{
  r_free (msg->ver);
  r_free (msg->username);
  r_free (msg->sid);
  r_free (msg->sver);
  r_free (msg->origin_nt);
  r_free (msg->origin_at);
  r_free (msg->origin_addr);
  r_free (msg->name);
  r_free (msg->info);
  if (msg->uri != NULL)
    r_uri_unref (msg->uri);
  r_ptr_array_clear (&msg->email);
  r_ptr_array_clear (&msg->phone);
  r_free (msg->conn.nettype);
  r_free (msg->conn.addrtype);
  r_free (msg->conn.addr);
  r_ptr_array_clear (&msg->bw);
  r_ptr_array_clear (&msg->time);
  r_ptr_array_clear (&msg->zone);
  r_free (msg->key);
  r_ptr_array_clear (&msg->attrib);
  r_ptr_array_clear (&msg->media);
  r_free (msg);
}

RSdpMsg *
r_sdp_msg_new (void)
{
  RSdpMsg * ret;

  if ((ret = r_mem_new0 (RSdpMsg)) != NULL) {
    r_ref_init (ret, r_sdp_msg_free);

    r_ptr_array_init (&ret->email);
    r_ptr_array_init (&ret->phone);
    r_ptr_array_init (&ret->bw);
    r_ptr_array_init (&ret->time);
    r_ptr_array_init (&ret->zone);
    r_ptr_array_init (&ret->attrib);
    r_ptr_array_init (&ret->media);
  }

  return ret;
}

RSdpMsg *
r_sdp_msg_new_jsep (ruint64 sessid, ruint sessver)
{
  RSdpMsg * ret;

  if ((ret = r_sdp_msg_new ()) != NULL) {
    ret->jsep = TRUE;
    ret->sid = r_strprintf ("%"RUINT64_FMT, sessid);
    ret->sver = r_strprintf ("%u", sessver);
    if (R_UNLIKELY (ret->sid == NULL || ret->sver == NULL ||
          r_sdp_msg_add_time (ret, 0, 0) != R_SDP_OK)) {
      r_sdp_msg_unref (ret);
      ret = NULL;
    }
  }

  return ret;
}

static RSdpMedia *
r_sdp_media_new_from_media_buf (const RSdpMediaBuf * buf)
{
  RSdpMedia * ret;
  rboolean oom = FALSE;
  rsize i;

  if (R_UNLIKELY ((ret = r_sdp_media_new_full (buf->type.str, buf->type.size,
            buf->port, buf->portcount, buf->proto.str, buf->proto.size)) == NULL))
    return NULL;

  for (i = 0; i < buf->fmtcount; i++)
    oom |= r_sdp_media_add_fmt (ret, buf->fmt[i].str, buf->fmt[i].size) == R_SDP_OOM;
  oom |= r_sdp_media_set_media_info (ret, buf->info.str, buf->info.size) == R_SDP_OOM;
  for (i = 0; i < buf->ccount; i++) {
    oom |= r_sdp_media_add_connection_full (ret,
        buf->conn[i].nettype.str,  buf->conn[i].nettype.size,
        buf->conn[i].addrtype.str, buf->conn[i].addrtype.size,
        buf->conn[i].addr.str,     buf->conn[i].addr.size,
        buf->conn[i].ttl, buf->conn[i].addrcount) == R_SDP_OOM;
  }
  for (i = 0; i < buf->bcount; i++) {
    oom |= r_sdp_media_add_bandwidth (ret, buf->bw[i].key.str, buf->bw[i].key.size,
        r_sdp_media_buf_bandwidth_raw (buf, i)) == R_SDP_OOM;
  }
  oom |= r_sdp_media_set_key (ret, buf->key.key.str, buf->key.key.size,
      buf->key.val.str, buf->key.val.size) == R_SDP_OOM;
  for (i = 0; i < buf->acount; i++) {
    oom |= r_sdp_media_add_attribute (ret,
        buf->attrib[i].key.str, buf->attrib[i].key.size,
        buf->attrib[i].val.str, buf->attrib[i].val.size) == R_SDP_OOM;
  }

  if (R_UNLIKELY (oom)) {
    r_sdp_media_unref (ret);
    ret = NULL;
  }

  return ret;
}

/* What there was no memory for is an error, but what isn't valid is only left out. */
RSdpMsg *
r_sdp_msg_new_from_sdp_buffer (const RSdpBuf * buf)
{
  RSdpMsg * ret;
  rboolean oom = FALSE;
  RUri * uri;
  rsize i, j;

  if (R_UNLIKELY ((ret = r_sdp_msg_new ()) == NULL))
    return NULL;

  oom |= r_sdp_msg_set_version (ret, buf->ver.str, buf->ver.size) == R_SDP_OOM;
  oom |= r_sdp_msg_set_originator (ret,
      buf->orig.username.str, buf->orig.username.size,
      buf->orig.sess_id.str, buf->orig.sess_id.size,
      buf->orig.sess_version.str, buf->orig.sess_version.size,
      buf->orig.nettype.str, buf->orig.nettype.size,
      buf->orig.addrtype.str, buf->orig.addrtype.size,
      buf->orig.addr.str, buf->orig.addr.size) == R_SDP_OOM;
  oom |= r_sdp_msg_set_session_name (ret,
      buf->session_name.str, buf->session_name.size) == R_SDP_OOM;
  oom |= r_sdp_msg_set_session_info (ret,
      buf->session_info.str, buf->session_info.size) == R_SDP_OOM;
  if (buf->uri.str != NULL) {
    if ((uri = r_uri_new_escaped_full (buf->uri.str, buf->uri.size, &oom)) != NULL) {
      r_sdp_msg_set_uri (ret, uri);
      r_uri_unref (uri);
    }
  }
  for (i = 0; i < buf->ecount; i++)
    oom |= r_sdp_msg_add_email (ret, buf->email[i].str, buf->email[i].size) == R_SDP_OOM;
  for (i = 0; i < buf->pcount; i++)
    oom |= r_sdp_msg_add_phone (ret, buf->phone[i].str, buf->phone[i].size) == R_SDP_OOM;
  if (buf->conn.addrcount > 0) {
    oom |= r_sdp_msg_set_connection_full (ret,
        buf->conn.nettype.str, buf->conn.nettype.size,
        buf->conn.addrtype.str, buf->conn.addrtype.size,
        buf->conn.addr.str, buf->conn.addr.size,
        buf->conn.ttl, buf->conn.addrcount) == R_SDP_OOM;
  }
  for (i = 0; i < buf->bcount; i++) {
    oom |= r_sdp_msg_add_bandwidth (ret, buf->bw[i].key.str, buf->bw[i].key.size,
        r_sdp_buf_bandwidth_raw (buf, i)) == R_SDP_OOM;
  }
  for (i = 0; i < buf->tcount; i++) {
    oom |= r_sdp_msg_add_time (ret,
        r_str_to_uint_size (buf->time[i].start.str, (rssize) buf->time[i].start.size, NULL, 10, NULL),
        r_str_to_uint_size (buf->time[i].stop.str, (rssize) buf->time[i].stop.size, NULL, 10, NULL)) == R_SDP_OOM;
    for (j = 0; j < buf->time[i].rcount; j++) {
      oom |= r_sdp_msg_add_time_repeat (ret, i, buf->time[i].repeat[j].str,
          (rssize) buf->time[i].repeat[j].size) == R_SDP_OOM;
    }
  }
  for (i = 0; i < buf->zcount; i++) {
    oom |= r_sdp_msg_add_time_zone (ret, r_sdp_buf_zone_time_uint (buf, i),
        r_str_to_int64_size (buf->zone[i].val.str, (rssize) buf->zone[i].val.size, NULL, 10, NULL)) == R_SDP_OOM;
  }
  oom |= r_sdp_msg_set_key (ret, buf->key.key.str, buf->key.key.size,
      buf->key.val.str, buf->key.val.size) == R_SDP_OOM;
  for (i = 0; i < buf->acount; i++) {
    oom |= r_sdp_msg_add_attribute (ret,
        buf->attrib[i].key.str, buf->attrib[i].key.size,
        buf->attrib[i].val.str, buf->attrib[i].val.size) == R_SDP_OOM;
  }
  for (i = 0; i < buf->mcount; i++) {
    RSdpMedia * media;

    if (R_LIKELY ((media = r_sdp_media_new_from_media_buf (&buf->media[i])) != NULL)) {
      oom |= r_sdp_msg_add_media (ret, media) == R_SDP_OOM;
      r_sdp_media_unref (media);
    } else {
      oom = TRUE;
    }
  }

  if (R_UNLIKELY (oom)) {
    r_sdp_msg_unref (ret);
    ret = NULL;
  }

  return ret;
}

typedef struct {
  RString * str;
  rboolean oom;
} RSdpWriter;

static void r_sdp_writer_add (RSdpWriter * w, const rchar * fmt, ...) R_ATTR_PRINTF (2, 3);

/* Never adds an empty text, so nothing added is out of memory. */
static void
r_sdp_writer_add (RSdpWriter * w, const rchar * fmt, ...)
{
  va_list args;

  va_start (args, fmt);
  if (R_UNLIKELY (r_string_append_vprintf (w->str, fmt, args) == 0))
    w->oom = TRUE;
  va_end (args);
}

static void
r_sdp_writer_add_all (RSdpWriter * w, const RPtrArray * array, RFunc func)
{
  rsize i;

  for (i = 0; i < r_ptr_array_size (array); i++)
    func ((rpointer) r_ptr_array_get_const (array, i), w);
}

static void
_r_sdp_msg_add_e_line (rpointer data, rpointer user)
{
  r_sdp_writer_add (user, "e=%s\r\n", (rchar *)data);
}

static void
_r_sdp_msg_add_p_line (rpointer data, rpointer user)
{
  r_sdp_writer_add (user, "p=%s\r\n", (rchar *)data);
}

static void
_r_sdp_msg_add_netaddr (RSdpWriter * w, const rchar * nettype,
    const rchar * addrtype, const rchar * addr, const rchar * def)
{
  if (addr != NULL)
    r_sdp_writer_add (w, "%s %s %s", nettype, addrtype, addr);
  else
    r_sdp_writer_add (w, "%s", def);
}

static void
_r_sdp_msg_add_c_line (rpointer data, rpointer user)
{
  const RSdpConn * c = data;

  r_sdp_writer_add (user, "c=");
  _r_sdp_msg_add_netaddr (user, c->nettype, c->addrtype, c->addr,
      "IN IP4 0.0.0.0");
  if (c->addr != NULL && c->addrtype != NULL) {
    /* Without the TTL the number of addresses would be taken for it */
    if ((c->ttl > 0 || c->addrcount > 1) && r_strcasecmp (c->addrtype, "IP4") == 0)
      r_sdp_writer_add (user, "/%u", c->ttl);
    if (c->addrcount > 1)
      r_sdp_writer_add (user, "/%u", c->addrcount);
  }
  r_sdp_writer_add (user, "\r\n");
}

static void
_r_sdp_msg_add_b_line (rpointer data, rpointer user)
{
  r_sdp_writer_add (user, "b=%s\r\n", ((const RSdpAttrib *)data)->data);
}

static void
_r_sdp_msg_add_k_line (rpointer data, rpointer user)
{
  r_sdp_writer_add (user, "k=%s\r\n", ((const RSdpAttrib *)data)->data);
}

static void
_r_sdp_msg_add_r_line (rpointer data, rpointer user)
{
  r_sdp_writer_add (user, "r=%s\r\n", (const rchar *) data);
}

static void
_r_sdp_msg_add_t_line (rpointer data, rpointer user)
{
  const RSdpTime * t = data;
  r_sdp_writer_add (user, "t=%"RUINT64_FMT" %"RUINT64_FMT"\r\n",
      t->start, t->stop);
  r_sdp_writer_add_all (user, &t->repeat, _r_sdp_msg_add_r_line);
}

static void
_r_sdp_msg_add_z_line (rpointer data, rpointer user)
{
  const RSdpZone * z = data;
  r_sdp_writer_add (user, "z=%"RUINT64_FMT" %"RINT64_FMT"\r\n",
      z->time, z->offset);
}

static void
_r_sdp_msg_add_a_line (rpointer data, rpointer user)
{
  r_sdp_writer_add (user, "a=%s\r\n", ((const RSdpAttrib *)data)->data);
}

static void
_r_sdp_media_add_fmt (rpointer data, rpointer user)
{
  r_sdp_writer_add (user, " %s", (rchar *)data);
}

static void
_r_sdp_msg_add_m_line (rpointer data, rpointer user)
{
  const RSdpMedia * m = data;
  if (m->portcount <= 1)
    r_sdp_writer_add (user, "m=%s %u %s", m->type, m->port, m->proto);
  else
    r_sdp_writer_add (user, "m=%s %u/%u %s", m->type, m->port, m->portcount, m->proto);
  r_sdp_writer_add_all (user, &m->fmt, _r_sdp_media_add_fmt);
  r_sdp_writer_add (user, "\r\n");

  /* i= */
  if (m->info != NULL)
    r_sdp_writer_add (user, "i=%s\r\n", m->info);

  /* c= */
  r_sdp_writer_add_all (user, &m->conn, _r_sdp_msg_add_c_line);
  /* b= */
  r_sdp_writer_add_all (user, &m->bw, _r_sdp_msg_add_b_line);
  /* k= */
  if (m->key != NULL)
    _r_sdp_msg_add_k_line (m->key, user);
  /* a= */
  r_sdp_writer_add_all (user, &m->attrib, _r_sdp_msg_add_a_line);
}

RBuffer *
r_sdp_msg_to_buffer (const RSdpMsg * msg)
{
  RSdpWriter w = { NULL, FALSE };
  RBuffer * ret;
  RMem * mem;
  rsize alloc, size;

  if (R_UNLIKELY ((w.str = r_string_new_sized (4096)) == NULL))
    return NULL;

  /* v= */
  if (msg->ver != NULL)
    r_sdp_writer_add (&w, "v=%s\r\n", msg->ver);
  else
    r_sdp_writer_add (&w, "v=0\r\n");

  /* o= */
  r_sdp_writer_add (&w, "o=%s %s %s ",
      (msg->username != NULL) ? msg->username : "-",
      (msg->sid != NULL)      ? msg->sid      : "0", /* FIXME: default? */
      (msg->sver != NULL)     ? msg->sver     : "0");
  _r_sdp_msg_add_netaddr (&w, msg->origin_nt, msg->origin_at, msg->origin_addr,
      "IN IP4 127.0.0.1");
  r_sdp_writer_add (&w, "\r\n");

  /* s= */
  if (msg->name != NULL)
    r_sdp_writer_add (&w, "s=%s\r\n", msg->name);
  else
    r_sdp_writer_add (&w, "s=-\r\n");

  /* i= */
  if (msg->info != NULL)
    r_sdp_writer_add (&w, "i=%s\r\n", msg->info);

  /* u= */
  if (msg->uri != NULL) {
    rsize size;
    const rchar * u = r_uri_get_escaped_ptr (msg->uri, &size);

    r_sdp_writer_add (&w, "u=%.*s\r\n", (int) size, u);
  }

  /* e= */
  r_sdp_writer_add_all (&w, &msg->email, _r_sdp_msg_add_e_line);
  /* p= */
  r_sdp_writer_add_all (&w, &msg->phone, _r_sdp_msg_add_p_line);
  /* c= */
  if (msg->conn.addrcount > 0)
    _r_sdp_msg_add_c_line ((rpointer)&msg->conn, &w);
  /* b= */
  r_sdp_writer_add_all (&w, &msg->bw, _r_sdp_msg_add_b_line);
  /* t= */
  r_sdp_writer_add_all (&w, &msg->time, _r_sdp_msg_add_t_line);
  /* z= */
  r_sdp_writer_add_all (&w, &msg->zone, _r_sdp_msg_add_z_line);
  /* k= */
  if (msg->key != NULL)
    _r_sdp_msg_add_k_line (msg->key, &w);
  /* a= */
  r_sdp_writer_add_all (&w, &msg->attrib, _r_sdp_msg_add_a_line);
  /* m= */
  r_sdp_writer_add_all (&w, &msg->media, _r_sdp_msg_add_m_line);

  if (R_UNLIKELY (w.oom)) {
    r_string_free (w.str);
    return NULL;
  }

  size = r_string_length (w.str);
  alloc = r_string_alloc_size (w.str);
  if (R_UNLIKELY ((mem = r_mem_new_take (R_MEM_FLAG_NONE,
            r_string_free_keep (w.str), alloc, size, 0)) == NULL))
    return NULL;

  if ((ret = r_buffer_new ()) != NULL && R_UNLIKELY (!r_buffer_mem_append (ret, mem))) {
    r_buffer_unref (ret);
    ret = NULL;
  }
  r_mem_unref (mem);

  return ret;
}

RSdpResult
r_sdp_msg_set_version (RSdpMsg * msg, const rchar * ver, rssize size)
{
  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;

  return r_sdp_set_str (&msg->ver, ver, size);
}

RSdpResult
r_sdp_msg_set_originator (RSdpMsg * msg,
    const rchar * username, rssize usize,
    const rchar * sid, rssize sidsize, const rchar * sver, rssize sversize,
    const rchar * nettype, rssize ntsize,
    const rchar * addrtype, rssize atsize, const rchar * addr, rssize asize)
{
  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (addr != NULL && (nettype == NULL || addrtype == NULL))) return R_SDP_INVAL;

  {
    const RStrReplace strs[] = {
      { &msg->username,     username, usize    },
      { &msg->sid,          sid,      sidsize  },
      { &msg->sver,         sver,     sversize },
      { &msg->origin_nt,    nettype,  ntsize   },
      { &msg->origin_at,    addrtype, atsize   },
      { &msg->origin_addr,  addr,     asize    },
    };

    return r_sdp_set_strs (strs, R_N_ELEMENTS (strs));
  }
}

RSdpResult
r_sdp_msg_set_session_name (RSdpMsg * msg,
    const rchar * name, rssize size)
{
  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;

  return r_sdp_set_str (&msg->name, name, size);
}

RSdpResult
r_sdp_msg_set_session_info (RSdpMsg * msg,
    const rchar * info, rssize size)
{
  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;

  return r_sdp_set_str (&msg->info, info, size);
}

RSdpResult
r_sdp_msg_set_uri (RSdpMsg * msg, RUri * uri)
{
  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;

  if (msg->uri != NULL)
    r_uri_unref (msg->uri);
  if (uri != NULL)
    r_uri_ref (uri);
  msg->uri = uri;
  return R_SDP_OK;
}

RSdpResult
r_sdp_msg_add_email (RSdpMsg * msg, const rchar * email, rssize size)
{
  rchar * e;

  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (email == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (size == 0)) return R_SDP_INVAL;
  if (R_UNLIKELY (email[0] == 0)) return R_SDP_INVAL;

  if (R_UNLIKELY ((e = r_strdup_size (email, size)) == NULL))
    return R_SDP_OOM;

  return r_sdp_array_take (&msg->email, e, r_free);
}

RSdpResult
r_sdp_msg_add_phone (RSdpMsg * msg, const rchar * phone, rssize size)
{
  rchar * p;

  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (phone == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (size == 0)) return R_SDP_INVAL;
  if (R_UNLIKELY (phone[0] == 0)) return R_SDP_INVAL;

  if (R_UNLIKELY ((p = r_strdup_size (phone, size)) == NULL))
    return R_SDP_OOM;

  return r_sdp_array_take (&msg->phone, p, r_free);
}

RSdpResult
r_sdp_msg_clear_connection (RSdpMsg * msg, rboolean def)
{
  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;

  r_free (msg->conn.nettype);
  r_free (msg->conn.addrtype);
  r_free (msg->conn.addr);
  r_memclear (&msg->conn, sizeof (RSdpConn));
  msg->conn.addrcount = def ? 1 : 0;
  return R_SDP_OK;
}

RSdpResult
r_sdp_msg_set_connection_addr (RSdpMsg * msg,
    const RSocketAddress * addr, ruint ttl, ruint addrcount)
{
  RSdpResult ret;
  const rchar * addrtype;
  rchar * addrstr;

  if ((ret = r_sdp_socket_address_to_str (addr, &addrtype, &addrstr)) == R_SDP_OK) {
    ret = r_sdp_msg_set_connection_full (msg, R_STR_WITH_SIZE_ARGS ("IN"),
        addrtype, -1, addrstr, -1, ttl, addrcount);
    r_free (addrstr);
  }

  return ret;
}

RSdpResult
r_sdp_msg_set_connection_full (RSdpMsg * msg,
    const rchar * nettype, rssize ntsize,
    const rchar * addrtype, rssize atsize, const rchar * addr, rssize asize,
    ruint ttl, ruint addrcount)
{
  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (nettype == NULL || addrtype == NULL || addr == NULL)) return R_SDP_INVAL;

  return r_sdp_conn_set (&msg->conn, nettype, ntsize, addrtype, atsize, addr, asize,
      ttl, addrcount);
}

static RSdpAttrib *
r_sdp_attrib_new (const rchar * key, rssize ksize,
    const rchar * value, rssize vsize)
{
  RSdpAttrib * ret;

  if (ksize < 0) ksize = (rssize)r_strlen (key);
  if (value == NULL)
    vsize = 0;
  else if (vsize < 0)
    vsize = (rssize)r_strlen (value);

  if  ((ret = r_malloc (sizeof (RSdpAttrib) + ksize + 1 + vsize + 1)) != NULL) {
    rsize bufsize = (rsize)ksize + (rsize)vsize + 2;
    if (vsize > 0) {
      r_snprintf (ret->data, bufsize, "%.*s:%.*s", (int)ksize, key, (int)vsize, value);
      ret->kv.val.str = ret->data + ksize + 1;
      ret->kv.val.size = vsize;
    } else {
      r_snprintf (ret->data, bufsize, "%.*s", (int)ksize, key);
      r_memclear (&ret->kv.val, sizeof (RStrChunk));
    }
    ret->kv.key.str = ret->data;
    ret->kv.key.size = ksize;
  }

  return ret;
}

RSdpResult
r_sdp_msg_add_bandwidth (RSdpMsg * msg,
    const rchar * type, rssize tsize, ruint kbps)
{
  rchar * v;
  RSdpAttrib * bw;

  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (type == NULL)) return R_SDP_INVAL;

  if (R_UNLIKELY ((v = r_strprintf ("%u", kbps)) == NULL))
    return R_SDP_OOM;

  bw = r_sdp_attrib_new (type, tsize, v, -1);
  r_free (v);
  if (R_UNLIKELY (bw == NULL))
    return R_SDP_OOM;

  return r_sdp_array_take (&msg->bw, bw, r_free);
}

static void
r_sdp_time_free (rpointer data)
{
  r_ptr_array_clear (&((RSdpTime *)data)->repeat);
  r_free (data);
}

RSdpResult
r_sdp_msg_add_time (RSdpMsg * msg, ruint64 start, ruint64 stop)
{
  RSdpTime * t;

  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY ((t = r_mem_new (RSdpTime)) == NULL))
    return R_SDP_OOM;

  t->start = start;
  t->stop = stop;
  r_ptr_array_init (&t->repeat);

  return r_sdp_array_take (&msg->time, t, r_sdp_time_free);
}

RSdpResult
r_sdp_msg_add_time_repeat (RSdpMsg * msg, rsize timeidx,
    const rchar * repeat, rssize size)
{
  RSdpTime * t;
  rchar * dup;

  if (R_UNLIKELY (msg == NULL || repeat == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (timeidx >= r_ptr_array_size (&msg->time))) return R_SDP_INVAL;

  if (size < 0)
    dup = r_strdup (repeat);
  else
    dup = r_strndup (repeat, (rsize) size);
  if (R_UNLIKELY (dup == NULL))
    return R_SDP_OOM;

  t = r_ptr_array_get (&msg->time, timeidx);
  return r_sdp_array_take (&t->repeat, dup, r_free);
}

RSdpResult
r_sdp_msg_add_time_zone (RSdpMsg * msg, ruint64 time, rint64 offset)
{
  RSdpZone * z;

  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY ((z = r_mem_new (RSdpZone)) == NULL))
    return R_SDP_OOM;

  z->time = time;
  z->offset = offset;
  return r_sdp_array_take (&msg->zone, z, r_free);
}

RSdpResult
r_sdp_msg_set_key (RSdpMsg * msg,
    const rchar * method, rssize msize, const rchar * data, rssize size)
{
  RSdpAttrib * key;

  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;

  if (method != NULL) {
    if (R_UNLIKELY ((key = r_sdp_attrib_new (method, msize, data, size)) == NULL))
      return R_SDP_OOM;
  } else {
    key = NULL;
  }

  if (msg->key != NULL)
    r_free (msg->key);
  msg->key = key;
  return R_SDP_OK;
}

RSdpResult
r_sdp_msg_add_attribute (RSdpMsg * msg,
    const rchar * key, rssize ksize, const rchar * value, rssize vsize)
{
  RSdpAttrib * a;

  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (key == NULL)) return R_SDP_INVAL;
  if (ksize < 0) ksize = (rssize)r_strlen (key);
  if (R_UNLIKELY (ksize == 0)) return R_SDP_INVAL;

  if (R_UNLIKELY ((a = r_sdp_attrib_new (key, ksize, value, vsize)) == NULL))
    return R_SDP_OOM;

  return r_sdp_array_take (&msg->attrib, a, r_free);
}

static const RSdpAttrib *
r_sdp_media_find_attribute (const RSdpMedia * media, const rchar * key, rssize ksize)
{
  rsize i;

  for (i = 0; i < r_ptr_array_size (&media->attrib); i++) {
    const RSdpAttrib * a = r_ptr_array_get_const (&media->attrib, i);

    if (r_str_kv_is_key (&a->kv, key, ksize))
      return a;
  }

  return NULL;
}

static void
_r_sdp_aggreagate_bundle (rpointer data, rpointer user)
{
  const RSdpAttrib * mid;

  if ((mid = r_sdp_media_find_attribute (data, R_STR_WITH_SIZE_ARGS ("mid"))) != NULL &&
      mid->kv.val.str != NULL)
    r_sdp_writer_add (user, " %.*s", (int) mid->kv.val.size, mid->kv.val.str);
}

static RSdpResult
r_sdp_msg_update_bundle (RSdpMsg * msg)
{
  RSdpWriter w = { NULL, FALSE };
  RSdpAttrib * a = NULL;
  rchar * val;

  if (R_UNLIKELY ((w.str = r_string_new_sized (64)) == NULL))
    return R_SDP_OOM;

  r_sdp_writer_add (&w, "BUNDLE");
  r_sdp_writer_add_all (&w, &msg->media, _r_sdp_aggreagate_bundle);
  val = r_string_free_keep (w.str);
  if (R_LIKELY (!w.oom))
    a = r_sdp_attrib_new (R_STR_WITH_SIZE_ARGS ("group"), val, -1);
  r_free (val);
  if (R_UNLIKELY (a == NULL))
    return R_SDP_OOM;

  if (msg->bundle != NULL) {
    r_ptr_array_update_idx (&msg->attrib,
        r_ptr_array_find (&msg->attrib, msg->bundle), a, r_free);
  } else if (R_UNLIKELY (r_sdp_array_take (&msg->attrib, a, r_free) != R_SDP_OK)) {
    return R_SDP_OOM;
  }
  msg->bundle = a;

  return R_SDP_OK;
}

RSdpResult
r_sdp_msg_add_media (RSdpMsg * msg, RSdpMedia * media)
{
  RSdpResult ret;

  if (R_UNLIKELY (msg == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (media->type == NULL || media->proto == NULL)) return R_SDP_INVAL;

  if ((ret = r_sdp_array_take (&msg->media,
          r_sdp_media_ref (media), r_sdp_media_unref)) == R_SDP_OK && msg->jsep) {
    if (R_UNLIKELY ((ret = r_sdp_msg_update_bundle (msg)) != R_SDP_OK))
      r_ptr_array_remove_idx (&msg->media, r_ptr_array_size (&msg->media) - 1);
  }

  return ret;
}

static void
r_sdp_conn_free (rpointer data)
{
  RSdpConn * conn = data;

  r_free (conn->nettype);
  r_free (conn->addrtype);
  r_free (conn->addr);
  r_free (data);
}

static void
r_sdp_media_free (RSdpMedia * media)
{
  r_free (media->type);
  r_free (media->proto);
  r_ptr_array_clear (&media->fmt);
  r_free (media->info);
  r_ptr_array_clear (&media->conn);
  r_ptr_array_clear (&media->bw);
  r_free (media->key);
  r_ptr_array_clear (&media->attrib);
  r_free (media);
}

RSdpMedia *
r_sdp_media_new (void)
{
  RSdpMedia * ret;

  if ((ret = r_mem_new0 (RSdpMedia)) != NULL) {
    r_ref_init (ret, r_sdp_media_free);
    r_ptr_array_init (&ret->fmt);
    r_ptr_array_init (&ret->conn);
    r_ptr_array_init (&ret->bw);
    r_ptr_array_init (&ret->attrib);
  }

  return ret;
}

RSdpMedia *
r_sdp_media_new_jsep_dtls (const rchar * type, rssize tsize,
    const rchar * mid, rssize msize, RSdpMediaDirection md)
{
  RSdpMedia * ret;
  RSdpConn * conn;
  const rchar * dir;

  switch (md) {
    case R_SDP_MD_INACTIVE:
      dir = "inactive";
      break;
    case R_SDP_MD_SENDONLY:
      dir = "sendonly";
      break;
    case R_SDP_MD_RECVONLY:
      dir = "recvonly";
      break;
    case R_SDP_MD_SENDRECV:
      dir = "sendrecv";
      break;
    default:
      r_assert_not_reached ();
      return NULL;
  }

  if (R_UNLIKELY ((ret = r_sdp_media_new_full (type, tsize, 9, 1,
            "UDP/TLS/RTP/SAVPF", -1)) == NULL))
    return NULL;

  if (R_UNLIKELY ((conn = r_mem_new0 (RSdpConn)) == NULL ||
        r_sdp_array_take (&ret->conn, conn, r_sdp_conn_free) != R_SDP_OK ||
        r_sdp_media_add_attribute (ret, R_STR_WITH_SIZE_ARGS ("rtcp"),
          R_STR_WITH_SIZE_ARGS ("9 IN IP4 0.0.0.0")) != R_SDP_OK ||
        r_sdp_media_add_attribute (ret, R_STR_WITH_SIZE_ARGS ("mid"), mid, msize) != R_SDP_OK ||
        r_sdp_media_add_attribute (ret, R_STR_WITH_SIZE_ARGS ("rtcp-mux"), NULL, 0) != R_SDP_OK ||
        r_sdp_media_add_attribute (ret, dir, -1, NULL, 0) != R_SDP_OK)) {
    r_sdp_media_unref (ret);
    ret = NULL;
  }

  return ret;
}

RSdpMedia *
r_sdp_media_new_full (const rchar * type, rssize tsize,
    ruint port, ruint portcount, const rchar * proto, rssize psize)
{
  RSdpMedia * ret;

  if (R_UNLIKELY (type == NULL || proto == NULL)) return NULL;

  if ((ret = r_sdp_media_new ()) != NULL) {
    ret->port = port;
    ret->portcount = portcount;
    if (R_UNLIKELY (r_sdp_set_str (&ret->type, type, tsize) != R_SDP_OK ||
          r_sdp_set_str (&ret->proto, proto, psize) != R_SDP_OK)) {
      r_sdp_media_unref (ret);
      ret = NULL;
    }
  }

  return ret;
}

rchar *
r_sdp_media_get_attribute (const RSdpMedia * media,
    const rchar * key, rssize ksize)
{
  const RSdpAttrib * a = r_sdp_media_find_attribute (media, key, ksize);

  return a != NULL ? r_str_kv_dup_value (&a->kv) : NULL;
}

RSdpResult
r_sdp_media_add_rtp_fmt (RSdpMedia * media,
    RRTPPayloadType pt, const rchar * enc, rssize esize,
    ruint rate, ruint params)
{
  RSdpResult ret;
  rchar * fmt, * v = NULL;

  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (pt > R_RTP_PT_DYNAMIC_LAST)) return R_SDP_INVAL;

  if (R_UNLIKELY ((fmt = r_strprintf ("%"RUINT8_FMT, (ruint8)pt)) == NULL))
    return R_SDP_OOM;

  if (enc != NULL) {
    if (esize < 0)
      esize = (rssize)r_strlen (enc);
    if (params > 1)
      v = r_strprintf ("%s %.*s/%u/%u", fmt, (int)esize, enc, rate, params);
    else
      v = r_strprintf ("%s %.*s/%u", fmt, (int)esize, enc, rate);

    if (R_UNLIKELY (v == NULL)) {
      r_free (fmt);
      return R_SDP_OOM;
    }
  }

  if ((ret = r_sdp_array_take (&media->fmt, fmt, r_free)) == R_SDP_OK && v != NULL) {
    if (R_UNLIKELY ((ret = r_sdp_media_add_attribute (media,
              R_STR_WITH_SIZE_ARGS ("rtpmap"), v, -1)) != R_SDP_OK))
      r_ptr_array_remove_idx (&media->fmt, r_ptr_array_size (&media->fmt) - 1);
  }
  r_free (v);

  return ret;
}

RSdpResult
r_sdp_media_add_fmt (RSdpMedia * media, const rchar * fmt, rssize size)
{
  rchar * dup;

  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (fmt == NULL)) return R_SDP_INVAL;

  if (R_UNLIKELY ((dup = r_strdup_size (fmt, size)) == NULL))
    return R_SDP_OOM;

  return r_sdp_array_take (&media->fmt, dup, r_free);
}

RSdpResult
r_sdp_media_add_connection_addr (RSdpMedia * media,
    RSocketAddress * addr, ruint ttl, ruint addrcount)
{
  RSdpResult ret;
  const rchar * addrtype;
  rchar * addrstr;

  if ((ret = r_sdp_socket_address_to_str (addr, &addrtype, &addrstr)) == R_SDP_OK) {
    ret = r_sdp_media_add_connection_full (media, R_STR_WITH_SIZE_ARGS ("IN"),
        addrtype, -1, addrstr, -1, ttl, addrcount);
    r_free (addrstr);
  }

  return ret;
}

RSdpResult
r_sdp_media_add_connection_full (RSdpMedia * media,
    const rchar * nettype, rssize ntsize,
    const rchar * addrtype, rssize atsize, const rchar * addr, rssize asize,
    ruint ttl, ruint addrcount)
{
  RSdpConn * conn;

  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (nettype == NULL || addrtype == NULL || addr == NULL)) return R_SDP_INVAL;

  if (R_UNLIKELY ((conn = r_mem_new0 (RSdpConn)) == NULL))
    return R_SDP_OOM;

  if (R_UNLIKELY (r_sdp_conn_set (conn, nettype, ntsize, addrtype, atsize, addr, asize,
          ttl, addrcount) != R_SDP_OK)) {
    r_free (conn);
    return R_SDP_OOM;
  }

  return r_sdp_array_take (&media->conn, conn, r_sdp_conn_free);
}

RSdpResult
r_sdp_media_set_media_info (RSdpMedia * media,
    const rchar * info, rssize size)
{
  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;

  return r_sdp_set_str (&media->info, info, size);
}

RSdpResult
r_sdp_media_add_bandwidth (RSdpMedia * media,
    const rchar * type, rssize tsize, ruint kbps)
{
  rchar * v;
  RSdpAttrib * bw;

  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (type == NULL)) return R_SDP_INVAL;

  if (R_UNLIKELY ((v = r_strprintf ("%u", kbps)) == NULL))
    return R_SDP_OOM;

  bw = r_sdp_attrib_new (type, tsize, v, -1);
  r_free (v);
  if (R_UNLIKELY (bw == NULL))
    return R_SDP_OOM;

  return r_sdp_array_take (&media->bw, bw, r_free);
}

RSdpResult
r_sdp_media_set_key (RSdpMedia * media,
    const rchar * method, rssize msize, const rchar * data, rssize size)
{
  RSdpAttrib * key;

  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;

  if (method != NULL) {
    if (R_UNLIKELY ((key = r_sdp_attrib_new (method, msize, data, size)) == NULL))
      return R_SDP_OOM;
  } else {
    key = NULL;
  }

  if (media->key != NULL)
    r_free (media->key);
  media->key = key;
  return R_SDP_OK;
}

RSdpResult
r_sdp_media_add_attribute (RSdpMedia * media,
    const rchar * key, rssize ksize, const rchar * value, rssize vsize)
{
  RSdpAttrib * a;

  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (key == NULL)) return R_SDP_INVAL;
  if (ksize < 0) ksize = r_strlen (key);
  if (R_UNLIKELY (ksize == 0)) return R_SDP_INVAL;

  if (R_UNLIKELY ((a = r_sdp_attrib_new (key, ksize, value, vsize)) == NULL))
    return R_SDP_OOM;

  return r_sdp_array_take (&media->attrib, a, r_free);
}

RSdpResult
r_sdp_media_add_pt_specific_attribute (RSdpMedia * media, RRTPPayloadType pt,
    const rchar * key, rssize ksize, const rchar * value, rssize vsize)
{
  RSdpResult ret;
  rchar * val;

  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (pt == 0 || pt > R_RTP_PT_DYNAMIC_LAST)) return R_SDP_INVAL;

  if (R_UNLIKELY (key == NULL)) return R_SDP_INVAL;
  if (ksize < 0) ksize = r_strlen (key);
  if (R_UNLIKELY (ksize == 0)) return R_SDP_INVAL;

  if (R_UNLIKELY (value == NULL)) return R_SDP_INVAL;
  if (vsize < 0) vsize = r_strlen (value);
  if (R_UNLIKELY (vsize == 0)) return R_SDP_INVAL;

  if (R_UNLIKELY ((val = r_strprintf ("%"RUINT8_FMT" %.*s",
            (ruint8)pt, (int)vsize, value)) == NULL))
    return R_SDP_OOM;

  ret = r_sdp_media_add_attribute (media, key, ksize, val, -1);
  r_free (val);

  return ret;
}

RSdpResult
r_sdp_media_add_source_specific_attribute (RSdpMedia * media,
    ruint32 ssrc, const rchar * key, rssize ksize, const rchar * value, rssize vsize)
{
  RSdpResult ret;
  rchar * val;

  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (ssrc == 0)) return R_SDP_INVAL;
  if (R_UNLIKELY (key == NULL)) return R_SDP_INVAL;
  if (ksize < 0) ksize = r_strlen (key);
  if (R_UNLIKELY (ksize == 0)) return R_SDP_INVAL;

  if (vsize < 0) vsize = r_strlen (value);

  if (value != NULL && vsize > 0) {
    val = r_strprintf ("%"RUINT32_FMT" %.*s:%.*s", ssrc, (int)ksize, key, (int)vsize, value);
  } else {
    val = r_strprintf ("%"RUINT32_FMT" %.*s", ssrc, (int)ksize, key);
  }
  if (R_UNLIKELY (val == NULL))
    return R_SDP_OOM;

  ret = r_sdp_media_add_attribute (media, R_STR_WITH_SIZE_ARGS ("ssrc"), val, -1);
  r_free (val);

  return ret;
}

RSdpResult
r_sdp_media_add_jsep_msid (RSdpMedia * media, ruint32 ssrc,
    const rchar * msidval, rssize vsize, const rchar * msidappdata, rssize asize)
{
  RSdpResult ret;
  rchar * val;
  rsize count;

  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (ssrc == 0)) return R_SDP_INVAL;
  if (R_UNLIKELY (msidval == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (msidappdata == NULL)) return R_SDP_INVAL;

  if (vsize < 0) vsize = r_strlen (msidval);
  if (asize < 0) asize = r_strlen (msidappdata);

  count = r_ptr_array_size (&media->attrib);
  if ((val = r_strprintf ("%.*s %.*s", (int)vsize, msidval, (int)asize, msidappdata)) != NULL) {
    ret = r_sdp_media_add_source_specific_attribute (media, ssrc,
        R_STR_WITH_SIZE_ARGS ("msid"), val, -1);
    r_free (val);

    if (ret == R_SDP_OK)
      ret = r_sdp_media_add_source_specific_attribute (media, ssrc,
          R_STR_WITH_SIZE_ARGS ("mslabel"), msidval, vsize);
    if (ret == R_SDP_OK)
      ret = r_sdp_media_add_source_specific_attribute (media, ssrc,
          R_STR_WITH_SIZE_ARGS ("label"), msidappdata, asize);
    if (R_UNLIKELY (ret != R_SDP_OK))
      r_ptr_array_remove_range (&media->attrib, count, -1);
  } else {
    ret = R_SDP_OOM;
  }

  return ret;
}

RSdpResult
r_sdp_media_add_ice_credentials (RSdpMedia * media,
    const rchar * ufrag, rssize usize, const rchar * pwd, rssize psize)
{
  RSdpResult ret;

  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;

  if ((ret = r_sdp_media_add_attribute (media,
          R_STR_WITH_SIZE_ARGS ("ice-ufrag"), ufrag, usize)) == R_SDP_OK) {
    if (R_UNLIKELY ((ret = r_sdp_media_add_attribute (media,
              R_STR_WITH_SIZE_ARGS ("ice-pwd"), pwd, psize)) != R_SDP_OK))
      r_ptr_array_remove_idx (&media->attrib, r_ptr_array_size (&media->attrib) - 1);
  }

  return ret;
}

RSdpResult
r_sdp_media_add_ice_candidate_raw (RSdpMedia * media,
    const rchar * foundation, rssize fsize, ruint componentid,
    const rchar * transport, rssize transize, ruint64 pri,
    const rchar * addr, rssize asize, ruint16 port,
    const rchar * type, rssize typesize,
    const rchar * raddr, rssize rasize, ruint16 rport,
    const rchar * extension, rssize esize)
{
  RSdpWriter w = { NULL, FALSE };
  RSdpResult ret;
  rchar * val;

  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;
  if (fsize < 0) fsize = r_strlen (foundation);
  if (transize < 0) transize = r_strlen (transport);
  if (asize < 0) asize = r_strlen (addr);
  if (rasize < 0) rasize = r_strlen (raddr);
  if (esize < 0) esize = r_strlen (extension);
  if (R_UNLIKELY (foundation == NULL || fsize == 0)) return R_SDP_INVAL;
  if (R_UNLIKELY (transport == NULL || transize == 0)) return R_SDP_INVAL;
  if (R_UNLIKELY (addr == NULL || asize == 0)) return R_SDP_INVAL;
  if (R_UNLIKELY (type == NULL || typesize == 0)) return R_SDP_INVAL;

  if (R_UNLIKELY ((w.str = r_string_new_sized (128)) == NULL))
    return R_SDP_OOM;

  r_sdp_writer_add (&w,
      "%.*s %u %.*s %"RUINT64_FMT" %.*s %"RUINT16_FMT" typ %.*s",
      (int)fsize, foundation, componentid, (int)transize, transport, pri,
      (int)asize, addr, port, (int)typesize, type);
  if (raddr != NULL && rasize > 0)
    r_sdp_writer_add (&w, " raddr %.*s rport %"RUINT16_FMT, (int)rasize, raddr, rport);
  if (extension != NULL && esize > 0)
    r_sdp_writer_add (&w, " %.*s", (int)esize, extension);

  val = r_string_free_keep (w.str);
  ret = R_LIKELY (!w.oom) ? r_sdp_media_add_attribute (media,
      R_STR_WITH_SIZE_ARGS ("candidate"), val, -1) : R_SDP_OOM;
  r_free (val);

  return ret;
}

RSdpResult
r_sdp_media_add_ice_candidate (RSdpMedia * media,
    const rchar * foundation, rssize fsize, ruint componentid,
    const rchar * transport, rssize tsize, ruint64 pri,
    const RSocketAddress * addr, RSdpICEType type,
    const RSocketAddress * raddr, const rchar * extension, rssize esize)
{
  RSdpResult ret;
  const rchar * _type;
  rchar * _addr, * _raddr;
  ruint16 port, rport;

  if (R_UNLIKELY (addr == NULL)) return R_SDP_INVAL;

  switch (type) {
    case R_SDP_ICE_TYPE_HOST:
      _type = "host";
      break;
    case R_SDP_ICE_TYPE_SRFLX:
      _type = "srflx";
      break;
    case R_SDP_ICE_TYPE_PRFLX:
      _type = "prflx";
      break;
    case R_SDP_ICE_TYPE_RELAY:
      _type = "relay";
      break;
    default:
      return R_SDP_INVAL;
  }

  switch (r_socket_address_get_family (addr)) {
    case R_SOCKET_FAMILY_IPV4:
      _addr = r_socket_address_ipv4_to_str (addr, FALSE);
      port = r_socket_address_ipv4_get_port (addr);
      break;
    case R_SOCKET_FAMILY_IPV6:
      _addr = r_socket_address_ipv6_to_str (addr, FALSE);
      port = r_socket_address_ipv6_get_port (addr);
      break;
    default:
      return R_SDP_INVAL;
  }

  if (raddr != NULL) {
    switch (r_socket_address_get_family (raddr)) {
      case R_SOCKET_FAMILY_IPV4:
        _raddr = r_socket_address_ipv4_to_str (raddr, FALSE);
        rport = r_socket_address_ipv4_get_port (raddr);
        break;
      case R_SOCKET_FAMILY_IPV6:
        _raddr = r_socket_address_ipv6_to_str (raddr, FALSE);
        rport = r_socket_address_ipv6_get_port (raddr);
        break;
      default:
        r_free (_addr);
        return R_SDP_INVAL;
    }
  } else {
    _raddr = NULL;
    rport = 0;
  }

  if (R_LIKELY (_addr != NULL && (raddr == NULL || _raddr != NULL))) {
    ret = r_sdp_media_add_ice_candidate_raw (media, foundation, fsize, componentid,
        transport, tsize, pri, _addr, -1, port, _type, -1, _raddr, -1, rport,
        extension, esize);
  } else {
    ret = R_SDP_OOM;
  }

  r_free (_addr);
  r_free (_raddr);

  return ret;
}

RSdpResult
r_sdp_media_add_dtls_setup (RSdpMedia * media, RSdpConnRole role,
    RMsgDigestType type, const rchar * fingerprint, rssize fsize)
{
  RSdpResult ret;
  const rchar * strrole, * strtype;
  rchar * val;

  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (fingerprint == NULL)) return R_SDP_INVAL;
  if (fsize < 0) fsize = r_strlen (fingerprint);
  if (R_UNLIKELY (fsize == 0)) return R_SDP_INVAL;
  /* RFC 8122 5: not the others, of which MD2 and MD5 must not be used at all */
  if (type < R_MSG_DIGEST_TYPE_SHA1 || type > R_MSG_DIGEST_TYPE_SHA512) return R_SDP_INVAL;
  strtype = r_msg_digest_type_string (type);

  switch (role) {
    case R_SDP_CONN_ROLE_ACTIVE:
      strrole = "active";
      break;
    case R_SDP_CONN_ROLE_PASSIVE:
      strrole = "passive";
      break;
    case R_SDP_CONN_ROLE_ACTPASS:
      strrole = "actpass";
      break;
    default:
      return R_SDP_INVAL;
  }

  if (R_UNLIKELY ((val = r_strprintf ("%s %.*s", strtype, (int)fsize, fingerprint)) == NULL))
    return R_SDP_OOM;
  r_ascii_make_upper (val + r_strlen (strtype) + 1, -1);

  if ((ret = r_sdp_media_add_attribute (media,
          R_STR_WITH_SIZE_ARGS ("fingerprint"), val, -1)) == R_SDP_OK) {
    if (R_UNLIKELY ((ret = r_sdp_media_add_attribute (media,
              R_STR_WITH_SIZE_ARGS ("setup"), strrole, -1)) != R_SDP_OK))
      r_ptr_array_remove_idx (&media->attrib, r_ptr_array_size (&media->attrib) - 1);
  }
  r_free (val);

  return ret;
}






static void
r_sdp_time_clear (RSdpTimeBuf * time)
{
  r_free (time->repeat); time->repeat = NULL;
}

static void
r_sdp_media_buf_clear (RSdpMediaBuf * media)
{
  r_free (media->fmt); media->fmt = NULL;
  r_free (media->conn); media->conn = NULL;
  r_free (media->bw); media->bw = NULL;
  r_free (media->attrib); media->attrib = NULL;
}

static void
r_sdp_buf_clear (RSdpBuf * sdp)
{
  rsize i;

  r_free (sdp->email); sdp->email = NULL;
  r_free (sdp->phone); sdp->phone = NULL;
  r_free (sdp->bw); sdp->bw = NULL;
  for (i = 0; i < sdp->tcount; i++)
    r_sdp_time_clear (&sdp->time[i]);
  r_free (sdp->time); sdp->time = NULL;
  r_free (sdp->zone); sdp->zone = NULL;
  r_free (sdp->attrib); sdp->attrib = NULL;
  for (i = 0; i < sdp->mcount; i++)
    r_sdp_media_buf_clear (&sdp->media[i]);
  r_free (sdp->media); sdp->media = NULL;
}

static RSdpResult
r_sdp_parse_next_valid_line (const RStrChunk * chunk, RStrChunk * line)
{
  static const rchar r_sdp_valid_types[] = "abceikmoprstuvz";
  RStrParse res;

  while ((res = r_str_chunk_next_line (chunk, line)) == R_STR_PARSE_OK) {
    if (line->size > 1 && line->str[1] == '=' &&
        r_str_idx_of_c (R_STR_WITH_SIZE_ARGS (r_sdp_valid_types), line->str[0]) >= 0)
      return R_SDP_OK;
  }

  /* Past the end of the text, or the last line skipped. */
  r_memclear (line, sizeof (RStrChunk));
  return res == R_STR_PARSE_RANGE ? R_SDP_EOB : R_SDP_BAD_DATA;
}

static RSdpResult
r_sdp_message_line_parse_value (RStrChunk * value, const RStrChunk * line, rchar k)
{
  if (line->str != NULL && line->str[0] == k) {
    value->str = line->str + 2;
    value->size = line->size - 2;
    return R_SDP_OK;
  }

  value->str = NULL;
  value->size = 0;
  return R_SDP_MISSING_REQUIRED_LINE;
}

/* Bounded whitespace skip. The SDP buffer is not NUL-terminated, so the
 * unbounded r_str_lwstrip can read past the end when a field runs to the
 * buffer boundary (e.g. trailing spaces on the last line). */
static rchar *
r_sdp_skip_ws (rchar * p, const rchar * end)
{
  while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n'))
    p++;
  return p;
}

static RSdpResult
r_sdp_originator_parse (RSdpOriginatorBuf * orig, rchar * str, rsize size)
{
  rchar * p = str;
  rssize s;

  orig->username.str = p;
  if ((s = r_str_idx_of_c (p, size - RPOINTER_TO_SIZE (p - str), ' ')) < 0)
    return R_SDP_BAD_DATA;
  orig->username.size = (rsize)s;

  p = r_sdp_skip_ws (p + s, str + size);
  if ((s = r_str_idx_of_c (p, size - RPOINTER_TO_SIZE (p - str), ' ')) < 0)
    return R_SDP_BAD_DATA;
  orig->sess_id.str = p;
  orig->sess_id.size = (rsize)s;

  p = r_sdp_skip_ws (p + s, str + size);
  if ((s = r_str_idx_of_c (p, size - RPOINTER_TO_SIZE (p - str), ' ')) < 0)
    return R_SDP_BAD_DATA;
  orig->sess_version.str = p;
  orig->sess_version.size = (rsize)s;

  p = r_sdp_skip_ws (p + s, str + size);
  if ((s = r_str_idx_of_c (p, size - RPOINTER_TO_SIZE (p - str), ' ')) < 0)
    return R_SDP_BAD_DATA;
  orig->nettype.str = p;
  orig->nettype.size = (rsize)s;

  p = r_sdp_skip_ws (p + s, str + size);
  if ((s = r_str_idx_of_c (p, size - RPOINTER_TO_SIZE (p - str), ' ')) < 0)
    return R_SDP_BAD_DATA;
  orig->addrtype.str = p;
  orig->addrtype.size = (rsize)s;

  p = r_sdp_skip_ws (p + s, str + size);
  orig->addr.str = p;
  orig->addr.size = size - RPOINTER_TO_SIZE (p - str);

  return R_SDP_OK;
}

static RSdpResult
r_sdp_connection_parse (RSdpConnectionBuf * conn, rchar * str, rsize size)
{
  rchar * p = str;
  rssize s;
  RStrParse res;

  conn->nettype.str = p;
  if ((s = r_str_idx_of_c (p, size - RPOINTER_TO_SIZE (p - str), ' ')) < 0)
    return R_SDP_BAD_DATA;
  conn->nettype.size = (rsize)s;

  p = r_sdp_skip_ws (p + s, str + size);
  if ((s = r_str_idx_of_c (p, size - RPOINTER_TO_SIZE (p - str), ' ')) < 0)
    return R_SDP_BAD_DATA;
  conn->addrtype.str = p;
  conn->addrtype.size = (rsize)s;

  p = r_sdp_skip_ws (p + s, str + size);
  conn->addr.str = p;
  if ((s = r_str_idx_of_c (p, size - RPOINTER_TO_SIZE (p - str), '/')) < 0) {
    conn->addr.size = size - RPOINTER_TO_SIZE (p - str);
    conn->ttl = 0;
    conn->addrcount = 1;
  } else {
    conn->addr.size = (rsize)s;

    p = r_sdp_skip_ws (p + s + 1, str + size);
    conn->ttl = r_str_to_uint_size (p,
        (rssize)(size - RPOINTER_TO_SIZE (p - str)), NULL, 10, &res);
    if (R_UNLIKELY (res != R_STR_PARSE_OK))
      return R_SDP_BAD_DATA;

    if ((s = r_str_idx_of_c (p, size - RPOINTER_TO_SIZE (p - str), '/')) >= 0) {
      p = r_sdp_skip_ws (p + s + 1, str + size);
      conn->addrcount = r_str_to_uint_size (p,
          (rssize)(size - RPOINTER_TO_SIZE (p - str)), NULL, 10, &res);
      if (R_UNLIKELY (res != R_STR_PARSE_OK))
        return R_SDP_BAD_DATA;
    } else {
      conn->addrcount = 1;
    }

    /* There is no TTL for IPv6 (RFC 8866 section 5.7) */
    if (r_str_chunk_casecmp (&conn->addrtype, "IP6", 3) == 0) {
      if (s < 0)
        conn->addrcount = conn->ttl;
      conn->ttl = 0;
    }
    if (R_UNLIKELY (conn->addrcount == 0))
      return R_SDP_BAD_DATA;
  }

  return R_SDP_OK;
}

static RSdpResult
r_sdp_bandwidth_parse (RStrKV * bw, rchar * str, rsize size)
{
  return r_str_kv_parse (bw, str, size, ":", NULL) == R_STR_PARSE_OK ?
    R_SDP_OK : R_SDP_BAD_DATA;
}

static RSdpResult
r_sdp_time_parse (RSdpTimeBuf * time, rchar * str, rsize size)
{
  rchar * p = str;
  rssize s;

  time->rcount = 0;
  time->repeat = NULL;

  if ((s = r_str_idx_of_c (p, size - RPOINTER_TO_SIZE (p - str), ' ')) < 0)
    return R_SDP_BAD_DATA;
  time->start.str = p;
  time->start.size = (rsize)s;

  p = r_sdp_skip_ws (p + s, str + size);
  time->stop.str = p;
  time->stop.size = size - RPOINTER_TO_SIZE (p - str);

  return R_SDP_OK;
}

static RSdpResult
r_sdp_attrib_parse (RStrKV * attrib, rchar * str, rsize size)
{
  r_memclear (attrib, sizeof (RStrKV));

  if (r_str_kv_parse (attrib, str, size, ":", NULL) != R_STR_PARSE_OK) {
    attrib->key.str = str;
    attrib->key.size = size;
  }

  return R_SDP_OK;
}

#define r_sdp_key_parse r_sdp_attrib_parse

static RSdpResult
r_sdp_media_desc_parse (RSdpMediaBuf * media, rchar * str, rsize size)
{
  rchar * p = str, * port;
  const rchar * next;
  rssize s;
  RStrParse res;

  r_memclear (media, sizeof (RSdpMediaBuf));

  /* type */
  if ((s = r_str_idx_of_c (p, size - RPOINTER_TO_SIZE (p - str), ' ')) < 0)
    return R_SDP_BAD_DATA;
  media->type.str = p;
  media->type.size = (rsize)s;

  port = r_sdp_skip_ws (p + s, str + size);
  if ((p = r_str_ptr_of_c (port, size - RPOINTER_TO_SIZE (port - str), ' ')) == NULL)
    return R_SDP_BAD_DATA;

  media->port = r_str_to_uint16_size (port, (rssize)RPOINTER_TO_SIZE (p - port), &next, 10, &res);
  if (res != R_STR_PARSE_OK)
    return R_SDP_BAD_DATA;
  if (next >= p || next[0] != '/') {
    media->portcount = 1;
  } else {
    next++;
    media->portcount = r_str_to_uint_size (next, (rssize)RPOINTER_TO_SIZE (p - next), NULL, 10, &res);
    if (res != R_STR_PARSE_OK || media->portcount == 0)
      return R_SDP_BAD_DATA;
  }

  /* proto */
  p = r_sdp_skip_ws (p, str + size);
  if ((s = r_str_idx_of_c (p, size - RPOINTER_TO_SIZE (p - str), ' ')) < 0)
    return R_SDP_BAD_DATA;
  media->proto.str = p;
  media->proto.size = (rsize)s;

  /* fmt */
  for (p = r_sdp_skip_ws (p + s, str + size);
      RPOINTER_TO_SIZE (p - str) < size;
      p = r_sdp_skip_ws (p + s, str + size)) {
    RStrChunk * fmt;

    if ((s = r_str_idx_of_c (p, size - RPOINTER_TO_SIZE (p - str), ' ')) < 0)
      s = (rssize)size - RPOINTER_TO_SIZE (p - str);

    if ((fmt = r_realloc (media->fmt, (media->fmtcount + 1) * sizeof (RStrChunk))) == NULL)
      return R_SDP_OOM;
    media->fmt = fmt;
    media->fmt[media->fmtcount].str = p;
    media->fmt[media->fmtcount++].size = (rsize)s;
  }

  return (media->fmtcount > 0) ? R_SDP_OK : R_SDP_BAD_DATA;
}

static RSdpResult
r_sdp_media_parse (RSdpMediaBuf * media, RStrChunk * chunk, RStrChunk * line)
{
  RSdpResult ret;
  RStrChunk tmp;

  if ((ret = r_sdp_parse_next_valid_line (chunk, line)) != R_SDP_OK)
    goto done;

  /* i= OPTIONAL */
  if (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&media->info, line, 'i') == R_SDP_OK) {
    if ((ret = r_sdp_parse_next_valid_line (chunk, line)) != R_SDP_OK)
      goto done;
  }

  /* c= OPTIONAL */
  while (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&tmp, line, 'c') == R_SDP_OK) {
    RSdpConnectionBuf * conn;

    if ((conn = r_realloc (media->conn, (media->ccount + 1) * sizeof (RSdpConnectionBuf))) == NULL)
      return R_SDP_OOM;
    media->conn = conn;
    if ((ret = r_sdp_connection_parse (&media->conn[media->ccount++], tmp.str, tmp.size)) != R_SDP_OK)
      goto done;
    if ((ret = r_sdp_parse_next_valid_line (chunk, line)) != R_SDP_OK)
      goto done;
  }

  /* b= OPTIONAL */
  while (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&tmp, line, 'b') == R_SDP_OK) {
    RStrKV * bw;

    if ((bw = r_realloc (media->bw, (media->bcount + 1) * sizeof (RStrKV))) == NULL)
      return R_SDP_OOM;
    media->bw = bw;
    if ((ret = r_sdp_bandwidth_parse (&media->bw[media->bcount++], tmp.str, tmp.size)) != R_SDP_OK)
      goto done;
    if ((ret = r_sdp_parse_next_valid_line (chunk, line)) != R_SDP_OK)
      goto done;
  }

  /* k= OPTIONAL */
  if (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&tmp, line, 'k') == R_SDP_OK) {
    if ((ret = r_sdp_key_parse (&media->key, tmp.str, tmp.size)) != R_SDP_OK)
      goto done;
    if ((ret = r_sdp_parse_next_valid_line (chunk, line)) != R_SDP_OK)
      goto done;
  }

  /* a= OPTIONAL */
  while (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&tmp, line, 'a') == R_SDP_OK) {
    RStrKV * attrib;

    if ((attrib = r_realloc (media->attrib, (media->acount + 1) * sizeof (RStrKV))) == NULL)
      return R_SDP_OOM;
    media->attrib = attrib;
    if ((ret = r_sdp_attrib_parse (&media->attrib[media->acount++], tmp.str, tmp.size)) != R_SDP_OK)
      goto done;
    if ((ret = r_sdp_parse_next_valid_line (chunk, line)) != R_SDP_OK)
      goto done;
  }

done:
  return ret;
}


RSdpResult
r_sdp_buffer_map (RSdpBuf * sdp, RBuffer * buf)
{
  RStrChunk chunk, line = R_STR_CHUNK_INIT, tmp;
  RSdpResult ret;

  if (R_UNLIKELY (sdp == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (buf == NULL)) return R_SDP_INVAL;

  r_memclear (sdp, sizeof (RSdpBuf));
  if (R_UNLIKELY (!r_buffer_map (buf, &sdp->info, R_MEM_MAP_READ)))
    return R_SDP_MAP_FAILED;

  chunk.str = (rchar *)sdp->info.data;
  chunk.size = sdp->info.size;

  if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
    goto error;

  /* v= */
  if ((ret = r_sdp_message_line_parse_value (&sdp->ver, &line, 'v')) != R_SDP_OK)
    goto error;
  if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
    goto error;

  /* o= */
  if ((ret = r_sdp_message_line_parse_value (&tmp, &line, 'o')) != R_SDP_OK)
    goto error;
  if ((ret = r_sdp_originator_parse (&sdp->orig, tmp.str, tmp.size)) != R_SDP_OK)
    goto error;
  if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
    goto error;

  /* s= */
  if ((ret = r_sdp_message_line_parse_value (&sdp->session_name, &line, 's')) != R_SDP_OK)
    goto error;
  if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
    goto error;

  /* i= OPTIONAL */
  if (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&sdp->session_info, &line, 'i') == R_SDP_OK) {
    if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
      goto error;
  }

  /* u= OPTIONAL */
  if (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&sdp->uri, &line, 'u') == R_SDP_OK) {
    if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
      goto error;
  }

  /* e= OPTIONAL */
  while (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&tmp, &line, 'e') == R_SDP_OK) {
    RStrChunk * email;

    if ((email = r_realloc (sdp->email, (sdp->ecount + 1) * sizeof (RStrChunk))) == NULL)
      goto oom;
    sdp->email = email;
    sdp->email[sdp->ecount++] = tmp;
    if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
      goto error;
  }

  /* p= OPTIONAL */
  while (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&tmp, &line, 'p') == R_SDP_OK) {
    RStrChunk * phone;

    if ((phone = r_realloc (sdp->phone, (sdp->pcount + 1) * sizeof (RStrChunk))) == NULL)
      goto oom;
    sdp->phone = phone;
    sdp->phone[sdp->pcount++] = tmp;
    if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
      goto error;
  }

  /* c= OPTIONAL */
  if (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&tmp, &line, 'c') == R_SDP_OK) {
    if ((ret = r_sdp_connection_parse (&sdp->conn, tmp.str, tmp.size)) != R_SDP_OK)
      goto error;
    if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
      goto error;
  }

  /* b= OPTIONAL */
  while (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&tmp, &line, 'b') == R_SDP_OK) {
    RStrKV * bw;

    if ((bw = r_realloc (sdp->bw, (sdp->bcount + 1) * sizeof (RStrKV))) == NULL)
      goto oom;
    sdp->bw = bw;
    if ((ret = r_sdp_bandwidth_parse (&sdp->bw[sdp->bcount++], tmp.str, tmp.size)) != R_SDP_OK)
      goto error;
    if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
      goto error;
  }

  /* t= OPTIONAL */
  while (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&tmp, &line, 't') == R_SDP_OK) {
    RSdpTimeBuf * time;

    if ((time = r_realloc (sdp->time, (sdp->tcount + 1) * sizeof (RSdpTimeBuf))) == NULL)
      goto oom;
    sdp->time = time;
    time = &sdp->time[sdp->tcount++];
    if ((ret = r_sdp_time_parse (time, tmp.str, tmp.size)) != R_SDP_OK)
      goto error;
    if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
      goto error;
    while (ret == R_SDP_OK &&
        r_sdp_message_line_parse_value (&tmp, &line, 'r') == R_SDP_OK) {
      RStrChunk * repeat;

      if ((repeat = r_realloc (time->repeat, (time->rcount + 1) * sizeof (RStrChunk))) == NULL)
        goto oom;
      time->repeat = repeat;
      time->repeat[time->rcount++] = tmp;
      if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
        goto error;
    }
  }

  /* z= OPTIONAL */
  while (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&tmp, &line, 'z') == R_SDP_OK) {
    do {
      RStrKV * z;

      if ((z = r_realloc (sdp->zone, (sdp->zcount + 1) * sizeof (RStrKV))) == NULL)
        goto oom;
      sdp->zone = z;
      z = &sdp->zone[sdp->zcount++];
      if (r_str_chunk_split (&tmp, " ", &z->key, &z->val, NULL) != 2) {
        ret = R_SDP_BAD_DATA;
        goto error;
      }
    } while (tmp.size > 0);
    if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
      goto error;
  }

  /* k= OPTIONAL */
  if (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&tmp, &line, 'k') == R_SDP_OK) {
    if ((ret = r_sdp_key_parse (&sdp->key, tmp.str, tmp.size)) != R_SDP_OK)
      goto error;
    if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
      goto error;
  }

  /* a= OPTIONAL */
  while (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&tmp, &line, 'a') == R_SDP_OK) {
    RStrKV * attrib;

    if ((attrib = r_realloc (sdp->attrib, (sdp->acount + 1) * sizeof (RStrKV))) == NULL)
      goto oom;
    sdp->attrib = attrib;
    if ((ret = r_sdp_attrib_parse (&sdp->attrib[sdp->acount++], tmp.str, tmp.size)) != R_SDP_OK)
      goto error;
    if ((ret = r_sdp_parse_next_valid_line (&chunk, &line)) > R_SDP_OK)
      goto error;
  }

  /* m= OPTIONAL */
  while (ret == R_SDP_OK &&
      r_sdp_message_line_parse_value (&tmp, &line, 'm') == R_SDP_OK) {
    RSdpMediaBuf * media;

    if ((media = r_realloc (sdp->media, (sdp->mcount + 1) * sizeof (RSdpMediaBuf))) == NULL)
      goto oom;
    sdp->media = media;
    media = &sdp->media[sdp->mcount++];
    if ((ret = r_sdp_media_desc_parse (media, tmp.str, tmp.size)) != R_SDP_OK)
      goto error;
    if ((ret = r_sdp_media_parse (media, &chunk, &line)) > R_SDP_OK)
      goto error;
  }

  if (ret == R_SDP_EOB)
    return R_SDP_OK;
  else if (ret == R_SDP_OK)
    ret = R_SDP_MORE_DATA;
  goto error;

oom:
  ret = R_SDP_OOM;
error:
  r_sdp_buffer_unmap (sdp, buf);
  return ret;
}

RSdpResult
r_sdp_buffer_unmap (RSdpBuf * sdp, RBuffer * buf)
{
  RSdpResult ret;

  if (R_UNLIKELY (sdp == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (buf == NULL)) return R_SDP_INVAL;

  r_sdp_buf_clear (sdp);
  ret = r_buffer_unmap (buf, &sdp->info) ? R_SDP_OK : R_SDP_MAP_FAILED;
  r_memclear (sdp, sizeof (RSdpBuf));
  return ret;
}

RSocketAddress *
r_sdp_connection_buf_to_socket_address (const RSdpConnectionBuf * conn, ruint port)
{
  rboolean oom;
  return r_sdp_connection_buf_to_socket_address_full (conn, port, &oom);
}

RSocketAddress *
r_sdp_connection_buf_to_socket_address_full (const RSdpConnectionBuf * conn,
    ruint port, rboolean * oom)
{
  RSocketFamily family;

  if (R_UNLIKELY (conn == NULL)) return NULL;
  if (r_str_chunk_casecmp (&conn->nettype, "IN", 2) != 0) return NULL;

  if (r_str_chunk_casecmp (&conn->addrtype, "IP4", 3) == 0)
    family = R_SOCKET_FAMILY_IPV4;
  else if (r_str_chunk_casecmp (&conn->addrtype, "IP6", 3) == 0)
    family = R_SOCKET_FAMILY_IPV6;
  else
    return NULL;

  return r_socket_address_new_from_str_chunk (&conn->addr, family, (ruint16)port, oom);
}

RSdpBandwidthModifier
r_sdp_bandwidth_modifier_from_str (const rchar * type, rssize tsize)
{
  rsize len;

  if (R_UNLIKELY (type == NULL)) return R_SDP_BW_MODIFIER_UNKNOWN;
  len = (tsize < 0) ? r_strlen (type) : (rsize) tsize;
  if (len == 0) return R_SDP_BW_MODIFIER_UNKNOWN;

  /* RFC 4566 modifier names are case-insensitive ASCII. */
  switch (len) {
    case 2:
      if ((type[0] == 'C' || type[0] == 'c') &&
          (type[1] == 'T' || type[1] == 't')) return R_SDP_BW_MODIFIER_CT;
      if ((type[0] == 'A' || type[0] == 'a') &&
          (type[1] == 'S' || type[1] == 's')) return R_SDP_BW_MODIFIER_AS;
      if ((type[0] == 'R' || type[0] == 'r') &&
          (type[1] == 'R' || type[1] == 'r')) return R_SDP_BW_MODIFIER_RR;
      if ((type[0] == 'R' || type[0] == 'r') &&
          (type[1] == 'S' || type[1] == 's')) return R_SDP_BW_MODIFIER_RS;
      break;
    case 4:
      if ((type[0] == 'T' || type[0] == 't') &&
          (type[1] == 'I' || type[1] == 'i') &&
          (type[2] == 'A' || type[2] == 'a') &&
          (type[3] == 'S' || type[3] == 's'))
        return R_SDP_BW_MODIFIER_TIAS;
      break;
    default:
      break;
  }

  if (len > 2 && (type[0] == 'X' || type[0] == 'x') && type[1] == '-')
    return R_SDP_BW_MODIFIER_X_PREFIXED;

  return R_SDP_BW_MODIFIER_UNKNOWN;
}

ruint64
r_sdp_bandwidth_to_bps (RSdpBandwidthModifier modifier, ruint value)
{
  switch (modifier) {
    case R_SDP_BW_MODIFIER_CT:
    case R_SDP_BW_MODIFIER_AS:
    case R_SDP_BW_MODIFIER_X_PREFIXED:
      return (ruint64) value * 1000;
    case R_SDP_BW_MODIFIER_TIAS:
    case R_SDP_BW_MODIFIER_RR:
    case R_SDP_BW_MODIFIER_RS:
      return value;
    case R_SDP_BW_MODIFIER_UNKNOWN:
    default:
      return 0;
  }
}

RSdpResult
r_sdp_attrib_check (const RStrKV * attrib, rsize acount, const rchar * field, rssize fsize)
{
  rsize i, len;

  if (R_UNLIKELY (field == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (fsize == 0)) return R_SDP_INVAL;
  if (attrib == NULL) return (acount == 0) ? R_SDP_NOT_FOUND : R_SDP_INVAL;

  len = fsize > 0 ? (rsize)fsize : r_strlen (field);
  for (i = 0; i < acount; i++) {
    if (len == attrib[i].key.size &&
        r_strncmp (attrib[i].key.str, field, len) == 0)
      return R_SDP_OK;
  }

  return R_SDP_NOT_FOUND;
}

const RStrChunk *
r_sdp_attrib_find (const RStrKV * attrib, rsize acount,
    const rchar * field, rssize fsize, rsize * start)
{
  rsize i, len;

  if (R_UNLIKELY (attrib == NULL)) return NULL;
  if (R_UNLIKELY (field == NULL)) return NULL;
  if (R_UNLIKELY (fsize == 0)) return NULL;

  len = fsize > 0 ? (rsize)fsize : r_strlen (field);
  for (i = start != NULL ? *start : 0; i < acount; i++) {
    if (len == attrib[i].key.size &&
        r_strncmp (attrib[i].key.str, field, len) == 0) {
      if (start != NULL) *start = i;
      return &attrib[i].val;
    }
  }

  if (start != NULL) *start = acount;
  return NULL;
}

rchar *
r_sdp_attrib_dup_value (const RStrKV * attrib, rsize acount,
    const rchar * field, rssize fsize, rsize * start)
{
  const RStrChunk * val;

  if ((val = r_sdp_attrib_find (attrib, acount, field, fsize, start)) != NULL)
    return r_str_chunk_dup (val);

  return NULL;
}

rssize
r_sdp_media_buf_find_fmt (const RSdpMediaBuf * media, const rchar * fmt, rssize size)
{
  rsize i;

  if (R_UNLIKELY (media == NULL)) return -1;
  if (R_UNLIKELY (fmt == NULL)) return -1;
  if (size < 0) size = (rssize)r_strlen (fmt);

  for (i = 0; i < media->fmtcount; i++) {
    if (r_str_chunk_cmp (&media->fmt[i], fmt, size) == 0)
      return (rssize)i;
  }
  return -1;
}

RSdpResult
r_sdp_media_buf_fmt_specific_attrib (const RSdpMediaBuf * media,
    const rchar * fmt, rssize fmtsize, const rchar * field, rssize fsize,
    RStrChunk * attrib, rsize * start)
{
  rssize i;

  if ((i = r_sdp_media_buf_find_fmt (media, fmt, fmtsize)) >= 0) {
    return r_sdp_media_buf_fmtidx_specific_attrib (media, (rsize)i, field, fsize,
        attrib, start);
  }

  return R_SDP_NOT_FOUND;
}

RSdpResult
r_sdp_media_buf_fmtidx_specific_attrib (const RSdpMediaBuf * media,
    rsize fmtidx, const rchar * field, rssize fsize, RStrChunk * attrib, rsize * start)
{
  rsize i;

  if (R_UNLIKELY (media == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (attrib == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (fmtidx >= media->fmtcount)) return R_SDP_INVAL;
  if (fsize < 0) fsize = (rssize)r_strlen (field);

  for (i = (start != NULL ? *start : 0); i < media->acount; i++) {
    if (r_str_kv_is_key (&media->attrib[i], field, fsize)) {
      if (media->attrib[i].val.size > media->fmt[fmtidx].size &&
          r_strncmp (media->attrib[i].val.str, media->fmt[fmtidx].str, media->fmt[fmtidx].size) == 0 &&
          r_ascii_isspace (media->attrib[i].val.str[media->fmt[fmtidx].size])) {
        attrib->str = r_sdp_skip_ws ((rchar *)media->attrib[i].val.str + media->fmt[fmtidx].size,
            media->attrib[i].val.str + media->attrib[i].val.size);
        attrib->size = media->attrib[i].val.size -
          RPOINTER_TO_SIZE (attrib->str - media->attrib[i].val.str);
        if (start != NULL) *start = i;
        return R_SDP_OK;
      }
    }
  }

  if (start != NULL) *start = i;
  r_memclear (attrib, sizeof (RStrChunk));
  return R_SDP_NOT_FOUND;
}

ruint32 *
r_sdp_media_buf_source_specific_sources (const RSdpMediaBuf * media, rsize * size)
{
  rboolean oom;
  return r_sdp_media_buf_source_specific_sources_full (media, size, &oom);
}

ruint32 *
r_sdp_media_buf_source_specific_sources_full (const RSdpMediaBuf * media,
    rsize * size, rboolean * oom)
{
  const RStrChunk * res;
  ruint32 * ret = NULL, * tmp;
  rsize i, alloc = 0, count = 0, next = 0;
  ruint32 ssrc;
  const rchar * end;

  while ((res = r_sdp_attrib_find (media->attrib, media->acount,
          R_STR_WITH_SIZE_ARGS ("ssrc"), &next)) != NULL) {
    if ((ssrc = r_str_to_uint32_size (res->str, (rssize) res->size, &end, 10, NULL)) > 0 &&
        RPOINTER_TO_SIZE (end - res->str) <= res->size) {
      for (i = 0; i < count; i++) {
        if (ssrc == ret[i]) goto next;
      }

      if (count >= alloc) {
        alloc += 8;
        if ((tmp = r_realloc (ret, sizeof (ruint32) * alloc)) == NULL) {
          r_free (ret);
          ret = NULL;
          count = 0;
          *oom = TRUE;
          break;
        }
        ret = tmp;
      }

      ret[count++] = ssrc;
    }

next:
    next++;
  }

  if (size != NULL)
    *size = count;
  return ret;
}

RStrKV *
r_sdp_media_buf_source_specific_all_media_attribs (const RSdpMediaBuf * media,
    ruint32 ssrc, rsize * size)
{
  const RStrChunk * res;
  RStrKV * ret = NULL, * tmp;
  rsize alloc = 0, count = 0, next = 0;
  const rchar * end;

  while ((res = r_sdp_attrib_find (media->attrib, media->acount,
          R_STR_WITH_SIZE_ARGS ("ssrc"), &next)) != NULL) {
    if (r_str_to_uint32_size (res->str, (rssize) res->size, &end, 10, NULL) == ssrc &&
        RPOINTER_TO_SIZE (end - res->str) < res->size && *end == ' ') {
      RStrChunk mattrib = { (rchar *)end + 1, res->size - RPOINTER_TO_SIZE (end - res->str) - 1 };
      r_str_chunk_wstrip (&mattrib);

      if (mattrib.size > 0) {
        if (count >= alloc) {
          alloc += 8;
          if ((tmp = r_realloc (ret, sizeof (RStrKV) * alloc)) == NULL) {
            r_free (ret);
            ret = NULL;
            count = 0;
            break;
          }
          ret = tmp;
        }

        if (r_str_kv_parse (&ret[count], mattrib.str, mattrib.size, ":", NULL) != R_STR_PARSE_OK) {
          r_memcpy (&ret[count].key, &mattrib, sizeof (RStrChunk));
          r_memclear (&ret[count].val, sizeof (RStrChunk));
        }
        count++;
      }
    }

    next++;
  }

  if (size != NULL)
    *size = count;
  return ret;
}

RSdpResult
r_sdp_media_buf_source_specific_media_attrib (const RSdpMediaBuf * media,
    ruint32 ssrc, const rchar * field, rssize fsize, RStrChunk * attrib)
{
  const RStrChunk * res;
  rsize next = 0;
  const rchar * end;

  if (R_UNLIKELY (attrib == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (field == NULL)) return R_SDP_INVAL;
  if (fsize < 0) fsize = r_strlen (field);
  if (R_UNLIKELY (fsize == 0)) return R_SDP_INVAL;

  while ((res = r_sdp_attrib_find (media->attrib, media->acount,
          R_STR_WITH_SIZE_ARGS ("ssrc"), &next)) != NULL) {
    if (r_str_to_uint32_size (res->str, (rssize) res->size, &end, 10, NULL) == ssrc &&
        RPOINTER_TO_SIZE (end - res->str) < res->size && *end == ' ') {
      RStrChunk mattrib = { (rchar *)end + 1, res->size - RPOINTER_TO_SIZE (end - res->str) - 1 };
      RStrKV kv = R_STR_KV_INIT;

      r_str_chunk_wstrip (&mattrib);

      if (r_str_kv_parse (&kv, mattrib.str, mattrib.size, ":", NULL) == R_STR_PARSE_OK) {
        if (r_str_chunk_casecmp (&kv.key, field, fsize) == 0) {
          r_memcpy (attrib, &kv.val, sizeof (RStrChunk));
          return R_SDP_OK;
        }
      } else {
        if (r_str_chunk_casecmp (&mattrib, field, fsize) == 0) {
          r_memclear (attrib, sizeof (RStrChunk));
          return R_SDP_OK;
        }
      }
    }

    next++;
  }

  return R_SDP_NOT_FOUND;
}

RSdpResult
r_sdp_media_buf_ssrc_group_attrib (const RSdpMediaBuf * media,
    const rchar * semantics, rssize size, RStrChunk * attrib, rsize * start)
{
  const RStrChunk * res;
  rsize next;

  if (R_UNLIKELY (attrib == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (semantics == NULL)) return R_SDP_INVAL;
  if (size < 0) size = r_strlen (semantics);
  if (R_UNLIKELY (size == 0)) return R_SDP_INVAL;

  next = start != NULL ? *start : 0;
  while ((res = r_sdp_attrib_find (media->attrib, media->acount,
          R_STR_WITH_SIZE_ARGS ("ssrc-group"), &next)) != NULL) {
    if (res->size > (rsize)size && res->str[size] == ' ' &&
        r_strncasecmp (res->str, semantics, (rsize)size) == 0) {
      attrib->str = res->str + size + 1;
      attrib->size = res->size - RPOINTER_TO_SIZE (attrib->str - res->str);

      r_str_chunk_wstrip (attrib);
      if (start != NULL) *start = next;
      return R_SDP_OK;
    }

    next++;
  }

  if (start != NULL) *start = next;
  return R_SDP_NOT_FOUND;
}

RSdpResult
r_sdp_media_buf_extmap_attrib (const RSdpMediaBuf * media,
    ruint16 * id, RStrChunk * attrib, rsize * start)
{
  const RStrChunk * res;

  if (R_UNLIKELY (id == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (attrib == NULL)) return R_SDP_INVAL;

  if ((res = r_sdp_media_buf_attrib_find (media, "extmap", 6, start)) != NULL) {
    const rchar * end;

    if ((*id = r_str_to_uint16_size (res->str, (rssize)res->size, &end, 10, NULL)) == 0)
      return R_SDP_BAD_DATA;

    attrib->str = (rchar *)end;
    attrib->size = res->size - RPOINTER_TO_SIZE (end - res->str);
    r_str_chunk_wstrip (attrib);
    return R_SDP_OK;
  }

  return R_SDP_NOT_FOUND;
}

static rboolean
r_sdp_group_has_mid (const RStrChunk * group, const rchar * mid, rssize size)
{
  RStrChunk rest = *group, cur;

  while (r_str_chunk_split (&rest, " ", &cur, NULL) > 0) {
    if (r_str_chunk_cmp (&cur, mid, size) == 0)
      return TRUE;
  }

  return FALSE;
}

RSdpResult
r_sdp_buf_find_grouping (const RSdpBuf * sdp, RStrChunk * group,
    const rchar * semantics, rssize ssize, const rchar * mid, rssize midsize)
{
  const RStrChunk * cur;
  rsize i = 0;

  if (R_UNLIKELY (group == NULL)) return R_SDP_INVAL;
  if (R_UNLIKELY (mid == NULL)) return R_SDP_INVAL;
  if (midsize < 0) midsize = r_strlen (mid);
  if (R_UNLIKELY (midsize == 0)) return R_SDP_INVAL;

  if (ssize < 0) ssize = r_strlen (semantics);

  while ((cur = r_sdp_buf_attrib_find (sdp, "group", -1, &i)) != NULL) {
    RStrChunk type;

    *group = *cur;
    if (r_str_chunk_split (group, " ", &type, NULL) > 0 &&
        r_str_chunk_cmp (&type, semantics, ssize) == 0) {
      r_str_chunk_wstrip (group);
      if (r_sdp_group_has_mid (group, mid, midsize))
        return R_SDP_OK;
    }
    i++;
  }

  group->str = NULL;
  group->size = 0;
  return R_SDP_NOT_FOUND;
}

