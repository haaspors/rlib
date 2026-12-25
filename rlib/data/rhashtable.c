/* RLIB - Convenience library for useful things
 * Copyright (C) 2016-2017 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include "rhash-private.h"

#include <rlib/data/rhashtable.h>

#include <rlib/rmem.h>

/* Open-addressing deletion marks a bucket with a tombstone distinct from EMPTY:
 * a lookup probe must continue past a removed bucket (it only terminates on
 * EMPTY), or a removal would truncate the probe chain of another key that had
 * collided past it -- leaving that key unfindable while still present.
 * Tombstones are reclaimed on the next resize/rehash. */
#define R_HASH_DELETED              (R_HASH_EMPTY - 1)
#define R_HASH_BUCKET_LIVE(h)       ((h) != R_HASH_EMPTY && (h) != R_HASH_DELETED)

typedef struct {
  rpointer key;
  rpointer val;
  rsize hash;
} RHashTableBucket;

struct RHashTable {
  RRef ref;

  rsize size;
  rsize tombs;        /* tombstoned buckets; reclaimed on resize/rehash */
  ruint8 allocidx;
  RHashTableBucket * buckets;

  RHashFunc hashfunc;
  REqualFunc equalfunc;
  RDestroyNotify keynotify;
  RDestroyNotify valuenotify;
};

static void
r_hash_table_free (RHashTable * ht)
{
  rsize i, c = R_HASH_CONTAINER_ALLOC_IDX_TO_SIZE (ht->allocidx);

  if (ht->keynotify != NULL && ht->valuenotify != NULL) {
    for (i = 0; i < c; i++) {
      if (R_HASH_BUCKET_LIVE (ht->buckets[i].hash)) {
        ht->keynotify (ht->buckets[i].key);
        ht->valuenotify (ht->buckets[i].val);
      }
    }
  } else if (ht->valuenotify != NULL) {
    for (i = 0; i < c; i++) {
      if (R_HASH_BUCKET_LIVE (ht->buckets[i].hash))
        ht->valuenotify (ht->buckets[i].val);
    }
  } else if (ht->keynotify != NULL) {
    for (i = 0; i < c; i++) {
      if (R_HASH_BUCKET_LIVE (ht->buckets[i].hash))
        ht->keynotify (ht->buckets[i].key);
    }
  }

  r_free (ht->buckets);
  r_free (ht);
}

static rboolean
r_hash_table_resize (RHashTable * ht, ruint8 allocidx)
{
  RHashTableBucket * buckets = ht->buckets, * nbuckets;
  rsize i, size;

  size = R_HASH_CONTAINER_ALLOC_IDX_TO_SIZE (allocidx);
  if (R_UNLIKELY ((nbuckets = r_mem_new_n (RHashTableBucket, size)) == NULL))
    return FALSE;
  ht->buckets = nbuckets;
  for (i = 0; i < size; i++)
    ht->buckets[i].hash = R_HASH_EMPTY;

  size = R_HASH_CONTAINER_ALLOC_IDX_TO_SIZE (ht->allocidx);
  ht->allocidx = allocidx;
  ht->tombs = 0;        /* tombstones do not carry over to the fresh table */

  for (i = 0; i < size; i++) {
    rsize idx, step = 0;

    if (!R_HASH_BUCKET_LIVE (buckets[i].hash))
      continue;

    idx = R_HASH_HOME_BUCKET (buckets[i].hash, ht->allocidx);
    while (ht->buckets[idx].hash != R_HASH_EMPTY) {
      idx += ++step;
      idx &= (R_HASH_CONTAINER_ALLOC_IDX_TO_SIZE (ht->allocidx) - 1);
    }

    ht->buckets[idx] = buckets[i];
  }

  r_free (buckets);
  return TRUE;
}

RHashTable *
r_hash_table_new_full (RHashFunc hash, REqualFunc equal,
    RDestroyNotify keynotify, RDestroyNotify valuenotify)
{
  RHashTable * ret;

  if ((ret = r_mem_new (RHashTable)) != NULL) {
    rsize i, size;
    r_ref_init (ret, r_hash_table_free);

    ret->size = 0;
    ret->tombs = 0;
    ret->allocidx = 0;
    size = R_HASH_CONTAINER_ALLOC_IDX_TO_SIZE (ret->allocidx);
    if (R_UNLIKELY ((ret->buckets = r_mem_new_n (RHashTableBucket, size)) == NULL)) {
      r_free (ret);
      return NULL;
    }
    for (i = 0; i < size; i++)
      ret->buckets[i].hash = R_HASH_EMPTY;
    ret->hashfunc = hash != NULL ? hash : r_direct_hash;
    ret->equalfunc = equal;
    ret->keynotify = keynotify;
    ret->valuenotify = valuenotify;
  }

  return ret;
}

rsize
r_hash_table_size (RHashTable * ht)
{
  return ht->size;
}

rsize
r_hash_table_current_alloc_size (RHashTable * ht)
{
  return R_HASH_CONTAINER_ALLOC_IDX_TO_SIZE (ht->allocidx);
}

/* Diagnostic: the worst-case probe length -- the most occupied buckets a probe
 * starting from any home position would cross before reaching an EMPTY (i.e. an
 * unsuccessful lookup's cost). A good home distribution keeps this small. */
rsize
r_hash_table_max_probe (RHashTable * ht)
{
  rsize size, mask, h, max = 0;

  if (R_UNLIKELY (ht == NULL)) return 0;
  size = R_HASH_CONTAINER_ALLOC_IDX_TO_SIZE (ht->allocidx);
  mask = size - 1;

  for (h = 0; h < size; h++) {
    rsize idx = h, step = 0, len = 0;
    while (ht->buckets[idx].hash != R_HASH_EMPTY && len <= size) {
      len++;
      idx += ++step;
      idx &= mask;
    }
    if (len > max)
      max = len;
  }
  return max;
}

static inline rsize
r_hash_table_hash (RHashTable * ht, rconstpointer key)
{
  rsize ret = ht->hashfunc (key);
  /* Keep clear of both reserved bucket markers (EMPTY and DELETED). */
  if (R_UNLIKELY (ret == R_HASH_EMPTY || ret == R_HASH_DELETED))
    ret = R_HASH_DELETED - 1;
  return ret;
}

static rsize
r_hash_table_lookup_bucket (RHashTable * ht, rconstpointer key, rsize * hash)
{
  rsize idx, step = 0;

  *hash = r_hash_table_hash (ht, key);
  idx = R_HASH_HOME_BUCKET (*hash, ht->allocidx);

  while (ht->buckets[idx].hash != R_HASH_EMPTY) {
    if (ht->buckets[idx].hash == *hash) {
      if (ht->equalfunc != NULL ?
          ht->equalfunc (key, ht->buckets[idx].key) : key == ht->buckets[idx].key)
        break;
    }

    idx += ++step;
    idx &= (R_HASH_CONTAINER_ALLOC_IDX_TO_SIZE (ht->allocidx) - 1);
  }

  return idx;
}

RHashTableError
r_hash_table_insert (RHashTable * ht, rpointer key, rpointer value)
{
  rsize idx, hash, cap;

  if (R_UNLIKELY (ht == NULL)) return R_HASH_TABLE_INVAL;

  /* Nothing moves when the key is there, so that r_hash_table_foreach can go on. */
  idx = r_hash_table_lookup_bucket (ht, key, &hash);
  if (ht->buckets[idx].hash == hash) {
    if (ht->keynotify != NULL && ht->buckets[idx].key != NULL)
      ht->keynotify (ht->buckets[idx].key);
    if (ht->valuenotify != NULL && ht->buckets[idx].val != NULL)
      ht->valuenotify (ht->buckets[idx].val);
    ht->buckets[idx].key = key;
    ht->buckets[idx].val = value;
    return R_HASH_TABLE_OK;
  }

  /* Grow before the table fills. Open addressing needs at least one empty
   * bucket for a probe to terminate -- a fully populated table makes a lookup
   * of an absent key loop forever -- and probe chains must stay short. Count
   * tombstones toward the load (they still occupy buckets and lengthen probes):
   * resize at 3/4 occupancy, but only grow if live entries alone are crowding
   * the table; otherwise rehash at the same size to reclaim the tombstones. */
  cap = R_HASH_CONTAINER_ALLOC_IDX_TO_SIZE (ht->allocidx);
  if (ht->size + ht->tombs >= cap - (cap >> 2) &&
      r_hash_table_resize (ht,
        (ht->size >= cap - (cap >> 2)) ? ht->allocidx + 1 : ht->allocidx)) {
    cap = R_HASH_CONTAINER_ALLOC_IDX_TO_SIZE (ht->allocidx);
    idx = r_hash_table_lookup_bucket (ht, key, &hash);
  }

  /* Not resized for lack of memory, and this is the last EMPTY one. */
  if (R_UNLIKELY (ht->size + ht->tombs + 1 >= cap))
    return R_HASH_TABLE_OOM;

  ht->size++;
  ht->buckets[idx].hash = hash;
  ht->buckets[idx].key = key;
  ht->buckets[idx].val = value;
  return R_HASH_TABLE_OK;
}

rpointer
r_hash_table_lookup (RHashTable * ht, rconstpointer key)
{
  rsize idx, hash;
  idx = r_hash_table_lookup_bucket (ht, key, &hash);
  return (ht->buckets[idx].hash == hash) ? ht->buckets[idx].val : NULL;
}

RHashTableError
r_hash_table_lookup_full (RHashTable * ht, rconstpointer key,
    rpointer * keyout, rpointer * valueout)
{
  rsize idx, hash;

  if (R_UNLIKELY (ht == NULL)) return R_HASH_TABLE_INVAL;

  idx = r_hash_table_lookup_bucket (ht, key, &hash);
  if (ht->buckets[idx].hash == hash) {
    if (keyout != NULL)
      *keyout = ht->buckets[idx].key;
    if (valueout != NULL)
      *valueout = ht->buckets[idx].val;
    return R_HASH_TABLE_OK;
  }

  return R_HASH_TABLE_NOT_FOUND;
}

RHashTableError
r_hash_table_contains (RHashTable * ht, rconstpointer key)
{
  rsize idx, hash;

  if (R_UNLIKELY (ht == NULL)) return R_HASH_TABLE_INVAL;

  idx = r_hash_table_lookup_bucket (ht, key, &hash);
  return ht->buckets[idx].hash == hash ? R_HASH_TABLE_OK : R_HASH_TABLE_NOT_FOUND;
}

void
r_hash_table_remove_all (RHashTable * ht)
{
  rsize i, c;

  if (R_UNLIKELY (ht == NULL)) return;
  if (R_UNLIKELY (ht->size == 0 && ht->tombs == 0)) return;

  c = R_HASH_CONTAINER_ALLOC_IDX_TO_SIZE (ht->allocidx);

  for (i = 0; i < c; i++) {
    if (R_HASH_BUCKET_LIVE (ht->buckets[i].hash)) {
      if (ht->keynotify != NULL)
        ht->keynotify (ht->buckets[i].key);
      if (ht->valuenotify != NULL)
        ht->valuenotify (ht->buckets[i].val);
    }
    ht->buckets[i].hash = R_HASH_EMPTY;
  }

  ht->size = 0;
  ht->tombs = 0;
}

static void
r_hash_table_internal_remove (RHashTable * ht, rsize idx)
{
  if (ht->keynotify != NULL)
    ht->keynotify (ht->buckets[idx].key);
  if (ht->valuenotify != NULL)
    ht->valuenotify (ht->buckets[idx].val);
  ht->buckets[idx].hash = R_HASH_DELETED;

  ht->size--;
  ht->tombs++;
}

RHashTableError
r_hash_table_remove (RHashTable * ht, rconstpointer key)
{
  rsize idx, hash;

  if (R_UNLIKELY (ht == NULL)) return R_HASH_TABLE_INVAL;

  idx = r_hash_table_lookup_bucket (ht, key, &hash);
  if (R_UNLIKELY (ht->buckets[idx].hash != hash))
    return R_HASH_TABLE_NOT_FOUND;

  r_hash_table_internal_remove (ht, idx);
  return R_HASH_TABLE_OK;
}

RHashTableError
r_hash_table_remove_full (RHashTable * ht, rconstpointer key,
    rpointer * keyout, rpointer * valueout)
{
  rsize idx, hash;

  if (R_UNLIKELY (ht == NULL)) return R_HASH_TABLE_INVAL;

  idx = r_hash_table_lookup_bucket (ht, key, &hash);
  if (R_UNLIKELY (ht->buckets[idx].hash != hash)) {
    if (keyout != NULL)
      *keyout = NULL;
    if (valueout != NULL)
      *valueout = NULL;
    return R_HASH_TABLE_NOT_FOUND;
  }

  if (keyout != NULL)
    *keyout = ht->buckets[idx].key;
  if (valueout != NULL)
    *valueout = ht->buckets[idx].val;

  r_hash_table_internal_remove (ht, idx);
  return R_HASH_TABLE_OK;
}

RHashTableError
r_hash_table_steal (RHashTable * ht, rconstpointer key,
    rpointer * keyout, rpointer * valueout)
{
  rsize idx, hash;

  if (R_UNLIKELY (ht == NULL)) return R_HASH_TABLE_INVAL;

  idx = r_hash_table_lookup_bucket (ht, key, &hash);
  if (R_UNLIKELY (ht->buckets[idx].hash != hash)) {
    if (keyout != NULL)
      *keyout = NULL;
    if (valueout != NULL)
      *valueout = NULL;
    return R_HASH_TABLE_NOT_FOUND;
  }

  if (keyout != NULL)
    *keyout = ht->buckets[idx].key;
  if (valueout != NULL)
    *valueout = ht->buckets[idx].val;
  ht->buckets[idx].hash = R_HASH_DELETED;

  ht->size--;
  ht->tombs++;
  return R_HASH_TABLE_OK;
}

rboolean
r_hash_table_remove_func_value (rpointer key, rpointer value, rpointer user)
{
  (void) key;
  return value == user;
}

RHashTableError
r_hash_table_remove_with_func (RHashTable * ht,
    RKeyValueFuncReturn func, rpointer user)
{
  rsize i, c;

  if (R_UNLIKELY (ht == NULL)) return R_HASH_TABLE_INVAL;
  if (R_UNLIKELY (func == NULL)) return R_HASH_TABLE_INVAL;

  c = R_HASH_CONTAINER_ALLOC_IDX_TO_SIZE (ht->allocidx);
  for (i = 0; i < c; i++) {
    if (R_HASH_BUCKET_LIVE (ht->buckets[i].hash) &&
        func (ht->buckets[i].key, ht->buckets[i].val, user)) {
      r_hash_table_internal_remove (ht, i);
    }
  }

  return R_HASH_TABLE_OK;
}

RHashTableError
r_hash_table_foreach (RHashTable * ht, RKeyValueFunc func, rpointer user)
{
  rsize i, c;

  if (R_UNLIKELY (ht == NULL)) return R_HASH_TABLE_INVAL;
  if (R_UNLIKELY (func == NULL)) return R_HASH_TABLE_INVAL;

  c = R_HASH_CONTAINER_ALLOC_IDX_TO_SIZE (ht->allocidx);
  for (i = 0; i < c; i++) {
    if (R_HASH_BUCKET_LIVE (ht->buckets[i].hash))
      func (ht->buckets[i].key, ht->buckets[i].val, user);
  }

  return R_HASH_TABLE_OK;
}
