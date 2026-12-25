/* RLIB - Convenience library for useful things
 * Copyright (C) 2016 Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#include "rlib-private.h"

#include <rlib/file/rfile.h>
#include <rlib/file/rio.h>
#include <rlib/os/rsys.h>

#include <rlib/rlog.h>
#include <rlib/rmem.h>
#include <rlib/rstr.h>

#if defined (HAVE_WINDOWS_H)
#include <windows.h>
#endif
#if defined (HAVE_CALLNTPOWERINFORMATION)
#include <powrprof.h>
#endif
#ifdef HAVE_SYS_SYSCTL_H
#include <sys/sysctl.h>
#endif

#ifdef R_OS_LINUX
#define R_SYSFS_CPU                   "/sys/devices/system/cpu"
#define R_SYSFS_CPU_FMT               "/sys/devices/system/cpu/cpu%u"

#define R_SYSFS_CPU_TOPO_PKG_ID       "/topology/physical_package_id"
#define R_SYSFS_CPU_TOPO_CORE_ID      "/topology/core_id"
#define R_SYSFS_CPU_TOPO_THR_SIB_LST  "/topology/thread_siblings_list"
#define R_SYSFS_CPU_CACHE_FMT         "/sys/devices/system/cpu/cpu%u/cache/index%u"
#define R_SYSFS_CPU_FREQ_MAX          "/cpufreq/cpuinfo_max_freq"
#define R_SYSFS_CPU_FREQ_MIN          "/cpufreq/cpuinfo_min_freq"

#define R_SYSFS_NODE                  "/sys/devices/system/node"
#define R_SYSFS_NODE_FMT              "/sys/devices/system/node/node%u"

#include <rlib/concurrency/rthreads.h>
#endif

#define R_LOG_CAT_DEFAULT &rlib_logcat

#if defined (R_OS_WIN32)
static PSYSTEM_LOGICAL_PROCESSOR_INFORMATION
r_sys_cpu_win32_get_logical_proc_info (ruint * count)
{
  PSYSTEM_LOGICAL_PROCESSOR_INFORMATION ret = NULL;
  DWORD retlen = 0;

  GetLogicalProcessorInformation (ret, &retlen);
  if (retlen == 0)
    return NULL;

  if ((ret = r_malloc (retlen)) != NULL) {
    if (GetLogicalProcessorInformation (ret, &retlen)) {
      *count = retlen / sizeof (SYSTEM_LOGICAL_PROCESSOR_INFORMATION);
    } else {
      r_free (ret);
      ret = NULL;
    }
  }

  return ret;
}
#endif

#if defined (HAVE_CALLNTPOWERINFORMATION)
/* One entry per logical CPU of the calling thread's processor group,
 * in CPU order. */
static PROCESSOR_POWER_INFORMATION *
r_sys_cpu_win32_get_power_info (ruint * count)
{
  PROCESSOR_POWER_INFORMATION * ret;
  ruint cpus = r_sys_cpu_logical_count ();
  ULONG len;

  if (cpus == 0)
    return NULL;

  len = (ULONG)(cpus * sizeof (PROCESSOR_POWER_INFORMATION));
  if ((ret = r_malloc (len)) != NULL) {
    if (CallNtPowerInformation (ProcessorInformation, NULL, 0, ret, len) == 0) {
      *count = cpus;
    } else {
      r_free (ret);
      ret = NULL;
    }
  }

  return ret;
}
#endif

#if defined (R_OS_LINUX)
#define R_SYS_CPU_LINUX_MAX_UNKNOWN 1024

/* A set of CPUs is allocated by one call and gets its size from the next, so the answer must
 * never change: this takes no memory, and also goes on with what it had to do without sysfs. */
static ruint
r_sys_cpu_linux_max_cpus (void)
{
  static rauint max_cpus = 0;
  ruint ret;

  if ((ret = r_atomic_uint_load (&max_cpus)) == 0) {
    rchar buf[16] = { 0, };
    RIOHandle file;
    RStrParse res;
    ruint max;

    if ((file = r_io_open_file (R_SYSFS_CPU "/kernel_max", R_FILE_OPEN_EXISTING, R_FILE_READ,
            R_FILE_SHARE_ALL, R_FILE_FLAG_NONE, NULL)) != R_IO_HANDLE_INVALID) {
      r_io_read (file, buf, sizeof (buf) - 1);
      r_io_close (file);
    }
    max = r_str_to_uint (buf, NULL, 10, &res);
    max = res == R_STR_PARSE_OK && max < RUINT_MAX ? max + 1 : R_SYS_CPU_LINUX_MAX_UNKNOWN;
    /* The first one counts, if there are several at a time. */
    if (r_atomic_uint_cmp_xchg_strong (&max_cpus, &ret, max))
      ret = max;
  }

  return ret;
}

static void
r_sys_cpu_linux_package_func (rsize bit, rpointer data)
{
  rchar tmp[256];
  RBitset * pack = data;

  r_snprintf (tmp, sizeof (tmp), R_SYSFS_CPU_FMT R_SYSFS_CPU_TOPO_PKG_ID,
      (ruint)bit);
  if (!r_bitset_set_bit (pack, r_file_read_uint (tmp, pack->bits), TRUE))
    R_LOG_WARNING ("Found weird package ID in %s", tmp);
}

static void
r_sys_cpu_linux_phys_func (rsize bit, rpointer data)
{
  rchar tmp[256];
  RBitset * phys = data;
  r_snprintf (tmp, sizeof (tmp), R_SYSFS_CPU_FMT R_SYSFS_CPU_TOPO_THR_SIB_LST,
      (ruint)bit);

  /* This reads the first number out of the human readable list file */
  if (!r_bitset_set_bit (phys, r_file_read_uint (tmp, phys->bits), TRUE))
    R_LOG_WARNING ("Found weird siblings ID in %s", tmp);
}
#endif

ruint
r_sys_cpu_packages (void)
{
  ruint ret = 0;

#if defined (R_OS_WIN32)
  PSYSTEM_LOGICAL_PROCESSOR_INFORMATION info;
  ruint i, count;

  if ((info = r_sys_cpu_win32_get_logical_proc_info (&count)) != NULL) {
    for (i = 0; i < count; i++) {
      if (info[i].Relationship == RelationProcessorPackage)
        ret++;
    }

    r_free (info);
  }
#elif defined (HAVE_SYSCTLBYNAME)
  ruint32 count;
  size_t size = sizeof (ruint32);

  if (sysctlbyname ("hw.packages", &count, &size, NULL, 0) == 0)
    ret = count;
#elif defined (R_OS_LINUX)
  RBitset * online, * packs;
  ruint max = r_sys_cpu_linux_max_cpus ();
  if (r_bitset_init_stack (online, max) && r_bitset_init_stack (packs, max)) {
    r_bitset_set_from_human_readable_file (online, R_SYSFS_CPU "/online", NULL);
    r_bitset_foreach (online, TRUE, r_sys_cpu_linux_package_func, packs);
    ret = r_bitset_popcount (packs);
  }
#endif

  return ret;
}

ruint
r_sys_cpu_physical_count (void)
{
  ruint ret = 0;

#if defined (R_OS_WIN32)
  PSYSTEM_LOGICAL_PROCESSOR_INFORMATION info;
  ruint i, count;

  if ((info = r_sys_cpu_win32_get_logical_proc_info (&count)) != NULL) {
    for (i = 0; i < count; i++) {
      if (info[i].Relationship == RelationProcessorCore)
        ret++;
    }

    r_free (info);
  }
#elif defined (HAVE_SYSCTLBYNAME)
  ruint32 count;
  size_t size = sizeof (ruint32);

  if (sysctlbyname ("hw.physicalcpu", &count, &size, NULL, 0) == 0)
    ret = count;
#elif defined (R_OS_LINUX)
  RBitset * online, * phys;
  ruint max = r_sys_cpu_linux_max_cpus ();
  if (r_bitset_init_stack (online, max) && r_bitset_init_stack (phys, max)) {
    r_bitset_set_from_human_readable_file (online, R_SYSFS_CPU "/online", NULL);
    r_bitset_foreach (online, TRUE, r_sys_cpu_linux_phys_func, phys);
    ret = r_bitset_popcount (phys);
  }
#endif

  return ret;
}

ruint
r_sys_cpu_logical_count (void)
{
  ruint ret = 0;

#if defined (R_OS_WIN32)
  PSYSTEM_LOGICAL_PROCESSOR_INFORMATION info;
  ruint i, count;

  if ((info = r_sys_cpu_win32_get_logical_proc_info (&count)) != NULL) {
    for (i = 0; i < count; i++) {
      if (info[i].Relationship == RelationProcessorCore) {
        ret += RSIZE_POPCOUNT (info[i].ProcessorMask);
      }
    }

    r_free (info);
  }
#elif defined (HAVE_SYSCTLBYNAME)
  ruint32 count;
  size_t size = sizeof (ruint32);

  if (sysctlbyname ("hw.logicalcpu", &count, &size, NULL, 0) == 0)
    ret = count;
#elif defined (R_OS_LINUX)
  RBitset * online;
  if (r_bitset_init_stack (online, r_sys_cpu_linux_max_cpus ())) {
    r_bitset_set_from_human_readable_file (online, R_SYSFS_CPU "/online", NULL);
    ret = r_bitset_popcount (online);
  }
#endif

  return ret;
}

ruint
r_sys_cpu_allowed_count (void)
{
  RBitset * cpuset;
  ruint ret;

  if (r_bitset_init_stack (cpuset, r_sys_cpuset_max ()) &&
      r_sys_cpuset_allowed (cpuset))
    ret = (ruint)r_bitset_popcount (cpuset);
  else
    ret = 0;

  return ret;
}

ruint
r_sys_cpu_max_count (void)
{
  ruint ret;

#if defined (R_OS_WIN32)
  ret = sizeof (ULONGLONG) * 8;
#elif defined (HAVE_SYSCTLBYNAME)
  ret = 256;
#elif defined (R_OS_LINUX)
  ret = r_sys_cpu_linux_max_cpus ();
#else
  ret = r_sys_cpu_logical_count ();
#endif

  return ret;
}

ruint
r_sys_cpuset_max (void)
{
  ruint ret = r_sys_cpu_max_count ();
  return MAX (ret, 1024);
}

RBitset *
r_sys_cpuset_new (void)
{
  RBitset * ret = NULL;
  if (!r_bitset_init_heap (ret, r_sys_cpuset_max ()))
    ret = NULL;
  return ret;
}

rboolean
r_sys_cpuset_possible (RBitset * cpuset)
{
  if (R_UNLIKELY (cpuset == NULL)) return FALSE;

  r_bitset_clear (cpuset);
#if defined (R_OS_LINUX)
  return r_bitset_set_from_human_readable_file (cpuset, R_SYSFS_CPU "/possible", NULL);
#else
  return r_bitset_set_n_bits_at (cpuset, r_sys_cpu_logical_count (), 0, TRUE);
#endif
}

rboolean
r_sys_cpuset_present (RBitset * cpuset)
{
  if (R_UNLIKELY (cpuset == NULL)) return FALSE;

  r_bitset_clear (cpuset);
#if defined (R_OS_LINUX)
  return r_bitset_set_from_human_readable_file (cpuset, R_SYSFS_CPU "/present", NULL);
#else
  return r_bitset_set_n_bits_at (cpuset, r_sys_cpu_logical_count (), 0, TRUE);
#endif
}

rboolean
r_sys_cpuset_online (RBitset * cpuset)
{
  if (R_UNLIKELY (cpuset == NULL)) return FALSE;

  r_bitset_clear (cpuset);
#if defined (R_OS_LINUX)
  return r_bitset_set_from_human_readable_file (cpuset, R_SYSFS_CPU "/online", NULL);
#else
  return r_bitset_set_n_bits_at (cpuset, r_sys_cpu_logical_count (), 0, TRUE);
#endif
}

rboolean
r_sys_cpuset_allowed (RBitset * cpuset)
{
  rboolean ret = FALSE;

  if (R_UNLIKELY (cpuset == NULL)) return FALSE;

  r_bitset_clear (cpuset);
#if defined (R_OS_LINUX)
  if (r_bitset_set_from_human_readable_file (cpuset, R_SYSFS_CPU "/online", NULL)) {
    RFile * f;

    if ((f = r_file_open ("/proc/self/status", "r")) != NULL) {
      rchar buf[256];
      while (r_file_read_line (f, buf, sizeof (buf)) == R_FILE_ERROR_OK) {
        if (r_str_has_prefix (buf, "Cpus_allowed_list:")) {
          RBitset * bs;
          ret = r_bitset_init_stack (bs, cpuset->bits) &&
            r_bitset_set_from_human_readable (bs, buf + 18, NULL) &&
            r_bitset_and (cpuset, cpuset, bs);
          break;
        }
      }
      r_file_unref (f);
    }
  }
#else
  ret = r_bitset_set_n_bits_at (cpuset, r_sys_cpu_logical_count (), 0, TRUE);
#endif
  return ret;
}

rboolean
r_sys_cpuset_for_node (RBitset * cpuset, ruint node)
{
  rboolean ret = FALSE;

  if (R_UNLIKELY (cpuset == NULL)) return FALSE;

  r_bitset_clear (cpuset);
#if defined (R_OS_WIN32)
  {
    ULONGLONG mask = 0;
    if (node < RUINT8_MAX && GetNumaNodeProcessorMask ((ruchar)node, &mask))
      ret = r_bitset_set_u64_at (cpuset, mask, 0);

    /* A single node owns every online CPU; fall back to that when the
     * per-node mask query yields nothing (empty mask or failed call). */
    if (mask == 0 && node == 0 && r_sys_node_count () == 1)
      ret = r_sys_cpuset_online (cpuset);
  }
#elif defined (R_OS_LINUX)
  {
    rchar tmp[256];
    r_snprintf (tmp, sizeof (tmp), R_SYSFS_NODE_FMT "/cpulist", (ruint)node);
    ret = r_bitset_set_from_human_readable_file (cpuset, tmp, NULL);
  }
#elif defined (HAVE_SYSCTLBYNAME)
  {
    size_t size = 0;
    if (sysctlbyname("hw.cacheconfig", NULL, &size, NULL, 0) == 0) {
      ruint64 * cc = r_alloca (size);
      if (sysctlbyname("hw.cacheconfig", cc, &size, NULL, 0) == 0 &&
          node < r_sys_cpu_logical_count () / cc[0]) {
        ret = r_bitset_set_n_bits_at (cpuset, cc[0], node * cc[0], TRUE);
      }
    }
  }
#else
  /* Present the machine as the single node it is. */
  if (node == 0)
    ret = r_sys_cpuset_online (cpuset);
#endif

  return ret;
}

ruint
r_sys_node_count (void)
{
  ruint ret = 0;

#if defined (R_OS_WIN32)
  ULONG hnn = 0;
  if (GetNumaHighestNodeNumber (&hnn))
    ret = ((ruint)hnn) + 1;
#elif defined (HAVE_SYSCTLBYNAME)
  size_t size = 0;

  if (sysctlbyname("hw.cacheconfig", NULL, &size, NULL, 0) == 0) {
    ruint64 * cc = r_alloca (size);
    if (sysctlbyname("hw.cacheconfig", cc, &size, NULL, 0) == 0)
      ret = r_sys_cpu_logical_count () / cc[0];
  }
#elif defined (R_OS_LINUX)
  RBitset * online;
  if (r_bitset_init_stack (online, r_sys_cpu_linux_max_cpus ())) {
    r_bitset_set_from_human_readable_file (online, R_SYSFS_NODE "/online", NULL);
    ret = r_bitset_popcount (online);
  }
#else
  /* Flat single node, matching r_sys_cpuset_for_node's fallback. */
  ret = (r_sys_cpu_logical_count () > 0) ? 1 : 0;
#endif

  return ret;
}

ruint
r_sys_node_count_with_online_cpus (void)
{
  ruint ret;
  RBitset * nodeset;

  if (r_bitset_init_stack (nodeset, r_sys_nodeset_max ()) &&
      r_sys_nodeset_with_online_cpus (nodeset))
    ret = (ruint)r_bitset_popcount (nodeset);
  else
    ret = 0;

  return ret;
}

ruint
r_sys_node_count_with_allowed_cpus (void)
{
  ruint ret;
  RBitset * nodeset;

  if (r_bitset_init_stack (nodeset, r_sys_nodeset_max ()) &&
      r_sys_nodeset_with_allowed_cpus (nodeset))
    ret = (ruint)r_bitset_popcount (nodeset);
  else
    ret = 0;

  return ret;
}

ruint
r_sys_nodeset_max (void)
{
  return r_sys_cpuset_max ();
}

RBitset *
r_sys_nodeset_new (void)
{
  return r_sys_cpuset_new ();
}

rboolean
r_sys_nodeset_possible (RBitset * nodeset)
{
  if (R_UNLIKELY (nodeset == NULL)) return FALSE;

  r_bitset_clear (nodeset);
#if defined (R_OS_LINUX)
  return r_bitset_set_from_human_readable_file (nodeset, R_SYSFS_NODE "/possible", NULL);
#else
  return r_bitset_set_n_bits_at (nodeset, r_sys_node_count (), 0, TRUE);
#endif
}

rboolean
r_sys_nodeset_online (RBitset * nodeset)
{
  if (R_UNLIKELY (nodeset == NULL)) return FALSE;

  r_bitset_clear (nodeset);
#if defined (R_OS_LINUX)
  return r_bitset_set_from_human_readable_file (nodeset, R_SYSFS_NODE "/online", NULL);
#else
  return r_bitset_set_n_bits_at (nodeset, r_sys_node_count (), 0, TRUE);
#endif
}

rboolean
r_sys_nodeset_with_online_cpus (RBitset * nodeset)
{
  RBitset * cpuset;

  return r_bitset_init_stack (cpuset, r_sys_cpuset_max ()) &&
    r_sys_cpuset_online (cpuset) &&
    r_sys_nodeset_for_cpuset (nodeset, cpuset);
}

rboolean
r_sys_nodeset_with_allowed_cpus (RBitset * nodeset)
{
  RBitset * cpuset;

  return r_bitset_init_stack (cpuset, r_sys_cpuset_max ()) &&
    r_sys_cpuset_allowed (cpuset) &&
    r_sys_nodeset_for_cpuset (nodeset, cpuset);
}

rboolean
r_sys_nodeset_for_cpuset (RBitset * nodeset, const RBitset * cpuset)
{
  ruint i;
  RBitset * cpuset_node;

  if (R_UNLIKELY (nodeset == NULL)) return FALSE;
  if (cpuset == NULL)
    return r_sys_nodeset_online (nodeset);
  if (R_UNLIKELY (!r_bitset_init_stack (cpuset_node, r_sys_cpuset_max ()))) return FALSE;

  r_bitset_clear (nodeset);
  for (i = 0; r_sys_cpuset_for_node (cpuset_node, i); i++, r_bitset_clear (cpuset_node)) {
    if (r_bitset_and (cpuset_node, cpuset_node, cpuset) &&
        r_bitset_popcount (cpuset_node) > 0)
      r_bitset_set_bit (nodeset, i, TRUE);
  }

  return TRUE;
}



struct RSysTopology {
  RRef ref;

#if defined (R_OS_WIN32)
  PSYSTEM_LOGICAL_PROCESSOR_INFORMATION lpi;
  ruint     lpicount;
#endif
#if defined (HAVE_CALLNTPOWERINFORMATION)
  PROCESSOR_POWER_INFORMATION * ppi;
  ruint     ppicount;
#endif
#if defined (HAVE_SYSCTLBYNAME)
  rsize     cachelvl;
  ruint64 * cachecfg;
  rsize     cachesizelvl;
  ruint64 * cachesize;
  ruint64   cachelinesize;
#endif

  RBitset * nodeset;
  rsize nodecount;
  RSysNode ** nodes;
};
struct RSysNode {
  RRef ref;

  rsize idx;
  ruint64 availablemem;
  ruint64 totalmem;

  rsize * distance;
  rsize distancecount;

  RBitset * cpuset;
  rsize cpucount;
  RSysCpu ** cpus;
};
struct RSysCpu {
  RRef ref;
  rsize idx;

  RSysNode * node;

  rsize core;
  rsize package;
  RBitset * siblings;

  ruint64 freqmax;
  ruint64 freqmin;

  rsize cachecount;
  RSysCpuCache * caches;
  RBitset ** cachecpuset;
};

typedef struct {
  RSysTopology * topo;
  RSysNode * node;
} RSysCpuDiscoverCtx;

static void
r_sys_topology_free (RSysTopology * topo)
{
  if (R_LIKELY (topo != NULL)) {
    rsize i;
#if defined (R_OS_WIN32)
    r_free (topo->lpi);
#endif
#if defined (HAVE_CALLNTPOWERINFORMATION)
    r_free (topo->ppi);
#endif
#if defined (HAVE_SYSCTLBYNAME)
    r_free (topo->cachecfg);
    r_free (topo->cachesize);
#endif
    for (i = 0; i < topo->nodecount; i++)
      r_sys_node_unref (topo->nodes[i]);
    r_free (topo->nodes);
    r_free (topo->nodeset);
    r_free (topo);
  }
}

static void
r_sys_node_free (RSysNode * node)
{
  if (R_LIKELY (node != NULL)) {
    rsize i;
    for (i = 0; i < node->cpucount; i++)
      r_sys_cpu_unref (node->cpus[i]);
    r_free (node->cpus);
    r_free (node->cpuset);
    r_free (node->distance);
    r_free (node);
  }
}

static void
r_sys_cpu_free (RSysCpu * cpu)
{
  if (R_LIKELY (cpu != NULL)) {
    rsize i;
    for (i = 0; i < cpu->cachecount; i++)
      r_free (cpu->cachecpuset[i]);
    r_free (cpu->cachecpuset);
    r_free (cpu->caches);
    r_free (cpu->siblings);
    r_free (cpu);
  }
}

#if defined (R_OS_LINUX)
/* An absent attribute and sysfs's own -1 both land on RUINT_MAX. */
static rsize
r_sys_cpu_linux_read_id (const rchar * path)
{
  ruint v = r_file_read_uint (path, RUINT_MAX);
  return v != RUINT_MAX ? (rsize)v : R_SYS_ID_UNKNOWN;
}
#endif

#if defined (R_OS_WIN32)
/* GetLogicalProcessorInformation groups CPUs into cores and packages
 * without naming either, so the group's ordinal becomes the id. */
static void
r_sys_cpu_win32_discover (RSysCpu * cpu, const RSysTopology * topo)
{
  ULONG_PTR mask;
  ruint i, cores = 0, packages = 0;

  if (topo->lpi == NULL || cpu->idx >= sizeof (ULONG_PTR) * 8)
    return;
  mask = ((ULONG_PTR)1) << cpu->idx;

  for (i = 0; i < topo->lpicount; i++) {
    if (topo->lpi[i].Relationship == RelationProcessorCore) {
      if ((topo->lpi[i].ProcessorMask & mask) != 0) {
        cpu->core = cores;
        r_bitset_set_u64_at (cpu->siblings,
            (ruint64)topo->lpi[i].ProcessorMask, 0);
      }
      cores++;
    } else if (topo->lpi[i].Relationship == RelationProcessorPackage) {
      if ((topo->lpi[i].ProcessorMask & mask) != 0)
        cpu->package = packages;
      packages++;
    }
  }
}
#endif

/* L1i/L1d plus L2..L4 is the deepest any of the sources reports. */
#define R_SYS_CPU_CACHE_MAX  16

typedef struct {
  rsize count;
  RSysCpuCache cache[R_SYS_CPU_CACHE_MAX];
  RBitset * cpuset[R_SYS_CPU_CACHE_MAX];
} RSysCpuCaches;

/* Only sysfs already enumerates core-outwards. */
static void
r_sys_cpu_caches_sort (RSysCpuCaches * c)
{
  rsize i, j;

  for (i = 1; i < c->count; i++) {
    RSysCpuCache cache = c->cache[i];
    RBitset * cpuset = c->cpuset[i];

    for (j = i; j > 0 && c->cache[j - 1].level > cache.level; j--) {
      c->cache[j] = c->cache[j - 1];
      c->cpuset[j] = c->cpuset[j - 1];
    }
    c->cache[j] = cache;
    c->cpuset[j] = cpuset;
  }
}

static void
r_sys_cpu_caches_commit (RSysCpu * cpu, RSysCpuCaches * c)
{
  if (c->count == 0)
    return;

  r_sys_cpu_caches_sort (c);
  cpu->caches = r_memdup (c->cache, sizeof (RSysCpuCache) * c->count);
  cpu->cachecpuset = r_memdup (c->cpuset, sizeof (RBitset *) * c->count);

  if (R_LIKELY (cpu->caches != NULL && cpu->cachecpuset != NULL)) {
    cpu->cachecount = c->count;
  } else {
    rsize i;
    for (i = 0; i < c->count; i++)
      r_free (c->cpuset[i]);
    r_free (cpu->caches);
    r_free (cpu->cachecpuset);
    cpu->caches = NULL;
    cpu->cachecpuset = NULL;
  }
}

#if defined (R_OS_LINUX)
static rboolean
r_sys_read_first_line (const rchar * path, rchar * buf, rsize size)
{
  RFile * f;
  rboolean ret = FALSE;

  if ((f = r_file_open (path, "r")) != NULL) {
    ret = r_file_read_line (f, buf, size) == R_FILE_ERROR_OK;
    r_file_unref (f);
  }

  return ret;
}

/* sysfs reports cache capacity with a unit suffix ("48K", "24576K"). */
static rsize
r_sys_cpu_linux_read_bytes (const rchar * path)
{
  rchar buf[64];
  rsize ret = 0;

  if (r_sys_read_first_line (path, buf, sizeof (buf))) {
    const rchar * end;
    RStrParse res;
    ruint64 v = r_str_to_uint64 (buf, &end, 10, &res);

    if (res == R_STR_PARSE_OK) {
      switch (*end) {
        case 'K': case 'k': v *= 1024; break;
        case 'M': case 'm': v *= 1024 * 1024; break;
        case 'G': case 'g': v *= 1024 * 1024 * 1024; break;
        default: break;
      }
      ret = (rsize)v;
    }
  }

  return ret;
}

static void
r_sys_cpu_linux_discover_caches (rsize idx, RSysCpuCaches * c)
{
  rchar dir[256], path[288], type[32];
  ruint i;

  for (i = 0; c->count < R_SYS_CPU_CACHE_MAX; i++) {
    RSysCpuCache * cache = &c->cache[c->count];
    ruint level;

    r_snprintf (dir, sizeof (dir), R_SYSFS_CPU_CACHE_FMT, (ruint)idx, i);
    r_snprintf (path, sizeof (path), "%s/level", dir);
    if ((level = r_file_read_uint (path, 0)) == 0)
      break;

    r_memclear (cache, sizeof (*cache));
    cache->level = level;
    r_snprintf (path, sizeof (path), "%s/type", dir);
    if (r_sys_read_first_line (path, type, sizeof (type))) {
      if (r_str_has_prefix (type, "Data"))
        cache->type = R_SYS_CPU_CACHE_DATA;
      else if (r_str_has_prefix (type, "Instruction"))
        cache->type = R_SYS_CPU_CACHE_INSTRUCTION;
    }
    r_snprintf (path, sizeof (path), "%s/size", dir);
    cache->size = r_sys_cpu_linux_read_bytes (path);
    r_snprintf (path, sizeof (path), "%s/coherency_line_size", dir);
    cache->linesize = r_file_read_uint (path, 0);
    r_snprintf (path, sizeof (path), "%s/ways_of_associativity", dir);
    cache->ways = r_file_read_uint (path, 0);
    r_snprintf (path, sizeof (path), "%s/number_of_sets", dir);
    cache->sets = r_file_read_uint (path, 0);

    if ((c->cpuset[c->count] = r_sys_cpuset_new ()) != NULL) {
      r_snprintf (path, sizeof (path), "%s/shared_cpu_list", dir);
      r_bitset_set_from_human_readable_file (c->cpuset[c->count], path, NULL);
      if (r_bitset_popcount (c->cpuset[c->count]) == 0)
        r_bitset_set_bit (c->cpuset[c->count], idx, TRUE);
    }
    c->count++;
  }
}
#endif

#if defined (R_OS_WIN32)
static RSysCpuCacheType
r_sys_cpu_win32_cache_type (PROCESSOR_CACHE_TYPE type)
{
  switch (type) {
    case CacheInstruction:  return R_SYS_CPU_CACHE_INSTRUCTION;
    case CacheData:         return R_SYS_CPU_CACHE_DATA;
    case CacheTrace:        return R_SYS_CPU_CACHE_TRACE;
    default:                return R_SYS_CPU_CACHE_UNIFIED;
  }
}

static void
r_sys_cpu_win32_discover_caches (rsize idx, const RSysTopology * topo,
    RSysCpuCaches * c)
{
  ULONG_PTR mask;
  ruint i;

  if (topo->lpi == NULL || idx >= sizeof (ULONG_PTR) * 8)
    return;
  mask = ((ULONG_PTR)1) << idx;

  for (i = 0; i < topo->lpicount && c->count < R_SYS_CPU_CACHE_MAX; i++) {
    const CACHE_DESCRIPTOR * cd = &topo->lpi[i].Cache;
    RSysCpuCache * cache = &c->cache[c->count];

    if (topo->lpi[i].Relationship != RelationCache ||
        (topo->lpi[i].ProcessorMask & mask) == 0)
      continue;

    r_memclear (cache, sizeof (*cache));
    cache->level = cd->Level;
    cache->type = r_sys_cpu_win32_cache_type (cd->Type);
    cache->size = cd->Size;
    cache->linesize = cd->LineSize;
    /* CACHE_FULLY_ASSOCIATIVE is a marker, not a ways count. */
    if (cd->Associativity != CACHE_FULLY_ASSOCIATIVE)
      cache->ways = cd->Associativity;
    if (cache->linesize > 0 && cache->ways > 0)
      cache->sets = cache->size / (cache->linesize * cache->ways);

    if ((c->cpuset[c->count] = r_sys_cpuset_new ()) != NULL)
      r_bitset_set_u64_at (c->cpuset[c->count],
          (ruint64)topo->lpi[i].ProcessorMask, 0);
    c->count++;
  }
}
#endif

#if defined (HAVE_SYSCTLBYNAME)
/* The hw.* cache keys are uint32 on some Darwin releases, uint64 on
 * others; reading the wrong width leaves half the value uninitialised. */
static ruint64
r_sys_sysctl_u64 (const rchar * name)
{
  ruint64 v64 = 0;
  ruint32 v32 = 0;
  size_t size = sizeof (v64);

  if (sysctlbyname (name, &v64, &size, NULL, 0) == 0 && size == sizeof (v64))
    return v64;

  size = sizeof (v32);
  if (sysctlbyname (name, &v32, &size, NULL, 0) == 0 && size == sizeof (v32))
    return v32;

  return 0;
}

static void
r_sys_cpu_darwin_add_cache (rsize idx, const RSysTopology * topo,
    RSysCpuCaches * c, ruint level, RSysCpuCacheType type, rsize size)
{
  RSysCpuCache * cache = &c->cache[c->count];
  rsize share = 1;

  if (size == 0 || c->count >= R_SYS_CPU_CACHE_MAX)
    return;

  /* hw.cacheconfig[n] is the number of logical CPUs sharing level n,
   * and Darwin enumerates them consecutively. */
  if (level < topo->cachelvl && topo->cachecfg[level] > 0)
    share = (rsize)topo->cachecfg[level];

  r_memclear (cache, sizeof (*cache));
  cache->level = level;
  cache->type = type;
  cache->size = size;
  cache->linesize = (rsize)topo->cachelinesize;

  if ((c->cpuset[c->count] = r_sys_cpuset_new ()) != NULL)
    r_bitset_set_n_bits_at (c->cpuset[c->count], share,
        (idx / share) * share, TRUE);
  c->count++;
}

static void
r_sys_cpu_darwin_discover_caches (rsize idx, const RSysTopology * topo,
    RSysCpuCaches * c)
{
  ruint64 l1d = r_sys_sysctl_u64 ("hw.l1dcachesize");
  ruint64 l1i = r_sys_sysctl_u64 ("hw.l1icachesize");
  rsize level;

  /* hw.cachesize[0] is the memory size and [1..] the cache levels,
   * whose L1 entry is the data cache alone. */
  if (l1d > 0 || l1i > 0) {
    r_sys_cpu_darwin_add_cache (idx, topo, c, 1, R_SYS_CPU_CACHE_DATA,
        (rsize)l1d);
    r_sys_cpu_darwin_add_cache (idx, topo, c, 1, R_SYS_CPU_CACHE_INSTRUCTION,
        (rsize)l1i);
    level = 2;
  } else {
    level = 1;
  }

  for (; level < topo->cachesizelvl; level++) {
    r_sys_cpu_darwin_add_cache (idx, topo, c, (ruint)level,
        R_SYS_CPU_CACHE_UNIFIED, (rsize)topo->cachesize[level]);
  }
}
#endif

static RSysCpu *
r_sys_cpu_discover (rsize idx, RSysNode * node, RSysTopology * topo)
{
  RSysCpu * ret;

  (void) topo;

  if ((ret = r_mem_new0 (RSysCpu)) != NULL) {
    r_ref_init (ret, r_sys_cpu_free);
    ret->idx = idx;
    ret->node = node;
    ret->core = R_SYS_ID_UNKNOWN;
    ret->package = R_SYS_ID_UNKNOWN;
    ret->siblings = r_sys_cpuset_new ();

#if defined (R_OS_WIN32)
    r_sys_cpu_win32_discover (ret, topo);
#if defined (HAVE_CALLNTPOWERINFORMATION)
    if (topo->ppi != NULL && idx < topo->ppicount)
      ret->freqmax = ((ruint64)topo->ppi[idx].MaxMhz) * 1000;
#endif
#elif defined (R_OS_LINUX)
    {
      rchar tmp[256];

      r_snprintf (tmp, sizeof (tmp), R_SYSFS_CPU_FMT R_SYSFS_CPU_TOPO_CORE_ID,
          (ruint)idx);
      ret->core = r_sys_cpu_linux_read_id (tmp);
      r_snprintf (tmp, sizeof (tmp), R_SYSFS_CPU_FMT R_SYSFS_CPU_TOPO_PKG_ID,
          (ruint)idx);
      ret->package = r_sys_cpu_linux_read_id (tmp);
      r_snprintf (tmp, sizeof (tmp),
          R_SYSFS_CPU_FMT R_SYSFS_CPU_TOPO_THR_SIB_LST, (ruint)idx);
      r_bitset_set_from_human_readable_file (ret->siblings, tmp, NULL);

      /* cpufreq reports kHz already. */
      r_snprintf (tmp, sizeof (tmp), R_SYSFS_CPU_FMT R_SYSFS_CPU_FREQ_MAX,
          (ruint)idx);
      ret->freqmax = r_file_read_uint (tmp, 0);
      r_snprintf (tmp, sizeof (tmp), R_SYSFS_CPU_FMT R_SYSFS_CPU_FREQ_MIN,
          (ruint)idx);
      ret->freqmin = r_file_read_uint (tmp, 0);
    }
#elif defined (HAVE_SYSCTLBYNAME)
    {
      /* Darwin names no per-CPU ids, but enumerates logical CPUs
       * core-major, so the aggregate ratios recover them. */
      ruint logical = r_sys_cpu_logical_count ();
      ruint threads = r_sys_cpu_physical_count ();
      ruint pkgs = r_sys_cpu_packages ();

      threads = (threads > 0) ? logical / threads : 0;
      pkgs = (pkgs > 0) ? logical / pkgs : 0;

      if (threads > 0) {
        ret->core = idx / threads;
        r_bitset_set_n_bits_at (ret->siblings, threads,
            ret->core * threads, TRUE);
      }
      if (pkgs > 0)
        ret->package = idx / pkgs;

      /* hw.cpufrequency_* is in Hz. */
      ret->freqmax = r_sys_sysctl_u64 ("hw.cpufrequency_max") / 1000;
      ret->freqmin = r_sys_sysctl_u64 ("hw.cpufrequency_min") / 1000;
    }
#endif

    if (r_bitset_popcount (ret->siblings) == 0)
      r_bitset_set_bit (ret->siblings, idx, TRUE);

    R_STMT_START {
      RSysCpuCaches caches = { 0, };
#if defined (R_OS_WIN32)
      r_sys_cpu_win32_discover_caches (idx, topo, &caches);
#elif defined (R_OS_LINUX)
      r_sys_cpu_linux_discover_caches (idx, &caches);
#elif defined (HAVE_SYSCTLBYNAME)
      r_sys_cpu_darwin_discover_caches (idx, topo, &caches);
#endif
      r_sys_cpu_caches_commit (ret, &caches);
    } R_STMT_END;
  }

  return ret;
}

static void
r_sys_topology_prepend_cpu (rsize bit, rpointer data)
{
  RSysCpuDiscoverCtx * ctx = data;
  ctx->node->cpus[ctx->node->cpucount++] =
    r_sys_cpu_discover (bit, ctx->node, ctx->topo);
}

#if defined (R_OS_LINUX)
/* The per-node meminfo lines read "Node N <key> <n> kB". */
static ruint64
r_sys_node_meminfo (rsize idx, const rchar * key)
{
  rchar path[256];
  RFile * f;
  ruint64 ret = 0;

  r_snprintf (path, sizeof (path), R_SYSFS_NODE_FMT "/meminfo", (ruint)idx);
  if ((f = r_file_open (path, "r")) != NULL) {
    rchar buf[256];
    rsize keylen = r_strlen (key);

    while (r_file_read_line (f, buf, sizeof (buf)) == R_FILE_ERROR_OK) {
      rchar * p;
      if ((p = r_strstr (buf, key)) != NULL) {
        RStrParse res;
        ruint64 kb = r_str_to_uint64 (p + keylen, NULL, 10, &res);
        if (res == R_STR_PARSE_OK)
          ret = kb * 1024;
        break;
      }
    }
    r_file_unref (f);
  }

  return ret;
}

static void
r_sys_node_linux_distance (RSysNode * node)
{
  rchar path[256], buf[1024];
  /* No entry is shorter than a digit plus a separator. */
  rsize dist[sizeof (buf) / 2];
  const rchar * p;
  rsize count = 0;

  r_snprintf (path, sizeof (path), R_SYSFS_NODE_FMT "/distance",
      (ruint)node->idx);
  if (!r_sys_read_first_line (path, buf, sizeof (buf)))
    return;

  /* A filled buffer with no newline was cut mid-number. */
  if (r_strlen (buf) == sizeof (buf) - 1 && r_strrchr (buf, '\n') == NULL) {
    rchar * cut = r_strrchr (buf, ' ');

    if (cut == NULL)
      return;
    *cut = '\0';
  }

  for (p = buf; count < R_N_ELEMENTS (dist); count++) {
    RStrParse res;
    const rchar * end;
    ruint64 v = r_str_to_uint64 (p, &end, 10, &res);

    if (res != R_STR_PARSE_OK)
      break;
    dist[count] = (rsize)v;
    p = end;
  }

  if (count > 0 &&
      (node->distance = r_memdup (dist, sizeof (rsize) * count)) != NULL)
    node->distancecount = count;
}
#endif

static RSysNode *
r_sys_node_discover (rsize idx, RSysTopology * topo)
{
  RSysNode * ret;

  if ((ret = r_mem_new0 (RSysNode)) != NULL) {
    RSysCpuDiscoverCtx ctx;

    r_ref_init (ret, r_sys_node_free);
    ret->idx = idx;
    ret->cpuset = r_sys_cpuset_new ();
    r_sys_cpuset_for_node (ret->cpuset, (ruint)idx);
    ret->cpus = r_mem_new_n (RSysCpu *, r_bitset_popcount (ret->cpuset));
    ctx.topo = topo;
    ctx.node = ret;
    r_bitset_foreach (ret->cpuset, TRUE, r_sys_topology_prepend_cpu, &ctx);

#if defined (R_OS_WIN32)
    {
      ULONGLONG availmem = 0;
      MEMORYSTATUSEX ms = { 0, };

      GetNumaAvailableMemoryNode ((ruchar)idx, &availmem);
      ret->availablemem = availmem;

      /* No per-node total to ask for, but on one node it is the
       * machine's. */
      ms.dwLength = sizeof (ms);
      if (r_sys_node_count () == 1 && GlobalMemoryStatusEx (&ms))
        ret->totalmem = ms.ullTotalPhys;
    }
#elif defined (R_OS_LINUX)
    ret->availablemem = r_sys_node_meminfo (idx, "MemFree:");
    ret->totalmem = r_sys_node_meminfo (idx, "MemTotal:");
    r_sys_node_linux_distance (ret);
#elif defined (HAVE_SYSCTLBYNAME)
    /* Darwin has no per-node memory; only the flat case is answerable. */
    if (r_sys_node_count () == 1)
      ret->totalmem = r_sys_sysctl_u64 ("hw.memsize");
#endif
  }

  return ret;
}

static void
r_sys_topology_prepend_node (rsize bit, rpointer data)
{
  RSysTopology * topo = data;
  topo->nodes[topo->nodecount++] = r_sys_node_discover (bit, topo);
}

RSysTopology *
r_sys_topology_discover (void)
{
  RSysTopology * ret;

  if ((ret = r_mem_new0 (RSysTopology)) != NULL) {
    r_ref_init (ret, r_sys_topology_free);
    ret->nodeset = r_sys_nodeset_new ();

    R_STMT_START {
#if defined (R_OS_WIN32)
      ULONG hnn = 0;
      ret->lpi = r_sys_cpu_win32_get_logical_proc_info (&ret->lpicount);
#if defined (HAVE_CALLNTPOWERINFORMATION)
      ret->ppi = r_sys_cpu_win32_get_power_info (&ret->ppicount);
#endif
      if (GetNumaHighestNodeNumber (&hnn))
        r_bitset_set_n_bits_at (ret->nodeset, hnn + 1, 0, TRUE);
#elif defined (HAVE_SYSCTLBYNAME)
      size_t size = 0;
      if (sysctlbyname("hw.cacheconfig", NULL, &size, NULL, 0) == 0) {
        ret->cachecfg = r_malloc (size);
        ret->cachelvl = size / sizeof (ruint64);
        if (sysctlbyname("hw.cacheconfig", ret->cachecfg, &size, NULL, 0) == 0)
          r_bitset_set_n_bits_at (ret->nodeset, r_sys_cpu_logical_count () / ret->cachecfg[0], 0, TRUE);
      }
      size = 0;
      if (sysctlbyname("hw.cachesize", NULL, &size, NULL, 0) == 0) {
        ret->cachesize = r_malloc (size);
        ret->cachesizelvl = size / sizeof (ruint64);
        if (sysctlbyname("hw.cachesize", ret->cachesize, &size, NULL, 0) != 0)
          ret->cachesizelvl = 0;
      }
      ret->cachelinesize = r_sys_sysctl_u64 ("hw.cachelinesize");
#elif defined (R_OS_LINUX)
      r_bitset_set_from_human_readable_file (ret->nodeset, R_SYSFS_NODE "/online", NULL);
#endif
    } R_STMT_END;

    if (R_LIKELY (r_bitset_popcount (ret->nodeset))) {
      ret->nodes = r_mem_new_n (RSysNode *, r_bitset_popcount (ret->nodeset));
      r_bitset_foreach (ret->nodeset, TRUE, r_sys_topology_prepend_node, ret);
    }
  }

  return ret;
}

rsize
r_sys_topology_node_count (const RSysTopology * topo)
{
  if (R_UNLIKELY (topo == NULL)) return 0;
  return topo->nodecount;
}

RSysNode *
r_sys_topology_node (RSysTopology * topo, rsize idx)
{
  if (R_UNLIKELY (topo == NULL)) return NULL;
  return idx < topo->nodecount ? r_sys_node_ref (topo->nodes[idx]) : NULL;
}

rboolean
r_sys_topology_node_cpuset (const RSysNode * node, RBitset * cpuset)
{
  if (R_UNLIKELY (node == NULL)) return FALSE;
  return r_bitset_copy (cpuset, node->cpuset);
}

rsize
r_sys_topology_node_cpu_count (const RSysNode * node)
{
  if (R_UNLIKELY (node == NULL)) return 0;
  return node->cpucount;
}

RSysCpu *
r_sys_topology_node_cpu (RSysNode * node, rsize idx)
{
  if (R_UNLIKELY (node == NULL)) return NULL;
  return idx < node->cpucount ? r_sys_cpu_ref (node->cpus[idx]) : NULL;
}

rsize
r_sys_topology_node_available_memory (const RSysNode * node)
{
  if (R_UNLIKELY (node == NULL)) return 0;
  return (rsize) MIN (node->availablemem, RSIZE_MAX);
}

rsize
r_sys_topology_node_total_memory (const RSysNode * node)
{
  if (R_UNLIKELY (node == NULL)) return 0;
  return (rsize) MIN (node->totalmem, RSIZE_MAX);
}

rsize
r_sys_topology_node_id (const RSysNode * node)
{
  if (R_UNLIKELY (node == NULL)) return R_SYS_ID_UNKNOWN;
  return node->idx;
}

rsize
r_sys_topology_node_distance (const RSysNode * node, rsize nodeid)
{
  if (R_UNLIKELY (node == NULL)) return 0;

  if (nodeid < node->distancecount)
    return node->distance[nodeid];

  /* The firmware tables normalise the diagonal to 10. */
  return nodeid == node->idx ? 10 : 0;
}

rsize
r_sys_topology_cpu_id (const RSysCpu * cpu)
{
  if (R_UNLIKELY (cpu == NULL)) return R_SYS_ID_UNKNOWN;
  return cpu->idx;
}

rsize
r_sys_topology_cpu_node_id (const RSysCpu * cpu)
{
  if (R_UNLIKELY (cpu == NULL || cpu->node == NULL)) return R_SYS_ID_UNKNOWN;
  return cpu->node->idx;
}

rsize
r_sys_topology_cpu_core_id (const RSysCpu * cpu)
{
  if (R_UNLIKELY (cpu == NULL)) return R_SYS_ID_UNKNOWN;
  return cpu->core;
}

rsize
r_sys_topology_cpu_package_id (const RSysCpu * cpu)
{
  if (R_UNLIKELY (cpu == NULL)) return R_SYS_ID_UNKNOWN;
  return cpu->package;
}

rboolean
r_sys_topology_cpu_siblings (const RSysCpu * cpu, RBitset * cpuset)
{
  if (R_UNLIKELY (cpu == NULL)) return FALSE;
  return r_bitset_copy (cpuset, cpu->siblings);
}

ruint64
r_sys_topology_cpu_max_frequency (const RSysCpu * cpu)
{
  if (R_UNLIKELY (cpu == NULL)) return 0;
  return cpu->freqmax;
}

ruint64
r_sys_topology_cpu_min_frequency (const RSysCpu * cpu)
{
  if (R_UNLIKELY (cpu == NULL)) return 0;
  return cpu->freqmin;
}

rsize
r_sys_topology_cpu_cache_count (const RSysCpu * cpu)
{
  if (R_UNLIKELY (cpu == NULL)) return 0;
  return cpu->cachecount;
}

rboolean
r_sys_topology_cpu_cache (const RSysCpu * cpu, rsize idx, RSysCpuCache * cache)
{
  if (R_UNLIKELY (cpu == NULL || cache == NULL)) return FALSE;
  if (R_UNLIKELY (idx >= cpu->cachecount)) return FALSE;

  *cache = cpu->caches[idx];
  return TRUE;
}

rboolean
r_sys_topology_cpu_cache_cpuset (const RSysCpu * cpu, rsize idx,
    RBitset * cpuset)
{
  if (R_UNLIKELY (cpu == NULL)) return FALSE;
  if (R_UNLIKELY (idx >= cpu->cachecount)) return FALSE;
  if (R_UNLIKELY (cpu->cachecpuset[idx] == NULL)) return FALSE;

  return r_bitset_copy (cpuset, cpu->cachecpuset[idx]);
}

