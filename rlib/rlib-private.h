/* RLIB - Convenience library for useful things
 * Copyright (C) 2015  Haakon Sporsheim <haakon.sporsheim@gmail.com>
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
#ifndef __RLIB_PRIVATE_H__
#define __RLIB_PRIVATE_H__

#if !defined(RLIB_COMPILATION)
#error "rlib-private.h should only be used internally in rlib!"
#endif

#include <rlib/rtypes.h>
#include <rlib/rlog.h>

R_API_HIDDEN void r_ref__init (void);
R_API_HIDDEN void r_ref__deinit (void);

R_API_HIDDEN void r_ev_loop_init (void);
R_API_HIDDEN void r_ev_loop_deinit (void);

R_API_HIDDEN void r_log_init (void);
R_API_HIDDEN void r_log_deinit (void);

R_API_HIDDEN void r_crypto_openssl_init (void);

R_API_HIDDEN void r_http_client_init (void);
R_API_HIDDEN void r_http_server_init (void);

/* How many allocations have failed in this thread. A change tells that something failed for
 * lack of memory, where that can't be seen from what it returns. */
R_API_HIDDEN ruint r_mem_failures (void);
/* Counts one that failed elsewhere than in r_malloc and the like. */
R_API_HIDDEN void r_mem_failed (void);
R_API_HIDDEN void r_mem_allocator_init (void);
R_API_HIDDEN void r_mem_allocator_deinit (void);

R_API_HIDDEN void r_module_init (void);

R_API_HIDDEN void r_networking_init (void);
R_API_HIDDEN void r_networking_deinit (void);

R_API_HIDDEN void r_rtc_init (void);

R_API_HIDDEN void r_srtp_init (void);

R_API_HIDDEN void r_task_queue_init (void);

R_API_HIDDEN void r_test_init (void);

R_API_HIDDEN void r_thread_init (void);
R_API_HIDDEN void r_thread_deinit (void);

R_API_HIDDEN void r_time_init (void);

R_API_HIDDEN void r_tls_client_init (void);
R_API_HIDDEN void r_tls_server_init (void);

R_API_HIDDEN R_LOG_CATEGORY_DEFINE_EXTERN (rlib_logcat);

#endif /* __RLIB_PRIVATE_H__ */
