/* RLIB test helper: definitions for tests that need what rlib can be built
 * without. They are skipped if it isn't there. */
#ifndef __R_TEST_NEEDS_H__
#define __R_TEST_NEEDS_H__

#include <rlib/rtest.h>

#ifdef RLIB_HAVE_THREADS
#define THREADS_RTEST         RTEST
#define THREADS_RTEST_LOOP    RTEST_LOOP
#define THREADS_RTEST_STRESS  RTEST_STRESS
#else
#define THREADS_RTEST         SKIP_RTEST
#define THREADS_RTEST_LOOP    SKIP_RTEST_LOOP
#define THREADS_RTEST_STRESS  SKIP_RTEST_STRESS
#endif

#ifdef RLIB_HAVE_FILES
#define FILES_RTEST           RTEST
#else
#define FILES_RTEST           SKIP_RTEST
#endif

#ifdef RLIB_HAVE_SOCKETS
#define SOCKETS_RTEST         RTEST
#define SOCKETS_RTEST_LOOP    RTEST_LOOP
#else
#define SOCKETS_RTEST         SKIP_RTEST
#define SOCKETS_RTEST_LOOP    SKIP_RTEST_LOOP
#endif

#endif /* __R_TEST_NEEDS_H__ */
