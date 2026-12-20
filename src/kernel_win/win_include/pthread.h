/*
  Minimal pthread.h for the Windows port.

  libstdc++'s gthr-default.h (pulled in by <string>, <atomic>, <mutex>, ...)
  includes <pthread.h>.  The Windows port must not depend on winpthreads, so
  this header shadows the system pthread.h (src/kernel_win/win_include is
  placed before the compiler include dirs).  pthread_mutex_t / pthread_cond_t
  map to the WinAPI based implementation in pthread_sync.c.
*/

#ifndef _WIN_PTHREAD_STUB_H_
#define _WIN_PTHREAD_STUB_H_

#include "pthread_sync.h"

typedef void *pthread_t;
typedef struct { int dummy; } pthread_attr_t;
#define PTHREAD_CREATE_JOINABLE 0
#define PTHREAD_CREATE_DETACHED 1
#define PTHREAD_MUTEX_RECURSIVE 1
#define PTHREAD_MUTEX_ERRORCHECK 2
#define PTHREAD_MUTEX_NORMAL 0
#define PTHREAD_MUTEX_TIMED_NP 0
#define PTHREAD_PROCESS_PRIVATE 0

struct sched_param
{
	int sched_priority;
};

/* libstdc++ gthr-default.h only needs the declarations below for its
 * inline wrappers; they are never called on MinGW (__gthread_active_p()
 * is 0). */
#ifdef __cplusplus
extern "C" {
#endif

pthread_t pthread_self(void);
int pthread_equal(pthread_t a, pthread_t b);
int sched_yield(void);
int sched_get_priority_max(int policy);
int sched_get_priority_min(int policy);
int pthread_setschedparam(pthread_t thread, int policy,
						  const struct sched_param *param);
int pthread_getschedparam(pthread_t thread, int *policy,
						  struct sched_param *param);

int pthread_attr_init(pthread_attr_t *attr);
int pthread_attr_destroy(pthread_attr_t *attr);
int pthread_attr_setdetachstate(pthread_attr_t *attr, int state);

int pthread_create(pthread_t *thread, const pthread_attr_t *attr,
				   void *(*start_routine)(void *), void *arg);
int pthread_join(pthread_t thread, void **retval);
int pthread_detach(pthread_t thread);
void pthread_exit(void *retval);
int pthread_cancel(pthread_t thread);

#ifdef __cplusplus
}
#endif

#endif
