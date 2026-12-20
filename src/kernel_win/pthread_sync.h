#ifndef _PTHREAD_SYNC_H_
#define _PTHREAD_SYNC_H_

#ifndef WIN32_LEAN_AND_MEAN
# define WIN32_LEAN_AND_MEAN
#endif

#ifndef _WIN32_WINNT
# define _WIN32_WINNT 0x0601
#endif

#include <windows.h>
#include <time.h>

/*
 * pthread-compatible synchronization primitives implemented with WinAPI.
 * The types and functions used by the project are declared here; the
 * implementation is in pthread_sync.c.
 */

/* The mutex and condition variable types are pointer sized so that the
 * memory layout matches the pthread types used to build libstdc++. The
 * pointer-sized storage itself holds a WinAPI SRWLOCK/CONDITION_VARIABLE
 * (both are also pointer sized). */
typedef void *pthread_mutex_t;
typedef void *pthread_cond_t;

typedef unsigned pthread_mutexattr_t;
typedef int pthread_condattr_t;

typedef unsigned pthread_key_t;
typedef long pthread_once_t;

#define PTHREAD_ONCE_INIT 0

/* A zero-initialized SRWLOCK/CONDITION_VARIABLE is a valid initial state. */
#define PTHREAD_MUTEX_INITIALIZER	((pthread_mutex_t)0)
#define PTHREAD_COND_INITIALIZER	((pthread_cond_t)0)

#ifdef __cplusplus
extern "C" {
#endif

int pthread_once(pthread_once_t *once_control, void (*init_routine)(void));
int pthread_key_create(pthread_key_t *key, void (*destructor)(void *));
int pthread_key_delete(pthread_key_t key);
void *pthread_getspecific(pthread_key_t key);
int pthread_setspecific(pthread_key_t key, const void *value);

int pthread_mutexattr_init(pthread_mutexattr_t *attr);
int pthread_mutexattr_destroy(pthread_mutexattr_t *attr);
int pthread_mutexattr_settype(pthread_mutexattr_t *attr, int type);
int pthread_condattr_init(pthread_condattr_t *attr);
int pthread_condattr_destroy(pthread_condattr_t *attr);

int pthread_mutex_init(pthread_mutex_t *m, const void *attr);
int pthread_mutex_destroy(pthread_mutex_t *m);
int pthread_mutex_lock(pthread_mutex_t *m);
int pthread_mutex_trylock(pthread_mutex_t *m);
int pthread_mutex_timedlock(pthread_mutex_t *m, const struct timespec *abstime);
int pthread_mutex_unlock(pthread_mutex_t *m);

int pthread_cond_init(pthread_cond_t *c, const void *attr);
int pthread_cond_destroy(pthread_cond_t *c);
int pthread_cond_signal(pthread_cond_t *c);
int pthread_cond_broadcast(pthread_cond_t *c);
int pthread_cond_wait(pthread_cond_t *c, pthread_mutex_t *m);
int pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m,
						   const struct timespec *abstime);
int pthread_cond_timedwait_ms(pthread_cond_t *c, pthread_mutex_t *m, DWORD ms);

/* rwlock: implemented with SRWLOCK + CONDITION_VARIABLE to support unlock
 * without knowing the acquisition mode. */
#ifdef __cplusplus
}
#endif

typedef struct
{
	SRWLOCK lock;
	CONDITION_VARIABLE cond;
	int readers;
	int writer;
	int writers_waiting;
} pthread_rwlock_t;

#define PTHREAD_RWLOCK_INITIALIZER 	{ SRWLOCK_INIT, CONDITION_VARIABLE_INIT, 0, 0, 0 }

#ifdef __cplusplus
extern "C" {
#endif

int pthread_rwlock_init(pthread_rwlock_t *rw, const void *attr);
int pthread_rwlock_destroy(pthread_rwlock_t *rw);
int pthread_rwlock_rdlock(pthread_rwlock_t *rw);
int pthread_rwlock_tryrdlock(pthread_rwlock_t *rw);
int pthread_rwlock_wrlock(pthread_rwlock_t *rw);
int pthread_rwlock_trywrlock(pthread_rwlock_t *rw);
int pthread_rwlock_unlock(pthread_rwlock_t *rw);

#ifdef __cplusplus
}
#endif

#endif
