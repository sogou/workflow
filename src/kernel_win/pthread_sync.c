/*
  WinAPI implementation of the pthread-compatible synchronization API
  declared in pthread_sync.h. Only mutex, condition variable and rwlock
  are provided.
*/

#include "pthread_sync.h"

/* once / TLS keys: used by libstdc++ for function-local statics and
 * thread specific initialization */
int pthread_once(pthread_once_t *once_control, void (*init_routine)(void))
{
	long prev = InterlockedCompareExchange((LONG *)once_control, 1, 0);

	if (prev == 0)
		init_routine();
	else
	{
		while (InterlockedCompareExchange((LONG *)once_control, 2, 1) == 1)
			Sleep(0);
	}

	return 0;
}

int pthread_key_create(pthread_key_t *key, void (*destructor)(void *))
{
	(void)destructor;
	*key = (pthread_key_t)(uintptr_t)TlsAlloc();
	return *key == (pthread_key_t)(uintptr_t)TLS_OUT_OF_INDEXES ? -1 : 0;
}

int pthread_key_delete(pthread_key_t key)
{
	return TlsFree((DWORD)key) ? 0 : -1;
}

void *pthread_getspecific(pthread_key_t key)
{
	return TlsGetValue((DWORD)key);
}

int pthread_setspecific(pthread_key_t key, const void *value)
{
	return TlsSetValue((DWORD)key, (LPVOID)value) ? 0 : -1;
}

static void __sync_ensure(void **p)
{
	/* winpthreads' static initializers are sentinel pointer values (-1, -2,
	 * -3). A zeroed SRWLOCK/CONDITION_VARIABLE is a valid initial state. */
	for (;;)
	{
		uintptr_t v = (uintptr_t)*p;

		if (v != (uintptr_t)-1 && v != (uintptr_t)-2 && v != (uintptr_t)-3)
			break;

		if (InterlockedCompareExchangePointer((PVOID volatile *)p, NULL,
											  (PVOID)v) == (PVOID)v)
			break;
	}
}

/* mutex: the pthread_mutex_t storage itself holds the SRWLOCK. */
static void __mutex_ensure(pthread_mutex_t *m)
{
	__sync_ensure((void **)m);
}

/* Same for the CONDITION_VARIABLE stored in pthread_cond_t. */
static void __cond_ensure(pthread_cond_t *c)
{
	__sync_ensure((void **)c);
}

int pthread_mutex_init(pthread_mutex_t *m, const void *attr)
{
	(void)attr;
	InitializeSRWLock((PSRWLOCK)m);
	return 0;
}

int pthread_mutex_destroy(pthread_mutex_t *m)
{
	(void)m;
	return 0;
}

int pthread_mutex_lock(pthread_mutex_t *m)
{
	__mutex_ensure(m);
	AcquireSRWLockExclusive((PSRWLOCK)m);
	return 0;
}

int pthread_mutex_trylock(pthread_mutex_t *m)
{
	__mutex_ensure(m);
	return TryAcquireSRWLockExclusive((PSRWLOCK)m) ? 0 : EBUSY;
}

int pthread_mutex_timedlock(pthread_mutex_t *m, const struct timespec *abstime)
{
	(void)abstime;
	return pthread_mutex_lock(m);
}

int pthread_mutex_unlock(pthread_mutex_t *m)
{
	__mutex_ensure(m);
	ReleaseSRWLockExclusive((PSRWLOCK)m);
	return 0;
}

/* condition variable: the pthread_cond_t storage holds CONDITION_VARIABLE. */
int pthread_cond_init(pthread_cond_t *c, const void *attr)
{
	(void)attr;
	InitializeConditionVariable((PCONDITION_VARIABLE)c);
	return 0;
}

int pthread_cond_destroy(pthread_cond_t *c)
{
	(void)c;
	return 0;
}

int pthread_cond_signal(pthread_cond_t *c)
{
	__cond_ensure(c);
	WakeConditionVariable((PCONDITION_VARIABLE)c);
	return 0;
}

int pthread_cond_broadcast(pthread_cond_t *c)
{
	__cond_ensure(c);
	WakeAllConditionVariable((PCONDITION_VARIABLE)c);
	return 0;
}

int pthread_cond_timedwait_ms(pthread_cond_t *c, pthread_mutex_t *m, DWORD ms)
{
	__cond_ensure(c);
	__mutex_ensure(m);
	if (SleepConditionVariableSRW((PCONDITION_VARIABLE)c, (PSRWLOCK)m, ms, 0))
		return 0;

	return GetLastError() == ERROR_TIMEOUT ? ETIMEDOUT : (int)GetLastError();
}

int pthread_cond_wait(pthread_cond_t *c, pthread_mutex_t *m)
{
	return pthread_cond_timedwait_ms(c, m, INFINITE);
}

int pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m,
						   const struct timespec *abstime)
{
	unsigned long long target;
	unsigned long long now;
	FILETIME ft;
	unsigned long long diff;

	if (abstime->tv_sec < 0)
		return EINVAL;

	target = ((unsigned long long)abstime->tv_sec + 11644473600ULL) *
			 10000000ULL + (unsigned long long)abstime->tv_nsec / 100;
	GetSystemTimeAsFileTime(&ft);
	now = ((unsigned long long)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
	if (target <= now)
		return ETIMEDOUT;

	diff = (target - now + 9999ULL) / 10000ULL;
	if (diff > 0x7fffffffULL)
		diff = 0x7fffffffULL;

	return pthread_cond_timedwait_ms(c, m, (DWORD)diff);
}

/* rwlock: SRWLOCK + CONDITION_VARIABLE so unlock does not need the mode */
int pthread_rwlock_init(pthread_rwlock_t *rw, const void *attr)
{
	(void)attr;
	InitializeSRWLock(&rw->lock);
	InitializeConditionVariable(&rw->cond);
	rw->readers = 0;
	rw->writer = 0;
	rw->writers_waiting = 0;
	return 0;
}

int pthread_rwlock_destroy(pthread_rwlock_t *rw)
{
	(void)rw;
	return 0;
}

int pthread_rwlock_rdlock(pthread_rwlock_t *rw)
{
	AcquireSRWLockExclusive(&rw->lock);
	while (rw->writer || rw->writers_waiting > 0)
		SleepConditionVariableSRW(&rw->cond, &rw->lock, INFINITE, 0);

	rw->readers++;
	ReleaseSRWLockExclusive(&rw->lock);
	return 0;
}

int pthread_rwlock_tryrdlock(pthread_rwlock_t *rw)
{
	int ret = EBUSY;

	AcquireSRWLockExclusive(&rw->lock);
	if (!rw->writer && rw->writers_waiting == 0)
	{
		rw->readers++;
		ret = 0;
	}

	ReleaseSRWLockExclusive(&rw->lock);
	return ret;
}

int pthread_rwlock_wrlock(pthread_rwlock_t *rw)
{
	AcquireSRWLockExclusive(&rw->lock);
	while (rw->writer || rw->readers > 0)
	{
		rw->writers_waiting++;
		SleepConditionVariableSRW(&rw->cond, &rw->lock, INFINITE, 0);
		rw->writers_waiting--;
	}

	rw->writer = 1;
	ReleaseSRWLockExclusive(&rw->lock);
	return 0;
}

int pthread_rwlock_trywrlock(pthread_rwlock_t *rw)
{
	int ret = EBUSY;

	AcquireSRWLockExclusive(&rw->lock);
	if (!rw->writer && rw->readers == 0 && rw->writers_waiting == 0)
	{
		rw->writer = 1;
		ret = 0;
	}

	ReleaseSRWLockExclusive(&rw->lock);
	return ret;
}

int pthread_rwlock_unlock(pthread_rwlock_t *rw)
{
	AcquireSRWLockExclusive(&rw->lock);
	if (rw->writer)
	{
		rw->writer = 0;
		WakeAllConditionVariable(&rw->cond);
	}
	else if (rw->readers > 0)
	{
		rw->readers--;
		if (rw->readers == 0)
			WakeAllConditionVariable(&rw->cond);
	}

	ReleaseSRWLockExclusive(&rw->lock);
	return 0;
}

/* attribute objects (no-ops) */
int pthread_mutexattr_init(pthread_mutexattr_t *attr) { (void)attr; return 0; }
int pthread_mutexattr_destroy(pthread_mutexattr_t *attr) { (void)attr; return 0; }

int pthread_mutexattr_settype(pthread_mutexattr_t *attr, int type)
{
	(void)attr; (void)type;
	return 0;
}

int pthread_condattr_init(pthread_condattr_t *attr) { (void)attr; return 0; }
int pthread_condattr_destroy(pthread_condattr_t *attr) { (void)attr; return 0; }
