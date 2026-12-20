#include <errno.h>
#include <stdlib.h>
#include "pthread_sync.h"
#include "msgqueue.h"
#include "thrdpool.h"

struct __thrdpool_thread
{
	HANDLE handle;
	DWORD tid;
};

struct __thrdpool
{
	msgqueue_t *msgqueue;
	size_t nthreads;
	size_t stacksize;
	struct __thrdpool_thread *threads;
	size_t nthreads_buf;
	size_t threads_used;
	pthread_mutex_t mutex;
	pthread_cond_t terminate_cond;
	DWORD tls;
	int terminate;
};

struct __thrdpool_task_entry
{
	void *link;
	struct thrdpool_task task;
};

static void __thrdpool_exit_task(void *context)
{
	(void)context;
}

static DWORD WINAPI __thrdpool_routine(LPVOID arg);

static int __thrdpool_add_thread_locked(thrdpool_t *pool, HANDLE h, DWORD tid)
{
	struct __thrdpool_thread *newbuf;
	size_t newsize;
	size_t idx = pool->threads_used;

	if (idx >= pool->nthreads_buf)
	{
		newsize = pool->nthreads_buf ? pool->nthreads_buf * 2 : 16;
		newbuf = (struct __thrdpool_thread *)
					realloc(pool->threads, newsize * sizeof (*newbuf));
		if (!newbuf)
			return -1;

		pool->threads = newbuf;
		pool->nthreads_buf = newsize;
	}

	pool->threads[idx].handle = h;
	pool->threads[idx].tid = tid;
	pool->threads_used++;
	return 0;
}

static void __thrdpool_thread_exit(thrdpool_t *pool)
{
	pthread_mutex_lock(&pool->mutex);
	pool->nthreads--;
	if (pool->terminate)
		pthread_cond_broadcast(&pool->terminate_cond);

	pthread_mutex_unlock(&pool->mutex);
}

static DWORD WINAPI __thrdpool_routine(LPVOID arg)
{
	thrdpool_t *pool = (thrdpool_t *)arg;
	struct __thrdpool_task_entry *entry;
	void (*task_routine)(void *);
	void *task_context;
	int destroyed;

	TlsSetValue(pool->tls, pool);
	for (;;)
	{
		entry = (struct __thrdpool_task_entry *)msgqueue_get(pool->msgqueue);
		if (!entry)
			break;

		if (entry->task.routine == __thrdpool_exit_task)
		{
			free(entry);
			break;
		}

		task_routine = entry->task.routine;
		task_context = entry->task.context;
		free(entry);
		task_routine(task_context);

		pthread_mutex_lock(&pool->mutex);
		destroyed = (pool->nthreads == 0);
		pthread_mutex_unlock(&pool->mutex);
		if (destroyed)
		{
			TlsSetValue(pool->tls, NULL);
			free(pool);
			return 0;
		}
	}

	__thrdpool_thread_exit(pool);
	TlsSetValue(pool->tls, NULL);
	return 0;
}

static void __thrdpool_join_all(int in_pool, thrdpool_t *pool, DWORD self_tid)
{
	size_t i;
	HANDLE h;

	for (i = 0; i < pool->threads_used; i++)
	{
		h = pool->threads[i].handle;
		if (!h)
			continue;

		if (in_pool && pool->threads[i].tid == self_tid)
		{
			CloseHandle(h);
			continue;
		}

		WaitForSingleObject(h, INFINITE);
		CloseHandle(h);
	}

	free(pool->threads);
	pool->threads = NULL;
	pool->nthreads_buf = 0;
	pool->threads_used = 0;
}

static void __thrdpool_terminate(int in_pool, thrdpool_t *pool)
{
	DWORD self_tid = GetCurrentThreadId();

	pthread_mutex_lock(&pool->mutex);
	pool->terminate = 1;
	msgqueue_set_nonblock(pool->msgqueue);
	if (in_pool)
		pool->nthreads--;

	while (pool->nthreads > 0)
		pthread_cond_wait(&pool->terminate_cond, &pool->mutex);

	pthread_mutex_unlock(&pool->mutex);
	__thrdpool_join_all(in_pool, pool, self_tid);
}

static int __thrdpool_create_threads(size_t nthreads, thrdpool_t *pool)
{
	HANDLE h;
	DWORD tid;
	int ok = 1;

	pthread_mutex_lock(&pool->mutex);
	while (pool->nthreads < nthreads)
	{
		h = CreateThread(NULL, (SIZE_T)pool->stacksize,
						 __thrdpool_routine, pool, 0, &tid);
		if (!h)
		{
			ok = 0;
			break;
		}

		if (__thrdpool_add_thread_locked(pool, h, tid) < 0)
		{
			CloseHandle(h);
			ok = 0;
			break;
		}

		pool->nthreads++;
	}

	pthread_mutex_unlock(&pool->mutex);
	if (ok)
		return 0;

	__thrdpool_terminate(0, pool);
	errno = EAGAIN;
	return -1;
}

thrdpool_t *thrdpool_create(size_t nthreads, size_t stacksize)
{
	thrdpool_t *pool;

	pool = (thrdpool_t *)calloc(1, sizeof (thrdpool_t));
	if (!pool)
		return NULL;

	pool->msgqueue = msgqueue_create(0, 0);
	if (!pool->msgqueue)
	{
		free(pool);
		return NULL;
	}

	pthread_mutex_init(&pool->mutex, NULL);
	pthread_cond_init(&pool->terminate_cond, NULL);
	pool->tls = TlsAlloc();
	if (pool->tls == TLS_OUT_OF_INDEXES)
	{
		msgqueue_destroy(pool->msgqueue);
		free(pool);
		return NULL;
	}

	pool->stacksize = stacksize;
	pool->nthreads = 0;
	pool->threads = NULL;
	pool->nthreads_buf = 0;
	pool->threads_used = 0;
	pool->terminate = 0;
	if (__thrdpool_create_threads(nthreads, pool) >= 0)
		return pool;

	TlsFree(pool->tls);
	msgqueue_destroy(pool->msgqueue);
	free(pool);
	return NULL;
}

void __thrdpool_schedule(const struct thrdpool_task *task, void *buf,
						 thrdpool_t *pool)
{
	((struct __thrdpool_task_entry *)buf)->task = *task;
	msgqueue_put(buf, pool->msgqueue);
}

int thrdpool_schedule(const struct thrdpool_task *task, thrdpool_t *pool)
{
	void *buf = malloc(sizeof (struct __thrdpool_task_entry));

	if (buf)
	{
		__thrdpool_schedule(task, buf, pool);
		return 0;
	}

	errno = ENOMEM;
	return -1;
}

int thrdpool_in_pool(thrdpool_t *pool)
{
	return TlsGetValue(pool->tls) == pool;
}

int thrdpool_increase(thrdpool_t *pool)
{
	HANDLE h;
	DWORD tid;

	pthread_mutex_lock(&pool->mutex);
	h = CreateThread(NULL, (SIZE_T)pool->stacksize,
					 __thrdpool_routine, pool, 0, &tid);
	if (!h)
	{
		pthread_mutex_unlock(&pool->mutex);
		errno = EAGAIN;
		return -1;
	}

	if (__thrdpool_add_thread_locked(pool, h, tid) < 0)
	{
		pthread_mutex_unlock(&pool->mutex);
		CloseHandle(h);
		errno = ENOMEM;
		return -1;
	}

	pool->nthreads++;
	pthread_mutex_unlock(&pool->mutex);
	return 0;
}

int thrdpool_decrease(thrdpool_t *pool)
{
	void *buf = malloc(sizeof (struct __thrdpool_task_entry));
	struct __thrdpool_task_entry *entry;

	if (buf)
	{
		entry = (struct __thrdpool_task_entry *)buf;
		entry->task.routine = __thrdpool_exit_task;
		entry->task.context = pool;
		msgqueue_put_head(entry, pool->msgqueue);
		return 0;
	}

	return -1;
}

void thrdpool_exit(thrdpool_t *pool)
{
	if (thrdpool_in_pool(pool))
	{
		__thrdpool_thread_exit(pool);
		ExitThread(0);
	}
}

void thrdpool_destroy(void (*pending)(const struct thrdpool_task *),
					  thrdpool_t *pool)
{
	int in_pool = thrdpool_in_pool(pool);
	struct __thrdpool_task_entry *entry;

	__thrdpool_terminate(in_pool, pool);
	while (1)
	{
		entry = (struct __thrdpool_task_entry *)msgqueue_get(pool->msgqueue);
		if (!entry)
			break;

		if (pending && entry->task.routine != __thrdpool_exit_task)
			pending(&entry->task);

		free(entry);
	}

	TlsFree(pool->tls);
	pthread_cond_destroy(&pool->terminate_cond);
	pthread_mutex_destroy(&pool->mutex);
	msgqueue_destroy(pool->msgqueue);
	if (!in_pool)
		free(pool);
}
