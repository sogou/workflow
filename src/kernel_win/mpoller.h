#ifndef _MPOLLER_H_
#define _MPOLLER_H_

#include <stddef.h>
#include "poller.h"

typedef struct __mpoller mpoller_t;

#ifdef __cplusplus
extern "C"
{
#endif

mpoller_t *mpoller_create(const struct poller_params *params, size_t nthreads);
int mpoller_start(mpoller_t *mpoller);
void mpoller_set_callback(void (*callback)(struct poller_result *, void *),
						  mpoller_t *mpoller);
void mpoller_stop(mpoller_t *mpoller);
void mpoller_destroy(mpoller_t *mpoller);

#ifdef __cplusplus
}
#endif

struct __mpoller
{
	void **nodes_buf;
	unsigned int nthreads;
	unsigned int acc;
	poller_t *poller[1];
};

/* SOCKET handles are multiples of 4, so the low two bits are dropped to
 * spread sockets over all poller threads. */
static inline int __mpoller_index(int fd, const mpoller_t *mpoller)
{
	return (int)(((unsigned int)fd >> 2) % mpoller->nthreads);
}

static inline int mpoller_add(const struct poller_data *data, int timeout,
							  mpoller_t *mpoller)
{
	int index = __mpoller_index(data->fd, mpoller);
	return poller_add(data, timeout, mpoller->poller[index]);
}

static inline int mpoller_del(int fd, mpoller_t *mpoller)
{
	int index = __mpoller_index(fd, mpoller);
	return poller_del(fd, mpoller->poller[index]);
}

static inline int mpoller_mod(const struct poller_data *data, int timeout,
							  mpoller_t *mpoller)
{
	int index = __mpoller_index(data->fd, mpoller);
	return poller_mod(data, timeout, mpoller->poller[index]);
}

static inline int mpoller_set_timeout(int fd, int timeout, mpoller_t *mpoller)
{
	int index = __mpoller_index(fd, mpoller);
	return poller_set_timeout(fd, timeout, mpoller->poller[index]);
}

static inline int mpoller_add_timer(const struct timespec *value, void *context,
									void **timer, int *index,
									mpoller_t *mpoller)
{
	*index = (int)(InterlockedIncrement((LONG *)&mpoller->acc) - 1) %
					mpoller->nthreads;
	return poller_add_timer(value, context, timer, mpoller->poller[*index]);
}

static inline int mpoller_del_timer(void *timer, int index, mpoller_t *mpoller)
{
	return poller_del_timer(timer, mpoller->poller[index]);
}

static inline int mpoller_kick(int fd, mpoller_t *mpoller)
{
	int index = __mpoller_index(fd, mpoller);
	return poller_kick(fd, mpoller->poller[index]);
}

static inline int mpoller_in_thread(int fd, mpoller_t *mpoller)
{
	int index = __mpoller_index(fd, mpoller);
	return poller_in_thread(mpoller->poller[index]);
}

#endif
