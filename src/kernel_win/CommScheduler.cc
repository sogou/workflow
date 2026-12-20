#include "win_compat.h"
#include "pthread_sync.h"
#include <errno.h>
#include <stdlib.h>
#include "CommScheduler.h"

static int __cond_timedwait(pthread_cond_t *cond, pthread_mutex_t *mutex,
							   int wait_timeout,
							   unsigned long long *deadline)
{
	unsigned long long now;

	if (wait_timeout < 0)
		return pthread_cond_wait(cond, mutex);

	now = GetTickCount64();
	if (now >= *deadline)
		return ETIMEDOUT;

	return pthread_cond_timedwait_ms(cond, mutex, (DWORD)(*deadline - now));
}

int CommSchedTarget::init(const struct sockaddr *addr, socklen_t addrlen,
						  int connect_timeout, int response_timeout,
						  size_t max_connections)
{
	int ret;

	if (max_connections == 0)
	{
		errno = EINVAL;
		return -1;
	}

	if (this->CommTarget::init(addr, addrlen, connect_timeout,
							   response_timeout) >= 0)
	{
		pthread_mutex_init(&this->mutex, NULL);
		pthread_cond_init(&this->cond, NULL);
		this->max_load = max_connections;
		this->cur_load = 0;
		this->wait_cnt = 0;
		this->group = NULL;
		return 0;
	}

	return -1;
}

void CommSchedTarget::deinit()
{
	pthread_cond_destroy(&this->cond);
	pthread_mutex_destroy(&this->mutex);
	this->CommTarget::deinit();
}

CommTarget *CommSchedTarget::acquire(int wait_timeout)
{
	pthread_mutex_t *mutex = &this->mutex;
	int ret;

	pthread_mutex_lock(mutex);
	if (this->group)
	{
		mutex = &this->group->mutex;
		pthread_mutex_lock(mutex);
		pthread_mutex_unlock(&this->mutex);
	}

	if (this->cur_load >= this->max_load)
	{
		if (wait_timeout != 0)
		{
			unsigned long long deadline = 0;

			if (wait_timeout > 0)
				deadline = GetTickCount64() + (unsigned long long)wait_timeout;

			do
			{
				this->wait_cnt++;
				ret = __cond_timedwait(&this->cond, mutex, wait_timeout,
											  &deadline);
				this->wait_cnt--;
			} while (this->cur_load >= this->max_load && ret == 0);
		}
		else
			ret = EAGAIN;
	}

	if (this->cur_load < this->max_load)
	{
		this->cur_load++;
		if (this->group)
		{
			this->group->cur_load++;
			this->group->heapify(this->index);
		}

		ret = 0;
	}

	pthread_mutex_unlock(mutex);
	if (ret)
	{
		errno = ret;
		return NULL;
	}

	return this;
}

void CommSchedTarget::release()
{
	pthread_mutex_lock(&this->mutex);
	if (this->group)
		pthread_mutex_lock(&this->group->mutex);

	this->cur_load--;
	if (this->wait_cnt > 0)
		pthread_cond_signal(&this->cond);

	if (this->group)
	{
		this->group->cur_load--;
		if (this->wait_cnt == 0 && this->group->wait_cnt > 0)
			pthread_cond_signal(&this->group->cond);

		this->group->heap_adjust(this->index, this->has_idle_conn());
		pthread_mutex_unlock(&this->group->mutex);
	}

	pthread_mutex_unlock(&this->mutex);
}

int CommSchedGroup::target_cmp(CommSchedTarget *target1,
							   CommSchedTarget *target2)
{
	size_t load1 = target1->cur_load * target2->max_load;
	size_t load2 = target2->cur_load * target1->max_load;

	if (load1 < load2)
		return -1;
	else if (load1 > load2)
		return 1;
	else
		return 0;
}

void CommSchedGroup::heap_adjust(int index, int swap_on_equal)
{
	CommSchedTarget *target = this->tg_heap[index];
	CommSchedTarget *parent;

	while (index > 0)
	{
		parent = this->tg_heap[(index - 1) / 2];
		if (CommSchedGroup::target_cmp(target, parent) < swap_on_equal)
		{
			this->tg_heap[index] = parent;
			parent->index = index;
			index = (index - 1) / 2;
		}
		else
			break;
	}

	this->tg_heap[index] = target;
	target->index = index;
}

/* Fastest heapify ever. */
void CommSchedGroup::heapify(int top)
{
	CommSchedTarget *target = this->tg_heap[top];
	int last = this->heap_size - 1;
	CommSchedTarget **child;
	int i;

	while (i = 2 * top + 1, i < last)
	{
		child = &this->tg_heap[i];
		if (CommSchedGroup::target_cmp(child[0], target) < 0)
		{
			if (CommSchedGroup::target_cmp(child[1], child[0]) < 0)
			{
				this->tg_heap[top] = child[1];
				child[1]->index = top;
				top = i + 1;
			}
			else
			{
				this->tg_heap[top] = child[0];
				child[0]->index = top;
				top = i;
			}
		}
		else
		{
			if (CommSchedGroup::target_cmp(child[1], target) < 0)
			{
				this->tg_heap[top] = child[1];
				child[1]->index = top;
				top = i + 1;
			}
			else
			{
				this->tg_heap[top] = target;
				target->index = top;
				return;
			}
		}
	}

	if (i == last)
	{
		child = &this->tg_heap[i];
		if (CommSchedGroup::target_cmp(child[0], target) < 0)
		{
			this->tg_heap[top] = child[0];
			child[0]->index = top;
			top = i;
		}
	}

	this->tg_heap[top] = target;
	target->index = top;
}

int CommSchedGroup::heap_insert(CommSchedTarget *target)
{
	if (this->heap_size == this->heap_buf_size)
	{
		int new_size = 2 * this->heap_buf_size;
		void *new_base = realloc(this->tg_heap, new_size * sizeof (void *));

		if (new_base)
		{
			this->tg_heap = (CommSchedTarget **)new_base;
			this->heap_buf_size = new_size;
		}
		else
			return -1;
	}

	this->tg_heap[this->heap_size] = target;
	target->index = this->heap_size;
	this->heap_adjust(this->heap_size, 0);
	this->heap_size++;
	return 0;
}

void CommSchedGroup::heap_remove(int index)
{
	CommSchedTarget *target;

	this->heap_size--;
	if (index != this->heap_size)
	{
		target = this->tg_heap[this->heap_size];
		this->tg_heap[index] = target;
		target->index = index;
		this->heap_adjust(index, 0);
		this->heapify(target->index);
	}
}

#define COMMGROUP_INIT_SIZE		4

int CommSchedGroup::init()
{
	size_t size = COMMGROUP_INIT_SIZE * sizeof (void *);
	int ret;

	this->tg_heap = (CommSchedTarget **)malloc(size);
	if (this->tg_heap)
	{
		pthread_mutex_init(&this->mutex, NULL);
		pthread_cond_init(&this->cond, NULL);
		this->heap_buf_size = COMMGROUP_INIT_SIZE;
		this->heap_size = 0;
		this->max_load = 0;
		this->cur_load = 0;
		this->wait_cnt = 0;
		return 0;
	}

	return -1;
}

void CommSchedGroup::deinit()
{
	pthread_cond_destroy(&this->cond);
	pthread_mutex_destroy(&this->mutex);
	free(this->tg_heap);
}

int CommSchedGroup::add(CommSchedTarget *target)
{
	int ret = -1;

	pthread_mutex_lock(&target->mutex);
	pthread_mutex_lock(&this->mutex);
	if (target->group == NULL && target->wait_cnt == 0)
	{
		if (this->heap_insert(target) >= 0)
		{
			target->group = this;
			this->max_load += target->max_load;
			this->cur_load += target->cur_load;
			if (this->wait_cnt > 0 && this->cur_load < this->max_load)
				pthread_cond_signal(&this->cond);

			ret = 0;
		}
	}
	else if (target->group == this)
		errno = EEXIST;
	else if (target->group)
		errno = EINVAL;
	else
		errno = EBUSY;

	pthread_mutex_unlock(&this->mutex);
	pthread_mutex_unlock(&target->mutex);
	return ret;
}

int CommSchedGroup::remove(CommSchedTarget *target)
{
	int ret = -1;

	pthread_mutex_lock(&target->mutex);
	pthread_mutex_lock(&this->mutex);
	if (target->group == this && target->wait_cnt == 0)
	{
		this->heap_remove(target->index);
		this->max_load -= target->max_load;
		this->cur_load -= target->cur_load;
		target->group = NULL;
		ret = 0;
	}
	else if (target->group != this)
		errno = ENOENT;
	else
		errno = EBUSY;

	pthread_mutex_unlock(&this->mutex);
	pthread_mutex_unlock(&target->mutex);
	return ret;
}

CommTarget *CommSchedGroup::acquire(int wait_timeout)
{
	pthread_mutex_t *mutex = &this->mutex;
	CommSchedTarget *target;
	int ret;

	pthread_mutex_lock(mutex);
	if (this->cur_load >= this->max_load)
	{
		if (wait_timeout != 0)
		{
			unsigned long long deadline = 0;

			if (wait_timeout > 0)
				deadline = GetTickCount64() + (unsigned long long)wait_timeout;

			do
			{
				this->wait_cnt++;
				ret = __cond_timedwait(&this->cond, mutex, wait_timeout,
											  &deadline);
				this->wait_cnt--;
			} while (this->cur_load >= this->max_load && ret == 0);
		}
		else
			ret = EAGAIN;
	}

	if (this->cur_load < this->max_load)
	{
		target = this->tg_heap[0];
		target->cur_load++;
		this->cur_load++;
		this->heapify(0);
		ret = 0;
	}

	pthread_mutex_unlock(mutex);
	if (ret)
	{
		errno = ret;
		return NULL;
	}

	return target;
}

