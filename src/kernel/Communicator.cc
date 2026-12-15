/*
  Copyright (c) 2019 Sogou, Inc.

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.

  Author: Xie Han (xiehan@sogou-inc.com)
*/

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <errno.h>
#include <limits.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <openssl/ssl.h>
#include "list.h"
#include "msgqueue.h"
#include "thrdpool.h"
#include "poller.h"
#include "mpoller.h"
#include "Communicator.h"

struct CommConnEntry
{
	struct list_head list;
	CommConnection *conn;
	long long seq;
	int sockfd;
#define CONN_STATE_CONNECTING	0
#define CONN_STATE_CONNECTED	1
#define CONN_STATE_RECEIVING	2
#define CONN_STATE_SUCCESS		3
#define CONN_STATE_IDLE			4
#define CONN_STATE_KEEPALIVE	5
#define CONN_STATE_CLOSING		6
#define CONN_STATE_ERROR		7
	int state;
	int error;
	int ref;
	struct iovec *write_iov;
	poller_ssl_t *ssl;
	CommSession *session;
	CommTarget *target;
	CommService *service;
	mpoller_t *mpoller;
	struct CommStash *stash;
	/* Connection entry's mutex is for client session only. */
	pthread_mutex_t mutex;
};

/* Pipelined data received while a request is in process. As a poller
 * message, it buffers data until the request is replied, or forwards
 * data to the session's message after the buffered data is taken over. */
struct CommStash : public poller_message_t
{
	struct CommConnEntry *entry;
	char *buf;
	size_t size;
	size_t head;
	size_t tail;
	int forward;
};

#define STASH_INIT_SIZE		4096

static inline int __set_fd_nonblock(int fd)
{
	int flags = fcntl(fd, F_GETFL);

	if (flags >= 0)
		flags = fcntl(fd, F_SETFL, flags | O_NONBLOCK);

	return flags;
}

static int __bind_sockaddr(int sockfd, const struct sockaddr *addr,
						   socklen_t addrlen)
{
	struct sockaddr_storage ss;
	socklen_t len;

	len = sizeof (struct sockaddr_storage);
	if (getsockname(sockfd, (struct sockaddr *)&ss, &len) < 0)
		return -1;

	ss.ss_family = 0;
	while (len != 0)
	{
		if (((char *)&ss)[--len] != 0)
			break;
	}

	if (len == 0)
	{
		if (bind(sockfd, addr, addrlen) < 0)
			return -1;
	}

	return 0;
}

#define SSL_WRITEV_BUFSIZE	2048

static int __ssl_writev(poller_ssl_t *ssl, struct iovec vectors[], int cnt)
{
	int i = 1;
	size_t n;

	if (vectors[0].iov_len < SSL_WRITEV_BUFSIZE && cnt > 1)
	{
		char *p = (char *)SSL_get_app_data(poller_ssl_get_SSL(ssl));
		size_t nleft = SSL_WRITEV_BUFSIZE;

		if (!p)
		{
			p = (char *)malloc(SSL_WRITEV_BUFSIZE);
			if (!p)
				return -1;

			if (SSL_set_app_data(poller_ssl_get_SSL(ssl), p) <= 0)
			{
				free(p);
				return -1;
			}
		}

		n = vectors[0].iov_len;
		memmove(p, vectors[0].iov_base, n);
		vectors[0].iov_base = p;

		p += n;
		nleft -= n;
		for (; i < cnt; i++)
		{
			if (vectors[i].iov_len <= nleft)
				n = vectors[i].iov_len;
			else
				n = nleft;

			memcpy(p, vectors[i].iov_base, n);
			vectors[i].iov_base = (char *)vectors[i].iov_base + n;
			vectors[i].iov_len -= n;

			p += n;
			nleft -= n;
			if (nleft == 0)
				break;
		}

		vectors[0].iov_len = SSL_WRITEV_BUFSIZE - nleft;
	}

	n = 0;
	for (; i < cnt; i++)
	{
		n += vectors[i].iov_len;
		if (n >= SSL_WRITEV_BUFSIZE)
			break;
	}

	if (n > 0 && n < SSL_WRITEV_BUFSIZE)
		n += vectors[0].iov_len - SSL_WRITEV_BUFSIZE;
	else
		n = vectors[0].iov_len;

	cnt = n <= INT_MAX ? n : INT_MAX;
	return poller_ssl_write(vectors[0].iov_base, cnt, &i, ssl);
}

static void __release_conn(struct CommConnEntry *entry)
{
	delete entry->conn;
	if (!entry->service)
		pthread_mutex_destroy(&entry->mutex);

	if (entry->stash)
	{
		free(entry->stash->buf);
		free(entry->stash);
	}

	if (entry->ssl)
	{
		free(SSL_get_app_data(poller_ssl_get_SSL(entry->ssl)));
		poller_ssl_destroy(entry->ssl);
	}

	close(entry->sockfd);
	free(entry);
}

static int __stash_put(const void *buf, size_t n, size_t size_limit,
					   struct CommStash *stash)
{
	size_t len = stash->tail - stash->head;
	size_t size;
	void *p;

	if (n > size_limit - len)
	{
		errno = EMSGSIZE;
		return -1;
	}

	if (n > stash->size - stash->tail)
	{
		if (stash->head > 0)
		{
			memmove(stash->buf, stash->buf + stash->head, len);
			stash->head = 0;
			stash->tail = len;
		}

		if (n > stash->size - len)
		{
			size = stash->size > 0 ? 2 * stash->size : STASH_INIT_SIZE;
			while (size < len + n)
				size *= 2;

			if (size > size_limit)
				size = size_limit;

			p = realloc(stash->buf, size);
			if (!p)
				return -1;

			stash->buf = (char *)p;
			stash->size = size;
		}
	}

	memcpy(stash->buf + stash->tail, buf, n);
	stash->tail += n;
	return 0;
}

int CommTarget::init(const struct sockaddr *addr, socklen_t addrlen,
					 int connect_timeout, int response_timeout)
{
	int ret;

	this->addr = (struct sockaddr *)malloc(addrlen);
	if (this->addr)
	{
		ret = pthread_mutex_init(&this->mutex, NULL);
		if (ret == 0)
		{
			memcpy(this->addr, addr, addrlen);
			this->addrlen = addrlen;
			this->connect_timeout = connect_timeout;
			this->response_timeout = response_timeout;
			INIT_LIST_HEAD(&this->idle_list);

			this->ssl_ctx = NULL;
			this->ssl_connect_timeout = 0;
			return 0;
		}

		errno = ret;
		free(this->addr);
	}

	return -1;
}

void CommTarget::deinit()
{
	pthread_mutex_destroy(&this->mutex);
	free(this->addr);
}

int CommMessageIn::feedback(const void *buf, size_t size)
{
	struct CommConnEntry *entry = this->entry;
	const struct sockaddr *addr = NULL;
	socklen_t addrlen = 0;
	int error;
	int ret;

	if (!entry->ssl)
	{
		if (entry->service)
			entry->target->get_addr(&addr, &addrlen);

		return sendto(entry->sockfd, buf, size, 0, addr, addrlen);
	}

	if (size == 0)
		return 0;

	ret = poller_ssl_write(buf, size, &error, entry->ssl);
	if (ret <= 0)
	{
		if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE)
			errno = EAGAIN;
		else if (error != SSL_ERROR_SYSCALL)
			errno = -error;

		ret = -1;
	}

	return ret;
}

void CommMessageIn::renew()
{
	CommSession *session = this->entry->session;
	session->timeout = -1;
	session->begin_time.tv_sec = -1;
	session->begin_time.tv_nsec = -1;
}

int CommService::init(const struct sockaddr *bind_addr, socklen_t addrlen,
					  int listen_timeout, int response_timeout)
{
	int ret;

	this->bind_addr = (struct sockaddr *)malloc(addrlen);
	if (this->bind_addr)
	{
		ret = pthread_mutex_init(&this->mutex, NULL);
		if (ret == 0)
		{
			memcpy(this->bind_addr, bind_addr, addrlen);
			this->addrlen = addrlen;
			this->listen_timeout = listen_timeout;
			this->response_timeout = response_timeout;
			INIT_LIST_HEAD(&this->keep_alive_list);

			this->ssl_ctx = NULL;
			this->ssl_accept_timeout = 0;
			this->pipeline_size_limit = 0;
			return 0;
		}

		errno = ret;
		free(this->bind_addr);
	}

	return -1;
}

void CommService::deinit()
{
	pthread_mutex_destroy(&this->mutex);
	free(this->bind_addr);
}

int CommService::drain(int max)
{
	struct CommConnEntry *entry;
	struct list_head *pos;
	int errno_bak;
	int cnt = 0;

	errno_bak = errno;
	pthread_mutex_lock(&this->mutex);
	while (cnt != max && !list_empty(&this->keep_alive_list))
	{
		pos = this->keep_alive_list.prev;
		entry = list_entry(pos, struct CommConnEntry, list);
		list_del(pos);
		cnt++;

		/* Cannot change the sequence of next two lines. */
		mpoller_del(entry->sockfd, entry->mpoller);
		entry->state = CONN_STATE_CLOSING;
	}

	pthread_mutex_unlock(&this->mutex);
	errno = errno_bak;
	return cnt;
}

inline void CommService::incref()
{
	__sync_add_and_fetch(&this->ref, 1);
}

inline void CommService::decref()
{
	if (__sync_sub_and_fetch(&this->ref, 1) == 0)
		this->handle_unbound();
}

class CommServiceTarget : public CommTarget
{
public:
	void incref()
	{
		__sync_add_and_fetch(&this->ref, 1);
	}

	void decref()
	{
		if (__sync_sub_and_fetch(&this->ref, 1) == 0)
		{
			this->service->decref();
			this->deinit();
			delete this;
		}
	}

public:
	int shutdown();

private:
	int sockfd;
	int ref;

private:
	CommService *service;

private:
	virtual ~CommServiceTarget() { }
	friend class Communicator;
};

int CommServiceTarget::shutdown()
{
	struct CommConnEntry *entry;
	int errno_bak;
	int ret = 0;

	pthread_mutex_lock(&this->mutex);
	if (!list_empty(&this->idle_list))
	{
		entry = list_entry(this->idle_list.next, struct CommConnEntry, list);
		list_del(&entry->list);

		if (this->service->reliable)
		{
			errno_bak = errno;
			mpoller_del(entry->sockfd, entry->mpoller);
			entry->state = CONN_STATE_CLOSING;
			errno = errno_bak;
		}
		else
		{
			__release_conn(entry);
			__sync_sub_and_fetch(&this->ref, 1);
		}

		ret = 1;
	}

	pthread_mutex_unlock(&this->mutex);
	return ret;
}

CommSession::~CommSession()
{
	CommServiceTarget *target;

	if (!this->passive)
		return;

	target = (CommServiceTarget *)this->target;
	if (!this->out && target->has_idle_conn())
		target->shutdown();

	target->decref();
}

inline int Communicator::first_timeout(CommSession *session)
{
	int timeout = session->target->response_timeout;

	if (timeout < 0 || (unsigned int)session->timeout <= (unsigned int)timeout)
	{
		timeout = session->timeout;
		session->timeout = 0;
	}
	else
		clock_gettime(CLOCK_MONOTONIC, &session->begin_time);

	return timeout;
}

int Communicator::next_timeout(CommSession *session)
{
	int timeout = session->target->response_timeout;
	struct timespec cur_time;
	int time_used, time_left;

	if (session->timeout > 0)
	{
		clock_gettime(CLOCK_MONOTONIC, &cur_time);
		time_used = 1000 * (cur_time.tv_sec - session->begin_time.tv_sec) +
					(cur_time.tv_nsec - session->begin_time.tv_nsec) / 1000000;
		time_left = session->timeout - time_used;
		if (time_left <= timeout) /* here timeout >= 0 */
		{
			timeout = time_left < 0 ? 0 : time_left;
			session->timeout = 0;
		}
	}

	return timeout;
}

int Communicator::first_timeout_send(CommSession *session)
{
	session->timeout = session->send_timeout();
	return Communicator::first_timeout(session);
}

int Communicator::first_timeout_recv(CommSession *session)
{
	session->timeout = session->receive_timeout();
	return Communicator::first_timeout(session);
}

/* Timeout of continuing receiving a partial message.
 * Call only when session->timeout != 0. */
inline int Communicator::append_timeout(CommSession *session)
{
	int timeout;

	if (session->begin_time.tv_sec < 0)
	{
		if (session->begin_time.tv_nsec < 0)
			timeout = session->first_timeout();
		else
			timeout = 0;

		if (timeout == 0)
			timeout = Communicator::first_timeout_recv(session);
		else
			session->begin_time.tv_nsec = 0;
	}
	else
		timeout = Communicator::next_timeout(session);

	return timeout;
}

void Communicator::shutdown_service(CommService *service)
{
	close(service->listen_fd);
	service->listen_fd = -1;
	service->drain(-1);
	service->decref();
}

#ifndef IOV_MAX
# define IOV_MAX	16
#endif

int Communicator::send_message_sync(struct iovec vectors[], int cnt,
									struct CommConnEntry *entry)
{
	CommSession *session = entry->session;
	CommService *service;
	int timeout;
	ssize_t n;
	int i;

	while (cnt > 0)
	{
		if (!entry->ssl)
		{
			n = writev(entry->sockfd, vectors, cnt <= IOV_MAX ? cnt : IOV_MAX);
			if (n < 0)
				return errno == EAGAIN ? cnt : -1;
		}
		else if (vectors[0].iov_len > 0)
		{
			n = __ssl_writev(entry->ssl, vectors, cnt);
			if (n <= 0)
				return cnt;
		}
		else
			n = 0;

		for (i = 0; i < cnt; i++)
		{
			if ((size_t)n >= vectors[i].iov_len)
				n -= vectors[i].iov_len;
			else
			{
				if (n > 0)
				{
					vectors[i].iov_base = (char *)vectors[i].iov_base + n;
					vectors[i].iov_len -= n;
				}

				break;
			}
		}

		vectors += i;
		cnt -= i;
	}

	service = entry->service;
	if (service)
	{
		__sync_add_and_fetch(&entry->ref, 1);
		timeout = session->keep_alive_timeout();
		switch (timeout)
		{
		default:
			mpoller_set_timeout(entry->sockfd, timeout, this->mpoller);
			pthread_mutex_lock(&service->mutex);
			if (service->listen_fd >= 0)
			{
				entry->state = CONN_STATE_KEEPALIVE;
				list_add(&entry->list, &service->keep_alive_list);
				entry = NULL;
			}

			pthread_mutex_unlock(&service->mutex);
			if (entry)
			{
		case 0:
				mpoller_del(entry->sockfd, this->mpoller);
				entry->state = CONN_STATE_CLOSING;
			}
		}
	}
	else
	{
		if (entry->state == CONN_STATE_IDLE)
		{
			timeout = session->first_timeout();
			if (timeout == 0)
				timeout = Communicator::first_timeout_recv(session);
			else
			{
				session->timeout = -1;
				session->begin_time.tv_sec = -1;
				session->begin_time.tv_nsec = 0;
			}

			mpoller_set_timeout(entry->sockfd, timeout, this->mpoller);
		}

		entry->state = CONN_STATE_RECEIVING;
	}

	return 0;
}

int Communicator::send_message_async(struct iovec vectors[], int cnt,
									 struct CommConnEntry *entry)
{
	struct poller_data data;
	int timeout;
	int ret;
	int i;

	entry->write_iov = (struct iovec *)malloc(cnt * sizeof (struct iovec));
	if (entry->write_iov)
	{
		for (i = 0; i < cnt; i++)
			entry->write_iov[i] = vectors[i];
	}
	else
		return -1;

	data.operation = PD_OP_WRITE;
	data.fd = entry->sockfd;
	data.ssl = entry->ssl;
	data.partial_written = Communicator::partial_written;
	data.context = entry;
	data.write_iov = entry->write_iov;
	data.iovcnt = cnt;
	timeout = Communicator::first_timeout_send(entry->session);
	if (entry->state == CONN_STATE_IDLE)
	{
		ret = mpoller_mod(&data, timeout, this->mpoller);
		if (ret < 0 && errno == ENOENT)
			entry->state = CONN_STATE_RECEIVING;
	}
	else
	{
		ret = mpoller_add(&data, timeout, this->mpoller);
		if (ret >= 0)
		{
			if (this->stop_flag)
				mpoller_del(data.fd, this->mpoller);
		}
	}

	if (ret < 0)
	{
		free(entry->write_iov);
		if (entry->state != CONN_STATE_RECEIVING)
			return -1;
	}

	return 1;
}

#define ENCODE_IOV_MAX		2048

int Communicator::send_message(struct CommConnEntry *entry)
{
	struct iovec vectors[ENCODE_IOV_MAX];
	struct iovec *end;
	int cnt;

	cnt = entry->session->out->encode(vectors, ENCODE_IOV_MAX);
	if ((unsigned int)cnt > ENCODE_IOV_MAX)
	{
		if (cnt > ENCODE_IOV_MAX)
			errno = EOVERFLOW;
		return -1;
	}

	end = vectors + cnt;
	/* Pipelined data can be taken over only after an asynchronous reply. */
	if (!entry->stash || entry->stash->head == entry->stash->tail)
	{
		cnt = this->send_message_sync(vectors, cnt, entry);
		if (cnt <= 0)
			return cnt;
	}

	return this->send_message_async(end - cnt, cnt, entry);
}

void Communicator::handle_incoming_request(struct poller_result *res)
{
	struct CommConnEntry *entry = (struct CommConnEntry *)res->data.context;
	CommTarget *target = entry->target;
	CommSession *session = NULL;
	int state;

	switch (res->state)
	{
	case PR_ST_SUCCESS:
		session = entry->session;
		state = CS_STATE_TOREPLY;
		pthread_mutex_lock(&target->mutex);
		if (entry->state == CONN_STATE_SUCCESS)
		{
			__sync_add_and_fetch(&entry->ref, 1);
			entry->state = CONN_STATE_IDLE;
			list_add(&entry->list, &target->idle_list);
		}

		pthread_mutex_unlock(&target->mutex);
		break;

	case PR_ST_FINISHED:
		res->error = ECONNRESET;
		if (1)
	case PR_ST_ERROR:
			state = CS_STATE_ERROR;
		else
	case PR_ST_DELETED:
	case PR_ST_STOPPED:
			state = CS_STATE_STOPPED;

		pthread_mutex_lock(&target->mutex);
		switch (entry->state)
		{
		case CONN_STATE_KEEPALIVE:
			pthread_mutex_lock(&entry->service->mutex);
			if (entry->state == CONN_STATE_KEEPALIVE)
				list_del(&entry->list);
			pthread_mutex_unlock(&entry->service->mutex);
			break;

		case CONN_STATE_IDLE:
			list_del(&entry->list);
			break;

		case CONN_STATE_ERROR:
			res->error = entry->error;
			state = CS_STATE_ERROR;
		case CONN_STATE_RECEIVING:
			session = entry->session;
			break;

		case CONN_STATE_SUCCESS:
			/* This may happen only if handler_threads > 1. */
			entry->state = CONN_STATE_CLOSING;
			entry = NULL;
			break;
		}

		pthread_mutex_unlock(&target->mutex);
		break;
	}

	if (entry)
	{
		if (session)
			session->handle(state, res->error);

		if (__sync_sub_and_fetch(&entry->ref, 1) == 0)
		{
			__release_conn(entry);
			((CommServiceTarget *)target)->decref();
		}
	}
}

void Communicator::handle_incoming_reply(struct poller_result *res)
{
	struct CommConnEntry *entry = (struct CommConnEntry *)res->data.context;
	CommTarget *target = entry->target;
	CommSession *session = NULL;
	pthread_mutex_t *mutex;
	int state;

	switch (res->state)
	{
	case PR_ST_SUCCESS:
		session = entry->session;
		state = CS_STATE_SUCCESS;
		pthread_mutex_lock(&target->mutex);
		if (entry->state == CONN_STATE_SUCCESS)
		{
			__sync_add_and_fetch(&entry->ref, 1);
			if (session->timeout != 0) /* This is keep-alive timeout. */
			{
				entry->state = CONN_STATE_IDLE;
				list_add(&entry->list, &target->idle_list);
			}
			else
				entry->state = CONN_STATE_CLOSING;
		}

		pthread_mutex_unlock(&target->mutex);
		break;

	case PR_ST_FINISHED:
		res->error = ECONNRESET;
		if (1)
	case PR_ST_ERROR:
			state = CS_STATE_ERROR;
		else
	case PR_ST_DELETED:
	case PR_ST_STOPPED:
			state = CS_STATE_STOPPED;

		mutex = &entry->mutex;
		pthread_mutex_lock(&target->mutex);
		pthread_mutex_lock(mutex);
		switch (entry->state)
		{
		case CONN_STATE_IDLE:
			list_del(&entry->list);
			break;

		case CONN_STATE_ERROR:
			res->error = entry->error;
			state = CS_STATE_ERROR;
		case CONN_STATE_RECEIVING:
			session = entry->session;
			break;

		case CONN_STATE_SUCCESS:
			/* This may happen only if handler_threads > 1. */
			entry->state = CONN_STATE_CLOSING;
			entry = NULL;
			break;
		}

		pthread_mutex_unlock(mutex);
		pthread_mutex_unlock(&target->mutex);
		break;
	}

	if (entry)
	{
		if (session)
		{
			target->release();
			session->handle(state, res->error);
		}

		if (__sync_sub_and_fetch(&entry->ref, 1) == 0)
			__release_conn(entry);
	}
}

void Communicator::handle_read_result(struct poller_result *res)
{
	struct CommConnEntry *entry = (struct CommConnEntry *)res->data.context;

	if (res->state != PR_ST_MODIFIED)
	{
		if (entry->service)
			this->handle_incoming_request(res);
		else
			this->handle_incoming_reply(res);
	}
}

void Communicator::handle_reply_result(struct poller_result *res)
{
	struct CommConnEntry *entry = (struct CommConnEntry *)res->data.context;
	CommService *service = entry->service;
	CommSession *session = entry->session;
	CommTarget *target = entry->target;
	CommSession *next = NULL;
	int next_state = CS_STATE_ERROR;
	int next_error = 0;
	int timeout;
	int state;
	int ret;

	switch (res->state)
	{
	case PR_ST_FINISHED:
		timeout = session->keep_alive_timeout();
		if (timeout != 0 && entry->error == 0)
		{
			/* 1: a pipelined request to reply; 0: a partial one;
			 * 2: no pipelined data; -1: error or service stopping. */
			ret = 2;
			if (entry->stash && entry->stash->head != entry->stash->tail)
			{
				pthread_mutex_lock(&service->mutex);
				if (!this->stop_flag && service->listen_fd >= 0)
					ret = 1;
				else
					ret = -1;

				pthread_mutex_unlock(&service->mutex);
				if (ret > 0)
				{
					ret = Communicator::takeover_stash(entry, &next, &timeout);
					if (ret < 0)
						next_error = errno;
				}
			}

			if (ret >= 0)
			{
				__sync_add_and_fetch(&entry->ref, 1);
				res->data.operation = PD_OP_READ;
				res->data.create_message = Communicator::create_request;
				res->data.message = NULL;
				if (ret == 0)
					res->data.message = entry->stash;

				pthread_mutex_lock(&target->mutex);
				if (ret == 1)
				{
					entry->state = CONN_STATE_IDLE;
					list_add(&entry->list, &target->idle_list);
				}
				else if (ret == 0)
					entry->state = CONN_STATE_RECEIVING;

				if (mpoller_add(&res->data, timeout, this->mpoller) >= 0)
				{
					if (ret == 2)
					{
						pthread_mutex_lock(&service->mutex);
						if (!this->stop_flag && service->listen_fd >= 0)
						{
							entry->state = CONN_STATE_KEEPALIVE;
							list_add(&entry->list, &service->keep_alive_list);
						}
						else
						{
							mpoller_del(res->data.fd, this->mpoller);
							entry->state = CONN_STATE_CLOSING;
						}

						pthread_mutex_unlock(&service->mutex);
					}
					else
					{
						if (this->stop_flag)
							mpoller_del(res->data.fd, this->mpoller);

						if (ret == 1)
							next_state = CS_STATE_TOREPLY;
						else
							next = NULL;
					}
				}
				else
				{
					next_error = errno;
					__sync_sub_and_fetch(&entry->ref, 1);
					if (ret == 1)
						list_del(&entry->list);
				}

				pthread_mutex_unlock(&target->mutex);
			}
		}

		if (1)
			state = CS_STATE_SUCCESS;
		else if (1)
	case PR_ST_ERROR:
			state = CS_STATE_ERROR;
		else
	case PR_ST_DELETED:		/* DELETED seems not possible. */
	case PR_ST_STOPPED:
			state = CS_STATE_STOPPED;

		session->handle(state, res->error);
		if (next)
			next->handle(next_state, next_error);

		if (__sync_sub_and_fetch(&entry->ref, 1) == 0)
		{
			__release_conn(entry);
			pthread_mutex_lock(&target->mutex);
			/* do nothing */
			pthread_mutex_unlock(&target->mutex);
			((CommServiceTarget *)target)->decref();
		}

		break;
	}
}

void Communicator::handle_request_result(struct poller_result *res)
{
	struct CommConnEntry *entry = (struct CommConnEntry *)res->data.context;
	CommSession *session = entry->session;
	int timeout;
	int state;

	switch (res->state)
	{
	case PR_ST_FINISHED:
		if (entry->error == 0)
		{
			entry->state = CONN_STATE_RECEIVING;
			res->data.operation = PD_OP_READ;
			res->data.create_message = Communicator::create_reply;
			res->data.message = NULL;
			timeout = session->first_timeout();
			if (timeout == 0)
				timeout = Communicator::first_timeout_recv(session);
			else
			{
				session->timeout = -1;
				session->begin_time.tv_sec = -1;
				session->begin_time.tv_nsec = 0;
			}

			if (mpoller_add(&res->data, timeout, this->mpoller) >= 0)
			{
				if (this->stop_flag)
					mpoller_del(res->data.fd, this->mpoller);
				break;
			}

			res->error = errno;
		}
		else
			res->error = entry->error;

		if (1)
	case PR_ST_ERROR:
			state = CS_STATE_ERROR;
		else
	case PR_ST_DELETED:
	case PR_ST_STOPPED:
			state = CS_STATE_STOPPED;

		entry->target->release();
		session->handle(state, res->error);
		pthread_mutex_lock(&entry->mutex);
		/* do nothing */
		pthread_mutex_unlock(&entry->mutex);
		if (__sync_sub_and_fetch(&entry->ref, 1) == 0)
			__release_conn(entry);

		break;
	}
}

void Communicator::handle_write_result(struct poller_result *res)
{
	struct CommConnEntry *entry = (struct CommConnEntry *)res->data.context;

	free(entry->write_iov);
	if (entry->service)
		this->handle_reply_result(res);
	else
		this->handle_request_result(res);
}

struct CommConnEntry *Communicator::accept_conn(CommServiceTarget *target,
												CommService *service)
{
	struct CommConnEntry *entry;
	size_t size;

	if (__set_fd_nonblock(target->sockfd) >= 0)
	{
		size = offsetof(struct CommConnEntry, mutex);
		entry = (struct CommConnEntry *)malloc(size);
		if (entry)
		{
			entry->conn = service->new_connection(target->sockfd);
			if (entry->conn)
			{
				entry->seq = 0;
				entry->mpoller = NULL;
				entry->stash = NULL;
				entry->service = service;
				entry->target = target;
				entry->ssl = NULL;
				entry->sockfd = target->sockfd;
				entry->state = CONN_STATE_CONNECTED;
				entry->error = 0;
				entry->ref = 1;
				return entry;
			}

			free(entry);
		}
	}

	return NULL;
}

void Communicator::handle_connect_result(struct poller_result *res)
{
	struct CommConnEntry *entry = (struct CommConnEntry *)res->data.context;
	CommSession *session = entry->session;
	CommTarget *target = entry->target;
	int ret = -1;
	int timeout;
	int state;

	switch (res->state)
	{
	case PR_ST_FINISHED:
		if (target->ssl_ctx && !entry->ssl)
		{
			entry->ssl = poller_ssl_create(entry->sockfd, target->ssl_ctx);
			if (entry->ssl)
			{
				if (target->init_ssl(poller_ssl_get_SSL(entry->ssl)) >= 0)
				{
					ret = 0;
					res->data.operation = PD_OP_SSL_CONNECT;
					res->data.ssl = entry->ssl;
					timeout = target->ssl_connect_timeout;
				}
			}
		}
		else
		{
			session->out = session->message_out();
			if (session->out)
			{
				ret = this->send_message(entry);
				if (ret == 0)
				{
					res->data.operation = PD_OP_READ;
					res->data.create_message = Communicator::create_reply;
					res->data.message = NULL;
					timeout = session->first_timeout();
					if (timeout == 0)
						timeout = Communicator::first_timeout_recv(session);
					else
					{
						session->timeout = -1;
						session->begin_time.tv_sec = -1;
						session->begin_time.tv_nsec = 0;
					}
				}
				else if (ret > 0)
					break;
			}
		}

		if (ret >= 0)
		{
			if (mpoller_add(&res->data, timeout, this->mpoller) >= 0)
			{
				if (this->stop_flag)
					mpoller_del(res->data.fd, this->mpoller);
				break;
			}
		}

		res->error = errno;
		if (1)
	case PR_ST_ERROR:
			state = CS_STATE_ERROR;
		else
	case PR_ST_DELETED:
	case PR_ST_STOPPED:
			state = CS_STATE_STOPPED;

		target->release();
		session->handle(state, res->error);
		__release_conn(entry);
		break;
	}
}

void Communicator::handle_listen_result(struct poller_result *res)
{
	CommService *service = (CommService *)res->data.context;
	struct CommConnEntry *entry;
	CommServiceTarget *target;
	int timeout;

	switch (res->state)
	{
	case PR_ST_SUCCESS:
		target = (CommServiceTarget *)res->data.result;
		entry = Communicator::accept_conn(target, service);
		if (entry)
		{
			entry->mpoller = this->mpoller;
			if (service->ssl_ctx)
			{
				entry->ssl = poller_ssl_create(entry->sockfd, service->ssl_ctx);
				if (entry->ssl)
				{
					if (service->init_ssl(poller_ssl_get_SSL(entry->ssl)) >= 0)
					{
						res->data.operation = PD_OP_SSL_ACCEPT;
						timeout = service->ssl_accept_timeout;
					}
				}
			}
			else
			{
				res->data.operation = PD_OP_READ;
				res->data.create_message = Communicator::create_request;
				res->data.message = NULL;
				timeout = target->response_timeout;
			}

			if (res->data.operation != PD_OP_LISTEN)
			{
				res->data.fd = entry->sockfd;
				res->data.ssl = entry->ssl;
				res->data.context = entry;
				if (mpoller_add(&res->data, timeout, this->mpoller) >= 0)
				{
					if (this->stop_flag)
						mpoller_del(res->data.fd, this->mpoller);
					break;
				}
			}

			__release_conn(entry);
		}
		else
			close(target->sockfd);

		target->decref();
		break;

	case PR_ST_DELETED:
		this->shutdown_service(service);
		break;

	case PR_ST_ERROR:
	case PR_ST_STOPPED:
		service->handle_stop(res->error);
		break;
	}
}

void Communicator::handle_recvfrom_result(struct poller_result *res)
{
	CommService *service = (CommService *)res->data.context;
	struct CommConnEntry *entry;
	CommSession *session;
	CommTarget *target;
	int state, error;

	switch (res->state)
	{
	case PR_ST_SUCCESS:
		if (res->data.result == (void *)-1)
			break;

		entry = (struct CommConnEntry *)res->data.result;
		session = entry->session;
		target = entry->target;
		if (entry->state == CONN_STATE_SUCCESS)
		{
			state = CS_STATE_TOREPLY;
			error = 0;
			entry->state = CONN_STATE_IDLE;
			list_add(&entry->list, &target->idle_list);
		}
		else
		{
			state = CS_STATE_ERROR;
			if (entry->state == CONN_STATE_ERROR)
				error = entry->error;
			else
				error = EBADMSG;
		}

		session->handle(state, error);
		if (state == CS_STATE_ERROR)
		{
			__release_conn(entry);
			((CommServiceTarget *)target)->decref();
		}

		break;

	case PR_ST_DELETED:
		this->shutdown_service(service);
		break;

	case PR_ST_ERROR:
	case PR_ST_STOPPED:
		service->handle_stop(res->error);
		break;
	}
}

void Communicator::handle_ssl_accept_result(struct poller_result *res)
{
	struct CommConnEntry *entry = (struct CommConnEntry *)res->data.context;
	CommTarget *target = entry->target;
	int timeout;

	switch (res->state)
	{
	case PR_ST_FINISHED:
		res->data.operation = PD_OP_READ;
		res->data.create_message = Communicator::create_request;
		res->data.message = NULL;
		timeout = target->response_timeout;
		if (mpoller_add(&res->data, timeout, this->mpoller) >= 0)
		{
			if (this->stop_flag)
				mpoller_del(res->data.fd, this->mpoller);
			break;
		}

	case PR_ST_DELETED:
	case PR_ST_ERROR:
	case PR_ST_STOPPED:
		__release_conn(entry);
		((CommServiceTarget *)target)->decref();
		break;
	}
}

void Communicator::handle_sleep_result(struct poller_result *res)
{
	SleepSession *session = (SleepSession *)res->data.context;
	int state;

	switch (res->state)
	{
	case PR_ST_FINISHED:
		state = SS_STATE_COMPLETE;
		break;
	case PR_ST_DELETED:
		res->error = ECANCELED;
	case PR_ST_ERROR:
		state = SS_STATE_ERROR;
		break;
	case PR_ST_STOPPED:
		state = SS_STATE_DISRUPTED;
		break;
	}

	session->handle(state, res->error);
}

void Communicator::handle_aio_result(struct poller_result *res)
{
	IOService *service = (IOService *)res->data.context;
	IOSession *session;
	int state, error;

	switch (res->state)
	{
	case PR_ST_SUCCESS:
		session = (IOSession *)res->data.result;
		pthread_mutex_lock(&service->mutex);
		list_del(&session->list);
		pthread_mutex_unlock(&service->mutex);
		if (session->res >= 0)
		{
			state = IOS_STATE_SUCCESS;
			error = 0;
		}
		else
		{
			state = IOS_STATE_ERROR;
			error = -session->res;
		}

		session->handle(state, error);
		service->decref();
		break;

	case PR_ST_DELETED:
		this->shutdown_io_service(service);
		break;

	case PR_ST_ERROR:
	case PR_ST_STOPPED:
		service->handle_stop(res->error);
		break;
	}
}

void Communicator::handle_poller_result(struct poller_result *res)
{
	switch (res->data.operation)
	{
	case PD_OP_TIMER:
		this->handle_sleep_result(res);
		break;
	case PD_OP_READ:
		this->handle_read_result(res);
		break;
	case PD_OP_WRITE:
		this->handle_write_result(res);
		break;
	case PD_OP_CONNECT:
	case PD_OP_SSL_CONNECT:
		this->handle_connect_result(res);
		break;
	case PD_OP_LISTEN:
		this->handle_listen_result(res);
		break;
	case PD_OP_RECVFROM:
		this->handle_recvfrom_result(res);
		break;
	case PD_OP_SSL_ACCEPT:
		this->handle_ssl_accept_result(res);
		break;
	case PD_OP_EVENT:
	case PD_OP_NOTIFY:
		this->handle_aio_result(res);
		break;
	default:
		free(res);
		thrdpool_exit(this->thrdpool);
		return;
	}

	free(res);
}

void Communicator::handler_thread_routine(void *context)
{
	Communicator *comm = (Communicator *)context;
	void *msg;

	while ((msg = msgqueue_get(comm->msgqueue)) != NULL)
		comm->handle_poller_result((struct poller_result *)msg);
}

int Communicator::append_message(const void *buf, size_t *size,
								 poller_message_t *msg)
{
	CommMessageIn *in = (CommMessageIn *)msg;
	struct CommConnEntry *entry = in->entry;
	CommSession *session = entry->session;
	int timeout;
	int ret;

	ret = in->append(buf, size);
	if (ret > 0)
	{
		entry->state = CONN_STATE_SUCCESS;
		if (!entry->service)
		{
			timeout = session->keep_alive_timeout();
			session->timeout = timeout; /* Reuse session's timeout field. */
			if (timeout == 0)
			{
				mpoller_del(entry->sockfd, entry->mpoller);
				return ret;
			}
		}
		else
			timeout = -1;
	}
	else if (ret == 0 && session->timeout != 0)
		timeout = Communicator::append_timeout(session);
	else
		return ret;

	/* This set_timeout() never fails, which is very important. */
	mpoller_set_timeout(entry->sockfd, timeout, entry->mpoller);
	return ret;
}

poller_message_t *Communicator::create_request(void *context)
{
	struct CommConnEntry *entry = (struct CommConnEntry *)context;
	CommService *service = entry->service;
	CommTarget *target = entry->target;
	struct CommStash *stash;
	CommSession *session;
	CommMessageIn *in;
	int timeout;

	if (entry->state == CONN_STATE_IDLE)
	{
		pthread_mutex_lock(&target->mutex);
		/* do nothing */
		pthread_mutex_unlock(&target->mutex);
	}

	pthread_mutex_lock(&service->mutex);
	if (entry->state == CONN_STATE_KEEPALIVE)
		list_del(&entry->list);
	pthread_mutex_unlock(&service->mutex);

	if (entry->state != CONN_STATE_KEEPALIVE &&
		entry->state != CONN_STATE_CONNECTED)
	{
		/* A pipelined request. The current one is in process. */
		if ((entry->state == CONN_STATE_SUCCESS ||
			 entry->state == CONN_STATE_IDLE) &&
			service->pipeline_size_limit > 0)
		{
			if (!entry->stash)
			{
				stash = (struct CommStash *)malloc(sizeof (struct CommStash));
				if (!stash)
				{
					entry->error = errno;
					return NULL;
				}

				stash->append = Communicator::append_stash;
				stash->entry = entry;
				stash->buf = NULL;
				stash->size = 0;
				stash->head = 0;
				stash->tail = 0;
				pthread_mutex_lock(&target->mutex);
				entry->stash = stash;
				pthread_mutex_unlock(&target->mutex);
			}

			entry->stash->forward = 0;
			return entry->stash;
		}

		entry->error = EBADMSG;
		errno = EBADMSG;
		return NULL;
	}

	session = service->new_session(entry->seq, entry->conn);
	if (!session)
		return NULL;

	session->passive = 1;
	entry->session = session;
	session->target = target;
	session->conn = entry->conn;
	session->seq = entry->seq++;
	session->out = NULL;
	session->in = NULL;

	timeout = Communicator::first_timeout_recv(session);
	mpoller_set_timeout(entry->sockfd, timeout, entry->mpoller);
	entry->state = CONN_STATE_RECEIVING;

	((CommServiceTarget *)target)->incref();

	in = session->message_in();
	if (in)
	{
		in->poller_message_t::append = Communicator::append_message;
		in->entry = entry;
		session->in = in;
	}

	return in;
}

int Communicator::append_stash(const void *buf, size_t *size,
							   poller_message_t *msg)
{
	struct CommStash *stash = (struct CommStash *)msg;
	struct CommConnEntry *entry = stash->entry;
	CommTarget *target = entry->target;
	poller_message_t *in;
	int ret = 1;

	if (!stash->forward)
	{
		pthread_mutex_lock(&target->mutex);
		if (entry->state == CONN_STATE_SUCCESS ||
			entry->state == CONN_STATE_IDLE)
		{
			ret = __stash_put(buf, *size, entry->service->pipeline_size_limit,
							  stash);
			if (ret < 0)
				entry->error = errno;
		}

		pthread_mutex_unlock(&target->mutex);
		if (ret <= 0)
			return ret;

		/* The request in process was replied synchronously meanwhile. */
		in = Communicator::create_request(entry);
		if (!in)
			return -1;

		stash->forward = 1;
	}
	else
		in = entry->session->in;

	ret = Communicator::append_message(buf, size, in);
	if (ret > 0)
		stash->forward = 0;

	return ret;
}

/* Called after the reply finished asynchronously. There is no poller node
 * of the connection, so no data can be appended to the stash concurrently. */
int Communicator::takeover_stash(struct CommConnEntry *entry,
								 CommSession **next, int *timeout)
{
	struct CommStash *stash = entry->stash;
	CommTarget *target = entry->target;
	CommSession *session;
	CommMessageIn *in;
	size_t n;
	int ret;

	session = entry->service->new_session(entry->seq, entry->conn);
	if (!session)
		return -1;

	session->passive = 1;
	entry->session = session;
	session->target = target;
	session->conn = entry->conn;
	session->seq = entry->seq++;
	session->out = NULL;
	session->in = NULL;

	*timeout = Communicator::first_timeout_recv(session);
	((CommServiceTarget *)target)->incref();
	*next = session;

	in = session->message_in();
	if (!in)
		return -1;

	in->poller_message_t::append = Communicator::append_message;
	in->entry = entry;
	session->in = in;
	do
	{
		n = stash->tail - stash->head;
		ret = in->append(stash->buf + stash->head, &n);
		if (ret < 0)
			return -1;

		stash->head += n;
	} while (ret == 0 && stash->head != stash->tail);

	if (stash->head == stash->tail)
	{
		free(stash->buf);
		stash->buf = NULL;
		stash->size = 0;
		stash->head = 0;
		stash->tail = 0;
	}

	if (ret > 0)
		*timeout = -1;
	else
	{
		/* Partial message. The rest is to be forwarded by the stash. */
		if (session->timeout != 0)
			*timeout = Communicator::append_timeout(session);

		stash->forward = 1;
	}

	return ret;
}

poller_message_t *Communicator::create_reply(void *context)
{
	struct CommConnEntry *entry = (struct CommConnEntry *)context;
	CommSession *session;
	CommMessageIn *in;

	if (entry->state == CONN_STATE_IDLE)
	{
		pthread_mutex_lock(&entry->mutex);
		/* do nothing */
		pthread_mutex_unlock(&entry->mutex);
	}

	if (entry->state != CONN_STATE_RECEIVING)
	{
		entry->error = EBADMSG;
		errno = EBADMSG;
		return NULL;
	}

	session = entry->session;
	in = session->message_in();
	if (in)
	{
		in->poller_message_t::append = Communicator::append_message;
		in->entry = entry;
		session->in = in;
	}

	return in;
}

int Communicator::recv_request(const void *buf, size_t size,
							   struct CommConnEntry *entry)
{
	CommService *service = entry->service;
	CommTarget *target = entry->target;
	CommSession *session;
	CommMessageIn *in;
	size_t n;
	int ret;

	session = service->new_session(entry->seq, entry->conn);
	if (!session)
		return -1;

	session->passive = 1;
	entry->session = session;
	session->target = target;
	session->conn = entry->conn;
	session->seq = entry->seq++;
	session->out = NULL;
	session->in = NULL;

	entry->state = CONN_STATE_RECEIVING;

	((CommServiceTarget *)target)->incref();

	in = session->message_in();
	if (in)
	{
		in->entry = entry;
		session->in = in;
		do
		{
			n = size;
			ret = in->append(buf, &n);
			if (ret == 0)
			{
				size -= n;
				buf = (const char *)buf + n;
			}
			else if (ret < 0)
			{
				entry->error = errno;
				entry->state = CONN_STATE_ERROR;
			}
			else
				entry->state = CONN_STATE_SUCCESS;

		} while (ret == 0 && size > 0);
	}

	return 0;
}

int Communicator::partial_written(size_t n, void *context)
{
	struct CommConnEntry *entry = (struct CommConnEntry *)context;
	CommSession *session = entry->session;
	int timeout;

	timeout = Communicator::next_timeout(session);
	mpoller_set_timeout(entry->sockfd, timeout, entry->mpoller);
	return 0;
}

void *Communicator::accept(const struct sockaddr *addr, socklen_t addrlen,
						   int sockfd, void *context)
{
	CommService *service = (CommService *)context;
	CommServiceTarget *target = new CommServiceTarget;

	if (target)
	{
		if (target->init(addr, addrlen, 0, service->response_timeout) >= 0)
		{
			service->incref();
			target->service = service;
			target->sockfd = sockfd;
			target->ref = 1;
			return target;
		}

		delete target;
	}

	close(sockfd);
	return NULL;
}

void *Communicator::recvfrom(const struct sockaddr *addr, socklen_t addrlen,
							 const void *buf, size_t size, void *context)
{
	CommService *service = (CommService *)context;
	struct CommConnEntry *entry;
	CommServiceTarget *target;
	void *result;
	int sockfd;

	sockfd = dup(service->listen_fd);
	if (sockfd >= 0)
	{
		result = Communicator::accept(addr, addrlen, sockfd, context);
		if (result)
		{
			target = (CommServiceTarget *)result;
			entry = Communicator::accept_conn(target, service);
			if (entry)
			{
				if (Communicator::recv_request(buf, size, entry) >= 0)
					return entry;

				__release_conn(entry);
			}
			else
				close(sockfd);

			target->decref();
		}
		else
			return NULL;
	}

	return (void *)-1;
}

void Communicator::callback(struct poller_result *res, void *context)
{
	Communicator *comm = (Communicator *)context;
	msgqueue_put(res, comm->msgqueue);
}

int Communicator::create_handler_threads(size_t handler_threads)
{
	struct thrdpool_task task = {
		.routine	=	Communicator::handler_thread_routine,
		.context	=	this
	};
	size_t i;

	this->thrdpool = thrdpool_create(handler_threads, 0);
	if (this->thrdpool)
	{
		for (i = 0; i < handler_threads; i++)
		{
			if (thrdpool_schedule(&task, this->thrdpool) < 0)
				break;
		}

		if (i == handler_threads)
			return 0;

		msgqueue_set_nonblock(this->msgqueue);
		thrdpool_destroy(NULL, this->thrdpool);
	}

	return -1;
}

int Communicator::create_poller(size_t poller_threads)
{
	struct poller_params params = {
		.max_open_files		=	(size_t)sysconf(_SC_OPEN_MAX),
		.callback			=	Communicator::callback,
		.context			=	this
	};

	if ((ssize_t)params.max_open_files < 0)
		return -1;

	if (params.max_open_files > 1024 * 1024)
		params.max_open_files = 1024 * 1024;

	this->msgqueue = msgqueue_create(16 * 1024, sizeof (struct poller_result));
	if (this->msgqueue)
	{
		this->mpoller = mpoller_create(&params, poller_threads);
		if (this->mpoller)
		{
			if (mpoller_start(this->mpoller) >= 0)
				return 0;

			mpoller_destroy(this->mpoller);
		}

		msgqueue_destroy(this->msgqueue);
	}

	return -1;
}

int Communicator::init(size_t poller_threads, size_t handler_threads)
{
	if (poller_threads == 0)
	{
		errno = EINVAL;
		return -1;
	}

	if (this->create_poller(poller_threads) >= 0)
	{
		if (this->create_handler_threads(handler_threads) >= 0)
		{
			this->event_handler = NULL;
			this->stop_flag = 0;
			return 0;
		}

		mpoller_stop(this->mpoller);
		mpoller_destroy(this->mpoller);
		msgqueue_destroy(this->msgqueue);
	}

	return -1;
}

void Communicator::deinit()
{
	this->stop_flag = 1;
	mpoller_stop(this->mpoller);
	if (this->event_handler)
		this->event_handler->wait();

	msgqueue_set_nonblock(this->msgqueue);
	thrdpool_destroy(NULL, this->thrdpool);
	mpoller_destroy(this->mpoller);
	msgqueue_destroy(this->msgqueue);
}

int Communicator::nonblock_connect(CommTarget *target)
{
	int sockfd = target->create_connect_fd();

	if (sockfd >= 0)
	{
		if (__set_fd_nonblock(sockfd) >= 0)
		{
			if (connect(sockfd, target->addr, target->addrlen) >= 0 ||
				errno == EINPROGRESS)
			{
				return sockfd;
			}
		}

		close(sockfd);
	}

	return -1;
}

struct CommConnEntry *Communicator::launch_conn(CommSession *session,
												CommTarget *target)
{
	struct CommConnEntry *entry;
	int sockfd;
	int ret;

	sockfd = Communicator::nonblock_connect(target);
	if (sockfd >= 0)
	{
		entry = (struct CommConnEntry *)malloc(sizeof (struct CommConnEntry));
		if (entry)
		{
			ret = pthread_mutex_init(&entry->mutex, NULL);
			if (ret == 0)
			{
				entry->conn = target->new_connection(sockfd);
				if (entry->conn)
				{
					entry->seq = 0;
					entry->mpoller = NULL;
					entry->stash = NULL;
					entry->service = NULL;
					entry->target = target;
					entry->session = session;
					entry->ssl = NULL;
					entry->sockfd = sockfd;
					entry->state = CONN_STATE_CONNECTING;
					entry->error = 0;
					entry->ref = 1;
					return entry;
				}

				pthread_mutex_destroy(&entry->mutex);
			}
			else
				errno = ret;

			free(entry);
		}

		close(sockfd);
	}

	return NULL;
}

int Communicator::request_idle_conn(CommSession *session, CommTarget *target)
{
	struct CommConnEntry *entry;
	struct list_head *pos;
	int ret = -1;

	while (1)
	{
		pthread_mutex_lock(&target->mutex);
		if (!list_empty(&target->idle_list))
		{
			pos = target->idle_list.next;
			entry = list_entry(pos, struct CommConnEntry, list);
			list_del(pos);
			pthread_mutex_lock(&entry->mutex);
		}
		else
			entry = NULL;

		pthread_mutex_unlock(&target->mutex);
		if (!entry)
		{
			errno = ENOENT;
			return -1;
		}

		if (mpoller_set_timeout(entry->sockfd, -1, this->mpoller) >= 0)
			break;

		entry->state = CONN_STATE_CLOSING;
		pthread_mutex_unlock(&entry->mutex);
	}

	entry->session = session;
	session->conn = entry->conn;
	session->seq = entry->seq++;
	session->out = session->message_out();
	if (session->out)
		ret = this->send_message(entry);

	if (ret < 0)
	{
		entry->error = errno;
		mpoller_del(entry->sockfd, this->mpoller);
		entry->state = CONN_STATE_ERROR;
		ret = 1;
	}

	pthread_mutex_unlock(&entry->mutex);
	return ret;
}

int Communicator::request_new_conn(CommSession *session, CommTarget *target)
{
	struct CommConnEntry *entry;
	struct poller_data data;
	int timeout;

	entry = Communicator::launch_conn(session, target);
	if (entry)
	{
		entry->mpoller = this->mpoller;
		session->conn = entry->conn;
		session->seq = entry->seq++;
		data.operation = PD_OP_CONNECT;
		data.fd = entry->sockfd;
		data.ssl = NULL;
		data.context = entry;
		timeout = session->target->connect_timeout;
		if (mpoller_add(&data, timeout, this->mpoller) >= 0)
			return 0;

		__release_conn(entry);
	}

	return -1;
}

int Communicator::request(CommSession *session, CommTarget *target)
{
	int errno_bak;

	if (session->passive)
	{
		errno = EINVAL;
		return -1;
	}

	errno_bak = errno;
	session->target = target;
	session->out = NULL;
	session->in = NULL;
	if (this->request_idle_conn(session, target) < 0)
	{
		if (this->request_new_conn(session, target) < 0)
		{
			session->conn = NULL;
			session->seq = 0;
			return -1;
		}
	}

	errno = errno_bak;
	return 0;
}

int Communicator::nonblock_listen(CommService *service)
{
	int sockfd = service->create_listen_fd();
	int ret;

	if (sockfd >= 0)
	{
		if (__set_fd_nonblock(sockfd) >= 0)
		{
			if (__bind_sockaddr(sockfd, service->bind_addr,
								service->addrlen) >= 0)
			{
				ret = listen(sockfd, SOMAXCONN);
				if (ret >= 0 || errno == EOPNOTSUPP)
				{
					service->reliable = (ret >= 0);
					return sockfd;
				}
			}
		}

		close(sockfd);
	}

	return -1;
}

int Communicator::bind(CommService *service)
{
	struct poller_data data;
	int errno_bak = errno;
	int sockfd;

	sockfd = this->nonblock_listen(service);
	if (sockfd >= 0)
	{
		service->listen_fd = sockfd;
		service->ref = 1;
		data.fd = sockfd;
		data.context = service;
		data.result = NULL;
		if (service->reliable)
		{
			data.operation = PD_OP_LISTEN;
			data.accept = Communicator::accept;
		}
		else
		{
			data.operation = PD_OP_RECVFROM;
			data.recvfrom = Communicator::recvfrom;
		}

		if (mpoller_add(&data, service->listen_timeout, this->mpoller) >= 0)
		{
			errno = errno_bak;
			return 0;
		}

		close(sockfd);
	}

	return -1;
}

void Communicator::unbind(CommService *service)
{
	int errno_bak = errno;

	if (mpoller_del(service->listen_fd, this->mpoller) < 0)
	{
		/* Error occurred on listen_fd or Communicator::deinit() called. */
		this->shutdown_service(service);
		errno = errno_bak;
	}
}

int Communicator::reply_reliable(CommSession *session, CommTarget *target)
{
	struct CommConnEntry *entry;
	struct list_head *pos;
	int ret = -1;

	pthread_mutex_lock(&target->mutex);
	if (!list_empty(&target->idle_list))
	{
		pos = target->idle_list.next;
		entry = list_entry(pos, struct CommConnEntry, list);
		list_del(pos);

		session->out = session->message_out();
		if (session->out)
			ret = this->send_message(entry);

		if (ret < 0)
		{
			entry->error = errno;
			mpoller_del(entry->sockfd, this->mpoller);
			entry->state = CONN_STATE_ERROR;
			ret = 1;
		}
	}
	else
		errno = ENOENT;

	pthread_mutex_unlock(&target->mutex);
	return ret;
}

int Communicator::reply_message_unreliable(struct CommConnEntry *entry)
{
	struct iovec vectors[ENCODE_IOV_MAX];
	int cnt;

	cnt = entry->session->out->encode(vectors, ENCODE_IOV_MAX);
	if ((unsigned int)cnt > ENCODE_IOV_MAX)
	{
		if (cnt > ENCODE_IOV_MAX)
			errno = EOVERFLOW;
		return -1;
	}

	if (cnt > 0)
	{
		struct msghdr message = {
			.msg_name		=	entry->target->addr,
			.msg_namelen	=	entry->target->addrlen,
			.msg_iov		=	vectors,
#ifdef __linux__
			.msg_iovlen		=	(size_t)cnt,
#else
			.msg_iovlen		=	cnt,
#endif
		};
		if (sendmsg(entry->sockfd, &message, 0) < 0)
			return -1;
	}

	return 0;
}

int Communicator::reply_unreliable(CommSession *session, CommTarget *target)
{
	struct CommConnEntry *entry;
	struct list_head *pos;

	if (!list_empty(&target->idle_list))
	{
		pos = target->idle_list.next;
		entry = list_entry(pos, struct CommConnEntry, list);
		list_del(pos);

		session->out = session->message_out();
		if (session->out)
		{
			if (this->reply_message_unreliable(entry) >= 0)
				return 0;
		}

		__release_conn(entry);
		((CommServiceTarget *)target)->decref();
	}
	else
		errno = ENOENT;

	return -1;
}

int Communicator::reply(CommSession *session)
{
	struct CommConnEntry *entry;
	CommServiceTarget *target;
	int errno_bak;
	int ret;

	if (!session->passive)
	{
		errno = EINVAL;
		return -1;
	}

	if (session->out)
	{
		errno = ENOENT;
		return -1;
	}

	errno_bak = errno;
	target = (CommServiceTarget *)session->target;
	if (target->service->reliable)
		ret = this->reply_reliable(session, target);
	else
		ret = this->reply_unreliable(session, target);

	if (ret == 0)
	{
		entry = session->in->entry;
		session->handle(CS_STATE_SUCCESS, 0);
		if (__sync_sub_and_fetch(&entry->ref, 1) == 0)
		{
			__release_conn(entry);
			target->decref();
		}
	}
	else if (ret < 0)
		return -1;

	errno = errno_bak;
	return 0;
}

int Communicator::push(const void *buf, size_t size, CommSession *session)
{
	CommMessageIn *in = session->in;
	pthread_mutex_t *mutex;
	int ret;

	if (!in)
	{
		errno = ENOENT;
		return -1;
	}

	if (session->passive)
		mutex = &session->target->mutex;
	else
		mutex = &in->entry->mutex;

	pthread_mutex_lock(mutex);
	if ((!session->passive || session->target->has_idle_conn()) &&
		in->entry->session == session)
	{
		ret = in->inner()->feedback(buf, size);
	}
	else
	{
		errno = ENOENT;
		ret = -1;
	}

	pthread_mutex_unlock(mutex);
	return ret;
}

int Communicator::shutdown(CommSession *session)
{
	CommServiceTarget *target;

	if (!session->passive)
	{
		errno = EINVAL;
		return -1;
	}

	target = (CommServiceTarget *)session->target;
	if (session->out || !target->shutdown())
	{
		errno = ENOENT;
		return -1;
	}

	return 0;
}

int Communicator::sleep(SleepSession *session)
{
	struct timespec value;

	if (session->duration(&value) >= 0)
	{
		if (mpoller_add_timer(&value, session, &session->timer, &session->index,
							  this->mpoller) >= 0)
		{
			return 0;
		}
	}

	return -1;
}

int Communicator::unsleep(SleepSession *session)
{
	return mpoller_del_timer(session->timer, session->index, this->mpoller);
}

#ifdef __linux__

void Communicator::shutdown_io_service(IOService *service)
{
	pthread_mutex_lock(&service->mutex);
	close(service->event_fd);
	service->event_fd = -1;
	pthread_mutex_unlock(&service->mutex);
	service->decref();
}

int Communicator::io_bind(IOService *service)
{
	struct poller_data data;
	int event_fd;

	event_fd = service->create_event_fd();
	if (event_fd >= 0)
	{
		if (__set_fd_nonblock(event_fd) >= 0)
		{
			service->ref = 1;
			data.operation = PD_OP_EVENT;
			data.fd = event_fd;
			data.event = IOService::aio_finish;
			data.context = service;
			data.result = NULL;
			if (mpoller_add(&data, -1, this->mpoller) >= 0)
			{
				service->event_fd = event_fd;
				return 0;
			}
		}

		close(event_fd);
	}

	return -1;
}

void Communicator::io_unbind(IOService *service)
{
	int errno_bak = errno;

	if (mpoller_del(service->event_fd, this->mpoller) < 0)
	{
		/* Error occurred on event_fd or Communicator::deinit() called. */
		this->shutdown_io_service(service);
		errno = errno_bak;
	}
}

#else

void Communicator::shutdown_io_service(IOService *service)
{
	pthread_mutex_lock(&service->mutex);
	close(service->pipe_fd[0]);
	close(service->pipe_fd[1]);
	service->pipe_fd[0] = -1;
	service->pipe_fd[1] = -1;
	pthread_mutex_unlock(&service->mutex);
	service->decref();
}

int Communicator::io_bind(IOService *service)
{
	struct poller_data data;
	int pipe_fd[2];

	if (service->create_pipe_fd(pipe_fd) >= 0)
	{
		if (__set_fd_nonblock(pipe_fd[0]) >= 0)
		{
			service->ref = 1;
			data.operation = PD_OP_NOTIFY;
			data.fd = pipe_fd[0];
			data.notify = IOService::aio_finish;
			data.context = service;
			data.result = NULL;
			if (mpoller_add(&data, -1, this->mpoller) >= 0)
			{
				service->pipe_fd[0] = pipe_fd[0];
				service->pipe_fd[1] = pipe_fd[1];
				return 0;
			}
		}

		close(pipe_fd[0]);
		close(pipe_fd[1]);
	}

	return -1;
}

void Communicator::io_unbind(IOService *service)
{
	int errno_bak = errno;

	if (mpoller_del(service->pipe_fd[0], this->mpoller) < 0)
	{
		/* Error occurred on pipe_fd or Communicator::deinit() called. */
		this->shutdown_io_service(service);
		errno = errno_bak;
	}
}

#endif

int Communicator::is_handler_thread() const
{
	return thrdpool_in_pool(this->thrdpool);
}

extern "C" void __thrdpool_schedule(const struct thrdpool_task *, void *,
									thrdpool_t *);

int Communicator::increase_handler_thread()
{
	void *buf = malloc(4 * sizeof (void *));

	if (buf)
	{
		if (thrdpool_increase(this->thrdpool) >= 0)
		{
			struct thrdpool_task task = {
				.routine	=	Communicator::handler_thread_routine,
				.context	=	this
			};
			__thrdpool_schedule(&task, buf, this->thrdpool);
			return 0;
		}

		free(buf);
	}

	return -1;
}

int Communicator::decrease_handler_thread()
{
	struct poller_result *res;
	size_t size;

	size = sizeof (struct poller_result) + sizeof (void *);
	res = (struct poller_result *)malloc(size);
	if (res)
	{
		res->data.operation = -1;
		msgqueue_put_head(res, this->msgqueue);
		return 0;
	}

	return -1;
}

void Communicator::event_handler_routine(void *context)
{
	struct poller_result *res = (struct poller_result *)context;
	Communicator *comm = *(Communicator **)(res + 1);
	comm->handle_poller_result(res);
}

void Communicator::callback_custom(struct poller_result *res, void *context)
{
	Communicator *comm = (Communicator *)context;
	CommEventHandler *handler = comm->event_handler;

	if (handler)
	{
		*(Communicator **)(res + 1) = comm;
		handler->schedule(Communicator::event_handler_routine, res);
	}
	else
		Communicator::callback(res, context);
}

void Communicator::customize_event_handler(CommEventHandler *handler)
{
	this->event_handler = handler;
	if (handler)
		mpoller_set_callback(Communicator::callback_custom, this->mpoller);
	else
		mpoller_set_callback(Communicator::callback, this->mpoller);
}

