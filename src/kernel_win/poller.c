/*
  Copyright (c) 2019 Sogou, Inc.
  Windows (IOCP) port.
*/

#include "win_compat.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include "list.h"
#include "rbtree.h"
#include "poller.h"

#define POLLER_BUFSIZE			(64 * 1024)
#define POLLER_SSL_BUFSIZE		(16 * 1024)
#define POLLER_EVENTS_MAX		128

#define CTRL_START				0
#define CTRL_DELIVER			1
#define CTRL_KICK				2

struct __poller_ssl
{
	SSL *ssl;
	SRWLOCK mutex;
};

struct __poller_node;

struct __poller_op
{
	OVERLAPPED ov;
	struct __poller_node *node;
	int type;
	SOCKET sock;
	char *buf;
	size_t len;
	size_t off;
	char *accept_buf;
	SOCKET accept_sock;
	struct sockaddr_storage from;
	int fromlen;
	int kicked;
	int fd;
	int detached;
	struct __poller_op *next;
};

#define OP_RECV					0
#define OP_SEND					1
#define OP_CONNECT				2
#define OP_ACCEPT				3
#define OP_RECVFROM				4
#define OP_SSL_RECV				5
#define OP_SSL_SEND				6
#define OP_EVENT				7

struct __poller_node
{
	int state;
	int error;
	struct poller_data data;
	struct rb_node rb;
	struct list_head list;
	char in_rbtree;
	char removed;
	struct timespec timeout;
	struct __poller_node *res;
	struct __poller_op *op;
	int64_t deadline;
	int write_sum;
	int ssl_done;
	int ssl_eof;
};

struct __poller_ctrl
{
	struct __poller_ctrl *next;
	int type;
	struct __poller_node *node;
};

struct __poller
{
	size_t max_open_files;
	void (*callback)(struct poller_result *, void *);
	void *context;

	HANDLE iocp;
	HANDLE thread;
	DWORD tid;
	int stopped;
	int stop_requested;

	struct rb_root timeo_tree;
	struct rb_node *tree_first;
	struct rb_node *tree_last;
	struct list_head timeo_list;
	struct list_head no_timeo_list;
	struct __poller_node **nodes;
	SRWLOCK mutex;

	struct __poller_ctrl *ctrl_head;
	struct __poller_ctrl *ctrl_tail;
	struct __poller_op *detached;

	LPFN_CONNECTEX connectex;
	LPFN_ACCEPTEX acceptex;
	int has_ext;
	int tried_ext;
};

static int __wsa_to_errno(int err)
{
	switch (err)
	{
	case WSAEWOULDBLOCK:
		return EAGAIN;
	case WSAEINPROGRESS:
	case WSAEALREADY:
		return EINPROGRESS;
	case WSAECONNRESET:
		return ECONNRESET;
	case WSAECONNABORTED:
		return ECONNABORTED;
	case WSAETIMEDOUT:
		return ETIMEDOUT;
	case WSAECONNREFUSED:
		return ECONNREFUSED;
	case WSAENETUNREACH:
		return ENETUNREACH;
	case WSAEHOSTUNREACH:
		return EHOSTUNREACH;
	case WSAEMSGSIZE:
		return EMSGSIZE;
	case WSAENOBUFS:
		return ENOBUFS;
	case WSAENOTSOCK:
		return ENOTSOCK;
	case WSAEADDRINUSE:
		return EADDRINUSE;
	case WSAEADDRNOTAVAIL:
		return EADDRNOTAVAIL;
	case WSAEAFNOSUPPORT:
		return EAFNOSUPPORT;
	case WSAEACCES:
		return EACCES;
	case WSAEINVAL:
		return EINVAL;
	case WSAEMFILE:
		return EMFILE;
	case WSAENETDOWN:
		return ENETDOWN;
	case WSAESHUTDOWN:
		return ECONNRESET;
	case WSAECANCELLED:
	case ERROR_OPERATION_ABORTED:
		return ECANCELED;
	case WSAENOTCONN:
		return ENOTCONN;
	case WSAEPROTONOSUPPORT:
		return EPROTONOSUPPORT;
	case WSAEOPNOTSUPP:
		return EOPNOTSUPP;
	/* Win32 codes that overlapped socket operations may report. */
	case ERROR_NETNAME_DELETED:
		return ECONNRESET;
	case ERROR_CONNECTION_ABORTED:
		return ECONNABORTED;
	case ERROR_CONNECTION_REFUSED:
		return ECONNREFUSED;
	case ERROR_SEM_TIMEOUT:
		return ETIMEDOUT;
	case ERROR_NETWORK_UNREACHABLE:
		return ENETUNREACH;
	case ERROR_HOST_UNREACHABLE:
		return EHOSTUNREACH;
	default:
		return EIO;
	}
}

static inline long __timeout_cmp(const struct __poller_node *node1,
								 const struct __poller_node *node2)
{
	long ret = (long)(node1->timeout.tv_sec - node2->timeout.tv_sec);

	if (ret == 0)
		ret = node1->timeout.tv_nsec - node2->timeout.tv_nsec;

	return ret;
}

/* Rounded up, so that a deadline is never reported before it is reached. */
static long long __timespec_to_ms(const struct timespec *ts)
{
	return (long long)ts->tv_sec * 1000 + (ts->tv_nsec + 999999) / 1000000;
}

static void __poller_tree_insert(struct __poller_node *node, poller_t *poller)
{
	struct rb_node **p = &poller->timeo_tree.rb_node;
	struct rb_node *parent = NULL;
	struct __poller_node *entry;

	while (*p)
	{
		parent = *p;
		entry = rb_entry(*p, struct __poller_node, rb);
		if (__timeout_cmp(node, entry) < 0)
			p = &(*p)->rb_left;
		else
			p = &(*p)->rb_right;
	}

	rb_link_node(&node->rb, parent, p);
	rb_insert_color(&node->rb, &poller->timeo_tree);
	node->in_rbtree = 1;

	if (!poller->tree_first ||
		__timeout_cmp(node, rb_entry(poller->tree_first, struct __poller_node, rb)) < 0)
		poller->tree_first = &node->rb;

	if (!poller->tree_last ||
		__timeout_cmp(node, rb_entry(poller->tree_last, struct __poller_node, rb)) >= 0)
		poller->tree_last = &node->rb;
}

static void __poller_tree_erase(struct __poller_node *node, poller_t *poller)
{
	if (&node->rb == poller->tree_first)
		poller->tree_first = rb_next(&node->rb);

	if (&node->rb == poller->tree_last)
		poller->tree_last = rb_prev(&node->rb);

	rb_erase(&node->rb, &poller->timeo_tree);
	node->in_rbtree = 0;
}

static void __poller_insert_node(struct __poller_node *node, poller_t *poller)
{
	__poller_tree_insert(node, poller);
}

static void __poller_remove_from_timeo(struct __poller_node *node,
									   poller_t *poller)
{
	if (node->in_rbtree)
		__poller_tree_erase(node, poller);
	else
		list_del(&node->list);
}

static void __poller_node_set_timeout(int timeout, struct __poller_node *node)
{
	monotonic_timespec(&node->timeout);
	node->timeout.tv_sec += timeout / 1000;
	node->timeout.tv_nsec += (long)(timeout % 1000) * 1000000L;
	if (node->timeout.tv_nsec >= 1000000000L)
	{
		node->timeout.tv_nsec -= 1000000000L;
		node->timeout.tv_sec++;
	}

	node->deadline = __timespec_to_ms(&node->timeout);
}

static void __poller_wake(poller_t *poller)
{
	PostQueuedCompletionStatus(poller->iocp, 0, 0, NULL);
}

static void __poller_enqueue_ctrl(poller_t *poller, int type,
								  struct __poller_node *node)
{
	struct __poller_ctrl *ctrl = (struct __poller_ctrl *)malloc(sizeof (*ctrl));

	if (!ctrl)
		return;

	ctrl->next = NULL;
	ctrl->type = type;
	ctrl->node = node;

	if (poller->ctrl_tail)
		poller->ctrl_tail->next = ctrl;
	else
		poller->ctrl_head = ctrl;

	poller->ctrl_tail = ctrl;
}

static void __poller_free_op(struct __poller_op *op)
{
	if (!op)
		return;

	if (op->accept_sock != INVALID_SOCKET)
		closesocket(op->accept_sock);

	free(op->buf);
	free(op->accept_buf);
	free(op);
}

static int __poller_is_active_locked(poller_t *poller,
									 struct __poller_node *node)
{
	if (node->removed)
		return 0;

	if (node->data.fd >= 0)
	{
		if ((size_t)node->data.fd >= poller->max_open_files)
			return 0;

		return poller->nodes[node->data.fd] == node;
	}

	return 1;
}

static int __poller_node_active(poller_t *poller, struct __poller_node *node)
{
	int ret;

	AcquireSRWLockExclusive(&poller->mutex);
	ret = __poller_is_active_locked(poller, node);
	ReleaseSRWLockExclusive(&poller->mutex);
	return ret;
}

static void __poller_cancel_op_locked(struct __poller_node *node)
{
	struct __poller_op *op = node->op;

	if (op)
	{
		SOCKET sock = op->sock;
		op->node = NULL;
		node->op = NULL;
		CancelIoEx((HANDLE)sock, &op->ov);
	}
}

static int __poller_has_detached_locked(poller_t *poller, int fd)
{
	struct __poller_op *op;

	for (op = poller->detached; op; op = op->next)
	{
		if (op->fd == fd)
			return 1;
	}

	return 0;
}

static int __poller_has_detached(poller_t *poller, int fd)
{
	int ret;

	if (fd < 0)
		return 0;

	AcquireSRWLockExclusive(&poller->mutex);
	ret = __poller_has_detached_locked(poller, fd);
	ReleaseSRWLockExclusive(&poller->mutex);
	return ret;
}

static void __poller_cancel_detached_locked(poller_t *poller, int fd)
{
	struct __poller_op *op;

	for (op = poller->detached; op; op = op->next)
	{
		if (op->fd == fd)
		{
			CancelIoEx((HANDLE)op->sock, &op->ov);
			break;
		}
	}
}

static void __poller_unlink_locked(poller_t *poller, struct __poller_node *node)
{
	if (node->data.fd >= 0)
	{
		if ((size_t)node->data.fd < poller->max_open_files)
		{
			if (poller->nodes[node->data.fd] == node)
				poller->nodes[node->data.fd] = NULL;
		}
	}

	__poller_remove_from_timeo(node, poller);
}

static void __poller_finish(poller_t *poller, struct __poller_node *node,
							int state, int error)
{
	int active;

	AcquireSRWLockExclusive(&poller->mutex);
	active = __poller_is_active_locked(poller, node);
	if (active)
	{
		__poller_unlink_locked(poller, node);
		node->removed = 1;
		__poller_cancel_op_locked(node);
	}

	ReleaseSRWLockExclusive(&poller->mutex);
	if (!active)
		return;

	if (node->res)
	{
		free(node->res);
		node->res = NULL;
	}

	node->state = state;
	node->error = error;
	poller->callback((struct poller_result *)node, poller->context);
}

static int __poller_associate(poller_t *poller, SOCKET sock)
{
	HANDLE h = CreateIoCompletionPort((HANDLE)sock, poller->iocp,
									  (ULONG_PTR)sock, 0);
	if (!h)
	{
		DWORD e = GetLastError();
		if (e == ERROR_INVALID_PARAMETER)
			return 0;

		return -__wsa_to_errno((int)e);
	}

	return 0;
}

static int __poller_get_ext(poller_t *poller, SOCKET sock)
{
	GUID g = WSAID_CONNECTEX;
	GUID g2 = WSAID_ACCEPTEX;
	DWORD bytes;

	if (poller->has_ext)
		return 0;

	poller->tried_ext = 1;
	if (WSAIoctl(sock, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof (g),
				 &poller->connectex, sizeof (poller->connectex), &bytes,
				 NULL, NULL) == SOCKET_ERROR)
		return -__wsa_to_errno(WSAGetLastError());

	if (WSAIoctl(sock, SIO_GET_EXTENSION_FUNCTION_POINTER, &g2, sizeof (g2),
				 &poller->acceptex, sizeof (poller->acceptex), &bytes,
				 NULL, NULL) == SOCKET_ERROR)
		return -__wsa_to_errno(WSAGetLastError());

	poller->has_ext = 1;
	return 0;
}

static int __poller_submit_op_locked(poller_t *poller, struct __poller_op *op)
{
	struct __poller_node *node = op->node;
	WSABUF wb;
	DWORD bytes;
	DWORD flags = 0;
	int r;
	int ret;
	int e;

	op->sock = node ? sock_from_fd(node->data.fd) : sock_from_fd(op->fd);

	switch (op->type)
	{
	case OP_RECV:
	case OP_SSL_RECV:
	case OP_EVENT:
		wb.buf = op->buf;
		wb.len = (ULONG)op->len;
		r = WSARecv(op->sock, &wb, 1, &bytes, &flags, &op->ov, NULL);
		if (r == 0 || WSAGetLastError() == WSA_IO_PENDING)
			return 0;
		break;
	case OP_SEND:
	case OP_SSL_SEND:
		wb.buf = op->buf + op->off;
		wb.len = (ULONG)(op->len - op->off);
		r = WSASend(op->sock, &wb, 1, &bytes, 0, &op->ov, NULL);
		if (r == 0 || WSAGetLastError() == WSA_IO_PENDING)
			return 0;
		break;
	case OP_RECVFROM:
		op->fromlen = sizeof (op->from);
		wb.buf = op->buf;
		wb.len = (ULONG)op->len;
		r = WSARecvFrom(op->sock, &wb, 1, &bytes, &flags,
						(struct sockaddr *)&op->from, &op->fromlen,
						&op->ov, NULL);
		if (r == 0 || WSAGetLastError() == WSA_IO_PENDING)
			return 0;
		break;
	case OP_CONNECT:
	{
		struct sockaddr_storage ss;

		ret = __poller_get_ext(poller, op->sock);
		if (ret < 0)
			return ret;

		memset(&ss, 0, sizeof (ss));
		ss.ss_family = node->data.addr->sa_family;
		if (bind(op->sock, (struct sockaddr *)&ss, sizeof (ss)) < 0)
		{
			e = WSAGetLastError();
			if (e != WSAEINVAL)
				return -__wsa_to_errno(e);
		}

		if (!poller->connectex(op->sock, node->data.addr,
							   node->data.addrlen, NULL, 0, &bytes,
							   &op->ov))
		{
			e = WSAGetLastError();
			if (e != WSA_IO_PENDING)
				return -__wsa_to_errno(e);
		}

		return 0;
	}
	case OP_ACCEPT:
	{
		struct sockaddr_storage ss;
		int len = sizeof (ss);
		int addrlen;

		ret = __poller_get_ext(poller, op->sock);
		if (ret < 0)
			return ret;

		if (getsockname(op->sock, (struct sockaddr *)&ss, &len) < 0)
			return -__wsa_to_errno(WSAGetLastError());

		op->accept_sock = WSASocket(ss.ss_family, SOCK_STREAM, IPPROTO_TCP,
									NULL, 0, WSA_FLAG_OVERLAPPED);
		if (op->accept_sock == INVALID_SOCKET)
			return -__wsa_to_errno(WSAGetLastError());

		addrlen = (int)(sizeof (struct sockaddr_storage) + 16);
		op->accept_buf = (char *)malloc((size_t)addrlen * 2);
		if (!op->accept_buf)
			return -ENOMEM;

		if (!poller->acceptex(op->sock, op->accept_sock, op->accept_buf,
							  0, (DWORD)addrlen, (DWORD)addrlen, &bytes,
							  &op->ov))
		{
			e = WSAGetLastError();
			if (e != WSA_IO_PENDING)
				return -__wsa_to_errno(e);
		}

		return 0;
	}
	default:
		return -EINVAL;
	}

	return -__wsa_to_errno(WSAGetLastError());
}

static int __poller_post_op(poller_t *poller, struct __poller_node *node,
							struct __poller_op *op)
{
	int ret;

	op->node = node;
	op->fd = node->data.fd;
	AcquireSRWLockExclusive(&poller->mutex);
	if (!__poller_is_active_locked(poller, node))
	{
		/*
		 * The node was replaced (poller_mod) after ciphertext was already
		 * read out of the SSL write BIO. Send it detached so the bytes are
		 * not lost; the new node waits for this send to finish.
		 */
		if (op->type == OP_SSL_SEND && op->fd >= 0)
		{
			op->node = NULL;
			ret = __poller_associate(poller, sock_from_fd(op->fd));
			if (ret == 0)
				ret = __poller_submit_op_locked(poller, op);

			if (ret == 0)
			{
				op->detached = 1;
				op->next = poller->detached;
				poller->detached = op;
				ReleaseSRWLockExclusive(&poller->mutex);
				return 0;
			}
		}

		ReleaseSRWLockExclusive(&poller->mutex);
		__poller_free_op(op);
		return 1;
	}

	ret = __poller_associate(poller, sock_from_fd(node->data.fd));
	if (ret == 0)
	{
		node->op = op;
		op->node = node;
		ret = __poller_submit_op_locked(poller, op);
		if (ret < 0)
		{
			node->op = NULL;
			op->node = NULL;
		}
	}

	ReleaseSRWLockExclusive(&poller->mutex);
	if (ret < 0)
	{
		__poller_free_op(op);
		return ret;
	}

	if (ret == 1)
		return 1;

	return 0;
}

static int __poller_post_recv(poller_t *poller, struct __poller_node *node,
							  size_t size, int type)
{
	struct __poller_op *op = (struct __poller_op *)calloc(1, sizeof (*op));

	if (!op)
		return -ENOMEM;

	op->type = type;
	op->len = size;
	op->off = 0;
	op->accept_sock = INVALID_SOCKET;
	op->buf = (char *)malloc(size);
	if (!op->buf)
	{
		free(op);
		return -ENOMEM;
	}

	return __poller_post_op(poller, node, op);
}

static int __poller_post_send(poller_t *poller, struct __poller_node *node,
							  char *buf, size_t len, int type)
{
	struct __poller_op *op = (struct __poller_op *)calloc(1, sizeof (*op));

	if (!op)
	{
		free(buf);
		return -ENOMEM;
	}

	op->type = type;
	op->buf = buf;
	op->len = len;
	op->off = 0;
	op->accept_sock = INVALID_SOCKET;
	return __poller_post_op(poller, node, op);
}

static int __poller_append_message(const void *buf, size_t *n,
								   struct __poller_node *node,
								   poller_t *poller)
{
	poller_message_t *msg = node->data.message;
	struct __poller_node *res;
	int ret;

	if (!msg)
	{
		res = (struct __poller_node *)malloc(sizeof (*res));
		if (!res)
		{
			errno = ENOMEM;
			return -1;
		}

		memset(res, 0, sizeof (*res));
		msg = node->data.create_message(node->data.context);
		if (!msg)
		{
			free(res);
			if (errno == 0)
				errno = EBADMSG;

			return -1;
		}

		node->data.message = msg;
		node->res = res;
	}
	else
		res = node->res;

	ret = msg->append(buf, n, msg);
	if (ret > 0)
	{
		res->data = node->data;
		res->data.result = msg;
		res->error = 0;
		res->state = PR_ST_SUCCESS;
		poller->callback((struct poller_result *)res, poller->context);

		node->data.message = NULL;
		node->res = NULL;
	}

	return ret;
}

static void __poller_advance_iov(struct iovec **iovp, unsigned short *cntp,
								 size_t n)
{
	struct iovec *v = *iovp;
	unsigned short cnt = *cntp;

	while (cnt > 0)
	{
		if (n >= v->iov_len)
		{
			n -= v->iov_len;
			v->iov_base = (char *)v->iov_base + v->iov_len;
			v->iov_len = 0;
			v++;
			cnt--;
		}
		else
		{
			v->iov_base = (char *)v->iov_base + n;
			v->iov_len -= n;
			break;
		}
	}

	*iovp = v;
	*cntp = cnt;
}
/* ---------------- ssl progress ---------------- */

static int __poller_post_accept(poller_t *poller, struct __poller_node *node)
{
	struct __poller_op *op = (struct __poller_op *)calloc(1, sizeof (*op));

	if (!op)
		return -ENOMEM;

	op->type = OP_ACCEPT;
	op->accept_sock = INVALID_SOCKET;
	op->len = 0;
	return __poller_post_op(poller, node, op);
}

static int __poller_post_connect(poller_t *poller, struct __poller_node *node)
{
	struct __poller_op *op = (struct __poller_op *)calloc(1, sizeof (*op));

	if (!op)
		return -ENOMEM;

	op->type = OP_CONNECT;
	op->accept_sock = INVALID_SOCKET;
	return __poller_post_op(poller, node, op);
}

static int __poller_post_recvfrom(poller_t *poller, struct __poller_node *node)
{
	return __poller_post_recv(poller, node, POLLER_BUFSIZE, OP_RECVFROM);
}

static int __poller_call_partial_written(struct __poller_node *node,
										 size_t n)
{
	if (node->data.partial_written)
		return node->data.partial_written(n, node->data.context);

	return 0;
}

static int __poller_ssl_flush(poller_t *poller, struct __poller_node *node,
							  int *posted)
{
	SSL *ssl = node->data.ssl->ssl;
	BIO *wbio;
	char *buf = NULL;
	int pending;
	int n = 0;
	int ret;

	*posted = 0;
	/* Other threads may SSL_write() into the same BIO (feedback). */
	AcquireSRWLockExclusive(&node->data.ssl->mutex);
	wbio = SSL_get_wbio(ssl);
	pending = (int)BIO_ctrl_pending(wbio);
	if (pending > 0)
	{
		if (pending > 65536)
			pending = 65536;

		buf = (char *)malloc((size_t)pending);
		if (buf)
			n = BIO_read(wbio, buf, pending);
	}

	ReleaseSRWLockExclusive(&node->data.ssl->mutex);
	if (pending <= 0)
		return 0;

	if (!buf)
		return -ENOMEM;

	if (n <= 0)
	{
		free(buf);
		return -EIO;
	}

	ret = __poller_post_send(poller, node, buf, (size_t)n, OP_SSL_SEND);
	if (ret == 0)
	{
		*posted = 1;
		return 0;
	}

	if (ret == 1)
	{
		*posted = 1;
		return 1;
	}

	return ret;
}

static void __poller_advance(poller_t *poller, struct __poller_node *node);

static void __poller_advance_ssl_handshake(poller_t *poller,
										   struct __poller_node *node)
{
	SSL *ssl = node->data.ssl->ssl;
	int ret;
	int e;
	int pending;
	int posted;
	int fr;

	for (;;)
	{
		if (node->ssl_done)
		{
			AcquireSRWLockExclusive(&node->data.ssl->mutex);
			pending = (int)BIO_ctrl_pending(SSL_get_wbio(ssl));
			ReleaseSRWLockExclusive(&node->data.ssl->mutex);
			if (pending > 0)
			{
				fr = __poller_ssl_flush(poller, node, &posted);
				if (fr < 0)
					__poller_finish(poller, node, PR_ST_ERROR, -fr);

				return;
			}

			__poller_finish(poller, node, PR_ST_FINISHED, 0);
			return;
		}

		AcquireSRWLockExclusive(&node->data.ssl->mutex);
		if (node->data.operation == PD_OP_SSL_ACCEPT)
			ret = SSL_accept(ssl);
		else if (node->data.operation == PD_OP_SSL_CONNECT)
			ret = SSL_connect(ssl);
		else
			ret = SSL_shutdown(ssl);

		if (ret <= 0)
			e = SSL_get_error(ssl, ret);
		else
			e = 0;

		pending = (int)BIO_ctrl_pending(SSL_get_wbio(ssl));
		if (ret > 0)
			node->ssl_done = 1;

		ReleaseSRWLockExclusive(&node->data.ssl->mutex);

		if (ret > 0)
		{
			if (pending > 0)
			{
				fr = __poller_ssl_flush(poller, node, &posted);
				if (fr < 0)
					__poller_finish(poller, node, PR_ST_ERROR, -fr);

				return;
			}

			__poller_finish(poller, node, PR_ST_FINISHED, 0);
			return;
		}

		if (e == SSL_ERROR_WANT_READ)
		{
			if (pending > 0)
			{
				fr = __poller_ssl_flush(poller, node, &posted);
				if (fr < 0)
					__poller_finish(poller, node, PR_ST_ERROR, -fr);

				return;
			}

			ret = __poller_post_recv(poller, node, POLLER_SSL_BUFSIZE,
									 OP_SSL_RECV);
			if (ret < 0)
				__poller_finish(poller, node, PR_ST_ERROR, -ret);

			return;
		}
		else if (e == SSL_ERROR_WANT_WRITE)
		{
			if (pending > 0)
			{
				fr = __poller_ssl_flush(poller, node, &posted);
				if (fr < 0)
					__poller_finish(poller, node, PR_ST_ERROR, -fr);

				return;
			}

			__poller_finish(poller, node, PR_ST_ERROR, EPROTO);
			return;
		}
		else if (e == SSL_ERROR_ZERO_RETURN)
		{
			__poller_finish(poller, node, PR_ST_FINISHED, 0);
			return;
		}
		else if (e == SSL_ERROR_SYSCALL)
		{
			__poller_finish(poller, node, PR_ST_ERROR,
							errno ? errno : ECONNRESET);
			return;
		}
		else
		{
			__poller_finish(poller, node, PR_ST_ERROR, -e);
			return;
		}
	}
}

static void __poller_advance_ssl_read(poller_t *poller,
									  struct __poller_node *node)
{
	SSL *ssl = node->data.ssl->ssl;
	char buf[8192];
	int ret;
	int e;
	int pending;
	int posted;
	int fr;
	size_t size;
	const char *p;
	size_t n;

	for (;;)
	{
		AcquireSRWLockExclusive(&node->data.ssl->mutex);
		pending = (int)BIO_ctrl_pending(SSL_get_wbio(ssl));
		if (pending > 0)
		{
			ReleaseSRWLockExclusive(&node->data.ssl->mutex);
			fr = __poller_ssl_flush(poller, node, &posted);
			if (fr < 0)
				__poller_finish(poller, node, PR_ST_ERROR, -fr);

			return;
		}

		ret = SSL_read(ssl, buf, sizeof (buf));
		if (ret <= 0)
			e = SSL_get_error(ssl, ret);
		else
			e = 0;

		ReleaseSRWLockExclusive(&node->data.ssl->mutex);

		if (ret > 0)
		{
			size = (size_t)ret;
			p = buf;
			while (size > 0)
			{
				n = size;
				ret = __poller_append_message(p, &n, node, poller);
				if (ret < 0)
				{
					if (errno == 0)
						errno = EINVAL;

					__poller_finish(poller, node, PR_ST_ERROR, errno);
					return;
				}

				if (n == 0)
				{
					__poller_finish(poller, node, PR_ST_ERROR, EINVAL);
					return;
				}

				size -= n;
				p += n;
				if (!__poller_node_active(poller, node))
					return;
			}

			continue;
		}

		if (e == SSL_ERROR_WANT_READ)
		{
			AcquireSRWLockExclusive(&node->data.ssl->mutex);
			pending = (int)BIO_ctrl_pending(SSL_get_wbio(ssl));
			ReleaseSRWLockExclusive(&node->data.ssl->mutex);
			if (pending > 0)
				continue;

			ret = __poller_post_recv(poller, node, POLLER_SSL_BUFSIZE,
									 OP_SSL_RECV);
			if (ret < 0)
				__poller_finish(poller, node, PR_ST_ERROR, -ret);

			return;
		}
		else if (e == SSL_ERROR_WANT_WRITE)
		{
			AcquireSRWLockExclusive(&node->data.ssl->mutex);
			pending = (int)BIO_ctrl_pending(SSL_get_wbio(ssl));
			ReleaseSRWLockExclusive(&node->data.ssl->mutex);
			if (pending > 0)
			{
				fr = __poller_ssl_flush(poller, node, &posted);
				if (fr < 0)
					__poller_finish(poller, node, PR_ST_ERROR, -fr);

				return;
			}

			__poller_finish(poller, node, PR_ST_ERROR, EPROTO);
			return;
		}
		else if (e == SSL_ERROR_ZERO_RETURN)
		{
			__poller_finish(poller, node, PR_ST_FINISHED, 0);
			return;
		}
		else if (e == SSL_ERROR_SYSCALL)
		{
			__poller_finish(poller, node, PR_ST_ERROR,
							errno ? errno : ECONNRESET);
			return;
		}
		else
		{
			__poller_finish(poller, node, PR_ST_ERROR, -e);
			return;
		}
	}
}

static void __poller_advance_ssl_write(poller_t *poller,
									   struct __poller_node *node)
{
	SSL *ssl = node->data.ssl->ssl;
	struct iovec *v;
	size_t sum = 0;
	int n;
	int e;
	int pending;
	int ret;
	int posted;
	int fr;
	int chunk;

	for (;;)
	{
		while (node->data.iovcnt > 0 && node->data.write_iov->iov_len == 0)
		{
			node->data.write_iov++;
			node->data.iovcnt--;
		}

		if (node->data.iovcnt == 0)
		{
			AcquireSRWLockExclusive(&node->data.ssl->mutex);
			pending = (int)BIO_ctrl_pending(SSL_get_wbio(ssl));
			ReleaseSRWLockExclusive(&node->data.ssl->mutex);
			if (pending > 0)
			{
				fr = __poller_ssl_flush(poller, node, &posted);
				if (fr < 0)
					__poller_finish(poller, node, PR_ST_ERROR, -fr);

				return;
			}

			__poller_finish(poller, node, PR_ST_FINISHED, 0);
			return;
		}

		v = node->data.write_iov;
		chunk = v->iov_len > INT_MAX ? INT_MAX : (int)v->iov_len;

		AcquireSRWLockExclusive(&node->data.ssl->mutex);
		n = SSL_write(ssl, v->iov_base, chunk);
		if (n <= 0)
			e = SSL_get_error(ssl, n);
		else
			e = 0;

		pending = (int)BIO_ctrl_pending(SSL_get_wbio(ssl));
		ReleaseSRWLockExclusive(&node->data.ssl->mutex);

		if (n > 0)
		{
			__poller_advance_iov(&node->data.write_iov, &node->data.iovcnt,
								 (size_t)n);
			sum += n;
			if (pending >= 16384 && node->data.iovcnt > 0)
			{
				if (__poller_call_partial_written(node, sum) < 0)
				{
					__poller_finish(poller, node, PR_ST_ERROR, errno);
					return;
				}

				fr = __poller_ssl_flush(poller, node, &posted);
				if (fr < 0)
					__poller_finish(poller, node, PR_ST_ERROR, -fr);

				return;
			}

			continue;
		}

		if (e == SSL_ERROR_WANT_WRITE)
		{
			if (pending > 0)
			{
				if (sum > 0 && node->data.iovcnt > 0)
				{
					if (__poller_call_partial_written(node, sum) < 0)
					{
						__poller_finish(poller, node, PR_ST_ERROR, errno);
						return;
					}
				}

				fr = __poller_ssl_flush(poller, node, &posted);
				if (fr < 0)
					__poller_finish(poller, node, PR_ST_ERROR, -fr);

				return;
			}

			__poller_finish(poller, node, PR_ST_ERROR, EPROTO);
			return;
		}
		else if (e == SSL_ERROR_WANT_READ)
		{
			if (pending > 0)
			{
				fr = __poller_ssl_flush(poller, node, &posted);
				if (fr < 0)
					__poller_finish(poller, node, PR_ST_ERROR, -fr);

				return;
			}

			if (sum > 0 && node->data.iovcnt > 0)
			{
				if (__poller_call_partial_written(node, sum) < 0)
				{
					__poller_finish(poller, node, PR_ST_ERROR, errno);
					return;
				}
			}

			ret = __poller_post_recv(poller, node, POLLER_SSL_BUFSIZE,
									 OP_SSL_RECV);
			if (ret < 0)
				__poller_finish(poller, node, PR_ST_ERROR, -ret);

			return;
		}
		else if (e == SSL_ERROR_ZERO_RETURN)
		{
			__poller_finish(poller, node, PR_ST_ERROR, ECONNRESET);
			return;
		}
		else if (e == SSL_ERROR_SYSCALL)
		{
			__poller_finish(poller, node, PR_ST_ERROR,
							errno ? errno : EIO);
			return;
		}
		else
		{
			__poller_finish(poller, node, PR_ST_ERROR, -e);
			return;
		}
	}
}

static void __poller_advance_write_plain(poller_t *poller,
										 struct __poller_node *node)
{
	struct iovec *v = node->data.write_iov;
	int cnt = node->data.iovcnt;
	size_t total = 0;
	size_t chunk;
	size_t off = 0;
	char *buf;
	int ret;
	int i;

	while (cnt > 0 && v->iov_len == 0)
	{
		v++;
		cnt--;
	}

	node->data.write_iov = v;
	node->data.iovcnt = (unsigned short)cnt;
	if (cnt == 0)
	{
		__poller_finish(poller, node, PR_ST_FINISHED, 0);
		return;
	}

	for (i = 0; i < cnt; i++)
	{
		chunk = node->data.write_iov[i].iov_len;
		if (chunk > 65536 - total)
			chunk = 65536 - total;

		total += chunk;
		if (chunk < node->data.write_iov[i].iov_len || total == 65536)
			break;
	}

	buf = (char *)malloc(total);
	if (!buf)
	{
		__poller_finish(poller, node, PR_ST_ERROR, ENOMEM);
		return;
	}

	for (i = 0; i < cnt && off < total; i++)
	{
		chunk = node->data.write_iov[i].iov_len;
		if (chunk > total - off)
			chunk = total - off;

		memcpy(buf + off, node->data.write_iov[i].iov_base, chunk);
		off += chunk;
	}

	ret = __poller_post_send(poller, node, buf, total, OP_SEND);
	if (ret < 0)
		__poller_finish(poller, node, PR_ST_ERROR, -ret);
}

static void __poller_advance(poller_t *poller, struct __poller_node *node)
{
	int ret;

	if (node->op || !__poller_node_active(poller, node))
		return;

	/* wait for a detached SSL send on this socket to finish first */
	if (node->data.fd >= 0 && __poller_has_detached(poller, node->data.fd))
		return;

	switch (node->data.operation)
	{
	case PD_OP_READ:
		if (node->data.ssl)
			__poller_advance_ssl_read(poller, node);
		else
		{
			ret = __poller_post_recv(poller, node, POLLER_BUFSIZE, OP_RECV);
			if (ret < 0)
				__poller_finish(poller, node, PR_ST_ERROR, -ret);
		}

		break;
	case PD_OP_WRITE:
		if (node->data.ssl)
			__poller_advance_ssl_write(poller, node);
		else
			__poller_advance_write_plain(poller, node);

		break;
	case PD_OP_LISTEN:
		ret = __poller_post_accept(poller, node);
		if (ret < 0)
			__poller_finish(poller, node, PR_ST_ERROR, -ret);

		break;
	case PD_OP_CONNECT:
		{
			SOCKET sock = sock_from_fd(node->data.fd);
			int type = 0;
			int len = sizeof (type);

			/* ConnectEx only works for connection-oriented sockets. A UDP
			 * connect completes synchronously. */
			if (getsockopt(sock, SOL_SOCKET, SO_TYPE, (char *)&type,
						   &len) == 0 && type == SOCK_DGRAM)
			{
				if (connect(sock, node->data.addr, node->data.addrlen) == 0)
					__poller_finish(poller, node, PR_ST_FINISHED, 0);
				else
					__poller_finish(poller, node, PR_ST_ERROR,
							__wsa_to_errno(WSAGetLastError()));
				break;
			}
		}

		ret = __poller_post_connect(poller, node);
		if (ret < 0)
			__poller_finish(poller, node, PR_ST_ERROR, -ret);

		break;
	case PD_OP_RECVFROM:
		ret = __poller_post_recvfrom(poller, node);
		if (ret < 0)
			__poller_finish(poller, node, PR_ST_ERROR, -ret);

		break;
	case PD_OP_SSL_ACCEPT:
	case PD_OP_SSL_CONNECT:
	case PD_OP_SSL_SHUTDOWN:
		__poller_advance_ssl_handshake(poller, node);
		break;
	case PD_OP_EVENT:
		ret = __poller_post_recv(poller, node, 64, OP_EVENT);
		if (ret < 0)
			__poller_finish(poller, node, PR_ST_ERROR, -ret);
		break;
	default:
		__poller_finish(poller, node, PR_ST_ERROR, EINVAL);
		break;
	}
}
/* ---------------- detached SSL send ---------------- */

static void __poller_advance_fd(poller_t *poller, int fd)
{
	struct __poller_node *node = NULL;

	if (fd < 0)
		return;

	AcquireSRWLockExclusive(&poller->mutex);
	if ((size_t)fd < poller->max_open_files &&
		__poller_is_active_locked(poller, poller->nodes[fd]))
		node = poller->nodes[fd];
	ReleaseSRWLockExclusive(&poller->mutex);

	if (node)
		__poller_advance(poller, node);
}

static void __poller_fail_fd(poller_t *poller, int fd, int err)
{
	struct __poller_node *node = NULL;

	if (fd < 0)
		return;

	AcquireSRWLockExclusive(&poller->mutex);
	if ((size_t)fd < poller->max_open_files &&
		__poller_is_active_locked(poller, poller->nodes[fd]))
		node = poller->nodes[fd];
	ReleaseSRWLockExclusive(&poller->mutex);

	if (node)
		__poller_finish(poller, node, PR_ST_ERROR, err ? err : EIO);
}

static void __poller_unlink_detached(poller_t *poller, struct __poller_op *op)
{
	struct __poller_op **pp;

	AcquireSRWLockExclusive(&poller->mutex);
	for (pp = &poller->detached; *pp; pp = &(*pp)->next)
	{
		if (*pp == op)
		{
			*pp = op->next;
			break;
		}
	}
	ReleaseSRWLockExclusive(&poller->mutex);
}

static void __poller_handle_detached_ssl_send(poller_t *poller,
											  struct __poller_op *op,
											  BOOL ok, DWORD bytes, int err)
{
	int fd = op->fd;
	size_t remain;

	if (ok)
	{
		remain = op->len - bytes;
		if (remain > 0)
		{
			char *nbuf = (char *)malloc(remain);

			if (!nbuf)
			{
				__poller_unlink_detached(poller, op);
				__poller_free_op(op);
				__poller_fail_fd(poller, fd, ENOMEM);
				return;
			}

			memcpy(nbuf, op->buf + bytes, remain);
			free(op->buf);
			op->buf = nbuf;
			op->len = remain;
			memset(&op->ov, 0, sizeof (op->ov));
			{
				WSABUF wb;
				DWORD sent;
				int r;

				wb.buf = op->buf;
				wb.len = (ULONG)op->len;
				r = WSASend(op->sock, &wb, 1, &sent, 0, &op->ov, NULL);
				if (r == 0 || WSAGetLastError() == WSA_IO_PENDING)
					return;
				err = __wsa_to_errno((int)WSAGetLastError());
			}
			__poller_unlink_detached(poller, op);
			__poller_free_op(op);
			__poller_fail_fd(poller, fd, err);
			return;
		}

		__poller_unlink_detached(poller, op);
		__poller_free_op(op);
		__poller_advance_fd(poller, fd);
		return;
	}

	__poller_unlink_detached(poller, op);
	__poller_free_op(op);
	if (err != ECANCELED)
		__poller_fail_fd(poller, fd, err);
}

/* ---------------- completion handling ---------------- */

static void __poller_handle_op_completion(poller_t *poller,
										  struct __poller_op *op)
{
	struct __poller_node *node;
	DWORD bytes = 0;
	DWORD flags = 0;
	int type = op->type;
	int detached = op->detached;
	int err = 0;
	BOOL ok;

	ok = WSAGetOverlappedResult(op->sock, &op->ov, &bytes, FALSE, &flags);
	if (!ok)
		err = __wsa_to_errno((int)WSAGetLastError());

	AcquireSRWLockExclusive(&poller->mutex);
	node = op->node;
	detached = op->detached;

	/*
	 * SSL send completion is handled while still holding poller->mutex so
	 * that a concurrent poller_mod() either sees the op still attached
	 * (and detaches it) or sees it already finished; the remaining
	 * ciphertext can never be dropped in between.
	 */
	if (node && type == OP_SSL_SEND)
	{
		size_t remain;
		char *nbuf;
		int ret;

		if (node->op == op)
			node->op = NULL;
		op->node = NULL;

		if (!ok)
		{
			ReleaseSRWLockExclusive(&poller->mutex);
			__poller_free_op(op);
			__poller_finish(poller, node, PR_ST_ERROR, err);
			return;
		}

		remain = op->len - bytes;
		if (remain > 0)
		{
			nbuf = (char *)malloc(remain);
			if (!nbuf)
			{
				ReleaseSRWLockExclusive(&poller->mutex);
				__poller_free_op(op);
				__poller_finish(poller, node, PR_ST_ERROR, ENOMEM);
				return;
			}

			memcpy(nbuf, op->buf + bytes, remain);
			free(op->buf);
			op->buf = nbuf;
			op->len = remain;
			op->off = 0;
			memset(&op->ov, 0, sizeof (op->ov));
			op->node = node;
			node->op = op;
			ret = __poller_submit_op_locked(poller, op);
			if (ret == 0)
			{
				ReleaseSRWLockExclusive(&poller->mutex);
				return;
			}

			node->op = NULL;
			op->node = NULL;
			ReleaseSRWLockExclusive(&poller->mutex);
			__poller_free_op(op);
			__poller_finish(poller, node, PR_ST_ERROR, -ret);
			return;
		}

		ReleaseSRWLockExclusive(&poller->mutex);
		__poller_free_op(op);
		if (__poller_node_active(poller, node))
			__poller_advance(poller, node);

		return;
	}

	if (node)
	{
		op->node = NULL;
		if (node->op == op)
			node->op = NULL;
	}

	ReleaseSRWLockExclusive(&poller->mutex);

	if (!node)
	{
		if (detached && type == OP_SSL_SEND)
			__poller_handle_detached_ssl_send(poller, op, ok, bytes, err);
		else
			__poller_free_op(op);

		return;
	}

	switch (type)
	{
	case OP_RECV:
	{
		char *p;
		size_t nleft;
		size_t n;
		int ret;

		if (!ok)
		{
			__poller_free_op(op);
			__poller_finish(poller, node, PR_ST_ERROR, err);
			return;
		}

		if (bytes == 0)
		{
			__poller_free_op(op);
			__poller_finish(poller, node, PR_ST_FINISHED, 0);
			return;
		}

		p = op->buf;
		nleft = bytes;
		ret = 0;
		while (nleft > 0)
		{
			n = nleft;
			ret = __poller_append_message(p, &n, node, poller);
			if (ret < 0)
			{
				nleft = (size_t)-1;
				break;
			}

			if (n == 0)
			{
				errno = EINVAL;
				nleft = (size_t)-1;
				break;
			}

			nleft -= n;
			p += n;
		}

		__poller_free_op(op);
		if (nleft == (size_t)-1)
		{
			if (errno == 0)
				errno = EINVAL;

			__poller_finish(poller, node, PR_ST_ERROR, errno);
			return;
		}

		if (!__poller_node_active(poller, node))
			return;

		__poller_advance(poller, node);
		return;
	}
	case OP_SEND:
	{
		if (!ok)
		{
			__poller_free_op(op);
			__poller_finish(poller, node, PR_ST_ERROR, err);
			return;
		}

		__poller_free_op(op);

		if (bytes == 0)
		{
			__poller_finish(poller, node, PR_ST_ERROR, EIO);
			return;
		}

		__poller_advance_iov(&node->data.write_iov, &node->data.iovcnt,
							 (size_t)bytes);

		if (node->data.iovcnt == 0)
		{
			__poller_finish(poller, node, PR_ST_FINISHED, 0);
			return;
		}

		if (__poller_call_partial_written(node, bytes) < 0)
		{
			__poller_finish(poller, node, PR_ST_ERROR, errno);
			return;
		}

		if (!__poller_node_active(poller, node))
			return;

		__poller_advance(poller, node);
		return;
	}
	case OP_RECVFROM:
	{
		struct __poller_node *res;
		struct __poller_node *newres;
		void *result;

		if (!ok)
		{
			__poller_free_op(op);
			__poller_finish(poller, node, PR_ST_ERROR, err);
			return;
		}

		result = node->data.recvfrom((const struct sockaddr *)&op->from,
									 (socklen_t)op->fromlen, op->buf,
									 (size_t)bytes, node->data.context);
		if (!result)
		{
			int e = errno ? errno : EIO;
			__poller_free_op(op);
			__poller_finish(poller, node, PR_ST_ERROR, e);
			return;
		}

		res = node->res;
		if (res)
		{
			res->data = node->data;
			res->data.result = result;
			res->error = 0;
			res->state = PR_ST_SUCCESS;
		}

		newres = (struct __poller_node *)malloc(sizeof (*newres));
		if (newres)
			memset(newres, 0, sizeof (*newres));

		node->res = newres;
		__poller_free_op(op);

		if (res)
			poller->callback((struct poller_result *)res, poller->context);

		if (!newres)
		{
			__poller_finish(poller, node, PR_ST_ERROR, ENOMEM);
			return;
		}

		if (!__poller_node_active(poller, node))
			return;

		__poller_advance(poller, node);
		return;
	}
	case OP_CONNECT:
		if (ok)
		{
			setsockopt(op->sock, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT,
					   NULL, 0);
			__poller_free_op(op);
			__poller_finish(poller, node, PR_ST_FINISHED, 0);
		}
		else
		{
			__poller_free_op(op);
			__poller_finish(poller, node, PR_ST_ERROR, err);
		}

		return;
	case OP_ACCEPT:
	{
		SOCKET lsock;
		SOCKET asock;
		int addrlen;
		int llen = 0;
		int rlen = 0;
		struct sockaddr *local = NULL;
		struct sockaddr *remote = NULL;
		struct __poller_node *res;
		struct __poller_node *newres;
		void *result;
		int e;

		if (!ok)
		{
			__poller_free_op(op);
			__poller_finish(poller, node, PR_ST_ERROR, err);
			return;
		}

		lsock = sock_from_fd(node->data.fd);
		asock = op->accept_sock;
		op->accept_sock = INVALID_SOCKET;
		setsockopt(asock, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT,
				   (char *)&lsock, sizeof (lsock));

		addrlen = (int)(sizeof (struct sockaddr_storage) + 16);
		GetAcceptExSockaddrs(op->accept_buf, 0, (DWORD)addrlen,
							 (DWORD)addrlen, &local, &llen, &remote, &rlen);

		result = node->data.accept(remote, (socklen_t)rlen,
								   fd_from_sock(asock),
								   node->data.context);
		if (!result)
		{
			e = errno ? errno : EIO;
			__poller_free_op(op);
			__poller_finish(poller, node, PR_ST_ERROR, e);
			return;
		}

		res = node->res;
		if (res)
		{
			res->data = node->data;
			res->data.result = result;
			res->error = 0;
			res->state = PR_ST_SUCCESS;
		}

		newres = (struct __poller_node *)malloc(sizeof (*newres));
		if (newres)
			memset(newres, 0, sizeof (*newres));

		node->res = newres;
		__poller_free_op(op);

		if (res)
			poller->callback((struct poller_result *)res, poller->context);

		if (!newres)
		{
			__poller_finish(poller, node, PR_ST_ERROR, ENOMEM);
			return;
		}

		if (!__poller_node_active(poller, node))
			return;

		__poller_advance(poller, node);
		return;
	}
	case OP_SSL_RECV:
	{
		SSL *ssl;
		int w;

		if (!ok)
		{
			int kicked = op->kicked;

			__poller_free_op(op);
			if (kicked && err == ECANCELED)
				__poller_advance(poller, node);
			else
				__poller_finish(poller, node, PR_ST_ERROR, err);

			return;
		}

		if (bytes == 0)
		{
			__poller_free_op(op);
			if (node->data.operation == PD_OP_READ)
				__poller_finish(poller, node, PR_ST_FINISHED, 0);
			else
				__poller_finish(poller, node, PR_ST_ERROR, ECONNRESET);

			return;
		}

		ssl = node->data.ssl->ssl;
		AcquireSRWLockExclusive(&node->data.ssl->mutex);
		w = BIO_write(SSL_get_rbio(ssl), op->buf, (int)bytes);
		ReleaseSRWLockExclusive(&node->data.ssl->mutex);
		__poller_free_op(op);

		if (w <= 0)
		{
			__poller_finish(poller, node, PR_ST_ERROR, EIO);
			return;
		}

		if (!__poller_node_active(poller, node))
			return;

		__poller_advance(poller, node);
		return;
	}
	case OP_SSL_SEND:
	{
		size_t remain;

		if (!ok)
		{
			__poller_free_op(op);
			__poller_finish(poller, node, PR_ST_ERROR, err);
			return;
		}

		remain = op->len - bytes;
		if (remain > 0)
		{
			char *nbuf = (char *)malloc(remain);
			int ret;

			if (!nbuf)
			{
				__poller_free_op(op);
				__poller_finish(poller, node, PR_ST_ERROR, ENOMEM);
				return;
			}

			memcpy(nbuf, op->buf + bytes, remain);
			__poller_free_op(op);
			ret = __poller_post_send(poller, node, nbuf, remain,
									 OP_SSL_SEND);
			if (ret < 0)
				__poller_finish(poller, node, PR_ST_ERROR, -ret);

			return;
		}

		__poller_free_op(op);
		if (!__poller_node_active(poller, node))
			return;

		__poller_advance(poller, node);
		return;
	}
	case OP_EVENT:
	{
		for (;;)
		{
			void *result;
			struct __poller_node *res;

			if (!ok)
			{
				__poller_free_op(op);
				__poller_finish(poller, node, PR_ST_ERROR, err);
				return;
			}

			result = node->data.event(node->data.context);
			if (!result)
				break;

			res = node->res;
			node->res = NULL;
			if (!res)
			{
				res = (struct __poller_node *)malloc(sizeof (*res));
				if (res)
					memset(res, 0, sizeof (*res));
			}

			if (!res)
			{
				__poller_free_op(op);
				__poller_finish(poller, node, PR_ST_ERROR, ENOMEM);
				return;
			}

			res->data = node->data;
			res->data.result = result;
			res->error = 0;
			res->state = PR_ST_SUCCESS;
			poller->callback((struct poller_result *)res, poller->context);

			node->res = (struct __poller_node *)malloc(sizeof (*node->res));
			if (node->res)
				memset(node->res, 0, sizeof (*node->res));

			if (!node->res)
			{
				__poller_free_op(op);
				__poller_finish(poller, node, PR_ST_ERROR, ENOMEM);
				return;
			}

			if (!__poller_node_active(poller, node))
			{
				__poller_free_op(op);
				return;
			}
		}

		__poller_free_op(op);
		__poller_advance(poller, node);
		return;
	}
	default:
		__poller_free_op(op);
		__poller_finish(poller, node, PR_ST_ERROR, EINVAL);
		return;
	}
}

/* ---------------- worker thread ---------------- */

static void __poller_process_ctrl(poller_t *poller)
{
	struct __poller_ctrl *list;
	struct __poller_ctrl *next;
	struct __poller_node *node;

	AcquireSRWLockExclusive(&poller->mutex);
	list = poller->ctrl_head;
	poller->ctrl_head = NULL;
	poller->ctrl_tail = NULL;
	ReleaseSRWLockExclusive(&poller->mutex);

	while (list)
	{
		next = list->next;
		node = list->node;
		if (list->type == CTRL_START)
		{
			if (__poller_node_active(poller, node))
				__poller_advance(poller, node);
		}
		else if (list->type == CTRL_KICK)
		{
			int idle = 0;

			/*
			 * New TLS records were written to the memory BIO by another
			 * thread. A pending SSL receive is interrupted so the records get
			 * flushed. The receive stays linked to the node: its completion
			 * either carries data (consumed normally) or reports the cancel,
			 * and in both cases advances the node. A pending send needs
			 * nothing: its completion advances the node and flushes too.
			 */
			AcquireSRWLockExclusive(&poller->mutex);
			if (__poller_is_active_locked(poller, node))
			{
				if (!node->op)
					idle = 1;
				else if (node->op->type == OP_SSL_RECV && !node->op->kicked)
				{
					node->op->kicked = 1;
					CancelIoEx((HANDLE)node->op->sock, &node->op->ov);
				}
			}

			ReleaseSRWLockExclusive(&poller->mutex);
			if (idle)
				__poller_advance(poller, node);
		}
		else
		{
			if (node->res)
			{
				free(node->res);
				node->res = NULL;
			}

			poller->callback((struct poller_result *)node, poller->context);
		}

		free(list);
		list = next;
	}
}

static void __poller_handle_timeout(poller_t *poller, long long now)
{
	LIST_HEAD(expired);
	struct __poller_node *node;
	long long dl;

	AcquireSRWLockExclusive(&poller->mutex);
	while (poller->tree_first)
	{
		node = rb_entry(poller->tree_first, struct __poller_node, rb);
		dl = __timespec_to_ms(&node->timeout);
		if (dl > now)
			break;

		__poller_tree_erase(node, poller);
		if (node->data.fd >= 0)
		{
			if ((size_t)node->data.fd < poller->max_open_files &&
				poller->nodes[node->data.fd] == node)
				poller->nodes[node->data.fd] = NULL;
		}

		node->removed = 1;
		__poller_cancel_op_locked(node);
		list_add_tail(&node->list, &expired);
	}

	ReleaseSRWLockExclusive(&poller->mutex);

	while (!list_empty(&expired))
	{
		node = list_entry(expired.next, struct __poller_node, list);
		list_del(&node->list);

		if (node->res)
		{
			free(node->res);
			node->res = NULL;
		}

		if (node->data.fd >= 0)
		{
			node->state = PR_ST_ERROR;
			node->error = ETIMEDOUT;
		}
		else
		{
			node->state = PR_ST_FINISHED;
			node->error = 0;
		}

		poller->callback((struct poller_result *)node, poller->context);
	}
}

static DWORD WINAPI __poller_thread_routine(LPVOID arg)
{
	poller_t *poller = (poller_t *)arg;
	OVERLAPPED_ENTRY events[POLLER_EVENTS_MAX];
	DWORD wait;
	DWORD e;
	ULONG n;
	ULONG i;
	int stopping;
	long long now;
	long long diff;
	long long dl;
	struct __poller_node *first;
	struct __poller_op *op;
	BOOL ok;

	for (;;)
	{
		AcquireSRWLockExclusive(&poller->mutex);
		stopping = poller->stop_requested;
		ReleaseSRWLockExclusive(&poller->mutex);
		if (stopping)
			break;

		wait = INFINITE;
		now = monotonic_ms();
		AcquireSRWLockExclusive(&poller->mutex);
		if (poller->tree_first)
		{
			first = rb_entry(poller->tree_first, struct __poller_node, rb);
			dl = __timespec_to_ms(&first->timeout);
			diff = dl - now;
			if (diff <= 0)
				wait = 0;
			else if (diff > 0x7fffffffLL)
				wait = 0x7fffffff;
			else
				wait = (DWORD)diff;
		}

		ReleaseSRWLockExclusive(&poller->mutex);

		n = 0;
		ok = GetQueuedCompletionStatusEx(poller->iocp, events,
										 POLLER_EVENTS_MAX, &n, wait, FALSE);
		if (!ok)
		{
			e = GetLastError();
			if (e == ERROR_ABANDONED_WAIT_0)
				break;
		}

		now = monotonic_ms();
		for (i = 0; i < n; i++)
		{
			if (!events[i].lpOverlapped)
				continue;

			op = (struct __poller_op *)
					((char *)events[i].lpOverlapped -
					 offsetof(struct __poller_op, ov));
			__poller_handle_op_completion(poller, op);
		}

		__poller_process_ctrl(poller);
		__poller_handle_timeout(poller, now);
	}

	return 0;
}

/* ---------------- public API ---------------- */

poller_t *__poller_create(void **nodes_buf, const struct poller_params *params)
{
	poller_t *poller = (poller_t *)calloc(1, sizeof (*poller));

	if (!poller)
		return NULL;

	poller->iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
	if (!poller->iocp)
	{
		errno = __wsa_to_errno((int)GetLastError());
		free(poller);
		return NULL;
	}

	InitializeSRWLock(&poller->mutex);
	poller->nodes = (struct __poller_node **)nodes_buf;
	poller->max_open_files = params->max_open_files;
	poller->callback = params->callback;
	poller->context = params->context;
	poller->timeo_tree.rb_node = NULL;
	poller->tree_first = NULL;
	poller->tree_last = NULL;
	INIT_LIST_HEAD(&poller->timeo_list);
	INIT_LIST_HEAD(&poller->no_timeo_list);
	poller->stopped = 1;
	poller->stop_requested = 0;
	return poller;
}

poller_t *poller_create(const struct poller_params *params)
{
	void **nodes_buf;
	poller_t *poller;

	if (params->max_open_files == 0)
	{
		errno = EINVAL;
		return NULL;
	}

	nodes_buf = (void **)calloc(params->max_open_files, sizeof (void *));
	if (!nodes_buf)
		return NULL;

	poller = __poller_create(nodes_buf, params);
	if (poller)
		return poller;

	free(nodes_buf);
	return NULL;
}

void __poller_destroy(poller_t *poller)
{
	if (poller->iocp)
		CloseHandle(poller->iocp);

	free(poller);
}

void poller_destroy(poller_t *poller)
{
	free(poller->nodes);
	__poller_destroy(poller);
}

static void __poller_free_ctrl_locked(poller_t *poller)
{
	struct __poller_ctrl *ctrl;

	while (poller->ctrl_head)
	{
		ctrl = poller->ctrl_head;
		poller->ctrl_head = ctrl->next;
		free(ctrl);
	}

	poller->ctrl_tail = NULL;
}

int poller_start(poller_t *poller)
{
	struct __poller_node *node;
	struct list_head *pos;
	struct rb_node *rb;
	HANDLE th;

	AcquireSRWLockExclusive(&poller->mutex);
	if (!poller->stopped)
	{
		ReleaseSRWLockExclusive(&poller->mutex);
		return 0;
	}

	/* Nodes added while the poller was stopped are started now. */
	for (rb = poller->tree_first; rb; rb = rb_next(rb))
	{
		node = rb_entry(rb, struct __poller_node, rb);
		if (node->data.fd >= 0)
			__poller_enqueue_ctrl(poller, CTRL_START, node);
	}

	list_for_each(pos, &poller->no_timeo_list)
	{
		node = list_entry(pos, struct __poller_node, list);
		if (node->data.fd >= 0)
			__poller_enqueue_ctrl(poller, CTRL_START, node);
	}

	poller->stop_requested = 0;
	th = CreateThread(NULL, 0, __poller_thread_routine, poller, 0, NULL);
	if (th)
	{
		poller->thread = th;
		poller->tid = GetThreadId(th);
		poller->stopped = 0;
	}
	else
	{
		errno = __wsa_to_errno((int)GetLastError());
		__poller_free_ctrl_locked(poller);
	}

	ReleaseSRWLockExclusive(&poller->mutex);
	return -poller->stopped;
}

static int __poller_valid_operation(short operation)
{
	switch (operation)
	{
	case PD_OP_READ:
	case PD_OP_WRITE:
	case PD_OP_LISTEN:
	case PD_OP_CONNECT:
	case PD_OP_RECVFROM:
	case PD_OP_SSL_ACCEPT:
	case PD_OP_SSL_CONNECT:
	case PD_OP_SSL_SHUTDOWN:
	case PD_OP_EVENT:
	case PD_OP_NOTIFY:
		return 1;
	default:
		return 0;
	}
}

static struct __poller_node *__poller_new_node(const struct poller_data *data,
											   int timeout, poller_t *poller)
{
	struct __poller_node *node;
	struct __poller_node *res = NULL;
	int need_res = 0;

	if (data->fd < 0 || (size_t)data->fd >= poller->max_open_files)
	{
		errno = data->fd < 0 ? EBADF : EMFILE;
		return NULL;
	}

	if (!__poller_valid_operation(data->operation))
	{
		errno = EINVAL;
		return NULL;
	}

	if (data->operation == PD_OP_READ)
		need_res = !!data->message;
	else if (data->operation == PD_OP_LISTEN ||
			 data->operation == PD_OP_RECVFROM ||
			 data->operation == PD_OP_EVENT ||
			 data->operation == PD_OP_NOTIFY)
		need_res = 1;

	if (need_res)
	{
		res = (struct __poller_node *)calloc(1, sizeof (*res));
		if (!res)
			return NULL;
	}

	node = (struct __poller_node *)calloc(1, sizeof (*node));
	if (!node)
	{
		free(res);
		return NULL;
	}

	node->data = *data;
	node->in_rbtree = 0;
	node->removed = 0;
	node->res = res;
	if (timeout >= 0)
		__poller_node_set_timeout(timeout, node);

	return node;
}

int poller_add(const struct poller_data *data, int timeout, poller_t *poller)
{
	struct __poller_node *node;

	node = __poller_new_node(data, timeout, poller);
	if (!node)
		return -1;

	AcquireSRWLockExclusive(&poller->mutex);
	if (poller->nodes[data->fd])
	{
		errno = EEXIST;
		ReleaseSRWLockExclusive(&poller->mutex);
		free(node->res);
		free(node);
		return -1;
	}

	if (timeout >= 0)
		__poller_insert_node(node, poller);
	else
		list_add_tail(&node->list, &poller->no_timeo_list);

	poller->nodes[data->fd] = node;
	/* A stopped poller starts the node in poller_start(). */
	if (!poller->stopped)
	{
		__poller_enqueue_ctrl(poller, CTRL_START, node);
		__poller_wake(poller);
	}

	ReleaseSRWLockExclusive(&poller->mutex);
	return 0;
}

int poller_del(int fd, poller_t *poller)
{
	struct __poller_node *node;
	int stopped = 0;

	if (fd < 0 || (size_t)fd >= poller->max_open_files)
	{
		errno = fd < 0 ? EBADF : EMFILE;
		return -1;
	}

	AcquireSRWLockExclusive(&poller->mutex);
	node = poller->nodes[fd];
	if (node)
	{
		poller->nodes[fd] = NULL;
		if (node->in_rbtree)
			__poller_tree_erase(node, poller);
		else
			list_del(&node->list);

		node->removed = 1;
		node->error = 0;
		node->state = PR_ST_DELETED;
		__poller_cancel_op_locked(node);
		__poller_cancel_detached_locked(poller, fd);
		stopped = poller->stopped;
		if (!stopped)
			__poller_enqueue_ctrl(poller, CTRL_DELIVER, node);
	}

	ReleaseSRWLockExclusive(&poller->mutex);

	if (!node)
	{
		errno = ENOENT;
		return -1;
	}

	if (stopped)
	{
		free(node->res);
		poller->callback((struct poller_result *)node, poller->context);
	}
	else
		__poller_wake(poller);

	return 0;
}

int poller_mod(const struct poller_data *data, int timeout, poller_t *poller)
{
	struct __poller_node *node;
	struct __poller_node *orig;
	int detached;
	int stopped;

	node = __poller_new_node(data, timeout, poller);
	if (!node)
		return -1;

	AcquireSRWLockExclusive(&poller->mutex);
	orig = poller->nodes[data->fd];
	if (orig)
	{
		poller->nodes[data->fd] = NULL;
		if (orig->in_rbtree)
			__poller_tree_erase(orig, poller);
		else
			list_del(&orig->list);

		orig->removed = 1;
		orig->error = 0;
		orig->state = PR_ST_MODIFIED;
		detached = 0;
		if (orig->op && orig->op->type == OP_SSL_SEND)
		{
			/*
			 * The op already pulled ciphertext out of the SSL write BIO;
			 * cancelling it would drop those bytes and corrupt the TLS
			 * stream. Let it finish detached and start the new node when
			 * it completes.
			 */
			struct __poller_op *dop = orig->op;

			orig->op = NULL;
			dop->node = NULL;
			dop->detached = 1;
			dop->next = poller->detached;
			poller->detached = dop;
			detached = 1;
		}
		else
			__poller_cancel_op_locked(orig);

		stopped = poller->stopped;
		if (!stopped)
			__poller_enqueue_ctrl(poller, CTRL_DELIVER, orig);

		if (timeout >= 0)
			__poller_insert_node(node, poller);
		else
			list_add_tail(&node->list, &poller->no_timeo_list);

		poller->nodes[data->fd] = node;
		/* A stopped poller starts the node in poller_start(). */
		if (!poller->stopped)
		{
			if (!detached)
				__poller_enqueue_ctrl(poller, CTRL_START, node);

			__poller_wake(poller);
		}

		ReleaseSRWLockExclusive(&poller->mutex);
		if (stopped)
		{
			free(orig->res);
			orig->res = NULL;
			poller->callback((struct poller_result *)orig, poller->context);
		}

		return 0;
	}

	errno = ENOENT;
	ReleaseSRWLockExclusive(&poller->mutex);
	free(node->res);
	free(node);
	return -1;
}

int poller_set_timeout(int fd, int timeout, poller_t *poller)
{
	struct __poller_node *node;
	struct __poller_node time_node;

	if (fd < 0 || (size_t)fd >= poller->max_open_files)
	{
		errno = fd < 0 ? EBADF : EMFILE;
		return -1;
	}

	if (timeout >= 0)
		__poller_node_set_timeout(timeout, &time_node);

	AcquireSRWLockExclusive(&poller->mutex);
	node = poller->nodes[fd];
	if (node)
	{
		if (node->in_rbtree)
			__poller_tree_erase(node, poller);
		else
			list_del(&node->list);

		if (timeout >= 0)
		{
			node->timeout = time_node.timeout;
			__poller_insert_node(node, poller);
		}
		else
			list_add_tail(&node->list, &poller->no_timeo_list);

		__poller_wake(poller);
	}

	ReleaseSRWLockExclusive(&poller->mutex);
	if (!node)
		errno = ENOENT;

	return -!node;
}

int poller_add_timer(const struct timespec *value, void *context, void **timer,
					 poller_t *poller)
{
	struct __poller_node *node;

	if (value->tv_nsec < 0 || value->tv_nsec >= 1000000000L)
	{
		errno = EINVAL;
		return -1;
	}

	node = (struct __poller_node *)calloc(1, sizeof (*node));
	if (!node)
		return -1;

	node->data.operation = PD_OP_TIMER;
	node->data.fd = -1;
	node->data.context = context;
	node->in_rbtree = 0;
	node->removed = 0;
	node->res = NULL;

	if (value->tv_sec >= 0)
	{
		monotonic_timespec(&node->timeout);
		node->timeout.tv_sec += value->tv_sec;
		node->timeout.tv_nsec += value->tv_nsec;
		if (node->timeout.tv_nsec >= 1000000000L)
		{
			node->timeout.tv_nsec -= 1000000000L;
			node->timeout.tv_sec++;
		}
	}

	*timer = node;
	AcquireSRWLockExclusive(&poller->mutex);
	if (value->tv_sec >= 0)
		__poller_insert_node(node, poller);
	else
		list_add_tail(&node->list, &poller->no_timeo_list);

	__poller_wake(poller);
	ReleaseSRWLockExclusive(&poller->mutex);
	return 0;
}

int poller_del_timer(void *timer, poller_t *poller)
{
	struct __poller_node *node = (struct __poller_node *)timer;
	int removed;

	AcquireSRWLockExclusive(&poller->mutex);
	removed = node->removed;
	if (!removed)
	{
		node->removed = 1;
		if (node->in_rbtree)
			__poller_tree_erase(node, poller);
		else
			list_del(&node->list);

		node->error = 0;
		node->state = PR_ST_DELETED;
	}

	ReleaseSRWLockExclusive(&poller->mutex);

	if (!removed)
	{
		if (node->res)
		{
			free(node->res);
			node->res = NULL;
		}

		poller->callback((struct poller_result *)node, poller->context);
		return 0;
	}

	errno = ENOENT;
	return -1;
}

void poller_set_callback(void (*callback)(struct poller_result *, void *),
						 poller_t *poller)
{
	poller->callback = callback;
}

void poller_stop(poller_t *poller)
{
	LIST_HEAD(local);
	struct __poller_node *node;
	struct __poller_ctrl *clist;
	struct __poller_ctrl *next;
	int already;

	AcquireSRWLockExclusive(&poller->mutex);
	already = poller->stopped;
	if (!already)
		poller->stop_requested = 1;

	ReleaseSRWLockExclusive(&poller->mutex);

	if (already)
		return;

	__poller_wake(poller);
	if (poller->thread)
	{
		WaitForSingleObject(poller->thread, INFINITE);
		CloseHandle(poller->thread);
		poller->thread = NULL;
	}

	AcquireSRWLockExclusive(&poller->mutex);
	poller->stopped = 1;

	while (poller->tree_first)
	{
		node = rb_entry(poller->tree_first, struct __poller_node, rb);
		__poller_tree_erase(node, poller);
		if (node->data.fd >= 0 &&
			(size_t)node->data.fd < poller->max_open_files &&
			poller->nodes[node->data.fd] == node)
			poller->nodes[node->data.fd] = NULL;

		node->removed = 1;
		__poller_cancel_op_locked(node);
		list_add_tail(&node->list, &local);
	}

	while (!list_empty(&poller->no_timeo_list))
	{
		node = list_entry(poller->no_timeo_list.next,
						  struct __poller_node, list);
		list_del(&node->list);
		if (node->data.fd >= 0 &&
			(size_t)node->data.fd < poller->max_open_files &&
			poller->nodes[node->data.fd] == node)
			poller->nodes[node->data.fd] = NULL;

		node->removed = 1;
		__poller_cancel_op_locked(node);
		list_add_tail(&node->list, &local);
	}

	{
		struct __poller_op *dop;

		for (dop = poller->detached; dop; dop = dop->next)
			CancelIoEx((HANDLE)dop->sock, &dop->ov);
	}

	clist = poller->ctrl_head;
	poller->ctrl_head = NULL;
	poller->ctrl_tail = NULL;
	ReleaseSRWLockExclusive(&poller->mutex);

	while (clist)
	{
		next = clist->next;
		node = clist->node;
		if (clist->type == CTRL_DELIVER)
		{
			if (node->res)
			{
				free(node->res);
				node->res = NULL;
			}

			poller->callback((struct poller_result *)node, poller->context);
		}

		free(clist);
		clist = next;
	}

	while (!list_empty(&local))
	{
		node = list_entry(local.next, struct __poller_node, list);
		list_del(&node->list);
		if (node->res)
		{
			free(node->res);
			node->res = NULL;
		}

		node->error = 0;
		node->state = PR_ST_STOPPED;
		poller->callback((struct poller_result *)node, poller->context);
	}
}

int poller_in_thread(poller_t *poller)
{
	return poller->tid == GetCurrentThreadId();
}

int poller_kick(int fd, poller_t *poller)
{
	if (fd < 0 || (size_t)fd >= poller->max_open_files)
	{
		errno = EBADF;
		return -1;
	}

	AcquireSRWLockExclusive(&poller->mutex);
	if (!poller->nodes[fd] || poller->stopped || poller->stop_requested)
	{
		ReleaseSRWLockExclusive(&poller->mutex);
		errno = ENOENT;
		return -1;
	}

	__poller_enqueue_ctrl(poller, CTRL_KICK, poller->nodes[fd]);
	__poller_wake(poller);
	ReleaseSRWLockExclusive(&poller->mutex);
	return 0;
}

poller_ssl_t *poller_ssl_create(int fd, SSL_CTX *ctx)
{
	poller_ssl_t *ssl;
	BIO *rbio;
	BIO *wbio;

	(void)fd;
	ssl = (poller_ssl_t *)calloc(1, sizeof (*ssl));
	if (!ssl)
		return NULL;

	ssl->ssl = SSL_new(ctx);
	if (!ssl->ssl)
	{
		free(ssl);
		return NULL;
	}

	rbio = BIO_new(BIO_s_mem());
	if (!rbio)
	{
		SSL_free(ssl->ssl);
		free(ssl);
		return NULL;
	}

	wbio = BIO_new(BIO_s_mem());
	if (!wbio)
	{
		BIO_free(rbio);
		SSL_free(ssl->ssl);
		free(ssl);
		return NULL;
	}

	SSL_set_bio(ssl->ssl, rbio, wbio);
	InitializeSRWLock(&ssl->mutex);
	return ssl;
}

int poller_ssl_read(void *buf, int num, int *error, poller_ssl_t *ssl)
{
	int ret;

	AcquireSRWLockExclusive(&ssl->mutex);
	ret = SSL_read(ssl->ssl, buf, num);
	if (ret <= 0)
		*error = SSL_get_error(ssl->ssl, ret);

	ReleaseSRWLockExclusive(&ssl->mutex);
	return ret;
}

int poller_ssl_write(const void *buf, int num, int *error, poller_ssl_t *ssl)
{
	int ret;

	AcquireSRWLockExclusive(&ssl->mutex);
	ret = SSL_write(ssl->ssl, buf, num);
	if (ret <= 0)
		*error = SSL_get_error(ssl->ssl, ret);

	ReleaseSRWLockExclusive(&ssl->mutex);
	return ret;
}

void poller_ssl_destroy(poller_ssl_t *ssl)
{
	SSL_free(ssl->ssl);
	free(ssl);
}
