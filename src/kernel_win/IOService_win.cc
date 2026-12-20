#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>
#include "IOService_win.h"
#include "Communicator.h"

#define WF_IO_PREAD		0
#define WF_IO_PWRITE	1
#define WF_IO_PREADV	2
#define WF_IO_PWRITEV	3
#define WF_IO_FSYNC		4
#define WF_IO_FDATASYNC	5

void IOSession::prep_pread(int fd, void *buf, size_t count, long long offset)
{
	this->fd = fd;
	this->op = WF_IO_PREAD;
	this->buf = buf;
	this->count = count;
	this->offset = offset;
}

void IOSession::prep_pwrite(int fd, void *buf, size_t count, long long offset)
{
	this->fd = fd;
	this->op = WF_IO_PWRITE;
	this->buf = buf;
	this->count = count;
	this->offset = offset;
}

void IOSession::prep_preadv(int fd, const struct iovec *iov, int iovcnt,
							long long offset)
{
	this->fd = fd;
	this->op = WF_IO_PREADV;
	this->iov = iov;
	this->iovcnt = iovcnt;
	this->offset = offset;
}

void IOSession::prep_pwritev(int fd, const struct iovec *iov, int iovcnt,
							 long long offset)
{
	this->fd = fd;
	this->op = WF_IO_PWRITEV;
	this->iov = iov;
	this->iovcnt = iovcnt;
	this->offset = offset;
}

void IOSession::prep_fsync(int fd)
{
	this->fd = fd;
	this->op = WF_IO_FSYNC;
}

void IOSession::prep_fdatasync(int fd)
{
	this->fd = fd;
	this->op = WF_IO_FDATASYNC;
}

static int __win32_to_errno(DWORD err)
{
	switch (err)
	{
	case ERROR_SUCCESS:
		return 0;
	case ERROR_ACCESS_DENIED:
	case ERROR_WRITE_PROTECT:
	case ERROR_SHARING_VIOLATION:
	case ERROR_LOCK_VIOLATION:
		return EACCES;
	case ERROR_FILE_NOT_FOUND:
	case ERROR_PATH_NOT_FOUND:
	case ERROR_INVALID_NAME:
		return ENOENT;
	case ERROR_FILE_EXISTS:
	case ERROR_ALREADY_EXISTS:
		return EEXIST;
	case ERROR_NOT_ENOUGH_MEMORY:
	case ERROR_OUTOFMEMORY:
		return ENOMEM;
	case ERROR_DISK_FULL:
	case ERROR_HANDLE_DISK_FULL:
		return ENOSPC;
	case ERROR_INVALID_HANDLE:
		return EBADF;
	case ERROR_INVALID_PARAMETER:
		return EINVAL;
	case ERROR_OPERATION_ABORTED:
		return ECANCELED;
	case ERROR_NOT_SUPPORTED:
		return ENOSYS;
	case ERROR_BROKEN_PIPE:
	case ERROR_NO_DATA:
		return EPIPE;
	case ERROR_HANDLE_EOF:
		return 0;
	default:
		return EIO;
	}
}

/* Synchronous ReadFile/WriteFile/GetOverlappedResult with an explicit
 * offset in OVERLAPPED. Returns 0 on success with *n set, or -errno. */
static long __win_io_wait(HANDLE h, OVERLAPPED *ov, BOOL ok, DWORD *n)
{
	DWORD err;

	if (!ok)
	{
		err = GetLastError();
		if (err == ERROR_HANDLE_EOF)
		{
			*n = 0;
			return 0;
		}

		if (err != ERROR_IO_PENDING)
			return -__win32_to_errno(err);

		if (!GetOverlappedResult(h, ov, n, TRUE))
		{
			err = GetLastError();
			if (err == ERROR_HANDLE_EOF)
			{
				*n = 0;
				return 0;
			}

			return -__win32_to_errno(err);
		}

		return 0;
	}

	/* completed synchronously (also the case for handles not opened with
	 * FILE_FLAG_OVERLAPPED) */
	*n = (DWORD)ov->InternalHigh;
	return 0;
}

static long __win_read_at(HANDLE h, void *buf, size_t count, long long offset)
{
	OVERLAPPED ov;
	LARGE_INTEGER li;
	DWORD n = 0;
	LONG ret;

	memset(&ov, 0, sizeof (ov));
	ov.Offset = (DWORD)((unsigned long long)offset & 0xffffffffULL);
	ov.OffsetHigh = (DWORD)((unsigned long long)offset >> 32);

	/* Handles not opened with FILE_FLAG_OVERLAPPED use the file pointer,
	 * so position it too. Overlapped handles ignore it. */
	li.QuadPart = offset;
	if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN))
		return -__win32_to_errno(GetLastError());

	ret = __win_io_wait(h, &ov, ReadFile(h, buf, (DWORD)count, NULL, &ov), &n);
	if (ret < 0)
		return ret;

	return (long)n;
}

static long __win_write_at(HANDLE h, const void *buf, size_t count,
						   long long offset)
{
	OVERLAPPED ov;
	LARGE_INTEGER li;
	DWORD n = 0;
	LONG ret;

	memset(&ov, 0, sizeof (ov));
	ov.Offset = (DWORD)((unsigned long long)offset & 0xffffffffULL);
	ov.OffsetHigh = (DWORD)((unsigned long long)offset >> 32);

	li.QuadPart = offset;
	if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN))
		return -__win32_to_errno(GetLastError());

	ret = __win_io_wait(h, &ov, WriteFile(h, buf, (DWORD)count, NULL, &ov), &n);
	if (ret < 0)
		return ret;

	return (long)n;
}

long IOService::do_io(IOSession *session)
{
	HANDLE h;
	long total;
	size_t left;
	char *p;
	int ret;
	int i;

	h = (HANDLE)_get_osfhandle(session->fd);
	if (h == INVALID_HANDLE_VALUE)
		return -EBADF;

	switch (session->op)
	{
	case WF_IO_PREAD:
		if (session->offset < 0)
			return -EINVAL;

		return __win_read_at(h, session->buf,
				session->count > 0x7fffffffUL ? 0x7fffffff :
				(size_t)session->count, session->offset);
	case WF_IO_PWRITE:
		if (session->offset < 0)
			return -EINVAL;

		total = 0;
		left = session->count;
		p = (char *)session->buf;
		while (left > 0)
		{
			size_t chunk = left > 0x7fffffffUL ? 0x7fffffff : left;
			ret = (int)__win_write_at(h, p, chunk, session->offset + total);
			if (ret < 0)
				return total > 0 ? total : ret;

			if (ret == 0)
				break;

			total += ret;
			p += ret;
			left -= (size_t)ret;
		}

		return total;
	case WF_IO_PREADV:
		if (session->offset < 0)
			return -EINVAL;

		total = 0;
		for (i = 0; i < session->iovcnt; i++)
		{
			left = session->iov[i].iov_len;
			p = (char *)session->iov[i].iov_base;
			while (left > 0)
			{
				size_t chunk = left > 0x7fffffffUL ? 0x7fffffff : left;
				ret = (int)__win_read_at(h, p, chunk, session->offset + total);
				if (ret < 0)
					return total > 0 ? total : ret;

				if (ret == 0)
					return total;

				total += ret;
				p += ret;
				left -= (size_t)ret;
			}
		}

		return total;
	case WF_IO_PWRITEV:
		if (session->offset < 0)
			return -EINVAL;

		total = 0;
		for (i = 0; i < session->iovcnt; i++)
		{
			left = session->iov[i].iov_len;
			p = (char *)session->iov[i].iov_base;
			while (left > 0)
			{
				size_t chunk = left > 0x7fffffffUL ? 0x7fffffff : left;
				ret = (int)__win_write_at(h, p, chunk, session->offset + total);
				if (ret < 0)
					return total > 0 ? total : ret;

				if (ret == 0)
					return total;

				total += ret;
				p += ret;
				left -= (size_t)ret;
			}
		}

		return total;
	case WF_IO_FSYNC:
	case WF_IO_FDATASYNC:
		errno = 0;
		ret = _commit(session->fd);
		return ret == 0 ? 0 : -(errno ? errno : EIO);
	default:
		return -EINVAL;
	}
}

void CALLBACK IOService::io_worker(PTP_CALLBACK_INSTANCE inst, void *context)
{
	IOSession *session = (IOSession *)context;
	IOService *service = session->service;
	long res;

	(void)inst;
	res = IOService::do_io(session);
	session->res = res;
	service->comm->post_aio_result(service, session);
}

void IOService::incref()
{
	InterlockedIncrement((LONG *)&this->ref);
}

void IOService::decref()
{
	if (InterlockedDecrement((LONG *)&this->ref) == 0)
		this->handle_unbound();
}

int IOService::init(int maxevents)
{
	if (maxevents < 0)
	{
		errno = EINVAL;
		return -1;
	}

	pthread_mutex_init(&this->mutex, NULL);
	INIT_LIST_HEAD(&this->session_list);
	INIT_LIST_HEAD(&this->list);
	this->ref = 0;
	this->unbound = 0;
	this->comm = NULL;
	return 0;
}

void IOService::deinit()
{
	pthread_mutex_destroy(&this->mutex);
}

int IOService::request(IOSession *session)
{
	int ret;

	session->service = this;
	pthread_mutex_lock(&this->mutex);
	if (this->unbound || !this->comm)
	{
		pthread_mutex_unlock(&this->mutex);
		errno = ENOENT;
		return -1;
	}

	ret = session->prepare();
	if (ret < 0)
	{
		session->res = -errno;
		pthread_mutex_unlock(&this->mutex);
		return -1;
	}

	list_add_tail(&session->list, &this->session_list);
	this->incref();
	pthread_mutex_unlock(&this->mutex);

	if (!TrySubmitThreadpoolCallback(IOService::io_worker, session, NULL))
	{
		pthread_mutex_lock(&this->mutex);
		list_del(&session->list);
		pthread_mutex_unlock(&this->mutex);
		this->decref();
		session->res = -EAGAIN;
		errno = EAGAIN;
		return -1;
	}

	return 0;
}
