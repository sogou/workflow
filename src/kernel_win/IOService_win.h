#ifndef _IOSERVICE_WIN_H_
#define _IOSERVICE_WIN_H_

#include "win_compat.h"
#include "pthread_sync.h"
#include "list.h"

#define IOS_STATE_SUCCESS	0
#define IOS_STATE_ERROR		1

class IOSession
{
private:
	virtual int prepare() = 0;
	virtual void handle(int state, int error) = 0;

protected:
	void prep_pread(int fd, void *buf, size_t count, long long offset);
	void prep_pwrite(int fd, void *buf, size_t count, long long offset);
	void prep_preadv(int fd, const struct iovec *iov, int iovcnt,
					 long long offset);
	void prep_pwritev(int fd, const struct iovec *iov, int iovcnt,
					  long long offset);
	void prep_fsync(int fd);
	void prep_fdatasync(int fd);

protected:
	long get_res() const { return this->res; }

private:
	int fd;
	int op;
	void *buf;
	size_t count;
	long long offset;
	const struct iovec *iov;
	int iovcnt;
	long res;

private:
	struct list_head list;
	class IOService *service;

public:
	virtual ~IOSession() { }
	friend class IOService;
	friend class Communicator;
};

class IOService
{
public:
	int init(int maxevents);
	void deinit();

	int request(IOSession *session);

private:
	virtual void handle_stop(int error) { }
	virtual void handle_unbound() = 0;

private:
	void incref();
	void decref();
	static long do_io(IOSession *session);

private:
	pthread_mutex_t mutex;
	struct list_head session_list;
	struct list_head list;
	int ref;
	int unbound;
	class Communicator *comm;

private:
	static void CALLBACK io_worker(PTP_CALLBACK_INSTANCE inst, void *context);

public:
	virtual ~IOService() { }
	friend class Communicator;
};

#endif
