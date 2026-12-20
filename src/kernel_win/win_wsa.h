#ifndef _WIN_WSA_H_
#define _WIN_WSA_H_

#include "win_compat.h"

static inline int wsa_to_errno(int err)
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
	default:
		return EIO;
	}
}

static inline void set_errno_wsa(void)
{
	errno = wsa_to_errno((int)WSAGetLastError());
}

static inline void close_sock(int fd)
{
	if (fd >= 0)
		closesocket(sock_from_fd(fd));
}

static inline int dup_sock(int fd)
{
	WSAPROTOCOL_INFOW info;
	SOCKET s;

	if (WSADuplicateSocketW(sock_from_fd(fd), GetCurrentProcessId(), &info)
		== SOCKET_ERROR)
	{
		set_errno_wsa();
		return -1;
	}

	s = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO,
				   &info, 0, 0);
	if (s == INVALID_SOCKET)
	{
		set_errno_wsa();
		return -1;
	}

	return fd_from_sock(s);
}

#endif
