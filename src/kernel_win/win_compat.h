#ifndef _WIN_COMPAT_H_
#define _WIN_COMPAT_H_

#ifndef WIN32_LEAN_AND_MEAN
# define WIN32_LEAN_AND_MEAN
#endif

#ifndef _WIN32_WINNT
# define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <openssl/ssl.h>

#ifndef EBADMSG
# define EBADMSG 104
#endif

#ifndef ENOMSG
# define ENOMSG 122
#endif

#ifndef EAI_SYSTEM
# define EAI_SYSTEM 11
#endif

#include <string.h>

#ifdef _MSC_VER
# ifndef _SSIZE_T_DEFINED
#  define _SSIZE_T_DEFINED
typedef SSIZE_T ssize_t;
# endif

# ifndef strcasecmp
static inline int strcasecmp(const char *s1, const char *s2)
{
	return _stricmp(s1, s2);
}
# endif

# ifndef strncasecmp
static inline int strncasecmp(const char *s1, const char *s2, size_t n)
{
	return _strnicmp(s1, s2, n);
}
# endif
#endif

static inline char *win_strndup(const char *s, size_t n)
{
	size_t len = strnlen(s, n);
	char *p = (char *)malloc(len + 1);

	if (p)
	{
		memcpy(p, s, len);
		p[len] = '\0';
	}

	return p;
}

#ifndef _WIN_IOVEC_DEFINED
# define _WIN_IOVEC_DEFINED
struct iovec
{
	void *iov_base;
	size_t iov_len;
};
#endif

static inline SOCKET sock_from_fd(int fd)
{
	return (SOCKET)(intptr_t)fd;
}

static inline int fd_from_sock(SOCKET sock)
{
	return (int)(intptr_t)sock;
}

static inline ssize_t getline(char **lineptr, size_t *n, FILE *stream)
{
	size_t len = 0;
	int c;

	if (!*lineptr || *n == 0)
	{
		*n = 128;
		*lineptr = (char *)malloc(*n);
		if (!*lineptr)
			return -1;
	}

	while ((c = fgetc(stream)) != EOF)
	{
		if (len + 2 > *n)
		{
			size_t new_n = *n * 2;
			char *p = (char *)realloc(*lineptr, new_n);

			if (!p)
				return -1;

			*lineptr = p;
			*n = new_n;
		}

		(*lineptr)[len++] = (char)c;
		if (c == '\n')
			break;
	}

	if (len == 0 && c == EOF)
		return -1;

	(*lineptr)[len] = '\0';
	return (ssize_t)len;
}


static inline long long monotonic_ns(void)
{
	LARGE_INTEGER freq;
	LARGE_INTEGER cnt;

	QueryPerformanceFrequency(&freq);
	QueryPerformanceCounter(&cnt);
	return cnt.QuadPart / freq.QuadPart * 1000000000LL +
		   cnt.QuadPart % freq.QuadPart * 1000000000LL / freq.QuadPart;
}

static inline long long monotonic_ms(void)
{
	return monotonic_ns() / 1000000;
}

/* Milliseconds since the Unix epoch (wall clock). */
static inline long long realtime_ms(void)
{
	FILETIME ft;
	ULARGE_INTEGER t;

	GetSystemTimeAsFileTime(&ft);
	t.LowPart = ft.dwLowDateTime;
	t.HighPart = ft.dwHighDateTime;
	return (long long)((t.QuadPart - 116444736000000000ULL) / 10000);
}

static inline void monotonic_timespec(struct timespec *ts)
{
	long long ns = monotonic_ns();

	ts->tv_sec = (time_t)(ns / 1000000000);
	ts->tv_nsec = (long)(ns % 1000000000);
}

#endif
