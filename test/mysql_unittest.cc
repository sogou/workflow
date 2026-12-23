/*
  Copyright (c) 2020 Sogou, Inc.

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.

  Author: Wu Jiaxu (wujiaxu@sogou-inc.com)
*/

#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <thread>
#else
#include "win_compat.h"
#define MSG_NOSIGNAL 0
#define close closesocket
#endif
#include <string>
#include <mutex>
#include <condition_variable>
#include <chrono>
#include <gtest/gtest.h>
#include "workflow/WFTaskFactory.h"
#include "workflow/WFMySQLServer.h"
#include "workflow/MySQLResult.h"

#define RETRY_MAX  3

#ifdef _WIN32
struct __ServerThread
{
	HANDLE handle;
	int (*func)(int);
	int arg;
	int ret;

	static DWORD WINAPI start(void *p)
	{
		__ServerThread *t = (__ServerThread *)p;

		t->ret = t->func(t->arg);
		return 0;
	}

	void run(int (*f)(int), int a)
	{
		func = f;
		arg = a;
		handle = CreateThread(NULL, 0, start, this, 0, NULL);
	}

	void join()
	{
		if (handle)
		{
			WaitForSingleObject(handle, INFINITE);
			CloseHandle(handle);
		}
	}
};
#endif

static void __mysql_process(WFMySQLTask *task)
{
	//auto *req = task->get_req();
	auto *resp = task->get_resp();

	resp->set_ok_packet();
}

/* Accept one connection, send a handshake, and return the character set id
 * in the client's handshake response. */
static int __recv_character_set(int listen_fd)
{
	static const char handshake[] =
		"\x49\x00\x00\x00"						/* length, seqid */
		"\x0a" "5.7.0\0"						/* protocol, server version */
		"\x01\x00\x00\x00" "12345678\0"		/* connection id, auth data */
		"\xff\xf7\x21\x02\x00\xff\x81\x15"	/* capability, charset, status */
		"\0\0\0\0\0\0\0\0\0\0" "123456789012\0"
		"mysql_native_password";
	unsigned char buf[13];
	int fd = accept(listen_fd, NULL, NULL);
	int ret = -1;

	if (fd >= 0)
	{
		if (send(fd, handshake, sizeof handshake, MSG_NOSIGNAL) ==
				(ssize_t)sizeof handshake &&
			recv(fd, (char *)buf, sizeof buf, MSG_WAITALL) == (ssize_t)sizeof buf)
		{
			ret = buf[12];
		}

		close(fd);
	}

	return ret;
}

TEST(mysql_unittest, CharacterSetId)
{
	static const struct
	{
		const char *name;
		int id;
	} charsets[] = {
		{ "dec8", 3 }, { "hp8", 6 }, { "koi8r", 7 }, { "latin1", 8 },
		{ "latin2", 9 }, { "swe7", 10 }, { "utf8", 33 },
	};
	struct sockaddr_in addr = { };
	socklen_t addrlen = sizeof addr;
#ifdef _WIN32
	WSADATA wsa_data;

	ASSERT_EQ(WSAStartup(MAKEWORD(2, 2), &wsa_data), 0);
#endif
	int listen_fd = socket(AF_INET, SOCK_STREAM, 0);

	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	ASSERT_GE(listen_fd, 0);
	ASSERT_EQ(bind(listen_fd, (struct sockaddr *)&addr, addrlen), 0);
	ASSERT_EQ(listen(listen_fd, 5), 0);
	ASSERT_EQ(getsockname(listen_fd, (struct sockaddr *)&addr, &addrlen), 0);

	for (const auto& charset : charsets)
	{
		std::mutex mutex;
		std::condition_variable cond;
		bool done = false;
		int id = -1;
#ifndef _WIN32
		std::thread server([&id, listen_fd]() {
			id = __recv_character_set(listen_fd);
		});
#else
		__ServerThread server;

		server.run(__recv_character_set, listen_fd);
#endif
		std::string url = "mysql://user:pass@127.0.0.1:" +
						  std::to_string(ntohs(addr.sin_port)) +
						  "/db?character_set=" + charset.name;
		auto *task = WFTaskFactory::create_mysql_task(url, 0,
											[&](WFMySQLTask *task) {
			mutex.lock();
			done = true;
			cond.notify_one();
			mutex.unlock();
		});

		task->get_req()->set_query("select 1");
		task->start();
		server.join();
#ifdef _WIN32
		id = server.ret;
#endif
		EXPECT_EQ(id, charset.id) << charset.name;

		std::unique_lock<std::mutex> lock(mutex);
		while (!done)
			cond.wait(lock);
	}

	close(listen_fd);
#ifdef _WIN32
	WSACleanup();
#endif
}

static void test_client(const char *url, const char *sql, std::mutex& mutex, std::condition_variable& cond, bool& done)
{
	auto *task = WFTaskFactory::create_mysql_task(url, RETRY_MAX, [&mutex, &cond, &done](WFMySQLTask *task) {
		auto state = task->get_state();
		EXPECT_EQ(state, WFT_STATE_SUCCESS);
		mutex.lock();
		done = true;
		mutex.unlock();
		cond.notify_one();
	});

	task->get_req()->set_query(sql);
	task->start();
}

class __ResultSetResponse : public protocol::MySQLResponse
{
public:
	int append_packet(const std::string& payload)
	{
		std::string packet;
		size_t size;

		packet.push_back(payload.size() & 0xff);
		packet.push_back((payload.size() >> 8) & 0xff);
		packet.push_back((payload.size() >> 16) & 0xff);
		packet.push_back(seqid++);
		packet += payload;
		size = packet.size();
		return this->append(packet.data(), &size);
	}

	/* A result set with one integer column named 'a'. */
	int append_result_set_head()
	{
		static const char def[] = "\3def\0\0\0\1a\0\x0c\x3f\0\1\0\0\0"
								  "\3\1\0\0\0";
		int ret = this->append_packet("\1");

		if (ret == 0)
			ret = this->append_packet(std::string(def, sizeof def));

		if (ret == 0)
			ret = this->append_packet(std::string("\xfe\0\0\2\0", 5));

		return ret;
	}

private:
	unsigned char seqid = 1;
};

TEST(mysql_unittest, ResultSetServerStatus)
{
	__ResultSetResponse resp;

	/* 0x0a: SERVER_STATUS_AUTOCOMMIT | SERVER_MORE_RESULTS_EXISTS */
	ASSERT_EQ(resp.append_result_set_head(), 0);
	ASSERT_EQ(resp.append_packet("\0011"), 0);
	ASSERT_EQ(resp.append_packet(std::string("\xfe\0\0\x0a\0", 5)), 0);

	/* 0x22: SERVER_STATUS_AUTOCOMMIT | SERVER_STATUS_NO_INDEX_USED */
	ASSERT_EQ(resp.append_result_set_head(), 0);
	ASSERT_EQ(resp.append_packet("\0012"), 0);
	ASSERT_EQ(resp.append_packet(std::string("\xfe\0\0\x22\0", 5)), 1);

	protocol::MySQLResultCursor cursor(&resp);
	EXPECT_EQ(cursor.get_server_status(), 0x0a);
	ASSERT_TRUE(cursor.next_result_set());
	EXPECT_EQ(cursor.get_server_status(), 0x22);
}

TEST(mysql_unittest, ResultSetEndsWithError)
{
	__ResultSetResponse resp;

	ASSERT_EQ(resp.append_result_set_head(), 0);
	ASSERT_EQ(resp.append_packet("\0011"), 0);
	ASSERT_EQ(resp.append_packet("\0012"), 0);
	ASSERT_EQ(resp.append_packet("\xff\x25\x05#70100Query was interrupted"),
			  1);
	EXPECT_EQ(resp.get_error_code(), 1317);

	/* The rows received before the error are still readable. */
	protocol::MySQLResultCursor cursor(&resp);
	std::vector<std::vector<protocol::MySQLCell>> rows;
	EXPECT_EQ(cursor.get_server_status(), 0);
	ASSERT_TRUE(cursor.fetch_all(rows));
	ASSERT_EQ(rows.size(), 2u);
	EXPECT_EQ(rows[0][0].as_int(), 1);
	EXPECT_EQ(rows[1][0].as_int(), 2);
}

TEST(mysql_unittest, WFMySQLTask1)
{
	std::mutex mutex;
	std::condition_variable cond;
	bool done = false;
	WFMySQLServer server(__mysql_process);
	EXPECT_TRUE(server.start("127.0.0.1", 8899) == 0) << "server start failed";

	test_client("mysql://testuser:testpass@127.0.0.1:8899/testdb",
				"select * from testtable limit 3", mutex, cond, done);
	std::unique_lock<std::mutex> lock(mutex);
	while (!done)
		cond.wait(lock);

	lock.unlock();
	server.stop();
}

class __LargeRowResponse : public protocol::MySQLResponse
{
public:
	int append_payload(const std::string& payload)
	{
		const size_t max = (1 << 24) - 1;
		size_t off = 0;
		size_t len;
		int ret;

		do
		{
			char head[4];
			size_t size = 4;

			len = payload.size() - off < max ? payload.size() - off : max;
			head[0] = len & 0xff;
			head[1] = (len >> 8) & 0xff;
			head[2] = (len >> 16) & 0xff;
			head[3] = seqid++;
			ret = this->append(head, &size);
			if (ret == 0 && len > 0)
			{
				size = len;
				ret = this->append(payload.data() + off, &size);
			}

			off += len;
		} while (ret == 0 && len == max);

		return ret;
	}

private:
	unsigned char seqid = 1;
};

/* The length of a cell not less than 16MB is encoded as 0xfe + 8 bytes. If it
 * is the first cell, the row packet has the same first byte as an EOF packet. */
TEST(mysql_unittest, LargeFirstColumn)
{
	static const char def[] = "\3def\0\0\0\1a\0\x0c\x3f\0\0\0\0\2"
							  "\xfb\0\0\0\0";
	const std::string eof("\xfe\0\0\2\0", 5);
	const size_t cell_len = (1 << 24) + 100;
	__LargeRowResponse resp;
	std::string row("\xfe\x64\0\0\1\0\0\0\0", 9);

	row.append(cell_len, 'x');
	row += "\0012";
	ASSERT_EQ(resp.append_payload("\2"), 0);
	ASSERT_EQ(resp.append_payload(std::string(def, sizeof def)), 0);
	ASSERT_EQ(resp.append_payload(std::string(def, sizeof def)), 0);
	ASSERT_EQ(resp.append_payload(eof), 0);
	ASSERT_EQ(resp.append_payload(row), 0);
	ASSERT_EQ(resp.append_payload(eof), 1);

	protocol::MySQLResultCursor cursor(&resp);
	std::vector<protocol::MySQLCell> cells;
	ASSERT_EQ(cursor.get_rows_count(), 1);
	ASSERT_TRUE(cursor.fetch_row(cells));
	ASSERT_EQ(cells.size(), 2u);
	EXPECT_EQ(cells[0].as_binary_string().size(), cell_len);
	EXPECT_EQ(cells[1].as_binary_string(), "2");
	EXPECT_FALSE(cursor.fetch_row(cells));
}

#if OPENSSL_VERSION_NUMBER >= 0x10100000L

#include <openssl/ssl.h>
int main(int argc, char* argv[])
{
	OPENSSL_init_ssl(0, 0);
	::testing::InitGoogleTest(&argc, argv);
	return RUN_ALL_TESTS();
}

#endif

