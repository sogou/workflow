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
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <thread>
#include <string>
#include <mutex>
#include <condition_variable>
#include <chrono>
#include <gtest/gtest.h>
#include "workflow/WFTaskFactory.h"
#include "workflow/WFMySQLServer.h"

#define RETRY_MAX  3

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
			recv(fd, buf, sizeof buf, MSG_WAITALL) == (ssize_t)sizeof buf)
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
		std::thread server([&id, listen_fd]() {
			id = __recv_character_set(listen_fd);
		});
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
		EXPECT_EQ(id, charset.id) << charset.name;

		std::unique_lock<std::mutex> lock(mutex);
		while (!done)
			cond.wait(lock);
	}

	close(listen_fd);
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

#if OPENSSL_VERSION_NUMBER >= 0x10100000L

#include <openssl/ssl.h>
int main(int argc, char* argv[])
{
	OPENSSL_init_ssl(0, 0);
	::testing::InitGoogleTest(&argc, argv);
	return RUN_ALL_TESTS();
}

#endif

