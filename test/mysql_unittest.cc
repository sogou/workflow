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

#include <mutex>
#include <condition_variable>
#include <chrono>
#include <gtest/gtest.h>
#include "workflow/WFTaskFactory.h"
#include "workflow/WFMySQLServer.h"
#include "workflow/MySQLResult.h"

#define RETRY_MAX  3

static void __mysql_process(WFMySQLTask *task)
{
	//auto *req = task->get_req();
	auto *resp = task->get_resp();

	resp->set_ok_packet();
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

#if OPENSSL_VERSION_NUMBER >= 0x10100000L

#include <openssl/ssl.h>
int main(int argc, char* argv[])
{
	OPENSSL_init_ssl(0, 0);
	::testing::InitGoogleTest(&argc, argv);
	return RUN_ALL_TESTS();
}

#endif

