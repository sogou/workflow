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

