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
#include <mutex>
#include <condition_variable>
#include <chrono>
#include <vector>
#include <string>
#include <gtest/gtest.h>
#include "workflow/WFTaskFactory.h"
#include "workflow/WFRedisServer.h"
#include "workflow/WFOperator.h"

#define RETRY_MAX  3

static void __redis_process(WFRedisTask *task)
{
	auto *req = task->get_req();
	auto *resp = task->get_resp();

	EXPECT_TRUE(req->parse_success());

	std::string cmd;
	std::vector<std::string> params;
	protocol::RedisValue val;

	EXPECT_TRUE(req->get_command(cmd));
	EXPECT_TRUE(req->get_params(params));

	if (strcasecmp(cmd.c_str(), "SET") == 0)
	{
		EXPECT_EQ(params.size(), 2);
		EXPECT_TRUE(params[0] == "testkey");
		EXPECT_TRUE(params[1] == "testvalue");
		val.set_status("OK");
	}
	else if (strcasecmp(cmd.c_str(), "GET") == 0)
	{
		EXPECT_EQ(params.size(), 1);
		val.set_string("testvalue");
	}
	else if (strcasecmp(cmd.c_str(), "DEL") == 0)
	{
		EXPECT_EQ(params.size(), 1);
		EXPECT_TRUE(params[0] == "testkey");
		val.set_status("OK");
	}
	else if (strcasecmp(cmd.c_str(), "SELECT") == 0)
	{
		EXPECT_EQ(params.size(), 1);
		EXPECT_TRUE(params[0] == "6");
		val.set_status("OK");
	}
	else if (strcasecmp(cmd.c_str(), "AUTH") == 0)
	{
		EXPECT_EQ(params.size(), 1);
		EXPECT_TRUE(params[0] == "testpass");
		val.set_status("OK");
	}
	else
	{
		EXPECT_TRUE(0) << "Command Not Support";
		val.set_error("Command Not Support");
	}

	resp->set_result(val);
}

static void test_client(const char *url, std::mutex& mutex, std::condition_variable& cond, bool& done)
{
	auto&& set_cb = [](WFRedisTask *task) {
		auto state = task->get_state();
		auto *resp = task->get_resp();
		protocol::RedisValue val;

		EXPECT_EQ(state, WFT_STATE_SUCCESS);
		EXPECT_TRUE(resp->parse_success());
		resp->get_result(val);
		EXPECT_TRUE(val.is_ok());
	};

	auto&& get_cb = [](WFRedisTask *task) {
		auto state = task->get_state();
		auto *resp = task->get_resp();
		protocol::RedisValue val;

		EXPECT_EQ(state, WFT_STATE_SUCCESS);
		EXPECT_TRUE(resp->parse_success());
		resp->get_result(val);
		EXPECT_TRUE(val.is_string());
		EXPECT_TRUE(val.string_value() == "testvalue");
	};

	auto&& del_cb = [](WFRedisTask *task) {
		auto state = task->get_state();
		auto *resp = task->get_resp();
		protocol::RedisValue val;

		EXPECT_EQ(state, WFT_STATE_SUCCESS);
		EXPECT_TRUE(resp->parse_success());
		resp->get_result(val);
		EXPECT_TRUE(val.is_ok());
	};

	auto *A = WFTaskFactory::create_redis_task(url, RETRY_MAX, std::move(set_cb));
	auto *B = WFTaskFactory::create_redis_task(url, RETRY_MAX, std::move(get_cb));
	auto *C = WFTaskFactory::create_redis_task(url, RETRY_MAX, std::move(del_cb));
	auto& flow = *A > B > C;

	A->get_req()->set_request("SET", {"testkey", "testvalue"});
	B->get_req()->set_request("GET", {"testkey"});
	C->get_req()->set_request("DEL", {"testkey"});
	flow.set_callback([&mutex, &cond, &done](const SeriesWork *series) {
		mutex.lock();
		done = true;
		mutex.unlock();
		cond.notify_one();
	});

	flow.start();
}

TEST(redis_unittest, WFRedisTask1)
{
	std::mutex mutex;
	std::condition_variable cond;
	bool done = false;
	WFRedisServer server(__redis_process);
	EXPECT_TRUE(server.start("127.0.0.1", 6677) == 0) << "server start failed";

	test_client("redis://:testpass@127.0.0.1:6677/6", mutex, cond, done);
	std::unique_lock<std::mutex> lock(mutex);
	while (!done)
		cond.wait(lock);

	lock.unlock();
	server.stop();
}

static size_t __redis_reply_node_count(const redis_reply_t *reply)
{
	size_t count = 1;

	if (reply->type == REDIS_REPLY_TYPE_ARRAY)
	{
		for (size_t i = 0; i < reply->elements; i++)
			count += __redis_reply_node_count(reply->element[i]);
	}

	return count;
}

static std::string __redis_reply_to_string(const redis_reply_t *reply)
{
	if (!reply->str || reply->len == 0)
		return std::string();

	return std::string(reply->str, reply->len);
}

class RedisParserGuard
{
public:
	RedisParserGuard()
	{
		redis_parser_init(&parser);
	}

	~RedisParserGuard()
	{
		redis_parser_deinit(&parser);
	}

	redis_parser_t parser;
};

TEST(redis_unittest, RedisParserMixedArray)
{
	RedisParserGuard guard;
	const std::string msg =
		"*8\r\n"
		"+OK\r\n"
		"-ERR wrong\r\n"
		":42\r\n"
		"$5\r\nhello\r\n"
		"$-1\r\n"
		"*2\r\n:1\r\n:2\r\n"
		"*0\r\n"
		"$0\r\n\r\n";
	size_t size = msg.size();
	int ret = redis_parser_append_message(msg.data(), &size, &guard.parser);

	ASSERT_EQ(ret, 1);
	EXPECT_EQ(guard.parser.parse_succ, 1);
	EXPECT_EQ(size, msg.size());

	const redis_reply_t *reply = &guard.parser.reply;
	ASSERT_EQ(reply->type, REDIS_REPLY_TYPE_ARRAY);
	ASSERT_EQ(reply->elements, 8u);

	EXPECT_EQ(reply->element[0]->type, REDIS_REPLY_TYPE_STATUS);
	EXPECT_EQ(__redis_reply_to_string(reply->element[0]), "OK");
	EXPECT_EQ(reply->element[1]->type, REDIS_REPLY_TYPE_ERROR);
	EXPECT_EQ(__redis_reply_to_string(reply->element[1]), "ERR wrong");
	EXPECT_EQ(reply->element[2]->type, REDIS_REPLY_TYPE_INTEGER);
	EXPECT_EQ(reply->element[2]->integer, 42);
	EXPECT_EQ(reply->element[3]->type, REDIS_REPLY_TYPE_STRING);
	EXPECT_EQ(__redis_reply_to_string(reply->element[3]), "hello");
	EXPECT_EQ(reply->element[4]->type, REDIS_REPLY_TYPE_NIL);
	EXPECT_EQ(reply->element[5]->type, REDIS_REPLY_TYPE_ARRAY);
	ASSERT_EQ(reply->element[5]->elements, 2u);
	EXPECT_EQ(reply->element[5]->element[0]->type, REDIS_REPLY_TYPE_INTEGER);
	EXPECT_EQ(reply->element[5]->element[0]->integer, 1);
	EXPECT_EQ(reply->element[5]->element[1]->type, REDIS_REPLY_TYPE_INTEGER);
	EXPECT_EQ(reply->element[5]->element[1]->integer, 2);
	EXPECT_EQ(reply->element[6]->type, REDIS_REPLY_TYPE_ARRAY);
	EXPECT_EQ(reply->element[6]->elements, 0u);
	EXPECT_EQ(reply->element[7]->type, REDIS_REPLY_TYPE_STRING);
	EXPECT_EQ(reply->element[7]->len, 0u);
}

TEST(redis_unittest, RedisParserArraySizeLimit)
{
	RedisParserGuard guard;
	const size_t limit = 4 * 1024 * 1024;
	const std::string msg = "*" + std::to_string(limit + 1) + "\r\n";
	size_t size = msg.size();
	int ret = redis_parser_append_message(msg.data(), &size, &guard.parser);

	EXPECT_EQ(ret, -2);
	EXPECT_EQ(guard.parser.parse_succ, 0);
}

TEST(redis_unittest, RedisParserArrayDepthLimit)
{
	{
		RedisParserGuard guard;
		std::string msg;

		for (int i = 0; i < 65; i++)
			msg += "*1\r\n";

		size_t size = msg.size();
		int ret = redis_parser_append_message(msg.data(), &size, &guard.parser);

		EXPECT_EQ(ret, -2);
		EXPECT_EQ(guard.parser.parse_succ, 0);
	}

	{
		RedisParserGuard guard;
		std::string msg;

		for (int i = 0; i < 63; i++)
			msg += "*1\r\n";
		msg += ":7\r\n";

		size_t size = msg.size();
		int ret = redis_parser_append_message(msg.data(), &size, &guard.parser);

		ASSERT_EQ(ret, 1);
		EXPECT_EQ(guard.parser.parse_succ, 1);

		const redis_reply_t *reply = &guard.parser.reply;
		for (int i = 0; i < 63; i++)
		{
			ASSERT_EQ(reply->type, REDIS_REPLY_TYPE_ARRAY);
			ASSERT_EQ(reply->elements, 1u);
			reply = reply->element[0];
		}

		EXPECT_EQ(reply->type, REDIS_REPLY_TYPE_INTEGER);
		EXPECT_EQ(reply->integer, 7);
	}
}

TEST(redis_unittest, RedisParserLazyArrayAllocation)
{
	const size_t limit = 4 * 1024 * 1024;

	{
		RedisParserGuard guard;
		const std::string msg = "*" + std::to_string(limit) + "\r\n";
		size_t size = msg.size();
		int ret = redis_parser_append_message(msg.data(), &size, &guard.parser);

		EXPECT_EQ(ret, 0);
		EXPECT_EQ(guard.parser.parse_succ, 0);
		ASSERT_EQ(guard.parser.reply.type, REDIS_REPLY_TYPE_ARRAY);
		size_t count = __redis_reply_node_count(&guard.parser.reply);
		EXPECT_LE(count, 4u) << "allocated reply nodes: " << count;
	}

	{
		RedisParserGuard guard;
		std::string msg;

		for (int i = 0; i < 64; i++)
			msg += "*" + std::to_string(limit) + "\r\n";

		size_t size = msg.size();
		int ret = redis_parser_append_message(msg.data(), &size, &guard.parser);

		EXPECT_EQ(ret, 0);
		EXPECT_EQ(guard.parser.parse_succ, 0);
		ASSERT_EQ(guard.parser.reply.type, REDIS_REPLY_TYPE_ARRAY);
		size_t count = __redis_reply_node_count(&guard.parser.reply);
		EXPECT_LE(count, 128u) << "allocated reply nodes: " << count;
	}
}

TEST(redis_unittest, RedisParserArrayGrowAcrossChunks)
{
	RedisParserGuard guard;
	const size_t count = 2100;
	std::string msg = "*" + std::to_string(count) + "\r\n";

	for (size_t i = 0; i < count; i++)
		msg += ":" + std::to_string(i) + "\r\n";

	size_t pos = 0;
	int ret = 0;

	while (pos < msg.size())
	{
		size_t chunk = msg.size() - pos;
		if (chunk > 37)
			chunk = 37;

		size_t size = chunk;
		ret = redis_parser_append_message(msg.data() + pos, &size, &guard.parser);
		pos += size;
		if (ret == 1)
			break;

		ASSERT_EQ(ret, 0);
	}

	ASSERT_EQ(ret, 1);
	EXPECT_EQ(pos, msg.size());
	EXPECT_EQ(guard.parser.parse_succ, 1);

	const redis_reply_t *reply = &guard.parser.reply;
	ASSERT_EQ(reply->type, REDIS_REPLY_TYPE_ARRAY);
	ASSERT_EQ(reply->elements, count);
	for (size_t i = 0; i < count; i++)
	{
		ASSERT_EQ(reply->element[i]->type, REDIS_REPLY_TYPE_INTEGER);
		EXPECT_EQ(reply->element[i]->integer, static_cast<long long>(i));
	}
}

TEST(redis_unittest, RedisParserNestedArrayOneByteAtTime)
{
	RedisParserGuard guard;
	std::string msg = "*4\r\n";

	msg += "*2\r\n";
	msg += "*2\r\n+OK\r\n:10\r\n";
	msg += "-ERR bad\r\n";

	for (int i = 0; i < 62; i++)
		msg += "*1\r\n";
	msg += ":7\r\n";

	msg += "$5\r\nhello\r\n";
	msg += "$-1\r\n";

	size_t total = 0;
	int ret = 0;

	for (size_t i = 0; i < msg.size(); i++)
	{
		size_t size = 1;
		ret = redis_parser_append_message(msg.data() + i, &size, &guard.parser);
		ASSERT_EQ(size, 1u) << "offset " << i;
		total += size;
		if (i + 1 < msg.size())
		{
			ASSERT_EQ(ret, 0) << "offset " << i;
			EXPECT_EQ(guard.parser.parse_succ, 0);
		}
	}

	EXPECT_EQ(total, msg.size());
	ASSERT_EQ(ret, 1);
	EXPECT_EQ(guard.parser.parse_succ, 1);

	const redis_reply_t *root = &guard.parser.reply;
	ASSERT_EQ(root->type, REDIS_REPLY_TYPE_ARRAY);
	ASSERT_EQ(root->elements, 4u);

	const redis_reply_t *branch = root->element[0];
	ASSERT_EQ(branch->type, REDIS_REPLY_TYPE_ARRAY);
	ASSERT_EQ(branch->elements, 2u);

	const redis_reply_t *inner = branch->element[0];
	ASSERT_EQ(inner->type, REDIS_REPLY_TYPE_ARRAY);
	ASSERT_EQ(inner->elements, 2u);
	EXPECT_EQ(inner->element[0]->type, REDIS_REPLY_TYPE_STATUS);
	EXPECT_EQ(__redis_reply_to_string(inner->element[0]), "OK");
	EXPECT_EQ(inner->element[1]->type, REDIS_REPLY_TYPE_INTEGER);
	EXPECT_EQ(inner->element[1]->integer, 10);

	EXPECT_EQ(branch->element[1]->type, REDIS_REPLY_TYPE_ERROR);
	EXPECT_EQ(__redis_reply_to_string(branch->element[1]), "ERR bad");

	const redis_reply_t *deep = root->element[1];
	for (int i = 0; i < 62; i++)
	{
		ASSERT_EQ(deep->type, REDIS_REPLY_TYPE_ARRAY);
		ASSERT_EQ(deep->elements, 1u);
		deep = deep->element[0];
	}

	EXPECT_EQ(deep->type, REDIS_REPLY_TYPE_INTEGER);
	EXPECT_EQ(deep->integer, 7);

	EXPECT_EQ(root->element[2]->type, REDIS_REPLY_TYPE_STRING);
	EXPECT_EQ(__redis_reply_to_string(root->element[2]), "hello");
	EXPECT_EQ(root->element[3]->type, REDIS_REPLY_TYPE_NIL);
}

