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
#include <sys/uio.h>
#include <mutex>
#include <condition_variable>
#include <chrono>
#include <gtest/gtest.h>
#include "workflow/WFTaskFactory.h"
#include "workflow/WFOperator.h"
#include "workflow/WFHttpServer.h"
#include "workflow/HttpUtil.h"
#include "workflow/http_parser.h"

#define RETRY_MAX  3

static void __http_process(WFHttpTask *task)
{
	auto *req = task->get_req();
	auto *resp = task->get_resp();

	EXPECT_TRUE(strcmp(req->get_request_uri(), "/test") == 0);
	resp->add_header_pair("Content-Type", "text/plain");
}

class __InterimResponse : public protocol::HttpResponse
{
public:
	/* Append 'step' bytes at a time, until the message is finished. */
	int append_all(const std::string& msg, size_t step, size_t *consumed)
	{
		size_t size;
		int ret = 0;

		*consumed = 0;
		while (ret == 0 && *consumed < msg.size())
		{
			size = msg.size() - *consumed;
			if (size > step)
				size = step;

			ret = this->append(msg.data() + *consumed, &size);
			*consumed += size;
		}

		return ret;
	}
};

TEST(http_unittest, InterimResponse)
{
	const std::string interims[] = {
		"HTTP/1.1 100 Continue\r\n\r\n",
		"HTTP/1.1 102 Processing\r\n\r\n",
		"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n",
		"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\n",
	};
	const std::string header = "HTTP/1.1 200 OK\r\n";
	const std::string bodies[] = {
		"Content-Length: 5\r\n\r\nhello",
		"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
	};

	for (const std::string& interim : interims)
	{
		for (const std::string& body : bodies)
		{
			std::string msg = interim + header + body;

			for (size_t step = 1; step <= msg.size(); step++)
			{
				__InterimResponse resp;
				size_t consumed;
				const void *data;
				size_t size;

				ASSERT_EQ(resp.append_all(msg, step, &consumed), 1);
				EXPECT_EQ(consumed, msg.size());
				EXPECT_STREQ(resp.get_status_code(), "200");
				ASSERT_TRUE(resp.get_parsed_body(&data, &size));
				EXPECT_EQ(size, body.size() - body.find("\r\n\r\n") - 4);
			}
		}

		/* The final response of a HEAD request has no body. */
		std::string msg = interim + header + "Content-Length: 5\r\n\r\n";

		for (size_t step = 1; step <= msg.size(); step++)
		{
			__InterimResponse resp;
			size_t consumed;

			resp.parse_zero_body();
			EXPECT_EQ(resp.append_all(msg, step, &consumed), 1);
			EXPECT_EQ(consumed, msg.size());
			EXPECT_STREQ(resp.get_status_code(), "200");
		}
	}
}

TEST(http_unittest, NoBodyResponse)
{
	/* 101 is a final response. */
	const std::string msgs[] = {
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: foo\r\n\r\n",
		"HTTP/1.1 204 No Content\r\n\r\n",
		"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
	};

	for (const std::string& msg : msgs)
	{
		for (size_t step = 1; step <= msg.size(); step++)
		{
			__InterimResponse resp;
			size_t consumed;

			EXPECT_EQ(resp.append_all(msg, step, &consumed), 1);
			EXPECT_EQ(consumed, msg.size());
			EXPECT_EQ(msg.compare(9, 3, resp.get_status_code()), 0);
		}
	}
}

class __ChunkedRequest : public protocol::HttpRequest
{
public:
	int append_body(const std::string& body)
	{
		std::string msg = "POST / HTTP/1.1\r\n"
						  "Transfer-Encoding: chunked\r\n\r\n" + body;
		size_t size = msg.size();
		return this->append(msg.data(), &size);
	}

protected:
	virtual int feedback(const void *buf, size_t size) { return size; }
};

TEST(http_unittest, ChunkBody)
{
	std::string decoded_body("hello");
	const std::string test_bodies[] = {
		std::string("5\r\nhello\r\n0\r\n\r\n"),
		std::string("5;a=b\r\nhello\r\n0\r\n\r\n", 19),
		std::string("5;a=\0\r\nhello\r\n0\0\r\n\r\n", 20),
	};

	for (const std::string& body : test_bodies)
	{
		__ChunkedRequest req;
		EXPECT_EQ(req.append_body(body), 1);
		EXPECT_EQ(protocol::HttpUtil::decode_chunked_body(&req), decoded_body);
	}
}

TEST(http_unittest, WFHttpTask1)
{
	std::mutex mutex;
	std::condition_variable cond;
	bool done = false;
	auto *task = WFTaskFactory::create_http_task("http://github.com", 0, RETRY_MAX, [&mutex, &cond, &done](WFHttpTask *task) {
		auto state = task->get_state();

		//EXPECT_EQ(state, WFT_STATE_SUCCESS);
		if (state == WFT_STATE_SUCCESS)
		{
			auto code = atoi(task->get_resp()->get_status_code());
			EXPECT_TRUE(code == HttpStatusOK ||
						code == HttpStatusMovedPermanently ||
						code == HttpStatusFound ||
						code == HttpStatusSeeOther ||
						code == HttpStatusTemporaryRedirect ||
						code == HttpStatusPermanentRedirect);
		}

		mutex.lock();
		done = true;
		mutex.unlock();
		cond.notify_one();
	});
	task->start();

	std::unique_lock<std::mutex> lock(mutex);
	while (!done)
		cond.wait(lock);

	lock.unlock();
}

TEST(http_unittest, WFHttpTask2)
{
	std::mutex mutex;
	std::condition_variable cond;
	bool done = false;
	auto *task = WFTaskFactory::create_http_task("http://github.com", 1, RETRY_MAX, [&mutex, &cond, &done](WFHttpTask *task) {
		auto state = task->get_state();

		//EXPECT_EQ(state, WFT_STATE_SUCCESS);
		if (state == WFT_STATE_SUCCESS)
		{
			auto code = atoi(task->get_resp()->get_status_code());
			EXPECT_TRUE(code == HttpStatusOK ||
						code == HttpStatusMovedPermanently ||
						code == HttpStatusFound ||
						code == HttpStatusSeeOther ||
						code == HttpStatusTemporaryRedirect ||
						code == HttpStatusPermanentRedirect);
		}

		mutex.lock();
		done = true;
		mutex.unlock();
		cond.notify_one();
	});
	task->start();

	std::unique_lock<std::mutex> lock(mutex);
	while (!done)
		cond.wait(lock);

	lock.unlock();
}

<<<<<<< HEAD
=======
TEST(http_unittest, WFHttpTask3)
{
	FILE *f;
	f = fopen("server.crt", "w");
	fputs(R"(
-----BEGIN CERTIFICATE-----
MIIDrjCCApYCCQCzDnhp/eqaRTANBgkqhkiG9w0BAQUFADCBmDELMAkGA1UEBhMC
Q04xEDAOBgNVBAgMB0JlaWppbmcxEDAOBgNVBAcMB0JlaWppbmcxFzAVBgNVBAoM
DlNvZ291LmNvbSBJbmMuMRYwFAYDVQQLDA13d3cuc29nb3UuY29tMQ8wDQYDVQQD
DAZ4aWVoYW4xIzAhBgkqhkiG9w0BCQEWFHhpZWhhbkBzb2dvdS1pbmMuY29tMB4X
DTE5MDYxMTA5MjQxNloXDTIwMDYxMDA5MjQxNlowgZgxCzAJBgNVBAYTAkNOMRAw
DgYDVQQIDAdCZWlqaW5nMRAwDgYDVQQHDAdCZWlqaW5nMRcwFQYDVQQKDA5Tb2dv
dS5jb20gSW5jLjEWMBQGA1UECwwNd3d3LnNvZ291LmNvbTEPMA0GA1UEAwwGeGll
aGFuMSMwIQYJKoZIhvcNAQkBFhR4aWVoYW5Ac29nb3UtaW5jLmNvbTCCASIwDQYJ
KoZIhvcNAQEBBQADggEPADCCAQoCggEBALB6E1+lnuey24j+BwcD21h5t/xD+K6I
thHiyT3S8fztAd+BfyphT+KLhbHbJFUaz7tfoV8lyBDdyVlgfwlCLyCp2sNcaCwg
TF+XjTWOkDtg5+rCgoHRUjLNIJ2auO/5780DZcaL41gwzAu5rwE3sOifIZ4XI5WO
6zrd5MUFhpHy91Sz1sxcCLXwQEgPDsa10/6k5bSd8xYP29yZ80lZeJ++5fgOf/AU
JkANXLjsHnfOFV42Je/6EEcqe0YM6kjA9d4d5TS+To5YPfObTTR21Cey4RD5Ijjg
4/VGdtI6tDWa3+N/CVVc8CKLVGNCVyAGWoBXCZuzlfex9Z0jtY2dd1cCAwEAATAN
BgkqhkiG9w0BAQUFAAOCAQEAoLALHvGt0xCsDsYxxQ3biioPa2djT5jN8/QI17QF
7C+0IdFEJi6dwF/O0rPgHbVSMZB7pPl5gx/rC4bWg9CYvZmlptmDJym+SpR0CBLC
/LXEFsA7VmkdAiG6CHLtg1uZy0LTN0sRMdLNIetm6PBcnr3JEB8erayRaYy1Qk7d
6O+3KexviFX/dAJRj59AIYXoMwji2ZYowXH+InNVF8UEunynJGURJJGQXFh0R18Q
SniEJZux/WkxaOkqMBHtXtdkowpSMjn/RUA5dVu5Zjyf8LL9cjBmyKMxLXKeQeKK
0ylFmFZxY8GawFdCq4XUKzSuLw4/orfuKn/ViSSixuXL5A==
-----END CERTIFICATE-----
)", f);
	fclose(f);
	f = fopen("server.key", "w");
	fputs(R"(
-----BEGIN RSA PRIVATE KEY-----
MIIEogIBAAKCAQEAsHoTX6We57LbiP4HBwPbWHm3/EP4roi2EeLJPdLx/O0B34F/
KmFP4ouFsdskVRrPu1+hXyXIEN3JWWB/CUIvIKnaw1xoLCBMX5eNNY6QO2Dn6sKC
gdFSMs0gnZq47/nvzQNlxovjWDDMC7mvATew6J8hnhcjlY7rOt3kxQWGkfL3VLPW
zFwItfBASA8OxrXT/qTltJ3zFg/b3JnzSVl4n77l+A5/8BQmQA1cuOwed84VXjYl
7/oQRyp7RgzqSMD13h3lNL5Ojlg985tNNHbUJ7LhEPkiOODj9UZ20jq0NZrf438J
VVzwIotUY0JXIAZagFcJm7OV97H1nSO1jZ13VwIDAQABAoIBAFPW+yNCjLaouzFe
9bm4dFmZIfZf2GIaotzmcBLGB57QfkZPwDlDF++Ztz9iy+T+otfyu7h3O4//veuP
M2sTnU4YQ8zyNq9X/NChMD3UZ+M9y5A1Lkk8R5/I4gjd+6ROikVMqupjhPNd42Ji
qaiba5loGFGBzq77wfcqece8M01cZTnCtZ5ZdFrxzWWd9EaKhXf6Mkibaf6Y4/Oi
GVvhqKK7Yv4f+xX85GnZuBv8hau6nCfiC/5zYKm8SiAoWE1TikMZGd2+bwAE1COh
qeVJyevA7XcP8z+dtqb0hBHqlm0DTyVmu/cuHAZHxYms7VvJ2isWKI4gl1MY3zD3
ODHEeHECgYEA36eVhGCAQeAP3eTtEq1dcSSsb3bEKTpZGxj6BT89HRp0qcw/dKQV
oITXMeSJpIRR879mi5FBFHlvTb0xkI96O5fXuAz/A7hSOtZpiJ4G3tAEplbPJhmB
3km3syRXqXuv8m38Zjb9FOgu7D/OSWYe8QGWM/rrDjgBfJNveKlWn/kCgYEAyf/R
heAvuFxqf77XRzjBhil1N09f9mw8yagFritNyy8Wb+SlNSHIBZ9WSKVdVxyA4GOe
A/0yAY7r9i/Y1sMnCt0kL5UEwY2xlbA+Ld/B/5MjEN4mP9g5a2goj75w7CBT/YLh
dAfNwN08wsTNl/53tovhqz1uvU+muAWQnAgURc8CgYAjqKOFHKG2XxQIi+RkkvGQ
BYncp7H05NGqKVxLk96ZkktBe0guv66XDjcFRGvRqCss0rp1zC31JrthSKXrZ4TU
lYwWUzQhkrTBnsfquU9dHQtwvex/JZf4Kga48DVt10OhQnn4jhHh0HcSwcWRHFAY
muko1nu9o55RD2y5bz5ZeQKBgFfzec/3n+9+1aQPfP52uNRogq/1cIwD7qfC7844
7qNUOkm33TL4JXZFPTVeQvjl4TtSRH/qI3bIOvczOA+yYvJ4/QN2t95qinLpjPk+
XuKftvnmL/NGeyHH9Tk5K0O0g71y2iVCLJUX/xeyxu2yD3+9AiIkGm51GtsvGRrG
7cTDAoGAIlzSgiMSMkRUpzyJYvRd5o+Bt+v+SHDni40XrfZqc4cmh8MVPdVkNMFi
a/7MiJf+tw5lRG/Oks0pNOvFIpTXi8ncxW9tgQfy2hN6LMGD7uIu/X9uMJmwvNtj
KZ1lOvb+vi3TLrQf4tfBekrXXe5tZK40QSJ7UdtY7HHrrbAXU+8=
-----END RSA PRIVATE KEY-----
)", f);
	fclose(f);

	WFHttpServer http_server(__http_process);
	EXPECT_TRUE(http_server.start("127.0.0.1", 8811) == 0) << "http server start failed";

	WFHttpServer https_server(__http_process);
	EXPECT_TRUE(https_server.start("127.0.0.1", 8822, "server.crt", "server.key") == 0) << "https server start failed";

	std::mutex mutex;
	std::condition_variable cond;
	bool done = false;
	auto cb = [](WFHttpTask *task) {
		auto state = task->get_state();

		EXPECT_EQ(state, WFT_STATE_SUCCESS);
		if (state == WFT_STATE_SUCCESS)
		{
			auto *resp = task->get_resp();
			auto code = atoi(resp->get_status_code());
			EXPECT_EQ(code, HttpStatusOK);
			protocol::HttpHeaderCursor cursor(resp);
			std::string content_type;
			EXPECT_TRUE(cursor.find("Content-Type", content_type));
			EXPECT_TRUE(content_type == "text/plain");
		}
	};

	auto *A = WFTaskFactory::create_http_task("http://127.0.0.1:8811/test", 0, RETRY_MAX, cb);
	auto *B = WFTaskFactory::create_http_task("https://127.0.0.1:8822/test", 0, RETRY_MAX, cb);
	auto& flow = *A > B;

	flow.set_callback([&mutex, &cond, &done](const SeriesWork *series) {
		mutex.lock();
		done = true;
		mutex.unlock();
		cond.notify_one();
	});

	flow.start();
	std::unique_lock<std::mutex> lock(mutex);
	while (!done)
		cond.wait(lock);

	lock.unlock();
	http_server.stop();
	https_server.stop();
}

TEST(http_unittest, EmptyReasonPhrase)
{
	http_parser_t parser;
	size_t n;
	int ret;

	/* RFC 7230 / 9112: empty reason-phrase with trailing SP + chunked body */
	const char *resp_sp =
		"HTTP/1.1 200 \r\n"
		"Transfer-Encoding: chunked\r\n"
		"\r\n"
		"5\r\nhello\r\n"
		"0\r\n\r\n";
	http_parser_init(1, &parser);
	n = strlen(resp_sp);
	ret = http_parser_append_message(resp_sp, &n, &parser);
	EXPECT_EQ(ret, 1);
	ASSERT_NE(http_parser_get_version(&parser), nullptr);
	ASSERT_NE(http_parser_get_code(&parser), nullptr);
	ASSERT_NE(http_parser_get_phrase(&parser), nullptr);
	EXPECT_STREQ(http_parser_get_version(&parser), "HTTP/1.1");
	EXPECT_STREQ(http_parser_get_code(&parser), "200");
	EXPECT_STREQ(http_parser_get_phrase(&parser), "");
	EXPECT_EQ(http_parser_chunked(&parser), 1);
	http_parser_deinit(&parser);

	/* HttpResponse end-to-end: parse chunked body & re-encode with empty phrase */
	{
		struct TestHttpResponse : public protocol::HttpResponse
		{
			using HttpResponse::append;
			using HttpMessage::encode;
		};
		TestHttpResponse resp;
		n = strlen(resp_sp);
		EXPECT_EQ(resp.append(resp_sp, &n), 1);
		ASSERT_NE(resp.get_status_code(), nullptr);
		ASSERT_NE(resp.get_reason_phrase(), nullptr);
		EXPECT_STREQ(resp.get_status_code(), "200");
		EXPECT_STREQ(resp.get_reason_phrase(), "");

		EXPECT_TRUE(resp.is_chunked());
		EXPECT_EQ(protocol::HttpUtil::decode_chunked_body(&resp), "hello");

		struct iovec vectors[32];
		int vcnt = resp.encode(vectors, 32);
		EXPECT_GT(vcnt, 0);
	}

	/* RFC 9112: empty reason-phrase without trailing SP */
	const char *resp_no_sp =
		"HTTP/1.1 200\r\n"
		"Content-Length: 2\r\n"
		"\r\n"
		"ok";
	http_parser_init(1, &parser);
	n = strlen(resp_no_sp);
	ret = http_parser_append_message(resp_no_sp, &n, &parser);
	EXPECT_EQ(ret, 1);
	EXPECT_STREQ(http_parser_get_code(&parser), "200");
	EXPECT_STREQ(http_parser_get_phrase(&parser), "");
	const void *body = nullptr;
	size_t body_len = 0;
	EXPECT_EQ(http_parser_get_body(&body, &body_len, &parser), 0);
	ASSERT_EQ(body_len, 2u);
	EXPECT_EQ(memcmp(body, "ok", 2), 0);
	http_parser_deinit(&parser);

	/* Incremental byte-by-byte parsing with trailing spaces */
	const char *resp_inc = "HTTP/1.1 204   \r\n\r\n";
	http_parser_init(1, &parser);
	ret = 0;
	for (size_t i = 0; resp_inc[i] != '\0'; i++)
	{
		n = 1;
		ret = http_parser_append_message(resp_inc + i, &n, &parser);
		if (ret != 0)
			break;
	}
	EXPECT_EQ(ret, 1);
	EXPECT_STREQ(http_parser_get_code(&parser), "204");
	EXPECT_STREQ(http_parser_get_phrase(&parser), "");
	http_parser_deinit(&parser);

	/* Normal reason-phrase still works */
	const char *resp_ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
	http_parser_init(1, &parser);
	n = strlen(resp_ok);
	ret = http_parser_append_message(resp_ok, &n, &parser);
	EXPECT_EQ(ret, 1);
	EXPECT_STREQ(http_parser_get_phrase(&parser), "OK");
	http_parser_deinit(&parser);

	/* Response missing status code must still fail */
	const char *resp_bad = "HTTP/1.1 \r\n\r\n";
	http_parser_init(1, &parser);
	n = strlen(resp_bad);
	ret = http_parser_append_message(resp_bad, &n, &parser);
	EXPECT_EQ(ret, -2);
	http_parser_deinit(&parser);

	/* Request line missing HTTP version must still fail */
	const char *req_bad = "GET / \r\n\r\n";
	http_parser_init(0, &parser);
	n = strlen(req_bad);
	ret = http_parser_append_message(req_bad, &n, &parser);
	EXPECT_EQ(ret, -2);
	http_parser_deinit(&parser);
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
>>>>>>> 79bf4a09093fabd59c8f7dd6021be2d092e3cb98
