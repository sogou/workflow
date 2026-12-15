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

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <algorithm>
#include <string>
#include <vector>
#include <mutex>
#include <condition_variable>
#include <chrono>
#include <openssl/ssl.h>
#include <gtest/gtest.h>
#include "workflow/WFTaskFactory.h"
#include "workflow/WFOperator.h"
#include "workflow/WFHttpServer.h"
#include "workflow/HttpUtil.h"
#include "workflow/PackageWrapper.h"
#include "workflow/WFFacilities.h"

#define RETRY_MAX  3

static void __http_process(WFHttpTask *task)
{
	auto *req = task->get_req();
	auto *resp = task->get_resp();

	EXPECT_TRUE(strcmp(req->get_request_uri(), "/test") == 0);
	resp->add_header_pair("Content-Type", "text/plain");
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

static void __write_cert_files()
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
}

TEST(http_unittest, WFHttpTask3)
{
	__write_cert_files();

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

class PipelineClient
{
public:
	PipelineClient(unsigned short port, SSL_CTX *ssl_ctx = NULL)
	{
		struct sockaddr_in addr = { };
		struct timeval tv = { 5, 0 };

		addr.sin_family = AF_INET;
		addr.sin_port = htons(port);
		addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		this->fd = socket(AF_INET, SOCK_STREAM, 0);
		setsockopt(this->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
		this->ssl = NULL;
		this->connected = connect(this->fd, (struct sockaddr *)&addr,
								  sizeof addr) == 0;
		if (this->connected && ssl_ctx)
		{
			this->ssl = SSL_new(ssl_ctx);
			SSL_set_fd(this->ssl, this->fd);
			this->connected = SSL_connect(this->ssl) == 1;
		}
	}

	~PipelineClient()
	{
		if (this->ssl)
			SSL_free(this->ssl);

		close(this->fd);
	}

	bool ok() const { return this->connected; }

	/* Send 'piece' bytes at a time, sleeping 'gap' microseconds between. */
	bool send(const std::string& data, size_t piece = (size_t)-1,
			  unsigned int gap = 0)
	{
		size_t pos = 0;
		size_t n;
		int ret;

		while (pos < data.size())
		{
			n = std::min(piece, data.size() - pos);
			if (this->ssl)
				ret = SSL_write(this->ssl, data.data() + pos, n);
			else
				ret = ::send(this->fd, data.data() + pos, n, MSG_NOSIGNAL);

			if (ret <= 0)
				return false;

			pos += ret;
			if (gap)
				usleep(gap);
		}

		return true;
	}

	/* Return status code, 0 if the connection is closed by peer, -1 on
	 * timeout or other errors. */
	int read_response(std::string& body)
	{
		size_t len = 0;
		size_t pos;
		const char *p;
		int ret;

		while ((pos = this->buf.find("\r\n\r\n")) == std::string::npos)
		{
			ret = this->fill();
			if (ret <= 0)
				return this->buf.empty() ? ret : -1;
		}

		std::string head = this->buf.substr(0, pos);
		p = strcasestr(head.c_str(), "\r\nContent-Length:");
		if (p)
			len = strtoul(p + 17, NULL, 10);

		while (this->buf.size() < pos + 4 + len)
		{
			if (this->fill() <= 0)
				return -1;
		}

		body = this->buf.substr(pos + 4, len);
		this->buf.erase(0, pos + 4 + len);
		return atoi(head.c_str() + strlen("HTTP/1.1 "));
	}

private:
	int fill()
	{
		char tmp[65536];
		int ret;

		if (this->ssl)
		{
			ret = SSL_read(this->ssl, tmp, sizeof tmp);
			if (ret <= 0)
			{
				ret = SSL_get_error(this->ssl, ret);
				if (ret == SSL_ERROR_WANT_READ ||
					(ret == SSL_ERROR_SYSCALL && errno == EAGAIN))
					return -1;

				return 0;
			}
		}
		else
		{
			ret = recv(this->fd, tmp, sizeof tmp, 0);
			if (ret <= 0)
				return ret == 0 || errno == ECONNRESET ? 0 : -1;
		}

		this->buf.append(tmp, ret);
		return 1;
	}

private:
	int fd;
	SSL *ssl;
	bool connected;
	std::string buf;
};

/* URI: /<id>?delay=<ms>&size=<bytes>. Reply the URI and the request body,
 * padded to 'size' bytes, after 'delay' milliseconds. With 'lenonly' in the
 * URI, reply the size of the request body instead of the body. */
static void __pipeline_process(WFHttpTask *task)
{
	std::string body = task->get_req()->get_request_uri();
	const void *req_body;
	size_t req_size;
	unsigned int delay = 0;
	size_t size = 0;
	const char *p;

	if ((p = strstr(body.c_str(), "delay=")) != NULL)
		delay = atoi(p + 6);

	if ((p = strstr(body.c_str(), "size=")) != NULL)
		size = atoi(p + 5);

	if (task->get_req()->get_parsed_body(&req_body, &req_size) && req_size > 0)
	{
		if (strstr(body.c_str(), "lenonly"))
			body.append("|").append(std::to_string(req_size));
		else
			body.append("|").append((const char *)req_body, req_size);
	}

	if (body.size() < size)
		body.resize(size, 'x');

	task->get_resp()->append_output_body(body);
	if (delay)
	{
		series_of(task)->push_back(
			WFTaskFactory::create_timer_task(0, delay * 1000000L, nullptr));
	}
}

static std::string __pipeline_request(const std::string& uri,
									  const char *headers = "")
{
	return "GET " + uri + " HTTP/1.1\r\nHost: 127.0.0.1\r\n" + headers + "\r\n";
}

static void __pipeline_check(PipelineClient& client,
							 const std::vector<std::string>& uris)
{
	std::string body;

	for (const std::string& uri : uris)
	{
		EXPECT_EQ(client.read_response(body), 200) << uri;
		EXPECT_EQ(body.compare(0, uri.size(), uri), 0) << uri;
	}
}

static void __pipeline_batch(unsigned short port, SSL_CTX *ssl_ctx)
{
	std::vector<std::string> uris;
	std::string reqs;
	std::string uri;

	for (int i = 0; i < 20; i++)
	{
		uri = "/" + std::to_string(i) + "?";
		if (i % 3 == 0)
			uri += "delay=10&";

		if (i % 5 == 0)
			uri += "size=1000000";

		uris.push_back(uri);
		reqs += __pipeline_request(uri);
	}

	PipelineClient client(port, ssl_ctx);
	ASSERT_TRUE(client.ok());
	EXPECT_TRUE(client.send(reqs));
	__pipeline_check(client, uris);

	/* The connection is still alive. */
	EXPECT_TRUE(client.send(__pipeline_request("/last")));
	__pipeline_check(client, { "/last" });
}

TEST(http_unittest, Pipelining1)
{
	struct WFServerParams params = HTTP_SERVER_PARAMS_DEFAULT;
	params.pipeline_size_limit = 1024 * 1024;
	WFHttpServer server(&params, __pipeline_process);
	ASSERT_EQ(server.start("127.0.0.1", 8831), 0);

	__pipeline_batch(8831, NULL);
	server.stop();
}

TEST(http_unittest, Pipelining2)
{
	struct WFServerParams params = HTTP_SERVER_PARAMS_DEFAULT;
	params.pipeline_size_limit = 1024 * 1024;
	WFHttpServer server(&params, __pipeline_process);
	ASSERT_EQ(server.start("127.0.0.1", 8832), 0);

	{
		std::vector<std::string> uris;
		std::string reqs;
		std::string uri;

		for (int i = 0; i < 8; i++)
		{
			uri = "/" + std::to_string(i) + (i % 2 ? "?delay=5" : "");
			uris.push_back(uri);
			reqs += __pipeline_request(uri);
		}

		/* Send byte by byte. */
		PipelineClient client(8832);
		ASSERT_TRUE(client.ok());
		EXPECT_TRUE(client.send(reqs, 1, 100));
		__pipeline_check(client, uris);

		/* Send 7 bytes at a time. */
		EXPECT_TRUE(client.send(reqs, 7, 300));
		__pipeline_check(client, uris);

		/* Send requests one by one with random gaps. */
		uris.clear();
		for (int i = 0; i < 1000; i++)
		{
			uri = "/" + std::to_string(i) + (i % 100 ? "" : "?delay=5");
			uris.push_back(uri);
			EXPECT_TRUE(client.send(__pipeline_request(uri), (size_t)-1,
									rand() % 50));
		}

		__pipeline_check(client, uris);
	}

	server.stop();
}

TEST(http_unittest, Pipelining3)
{
	struct WFServerParams params = HTTP_SERVER_PARAMS_DEFAULT;
	params.pipeline_size_limit = 1024 * 1024;
	WFHttpServer server(&params, __pipeline_process);
	ASSERT_EQ(server.start("127.0.0.1", 8833), 0);

	{
		std::string reqs;
		std::string body;

		/* Requests after 'Connection: close' are dropped. */
		reqs += __pipeline_request("/0");
		reqs += __pipeline_request("/1?delay=10");
		reqs += __pipeline_request("/2?delay=10", "Connection: close\r\n");
		reqs += __pipeline_request("/3");
		reqs += __pipeline_request("/4");

		PipelineClient client(8833);
		ASSERT_TRUE(client.ok());
		EXPECT_TRUE(client.send(reqs));
		__pipeline_check(client, { "/0", "/1", "/2" });
		EXPECT_EQ(client.read_response(body), 0);
	}

	{
		std::string req;
		std::string body;

		/* Expect: 100-continue in a stashed request. */
		req = "POST /1 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\n"
			  "Expect: 100-continue\r\n\r\n";

		PipelineClient client(8833);
		ASSERT_TRUE(client.ok());
		EXPECT_TRUE(client.send(__pipeline_request("/0?delay=50") + req));
		__pipeline_check(client, { "/0" });
		EXPECT_EQ(client.read_response(body), 100);
		EXPECT_TRUE(client.send("hello"));
		__pipeline_check(client, { "/1|hello" });
	}

	{
		std::string body;

		/* Bad request in stashed data. */
		PipelineClient client(8833);
		ASSERT_TRUE(client.ok());
		EXPECT_TRUE(client.send(__pipeline_request("/0?delay=10") +
								"GARBAGE\r\n\r\n"));
		__pipeline_check(client, { "/0" });
		EXPECT_EQ(client.read_response(body), 400);
		EXPECT_EQ(client.read_response(body), 0);
	}

	server.stop();
}

TEST(http_unittest, Pipelining4)
{
	struct WFServerParams params = HTTP_SERVER_PARAMS_DEFAULT;
	params.pipeline_size_limit = 1024;
	WFHttpServer server(&params, __pipeline_process);
	ASSERT_EQ(server.start("127.0.0.1", 8834), 0);

	WFHttpServer server0(__pipeline_process);
	ASSERT_EQ(server0.start("127.0.0.1", 8835), 0);

	{
		std::string reqs = __pipeline_request("/0?delay=50");
		std::string body;

		for (int i = 1; i < 50; i++)
			reqs += __pipeline_request("/" + std::to_string(i));

		/* Exceeding pipeline size limit. */
		PipelineClient client(8834);
		ASSERT_TRUE(client.ok());
		EXPECT_TRUE(client.send(reqs));
		EXPECT_EQ(client.read_response(body), 0);

		/* Pipelining disabled. */
		PipelineClient client0(8835);
		ASSERT_TRUE(client0.ok());
		EXPECT_TRUE(client0.send(__pipeline_request("/0?delay=50") +
								 __pipeline_request("/1")));
		EXPECT_EQ(client0.read_response(body), 0);
	}

	server.stop();
	server0.stop();
}

TEST(http_unittest, Pipelining5)
{
	__write_cert_files();

	struct WFServerParams params = HTTP_SERVER_PARAMS_DEFAULT;
	params.pipeline_size_limit = 1024 * 1024;
	WFHttpServer server(&params, __pipeline_process);
	ASSERT_EQ(server.start("127.0.0.1", 8836, "server.crt", "server.key"), 0);

	SSL_CTX *ssl_ctx = SSL_CTX_new(SSLv23_client_method());
	ASSERT_TRUE(ssl_ctx != NULL);
	__pipeline_batch(8836, ssl_ctx);
	SSL_CTX_free(ssl_ctx);
	server.stop();
}

/* Send all requests in one message, and receive all responses in one. */
class PipelineRequest : public protocol::PackageWrapper
{
public:
	void add(const std::string& uri, const std::string& body)
	{
		this->reqs.emplace_back();
		protocol::HttpRequest& req = this->reqs.back();

		req.set_method(body.empty() ? HttpMethodGet : HttpMethodPost);
		req.set_request_uri(uri);
		req.set_http_version("HTTP/1.1");
		req.add_header_pair("Host", "127.0.0.1");
		if (!body.empty())
		{
			req.add_header_pair("Content-Length", std::to_string(body.size()));
			req.append_output_body(body);
		}
	}

	size_t size() const { return this->reqs.size(); }

protected:
	virtual int encode(struct iovec vectors[], int max)
	{
		if (this->reqs.empty())
			return 0;

		this->index = 0;
		this->set_message(&this->reqs[0]);
		return this->PackageWrapper::encode(vectors, max);
	}

private:
	virtual protocol::ProtocolMessage *next_out(protocol::ProtocolMessage *msg)
	{
		if (++this->index < this->reqs.size())
			return &this->reqs[this->index];

		return NULL;
	}

private:
	std::vector<protocol::HttpRequest> reqs;
	size_t index;

public:
	PipelineRequest() : PackageWrapper(NULL) { }
};

class PipelineResponse : public protocol::PackageWrapper
{
public:
	void expect(size_t n)
	{
		this->resps.clear();
		this->resps.resize(n);
		this->index = 0;
		this->set_message(n > 0 ? &this->resps[0] : NULL);
	}

	/* Number of responses received completely. */
	size_t received() const { return this->index; }
	protocol::HttpResponse *get(size_t i) { return &this->resps[i]; }

private:
	virtual protocol::ProtocolMessage *next_in(protocol::ProtocolMessage *msg)
	{
		if (++this->index < this->resps.size())
			return &this->resps[this->index];

		return NULL;
	}

private:
	std::vector<protocol::HttpResponse> resps;
	size_t index;

public:
	PipelineResponse() : PackageWrapper(NULL) { this->index = 0; }
};

using WFPipelineTask = WFNetworkTask<PipelineRequest, PipelineResponse>;

static void __pipeline_wrapper_req(int i, std::string& uri, std::string& body)
{
	uri = "/" + std::to_string(i) + "?";
	if (i % 7 == 0)
		uri += "delay=5&";

	if (i % 10 == 3)
		uri += "size=200000";

	body.clear();
	if (i % 4 == 1)
		body = "body" + std::to_string(i);
}

static void __pipeline_wrapper_check(WFPipelineTask *task)
{
	PipelineResponse *resp = task->get_resp();
	size_t n = task->get_req()->size();
	std::string uri;
	std::string body;
	std::string expected;
	const void *data;
	size_t size;

	EXPECT_EQ(task->get_state(), WFT_STATE_SUCCESS) << task->get_error();
	EXPECT_EQ(resp->received(), n);
	for (size_t i = 0; i < resp->received(); i++)
	{
		__pipeline_wrapper_req(i, uri, body);
		expected = uri;
		if (!body.empty())
			expected += "|" + body;

		EXPECT_STREQ(resp->get(i)->get_status_code(), "200") << uri;
		ASSERT_TRUE(resp->get(i)->get_parsed_body(&data, &size)) << uri;
		EXPECT_EQ(std::string((const char *)data, size).compare(0, expected.size(),
																 expected), 0) << uri;
		if (i % 10 == 3)
		{
			EXPECT_EQ(size, 200000u) << uri;
		}
	}
}

/* Start 'ntasks' connections concurrently, each sending 'nreqs' pipelined
 * requests in a single message. */
static void __pipeline_wrapper_run(enum TransportType type, unsigned short port,
								   int ntasks, int nreqs,
								   std::function<void (WFPipelineTask *)> cb,
								   std::function<void (int, std::string&,
													   std::string&)> gen =
								   __pipeline_wrapper_req)
{
	using factory = WFNetworkTaskFactory<PipelineRequest, PipelineResponse>;
	WFFacilities::WaitGroup wg(1);
	ParallelWork *pwork;
	WFPipelineTask *task;
	std::string uri;
	std::string body;

	pwork = Workflow::create_parallel_work([&wg](const ParallelWork *) {
		wg.done();
	});

	for (int t = 0; t < ntasks; t++)
	{
		task = factory::create_client_task(type, "127.0.0.1", port, 0, cb);
		for (int i = 0; i < nreqs; i++)
		{
			gen(i, uri, body);
			task->get_req()->add(uri, body);
		}

		task->get_resp()->expect(nreqs);
		pwork->add_series(Workflow::create_series_work(task, nullptr));
	}

	pwork->start();
	wg.wait();
}

TEST(http_unittest, PipeliningPackageWrapper)
{
	__write_cert_files();

	struct WFServerParams params = HTTP_SERVER_PARAMS_DEFAULT;
	params.pipeline_size_limit = 1024 * 1024;
	WFHttpServer server(&params, __pipeline_process);
	ASSERT_EQ(server.start("127.0.0.1", 8837), 0);

	WFHttpServer ssl_server(&params, __pipeline_process);
	ASSERT_EQ(ssl_server.start("127.0.0.1", 8838, "server.crt", "server.key"), 0);

	WFHttpServer server0(__pipeline_process);
	ASSERT_EQ(server0.start("127.0.0.1", 8839), 0);

	__pipeline_wrapper_run(TT_TCP, 8837, 8, 100, __pipeline_wrapper_check);
	__pipeline_wrapper_run(TT_TCP_SSL, 8838, 8, 100, __pipeline_wrapper_check);

	/* Pipelining disabled. The connection is closed by server. */
	__pipeline_wrapper_run(TT_TCP, 8839, 1, 10, [](WFPipelineTask *task) {
		EXPECT_NE(task->get_state(), WFT_STATE_SUCCESS);
		EXPECT_LT(task->get_resp()->received(), 10u);
	});

	server.stop();
	ssl_server.stop();
	server0.stop();
}

/* With a small receive buffer of the server, clients' writing of large
 * pipelined requests is partial and continued asynchronously. */
class SmallRcvbufHttpServer : public WFHttpServer
{
public:
	SmallRcvbufHttpServer(const struct WFServerParams *params) :
		WFHttpServer(params, ::__pipeline_process)
	{
	}

protected:
	virtual int create_listen_fd()
	{
		int fd = WFHttpServer::create_listen_fd();
		int size = 4096;

		if (fd >= 0)
			setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);

		return fd;
	}
};

static void __pipeline_partial_req(int i, std::string& uri, std::string& body)
{
	uri = "/" + std::to_string(i) + "?lenonly";
	if (i % 7 == 0)
		uri += "&delay=5";

	body.assign(65536, 'a' + i % 26);
}

static void __pipeline_partial_check(WFPipelineTask *task)
{
	PipelineResponse *resp = task->get_resp();
	size_t n = task->get_req()->size();
	std::string uri;
	std::string body;
	const void *data;
	size_t size;

	EXPECT_EQ(task->get_state(), WFT_STATE_SUCCESS) << task->get_error();
	EXPECT_EQ(resp->received(), n);
	for (size_t i = 0; i < resp->received(); i++)
	{
		__pipeline_partial_req(i, uri, body);
		EXPECT_STREQ(resp->get(i)->get_status_code(), "200") << uri;
		ASSERT_TRUE(resp->get(i)->get_parsed_body(&data, &size)) << uri;
		EXPECT_EQ(std::string((const char *)data, size), uri + "|65536");
	}
}

TEST(http_unittest, PipeliningPartialWrite)
{
	__write_cert_files();

	struct WFServerParams params = HTTP_SERVER_PARAMS_DEFAULT;
	params.pipeline_size_limit = 16 * 1024 * 1024;
	SmallRcvbufHttpServer server(&params);
	ASSERT_EQ(server.start("127.0.0.1", 8841), 0);

	SmallRcvbufHttpServer ssl_server(&params);
	ASSERT_EQ(ssl_server.start("127.0.0.1", 8842, "server.crt", "server.key"), 0);

	/* 100 requests of 64KB in one message on each connection. */
	__pipeline_wrapper_run(TT_TCP, 8841, 4, 100, __pipeline_partial_check,
						   __pipeline_partial_req);
	__pipeline_wrapper_run(TT_TCP_SSL, 8842, 4, 100, __pipeline_partial_check,
						   __pipeline_partial_req);

	server.stop();
	ssl_server.stop();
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
