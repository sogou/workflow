/*
  HTTP/HTTPS server tests: ephemeral port startup, get_listen_addr,
  concurrent requests and TLS.
*/

#include <gtest/gtest.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <atomic>
#include <vector>
#ifndef _WIN32
#include <netinet/in.h>
#include <arpa/inet.h>
#endif
#include "workflow/WFHttpServer.h"
#include "workflow/WFTaskFactory.h"
#include "workflow/WFFacilities.h"
#include "workflow/HttpUtil.h"
#include "ssl_pem.h"

static void http_process(WFHttpTask *task)
{
	task->get_resp()->append_output_body("ok");
}

static unsigned short listen_port(const struct sockaddr_storage& ss)
{
	if (ss.ss_family == AF_INET)
		return ntohs(((const struct sockaddr_in *)&ss)->sin_port);
	if (ss.ss_family == AF_INET6)
		return ntohs(((const struct sockaddr_in6 *)&ss)->sin6_port);
	return 0;
}

static unsigned short start_server_get_port(WFHttpServer& server,
											bool use_ssl,
											const char *crt, const char *key)
{
	struct sockaddr_storage ss;
	socklen_t len = sizeof ss;
	int ret;

	if (use_ssl)
		ret = server.start("127.0.0.1", 0, crt, key);
	else
		ret = server.start(0);

	if (ret < 0)
	{
		fprintf(stderr, "server.start failed, errno=%d\n", errno);
		return 0;
	}

	memset(&ss, 0, sizeof ss);
	if (server.get_listen_addr((struct sockaddr *)&ss, &len) < 0)
	{
		fprintf(stderr, "get_listen_addr failed, errno=%d\n", errno);
		return 0;
	}

	if (listen_port(ss) == 0)
		fprintf(stderr, "listen_port=0, family=%d, len=%u\n",
				(int)ss.ss_family, (unsigned)len);

	return listen_port(ss);
}

static void test_http_requests(unsigned short port, bool use_ssl, int count)
{
	std::atomic<int> ok(0);
	WFFacilities::WaitGroup wg(count);

	for (int i = 0; i < count; i++)
	{
		std::string url = std::string(use_ssl ? "https://" : "http://") +
						  "127.0.0.1:" + std::to_string(port) + "/test";
		WFHttpTask *task = WFTaskFactory::create_http_task(url, 0, 0,
			[&](WFHttpTask *t) {
				if (t->get_state() == WFT_STATE_SUCCESS)
				{
					auto *resp = t->get_resp();

					if (strcmp(resp->get_status_code(), "200") == 0)
					{
						std::string body =
							protocol::HttpUtil::decode_chunked_body(resp);

						if (body == "ok")
							ok++;
					}
				}

				wg.done();
			});

		task->start();
	}

	wg.wait();
	EXPECT_EQ(ok.load(), count);
}

TEST(server_unittest, http_ephemeral_port_concurrent)
{
	WFHttpServer server(http_process);
	unsigned short port;

	port = start_server_get_port(server, false, NULL, NULL);
	ASSERT_NE(port, 0);
	test_http_requests(port, false, 16);
	server.stop();
}

TEST(server_unittest, https_ephemeral_port_concurrent)
{
	const char *crt = "server_unittest.crt";
	const char *key = "server_unittest.key";
	FILE *f;
	WFHttpServer server(http_process);
	unsigned short port;

	f = fopen(crt, "w");
	ASSERT_TRUE(f != NULL);
	fputs(test_cert_pem, f);
	fclose(f);
	f = fopen(key, "w");
	ASSERT_TRUE(f != NULL);
	fputs(test_key_pem, f);
	fclose(f);

	port = start_server_get_port(server, true, crt, key);
	ASSERT_NE(port, 0);
	test_http_requests(port, true, 8);
	server.stop();

	remove(crt);
	remove(key);
}

#if OPENSSL_VERSION_NUMBER >= 0x10100000L

#include <openssl/ssl.h>
int main(int argc, char *argv[])
{
	OPENSSL_init_ssl(0, 0);
	::testing::InitGoogleTest(&argc, argv);
	return RUN_ALL_TESTS();
}

#endif
