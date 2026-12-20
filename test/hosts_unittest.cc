/*
  Hosts-file lookup test: resolve a name from a custom hosts file and reach
  a local HTTP server.
*/

#include <gtest/gtest.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <atomic>
#ifndef _WIN32
#include <netinet/in.h>
#include <arpa/inet.h>
#endif
#include "workflow/WFGlobal.h"
#include "workflow/WFHttpServer.h"
#include "workflow/WFTaskFactory.h"
#include "workflow/WFFacilities.h"
#include "workflow/HttpUtil.h"

static void hosts_http_process(WFHttpTask *task)
{
	task->get_resp()->append_output_body("hosts-ok");
}

static unsigned short get_port(const struct sockaddr_storage& ss)
{
	if (ss.ss_family == AF_INET)
		return ntohs(((const struct sockaddr_in *)&ss)->sin_port);
	if (ss.ss_family == AF_INET6)
		return ntohs(((const struct sockaddr_in6 *)&ss)->sin6_port);
	return 0;
}

TEST(hosts_unittest, custom_hosts_file)
{
	const char *hosts_path = "hosts_unittest_file.tmp";
	const char *hostname = "hosts-unittest.local";
	struct WFGlobalSettings settings = GLOBAL_SETTINGS_DEFAULT;
	WFHttpServer server(hosts_http_process);
	struct sockaddr_storage ss;
	socklen_t len = sizeof ss;
	unsigned short port;
	FILE *f;
	std::atomic<bool> done(false);
	WFFacilities::WaitGroup wg(1);

	remove(hosts_path);
	f = fopen(hosts_path, "w");
	ASSERT_TRUE(f != NULL);
	fprintf(f, "127.0.0.1 %s\n", hostname);
	fclose(f);

	settings.hosts_path = hosts_path;
	settings.resolv_conf_path = "";
	WORKFLOW_library_init(&settings);

	ASSERT_EQ(server.start(0), 0);
	memset(&ss, 0, sizeof ss);
	ASSERT_EQ(server.get_listen_addr((struct sockaddr *)&ss, &len), 0);
	port = get_port(ss);
	ASSERT_NE(port, 0);

	std::string url = std::string("http://") + hostname + ":" +
					  std::to_string(port) + "/";
	WFHttpTask *task = WFTaskFactory::create_http_task(url, 0, 0,
		[&](WFHttpTask *t) {
			if (t->get_state() == WFT_STATE_SUCCESS)
			{
				protocol::HttpResponse *resp = t->get_resp();

				if (strcmp(resp->get_status_code(), "200") == 0)
				{
					std::string body =
						protocol::HttpUtil::decode_chunked_body(resp);

					if (body == "hosts-ok")
						done = true;
				}
			}

			wg.done();
		});

	task->start();
	wg.wait();
	server.stop();

	EXPECT_TRUE(done.load());
	remove(hosts_path);
}
