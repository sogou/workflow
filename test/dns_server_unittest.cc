/*
  UDP DNS server/client test: local WFDnsServer answers A queries from a
  local WFDnsClient.
*/

#include <gtest/gtest.h>
#include <string.h>
#include <string>
#include <atomic>
#include <stdio.h>
#ifndef _WIN32
#include <netinet/in.h>
#include <arpa/inet.h>
#endif
#include "workflow/WFDnsServer.h"
#include "workflow/WFDnsClient.h"
#include "workflow/WFFacilities.h"

static std::atomic<int> g_query_count(0);

static void dns_process(WFDnsTask *task)
{
	protocol::DnsRequest *req = task->get_req();
	protocol::DnsResponse *resp = task->get_resp();

	g_query_count++;
	resp->set_rcode(DNS_RCODE_NO_ERROR);
	resp->set_aa(1);
	if (req->get_question_type() == DNS_TYPE_A)
	{
		struct in_addr addr;

		inet_pton(AF_INET, "127.0.0.1", &addr);
		resp->add_a_record(DNS_ANSWER_SECTION,
						   req->get_question_name().c_str(),
						   DNS_CLASS_IN, 60, &addr);
	}
	else
	{
		resp->set_rcode(DNS_RCODE_NOT_IMPLEMENTED);
	}
}

static unsigned short dns_listen_port(const struct sockaddr_storage& ss)
{
	if (ss.ss_family == AF_INET)
		return ntohs(((const struct sockaddr_in *)&ss)->sin_port);
	if (ss.ss_family == AF_INET6)
		return ntohs(((const struct sockaddr_in6 *)&ss)->sin6_port);
	return 0;
}

TEST(dns_server_unittest, udp_query)
{
	WFDnsServer server(dns_process);
	struct sockaddr_storage ss;
	socklen_t len = sizeof ss;
	unsigned short port;
	WFDnsClient client;
	const int count = 4;
	std::atomic<int> ok(0);
	WFFacilities::WaitGroup wg(count);

	ASSERT_EQ(server.start(0), 0);
	memset(&ss, 0, sizeof ss);
	ASSERT_EQ(server.get_listen_addr((struct sockaddr *)&ss, &len), 0);
	port = dns_listen_port(ss);
	ASSERT_NE(port, 0);

	std::string url = "dns://127.0.0.1:" + std::to_string(port);
	ASSERT_GE(client.init(url, "", 1, 1, false), 0);

	for (int i = 0; i < count; i++)
	{
		unsigned short req_id = (unsigned short)(0x1234 + i);
		WFDnsTask *task = client.create_dns_task("www.example.test",
			[&, req_id](WFDnsTask *t) {
				if (t->get_state() == WFT_STATE_SUCCESS)
				{
					protocol::DnsResponse *resp = t->get_resp();

					if (resp->get_id() == req_id &&
						resp->get_rcode() == DNS_RCODE_NO_ERROR &&
						resp->get_ancount() > 0)
					{
						ok++;
					}
				}

				wg.done();
			});

		task->get_req()->set_id(req_id);
		task->start();
	}

	wg.wait();
	client.deinit();
	server.stop();

	EXPECT_EQ(g_query_count.load(), count);
	EXPECT_EQ(ok.load(), count);
}
