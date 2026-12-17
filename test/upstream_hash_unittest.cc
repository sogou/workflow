#include <climits>
#include <gtest/gtest.h>
#include "workflow/UpstreamPolicies.h"

static unsigned int hash_at_end(const char *, const char *, const char *)
{
	return UINT_MAX;
}

static void expect_server(UPSGroupPolicy& policy, const char *expected)
{
	ParsedURI uri;
	WFNSTracing tracing;
	EndpointAddress *addr = nullptr;

	ASSERT_TRUE(policy.select(uri, &tracing, &addr));
	EXPECT_EQ(addr->address, expected);
	--addr->ref;
}

static void check_failover(UPSGroupPolicy& policy)
{
	AddressParams params = ADDRESS_PARAMS_DEFAULT;

	policy.add_server("main1", &params);
	policy.add_server("main2", &params);
	params.server_type = 1;
	policy.add_server("backup", &params);

	policy.disable_server("main1");
	expect_server(policy, "main2");
	policy.disable_server("main2");
	expect_server(policy, "backup");
	policy.enable_server("main1");
	expect_server(policy, "main1");

	policy.remove_server("backup");
}

TEST(upstream_hash_unittest, GlobalBackup)
{
	UPSConsistentHashPolicy policy(hash_at_end);

	check_failover(policy);
}

TEST(upstream_hash_unittest, ManualRetry)
{
	UPSManualPolicy policy(true,
		[](const char *, const char *, const char *) { return 0U; },
		hash_at_end);

	check_failover(policy);
}

TEST(upstream_hash_unittest, GroupBackup)
{
	UPSConsistentHashPolicy policy(hash_at_end);
	AddressParams params = ADDRESS_PARAMS_DEFAULT;
	ParsedURI uri;
	WFNSTracing tracing;
	EndpointAddress *addr = nullptr;

	params.group_id = 1;
	policy.add_server("main", &params);
	params.server_type = 1;
	policy.add_server("local", &params);
	params.group_id = 2;
	policy.add_server("other", &params);

	policy.disable_server("main");
	expect_server(policy, "local");
	policy.disable_server("local");
	EXPECT_FALSE(policy.select(uri, &tracing, &addr));

	policy.remove_server("local");
	policy.remove_server("other");
}
