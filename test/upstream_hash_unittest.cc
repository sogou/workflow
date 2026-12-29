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

class TestWeightedRandomPolicy : public UPSWeightedRandomPolicy
{
public:
	TestWeightedRandomPolicy() : UPSWeightedRandomPolicy(true) { }

	using UPSWeightedRandomPolicy::another_strategy;
	using UPSWeightedRandomPolicy::available_weight;
	using UPSWeightedRandomPolicy::total_weight;

	void trace(WFNSTracing& tracing, EndpointAddress *addr)
	{
		tracing.data = new TracingData{{addr}, this};
		tracing.deleter = tracing_deleter;
	}
};

TEST(upstream_hash_unittest, WeightedGroupFailover)
{
	class Policy : public TestWeightedRandomPolicy
	{
		// Force select() to call another_strategy().
		EndpointAddress *first_strategy(const ParsedURI&, WFNSTracing *) override
		{
			return this->servers.front();
		}
	} policy;
	AddressParams params = ADDRESS_PARAMS_DEFAULT;

	policy.add_server("down", &params);
	policy.disable_server("down");
	params.group_id = 1;
	params.weight = 2;
	policy.add_server("a", &params);
	EXPECT_EQ(policy.available_weight, 2);
	expect_server(policy, "a");
	params.weight = 3;
	policy.add_server("b", &params);
	EXPECT_EQ(policy.available_weight, 5);
	policy.disable_server("a");
	EXPECT_EQ(policy.available_weight, 5);
	policy.disable_server("b");
	EXPECT_EQ(policy.available_weight, 0);

	params.group_id = -1;
	params.weight = 5;
	policy.add_server("plain", &params);
	expect_server(policy, "plain");
	policy.remove_server("plain");

	params.group_id = 2;
	params.weight = 3;
	policy.add_server("other", &params);
	EXPECT_EQ(policy.available_weight, 3);
	expect_server(policy, "other");
	policy.enable_server("a");
	EXPECT_EQ(policy.available_weight, 8);
	policy.disable_server("a");
	EXPECT_EQ(policy.available_weight, 3);
	expect_server(policy, "other");
}

TEST(upstream_hash_unittest, WeightedGroupZero)
{
	TestWeightedRandomPolicy policy;
	AddressParams params = ADDRESS_PARAMS_DEFAULT;

	params.group_id = 0;
	params.server_type = 1;
	policy.add_server("backup", &params);
	EXPECT_EQ(policy.available_weight, 0);
	params.server_type = 0;
	params.weight = 4;
	policy.add_server("main", &params);
	policy.disable_server("main");
	EXPECT_EQ(policy.available_weight, 4);
	expect_server(policy, "backup");
	policy.disable_server("backup");
	EXPECT_EQ(policy.available_weight, 0);
	policy.enable_server("backup");
	EXPECT_EQ(policy.available_weight, 4);
	policy.remove_server("backup");
	EXPECT_EQ(policy.available_weight, 0);

	params.weight = 2;
	policy.add_server("new", &params);
	EXPECT_EQ(policy.available_weight, 6);
	policy.remove_server("new");
	EXPECT_EQ(policy.available_weight, 0);
	policy.enable_server("main");
	EXPECT_EQ(policy.available_weight, 4);
}

TEST(upstream_hash_unittest, WeightedGroupChanges)
{
	TestWeightedRandomPolicy policy;
	AddressParams params = ADDRESS_PARAMS_DEFAULT;

	params.group_id = 1;
	params.weight = 2;
	policy.add_server("a", &params);
	policy.add_server("b", &params);
	params.weight = 5;
	EXPECT_EQ(policy.replace_server("a", &params), 1);
	EXPECT_EQ(policy.available_weight, 7);
	policy.disable_server("a");
	policy.remove_server("a");
	EXPECT_EQ(policy.available_weight, 2);
	policy.disable_server("b");
	EXPECT_EQ(policy.available_weight, 0);
	EXPECT_EQ(policy.replace_server("b", &params), 1);
	EXPECT_EQ(policy.available_weight, 5);
	policy.add_server("b", &params);
	EXPECT_EQ(policy.remove_server("b"), 2);
	EXPECT_EQ(policy.total_weight, 0);
	EXPECT_EQ(policy.available_weight, 0);
}

TEST(upstream_hash_unittest, WeightedGroupTracing)
{
	TestWeightedRandomPolicy policy;
	AddressParams params = ADDRESS_PARAMS_DEFAULT;
	ParsedURI uri;
	WFNSTracing tracing;
	EndpointAddress *addr;

	params.group_id = 1;
	params.weight = 3;
	policy.add_server("a", &params);
	ASSERT_TRUE(policy.select(uri, &tracing, &addr));
	policy.trace(tracing, addr);

	policy.add_server("b", &params);
	policy.disable_server("b");
	params.group_id = -1;
	params.weight = 2;
	EXPECT_EQ(policy.replace_server("a", &params), 1);
	EXPECT_EQ(policy.total_weight, 5);
	EXPECT_EQ(policy.available_weight, 2);
	tracing.deleter(tracing.data);
	EXPECT_EQ(policy.available_weight, 2);
	policy.enable_server("b");
	EXPECT_EQ(policy.available_weight, 5);
}

TEST(upstream_hash_unittest, WeightedBackupTracing)
{
	TestWeightedRandomPolicy policy;
	AddressParams params = ADDRESS_PARAMS_DEFAULT;
	ParsedURI uri;
	WFNSTracing tracing;
	EndpointAddress *addr;

	params.group_id = 1;
	policy.add_server("main", &params);
	policy.disable_server("main");
	params.server_type = 1;
	policy.add_server("backup", &params);
	ASSERT_TRUE(policy.select(uri, &tracing, &addr));
	policy.trace(tracing, addr);

	// An exhausted group must not return its fused main.
	EXPECT_FALSE(policy.select(uri, &tracing, &addr));
	params.group_id = 2;
	params.server_type = 0;
	policy.add_server("other", &params);
	addr = policy.another_strategy(uri, &tracing);
	EXPECT_TRUE(addr && addr->address == "other");
	policy.remove_server("other");

	policy.remove_server("backup");
	EXPECT_EQ(policy.available_weight, 0);
	tracing.deleter(tracing.data);
	EXPECT_EQ(policy.available_weight, 0);
}

TEST(upstream_hash_unittest, VNSWRRGroupWeight)
{
	class Policy : public UPSVNSWRRPolicy
	{
	public:
		using UPSVNSWRRPolicy::available_weight;
		using UPSVNSWRRPolicy::another_strategy;
	} policy;
	AddressParams params = ADDRESS_PARAMS_DEFAULT;
	ParsedURI uri;
	WFNSTracing tracing;

	params.group_id = 0;
	params.weight = 3;
	policy.add_server("main", &params);
	EXPECT_EQ(policy.available_weight, 3);
	EXPECT_NE(policy.another_strategy(uri, &tracing), nullptr);
	policy.disable_server("main");
	EXPECT_EQ(policy.available_weight, 0);
	EXPECT_EQ(policy.another_strategy(uri, &tracing), nullptr);
	params.weight = 2;
	policy.replace_server("main", &params);
	EXPECT_EQ(policy.available_weight, 2);
	expect_server(policy, "main");
}
