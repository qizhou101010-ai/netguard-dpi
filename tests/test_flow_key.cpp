#include <gtest/gtest.h>

#include "netguard/flow_key.hpp"

namespace netguard {
namespace {

TEST(FlowKeyTest, SymmetricHashInvariantAcrossDirections) {
    const FlowKey client_to_server{0x0A000001U, 0xC0A8010AU, 54321, 443, 6};
    const FlowKey server_to_client{0xC0A8010AU, 0x0A000001U, 443, 54321, 6};

    EXPECT_EQ(client_to_server.canonical(), server_to_client.canonical());
    EXPECT_EQ(symmetric_flow_hash64(client_to_server),
              symmetric_flow_hash64(server_to_client));

    SymmetricFlowHash hasher;
    EXPECT_EQ(hasher(client_to_server), hasher(server_to_client));
}

TEST(FlowKeyTest, SymmetricHashEqualIpsOrdersByPort) {
    const FlowKey a{0x7F000001U, 0x7F000001U, 8080, 12345, 6};
    const FlowKey b{0x7F000001U, 0x7F000001U, 12345, 8080, 6};

    EXPECT_EQ(a.canonical(), b.canonical());
    EXPECT_EQ(symmetric_flow_hash64(a), symmetric_flow_hash64(b));
}

TEST(FlowKeyTest, ProtocolAffectsHash) {
    const FlowKey tcp_key{0x0A000001U, 0x0A000002U, 10000, 53, 6};
    const FlowKey udp_key{0x0A000001U, 0x0A000002U, 10000, 53, 17};

    EXPECT_NE(tcp_key.canonical(), udp_key.canonical());
    EXPECT_NE(symmetric_flow_hash64(tcp_key), symmetric_flow_hash64(udp_key));
}

TEST(FlowKeyTest, FormatIpv4HostOrder) {
    EXPECT_EQ(format_ipv4_host_order(0xC0A8010AU), "192.168.1.10");
    EXPECT_EQ(format_ipv4_host_order(0x0A000001U), "10.0.0.1");
}

}  // namespace
}  // namespace netguard
