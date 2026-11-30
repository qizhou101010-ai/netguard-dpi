#include <cstdio>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include <EthLayer.h>
#include <IPv4Layer.h>
#include <MacAddress.h>
#include <Packet.h>
#include <PayloadLayer.h>
#include <PcapFileDevice.h>
#include <TcpLayer.h>
#include <UdpLayer.h>
#include <VlanLayer.h>

#include "netguard/pcap_reader.hpp"

namespace netguard {
namespace {

pcpp::Packet make_tcp_packet(const std::string& src_ip,
                             const std::string& dst_ip,
                             uint16_t src_port,
                             uint16_t dst_port,
                             bool syn,
                             bool ack,
                             bool rst,
                             uint16_t vlan_id = 0) {
    pcpp::Packet pkt(128);
    auto* eth = new pcpp::EthLayer(pcpp::MacAddress("00:11:22:33:44:55"),
                                   pcpp::MacAddress("66:77:88:99:aa:bb"));
    pkt.addLayer(eth, true);
    if (vlan_id != 0) {
        auto* vlan = new pcpp::VlanLayer(vlan_id, false, 0, PCPP_ETHERTYPE_IP);
        pkt.addLayer(vlan, true);
    }
    auto* ip = new pcpp::IPv4Layer(pcpp::IPv4Address(src_ip), pcpp::IPv4Address(dst_ip));
    ip->getIPv4Header()->timeToLive = 64;
    pkt.addLayer(ip, true);

    auto* tcp = new pcpp::TcpLayer(src_port, dst_port);
    tcp->getTcpHeader()->synFlag = syn ? 1 : 0;
    tcp->getTcpHeader()->ackFlag = ack ? 1 : 0;
    tcp->getTcpHeader()->rstFlag = rst ? 1 : 0;
    pkt.addLayer(tcp, true);
    pkt.computeCalculateFields();
    return pkt;
}

pcpp::Packet make_udp_packet(const std::string& src_ip,
                             const std::string& dst_ip,
                             uint16_t src_port,
                             uint16_t dst_port,
                             const std::string& payload) {
    pcpp::Packet pkt(128);
    auto* eth = new pcpp::EthLayer(pcpp::MacAddress("00:11:22:33:44:55"),
                                   pcpp::MacAddress("66:77:88:99:aa:bb"));
    auto* ip = new pcpp::IPv4Layer(pcpp::IPv4Address(src_ip), pcpp::IPv4Address(dst_ip));
    ip->getIPv4Header()->timeToLive = 64;
    auto* udp = new pcpp::UdpLayer(src_port, dst_port);
    auto* data = new pcpp::PayloadLayer(
        reinterpret_cast<const uint8_t*>(payload.data()), payload.size());

    pkt.addLayer(eth, true);
    pkt.addLayer(ip, true);
    pkt.addLayer(udp, true);
    pkt.addLayer(data, true);
    pkt.computeCalculateFields();
    return pkt;
}

TEST(PcapReaderTest, ReadsSyntheticPcapWithBidirectionalTcpVlanAndUdp) {
    const std::string path = "/tmp/netguard_m1_test.pcap";

    {
        pcpp::PcapFileWriterDevice writer(path, pcpp::LINKTYPE_ETHERNET);
        ASSERT_TRUE(writer.open());

        auto syn_pkt = make_tcp_packet("10.0.1.10", "10.0.2.20", 40001, 443, true, false, false, 100);
        auto synack_pkt = make_tcp_packet("10.0.2.20", "10.0.1.10", 443, 40001, true, true, false, 100);
        auto rst_pkt = make_tcp_packet("10.0.1.10", "10.0.2.20", 40001, 443, false, false, true, 0);
        auto udp_pkt = make_udp_packet("10.0.1.10", "8.8.8.8", 53000, 53, "dns-probe");

        ASSERT_TRUE(writer.writePacket(*syn_pkt.getRawPacket()));
        ASSERT_TRUE(writer.writePacket(*synack_pkt.getRawPacket()));
        ASSERT_TRUE(writer.writePacket(*rst_pkt.getRawPacket()));
        ASSERT_TRUE(writer.writePacket(*udp_pkt.getRawPacket()));
        writer.close();
    }

    PcapFileSource source(path);
    std::string error;
    ASSERT_TRUE(source.open(error)) << error;

    ParseStats stats;
    std::vector<PacketView> views;
    const uint64_t count = source.run(
        [&](const PacketView& view) { views.push_back(view); },
        stats);
    source.close();
    std::remove(path.c_str());

    ASSERT_EQ(count, 4U);
    EXPECT_EQ(stats.total_packets, 4U);
    EXPECT_EQ(stats.ipv4_packets, 4U);
    EXPECT_EQ(stats.vlan_packets, 2U);
    EXPECT_EQ(stats.tcp_packets, 3U);
    EXPECT_EQ(stats.tcp_syn_only_packets, 1U);
    EXPECT_EQ(stats.tcp_rst_packets, 1U);
    EXPECT_EQ(stats.udp_packets, 1U);
    EXPECT_EQ(stats.malformed_packets, 0U);

    // Bidirectional TCP packets (SYN and SYN-ACK) must share identical symmetric hash.
    EXPECT_TRUE(views[0].has_vlan);
    EXPECT_EQ(views[0].vlan_id, 100U);
    EXPECT_TRUE(views[0].tcp_flags.is_syn_only());
    EXPECT_EQ(views[0].sym_hash, views[1].sym_hash);
    EXPECT_EQ(views[0].sym_hash, views[2].sym_hash);

    EXPECT_EQ(views[3].l4_proto, L4Protocol::UDP);
    EXPECT_EQ(views[3].flow.dst_port, 53U);
    EXPECT_EQ(views[3].payload_len, 9U);
}

TEST(PcapReaderTest, FailsCleanlyOnMissingFile) {
    PcapFileSource source("/tmp/definitely_missing_netguard_file.pcap");
    std::string error;
    EXPECT_FALSE(source.open(error));
    EXPECT_FALSE(error.empty());
}

}  // namespace
}  // namespace netguard
