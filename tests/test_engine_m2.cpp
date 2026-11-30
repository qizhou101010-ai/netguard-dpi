#include <cstdio>
#include <string>

#include <gtest/gtest.h>

#include <EthLayer.h>
#include <IPv4Layer.h>
#include <MacAddress.h>
#include <Packet.h>
#include <PcapFileDevice.h>
#include <TcpLayer.h>
#include <VlanLayer.h>

#include "netguard/engine.hpp"

namespace netguard {
namespace {

pcpp::Packet build_tcp_frame(const std::string& src_ip,
                             const std::string& dst_ip,
                             uint16_t src_port,
                             uint16_t dst_port,
                             bool syn,
                             bool ack,
                             bool add_qinq) {
    pcpp::Packet pkt(128);
    auto* eth = new pcpp::EthLayer(pcpp::MacAddress("00:11:22:33:44:55"),
                                   pcpp::MacAddress("66:77:88:99:aa:bb"));
    pkt.addLayer(eth, true);
    if (add_qinq) {
        pkt.addLayer(new pcpp::VlanLayer(100, false, 0, PCPP_ETHERTYPE_VLAN), true);
        pkt.addLayer(new pcpp::VlanLayer(200, false, 0, PCPP_ETHERTYPE_IP), true);
    }
    auto* ip = new pcpp::IPv4Layer(pcpp::IPv4Address(src_ip), pcpp::IPv4Address(dst_ip));
    ip->getIPv4Header()->timeToLive = 64;
    pkt.addLayer(ip, true);

    auto* tcp = new pcpp::TcpLayer(src_port, dst_port);
    tcp->getTcpHeader()->synFlag = syn ? 1 : 0;
    tcp->getTcpHeader()->ackFlag = ack ? 1 : 0;
    pkt.addLayer(tcp, true);
    pkt.computeCalculateFields();
    return pkt;
}

TEST(DpiEngineM2Test, MultiWorkerSymmetricDispatchAndFastReaderBackpressureUnderTSan) {
    const std::string pcap_path = "/tmp/netguard_m2_engine_test.pcap";

    {
        pcpp::PcapFileWriterDevice writer(pcap_path, pcpp::LINKTYPE_ETHERNET);
        ASSERT_TRUE(writer.open());

        // 200 bidirectional TCP handshakes where forward carries QinQ VLAN tags and reverse is untagged.
        for (uint16_t i = 0; i < 200; ++i) {
            const uint16_t sport = static_cast<uint16_t>(20000 + i);
            auto syn = build_tcp_frame("10.10.1.5", "10.20.2.8", sport, 443, true, false, true);
            auto synack = build_tcp_frame("10.20.2.8", "10.10.1.5", 443, sport, true, true, false);
            ASSERT_TRUE(writer.writePacket(*syn.getRawPacket()));
            ASSERT_TRUE(writer.writePacket(*synack.getRawPacket()));
        }
        writer.close();
    }

    // Run 1: generous pool -> zero drops, all 200 flows promoted across 4 workers symmetrically.
    {
        EngineConfig cfg;
        cfg.num_workers = 4;
        cfg.slots_per_worker = 256;
        cfg.sip_key = SipHashKey{0xCAFEBABEULL, 0xDEADBEEFULL};

        DpiEngine engine(cfg);
        EngineSummary summary;
        std::string error;
        ASSERT_TRUE(engine.run_pcap_file(pcap_path, summary, error)) << error;

        EXPECT_EQ(summary.total_read_packets, 400U);
        EXPECT_EQ(summary.total_dispatched, 400U);
        EXPECT_EQ(summary.total_processed, 400U);
        EXPECT_EQ(summary.total_dropped, 0U);

        uint64_t total_promoted = 0;
        for (const auto& w : summary.workers) {
            EXPECT_EQ(w.slots_returned, cfg.slots_per_worker);
            total_promoted += w.flow_stats.promoted_to_established;
        }
        // Every SYN (QinQ tagged) + SYN-ACK (untagged) hit the exact same worker!
        EXPECT_EQ(total_promoted, 200U);
    }

    // Run 2: deliberately tiny pool + slower worker -> exercises non-blocking drop & TSan safety.
    {
        EngineConfig cfg;
        cfg.num_workers = 4;
        cfg.slots_per_worker = 4;
        cfg.artificial_worker_delay_us = 200;
        cfg.sip_key = SipHashKey{0xCAFEBABEULL, 0xDEADBEEFULL};

        DpiEngine engine(cfg);
        EngineSummary summary;
        std::string error;
        ASSERT_TRUE(engine.run_pcap_file(pcap_path, summary, error)) << error;

        EXPECT_EQ(summary.total_read_packets, 400U);
        EXPECT_EQ(summary.total_processed + summary.total_dropped, 400U);
        for (const auto& w : summary.workers) {
            EXPECT_EQ(w.slots_returned, cfg.slots_per_worker);
        }
    }

    std::remove(pcap_path.c_str());
}

}  // namespace
}  // namespace netguard
