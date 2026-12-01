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

// Grok A2 #3: Quiet/skewed worker still expires timed-out flows via Reader's published monotonic clock.
TEST(DpiEngineM2Test, IdleWorkerExpiresFlowsViaPublishedClock) {
    const std::string pcap_path = "/tmp/netguard_m25_idle_clock_test.pcap";
    const SipHashKey sip_key{0x12345678ULL, 0x9ABCDEF0ULL};

    // Pick two TCP flows that deterministically hash to DIFFERENT workers among 4 workers.
    const FlowKey quiet_key{0x0A010001U, 0x0A020001U, 11111, 80, 6, 4};
    const std::size_t quiet_worker = static_cast<std::size_t>(symmetric_flow_hash64(quiet_key, sip_key)) & 3U;

    uint16_t busy_port = 22222;
    while ((static_cast<std::size_t>(symmetric_flow_hash64(
                FlowKey{0x0A010002U, 0x0A020002U, busy_port, 80, 6, 4}, sip_key)) &
            3U) == quiet_worker) {
        busy_port++;
    }

    {
        pcpp::PcapFileWriterDevice writer(pcap_path, pcpp::LINKTYPE_ETHERNET);
        ASSERT_TRUE(writer.open());

        // Packet 1 at t = 1s -> goes to quiet_worker (creates 1 embryonic flow with 2s timeout).
        auto p1 = build_tcp_frame("10.1.0.1", "10.2.0.1", 11111, 80, true, false, false);
        timespec ts1{1, 0};
        p1.getRawPacket()->setPacketTimeStamp(ts1);
        ASSERT_TRUE(writer.writePacket(*p1.getRawPacket()));

        // Packets 2..20 at t = 5s -> ALL go to busy_worker; quiet_worker receives ZERO more packets!
        for (int i = 0; i < 19; ++i) {
            auto pb = build_tcp_frame("10.1.0.2", "10.2.0.2", busy_port, 80, true, false, false);
            timespec tsb{5, static_cast<long>(i) * 1'000'000L};
            pb.getRawPacket()->setPacketTimeStamp(tsb);
            ASSERT_TRUE(writer.writePacket(*pb.getRawPacket()));
        }
        writer.close();
    }

    EngineConfig cfg;
    cfg.num_workers = 4;
    cfg.slots_per_worker = 64;
    cfg.sip_key = sip_key;
    cfg.flow_config.embryonic_timeout_us = 2'000'000ULL;

    DpiEngine engine(cfg);
    EngineSummary summary;
    std::string error;
    ASSERT_TRUE(engine.run_pcap_file(pcap_path, summary, error)) << error;
    std::remove(pcap_path.c_str());

    const auto& qw = summary.workers[quiet_worker];
    EXPECT_EQ(qw.processed_packets, 1U);
    EXPECT_EQ(qw.flow_stats.active_embryonic, 0U);
    EXPECT_EQ(qw.flow_stats.expired_embryonic, 1U);
    EXPECT_EQ(qw.flow_stats.clock_regressions, 0U);
}

}  // namespace
}  // namespace netguard
