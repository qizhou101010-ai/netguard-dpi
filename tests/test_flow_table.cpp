#include <gtest/gtest.h>

#include "netguard/flow_table.hpp"

namespace netguard {
namespace {

PacketSlot make_tcp_slot(uint32_t src_ip,
                         uint32_t dst_ip,
                         uint16_t src_port,
                         uint16_t dst_port,
                         uint64_t ts_us,
                         bool syn,
                         bool ack,
                         bool fin = false,
                         bool rst = false) {
    PacketSlot s{};
    s.timestamp_us = ts_us;
    s.wirelen = 64;
    s.caplen = 64;
    s.is_ipv4 = 1;
    s.l4_proto = static_cast<uint8_t>(L4Protocol::TCP);
    s.flow = FlowKey{src_ip, dst_ip, src_port, dst_port, 6, 4};
    s.tcp_flags.syn = syn ? 1 : 0;
    s.tcp_flags.ack = ack ? 1 : 0;
    s.tcp_flags.fin = fin ? 1 : 0;
    s.tcp_flags.rst = rst ? 1 : 0;
    return s;
}

TEST(FlowTableTest, SynFloodNeverEvictsEstablishedAndEnforcesSlash24Cap) {
    FlowTableConfig cfg;
    cfg.max_embryonic_flows = 8;
    cfg.max_established_flows = 4;
    cfg.max_embryonic_per_slash24 = 3;
    cfg.embryonic_timeout_us = 2'000'000ULL;
    cfg.established_timeout_us = 30'000'000ULL;

    FlowTable table(cfg, SipHashKey{0x1111ULL, 0x2222ULL});

    // Establish 4 long-lived TCP flows (filling established pool).
    for (uint16_t p = 1000; p < 1004; ++p) {
        auto syn = make_tcp_slot(0x0A010001U, 0x0A020001U, p, 443, 1'000'000ULL, true, false);
        auto ack = make_tcp_slot(0x0A020001U, 0x0A010001U, 443, p, 1'010'000ULL, true, true);
        ASSERT_NE(table.on_packet(syn), nullptr);
        FlowEntry* est = table.on_packet(ack);
        ASSERT_NE(est, nullptr);
        EXPECT_EQ(est->state, FlowState::Established);
    }
    EXPECT_EQ(table.stats().active_established, 4U);
    EXPECT_EQ(table.stats().active_embryonic, 0U);

    // Attack 1: 10 SYNs from same /24 (192.168.50.x) -> only 3 admitted, 7 dropped by /24 cap.
    for (uint32_t host = 1; host <= 10; ++host) {
        auto syn = make_tcp_slot(0xC0A83200U | host, 0x0A020001U, 50000 + host, 80,
                                 1'500'000ULL, true, false);
        table.on_packet(syn);
    }
    EXPECT_EQ(table.stats().active_embryonic, 3U);
    EXPECT_EQ(table.stats().dropped_embryonic_slash24_cap, 7U);

    // Attack 2: 20 SYNs from distinct /24 subnets -> remaining 5 embryonic slots filled, 15 dropped by pool cap.
    for (uint32_t net = 1; net <= 20; ++net) {
        const uint32_t src_ip = (172U << 24) | (16U << 16) | (net << 8) | 1U;
        auto syn = make_tcp_slot(src_ip, 0x0A020001U, 60000, 80, 1'600'000ULL, true, false);
        table.on_packet(syn);
    }
    EXPECT_EQ(table.stats().active_embryonic, 8U);
    EXPECT_EQ(table.stats().dropped_embryonic_pool_full, 15U);

    // CRITICAL INVARIANT: all 4 ESTABLISHED flows survive untouched.
    EXPECT_EQ(table.stats().active_established, 4U);
    for (uint16_t p = 1000; p < 1004; ++p) {
        FlowEntry* e = table.find(FlowKey{0x0A010001U, 0x0A020001U, p, 443, 6, 4});
        ASSERT_NE(e, nullptr);
        EXPECT_EQ(e->state, FlowState::Established);
    }

    // Advance injected clock by 3s -> all 8 embryonic flows expire, established remain active.
    table.advance_clock(4'600'000ULL);
    EXPECT_EQ(table.stats().active_embryonic, 0U);
    EXPECT_EQ(table.stats().expired_embryonic, 8U);
    EXPECT_EQ(table.embryonic_pool_free(), 8U);
    EXPECT_EQ(table.stats().active_established, 4U);
}

TEST(FlowTableTest, ClockRegressionIsClampedAndCounted) {
    FlowTableConfig cfg;
    cfg.embryonic_timeout_us = 2'000'000ULL;
    FlowTable table(cfg, SipHashKey{1ULL, 2ULL});

    auto syn1 = make_tcp_slot(0x0A000001U, 0x0A000002U, 1111, 80, 10'000'000ULL, true, false);
    ASSERT_NE(table.on_packet(syn1), nullptr);
    EXPECT_EQ(table.current_now_us(), 10'000'000ULL);

    // Backward timestamp (-50ms) must clamp to 10s, not rewind timing wheel.
    auto syn2 = make_tcp_slot(0x0A000003U, 0x0A000002U, 2222, 80, 9'950'000ULL, true, false);
    ASSERT_NE(table.on_packet(syn2), nullptr);
    EXPECT_EQ(table.current_now_us(), 10'000'000ULL);
    EXPECT_EQ(table.stats().clock_regressions, 1U);
    EXPECT_EQ(table.stats().active_embryonic, 2U);
}

TEST(FlowTableTest, TimeWaitPinsFiveTupleUntilExpiration) {
    FlowTableConfig cfg;
    cfg.time_wait_us = 10'000'000ULL;
    FlowTable table(cfg, SipHashKey{3ULL, 4ULL});

    const FlowKey key{0x0A000010U, 0x0A000020U, 34567, 443, 6, 4};
    table.on_packet(make_tcp_slot(key.src_ip, key.dst_ip, key.src_port, key.dst_port,
                                  1'000'000ULL, true, false));
    table.on_packet(make_tcp_slot(key.dst_ip, key.src_ip, key.dst_port, key.src_port,
                                  1'010'000ULL, true, true));
    EXPECT_EQ(table.stats().active_established, 1U);

    // FIN moves flow into TIME_WAIT (until t = 12s).
    FlowEntry* tw = table.on_packet(make_tcp_slot(key.src_ip, key.dst_ip, key.src_port, key.dst_port,
                                                  2'000'000ULL, false, true, true, false));
    ASSERT_NE(tw, nullptr);
    EXPECT_EQ(tw->state, FlowState::TimeWait);
    EXPECT_EQ(table.stats().active_time_wait, 1U);

    // Immediate SYN reusing same 5-tuple at t = 3s must stay pinned to old TIME_WAIT flow.
    FlowEntry* during_tw = table.on_packet(make_tcp_slot(key.src_ip, key.dst_ip, key.src_port, key.dst_port,
                                                         3'000'000ULL, true, false));
    EXPECT_EQ(during_tw, tw);
    EXPECT_EQ(during_tw->state, FlowState::TimeWait);
    EXPECT_EQ(table.stats().packets_in_time_wait, 1U);

    // After TIME_WAIT expires (t = 12.1s), slot returns to pool and new SYN creates a fresh flow.
    table.advance_clock(12'100'000ULL);
    EXPECT_EQ(table.stats().active_time_wait, 0U);
    EXPECT_EQ(table.stats().expired_time_wait, 1U);
    EXPECT_EQ(table.established_pool_free(), cfg.max_established_flows);

    FlowEntry* fresh = table.on_packet(make_tcp_slot(key.src_ip, key.dst_ip, key.src_port, key.dst_port,
                                                     12'200'000ULL, true, false));
    ASSERT_NE(fresh, nullptr);
    EXPECT_EQ(fresh->state, FlowState::Embryonic);
    EXPECT_EQ(fresh->packet_count, 1U);
}

TEST(FlowTableTest, EmbryonicRstReleasesImmediatelyWithoutPinningPool) {
    FlowTableConfig cfg;
    cfg.max_embryonic_flows = 4;
    cfg.max_embryonic_per_slash24 = 2;
    FlowTable table(cfg, SipHashKey{5ULL, 6ULL});

    for (uint16_t p = 40000; p < 40020; ++p) {
        auto syn = make_tcp_slot(0xC0A8010AU, 0x0A000001U, p, 80, 1'000'000ULL, true, false);
        auto rst = make_tcp_slot(0xC0A8010AU, 0x0A000001U, p, 80, 1'000'100ULL, false, false, false, true);
        ASSERT_NE(table.on_packet(syn), nullptr);
        EXPECT_EQ(table.on_packet(rst), nullptr);
    }

    EXPECT_EQ(table.stats().active_embryonic, 0U);
    EXPECT_EQ(table.stats().active_time_wait, 0U);
    EXPECT_EQ(table.embryonic_pool_free(), cfg.max_embryonic_flows);
}

// Grok A2 #1: UDP flood, non-error ICMP, and mid-stream naked TCP ACK must never exhaust TCP established_pool_.
TEST(FlowTableTest, NonSynTrafficNeverExhaustsEstablishedPool) {
    FlowTableConfig cfg;
    cfg.max_established_flows = 2;
    cfg.max_udp_flows = 4;
    cfg.max_udp_per_slash24 = 2;
    FlowTable table(cfg, SipHashKey{7ULL, 8ULL});

    // Flood 20 UDP flows from same /24 + different /24s -> stays in udp_pool_ only.
    for (uint32_t i = 0; i < 20; ++i) {
        PacketSlot udp{};
        udp.timestamp_us = 1'000'000ULL;
        udp.wirelen = 64;
        udp.caplen = 64;
        udp.is_ipv4 = 1;
        udp.l4_proto = static_cast<uint8_t>(L4Protocol::UDP);
        udp.flow = FlowKey{0xC0A80100U | (i % 5U), 0x08080808U, static_cast<uint16_t>(30000 + i), 53, 17, 4};
        table.on_packet(udp);
    }

    // Flood 10 non-error ICMP pings & 10 mid-stream naked TCP ACKs.
    for (uint32_t i = 0; i < 10; ++i) {
        PacketSlot icmp{};
        icmp.timestamp_us = 1'001'000ULL;
        icmp.is_ipv4 = 1;
        icmp.l4_proto = static_cast<uint8_t>(L4Protocol::ICMP);
        icmp.flow = FlowKey{0x0A000001U + i, 0x0A000099U, 0, 0, 1, 4};
        EXPECT_EQ(table.on_packet(icmp), nullptr);

        auto naked_ack = make_tcp_slot(0x0A000001U + i, 0x0A000099U, 50000 + i, 80,
                                       1'002'000ULL, false, true);
        EXPECT_EQ(table.on_packet(naked_ack), nullptr);
    }

    EXPECT_EQ(table.stats().active_established, 0U);
    EXPECT_EQ(table.established_pool_free(), cfg.max_established_flows);
    EXPECT_EQ(table.stats().dropped_icmp_non_error, 10U);
    EXPECT_EQ(table.stats().dropped_midstream_tcp, 10U);
    EXPECT_GT(table.stats().dropped_udp_slash24_cap, 0U);
}

// Grok A2 #1: Forward bare ACK must NOT promote Embryonic; only reverse SYN-ACK promotes.
TEST(FlowTableTest, ForwardBareAckCannotPromoteEmbryonicFlow) {
    FlowTable table(FlowTableConfig{}, SipHashKey{9ULL, 10ULL});

    auto syn = make_tcp_slot(0x0A000001U, 0x0A000002U, 41000, 443, 1'000'000ULL, true, false);
    ASSERT_NE(table.on_packet(syn), nullptr);
    EXPECT_EQ(table.stats().active_embryonic, 1U);

    // Forward bare ACK from initiator cannot escape embryonic 2s timeout.
    auto fwd_ack = make_tcp_slot(0x0A000001U, 0x0A000002U, 41000, 443, 1'100'000ULL, false, true);
    FlowEntry* still_emb = table.on_packet(fwd_ack);
    ASSERT_NE(still_emb, nullptr);
    EXPECT_EQ(still_emb->state, FlowState::Embryonic);
    EXPECT_EQ(table.stats().active_established, 0U);

    // Reverse SYN-ACK from responder promotes cleanly.
    auto rev_synack = make_tcp_slot(0x0A000002U, 0x0A000001U, 443, 41000, 1'200'000ULL, true, true);
    FlowEntry* est = table.on_packet(rev_synack);
    ASSERT_NE(est, nullptr);
    EXPECT_EQ(est->state, FlowState::Established);
    EXPECT_EQ(table.stats().active_established, 1U);
}

// Grok A2 #2: When established_pool_ is full, completing handshake must keep Embryonic intact (never delete it).
TEST(FlowTableTest, EstablishedPoolFullKeepsEmbryonicFlowAlive) {
    FlowTableConfig cfg;
    cfg.max_embryonic_flows = 4;
    cfg.max_established_flows = 1;
    FlowTable table(cfg, SipHashKey{11ULL, 12ULL});

    // Occupy the only established slot.
    ASSERT_NE(table.on_packet(make_tcp_slot(0x0A000001U, 0x0A000002U, 1000, 443, 1'000'000ULL, true, false)), nullptr);
    ASSERT_NE(table.on_packet(make_tcp_slot(0x0A000002U, 0x0A000001U, 443, 1000, 1'010'000ULL, true, true)), nullptr);
    EXPECT_EQ(table.established_pool_free(), 0U);

    // Second flow completes handshake while established_pool_ is full -> stays Embryonic, NOT deleted.
    const FlowKey key2{0x0A000003U, 0x0A000004U, 2000, 443, 6, 4};
    ASSERT_NE(table.on_packet(make_tcp_slot(key2.src_ip, key2.dst_ip, key2.src_port, key2.dst_port,
                                            1'020'000ULL, true, false)),
              nullptr);
    FlowEntry* kept = table.on_packet(make_tcp_slot(key2.dst_ip, key2.src_ip, key2.dst_port, key2.src_port,
                                                    1'030'000ULL, true, true));
    ASSERT_NE(kept, nullptr);
    EXPECT_EQ(kept->state, FlowState::Embryonic);
    EXPECT_EQ(table.find(key2), kept);
    EXPECT_EQ(table.stats().dropped_promotion_pool_full, 1U);
    EXPECT_EQ(table.stats().active_embryonic, 1U);
}

// Grok A2 #5: Sorted ascending timing wheel stops at the first unexpired node (O(1) per same-second packet).
TEST(FlowTableTest, TimingWheelStopsEarlyInSameSecond) {
    FlowTableConfig cfg;
    cfg.max_embryonic_flows = 512;
    cfg.max_embryonic_per_slash24 = 512;
    cfg.embryonic_timeout_us = 2'000'000ULL;
    FlowTable table(cfg, SipHashKey{13ULL, 14ULL});

    // Insert 200 embryonic flows expiring across [3.100s, 3.300s) -> all land in wheel slot 3.
    for (uint32_t i = 0; i < 200; ++i) {
        const uint64_t ts = 1'100'000ULL + i * 1000ULL;
        auto syn = make_tcp_slot(0x0A000001U, 0x0A000002U, static_cast<uint16_t>(20000 + i), 80,
                                 ts, true, false);
        ASSERT_NE(table.on_packet(syn), nullptr);
    }

    // Move to t = 3.001s (same second as slot 3, but earliest expiry is 3.100s).
    table.advance_clock(3'001'000ULL);
    const uint64_t scans_before = table.stats().wheel_nodes_scanned;

    // 100 clock advances within [3.002s, 3.099s] should each touch ONLY 1 head node (not 200!).
    for (uint64_t step = 0; step < 100; ++step) {
        EXPECT_EQ(table.advance_clock(3'001'100ULL + step * 500ULL), 0U);
    }
    const uint64_t scans_delta = table.stats().wheel_nodes_scanned - scans_before;
    EXPECT_EQ(scans_delta, 100U);

    // Advancing to 3.150s expires only the due prefix (51 flows) and stops immediately on the 52nd!
    const uint64_t expired = table.advance_clock(3'150'000ULL);
    EXPECT_EQ(expired, 51U);
    EXPECT_EQ(table.stats().active_embryonic, 149U);
}

}  // namespace
}  // namespace netguard
