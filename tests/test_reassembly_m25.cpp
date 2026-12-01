#include <array>
#include <cstdint>
#include <cstring>
#include <vector>

#include <gtest/gtest.h>

#include "netguard/flow_table.hpp"
#include "netguard/frag_reassembler.hpp"
#include "netguard/packet_parser.hpp"

namespace netguard {
namespace {

void push_be16(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
    buf.push_back(static_cast<uint8_t>(v & 0xFFU));
}

void push_be32(std::vector<uint8_t>& buf, uint32_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 24) & 0xFFU));
    buf.push_back(static_cast<uint8_t>((v >> 16) & 0xFFU));
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
    buf.push_back(static_cast<uint8_t>(v & 0xFFU));
}

std::vector<uint8_t> build_eth_header(uint16_t ether_type) {
    std::vector<uint8_t> eth(12, 0x11);
    push_be16(eth, ether_type);
    return eth;
}

std::vector<uint8_t> build_tcp_segment(uint16_t src_port,
                                       uint16_t dst_port,
                                       uint8_t flags,
                                       const std::vector<uint8_t>& app_payload) {
    std::vector<uint8_t> tcp;
    tcp.reserve(20 + app_payload.size());
    push_be16(tcp, src_port);
    push_be16(tcp, dst_port);
    push_be32(tcp, 0x01020304U);  // seq
    push_be32(tcp, 0x00000000U);  // ack
    tcp.push_back(0x50U);         // data offset = 5 (20 bytes)
    tcp.push_back(flags);
    push_be16(tcp, 65535U);       // window
    push_be16(tcp, 0U);           // checksum
    push_be16(tcp, 0U);           // urgent
    tcp.insert(tcp.end(), app_payload.begin(), app_payload.end());
    return tcp;
}

std::vector<uint8_t> build_udp_datagram(uint16_t src_port,
                                        uint16_t dst_port,
                                        const std::vector<uint8_t>& app_payload) {
    std::vector<uint8_t> udp;
    udp.reserve(8 + app_payload.size());
    push_be16(udp, src_port);
    push_be16(udp, dst_port);
    push_be16(udp, static_cast<uint16_t>(8 + app_payload.size()));
    push_be16(udp, 0U);
    udp.insert(udp.end(), app_payload.begin(), app_payload.end());
    return udp;
}

std::vector<uint8_t> build_ipv4_packet(uint32_t src_ip,
                                       uint32_t dst_ip,
                                       uint8_t proto,
                                       uint16_t frag_id,
                                       uint16_t frag_offset_bytes,
                                       bool mf,
                                       const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> ip;
    ip.reserve(20 + payload.size());
    ip.push_back(0x45U);
    ip.push_back(0x00U);
    push_be16(ip, static_cast<uint16_t>(20 + payload.size()));
    push_be16(ip, frag_id);
    const uint16_t flags_off =
        static_cast<uint16_t>((mf ? 0x2000U : 0x0000U) | ((frag_offset_bytes / 8U) & 0x1FFFU));
    push_be16(ip, flags_off);
    ip.push_back(64U);
    ip.push_back(proto);
    push_be16(ip, 0U);
    push_be32(ip, src_ip);
    push_be32(ip, dst_ip);
    ip.insert(ip.end(), payload.begin(), payload.end());
    return ip;
}

std::vector<uint8_t> build_ipv6_fragment_l3(const std::array<uint8_t, 16>& src,
                                            const std::array<uint8_t, 16>& dst,
                                            uint8_t inner_proto,
                                            uint32_t frag_id,
                                            uint16_t frag_offset_bytes,
                                            bool mf,
                                            const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> ip6;
    ip6.reserve(48 + payload.size());
    ip6.push_back(0x60U);
    ip6.push_back(0x00U);
    ip6.push_back(0x00U);
    ip6.push_back(0x00U);
    push_be16(ip6, static_cast<uint16_t>(8 + payload.size()));
    ip6.push_back(44U);  // Fragment Extension Header
    ip6.push_back(64U);
    ip6.insert(ip6.end(), src.begin(), src.end());
    ip6.insert(ip6.end(), dst.begin(), dst.end());

    // Fragment Header (8 bytes)
    ip6.push_back(inner_proto);
    ip6.push_back(0x00U);
    const uint16_t off_flags =
        static_cast<uint16_t>((frag_offset_bytes & 0xFFF8U) | (mf ? 0x0001U : 0x0000U));
    push_be16(ip6, off_flags);
    push_be32(ip6, frag_id);
    ip6.insert(ip6.end(), payload.begin(), payload.end());
    return ip6;
}

std::vector<uint8_t> build_icmp_port_unreachable_frame(uint32_t gw_ip,
                                                       uint32_t host_ip,
                                                       uint32_t inner_src_ip,
                                                       uint32_t inner_dst_ip,
                                                       uint16_t inner_src_port,
                                                       uint16_t inner_dst_port,
                                                       uint8_t inner_proto) {
    // Embedded original IPv4 header + 8 bytes of original L4 header.
    std::vector<uint8_t> inner_l4;
    push_be16(inner_l4, inner_src_port);
    push_be16(inner_l4, inner_dst_port);
    push_be32(inner_l4, 0x00080000U);
    auto inner_ip = build_ipv4_packet(inner_src_ip, inner_dst_ip, inner_proto, 0x2222U, 0, false, inner_l4);

    std::vector<uint8_t> icmp;
    icmp.push_back(3U);  // Destination Unreachable
    icmp.push_back(3U);  // Port Unreachable
    push_be16(icmp, 0U);
    push_be32(icmp, 0U);
    icmp.insert(icmp.end(), inner_ip.begin(), inner_ip.end());

    auto outer_ip = build_ipv4_packet(gw_ip, host_ip, 1U, 0x3333U, 0, false, icmp);
    auto frame = build_eth_header(kEtherTypeIPv4);
    frame.insert(frame.end(), outer_ip.begin(), outer_ip.end());
    return frame;
}

class ReassemblyTest : public ::testing::Test {
protected:
    SipHashKey sip_key_{0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL};

    static FragInput make_v4_input(uint32_t src,
                                   uint32_t dst,
                                   uint8_t proto,
                                   uint16_t id,
                                   uint16_t offset,
                                   bool mf,
                                   uint64_t ts_us,
                                   const std::vector<uint8_t>& payload) {
        FragInput in{};
        in.key.addr_family = 4;
        in.key.protocol = proto;
        in.key.frag_id = id;
        in.key.src_ip4 = src;
        in.key.dst_ip4 = dst;
        in.timestamp_us = ts_us;
        in.frag_offset = offset;
        in.more_fragments = mf;
        in.payload = payload.data();
        in.payload_len = payload.size();
        return in;
    }
};

// T01: IPv4 out-of-order 3 fragments (1480 -> 2960 -> 0) reassemble exactly once.
TEST_F(ReassemblyTest, OutOfOrderThreeFragmentsReassemblesOnce) {
    FragReassembler reasm(FragReassemblerConfig{}, sip_key_);

    std::vector<uint8_t> app_data(3040);
    for (std::size_t i = 0; i < app_data.size(); ++i) {
        app_data[i] = static_cast<uint8_t>((i * 7U + 3U) & 0xFFU);
    }
    auto full_tcp = build_tcp_segment(54321, 443, 0x02U, app_data);
    ASSERT_EQ(full_tcp.size(), 3060U);

    std::vector<uint8_t> frag0(full_tcp.begin(), full_tcp.begin() + 1480);
    std::vector<uint8_t> frag1(full_tcp.begin() + 1480, full_tcp.begin() + 2960);
    std::vector<uint8_t> frag2(full_tcp.begin() + 2960, full_tcp.end());

    ReassembledDatagram out;
    // Out-of-order: 1480 -> 2960 -> 0
    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 6, 0x1234U, 1480, true, 1'000'000ULL, frag1), out),
              FragResult::Pending);
    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 6, 0x1234U, 2960, false, 1'010'000ULL, frag2), out),
              FragResult::Pending);
    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 6, 0x1234U, 0, true, 1'020'000ULL, frag0), out),
              FragResult::Reassembled);

    EXPECT_EQ(out.payload, full_tcp);
    EXPECT_EQ(reasm.pending_entries(), 0U);
    EXPECT_EQ(reasm.stats().reassembled_ok, 1U);

    PacketMeta meta{};
    ASSERT_TRUE(parse_l3_datagram(out.l3_bytes.data(), out.l3_bytes.size(), 0, kEtherTypeIPv4, sip_key_, meta));
    EXPECT_EQ(meta.flow.src_port, 54321U);
    EXPECT_EQ(meta.flow.dst_port, 443U);
    EXPECT_EQ(meta.tcp_flags.syn, 1U);
}

// T02: Tiny 8-byte first fragment waits for rest before creating any flow.
TEST_F(ReassemblyTest, TinyFirstFragmentWaitsForRest) {
    FragReassembler reasm(FragReassemblerConfig{}, sip_key_);
    FlowTable table(FlowTableConfig{}, sip_key_);

    auto full_tcp = build_tcp_segment(12345, 80, 0x02U, {'h', 'i'});
    std::vector<uint8_t> frag0(full_tcp.begin(), full_tcp.begin() + 8);
    std::vector<uint8_t> frag1(full_tcp.begin() + 8, full_tcp.end());

    ReassembledDatagram out;
    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A010101U, 0x0A020202U, 6, 0x5555U, 0, true, 1'000'000ULL, frag0), out),
              FragResult::Pending);
    EXPECT_EQ(reasm.stats().tiny_first_fragment_seen, 1U);
    EXPECT_EQ(table.stats().active_embryonic, 0U);

    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A010101U, 0x0A020202U, 6, 0x5555U, 8, false, 1'050'000ULL, frag1), out),
              FragResult::Reassembled);

    PacketMeta meta{};
    meta.timestamp_us = 1'050'000ULL;
    ASSERT_TRUE(parse_l3_datagram(out.l3_bytes.data(), out.l3_bytes.size(), 0, kEtherTypeIPv4, sip_key_, meta));
    PacketSlot slot{};
    populate_packet_slot(meta, out.l3_bytes.data(), out.l3_bytes.size(), slot);

    FlowEntry* entry = table.on_packet(slot);
    ASSERT_NE(entry, nullptr);
    EXPECT_EQ(entry->state, FlowState::Embryonic);
    // 0x0A010101 < 0x0A020202, so canonical() preserves initiator src_port=12345, dst_port=80.
    EXPECT_EQ(entry->canonical_key.src_port, 12345U);
    EXPECT_EQ(entry->canonical_key.dst_port, 80U);
}

// T03: Tiny first fragment times out after 2s and late tail fragment does not resurrect it.
TEST_F(ReassemblyTest, TinyFirstFragmentTimesOut) {
    FragReassembler reasm(FragReassemblerConfig{}, sip_key_);

    std::vector<uint8_t> tiny_first(8, 0xAA);
    std::vector<uint8_t> late_tail(24, 0xBB);
    ReassembledDatagram out;

    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A010101U, 0x0A020202U, 6, 0x6666U, 0, true, 1'000'000ULL, tiny_first), out),
              FragResult::Pending);
    EXPECT_EQ(reasm.pending_entries(), 1U);

    reasm.advance_clock(3'000'000ULL);
    EXPECT_EQ(reasm.pending_entries(), 0U);
    EXPECT_EQ(reasm.stats().reassembly_timeout_expired, 1U);

    // Late tail fragment starts a new incomplete entry (no offset-0 first fragment) and never delivers.
    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A010101U, 0x0A020202U, 6, 0x6666U, 8, false, 3'100'000ULL, late_tail), out),
              FragResult::Pending);
    EXPECT_EQ(reasm.stats().reassembled_ok, 0U);
}

// T04: IPv4 overlapping fragment dropped (first-wins), non-overlapping stream still completes.
TEST_F(ReassemblyTest, OverlappingFragmentDroppedFirstWins) {
    FragReassembler reasm(FragReassemblerConfig{}, sip_key_);

    std::vector<uint8_t> frag_a(1480, 0x11);
    std::vector<uint8_t> evil_overlap(1480, 0xEE);  // offset 1472 overlaps last 8 bytes of A
    std::vector<uint8_t> good_b(1480, 0x22);        // clean offset 1480
    std::vector<uint8_t> tail_c(100, 0x33);         // clean offset 2960

    ReassembledDatagram out;
    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 6, 0x7777U, 0, true, 1'000'000ULL, frag_a), out),
              FragResult::Pending);
    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 6, 0x7777U, 1472, true, 1'001'000ULL, evil_overlap), out),
              FragResult::DroppedOverlap);
    EXPECT_EQ(reasm.stats().overlap_dropped, 1U);

    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 6, 0x7777U, 1480, true, 1'002'000ULL, good_b), out),
              FragResult::Pending);
    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 6, 0x7777U, 2960, false, 1'003'000ULL, tail_c), out),
              FragResult::Reassembled);

    ASSERT_EQ(out.payload.size(), 3060U);
    for (std::size_t i = 1472; i < 1480; ++i) {
        EXPECT_EQ(out.payload[i], 0x11U) << "Overlap byte " << i << " was overwritten";
    }
    EXPECT_EQ(out.payload[1480], 0x22U);
    EXPECT_EQ(out.payload[2960], 0x33U);
}

// T05: IPv6 overlapping fragment discards ENTIRE datagram per RFC 5722.
TEST_F(ReassemblyTest, Ipv6OverlappingFragmentDiscardsWholeDatagram) {
    FragReassembler reasm(FragReassemblerConfig{}, sip_key_);

    std::array<uint8_t, 16> src6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    std::array<uint8_t, 16> dst6{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    std::vector<uint8_t> p1(16, 0x11);
    std::vector<uint8_t> p2_overlap(16, 0x22);
    std::vector<uint8_t> p3_tail(16, 0x33);

    auto make_v6 = [&](uint16_t off, bool mf, uint64_t ts, const std::vector<uint8_t>& p) {
        FragInput in{};
        in.key.addr_family = 6;
        in.key.protocol = 6;
        in.key.frag_id = 0xDEADBEEFU;  // 32-bit IPv6 Fragment ID
        in.key.src_ip6 = src6;
        in.key.dst_ip6 = dst6;
        in.timestamp_us = ts;
        in.frag_offset = off;
        in.more_fragments = mf;
        in.payload = p.data();
        in.payload_len = p.size();
        return in;
    };

    // Verify IPv6 Fragment Extension Header parser extracts the full 32-bit ID separately from IPv4.
    auto v6_l3 = build_ipv6_fragment_l3(src6, dst6, 6, 0xDEADBEEFU, 0, true, p1);
    auto v6_frame = build_eth_header(kEtherTypeIPv6);
    v6_frame.insert(v6_frame.end(), v6_l3.begin(), v6_l3.end());
    PacketMeta v6_meta{};
    ASSERT_TRUE(parse_l2_frame(v6_frame.data(), v6_frame.size(),
                               static_cast<uint32_t>(v6_frame.size()), 1'000'000ULL, sip_key_, v6_meta));
    EXPECT_EQ(v6_meta.is_ipv6, 1U);
    EXPECT_EQ(v6_meta.is_fragment, 1U);
    EXPECT_EQ(v6_meta.frag_id, 0xDEADBEEFU);

    ReassembledDatagram out;
    EXPECT_EQ(reasm.process_fragment(v6_meta, v6_frame.data(), v6_frame.size(), out), FragResult::Pending);
    // 1-byte overlap (offset 15 overlaps [0, 16)) -> RFC 5722 discards whole datagram.
    EXPECT_EQ(reasm.feed_fragment(make_v6(15, true, 1'001'000ULL, p2_overlap), out),
              FragResult::DroppedOverlap);
    EXPECT_EQ(reasm.stats().overlap_dropped, 1U);
    EXPECT_EQ(reasm.pending_entries(), 0U);

    // Subsequent fragment with same 32-bit ID cannot resurrect discarded entry or deliver.
    EXPECT_EQ(reasm.feed_fragment(make_v6(16, false, 1'002'000ULL, p3_tail), out), FragResult::Pending);
    EXPECT_EQ(reasm.stats().reassembled_ok, 0U);
}

// T06: Per-key fragment count cap (32) drops entire datagram on 33rd fragment.
TEST_F(ReassemblyTest, PerKeyFragmentCountCapDropsWholeDatagram) {
    FragReassemblerConfig cfg;
    cfg.max_frags_per_key = 32;
    FragReassembler reasm(cfg, sip_key_);

    std::vector<uint8_t> chunk(8, 0xAB);
    ReassembledDatagram out;
    for (uint16_t i = 0; i < 32; ++i) {
        EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 17, 0x0001U,
                                                    static_cast<uint16_t>(i * 8U), true, 1'000'000ULL, chunk),
                                      out),
                  FragResult::Pending);
    }
    EXPECT_EQ(reasm.pending_entries(), 1U);

    // 33rd fragment exceeds per-key cap -> drops whole datagram immediately.
    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 17, 0x0001U,
                                                32U * 8U, true, 1'001'000ULL, chunk),
                                  out),
              FragResult::DroppedCapExceeded);
    EXPECT_EQ(reasm.stats().reassembly_cap_exceeded, 1U);
    EXPECT_EQ(reasm.pending_entries(), 0U);
}

// T07: Per-key byte cap (65535) drops entire datagram upon overflow.
TEST_F(ReassemblyTest, PerKeyByteCapDropsWholeDatagram) {
    FragReassemblerConfig cfg;
    cfg.max_frags_per_key = 64;  // Raise frag count cap so byte cap (65535) triggers cleanly
    cfg.max_bytes_per_key = 65535;
    FragReassembler reasm(cfg, sip_key_);

    std::vector<uint8_t> chunk(1480, 0xCD);
    ReassembledDatagram out;
    for (uint16_t i = 0; i < 44; ++i) {  // 44 * 1480 = 65120 <= 65535
        EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 17, 0x0002U,
                                                    static_cast<uint16_t>(i * 1480U), true, 1'000'000ULL, chunk),
                                      out),
                  FragResult::Pending);
    }
    // 45th fragment pushes total to 66600 > 65535 -> immediate drop of whole datagram.
    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 17, 0x0002U,
                                                static_cast<uint16_t>(44U * 1480U), true, 1'001'000ULL, chunk),
                                  out),
              FragResult::DroppedCapExceeded);
    EXPECT_EQ(reasm.stats().reassembly_cap_exceeded, 1U);
    EXPECT_EQ(reasm.pending_entries(), 0U);
}

// T08: Pending entry cap (1024) drops new keys only; existing entries remain intact and completable.
TEST_F(ReassemblyTest, PendingEntryCapDropsNewKeysOnly) {
    FragReassemblerConfig cfg;
    cfg.max_pending_entries = 1024;
    FragReassembler reasm(cfg, sip_key_);

    std::vector<uint8_t> first(16, 0x10);
    std::vector<uint8_t> second(16, 0x20);
    ReassembledDatagram out;

    for (uint16_t id = 1; id <= 1024; ++id) {
        EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 17, id, 0, true, 1'000'000ULL, first),
                                      out),
                  FragResult::Pending);
    }
    EXPECT_EQ(reasm.pending_entries(), 1024U);

    // 1025th distinct key dropped without evicting existing entries.
    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 17, 2000U, 0, true, 1'001'000ULL, first),
                                  out),
              FragResult::DroppedCapExceeded);
    EXPECT_EQ(reasm.stats().reassembly_cap_exceeded, 1U);
    EXPECT_EQ(reasm.pending_entries(), 1024U);

    // Existing entry (id = 1) still completes normally.
    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 17, 1U, 16, false, 1'002'000ULL, second),
                                  out),
              FragResult::Reassembled);
    EXPECT_EQ(reasm.pending_entries(), 1023U);
}

// T09: 2s timeout releases pending entry; late tail fragment does not reassemble.
TEST_F(ReassemblyTest, ReassemblyExpiresAfterTwoSeconds) {
    FragReassembler reasm(FragReassemblerConfig{}, sip_key_);

    std::vector<uint8_t> first(1480, 0x41);
    std::vector<uint8_t> tail(200, 0x42);
    ReassembledDatagram out;

    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 17, 0x9001U, 0, true, 1'000'000ULL, first),
                                  out),
              FragResult::Pending);
    reasm.advance_clock(3'000'000ULL);  // +2.0s exact
    EXPECT_EQ(reasm.pending_entries(), 0U);
    EXPECT_EQ(reasm.stats().reassembly_timeout_expired, 1U);

    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 17, 0x9001U, 1480, false, 3'100'000ULL, tail),
                                  out),
              FragResult::Pending);
    EXPECT_EQ(reasm.stats().reassembled_ok, 0U);
}

// T10: Exact timeout boundary: 1.999s completes, 2.001s is expired.
TEST_F(ReassemblyTest, TimeoutBoundaryIsExact) {
    std::vector<uint8_t> first(16, 0x51);
    std::vector<uint8_t> tail(16, 0x52);
    ReassembledDatagram out;

    // Group A: tail arrives at +1.999s -> completes.
    {
        FragReassembler reasm(FragReassemblerConfig{}, sip_key_);
        EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 17, 0xA001U, 0, true, 10'000'000ULL, first),
                                      out),
                  FragResult::Pending);
        EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 17, 0xA001U, 16, false, 11'999'000ULL, tail),
                                      out),
                  FragResult::Reassembled);
        EXPECT_EQ(reasm.stats().reassembly_timeout_expired, 0U);
    }

    // Group B: clock reaches +2.001s -> expired, tail cannot reassemble.
    {
        FragReassembler reasm(FragReassemblerConfig{}, sip_key_);
        EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 17, 0xA002U, 0, true, 10'000'000ULL, first),
                                      out),
                  FragResult::Pending);
        reasm.advance_clock(12'001'000ULL);
        EXPECT_EQ(reasm.stats().reassembly_timeout_expired, 1U);
        EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 17, 0xA002U, 16, false, 12'001'000ULL, tail),
                                      out),
                  FragResult::Pending);
        EXPECT_EQ(reasm.stats().reassembled_ok, 0U);
    }
}

// T11: ICMP Port Unreachable inner 5-tuple hits existing flow (lookup only, zero new flows).
TEST_F(ReassemblyTest, IcmpErrorInnerTupleHitsExistingFlow) {
    FlowTable table(FlowTableConfig{}, sip_key_);

    // Establish a UDP flow (10.0.1.5:53000 -> 10.0.2.8:53).
    auto udp_l4 = build_udp_datagram(53000, 53, {'q', 'u', 'e', 'r', 'y'});
    auto udp_ip = build_ipv4_packet(0x0A000105U, 0x0A000208U, 17, 0x1111U, 0, false, udp_l4);
    auto udp_frame = build_eth_header(kEtherTypeIPv4);
    udp_frame.insert(udp_frame.end(), udp_ip.begin(), udp_ip.end());

    PacketMeta udp_meta{};
    ASSERT_TRUE(parse_l2_frame(udp_frame.data(), udp_frame.size(),
                               static_cast<uint32_t>(udp_frame.size()), 1'000'000ULL, sip_key_, udp_meta));
    PacketSlot udp_slot{};
    populate_packet_slot(udp_meta, udp_frame.data(), udp_frame.size(), udp_slot);
    FlowEntry* udp_flow = table.on_packet(udp_slot);
    ASSERT_NE(udp_flow, nullptr);
    const std::size_t flows_before = table.total_active_flows();

    // Send ICMP Type 3 Code 3 from gateway 10.0.1.1 -> 10.0.1.5 embedding the UDP 5-tuple.
    auto icmp_frame = build_icmp_port_unreachable_frame(
        0x0A000101U, 0x0A000105U, 0x0A000105U, 0x0A000208U, 53000, 53, 17);
    PacketMeta icmp_meta{};
    ASSERT_TRUE(parse_l2_frame(icmp_frame.data(), icmp_frame.size(),
                               static_cast<uint32_t>(icmp_frame.size()), 1'010'000ULL, sip_key_, icmp_meta));
    EXPECT_EQ(icmp_meta.is_icmp_error, 1U);
    EXPECT_EQ(icmp_meta.sym_hash, udp_meta.sym_hash);  // Routes to exact same worker!

    PacketSlot icmp_slot{};
    populate_packet_slot(icmp_meta, icmp_frame.data(), icmp_frame.size(), icmp_slot);
    FlowEntry* matched = table.on_packet(icmp_slot);
    EXPECT_EQ(matched, udp_flow);
    EXPECT_EQ(table.stats().icmp_inner_hit, 1U);
    EXPECT_EQ(table.stats().icmp_inner_miss, 0U);
    EXPECT_EQ(table.total_active_flows(), flows_before);
}

// T12: ICMP Port Unreachable inner 5-tuple miss drops without creating any flow or touching pools.
TEST_F(ReassemblyTest, IcmpErrorInnerTupleMissCreatesNoFlow) {
    FlowTable table(FlowTableConfig{}, sip_key_);
    const std::size_t emb_free_before = table.embryonic_pool_free();
    const std::size_t est_free_before = table.established_pool_free();
    const std::size_t udp_free_before = table.udp_pool_free();

    auto icmp_frame = build_icmp_port_unreachable_frame(
        0x0A000101U, 0x0A000105U, 0x0A000105U, 0x08080808U, 55555, 53, 17);
    PacketMeta icmp_meta{};
    ASSERT_TRUE(parse_l2_frame(icmp_frame.data(), icmp_frame.size(),
                               static_cast<uint32_t>(icmp_frame.size()), 1'000'000ULL, sip_key_, icmp_meta));
    ASSERT_EQ(icmp_meta.is_icmp_error, 1U);

    PacketSlot icmp_slot{};
    populate_packet_slot(icmp_meta, icmp_frame.data(), icmp_frame.size(), icmp_slot);
    EXPECT_EQ(table.on_packet(icmp_slot), nullptr);

    EXPECT_EQ(table.stats().icmp_inner_miss, 1U);
    EXPECT_EQ(table.stats().icmp_inner_hit, 0U);
    EXPECT_EQ(table.total_active_flows(), 0U);
    EXPECT_EQ(table.embryonic_pool_free(), emb_free_before);
    EXPECT_EQ(table.established_pool_free(), est_free_before);
    EXPECT_EQ(table.udp_pool_free(), udp_free_before);
}

// T13: QinQ (0x88A8 + 0x8100) forward & untagged reverse yield identical symmetric key & hash.
TEST_F(ReassemblyTest, QinQStrippedBeforeSymmetricHash) {
    auto syn_l4 = build_tcp_segment(45678, 443, 0x02U, {});
    auto syn_ip = build_ipv4_packet(0x0A0A0105U, 0x0A140208U, 6, 0x1001U, 0, false, syn_l4);

    // Forward: Ethernet + 802.1AD (0x88A8, vid=100) + 802.1Q (0x8100, vid=200) + IPv4
    std::vector<uint8_t> fwd_frame(12, 0xAA);
    push_be16(fwd_frame, kEtherTypeVlan8021AD);
    push_be16(fwd_frame, 100U);
    push_be16(fwd_frame, kEtherTypeVlan8021Q);
    push_be16(fwd_frame, 200U);
    push_be16(fwd_frame, kEtherTypeIPv4);
    fwd_frame.insert(fwd_frame.end(), syn_ip.begin(), syn_ip.end());

    // Reverse: Ethernet (untagged) + IPv4
    auto synack_l4 = build_tcp_segment(443, 45678, 0x12U, {});
    auto synack_ip = build_ipv4_packet(0x0A140208U, 0x0A0A0105U, 6, 0x1002U, 0, false, synack_l4);
    auto rev_frame = build_eth_header(kEtherTypeIPv4);
    rev_frame.insert(rev_frame.end(), synack_ip.begin(), synack_ip.end());

    PacketMeta fwd_meta{};
    PacketMeta rev_meta{};
    ASSERT_TRUE(parse_l2_frame(fwd_frame.data(), fwd_frame.size(),
                               static_cast<uint32_t>(fwd_frame.size()), 1'000'000ULL, sip_key_, fwd_meta));
    ASSERT_TRUE(parse_l2_frame(rev_frame.data(), rev_frame.size(),
                               static_cast<uint32_t>(rev_frame.size()), 1'001'000ULL, sip_key_, rev_meta));

    EXPECT_EQ(fwd_meta.has_vlan, 1U);
    EXPECT_EQ(rev_meta.has_vlan, 0U);
    EXPECT_EQ(fwd_meta.flow.canonical(), rev_meta.flow.canonical());
    EXPECT_EQ(fwd_meta.sym_hash, rev_meta.sym_hash);
}

// T14: MPLS stripped -> fragments reassembled; unknown tunnel (GRE) stays an outer L3 flow.
TEST_F(ReassemblyTest, MplsStrippedThenFragmented) {
    FragReassembler reasm(FragReassemblerConfig{}, sip_key_);
    FlowTable table(FlowTableConfig{}, sip_key_);

    auto full_udp = build_udp_datagram(50000, 53, {'m', 'p', 'l', 's', '-', 't', 'e', 's', 't', '!'});
    std::vector<uint8_t> p0(full_udp.begin(), full_udp.begin() + 8);
    std::vector<uint8_t> p1(full_udp.begin() + 8, full_udp.end());

    auto wrap_mpls = [](const std::vector<uint8_t>& ip) {
        std::vector<uint8_t> f(12, 0xCC);
        push_be16(f, kEtherTypeMplsUnicast);
        // Outer MPLS label (BoS = 0)
        f.push_back(0x00);
        f.push_back(0x01);
        f.push_back(0x00);
        f.push_back(64);
        // Inner MPLS label (BoS = 1)
        f.push_back(0x00);
        f.push_back(0x02);
        f.push_back(0x01);
        f.push_back(64);
        f.insert(f.end(), ip.begin(), ip.end());
        return f;
    };

    auto f0 = wrap_mpls(build_ipv4_packet(0x0A050001U, 0x0A050002U, 17, 0x4444U, 0, true, p0));
    auto f1 = wrap_mpls(build_ipv4_packet(0x0A050001U, 0x0A050002U, 17, 0x4444U, 8, false, p1));

    PacketMeta m0{}, m1{};
    ASSERT_TRUE(parse_l2_frame(f0.data(), f0.size(), static_cast<uint32_t>(f0.size()), 1'000'000ULL, sip_key_, m0));
    ASSERT_TRUE(parse_l2_frame(f1.data(), f1.size(), static_cast<uint32_t>(f1.size()), 1'001'000ULL, sip_key_, m1));
    EXPECT_EQ(m0.has_mpls, 1U);
    EXPECT_EQ(m0.is_fragment, 1U);

    ReassembledDatagram out;
    EXPECT_EQ(reasm.process_fragment(m0, f0.data(), f0.size(), out), FragResult::Pending);
    EXPECT_EQ(reasm.process_fragment(m1, f1.data(), f1.size(), out), FragResult::Reassembled);

    PacketMeta done_meta{};
    ASSERT_TRUE(parse_l3_datagram(out.l3_bytes.data(), out.l3_bytes.size(), 0, kEtherTypeIPv4, sip_key_, done_meta));
    EXPECT_EQ(done_meta.flow.src_port, 50000U);
    EXPECT_EQ(done_meta.flow.dst_port, 53U);

    // Unknown tunnel (GRE proto=47) stays an outer L3 flow with ports == 0 and never exhausts TCP established pool.
    std::vector<uint8_t> gre_payload(24, 0x99);
    auto gre_ip = build_ipv4_packet(0xAC100001U, 0xAC100002U, 47U, 0x5555U, 0, false, gre_payload);
    auto gre_frame = build_eth_header(kEtherTypeIPv4);
    gre_frame.insert(gre_frame.end(), gre_ip.begin(), gre_ip.end());

    PacketMeta gre_meta{};
    ASSERT_TRUE(parse_l2_frame(gre_frame.data(), gre_frame.size(),
                               static_cast<uint32_t>(gre_frame.size()), 1'002'000ULL, sip_key_, gre_meta));
    EXPECT_EQ(gre_meta.is_unknown_tunnel, 1U);
    EXPECT_EQ(gre_meta.flow.protocol, 47U);
    EXPECT_EQ(gre_meta.flow.src_port, 0U);
    EXPECT_EQ(gre_meta.flow.dst_port, 0U);

    PacketSlot gre_slot{};
    populate_packet_slot(gre_meta, gre_frame.data(), gre_frame.size(), gre_slot);
    FlowEntry* tun_entry = table.on_packet(gre_slot);
    ASSERT_NE(tun_entry, nullptr);
    EXPECT_EQ(tun_entry->state, FlowState::TunnelActive);
    EXPECT_EQ(table.stats().active_established, 0U);
    EXPECT_EQ(table.stats().unknown_tunnel_packets, 1U);
}

// T15: Unreassembled fragments never consume embryonic quota.
TEST_F(ReassemblyTest, FragmentsDoNotConsumeEmbryonicQuota) {
    FlowTableConfig cfg;
    cfg.max_embryonic_flows = 2;
    cfg.max_embryonic_per_slash24 = 2;
    FlowTable table(cfg, sip_key_);
    FragReassembler reasm(FragReassemblerConfig{}, sip_key_);

    // Fill 1 of 2 embryonic slots (leaving exactly 1 free).
    auto syn1_l4 = build_tcp_segment(10001, 80, 0x02U, {});
    auto syn1_ip = build_ipv4_packet(0x0A000001U, 0x0A000099U, 6, 1U, 0, false, syn1_l4);
    auto syn1_frame = build_eth_header(kEtherTypeIPv4);
    syn1_frame.insert(syn1_frame.end(), syn1_ip.begin(), syn1_ip.end());
    PacketMeta m1{};
    ASSERT_TRUE(parse_l2_frame(syn1_frame.data(), syn1_frame.size(),
                               static_cast<uint32_t>(syn1_frame.size()), 1'000'000ULL, sip_key_, m1));
    PacketSlot s1{};
    populate_packet_slot(m1, syn1_frame.data(), syn1_frame.size(), s1);
    ASSERT_NE(table.on_packet(s1), nullptr);
    EXPECT_EQ(table.embryonic_pool_free(), 1U);

    // Send a tiny 8-byte fragmented SYN (no tail yet) -> enters reassembler, NOT flow table.
    auto syn2_l4 = build_tcp_segment(10002, 80, 0x02U, {});
    std::vector<uint8_t> frag0(syn2_l4.begin(), syn2_l4.begin() + 8);
    auto frag0_ip = build_ipv4_packet(0x0A000002U, 0x0A000099U, 6, 2U, 0, true, frag0);
    auto frag0_frame = build_eth_header(kEtherTypeIPv4);
    frag0_frame.insert(frag0_frame.end(), frag0_ip.begin(), frag0_ip.end());
    PacketMeta mf0{};
    ASSERT_TRUE(parse_l2_frame(frag0_frame.data(), frag0_frame.size(),
                               static_cast<uint32_t>(frag0_frame.size()), 1'010'000ULL, sip_key_, mf0));
    ASSERT_EQ(mf0.is_fragment, 1U);

    // Even if passed straight to FlowTable, unreassembled fragments are dropped & consume 0 quota.
    PacketSlot frag_slot{};
    populate_packet_slot(mf0, frag0_frame.data(), frag0_frame.size(), frag_slot);
    EXPECT_EQ(table.on_packet(frag_slot), nullptr);
    EXPECT_EQ(table.stats().dropped_unreassembled_fragment, 1U);

    ReassembledDatagram out;
    EXPECT_EQ(reasm.process_fragment(mf0, frag0_frame.data(), frag0_frame.size(), out), FragResult::Pending);
    EXPECT_EQ(table.embryonic_pool_free(), 1U);

    // Unfragmented SYN still takes the last free embryonic slot cleanly!
    auto syn3_l4 = build_tcp_segment(10003, 80, 0x02U, {});
    auto syn3_ip = build_ipv4_packet(0x0A000003U, 0x0A000099U, 6, 3U, 0, false, syn3_l4);
    auto syn3_frame = build_eth_header(kEtherTypeIPv4);
    syn3_frame.insert(syn3_frame.end(), syn3_ip.begin(), syn3_ip.end());
    PacketMeta m3{};
    ASSERT_TRUE(parse_l2_frame(syn3_frame.data(), syn3_frame.size(),
                               static_cast<uint32_t>(syn3_frame.size()), 1'020'000ULL, sip_key_, m3));
    PacketSlot s3{};
    populate_packet_slot(m3, syn3_frame.data(), syn3_frame.size(), s3);
    ASSERT_NE(table.on_packet(s3), nullptr);
    EXPECT_EQ(table.stats().dropped_embryonic_pool_full, 0U);
}

// T16: Clock regression is clamped & counted without rewinding reassembly timeout.
TEST_F(ReassemblyTest, ClockRegressionDoesNotRewindReassembly) {
    FragReassembler reasm(FragReassemblerConfig{}, sip_key_);

    std::vector<uint8_t> first(16, 0x77);
    ReassembledDatagram out;
    EXPECT_EQ(reasm.feed_fragment(make_v4_input(0x0A000001U, 0x0A000002U, 17, 0xF001U, 0, true, 10'000'000ULL, first),
                                  out),
              FragResult::Pending);

    // Advance +1.0s (t = 11.0s)
    EXPECT_EQ(reasm.advance_clock(11'000'000ULL), 0U);
    EXPECT_EQ(reasm.pending_entries(), 1U);

    // Backward -50ms (t = 10.95s) -> clamped to 11.0s, counted once.
    EXPECT_EQ(reasm.advance_clock(10'950'000ULL), 0U);
    EXPECT_EQ(reasm.current_now_us(), 11'000'000ULL);
    EXPECT_EQ(reasm.stats().clock_regressions, 1U);
    EXPECT_EQ(reasm.pending_entries(), 1U);

    // Advance to t = 12.1s (+2.1s from creation) -> expires exactly once.
    EXPECT_EQ(reasm.advance_clock(12'100'000ULL), 1U);
    EXPECT_EQ(reasm.pending_entries(), 0U);
    EXPECT_EQ(reasm.stats().reassembly_timeout_expired, 1U);
}

}  // namespace
}  // namespace netguard
