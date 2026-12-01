#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

#include "netguard/flow_key.hpp"
#include "netguard/packet_view.hpp"

namespace netguard {

inline constexpr std::size_t kMaxSlotBytes = 2048;

// Lightweight metadata-only header decoded on Reader hot path without zeroing a 2KB buffer.
struct PacketMeta {
    uint64_t timestamp_us = 0;
    uint32_t caplen = 0;
    uint32_t wirelen = 0;
    uint16_t l3_offset = 0;
    uint16_t l3_header_len = 0;
    uint16_t l3_total_len = 0;
    uint16_t copy_len = 0;
    uint16_t vlan_id = 0;
    uint16_t frag_offset = 0;
    uint32_t frag_id = 0;

    uint8_t has_vlan = 0;
    uint8_t has_mpls = 0;
    uint8_t has_pppoe = 0;
    uint8_t truncated = 0;
    uint8_t is_ipv4 = 0;
    uint8_t is_ipv6 = 0;
    uint8_t is_ipv4_fragment = 0;
    uint8_t is_fragment = 0;
    uint8_t frag_mf = 0;
    uint8_t is_icmp_error = 0;
    uint8_t is_unknown_tunnel = 0;
    uint8_t is_reassembled = 0;
    uint8_t is_malformed = 0;
    uint8_t l4_proto = 0;

    FlowKey flow{};
    uint64_t sym_hash = 0;
    TcpFlags tcp_flags{};
    uint32_t tcp_seq = 0;
    uint32_t tcp_ack = 0;
    uint16_t payload_offset = 0;
    uint16_t payload_len = 0;
};

static_assert(std::is_trivially_copyable_v<PacketMeta>,
              "PacketMeta must remain trivially copyable POD");

// Fixed-capacity POD packet slot owned exclusively by either Reader (while filling)
// or one target Worker (while inspecting). Never aliases PcapPlusPlus RawPacket memory.
struct PacketSlot {
    uint64_t timestamp_us = 0;
    uint32_t caplen = 0;
    uint32_t wirelen = 0;
    uint16_t l3_offset = 0;
    uint16_t l3_header_len = 0;
    uint16_t l3_total_len = 0;
    uint16_t copy_len = 0;
    uint16_t vlan_id = 0;
    uint16_t frag_offset = 0;
    uint32_t frag_id = 0;

    uint8_t has_vlan = 0;
    uint8_t has_mpls = 0;
    uint8_t has_pppoe = 0;
    uint8_t truncated = 0;
    uint8_t is_ipv4 = 0;
    uint8_t is_ipv6 = 0;
    uint8_t is_ipv4_fragment = 0;
    uint8_t is_fragment = 0;
    uint8_t frag_mf = 0;
    uint8_t is_icmp_error = 0;
    uint8_t is_unknown_tunnel = 0;
    uint8_t is_reassembled = 0;
    uint8_t is_malformed = 0;
    uint8_t l4_proto = 0;

    FlowKey flow{};
    uint64_t sym_hash = 0;
    TcpFlags tcp_flags{};
    uint32_t tcp_seq = 0;
    uint32_t tcp_ack = 0;
    uint16_t payload_offset = 0;
    uint16_t payload_len = 0;

    std::array<uint8_t, kMaxSlotBytes> bytes{};
};

static_assert(std::is_trivially_copyable_v<PacketSlot>,
              "PacketSlot must remain trivially copyable POD");

// Direct-to-slot writer: copies metadata and ONLY copy_len bytes (zero 2KB memset, zero staging copy).
inline void populate_packet_slot(const PacketMeta& meta,
                                 const uint8_t* src_bytes,
                                 std::size_t src_len,
                                 PacketSlot& dst) noexcept {
    dst.timestamp_us = meta.timestamp_us;
    dst.caplen = meta.caplen;
    dst.wirelen = meta.wirelen;
    dst.l3_offset = meta.l3_offset;
    dst.l3_header_len = meta.l3_header_len;
    dst.l3_total_len = meta.l3_total_len;
    dst.vlan_id = meta.vlan_id;
    dst.frag_offset = meta.frag_offset;
    dst.frag_id = meta.frag_id;

    dst.has_vlan = meta.has_vlan;
    dst.has_mpls = meta.has_mpls;
    dst.has_pppoe = meta.has_pppoe;
    dst.truncated = meta.truncated;
    dst.is_ipv4 = meta.is_ipv4;
    dst.is_ipv6 = meta.is_ipv6;
    dst.is_ipv4_fragment = meta.is_ipv4_fragment;
    dst.is_fragment = meta.is_fragment;
    dst.frag_mf = meta.frag_mf;
    dst.is_icmp_error = meta.is_icmp_error;
    dst.is_unknown_tunnel = meta.is_unknown_tunnel;
    dst.is_reassembled = meta.is_reassembled;
    dst.is_malformed = meta.is_malformed;
    dst.l4_proto = meta.l4_proto;

    dst.flow = meta.flow;
    dst.sym_hash = meta.sym_hash;
    dst.tcp_flags = meta.tcp_flags;
    dst.tcp_seq = meta.tcp_seq;
    dst.tcp_ack = meta.tcp_ack;
    dst.payload_offset = meta.payload_offset;
    dst.payload_len = meta.payload_len;

    const std::size_t to_copy =
        src_len < kMaxSlotBytes ? src_len : kMaxSlotBytes;
    if (to_copy > 0 && src_bytes != nullptr) {
        std::memcpy(dst.bytes.data(), src_bytes, to_copy);
    }
    dst.copy_len = static_cast<uint16_t>(to_copy);
    if (src_len > kMaxSlotBytes) {
        dst.truncated = 1;
    }
}

}  // namespace netguard
