#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "netguard/flow_key.hpp"
#include "netguard/packet_view.hpp"

namespace netguard {

inline constexpr std::size_t kMaxSlotBytes = 2048;

// Fixed-capacity POD packet slot owned exclusively by either Reader (while filling)
// or one target Worker (while inspecting). Never aliases PcapPlusPlus RawPacket memory.
struct PacketSlot {
    uint64_t timestamp_us = 0;
    uint32_t caplen = 0;
    uint32_t wirelen = 0;
    uint16_t l3_offset = 0;
    uint16_t copy_len = 0;
    uint16_t vlan_id = 0;
    uint8_t has_vlan = 0;
    uint8_t truncated = 0;
    uint8_t is_ipv4 = 0;
    uint8_t is_ipv4_fragment = 0;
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

}  // namespace netguard
