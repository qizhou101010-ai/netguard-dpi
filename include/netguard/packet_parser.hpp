#pragma once

#include <cstddef>
#include <cstdint>

#include "netguard/packet_slot.hpp"
#include "netguard/siphash.hpp"

namespace netguard {

inline constexpr uint16_t kEtherTypeIPv4 = 0x0800U;
inline constexpr uint16_t kEtherTypeIPv6 = 0x86DDU;
inline constexpr uint16_t kEtherTypeVlan8021Q = 0x8100U;
inline constexpr uint16_t kEtherTypeVlan8021AD = 0x88A8U;
inline constexpr uint16_t kEtherTypeVlanQinQ = 0x9100U;
inline constexpr uint16_t kEtherTypeMplsUnicast = 0x8847U;
inline constexpr uint16_t kEtherTypeMplsMulticast = 0x8848U;
inline constexpr uint16_t kEtherTypePppoeSession = 0x8864U;

// Zero-heap-allocation offset-based decoder:
// 1. Strips Ethernet II + stacked 802.1Q/QinQ + MPLS label stack + PPPoE session headers.
// 2. Parses IPv4/IPv6 headers, detecting fragments (without prematurely computing L4 5-tuple).
// 3. Parses TCP/UDP, ICMP error inner 5-tuple (Types 3/11/12 for v4, Types 1/3 for v6),
//    and preserves unknown L3 tunnel protocols as L3-only flows.
bool parse_l2_frame(const uint8_t* data,
                    std::size_t caplen,
                    uint32_t wirelen,
                    uint64_t timestamp_us,
                    const SipHashKey& sip_key,
                    PacketMeta& out) noexcept;

// Zero-heap-allocation L3/L4 decoder starting directly at an IPv4 or IPv6 header
// (used both internally by parse_l2_frame and after FragReassembler completes a datagram).
bool parse_l3_datagram(const uint8_t* base,
                       std::size_t total_len,
                       std::size_t l3_offset,
                       uint16_t ether_type,
                       const SipHashKey& sip_key,
                       PacketMeta& out) noexcept;

}  // namespace netguard
