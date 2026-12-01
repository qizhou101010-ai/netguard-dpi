#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

#include "netguard/siphash.hpp"

namespace netguard {

// Canonical L3/L4 5-tuple key supporting both IPv4 (addr_family == 4) and IPv6 (addr_family == 6).
// Stored in host byte order for IPv4 addresses and L4 ports; network byte order for 16-byte IPv6 addresses.
// Aggregate initialization FlowKey{src_ip, dst_ip, src_port, dst_port, protocol} remains valid in C++17.
struct FlowKey {
    uint32_t src_ip = 0;
    uint32_t dst_ip = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t protocol = 0;     // IPPROTO_TCP (6), IPPROTO_UDP (17), IPPROTO_ICMP (1), etc.
    uint8_t addr_family = 4;  // 4 = IPv4, 6 = IPv6
    std::array<uint8_t, 16> src_ip6{};
    std::array<uint8_t, 16> dst_ip6{};

    // Returns a direction-invariant canonical key so A->B and B->A map identically.
    [[nodiscard]] FlowKey canonical() const noexcept;

    [[nodiscard]] bool operator==(const FlowKey& other) const noexcept;
    [[nodiscard]] bool operator!=(const FlowKey& other) const noexcept {
        return !(*this == other);
    }
};

// Keyed symmetric 64-bit SipHash-2-4 guaranteeing hash(A->B) == hash(B->A)
// while defending hash tables against HashDoS collision attacks.
struct SymmetricFlowHash {
    SipHashKey key = process_siphash_key();

    [[nodiscard]] std::size_t operator()(const FlowKey& flow) const noexcept;
};

[[nodiscard]] uint64_t symmetric_flow_hash64(const FlowKey& key) noexcept;
[[nodiscard]] uint64_t symmetric_flow_hash64(const FlowKey& key, const SipHashKey& seed) noexcept;
[[nodiscard]] std::string format_ipv4_host_order(uint32_t ip_host_order);

}  // namespace netguard
