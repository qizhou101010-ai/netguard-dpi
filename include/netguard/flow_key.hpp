#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace netguard {

// Canonical L3/L4 5-tuple key.
// Stored in host byte order for IPv4 addresses and L4 ports.
struct FlowKey {
    uint32_t src_ip = 0;
    uint32_t dst_ip = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t protocol = 0;  // IPPROTO_TCP (6), IPPROTO_UDP (17), IPPROTO_ICMP (1), etc.

    // Returns a direction-invariant canonical key so A->B and B->A map identically.
    [[nodiscard]] FlowKey canonical() const noexcept;

    [[nodiscard]] bool operator==(const FlowKey& other) const noexcept;
    [[nodiscard]] bool operator!=(const FlowKey& other) const noexcept {
        return !(*this == other);
    }
};

// Symmetric 64-bit hash guaranteeing hash(A->B) == hash(B->A).
// Used in M2 to dispatch bidirectional flow packets to the same lock-free worker shard.
struct SymmetricFlowHash {
    [[nodiscard]] std::size_t operator()(const FlowKey& key) const noexcept;
};

[[nodiscard]] uint64_t symmetric_flow_hash64(const FlowKey& key) noexcept;
[[nodiscard]] std::string format_ipv4_host_order(uint32_t ip_host_order);

}  // namespace netguard
