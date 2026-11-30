#include "netguard/flow_key.hpp"

#include <array>
#include <cstdio>

namespace netguard {

FlowKey FlowKey::canonical() const noexcept {
    FlowKey key = *this;
    const bool reverse =
        (key.src_ip > key.dst_ip) ||
        (key.src_ip == key.dst_ip && key.src_port > key.dst_port);
    if (reverse) {
        const uint32_t tmp_ip = key.src_ip;
        key.src_ip = key.dst_ip;
        key.dst_ip = tmp_ip;

        const uint16_t tmp_port = key.src_port;
        key.src_port = key.dst_port;
        key.dst_port = tmp_port;
    }
    return key;
}

bool FlowKey::operator==(const FlowKey& other) const noexcept {
    return src_ip == other.src_ip &&
           dst_ip == other.dst_ip &&
           src_port == other.src_port &&
           dst_port == other.dst_port &&
           protocol == other.protocol &&
           addr_family == other.addr_family;
}

uint64_t symmetric_flow_hash64(const FlowKey& key, const SipHashKey& seed) noexcept {
    const FlowKey c = key.canonical();
    std::array<uint8_t, 14> wire{};
    wire[0] = c.addr_family;
    wire[1] = c.protocol;
    wire[2] = static_cast<uint8_t>((c.src_ip >> 24) & 0xFFU);
    wire[3] = static_cast<uint8_t>((c.src_ip >> 16) & 0xFFU);
    wire[4] = static_cast<uint8_t>((c.src_ip >> 8) & 0xFFU);
    wire[5] = static_cast<uint8_t>(c.src_ip & 0xFFU);
    wire[6] = static_cast<uint8_t>((c.dst_ip >> 24) & 0xFFU);
    wire[7] = static_cast<uint8_t>((c.dst_ip >> 16) & 0xFFU);
    wire[8] = static_cast<uint8_t>((c.dst_ip >> 8) & 0xFFU);
    wire[9] = static_cast<uint8_t>(c.dst_ip & 0xFFU);
    wire[10] = static_cast<uint8_t>((c.src_port >> 8) & 0xFFU);
    wire[11] = static_cast<uint8_t>(c.src_port & 0xFFU);
    wire[12] = static_cast<uint8_t>((c.dst_port >> 8) & 0xFFU);
    wire[13] = static_cast<uint8_t>(c.dst_port & 0xFFU);
    return siphash24(wire.data(), wire.size(), seed);
}

uint64_t symmetric_flow_hash64(const FlowKey& key) noexcept {
    return symmetric_flow_hash64(key, process_siphash_key());
}

std::size_t SymmetricFlowHash::operator()(const FlowKey& flow) const noexcept {
    return static_cast<std::size_t>(symmetric_flow_hash64(flow, key));
}

std::string format_ipv4_host_order(uint32_t ip_host_order) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  (ip_host_order >> 24) & 0xFFU,
                  (ip_host_order >> 16) & 0xFFU,
                  (ip_host_order >> 8) & 0xFFU,
                  ip_host_order & 0xFFU);
    return std::string(buf);
}

}  // namespace netguard
