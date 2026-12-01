#include "netguard/flow_key.hpp"

#include <array>
#include <cstdio>
#include <cstring>

namespace netguard {

FlowKey FlowKey::canonical() const noexcept {
    FlowKey key = *this;
    bool reverse = false;
    if (key.addr_family == 6) {
        const int cmp = std::memcmp(key.src_ip6.data(), key.dst_ip6.data(), 16);
        reverse = (cmp > 0) || (cmp == 0 && key.src_port > key.dst_port);
        if (reverse) {
            const auto tmp_ip6 = key.src_ip6;
            key.src_ip6 = key.dst_ip6;
            key.dst_ip6 = tmp_ip6;

            const uint16_t tmp_port = key.src_port;
            key.src_port = key.dst_port;
            key.dst_port = tmp_port;
        }
        return key;
    }

    reverse = (key.src_ip > key.dst_ip) ||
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
    if (addr_family != other.addr_family ||
        protocol != other.protocol ||
        src_port != other.src_port ||
        dst_port != other.dst_port) {
        return false;
    }
    if (addr_family == 6) {
        return src_ip6 == other.src_ip6 && dst_ip6 == other.dst_ip6;
    }
    return src_ip == other.src_ip && dst_ip == other.dst_ip;
}

uint64_t symmetric_flow_hash64(const FlowKey& key, const SipHashKey& seed) noexcept {
    const FlowKey c = key.canonical();
    if (c.addr_family == 6) {
        std::array<uint8_t, 38> wire{};
        wire[0] = c.addr_family;
        wire[1] = c.protocol;
        std::memcpy(wire.data() + 2, c.src_ip6.data(), 16);
        std::memcpy(wire.data() + 18, c.dst_ip6.data(), 16);
        wire[34] = static_cast<uint8_t>((c.src_port >> 8) & 0xFFU);
        wire[35] = static_cast<uint8_t>(c.src_port & 0xFFU);
        wire[36] = static_cast<uint8_t>((c.dst_port >> 8) & 0xFFU);
        wire[37] = static_cast<uint8_t>(c.dst_port & 0xFFU);
        return siphash24(wire.data(), wire.size(), seed);
    }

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
