#include "netguard/flow_key.hpp"

#include <cstdio>

namespace netguard {

namespace {

// SplitMix64 finalizer for strong avalanche across 5-tuple fields.
inline uint64_t mix64(uint64_t x) noexcept {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

}  // namespace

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
           protocol == other.protocol;
}

uint64_t symmetric_flow_hash64(const FlowKey& key) noexcept {
    const FlowKey c = key.canonical();
    const uint64_t ip_pair =
        (static_cast<uint64_t>(c.src_ip) << 32) | static_cast<uint64_t>(c.dst_ip);
    const uint64_t port_proto =
        (static_cast<uint64_t>(c.src_port) << 24) |
        (static_cast<uint64_t>(c.dst_port) << 8) |
        static_cast<uint64_t>(c.protocol);
    return mix64(ip_pair ^ mix64(port_proto));
}

std::size_t SymmetricFlowHash::operator()(const FlowKey& key) const noexcept {
    return static_cast<std::size_t>(symmetric_flow_hash64(key));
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
