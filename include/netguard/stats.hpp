#pragma once

#include <cstdint>

namespace netguard {

struct ParseStats {
    uint64_t total_packets = 0;
    uint64_t total_bytes = 0;
    uint64_t ipv4_packets = 0;
    uint64_t non_ipv4_packets = 0;
    uint64_t vlan_packets = 0;
    uint64_t ipv4_fragments = 0;
    uint64_t tcp_packets = 0;
    uint64_t tcp_syn_only_packets = 0;
    uint64_t tcp_rst_packets = 0;
    uint64_t udp_packets = 0;
    uint64_t icmp_packets = 0;
    uint64_t other_l4_packets = 0;
    uint64_t malformed_packets = 0;
};

}  // namespace netguard
