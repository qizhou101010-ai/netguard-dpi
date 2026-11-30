#pragma once

#include <cstdint>

#include "netguard/flow_key.hpp"

namespace netguard {

enum class L4Protocol : uint8_t {
    Unknown = 0,
    ICMP = 1,
    TCP = 6,
    UDP = 17,
};

struct TcpFlags {
    uint8_t fin : 1;
    uint8_t syn : 1;
    uint8_t rst : 1;
    uint8_t psh : 1;
    uint8_t ack : 1;
    uint8_t urg : 1;
    uint8_t reserved : 2;

    [[nodiscard]] bool is_syn_only() const noexcept {
        return syn == 1 && ack == 0 && rst == 0 && fin == 0;
    }
};

// Flat value-type packet metadata passed on the hot path (zero heap allocation).
struct PacketView {
    uint64_t timestamp_us = 0;
    uint32_t capture_len = 0;
    uint32_t wire_len = 0;

    FlowKey flow{};
    uint64_t sym_hash = 0;

    uint16_t vlan_id = 0;
    bool has_vlan = false;
    bool is_ipv4 = false;
    bool is_ipv4_fragment = false;
    bool is_malformed = false;

    L4Protocol l4_proto = L4Protocol::Unknown;
    TcpFlags tcp_flags{};
    uint32_t tcp_seq = 0;
    uint32_t tcp_ack = 0;
    uint16_t payload_len = 0;
    const uint8_t* payload_ptr = nullptr;
};

}  // namespace netguard
