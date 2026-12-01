#include "netguard/packet_parser.hpp"

#include <algorithm>
#include <cstring>

namespace netguard {

namespace {

inline constexpr std::size_t kMaxEncapDepth = 8;

inline uint16_t read_be16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) |
                                 static_cast<uint16_t>(p[1]));
}

inline uint32_t read_be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

bool parse_l4_common(const uint8_t* base,
                     std::size_t l4_offset,
                     std::size_t l4_len,
                     uint8_t proto,
                     uint8_t addr_family,
                     const SipHashKey& sip_key,
                     PacketMeta& out) noexcept {
    const uint8_t* l4 = base + l4_offset;

    if (proto == 6U) {  // TCP
        if (l4_len < 20U) {
            out.is_malformed = 1;
            return false;
        }
        const std::size_t data_off = static_cast<std::size_t>((l4[12] >> 4) & 0x0FU) * 4U;
        if (data_off < 20U || data_off > l4_len) {
            out.is_malformed = 1;
            return false;
        }
        out.l4_proto = static_cast<uint8_t>(L4Protocol::TCP);
        out.flow.src_port = read_be16(l4);
        out.flow.dst_port = read_be16(l4 + 2);
        out.tcp_seq = read_be32(l4 + 4);
        out.tcp_ack = read_be32(l4 + 8);

        const uint8_t flags = l4[13];
        out.tcp_flags.fin = (flags & 0x01U) ? 1 : 0;
        out.tcp_flags.syn = (flags & 0x02U) ? 1 : 0;
        out.tcp_flags.rst = (flags & 0x04U) ? 1 : 0;
        out.tcp_flags.psh = (flags & 0x08U) ? 1 : 0;
        out.tcp_flags.ack = (flags & 0x10U) ? 1 : 0;
        out.tcp_flags.urg = (flags & 0x20U) ? 1 : 0;

        const std::size_t poff = l4_offset + data_off;
        const std::size_t plen = l4_len - data_off;
        out.payload_offset = poff <= 65535U ? static_cast<uint16_t>(poff) : 0U;
        out.payload_len = plen <= 65535U ? static_cast<uint16_t>(plen) : 65535U;
        out.sym_hash = symmetric_flow_hash64(out.flow, sip_key);
        return true;
    }

    if (proto == 17U) {  // UDP
        if (l4_len < 8U) {
            out.is_malformed = 1;
            return false;
        }
        out.l4_proto = static_cast<uint8_t>(L4Protocol::UDP);
        out.flow.src_port = read_be16(l4);
        out.flow.dst_port = read_be16(l4 + 2);
        const std::size_t poff = l4_offset + 8U;
        const std::size_t plen = l4_len - 8U;
        out.payload_offset = poff <= 65535U ? static_cast<uint16_t>(poff) : 0U;
        out.payload_len = plen <= 65535U ? static_cast<uint16_t>(plen) : 65535U;
        out.sym_hash = symmetric_flow_hash64(out.flow, sip_key);
        return true;
    }

    if (addr_family == 4U && proto == 1U) {  // ICMPv4
        if (l4_len < 8U) {
            out.is_malformed = 1;
            return false;
        }
        out.l4_proto = static_cast<uint8_t>(L4Protocol::ICMP);
        const uint8_t icmp_type = l4[0];
        // ICMPv4 errors carrying embedded original IPv4 header + 8 bytes of L4 header:
        // Type 3 (Destination Unreachable, e.g. Code 3 Port Unreachable),
        // Type 11 (Time Exceeded), Type 12 (Parameter Problem).
        if (icmp_type == 3U || icmp_type == 11U || icmp_type == 12U) {
            if (l4_len < 8U + 20U) {
                out.is_malformed = 1;
                return false;
            }
            const uint8_t* inner = l4 + 8U;
            const std::size_t inner_rem = l4_len - 8U;
            const uint8_t inner_ver = static_cast<uint8_t>(inner[0] >> 4);
            const std::size_t inner_ihl = static_cast<std::size_t>(inner[0] & 0x0FU) * 4U;
            if (inner_ver != 4U || inner_ihl < 20U || inner_ihl > inner_rem) {
                out.is_malformed = 1;
                return false;
            }
            const uint8_t inner_proto = inner[9];
            FlowKey inner_key{};
            inner_key.addr_family = 4;
            inner_key.protocol = inner_proto;
            inner_key.src_ip = read_be32(inner + 12);
            inner_key.dst_ip = read_be32(inner + 16);

            if (inner_proto == 6U || inner_proto == 17U) {
                if (inner_rem < inner_ihl + 4U) {
                    out.is_malformed = 1;
                    return false;
                }
                inner_key.src_port = read_be16(inner + inner_ihl);
                inner_key.dst_port = read_be16(inner + inner_ihl + 2);
            }
            out.is_icmp_error = 1;
            out.flow = inner_key;
            out.sym_hash = symmetric_flow_hash64(out.flow, sip_key);
            return true;
        }
        out.sym_hash = symmetric_flow_hash64(out.flow, sip_key);
        return true;
    }

    if (addr_family == 6U && proto == 58U) {  // ICMPv6
        if (l4_len < 8U) {
            out.is_malformed = 1;
            return false;
        }
        out.l4_proto = static_cast<uint8_t>(L4Protocol::ICMP);
        const uint8_t icmp6_type = l4[0];
        // ICMPv6 error messages: Type 1 (Dest Unreachable), Type 2 (Packet Too Big),
        // Type 3 (Time Exceeded), Type 4 (Parameter Problem).
        if (icmp6_type >= 1U && icmp6_type <= 4U) {
            if (l4_len < 8U + 40U) {
                out.is_malformed = 1;
                return false;
            }
            const uint8_t* inner = l4 + 8U;
            const std::size_t inner_rem = l4_len - 8U;
            if ((inner[0] >> 4) != 6U) {
                out.is_malformed = 1;
                return false;
            }
            const uint8_t inner_proto = inner[6];
            FlowKey inner_key{};
            inner_key.addr_family = 6;
            inner_key.protocol = inner_proto;
            std::memcpy(inner_key.src_ip6.data(), inner + 8, 16);
            std::memcpy(inner_key.dst_ip6.data(), inner + 24, 16);
            if ((inner_proto == 6U || inner_proto == 17U) && inner_rem >= 44U) {
                inner_key.src_port = read_be16(inner + 40);
                inner_key.dst_port = read_be16(inner + 42);
            }
            out.is_icmp_error = 1;
            out.flow = inner_key;
            out.sym_hash = symmetric_flow_hash64(out.flow, sip_key);
            return true;
        }
        out.sym_hash = symmetric_flow_hash64(out.flow, sip_key);
        return true;
    }

    // Unknown L3 tunnel / protocol (e.g., GRE 47, IP-in-IP 4, ESP 50):
    // Keep as an outer L3-only flow without attempting to forge an inner 5-tuple.
    out.is_unknown_tunnel = 1;
    out.l4_proto = static_cast<uint8_t>(L4Protocol::Unknown);
    out.flow.src_port = 0;
    out.flow.dst_port = 0;
    out.sym_hash = symmetric_flow_hash64(out.flow, sip_key);
    return true;
}

}  // namespace

bool parse_l3_datagram(const uint8_t* base,
                       std::size_t total_len,
                       std::size_t l3_offset,
                       uint16_t ether_type,
                       const SipHashKey& sip_key,
                       PacketMeta& out) noexcept {
    if (base == nullptr || l3_offset >= total_len) {
        out.is_malformed = 1;
        return false;
    }

    const uint8_t* l3 = base + l3_offset;
    const std::size_t rem = total_len - l3_offset;
    out.l3_offset = l3_offset <= 65535U ? static_cast<uint16_t>(l3_offset) : 0U;

    if (ether_type == kEtherTypeIPv4) {
        if (rem < 20U) {
            out.is_malformed = 1;
            return false;
        }
        const uint8_t version = static_cast<uint8_t>(l3[0] >> 4);
        const std::size_t ihl_bytes = static_cast<std::size_t>(l3[0] & 0x0FU) * 4U;
        if (version != 4U || ihl_bytes < 20U || ihl_bytes > rem) {
            out.is_malformed = 1;
            return false;
        }

        const uint16_t ip_total_len = read_be16(l3 + 2);
        if (ip_total_len < ihl_bytes) {
            out.is_malformed = 1;
            return false;
        }
        const std::size_t eff_l3_len = std::min<std::size_t>(ip_total_len, rem);
        if (eff_l3_len < ihl_bytes) {
            out.is_malformed = 1;
            return false;
        }

        out.is_ipv4 = 1;
        out.l3_header_len = static_cast<uint16_t>(ihl_bytes);
        out.l3_total_len = static_cast<uint16_t>(eff_l3_len);

        out.flow = FlowKey{};
        out.flow.addr_family = 4;
        out.flow.protocol = l3[9];
        out.flow.src_ip = read_be32(l3 + 12);
        out.flow.dst_ip = read_be32(l3 + 16);

        const uint16_t flags_frag = read_be16(l3 + 6);
        const bool mf = (flags_frag & 0x2000U) != 0;
        const uint16_t frag_off = static_cast<uint16_t>((flags_frag & 0x1FFFU) * 8U);

        if (mf || frag_off > 0U) {
            out.is_fragment = 1;
            out.is_ipv4_fragment = 1;
            out.frag_mf = mf ? 1 : 0;
            out.frag_offset = frag_off;
            out.frag_id = read_be16(l3 + 4);
            // Do NOT parse L4 ports or hash fragments before reassembly!
            out.sym_hash = 0;
            return true;
        }

        return parse_l4_common(base,
                               l3_offset + ihl_bytes,
                               eff_l3_len - ihl_bytes,
                               out.flow.protocol,
                               4U,
                               sip_key,
                               out);
    }

    if (ether_type == kEtherTypeIPv6) {
        if (rem < 40U) {
            out.is_malformed = 1;
            return false;
        }
        if ((l3[0] >> 4) != 6U) {
            out.is_malformed = 1;
            return false;
        }

        const uint16_t payload_len = read_be16(l3 + 4);
        const std::size_t eff_l3_len = std::min<std::size_t>(40U + payload_len, rem);

        out.is_ipv6 = 1;
        out.l3_total_len = eff_l3_len <= 65535U ? static_cast<uint16_t>(eff_l3_len) : 65535U;

        out.flow = FlowKey{};
        out.flow.addr_family = 6;
        std::memcpy(out.flow.src_ip6.data(), l3 + 8, 16);
        std::memcpy(out.flow.dst_ip6.data(), l3 + 24, 16);

        uint8_t next_hdr = l3[6];
        std::size_t cursor = 40U;

        for (std::size_t depth = 0; depth < kMaxEncapDepth; ++depth) {
            if (next_hdr == 44U) {  // IPv6 Fragment Extension Header (RFC 8200 / RFC 5722)
                if (cursor + 8U > eff_l3_len) {
                    out.is_malformed = 1;
                    return false;
                }
                const uint8_t* fh = l3 + cursor;
                const uint8_t inner_next = fh[0];
                const uint16_t off_flags = read_be16(fh + 2);
                const uint16_t frag_off = static_cast<uint16_t>(off_flags & 0xFFF8U);
                const bool mf = (off_flags & 0x0001U) != 0;
                const uint32_t frag_id32 = read_be32(fh + 4);

                cursor += 8U;
                next_hdr = inner_next;
                out.flow.protocol = inner_next;
                out.l3_header_len = static_cast<uint16_t>(cursor);

                if (mf || frag_off > 0U) {
                    out.is_fragment = 1;
                    out.frag_mf = mf ? 1 : 0;
                    out.frag_offset = frag_off;
                    out.frag_id = frag_id32;
                    out.sym_hash = 0;
                    return true;
                }
                continue;
            }

            if (next_hdr == 0U || next_hdr == 43U || next_hdr == 60U) {
                // Hop-by-Hop, Routing, or Destination Options
                if (cursor + 2U > eff_l3_len) {
                    out.is_malformed = 1;
                    return false;
                }
                const uint8_t ext_next = l3[cursor];
                const std::size_t ext_len = (static_cast<std::size_t>(l3[cursor + 1]) + 1U) * 8U;
                if (cursor + ext_len > eff_l3_len) {
                    out.is_malformed = 1;
                    return false;
                }
                cursor += ext_len;
                next_hdr = ext_next;
                continue;
            }
            break;
        }

        out.flow.protocol = next_hdr;
        out.l3_header_len = static_cast<uint16_t>(cursor);
        return parse_l4_common(base,
                               l3_offset + cursor,
                               eff_l3_len - cursor,
                               next_hdr,
                               6U,
                               sip_key,
                               out);
    }

    return false;
}

bool parse_l2_frame(const uint8_t* data,
                    std::size_t caplen,
                    uint32_t wirelen,
                    uint64_t timestamp_us,
                    const SipHashKey& sip_key,
                    PacketMeta& out) noexcept {
    out = PacketMeta{};
    out.timestamp_us = timestamp_us;
    out.caplen = static_cast<uint32_t>(caplen);
    out.wirelen = wirelen > 0 ? wirelen : out.caplen;
    out.truncated = (out.caplen < out.wirelen || out.caplen > kMaxSlotBytes) ? 1 : 0;

    if (data == nullptr || caplen < 14U) {
        out.is_malformed = 1;
        return false;
    }

    std::size_t offset = 12U;
    uint16_t ether_type = read_be16(data + offset);
    offset += 2U;

    // Strip stacked 802.1Q / 802.1AD (QinQ) / MPLS / PPPoE encapsulations in fixed order.
    for (std::size_t depth = 0; depth < kMaxEncapDepth; ++depth) {
        if (ether_type == kEtherTypeVlan8021Q ||
            ether_type == kEtherTypeVlan8021AD ||
            ether_type == kEtherTypeVlanQinQ) {
            if (offset + 4U > caplen) {
                out.is_malformed = 1;
                return false;
            }
            out.has_vlan = 1;
            out.vlan_id = static_cast<uint16_t>(read_be16(data + offset) & 0x0FFFU);
            ether_type = read_be16(data + offset + 2U);
            offset += 4U;
            continue;
        }

        if (ether_type == kEtherTypeMplsUnicast || ether_type == kEtherTypeMplsMulticast) {
            out.has_mpls = 1;
            bool found_bos = false;
            for (std::size_t label_idx = 0; label_idx < kMaxEncapDepth; ++label_idx) {
                if (offset + 4U > caplen) {
                    out.is_malformed = 1;
                    return false;
                }
                const bool bos = (data[offset + 2U] & 0x01U) != 0;
                offset += 4U;
                if (bos) {
                    found_bos = true;
                    break;
                }
            }
            if (!found_bos || offset >= caplen) {
                out.is_malformed = 1;
                return false;
            }
            const uint8_t ip_ver = static_cast<uint8_t>(data[offset] >> 4);
            if (ip_ver == 4U) {
                ether_type = kEtherTypeIPv4;
            } else if (ip_ver == 6U) {
                ether_type = kEtherTypeIPv6;
            } else {
                return false;
            }
            break;
        }

        if (ether_type == kEtherTypePppoeSession) {
            // 6-byte PPPoE header + 2-byte PPP protocol ID
            if (offset + 8U > caplen) {
                out.is_malformed = 1;
                return false;
            }
            out.has_pppoe = 1;
            const uint16_t ppp_proto = read_be16(data + offset + 6U);
            offset += 8U;
            if (ppp_proto == 0x0021U) {
                ether_type = kEtherTypeIPv4;
            } else if (ppp_proto == 0x0057U) {
                ether_type = kEtherTypeIPv6;
            } else {
                return false;
            }
            break;
        }

        break;
    }

    if (ether_type != kEtherTypeIPv4 && ether_type != kEtherTypeIPv6) {
        return false;
    }

    return parse_l3_datagram(data, caplen, offset, ether_type, sip_key, out);
}

}  // namespace netguard
