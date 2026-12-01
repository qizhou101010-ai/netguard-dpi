#include "netguard/anomaly_detector.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdio>
#include <cstring>

#include "netguard/flow_table.hpp"

namespace netguard {

namespace {

inline uint16_t read_be16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) |
                                 static_cast<uint16_t>(p[1]));
}

inline void write_detail(AlertEvent& ev, const char* text) noexcept {
    ev.detail.fill('\0');
    if (text == nullptr) {
        return;
    }
    const std::size_t max_copy = ev.detail.size() - 1U;
    std::size_t i = 0;
    while (i < max_copy && text[i] != '\0') {
        ev.detail[i] = text[i];
        ++i;
    }
    ev.detail[i] = '\0';
}

inline bool elapsed_ge(uint64_t now_us, uint64_t start_us, uint64_t window_us) noexcept {
    return now_us >= start_us && (now_us - start_us) >= window_us;
}

}  // namespace

bool parse_dns_qname(const uint8_t* payload,
                     std::size_t payload_len,
                     bool is_tcp,
                     char* out_qname,
                     std::size_t out_capacity) noexcept {
    if (payload == nullptr || out_qname == nullptr || out_capacity < 2U) {
        return false;
    }
    out_qname[0] = '\0';

    std::size_t dns_base = 0;
    if (is_tcp) {
        if (payload_len < 14U) {
            return false;
        }
        const uint16_t tcp_dns_len = read_be16(payload);
        if (tcp_dns_len < 12U) {
            return false;
        }
        dns_base = 2U;
        payload_len = std::min<std::size_t>(payload_len, 2U + tcp_dns_len);
    }

    if (payload_len < dns_base + 12U) {
        return false;
    }

    const uint8_t* dns = payload + dns_base;
    const std::size_t dns_len = payload_len - dns_base;

    const uint16_t flags = read_be16(dns + 2U);
    const bool is_query = (flags & 0x8000U) == 0U;
    const uint16_t qdcount = read_be16(dns + 4U);
    if (!is_query || qdcount == 0U) {
        return false;
    }

    std::size_t pos = 12U;
    std::size_t out_len = 0;
    std::size_t jumps = 0;
    constexpr std::size_t kMaxJumps = 8;

    while (pos < dns_len) {
        const uint8_t label_len = dns[pos];
        if (label_len == 0U) {
            break;
        }
        if ((label_len & 0xC0U) == 0xC0U) {
            // Compression pointer
            if (pos + 1U >= dns_len || jumps >= kMaxJumps) {
                return false;
            }
            const std::size_t ptr =
                (static_cast<std::size_t>(label_len & 0x3FU) << 8) | dns[pos + 1U];
            if (ptr >= dns_len || ptr == pos) {
                return false;
            }
            pos = ptr;
            jumps++;
            continue;
        }
        if ((label_len & 0xC0U) != 0U) {
            return false;  // Invalid label header bits
        }
        pos++;
        if (pos + label_len > dns_len) {
            return false;
        }
        if (out_len > 0U) {
            if (out_len + 1U >= out_capacity) {
                break;
            }
            out_qname[out_len++] = '.';
        }
        for (uint8_t i = 0; i < label_len; ++i) {
            if (out_len + 1U >= out_capacity) {
                break;
            }
            const uint8_t c = dns[pos + i];
            out_qname[out_len++] = (c >= 0x20U && c < 0x7FU) ? static_cast<char>(c) : '?';
        }
        pos += label_len;
    }

    out_qname[out_len] = '\0';
    return out_len > 0U;
}

double compute_shannon_entropy(const char* data, std::size_t len) noexcept {
    if (data == nullptr || len == 0U) {
        return 0.0;
    }
    std::array<uint32_t, 256> freq{};
    for (std::size_t i = 0; i < len; ++i) {
        freq[static_cast<unsigned char>(data[i])]++;
    }

    double entropy = 0.0;
    const double inv_len = 1.0 / static_cast<double>(len);
    for (uint32_t count : freq) {
        if (count > 0U) {
            const double p = static_cast<double>(count) * inv_len;
            entropy -= p * std::log2(p);
        }
    }
    return entropy;
}

DnsQueryFeatures analyze_dns_qname(const char* qname) noexcept {
    DnsQueryFeatures feat{};
    if (qname == nullptr || qname[0] == '\0') {
        return feat;
    }

    const std::size_t total_len = std::strlen(qname);
    if (total_len == 0U) {
        return feat;
    }

    // Track label boundaries without dynamic allocation (RFC 1035 max 127 labels).
    std::array<std::size_t, 128> label_starts{};
    std::array<std::size_t, 128> label_lens{};
    std::size_t num_labels = 0;

    std::size_t cur_start = 0;
    for (std::size_t i = 0; i <= total_len; ++i) {
        if (i == total_len || qname[i] == '.') {
            const std::size_t l = i - cur_start;
            if (l > 0U && num_labels < label_starts.size()) {
                label_starts[num_labels] = cur_start;
                label_lens[num_labels] = l;
                if (l > feat.max_label_len) {
                    feat.max_label_len = static_cast<uint16_t>(l);
                }
                num_labels++;
            }
            cur_start = i + 1U;
        }
    }

    if (num_labels == 0U) {
        return feat;
    }

    feat.valid = true;
    feat.qname_len = static_cast<uint16_t>(std::min<std::size_t>(total_len, 65535U));
    feat.label_count = static_cast<uint8_t>(std::min<std::size_t>(num_labels, 255U));

    // Subdomain = labels before eTLD+1 (last 2 labels) when >= 3 labels; else first label.
    const std::size_t sub_label_count = (num_labels >= 3U) ? (num_labels - 2U) : 1U;
    std::array<char, 256> sub_buf{};
    std::size_t sub_len = 0;
    for (std::size_t li = 0; li < sub_label_count; ++li) {
        const std::size_t s = label_starts[li];
        const std::size_t l = label_lens[li];
        for (std::size_t j = 0; j < l && sub_len < sub_buf.size(); ++j) {
            sub_buf[sub_len++] = qname[s + j];
        }
    }

    feat.subdomain_len = static_cast<uint16_t>(sub_len);
    feat.subdomain_entropy = compute_shannon_entropy(sub_buf.data(), sub_len);
    return feat;
}

AnomalyDetector::AnomalyDetector(const AnomalyConfig& config) : config_(config) {
    syn_per_slash24_.reserve(config_.max_tracked_slash24);
    scan_per_src_.reserve(config_.max_tracked_scanners);
}

uint32_t AnomalyDetector::extract_slash24(const FlowKey& flow) noexcept {
    if (flow.addr_family == 6U) {
        return (static_cast<uint32_t>(flow.src_ip6[0]) << 24) |
               (static_cast<uint32_t>(flow.src_ip6[1]) << 16) |
               (static_cast<uint32_t>(flow.src_ip6[2]) << 8) |
               static_cast<uint32_t>(flow.src_ip6[3]);
    }
    return flow.src_ip & 0xFFFFFF00U;
}

void AnomalyDetector::evict_syn_bucket(uint64_t now_us) {
    if (syn_per_slash24_.empty()) {
        return;
    }
    auto victim = syn_per_slash24_.begin();
    for (auto it = syn_per_slash24_.begin(); it != syn_per_slash24_.end(); ++it) {
        if (elapsed_ge(now_us, it->second.window_start_us, config_.syn_window_us)) {
            victim = it;
            break;
        }
        if (it->second.window_start_us < victim->second.window_start_us) {
            victim = it;
        }
    }
    syn_per_slash24_.erase(victim);
}

void AnomalyDetector::evict_scan_bucket(uint64_t now_us) {
    if (scan_per_src_.empty()) {
        return;
    }
    auto victim = scan_per_src_.begin();
    for (auto it = scan_per_src_.begin(); it != scan_per_src_.end(); ++it) {
        if (elapsed_ge(now_us, it->second.window_start_us, config_.port_scan_window_us)) {
            victim = it;
            break;
        }
        if (it->second.last_seen_us < victim->second.last_seen_us) {
            victim = it;
        }
    }
    scan_per_src_.erase(victim);
}

void AnomalyDetector::on_syn_packet(const PacketSlot& slot,
                                    bool dropped_by_flow_table,
                                    uint64_t now_us,
                                    AlertAggregator& aggregator) {
    stats_.syn_packets_observed++;

    const uint32_t slash24 = extract_slash24(slot.flow);

    // 1. Update global shard SYN window (catches distributed spoofed-source SYN floods)
    if (!global_syn_initialized_ ||
        elapsed_ge(now_us, global_syn_window_start_us_, config_.syn_window_us)) {
        global_syn_initialized_ = true;
        global_syn_window_start_us_ = now_us;
        global_syn_count_ = 0;
    }
    global_syn_count_++;

    // 2. Update per-/24 SYN window
    auto syn_it = syn_per_slash24_.find(slash24);
    if (syn_it == syn_per_slash24_.end()) {
        if (syn_per_slash24_.size() >= config_.max_tracked_slash24) {
            evict_syn_bucket(now_us);
        }
        syn_it = syn_per_slash24_.emplace(slash24, SynBucket{now_us, 0U, 0U}).first;
    } else if (elapsed_ge(now_us, syn_it->second.window_start_us, config_.syn_window_us)) {
        syn_it->second.window_start_us = now_us;
        syn_it->second.syn_count = 0;
        syn_it->second.drop_count = 0;
    }

    SynBucket& sb = syn_it->second;
    sb.syn_count++;
    if (dropped_by_flow_table) {
        sb.drop_count++;
    }

    const bool per_slash24_flood =
        sb.syn_count >= config_.syn_flood_per_slash24_threshold ||
        (config_.alert_on_syn_pool_drop && dropped_by_flow_table);
    const bool global_flood = global_syn_count_ >= config_.syn_flood_global_threshold;

    if (per_slash24_flood || global_flood) {
        stats_.syn_flood_hits++;
        AlertEvent ev{};
        ev.timestamp_us = now_us;
        ev.rule_id = AlertRuleId::SynFlood;
        ev.severity = AlertSeverity::High;
        ev.addr_family = slot.flow.addr_family;
        ev.peer_slash24 = per_slash24_flood ? slash24 : 0U;
        ev.src_ip = slot.flow.src_ip;
        ev.dst_ip = slot.flow.dst_ip;
        ev.src_port = slot.flow.src_port;
        ev.dst_port = slot.flow.dst_port;
        ev.l4_proto = slot.l4_proto;
        ev.metric_value = per_slash24_flood ? static_cast<double>(sb.syn_count)
                                            : static_cast<double>(global_syn_count_);
        if (dropped_by_flow_table) {
            write_detail(ev, "syn_flood_embryonic_quota_exceeded");
        } else if (per_slash24_flood) {
            write_detail(ev, "syn_flood_per_slash24_rate");
        } else {
            write_detail(ev, "syn_flood_distributed_global_rate");
        }
        aggregator.submit(ev, now_us);
    }

    // 3. Per-source TCP SYN Port Scan detection (distinct destination ports in sliding window)
    const uint32_t src_key =
        slot.flow.addr_family == 4U ? slot.flow.src_ip : slash24;
    auto scan_it = scan_per_src_.find(src_key);
    if (scan_it == scan_per_src_.end()) {
        if (scan_per_src_.size() >= config_.max_tracked_scanners) {
            evict_scan_bucket(now_us);
        }
        ScanBucket fresh{};
        fresh.window_start_us = now_us;
        fresh.last_seen_us = now_us;
        fresh.ports[0] = slot.flow.dst_port;
        fresh.port_count = 1;
        scan_per_src_.emplace(src_key, fresh);
        return;
    }

    ScanBucket& scan = scan_it->second;
    if (elapsed_ge(now_us, scan.window_start_us, config_.port_scan_window_us)) {
        scan.window_start_us = now_us;
        scan.port_count = 0;
    }
    scan.last_seen_us = now_us;

    bool seen = false;
    for (uint8_t i = 0; i < scan.port_count; ++i) {
        if (scan.ports[i] == slot.flow.dst_port) {
            seen = true;
            break;
        }
    }
    if (!seen && scan.port_count < ScanBucket::kMaxPorts) {
        scan.ports[scan.port_count++] = slot.flow.dst_port;
    }

    if (scan.port_count >= config_.port_scan_distinct_ports_threshold) {
        stats_.port_scan_hits++;
        AlertEvent ev{};
        ev.timestamp_us = now_us;
        ev.rule_id = AlertRuleId::PortScan;
        ev.severity = AlertSeverity::Medium;
        ev.addr_family = slot.flow.addr_family;
        ev.peer_slash24 = slash24;
        ev.src_ip = slot.flow.src_ip;
        ev.dst_ip = slot.flow.dst_ip;
        ev.src_port = slot.flow.src_port;
        ev.dst_port = slot.flow.dst_port;
        ev.l4_proto = slot.l4_proto;
        ev.metric_value = static_cast<double>(scan.port_count);
        write_detail(ev, "tcp_syn_distinct_dst_port_scan");
        aggregator.submit(ev, now_us);
    }
}

void AnomalyDetector::on_dns_packet(const PacketSlot& slot,
                                    FlowEntry* entry,
                                    uint64_t now_us,
                                    AlertAggregator& aggregator) {
    if (slot.payload_offset >= slot.copy_len || slot.payload_len == 0U) {
        return;
    }
    const std::size_t avail =
        std::min<std::size_t>(slot.payload_len, slot.copy_len - slot.payload_offset);
    const bool is_tcp = (slot.l4_proto == static_cast<uint8_t>(L4Protocol::TCP));

    std::array<char, 256> qname{};
    if (!parse_dns_qname(slot.bytes.data() + slot.payload_offset,
                         avail,
                         is_tcp,
                         qname.data(),
                         qname.size())) {
        return;
    }

    stats_.dns_queries_inspected++;

    // Persist full lossless DNS QNAME into FlowEntry (avoids nDPI's 79-char host_server_name cap).
    if (entry != nullptr) {
        std::memcpy(entry->dns_query.data(), qname.data(), entry->dns_query.size());
        entry->dns_query.back() = '\0';
    }

    const DnsQueryFeatures feat = analyze_dns_qname(qname.data());
    if (!feat.valid) {
        return;
    }

    const bool high_entropy_sub =
        (feat.subdomain_len >= config_.dns_min_subdomain_len &&
         feat.subdomain_entropy >= config_.dns_entropy_threshold);
    const bool oversized_qname = feat.qname_len >= config_.dns_max_qname_len;
    const bool oversized_label = feat.max_label_len >= config_.dns_max_label_len;

    if (high_entropy_sub || oversized_qname || oversized_label) {
        stats_.dns_tunnel_hits++;
        AlertEvent ev{};
        ev.timestamp_us = now_us;
        ev.rule_id = AlertRuleId::DnsTunneling;
        ev.severity = AlertSeverity::High;
        ev.addr_family = slot.flow.addr_family;
        ev.peer_slash24 = extract_slash24(slot.flow);
        ev.src_ip = slot.flow.src_ip;
        ev.dst_ip = slot.flow.dst_ip;
        ev.src_port = slot.flow.src_port;
        ev.dst_port = slot.flow.dst_port;
        ev.l4_proto = slot.l4_proto;
        if (entry != nullptr) {
            ev.ndpi_master_proto = entry->ndpi_master_proto;
            ev.ndpi_app_proto = entry->ndpi_app_proto;
        }
        ev.metric_value = feat.subdomain_entropy;
        write_detail(ev, qname.data());
        aggregator.submit(ev, now_us);
    }
}

}  // namespace netguard
