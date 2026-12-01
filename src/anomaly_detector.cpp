#include "netguard/anomaly_detector.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstring>

#include "netguard/flow_key.hpp"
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

inline void populate_alert_endpoints(AlertEvent& ev, const PacketSlot& slot) noexcept {
    ev.addr_family = slot.flow.addr_family;
    ev.src_ip = slot.flow.src_ip;
    ev.dst_ip = slot.flow.dst_ip;
    ev.src_ip6 = slot.flow.src_ip6;
    ev.dst_ip6 = slot.flow.dst_ip6;
    ev.src_port = slot.flow.src_port;
    ev.dst_port = slot.flow.dst_port;
    ev.l4_proto = slot.l4_proto;
}

inline bool elapsed_ge(uint64_t now_us, uint64_t start_us, uint64_t window_us) noexcept {
    return now_us >= start_us && (now_us - start_us) >= window_us;
}

// Decodes a DNS wire-format domain name starting at offset 'start_pos' inside [dns, dns+dns_len).
// Updates 'after_pos' to the first byte after the encoded name in the wire stream (before any jump).
bool decode_dns_name(const uint8_t* dns,
                     std::size_t dns_len,
                     std::size_t start_pos,
                     std::size_t& after_pos,
                     char* out_buf,
                     std::size_t out_cap) noexcept {
    if (out_buf != nullptr && out_cap > 0U) {
        out_buf[0] = '\0';
    }
    if (dns == nullptr || start_pos >= dns_len) {
        return false;
    }

    std::size_t pos = start_pos;
    std::size_t out_len = 0;
    std::size_t jumps = 0;
    bool jumped = false;
    constexpr std::size_t kMaxJumps = 8;

    while (pos < dns_len) {
        const uint8_t label_len = dns[pos];
        if (label_len == 0U) {
            if (!jumped) {
                after_pos = pos + 1U;
            }
            if (out_buf != nullptr && out_cap > 0U) {
                out_buf[out_len] = '\0';
            }
            return true;
        }
        if ((label_len & 0xC0U) == 0xC0U) {
            if (pos + 1U >= dns_len || jumps >= kMaxJumps) {
                return false;
            }
            const std::size_t ptr =
                (static_cast<std::size_t>(label_len & 0x3FU) << 8) | dns[pos + 1U];
            if (ptr >= dns_len || ptr == pos) {
                return false;
            }
            if (!jumped) {
                after_pos = pos + 2U;
                jumped = true;
            }
            pos = ptr;
            jumps++;
            continue;
        }
        if ((label_len & 0xC0U) != 0U) {
            return false;
        }
        pos++;
        if (pos + label_len > dns_len) {
            return false;
        }
        if (out_buf != nullptr && out_cap > 1U) {
            if (out_len > 0U && out_len + 1U < out_cap) {
                out_buf[out_len++] = '.';
            }
            for (uint8_t i = 0; i < label_len && out_len + 1U < out_cap; ++i) {
                const uint8_t c = dns[pos + i];
                out_buf[out_len++] = (c >= 0x20U && c < 0x7FU) ? static_cast<char>(c) : '?';
            }
        }
        pos += label_len;
    }
    return false;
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

    std::size_t after_pos = 12U;
    if (!decode_dns_name(dns, dns_len, 12U, after_pos, out_qname, out_capacity)) {
        out_qname[0] = '\0';
        return false;
    }
    return out_qname[0] != '\0';
}

DnsResponseFeatures inspect_dns_response(const uint8_t* payload,
                                         std::size_t payload_len,
                                         bool is_tcp) noexcept {
    DnsResponseFeatures feat{};
    if (payload == nullptr) {
        return feat;
    }

    std::size_t dns_base = 0;
    if (is_tcp) {
        if (payload_len < 14U) {
            return feat;
        }
        const uint16_t tcp_dns_len = read_be16(payload);
        if (tcp_dns_len < 12U) {
            return feat;
        }
        dns_base = 2U;
        payload_len = std::min<std::size_t>(payload_len, 2U + tcp_dns_len);
    }
    if (payload_len < dns_base + 12U) {
        return feat;
    }

    const uint8_t* dns = payload + dns_base;
    const std::size_t dns_len = payload_len - dns_base;
    const uint16_t flags = read_be16(dns + 2U);
    const bool is_response = (flags & 0x8000U) != 0U;
    const uint16_t qdcount = read_be16(dns + 4U);
    const uint16_t ancount = read_be16(dns + 6U);
    if (!is_response || ancount == 0U) {
        return feat;
    }

    // Skip question section (capturing first QNAME if present)
    std::size_t cursor = 12U;
    const uint16_t max_q = std::min<uint16_t>(qdcount, 4U);
    for (uint16_t q = 0; q < max_q; ++q) {
        std::size_t next = cursor;
        char* qbuf = (q == 0U) ? feat.qname.data() : nullptr;
        const std::size_t qcap = (q == 0U) ? feat.qname.size() : 0U;
        if (!decode_dns_name(dns, dns_len, cursor, next, qbuf, qcap) || next + 4U > dns_len) {
            return feat;
        }
        cursor = next + 4U;  // QTYPE + QCLASS
    }

    // Inspect up to 8 Answer RRs for high-entropy TXT(16) / NULL(10) / CNAME(5) tunneling payloads.
    const uint16_t max_a = std::min<uint16_t>(ancount, 8U);
    for (uint16_t a = 0; a < max_a && cursor < dns_len; ++a) {
        std::size_t next = cursor;
        if (!decode_dns_name(dns, dns_len, cursor, next, nullptr, 0U) || next + 10U > dns_len) {
            break;
        }
        const uint16_t rtype = read_be16(dns + next);
        const uint16_t rdlen = read_be16(dns + next + 8U);
        const std::size_t rdata_pos = next + 10U;
        if (rdata_pos + rdlen > dns_len) {
            break;
        }

        if (rtype == 16U || rtype == 10U) {  // TXT or NULL
            const uint8_t* rdata = dns + rdata_pos;
            std::array<char, 512> flat{};
            std::size_t flat_len = 0;
            if (rtype == 16U) {
                // TXT consists of one or more <1-byte length><chars> character-strings
                std::size_t p = 0;
                while (p < rdlen && flat_len < flat.size()) {
                    const uint8_t slen = rdata[p++];
                    const std::size_t take = std::min<std::size_t>(
                        slen, std::min<std::size_t>(rdlen - p, flat.size() - flat_len));
                    std::memcpy(flat.data() + flat_len, rdata + p, take);
                    flat_len += take;
                    p += slen;
                }
            } else {
                flat_len = std::min<std::size_t>(rdlen, flat.size());
                std::memcpy(flat.data(), rdata, flat_len);
            }
            if (flat_len > 0U) {
                const double ent = compute_shannon_entropy(flat.data(), flat_len);
                feat.valid = true;
                if (flat_len > feat.max_rdata_len || ent > feat.max_rdata_entropy) {
                    feat.max_rdata_len = static_cast<uint16_t>(
                        std::max<std::size_t>(feat.max_rdata_len, flat_len));
                    feat.max_rdata_entropy = std::max(feat.max_rdata_entropy, ent);
                }
            }
        } else if (rtype == 5U) {  // CNAME
            std::array<char, 256> cname{};
            std::size_t cname_after = rdata_pos;
            if (decode_dns_name(dns, dns_len, rdata_pos, cname_after, cname.data(), cname.size())) {
                const DnsQueryFeatures cf = analyze_dns_qname(cname.data());
                if (cf.valid) {
                    feat.valid = true;
                    if (cf.subdomain_len > feat.max_rdata_len) {
                        feat.max_rdata_len = cf.subdomain_len;
                    }
                    if (cf.subdomain_entropy > feat.max_rdata_entropy) {
                        feat.max_rdata_entropy = cf.subdomain_entropy;
                    }
                }
            }
        }

        cursor = rdata_pos + rdlen;
    }

    return feat;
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

bool matches_dns_allowlist(const char* qname,
                           const std::vector<std::string>& allowlist_suffixes) noexcept {
    if (qname == nullptr || qname[0] == '\0' || allowlist_suffixes.empty()) {
        return false;
    }
    const std::size_t qlen = std::strlen(qname);
    for (const std::string& suffix : allowlist_suffixes) {
        if (suffix.empty() || suffix.size() > qlen) {
            continue;
        }
        const std::size_t offset = qlen - suffix.size();
        // If suffix doesn't start with '.', require exact match or preceding dot boundary.
        if (suffix[0] != '.' && offset > 0U && qname[offset - 1U] != '.') {
            continue;
        }
        bool match = true;
        for (std::size_t i = 0; i < suffix.size(); ++i) {
            const unsigned char a = static_cast<unsigned char>(qname[offset + i]);
            const unsigned char b = static_cast<unsigned char>(suffix[i]);
            if (std::tolower(a) != std::tolower(b)) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

AnomalyDetector::AnomalyDetector(const AnomalyConfig& config)
    : config_(config),
      syn_per_prefix_(config.max_tracked_prefixes),
      scan_per_src_(config.max_tracked_scanners),
      dns_cum_per_src_(config.max_tracked_dns_sources),
      tcp_dns_reasm_(config.max_tcp_dns_reasm_flows) {}

bool AnomalyDetector::is_trusted_syn_prefix(uint64_t prefix_key) const noexcept {
    for (uint64_t trusted : config_.trusted_syn_prefixes) {
        if (trusted == prefix_key) {
            return true;
        }
    }
    return false;
}

uint64_t AnomalyDetector::extract_src_host_key(const FlowKey& flow) noexcept {
    if (flow.addr_family == 6U) {
        // 64-bit FNV-1a over 16-byte IPv6 address, tagged with IPv6 bit.
        uint64_t h = 14695981039346656037ULL;
        for (uint8_t b : flow.src_ip6) {
            h ^= b;
            h *= 1099511628211ULL;
        }
        return kIpv6PrefixTagBit | (h & 0x7FFFFFFFFFFFFFFFULL);
    }
    return static_cast<uint64_t>(flow.src_ip);
}

uint32_t AnomalyDetector::extract_dst_host_id(const FlowKey& flow) noexcept {
    if (flow.addr_family == 6U) {
        uint32_t h = 2166136261U;
        for (uint8_t b : flow.dst_ip6) {
            h ^= b;
            h *= 16777619U;
        }
        return h;
    }
    return flow.dst_ip;
}

void AnomalyDetector::record_scan_probe(const PacketSlot& slot,
                                        uint64_t now_us,
                                        const char* default_detail,
                                        AlertAggregator& aggregator) {
    const uint64_t src_host_key = extract_src_host_key(slot.flow);
    const uint32_t dst_host_id = extract_dst_host_id(slot.flow);
    const uint16_t dst_port = slot.flow.dst_port;

    ScanBucket* scan = scan_per_src_.find(src_host_key);
    if (scan == nullptr) {
        if (scan_per_src_.full()) {
            // Fix Grok A3 #4: bounded O(1) clock-hand eviction prioritizing expired OR 1-hit
            // background buckets so single-SYN background traffic never evicts an active scanner!
            (void)scan_per_src_.clock_evict(
                [&](uint64_t, const ScanBucket& b) {
                    return elapsed_ge(now_us, b.window_start_us, config_.port_scan_window_us) ||
                           (b.port_count <= 1U && b.host_count <= 1U);
                },
                [](uint64_t, const ScanBucket&) {},
                /*allow_force=*/true);
        }
        ScanBucket fresh{};
        fresh.window_start_us = now_us;
        fresh.last_seen_us = now_us;
        fresh.ports[0] = dst_port;
        fresh.port_count = 1;
        fresh.hosts[0] = dst_host_id;
        fresh.host_count = 1;
        (void)scan_per_src_.insert_if_room(src_host_key, fresh);
        return;
    }

    if (elapsed_ge(now_us, scan->window_start_us, config_.port_scan_window_us)) {
        scan->window_start_us = now_us;
        scan->port_count = 0;
        scan->host_count = 0;
    }
    scan->last_seen_us = now_us;

    bool seen_port = false;
    for (uint8_t i = 0; i < scan->port_count; ++i) {
        if (scan->ports[i] == dst_port) {
            seen_port = true;
            break;
        }
    }
    if (!seen_port && scan->port_count < ScanBucket::kMaxPorts) {
        scan->ports[scan->port_count++] = dst_port;
    }

    bool seen_host = false;
    for (uint8_t i = 0; i < scan->host_count; ++i) {
        if (scan->hosts[i] == dst_host_id) {
            seen_host = true;
            break;
        }
    }
    if (!seen_host && scan->host_count < ScanBucket::kMaxHosts) {
        scan->hosts[scan->host_count++] = dst_host_id;
    }

    const bool vertical_hit = scan->port_count >= config_.port_scan_distinct_ports_threshold;
    const bool horizontal_hit = scan->host_count >= config_.port_scan_distinct_hosts_threshold;

    if (vertical_hit || horizontal_hit) {
        stats_.port_scan_hits++;
        AlertEvent ev{};
        ev.timestamp_us = now_us;
        ev.rule_id = AlertRuleId::PortScan;
        ev.severity = AlertSeverity::Medium;
        populate_alert_endpoints(ev, slot);
        // Fix Grok A3 #4: key PortScan aggregation by per-source host IP (not /24) so one
        // noisy host in a /24 never suppresses a distinct scanner in the same /24!
        ev.peer_slash24 = slot.flow.addr_family == 4U ? (slot.flow.src_ip & 0xFFFFFF00U) : 0U;
        ev.peer_prefix = src_host_key;
        ev.metric_value = vertical_hit ? static_cast<double>(scan->port_count)
                                       : static_cast<double>(scan->host_count);
        if (horizontal_hit && !vertical_hit) {
            write_detail(ev, "tcp_horizontal_single_port_host_sweep");
        } else {
            write_detail(ev, default_detail);
        }
        aggregator.submit(ev, now_us);
    }
}

void AnomalyDetector::on_syn_packet(const PacketSlot& slot,
                                    bool is_new_syn_flow,
                                    bool dropped_prefix_cap,
                                    bool dropped_pool_full,
                                    uint64_t now_us,
                                    AlertAggregator& aggregator) {
    stats_.syn_packets_observed++;

    // Fix Grok A3 #1: SYN retransmits on an already-existing embryonic flow must NOT inflate SYN rate.
    const bool counts_as_new_syn = is_new_syn_flow || dropped_prefix_cap || dropped_pool_full;
    if (!counts_as_new_syn) {
        stats_.syn_retransmits_ignored++;
        return;
    }

    const uint64_t prefix_key = extract_source_prefix_key(slot.flow);
    const uint32_t ipv4_slash24 =
        slot.flow.addr_family == 4U ? (slot.flow.src_ip & 0xFFFFFF00U) : 0U;

    // 1. Update global shard SYN window (catches distributed spoofed-source SYN floods)
    if (!global_syn_initialized_ ||
        elapsed_ge(now_us, global_syn_window_start_us_, config_.syn_window_us)) {
        global_syn_initialized_ = true;
        global_syn_window_start_us_ = now_us;
        global_syn_count_ = 0;
    }
    global_syn_count_++;

    // 2. Update per-prefix (/24 IPv4 or /48 IPv6) SYN bucket in O(1) pre-allocated table
    SynBucket* sb = syn_per_prefix_.find(prefix_key);
    if (sb == nullptr) {
        if (syn_per_prefix_.full()) {
            (void)syn_per_prefix_.clock_evict(
                [&](uint64_t, const SynBucket& b) {
                    return elapsed_ge(now_us, b.window_start_us, config_.syn_window_us);
                },
                [](uint64_t, const SynBucket&) {},
                /*allow_force=*/true);
        }
        sb = syn_per_prefix_.insert_if_room(prefix_key, SynBucket{now_us, 0U, 0U});
    } else if (elapsed_ge(now_us, sb->window_start_us, config_.syn_window_us)) {
        sb->window_start_us = now_us;
        sb->syn_count = 0;
        sb->drop_count = 0;
    }

    uint32_t prefix_syn_count = 1;
    if (sb != nullptr) {
        sb->syn_count++;
        if (dropped_prefix_cap) {
            sb->drop_count++;
        }
        prefix_syn_count = sb->syn_count;
    }

    const uint32_t effective_prefix_threshold =
        is_trusted_syn_prefix(prefix_key) ? config_.trusted_syn_per_slash24_threshold
                                          : config_.syn_flood_per_slash24_threshold;

    const bool prefix_rate_flood = (prefix_syn_count >= effective_prefix_threshold);
    const bool prefix_cap_hit = (config_.alert_on_syn_pool_drop && dropped_prefix_cap);
    const bool shard_pool_hit = (config_.alert_on_syn_pool_drop && dropped_pool_full);
    const bool global_rate_flood = (global_syn_count_ >= config_.syn_flood_global_threshold);

    // Fix Grok A3 #1:
    // - Prefix-attributed flood (per-prefix cap or per-prefix rate) blames prefix_key.
    // - Global pool exhaustion or distributed rate blames shard-level key 0 (NEVER blaming an innocent victim /24!).
    if (prefix_cap_hit || prefix_rate_flood) {
        stats_.syn_flood_hits++;
        AlertEvent ev{};
        ev.timestamp_us = now_us;
        ev.rule_id = AlertRuleId::SynFlood;
        ev.severity = AlertSeverity::High;
        populate_alert_endpoints(ev, slot);
        ev.peer_slash24 = ipv4_slash24;
        ev.peer_prefix = prefix_key;
        ev.metric_value = static_cast<double>(prefix_syn_count);
        write_detail(ev, prefix_cap_hit ? "syn_flood_prefix_cap_exceeded"
                                        : "syn_flood_per_prefix_rate");
        aggregator.submit(ev, now_us);
    } else if (shard_pool_hit || global_rate_flood) {
        stats_.syn_flood_hits++;
        AlertEvent ev{};
        ev.timestamp_us = now_us;
        ev.rule_id = AlertRuleId::SynFlood;
        ev.severity = AlertSeverity::High;
        populate_alert_endpoints(ev, slot);
        ev.peer_slash24 = 0U;
        ev.peer_prefix = 0U;
        ev.metric_value = static_cast<double>(global_syn_count_);
        write_detail(ev, shard_pool_hit ? "syn_flood_shard_pool_full"
                                        : "syn_flood_distributed_global_rate");
        aggregator.submit(ev, now_us);
    }

    // 3. Vertical port scan + horizontal single-port host sweep detection
    record_scan_probe(slot, now_us, "tcp_syn_distinct_dst_port_scan", aggregator);
}

void AnomalyDetector::on_stealth_scan_packet(const PacketSlot& slot,
                                             uint64_t now_us,
                                             AlertAggregator& aggregator) {
    stats_.stealth_scan_packets++;
    record_scan_probe(slot, now_us, "tcp_stealth_fin_null_xmas_scan", aggregator);
}

void AnomalyDetector::inspect_complete_dns_message(const uint8_t* payload,
                                                   std::size_t payload_len,
                                                   bool is_tcp,
                                                   const PacketSlot& slot,
                                                   FlowEntry* entry,
                                                   uint64_t now_us,
                                                   AlertAggregator& aggregator) {
    const uint64_t prefix_key = extract_source_prefix_key(slot.flow);
    const uint32_t ipv4_slash24 =
        slot.flow.addr_family == 4U ? (slot.flow.src_ip & 0xFFFFFF00U) : 0U;

    // Path A: DNS Query (QR == 0)
    std::array<char, 256> qname{};
    if (parse_dns_qname(payload, payload_len, is_tcp, qname.data(), qname.size())) {
        stats_.dns_queries_inspected++;

        if (entry != nullptr) {
            std::memcpy(entry->dns_query.data(), qname.data(), entry->dns_query.size());
            entry->dns_query.back() = '\0';
        }

        if (matches_dns_allowlist(qname.data(), config_.dns_allowlist_suffixes)) {
            stats_.dns_allowlisted_skips++;
            return;
        }

        const DnsQueryFeatures feat = analyze_dns_qname(qname.data());
        if (!feat.valid) {
            return;
        }

        // Fix Grok A3 #3: NEVER alert on length alone without entropy (kills Azure/DKIM/ACME FPs).
        // Single-query alert requires BOTH length & entropy, OR RFC 1035 invalid label > 63.
        const bool single_high_entropy =
            (feat.subdomain_len >= config_.dns_min_subdomain_len &&
             feat.subdomain_entropy >= config_.dns_entropy_threshold);
        const bool rfc_invalid_label = (feat.max_label_len > 63U);

        // Anti-bypass for 23-byte sliced subdomains: accumulate medium/high-entropy subdomain
        // bytes per source IP across a 10s sliding window (catches multi-port DNS tunnelers too!).
        bool cumulative_slice_hit = false;
        if (!single_high_entropy &&
            feat.subdomain_len >= config_.dns_slice_min_subdomain_len &&
            feat.subdomain_entropy >= config_.dns_slice_entropy_threshold) {
            const uint64_t src_key = extract_src_host_key(slot.flow);
            DnsCumBucket* cb = dns_cum_per_src_.find(src_key);
            if (cb == nullptr) {
                if (dns_cum_per_src_.full()) {
                    (void)dns_cum_per_src_.clock_evict(
                        [&](uint64_t, const DnsCumBucket& b) {
                            return elapsed_ge(now_us, b.window_start_us, config_.dns_cum_window_us);
                        },
                        [](uint64_t, const DnsCumBucket&) {},
                        /*allow_force=*/true);
                }
                cb = dns_cum_per_src_.insert_if_room(src_key, DnsCumBucket{now_us, 0U, 0U});
            } else if (elapsed_ge(now_us, cb->window_start_us, config_.dns_cum_window_us)) {
                cb->window_start_us = now_us;
                cb->cum_subdomain_bytes = 0;
                cb->query_count = 0;
            }
            if (cb != nullptr) {
                cb->cum_subdomain_bytes += feat.subdomain_len;
                cb->query_count++;
                if (cb->cum_subdomain_bytes >= config_.dns_cum_subdomain_bytes_threshold) {
                    cumulative_slice_hit = true;
                }
            }
        }

        if (single_high_entropy || rfc_invalid_label || cumulative_slice_hit) {
            stats_.dns_tunnel_hits++;
            AlertEvent ev{};
            ev.timestamp_us = now_us;
            ev.rule_id = AlertRuleId::DnsTunneling;
            ev.severity = AlertSeverity::High;
            populate_alert_endpoints(ev, slot);
            ev.peer_slash24 = ipv4_slash24;
            ev.peer_prefix = prefix_key;
            if (entry != nullptr) {
                ev.ndpi_master_proto = entry->ndpi_master_proto;
                ev.ndpi_app_proto = entry->ndpi_app_proto;
            }
            ev.metric_value = feat.subdomain_entropy;
            write_detail(ev, qname.data());
            aggregator.submit(ev, now_us);
        }
        return;
    }

    // Path B (Fix Grok A3 #3): DNS Response (QR == 1) TXT / NULL / CNAME high-entropy exfiltration
    const DnsResponseFeatures resp = inspect_dns_response(payload, payload_len, is_tcp);
    if (!resp.valid) {
        return;
    }
    stats_.dns_responses_inspected++;

    if (resp.qname[0] != '\0' &&
        matches_dns_allowlist(resp.qname.data(), config_.dns_allowlist_suffixes)) {
        stats_.dns_allowlisted_skips++;
        return;
    }

    if (resp.max_rdata_len >= config_.dns_response_min_rdata_len &&
        resp.max_rdata_entropy >= config_.dns_response_entropy_threshold) {
        stats_.dns_tunnel_hits++;
        AlertEvent ev{};
        ev.timestamp_us = now_us;
        ev.rule_id = AlertRuleId::DnsTunneling;
        ev.severity = AlertSeverity::High;
        populate_alert_endpoints(ev, slot);
        ev.peer_slash24 = ipv4_slash24;
        ev.peer_prefix = prefix_key;
        if (entry != nullptr) {
            ev.ndpi_master_proto = entry->ndpi_master_proto;
            ev.ndpi_app_proto = entry->ndpi_app_proto;
        }
        ev.metric_value = resp.max_rdata_entropy;
        write_detail(ev, resp.qname[0] != '\0' ? resp.qname.data() : "dns_response_high_entropy_rdata");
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
    const uint8_t* payload = slot.bytes.data() + slot.payload_offset;
    const bool is_tcp = (slot.l4_proto == static_cast<uint8_t>(L4Protocol::TCP));

    // Fix Grok A3 #3: handle segmented TCP DNS where 2-byte length prefix exceeds first TCP segment.
    if (is_tcp && slot.sym_hash != 0U) {
        TcpDnsReasmSlot* partial = tcp_dns_reasm_.find(slot.sym_hash);
        if (partial != nullptr) {
            if (elapsed_ge(now_us, partial->last_seen_us, config_.dns_cum_window_us)) {
                tcp_dns_reasm_.erase(slot.sym_hash);
                partial = nullptr;
            } else {
                const std::size_t room = partial->buf.size() - partial->filled;
                const std::size_t take = std::min<std::size_t>(avail, room);
                if (take > 0U) {
                    std::memcpy(partial->buf.data() + partial->filled, payload, take);
                    partial->filled = static_cast<uint16_t>(partial->filled + take);
                    partial->last_seen_us = now_us;
                }
                if (partial->filled >= partial->expected_total) {
                    std::array<uint8_t, 512> assembled = partial->buf;
                    const uint16_t total = partial->expected_total;
                    tcp_dns_reasm_.erase(slot.sym_hash);
                    inspect_complete_dns_message(
                        assembled.data(), total, true, slot, entry, now_us, aggregator);
                }
                return;
            }
        }

        if (avail >= 2U) {
            const uint16_t tcp_dns_len = read_be16(payload);
            const std::size_t expected_total = 2U + static_cast<std::size_t>(tcp_dns_len);
            if (tcp_dns_len >= 12U && expected_total <= 512U && avail < expected_total) {
                if (tcp_dns_reasm_.full()) {
                    (void)tcp_dns_reasm_.clock_evict(
                        [&](uint64_t, const TcpDnsReasmSlot& s) {
                            return elapsed_ge(now_us, s.last_seen_us, config_.dns_cum_window_us);
                        },
                        [](uint64_t, const TcpDnsReasmSlot&) {},
                        /*allow_force=*/true);
                }
                TcpDnsReasmSlot fresh{};
                fresh.last_seen_us = now_us;
                fresh.expected_total = static_cast<uint16_t>(expected_total);
                fresh.filled = static_cast<uint16_t>(avail);
                std::memcpy(fresh.buf.data(), payload, avail);
                (void)tcp_dns_reasm_.insert_if_room(slot.sym_hash, fresh);
                return;
            }
        }
    }

    inspect_complete_dns_message(payload, avail, is_tcp, slot, entry, now_us, aggregator);
}

}  // namespace netguard
