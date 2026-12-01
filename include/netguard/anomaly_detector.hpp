#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <unordered_map>

#include "netguard/alert.hpp"
#include "netguard/packet_slot.hpp"

namespace netguard {

struct FlowEntry;

struct DnsQueryFeatures {
    bool valid = false;
    uint16_t qname_len = 0;
    uint16_t subdomain_len = 0;
    uint16_t max_label_len = 0;
    uint8_t label_count = 0;
    double subdomain_entropy = 0.0;
};

// Zero-alloc bounds-checked DNS QNAME extractor (handles UDP DNS and 2-byte length-prefixed TCP DNS).
// Guards against compression pointer loops and truncated payloads.
[[nodiscard]] bool parse_dns_qname(const uint8_t* payload,
                                   std::size_t payload_len,
                                   bool is_tcp,
                                   char* out_qname,
                                   std::size_t out_capacity) noexcept;

// Computes Shannon entropy (bits/char) over [data, data + len).
[[nodiscard]] double compute_shannon_entropy(const char* data, std::size_t len) noexcept;

// Extracts subdomain length, max label length, label count, and subdomain Shannon entropy.
[[nodiscard]] DnsQueryFeatures analyze_dns_qname(const char* qname) noexcept;

struct AnomalyConfig {
    // SYN Flood thresholds (per injected-clock window)
    uint64_t syn_window_us = 1'000'000ULL;             // 1s
    uint32_t syn_flood_per_slash24_threshold = 50;     // SYNs/sec from one /24
    uint32_t syn_flood_global_threshold = 200;         // Distributed SYNs/sec in one worker shard
    bool alert_on_syn_pool_drop = true;                // Immediate alert when flow table drops SYN

    // DNS Tunneling / High-Entropy Subdomain thresholds
    uint16_t dns_min_subdomain_len = 24;
    double dns_entropy_threshold = 3.6;
    uint16_t dns_max_qname_len = 100;
    uint16_t dns_max_label_len = 45;

    // TCP Port Scan thresholds (distinct dst_ports per source IP in window)
    uint64_t port_scan_window_us = 5'000'000ULL;       // 5s
    uint16_t port_scan_distinct_ports_threshold = 20;

    // Hard memory caps preventing tracker table exhaustion under spoofed floods
    std::size_t max_tracked_slash24 = 1024;
    std::size_t max_tracked_scanners = 1024;
};

struct AnomalyStats {
    uint64_t syn_packets_observed = 0;
    uint64_t syn_flood_hits = 0;
    uint64_t dns_queries_inspected = 0;
    uint64_t dns_tunnel_hits = 0;
    uint64_t port_scan_hits = 0;
};

// Per-worker single-threaded anomaly detection engine (zero locks, bounded state, injected clock).
class AnomalyDetector {
public:
    explicit AnomalyDetector(const AnomalyConfig& config = AnomalyConfig{});

    // Called by worker for TCP SYN-only packets (both admitted and flow-table-dropped).
    void on_syn_packet(const PacketSlot& slot,
                       bool dropped_by_flow_table,
                       uint64_t now_us,
                       AlertAggregator& aggregator);

    // Called by worker for UDP/TCP DNS packets (identified by nDPI or port 53 query).
    // Optionally populates entry->dns_query with lossless full QNAME (up to 255 bytes).
    void on_dns_packet(const PacketSlot& slot,
                       FlowEntry* entry,
                       uint64_t now_us,
                       AlertAggregator& aggregator);

    [[nodiscard]] const AnomalyStats& stats() const noexcept { return stats_; }

private:
    struct SynBucket {
        uint64_t window_start_us = 0;
        uint32_t syn_count = 0;
        uint32_t drop_count = 0;
    };

    struct ScanBucket {
        static constexpr std::size_t kMaxPorts = 64;
        uint64_t window_start_us = 0;
        uint64_t last_seen_us = 0;
        uint8_t port_count = 0;
        std::array<uint16_t, kMaxPorts> ports{};
    };

    static uint32_t extract_slash24(const FlowKey& flow) noexcept;
    void evict_syn_bucket(uint64_t now_us);
    void evict_scan_bucket(uint64_t now_us);

    AnomalyConfig config_{};
    AnomalyStats stats_{};

    uint64_t global_syn_window_start_us_ = 0;
    uint32_t global_syn_count_ = 0;
    bool global_syn_initialized_ = false;

    std::unordered_map<uint32_t, SynBucket> syn_per_slash24_;
    std::unordered_map<uint32_t, ScanBucket> scan_per_src_;
};

}  // namespace netguard
