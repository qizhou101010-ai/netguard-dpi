#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "netguard/alert.hpp"
#include "netguard/fixed_table.hpp"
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

struct DnsResponseFeatures {
    bool valid = false;
    uint16_t max_rdata_len = 0;
    double max_rdata_entropy = 0.0;
    std::array<char, 256> qname{};
};

// Zero-alloc bounds-checked DNS QNAME extractor (handles UDP DNS and 2-byte length-prefixed TCP DNS).
// Guards against compression pointer loops and truncated payloads.
[[nodiscard]] bool parse_dns_qname(const uint8_t* payload,
                                   std::size_t payload_len,
                                   bool is_tcp,
                                   char* out_qname,
                                   std::size_t out_capacity) noexcept;

// Bounds-checked DNS Response (QR=1) answer RDATA analyzer (TXT / NULL / CNAME tunneling).
[[nodiscard]] DnsResponseFeatures inspect_dns_response(const uint8_t* payload,
                                                       std::size_t payload_len,
                                                       bool is_tcp) noexcept;

// Computes Shannon entropy (bits/char) over [data, data + len).
[[nodiscard]] double compute_shannon_entropy(const char* data, std::size_t len) noexcept;

// Extracts subdomain length, max label length, label count, and subdomain Shannon entropy.
[[nodiscard]] DnsQueryFeatures analyze_dns_qname(const char* qname) noexcept;

// Case-insensitive suffix matcher for DNS allowlisting (e.g. ".cloudfront.net").
[[nodiscard]] bool matches_dns_allowlist(const char* qname,
                                         const std::vector<std::string>& allowlist_suffixes) noexcept;

struct AnomalyConfig {
    // SYN Flood thresholds (per worker shard, per injected-clock window)
    uint64_t syn_window_us = 1'000'000ULL;             // 1s
    uint32_t syn_flood_per_slash24_threshold = 50;     // New SYNs/sec from one prefix (/24 or /48)
    uint32_t trusted_syn_per_slash24_threshold = 200;  // Relaxed threshold for verified NAT egress
    uint32_t syn_flood_global_threshold = 200;         // Distributed new SYNs/sec in one worker shard
    bool alert_on_syn_pool_drop = true;                // Emit shard-level (prefix=0) on pool exhaustion

    // DNS Tunneling / High-Entropy Subdomain & Response thresholds (Grok A3 #3 hardened)
    uint16_t dns_min_subdomain_len = 24;               // Single-query threshold requires BOTH len & entropy
    double dns_entropy_threshold = 3.6;
    uint16_t dns_slice_min_subdomain_len = 12;         // Sliced-subdomain cumulative threshold (anti-23B bypass)
    double dns_slice_entropy_threshold = 3.3;
    uint64_t dns_cum_window_us = 10'000'000ULL;        // 10s cumulative window per source
    uint32_t dns_cum_subdomain_bytes_threshold = 64;   // Triggers when sliced high-entropy queries sum >= 64B
    uint16_t dns_response_min_rdata_len = 40;          // QR=1 TXT/NULL/CNAME answer RDATA min length
    double dns_response_entropy_threshold = 4.2;       // QR=1 answer RDATA Shannon entropy threshold

    // TCP Port / Host Scan thresholds (vertical dst_port OR horizontal dst_ip sweep, Grok A3 #4)
    uint64_t port_scan_window_us = 5'000'000ULL;       // 5s
    uint16_t port_scan_distinct_ports_threshold = 20;  // Vertical scan: >= 20 distinct dst_ports
    uint16_t port_scan_distinct_hosts_threshold = 20;  // Horizontal sweep: >= 20 distinct dst_ips (e.g. :22)

    // Pre-allocated open-addressing hard table caps (O(1) clock eviction, zero hot-path new)
    std::size_t max_tracked_prefixes = 1024;
    std::size_t max_tracked_scanners = 1024;
    std::size_t max_tracked_dns_sources = 1024;
    std::size_t max_tcp_dns_reasm_flows = 64;

    // Muse A.4 false-positive allowlists (immutable on hot path after startup)
    std::vector<std::string> dns_allowlist_suffixes;
    std::vector<uint64_t> trusted_syn_prefixes;
};

struct AnomalyStats {
    uint64_t syn_packets_observed = 0;
    uint64_t syn_retransmits_ignored = 0;
    uint64_t syn_flood_hits = 0;
    uint64_t dns_queries_inspected = 0;
    uint64_t dns_responses_inspected = 0;
    uint64_t dns_allowlisted_skips = 0;
    uint64_t dns_tunnel_hits = 0;
    uint64_t port_scan_hits = 0;
    uint64_t stealth_scan_packets = 0;
};

// Per-worker single-threaded anomaly detection engine (zero locks, zero hot-path heap allocs,
// pre-allocated O(1) clock-hand tables, injected monotonic clock).
class AnomalyDetector {
public:
    explicit AnomalyDetector(const AnomalyConfig& config = AnomalyConfig{});

    // Called by worker for TCP SYN-only packets (both admitted and flow-table-dropped).
    // Distinguishes new 5-tuple SYNs from SYN retransmits, and prefix-cap drops from shard pool-full drops.
    void on_syn_packet(const PacketSlot& slot,
                       bool is_new_syn_flow,
                       bool dropped_prefix_cap,
                       bool dropped_pool_full,
                       uint64_t now_us,
                       AlertAggregator& aggregator);

    // Called by worker for TCP stealth scan packets (FIN-only / NULL / XMAS) with no existing flow.
    void on_stealth_scan_packet(const PacketSlot& slot,
                                uint64_t now_us,
                                AlertAggregator& aggregator);

    // Called by worker for UDP/TCP DNS packets (queries QR=0 and responses QR=1; handles TCP segmentation).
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
        static constexpr std::size_t kMaxPorts = 32;
        static constexpr std::size_t kMaxHosts = 32;
        uint64_t window_start_us = 0;
        uint64_t last_seen_us = 0;
        uint8_t port_count = 0;
        uint8_t host_count = 0;
        std::array<uint16_t, kMaxPorts> ports{};
        std::array<uint32_t, kMaxHosts> hosts{};
    };

    struct DnsCumBucket {
        uint64_t window_start_us = 0;
        uint32_t cum_subdomain_bytes = 0;
        uint16_t query_count = 0;
    };

    struct TcpDnsReasmSlot {
        uint64_t last_seen_us = 0;
        uint16_t expected_total = 0;  // 2 + tcp_dns_len
        uint16_t filled = 0;
        std::array<uint8_t, 512> buf{};
    };

    [[nodiscard]] bool is_trusted_syn_prefix(uint64_t prefix_key) const noexcept;
    [[nodiscard]] static uint64_t extract_src_host_key(const FlowKey& flow) noexcept;
    [[nodiscard]] static uint32_t extract_dst_host_id(const FlowKey& flow) noexcept;
    void record_scan_probe(const PacketSlot& slot,
                           uint64_t now_us,
                           const char* default_detail,
                           AlertAggregator& aggregator);
    void inspect_complete_dns_message(const uint8_t* payload,
                                      std::size_t payload_len,
                                      bool is_tcp,
                                      const PacketSlot& slot,
                                      FlowEntry* entry,
                                      uint64_t now_us,
                                      AlertAggregator& aggregator);

    AnomalyConfig config_{};
    AnomalyStats stats_{};

    uint64_t global_syn_window_start_us_ = 0;
    uint32_t global_syn_count_ = 0;
    bool global_syn_initialized_ = false;

    FixedHashTable<uint64_t, SynBucket> syn_per_prefix_;
    FixedHashTable<uint64_t, ScanBucket> scan_per_src_;
    FixedHashTable<uint64_t, DnsCumBucket> dns_cum_per_src_;
    FixedHashTable<uint64_t, TcpDnsReasmSlot> tcp_dns_reasm_;
};

}  // namespace netguard
