#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <vector>

#include "netguard/spsc_queue.hpp"

namespace netguard {

enum class AlertRuleId : uint16_t {
    Unknown = 0,
    SynFlood = 1,
    DnsTunneling = 2,
    PortScan = 3,
};

enum class AlertKind : uint8_t {
    EdgeTrigger = 1,
    PeriodicSummary = 2,
};

enum class AlertSeverity : uint8_t {
    Low = 1,
    Medium = 2,
    High = 3,
};

inline constexpr std::size_t kMaxAlertDetailLen = 128;

// Strictly trivially-copyable POD alert slot sent over per-worker SpscQueue<AlertEvent>.
// NEVER holds FlowEntry*, RawPacket*, or heap pointers (Grok W1 §1.5).
struct AlertEvent {
    uint64_t timestamp_us = 0;
    uint32_t worker_id = 0;
    AlertRuleId rule_id = AlertRuleId::Unknown;
    AlertKind kind = AlertKind::EdgeTrigger;
    AlertSeverity severity = AlertSeverity::Medium;
    uint8_t addr_family = 4;

    uint32_t peer_slash24 = 0;
    uint32_t src_ip = 0;
    uint32_t dst_ip = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint8_t l4_proto = 0;

    uint16_t ndpi_master_proto = 0;
    uint16_t ndpi_app_proto = 0;

    uint64_t suppressed_count = 0;
    uint64_t window_total_count = 1;
    double metric_value = 0.0;

    std::array<char, kMaxAlertDetailLen> detail{};
};

static_assert(std::is_trivially_copyable_v<AlertEvent>,
              "AlertEvent must remain trivially copyable POD for lock-free SPSC");

[[nodiscard]] const char* alert_rule_name(AlertRuleId id) noexcept;
[[nodiscard]] const char* alert_kind_name(AlertKind kind) noexcept;
[[nodiscard]] const char* alert_severity_name(AlertSeverity sev) noexcept;

struct AlertAggregatorConfig {
    uint64_t window_us = 5'000'000ULL;    // 5s sliding suppression window per (rule_id, peer /24)
    std::size_t max_tracked_keys = 1024;  // Hard cap preventing unbounded memory growth under flood
};

struct AlertAggregatorStats {
    uint64_t raw_alerts_seen = 0;
    uint64_t edge_alerts_emitted = 0;
    uint64_t summary_alerts_emitted = 0;
    uint64_t suppressed_alerts = 0;
    uint64_t dropped_alerts_queue_full = 0;
    uint64_t window_table_evictions = 0;
};

// Producer-side per-worker sliding-window alert aggregator (Grok W1 §1.5).
// Aggregates by (rule_id, peer_slash24) BEFORE enqueueing to SpscQueue<AlertEvent>,
// sending only edge triggers and periodic summaries; never blocks when queue is full.
class AlertAggregator {
public:
    AlertAggregator(uint32_t worker_id,
                    SpscQueue<AlertEvent>& output_queue,
                    const AlertAggregatorConfig& config = AlertAggregatorConfig{});

    // Submit a raw alert hit from the worker's anomaly detector at injected timestamp now_us.
    void submit(const AlertEvent& raw_event, uint64_t now_us);

    // Emit periodic summaries for windows that have elapsed as of now_us.
    void flush_expired(uint64_t now_us);

    // Flush all pending suppressed counts as PeriodicSummary events before worker shutdown.
    void flush_all(uint64_t now_us);

    [[nodiscard]] const AlertAggregatorStats& stats() const noexcept { return stats_; }

private:
    struct WindowState {
        uint64_t window_start_us = 0;
        uint64_t last_seen_us = 0;
        uint64_t suppressed_in_window = 0;
        AlertEvent last_sample{};
    };

    static uint64_t make_key(AlertRuleId rule_id, uint32_t peer_slash24) noexcept;
    void push_nonblocking(const AlertEvent& ev) noexcept;
    void evict_one_key(uint64_t now_us);

    uint32_t worker_id_ = 0;
    SpscQueue<AlertEvent>* output_queue_ = nullptr;
    AlertAggregatorConfig config_{};
    AlertAggregatorStats stats_{};
    std::unordered_map<uint64_t, WindowState> windows_;
};

struct AlertSinkConfig {
    std::string jsonl_path;                 // Empty = do not write file
    bool retain_in_memory = false;          // Optional bounded capture for tests/diagnostics
    std::size_t max_retained_events = 256;
    uint32_t artificial_sink_delay_us = 0;  // Stress-test knob to simulate slow disk I/O
};

struct AlertSinkStats {
    uint64_t consumed_alerts = 0;
    uint64_t written_jsonl_lines = 0;
    uint64_t syn_flood_alerts = 0;
    uint64_t dns_tunnel_alerts = 0;
    uint64_t port_scan_alerts = 0;
    uint64_t edge_alerts = 0;
    uint64_t summary_alerts = 0;
    bool file_open_failed = false;
};

// Single dedicated async consumer thread polling per-worker SpscQueue<AlertEvent> queues.
// Strictly decoupled from FlowTable (never touches FlowEntry* or calls back into workers).
class AlertSink {
public:
    AlertSink(std::vector<SpscQueue<AlertEvent>*> queues,
              const AlertSinkConfig& config = AlertSinkConfig{});
    ~AlertSink();

    AlertSink(const AlertSink&) = delete;
    AlertSink& operator=(const AlertSink&) = delete;

    void start();

    // Signal stop and join ONLY AFTER all producer workers have been joined so every
    // remaining queued alert is drained deterministically.
    void stop_and_join();

    [[nodiscard]] const AlertSinkStats& stats() const noexcept { return stats_; }
    [[nodiscard]] const std::vector<AlertEvent>& retained_events() const noexcept {
        return retained_;
    }

private:
    void sink_loop();
    void handle_event(const AlertEvent& ev, std::FILE* fp);

    std::vector<SpscQueue<AlertEvent>*> queues_;
    AlertSinkConfig config_{};
    AlertSinkStats stats_{};
    std::vector<AlertEvent> retained_;

    alignas(64) std::atomic<bool> stop_requested_{false};
    std::thread thread_;
};

}  // namespace netguard
