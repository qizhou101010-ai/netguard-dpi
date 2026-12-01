#include "netguard/alert.hpp"

#include <chrono>
#include <cstdio>
#include <cstring>

#include "netguard/flow_key.hpp"

namespace netguard {

namespace {

void write_json_escaped(std::FILE* fp, const char* s) {
    std::fputc('"', fp);
    if (s != nullptr) {
        for (const unsigned char* p = reinterpret_cast<const unsigned char*>(s); *p != '\0'; ++p) {
            const unsigned char c = *p;
            if (c == '"' || c == '\\') {
                std::fputc('\\', fp);
                std::fputc(static_cast<int>(c), fp);
            } else if (c < 0x20U || c >= 0x7FU) {
                std::fprintf(fp, "\\u%04x", static_cast<unsigned>(c));
            } else {
                std::fputc(static_cast<int>(c), fp);
            }
        }
    }
    std::fputc('"', fp);
}

inline bool window_expired(uint64_t now_us, uint64_t start_us, uint64_t window_us) noexcept {
    return now_us >= start_us && (now_us - start_us) >= window_us;
}

inline uint64_t resolve_event_prefix(const AlertEvent& ev) noexcept {
    if (ev.peer_prefix != 0U) {
        return ev.peer_prefix;
    }
    return static_cast<uint64_t>(ev.peer_slash24);
}

}  // namespace

const char* alert_rule_name(AlertRuleId id) noexcept {
    switch (id) {
        case AlertRuleId::SynFlood:
            return "SYN_FLOOD";
        case AlertRuleId::DnsTunneling:
            return "DNS_TUNNELING";
        case AlertRuleId::PortScan:
            return "PORT_SCAN";
        case AlertRuleId::Unknown:
        default:
            return "UNKNOWN";
    }
}

const char* alert_kind_name(AlertKind kind) noexcept {
    switch (kind) {
        case AlertKind::EdgeTrigger:
            return "EDGE";
        case AlertKind::PeriodicSummary:
            return "SUMMARY";
        default:
            return "UNKNOWN";
    }
}

const char* alert_severity_name(AlertSeverity sev) noexcept {
    switch (sev) {
        case AlertSeverity::Low:
            return "LOW";
        case AlertSeverity::Medium:
            return "MEDIUM";
        case AlertSeverity::High:
            return "HIGH";
        default:
            return "UNKNOWN";
    }
}

AlertAggregator::AlertAggregator(uint32_t worker_id,
                                 SpscQueue<AlertEvent>& output_queue,
                                 const AlertAggregatorConfig& config)
    : worker_id_(worker_id),
      output_queue_(&output_queue),
      config_(config),
      windows_(config.max_tracked_keys) {}

uint64_t AlertAggregator::make_key(AlertRuleId rule_id, uint64_t peer_prefix) noexcept {
    // Mix 16-bit rule_id with full 64-bit peer_prefix (handles IPv4 /24, IPv6 /48, or src_ip).
    uint64_t h = peer_prefix ^ (static_cast<uint64_t>(static_cast<uint16_t>(rule_id)) * 0x9E3779B97F4A7C15ULL);
    h ^= h >> 30;
    h *= 0xBF58476D1CE4E5B9ULL;
    h ^= h >> 27;
    return h;
}

std::size_t AlertAggregator::rule_slot(AlertRuleId rule_id) noexcept {
    const std::size_t idx = static_cast<std::size_t>(static_cast<uint16_t>(rule_id));
    return idx < kRuleSlots ? idx : 0U;
}

void AlertAggregator::push_nonblocking(const AlertEvent& ev) noexcept {
    if (!output_queue_->try_push(ev)) {
        stats_.dropped_alerts_queue_full++;
    }
}

void AlertAggregator::submit_to_overflow(const AlertEvent& raw_event, uint64_t now_us) {
    stats_.overflow_folded_alerts++;
    OverflowState& ov = overflow_windows_[rule_slot(raw_event.rule_id)];

    if (!ov.active) {
        AlertEvent edge = raw_event;
        edge.timestamp_us = now_us;
        edge.worker_id = worker_id_;
        edge.peer_slash24 = 0;
        edge.peer_prefix = 0;
        edge.kind = AlertKind::EdgeTrigger;
        edge.suppressed_count = 0;
        edge.window_total_count = 1;
        push_nonblocking(edge);
        stats_.edge_alerts_emitted++;

        ov.active = true;
        ov.window_start_us = now_us;
        ov.last_seen_us = now_us;
        ov.suppressed_in_window = 0;
        ov.last_sample = edge;
        return;
    }

    if (!window_expired(now_us, ov.window_start_us, config_.window_us)) {
        ov.suppressed_in_window++;
        ov.last_seen_us = now_us;
        ov.last_sample = raw_event;
        ov.last_sample.worker_id = worker_id_;
        ov.last_sample.peer_slash24 = 0;
        ov.last_sample.peer_prefix = 0;
        stats_.suppressed_alerts++;
        return;
    }

    if (ov.suppressed_in_window > 0) {
        AlertEvent summary = raw_event;
        summary.timestamp_us = now_us;
        summary.worker_id = worker_id_;
        summary.peer_slash24 = 0;
        summary.peer_prefix = 0;
        summary.kind = AlertKind::PeriodicSummary;
        summary.suppressed_count = ov.suppressed_in_window;
        summary.window_total_count = ov.suppressed_in_window + 1U;
        push_nonblocking(summary);
        stats_.summary_alerts_emitted++;
    } else {
        AlertEvent edge = raw_event;
        edge.timestamp_us = now_us;
        edge.worker_id = worker_id_;
        edge.peer_slash24 = 0;
        edge.peer_prefix = 0;
        edge.kind = AlertKind::EdgeTrigger;
        edge.suppressed_count = 0;
        edge.window_total_count = 1;
        push_nonblocking(edge);
        stats_.edge_alerts_emitted++;
    }

    ov.window_start_us = now_us;
    ov.last_seen_us = now_us;
    ov.suppressed_in_window = 0;
    ov.last_sample = raw_event;
    ov.last_sample.worker_id = worker_id_;
    ov.last_sample.peer_slash24 = 0;
    ov.last_sample.peer_prefix = 0;
}

void AlertAggregator::submit(const AlertEvent& raw_event, uint64_t now_us) {
    stats_.raw_alerts_seen++;
    const uint64_t prefix = resolve_event_prefix(raw_event);
    const uint64_t key = make_key(raw_event.rule_id, prefix);

    WindowState* existing = windows_.find(key);
    if (existing == nullptr) {
        if (windows_.full()) {
            // Bounded O(1) clock-hand eviction of ALREADY EXPIRED windows only.
            const bool freed = windows_.clock_evict(
                [&](uint64_t, const WindowState& ws) {
                    return window_expired(now_us, ws.window_start_us, config_.window_us);
                },
                [&](uint64_t, const WindowState& ws) {
                    if (ws.suppressed_in_window > 0) {
                        AlertEvent summary = ws.last_sample;
                        summary.timestamp_us = now_us;
                        summary.worker_id = worker_id_;
                        summary.kind = AlertKind::PeriodicSummary;
                        summary.suppressed_count = ws.suppressed_in_window;
                        summary.window_total_count = ws.suppressed_in_window;
                        push_nonblocking(summary);
                        stats_.summary_alerts_emitted++;
                    }
                    stats_.window_table_evictions++;
                },
                /*allow_force=*/false);

            if (!freed) {
                // Fix Grok A3 #1: table is saturated with active keys (e.g. spoofed /24 flood).
                // Do NOT emit unbounded EdgeTriggers that overflow the 255-slot SPSC queue;
                // fold into the per-rule shard overflow window (peer_prefix == 0) instead!
                submit_to_overflow(raw_event, now_us);
                return;
            }
        }

        AlertEvent edge = raw_event;
        edge.timestamp_us = now_us;
        edge.worker_id = worker_id_;
        edge.peer_prefix = prefix;
        edge.kind = AlertKind::EdgeTrigger;
        edge.suppressed_count = 0;
        edge.window_total_count = 1;
        push_nonblocking(edge);
        stats_.edge_alerts_emitted++;

        WindowState ws{};
        ws.window_start_us = now_us;
        ws.last_seen_us = now_us;
        ws.suppressed_in_window = 0;
        ws.last_sample = edge;
        (void)windows_.insert_if_room(key, ws);
        return;
    }

    WindowState& ws = *existing;
    if (!window_expired(now_us, ws.window_start_us, config_.window_us)) {
        // Inside active suppression window: aggregate in producer, zero SPSC pressure.
        ws.suppressed_in_window++;
        ws.last_seen_us = now_us;
        ws.last_sample = raw_event;
        ws.last_sample.worker_id = worker_id_;
        ws.last_sample.peer_prefix = prefix;
        stats_.suppressed_alerts++;
        return;
    }

    // Window elapsed: emit periodic summary if hits were suppressed, then open new window.
    if (ws.suppressed_in_window > 0) {
        AlertEvent summary = raw_event;
        summary.timestamp_us = now_us;
        summary.worker_id = worker_id_;
        summary.peer_prefix = prefix;
        summary.kind = AlertKind::PeriodicSummary;
        summary.suppressed_count = ws.suppressed_in_window;
        summary.window_total_count = ws.suppressed_in_window + 1U;
        push_nonblocking(summary);
        stats_.summary_alerts_emitted++;
    } else {
        AlertEvent edge = raw_event;
        edge.timestamp_us = now_us;
        edge.worker_id = worker_id_;
        edge.peer_prefix = prefix;
        edge.kind = AlertKind::EdgeTrigger;
        edge.suppressed_count = 0;
        edge.window_total_count = 1;
        push_nonblocking(edge);
        stats_.edge_alerts_emitted++;
    }

    ws.window_start_us = now_us;
    ws.last_seen_us = now_us;
    ws.suppressed_in_window = 0;
    ws.last_sample = raw_event;
    ws.last_sample.worker_id = worker_id_;
    ws.last_sample.peer_prefix = prefix;
}

void AlertAggregator::flush_expired(uint64_t now_us) {
    windows_.erase_if([&](uint64_t, const WindowState& ws) {
        if (!window_expired(now_us, ws.window_start_us, config_.window_us)) {
            return false;
        }
        if (ws.suppressed_in_window > 0) {
            AlertEvent summary = ws.last_sample;
            summary.timestamp_us = now_us;
            summary.worker_id = worker_id_;
            summary.kind = AlertKind::PeriodicSummary;
            summary.suppressed_count = ws.suppressed_in_window;
            summary.window_total_count = ws.suppressed_in_window;
            push_nonblocking(summary);
            stats_.summary_alerts_emitted++;
        }
        return true;
    });

    for (OverflowState& ov : overflow_windows_) {
        if (ov.active && window_expired(now_us, ov.window_start_us, config_.window_us)) {
            if (ov.suppressed_in_window > 0) {
                AlertEvent summary = ov.last_sample;
                summary.timestamp_us = now_us;
                summary.worker_id = worker_id_;
                summary.peer_slash24 = 0;
                summary.peer_prefix = 0;
                summary.kind = AlertKind::PeriodicSummary;
                summary.suppressed_count = ov.suppressed_in_window;
                summary.window_total_count = ov.suppressed_in_window;
                push_nonblocking(summary);
                stats_.summary_alerts_emitted++;
            }
            ov.active = false;
            ov.suppressed_in_window = 0;
        }
    }
}

void AlertAggregator::flush_all(uint64_t now_us) {
    windows_.for_each([&](uint64_t, WindowState& ws) {
        if (ws.suppressed_in_window > 0) {
            AlertEvent summary = ws.last_sample;
            summary.timestamp_us = now_us >= ws.last_seen_us ? now_us : ws.last_seen_us;
            summary.worker_id = worker_id_;
            summary.kind = AlertKind::PeriodicSummary;
            summary.suppressed_count = ws.suppressed_in_window;
            summary.window_total_count = ws.suppressed_in_window;
            push_nonblocking(summary);
            stats_.summary_alerts_emitted++;
            ws.suppressed_in_window = 0;
        }
    });
    windows_.clear();

    for (OverflowState& ov : overflow_windows_) {
        if (ov.active && ov.suppressed_in_window > 0) {
            AlertEvent summary = ov.last_sample;
            summary.timestamp_us = now_us >= ov.last_seen_us ? now_us : ov.last_seen_us;
            summary.worker_id = worker_id_;
            summary.peer_slash24 = 0;
            summary.peer_prefix = 0;
            summary.kind = AlertKind::PeriodicSummary;
            summary.suppressed_count = ov.suppressed_in_window;
            summary.window_total_count = ov.suppressed_in_window;
            push_nonblocking(summary);
            stats_.summary_alerts_emitted++;
        }
        ov.active = false;
        ov.suppressed_in_window = 0;
    }
}

AlertSink::AlertSink(std::vector<SpscQueue<AlertEvent>*> queues,
                     const AlertSinkConfig& config)
    : queues_(std::move(queues)), config_(config) {
    if (config_.retain_in_memory) {
        retained_.reserve(config_.max_retained_events);
    }
}

AlertSink::~AlertSink() {
    stop_and_join();
}

void AlertSink::start() {
    stop_requested_.store(false, std::memory_order_release);
    thread_ = std::thread(&AlertSink::sink_loop, this);
}

void AlertSink::stop_and_join() {
    stop_requested_.store(true, std::memory_order_release);
    if (thread_.joinable()) {
        thread_.join();
    }
}

void AlertSink::handle_event(const AlertEvent& ev, std::FILE* fp) {
    stats_.consumed_alerts++;
    switch (ev.rule_id) {
        case AlertRuleId::SynFlood:
            stats_.syn_flood_alerts++;
            break;
        case AlertRuleId::DnsTunneling:
            stats_.dns_tunnel_alerts++;
            break;
        case AlertRuleId::PortScan:
            stats_.port_scan_alerts++;
            break;
        case AlertRuleId::Unknown:
        default:
            break;
    }
    if (ev.kind == AlertKind::EdgeTrigger) {
        stats_.edge_alerts++;
    } else {
        stats_.summary_alerts++;
    }

    if (config_.retain_in_memory && retained_.size() < config_.max_retained_events) {
        retained_.push_back(ev);
    }

    if (fp != nullptr) {
        const std::string src_str =
            ev.addr_family == 6U ? format_ipv6(ev.src_ip6) : format_ipv4_host_order(ev.src_ip);
        const std::string dst_str =
            ev.addr_family == 6U ? format_ipv6(ev.dst_ip6) : format_ipv4_host_order(ev.dst_ip);
        const uint64_t prefix = resolve_event_prefix(ev);
        const std::string prefix_str =
            (ev.rule_id == AlertRuleId::PortScan && ev.addr_family == 4U && prefix != 0U)
                ? format_ipv4_host_order(static_cast<uint32_t>(prefix)) + "/32"
                : format_prefix_key(prefix, ev.addr_family);

        std::fprintf(
            fp,
            "{\"ts_us\":%llu,\"worker\":%u,\"rule\":\"%s\",\"kind\":\"%s\",\"severity\":\"%s\","
            "\"peer_slash24\":\"%s\",\"src_ip\":\"%s\",\"src_port\":%u,"
            "\"dst_ip\":\"%s\",\"dst_port\":%u,\"l4_proto\":%u,"
            "\"ndpi_master\":%u,\"ndpi_app\":%u,"
            "\"suppressed\":%llu,\"window_total\":%llu,\"metric\":%.3f,\"detail\":",
            static_cast<unsigned long long>(ev.timestamp_us),
            ev.worker_id,
            alert_rule_name(ev.rule_id),
            alert_kind_name(ev.kind),
            alert_severity_name(ev.severity),
            prefix_str.c_str(),
            src_str.c_str(),
            static_cast<unsigned>(ev.src_port),
            dst_str.c_str(),
            static_cast<unsigned>(ev.dst_port),
            static_cast<unsigned>(ev.l4_proto),
            static_cast<unsigned>(ev.ndpi_master_proto),
            static_cast<unsigned>(ev.ndpi_app_proto),
            static_cast<unsigned long long>(ev.suppressed_count),
            static_cast<unsigned long long>(ev.window_total_count),
            ev.metric_value);
        write_json_escaped(fp, ev.detail.data());
        std::fputs("}\n", fp);
        stats_.written_jsonl_lines++;
    }

    if (config_.artificial_sink_delay_us > 0) {
        std::this_thread::sleep_for(std::chrono::microseconds(config_.artificial_sink_delay_us));
    }
}

void AlertSink::sink_loop() {
    std::FILE* fp = nullptr;
    if (!config_.jsonl_path.empty()) {
        fp = std::fopen(config_.jsonl_path.c_str(), "wb");
        if (fp == nullptr) {
            stats_.file_open_failed = true;
        }
    }

    AlertEvent ev{};
    while (true) {
        bool drained_any = false;
        for (SpscQueue<AlertEvent>* q : queues_) {
            while (q != nullptr && q->try_pop(ev)) {
                handle_event(ev, fp);
                drained_any = true;
            }
        }

        if (drained_any) {
            continue;
        }

        if (stop_requested_.load(std::memory_order_acquire)) {
            // One final full pass across every queue after observing stop_requested_.
            for (SpscQueue<AlertEvent>* q : queues_) {
                while (q != nullptr && q->try_pop(ev)) {
                    handle_event(ev, fp);
                }
            }
            break;
        }

        std::this_thread::yield();
    }

    if (fp != nullptr) {
        std::fflush(fp);
        std::fclose(fp);
    }
}

}  // namespace netguard
