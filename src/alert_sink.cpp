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
    : worker_id_(worker_id), output_queue_(&output_queue), config_(config) {
    windows_.reserve(config_.max_tracked_keys);
}

uint64_t AlertAggregator::make_key(AlertRuleId rule_id, uint32_t peer_slash24) noexcept {
    return (static_cast<uint64_t>(static_cast<uint16_t>(rule_id)) << 32) |
           static_cast<uint64_t>(peer_slash24);
}

void AlertAggregator::push_nonblocking(const AlertEvent& ev) noexcept {
    if (!output_queue_->try_push(ev)) {
        stats_.dropped_alerts_queue_full++;
    }
}

void AlertAggregator::evict_one_key(uint64_t now_us) {
    if (windows_.empty()) {
        return;
    }
    auto victim = windows_.begin();
    for (auto it = windows_.begin(); it != windows_.end(); ++it) {
        if (now_us >= it->second.window_start_us &&
            (now_us - it->second.window_start_us) >= config_.window_us) {
            victim = it;
            break;
        }
        if (it->second.last_seen_us < victim->second.last_seen_us) {
            victim = it;
        }
    }

    if (victim->second.suppressed_in_window > 0) {
        AlertEvent summary = victim->second.last_sample;
        summary.timestamp_us = now_us;
        summary.worker_id = worker_id_;
        summary.kind = AlertKind::PeriodicSummary;
        summary.suppressed_count = victim->second.suppressed_in_window;
        summary.window_total_count = victim->second.suppressed_in_window;
        push_nonblocking(summary);
        stats_.summary_alerts_emitted++;
    }
    windows_.erase(victim);
    stats_.window_table_evictions++;
}

void AlertAggregator::submit(const AlertEvent& raw_event, uint64_t now_us) {
    stats_.raw_alerts_seen++;
    const uint64_t key = make_key(raw_event.rule_id, raw_event.peer_slash24);
    auto it = windows_.find(key);

    if (it == windows_.end()) {
        if (windows_.size() >= config_.max_tracked_keys) {
            evict_one_key(now_us);
        }

        AlertEvent edge = raw_event;
        edge.timestamp_us = now_us;
        edge.worker_id = worker_id_;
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
        windows_.emplace(key, ws);
        return;
    }

    WindowState& ws = it->second;
    if (now_us < ws.window_start_us || (now_us - ws.window_start_us) < config_.window_us) {
        // Still inside active suppression window: aggregate in producer, zero SPSC pressure.
        ws.suppressed_in_window++;
        ws.last_seen_us = now_us;
        ws.last_sample = raw_event;
        ws.last_sample.worker_id = worker_id_;
        stats_.suppressed_alerts++;
        return;
    }

    // Window elapsed: emit periodic summary if hits were suppressed, then open a new window.
    if (ws.suppressed_in_window > 0) {
        AlertEvent summary = raw_event;
        summary.timestamp_us = now_us;
        summary.worker_id = worker_id_;
        summary.kind = AlertKind::PeriodicSummary;
        summary.suppressed_count = ws.suppressed_in_window;
        summary.window_total_count = ws.suppressed_in_window + 1U;
        push_nonblocking(summary);
        stats_.summary_alerts_emitted++;
    } else {
        AlertEvent edge = raw_event;
        edge.timestamp_us = now_us;
        edge.worker_id = worker_id_;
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
}

void AlertAggregator::flush_expired(uint64_t now_us) {
    for (auto it = windows_.begin(); it != windows_.end();) {
        if (now_us >= it->second.window_start_us &&
            (now_us - it->second.window_start_us) >= config_.window_us) {
            if (it->second.suppressed_in_window > 0) {
                AlertEvent summary = it->second.last_sample;
                summary.timestamp_us = now_us;
                summary.worker_id = worker_id_;
                summary.kind = AlertKind::PeriodicSummary;
                summary.suppressed_count = it->second.suppressed_in_window;
                summary.window_total_count = it->second.suppressed_in_window;
                push_nonblocking(summary);
                stats_.summary_alerts_emitted++;
            }
            it = windows_.erase(it);
        } else {
            ++it;
        }
    }
}

void AlertAggregator::flush_all(uint64_t now_us) {
    for (auto& kv : windows_) {
        WindowState& ws = kv.second;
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
    }
    windows_.clear();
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
        const std::string src_str = format_ipv4_host_order(ev.src_ip);
        const std::string dst_str = format_ipv4_host_order(ev.dst_ip);
        const std::string slash24_str = format_ipv4_host_order(ev.peer_slash24);

        std::fprintf(
            fp,
            "{\"ts_us\":%llu,\"worker\":%u,\"rule\":\"%s\",\"kind\":\"%s\",\"severity\":\"%s\","
            "\"peer_slash24\":\"%s/24\",\"src_ip\":\"%s\",\"src_port\":%u,"
            "\"dst_ip\":\"%s\",\"dst_port\":%u,\"l4_proto\":%u,"
            "\"ndpi_master\":%u,\"ndpi_app\":%u,"
            "\"suppressed\":%llu,\"window_total\":%llu,\"metric\":%.3f,\"detail\":",
            static_cast<unsigned long long>(ev.timestamp_us),
            ev.worker_id,
            alert_rule_name(ev.rule_id),
            alert_kind_name(ev.kind),
            alert_severity_name(ev.severity),
            slash24_str.c_str(),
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
