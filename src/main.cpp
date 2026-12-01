#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "netguard/engine.hpp"
#include "netguard/flow_key.hpp"
#include "netguard/pcap_reader.hpp"

namespace {

std::string trim_whitespace(const std::string& s) {
    const std::size_t first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return {};
    }
    const std::size_t last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1U);
}

bool load_dns_allowlist_file(const std::string& path,
                             std::vector<std::string>& out_suffixes,
                             std::string& error_out) {
    std::ifstream ifs(path);
    if (!ifs.is_open()) {
        error_out = "Failed to open DNS allowlist file: " + path;
        return false;
    }
    std::string line;
    while (std::getline(ifs, line)) {
        const std::size_t hash_pos = line.find('#');
        if (hash_pos != std::string::npos) {
            line.erase(hash_pos);
        }
        const std::string trimmed = trim_whitespace(line);
        if (!trimmed.empty()) {
            out_suffixes.push_back(trimmed);
        }
    }
    return true;
}

bool load_syn_trusted_net_file(const std::string& path,
                               std::vector<uint64_t>& out_prefixes,
                               std::string& error_out) {
    std::ifstream ifs(path);
    if (!ifs.is_open()) {
        error_out = "Failed to open trusted SYN /24 policy file: " + path;
        return false;
    }
    std::string line;
    while (std::getline(ifs, line)) {
        const std::size_t hash_pos = line.find('#');
        if (hash_pos != std::string::npos) {
            line.erase(hash_pos);
        }
        const std::string trimmed = trim_whitespace(line);
        if (trimmed.empty()) {
            continue;
        }
        uint64_t prefix_key = 0;
        if (!netguard::parse_ipv4_slash24(trimmed, prefix_key)) {
            error_out = "Invalid IPv4 /24 entry in " + path + ": " + trimmed;
            return false;
        }
        out_prefixes.push_back(prefix_key);
    }
    return true;
}

void print_usage(const char* argv0) {
    std::cerr << "Usage: " << argv0
              << " --pcap <path.pcap|path.pcapng> [options]\n"
              << "  --workers N            Worker threads (power of 2, default 4)\n"
              << "  --slots M              PacketSlots per worker pool (power of 2 >= 4, default 512)\n"
              << "  --alert-jsonl PATH     Write async deduplicated alerts to JSONL file\n"
              << "  --summary-json PATH    Write machine-readable M4 benchmark summary JSON\n"
              << "  --dns-allowlist PATH   Load domain suffixes (one/line) exempt from DNS_TUNNELING\n"
              << "  --syn-trusted-net PATH Load trusted IPv4 /24 subnets (one/line) with relaxed SYN cap\n"
              << "  --ndpi-max-pkts K      Max packets fed to nDPI per flow before fast path (default 16)\n"
              << "  --latency-stride S     Latency histogram sampling stride (1=all, 0=off, default 1)\n"
              << "  --no-ndpi              Disable per-worker nDPI deep packet inspection\n"
              << "  --sample K             Single-thread diagnostic mode printing first K IPv4 packets\n";
}

int run_single_sample_mode(const std::string& pcap_path, uint64_t sample_limit) {
    netguard::PcapFileSource source(pcap_path);
    std::string error;
    if (!source.open(error)) {
        std::cerr << "[ERROR] " << error << "\n";
        return 1;
    }

    netguard::ParseStats stats;
    uint64_t printed = 0;

    const auto start = std::chrono::steady_clock::now();
    source.run(
        [&](const netguard::PacketView& pkt) {
            if (printed < sample_limit && pkt.is_ipv4) {
                std::cout << "[PKT #" << stats.total_packets << "] "
                          << netguard::format_ipv4_host_order(pkt.flow.src_ip) << ":"
                          << pkt.flow.src_port << " -> "
                          << netguard::format_ipv4_host_order(pkt.flow.dst_ip) << ":"
                          << pkt.flow.dst_port
                          << " proto=" << static_cast<int>(pkt.flow.protocol)
                          << " wire_len=" << pkt.wire_len
                          << " sym_hash=0x" << std::hex << pkt.sym_hash << std::dec << "\n";
                printed++;
            }
        },
        stats);
    const auto end = std::chrono::steady_clock::now();
    source.close();

    const double elapsed_sec = std::chrono::duration<double>(end - start).count();
    const double pps =
        elapsed_sec > 0.0 ? static_cast<double>(stats.total_packets) / elapsed_sec : 0.0;
    const double mbps =
        elapsed_sec > 0.0 ? (static_cast<double>(stats.total_bytes) * 8.0) / (elapsed_sec * 1e6) : 0.0;

    std::cout << std::fixed << std::setprecision(2)
              << "=== NetGuard-DPI Single-Thread Diagnostic Summary ===\n"
              << "File:            " << pcap_path << "\n"
              << "Total packets:   " << stats.total_packets << "\n"
              << "Total bytes:     " << stats.total_bytes << "\n"
              << "IPv4 / Non-IPv4: " << stats.ipv4_packets << " / " << stats.non_ipv4_packets << "\n"
              << "VLAN / IPv4Frag: " << stats.vlan_packets << " / " << stats.ipv4_fragments << "\n"
              << "TCP / UDP / ICMP:" << " " << stats.tcp_packets << " / " << stats.udp_packets
              << " / " << stats.icmp_packets << "\n"
              << "TCP SYN / RST:   " << stats.tcp_syn_only_packets << " / " << stats.tcp_rst_packets << "\n"
              << "Malformed:       " << stats.malformed_packets << "\n"
              << "Elapsed (ms):    " << elapsed_sec * 1000.0 << "\n"
              << "Throughput:      " << pps << " pps | " << mbps << " Mbps\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::string pcap_path;
    std::string alert_jsonl_path;
    std::string summary_json_path;
    std::string dns_allowlist_path;
    std::string syn_trusted_path;
    std::size_t num_workers = 4;
    std::size_t slots_per_worker = 512;
    uint8_t ndpi_max_pkts = 16;
    uint32_t latency_stride = 1;
    bool enable_ndpi = true;
    uint64_t sample_limit = 0;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--pcap" && i + 1 < argc) {
            pcap_path = argv[++i];
        } else if (arg == "--workers" && i + 1 < argc) {
            num_workers = static_cast<std::size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (arg == "--slots" && i + 1 < argc) {
            slots_per_worker = static_cast<std::size_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (arg == "--alert-jsonl" && i + 1 < argc) {
            alert_jsonl_path = argv[++i];
        } else if (arg == "--summary-json" && i + 1 < argc) {
            summary_json_path = argv[++i];
        } else if (arg == "--dns-allowlist" && i + 1 < argc) {
            dns_allowlist_path = argv[++i];
        } else if (arg == "--syn-trusted-net" && i + 1 < argc) {
            syn_trusted_path = argv[++i];
        } else if (arg == "--ndpi-max-pkts" && i + 1 < argc) {
            ndpi_max_pkts = static_cast<uint8_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (arg == "--latency-stride" && i + 1 < argc) {
            latency_stride = static_cast<uint32_t>(std::strtoull(argv[++i], nullptr, 10));
        } else if (arg == "--no-ndpi") {
            enable_ndpi = false;
        } else if (arg == "--sample" && i + 1 < argc) {
            sample_limit = std::strtoull(argv[++i], nullptr, 10);
        } else if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else {
            std::cerr << "Unknown argument: " << arg << "\n";
            print_usage(argv[0]);
            return 2;
        }
    }

    if (pcap_path.empty()) {
        print_usage(argv[0]);
        return 2;
    }

    if (sample_limit > 0) {
        return run_single_sample_mode(pcap_path, sample_limit);
    }

    try {
        netguard::EngineConfig cfg;
        cfg.num_workers = num_workers;
        cfg.slots_per_worker = slots_per_worker;
        cfg.enable_ndpi = enable_ndpi;
        cfg.latency_sample_stride = latency_stride;
        cfg.flow_config.ndpi_max_packets_per_flow = ndpi_max_pkts;
        cfg.alert_sink_config.jsonl_path = alert_jsonl_path;

        std::string error;
        if (!dns_allowlist_path.empty() &&
            !load_dns_allowlist_file(dns_allowlist_path,
                                     cfg.anomaly_config.dns_allowlist_suffixes,
                                     error)) {
            std::cerr << "[ERROR] " << error << "\n";
            return 2;
        }
        if (!syn_trusted_path.empty() &&
            !load_syn_trusted_net_file(syn_trusted_path,
                                       cfg.anomaly_config.trusted_syn_prefixes,
                                       error)) {
            std::cerr << "[ERROR] " << error << "\n";
            return 2;
        }

        netguard::DpiEngine engine(cfg);
        netguard::EngineSummary summary;

        const auto start = std::chrono::steady_clock::now();
        if (!engine.run_pcap_file(pcap_path, summary, error)) {
            std::cerr << "[ERROR] " << error << "\n";
            return 1;
        }
        const auto end = std::chrono::steady_clock::now();

        const double elapsed_sec = std::chrono::duration<double>(end - start).count();
        const double read_pps =
            elapsed_sec > 0.0 ? static_cast<double>(summary.total_read_packets) / elapsed_sec : 0.0;
        const double engine_pps =
            elapsed_sec > 0.0 ? static_cast<double>(summary.total_processed) / elapsed_sec : 0.0;
        const double engine_gbps =
            elapsed_sec > 0.0
                ? (static_cast<double>(summary.total_processed_wire_bytes) * 8.0) / (elapsed_sec * 1e9)
                : 0.0;
        const double drop_rate_pct =
            summary.total_read_packets > 0
                ? (100.0 * static_cast<double>(summary.total_dropped) /
                   static_cast<double>(summary.total_read_packets))
                : 0.0;

        uint64_t total_ndpi_tls = 0;
        uint64_t total_ndpi_dns = 0;
        uint64_t total_ndpi_http = 0;
        uint64_t total_ndpi_sni = 0;
        uint64_t total_ndpi_fastpath = 0;
        uint64_t total_raw_alerts = 0;
        uint64_t total_suppressed_alerts = 0;
        uint64_t total_overflow_folded = 0;
        for (const auto& w : summary.workers) {
            total_ndpi_tls += w.flow_stats.ndpi_tls_flows;
            total_ndpi_dns += w.flow_stats.ndpi_dns_flows;
            total_ndpi_http += w.flow_stats.ndpi_http_flows;
            total_ndpi_sni += w.flow_stats.ndpi_sni_extracted;
            total_ndpi_fastpath += w.flow_stats.ndpi_fastpath_skips;
            total_raw_alerts += w.alert_agg_stats.raw_alerts_seen;
            total_suppressed_alerts += w.alert_agg_stats.suppressed_alerts;
            total_overflow_folded += w.alert_agg_stats.overflow_folded_alerts;
        }

        std::cout << std::fixed << std::setprecision(3)
                  << "=== NetGuard-DPI M4 Multi-Worker Summary ===\n"
                  << "File:              " << pcap_path << "\n"
                  << "Workers / Slots:   " << cfg.num_workers << " / " << cfg.slots_per_worker << "\n"
                  << "nDPI 4.14:         " << (cfg.enable_ndpi ? "ENABLED" : "DISABLED")
                  << " (flow_struct_size=" << summary.ndpi_flow_struct_size
                  << "B, max_pkts=" << static_cast<unsigned>(ndpi_max_pkts) << ")\n"
                  << "Read / Dispatched: " << summary.total_read_packets << " / " << summary.total_dispatched
                  << " (wire_bytes=" << summary.total_wire_bytes << ")\n"
                  << "Processed / Drop:  " << summary.total_processed << " / " << summary.total_dropped << "\n"
                  << "Non-IP / Trunc:    " << summary.non_ip_skipped << " / " << summary.truncated_packets << "\n"
                  << "Frags / Reasm OK:  " << summary.reassembly_stats.fragments_received
                  << " / " << summary.reassembly_stats.reassembled_ok
                  << " (ovlp=" << summary.reassembly_stats.overlap_dropped
                  << " tiny=" << summary.reassembly_stats.tiny_first_fragment_seen
                  << " cap=" << summary.reassembly_stats.reassembly_cap_exceeded
                  << " exp=" << summary.reassembly_stats.reassembly_timeout_expired << ")\n"
                  << "nDPI Protocols:    TLS=" << total_ndpi_tls
                  << " (SNI=" << total_ndpi_sni << ")"
                  << " DNS=" << total_ndpi_dns
                  << " HTTP=" << total_ndpi_http
                  << " fastpath_skips=" << total_ndpi_fastpath << "\n"
                  << "Alerts Pipeline:   raw=" << total_raw_alerts
                  << " suppressed=" << total_suppressed_alerts
                  << " ovf_folded=" << total_overflow_folded
                  << " sink_consumed=" << summary.alert_sink_stats.consumed_alerts
                  << " dropped_qfull=" << summary.total_dropped_alerts
                  << " (syn=" << summary.alert_sink_stats.syn_flood_alerts
                  << " dns=" << summary.alert_sink_stats.dns_tunnel_alerts
                  << " scan=" << summary.alert_sink_stats.port_scan_alerts << ")\n"
                  << "Latency (us):      samples=" << summary.latency_samples
                  << " p50=" << summary.latency_p50_us
                  << " p95=" << summary.latency_p95_us
                  << " p99=" << summary.latency_p99_us
                  << " max=" << summary.latency_max_us << "\n"
                  << "Elapsed (ms):      " << elapsed_sec * 1000.0
                  << " (engine=" << engine_pps << " pps | " << engine_gbps << " Gbps"
                  << " | read=" << read_pps << " pps | drop=" << drop_rate_pct << "%)\n";

        for (const auto& w : summary.workers) {
            std::cout << "  [Worker " << w.worker_id << "] proc=" << w.processed_packets
                      << " drop=" << w.dropped_packets
                      << " slots_ret=" << w.slots_returned
                      << " est=" << w.flow_stats.active_established
                      << " emb=" << w.flow_stats.active_embryonic
                      << " udp=" << w.flow_stats.active_udp
                      << " ndpi_alloc=" << w.flow_stats.ndpi_flows_allocated
                      << " ndpi_freed=" << w.flow_stats.ndpi_flows_freed
                      << " alerts_raw=" << w.alert_agg_stats.raw_alerts_seen
                      << " alerts_drop=" << w.alert_agg_stats.dropped_alerts_queue_full
                      << " p99_us=" << w.latency_p99_us
                      << " clk_reg=" << w.flow_stats.clock_regressions << "\n";
        }

        if (!summary_json_path.empty()) {
            std::ofstream ofs(summary_json_path);
            if (!ofs.is_open()) {
                std::cerr << "[ERROR] Failed to write summary JSON: " << summary_json_path << "\n";
                return 1;
            }
            ofs << std::fixed << std::setprecision(4)
                << "{\n"
                << "  \"pcap\": \"" << pcap_path << "\",\n"
                << "  \"workers\": " << cfg.num_workers << ",\n"
                << "  \"slots_per_worker\": " << cfg.slots_per_worker << ",\n"
                << "  \"ndpi_enabled\": " << (cfg.enable_ndpi ? "true" : "false") << ",\n"
                << "  \"ndpi_flow_struct_size\": " << summary.ndpi_flow_struct_size << ",\n"
                << "  \"total_read_packets\": " << summary.total_read_packets << ",\n"
                << "  \"total_wire_bytes\": " << summary.total_wire_bytes << ",\n"
                << "  \"total_dispatched\": " << summary.total_dispatched << ",\n"
                << "  \"total_processed\": " << summary.total_processed << ",\n"
                << "  \"total_processed_wire_bytes\": " << summary.total_processed_wire_bytes << ",\n"
                << "  \"total_dropped\": " << summary.total_dropped << ",\n"
                << "  \"drop_rate_pct\": " << drop_rate_pct << ",\n"
                << "  \"truncated_packets\": " << summary.truncated_packets << ",\n"
                << "  \"elapsed_ms\": " << (elapsed_sec * 1000.0) << ",\n"
                << "  \"read_pps\": " << read_pps << ",\n"
                << "  \"engine_pps\": " << engine_pps << ",\n"
                << "  \"engine_gbps\": " << engine_gbps << ",\n"
                << "  \"latency_samples\": " << summary.latency_samples << ",\n"
                << "  \"latency_p50_us\": " << summary.latency_p50_us << ",\n"
                << "  \"latency_p95_us\": " << summary.latency_p95_us << ",\n"
                << "  \"latency_p99_us\": " << summary.latency_p99_us << ",\n"
                << "  \"latency_max_us\": " << summary.latency_max_us << ",\n"
                << "  \"ndpi_tls_flows\": " << total_ndpi_tls << ",\n"
                << "  \"ndpi_sni_extracted\": " << total_ndpi_sni << ",\n"
                << "  \"ndpi_dns_flows\": " << total_ndpi_dns << ",\n"
                << "  \"ndpi_http_flows\": " << total_ndpi_http << ",\n"
                << "  \"ndpi_fastpath_skips\": " << total_ndpi_fastpath << ",\n"
                << "  \"alerts_raw\": " << total_raw_alerts << ",\n"
                << "  \"alerts_suppressed\": " << total_suppressed_alerts << ",\n"
                << "  \"alerts_overflow_folded\": " << total_overflow_folded << ",\n"
                << "  \"alerts_sink_consumed\": " << summary.alert_sink_stats.consumed_alerts << ",\n"
                << "  \"alerts_dropped_qfull\": " << summary.total_dropped_alerts << ",\n"
                << "  \"alerts_syn_flood\": " << summary.alert_sink_stats.syn_flood_alerts << ",\n"
                << "  \"alerts_dns_tunnel\": " << summary.alert_sink_stats.dns_tunnel_alerts << ",\n"
                << "  \"alerts_port_scan\": " << summary.alert_sink_stats.port_scan_alerts << "\n"
                << "}\n";
        }
    } catch (const std::exception& ex) {
        std::cerr << "[ERROR] " << ex.what() << "\n";
        return 2;
    }

    return 0;
}
