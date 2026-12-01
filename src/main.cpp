#include <chrono>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <string>

#include "netguard/engine.hpp"
#include "netguard/pcap_reader.hpp"

namespace {

void print_usage(const char* argv0) {
    std::cerr << "Usage: " << argv0
              << " --pcap <path.pcap|path.pcapng> [options]\n"
              << "  --workers N          Worker threads (power of 2, default 4)\n"
              << "  --slots M            PacketSlots per worker pool (power of 2 >= 4, default 512)\n"
              << "  --alert-jsonl PATH   Write async deduplicated alerts to JSONL file\n"
              << "  --ndpi-max-pkts K    Max packets fed to nDPI per flow before fast path (default 16)\n"
              << "  --no-ndpi            Disable per-worker nDPI deep packet inspection\n"
              << "  --sample K           Single-thread diagnostic mode printing first K IPv4 packets\n";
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
    std::size_t num_workers = 4;
    std::size_t slots_per_worker = 512;
    uint8_t ndpi_max_pkts = 16;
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
        } else if (arg == "--ndpi-max-pkts" && i + 1 < argc) {
            ndpi_max_pkts = static_cast<uint8_t>(std::strtoull(argv[++i], nullptr, 10));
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
        cfg.flow_config.ndpi_max_packets_per_flow = ndpi_max_pkts;
        cfg.alert_sink_config.jsonl_path = alert_jsonl_path;

        netguard::DpiEngine engine(cfg);
        netguard::EngineSummary summary;
        std::string error;

        const auto start = std::chrono::steady_clock::now();
        if (!engine.run_pcap_file(pcap_path, summary, error)) {
            std::cerr << "[ERROR] " << error << "\n";
            return 1;
        }
        const auto end = std::chrono::steady_clock::now();

        const double elapsed_sec = std::chrono::duration<double>(end - start).count();
        const double pps =
            elapsed_sec > 0.0 ? static_cast<double>(summary.total_read_packets) / elapsed_sec : 0.0;

        uint64_t total_ndpi_tls = 0;
        uint64_t total_ndpi_dns = 0;
        uint64_t total_ndpi_http = 0;
        uint64_t total_ndpi_sni = 0;
        uint64_t total_ndpi_fastpath = 0;
        uint64_t total_raw_alerts = 0;
        uint64_t total_suppressed_alerts = 0;
        for (const auto& w : summary.workers) {
            total_ndpi_tls += w.flow_stats.ndpi_tls_flows;
            total_ndpi_dns += w.flow_stats.ndpi_dns_flows;
            total_ndpi_http += w.flow_stats.ndpi_http_flows;
            total_ndpi_sni += w.flow_stats.ndpi_sni_extracted;
            total_ndpi_fastpath += w.flow_stats.ndpi_fastpath_skips;
            total_raw_alerts += w.alert_agg_stats.raw_alerts_seen;
            total_suppressed_alerts += w.alert_agg_stats.suppressed_alerts;
        }

        std::cout << std::fixed << std::setprecision(2)
                  << "=== NetGuard-DPI M3 Multi-Worker Summary ===\n"
                  << "File:              " << pcap_path << "\n"
                  << "Workers / Slots:   " << cfg.num_workers << " / " << cfg.slots_per_worker << "\n"
                  << "nDPI 4.14:         " << (cfg.enable_ndpi ? "ENABLED" : "DISABLED")
                  << " (flow_struct_size=" << summary.ndpi_flow_struct_size
                  << "B, max_pkts=" << static_cast<unsigned>(ndpi_max_pkts) << ")\n"
                  << "Read / Dispatched: " << summary.total_read_packets << " / " << summary.total_dispatched << "\n"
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
                  << " sink_consumed=" << summary.alert_sink_stats.consumed_alerts
                  << " dropped_qfull=" << summary.total_dropped_alerts
                  << " (syn=" << summary.alert_sink_stats.syn_flood_alerts
                  << " dns=" << summary.alert_sink_stats.dns_tunnel_alerts
                  << " scan=" << summary.alert_sink_stats.port_scan_alerts << ")\n"
                  << "Elapsed (ms):      " << elapsed_sec * 1000.0 << " (" << pps << " pps)\n";

        for (const auto& w : summary.workers) {
            std::cout << "  [Worker " << w.worker_id << "] proc=" << w.processed_packets
                      << " drop=" << w.dropped_packets
                      << " slots_ret=" << w.slots_returned
                      << " est=" << w.flow_stats.active_established
                      << " emb=" << w.flow_stats.active_embryonic
                      << " udp=" << w.flow_stats.active_udp
                      << " ndpi_alloc=" << w.flow_stats.ndpi_flows_allocated
                      << " ndpi_cls=" << w.flow_stats.ndpi_flows_classified
                      << " alerts_raw=" << w.alert_agg_stats.raw_alerts_seen
                      << " alerts_drop=" << w.alert_agg_stats.dropped_alerts_queue_full
                      << " clk_reg=" << w.flow_stats.clock_regressions << "\n";
        }
    } catch (const std::exception& ex) {
        std::cerr << "[ERROR] " << ex.what() << "\n";
        return 2;
    }

    return 0;
}
