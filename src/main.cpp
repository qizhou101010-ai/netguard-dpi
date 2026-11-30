#include <chrono>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <string>

#include "netguard/pcap_reader.hpp"

namespace {

void print_usage(const char* argv0) {
    std::cerr << "Usage: " << argv0 << " --pcap <path.pcap|path.pcapng> [--sample N]\n";
}

}  // namespace

int main(int argc, char** argv) {
    std::string pcap_path;
    uint64_t sample_limit = 0;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--pcap" && i + 1 < argc) {
            pcap_path = argv[++i];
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

    const double elapsed_sec =
        std::chrono::duration<double>(end - start).count();
    const double pps = elapsed_sec > 0.0 ? static_cast<double>(stats.total_packets) / elapsed_sec : 0.0;
    const double mbps =
        elapsed_sec > 0.0 ? (static_cast<double>(stats.total_bytes) * 8.0) / (elapsed_sec * 1e6) : 0.0;

    std::cout << std::fixed << std::setprecision(2)
              << "=== NetGuard-DPI M1 Summary ===\n"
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
