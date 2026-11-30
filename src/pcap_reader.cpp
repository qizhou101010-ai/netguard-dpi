#include "netguard/pcap_reader.hpp"

#include <arpa/inet.h>

#include <IPv4Layer.h>
#include <IcmpLayer.h>
#include <Packet.h>
#include <PcapFileDevice.h>
#include <RawPacket.h>
#include <TcpLayer.h>
#include <UdpLayer.h>
#include <VlanLayer.h>

namespace netguard {

PcapFileSource::PcapFileSource(std::string pcap_path)
    : pcap_path_(std::move(pcap_path)) {}

PcapFileSource::~PcapFileSource() {
    close();
}

bool PcapFileSource::open(std::string& error_out) {
    close();
    pcpp::IFileReaderDevice* raw_reader = pcpp::IFileReaderDevice::getReader(pcap_path_);
    if (raw_reader == nullptr) {
        error_out = "Unsupported or unreadable capture file format: " + pcap_path_;
        return false;
    }
    reader_.reset(raw_reader);
    if (!reader_->open()) {
        error_out = "Failed to open capture file: " + pcap_path_;
        reader_.reset();
        return false;
    }
    return true;
}

void PcapFileSource::close() {
    if (reader_ != nullptr) {
        reader_->close();
        reader_.reset();
    }
}

void PcapFileSource::decode_raw_packet(const pcpp::RawPacket& raw_packet,
                                       PacketView& out_view,
                                       ParseStats& stats) {
    out_view = PacketView{};

    const timespec ts = raw_packet.getPacketTimeStamp();
    out_view.timestamp_us =
        static_cast<uint64_t>(ts.tv_sec) * 1000000ULL +
        static_cast<uint64_t>(ts.tv_nsec) / 1000ULL;
    out_view.capture_len = static_cast<uint32_t>(raw_packet.getRawDataLen());
    out_view.wire_len = static_cast<uint32_t>(raw_packet.getFrameLength());

    stats.total_packets++;
    stats.total_bytes += out_view.wire_len;

    pcpp::RawPacket non_const_raw = raw_packet;
    pcpp::Packet parsed(&non_const_raw);

    if (auto* vlan = parsed.getLayerOfType<pcpp::VlanLayer>(); vlan != nullptr) {
        out_view.has_vlan = true;
        out_view.vlan_id = vlan->getVlanID();
        stats.vlan_packets++;
    }

    auto* ipv4 = parsed.getLayerOfType<pcpp::IPv4Layer>();
    if (ipv4 == nullptr) {
        stats.non_ipv4_packets++;
        return;
    }

    pcpp::iphdr* ip_hdr = ipv4->getIPv4Header();
    if (ip_hdr == nullptr || ip_hdr->internetHeaderLength < 5) {
        out_view.is_malformed = true;
        stats.malformed_packets++;
        return;
    }

    out_view.is_ipv4 = true;
    stats.ipv4_packets++;

    out_view.flow.src_ip = ntohl(ip_hdr->ipSrc);
    out_view.flow.dst_ip = ntohl(ip_hdr->ipDst);
    out_view.flow.protocol = ip_hdr->protocol;

    if (ipv4->isFragment()) {
        out_view.is_ipv4_fragment = true;
        stats.ipv4_fragments++;
    }

    // Only parse L4 ports when not a non-first IPv4 fragment.
    const bool is_non_first_frag =
        out_view.is_ipv4_fragment && !ipv4->isFirstFragment();

    if (!is_non_first_frag) {
        if (auto* tcp = parsed.getLayerOfType<pcpp::TcpLayer>(); tcp != nullptr) {
            pcpp::tcphdr* th = tcp->getTcpHeader();
            if (th == nullptr) {
                out_view.is_malformed = true;
                stats.malformed_packets++;
                return;
            }
            out_view.l4_proto = L4Protocol::TCP;
            out_view.flow.src_port = ntohs(th->portSrc);
            out_view.flow.dst_port = ntohs(th->portDst);
            out_view.tcp_seq = ntohl(th->sequenceNumber);
            out_view.tcp_ack = ntohl(th->ackNumber);

            out_view.tcp_flags.fin = th->finFlag;
            out_view.tcp_flags.syn = th->synFlag;
            out_view.tcp_flags.rst = th->rstFlag;
            out_view.tcp_flags.psh = th->pshFlag;
            out_view.tcp_flags.ack = th->ackFlag;
            out_view.tcp_flags.urg = th->urgFlag;

            const size_t plen = tcp->getLayerPayloadSize();
            out_view.payload_len = plen > 65535U ? 65535U : static_cast<uint16_t>(plen);
            out_view.payload_ptr = tcp->getLayerPayload();

            stats.tcp_packets++;
            if (out_view.tcp_flags.is_syn_only()) {
                stats.tcp_syn_only_packets++;
            }
            if (out_view.tcp_flags.rst == 1) {
                stats.tcp_rst_packets++;
            }
        } else if (auto* udp = parsed.getLayerOfType<pcpp::UdpLayer>(); udp != nullptr) {
            pcpp::udphdr* uh = udp->getUdpHeader();
            if (uh == nullptr) {
                out_view.is_malformed = true;
                stats.malformed_packets++;
                return;
            }
            out_view.l4_proto = L4Protocol::UDP;
            out_view.flow.src_port = ntohs(uh->portSrc);
            out_view.flow.dst_port = ntohs(uh->portDst);
            const size_t plen = udp->getLayerPayloadSize();
            out_view.payload_len = plen > 65535U ? 65535U : static_cast<uint16_t>(plen);
            out_view.payload_ptr = udp->getLayerPayload();
            stats.udp_packets++;
        } else if (parsed.getLayerOfType<pcpp::IcmpLayer>() != nullptr) {
            out_view.l4_proto = L4Protocol::ICMP;
            stats.icmp_packets++;
        } else {
            stats.other_l4_packets++;
        }
    } else {
        stats.other_l4_packets++;
    }

    out_view.sym_hash = symmetric_flow_hash64(out_view.flow);
}

uint64_t PcapFileSource::run(const PacketCallback& callback, ParseStats& stats) {
    if (reader_ == nullptr) {
        return 0;
    }

    pcpp::RawPacket raw_packet;
    PacketView view;
    uint64_t processed = 0;

    while (reader_->getNextPacket(raw_packet)) {
        decode_raw_packet(raw_packet, view, stats);
        if (callback) {
            callback(view);
        }
        processed++;
    }
    return processed;
}

}  // namespace netguard
