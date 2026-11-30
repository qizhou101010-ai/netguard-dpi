#include "netguard/engine.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstring>
#include <stdexcept>

#include <IPv4Layer.h>
#include <IcmpLayer.h>
#include <Packet.h>
#include <PcapFileDevice.h>
#include <RawPacket.h>
#include <TcpLayer.h>
#include <UdpLayer.h>
#include <VlanLayer.h>

namespace netguard {

namespace {

bool is_power_of_two(std::size_t n) noexcept {
    return n > 0 && (n & (n - 1)) == 0;
}

}  // namespace

DpiEngine::DpiEngine(const EngineConfig& config) : config_(config) {
    if (!is_power_of_two(config_.num_workers)) {
        throw std::invalid_argument("EngineConfig::num_workers must be a power of 2 >= 1");
    }
    if (config_.slots_per_worker < 4 || !is_power_of_two(config_.slots_per_worker)) {
        throw std::invalid_argument("EngineConfig::slots_per_worker must be a power of 2 >= 4");
    }
    worker_mask_ = config_.num_workers - 1;
}

DpiEngine::~DpiEngine() {
    for (auto& shard : shards_) {
        if (shard) {
            shard->stop_requested.store(true, std::memory_order_release);
        }
    }
    for (auto& shard : shards_) {
        if (shard && shard->thread.joinable()) {
            shard->thread.join();
        }
    }
}

void DpiEngine::decode_to_slot(pcpp::RawPacket& raw_packet,
                               const SipHashKey& sip_key,
                               PacketSlot& out_slot) {
    out_slot = PacketSlot{};

    const timespec ts = raw_packet.getPacketTimeStamp();
    out_slot.timestamp_us =
        static_cast<uint64_t>(ts.tv_sec) * 1'000'000ULL +
        static_cast<uint64_t>(ts.tv_nsec) / 1000ULL;

    const int raw_len = raw_packet.getRawDataLen();
    const int frame_len = raw_packet.getFrameLength();
    out_slot.caplen = raw_len > 0 ? static_cast<uint32_t>(raw_len) : 0U;
    out_slot.wirelen = frame_len > 0 ? static_cast<uint32_t>(frame_len) : out_slot.caplen;

    const std::size_t to_copy = std::min<std::size_t>(out_slot.caplen, kMaxSlotBytes);
    if (to_copy > 0 && raw_packet.getRawData() != nullptr) {
        std::memcpy(out_slot.bytes.data(), raw_packet.getRawData(), to_copy);
    }
    out_slot.copy_len = static_cast<uint16_t>(to_copy);
    out_slot.truncated =
        (out_slot.caplen < out_slot.wirelen || out_slot.caplen > kMaxSlotBytes) ? 1 : 0;

    // Non-owning view over Reader-owned RawPacket (avoids a second per-packet heap copy).
    pcpp::Packet parsed(&raw_packet);

    // Strip all stacked 802.1Q / QinQ VLAN tags so mirrored tagged/untagged sides hash identically.
    for (auto* layer = parsed.getFirstLayer(); layer != nullptr; layer = layer->getNextLayer()) {
        if (layer->getProtocol() == pcpp::VLAN) {
            auto* vlan = dynamic_cast<pcpp::VlanLayer*>(layer);
            if (vlan != nullptr) {
                out_slot.has_vlan = 1;
                out_slot.vlan_id = vlan->getVlanID();
            }
        }
    }

    auto* ipv4 = parsed.getLayerOfType<pcpp::IPv4Layer>();
    if (ipv4 == nullptr) {
        return;
    }

    pcpp::iphdr* ip_hdr = ipv4->getIPv4Header();
    if (ip_hdr == nullptr || ip_hdr->internetHeaderLength < 5) {
        out_slot.is_malformed = 1;
        return;
    }

    const uint8_t* raw_base = raw_packet.getRawData();
    const uint8_t* l3_ptr = ipv4->getData();
    if (raw_base != nullptr && l3_ptr >= raw_base) {
        const std::size_t offset = static_cast<std::size_t>(l3_ptr - raw_base);
        out_slot.l3_offset = offset <= 65535U ? static_cast<uint16_t>(offset) : 0U;
    }

    out_slot.is_ipv4 = 1;
    out_slot.flow.addr_family = 4;
    out_slot.flow.src_ip = ntohl(ip_hdr->ipSrc);
    out_slot.flow.dst_ip = ntohl(ip_hdr->ipDst);
    out_slot.flow.protocol = ip_hdr->protocol;

    if (ipv4->isFragment()) {
        out_slot.is_ipv4_fragment = 1;
    }

    // Only parse L4 ports when packet is not a non-first fragment.
    const bool is_non_first_frag = (out_slot.is_ipv4_fragment == 1) && !ipv4->isFirstFragment();
    if (!is_non_first_frag) {
        if (auto* tcp = parsed.getLayerOfType<pcpp::TcpLayer>(); tcp != nullptr) {
            pcpp::tcphdr* th = tcp->getTcpHeader();
            if (th == nullptr || tcp->getHeaderLen() < sizeof(pcpp::tcphdr)) {
                out_slot.is_malformed = 1;
                return;
            }
            out_slot.l4_proto = static_cast<uint8_t>(L4Protocol::TCP);
            out_slot.flow.src_port = ntohs(th->portSrc);
            out_slot.flow.dst_port = ntohs(th->portDst);
            out_slot.tcp_seq = ntohl(th->sequenceNumber);
            out_slot.tcp_ack = ntohl(th->ackNumber);

            out_slot.tcp_flags.fin = th->finFlag;
            out_slot.tcp_flags.syn = th->synFlag;
            out_slot.tcp_flags.rst = th->rstFlag;
            out_slot.tcp_flags.psh = th->pshFlag;
            out_slot.tcp_flags.ack = th->ackFlag;
            out_slot.tcp_flags.urg = th->urgFlag;

            const std::size_t plen = tcp->getLayerPayloadSize();
            out_slot.payload_len = plen > 65535U ? 65535U : static_cast<uint16_t>(plen);
            if (raw_base != nullptr && tcp->getLayerPayload() != nullptr &&
                tcp->getLayerPayload() >= raw_base) {
                const std::size_t poff = static_cast<std::size_t>(tcp->getLayerPayload() - raw_base);
                out_slot.payload_offset = poff <= 65535U ? static_cast<uint16_t>(poff) : 0U;
            }
        } else if (auto* udp = parsed.getLayerOfType<pcpp::UdpLayer>(); udp != nullptr) {
            pcpp::udphdr* uh = udp->getUdpHeader();
            if (uh == nullptr || udp->getHeaderLen() < sizeof(pcpp::udphdr)) {
                out_slot.is_malformed = 1;
                return;
            }
            out_slot.l4_proto = static_cast<uint8_t>(L4Protocol::UDP);
            out_slot.flow.src_port = ntohs(uh->portSrc);
            out_slot.flow.dst_port = ntohs(uh->portDst);
            const std::size_t plen = udp->getLayerPayloadSize();
            out_slot.payload_len = plen > 65535U ? 65535U : static_cast<uint16_t>(plen);
            if (raw_base != nullptr && udp->getLayerPayload() != nullptr &&
                udp->getLayerPayload() >= raw_base) {
                const std::size_t poff = static_cast<std::size_t>(udp->getLayerPayload() - raw_base);
                out_slot.payload_offset = poff <= 65535U ? static_cast<uint16_t>(poff) : 0U;
            }
        } else if (parsed.getLayerOfType<pcpp::IcmpLayer>() != nullptr) {
            out_slot.l4_proto = static_cast<uint8_t>(L4Protocol::ICMP);
        }
    }

    out_slot.sym_hash = symmetric_flow_hash64(out_slot.flow, sip_key);
}

void DpiEngine::worker_loop(WorkerShard& shard) {
    uint32_t slot_idx = 0;
    while (true) {
        if (shard.work_queue.try_pop(slot_idx)) {
            const PacketSlot& slot = shard.slot_pool[slot_idx];
            shard.flow_table.on_packet(slot);
            shard.worker_processed_packets++;

            if (config_.artificial_worker_delay_us > 0) {
                std::this_thread::sleep_for(
                    std::chrono::microseconds(config_.artificial_worker_delay_us));
            }

            // Return slot ownership back to Reader via free_queue (release).
            while (!shard.free_queue.try_push(slot_idx)) {
                std::this_thread::yield();
            }
            continue;
        }

        if (shard.stop_requested.load(std::memory_order_acquire)) {
            // Drain any final slot pushed just before stop_requested became visible.
            if (shard.work_queue.try_pop(slot_idx)) {
                const PacketSlot& slot = shard.slot_pool[slot_idx];
                shard.flow_table.on_packet(slot);
                shard.worker_processed_packets++;
                while (!shard.free_queue.try_push(slot_idx)) {
                    std::this_thread::yield();
                }
                continue;
            }
            break;
        }

        std::this_thread::yield();
    }
}

bool DpiEngine::run_pcap_file(const std::string& pcap_path,
                              EngineSummary& summary,
                              std::string& error_out) {
    summary = EngineSummary{};

    std::unique_ptr<pcpp::IFileReaderDevice> reader(
        pcpp::IFileReaderDevice::getReader(pcap_path));
    if (!reader) {
        error_out = "Unsupported or unreadable capture file format: " + pcap_path;
        return false;
    }
    if (!reader->open()) {
        error_out = "Failed to open capture file: " + pcap_path;
        return false;
    }

    shards_.clear();
    shards_.reserve(config_.num_workers);
    for (std::size_t i = 0; i < config_.num_workers; ++i) {
        shards_.push_back(std::make_unique<WorkerShard>(
            i, config_.slots_per_worker, config_.flow_config, config_.sip_key));
    }
    for (auto& shard : shards_) {
        shard->thread = std::thread(&DpiEngine::worker_loop, this, std::ref(*shard));
    }

    pcpp::RawPacket raw_packet;
    PacketSlot staging_slot;

    while (reader->getNextPacket(raw_packet)) {
        summary.total_read_packets++;
        decode_to_slot(raw_packet, config_.sip_key, staging_slot);
        if (staging_slot.truncated == 1) {
            summary.truncated_packets++;
        }
        if (staging_slot.is_ipv4 == 0 || staging_slot.is_malformed == 1) {
            summary.non_ipv4_skipped++;
            continue;
        }

        const std::size_t target_worker =
            static_cast<std::size_t>(staging_slot.sym_hash) & worker_mask_;
        WorkerShard& shard = *shards_[target_worker];

        uint32_t slot_idx = 0;
        if (!shard.free_queue.try_pop(slot_idx)) {
            // Non-blocking drop when target worker pool is exhausted.
            shard.reader_dropped_packets++;
            summary.total_dropped++;
            continue;
        }

        shard.slot_pool[slot_idx] = staging_slot;
        // Invariant: work_queue usable capacity (2 * pool_size - 1) >= pool_size,
        // and only pool_size unique slot indices exist, so work_queue cannot overflow.
        // Reader never touches free_queue.try_push(), preserving strict SPSC ownership.
        const bool pushed = shard.work_queue.try_push(slot_idx);
        assert(pushed);
        (void)pushed;
        summary.total_dispatched++;
    }

    // Signal shutdown and wait for ALL workers to drain queues and return every slot.
    for (auto& shard : shards_) {
        shard->stop_requested.store(true, std::memory_order_release);
    }
    for (auto& shard : shards_) {
        if (shard->thread.joinable()) {
            shard->thread.join();
        }
    }

    // Reader close() strictly happens AFTER all slots are returned and workers joined.
    reader->close();

    summary.workers.reserve(shards_.size());
    for (auto& shard : shards_) {
        uint64_t returned = 0;
        uint32_t tmp = 0;
        while (shard->free_queue.try_pop(tmp)) {
            returned++;
        }

        WorkerSummary ws;
        ws.worker_id = shard->worker_id;
        ws.processed_packets = shard->worker_processed_packets;
        ws.dropped_packets = shard->reader_dropped_packets;
        ws.slots_returned = returned;
        ws.flow_stats = shard->flow_table.stats();
        summary.total_processed += ws.processed_packets;
        summary.workers.push_back(ws);
    }

    shards_.clear();
    return true;
}

}  // namespace netguard
