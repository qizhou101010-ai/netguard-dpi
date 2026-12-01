#include "netguard/engine.hpp"

#include <cassert>
#include <chrono>
#include <stdexcept>

#include <PcapFileDevice.h>
#include <RawPacket.h>

#include "netguard/packet_parser.hpp"

namespace netguard {

namespace {

bool is_power_of_two(std::size_t n) noexcept {
    return n > 0 && (n & (n - 1)) == 0;
}

uint64_t raw_packet_timestamp_us(const pcpp::RawPacket& raw_packet) noexcept {
    const timespec ts = raw_packet.getPacketTimeStamp();
    return static_cast<uint64_t>(ts.tv_sec) * 1'000'000ULL +
           static_cast<uint64_t>(ts.tv_nsec) / 1000ULL;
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

void DpiEngine::decode_to_slot(const pcpp::RawPacket& raw_packet,
                               const SipHashKey& sip_key,
                               PacketSlot& out_slot) {
    const uint64_t ts_us = raw_packet_timestamp_us(raw_packet);
    const int raw_len = raw_packet.getRawDataLen();
    const int frame_len = raw_packet.getFrameLength();
    const std::size_t caplen = raw_len > 0 ? static_cast<std::size_t>(raw_len) : 0U;
    const uint32_t wirelen =
        frame_len > 0 ? static_cast<uint32_t>(frame_len) : static_cast<uint32_t>(caplen);

    PacketMeta meta{};
    (void)parse_l2_frame(raw_packet.getRawData(), caplen, wirelen, ts_us, sip_key, meta);
    populate_packet_slot(meta, raw_packet.getRawData(), caplen, out_slot);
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

        // Fix A2 #3: acquire Reader's latest monotonic clock BEFORE checking work_queue.empty().
        // Because Reader pushes into work_queue (release) BEFORE publishing published_clock_us_ (release),
        // observing global_ts followed by work_queue.empty() guarantees no older packet is queued
        // in this shard, preventing false clock regressions even on ARM64 weak memory ordering.
        const uint64_t global_ts = published_clock_us_.load(std::memory_order_acquire);
        if (global_ts != kUnsetClock &&
            shard.work_queue.empty() &&
            global_ts > shard.flow_table.current_now_us()) {
            shard.flow_table.advance_clock(global_ts);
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
            // Final clock sync so any flows due by end-of-trace expire deterministically.
            const uint64_t final_ts = published_clock_us_.load(std::memory_order_acquire);
            if (final_ts != kUnsetClock && final_ts > shard.flow_table.current_now_us()) {
                shard.flow_table.advance_clock(final_ts);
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
    published_clock_us_.store(kUnsetClock, std::memory_order_relaxed);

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

    // Single-threaded reassembler owned exclusively by Reader BEFORE symmetric worker dispatch.
    FragReassembler reassembler(config_.frag_config, config_.sip_key);
    ReassembledDatagram reassembled;

    pcpp::RawPacket raw_packet;
    PacketMeta meta{};
    bool reader_has_ts = false;
    uint64_t reader_max_ts_us = 0;

    auto publish_clock = [&](uint64_t ts_us) {
        if (!reader_has_ts || ts_us > reader_max_ts_us) {
            reader_has_ts = true;
            reader_max_ts_us = ts_us;
            published_clock_us_.store(reader_max_ts_us, std::memory_order_release);
        }
    };

    while (reader->getNextPacket(raw_packet)) {
        summary.total_read_packets++;
        const uint64_t ts_us = raw_packet_timestamp_us(raw_packet);

        const int raw_len = raw_packet.getRawDataLen();
        const int frame_len = raw_packet.getFrameLength();
        const std::size_t caplen = raw_len > 0 ? static_cast<std::size_t>(raw_len) : 0U;
        const uint32_t wirelen =
            frame_len > 0 ? static_cast<uint32_t>(frame_len) : static_cast<uint32_t>(caplen);

        // Fix A2 #4: zero-heap-alloc offset parse into lightweight PacketMeta (no pcpp::Packet).
        const bool parsed_ok =
            parse_l2_frame(raw_packet.getRawData(), caplen, wirelen, ts_us, config_.sip_key, meta);

        if (meta.truncated == 1U) {
            summary.truncated_packets++;
        }
        if (!parsed_ok || (meta.is_ipv4 == 0U && meta.is_ipv6 == 0U) || meta.is_malformed == 1U) {
            summary.non_ip_skipped++;
            publish_clock(ts_us);
            continue;
        }

        const uint8_t* payload_src = raw_packet.getRawData();
        std::size_t payload_src_len = caplen;

        // Grok W1 §1.2: strip L2 -> reassemble ALL fragments (including tiny first fragments)
        // BEFORE computing symmetric 5-tuple hash and picking target_worker.
        if (meta.is_fragment == 1U) {
            const FragResult fr =
                reassembler.process_fragment(meta, raw_packet.getRawData(), caplen, reassembled);
            if (fr != FragResult::Reassembled) {
                publish_clock(ts_us);
                continue;
            }
            const uint16_t ether_type =
                reassembled.addr_family == 6U ? kEtherTypeIPv6 : kEtherTypeIPv4;
            PacketMeta reassembled_meta{};
            reassembled_meta.timestamp_us = ts_us;
            reassembled_meta.caplen = static_cast<uint32_t>(reassembled.l3_bytes.size());
            reassembled_meta.wirelen = static_cast<uint32_t>(reassembled.l3_bytes.size());
            reassembled_meta.has_vlan = meta.has_vlan;
            reassembled_meta.vlan_id = meta.vlan_id;
            reassembled_meta.has_mpls = meta.has_mpls;
            reassembled_meta.has_pppoe = meta.has_pppoe;
            reassembled_meta.is_reassembled = 1;

            if (!parse_l3_datagram(reassembled.l3_bytes.data(),
                                   reassembled.l3_bytes.size(),
                                   0U,
                                   ether_type,
                                   config_.sip_key,
                                   reassembled_meta)) {
                summary.non_ip_skipped++;
                publish_clock(ts_us);
                continue;
            }
            meta = reassembled_meta;
            payload_src = reassembled.l3_bytes.data();
            payload_src_len = reassembled.l3_bytes.size();
        }

        const std::size_t target_worker =
            static_cast<std::size_t>(meta.sym_hash) & worker_mask_;
        WorkerShard& shard = *shards_[target_worker];

        uint32_t slot_idx = 0;
        if (!shard.free_queue.try_pop(slot_idx)) {
            // Non-blocking drop when target worker pool is exhausted.
            shard.reader_dropped_packets++;
            summary.total_dropped++;
            publish_clock(ts_us);
            continue;
        }

        // Fix A2 #4: write directly into acquired slot_pool[slot_idx] copying only copy_len bytes.
        populate_packet_slot(meta, payload_src, payload_src_len, shard.slot_pool[slot_idx]);

        // Invariant: work_queue usable capacity (2 * pool_size - 1) >= pool_size,
        // and only pool_size unique slot indices exist, so work_queue cannot overflow.
        const bool pushed = shard.work_queue.try_push(slot_idx);
        assert(pushed);
        (void)pushed;
        summary.total_dispatched++;

        // Publish clock AFTER work_queue.try_push(release) so idle workers never advance ahead
        // of packets already queued for them.
        publish_clock(ts_us);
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

    summary.reassembly_stats = reassembler.stats();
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
