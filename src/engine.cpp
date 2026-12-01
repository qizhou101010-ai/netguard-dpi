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

bool is_tcp_stealth_scan_flags(const TcpFlags& f) noexcept {
    const bool is_null = (f.syn == 0U && f.ack == 0U && f.fin == 0U &&
                          f.rst == 0U && f.psh == 0U && f.urg == 0U);
    const bool is_fin_only = (f.fin == 1U && f.syn == 0U && f.ack == 0U &&
                              f.rst == 0U && f.psh == 0U && f.urg == 0U);
    const bool is_xmas = (f.fin == 1U && f.psh == 1U && f.urg == 1U &&
                          f.syn == 0U && f.ack == 0U && f.rst == 0U);
    return is_null || is_fin_only || is_xmas;
}

}  // namespace

DpiEngine::DpiEngine(const EngineConfig& config) : config_(config) {
    if (!is_power_of_two(config_.num_workers)) {
        throw std::invalid_argument("EngineConfig::num_workers must be a power of 2 >= 1");
    }
    if (config_.slots_per_worker < 4 || !is_power_of_two(config_.slots_per_worker)) {
        throw std::invalid_argument("EngineConfig::slots_per_worker must be a power of 2 >= 4");
    }
    if (config_.alert_queue_capacity < 2 || !is_power_of_two(config_.alert_queue_capacity)) {
        throw std::invalid_argument("EngineConfig::alert_queue_capacity must be a power of 2 >= 2");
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

void DpiEngine::process_slot_in_worker(WorkerShard& shard, const PacketSlot& slot) {
    const bool sample_lat =
        (config_.latency_sample_stride > 0U) &&
        ((shard.worker_processed_packets % config_.latency_sample_stride) == 0U);
    const auto t0 = sample_lat ? std::chrono::steady_clock::now()
                               : std::chrono::steady_clock::time_point{};

    const FlowTableStats& pre = shard.flow_table.stats();
    const uint64_t pre_created_emb = pre.created_embryonic;
    const uint64_t pre_drop_prefix = pre.dropped_embryonic_slash24_cap;
    const uint64_t pre_drop_pool = pre.dropped_embryonic_pool_full;
    const uint64_t pre_drop_midstream = pre.dropped_midstream_tcp;

    FlowEntry* entry = shard.flow_table.on_packet(slot);
    const uint64_t now_us = shard.flow_table.current_now_us();

    const FlowTableStats& post = shard.flow_table.stats();
    if (slot.l4_proto == static_cast<uint8_t>(L4Protocol::TCP) &&
        slot.is_fragment == 0U &&
        slot.is_icmp_error == 0U) {
        if (slot.tcp_flags.is_syn_only()) {
            const bool is_new_syn = (post.created_embryonic > pre_created_emb);
            const bool dropped_prefix = (post.dropped_embryonic_slash24_cap > pre_drop_prefix);
            const bool dropped_pool = (post.dropped_embryonic_pool_full > pre_drop_pool);
            shard.anomaly_detector.on_syn_packet(
                slot, is_new_syn, dropped_prefix, dropped_pool, now_us, shard.alert_aggregator);
        } else if (post.dropped_midstream_tcp > pre_drop_midstream &&
                   is_tcp_stealth_scan_flags(slot.tcp_flags)) {
            // Fix Grok A3 #4: route TCP FIN-only / NULL / XMAS stealth scan probes to scanner table.
            shard.anomaly_detector.on_stealth_scan_packet(slot, now_us, shard.alert_aggregator);
        }
    }

    // Anomaly Rule 2: DNS Queries (QR=0), Responses (QR=1), and segmented TCP DNS.
    const bool is_dns_by_ndpi =
        (entry != nullptr &&
         NdpiModule::is_dns_proto(entry->ndpi_master_proto, entry->ndpi_app_proto));
    const bool is_udp = (slot.l4_proto == static_cast<uint8_t>(L4Protocol::UDP));
    const bool is_tcp = (slot.l4_proto == static_cast<uint8_t>(L4Protocol::TCP));
    const bool is_dns_by_port =
        ((is_udp || is_tcp) && (slot.flow.dst_port == 53U || slot.flow.src_port == 53U));
    const uint16_t min_dns_payload = is_tcp ? 2U : 12U;
    if (slot.is_fragment == 0U &&
        slot.is_icmp_error == 0U &&
        slot.payload_len >= min_dns_payload &&
        (is_dns_by_ndpi || is_dns_by_port)) {
        shard.anomaly_detector.on_dns_packet(slot, entry, now_us, shard.alert_aggregator);
    }

    shard.worker_processed_packets++;
    shard.worker_processed_wire_bytes += slot.wirelen;

    if (sample_lat) {
        const auto t1 = std::chrono::steady_clock::now();
        const uint64_t lat_us = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count());
        shard.latency_hist.record_us(lat_us);
    }
}

void DpiEngine::worker_loop(WorkerShard& shard) {
    uint32_t slot_idx = 0;
    while (true) {
        if (shard.work_queue.try_pop(slot_idx)) {
            const PacketSlot& slot = shard.slot_pool[slot_idx];
            process_slot_in_worker(shard, slot);

            if (config_.artificial_worker_delay_us > 0) {
                std::this_thread::sleep_for(
                    std::chrono::microseconds(config_.artificial_worker_delay_us));
            }

            while (!shard.free_queue.try_push(slot_idx)) {
                std::this_thread::yield();
            }
            continue;
        }

        const uint64_t global_ts = published_clock_us_.load(std::memory_order_acquire);
        if (global_ts != kUnsetClock &&
            shard.work_queue.empty() &&
            global_ts > shard.flow_table.current_now_us()) {
            shard.flow_table.advance_clock(global_ts);
            shard.alert_aggregator.flush_expired(shard.flow_table.current_now_us());
        }

        if (shard.stop_requested.load(std::memory_order_acquire)) {
            if (shard.work_queue.try_pop(slot_idx)) {
                const PacketSlot& slot = shard.slot_pool[slot_idx];
                process_slot_in_worker(shard, slot);
                while (!shard.free_queue.try_push(slot_idx)) {
                    std::this_thread::yield();
                }
                continue;
            }
            const uint64_t final_ts = published_clock_us_.load(std::memory_order_acquire);
            if (final_ts != kUnsetClock && final_ts > shard.flow_table.current_now_us()) {
                shard.flow_table.advance_clock(final_ts);
            }
            shard.alert_aggregator.flush_all(shard.flow_table.current_now_us());
            break;
        }

        std::this_thread::yield();
    }
}

bool DpiEngine::run_pcap_file(const std::string& pcap_path,
                              EngineSummary& summary,
                              std::string& error_out) {
    summary = EngineSummary{};
    summary.ndpi_flow_struct_size = config_.enable_ndpi ? NdpiModule::flow_struct_size() : 0U;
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
    std::vector<SpscQueue<AlertEvent>*> alert_queues;
    alert_queues.reserve(config_.num_workers);

    for (std::size_t i = 0; i < config_.num_workers; ++i) {
        shards_.push_back(std::make_unique<WorkerShard>(
            i,
            config_.slots_per_worker,
            config_.alert_queue_capacity,
            config_.enable_ndpi,
            config_.flow_config,
            config_.anomaly_config,
            config_.alert_agg_config,
            config_.sip_key));
        alert_queues.push_back(&shards_.back()->alert_queue);
    }

    AlertSink alert_sink(std::move(alert_queues), config_.alert_sink_config);
    alert_sink.start();

    for (auto& shard : shards_) {
        shard->thread = std::thread(&DpiEngine::worker_loop, this, std::ref(*shard));
    }

    FragReassembler reassembler(config_.frag_config, config_.sip_key);
    ReassembledDatagram reassembled;

    pcpp::RawPacket raw_packet;
    PacketMeta meta{};
    bool reader_has_ts = false;
    uint64_t reader_max_ts_us = 0;

    const uint64_t max_fwd_jump_us = config_.flow_config.max_clock_forward_jump_us;
    auto publish_clock = [&](uint64_t ts_us) {
        if (!reader_has_ts) {
            reader_has_ts = true;
            reader_max_ts_us = ts_us;
            published_clock_us_.store(reader_max_ts_us, std::memory_order_release);
            return;
        }
        if (ts_us > reader_max_ts_us) {
            // Fix Grok A4 #1: do not let a single future timestamp poison the shared reader clock.
            if (max_fwd_jump_us > 0ULL && (ts_us - reader_max_ts_us) > max_fwd_jump_us) {
                return;
            }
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
        summary.total_wire_bytes += wirelen;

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
            shard.reader_dropped_packets++;
            summary.total_dropped++;
            publish_clock(ts_us);
            continue;
        }

        populate_packet_slot(meta, payload_src, payload_src_len, shard.slot_pool[slot_idx]);

        const bool pushed = shard.work_queue.try_push(slot_idx);
        assert(pushed);
        (void)pushed;
        summary.total_dispatched++;
        publish_clock(ts_us);
    }

    // 1. Signal all workers to drain packet queues & flush pending alert summaries, then join.
    for (auto& shard : shards_) {
        shard->stop_requested.store(true, std::memory_order_release);
    }
    for (auto& shard : shards_) {
        if (shard->thread.joinable()) {
            shard->thread.join();
        }
    }

    // 2. ONLY AFTER all producer workers have joined, stop & join AlertSink to drain every alert.
    alert_sink.stop_and_join();

    // 3. Reader close() strictly happens AFTER all slots are returned and workers joined.
    reader->close();

    summary.reassembly_stats = reassembler.stats();
    summary.alert_sink_stats = alert_sink.stats();
    summary.retained_alerts = alert_sink.retained_events();
    summary.workers.reserve(shards_.size());

    LatencyHistogram merged_hist;
    for (auto& shard : shards_) {
        uint64_t returned = 0;
        uint32_t tmp = 0;
        while (shard->free_queue.try_pop(tmp)) {
            returned++;
        }

        WorkerSummary ws;
        ws.worker_id = shard->worker_id;
        ws.processed_packets = shard->worker_processed_packets;
        ws.processed_wire_bytes = shard->worker_processed_wire_bytes;
        ws.dropped_packets = shard->reader_dropped_packets;
        ws.slots_returned = returned;
        ws.flow_stats = shard->flow_table.stats();
        ws.anomaly_stats = shard->anomaly_detector.stats();
        ws.alert_agg_stats = shard->alert_aggregator.stats();
        ws.latency_samples = shard->latency_hist.count();
        ws.latency_p99_us = shard->latency_hist.percentile_us(0.99);
        ws.latency_max_us = shard->latency_hist.max_us();

        merged_hist.merge(shard->latency_hist);
        summary.total_processed += ws.processed_packets;
        summary.total_processed_wire_bytes += ws.processed_wire_bytes;
        summary.total_dropped_alerts += ws.alert_agg_stats.dropped_alerts_queue_full;
        summary.workers.push_back(ws);
    }

    summary.latency_samples = merged_hist.count();
    summary.latency_min_us = merged_hist.min_us();
    summary.latency_mean_us = merged_hist.mean_us();
    summary.latency_p50_us = merged_hist.percentile_us(0.50);
    summary.latency_p95_us = merged_hist.percentile_us(0.95);
    summary.latency_p99_us = merged_hist.percentile_us(0.99);
    summary.latency_max_us = merged_hist.max_us();

    // 4. Destroy shards sequentially: each FlowTable frees all remaining ndpi_flow_struct* BEFORE NdpiModule exits.
    shards_.clear();
    return true;
}

}  // namespace netguard
