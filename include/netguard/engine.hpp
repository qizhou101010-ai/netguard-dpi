#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "netguard/flow_table.hpp"
#include "netguard/packet_slot.hpp"
#include "netguard/siphash.hpp"
#include "netguard/spsc_queue.hpp"

namespace pcpp {
class RawPacket;
}  // namespace pcpp

namespace netguard {

struct EngineConfig {
    std::size_t num_workers = 4;        // Must be power of 2 >= 1
    std::size_t slots_per_worker = 512; // Must be power of 2 >= 4
    FlowTableConfig flow_config{};
    SipHashKey sip_key = process_siphash_key();
    uint32_t artificial_worker_delay_us = 0;  // Optional stress-test knob for TSan backpressure tests
};

struct WorkerSummary {
    std::size_t worker_id = 0;
    uint64_t processed_packets = 0;
    uint64_t dropped_packets = 0;
    uint64_t slots_returned = 0;
    FlowTableStats flow_stats{};
};

struct EngineSummary {
    uint64_t total_read_packets = 0;
    uint64_t non_ipv4_skipped = 0;
    uint64_t truncated_packets = 0;
    uint64_t total_dispatched = 0;
    uint64_t total_processed = 0;
    uint64_t total_dropped = 0;
    std::vector<WorkerSummary> workers;
};

// Multi-threaded symmetric-hash DPI engine:
// - Reader exclusively owns PcapPlusPlus RawPacket and copies bounded bytes into per-worker PacketSlots.
// - Ownership passes across per-worker dual SPSC index queues (free_queue -> work_queue -> free_queue).
// - Every Worker exclusively owns its own single-thread FlowTable (zero shared writes).
// - Reader close() strictly happens AFTER all workers drain queues and return every slot.
class DpiEngine {
public:
    explicit DpiEngine(const EngineConfig& config = EngineConfig{});
    ~DpiEngine();

    DpiEngine(const DpiEngine&) = delete;
    DpiEngine& operator=(const DpiEngine&) = delete;

    // Decodes a PcapPlusPlus RawPacket into a self-contained POD PacketSlot (strips Ethernet + VLAN/QinQ).
    static void decode_to_slot(pcpp::RawPacket& raw_packet,
                               const SipHashKey& sip_key,
                               PacketSlot& out_slot);

    // Runs offline PCAP/PCAPNG file end-to-end across all workers.
    bool run_pcap_file(const std::string& pcap_path, EngineSummary& summary, std::string& error_out);

private:
    struct alignas(64) WorkerShard {
        std::size_t worker_id = 0;
        std::vector<PacketSlot> slot_pool;
        SpscQueue<uint32_t> free_queue;
        SpscQueue<uint32_t> work_queue;
        FlowTable flow_table;

        alignas(64) std::atomic<bool> stop_requested{false};
        alignas(64) uint64_t reader_dropped_packets = 0;
        alignas(64) uint64_t worker_processed_packets = 0;
        std::thread thread;

        WorkerShard(std::size_t id,
                    std::size_t pool_size,
                    const FlowTableConfig& flow_cfg,
                    const SipHashKey& sip_key)
            : worker_id(id),
              slot_pool(pool_size),
              free_queue(pool_size * 2),
              work_queue(pool_size * 2),
              flow_table(flow_cfg, sip_key) {
            for (uint32_t i = 0; i < static_cast<uint32_t>(pool_size); ++i) {
                (void)free_queue.try_push(i);
            }
        }
    };

    void worker_loop(WorkerShard& shard);

    EngineConfig config_;
    std::size_t worker_mask_ = 0;
    std::vector<std::unique_ptr<WorkerShard>> shards_;
};

}  // namespace netguard
