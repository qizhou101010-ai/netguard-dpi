#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "netguard/alert.hpp"
#include "netguard/anomaly_detector.hpp"
#include "netguard/flow_table.hpp"
#include "netguard/frag_reassembler.hpp"
#include "netguard/latency_hist.hpp"
#include "netguard/ndpi_wrapper.hpp"
#include "netguard/packet_slot.hpp"
#include "netguard/siphash.hpp"
#include "netguard/spsc_queue.hpp"

namespace pcpp {
class RawPacket;
}  // namespace pcpp

namespace netguard {

struct EngineConfig {
    std::size_t num_workers = 4;           // Must be power of 2 >= 1
    std::size_t slots_per_worker = 512;    // Must be power of 2 >= 4
    std::size_t alert_queue_capacity = 256; // Must be power of 2 >= 2 (per-worker alert SPSC)
    bool enable_ndpi = true;               // Per-worker pinned nDPI 4.14 deep packet inspection

    // M4 P99 latency sampling stride inside worker loop: 1 = every packet, N = 1 in N, 0 = disabled.
    uint32_t latency_sample_stride = 1;

    FlowTableConfig flow_config{};
    FragReassemblerConfig frag_config{};
    AnomalyConfig anomaly_config{};
    AlertAggregatorConfig alert_agg_config{};
    AlertSinkConfig alert_sink_config{};
    SipHashKey sip_key = process_siphash_key();

    uint32_t artificial_worker_delay_us = 0;  // Optional stress-test knob for TSan backpressure tests
};

struct WorkerSummary {
    std::size_t worker_id = 0;
    uint64_t processed_packets = 0;
    uint64_t processed_wire_bytes = 0;
    uint64_t dropped_packets = 0;
    uint64_t slots_returned = 0;
    FlowTableStats flow_stats{};
    AnomalyStats anomaly_stats{};
    AlertAggregatorStats alert_agg_stats{};
    uint64_t latency_samples = 0;
    uint64_t latency_p99_us = 0;
    uint64_t latency_max_us = 0;
};

struct EngineSummary {
    std::size_t ndpi_flow_struct_size = 0;
    uint64_t total_read_packets = 0;
    uint64_t total_wire_bytes = 0;
    uint64_t non_ip_skipped = 0;
    uint64_t truncated_packets = 0;
    uint64_t total_dispatched = 0;
    uint64_t total_processed = 0;
    uint64_t total_processed_wire_bytes = 0;
    uint64_t total_dropped = 0;
    uint64_t total_dropped_alerts = 0;

    // Merged per-packet worker processing latency metrics (M4)
    uint64_t latency_samples = 0;
    uint64_t latency_min_us = 0;
    double latency_mean_us = 0.0;
    uint64_t latency_p50_us = 0;
    uint64_t latency_p95_us = 0;
    uint64_t latency_p99_us = 0;
    uint64_t latency_max_us = 0;

    ReassemblyStats reassembly_stats{};
    AlertSinkStats alert_sink_stats{};
    std::vector<AlertEvent> retained_alerts;
    std::vector<WorkerSummary> workers;
};

// Multi-threaded symmetric-hash DPI engine (M1-M4):
// - Reader exclusively owns RawPacket and single-threaded FragReassembler.
// - Zero-heap-alloc offset parser strips Ethernet/VLAN/QinQ/MPLS/PPPoE before reassembly & hashing.
// - Direct-to-slot writes copy only copy_len bytes (zero 2KB memset, zero staging copy).
// - Ownership passes across per-worker dual SPSC index queues (free_queue -> work_queue -> free_queue).
// - Each worker exclusively owns one finalized NdpiModule, one FlowTable, one AnomalyDetector,
//   one producer-side sliding-window AlertAggregator, one LatencyHistogram, and one SpscQueue<AlertEvent>.
// - Single dedicated AlertSink thread consumes all per-worker alert SPSC queues (never touches FlowTable).
// - Strict shutdown order: Workers drain & flush -> Workers join -> AlertSink drains & joins ->
//   Reader close() -> FlowTables destroy -> NdpiModules exit.
class DpiEngine {
public:
    explicit DpiEngine(const EngineConfig& config = EngineConfig{});
    ~DpiEngine();

    DpiEngine(const DpiEngine&) = delete;
    DpiEngine& operator=(const DpiEngine&) = delete;

    // Zero-heap-alloc offset-based decode into a self-contained POD PacketSlot.
    static void decode_to_slot(const pcpp::RawPacket& raw_packet,
                               const SipHashKey& sip_key,
                               PacketSlot& out_slot);

    // Runs offline PCAP/PCAPNG file end-to-end across all workers and async alert sink.
    bool run_pcap_file(const std::string& pcap_path, EngineSummary& summary, std::string& error_out);

private:
    static constexpr uint64_t kUnsetClock = std::numeric_limits<uint64_t>::max();

    struct alignas(64) WorkerShard {
        std::size_t worker_id = 0;
        std::vector<PacketSlot> slot_pool;
        SpscQueue<uint32_t> free_queue;
        SpscQueue<uint32_t> work_queue;
        SpscQueue<AlertEvent> alert_queue;

        // C++ destroys members in REVERSE declaration order:
        // ndpi_module MUST precede flow_table so FlowTable::~FlowTable() frees every
        // remaining ndpi_flow_struct* BEFORE NdpiModule::~NdpiModule() exits nDPI.
        std::unique_ptr<NdpiModule> ndpi_module;
        FlowTable flow_table;
        AlertAggregator alert_aggregator;
        AnomalyDetector anomaly_detector;
        LatencyHistogram latency_hist;

        alignas(64) std::atomic<bool> stop_requested{false};
        alignas(64) uint64_t reader_dropped_packets = 0;
        alignas(64) uint64_t worker_processed_packets = 0;
        uint64_t worker_processed_wire_bytes = 0;
        std::thread thread;

        WorkerShard(std::size_t id,
                    std::size_t pool_size,
                    std::size_t alert_q_cap,
                    bool enable_ndpi,
                    const FlowTableConfig& flow_cfg,
                    const AnomalyConfig& anomaly_cfg,
                    const AlertAggregatorConfig& agg_cfg,
                    const SipHashKey& sip_key)
            : worker_id(id),
              slot_pool(pool_size),
              free_queue(pool_size * 2),
              work_queue(pool_size * 2),
              alert_queue(alert_q_cap),
              ndpi_module(enable_ndpi ? std::make_unique<NdpiModule>() : nullptr),
              flow_table(flow_cfg, sip_key, ndpi_module.get()),
              alert_aggregator(static_cast<uint32_t>(id), alert_queue, agg_cfg),
              anomaly_detector(anomaly_cfg) {
            for (uint32_t i = 0; i < static_cast<uint32_t>(pool_size); ++i) {
                (void)free_queue.try_push(i);
            }
        }
    };

    void process_slot_in_worker(WorkerShard& shard, const PacketSlot& slot);
    void worker_loop(WorkerShard& shard);

    EngineConfig config_;
    std::size_t worker_mask_ = 0;
    alignas(64) std::atomic<uint64_t> published_clock_us_{kUnsetClock};
    std::vector<std::unique_ptr<WorkerShard>> shards_;
};

}  // namespace netguard
