#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <vector>

#include "netguard/flow_key.hpp"
#include "netguard/ndpi_wrapper.hpp"
#include "netguard/packet_slot.hpp"
#include "netguard/siphash.hpp"

namespace netguard {

enum class FlowState : uint8_t {
    Free = 0,
    Embryonic = 1,
    Established = 2,
    TimeWait = 3,
    UdpActive = 4,
    TunnelActive = 5,
};

enum class PoolKind : uint8_t {
    EmbryonicPool = 0,
    EstablishedPool = 1,
    UdpPool = 2,
    TunnelPool = 3,
};

enum class ReleaseReason : uint8_t {
    Timeout = 0,
    EmbryonicClosed = 1,
    Shutdown = 2,
};

struct FlowEntry {
    FlowKey canonical_key{};
    uint32_t pool_index = 0;
    PoolKind pool_kind = PoolKind::EmbryonicPool;
    FlowState state = FlowState::Free;

    // Initiator endpoint recorded on initial SYN so only a reverse SYN-ACK promotes Embryonic.
    uint32_t initiator_ip = 0;
    uint16_t initiator_port = 0;
    std::array<uint8_t, 16> initiator_ip6{};

    uint32_t src_slash24 = 0;
    bool tracks_embryonic_slash24 = false;
    bool tracks_udp_slash24 = false;

    uint64_t created_us = 0;
    uint64_t last_seen_us = 0;
    uint64_t expire_time_us = 0;

    uint64_t packet_count = 0;
    uint64_t byte_count = 0;

    // M3 nDPI state (Grok W1 §1.4):
    // - Lazily allocated ONLY for Established TCP / UdpActive payload flows (zero alloc on Embryonic SYN).
    // - Single unified release point is FlowTable::unlink_and_release() -> NdpiModule::free_flow().
    // - Extracted SNI / DNS / HTTP Host copied into fixed arrays (zero dangling pointers).
    ndpi_flow_struct* ndpi_flow = nullptr;
    uint16_t ndpi_master_proto = 0;
    uint16_t ndpi_app_proto = 0;
    uint8_t ndpi_packets_fed = 0;
    bool ndpi_classified = false;
    bool ndpi_proto_counted = false;
    std::array<char, kMaxNdpiHostLen> sni{};
    std::array<char, 256> dns_query{};
    std::array<char, kMaxNdpiHostLen> http_host{};

    // Intrusive doubly-linked timing-wheel pointers (ascending expire_time_us per slot).
    int32_t wheel_slot = -1;
    FlowEntry* wheel_prev = nullptr;
    FlowEntry* wheel_next = nullptr;
};

struct FlowTableConfig {
    std::size_t max_embryonic_flows = 1024;
    std::size_t max_established_flows = 8192;
    std::size_t max_udp_flows = 2048;
    std::size_t max_tunnel_flows = 256;

    uint32_t max_embryonic_per_slash24 = 64;
    uint32_t max_udp_per_slash24 = 128;

    uint64_t embryonic_timeout_us = 2'000'000ULL;     // 2s
    uint64_t established_timeout_us = 30'000'000ULL;  // 30s
    uint64_t udp_timeout_us = 15'000'000ULL;          // 15s
    uint64_t tunnel_timeout_us = 15'000'000ULL;       // 15s
    uint64_t time_wait_us = 10'000'000ULL;            // 10s

    // Strict DPI admission: require SYN to create TCP flows (blocks naked-ACK pool exhaustion).
    bool allow_midstream_tcp = false;

    // Grok W1 §1.4: cap nDPI inspection at <= 16 packets per flow before switching to fast path.
    uint8_t ndpi_max_packets_per_flow = 16;
};

struct FlowTableStats {
    uint64_t active_embryonic = 0;
    uint64_t active_established = 0;
    uint64_t active_time_wait = 0;
    uint64_t active_udp = 0;
    uint64_t active_tunnel = 0;

    uint64_t created_embryonic = 0;
    uint64_t created_established = 0;
    uint64_t created_udp = 0;
    uint64_t created_tunnel = 0;
    uint64_t promoted_to_established = 0;
    uint64_t entered_time_wait = 0;
    uint64_t packets_in_time_wait = 0;

    uint64_t dropped_embryonic_pool_full = 0;
    uint64_t dropped_embryonic_slash24_cap = 0;
    uint64_t dropped_established_pool_full = 0;
    uint64_t dropped_promotion_pool_full = 0;
    uint64_t dropped_udp_pool_full = 0;
    uint64_t dropped_udp_slash24_cap = 0;
    uint64_t dropped_tunnel_pool_full = 0;
    uint64_t dropped_midstream_tcp = 0;
    uint64_t dropped_unreassembled_fragment = 0;
    uint64_t dropped_icmp_non_error = 0;

    uint64_t icmp_inner_hit = 0;
    uint64_t icmp_inner_miss = 0;
    uint64_t unknown_tunnel_packets = 0;

    uint64_t expired_embryonic = 0;
    uint64_t expired_established = 0;
    uint64_t expired_time_wait = 0;
    uint64_t expired_udp = 0;
    uint64_t expired_tunnel = 0;
    uint64_t released_on_shutdown = 0;

    uint64_t clock_regressions = 0;
    uint64_t wheel_nodes_scanned = 0;

    // M3 nDPI lifecycle & fast-path telemetry
    uint64_t ndpi_flows_allocated = 0;
    uint64_t ndpi_flows_freed = 0;
    uint64_t ndpi_flows_active = 0;
    uint64_t ndpi_alloc_failures = 0;
    uint64_t ndpi_packets_inspected = 0;
    uint64_t ndpi_fastpath_skips = 0;
    uint64_t ndpi_flows_classified = 0;
    uint64_t ndpi_tls_flows = 0;
    uint64_t ndpi_dns_flows = 0;
    uint64_t ndpi_http_flows = 0;
    uint64_t ndpi_sni_extracted = 0;
};

// Single-thread-owned sharded flow table (zero shared writes, zero lock-free ABA).
// Hardened per Grok W1, A2, and M3 contracts:
// - Process-seeded SipHash-2-4 map (HashDoS resistant)
// - Isolated fixed-capacity pools: embryonic / established TCP / UDP / L3 tunnel
// - Per-/24 caps for both embryonic SYN and UDP (zero-alloc drop paths)
// - Embryonic promotion requires reverse SYN-ACK; established pool full keeps embryonic intact
// - ICMP error packets only lookup inner 5-tuple (zero creation); unreassembled frags & non-error ICMP dropped
// - Injected monotonic clock + ascending-sorted intrusive O(1) early-stop timing wheel + TIME_WAIT
// - Per-worker nDPI 4.14 module with <=16 packet fast path & single unified unlink_and_release() free point
class FlowTable {
public:
    static constexpr std::size_t kWheelSlots = 128;

    explicit FlowTable(const FlowTableConfig& config = FlowTableConfig{},
                       SipHashKey sip_key = process_siphash_key(),
                       NdpiModule* ndpi_module = nullptr);
    ~FlowTable();

    FlowTable(const FlowTable&) = delete;
    FlowTable& operator=(const FlowTable&) = delete;

    // Advances monotonic clock (clamping backward timestamps) and expires due flows with O(1) early stop.
    uint64_t advance_clock(uint64_t now_us);

    // Processes a decoded PacketSlot owned by this worker.
    // Returns pointer to active/matched FlowEntry, or nullptr if dropped/released.
    FlowEntry* on_packet(const PacketSlot& slot);

    // Explicitly releases all remaining flows through unlink_and_release(Shutdown).
    // Safe to call before reading final teardown stats (idempotent with ~FlowTable()).
    void release_all_on_shutdown();

    [[nodiscard]] FlowEntry* find(const FlowKey& key) const;
    [[nodiscard]] const FlowTableStats& stats() const noexcept { return stats_; }
    [[nodiscard]] uint64_t current_now_us() const noexcept { return current_now_us_; }
    [[nodiscard]] std::size_t total_active_flows() const noexcept { return flow_map_.size(); }
    [[nodiscard]] std::size_t embryonic_pool_free() const noexcept { return embryonic_free_.size(); }
    [[nodiscard]] std::size_t established_pool_free() const noexcept { return established_free_.size(); }
    [[nodiscard]] std::size_t udp_pool_free() const noexcept { return udp_free_.size(); }
    [[nodiscard]] std::size_t tunnel_pool_free() const noexcept { return tunnel_free_.size(); }

private:
    FlowEntry* alloc_from_pool(PoolKind kind);
    void return_to_pool(FlowEntry* entry);

    void wheel_link(FlowEntry* entry, uint64_t expire_time_us);
    void wheel_unlink(FlowEntry* entry);
    void wheel_reschedule(FlowEntry* entry, uint64_t new_expire_time_us);

    void decrement_slash24_counters(FlowEntry* entry);
    void unlink_and_release(FlowEntry* entry, ReleaseReason reason);
    FlowEntry* promote_embryonic(FlowEntry* old_entry, uint64_t now_us);
    void inspect_ndpi(FlowEntry* entry, const PacketSlot& slot);

    [[nodiscard]] static bool is_reverse_direction(const PacketSlot& slot,
                                                   const FlowEntry* entry) noexcept;

    FlowTableConfig config_;
    FlowTableStats stats_{};
    NdpiModule* ndpi_module_ = nullptr;  // Non-owning pointer; worker shard destroys FlowTable BEFORE NdpiModule.

    std::vector<FlowEntry> embryonic_pool_;
    std::vector<uint32_t> embryonic_free_;

    std::vector<FlowEntry> established_pool_;
    std::vector<uint32_t> established_free_;

    std::vector<FlowEntry> udp_pool_;
    std::vector<uint32_t> udp_free_;

    std::vector<FlowEntry> tunnel_pool_;
    std::vector<uint32_t> tunnel_free_;

    std::unordered_map<FlowKey, FlowEntry*, SymmetricFlowHash> flow_map_;
    std::unordered_map<uint32_t, uint32_t> embryonic_per_slash24_;
    std::unordered_map<uint32_t, uint32_t> udp_per_slash24_;

    std::array<FlowEntry*, kWheelSlots> wheel_heads_{};
    std::array<FlowEntry*, kWheelSlots> wheel_tails_{};

    bool clock_initialized_ = false;
    uint64_t current_now_us_ = 0;
    uint64_t last_tick_sec_ = 0;
};

}  // namespace netguard
