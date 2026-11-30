#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <vector>

#include "netguard/flow_key.hpp"
#include "netguard/packet_slot.hpp"
#include "netguard/siphash.hpp"

namespace netguard {

enum class FlowState : uint8_t {
    Free = 0,
    Embryonic = 1,
    Established = 2,
    TimeWait = 3,
};

enum class PoolKind : uint8_t {
    EmbryonicPool = 0,
    EstablishedPool = 1,
};

enum class ReleaseReason : uint8_t {
    Timeout = 0,
    PromotionPoolFull = 1,
    EmbryonicClosed = 2,
    Shutdown = 3,
};

struct FlowEntry {
    FlowKey canonical_key{};
    uint32_t pool_index = 0;
    PoolKind pool_kind = PoolKind::EmbryonicPool;
    FlowState state = FlowState::Free;

    uint32_t src_slash24 = 0;
    bool tracks_slash24 = false;

    uint64_t created_us = 0;
    uint64_t last_seen_us = 0;
    uint64_t expire_time_us = 0;

    uint64_t packet_count = 0;
    uint64_t byte_count = 0;

    // Intrusive doubly-linked timing-wheel pointers (O(1) unlink).
    int32_t wheel_slot = -1;
    FlowEntry* wheel_prev = nullptr;
    FlowEntry* wheel_next = nullptr;
};

struct FlowTableConfig {
    std::size_t max_embryonic_flows = 1024;
    std::size_t max_established_flows = 8192;
    uint32_t max_embryonic_per_slash24 = 64;

    uint64_t embryonic_timeout_us = 2'000'000ULL;    // 2s
    uint64_t established_timeout_us = 30'000'000ULL; // 30s
    uint64_t time_wait_us = 10'000'000ULL;           // 10s
};

struct FlowTableStats {
    uint64_t active_embryonic = 0;
    uint64_t active_established = 0;
    uint64_t active_time_wait = 0;

    uint64_t created_embryonic = 0;
    uint64_t created_established = 0;
    uint64_t promoted_to_established = 0;
    uint64_t entered_time_wait = 0;
    uint64_t packets_in_time_wait = 0;

    uint64_t dropped_embryonic_pool_full = 0;
    uint64_t dropped_embryonic_slash24_cap = 0;
    uint64_t dropped_established_pool_full = 0;
    uint64_t dropped_promotion_pool_full = 0;

    uint64_t expired_embryonic = 0;
    uint64_t expired_established = 0;
    uint64_t expired_time_wait = 0;
    uint64_t released_on_shutdown = 0;

    uint64_t clock_regressions = 0;
};

// Single-thread-owned sharded flow table (zero shared writes, zero lock-free ABA).
// Features:
// - Process-seeded SipHash-2-4 map (HashDoS resistant)
// - Separate fixed-capacity pools for embryonic vs established flows (SYN flood never evicts established)
// - Per-/24 source subnet cap for embryonic flows
// - Injected monotonic clock (clamps regressions & counts them) + intrusive O(1) timing wheel
// - TCP TIME_WAIT protection before returning 5-tuple to pool
// - Unified unlink_and_release() exit path (ready for M3 nDPI flow destruction)
class FlowTable {
public:
    static constexpr std::size_t kWheelSlots = 128;

    explicit FlowTable(const FlowTableConfig& config = FlowTableConfig{},
                       SipHashKey sip_key = process_siphash_key());
    ~FlowTable();

    FlowTable(const FlowTable&) = delete;
    FlowTable& operator=(const FlowTable&) = delete;

    // Advances monotonic clock (clamping backward timestamps) and expires due flows.
    uint64_t advance_clock(uint64_t now_us);

    // Processes a decoded PacketSlot owned by this worker.
    // Returns pointer to active/matched FlowEntry, or nullptr if admission dropped.
    FlowEntry* on_packet(const PacketSlot& slot);

    [[nodiscard]] FlowEntry* find(const FlowKey& key) const;
    [[nodiscard]] const FlowTableStats& stats() const noexcept { return stats_; }
    [[nodiscard]] uint64_t current_now_us() const noexcept { return current_now_us_; }
    [[nodiscard]] std::size_t embryonic_pool_free() const noexcept { return embryonic_free_.size(); }
    [[nodiscard]] std::size_t established_pool_free() const noexcept { return established_free_.size(); }

private:
    FlowEntry* alloc_from_pool(PoolKind kind);
    void return_to_pool(FlowEntry* entry);

    void wheel_link(FlowEntry* entry, uint64_t expire_time_us);
    void wheel_unlink(FlowEntry* entry);
    void wheel_reschedule(FlowEntry* entry, uint64_t new_expire_time_us);

    void decrement_slash24(FlowEntry* entry);
    void unlink_and_release(FlowEntry* entry, ReleaseReason reason);
    FlowEntry* promote_embryonic(FlowEntry* old_entry, uint64_t now_us);

    FlowTableConfig config_;
    FlowTableStats stats_{};

    std::vector<FlowEntry> embryonic_pool_;
    std::vector<uint32_t> embryonic_free_;

    std::vector<FlowEntry> established_pool_;
    std::vector<uint32_t> established_free_;

    std::unordered_map<FlowKey, FlowEntry*, SymmetricFlowHash> flow_map_;
    std::unordered_map<uint32_t, uint32_t> embryonic_per_slash24_;

    std::array<FlowEntry*, kWheelSlots> wheel_heads_{};
    bool clock_initialized_ = false;
    uint64_t current_now_us_ = 0;
    uint64_t last_tick_sec_ = 0;
};

}  // namespace netguard
