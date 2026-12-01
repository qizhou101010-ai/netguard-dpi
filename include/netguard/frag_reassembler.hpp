#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <unordered_map>
#include <vector>

#include "netguard/packet_slot.hpp"
#include "netguard/siphash.hpp"

namespace netguard {

// Separate reassembly key: (addr_family, src, dst, proto, frag_id).
// IPv4 16-bit Identification and IPv6 32-bit Fragment ID never collide due to addr_family.
struct FragKey {
    uint8_t addr_family = 4;  // 4 = IPv4, 6 = IPv6
    uint8_t protocol = 0;
    uint32_t frag_id = 0;
    uint32_t src_ip4 = 0;
    uint32_t dst_ip4 = 0;
    std::array<uint8_t, 16> src_ip6{};
    std::array<uint8_t, 16> dst_ip6{};

    [[nodiscard]] bool operator==(const FragKey& other) const noexcept;
};

struct FragKeyHash {
    SipHashKey key = process_siphash_key();

    [[nodiscard]] std::size_t operator()(const FragKey& k) const noexcept;
};

struct FragReassemblerConfig {
    std::size_t max_frags_per_key = 32;
    std::size_t max_bytes_per_key = 65535;
    std::size_t max_pending_entries = 1024;
    uint64_t timeout_us = 2'000'000ULL;  // 2s hard cap
    uint64_t max_clock_forward_jump_us = 60'000'000ULL;  // 60s forward-jump guard (Grok A4 #1)
};

struct ReassemblyStats {
    uint64_t fragments_received = 0;
    uint64_t reassembled_ok = 0;
    uint64_t overlap_dropped = 0;
    uint64_t tiny_first_fragment_seen = 0;
    uint64_t reassembly_timeout_expired = 0;
    uint64_t reassembly_cap_exceeded = 0;
    uint64_t clock_regressions = 0;
    uint64_t clock_forward_jumps = 0;
};

enum class FragResult : uint8_t {
    Pending = 0,
    Reassembled = 1,
    DroppedOverlap = 2,
    DroppedCapExceeded = 3,
    DroppedMalformed = 4,
};

struct FragInput {
    FragKey key{};
    uint64_t timestamp_us = 0;
    uint16_t frag_offset = 0;
    bool more_fragments = false;
    const uint8_t* l3_header = nullptr;
    std::size_t l3_header_len = 0;
    const uint8_t* payload = nullptr;
    std::size_t payload_len = 0;
};

struct ReassembledDatagram {
    uint8_t addr_family = 4;
    uint8_t protocol = 0;
    uint64_t timestamp_us = 0;
    std::vector<uint8_t> l3_bytes;  // Complete reconstructed L3 header + L4 payload
    std::size_t l3_header_len = 0;
    std::vector<uint8_t> payload;   // Reconstructed L4 payload bytes (offset 0..N-1)
};

// Single-thread-owned IPv4/IPv6 fragment reassembler placed BEFORE symmetric 5-tuple hashing.
// - Fixed-capacity entry pool (max_pending_entries), zero heap allocation on cap-exceeded drops.
// - 4 configurable hard caps: per-key frags, per-key bytes, pending entries, 2s timeout.
// - IPv4 overlap: drop overlapping incoming fragment (first-wins, never overwrite buffered bytes).
// - IPv6 overlap: RFC 5722 discard entire pending datagram immediately.
// - Shared injected monotonic clock semantics with O(1) ascending-sorted timing wheel &
//   unified unlink_and_release() cleanup path.
class FragReassembler {
public:
    static constexpr std::size_t kWheelSlots = 128;

    explicit FragReassembler(const FragReassemblerConfig& config = FragReassemblerConfig{},
                             SipHashKey sip_key = process_siphash_key());
    ~FragReassembler();

    FragReassembler(const FragReassembler&) = delete;
    FragReassembler& operator=(const FragReassembler&) = delete;

    uint64_t advance_clock(uint64_t now_us);

    FragResult feed_fragment(const FragInput& input, ReassembledDatagram& out);

    // Convenience helper consuming a parsed fragment PacketMeta + raw frame bytes.
    FragResult process_fragment(const PacketMeta& meta,
                                const uint8_t* raw_frame,
                                std::size_t raw_len,
                                ReassembledDatagram& out);

    [[nodiscard]] const ReassemblyStats& stats() const noexcept { return stats_; }
    [[nodiscard]] std::size_t pending_entries() const noexcept { return active_entries_; }
    [[nodiscard]] uint64_t current_now_us() const noexcept { return current_now_us_; }

private:
    enum class FragReleaseReason : uint8_t {
        Completed = 0,
        Timeout = 1,
        OverlapDiscard = 2,
        CapExceeded = 3,
        Shutdown = 4,
    };

    struct FragChunk {
        uint32_t offset = 0;
        uint32_t len = 0;
    };

    struct FragEntry {
        FragKey key{};
        uint32_t pool_index = 0;
        bool in_use = false;

        uint64_t created_us = 0;
        uint64_t expire_time_us = 0;

        uint32_t frag_count = 0;
        uint32_t total_payload_bytes = 0;
        bool has_first_frag = false;
        bool has_last_frag = false;
        uint32_t expected_total_payload_len = 0;

        std::vector<uint8_t> first_l3_hdr;
        std::vector<FragChunk> chunks;
        std::vector<uint8_t> payload_buf;

        int32_t wheel_slot = -1;
        FragEntry* wheel_prev = nullptr;
        FragEntry* wheel_next = nullptr;
    };

    FragEntry* alloc_entry();
    void wheel_link(FragEntry* entry, uint64_t expire_time_us);
    void wheel_unlink(FragEntry* entry);
    void unlink_and_release(FragEntry* entry, FragReleaseReason reason);

    FragReassemblerConfig config_;
    ReassemblyStats stats_{};

    std::vector<FragEntry> pool_;
    std::vector<uint32_t> free_indices_;
    std::unordered_map<FragKey, FragEntry*, FragKeyHash> pending_map_;
    std::size_t active_entries_ = 0;

    std::array<FragEntry*, kWheelSlots> wheel_heads_{};
    std::array<FragEntry*, kWheelSlots> wheel_tails_{};

    bool clock_initialized_ = false;
    uint64_t current_now_us_ = 0;
    uint64_t last_tick_sec_ = 0;
};

}  // namespace netguard
