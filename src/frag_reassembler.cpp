#include "netguard/frag_reassembler.hpp"

#include <algorithm>
#include <cstring>

namespace netguard {

namespace {

inline constexpr uint64_t kUsPerSec = 1'000'000ULL;

inline std::size_t tick_to_slot(uint64_t tick_sec) noexcept {
    return static_cast<std::size_t>(tick_sec & (FragReassembler::kWheelSlots - 1));
}

inline std::size_t min_l4_header_len(uint8_t proto) noexcept {
    if (proto == 6U) {
        return 20U;  // TCP minimum header
    }
    if (proto == 17U || proto == 1U || proto == 58U) {
        return 8U;  // UDP / ICMP / ICMPv6 minimum header
    }
    return 0U;
}

inline void write_be16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    p[1] = static_cast<uint8_t>(v & 0xFFU);
}

inline void write_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFU);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFU);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFU);
    p[3] = static_cast<uint8_t>(v & 0xFFU);
}

void build_reassembled_l3(const FragKey& key,
                          const std::vector<uint8_t>& first_l3_hdr,
                          const std::vector<uint8_t>& payload,
                          ReassembledDatagram& out) {
    out.addr_family = key.addr_family;
    out.protocol = key.protocol;
    out.payload = payload;

    if (key.addr_family == 4U) {
        std::vector<uint8_t> hdr = first_l3_hdr;
        if (hdr.size() < 20U) {
            hdr.assign(20U, 0U);
            hdr[0] = 0x45U;
            hdr[8] = 64U;
            hdr[9] = key.protocol;
            write_be32(hdr.data() + 12, key.src_ip4);
            write_be32(hdr.data() + 16, key.dst_ip4);
        }
        const std::size_t total_len = std::min<std::size_t>(65535U, hdr.size() + payload.size());
        write_be16(hdr.data() + 2, static_cast<uint16_t>(total_len));
        write_be16(hdr.data() + 4, static_cast<uint16_t>(key.frag_id & 0xFFFFU));
        // Clear MF flag and fragment offset so downstream parser sees a complete datagram.
        hdr[6] = static_cast<uint8_t>(hdr[6] & 0xC0U);
        hdr[7] = 0U;

        out.l3_header_len = hdr.size();
        out.l3_bytes.resize(hdr.size() + payload.size());
        std::memcpy(out.l3_bytes.data(), hdr.data(), hdr.size());
        if (!payload.empty()) {
            std::memcpy(out.l3_bytes.data() + hdr.size(), payload.data(), payload.size());
        }
        return;
    }

    // IPv6 reconstructed L3 header (40B fixed header with Fragment Header removed).
    std::vector<uint8_t> hdr(40U, 0U);
    if (first_l3_hdr.size() >= 40U) {
        std::memcpy(hdr.data(), first_l3_hdr.data(), 40U);
    } else {
        hdr[0] = 0x60U;
        hdr[7] = 64U;
        std::memcpy(hdr.data() + 8, key.src_ip6.data(), 16);
        std::memcpy(hdr.data() + 24, key.dst_ip6.data(), 16);
    }
    const std::size_t plen = std::min<std::size_t>(65535U, payload.size());
    write_be16(hdr.data() + 4, static_cast<uint16_t>(plen));
    hdr[6] = key.protocol;

    out.l3_header_len = 40U;
    out.l3_bytes.resize(40U + payload.size());
    std::memcpy(out.l3_bytes.data(), hdr.data(), 40U);
    if (!payload.empty()) {
        std::memcpy(out.l3_bytes.data() + 40U, payload.data(), payload.size());
    }
}

}  // namespace

bool FragKey::operator==(const FragKey& other) const noexcept {
    if (addr_family != other.addr_family ||
        protocol != other.protocol ||
        frag_id != other.frag_id) {
        return false;
    }
    if (addr_family == 6U) {
        return src_ip6 == other.src_ip6 && dst_ip6 == other.dst_ip6;
    }
    return src_ip4 == other.src_ip4 && dst_ip4 == other.dst_ip4;
}

std::size_t FragKeyHash::operator()(const FragKey& k) const noexcept {
    if (k.addr_family == 6U) {
        std::array<uint8_t, 38> wire{};
        wire[0] = k.addr_family;
        wire[1] = k.protocol;
        write_be32(wire.data() + 2, k.frag_id);
        std::memcpy(wire.data() + 6, k.src_ip6.data(), 16);
        std::memcpy(wire.data() + 22, k.dst_ip6.data(), 16);
        return static_cast<std::size_t>(siphash24(wire.data(), wire.size(), key));
    }
    std::array<uint8_t, 14> wire{};
    wire[0] = k.addr_family;
    wire[1] = k.protocol;
    write_be32(wire.data() + 2, k.frag_id);
    write_be32(wire.data() + 6, k.src_ip4);
    write_be32(wire.data() + 10, k.dst_ip4);
    return static_cast<std::size_t>(siphash24(wire.data(), wire.size(), key));
}

FragReassembler::FragReassembler(const FragReassemblerConfig& config, SipHashKey sip_key)
    : config_(config),
      pool_(config.max_pending_entries),
      pending_map_(0, FragKeyHash{sip_key}) {
    free_indices_.reserve(config_.max_pending_entries);
    for (std::size_t i = config_.max_pending_entries; i > 0; --i) {
        const uint32_t idx = static_cast<uint32_t>(i - 1);
        pool_[idx].pool_index = idx;
        free_indices_.push_back(idx);
    }
    pending_map_.reserve(config_.max_pending_entries);
}

FragReassembler::~FragReassembler() {
    for (std::size_t s = 0; s < kWheelSlots; ++s) {
        FragEntry* cur = wheel_heads_[s];
        while (cur != nullptr) {
            FragEntry* next = cur->wheel_next;
            unlink_and_release(cur, FragReleaseReason::Shutdown);
            cur = next;
        }
    }
}

FragReassembler::FragEntry* FragReassembler::alloc_entry() {
    if (free_indices_.empty()) {
        return nullptr;
    }
    const uint32_t idx = free_indices_.back();
    free_indices_.pop_back();
    FragEntry& entry = pool_[idx];
    entry.in_use = true;
    entry.frag_count = 0;
    entry.total_payload_bytes = 0;
    entry.has_first_frag = false;
    entry.has_last_frag = false;
    entry.expected_total_payload_len = 0;
    entry.first_l3_hdr.clear();
    entry.chunks.clear();
    entry.payload_buf.clear();
    entry.wheel_slot = -1;
    entry.wheel_prev = nullptr;
    entry.wheel_next = nullptr;
    return &entry;
}

void FragReassembler::wheel_link(FragEntry* entry, uint64_t expire_time_us) {
    entry->expire_time_us = expire_time_us;
    const std::size_t slot = tick_to_slot(expire_time_us / kUsPerSec);
    entry->wheel_slot = static_cast<int32_t>(slot);

    // Insert in ascending expire_time_us order starting from tail (O(1) for monotonic expirations).
    FragEntry* pos = wheel_tails_[slot];
    while (pos != nullptr && pos->expire_time_us > expire_time_us) {
        pos = pos->wheel_prev;
    }

    if (pos == nullptr) {
        entry->wheel_prev = nullptr;
        entry->wheel_next = wheel_heads_[slot];
        if (wheel_heads_[slot] != nullptr) {
            wheel_heads_[slot]->wheel_prev = entry;
        } else {
            wheel_tails_[slot] = entry;
        }
        wheel_heads_[slot] = entry;
    } else {
        entry->wheel_prev = pos;
        entry->wheel_next = pos->wheel_next;
        if (pos->wheel_next != nullptr) {
            pos->wheel_next->wheel_prev = entry;
        } else {
            wheel_tails_[slot] = entry;
        }
        pos->wheel_next = entry;
    }
}

void FragReassembler::wheel_unlink(FragEntry* entry) {
    if (entry->wheel_slot < 0) {
        return;
    }
    const std::size_t slot = static_cast<std::size_t>(entry->wheel_slot);
    if (entry->wheel_prev != nullptr) {
        entry->wheel_prev->wheel_next = entry->wheel_next;
    } else {
        wheel_heads_[slot] = entry->wheel_next;
    }
    if (entry->wheel_next != nullptr) {
        entry->wheel_next->wheel_prev = entry->wheel_prev;
    } else {
        wheel_tails_[slot] = entry->wheel_prev;
    }
    entry->wheel_prev = nullptr;
    entry->wheel_next = nullptr;
    entry->wheel_slot = -1;
}

void FragReassembler::unlink_and_release(FragEntry* entry, FragReleaseReason reason) {
    wheel_unlink(entry);
    pending_map_.erase(entry->key);

    if (entry->in_use) {
        entry->in_use = false;
        active_entries_--;
        entry->first_l3_hdr.clear();
        entry->chunks.clear();
        entry->payload_buf.clear();
        // Release excess heap capacity if a large datagram was discarded.
        if (entry->payload_buf.capacity() > 4096U) {
            std::vector<uint8_t>().swap(entry->payload_buf);
        }
        free_indices_.push_back(entry->pool_index);
    }

    if (reason == FragReleaseReason::Timeout) {
        stats_.reassembly_timeout_expired++;
    }
}

uint64_t FragReassembler::advance_clock(uint64_t now_us) {
    if (!clock_initialized_) {
        clock_initialized_ = true;
        current_now_us_ = now_us;
        last_tick_sec_ = now_us / kUsPerSec;
        return 0;
    }

    if (now_us < current_now_us_) {
        stats_.clock_regressions++;
        return 0;
    }

    if (config_.max_clock_forward_jump_us > 0ULL &&
        (now_us - current_now_us_) > config_.max_clock_forward_jump_us) {
        stats_.clock_forward_jumps++;
        return 0;
    }

    current_now_us_ = now_us;
    const uint64_t target_tick = now_us / kUsPerSec;
    const uint64_t delta_ticks = target_tick - last_tick_sec_;
    const std::size_t slots_to_scan =
        delta_ticks >= kWheelSlots ? kWheelSlots : static_cast<std::size_t>(delta_ticks + 1);

    uint64_t expired = 0;
    for (std::size_t step = 0; step < slots_to_scan; ++step) {
        const std::size_t slot = tick_to_slot(last_tick_sec_ + step);
        FragEntry* cur = wheel_heads_[slot];
        while (cur != nullptr) {
            if (cur->expire_time_us > current_now_us_) {
                break;  // Strictly ascending order -> O(1) early stop.
            }
            FragEntry* next = cur->wheel_next;
            unlink_and_release(cur, FragReleaseReason::Timeout);
            expired++;
            cur = next;
        }
    }

    last_tick_sec_ = target_tick;
    return expired;
}

FragResult FragReassembler::feed_fragment(const FragInput& input, ReassembledDatagram& out) {
    stats_.fragments_received++;
    advance_clock(input.timestamp_us);
    const uint64_t now_us = current_now_us_;

    if (input.payload == nullptr || input.payload_len == 0U) {
        return FragResult::DroppedMalformed;
    }

    const std::size_t frag_start = input.frag_offset;
    const std::size_t frag_end = frag_start + input.payload_len;
    if (frag_end > config_.max_bytes_per_key) {
        stats_.reassembly_cap_exceeded++;
        auto existing = pending_map_.find(input.key);
        if (existing != pending_map_.end()) {
            unlink_and_release(existing->second, FragReleaseReason::CapExceeded);
        }
        return FragResult::DroppedCapExceeded;
    }

    // Track tiny first fragments (offset 0, MF=1, payload smaller than minimum L4 header).
    if (frag_start == 0U && input.more_fragments) {
        const std::size_t min_l4 = min_l4_header_len(input.key.protocol);
        if (min_l4 > 0U && input.payload_len < min_l4) {
            stats_.tiny_first_fragment_seen++;
        }
    }

    FragEntry* entry = nullptr;
    auto it = pending_map_.find(input.key);
    if (it == pending_map_.end()) {
        entry = alloc_entry();
        if (entry == nullptr) {
            // Table full: drop new key without evicting existing pending entries or allocating.
            stats_.reassembly_cap_exceeded++;
            return FragResult::DroppedCapExceeded;
        }
        entry->key = input.key;
        entry->created_us = now_us;
        pending_map_.emplace(input.key, entry);
        active_entries_++;
        wheel_link(entry, now_us + config_.timeout_us);
    } else {
        entry = it->second;
    }

    // Check overlap against all buffered chunks.
    for (const auto& chunk : entry->chunks) {
        const std::size_t c_start = chunk.offset;
        const std::size_t c_end = c_start + chunk.len;
        if (frag_start < c_end && c_start < frag_end) {
            stats_.overlap_dropped++;
            if (input.key.addr_family == 6U) {
                // RFC 5722: IPv6 overlapping fragment MUST discard entire datagram.
                unlink_and_release(entry, FragReleaseReason::OverlapDiscard);
            }
            // IPv4: drop incoming overlapping fragment only (first-wins, preserve existing bytes).
            return FragResult::DroppedOverlap;
        }
    }

    // Enforce per-key fragment count and byte count hard caps before growing buffer.
    if (entry->frag_count + 1U > config_.max_frags_per_key ||
        entry->total_payload_bytes + input.payload_len > config_.max_bytes_per_key) {
        stats_.reassembly_cap_exceeded++;
        unlink_and_release(entry, FragReleaseReason::CapExceeded);
        return FragResult::DroppedCapExceeded;
    }

    // Check consistency with already-received final fragment boundary.
    if (entry->has_last_frag && frag_end > entry->expected_total_payload_len) {
        stats_.overlap_dropped++;
        if (input.key.addr_family == 6U) {
            unlink_and_release(entry, FragReleaseReason::OverlapDiscard);
        }
        return FragResult::DroppedOverlap;
    }
    if (!input.more_fragments) {
        if (entry->has_last_frag && entry->expected_total_payload_len != frag_end) {
            stats_.overlap_dropped++;
            if (input.key.addr_family == 6U) {
                unlink_and_release(entry, FragReleaseReason::OverlapDiscard);
            }
            return FragResult::DroppedOverlap;
        }
        if (entry->payload_buf.size() > frag_end) {
            stats_.overlap_dropped++;
            if (input.key.addr_family == 6U) {
                unlink_and_release(entry, FragReleaseReason::OverlapDiscard);
            }
            return FragResult::DroppedOverlap;
        }
        entry->has_last_frag = true;
        entry->expected_total_payload_len = static_cast<uint32_t>(frag_end);
    }

    if (frag_start == 0U) {
        entry->has_first_frag = true;
        if (input.l3_header != nullptr && input.l3_header_len > 0U) {
            entry->first_l3_hdr.assign(input.l3_header, input.l3_header + input.l3_header_len);
        }
    }

    if (entry->payload_buf.size() < frag_end) {
        entry->payload_buf.resize(frag_end);
    }
    std::memcpy(entry->payload_buf.data() + frag_start, input.payload, input.payload_len);
    entry->chunks.push_back(FragChunk{static_cast<uint32_t>(frag_start),
                                      static_cast<uint32_t>(input.payload_len)});
    entry->frag_count++;
    entry->total_payload_bytes += static_cast<uint32_t>(input.payload_len);

    // Since chunks are strictly non-overlapping and contained in [0, expected_total_payload_len),
    // total_payload_bytes == expected_total_payload_len guarantees contiguous completion.
    if (entry->has_first_frag && entry->has_last_frag &&
        entry->total_payload_bytes == entry->expected_total_payload_len) {
        out = ReassembledDatagram{};
        out.timestamp_us = now_us;
        build_reassembled_l3(entry->key, entry->first_l3_hdr, entry->payload_buf, out);
        unlink_and_release(entry, FragReleaseReason::Completed);
        stats_.reassembled_ok++;
        return FragResult::Reassembled;
    }

    return FragResult::Pending;
}

FragResult FragReassembler::process_fragment(const PacketMeta& meta,
                                             const uint8_t* raw_frame,
                                             std::size_t raw_len,
                                             ReassembledDatagram& out) {
    if (raw_frame == nullptr || meta.is_fragment == 0U) {
        return FragResult::DroppedMalformed;
    }
    const std::size_t l3_start = meta.l3_offset;
    const std::size_t payload_start = l3_start + meta.l3_header_len;
    const std::size_t l3_end = std::min<std::size_t>(raw_len, l3_start + meta.l3_total_len);
    if (payload_start >= l3_end) {
        return FragResult::DroppedMalformed;
    }

    FragInput input{};
    input.key.addr_family = meta.flow.addr_family;
    input.key.protocol = meta.flow.protocol;
    input.key.frag_id = meta.frag_id;
    input.key.src_ip4 = meta.flow.src_ip;
    input.key.dst_ip4 = meta.flow.dst_ip;
    input.key.src_ip6 = meta.flow.src_ip6;
    input.key.dst_ip6 = meta.flow.dst_ip6;

    input.timestamp_us = meta.timestamp_us;
    input.frag_offset = meta.frag_offset;
    input.more_fragments = (meta.frag_mf == 1U);
    input.l3_header = raw_frame + l3_start;
    input.l3_header_len = meta.l3_header_len;
    input.payload = raw_frame + payload_start;
    input.payload_len = l3_end - payload_start;

    return feed_fragment(input, out);
}

}  // namespace netguard
